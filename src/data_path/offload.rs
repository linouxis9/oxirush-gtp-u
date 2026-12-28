//! Segmentation offload of a TUN (`IFF_VNET_HDR`, `TUNSETOFFLOAD`).
//!
//! Each packet has a `virtio_net_hdr` in front. Linux joins up to 64 KiB of
//! packets of a TCP or UDP flow into one, and [`split`] cuts it into the single
//! packets. In the other direction, the [`Coalescer`] joins packets of a flow,
//! as GRO does.

use std::os::fd::RawFd;

use super::SEGMENTS;
use crate::ip::{fold, sum};

// The size of a `virtio_net_hdr`.
pub(super) const VNET: usize = 10;

const NEEDS_CSUM: u8 = 1;
const GSO_NONE: u8 = 0;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;
const GSO_UDP_L4: u8 = 5;
const GSO_ECN: u8 = 0x80;

const TCP: u8 = 6;
const UDP: u8 = 17;

// The `virtio_net_hdr` of a packet, in the byte order of the host.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Vnet {
    flags: u8,
    gso_type: u8,
    header_length: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
}

impl Vnet {
    pub(super) fn read(bytes: &[u8]) -> Self {
        let word = |at: usize| u16::from_ne_bytes([bytes[at], bytes[at + 1]]);
        Self {
            flags: bytes[0],
            gso_type: bytes[1],
            header_length: word(2),
            gso_size: word(4),
            csum_start: word(6),
            csum_offset: word(8),
        }
    }

    pub(super) fn write(&self, bytes: &mut [u8]) {
        bytes[0] = self.flags;
        bytes[1] = self.gso_type;
        for (at, word) in [
            (2, self.header_length),
            (4, self.gso_size),
            (6, self.csum_start),
            (8, self.csum_offset),
        ] {
            bytes[at..at + 2].copy_from_slice(&word.to_ne_bytes());
        }
    }

    // For the packet without its first `octets`, which the offsets count.
    pub(super) fn after(mut self, octets: usize) -> Self {
        let octets = octets as u16;
        self.header_length = self.header_length.saturating_sub(octets);
        self.csum_start = self.csum_start.saturating_sub(octets);
        self
    }

    // Whether the packet is several joined packets.
    pub(super) fn gso(&self) -> bool {
        self.gso_type & !GSO_ECN != GSO_NONE
    }
}

// The sum of the pseudo-header. `length` is that of the transport header and
// its payload.
fn pseudo(packet: &[u8], protocol: u8, length: usize) -> u16 {
    let addresses = if packet[0] >> 4 == 4 {
        &packet[12..20]
    } else {
        &packet[8..40]
    };
    fold(u32::from(sum(addresses)) + u32::from(protocol) + length as u32)
}

// The sum of a transport header at `start`, its payload and the pseudo-header.
// It is 0xffff if the checksum is right.
fn whole_sum(packet: &[u8], protocol: u8, start: usize) -> u16 {
    let pseudo = pseudo(packet, protocol, packet.len() - start);
    fold(u32::from(pseudo) + u32::from(sum(&packet[start..])))
}

// Writes the checksum of the transport header at `start`, `offset` octets after
// it.
fn checksum(packet: &mut [u8], protocol: u8, start: usize, offset: usize) {
    let field = start + offset;
    packet[field..field + 2].fill(0);
    let sum = !whole_sum(packet, protocol, start);
    let sum = if sum == 0 && protocol == UDP {
        0xffff
    } else {
        sum
    };
    packet[field..field + 2].copy_from_slice(&sum.to_be_bytes());
}

fn ipv4_checksum(packet: &mut [u8]) {
    let length = usize::from(packet[0] & 0x0f) * 4;
    packet[10..12].fill(0);
    let sum = !sum(&packet[..length]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
}

// Writes the actual length into the IP header.
fn set_length(packet: &mut [u8]) {
    if packet[0] >> 4 == 4 {
        let length = packet.len() as u16;
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        ipv4_checksum(packet);
    } else {
        let length = (packet.len() - 40) as u16;
        packet[4..6].copy_from_slice(&length.to_be_bytes());
    }
}

// Cuts a joined packet of a TUN. Appends each packet to `out`, after `before`
// octets of room, and its length to `lengths`. All have the length of the
// first, except the last.
//
// A single packet, or one that cannot be read, stays whole. Its checksum is
// completed if Linux left that to the reader.
pub(super) fn split(
    vnet: Vnet,
    packet: &[u8],
    before: usize,
    out: &mut Vec<u8>,
    lengths: &mut Vec<usize>,
) {
    let start = usize::from(vnet.csum_start);
    let whole = |out: &mut Vec<u8>, lengths: &mut Vec<usize>| {
        out.resize(out.len() + before, 0);
        let at = out.len();
        out.extend_from_slice(packet);
        finish(&mut out[at..], vnet);
        lengths.push(packet.len());
    };
    let protocol = match vnet.gso_type & !GSO_ECN {
        GSO_TCPV4 | GSO_TCPV6 => TCP,
        GSO_UDP_L4 => UDP,
        _ => return whole(out, lengths),
    };
    // At least 20 octets of TCP header, as GSO in Linux requires.
    let headers = match protocol {
        TCP => packet
            .get(start + 12)
            .filter(|offset| *offset >> 4 >= 5)
            .map(|offset| start + usize::from(offset >> 4) * 4),
        _ => Some(start + 8),
    };
    let size = usize::from(vnet.gso_size);
    // Linux puts the transport header directly after the IP header.
    let after_ip = match packet.first().map(|first| first >> 4) {
        Some(4) => start == usize::from(packet[0] & 0x0f) * 4,
        Some(6) => start >= 40,
        _ => false,
    };
    let Some(headers) =
        headers.filter(|headers| start >= 20 && after_ip && *headers < packet.len() && size > 0)
    else {
        return whole(out, lengths);
    };
    let (header, payload) = packet.split_at(headers);
    let chunks = payload.len().div_ceil(size);
    let id = u16::from_be_bytes([header[4], header[5]]);
    let sequence = u32::from_be_bytes([
        header[start + 4],
        header[start + 5],
        header[start + 6],
        header[start + 7],
    ]);
    for (index, chunk) in payload.chunks(size).enumerate() {
        out.resize(out.len() + before, 0);
        let at = out.len();
        out.extend_from_slice(header);
        out.extend_from_slice(chunk);
        let segment = &mut out[at..];
        if segment[0] >> 4 == 4 {
            let id = id.wrapping_add(index as u16);
            segment[4..6].copy_from_slice(&id.to_be_bytes());
        }
        set_length(segment);
        if protocol == TCP {
            let sequence = sequence.wrapping_add((index * size) as u32);
            segment[start + 4..start + 8].copy_from_slice(&sequence.to_be_bytes());
            if index + 1 < chunks {
                // FIN and PSH: the last segment's.
                segment[start + 13] &= !0x09;
            }
            if index > 0 {
                // CWR: the first segment's.
                segment[start + 13] &= !0x80;
            }
            checksum(segment, TCP, start, 16);
        } else {
            let length = (segment.len() - start) as u16;
            segment[start + 4..start + 6].copy_from_slice(&length.to_be_bytes());
            checksum(segment, UDP, start, 6);
        }
        lengths.push(segment.len());
    }
}

// Completes the checksum if Linux left it to the reader. The field already
// holds the sum of the pseudo-header.
pub(super) fn finish(packet: &mut [u8], vnet: Vnet) {
    if vnet.flags & NEEDS_CSUM == 0 {
        return;
    }
    let start = usize::from(vnet.csum_start);
    let field = start + usize::from(vnet.csum_offset);
    if field + 2 > packet.len() {
        return;
    }
    let sum = !sum(&packet[start..]);
    // At offset 6 it is a UDP checksum, where 0 means that there is none.
    // 0xffff is the same sum (RFC 768).
    let sum = if sum == 0 && vnet.csum_offset == 6 {
        0xffff
    } else {
        sum
    };
    packet[field..field + 2].copy_from_slice(&sum.to_be_bytes());
}

// The flow of a packet that can be joined.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Flow {
    // The folded key, which is fast to compare.
    tag: u64,
    queue: RawFd,
    // The addresses, the protocol and the ports, then zeros.
    key: [u8; 40],
}

// A packet that can be joined, from [`read`].
struct Read {
    flow: Flow,
    protocol: u8,
    // The offsets of the transport header and of the payload.
    start: usize,
    headers: usize,
    sequence: u32,
}

// `None` if the packet cannot be joined. These can:
//
// - TCP segments with data, and no flag but ACK and PSH.
// - UDP datagrams, if `udp` is set.
// - Only IPv4 without options or fragments, and IPv6 without extension headers.
//
// As a call, this and `Open::join` cost each packet 70 instructions more. The
// compiler makes them calls because several closures use the coalescer.
#[inline(always)]
fn read(queue: RawFd, packet: &[u8], udp: bool) -> Option<Read> {
    let (start, protocol) = match packet.first()? >> 4 {
        4 => {
            let header = packet.get(..20)?;
            let fragment = u16::from_be_bytes([header[6], header[7]]) & 0x3fff;
            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
            if header[0] != 0x45 || fragment != 0 || length != packet.len() {
                return None;
            }
            (20, header[9])
        }
        6 => {
            let header = packet.get(..40)?;
            let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
            if length + 40 != packet.len() {
                return None;
            }
            (40, header[6])
        }
        _ => return None,
    };
    let headers = match protocol {
        TCP => {
            let flags = *packet.get(start + 13)?;
            // GRO in Linux does not join a data offset below 5 either.
            if flags & !0x18 != 0 || flags & 0x10 == 0 || packet[start + 12] >> 4 < 5 {
                return None;
            }
            start + usize::from(packet[start + 12] >> 4) * 4
        }
        UDP if udp => start + 8,
        _ => return None,
    };
    if headers >= packet.len() {
        return None;
    }
    // Checks the checksums as GRO in Linux does, because Linux trusts the new
    // checksum of a joined packet. A UDP datagram without a checksum is not
    // joined.
    if start == 20 && sum(&packet[..20]) != 0xffff
        || protocol == UDP && packet[start + 6..start + 8] == [0, 0]
        || whole_sum(packet, protocol, start) != 0xffff
    {
        return None;
    }
    let mut key = [0; 40];
    let addresses = if start == 20 {
        &packet[12..20]
    } else {
        &packet[8..40]
    };
    key[..addresses.len()].copy_from_slice(addresses);
    key[32] = protocol;
    key[33..37].copy_from_slice(&packet[start..start + 4]);
    let sequence = match protocol {
        TCP => u32::from_be_bytes([
            packet[start + 4],
            packet[start + 5],
            packet[start + 6],
            packet[start + 7],
        ]),
        _ => 0,
    };
    Some(Read {
        flow: Flow {
            tag: (key.as_chunks::<8>().0.iter()).fold(0, |tag, word| {
                tag.rotate_left(5) ^ u64::from_ne_bytes(*word)
            }),
            queue,
            key,
        },
        protocol,
        start,
        headers,
        sequence,
    })
}

// Joined packets of a flow: room for a `virtio_net_hdr`, the headers of the
// first packet, and all payloads.
struct Open {
    flow: Flow,
    protocol: u8,
    start: usize,
    headers: usize,
    buffer: Vec<u8>,
    // The payload length of each packet, except the last.
    size: usize,
    count: usize,
    next: u32,
    // Set by a shorter packet or by PSH: no other packet can follow.
    closed: bool,
}

// The longest joined packet.
const LONGEST: usize = 65535;
// The most flows at once.
const OPEN: usize = 64;

// Joins packets of a flow for a TUN with offloads, as GRO in Linux does.
//
// It joins consecutive TCP segments whose headers only differ in the lengths,
// IPv4 ID, sequence number and checksums. It joins UDP datagrams of the same
// size, except the last, if the TUN takes them (`TUN_F_USO4`, `TUN_F_USO6`).
pub(super) struct Coalescer {
    open: Vec<Open>,
    free: Vec<Vec<u8>>,
    // The number of joined packets that were written.
    pub(super) joined: u64,
}

impl Default for Coalescer {
    fn default() -> Self {
        Self::new()
    }
}

impl Coalescer {
    pub(super) fn new() -> Self {
        Self {
            open: Vec::with_capacity(OPEN),
            free: Vec::new(),
            joined: 0,
        }
    }

    // Adds a packet. Calls `write` for packets that nothing can join any more,
    // each with the number of packets in it.
    pub(super) fn push(
        &mut self,
        queue: RawFd,
        packet: &[u8],
        udp: bool,
        write: &mut impl FnMut(RawFd, &[u8], u64),
    ) {
        let Some(read) = read(queue, packet, udp) else {
            self.alone(queue, packet, write);
            return;
        };
        if let Some(index) = self.open.iter().position(|open| open.flow == read.flow) {
            if self.open[index].join(&read, packet) {
                return;
            }
            let open = self.open.remove(index);
            self.write(open, write);
        }
        if self.open.len() == OPEN {
            let open = self.open.remove(0);
            self.write(open, write);
        }
        let mut buffer = self.free.pop().unwrap_or_default();
        buffer.clear();
        buffer.resize(VNET, 0);
        buffer.extend_from_slice(packet);
        let payload = packet.len() - read.headers;
        let push = read.protocol == TCP && packet[read.start + 13] & 0x08 != 0;
        self.open.push(Open {
            flow: read.flow,
            protocol: read.protocol,
            start: read.start,
            headers: read.headers,
            buffer,
            size: payload,
            count: 1,
            next: read.sequence.wrapping_add(payload as u32),
            closed: push,
        });
    }

    // Writes a packet at once, after the packets that wait for the same queue.
    pub(super) fn alone(
        &mut self,
        queue: RawFd,
        packet: &[u8],
        write: &mut impl FnMut(RawFd, &[u8], u64),
    ) {
        self.flush_queue(queue, write);
        let mut alone = self.free.pop().unwrap_or_default();
        alone.clear();
        alone.resize(VNET, 0);
        alone.extend_from_slice(packet);
        write(queue, &alone, 1);
        self.free.push(alone);
    }

    fn flush_queue(&mut self, queue: RawFd, write: &mut impl FnMut(RawFd, &[u8], u64)) {
        while let Some(index) = self.open.iter().position(|open| open.flow.queue == queue) {
            let open = self.open.remove(index);
            self.write(open, write);
        }
    }

    // Writes all packets that wait.
    pub(super) fn flush(&mut self, write: &mut impl FnMut(RawFd, &[u8], u64)) {
        // Its room stays for the next flows.
        let mut open = std::mem::take(&mut self.open);
        for open in open.drain(..) {
            self.write(open, write);
        }
        self.open = open;
    }

    fn write(&mut self, mut open: Open, write: &mut impl FnMut(RawFd, &[u8], u64)) {
        if open.count > 1 {
            open.finish();
            self.joined += 1;
        }
        write(open.flow.queue, &open.buffer, open.count as u64);
        self.free.push(open.buffer);
    }
}

impl Open {
    // Returns whether the packet was joined.
    #[inline(always)]
    fn join(&mut self, read: &Read, packet: &[u8]) -> bool {
        let payload = &packet[read.headers..];
        let first = &self.buffer[VNET..];
        if self.closed
            || read.headers != self.headers
            || payload.len() > self.size
            || first.len() + payload.len() > LONGEST
            || self.protocol != TCP && self.count == SEGMENTS
        {
            return false;
        }
        // The IP headers but for their lengths, IPv4 ID and checksum.
        let same_ip = if self.start == 20 {
            first[1] == packet[1] && first[6..10] == packet[6..10]
        } else {
            first[..4] == packet[..4] && first[6..8] == packet[6..8]
        };
        let start = self.start;
        let same = same_ip
            && match self.protocol {
                TCP => {
                    read.sequence == self.next
                        // ACK, data offset, window, urgent pointer, options.
                        && first[start + 8..start + 13] == packet[start + 8..start + 13]
                        && first[start + 13] & !0x08 == packet[start + 13] & !0x08
                        && first[start + 14..start + 16] == packet[start + 14..start + 16]
                        && first[start + 18..self.headers] == packet[start + 18..read.headers]
                }
                _ => true,
            };
        if !same {
            return false;
        }
        self.buffer.extend_from_slice(payload);
        self.count += 1;
        self.next = self.next.wrapping_add(payload.len() as u32);
        if payload.len() < self.size {
            self.closed = true;
        }
        if self.protocol == TCP && packet[start + 13] & 0x08 != 0 {
            let flags = VNET + start + 13;
            self.buffer[flags] |= 0x08;
            self.closed = true;
        }
        true
    }

    // Writes the `virtio_net_hdr`, the lengths and the checksum.
    fn finish(&mut self) {
        let start = self.start;
        let packet = &mut self.buffer[VNET..];
        set_length(packet);
        let length = packet.len() - start;
        let (offset, gso_type) = match (self.protocol, start) {
            (TCP, 20) => (16, GSO_TCPV4),
            (TCP, _) => (16, GSO_TCPV6),
            _ => {
                let udp = length as u16;
                packet[start + 4..start + 6].copy_from_slice(&udp.to_be_bytes());
                (6, GSO_UDP_L4)
            }
        };
        // Linux makes the checksum of each segment from the sum of the
        // pseudo-header.
        let sum = pseudo(packet, self.protocol, length);
        packet[start + offset..start + offset + 2].copy_from_slice(&sum.to_be_bytes());
        let vnet = Vnet {
            flags: NEEDS_CSUM,
            gso_type,
            header_length: self.headers as u16,
            gso_size: self.size as u16,
            csum_start: start as u16,
            csum_offset: offset as u16,
        };
        vnet.write(&mut self.buffer[..VNET]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Whether all checksums are right.
    fn sound(packet: &[u8]) -> bool {
        let (start, protocol) = if packet[0] >> 4 == 4 {
            if sum(&packet[..20]) != 0xffff {
                return false;
            }
            (20, packet[9])
        } else {
            (40, packet[6])
        };
        whole_sum(packet, protocol, start) == 0xffff
    }

    fn tcp(ipv6: bool, sequence: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = if ipv6 {
            let mut header = vec![0x60, 0, 0, 0, 0, 0, TCP, 64];
            header.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            header.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            header
        } else {
            vec![
                0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, TCP, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
            ]
        };
        let start = packet.len();
        packet.extend_from_slice(&[0x13, 0x88, 0x0f, 0xa0]);
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 9, 0x80, flags, 0x01, 0xf5, 0, 0, 0, 0]);
        // Timestamps.
        packet.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
        packet.extend_from_slice(payload);
        set_length(&mut packet);
        checksum(&mut packet, TCP, start, 16);
        packet
    }

    fn udp(payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![
            0x45, 0, 0, 0, 0, 7, 0, 0, 64, UDP, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0x23, 0x28, 0x23,
            0x29, 0, 0, 0, 0,
        ];
        packet.extend_from_slice(payload);
        set_length(&mut packet);
        let length = (packet.len() - 20) as u16;
        packet[24..26].copy_from_slice(&length.to_be_bytes());
        checksum(&mut packet, UDP, 20, 6);
        packet
    }

    // Returns what the coalescer writes.
    fn coalesce(packets: &[Vec<u8>], udp: bool) -> Vec<(Vnet, Vec<u8>)> {
        let mut coalescer = Coalescer::new();
        let mut written = Vec::new();
        let mut counted = 0;
        let mut write = |_: RawFd, bytes: &[u8], count: u64| {
            written.push((Vnet::read(bytes), bytes[VNET..].to_vec()));
            counted += count;
        };
        for packet in packets {
            coalescer.push(3, packet, udp, &mut write);
        }
        coalescer.flush(&mut write);
        // Each packet is written once, alone or joined.
        assert_eq!(counted, packets.len() as u64);
        written
    }

    fn cut(vnet: Vnet, packet: &[u8]) -> Vec<Vec<u8>> {
        let (mut out, mut lengths) = (Vec::new(), Vec::new());
        split(vnet, packet, 4, &mut out, &mut lengths);
        let mut at = 0;
        lengths
            .iter()
            .map(|length| {
                at += 4 + length;
                out[at - length..at].to_vec()
            })
            .collect()
    }

    // Only a local writer of the TUN can give such a `virtio_net_hdr`, whose
    // transport header is not after the IP header.
    #[test]
    fn a_packet_whose_header_disagrees_with_it_is_not_cut() {
        // IPv4 with 28 octets of options (IHL 12), and a UDP header inside them.
        let mut long = vec![
            0x4c, 0, 0, 0, 0, 7, 0, 0, 64, UDP, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        long.extend_from_slice(&[1; 28]);
        long.extend_from_slice(&[0x23, 0x28, 0x23, 0x29, 0, 0, 0, 0]);
        long.extend_from_slice(&[5; 50]);
        set_length(&mut long);
        let udp = |csum_start| Vnet {
            flags: NEEDS_CSUM,
            gso_type: GSO_UDP_L4,
            header_length: 40,
            gso_size: 23,
            csum_start,
            csum_offset: 6,
        };
        assert_eq!(cut(udp(32), &long).len(), 1);
        // An IPv6 packet shorter than its header.
        let short = [
            0x60, 0, 0, 0, 0, 0, UDP, 64, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        ];
        let mut short = short.to_vec();
        short.extend_from_slice(&[9; 40]);
        short.truncate(30);
        assert_eq!(cut(udp(20), &short).len(), 1);
    }

    // GRO in Linux leaves such a segment alone too.
    #[test]
    fn a_tcp_data_offset_under_five_is_written_as_it_came() {
        for offset in [0u8, 3, 4] {
            // Two sound, consecutive segments, so only the data offset keeps them
            // apart.
            let segment = |sequence| {
                let mut segment = tcp(false, sequence, 0x10, &[1; 100]);
                segment[32] = offset << 4;
                checksum(&mut segment, TCP, 20, 16);
                segment
            };
            let first = segment(1000);
            let after = first.len() - 20 - usize::from(offset) * 4;
            let segments = [first, segment(1000 + after as u32)];
            let written = coalesce(&segments, false);
            assert_eq!(written.len(), 2, "{offset}");
            assert_eq!(written[0].1, segments[0]);
            let vnet = Vnet {
                flags: NEEDS_CSUM,
                gso_type: GSO_TCPV4,
                header_length: 52,
                gso_size: 40,
                csum_start: 20,
                csum_offset: 16,
            };
            let mut long = tcp(false, 1000, 0x10, &[1; 100]);
            long[32] = offset << 4;
            // Whole, but for the checksum that it finishes.
            let mut whole = cut(vnet, &long);
            assert_eq!(whole.len(), 1, "{offset}");
            whole[0][36..38].copy_from_slice(&long[36..38]);
            assert_eq!(whole[0], long, "{offset}");
        }
    }

    // Each is written as it came. Linux then checks and drops it.
    #[test]
    fn a_wrong_checksum_joins_nothing() {
        for wrong in [60usize, 10] {
            let mut segments: Vec<Vec<u8>> = (0..3u32)
                .map(|index| tcp(false, 1000 + index * 100, 0x10, &[1; 100]))
                .collect();
            // A octet of the payload, or of the IPv4 header's checksum.
            segments[1][wrong] ^= 0x40;
            let written = coalesce(&segments, false);
            assert_eq!(written.len(), 3, "{wrong}");
            assert_eq!(written[1].0, Vnet::default());
            assert_eq!(written[1].1, segments[1]);
        }
        let mut datagrams = [udp(&[1; 50]), udp(&[2; 50])];
        datagrams[1][40] ^= 1;
        assert_eq!(coalesce(&datagrams, true).len(), 2);
        // A UDP datagram without a checksum (0).
        let mut datagrams = [udp(&[1; 50]), udp(&[2; 50])];
        datagrams[0][26..28].fill(0);
        datagrams[1][26..28].fill(0);
        assert_eq!(coalesce(&datagrams, true).len(), 2);
    }

    // In IPv4 and IPv6.
    #[test]
    fn tcp_segments_join_and_split_back() {
        for ipv6 in [false, true] {
            let mut segments: Vec<Vec<u8>> = (0..5u32)
                .map(|index| tcp(ipv6, 1000 + index * 100, 0x10, &[index as u8; 100]))
                .collect();
            segments.push(tcp(ipv6, 1500, 0x18, &[5; 40]));
            if !ipv6 {
                for (index, segment) in segments.iter_mut().enumerate() {
                    segment[4..6].copy_from_slice(&(0x1234 + index as u16).to_be_bytes());
                    ipv4_checksum(segment);
                }
            }
            let written = coalesce(&segments, false);
            assert_eq!(written.len(), 1);
            let (vnet, joined) = &written[0];
            assert!(vnet.gso());
            assert_eq!((vnet.gso_size, vnet.flags), (100, NEEDS_CSUM));
            // As Linux cuts it: the field holds the sum of the pseudo-header.
            let mut cut_back = cut(*vnet, joined);
            for segment in &mut cut_back {
                assert!(sound(segment), "{segment:?}");
            }
            // PSH only on the last.
            cut_back
                .iter_mut()
                .for_each(|segment| assert!(sound(segment)));
            assert_eq!(cut_back, segments, "ipv6 {ipv6}");
        }
    }

    // Linux refuses a write of more, and all of them would be lost.
    #[test]
    fn at_most_64_datagrams_are_joined() {
        let joined = coalesce(&vec![udp(b"ab"); 130], true);
        let counts = joined.iter().map(|(vnet, packet)| cut(*vnet, packet).len());
        assert_eq!(counts.collect::<Vec<_>>(), [64, 64, 2]);
    }

    // A gap in the sequence, a flag, another flow or a longer segment starts a
    // new packet. A packet that cannot be joined is written after the waiting
    // ones.
    #[test]
    fn what_cannot_join_is_written_apart_in_its_order() {
        let segments = [
            tcp(false, 1000, 0x10, &[1; 100]),
            tcp(false, 1100, 0x10, &[2; 100]),
            // A gap.
            tcp(false, 1300, 0x10, &[3; 100]),
            // A FIN.
            tcp(false, 1400, 0x11, &[4; 100]),
            tcp(false, 1500, 0x10, &[5; 100]),
            // Longer than the first.
            tcp(false, 1600, 0x10, &[6; 200]),
        ];
        let written = coalesce(&segments, false);
        let counts: Vec<usize> = written
            .iter()
            .map(|(vnet, packet)| {
                if vnet.gso() {
                    cut(*vnet, packet).len()
                } else {
                    1
                }
            })
            .collect();
        assert_eq!(counts, [2, 1, 1, 1, 1]);
        assert_eq!(written[2].1, segments[3]);
        // UDP joins only where the TUN takes it.
        let datagrams = [udp(&[1; 50]), udp(&[2; 50]), udp(&[3; 20])];
        assert_eq!(coalesce(&datagrams, false).len(), 3);
        let written = coalesce(&datagrams, true);
        assert_eq!(written.len(), 1);
        let mut cut_back = cut(written[0].0, &written[0].1);
        for (index, datagram) in cut_back.iter_mut().enumerate() {
            assert!(sound(datagram));
            // The IPv4 ID: the first's, one more each.
            assert_eq!(datagram[4..6], (7 + index as u16).to_be_bytes());
            datagram[4..6].copy_from_slice(&[0, 7]);
            ipv4_checksum(datagram);
        }
        assert_eq!(cut_back, datagrams);
    }

    #[test]
    fn a_packet_that_stands_for_one_gets_its_checksum() {
        let packet = udp(b"hello");
        let mut partial = packet.clone();
        let sum = pseudo(&partial, UDP, partial.len() - 20);
        partial[26..28].copy_from_slice(&sum.to_be_bytes());
        let vnet = Vnet {
            flags: NEEDS_CSUM,
            csum_start: 20,
            csum_offset: 6,
            ..Vnet::default()
        };
        assert_eq!(cut(vnet, &partial), std::slice::from_ref(&packet));
        assert_eq!(cut(Vnet::default(), &packet), [packet]);
        // A UDP datagram whose sum is 0xffff. The checksum is written as 0xffff,
        // because 0 means that there is none (RFC 768, RFC 8200 §8.1).
        let mut partial = udp(&[0, 0]);
        let sum = pseudo(&partial, UDP, partial.len() - 20);
        partial[26..28].copy_from_slice(&sum.to_be_bytes());
        let word = 0xffff - super::sum(&partial[20..]);
        partial[28..30].copy_from_slice(&word.to_be_bytes());
        let finished = cut(vnet, &partial);
        assert_eq!(finished[0][26..28], [0xff, 0xff]);
        // A TCP segment's stays 0, which a TCP checksum may be.
        let mut segment = tcp(false, 1000, 0x10, &[0, 0]);
        let sum = pseudo(&segment, TCP, segment.len() - 20);
        segment[36..38].copy_from_slice(&sum.to_be_bytes());
        let word = 0xffff - super::sum(&segment[20..]);
        let end = segment.len();
        segment[end - 2..].copy_from_slice(&word.to_be_bytes());
        let vnet = Vnet {
            flags: NEEDS_CSUM,
            csum_start: 20,
            csum_offset: 16,
            ..Vnet::default()
        };
        assert_eq!(cut(vnet, &segment)[0][36..38], [0, 0]);
    }
}

// For `cargo fuzz`, which builds the crate with `--cfg fuzzing`.
#[cfg(fuzzing)]
pub(crate) mod fuzzing {
    use super::*;

    // The packets, each after `before` octets, and their lengths.
    pub(crate) fn split(vnet: &[u8], packet: &[u8], before: usize) -> (Vec<u8>, Vec<usize>) {
        let (mut out, mut lengths) = (Vec::new(), Vec::new());
        super::split(Vnet::read(vnet), packet, before, &mut out, &mut lengths);
        (out, lengths)
    }

    // The protocol, and the offsets of the transport header and of the payload.
    pub(crate) fn read(packet: &[u8], udp: bool) -> Option<(u8, usize, usize)> {
        super::read(0, packet, udp).map(|read| (read.protocol, read.start, read.headers))
    }

    // What the coalescer writes, with the number of packets in each write.
    pub(crate) fn coalesce(packets: &[(RawFd, &[u8])], udp: bool) -> Vec<(RawFd, Vec<u8>, u64)> {
        let mut coalescer = Coalescer::new();
        let mut written = Vec::new();
        let mut write = |queue: RawFd, bytes: &[u8], count: u64| {
            written.push((queue, bytes.to_vec(), count));
        };
        for (queue, packet) in packets {
            coalescer.push(*queue, packet, udp, &mut write);
        }
        coalescer.flush(&mut write);
        written
    }
}
