//! The offloads of a TUN (`IFF_VNET_HDR`, `TUNSETOFFLOAD`): each packet
//! that the TUN gives or takes has a `virtio_net_hdr` in front, which may
//! make it the packets of one TCP or UDP flow in one (GSO). Linux gives the
//! data path the packets of a flow so, up to 64 KiB, which it cuts into
//! the packets that they stand for ([`split`]); and the data path gives
//! Linux the packets of a flow that come together so
//! ([`Coalescer`]), as Linux's GRO does.

use std::os::fd::RawFd;

/// The size of a `virtio_net_hdr`.
pub(super) const VNET: usize = 10;

const NEEDS_CSUM: u8 = 1;
const GSO_NONE: u8 = 0;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;
const GSO_UDP_L4: u8 = 5;
const GSO_ECN: u8 = 0x80;

const TCP: u8 = 6;
const UDP: u8 = 17;

/// The `virtio_net_hdr` of a packet, in the host's byte order.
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

    /// Whether the packet stands for several.
    pub(super) fn gso(&self) -> bool {
        self.gso_type & !GSO_ECN != GSO_NONE
    }
}

/// The sum of `bytes` as 16-bit words (RFC 1071), added to `sum`.
fn add(mut sum: u64, bytes: &[u8]) -> u64 {
    let (words, last) = bytes.as_chunks::<2>();
    for word in words {
        sum += u64::from(u16::from_be_bytes(*word));
    }
    if let [last] = last {
        sum += u64::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// The sum of the pseudo-header of IP packet `packet` for an upper-layer
/// packet of `protocol` and `length` octets.
fn pseudo(packet: &[u8], protocol: u8, length: usize) -> u64 {
    let addresses = if packet[0] >> 4 == 4 {
        &packet[12..20]
    } else {
        &packet[8..40]
    };
    add(0, addresses) + u64::from(protocol) + length as u64
}

/// Set the checksum of the upper-layer packet at `start` of IP packet
/// `packet`, at `offset` of it.
fn checksum(packet: &mut [u8], protocol: u8, start: usize, offset: usize) {
    let field = start + offset;
    packet[field..field + 2].fill(0);
    let length = packet.len() - start;
    let sum = !fold(add(pseudo(packet, protocol, length), &packet[start..]));
    let sum = if sum == 0 && protocol == UDP {
        0xffff
    } else {
        sum
    };
    packet[field..field + 2].copy_from_slice(&sum.to_be_bytes());
}

/// Set the header checksum of IPv4 packet `packet`.
fn ipv4_checksum(packet: &mut [u8]) {
    let length = usize::from(packet[0] & 0x0f) * 4;
    packet[10..12].fill(0);
    let sum = !fold(add(0, &packet[..length]));
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
}

/// Set the length of IP packet `packet` to its own.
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

/// Cut the packet that a TUN gave, `packet` with header `vnet`, into the
/// packets that it stands for, each after `before` octets of room, at the
/// end of `out`; their lengths in `lengths`. Every one but the last has the
/// length of the first. A packet that stands for one, or that the data path
/// cannot read, goes as it is, with its checksum where Linux left it to
/// make.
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
    // A TCP header of 20 octets at least, as Linux's GSO takes it, after
    // an IP header.
    let headers = match protocol {
        TCP => packet
            .get(start + 12)
            .filter(|offset| *offset >> 4 >= 5)
            .map(|offset| start + usize::from(offset >> 4) * 4),
        _ => Some(start + 8),
    };
    let size = usize::from(vnet.gso_size);
    // The transport header right after the IP header, as Linux puts it.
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

/// Make the checksum that Linux left to make, if it did: the sum from
/// `csum_start`, on the sum of the pseudo-header that the field holds.
pub(super) fn finish(packet: &mut [u8], vnet: Vnet) {
    if vnet.flags & NEEDS_CSUM == 0 {
        return;
    }
    let start = usize::from(vnet.csum_start);
    let field = start + usize::from(vnet.csum_offset);
    if field + 2 > packet.len() {
        return;
    }
    let sum = !fold(add(0, &packet[start..]));
    // A UDP checksum, the one at offset 6, of 0 says that there is none:
    // the same sum is 0xffff (RFC 768).
    let sum = if sum == 0 && vnet.csum_offset == 6 {
        0xffff
    } else {
        sum
    };
    packet[field..field + 2].copy_from_slice(&sum.to_be_bytes());
}

/// What a packet of a flow that the coalescer may join others to has.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Flow {
    /// The key's octets folded, which tells most flows apart at once.
    tag: u32,
    queue: RawFd,
    /// The addresses, the protocol and the ports.
    key: [u8; 37],
}

/// What [`read`] finds of a packet that may join others.
struct Read {
    flow: Flow,
    protocol: u8,
    /// Where the upper-layer header starts and the payload starts.
    start: usize,
    headers: usize,
    sequence: u32,
}

/// The packet's flow, where it is a TCP segment with data and no other
/// flag than ACK and PSH, or a UDP datagram with `udp`, in IPv4 without
/// options or fragments or in IPv6 without extension headers.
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
            // A data offset under 5, which Linux's GRO does not join either.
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
    // Sound checksums, as Linux's GRO checks them before it joins: the
    // joined packet's are made anew, which Linux then trusts. A UDP
    // datagram without one (0) does not join either.
    if start == 20 && fold(add(0, &packet[..20])) != 0xffff
        || protocol == UDP && packet[start + 6..start + 8] == [0, 0]
        || fold(add(
            pseudo(packet, protocol, packet.len() - start),
            &packet[start..],
        )) != 0xffff
    {
        return None;
    }
    let mut key = [0; 37];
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
            tag: (key.chunks(4)).fold(0, |tag, chunk| {
                let mut word = [0; 4];
                word[..chunk.len()].copy_from_slice(chunk);
                tag.rotate_left(5) ^ u32::from_ne_bytes(word)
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

/// The packets of a flow that the coalescer joins: the first one's headers
/// and every one's payload, after the room of a `virtio_net_hdr`.
struct Open {
    flow: Flow,
    protocol: u8,
    start: usize,
    headers: usize,
    buffer: Vec<u8>,
    /// The payload of each but the last.
    size: usize,
    count: usize,
    next: u32,
    /// The last packet was shorter than the others, or had PSH.
    closed: bool,
}

/// The longest packet that the coalescer makes.
const LONGEST: usize = 65535;
/// The flows that the coalescer joins packets of at once.
const OPEN: usize = 64;

/// Joins the packets of a flow that come together into one, for a TUN
/// with offloads, as Linux's GRO does: the TCP segments that follow each
/// other with the same headers but for their lengths, IPv4 ID, sequence
/// number and checksums, and the UDP datagrams of the same size but the
/// last, for a TUN that takes them (`TUN_F_USO4`, `TUN_F_USO6`).
pub(super) struct Coalescer {
    open: Vec<Open>,
    free: Vec<Vec<u8>>,
    /// The packets written that join several.
    pub(super) joined: u64,
}

impl Coalescer {
    pub(super) fn new() -> Self {
        Self {
            open: Vec::with_capacity(OPEN),
            free: Vec::new(),
            joined: 0,
        }
    }

    /// Give `packet` of queue `queue` to the coalescer, which writes what
    /// it can no longer join with `write`: the packet itself, or the
    /// packets of its flow before it, joined, with the number of packets
    /// that it writes.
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

    /// Write `packet` to `queue` at once and alone, after what the coalescer
    /// holds for the queue.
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

    /// Write what the coalescer holds.
    pub(super) fn flush(&mut self, write: &mut impl FnMut(RawFd, &[u8], u64)) {
        for open in std::mem::take(&mut self.open) {
            self.write(open, write);
        }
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
    /// Join `packet` of the flow: whether it did.
    fn join(&mut self, read: &Read, packet: &[u8]) -> bool {
        let payload = &packet[read.headers..];
        let first = &self.buffer[VNET..];
        if self.closed
            || read.headers != self.headers
            || payload.len() > self.size
            || first.len() + payload.len() > LONGEST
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

    /// The `virtio_net_hdr`, lengths and checksum of the packets joined.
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
        // The field holds the pseudo-header's sum, from which Linux makes
        // each segment's checksum.
        let sum = fold(pseudo(packet, self.protocol, length));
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

    /// Whether the checksums of IP packet `packet` add up.
    fn sound(packet: &[u8]) -> bool {
        let (start, protocol) = if packet[0] >> 4 == 4 {
            if fold(add(0, &packet[..20])) != 0xffff {
                return false;
            }
            (20, packet[9])
        } else {
            (40, packet[6])
        };
        let length = packet.len() - start;
        fold(add(pseudo(packet, protocol, length), &packet[start..])) == 0xffff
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

    /// What the coalescer writes, each with its `virtio_net_hdr`.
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

    /// A joined packet whose `virtio_net_hdr` puts its transport header
    /// elsewhere than after the IP header, which only a local writer of
    /// the TUN makes, is not cut: it goes as it came.
    #[test]
    fn a_packet_whose_header_disagrees_with_it_is_not_cut() {
        // IPv4 with 28 octets of options (IHL 12), and a UDP header where
        // the `virtio_net_hdr` says, inside the options.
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

    /// A TCP segment whose data offset is under 5 joins no other and is not
    /// cut, as Linux's GRO leaves it: it is written as it came, whatever
    /// its peer or a program of the host made it.
    #[test]
    fn a_tcp_data_offset_under_five_is_written_as_it_came() {
        for offset in [0u8, 3, 4] {
            // Sound, and the second right after the first by the data
            // offset, so that only that offset keeps them apart.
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

    /// A segment or a datagram whose checksum is wrong joins no other: it is
    /// written as it came, which Linux then checks and drops.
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

    /// The segments of a TCP flow come together into one, which cuts back
    /// into the same segments, in IPv4 and IPv6.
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
            // What Linux would cut from it: the field holds the
            // pseudo-header's sum.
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

    /// A gap in the sequence, a flag, another flow or a longer segment
    /// starts another packet; a packet that cannot join is written alone,
    /// after what came before it.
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

    /// A packet that stands for one goes as it is, its checksum made where
    /// Linux left it.
    #[test]
    fn a_packet_that_stands_for_one_gets_its_checksum() {
        let packet = udp(b"hello");
        let mut partial = packet.clone();
        let sum = fold(pseudo(&partial, UDP, partial.len() - 20));
        partial[26..28].copy_from_slice(&sum.to_be_bytes());
        let vnet = Vnet {
            flags: NEEDS_CSUM,
            csum_start: 20,
            csum_offset: 6,
            ..Vnet::default()
        };
        assert_eq!(cut(vnet, &partial), std::slice::from_ref(&packet));
        assert_eq!(cut(Vnet::default(), &packet), [packet]);
        // A UDP datagram whose sum is 0xffff: its checksum is written as
        // 0xffff, since 0 says that it has none (RFC 768, RFC 8200 §8.1).
        let mut partial = udp(&[0, 0]);
        let sum = fold(pseudo(&partial, UDP, partial.len() - 20));
        partial[26..28].copy_from_slice(&sum.to_be_bytes());
        let word = 0xffff - fold(add(0, &partial[20..]));
        partial[28..30].copy_from_slice(&word.to_be_bytes());
        let finished = cut(vnet, &partial);
        assert_eq!(finished[0][26..28], [0xff, 0xff]);
        // A TCP segment's stays 0, which a TCP checksum may be.
        let mut segment = tcp(false, 1000, 0x10, &[0, 0]);
        let sum = fold(pseudo(&segment, TCP, segment.len() - 20));
        segment[36..38].copy_from_slice(&sum.to_be_bytes());
        let word = 0xffff - fold(add(0, &segment[20..]));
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

/// What `cargo fuzz` drives, which builds the crate with `--cfg fuzzing`.
#[cfg(fuzzing)]
pub(crate) mod fuzzing {
    use super::*;

    /// The packets that `packet` of header `vnet` (its ten octets) stands
    /// for, each after `before` octets of room, and their lengths.
    pub(crate) fn split(vnet: &[u8], packet: &[u8], before: usize) -> (Vec<u8>, Vec<usize>) {
        let (mut out, mut lengths) = (Vec::new(), Vec::new());
        super::split(Vnet::read(vnet), packet, before, &mut out, &mut lengths);
        (out, lengths)
    }

    /// The protocol of `packet`, where its upper-layer header starts and
    /// where its payload starts, where the coalescer may join it.
    pub(crate) fn read(packet: &[u8], udp: bool) -> Option<(u8, usize, usize)> {
        super::read(0, packet, udp).map(|read| (read.protocol, read.start, read.headers))
    }

    /// What the coalescer writes of `packets`, each with its queue, and
    /// the number of packets that each write stands for.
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
