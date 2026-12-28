// Reads packets. The eBPF programs of the base station and of the UPF include
// this file.

use aya_ebpf::helpers::bpf_ktime_get_coarse_ns;
use aya_ebpf::programs::TcContext;

use super::layout::{DownlinkKey, ECHO_REPLIES, NO_IPV4, NO_IPV6};
use super::matcher::{self, C_TAG, EthernetKey, HAS_ETHERTYPE, HAS_SPI, Key, PORTS, S_TAG, TAGS};
use super::psc;

pub const ETH: usize = 14;
// The headers that `decap` reads of every G-PDU, up to the first extension
// header.
pub const HEADERS: usize = ETH + IP + UDP + GTP_EXTENSION + 4;
// The most that `decap` reads: up to the data offset of the TCP header of an
// IPv6 packet, behind the longest GTP-U header that it takes.
pub const LINEAR: usize = ETH + IP + UDP + 16 + IPV6 + 13;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86dd;
// The TPIDs of the 802.1Q C-TAG and S-TAG.
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88a8;
pub const VLAN: usize = 4;
pub const IP: usize = 20;
pub const IPV6: usize = 40;
pub const UDP: usize = 8;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_ICMPV6: u8 = 58;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_SCTP: u8 = 132;
pub const PACKET_HOST: u32 = 0;
pub const PACKET_OTHERHOST: u32 = 3;
// The index of loopback, in each network namespace.
pub const LOOPBACK: u32 = 1;
pub const GTPU_PORT: u16 = 2152;
pub const G_PDU: u8 = 255;
// PDU Session Container (TS 38.415).
pub const PSC: u8 = 0x85;
// Offsets in the GTP-U header (TS 29.281 §5.1). This one has the version, the
// protocol type and the E, S and PN flags.
pub const GTP_FLAGS: usize = 0;
pub const GTP_TYPE: usize = 1;
// The length of what follows the first 8 octets.
pub const GTP_LENGTH: usize = 2;
pub const GTP_TEID: usize = 4;
// The type of the first extension header, the last of the optional fields.
pub const GTP_NEXT_TYPE: usize = 11;
// The first extension header: its length in words of 4 octets, its contents,
// then the type of the next one.
pub const GTP_EXTENSION: usize = 12;
// Version 1, protocol type GTP.
pub const GTP_V1: u8 = 0x30;
// An extension header follows.
pub const GTP_E: u8 = 0x04;
// E, S and PN. Any of them brings all optional fields.
pub const GTP_OPTIONAL: u8 = 0x07;
// The most IPv6 extension headers that `key_of` skips.
pub const EXTENSIONS: usize = 4;

// The two octets at `at` of a header, in network order. With single octets, the
// compiler makes a load of each, and a shift and an OR to join them.
#[inline(always)]
pub fn half(header: &[u8], at: usize) -> u16 {
    let octets = &header[at..at + 2];
    // SAFETY: two octets. Every field of a header is at an even address, and the
    // verifier refuses another one where the machine cannot read it.
    unsafe { octets.as_ptr().cast::<u16>().read() }
}

// The four octets at `at` of a header, in network order.
#[inline(always)]
pub fn word(header: &[u8], at: usize) -> u32 {
    u32::from(half(header, at)) | u32::from(half(header, at + 2)) << 16
}

// Mixes the four octets at `at` into `hash`.
#[inline(always)]
pub fn mix(hash: u32, header: &[u8], at: usize) -> u32 {
    (hash ^ word(header, at)).wrapping_mul(0x9e37_79b1).rotate_left(13)
}

// Whether the TCP segment at `offset` has a payload. `length` includes its
// header. GRO cannot merge a pure ACK, so the stage would only delay it.
#[inline(always)]
pub fn has_payload(ctx: &TcContext, offset: usize, length: u32) -> bool {
    at::<13>(ctx, offset).is_some_and(|tcp| length > u32::from(tcp[12] >> 4) * 4)
}

// Whether the header starts with two ports.
#[inline(always)]
pub fn has_ports(protocol: u8) -> bool {
    matches!(protocol, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_SCTP)
}

// Where the linear part of a packet starts and ends, as addresses.
pub trait Linear {
    fn data(&self) -> usize;
    fn data_end(&self) -> usize;
}

impl Linear for TcContext {
    #[inline(always)]
    fn data(&self) -> usize {
        self.data()
    }

    #[inline(always)]
    fn data_end(&self) -> usize {
        self.data_end()
    }
}

// The linear part behind a number of octets that only the running program knows.
//
// The verifier follows checks only from one address to constant offsets. So the
// compiler may not add such an offset to the number first: it cannot see through the
// volatile read.
pub struct Behind {
    data: usize,
    end: usize,
}

impl Behind {
    #[inline(always)]
    pub fn new(ctx: &TcContext, octets: usize) -> Self {
        let data = ctx.data() + octets;
        Self {
            // SAFETY: a local variable.
            data: unsafe { (&raw const data).read_volatile() },
            end: ctx.data_end(),
        }
    }
}

impl Linear for Behind {
    #[inline(always)]
    fn data(&self) -> usize {
        self.data
    }

    #[inline(always)]
    fn data_end(&self) -> usize {
        self.end
    }
}

// `None` if the linear part ends before `N` octets.
#[inline(always)]
pub fn at<const N: usize>(ctx: &impl Linear, offset: usize) -> Option<&[u8; N]> {
    let start = ctx.data() + offset;
    if start + N > ctx.data_end() {
        return None;
    }
    // SAFETY: within the packet's linear part, as the verifier checks by the
    // comparison above.
    Some(unsafe { &*(start as *const [u8; N]) })
}

// The filter key of the IP packet at `ip`. `None` if the linear part ends
// before the headers, or if there are more than [`EXTENSIONS`] extension
// headers.
#[inline(always)]
pub fn key_of(ctx: &impl Linear, ip: usize) -> Option<Key> {
    let mut key = Key {
        source: [0; 2],
        destination: [0; 2],
        flow_label: 0,
        spi: 0,
        ports: [0; 2],
        family: 0,
        protocol: 0,
        traffic_class: 0,
        read: 0,
    };
    read_key(ctx, ip, &mut key)?;
    Some(key)
}

// As [`key_of`], into a `key` of zeros.
#[inline(always)]
pub fn read_key(ctx: &impl Linear, ip: usize, key: &mut Key) -> Option<()> {
    if at::<1>(ctx, ip)?[0] >> 4 == 4 {
        let h = at::<IP>(ctx, ip)?;
        let header = usize::from(h[0] & 0x0f) * 4;
        let length = usize::from(u16::from_be(half(h, 2)));
        // `filter` reads no key of a header longer than its packet.
        if header < IP || header > length || header > IP && at::<1>(ctx, ip + header - 1).is_none() {
            return None;
        }
        key.family = matcher::IPV4;
        key.protocol = h[9];
        key.traffic_class = h[1];
        key.source[0] = u64::from(word(h, 12));
        key.destination[0] = u64::from(word(h, 16));
        // A fragment after the first has no transport header.
        let fragment = u16::from_be(half(h, 6)) & 0x1fff;
        if fragment == 0 && !transport(ctx, ip + header, ip + length, key) {
            return None;
        }
        return Some(());
    }
    let h = at::<IPV6>(ctx, ip)?;
    if h[0] >> 4 != 6 {
        return None;
    }
    key.family = matcher::IPV6;
    key.traffic_class = h[0] << 4 | h[1] >> 4;
    key.flow_label = u32::from(h[1] & 0x0f) << 16 | u32::from(h[2]) << 8 | u32::from(h[3]);
    let long = |at: usize| u64::from(word(h, at)) | u64::from(word(h, at + 4)) << 32;
    key.source = [long(8), long(16)];
    key.destination = [long(24), long(32)];
    // Skips the extension headers. AH and ESP are read by `transport` (RFC 8200
    // §4).
    let (mut next, mut offset) = (h[6], ip + IPV6);
    let end = offset + usize::from(u16::from_be(half(h, 4)));
    let mut walked = 0;
    while walked <= EXTENSIONS {
        match next {
            0 | 43 | 60 | 135 | 139 | 140 | 253 | 254 if walked < EXTENSIONS => {
                if offset + 2 > end {
                    return None;
                }
                let extension = at::<2>(ctx, offset)?;
                next = extension[0];
                offset += (usize::from(extension[1]) + 1) * 8;
            }
            44 if walked < EXTENSIONS => {
                if offset + 8 > end {
                    return None;
                }
                let fragment = at::<8>(ctx, offset)?;
                next = fragment[0];
                offset += 8;
                // A fragment after the first has no transport header.
                if (u16::from(fragment[2]) << 8 | u16::from(fragment[3])) >> 3 != 0 {
                    key.protocol = next;
                    return Some(());
                }
            }
            0 | 43 | 44 | 60 | 135 | 139 | 140 | 253 | 254 => return None,
            _ => {
                key.protocol = next;
                return transport(ctx, offset, end, key).then_some(());
            }
        }
        walked += 1;
    }
    None
}

// Reads the ports or the SPI only inside both the IP length and the linear data.
#[inline(always)]
pub fn transport(ctx: &impl Linear, offset: usize, end: usize, key: &mut Key) -> bool {
    match key.protocol {
        // TCP, DCCP, UDP, SCTP and UDP-Lite begin with the two ports.
        6 | 17 | 33 | 132 | 136 => {
            if offset + 4 > end {
                return false;
            }
            let Some(ports) = at::<4>(ctx, offset) else {
                return false;
            };
            key.ports = [u16::from_be(half(ports, 0)), u16::from_be(half(ports, 2))];
            key.read |= PORTS;
        }
        // The SPI is first in ESP (RFC 4303 §2), and after one word in AH (RFC 4302
        // §2).
        50 | 51 => {
            let at_spi = if key.protocol == 50 { offset } else { offset + 4 };
            if at_spi + 4 > end {
                return false;
            }
            let Some(spi) = at::<4>(ctx, at_spi) else {
                return false;
            };
            key.spi = u32::from_be(word(spi, 0));
            key.read |= HAS_SPI;
        }
        _ => {}
    }
    true
}

// The flow hash of the IP packet at `inner`: its addresses, and the ports of
// TCP, UDP and SCTP. Without ports for all fragments, so that they share a CPU.
// Never 0, which RPS takes for no hash.
#[inline(always)]
pub fn flow_hash(ctx: &TcContext, inner: usize) -> Option<u32> {
    let first = at::<1>(ctx, inner)?;
    let hash = if first[0] >> 4 == 4 {
        let h = at::<IP>(ctx, inner)?;
        let header = usize::from(h[0] & 0x0f) * 4;
        let fragment = u16::from_be(half(h, 6)) & 0x3fff;
        let mut hash = mix(mix(0, h, 12), h, 16);
        if has_ports(h[9])
            && fragment == 0
            && header >= IP && header + 4 <= usize::from(u16::from_be(half(h, 2)))
            && let Some(ports) = at::<4>(ctx, inner + header)
        {
            hash = mix(hash, ports, 0);
        }
        hash
    } else {
        let h = at::<IPV6>(ctx, inner)?;
        let mut hash = 0;
        let mut word = 8;
        while word < IPV6 {
            hash = mix(hash, h, word);
            word += 4;
        }
        if has_ports(h[6])
            && u16::from_be(half(h, 4)) >= 4
            && let Some(ports) = at::<4>(ctx, inner + IPV6)
        {
            hash = mix(hash, ports, 0);
        }
        hash
    };
    Some((hash ^ hash >> 16) | 1)
}

// The time in periods of 1.07 seconds, and never 0.
#[inline(always)]
pub fn period() -> u32 {
    // SAFETY: a helper. The time of the last tick is enough, and costs less.
    unsafe { (bpf_ktime_get_coarse_ns() >> 30) as u32 + 1 }
}

// Checks the IPv4, UDP and GTP-U headers at `ETH`, in a frame of `length`
// octets. Returns the IPv4 total length and the ECN field.
//
// `None` leaves the G-PDU to Linux: its GTP-U length is wrong, which userspace
// reports, or its IPv4 header would not pass ip_rcv (checksum and total
// length). The UDP checksum is not checked, because a TCX program cannot know
// if Linux did, and one from this host may still be incomplete.
#[inline(always)]
pub fn outer_rules(h: &[u8; HEADERS], length: u32) -> Option<(u32, u8)> {
    let (ip, udp, g) = (ETH, ETH + IP, ETH + IP + UDP);
    let datagram = u32::from(u16::from_be(half(h, udp + 4)));
    let message = u32::from(u16::from_be(half(h, g + GTP_LENGTH)));
    if message + 8 + UDP as u32 != datagram {
        return None;
    }
    // The sum is the same in either order of the octets (RFC 1071 §2).
    let mut sum = 0u32;
    let mut at = ip;
    while at < ip + IP {
        sum += u32::from(half(h, at));
        at += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    let total = u32::from(u16::from_be(half(h, ip + 2)));
    if sum != 0xffff || total != IP as u32 + datagram || ETH as u32 + total > length {
        return None;
    }
    Some((total, h[ip + 1] & 0b11))
}

// Checks the inner packet at `offset`. `outer` is the ECN field of the G-PDU, and
// `number` the state number of the TUN. Returns whether the packet is IPv4,
// whether it is a TCP segment with a payload, and, if its ECN field changes (RFC
// 6040 §4.2), the first two octets of its header and the new second octet.
//
// `None` leaves these packets to userspace, where a caller of the endpoint may
// wait for them:
//
// - ICMP and ICMPv6 Echo Replies, and all fragments of ICMP messages, unless the
//   state number has `ECHO_REPLIES`.
// - Router Solicitations and Router Advertisements.
// - IPv6 packets with another extension header than Fragment, which could hide
//   one of these.
// - Packets that are not ECN-capable under Congestion Experienced, and packets of
//   an IP version that the TUN does not carry. Userspace drops and counts them.
#[inline(always)]
pub fn inner_rules(
    ctx: &TcContext,
    offset: usize,
    outer: u8,
    number: u32,
) -> Option<(bool, bool, Option<([u8; 2], u8)>)> {
    let inner = at::<IP>(ctx, offset)?;
    let congested = outer == 0b11;
    // The last condition for a packet to stay: LLVM moves an earlier one before
    // the test of the protocol, and then all packets take its instructions.
    let echo_replies = || number & ECHO_REPLIES != 0;
    // The ECN field that an inner packet of field `ecn` takes.
    let down = |ecn: u8| match (outer, ecn) {
        (0b11, _) => 0b11,
        (0b01, 0b10) => 0b01,
        _ => ecn,
    };
    match inner[0] >> 4 {
        4 if number & NO_IPV4 == 0 => {
            let header = usize::from(inner[0] & 0x0f) * 4;
            let protocol = inner[9];
            let fragment = u16::from_be(half(inner, 6)) & 0x3fff;
            if protocol == IPPROTO_ICMP
                && (fragment != 0
                    || at::<1>(ctx, offset + header).is_none_or(|kind| kind[0] == 0))
                && !echo_replies()
            {
                return None;
            }
            let total = u32::from(u16::from_be(half(inner, 2)));
            let segment = total.saturating_sub(header as u32);
            let tcp = protocol == IPPROTO_TCP
                && fragment == 0
                && has_payload(ctx, offset + header, segment);
            // The ECN field, the last two bits of the TOS octet.
            let ecn = inner[1] & 0b11;
            if congested && ecn == 0 {
                return None;
            }
            let left = down(ecn);
            let marked = (left != ecn).then_some(([inner[0], inner[1]], inner[1] & !0b11 | left));
            Some((true, tcp, marked))
        }
        6 if number & NO_IPV6 == 0 => {
            let protocol = inner[6];
            // Hop-by-Hop Options, Routing, Fragment, Destination Options
            // (RFC 8200 §4).
            let extension = |next: u8| matches!(next, 0 | 43 | 44 | 60);
            match protocol {
                // Every fragment names the first header of its packet (RFC 8200
                // §4.5).
                44 => {
                    let next = at::<1>(ctx, offset + IPV6);
                    if next.is_none_or(|next| {
                        next[0] == IPPROTO_ICMPV6 && !echo_replies() || extension(next[0])
                    }) {
                        return None;
                    }
                }
                next if extension(next) => return None,
                IPPROTO_ICMPV6 => {
                    // Echo Reply, Router Solicitation, Router Advertisement (RFC
                    // 4443 §4.2, RFC 4861 §4.1 and §4.2).
                    let kind = at::<1>(ctx, offset + IPV6);
                    if kind.is_none_or(|kind| {
                        matches!(kind[0], 133 | 134) || kind[0] == 129 && !echo_replies()
                    }) {
                        return None;
                    }
                }
                _ => {}
            }
            let segment = u32::from(u16::from_be(half(inner, 4)));
            let tcp = protocol == IPPROTO_TCP && has_payload(ctx, offset + IPV6, segment);
            // The fifth and sixth bits of the second octet.
            let ecn = inner[1] >> 4 & 0b11;
            if congested && ecn == 0 {
                return None;
            }
            let left = down(ecn);
            let second = inner[1] & !(0b11 << 4) | left << 4;
            let marked = (left != ecn).then_some(([inner[0], inner[1]], second));
            Some((false, tcp, marked))
        }
        _ => None,
    }
}

// The length of the GTP-U header of a G-PDU, and its key in `DOWNLINKS`.
//
// It must have an IPv4 header without options, no fragmentation, the GTP-U
// port, and either no extension header or one PDU Session Container of one
// word. [`outer_rules`] checks the lengths and the checksum.
#[inline(always)]
pub fn g_pdu(h: &[u8; HEADERS]) -> Option<(usize, DownlinkKey)> {
    let (ip, udp, g) = (ETH, ETH + IP, ETH + IP + UDP);
    let fragment = u16::from_be(half(h, ip + 6)) & 0x3fff;
    let port = u16::from_be(half(h, udp + 2));
    if h[ip] != 0x45 || h[ip + 9] != IPPROTO_UDP || fragment != 0 || port != GTPU_PORT {
        return None;
    }
    let gtp = gtp_header(h, g)?;
    let key = DownlinkKey {
        local: word(h, ip + 16).to_ne_bytes(),
        teid: word(h, g + GTP_TEID).to_ne_bytes(),
    };
    Some((gtp, key))
}

// The length of the GTP-U header of a G-PDU, which is at `g`.
#[inline(always)]
pub fn gtp_header<const N: usize>(h: &[u8; N], g: usize) -> Option<usize> {
    let flags = h[g + GTP_FLAGS];
    if flags & 0xf0 != GTP_V1 || h[g + GTP_TYPE] != G_PDU {
        return None;
    }
    let container = g + GTP_EXTENSION;
    if flags & GTP_OPTIONAL == 0 {
        Some(8)
    } else if flags & GTP_E == 0 {
        Some(12)
    } else if h[g + GTP_NEXT_TYPE] == PSC
        && h[container] == 1
        && h[container + 3] == 0
        && psc::short(h[container + 1], h[container + 2])
    {
        Some(16)
    } else {
        None
    }
}

// The keys of a frame, for the filters.
#[repr(C)]
pub struct FrameKeys {
    pub ip: Key,
    pub ethernet: EthernetKey,
}

// Reads the keys of the frame at `frame`: `ip` is that of the packet behind the tags.
#[inline(always)]
pub fn read_frame(ctx: &impl Linear, frame: usize, keys: &mut FrameKeys) -> Option<()> {
    let payload = ethernet_key(ctx, frame, &mut keys.ethernet)?;
    keys.ip = Key {
        source: [0; 2],
        destination: [0; 2],
        flow_label: 0,
        spi: 0,
        ports: [0; 2],
        family: 0,
        protocol: 0,
        traffic_class: 0,
        read: 0,
    };
    let ethernet = &keys.ethernet;
    let family = match ethernet.ethertype {
        _ if ethernet.read & HAS_ETHERTYPE == 0 => 0,
        ETH_P_IP => matcher::IPV4,
        ETH_P_IPV6 => matcher::IPV6,
        _ => 0,
    };
    if family != 0 {
        read_key(ctx, payload, &mut keys.ip)?;
    }
    // No IP packet of its EtherType.
    if keys.ip.family != family || family == 0 {
        keys.ip.family = matcher::NOT_IP;
    }
    Some(())
}

// Reads the addresses, the outermost C-TAG and S-TAG of the first [`TAGS`]
// tags, and the EtherType into `key`. Returns the offset behind the EtherType,
// or `None` if the linear part ends before it.
#[inline(always)]
fn ethernet_key(ctx: &impl Linear, frame: usize, key: &mut EthernetKey) -> Option<usize> {
    let header = at::<ETH>(ctx, frame)?;
    let address = |at: usize| {
        u64::from_be_bytes([
            0,
            0,
            header[at],
            header[at + 1],
            header[at + 2],
            header[at + 3],
            header[at + 4],
            header[at + 5],
        ])
    };
    *key = EthernetKey {
        destination: address(0),
        source: address(6),
        c_tag_vid: 0,
        s_tag_vid: 0,
        ethertype: 0,
        c_tag_pcp_dei: 0,
        s_tag_pcp_dei: 0,
        read: 0,
        padding: [0; 7],
    };
    let mut offset = frame + 12;
    let mut walked = 0;
    while walked <= TAGS {
        let kind = at::<2>(ctx, offset)?;
        let kind = u16::from_be_bytes(*kind);
        if kind != ETH_P_8021Q && kind != ETH_P_8021AD {
            key.ethertype = kind;
            key.read |= HAS_ETHERTYPE;
            return Some(offset + 2);
        }
        // Too many tags: no EtherType.
        if walked == TAGS {
            return Some(offset);
        }
        let tag = at::<4>(ctx, offset)?;
        let control = u16::from_be_bytes([tag[2], tag[3]]);
        let (vid, pcp_dei) = (control & 0x0fff, (control >> 12) as u8);
        if kind == ETH_P_8021Q && key.read & C_TAG == 0 {
            key.read |= C_TAG;
            (key.c_tag_vid, key.c_tag_pcp_dei) = (vid, pcp_dei);
        } else if kind == ETH_P_8021AD && key.read & S_TAG == 0 {
            key.read |= S_TAG;
            (key.s_tag_vid, key.s_tag_pcp_dei) = (vid, pcp_dei);
        }
        offset += VLAN;
        walked += 1;
    }
    None
}
