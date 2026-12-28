// The headers of a G-PDU between IPv6 addresses, which only the programs of a UPF
// carry. The counterparts for IPv4 are in `packet.rs` and `forward.rs`.

use aya_ebpf::programs::TcContext;

use super::forward_layout::{Action, Peer, Tunnel6Key};
use super::packet::*;

// As [`HEADERS`], over IPv6.
pub const HEADERS6: usize = HEADERS - IP + IPV6;

// As [`g_pdu`]. Linux drops a datagram without a UDP checksum over IPv6.
#[inline(always)]
pub fn g_pdu6(h: &[u8; HEADERS6]) -> Option<(usize, Tunnel6Key)> {
    let (ip, udp, g) = (ETH, ETH + IPV6, ETH + IPV6 + UDP);
    if h[ip] >> 4 != 6
        || h[ip + 6] != IPPROTO_UDP
        || u16::from_be(half(h, udp + 2)) != GTPU_PORT
        || half(h, udp + 6) == 0
    {
        return None;
    }
    let gtp = gtp_header(h, g)?;
    let mut key = Tunnel6Key {
        local: [0; 16],
        teid: word(h, g + GTP_TEID).to_ne_bytes(),
    };
    key.local.copy_from_slice(&h[ip + 24..ip + 40]);
    Some((gtp, key))
}

// As [`outer_rules`]. IPv6 has no checksum of its header.
#[inline(always)]
pub fn outer_rules6(h: &[u8; HEADERS6], length: u32) -> Option<(u32, u8)> {
    let (ip, udp, g) = (ETH, ETH + IPV6, ETH + IPV6 + UDP);
    let datagram = u32::from(u16::from_be(half(h, udp + 4)));
    let message = u32::from(u16::from_be(half(h, g + GTP_LENGTH)));
    let payload = u32::from(u16::from_be(half(h, ip + 4)));
    let total = IPV6 as u32 + payload;
    if message + 8 + UDP as u32 != datagram || payload != datagram || ETH as u32 + total > length {
        return None;
    }
    Some((total, h[ip + 1] >> 4 & 0b11))
}

// Writes the IPv6, UDP and GTP-U headers into the room in front of the packet, whose
// sum is `packet`.
#[inline(always)]
pub fn write6(
    ctx: &TcContext,
    peer: &Peer,
    action: &Action,
    inner: u32,
    psc: u32,
    ecn: u8,
    packet: u32,
) -> bool {
    let (gtp, flags) = if psc != 0 {
        (16, GTP_V1 | GTP_E)
    } else {
        (8, GTP_V1)
    };
    let datagram = inner + UDP as u32 + gtp;
    let message = u32::from(flags) << 24 | u32::from(G_PDU) << 16 | (inner + gtp - 8);
    let next = if psc != 0 { u32::from(PSC) } else { 0 };
    let halves = |word: u32| (word >> 16) + (word & 0xffff);
    // The length is in the pseudo header and in the UDP header (RFC 8200 §8.1).
    let sum = peer.sum
        + packet
        + 2 * datagram
        + halves(message)
        + halves(u32::from_be_bytes(action.teid))
        + next
        + halves(u32::from_be(psc));
    let checksum = match !fold(sum) & 0xffff {
        0 => 0xffff,
        sum => sum,
    };
    let class = u32::from(action.class | ecn);
    let first = [
        (6 << 28 | class << 20).to_be(),
        (datagram << 16 | u32::from(IPPROTO_UDP) << 8 | 64).to_be(),
    ];
    let last = [
        (u32::from(GTPU_PORT) << 16 | u32::from(GTPU_PORT)).to_be(),
        (datagram << 16 | checksum).to_be(),
        message.to_be(),
        u32::from_ne_bytes(action.teid),
    ];
    ctx.store(ETH, &first, 0).is_ok()
        && ctx.store(ETH + 8, &[peer.local, peer.address], 0).is_ok()
        && ctx.store(ETH + 40, &last, 0).is_ok()
        && (psc == 0 || ctx.store(ETH + 56, &[next.to_be(), psc], 0).is_ok())
}

// The sum of the halves of a frame or a packet, without a read of its payload: the
// checksum of a TCP segment or a UDP datagram makes its sum the complement of that of
// its pseudo header. If that checksum is wrong, so is the one of the G-PDU.
//
// `None` for a packet without such a checksum: a fragment, another protocol, or UDP
// over IPv4 without one. And for a frame with a tag, or with octets behind its packet.
#[inline(always)]
pub fn payload_sum(ctx: &TcContext, offset: usize, length: u32, frame: bool) -> Option<u32> {
    if !frame {
        return packet_sum(ctx, offset, length);
    }
    let header = at::<ETH>(ctx, offset)?;
    let packet = packet_sum(ctx, offset + ETH, length.checked_sub(ETH as u32)?)?;
    let ethertype = half(header, 12);
    (ethertype == ETH_P_IP.to_be() || ethertype == ETH_P_IPV6.to_be())
        .then(|| packet + sum(header))
}

#[inline(always)]
fn packet_sum(ctx: &TcContext, offset: usize, length: u32) -> Option<u32> {
    let ip = at::<IP>(ctx, offset)?;
    let (protocol, header, segment, sum) = if ip[0] == 0x45 {
        let segment = length.checked_sub(IP as u32)?;
        if half(ip, 6) & 0x3fff_u16.to_be() != 0 || u32::from(u16::from_be(half(ip, 2))) != length {
            return None;
        }
        let pseudo = segment + u32::from(ip[9]) + sum(&ip[12..]);
        (ip[9], IP, segment, sum(ip) + (!fold(pseudo) & 0xffff))
    } else if ip[0] >> 4 == 6 {
        let segment = u32::from(u16::from_be(half(ip, 4)));
        if segment + IPV6 as u32 != length {
            return None;
        }
        // The addresses and the length are in the header and in the pseudo header.
        let next = u32::from(ip[6]);
        let sum = sum(&ip[..4]) + (next << 8 | u32::from(ip[7])) + (!next & 0xffff);
        (ip[6], IPV6, segment, sum)
    } else {
        return None;
    };
    let whole = match protocol {
        IPPROTO_TCP => true,
        IPPROTO_UDP => {
            let udp = at::<UDP>(ctx, offset + header)?;
            half(udp, 6) != 0 && u32::from(u16::from_be(half(udp, 4))) == segment
        }
        _ => false,
    };
    whole.then_some(fold(sum))
}

// The sum of the halves of a header, in host order.
#[inline(always)]
fn sum(header: &[u8]) -> u32 {
    let (mut sum, mut at) = (0, 0);
    while at < header.len() {
        sum += u32::from(u16::from_be(half(header, at)));
        at += 2;
    }
    sum
}

// The sum in 16 bits.
#[inline(always)]
pub fn fold(sum: u32) -> u32 {
    let sum = (sum & 0xffff) + (sum >> 16);
    (sum & 0xffff) + (sum >> 16)
}
