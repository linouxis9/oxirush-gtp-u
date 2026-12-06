//! GTP-U fast path of the N3 endpoint. What these programs leave alone still
//! goes through userspace: the endpoint's socket and the TUN's reader.
//!
//! This file is no module of `oxirush-gtp-u`: the crate in `ebpf/` builds it
//! for the eBPF target, and `ebpf/build.sh` rebuilds the object the loader
//! embeds, `gtpu.o`.
#![no_std]
#![no_main]

use core::mem::MaybeUninit;
use core::ptr;

use aya_ebpf::Global;
use aya_ebpf::bindings::bpf_adj_room_mode::BPF_ADJ_ROOM_MAC;
use aya_ebpf::bindings::{
    __sk_buff, BPF_F_ADJ_ROOM_DECAP_L3_IPV4, BPF_F_ADJ_ROOM_DECAP_L3_IPV6,
    BPF_F_ADJ_ROOM_ENCAP_L3_IPV4, BPF_F_ADJ_ROOM_ENCAP_L4_UDP, BPF_F_INGRESS, TC_ACT_SHOT,
    TC_ACT_UNSPEC,
};
use aya_ebpf::helpers::{
    bpf_redirect, bpf_redirect_neigh, bpf_set_hash, bpf_skb_change_head, bpf_skb_change_type,
    bpf_skb_load_bytes,
};
use aya_ebpf::macros::{classifier, map};
use aya_ebpf::maps::{HashMap, PerCpuArray};
use aya_ebpf::programs::TcContext;

#[path = "layout.rs"]
mod layout;
use layout::*;

const ETH: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const IP: usize = 20;
const IPV6: usize = 40;
const UDP: usize = 8;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_ICMPV6: u8 = 58;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_SCTP: u8 = 132;
const PACKET_HOST: u32 = 0;
const GTPU_PORT: u16 = 2152;
const G_PDU: u8 = 255;
/// PDU Session Container extension header, TS 38.415.
const PSC: u8 = 0x85;
/// The mark of a packet `encap` returns to its TUN, for the TUN's reader.
const TO_READER: u32 = u32::MAX;
/// What a program does not handle goes on to the next TCX program and to the
/// tc filters of the interface: `TC_ACT_OK` would end the chain there.
const NEXT: i32 = TC_ACT_UNSPEC;
/// Tunnels each map holds.
const MAX_TUNNELS: u32 = 65536;

#[map]
static UPLINKS: HashMap<u32, Uplink> = HashMap::with_max_entries(MAX_TUNNELS, 0);

#[map]
static DOWNLINKS: HashMap<DownlinkKey, u32> = HashMap::with_max_entries(MAX_TUNNELS, 0);

#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(DOWNLINK_PACKETS + 1, 0);

/// A veth without checksum offload: the kernel splits the large segments of
/// the UE's TCP stack and completes their checksums when it transmits
/// through it.
#[unsafe(no_mangle)]
static STAGE: Global<u32> = Global::new(0);

#[inline(always)]
fn count(counter: u32) {
    if let Some(value) = STATS.get_ptr_mut(counter) {
        // SAFETY: the map gives each CPU its own value.
        unsafe { *value += 1 };
    }
}

/// `hash` with the four octets at `at` of `octets` mixed in.
#[inline(always)]
fn mix(hash: u32, octets: &[u8], at: usize) -> u32 {
    let word = u32::from_be_bytes([octets[at], octets[at + 1], octets[at + 2], octets[at + 3]]);
    (hash ^ word).wrapping_mul(0x9e37_79b1).rotate_left(13)
}

/// Whether the transport protocol `protocol` has its ports in the first
/// four octets of its header.
#[inline(always)]
fn has_ports(protocol: u8) -> bool {
    matches!(protocol, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_SCTP)
}

/// The `N` octets of the packet at `offset`, in `to`, or `None` past its
/// end. `to` is not zeroed first: the helper writes it whole, where zeroing
/// it would cost a loop of an instruction an octet.
#[inline(always)]
fn load<const N: usize>(
    skb: *mut __sk_buff,
    offset: usize,
    to: &mut MaybeUninit<[u8; N]>,
) -> Option<&[u8; N]> {
    // SAFETY: the helper fills `to` or fails; it is read only once filled.
    unsafe {
        let status =
            bpf_skb_load_bytes(skb.cast(), offset as u32, to.as_mut_ptr().cast(), N as u32);
        (status == 0).then(|| to.assume_init_ref())
    }
}

/// Egress of a UE TUN: hand the IPv4 and IPv6 packets of a short-cut tunnel
/// over to the stage, as Ethernet frames of their type. Anything else goes
/// to the TUN's reader.
#[classifier]
pub fn uplink(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    // SAFETY: the context is this program's packet.
    let (tun, mark, protocol) = unsafe { ((*skb).ifindex, (*skb).mark, (*skb).protocol) };
    let ethertype = if protocol == u32::from(ETH_P_IP.to_be()) {
        ETH_P_IP
    } else if protocol == u32::from(ETH_P_IPV6.to_be()) {
        ETH_P_IPV6
    } else {
        return NEXT;
    };
    if mark == TO_READER || UPLINKS.get_ptr(&tun).is_none() {
        return NEXT;
    }
    // SAFETY: helpers on this program's packet. The helper zeroes the
    // header that it adds, whose addresses no one reads.
    unsafe {
        if bpf_skb_change_head(skb, ETH as u32, 0) != 0
            || ctx.store(ETH - 2, &ethertype.to_be_bytes(), 0).is_err()
        {
            count(UPLINK_DROPS);
            return TC_ACT_SHOT as i32;
        }
        (*skb).mark = tun;
        bpf_redirect(STAGE.load(), 0) as i32
    }
}

/// Ingress of the stage's far end: encapsulate the packet and route it out
/// of N3.
#[classifier]
pub fn encap(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    // SAFETY: the context is this program's packet.
    let tun = unsafe { (*skb).mark };
    let Some(up) = UPLINKS.get_ptr(&tun) else {
        // Unmarked frames are the stage's own.
        if tun == 0 {
            return TC_ACT_SHOT as i32;
        }
        // Its short-cut ended after it left the TUN: the TUN's reader takes
        // it, as it takes what `uplink` leaves.
        // SAFETY: the context is this program's packet. Egress of a TUN
        // drops the Ethernet header.
        return unsafe {
            (*skb).mark = TO_READER;
            bpf_redirect(tun, 0) as i32
        };
    };
    // SAFETY: a map value, valid for this run of the program.
    let up = unsafe { *up };
    let inner = ctx.len() - ETH as u32;
    let gtp: u32 = if up.qfi == NO_CONTAINER { 8 } else { 16 };
    let size = (IP + UDP) as u32 + gtp;
    if inner + size > u32::from(up.mtu) {
        count(UPLINK_OVERSIZED);
        // SAFETY: as above. Egress of a TUN drops the Ethernet header.
        return unsafe {
            (*skb).mark = TO_READER;
            bpf_redirect(tun, 0) as i32
        };
    }

    // The headers as words of 32 bits, each written whole: an array of
    // octets would be zeroed first, a loop of an instruction an octet.
    let local = u32::from_be_bytes(up.local);
    let peer = u32::from_be_bytes(up.peer);
    let ip = [
        0x4500 << 16 | (inner + size),
        // Don't fragment.
        0x4000,
        64 << 24 | u32::from(IPPROTO_UDP) << 16,
        local,
        peer,
    ];
    let mut sum = 0u32;
    let mut word = 0;
    while word < ip.len() {
        sum += (ip[word] >> 16) + (ip[word] & 0xffff);
        word += 1;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum = !((sum & 0xffff) + (sum >> 16)) & 0xffff;
    // TS 29.281 §5.1: version 1, GTP; with the E flag, the three optional
    // fields and the container: UL PDU SESSION INFORMATION and the QFI.
    let h: [u32; (IP + UDP + 16) / 4] = [
        ip[0].to_be(),
        ip[1].to_be(),
        (ip[2] | sum).to_be(),
        local.to_be(),
        peer.to_be(),
        (u32::from(GTPU_PORT) << 16 | u32::from(GTPU_PORT)).to_be(),
        ((inner + UDP as u32 + gtp) << 16).to_be(),
        (if gtp == 8 { 0x30u32 } else { 0x34 } << 24 | u32::from(G_PDU) << 16 | (inner + gtp - 8))
            .to_be(),
        u32::from_ne_bytes(up.teid),
        u32::from(PSC).to_be(),
        (1 << 24 | 0x10 << 16 | u32::from(up.qfi) << 8).to_be(),
    ];

    let flags = u64::from(BPF_F_ADJ_ROOM_ENCAP_L3_IPV4 | BPF_F_ADJ_ROOM_ENCAP_L4_UDP);
    let stored = ctx
        .adjust_room(size as i32, BPF_ADJ_ROOM_MAC, flags)
        .is_ok()
        && if gtp == 8 {
            // SAFETY: the first 36 octets of `h`.
            ctx.store(ETH, unsafe { &*h.as_ptr().cast::<[u32; (IP + UDP + 8) / 4]>() }, 0)
                .is_ok()
        } else {
            ctx.store(ETH, &h, 0).is_ok()
        };
    // SAFETY: helpers on this program's packet. The stage's far end took the
    // frame for another host's: a loopback N3 would drop it as such.
    unsafe {
        if !stored || bpf_skb_change_type(skb, PACKET_HOST) != 0 {
            count(UPLINK_DROPS);
            return TC_ACT_SHOT as i32;
        }
        (*skb).mark = 0;
        count(UPLINK_PACKETS);
        bpf_redirect_neigh(up.n3, ptr::null_mut(), 0, 0) as i32
    }
}

/// Ingress of N3: decapsulate the G-PDUs of short-cut tunnels into their
/// TUN.
#[classifier]
pub fn decap(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    let pass = NEXT;
    // SAFETY: the context is this program's packet.
    let (protocol, segments) = unsafe { ((*skb).protocol, (*skb).gso_segs) };
    // Up to an inner IPv4 header behind the shortest GTP-U header.
    if protocol != u32::from(ETH_P_IP.to_be()) || segments > 1 {
        return pass;
    }
    let mut h = MaybeUninit::<[u8; ETH + IP + UDP + 8 + IP]>::uninit();
    let Some(h) = load(skb, 0, &mut h) else {
        return pass;
    };
    let (ip, udp, g) = (ETH, ETH + IP, ETH + IP + UDP);
    let fragment = (u16::from(h[ip + 6]) << 8 | u16::from(h[ip + 7])) & 0x3fff;
    let port = u16::from(h[udp + 2]) << 8 | u16::from(h[udp + 3]);
    if h[ip] != 0x45 || h[ip + 9] != IPPROTO_UDP || fragment != 0 || port != GTPU_PORT {
        return pass;
    }
    // Version 1, GTP. With any of the E, S and PN flags the three optional
    // fields are present; the only extension header handled here is a PDU
    // Session Container.
    let flags = h[g];
    if flags & 0xf0 != 0x30 || h[g + 1] != G_PDU {
        return pass;
    }
    let gtp = if flags & 0x07 == 0 {
        8
    } else if flags & 0x04 == 0 {
        12
    } else if h[g + 11] == PSC && h[g + 12] == 1 && h[g + 15] == 0 {
        16
    } else {
        return pass;
    };
    // The decoder in userspace judges a message that is not as long as it says.
    let datagram = u32::from(h[udp + 4]) << 8 | u32::from(h[udp + 5]);
    let message = u32::from(h[g + 2]) << 8 | u32::from(h[g + 3]);
    if message + 8 + UDP as u32 != datagram {
        return pass;
    }
    // The IPv4 header as Linux checks it before it delivers a datagram
    // (ip_rcv), which it then does for one that is not as below: its
    // checksum, and a total length that the frame holds and that is the
    // UDP datagram's. The UDP checksum cannot be checked here: a TCX program
    // is not told whether Linux checked it, and that of a G-PDU from a
    // socket of this host is still to be completed.
    let mut sum = 0u32;
    let mut word = ip;
    while word < ip + IP {
        sum += (u32::from(h[word]) << 8) | u32::from(h[word + 1]);
        word += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    let total = u32::from(h[ip + 2]) << 8 | u32::from(h[ip + 3]);
    if sum != 0xffff || total != IP as u32 + datagram || ETH as u32 + total > ctx.len() {
        return pass;
    }
    let key = DownlinkKey {
        local: [h[ip + 16], h[ip + 17], h[ip + 18], h[ip + 19]],
        teid: [h[g + 4], h[g + 5], h[g + 6], h[g + 7]],
    };
    let Some(tun) = DOWNLINKS.get_ptr(&key) else {
        return pass;
    };
    // SAFETY: a map value, valid for this run of the program.
    let tun = unsafe { *tun };

    // ICMP Echo Replies stay in userspace, which hands them to the TUN and to
    // whoever pings through the endpoint; in IPv6 the Router Solicitations
    // and Advertisements too, for the words of a router, and a packet with
    // an extension header, behind which one of them may be.
    let size = IP + UDP + gtp;
    let mut inner = MaybeUninit::<[u8; IP]>::uninit();
    let Some(inner) = load(skb, ETH + size, &mut inner) else {
        return pass;
    };
    // The hash of the inner packet's flow, its addresses and the ports of
    // TCP, UDP and SCTP, for the RPS of the TUN: Linux would otherwise run
    // its flow dissector for it on this CPU, which carries all of a UPF's
    // downlink.
    let mut kind = MaybeUninit::<[u8; 1]>::uninit();
    let mut ports = MaybeUninit::<[u8; 4]>::uninit();
    let (flags, hash) = match inner[0] >> 4 {
        4 => {
            let header = usize::from(inner[0] & 0x0f) * 4;
            let protocol = inner[9];
            if protocol == IPPROTO_ICMP
                && load(skb, ETH + size + header, &mut kind).is_none_or(|kind| kind[0] == 0)
            {
                return pass;
            }
            let mut hash = mix(mix(0, inner, 12), inner, 16);
            let fragment = (u16::from(inner[6]) << 8 | u16::from(inner[7])) & 0x3fff;
            if has_ports(protocol)
                && fragment == 0
                && let Some(ports) = load(skb, ETH + size + header, &mut ports)
            {
                hash = mix(hash, ports, 0);
            }
            (BPF_F_ADJ_ROOM_DECAP_L3_IPV4, hash)
        }
        6 => {
            let protocol = inner[6];
            match protocol {
                // Hop-by-Hop Options, Routing, Fragment, Destination
                // Options (RFC 8200 §4).
                0 | 43 | 44 | 60 => return pass,
                IPPROTO_ICMPV6 => {
                    // Echo Reply, Router Solicitation and Advertisement
                    // (RFC 4443 §4.2, RFC 4861 §4.1 and §4.2).
                    let kind = load(skb, ETH + size + IPV6, &mut kind);
                    if kind.is_none_or(|kind| matches!(kind[0], 129 | 133 | 134)) {
                        return pass;
                    }
                }
                _ => {}
            }
            let mut addresses = MaybeUninit::<[u8; 32]>::uninit();
            let Some(addresses) = load(skb, ETH + size + 8, &mut addresses) else {
                return pass;
            };
            let mut hash = 0;
            let mut at = 0;
            while at < 32 {
                hash = mix(hash, addresses, at);
                at += 4;
            }
            if has_ports(protocol)
                && let Some(ports) = load(skb, ETH + size + IPV6, &mut ports)
            {
                hash = mix(hash, ports, 0);
            }
            (BPF_F_ADJ_ROOM_DECAP_L3_IPV6, hash)
        }
        _ => return pass,
    };
    let flags = u64::from(flags);
    if ctx
        .adjust_room(-(size as i32), BPF_ADJ_ROOM_MAC, flags)
        .is_err()
    {
        return pass;
    }
    count(DOWNLINK_PACKETS);
    // SAFETY: helpers. The hash of the G-PDU is that of its outer flow: all
    // of a UPF's downlink would go to one of the CPUs that the TUN's RPS
    // spreads over. RPS takes no hash of 0.
    unsafe {
        bpf_set_hash(skb, (hash ^ hash >> 16) | 1);
        bpf_redirect(tun, u64::from(BPF_F_INGRESS)) as i32
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 11] = *b"Apache-2.0\0";
