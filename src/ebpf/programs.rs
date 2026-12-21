//! GTP-U fast path of the N3 endpoint. What these programs leave alone still
//! goes through userspace: the endpoint's socket and the TUN's reader.
//!
//! This file is no module of `oxirush-gtp-u`: the crate in `ebpf/` builds it
//! for the eBPF target, and `ebpf/build.sh` rebuilds the object the loader
//! embeds, `gtpu.o`.
#![no_std]
#![no_main]

use core::ptr;

use aya_ebpf::Global;
use aya_ebpf::bindings::bpf_adj_room_mode::BPF_ADJ_ROOM_MAC;
use aya_ebpf::bindings::{
    BPF_F_ADJ_ROOM_DECAP_L3_IPV4, BPF_F_ADJ_ROOM_DECAP_L3_IPV6,
    BPF_F_ADJ_ROOM_ENCAP_L3_IPV4, BPF_F_ADJ_ROOM_ENCAP_L4_UDP, BPF_F_ADJ_ROOM_FIXED_GSO,
    BPF_F_INGRESS, BPF_F_NO_PREALLOC,
    TC_ACT_SHOT,
    BPF_F_RECOMPUTE_CSUM, TC_ACT_UNSPEC,
};
use aya_ebpf::helpers::{
    bpf_redirect, bpf_redirect_neigh, bpf_set_hash, bpf_skb_change_head, bpf_skb_change_type,
    bpf_skb_vlan_pop, bpf_xdp_adjust_head, bpf_xdp_adjust_meta,
};
use aya_ebpf::bindings::xdp_action::{XDP_PASS, XDP_REDIRECT};
use aya_ebpf::macros::{classifier, map, xdp};
use aya_ebpf::maps::{Array, CpuMap, HashMap, PerCpuArray, ProgramArray};
use aya_ebpf::programs::{TcContext, XdpContext};

#[path = "layout.rs"]
mod layout;
use layout::*;
#[path = "../filter/matcher.rs"]
mod matcher;
use matcher::{
    C_TAG, EthernetFilter, EthernetKey, Filter, HAS_ETHERTYPE, HAS_SPI, Key, PORTS, S_TAG, TAGS,
};

const ETH: usize = 14;
/// What `decap` reads of a G-PDU at most: up to the data offset of the TCP
/// header of an IPv6 packet behind the longest GTP-U header that it handles.
const LINEAR: usize = ETH + IP + UDP + 16 + IPV6 + 13;
/// What `decap` reads of a G-PDU of a frame at most: up to the ports of an
/// IPv6 packet behind the frame's header, which its hash reads.
const LINEAR_FRAME: usize = ETH + IP + UDP + 16 + ETH + IPV6 + 4;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
/// The TPIDs of an 802.1Q C-TAG and S-TAG.
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88a8;
/// The length of a VLAN tag.
const VLAN: usize = 4;
/// The shortest frame of a TAP that the programs carry: the stage gives a
/// frame back to the TAP's reader with `bpf_skb_adjust_room`, which keeps
/// what it takes for an IPv4 header after the frame's header.
const SHORTEST_FRAME: usize = ETH + IP;
const IP: usize = 20;
const IPV6: usize = 40;
const UDP: usize = 8;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_ICMPV6: u8 = 58;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_SCTP: u8 = 132;
const PACKET_HOST: u32 = 0;
const PACKET_OTHERHOST: u32 = 3;
const GTPU_PORT: u16 = 2152;
const G_PDU: u8 = 255;
/// PDU Session Container extension header, TS 38.415.
const PSC: u8 = 0x85;

// The fields of a GTP-U header (TS 29.281 §5.1), by their offset.
/// The flags: the version, the protocol type and the E, S and PN flags.
const GTP_FLAGS: usize = 0;
/// The message type.
const GTP_TYPE: usize = 1;
/// The length of what follows the first 8 octets.
const GTP_LENGTH: usize = 2;
const GTP_TEID: usize = 4;
/// The type of the first extension header, the last of the optional fields
/// that any of the E, S and PN flags brings.
const GTP_NEXT_TYPE: usize = 11;
/// The first extension header: its length in words of 4 octets, its
/// contents, and the type of the next one in its last octet.
const GTP_EXTENSION: usize = 12;

/// The flags of version 1 and the protocol type GTP.
const GTP_V1: u8 = 0x30;
/// The flag of an extension header, which brings the optional fields.
const GTP_E: u8 = 0x04;
/// The E, S and PN flags, any of which brings the optional fields.
const GTP_OPTIONAL: u8 = 0x07;
/// The mark of a packet `encap` returns to its TUN, for the TUN's reader.
const TO_READER: u32 = u32::MAX;
/// What a program does not handle goes on to the next TCX program and to the
/// tc filters of the interface: `TC_ACT_OK` would end the chain there.
const NEXT: i32 = TC_ACT_UNSPEC;
/// The state of each short-cut TUN, by its interface. A hash map hands an
/// element that a program still reads to another key at once: the state
/// that a value read so names must be the TUN's.
#[map]
static UPLINKS: HashMap<u32, u32> = HashMap::with_max_entries(SHORTCUTS, 0);

/// The state of the TUN of each short-cut tunnel. As in `UPLINKS`, the
/// state that a value names must list the tunnel.
#[map]
static DOWNLINKS: HashMap<DownlinkKey, u32> = HashMap::with_max_entries(SHORTCUTS, 0);

/// The states, by their number. The loader writes a state once and never
/// changes it: a change of a TUN is a new state, which `UPLINKS` and
/// `DOWNLINKS` then name, and the loader deletes the former once every
/// program that may read it has ended. A packet reads one state, whole.
#[map]
static STATES: HashMap<u32, TunState> = HashMap::with_max_entries(STATE_NUMBERS, BPF_F_NO_PREALLOC);

/// The Ethernet components of the uplink filters of a TAP's state, by the
/// state's number, for a state whose `ethernet` is 1.
#[map]
static FRAME_FILTERS: HashMap<u32, FrameFilters> =
    HashMap::with_max_entries(STATE_NUMBERS, BPF_F_NO_PREALLOC);

/// The program that `encap` hands a TAP's frame to: `encap_frame`, at 0.
#[map]
static FRAME_PROGRAMS: ProgramArray = ProgramArray::with_max_entries(1, 0);

/// The keys of the frame that `encap_frame` classes, each CPU its own: in a
/// map, as the program's stack does not hold them, octet by octet as the
/// compiler keeps them there, with the rest.
#[map]
static FRAME_KEYS: PerCpuArray<FrameKeys> = PerCpuArray::with_max_entries(1, 0);

#[repr(C)]
struct FrameKeys {
    ip: Key,
    ethernet: EthernetKey,
}

#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(UPLINK_DISCARDS + 1, 0);

/// The CPUs that `steer` sends the G-PDUs of the short-cut tunnels to, each
/// with its queue. The loader sizes it to the CPUs of the host.
#[map]
static CPUS: CpuMap = CpuMap::with_max_entries(1, 0);

/// How many CPUs `steer` spreads over, then each of them, in ascending
/// order, as RPS lists the CPUs of a mask. The loader sizes it.
#[map]
static TARGETS: Array<u32> = Array::with_max_entries(1, 0);

/// The Ethernet address of each N3 interface that `steer` is on, by its
/// index, in the first six of eight octets: `steer` decapsulates only a
/// frame to that address. A frame for another host's address, which a
/// promiscuous interface receives, goes on to `decap`, which leaves it to
/// Linux.
#[map]
static N3_ADDRESSES: HashMap<u32, [u8; 8]> = HashMap::with_max_entries(64, 0);

/// 1 while `steer` steers; with 0, what it decapsulates goes on on the CPU
/// that received it, and what it does not passes. The loader turns it on
/// when the CPU that runs `decap` is busy, and off when the downlink is
/// back to half of the rate at which it turned it on.
#[map]
static STEERING: Array<u32> = Array::with_max_entries(1, 0);

/// A veth without checksum offload: the kernel splits the large segments of
/// the UE's TCP stack and completes their checksums when it transmits
/// through it.
#[unsafe(no_mangle)]
static STAGE: Global<u32> = Global::new(0);

/// The stage's far end, through which `decap` sends the TCP packets of the
/// tunnels to the near end, which merges them (GRO) before `deliver` hands
/// them to their TUNs: the TUN's receiver, the UE's TCP stack, then takes
/// one large segment where it took many.
#[unsafe(no_mangle)]
static FAR: Global<u32> = Global::new(0);

/// The first two octets of the source address that `decap` gives a packet
/// that it sends through the stage, before the TUN's index.
const MERGED: [u8; 2] = [0x02, 0x00];

/// What `steer` writes before a packet that it decapsulated (XDP metadata):
/// [`DECAPSULATED`], the TUN's index and the hash of the inner packet's
/// flow, three words in the host's order. GRO merges only packets whose
/// metadata are the same, so the flows of two TUNs stay apart; `decap`
/// then hands the packet to its TUN.
const META: usize = 12;
/// The first word of the metadata of a packet that `steer` decapsulated.
const DECAPSULATED: u32 = 0x4f58_4755;

/// State `number`.
#[inline(always)]
fn state(number: u32) -> Option<&'static TunState> {
    // SAFETY: a map value, which the loader deletes only once no program
    // reads it.
    unsafe { STATES.get(&number) }
}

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

/// Whether the TCP segment at `offset`, `length` octets with its header, has
/// a payload. A segment without one, an ACK alone, has nothing for GRO to
/// merge: the stage would only delay it.
#[inline(always)]
fn has_payload(ctx: &impl Linear, offset: usize, length: u32) -> bool {
    at::<13>(ctx, offset).is_some_and(|tcp| length > u32::from(tcp[12] >> 4) * 4)
}

/// Whether the transport protocol `protocol` has its ports in the first
/// four octets of its header.
#[inline(always)]
fn has_ports(protocol: u8) -> bool {
    matches!(protocol, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_SCTP)
}

/// A context whose packet's linear part a program reads where it is.
trait Linear {
    fn data(&self) -> usize;
    fn data_end(&self) -> usize;
}

impl Linear for TcContext {
    #[inline(always)]
    fn data(&self) -> usize {
        TcContext::data(self)
    }
    #[inline(always)]
    fn data_end(&self) -> usize {
        TcContext::data_end(self)
    }
}

impl Linear for XdpContext {
    #[inline(always)]
    fn data(&self) -> usize {
        XdpContext::data(self)
    }
    #[inline(always)]
    fn data_end(&self) -> usize {
        XdpContext::data_end(self)
    }
}

/// The `N` octets of the packet at `offset`, read where they are, or
/// `None` where the packet's linear part ends before them.
#[inline(always)]
fn at<const N: usize>(ctx: &impl Linear, offset: usize) -> Option<&[u8; N]> {
    let start = ctx.data() + offset;
    if start + N > ctx.data_end() {
        return None;
    }
    // SAFETY: within the packet's linear part, as the verifier checks by the
    // comparison above.
    Some(unsafe { &*(start as *const [u8; N]) })
}

/// Egress of a UE TUN: hand the IPv4 and IPv6 packets of a short-cut tunnel
/// over to the stage, as Ethernet frames of their type. Anything else goes
/// to the TUN's reader, which drops a packet of an IP version that the TUN
/// does not carry.
#[classifier]
pub fn uplink(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    // SAFETY: the context is this program's packet.
    let (tun, mark, protocol) = unsafe { ((*skb).ifindex, (*skb).mark, (*skb).protocol) };
    let not_carried = if protocol == u32::from(ETH_P_IP.to_be()) {
        NO_IPV4
    } else if protocol == u32::from(ETH_P_IPV6.to_be()) {
        NO_IPV6
    } else {
        return NEXT;
    };
    if mark == TO_READER {
        return NEXT;
    }
    let Some(number) = UPLINKS.get_ptr(&tun) else {
        return NEXT;
    };
    // SAFETY: a map value, valid for this run of the program.
    if unsafe { *number } & not_carried != 0 {
        return NEXT;
    }
    // SAFETY: helpers on this program's packet. The helper zeroes the
    // header that it adds, whose addresses no one reads.
    unsafe {
        // A packet that Linux does not let a program make longer, which the
        // helper leaves as it was, goes to the TUN's reader.
        if bpf_skb_change_head(skb, ETH as u32, 0) != 0 {
            return NEXT;
        }
        // The EtherType, in network order.
        if ctx.store(ETH - 2, &((*skb).protocol as u16), 0).is_err() {
            count(UPLINK_DROPS);
            return TC_ACT_SHOT as i32;
        }
        (*skb).mark = tun;
        bpf_redirect(STAGE.load(), 0) as i32
    }
}

/// Egress of a UE TAP: hand each frame of a short-cut tunnel over to the
/// stage, behind a header of the stage's own of type IPv4, which the
/// helpers of `encap` need. A VLAN tag that Linux holds beside the frame
/// goes into it after its addresses, where Linux writes it for the TAP's
/// reader. A frame shorter than [`SHORTEST_FRAME`], one with a tag beside
/// it and another in it, and a large segment of another protocol than TCP
/// go to the TAP's reader.
#[classifier]
pub fn uplink_frame(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    // SAFETY: the context is this program's packet.
    let (tap, mark, protocol, tagged, tag_protocol, control, segment) = unsafe {
        (
            (*skb).ifindex,
            (*skb).mark,
            (*skb).protocol,
            (*skb).vlan_present,
            (*skb).vlan_proto,
            (*skb).vlan_tci,
            (*skb).gso_size,
        )
    };
    let key = tap | FRAMES;
    if mark == TO_READER
        || ctx.len() < SHORTEST_FRAME as u32
        || UPLINKS.get_ptr(&key).is_none()
    {
        return NEXT;
    }
    let tag_inside = protocol == u32::from(ETH_P_8021Q.to_be())
        || protocol == u32::from(ETH_P_8021AD.to_be());
    if tagged != 0 && tag_inside {
        return NEXT;
    }
    // Linux segments a large segment after this program. UDP GSO through a
    // device without checksum offload, as a TAP is, leaves its checksum to
    // the segments, and the start of the checksum stays where it was when
    // the helper below moves the packet to make room: the segmentation
    // then drops the packet. The TAP's reader takes the segments, which
    // Linux makes first. TCP's checksum is the device's to complete, and
    // its start moves with the packet.
    if segment != 0 && !tcp_frame(&ctx, protocol) {
        return NEXT;
    }
    let room = if tagged != 0 { ETH + VLAN } else { ETH };
    // SAFETY: a helper on this program's packet, which zeroes the octets
    // that it adds. A frame that Linux does not let a program make longer,
    // which the helper leaves as it was, goes to the TAP's reader.
    if unsafe { bpf_skb_change_head(skb, room as u32, 0) } != 0 {
        return NEXT;
    }
    let mut written = true;
    if tagged != 0 {
        // The addresses go four octets toward the head, and the tag after
        // them. `vlan_proto` is in network order, `vlan_tci` in the host's.
        let tag = [(tag_protocol as u16).to_ne_bytes(), (control as u16).to_be_bytes()];
        written = at::<12>(&ctx, room).copied().is_some_and(|addresses| {
            ctx.store(ETH, &addresses, 0).is_ok()
                && ctx.store(ETH + 12, &tag, 0).is_ok()
                // SAFETY: a helper on this program's packet, which here
                // only forgets the tag beside the frame: the frame's
                // protocol is no tag's.
                && unsafe { bpf_skb_vlan_pop(skb) } == 0
        });
    }
    if !written || ctx.store(ETH - 2, &ETH_P_IP.to_be_bytes(), 0).is_err() {
        count(UPLINK_DROPS);
        return TC_ACT_SHOT as i32;
    }
    // SAFETY: the context's packet, and a helper.
    unsafe {
        (*skb).mark = key;
        bpf_redirect(STAGE.load(), 0) as i32
    }
}

/// Whether the frame at the egress of a TAP, of L3 protocol `protocol` in
/// network order, carries TCP right after its header.
#[inline(always)]
fn tcp_frame(ctx: &TcContext, protocol: u32) -> bool {
    let next = if protocol == u32::from(ETH_P_IP.to_be()) {
        at::<1>(ctx, ETH + 9)
    } else if protocol == u32::from(ETH_P_IPV6.to_be()) {
        at::<1>(ctx, ETH + 6)
    } else {
        None
    };
    next.is_some_and(|next| next[0] == IPPROTO_TCP)
}

/// Send the packet of mark `mark` back to its TUN or TAP, whose reader
/// takes it: `uplink` and `uplink_frame` leave a packet of mark
/// [`TO_READER`] alone. Egress of a TUN drops the stage's header; a TAP's
/// frame, where `frames`, loses it here.
#[inline(always)]
fn to_reader(ctx: &TcContext, mark: u32, frames: bool) -> i32 {
    let skb = ctx.skb.skb;
    if frames && !unstage(ctx) {
        count(UPLINK_DROPS);
        return TC_ACT_SHOT as i32;
    }
    // SAFETY: the context's packet, and a helper.
    unsafe {
        (*skb).mark = TO_READER;
        bpf_redirect(mark & !FRAMES, 0) as i32
    }
}

/// Take the stage's header off the frame behind it: the frame's header
/// goes in its place. The segments of a GSO frame keep their length:
/// Linux would otherwise make each 14 octets longer, and it refuses to
/// shrink one of UDP. `false` where a helper failed, as for a GSO frame of
/// neither TCP nor UDP.
#[inline(always)]
fn unstage(ctx: &TcContext) -> bool {
    at::<ETH>(ctx, ETH).copied().is_some_and(|header| {
        let fixed = u64::from(BPF_F_ADJ_ROOM_FIXED_GSO);
        ctx.adjust_room(-(ETH as i32), BPF_ADJ_ROOM_MAC, fixed).is_ok()
            && ctx.store(0, &header, 0).is_ok()
    })
}

/// Ingress of the stage's far end: encapsulate the packet and route it out
/// of N3. A TAP's frame goes to `encap_frame`.
#[classifier]
pub fn encap(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    // SAFETY: the context is this program's packet.
    let mark = unsafe { (*skb).mark };
    if mark & FRAMES != 0 {
        // SAFETY: a helper, which returns only where `encap_frame` is not
        // in the map.
        let _ = unsafe { FRAME_PROGRAMS.tail_call(&ctx, 0) };
        return to_reader(&ctx, mark, true);
    }
    let Some(number) = UPLINKS.get_ptr(&mark) else {
        // A frame without a mark is one that the stage sends of its own.
        if mark == 0 {
            return TC_ACT_SHOT as i32;
        }
        // Its short-cut ended after it left the TUN: the TUN's reader takes
        // it, as it takes what `uplink` leaves.
        return to_reader(&ctx, mark, false);
    };
    // SAFETY: a map value, valid for this run of the program.
    let Some(state) = state(unsafe { *number }).filter(|state| state.tun == mark) else {
        return to_reader(&ctx, mark, false);
    };
    // A packet whose headers are not read far enough here is classed by
    // the TUN's reader, with the same filters.
    let target = if state.filters == 0 {
        state.otherwise
    } else {
        match classify(&ctx, state) {
            Some(target) => target,
            None => return to_reader(&ctx, mark, false),
        }
    };
    send(&ctx, state, target, mark, false)
}

/// What `encap` hands a TAP's frame to, with a stack of its own: encapsulate
/// the frame whole, as `encap` does a packet.
#[classifier]
pub fn encap_frame(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    // SAFETY: the context is this program's packet.
    let mark = unsafe { (*skb).mark };
    let Some(number) = UPLINKS.get_ptr(&mark) else {
        return to_reader(&ctx, mark, true);
    };
    // SAFETY: a map value, valid for this run of the program.
    let number = unsafe { *number };
    let Some(state) = state(number).filter(|state| state.tun == mark) else {
        return to_reader(&ctx, mark, true);
    };
    let target = if state.filters == 0 {
        state.otherwise
    } else {
        match classify_frame(&ctx, state, number) {
            Some(target) => target,
            None => return to_reader(&ctx, mark, true),
        }
    };
    send(&ctx, state, target, mark, true)
}

/// Encapsulate the packet of mark `mark`, of a TAP where `frames`, for
/// `target` of `state`, and route it out of N3.
#[inline(always)]
fn send(ctx: &TcContext, state: &TunState, target: Target, mark: u32, frames: bool) -> i32 {
    let skb = ctx.skb.skb;
    if target.tunnel == DISCARD {
        count(UPLINK_DISCARDS);
        return TC_ACT_SHOT as i32;
    }
    let index = usize::from(target.tunnel);
    if index >= TUNNELS {
        return to_reader(ctx, mark, frames);
    }
    // The helper gives a frame the inner headers of an IP packet, at the
    // frame's own header: Linux takes `BPF_F_ADJ_ROOM_ENCAP_L2_ETH` only for
    // an inner Ethernet header in the room that the helper adds, and a
    // frame's is in the packet already. Only the segmentation of a GSO
    // packet reads them, and it would cut a frame as an IP packet: a GSO
    // frame goes to the TAP's reader, whatever its length. The stage
    // segments what it carries, so that none comes here.
    // SAFETY: the context's packet.
    if frames && unsafe { (*skb).gso_size } != 0 {
        return to_reader(ctx, mark, frames);
    }
    let up = state.tunnel[index];
    let inner = ctx.len() - ETH as u32;
    let gtp: u32 = if target.qfi == NO_CONTAINER { 8 } else { 16 };
    let size = (IP + UDP) as u32 + gtp;
    if inner + size > u32::from(up.mtu) {
        count(UPLINK_OVERSIZED);
        return to_reader(ctx, mark, frames);
    }

    // The ECN field of the inner packet, which the G-PDU's IPv4 header
    // copies (RFC 6040 §4.1): the last two bits of the IPv4 TOS octet, or of
    // the IPv6 traffic class, which spans the first two octets. A frame has
    // none: its G-PDU is Not-ECT.
    let ecn = match at::<2>(ctx, ETH) {
        _ if frames => 0,
        Some(first) if first[0] >> 4 == 4 => u32::from(first[1] & 0b11),
        Some(first) => u32::from(first[1] >> 4 & 0b11),
        None => 0,
    };

    // The headers as words of 32 bits, each written whole: an array of
    // octets would be zeroed first, a loop of an instruction an octet.
    let local = u32::from_be_bytes(state.local);
    let peer = u32::from_be_bytes(up.peer);
    let ip = [
        // Version 4, a header of 5 words, DSCP 0 and the inner ECN.
        0x45 << 24 | ecn << 16 | (inner + size),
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
    let gtp_flags = u32::from(if gtp == 8 { GTP_V1 } else { GTP_V1 | GTP_E });
    let h: [u32; (IP + UDP + 16) / 4] = [
        ip[0].to_be(),
        ip[1].to_be(),
        (ip[2] | sum).to_be(),
        local.to_be(),
        peer.to_be(),
        (u32::from(GTPU_PORT) << 16 | u32::from(GTPU_PORT)).to_be(),
        ((inner + UDP as u32 + gtp) << 16).to_be(),
        (gtp_flags << 24 | u32::from(G_PDU) << 16 | (inner + gtp - 8)).to_be(),
        u32::from_ne_bytes(up.teid),
        u32::from(PSC).to_be(),
        (1 << 24 | 0x10 << 16 | u32::from(target.qfi) << 8).to_be(),
    ];

    let flags = u64::from(BPF_F_ADJ_ROOM_ENCAP_L3_IPV4 | BPF_F_ADJ_ROOM_ENCAP_L4_UDP);
    // A packet that the helper leaves as it was goes to the TUN's reader:
    // one that Linux does not let a program make longer, or that it marks
    // as encapsulated already, as a packet of a VXLAN or GRE tunnel that
    // the UE runs over its session may be.
    if ctx.adjust_room(size as i32, BPF_ADJ_ROOM_MAC, flags).is_err() {
        return to_reader(ctx, mark, frames);
    }
    let stored = if gtp == 8 {
            // SAFETY: the first 36 octets of `h`.
            ctx.store(ETH, unsafe { &*h.as_ptr().cast::<[u32; (IP + UDP + 8) / 4]>() }, 0)
                .is_ok()
        } else {
            ctx.store(ETH, &h, 0).is_ok()
        };
    // SAFETY: helpers on this program's packet. The far end of the stage
    // took the frame for another host's, as its destination address is all
    // zeros: a loopback N3 would drop it as such.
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
    // A packet that `steer` decapsulated, merged or not, goes to its TUN.
    // SAFETY: the context is this program's packet.
    let meta = unsafe { (*skb).data_meta } as usize;
    if meta + META <= ctx.data() {
        // SAFETY: within the packet's metadata, as the verifier checks by the
        // comparison above.
        let [mark, tun, hash] = unsafe { *(meta as *const [u32; 3]) };
        if mark == DECAPSULATED {
            // SAFETY: a helper.
            unsafe { bpf_set_hash(skb, hash) };
            return receive(&ctx, tun);
        }
    }
    // SAFETY: the context is this program's packet.
    let (protocol, segments, kind, vlan) =
        unsafe { ((*skb).protocol, (*skb).gso_segs, (*skb).pkt_type, (*skb).vlan_present) };
    // Linux delivers to no socket of this host a frame for another host's
    // address, which a promiscuous interface receives, and gives a frame of
    // a VLAN to the VLAN's interface, whose programs and routes apply: the
    // TUN would drop the frame as one of a VLAN that it does not have.
    if protocol != u32::from(ETH_P_IP.to_be())
        || segments > 1
        || kind == PACKET_OTHERHOST
        || vlan != 0
    {
        return pass;
    }
    // The headers are read where they are, in the linear part of the
    // packet, which Linux makes long enough first where it is not.
    let want = ctx.len().min(LINEAR as u32);
    if ctx.data() + want as usize > ctx.data_end() && ctx.pull_data(want).is_err() {
        return pass;
    }
    let Some((gtp, tun, number)) = short_cut(&ctx, ETH) else {
        return pass;
    };
    let Some((total, outer)) = outer_rules(&ctx, ctx.len()) else {
        return pass;
    };
    if tun & FRAMES != 0 {
        return decap_frame(&ctx, IP + UDP + gtp, total, tun & !FRAMES);
    }
    let size = IP + UDP + gtp;
    let Some((ipv4, tcp, marked)) = inner_rules(&ctx, ETH + size, outer, number) else {
        return pass;
    };
    // The hash of the inner packet's flow, for the RPS of the TUN: Linux
    // would otherwise run its flow dissector for it on this CPU, which
    // carries all of a UPF's downlink.
    let Some(hash) = flow_hash(&ctx, ETH + size) else {
        return pass;
    };
    if let Some(([first, second], changed)) = marked {
        // An IPv4 header's checksum follows its TOS octet, and the sum of
        // the header, which a network card's sum of the packet counts, is
        // the same. An IPv6 header has no checksum: the card's sum follows
        // the traffic class.
        let at = ETH + size;
        let new = [first, changed];
        let (old, word) = (u16::from_ne_bytes([first, second]), u16::from_ne_bytes(new));
        let changed = if ipv4 {
            ctx.store(at + 1, &new[1], 0).is_ok()
                && (ctx.l3_csum_replace(at + 10, old.into(), word.into(), 2)).is_ok()
        } else {
            ctx.store(at + 1, &new[1], u64::from(BPF_F_RECOMPUTE_CSUM)).is_ok()
        };
        if !changed {
            return pass;
        }
    }
    let flags = u64::from(if ipv4 {
        BPF_F_ADJ_ROOM_DECAP_L3_IPV4
    } else {
        BPF_F_ADJ_ROOM_DECAP_L3_IPV6
    });
    if ctx
        .adjust_room(-(size as i32), BPF_ADJ_ROOM_MAC, flags)
        .is_err()
    {
        return pass;
    }
    count(DOWNLINK_PACKETS);
    // SAFETY: a helper. The hash of the G-PDU is that of its outer flow: all
    // of a UPF's downlink would go to one of the CPUs that the TUN's RPS
    // spreads over. RPS takes no hash of 0.
    unsafe { bpf_set_hash(skb, hash) };
    let far = FAR.load();
    if tcp && far != 0 {
        // Through the stage, to be merged. GRO merges the packets of a flow
        // whose Ethernet headers are the same: the TUN's index in the
        // source address keeps the flows of two TUNs apart. The destination
        // address, all zeros, is not the near end's, so Linux drops there a
        // packet that `deliver` did not take. A packet whose header could
        // not be written goes unmerged.
        let [a, b, c, d] = tun.to_be_bytes();
        let [e, f] = if ipv4 {
            ETH_P_IP.to_be_bytes()
        } else {
            ETH_P_IPV6.to_be_bytes()
        };
        let header = [0, 0, 0, 0, 0, 0, MERGED[0], MERGED[1], a, b, c, d, e, f];
        if ctx.store(0, &header, 0).is_ok() {
            // SAFETY: a helper.
            return unsafe { bpf_redirect(far, 0) as i32 };
        }
    }
    receive(&ctx, tun)
}

/// Have TUN or TAP `tun` receive the packet, which its RPS then spreads.
///
/// The packet still has the number of the queue of N3 that it came on. RPS
/// reads the CPUs of the TUN's queue of that number, and does nothing where
/// the TUN has no such queue. 0 says that no queue is recorded: RPS then
/// reads the CPUs of the TUN's first queue, however many the TUN has and
/// whatever the queue of N3.
#[inline(always)]
fn receive(ctx: &TcContext, tun: u32) -> i32 {
    // SAFETY: the context is this program's packet, and a helper.
    unsafe {
        (*ctx.skb.skb).queue_mapping = 0;
        bpf_redirect(tun, u64::from(BPF_F_INGRESS)) as i32
    }
}

/// The G-PDU of `total` octets of a TAP's tunnel, whose frame follows
/// `size` octets of IPv4, UDP and GTP-U headers: the frame goes to the
/// TAP's ingress, as Linux takes a frame of an Ethernet interface. A frame
/// has no ECN field, and is not merged: GRO merges the frames of one
/// header, which those of two TAPs may share. A frame shorter than
/// [`SHORTEST_FRAME`], or with octets after the G-PDU, goes to userspace.
#[inline(always)]
fn decap_frame(ctx: &TcContext, size: usize, total: u32, tap: u32) -> i32 {
    if ETH as u32 + total != ctx.len() || total < (size + SHORTEST_FRAME) as u32 {
        return NEXT;
    }
    let want = ctx.len().min(LINEAR_FRAME as u32);
    if ctx.data() + want as usize > ctx.data_end() && ctx.pull_data(want).is_err() {
        return NEXT;
    }
    let frame = ETH + size;
    let Some(header) = at::<ETH>(ctx, frame).copied() else {
        return NEXT;
    };
    let Some(hash) = frame_hash(ctx, frame) else {
        return NEXT;
    };
    // The frame's header in place of the G-PDU's, then the room of the
    // headers between: a G-PDU that the helper leaves as it was goes to
    // userspace, whose Ethernet header no one reads any longer.
    if ctx.store(0, &header, 0).is_err()
        || ctx
            .adjust_room(-((size + ETH) as i32), BPF_ADJ_ROOM_MAC, 0)
            .is_err()
    {
        return NEXT;
    }
    count(DOWNLINK_PACKETS);
    // SAFETY: a helper.
    unsafe { bpf_set_hash(ctx.skb.skb, hash) };
    receive(ctx, tap)
}

/// Ingress of the stage's near end: the TCP packets that `decap` sent
/// through the stage, merged, go to the TUN whose index their source
/// address holds. Their destination address is all zeros, which no frame
/// that Linux sends has.
#[classifier]
pub fn deliver(ctx: TcContext) -> i32 {
    let Some(header) = at::<ETH>(&ctx, 0) else {
        return NEXT;
    };
    if header[..6] != [0; 6] || header[6..8] != MERGED {
        return NEXT;
    }
    let tun = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    // SAFETY: a helper.
    unsafe { bpf_redirect(tun, u64::from(BPF_F_INGRESS)) as i32 }
}

/// The rules of `decap` and `steer` for the IPv4, UDP and GTP-U headers of
/// the G-PDU at `ETH`, in a frame of `length` octets: the IPv4 total length,
/// and the G-PDU's ECN field. `None` for a
/// G-PDU that goes on to Linux: a message that is not as long as its header
/// says, whose decoder in userspace reports it, and a G-PDU that fails the
/// checks that Linux makes of an IPv4 header before it delivers a datagram
/// (ip_rcv), which Linux then drops: the header's checksum, and a total
/// length that the frame holds and that is the UDP datagram's. The UDP
/// checksum is not checked: a TCX program is not told whether Linux
/// checked it, and a G-PDU from a socket of this host may still have its
/// checksum to complete.
#[inline(always)]
fn outer_rules(ctx: &impl Linear, length: u32) -> Option<(u32, u8)> {
    let h = at::<{ ETH + IP + UDP + 8 }>(ctx, 0)?;
    let (ip, udp, g) = (ETH, ETH + IP, ETH + IP + UDP);
    let datagram = u32::from(h[udp + 4]) << 8 | u32::from(h[udp + 5]);
    let message = u32::from(h[g + GTP_LENGTH]) << 8 | u32::from(h[g + GTP_LENGTH + 1]);
    if message + 8 + UDP as u32 != datagram {
        return None;
    }
    let mut sum = 0u32;
    let mut word = ip;
    while word < ip + IP {
        sum += (u32::from(h[word]) << 8) | u32::from(h[word + 1]);
        word += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    let total = u32::from(h[ip + 2]) << 8 | u32::from(h[ip + 3]);
    if sum != 0xffff || total != IP as u32 + datagram || ETH as u32 + total > length {
        return None;
    }
    Some((total, h[ip + 1] & 0b11))
}

/// The rules of `decap` and `steer` for the inner packet at `offset` of a
/// G-PDU of ECN field `outer`: whether it is IPv4, whether it is a TCP
/// segment with a payload, and, where its ECN field changes, the first two
/// octets of its header and its new second octet. The G-PDU's ECN field
/// goes down to the inner packet as RFC 6040 §4.2 has it: Congestion
/// Experienced to one that is ECN-capable, and ECT(1) to one that is
/// ECT(0). `None` for a packet that stays in
/// userspace, which hands it to the TUN and to the callers of the endpoint
/// that wait for it:
/// - a packet of an IP version that the TUN of state `number` does not
///   carry, which userspace drops and counts;
/// - an ICMP or ICMPv6 Echo Reply, for a caller that pings through the
///   endpoint, and every fragment of an ICMP or ICMPv6 message, which
///   userspace reassembles to read;
/// - an IPv6 Router Solicitation or Advertisement, for a caller that asks
///   for a prefix;
/// - an IPv6 packet with an extension header, behind which one of these
///   may be, and a fragment of a packet that begins with one;
/// - under Congestion Experienced, an inner packet that is not
///   ECN-capable, Not-ECT, which userspace drops, counts and reports once
///   for its tunnel (RFC 6040 §4.2).
#[inline(always)]
fn inner_rules(
    ctx: &impl Linear,
    offset: usize,
    outer: u8,
    number: u32,
) -> Option<(bool, bool, Option<([u8; 2], u8)>)> {
    let inner = at::<IP>(ctx, offset)?;
    let congested = outer == 0b11;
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
            let fragment = (u16::from(inner[6]) << 8 | u16::from(inner[7])) & 0x3fff;
            if protocol == IPPROTO_ICMP
                && (fragment != 0
                    || at::<1>(ctx, offset + header).is_none_or(|kind| kind[0] == 0))
            {
                return None;
            }
            let total = u32::from(inner[2]) << 8 | u32::from(inner[3]);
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
                // Every fragment names in its Fragment header the first
                // header of the packet that it is a part of (RFC 8200 §4.5).
                44 => {
                    let next = at::<1>(ctx, offset + IPV6);
                    if next.is_none_or(|next| next[0] == IPPROTO_ICMPV6 || extension(next[0])) {
                        return None;
                    }
                }
                next if extension(next) => return None,
                IPPROTO_ICMPV6 => {
                    // Echo Reply, Router Solicitation and Advertisement
                    // (RFC 4443 §4.2, RFC 4861 §4.1 and §4.2).
                    let kind = at::<1>(ctx, offset + IPV6);
                    if kind.is_none_or(|kind| matches!(kind[0], 129 | 133 | 134)) {
                        return None;
                    }
                }
                _ => {}
            }
            let segment = u32::from(inner[4]) << 8 | u32::from(inner[5]);
            let tcp = protocol == IPPROTO_TCP && has_payload(ctx, offset + IPV6, segment);
            // The ECN field, the last two bits of the traffic class: the
            // fifth and sixth bits of the second octet.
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

/// The G-PDU whose IPv4 header starts at `ip`: the length of its GTP-U
/// header, and the key of its tunnel in `DOWNLINKS`. These are the rules of
/// `decap` and `steer`: an IPv4 header without options, of a UDP
/// datagram that is not a fragment, to the GTP-U port; version 1, GTP, a
/// G-PDU. With any of the E, S and PN flags the three optional fields are
/// present; the only extension header taken is one PDU Session Container
/// of one word, which no other follows. [`outer_rules`] checks the lengths
/// and the checksum besides.
#[inline(always)]
fn g_pdu(ctx: &impl Linear, ip: usize) -> Option<(usize, DownlinkKey)> {
    let h = at::<{ IP + UDP + GTP_EXTENSION + 4 }>(ctx, ip)?;
    let (udp, g) = (IP, IP + UDP);
    let fragment = (u16::from(h[6]) << 8 | u16::from(h[7])) & 0x3fff;
    let port = u16::from(h[udp + 2]) << 8 | u16::from(h[udp + 3]);
    if h[0] != 0x45 || h[9] != IPPROTO_UDP || fragment != 0 || port != GTPU_PORT {
        return None;
    }
    let flags = h[g + GTP_FLAGS];
    if flags & 0xf0 != GTP_V1 || h[g + GTP_TYPE] != G_PDU {
        return None;
    }
    let container = g + GTP_EXTENSION;
    let gtp = if flags & GTP_OPTIONAL == 0 {
        8
    } else if flags & GTP_E == 0 {
        12
    } else if h[g + GTP_NEXT_TYPE] == PSC && h[container] == 1 && h[container + 3] == 0 {
        16
    } else {
        return None;
    };
    let key = DownlinkKey {
        local: [h[16], h[17], h[18], h[19]],
        teid: [
            h[g + GTP_TEID],
            h[g + GTP_TEID + 1],
            h[g + GTP_TEID + 2],
            h[g + GTP_TEID + 3],
        ],
    };
    Some((gtp, key))
}

/// The G-PDU of a short-cut tunnel whose IPv4 header starts at `ip`: the
/// length of its GTP-U header, the TUN of the tunnel, and the number of the
/// TUN's state.
#[inline(always)]
fn short_cut(ctx: &impl Linear, ip: usize) -> Option<(usize, u32, u32)> {
    let (gtp, key) = g_pdu(ctx, ip)?;
    // SAFETY: a map value, valid for this run of the program.
    let number = unsafe { *DOWNLINKS.get_ptr(&key)? };
    let state = state(number)?;
    // The state must list the tunnel: the element of `DOWNLINKS` may be
    // another key's since it was found.
    if state.local != key.local {
        return None;
    }
    let mut index = 0;
    while index < TUNNELS {
        if index >= usize::from(state.tunnels) {
            return None;
        }
        if state.tunnel[index].local_teid == key.teid {
            return Some((gtp, state.tun, number));
        }
        index += 1;
    }
    None
}

/// The target of the uplink packet that begins at `ETH` by the entries of
/// `state`: that of the first that it matches, else the state's target of
/// an unmatched packet. `None` where its headers are not read far enough
/// here: the TUN's reader then classes it.
#[inline(always)]
fn classify(ctx: &TcContext, state: &TunState) -> Option<Target> {
    // The headers are read in the linear part of the packet, which Linux
    // makes long enough first where it is not.
    let want = ctx.len().min((ETH + IPV6 + EXTENSIONS * 8 + 8) as u32);
    if ctx.data() + want as usize > ctx.data_end() && ctx.pull_data(want).is_err() {
        return None;
    }
    let key = key_of(ctx, ETH)?;
    let count = usize::from(state.filters);
    let mut index = 0;
    while index < FILTERS {
        if index >= count {
            break;
        }
        let entry = &state.entry[index];
        if entry.filter.matches(&key) {
            return Some(entry.target);
        }
        index += 1;
    }
    Some(state.otherwise)
}

/// The target of the uplink frame that begins at `ETH` by the entries of
/// `state`, of number `number`, as [`classify`] gives one of a packet: the
/// components of IP read the IPv4 or IPv6 packet after the frame's tags,
/// and the Ethernet components are those of `FRAME_FILTERS`. `None` where
/// the headers are not read far enough here.
#[inline(always)]
fn classify_frame(ctx: &TcContext, state: &TunState, number: u32) -> Option<Target> {
    let want = ctx.len().min((ETH + ETH + TAGS * VLAN + IPV6 + EXTENSIONS * 8 + 8) as u32);
    if ctx.data() + want as usize > ctx.data_end() && ctx.pull_data(want).is_err() {
        return None;
    }
    // SAFETY: this CPU's value, which no other program of the CPU uses
    // while this one runs.
    let keys = unsafe { &mut *FRAME_KEYS.get_ptr_mut(0)? };
    let payload = ethernet_key(ctx, ETH, &mut keys.ethernet)?;
    keys.ip = Key {
        source: [0; 16],
        destination: [0; 16],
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
    // A frame without an IP packet of its EtherType is of family NOT_IP.
    if keys.ip.family != family || family == 0 {
        keys.ip.family = matcher::NOT_IP;
    }
    let (key, ethernet) = (&keys.ip, &keys.ethernet);
    let filters = if state.ethernet != 0 {
        // SAFETY: a map value, which the loader deletes with the state.
        Some(unsafe { FRAME_FILTERS.get(&number) }?)
    } else {
        None
    };
    let count = usize::from(state.filters);
    let mut index = 0;
    while index < FILTERS {
        if index >= count {
            break;
        }
        let entry = &state.entry[index];
        if entry.filter.matches(key)
            // `get`: the compiler does not carry the bound of `index` into
            // the closure, and would call a panic, which no program may.
            && filters.is_none_or(|filters| {
                (filters.entry.get(index)).is_some_and(|filter| filter.matches(ethernet))
            })
        {
            return Some(entry.target);
        }
        index += 1;
    }
    Some(state.otherwise)
}

/// Write into `key` the Ethernet key of the frame at `frame`, as `filter`
/// reads it: its addresses, the outermost C-TAG and S-TAG of the [`TAGS`]
/// tags at most before its EtherType, and the EtherType. Where what follows
/// the EtherType begins, or `None` where the frame's header or a tag is not
/// in the linear part of the packet.
#[inline(always)]
fn ethernet_key(ctx: &TcContext, frame: usize, key: &mut EthernetKey) -> Option<usize> {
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
        // A tag past the last one read: the frame has no EtherType.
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

/// The extension headers of an IPv6 packet that `key_of` reads past, at
/// most.
const EXTENSIONS: usize = 4;

/// The key of the IP packet at `ip`, as `filter` reads it, or `None` where
/// its headers are not in the linear part of the packet, or an IPv6 packet
/// has more than [`EXTENSIONS`] extension headers before its transport
/// header.
#[inline(always)]
fn key_of(ctx: &TcContext, ip: usize) -> Option<Key> {
    let mut key = Key {
        source: [0; 16],
        destination: [0; 16],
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

/// Read into `key`, whose fields are zeros, the key of the IP packet at
/// `ip`, as [`key_of`] gives it: `None` where it gives none.
#[inline(always)]
fn read_key(ctx: &TcContext, ip: usize, key: &mut Key) -> Option<()> {
    if at::<1>(ctx, ip)?[0] >> 4 == 4 {
        let h = at::<IP>(ctx, ip)?;
        let header = usize::from(h[0] & 0x0f) * 4;
        // `filter` reads no key of a header longer than its packet.
        if header < IP || header > IP && at::<1>(ctx, ip + header - 1).is_none() {
            return None;
        }
        key.family = matcher::IPV4;
        key.protocol = h[9];
        key.traffic_class = h[1];
        let mut octet = 0;
        while octet < 4 {
            key.source[octet] = h[12 + octet];
            key.destination[octet] = h[16 + octet];
            octet += 1;
        }
        // A fragment after the first has no transport header.
        let fragment = (u16::from(h[6]) << 8 | u16::from(h[7])) & 0x1fff;
        if fragment == 0 && !transport(ctx, ip + header, key) {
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
    let mut octet = 0;
    while octet < 16 {
        key.source[octet] = h[8 + octet];
        key.destination[octet] = h[24 + octet];
        octet += 1;
    }
    // The extension headers before the transport header, but AH and ESP,
    // which `transport` reads (RFC 8200 §4).
    let (mut next, mut offset) = (h[6], ip + IPV6);
    let mut walked = 0;
    while walked <= EXTENSIONS {
        match next {
            0 | 43 | 60 | 135 | 139 | 140 | 253 | 254 if walked < EXTENSIONS => {
                let extension = at::<2>(ctx, offset)?;
                next = extension[0];
                offset += (usize::from(extension[1]) + 1) * 8;
            }
            44 if walked < EXTENSIONS => {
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
                return transport(ctx, offset, key).then_some(());
            }
        }
        walked += 1;
    }
    None
}

/// Read into `key` the ports, or the SPI, of the transport header at
/// `offset`, of the key's protocol. `false` where the header is not in the
/// linear part of the packet.
#[inline(always)]
fn transport(ctx: &TcContext, offset: usize, key: &mut Key) -> bool {
    match key.protocol {
        // TCP, DCCP, UDP, SCTP and UDP-Lite begin with the two ports.
        6 | 17 | 33 | 132 | 136 => {
            let Some(ports) = at::<4>(ctx, offset) else {
                return false;
            };
            key.ports = [
                u16::from(ports[0]) << 8 | u16::from(ports[1]),
                u16::from(ports[2]) << 8 | u16::from(ports[3]),
            ];
            key.read |= PORTS;
        }
        // ESP begins with the SPI (RFC 4303 §2), AH has it after a word
        // (RFC 4302 §2).
        50 | 51 => {
            let at_spi = if key.protocol == 50 { offset } else { offset + 4 };
            let Some(spi) = at::<4>(ctx, at_spi) else {
                return false;
            };
            key.spi = u32::from_be_bytes(*spi);
            key.read |= HAS_SPI;
        }
        _ => {}
    }
    true
}

/// The hash of the flow of the IPv4 or IPv6 packet at `inner`, which `decap`
/// gives the packet and `steer` picks its CPU by: its addresses, and the
/// ports of TCP, UDP and SCTP but in a fragment. A fragment of IPv6 is
/// hashed on its addresses alone, as one of IPv4 is, so that the fragments
/// of a packet share a CPU. Never 0, which RPS takes for no hash.
#[inline(always)]
fn flow_hash(ctx: &impl Linear, inner: usize) -> Option<u32> {
    let first = at::<1>(ctx, inner)?;
    let hash = if first[0] >> 4 == 4 {
        let h = at::<IP>(ctx, inner)?;
        let header = usize::from(h[0] & 0x0f) * 4;
        let fragment = (u16::from(h[6]) << 8 | u16::from(h[7])) & 0x3fff;
        let mut hash = mix(mix(0, h, 12), h, 16);
        if has_ports(h[9])
            && fragment == 0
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
            && let Some(ports) = at::<4>(ctx, inner + IPV6)
        {
            hash = mix(hash, ports, 0);
        }
        hash
    };
    Some((hash ^ hash >> 16) | 1)
}

/// The hash of the flow of the frame at `frame`, which `decap` gives the
/// frame and `steer` picks its CPU by: that of the IPv4 or IPv6 packet
/// right after its header, else of its addresses. Never 0.
#[inline(always)]
fn frame_hash(ctx: &impl Linear, frame: usize) -> Option<u32> {
    let header = at::<ETH>(ctx, frame)?;
    let ethertype = u16::from_be_bytes([header[12], header[13]]);
    if (ethertype == ETH_P_IP || ethertype == ETH_P_IPV6)
        && let Some(hash) = flow_hash(ctx, frame + ETH)
    {
        return Some(hash);
    }
    let hash = mix(mix(mix(0, header, 0), header, 4), header, 8);
    Some((hash ^ hash >> 16) | 1)
}

/// XDP on an N3 interface: the G-PDUs of the short-cut tunnels to the
/// interface's own address lose their IPv4, UDP and GTP-U headers here, by
/// the rules of `decap`, and their metadata name their TUN
/// (`DECAPSULATED`). Linux then makes the sk_buff of the inner packet and
/// merges the TCP segments of a flow (GRO) on the CPU that received them,
/// or, while `STEERING` is on, on the CPU of the flow that they carry, of
/// those in `TARGETS` (a cpumap): the G-PDUs of a UPF share their
/// addresses and ports, so a network card puts them on one queue. `decap`
/// hands each to its TUN. A G-PDU that passes on its CPU loses its headers
/// only where its inner packet's checksum cannot go unchecked
/// (`inner_checksum_holds`); another keeps them, for `decap`. A TAP's frame
/// keeps its G-PDU, for `decap`, and is steered alike. What it does not
/// take passes. It reads the headers alone, in the first buffer of a
/// frame: a G-PDU that does not fit there passes, for `decap`.
#[xdp(frags)]
pub fn steer(ctx: XdpContext) -> u32 {
    let Some(found) = find(&ctx) else {
        return XDP_PASS;
    };
    let verdict = steered(found.hash);
    // Linux makes the sk_buff of a frame that goes through the cpumap
    // without a checksum verdict, and that of a frame that passes with the
    // driver's verdict on the G-PDU's UDP checksum.
    if found.size != 0
        && (verdict == XDP_REDIRECT || inner_checksum_holds(&ctx, found.size, found.ipv4))
    {
        decapsulate(&ctx, &found);
    }
    verdict
}

/// What `steer` found in a frame of a short-cut tunnel.
#[derive(Clone, Copy)]
struct Found {
    /// The hash of the flow that the frame carries.
    hash: u32,
    /// The tunnel's TUN.
    tun: u32,
    /// The octets of the IPv4, UDP and GTP-U headers that `decapsulate`
    /// takes off; 0 for a TAP's frame, which keeps them.
    size: usize,
    /// Whether the inner packet is IPv4.
    ipv4: bool,
    /// Where the inner packet's ECN field changes, the first two octets
    /// of its header and its new second octet (`inner_rules`).
    marked: Option<([u8; 2], u8)>,
}

/// The G-PDU of IP or the TAP's frame of a short-cut tunnel to the N3
/// interface's own Ethernet address that `decap` would deliver, or `None`
/// for any other frame, which passes as it came. A frame of a VLAN has
/// another type, and one to a group or to another host's address goes on
/// as it came.
#[inline(always)]
fn find(ctx: &XdpContext) -> Option<Found> {
    let ethernet = at::<ETH>(ctx, 0)?;
    if ethernet[12..14] != ETH_P_IP.to_be_bytes() {
        return None;
    }
    let address = N3_ADDRESSES.get_ptr(&(ctx.ingress_ifindex() as u32))?;
    // SAFETY: a map value, valid for this run of the program.
    let address = unsafe { &*address };
    if ethernet[..6] != address[..6] {
        return None;
    }
    let (gtp, tun, number) = short_cut(ctx, ETH)?;
    let length = (ctx.data_end() - ctx.data()) as u32;
    let (_, outer) = outer_rules(ctx, length)?;
    let size = IP + UDP + gtp;
    if tun & FRAMES != 0 {
        let hash = frame_hash(ctx, ETH + size)?;
        return Some(Found {
            hash,
            tun,
            size: 0,
            ipv4: false,
            marked: None,
        });
    }
    let (ipv4, _, marked) = inner_rules(ctx, ETH + size, outer, number)?;
    let hash = flow_hash(ctx, ETH + size)?;
    Some(Found {
        hash,
        tun,
        size,
        ipv4,
        marked,
    })
}

/// The verdict on a frame of flow `hash`: while `STEERING` is on, a
/// redirect to the CPU of `TARGETS` that RPS takes for that hash among
/// the same CPUs (reciprocal_scale), else `XDP_PASS`.
#[inline(always)]
fn steered(hash: u32) -> u32 {
    if STEERING.get(0) != Some(&1) {
        return XDP_PASS;
    }
    let Some(&count) = TARGETS.get(0) else {
        return XDP_PASS;
    };
    let index = (u64::from(hash) * u64::from(count) >> 32) as u32;
    match TARGETS.get(1 + index) {
        Some(&cpu) if count > 0 => CPUS.redirect(cpu, u64::from(XDP_PASS)).unwrap_or(XDP_PASS),
        _ => XDP_PASS,
    }
}

/// Whether the G-PDU that `find` found, whose outer headers take `size`
/// octets, may lose them before Linux makes its sk_buff on this CPU: then
/// no checksum of its inner packet goes unchecked. A driver gives the
/// sk_buff of a frame that XDP passes the card's verdict on its UDP
/// checksum, CHECKSUM_UNNECESSARY, which Linux takes for the first
/// checksum after the headers, the inner TCP or UDP one: ixgbe, i40e, bnxt,
/// mlx5 and ice but on E830 do so, and virtio_net where the host marks the
/// data valid (src/ebpf.rs says what falls outside this).
/// So the inner packet is a TCP segment or a UDP datagram, not a fragment,
/// with an IPv4 header without options or an IPv6 header, which the
/// G-PDU's UDP payload holds exactly, a UDP datagram whose UDP length is
/// its IP payload's, and either
/// - an IPv4 UDP datagram without a checksum, which Linux checks nowhere,
///   or
/// - in a G-PDU with a UDP checksum, a packet whose own checksum holds
///   where that one holds: the sum of the inner segment is then the
///   negative of the sum of the UDP pseudo-header and of the headers before
///   the segment, and so the headers alone say whether the inner checksum
///   holds (RFC 1071). A card that did not check the outer checksum, or
///   found it wrong, gives no verdict, and Linux checks the inner one.
#[inline(always)]
fn inner_checksum_holds(ctx: &XdpContext, size: usize, ipv4: bool) -> bool {
    let Some(outer) = at::<{ IP + UDP }>(ctx, ETH) else {
        return false;
    };
    let offset = ETH + size;
    // The inner header's length, protocol, total length, and the sums of
    // its pseudo-header's addresses and of the header.
    let (header, protocol, total, mut pseudo, inner) = if ipv4 {
        let Some(inner) = at::<IP>(ctx, offset) else {
            return false;
        };
        let fragment = (u16::from(inner[6]) << 8 | u16::from(inner[7])) & 0x3fff;
        if inner[0] != 0x45 || fragment != 0 {
            return false;
        }
        let total = u32::from(inner[2]) << 8 | u32::from(inner[3]);
        (IP, inner[9], total, words(inner, 12, IP), words(inner, 0, IP))
    } else {
        let Some(inner) = at::<IPV6>(ctx, offset) else {
            return false;
        };
        let payload = u32::from(inner[4]) << 8 | u32::from(inner[5]);
        let total = IPV6 as u32 + payload;
        (IPV6, inner[6], total, words(inner, 8, IPV6), words(inner, 0, IPV6))
    };
    let datagram = u32::from(outer[IP + 4]) << 8 | u32::from(outer[IP + 5]);
    if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP)
        || total < header as u32
        || datagram != (size - IP) as u32 + total
    {
        return false;
    }
    if protocol == IPPROTO_UDP {
        let Some(udp) = at::<UDP>(ctx, offset + header) else {
            return false;
        };
        // Linux trims a datagram to its UDP length, and checks it over
        // that length (`__udp4_lib_rcv`, `udp6_csum_init`).
        let length = u32::from(udp[4]) << 8 | u32::from(udp[5]);
        if length != total - header as u32 {
            return false;
        }
        if ipv4 && udp[6] == 0 && udp[7] == 0 {
            return true;
        }
    }
    if outer[IP + 6] == 0 && outer[IP + 7] == 0 {
        return false;
    }
    // The GTP-U header, of 8, 12 or 16 octets (`g_pdu`).
    let gtp = match size - IP - UDP {
        8 => at::<8>(ctx, ETH + IP + UDP).map(|h| words(h, 0, 8)),
        12 => at::<12>(ctx, ETH + IP + UDP).map(|h| words(h, 0, 12)),
        16 => at::<16>(ctx, ETH + IP + UDP).map(|h| words(h, 0, 16)),
        _ => None,
    };
    let Some(gtp) = gtp else {
        return false;
    };
    pseudo += u32::from(protocol) + total - header as u32;
    let sum = words(outer, 12, IP) + u32::from(IPPROTO_UDP) + datagram
        + words(outer, IP, IP + UDP)
        + gtp
        + inner;
    fold(sum) % 0xffff == fold(pseudo) % 0xffff
}

/// The sum of the 16-bit words of `octets` from `from` to `to`.
#[inline(always)]
fn words<const N: usize>(octets: &[u8; N], from: usize, to: usize) -> u32 {
    let mut sum = 0;
    let mut at = from;
    while at + 1 < to && at + 1 < N {
        sum += u32::from(octets[at]) << 8 | u32::from(octets[at + 1]);
        at += 2;
    }
    sum
}

/// `sum` with its carries added back, in 16 bits (RFC 1071).
#[inline(always)]
fn fold(sum: u32) -> u32 {
    let sum = (sum & 0xffff) + (sum >> 16);
    (sum & 0xffff) + (sum >> 16)
}

/// Decapsulate the G-PDU that `find` found: its inner packet with an
/// Ethernet header whose destination address is all zeros, which Linux
/// drops where `decap` does not take it, and the metadata that name its
/// TUN. A driver that gives XDP no room for metadata, as ENA, gve, netvsc
/// and vmxnet3, keeps the G-PDU whole, for `decap`.
#[inline(always)]
fn decapsulate(ctx: &XdpContext, found: &Found) {
    let Found {
        hash,
        tun,
        size,
        ipv4,
        marked,
    } = *found;
    // SAFETY: a helper on this program's frame.
    if unsafe { bpf_xdp_adjust_meta(ctx.ctx, -(META as i32)) } != 0 {
        return;
    }
    let meta = ctx.metadata();
    if meta + META > ctx.data() {
        // SAFETY: a helper on this program's frame, which takes back the
        // metadata that it gave.
        unsafe { bpf_xdp_adjust_meta(ctx.ctx, META as i32) };
        return;
    }
    // SAFETY: within the frame's metadata, as the verifier checks above.
    unsafe { *(meta as *mut [u32; 3]) = [DECAPSULATED, tun, hash] };
    // SAFETY: a helper on this program's frame, which moves the metadata
    // with its start.
    if unsafe { bpf_xdp_adjust_head(ctx.ctx, size as i32) } != 0 {
        // SAFETY: as above.
        unsafe { bpf_xdp_adjust_meta(ctx.ctx, META as i32) };
        return;
    }
    let start = ctx.data();
    // Never: `inner_rules` read the inner header within the frame. The
    // verifier asks for the check.
    if start + ETH + IP > ctx.data_end() {
        return;
    }
    let [a, b, c, d] = tun.to_be_bytes();
    let [e, f] = if ipv4 {
        ETH_P_IP.to_be_bytes()
    } else {
        ETH_P_IPV6.to_be_bytes()
    };
    let header = [0, 0, 0, 0, 0, 0, MERGED[0], MERGED[1], a, b, c, d, e, f];
    // SAFETY: within the frame, as the verifier checks above.
    unsafe { *(start as *mut [u8; ETH]) = header };
    if let Some(([first, second], changed)) = marked {
        // SAFETY: as above.
        let inner = unsafe { &mut *((start + ETH) as *mut [u8; IP]) };
        inner[1] = changed;
        if ipv4 {
            // The header's checksum, as RFC 1624 updates it for one word.
            let old = u32::from(u16::from_be_bytes([first, second]));
            let new = u32::from(u16::from_be_bytes([first, inner[1]]));
            let checksum = u32::from(u16::from_be_bytes([inner[10], inner[11]]));
            let mut sum = (!checksum & 0xffff) + (!old & 0xffff) + new;
            sum = (sum & 0xffff) + (sum >> 16);
            sum = (sum & 0xffff) + (sum >> 16);
            [inner[10], inner[11]] = (!(sum as u16)).to_be_bytes();
        }
    }
    count(DOWNLINK_PACKETS);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 11] = *b"Apache-2.0\0";
