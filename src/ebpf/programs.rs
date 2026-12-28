//! The eBPF programs of the fast path. Userspace carries every packet that they
//! leave.
//!
//! The crate in `ebpf/` builds this file for the eBPF target. `ebpf/build.sh`
//! rebuilds `gtpu.o`, which the loader embeds.
#![no_std]
#![no_main]

use core::ptr;

use aya_ebpf::Global;
use aya_ebpf::bindings::bpf_adj_room_mode::BPF_ADJ_ROOM_MAC;
use aya_ebpf::bindings::{
    BPF_F_ADJ_ROOM_DECAP_L3_IPV4, BPF_F_ADJ_ROOM_DECAP_L3_IPV6,
    BPF_F_ADJ_ROOM_ENCAP_L3_IPV4, BPF_F_ADJ_ROOM_ENCAP_L4_UDP, BPF_F_ADJ_ROOM_FIXED_GSO,
    BPF_F_INGRESS, BPF_F_NO_PREALLOC, __sk_buff,
    TC_ACT_SHOT,
    BPF_F_RECOMPUTE_CSUM, TC_ACT_UNSPEC,
};
use aya_ebpf::helpers::{
    bpf_redirect, bpf_redirect_neigh, bpf_set_hash, bpf_skb_change_head, bpf_skb_change_type,
    bpf_skb_vlan_pop,
};
use aya_ebpf::macros::{classifier, map};
use aya_ebpf::maps::{HashMap, PerCpuArray, ProgramArray};
use aya_ebpf::programs::TcContext;

#[path = "layout.rs"]
mod layout;
use layout::*;
#[path = "../filter/matcher.rs"]
mod matcher;
#[path = "packet.rs"]
mod packet;
use packet::*;
#[path = "../psc.rs"]
mod psc;
#[path = "../tun/sources/key.rs"]
mod key;
use key::Source;
use matcher::{
    C_TAG, EthernetFilter, EthernetKey, Filter, HAS_ETHERTYPE, Key, S_TAG, TAGS,
};

// The most that `decap` reads for a frame: up to the ports of an IPv6 packet.
const LINEAR_FRAME: usize = ETH + IP + UDP + 16 + ETH + IPV6 + 4;
// The TPIDs of the 802.1Q C-TAG and S-TAG.
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88a8;
const VLAN: usize = 4;
// The shortest frame that the programs carry. `bpf_skb_adjust_room`, which
// gives a frame back to userspace, keeps an IPv4 header's length after the
// Ethernet header.
const SHORTEST_FRAME: usize = ETH + IP;


// The mark of a packet that `encap` returns to userspace, through its TUN.
const TO_READER: u32 = u32::MAX;
// Set in the mark of a datagram that `decap` sends through the stage, with the
// index of the interface that received it.
const RETURN: u32 = 1 << 30;
// Set with [`RETURN`] if the datagram is a merged one.
const PARTS: u32 = 1 << 29;
// The marks of a datagram that `encap` returns to the interface that received it:
// a part of a merged one, which the stage cut, and one that arrived alone.
const PART: u32 = u32::MAX - 1;
const ALONE: u32 = u32::MAX - 2;
// Lets the next TCX program or tc filter handle the packet. `TC_ACT_OK` would
// end the chain.
const NEXT: i32 = TC_ACT_UNSPEC;
// Interface index of a TUN to its state number. An element can be reused for
// another key while a program reads it, so the program must check that the
// state is the TUN's.
#[map]
static UPLINKS: HashMap<u32, u32> = HashMap::with_max_entries(SHORTCUTS, 0);

// A unique IPv4 owner in a VRF, or zero for an ambiguous address.
// A missing shortcut leaves the packet to its original TUN's reader.
#[map]
static IPV4_SOURCES: HashMap<Source, u32> =
    HashMap::with_max_entries(SHORTCUTS, BPF_F_NO_PREALLOC);

// Tunnel to the state number of its TUN. As with `UPLINKS`, the program must
// check that the state lists the tunnel.
#[map]
static DOWNLINKS: HashMap<DownlinkKey, u32> = HashMap::with_max_entries(SHORTCUTS, 0);

// States by number. For a change, the loader writes a new state, points `UPLINKS`
// and `DOWNLINKS` to it, and deletes the old one when no program can read it any
// more. So each packet sees one consistent state.
#[map]
static STATES: HashMap<u32, TunState> = HashMap::with_max_entries(STATE_NUMBERS, BPF_F_NO_PREALLOC);

// The Ethernet filters of a TAP, by state number, if `ethernet` is 1.
#[map]
static FRAME_FILTERS: HashMap<u32, FrameFilters> =
    HashMap::with_max_entries(STATE_NUMBERS, BPF_F_NO_PREALLOC);

// `encap_frame`, at 0.
#[map]
static FRAME_PROGRAMS: ProgramArray = ProgramArray::with_max_entries(1, 0);

// The keys of the current frame. A map, because they do not fit on the stack.
#[map]
static FRAME_KEYS: PerCpuArray<FrameKeys> = PerCpuArray::with_max_entries(1, 0);

#[repr(C)]
struct FrameKeys {
    ip: Key,
    ethernet: EthernetKey,
}

#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(UPLINK_DISCARDS + 1, 0);

// The near end of a veth pair without checksum offload: sending through it
// makes the kernel split the UE's large TCP segments and complete their
// checksums.
#[unsafe(no_mangle)]
static STAGE: Global<u32> = Global::new(0);

// The far end. `decap` sends TCP packets through it, so that the near end
// merges them (GRO) before `deliver` gives them to the TUN.
#[unsafe(no_mangle)]
static FAR: Global<u32> = Global::new(0);

// The first octets of the source address of a packet that `decap` sends through
// the stage. The TUN's index follows.
const MERGED: [u8; 2] = [0x02, 0x00];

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

// Egress of a TUN. Gives the packets of a TUN with a shortcut to the stage, as
// Ethernet frames. Others go to userspace, and so do packets of an IP version
// that the TUN does not carry.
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
        // Linux does not allow every packet to grow. The helper left this one
        // unchanged, so userspace takes it.
        if bpf_skb_change_head(skb, ETH as u32, 0) != 0 {
            return NEXT;
        }
        // The EtherType is in network order already.
        if ctx.store(ETH - 2, &((*skb).protocol as u16), 0).is_err() {
            count(UPLINK_DROPS);
            return TC_ACT_SHOT as i32;
        }
        (*skb).mark = tun;
        bpf_redirect(STAGE.load(), 0) as i32
    }
}

// Egress of a TAP. Gives the frames of a TAP with a shortcut to the stage,
// behind another Ethernet header of type IPv4, which the helpers of `encap`
// need. Linux can hold a VLAN tag beside the frame: it is written into the
// frame first.
//
// These frames go to userspace: shorter than [`SHORTEST_FRAME`], with a tag
// both beside and in the frame, and large segments other than TCP.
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
    // Linux segments these after this program. For UDP, the segmentation
    // completes the checksums, but the helper below moves the packet and not
    // the start of its checksum, so Linux would drop it. For TCP, the device
    // completes the checksum, and its start moves with the packet.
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
        // Moves the addresses four octets forward and puts the tag behind them.
        // `vlan_proto` is in network order, `vlan_tci` in host order.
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

// Whether TCP follows the Ethernet header. `protocol` is in network order.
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

// Returns the packet to its TUN or TAP, for userspace: `uplink` and
// `uplink_frame` ignore the mark [`TO_READER`]. A TUN drops the stage's header
// itself. For a TAP (`frames`), it is removed here.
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

// Removes the stage's header in front of a frame. The segments of a GSO frame
// must keep their length: otherwise, Linux would make each 14 octets longer,
// and refuse UDP. `false` if a helper failed, as for a GSO frame of neither TCP
// nor UDP.
#[inline(always)]
fn unstage(ctx: &TcContext) -> bool {
    at::<ETH>(ctx, ETH).copied().is_some_and(|header| {
        let fixed = u64::from(BPF_F_ADJ_ROOM_FIXED_GSO);
        ctx.adjust_room(-(ETH as i32), BPF_ADJ_ROOM_MAC, fixed).is_ok()
            && ctx.store(0, &header, 0).is_ok()
    })
}

// Ingress of the far end. Encapsulates the packet and sends it to the network.
// Passes a TAP's frame to `encap_frame`.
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
        // Sent by the stage itself.
        if mark == 0 {
            return TC_ACT_SHOT as i32;
        }
        if mark & RETURN != 0 {
            let interface = mark & !(RETURN | PARTS);
            // SAFETY: the context's packet, and a helper.
            return unsafe {
                (*skb).mark = if mark & PARTS != 0 { PART } else { ALONE };
                bpf_redirect(interface, u64::from(BPF_F_INGRESS)) as i32
            };
        }
        // The shortcut ended after the packet left the TUN.
        return to_reader(&ctx, mark, false);
    };
    // SAFETY: a map value, valid for this run of the program.
    let Some(ingress) = state(unsafe { *number }).filter(|state| state.tun == mark) else {
        return to_reader(&ctx, mark, false);
    };
    // Keep the original mark for every return to the reader. Classification
    // and encapsulation both use the selected session's current state.
    let Some(state) = by_source(&ctx, ingress) else {
        return to_reader(&ctx, mark, false);
    };
    // Without all headers, userspace classifies the packet with the same
    // filters.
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

// Resolve another owner only for an assigned TUN. Check its source as
// well as its index in case it moved or was replaced during the lookup.
#[inline(always)]
fn by_source(ctx: &TcContext, ingress: &'static TunState) -> Option<&'static TunState> {
    if ingress.source.table == 0 {
        return Some(ingress);
    }
    let ip = at::<IP>(ctx, ETH)?;
    let Some(source) = ingress.source.other(ip, ctx.len() - ETH as u32) else {
        return Some(ingress);
    };
    let Some(owner) = IPV4_SOURCES.get_ptr(&source) else {
        return Some(ingress);
    };
    // SAFETY: the source map has immutable values for the duration of a read.
    let tun = unsafe { *owner };
    if tun == 0 {
        return None;
    }
    let number = UPLINKS.get_ptr(&tun)?;
    // SAFETY: a map value valid for this run of the program. Check the
    // selected TUN before using it, as for the ingress.
    state(unsafe { *number }).filter(|state| state.tun == tun && state.source == source)
}

// As `encap`, for a TAP's frame. A program of its own, because it needs its own
// stack.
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

// Encapsulates the packet for `target` and sends it to the network.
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
    // Linux would segment a GSO frame as an IP packet: the helper only sets the
    // inner headers of an IP packet here, because `BPF_F_ADJ_ROOM_ENCAP_L2_ETH`
    // is for an Ethernet header that the helper adds. The stage has already
    // segmented what it carries, so this is not expected. SAFETY: the context's
    // packet.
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

    // The outer header copies the ECN field of the packet (RFC 6040 §4.1): the
    // last two bits of the IPv4 TOS octet or of the IPv6 traffic class. A frame
    // has none.
    let ecn = match at::<2>(ctx, ETH) {
        _ if frames => 0,
        Some(first) if first[0] >> 4 == 4 => u32::from(first[1] & 0b11),
        Some(first) => u32::from(first[1] >> 4 & 0b11),
        None => 0,
    };

    // Words of 32 bits, because the compiler would write an array of octets
    // twice, octet by octet.
    let local = u32::from_be_bytes(up.local);
    let peer = u32::from_be_bytes(up.peer);
    let ip = [
        // Version 4, five words, DSCP 0, and the ECN field.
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
    // TS 29.281 §5.1. With the E flag: the optional fields, and a container
    // with UL PDU SESSION INFORMATION and the QFI.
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
    // The helper refuses some packets and leaves them unchanged: those that
    // Linux does not allow to grow, and those that are already encapsulated,
    // for example in a VXLAN of the UE. Userspace takes them.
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

// Ingress of the network interface. Decapsulates the G-PDUs of tunnels with a
// shortcut, and gives the packets to their TUNs.
#[classifier]
pub fn decap(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    let pass = NEXT;
    // SAFETY: the context is this program's packet.
    let (protocol, segments, kind, vlan, mark) = unsafe {
        (
            (*skb).protocol,
            (*skb).gso_segs,
            (*skb).pkt_type,
            (*skb).vlan_present,
            (*skb).mark,
        )
    };
    // Linux drops a frame for another host, and gives a tagged frame to its
    // VLAN interface.
    if protocol != u32::from(ETH_P_IP.to_be()) || kind == PACKET_OTHERHOST || vlan != 0 {
        return pass;
    }
    let mut merged = segments > 1;
    let returned = mark == PART || mark == ALONE;
    if returned {
        // SAFETY: the context's packet. The mark is not for Linux.
        unsafe { (*skb).mark = 0 };
        // The stage did not cut it: a second time would not help.
        if merged {
            return pass;
        }
        merged = mark == PART;
    }
    // Makes the headers linear if they are not.
    let want = ctx.len().min(LINEAR as u32);
    if ctx.data() + want as usize > ctx.data_end() && ctx.pull_data(want).is_err() {
        return pass;
    }
    let Some(headers) = at::<HEADERS>(&ctx, 0) else {
        return pass;
    };
    let Some((gtp, key)) = g_pdu(headers) else {
        return pass;
    };
    let through_stage = || through_stage(skb, headers, merged);
    let Some((state, number)) = short_cut(&key) else {
        // Another datagram in a merged one can be of a tunnel with a shortcut.
        return if merged && !returned { through_stage() } else { pass };
    };
    if merged {
        keep_in_order(state, number);
    }
    if !returned && (merged || is_kept_in_order(state, number)) {
        return through_stage();
    }
    let tun = state.tun;
    let Some((total, outer)) = outer_rules(headers, ctx.len()) else {
        return pass;
    };
    if tun & FRAMES != 0 {
        return decap_frame(&ctx, IP + UDP + gtp, total, tun & !FRAMES);
    }
    let size = IP + UDP + gtp;
    let Some((ipv4, tcp, marked)) = inner_rules(&ctx, ETH + size, outer, number) else {
        return pass;
    };
    // The flow hash for the RPS of the TUN. Otherwise, Linux would dissect the
    // packet on this CPU, which carries the whole downlink of the peer.
    let Some(hash) = flow_hash(&ctx, ETH + size) else {
        return pass;
    };
    if let Some(([first, second], changed)) = marked {
        // The IPv4 checksum follows the TOS octet, so the sum of the header, which
        // is part of the card's sum, stays the same. IPv6 has no checksum: the
        // card's sum must be updated.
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
        // Through the stage, to be merged. GRO only merges packets with the same
        // Ethernet header, so the TUN's index in the source address keeps TUNs
        // apart. The destination address is all zeros, so Linux drops a packet that
        // `deliver` did not take. If the header cannot be written, the packet goes
        // unmerged.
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

// Notes that a datagram of this TUN arrived merged.
#[inline(always)]
fn keep_in_order(state: &TunState, number: u32) {
    let now = period();
    // Writes once in each period: all CPUs read the state.
    if last_merged(state) != now {
        set_last_merged(number, now);
    }
}

// Whether a datagram of this TUN arrived merged one or two seconds ago, or later.
#[inline(always)]
fn is_kept_in_order(state: &TunState, number: u32) -> bool {
    let last = last_merged(state);
    if last == 0 {
        return false;
    }
    if period().wrapping_sub(last) <= 1 {
        return true;
    }
    set_last_merged(number, 0);
    false
}

#[inline(always)]
fn last_merged(state: &TunState) -> u32 {
    // SAFETY: a field of a map value, which another CPU can write now.
    unsafe { (&raw const state.merged).read_volatile() }
}

#[inline(always)]
fn set_last_merged(number: u32, period: u32) {
    if let Some(state) = STATES.get_ptr_mut(&number) {
        // SAFETY: a field of a map value. The programs write and read it whole.
        unsafe { (&raw mut (*state).merged).write_volatile(period) };
    }
}

// Sends a datagram through the stage, which cuts a merged one as it cuts the
// large segments of a UE. `encap` returns each part to the ingress of the
// interface, where `decap` sees it as if it had arrived alone.
//
// A datagram that arrives alone must not overtake the parts of an earlier merged
// one. Linux gives the datagrams of an outer flow to `decap` in order, on one
// receive queue. The hash of this flow then takes them through the same CPUs. So
// the order holds, except:
//
// - For a peer that sends the packets of a tunnel from several ports: there was
//   no order.
// - Once for a TUN whose datagram was not the first of a merged one: until that
//   datagram returns, `decap` does not know that it was there.
// - Once when the TUN leaves the stage, a second or two after its last merged
//   datagram.
//
// Loopback: Linux would not accept the parts there, because their source address
// is one of this host. All these datagrams go to userspace, which keeps their
// order too.
#[inline(always)]
fn through_stage(skb: *mut __sk_buff, headers: &[u8; HEADERS], merged: bool) -> i32 {
    // SAFETY: the context's packet, and helpers.
    unsafe {
        let interface = (*skb).ifindex;
        if interface == LOOPBACK || interface >= PARTS {
            return NEXT;
        }
        // The addresses and the ports.
        let flow = mix(mix(mix(0, headers, ETH + 12), headers, ETH + 16), headers, ETH + IP);
        // RPS takes no hash of 0.
        bpf_set_hash(skb, flow | 1);
        (*skb).mark = RETURN | interface | if merged { PARTS } else { 0 };
        bpf_redirect(STAGE.load(), 0) as i32
    }
}

// Gives the packet to a TUN or TAP, whose RPS then picks a CPU.
//
// The packet still has the number of the queue that it arrived on. RPS would
// look for a TUN queue of this number, and do nothing if there is none. With 0,
// it uses the first queue of the TUN.
#[inline(always)]
fn receive(ctx: &TcContext, tun: u32) -> i32 {
    // SAFETY: the context is this program's packet, and a helper.
    unsafe {
        (*ctx.skb.skb).queue_mapping = 0;
        bpf_redirect(tun, u64::from(BPF_F_INGRESS)) as i32
    }
}

// Gives the frame of a G-PDU to the ingress of its TAP. `size` is the length of
// the outer headers, `total` that of the G-PDU. No ECN field changes, and
// nothing is merged, because GRO could merge the frames of two TAPs. Frames
// shorter than [`SHORTEST_FRAME`], and G-PDUs with octets after them, go to
// userspace.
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
    // Writes the frame's Ethernet header over the outer one, then removes what
    // is between. If the helper fails, userspace takes the G-PDU: nobody reads
    // its Ethernet header any more.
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

// Ingress of the near end. Gives the merged TCP packets of `decap` to the TUN
// whose index is in their source address. Linux never sends a frame with their
// destination address, all zeros.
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

// The state of the TUN that this tunnel has a shortcut to, and its number.
#[inline(always)]
fn short_cut(key: &DownlinkKey) -> Option<(&'static TunState, u32)> {
    // SAFETY: a map value, valid for this run of the program.
    let number = unsafe { *DOWNLINKS.get_ptr(key)? };
    let state = state(number)?;
    // The element of `DOWNLINKS` may have been reused for another key.
    let mut index = 0;
    while index < TUNNELS {
        if index >= usize::from(state.tunnels) {
            return None;
        }
        let tunnel = &state.tunnel[index];
        if tunnel.local_teid == key.teid && tunnel.local == key.local {
            return Some((state, number));
        }
        index += 1;
    }
    None
}

// The target of the packet at `ETH`: that of the first matching entry, or the
// default. `None` if its headers cannot be read here.
#[inline(always)]
fn classify(ctx: &TcContext, state: &TunState) -> Option<Target> {
    // Makes the headers linear if they are not.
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

// As [`classify`], for a frame. The IP filters compare the packet behind the
// tags, and the Ethernet filters are in `FRAME_FILTERS`.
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
            // `get`, because the compiler does not know in the closure that `index`
            // is in bounds, and would add a panic, which eBPF does not allow.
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

// Reads the addresses, the outermost C-TAG and S-TAG of the first [`TAGS`]
// tags, and the EtherType into `key`. Returns the offset behind the EtherType,
// or `None` if the linear part ends before it.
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


// The flow hash of a frame: that of its IP packet, or of its Ethernet
// addresses. Never 0.
#[inline(always)]
fn frame_hash(ctx: &TcContext, frame: usize) -> Option<u32> {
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

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 11] = *b"Apache-2.0\0";
