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
// The most that `decap` reads: up to the data offset of the TCP header of an
// IPv6 packet, behind the longest GTP-U header that it takes.
const LINEAR: usize = ETH + IP + UDP + 16 + IPV6 + 13;
// The most that `decap` reads for a frame: up to the ports of an IPv6 packet.
const LINEAR_FRAME: usize = ETH + IP + UDP + 16 + ETH + IPV6 + 4;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
// The TPIDs of the 802.1Q C-TAG and S-TAG.
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88a8;
const VLAN: usize = 4;
// The shortest frame that the programs carry. `bpf_skb_adjust_room`, which
// gives a frame back to userspace, keeps an IPv4 header's length after the
// Ethernet header.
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
// PDU Session Container (TS 38.415).
const PSC: u8 = 0x85;

// Offsets in the GTP-U header (TS 29.281 §5.1). This one has the version, the
// protocol type and the E, S and PN flags.
const GTP_FLAGS: usize = 0;
const GTP_TYPE: usize = 1;
// The length of what follows the first 8 octets.
const GTP_LENGTH: usize = 2;
const GTP_TEID: usize = 4;
// The type of the first extension header, the last of the optional fields.
const GTP_NEXT_TYPE: usize = 11;
// The first extension header: its length in words of 4 octets, its contents,
// then the type of the next one.
const GTP_EXTENSION: usize = 12;

// Version 1, protocol type GTP.
const GTP_V1: u8 = 0x30;
// An extension header follows.
const GTP_E: u8 = 0x04;
// E, S and PN. Any of them brings all optional fields.
const GTP_OPTIONAL: u8 = 0x07;
// The mark of a packet that `encap` returns to userspace, through its TUN.
const TO_READER: u32 = u32::MAX;
// Lets the next TCX program or tc filter handle the packet. `TC_ACT_OK` would
// end the chain.
const NEXT: i32 = TC_ACT_UNSPEC;
// Interface index of a TUN to its state number. An element can be reused for
// another key while a program reads it, so the program must check that the
// state is the TUN's.
#[map]
static UPLINKS: HashMap<u32, u32> = HashMap::with_max_entries(SHORTCUTS, 0);

// Tunnel to the state number of its TUN. As with `UPLINKS`, the program must
// check that the state lists the tunnel.
#[map]
static DOWNLINKS: HashMap<DownlinkKey, u32> = HashMap::with_max_entries(SHORTCUTS, 0);

// States by number. A state never changes. For a change, the loader writes a
// new state, points `UPLINKS` and `DOWNLINKS` to it, and deletes the old one
// when no program can read it any more. So each packet sees one consistent
// state.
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

// A queue for each CPU that `steer` can use. The loader sizes it to the CPUs of
// the host.
#[map]
static CPUS: CpuMap = CpuMap::with_max_entries(1, 0);

// The number of CPUs that `steer` uses, then the CPUs in ascending order, as in
// an RPS mask. Sized by the loader.
#[map]
static TARGETS: Array<u32> = Array::with_max_entries(1, 0);

// The Ethernet address of each interface with `steer`, by index, in the first
// six octets. `steer` only decapsulates frames to this address. A promiscuous
// interface also receives frames for other hosts, which `decap` leaves to
// Linux.
#[map]
static N3_ADDRESSES: HashMap<u32, [u8; 8]> = HashMap::with_max_entries(64, 0);

// 1 while `steer` spreads packets over CPUs. The loader decides.
#[map]
static STEERING: Array<u32> = Array::with_max_entries(1, 0);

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

// The XDP metadata of a packet that `steer` decapsulated: [`DECAPSULATED`], the
// TUN's index and the flow hash, in host order. GRO only merges packets with
// equal metadata, so it keeps TUNs apart.
const META: usize = 12;
const DECAPSULATED: u32 = 0x4f58_4755;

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

// Mixes the four octets at `at` into `hash`.
#[inline(always)]
fn mix(hash: u32, octets: &[u8], at: usize) -> u32 {
    let word = u32::from_be_bytes([octets[at], octets[at + 1], octets[at + 2], octets[at + 3]]);
    (hash ^ word).wrapping_mul(0x9e37_79b1).rotate_left(13)
}

// Whether the TCP segment at `offset` has a payload. `length` includes its
// header. GRO cannot merge a pure ACK, so the stage would only delay it.
#[inline(always)]
fn has_payload(ctx: &impl Linear, offset: usize, length: u32) -> bool {
    at::<13>(ctx, offset).is_some_and(|tcp| length > u32::from(tcp[12] >> 4) * 4)
}

// Whether the header starts with two ports.
#[inline(always)]
fn has_ports(protocol: u8) -> bool {
    matches!(protocol, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_SCTP)
}

// Direct reads of the linear part of a packet.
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

// `None` if the linear part ends before `N` octets.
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
        // The shortcut ended after the packet left the TUN.
        return to_reader(&ctx, mark, false);
    };
    // SAFETY: a map value, valid for this run of the program.
    let Some(state) = state(unsafe { *number }).filter(|state| state.tun == mark) else {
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
    let local = u32::from_be_bytes(state.local);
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
    // Decapsulated by `steer`. SAFETY: the context is this program's packet.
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
    // Linux drops a frame for another host, and gives a tagged frame to its
    // VLAN interface.
    if protocol != u32::from(ETH_P_IP.to_be())
        || segments > 1
        || kind == PACKET_OTHERHOST
        || vlan != 0
    {
        return pass;
    }
    // Makes the headers linear if they are not.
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

// Checks the IPv4, UDP and GTP-U headers at `ETH`, in a frame of `length`
// octets. Returns the IPv4 total length and the ECN field.
//
// `None` leaves the G-PDU to Linux: its GTP-U length is wrong, which userspace
// reports, or its IPv4 header would not pass ip_rcv (checksum and total
// length). The UDP checksum is not checked, because a TCX program cannot know
// if Linux did, and one from this host may still be incomplete.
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

// Checks the inner packet at `offset`. `outer` is the ECN field of the G-PDU, and
// `number` the state number of the TUN. Returns whether the packet is IPv4,
// whether it is a TCP segment with a payload, and, if its ECN field changes (RFC
// 6040 §4.2), the first two octets of its header and the new second octet.
//
// `None` leaves these packets to userspace, where a caller of the endpoint may
// wait for them:
//
// - ICMP and ICMPv6 Echo Replies, and all fragments of ICMP messages.
// - Router Solicitations and Router Advertisements.
// - IPv6 packets with another extension header than Fragment, which could hide
//   one of these.
// - Packets that are not ECN-capable under Congestion Experienced, and packets of
//   an IP version that the TUN does not carry. Userspace drops and counts them.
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
                // Every fragment names the first header of its packet (RFC 8200
                // §4.5).
                44 => {
                    let next = at::<1>(ctx, offset + IPV6);
                    if next.is_none_or(|next| next[0] == IPPROTO_ICMPV6 || extension(next[0])) {
                        return None;
                    }
                }
                next if extension(next) => return None,
                IPPROTO_ICMPV6 => {
                    // Echo Reply, Router Solicitation, Router Advertisement (RFC
                    // 4443 §4.2, RFC 4861 §4.1 and §4.2).
                    let kind = at::<1>(ctx, offset + IPV6);
                    if kind.is_none_or(|kind| matches!(kind[0], 129 | 133 | 134)) {
                        return None;
                    }
                }
                _ => {}
            }
            let segment = u32::from(inner[4]) << 8 | u32::from(inner[5]);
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

// The G-PDU whose IPv4 header is at `ip`: the length of its GTP-U header, and
// its key in `DOWNLINKS`.
//
// It must have an IPv4 header without options, no fragmentation, the GTP-U
// port, and either no extension header or one PDU Session Container of one
// word. [`outer_rules`] checks the lengths and the checksum.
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

// As [`g_pdu`], for a tunnel with a shortcut. Returns the length of the GTP-U
// header, the TUN, and its state number.
#[inline(always)]
fn short_cut(ctx: &impl Linear, ip: usize) -> Option<(usize, u32, u32)> {
    let (gtp, key) = g_pdu(ctx, ip)?;
    // SAFETY: a map value, valid for this run of the program.
    let number = unsafe { *DOWNLINKS.get_ptr(&key)? };
    let state = state(number)?;
    // The element of `DOWNLINKS` may have been reused for another key.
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

// The most IPv6 extension headers that `key_of` skips.
const EXTENSIONS: usize = 4;

// The filter key of the IP packet at `ip`. `None` if the linear part ends
// before the headers, or if there are more than [`EXTENSIONS`] extension
// headers.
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

// As [`key_of`], into a `key` of zeros.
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
    // Skips the extension headers. AH and ESP are read by `transport` (RFC 8200
    // §4).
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

// Reads the ports or the SPI into `key`. `false` if the linear part ends before
// them.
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
        // The SPI is first in ESP (RFC 4303 §2), and after one word in AH (RFC 4302
        // §2).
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

// The flow hash of the IP packet at `inner`: its addresses, and the ports of
// TCP, UDP and SCTP. Without ports for all fragments, so that they share a CPU.
// Never 0, which RPS takes for no hash.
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

// The flow hash of a frame: that of its IP packet, or of its Ethernet
// addresses. Never 0.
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

// XDP on the network interface. Removes the IPv4, UDP and GTP-U headers of the
// G-PDUs of tunnels with a shortcut, by the rules of `decap`, and names the TUN
// in the metadata. `decap` then gives the packet to the TUN.
//
// While `STEERING` is on, a cpumap sends each packet to a CPU of `TARGETS` by
// its flow. A network card puts all G-PDUs of a peer on one queue, because they
// share their addresses and ports.
//
// A G-PDU keeps its headers, for `decap`, if it carries a frame, or if it stays
// on its CPU and `inner_checksum_holds` is false. A G-PDU whose headers are not
// in the first buffer passes.
#[xdp(frags)]
pub fn steer(ctx: XdpContext) -> u32 {
    let Some(found) = find(&ctx) else {
        return XDP_PASS;
    };
    let verdict = steered(found.hash);
    // Without a cpumap, the driver's verdict on the outer UDP checksum stays
    // with the packet.
    if found.size != 0
        && (verdict == XDP_REDIRECT || inner_checksum_holds(&ctx, found.size, found.ipv4))
    {
        decapsulate(&ctx, &found);
    }
    verdict
}

// A frame of a tunnel with a shortcut.
#[derive(Clone, Copy)]
struct Found {
    hash: u32,
    tun: u32,
    // The length of the outer headers to remove. 0 for a TAP's frame.
    size: usize,
    ipv4: bool,
    // If the ECN field changes: the first two octets of the inner header, and
    // the new second octet.
    marked: Option<([u8; 2], u8)>,
}

// Finds a G-PDU that `decap` would deliver, in an untagged frame to this
// interface's own address.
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

// Redirects to the CPU that RPS would pick for `hash` among `TARGETS`
// (reciprocal_scale) while `STEERING` is on. Otherwise `XDP_PASS`.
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

// Whether the outer headers can go before Linux makes the sk_buff on this CPU.
//
// After XDP, many drivers mark the packet CHECKSUM_UNNECESSARY because the card
// checked the outer UDP checksum: ixgbe, i40e, bnxt, mlx5, ice except on E830,
// and virtio_net if the host says so. Without the outer headers, Linux takes
// this for the inner checksum. So the inner checksum must be known to hold
// here. That is the case for a whole TCP segment or UDP datagram that fills the
// G-PDU exactly, without IPv4 options, and with a UDP length that fits, if one
// of these is true:
//
// - It is an IPv4 UDP datagram without a checksum.
// - The G-PDU has a UDP checksum, and the inner checksum holds whenever the
//   outer one does. The headers alone show this: the sum of the inner segment
//   is the negative of the sum of the pseudo-header and the headers before it
//   (RFC 1071). If the card did not check the outer checksum, Linux checks the
//   inner one.
//
// XDP cannot see the verdict of two drivers:
//
// - ice on E830 gives CHECKSUM_COMPLETE for the whole frame. Linux finds it
//   wrong, logs "hw csum failure" once, and checks the inner checksum itself.
//   One wrong checksum in 65,535 passes.
// - mlx5 and bnxt can set `csum_level` 1. Then the checksum of a UDP tunnel
//   inside the inner packet is not checked.
#[inline(always)]
fn inner_checksum_holds(ctx: &XdpContext, size: usize, ipv4: bool) -> bool {
    let Some(outer) = at::<{ IP + UDP }>(ctx, ETH) else {
        return false;
    };
    let offset = ETH + size;
    // Inner header length, protocol, total length, and the sums of the
    // pseudo-header's addresses and of the header.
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
        // Linux trims a datagram to its UDP length, and checks that length
        // (`__udp4_lib_rcv`, `udp6_csum_init`).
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

// The sum of the 16-bit words from `from` to `to`.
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

// Adds the carries back, to 16 bits (RFC 1071).
#[inline(always)]
fn fold(sum: u32) -> u32 {
    let sum = (sum & 0xffff) + (sum >> 16);
    (sum & 0xffff) + (sum >> 16)
}

// Removes the outer headers. Writes an Ethernet header with an all-zero
// destination, so that Linux drops the packet if `decap` does not take it, and
// the metadata. Some drivers have no room for metadata (ENA, gve, netvsc,
// vmxnet3). Their G-PDUs stay whole, for `decap`.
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
    // Never true, because `inner_rules` read the header. The verifier needs the
    // check.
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
