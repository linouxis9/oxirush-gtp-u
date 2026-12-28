// What the eBPF programs do at their stage, a veth pair. The programs of the base
// station and of the UPF include this file, and each have a pair of their own.
//
// The near end has no checksum offload: Linux splits large segments and completes
// checksums in what is sent through it. It also merges the TCP packets that come
// back from the far end (GRO).

use aya_ebpf::bindings::bpf_adj_room_mode::BPF_ADJ_ROOM_MAC;
use aya_ebpf::bindings::{
    __sk_buff, BPF_F_ADJ_ROOM_DECAP_L3_IPV4, BPF_F_ADJ_ROOM_DECAP_L3_IPV6,
    BPF_F_ADJ_ROOM_FIXED_GSO, BPF_F_INGRESS, BPF_F_RECOMPUTE_CSUM, TC_ACT_SHOT, TC_ACT_UNSPEC,
};
use aya_ebpf::helpers::{bpf_redirect, bpf_set_hash, bpf_skb_change_head, bpf_skb_vlan_pop};
use aya_ebpf::programs::TcContext;

use super::layout::FRAMES;
use super::packet::*;

// The mark of a packet that the far end returns to userspace, through its TUN.
pub const TO_READER: u32 = u32::MAX;
// Set in the mark of a datagram that goes through the stage, with the index of the
// interface that received it. The far end returns it there with the index of the
// stage instead: the programs of another data path at this interface have another
// stage, and leave it.
pub const RETURN: u32 = 1 << 30;
// Set with [`RETURN`] if the datagram is a merged one, or a part of one.
const PARTS: u32 = 1 << 29;
// Lets the next TCX program or tc filter handle the packet. `TC_ACT_OK` would
// end the chain.
pub const NEXT: i32 = TC_ACT_UNSPEC;

// The most that `frame_to_tap` reads: up to the ports of an IPv6 packet.
const LINEAR_FRAME: usize = ETH + IP + UDP + 16 + ETH + IPV6 + 4;
// The shortest frame that the programs carry. `bpf_skb_adjust_room`, which gives a
// frame to its TAP or back to userspace, keeps an IPv4 header's length after the
// Ethernet header. Of an IPv6 packet it keeps an IPv6 header's length, unless it gets
// `BPF_F_ADJ_ROOM_DECAP_L3_IPV4`.
const SHORTEST_FRAME: usize = ETH + IP;

// The first octets of the source address of a packet that goes through the stage to
// be merged. The TUN's index follows.
const MERGED: [u8; 2] = [0x02, 0x00];

// Notes that a datagram arrived merged. `last` reads, and `set` writes, the time
// that belongs to its tunnel.
#[inline(always)]
pub fn keep_in_order(last: impl FnOnce() -> u32, set: impl FnOnce(u32)) {
    let now = period();
    // Writes once in each period: all CPUs read the state.
    if last() != now {
        set(now);
    }
}

// Whether a datagram arrived merged one or two seconds ago, or later.
#[inline(always)]
pub fn is_kept_in_order(last: impl FnOnce() -> u32, set: impl FnOnce(u32)) -> bool {
    let last = last();
    if last == 0 {
        return false;
    }
    if period().wrapping_sub(last) <= 1 {
        return true;
    }
    set(0);
    false
}

// Sends a datagram through the stage, which cuts a merged one as it cuts the
// large segments of a UE. The far end returns each part to the ingress of the
// interface, where the program sees it as if it had arrived alone. `flow` is the
// hash of the outer addresses and ports.
//
// A datagram that arrives alone must not overtake the parts of an earlier merged
// one. Linux gives the datagrams of an outer flow to the program in order, on one
// receive queue. The hash of this flow then takes them through the same CPUs. So
// the order holds, except:
//
// - For a peer that sends the packets of a tunnel from several ports: there was
//   no order.
// - Once for a tunnel whose datagram was not the first of a merged one: until that
//   datagram returns, the program does not know that it was there.
// - Once when the tunnel leaves the stage, a second or two after its last merged
//   datagram.
//
// Loopback: Linux would not accept the parts there, because their source address
// is one of this host. All these datagrams go to userspace, which keeps their
// order too.
#[inline(always)]
pub fn through_stage(
    skb: *mut __sk_buff,
    flow: impl FnOnce() -> u32,
    merged: bool,
    stage: impl FnOnce() -> u32,
) -> i32 {
    // SAFETY: the context's packet, and helpers.
    unsafe {
        let interface = (*skb).ifindex;
        if interface == LOOPBACK || interface >= PARTS {
            return NEXT;
        }
        // RPS takes no hash of 0.
        bpf_set_hash(skb, flow() | 1);
        (*skb).mark = RETURN | interface | if merged { PARTS } else { 0 };
        bpf_redirect(stage(), 0) as i32
    }
}

// Returns a datagram of `mark` to the interface that received it.
#[inline(always)]
pub fn return_datagram(skb: *mut __sk_buff, mark: u32, stage: u32) -> i32 {
    let interface = mark & !(RETURN | PARTS);
    // SAFETY: the context's packet, and a helper.
    unsafe {
        (*skb).mark = RETURN | mark & PARTS | stage;
        bpf_redirect(interface, u64::from(BPF_F_INGRESS)) as i32
    }
}

// Whether the stage returned this datagram, and whether it arrived merged. `None` for a
// merged one that a stage did not cut: a second time would not help.
#[inline(always)]
pub fn arrival(skb: *mut __sk_buff, stage: impl FnOnce() -> u32) -> Option<(bool, bool)> {
    // SAFETY: the context's packet.
    let (mark, merged) = unsafe { ((*skb).mark, (*skb).gso_segs > 1) };
    if mark < RETURN {
        return Some((false, merged));
    }
    let returned = mark & !PARTS == RETURN | stage();
    if returned {
        // SAFETY: the context's packet. The mark is not for Linux.
        unsafe { (*skb).mark = 0 };
    }
    (!merged).then_some((returned, returned && mark & PARTS != 0))
}

// The Ethernet header with which a TCP packet for `tun` goes to the far end, to be
// merged. GRO only merges packets with the same header, so the TUN's index in the
// source address keeps TUNs apart. The destination address is all zeros, so Linux
// drops a packet that `deliver_merged` did not take.
#[inline(always)]
fn merge_header(tun: u32, ipv4: bool) -> [u8; ETH] {
    let [a, b, c, d] = tun.to_be_bytes();
    let [e, f] = if ipv4 {
        ETH_P_IP.to_be_bytes()
    } else {
        ETH_P_IPV6.to_be_bytes()
    };
    [0, 0, 0, 0, 0, 0, MERGED[0], MERGED[1], a, b, c, d, e, f]
}

// Gives a merged TCP packet to the TUN whose index is in its source address. Linux
// never sends a frame with its destination address, all zeros.
#[inline(always)]
pub fn deliver_merged(ctx: &TcContext) -> i32 {
    let Some(header) = at::<ETH>(ctx, 0) else {
        return NEXT;
    };
    if header[..6] != [0; 6] || header[6..8] != MERGED {
        return NEXT;
    }
    let tun = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    // SAFETY: a helper.
    unsafe { bpf_redirect(tun, u64::from(BPF_F_INGRESS)) as i32 }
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

// Gives the packet of a G-PDU to its TUN. `size` is the length of the outer headers,
// `rules` what [`inner_rules`] returned, and `hash` the packet's [`flow_hash`].
#[inline(always)]
pub fn packet_to_tun(
    ctx: &TcContext,
    size: usize,
    (ipv4, tcp, marked): (bool, bool, Option<([u8; 2], u8)>),
    hash: u32,
    tun: u32,
    far: impl FnOnce() -> u32,
    forwarded: impl FnOnce(),
) -> i32 {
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
            return NEXT;
        }
    }
    let flags = u64::from(if ipv4 {
        BPF_F_ADJ_ROOM_DECAP_L3_IPV4
    } else {
        BPF_F_ADJ_ROOM_DECAP_L3_IPV6
    });
    if ctx.adjust_room(-(size as i32), BPF_ADJ_ROOM_MAC, flags).is_err() {
        return NEXT;
    }
    forwarded();
    // SAFETY: a helper. The hash of the G-PDU is that of its outer flow: all
    // of a UPF's downlink would go to one of the CPUs that the TUN's RPS
    // spreads over. RPS takes no hash of 0.
    unsafe { bpf_set_hash(ctx.skb.skb, hash) };
    let far = far();
    if tcp && far != 0 {
        // If the header cannot be written, the packet goes unmerged.
        let header = merge_header(tun, ipv4);
        if ctx.store(0, &header, 0).is_ok() {
            // SAFETY: a helper.
            return unsafe { bpf_redirect(far, 0) as i32 };
        }
    }
    receive(ctx, tun)
}

// Gives a packet at the egress of `tun` to the stage, as an Ethernet frame. `lost`
// counts a packet that a helper failed to change.
#[inline(always)]
pub fn packet_to_stage(
    ctx: &TcContext,
    tun: u32,
    stage: impl FnOnce() -> u32,
    lost: impl FnOnce(),
) -> i32 {
    let skb = ctx.skb.skb;
    // SAFETY: helpers on this program's packet. The first zeroes the header that it
    // adds, whose addresses no one reads.
    unsafe {
        // Linux does not allow every packet to grow. The helper left this one
        // unchanged, so userspace takes it.
        if bpf_skb_change_head(skb, ETH as u32, 0) != 0 {
            return NEXT;
        }
        // The EtherType is in network order already.
        if ctx.store(ETH - 2, &((*skb).protocol as u16), 0).is_err() {
            lost();
            return TC_ACT_SHOT as i32;
        }
        (*skb).mark = tun;
        bpf_redirect(stage(), 0) as i32
    }
}

// Returns a packet of `mark` from the far end to its TUN or TAP, for userspace: the
// programs there leave the mark [`TO_READER`]. A TUN drops the stage's header itself.
// For a TAP (`frames`), it is removed here.
#[inline(always)]
pub fn return_to_reader(ctx: &TcContext, mark: u32, frames: bool, lost: impl FnOnce()) -> i32 {
    if frames && !unstage(ctx) {
        lost();
        return TC_ACT_SHOT as i32;
    }
    // SAFETY: the context's packet, and a helper.
    unsafe {
        (*ctx.skb.skb).mark = TO_READER;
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
        ctx.adjust_room(-(ETH as i32), BPF_ADJ_ROOM_MAC, fixed)
            .is_ok()
            && ctx.store(0, &header, 0).is_ok()
    })
}

// Gives a frame at the egress of a TAP to the stage, behind another Ethernet header
// of type IPv4, which the helpers at the far end need. Linux can hold a VLAN tag
// beside the frame: it is written into the frame first. `carried` says whether the
// programs have the TAP with this mark, and `lost` counts a frame that a helper failed
// to change.
//
// These frames go to userspace: shorter than [`SHORTEST_FRAME`], with a tag
// both beside and in the frame, and large segments other than TCP.
#[inline(always)]
pub fn frame_to_stage(
    ctx: &TcContext,
    carried: impl FnOnce(&u32) -> bool,
    stage: impl FnOnce() -> u32,
    lost: impl FnOnce(),
) -> i32 {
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
    if mark == TO_READER || ctx.len() < SHORTEST_FRAME as u32 || !carried(&key) {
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
    if segment != 0 && !tcp_frame(ctx, protocol) {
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
        let tag = [
            (tag_protocol as u16).to_ne_bytes(),
            (control as u16).to_be_bytes(),
        ];
        written = at::<12>(ctx, room).copied().is_some_and(|addresses| {
            ctx.store(ETH, &addresses, 0).is_ok()
                && ctx.store(ETH + 12, &tag, 0).is_ok()
                // SAFETY: a helper on this program's packet, which here
                // only forgets the tag beside the frame: the frame's
                // protocol is no tag's.
                && unsafe { bpf_skb_vlan_pop(skb) } == 0
        });
    }
    if !written || ctx.store(ETH - 2, &ETH_P_IP.to_be_bytes(), 0).is_err() {
        lost();
        return TC_ACT_SHOT as i32;
    }
    // SAFETY: the context's packet, and a helper.
    unsafe {
        (*skb).mark = key;
        bpf_redirect(stage(), 0) as i32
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

// Gives the frame of a G-PDU to the ingress of its TAP. `size` is the length of
// the outer headers, `total` that of the G-PDU. No ECN field changes, and
// nothing is merged, because GRO could merge the frames of two TAPs. Frames
// shorter than [`SHORTEST_FRAME`], and G-PDUs with octets after them, go to
// userspace. `flags` are for the removal of the outer headers: see
// [`SHORTEST_FRAME`]. `passes` can refuse the frame.
#[inline(always)]
pub fn frame_to_tap(
    ctx: &TcContext,
    size: usize,
    total: u32,
    tap: u32,
    flags: u32,
    passes: impl FnOnce() -> bool,
    forwarded: impl FnOnce(),
) -> i32 {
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
    if !passes() {
        return TC_ACT_SHOT as i32;
    }
    // Writes the frame's Ethernet header over the outer one, then removes what
    // is between. If the helper fails, userspace takes the G-PDU: nobody reads
    // its Ethernet header any more.
    if ctx.store(0, &header, 0).is_err()
        || ctx
            .adjust_room(-((size + ETH) as i32), BPF_ADJ_ROOM_MAC, flags.into())
            .is_err()
    {
        return NEXT;
    }
    forwarded();
    // SAFETY: a helper.
    unsafe { bpf_set_hash(ctx.skb.skb, hash) };
    receive(ctx, tap)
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
