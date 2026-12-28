// What the eBPF programs do at their stage, a veth pair. The programs of the base
// station and of the UPF include this file, and each have a pair of their own.
//
// The near end has no checksum offload: Linux splits large segments and completes
// checksums in what is sent through it. It also merges the TCP packets that come
// back from the far end (GRO).

use aya_ebpf::bindings::bpf_adj_room_mode::BPF_ADJ_ROOM_MAC;
use aya_ebpf::bindings::{__sk_buff, BPF_F_ADJ_ROOM_FIXED_GSO, BPF_F_INGRESS, TC_ACT_UNSPEC};
use aya_ebpf::helpers::{bpf_redirect, bpf_set_hash};
use aya_ebpf::programs::TcContext;

use super::packet::*;

// The mark of a packet that the far end returns to userspace, through its TUN.
pub const TO_READER: u32 = u32::MAX;
// Set in the mark of a datagram that goes through the stage, with the index of the
// interface that received it.
pub const RETURN: u32 = 1 << 30;
// Set with [`RETURN`] if the datagram is a merged one.
pub const PARTS: u32 = 1 << 29;
// The marks of a datagram that the far end returns to the interface that received
// it: a part of a merged one, which the stage cut, and one that arrived alone.
pub const PART: u32 = u32::MAX - 1;
pub const ALONE: u32 = u32::MAX - 2;
// Lets the next TCX program or tc filter handle the packet. `TC_ACT_OK` would
// end the chain.
pub const NEXT: i32 = TC_ACT_UNSPEC;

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
pub fn return_datagram(skb: *mut __sk_buff, mark: u32) -> i32 {
    let interface = mark & !(RETURN | PARTS);
    // SAFETY: the context's packet, and a helper.
    unsafe {
        (*skb).mark = if mark & PARTS != 0 { PART } else { ALONE };
        bpf_redirect(interface, u64::from(BPF_F_INGRESS)) as i32
    }
}

// The Ethernet header with which a TCP packet for `tun` goes to the far end, to be
// merged. GRO only merges packets with the same header, so the TUN's index in the
// source address keeps TUNs apart. The destination address is all zeros, so Linux
// drops a packet that `deliver_merged` did not take.
#[inline(always)]
pub fn merge_header(tun: u32, ipv4: bool) -> [u8; ETH] {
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
pub fn receive(ctx: &TcContext, tun: u32) -> i32 {
    // SAFETY: the context is this program's packet, and a helper.
    unsafe {
        (*ctx.skb.skb).queue_mapping = 0;
        bpf_redirect(tun, u64::from(BPF_F_INGRESS)) as i32
    }
}

// Removes the stage's header in front of a frame. The segments of a GSO frame
// must keep their length: otherwise, Linux would make each 14 octets longer,
// and refuse UDP. `false` if a helper failed, as for a GSO frame of neither TCP
// nor UDP.
#[inline(always)]
pub fn unstage(ctx: &TcContext) -> bool {
    at::<ETH>(ctx, ETH).copied().is_some_and(|header| {
        let fixed = u64::from(BPF_F_ADJ_ROOM_FIXED_GSO);
        ctx.adjust_room(-(ETH as i32), BPF_ADJ_ROOM_MAC, fixed)
            .is_ok()
            && ctx.store(0, &header, 0).is_ok()
    })
}
