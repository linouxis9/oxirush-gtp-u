// Shared by the eBPF programs (`programs.rs` includes this file) and their
// loader. Both provide the filters of `filter/matcher.rs` as `super::Filter`
// and `super::EthernetFilter`.

use super::{EthernetFilter, Filter, Source};

// The largest number of TUNs with a shortcut, and of tunnels.
pub const SHORTCUTS: u32 = 65536;
// One state per TUN, and as many that wait for their deletion.
pub const STATE_NUMBERS: u32 = 2 * SHORTCUTS;
// The EPS bearer identities 5 to 15.
pub const TUNNELS: usize = 11;
// Twice the 16 that an SMF may assume for a PDU session (TS 24.501 §6.4.1.2).
pub const FILTERS: usize = 32;
// Set for a TAP in its key in `UPLINKS`, in the mark of its frames at the
// stage, in [`TunState::tun`] and in its state numbers. Interface indexes are
// smaller.
pub const FRAMES: u32 = 1 << 31;
// Set in the state numbers of a TUN that does not carry IPv4 or IPv6. The
// programs leave such packets to userspace, which drops them. They read the
// number before the state.
pub const NO_IPV4: u32 = 1 << 30;
pub const NO_IPV6: u32 = 1 << 29;
// Set in the state numbers of a TUN whose Echo Replies and fragments of ICMP
// messages the programs carry.
pub const ECHO_REPLIES: u32 = 1 << 28;
// The tunnel index of a [`Target`] that discards the packet.
pub const DISCARD: u8 = 0xff;
// The QFI of a G-PDU without a PDU Session Container.
pub const NO_CONTAINER: u8 = 0xff;

// The tunnel of an uplink packet, as an index of [`TunState::tunnel`] or
// [`DISCARD`], and the QFI or [`NO_CONTAINER`].
#[derive(Clone, Copy, PartialEq)]
#[repr(C)]
pub struct Target {
    pub tunnel: u8,
    pub qfi: u8,
}

#[derive(Clone, Copy, PartialEq)]
#[repr(C)]
pub struct Carried {
    // The endpoint's address, in network order, as the fields below.
    pub local: [u8; 4],
    pub local_teid: [u8; 4],
    pub peer: [u8; 4],
    pub teid: [u8; 4],
    // The interface that Linux routes to the peer through.
    pub n3: u32,
    // The MTU of `n3`. The endpoint's socket sends longer G-PDUs, in fragments.
    pub mtu: u16,
    pub padding: [u8; 2],
}

#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct Entry {
    pub filter: Filter,
    pub target: Target,
    pub padding: [u8; 6],
}

// All that the programs know about a TUN, in `STATES`. A change of the TUN
// writes a new state. In the old one, only `merged` changes.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct TunState {
    // The interface index, with [`FRAMES`] for a TAP. The programs compare it
    // with the packet's mark, because an element of `UPLINKS` can be reused for
    // another TUN while they read it.
    pub tun: u32,
    // How many elements of `tunnel` and `entry` are in use.
    pub tunnels: u8,
    pub filters: u8,
    // For a packet that matches no entry.
    pub otherwise: Target,
    // 1 if `FRAME_FILTERS` has Ethernet filters for this state.
    pub ethernet: u8,
    pub padding: [u8; 3],
    // When `decap` last saw a merged datagram of this TUN, or 0. For a while
    // after it, all datagrams of the TUN go through the stage, to stay in order.
    pub merged: u32,
    // Source ownership is confined to this VRF. Table zero opts out.
    pub source: Source,
    pub tunnel: [Carried; TUNNELS],
    // In order of evaluation.
    pub entry: [Entry; FILTERS],
}

// The Ethernet parts of a TAP's filters: `entry[i]` belongs to
// [`TunState::entry`]`[i]`. In `FRAME_FILTERS`, by state number. Written before
// the state, and deleted with it.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct FrameFilters {
    pub entry: [EthernetFilter; FILTERS],
}

// The key of `DOWNLINKS`. The value is a state number.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct DownlinkKey {
    // The endpoint's address, in network order.
    pub local: [u8; 4],
    // The endpoint's TEID, in network order.
    pub teid: [u8; 4],
}

// The indexes of per-CPU map `STATS`.
// Uplink packets sent.
pub const UPLINK_PACKETS: u32 = 0;
// Uplink packets too long for the MTU, returned to userspace.
pub const UPLINK_OVERSIZED: u32 = 1;
// Packets dropped because a helper failed.
pub const UPLINK_DROPS: u32 = 2;
// Downlink packets given to their TUN.
pub const DOWNLINK_PACKETS: u32 = 3;
// Uplink packets that the filters discard.
pub const UPLINK_DISCARDS: u32 = 4;
