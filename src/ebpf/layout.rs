// What the eBPF programs (`programs.rs`, which includes this file) and
// their loader share: the map layouts and the counters. Both include the
// filters of `filter/matcher.rs` as `super::Filter` and
// `super::EthernetFilter`.

use super::{EthernetFilter, Filter};

/// The most short-cut TUNs, and the most short-cut tunnels.
pub const SHORTCUTS: u32 = 65536;
/// The most states of map `STATES`: one a short-cut TUN, and those that
/// wait to be deleted.
pub const STATE_NUMBERS: u32 = 2 * SHORTCUTS;
/// The most tunnels of a short-cut TUN: the 11 EPS bearers of a UE, of
/// identities 5 to 15.
pub const TUNNELS: usize = 11;
/// The most uplink filters of a short-cut TUN: twice the 16 that an SMF
/// may assume for a PDU session (TS 24.501 §6.4.1.2).
pub const FILTERS: usize = 32;
/// The bit of a TAP's frames: a TAP carries the Ethernet frames of a UE's
/// Ethernet session, a TUN IP packets. The key of a TAP in `UPLINKS`, the
/// mark of its frames at the stage and [`TunState::tun`] are its interface
/// with this bit, and so are the numbers of its states. An interface's
/// index is below it.
pub const FRAMES: u32 = 1 << 31;
/// The bits of a state's number whose TUN does not carry IPv4, or IPv6: a
/// session of one IP version has a TUN of that version alone. The programs
/// leave a packet of the other version to userspace, which drops it. They
/// are in the number, which the programs read before they need the state.
pub const NO_IPV4: u32 = 1 << 30;
pub const NO_IPV6: u32 = 1 << 29;
/// The tunnel of a [`Target`] that discards the packet.
pub const DISCARD: u8 = 0xff;
/// The QFI of a G-PDU without a PDU Session Container (S1-U).
pub const NO_CONTAINER: u8 = 0xff;

/// Where an uplink packet goes: the index of its tunnel in
/// [`TunState::tunnel`], or [`DISCARD`], and the QFI of its container, or
/// [`NO_CONTAINER`].
#[derive(Clone, Copy, PartialEq)]
#[repr(C)]
pub struct Target {
    pub tunnel: u8,
    pub qfi: u8,
}

/// A tunnel of a short-cut TUN.
#[derive(Clone, Copy, PartialEq)]
#[repr(C)]
pub struct Carried {
    /// The RAN node's TEID, in network order: its downlink goes into the
    /// TUN.
    pub local_teid: [u8; 4],
    /// The N3 address of the peer, in network order.
    pub peer: [u8; 4],
    /// The peer's TEID, in network order.
    pub teid: [u8; 4],
    /// The N3 interface that Linux routes to the peer through.
    pub n3: u32,
    /// Its MTU, which the loader follows: a longer G-PDU is left to the
    /// endpoint's socket, which fragments it.
    pub mtu: u16,
    pub padding: [u8; 2],
}

/// An uplink filter with its target.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct Entry {
    pub filter: Filter,
    pub target: Target,
    pub padding: [u8; 6],
}

/// A state of a short-cut TUN in map `STATES`: all that the programs read
/// of it. The loader never changes a state: a change of the TUN is a new
/// one.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct TunState {
    /// The TUN's interface, a TAP's with [`FRAMES`]: the mark of its
    /// packets at the stage, which the programs compare with the packet's.
    /// An element of `UPLINKS` read as another key took it names the state
    /// of another TUN.
    pub tun: u32,
    /// The N3 address of the RAN node, in network order.
    pub local: [u8; 4],
    /// The tunnels of `tunnel` and the entries of `entry` in use.
    pub tunnels: u8,
    pub filters: u8,
    /// The target of a packet that matches no entry.
    pub otherwise: Target,
    /// 1 where the uplink filters of a TAP have Ethernet components, which
    /// map `FRAME_FILTERS` holds by the state's number.
    pub ethernet: u8,
    pub padding: [u8; 3],
    pub tunnel: [Carried; TUNNELS],
    pub padding_entries: [u8; 4],
    /// The uplink filters, in the order of the walk.
    pub entry: [Entry; FILTERS],
}

/// The Ethernet components of the uplink filters of a TAP, in map
/// `FRAME_FILTERS` by the number of its state, which the loader writes
/// before the state and deletes with it: those of
/// [`TunState::entry`]`[i]` in `entry[i]`.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct FrameFilters {
    pub entry: [EthernetFilter; FILTERS],
}

/// The key of map `DOWNLINKS`, whose value is the number of the state of
/// the tunnel's TUN in map `STATES`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct DownlinkKey {
    /// The N3 address of the RAN node, in network order.
    pub local: [u8; 4],
    /// The RAN node's TEID, in network order.
    pub teid: [u8; 4],
}

// The indexes of per-CPU map `STATS`.
/// Packets encapsulated and sent out of N3.
pub const UPLINK_PACKETS: u32 = 0;
/// Packets too long for N3 once encapsulated, returned to the TUN's reader.
pub const UPLINK_OVERSIZED: u32 = 1;
/// Packets a program dropped: a helper failed.
pub const UPLINK_DROPS: u32 = 2;
/// Packets decapsulated and delivered to their TUN.
pub const DOWNLINK_PACKETS: u32 = 3;
/// Uplink packets that the filters of their TUN discard.
pub const UPLINK_DISCARDS: u32 = 4;
