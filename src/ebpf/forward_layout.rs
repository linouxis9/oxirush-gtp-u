// Shared by the eBPF programs of a UPF (`forward.rs` includes this file) and their
// loader. All numbers of the maps start at 1, and 0 is none.

use super::{EthernetFilter, Filter};

// The most sources of all sessions. A session has two or three.
pub const SOURCES_MAX: u32 = 1 << 19;
pub const PEERS_MAX: u32 = 1 << 16;
pub const COUNTERS_MAX: u32 = 1 << 19;
pub const LIMITS_MAX: u32 = 1 << 19;
pub const RULES_MAX: u32 = 1 << 18;
// The most rules of a source, with the one for all other packets.
pub const RULES: u32 = 32;
// The most addresses of endpoints.
pub const HOSTS_MAX: u32 = 1 << 10;

// `Action::kind`. The programs leave the packets of the last one to userspace.
pub const DISCARD: u8 = 0;
pub const NETWORK: u8 = 1;
pub const TUNNEL: u8 = 2;
pub const LEAVE: u8 = 3;
// To a TAP.
pub const FRAMES: u8 = 4;
// That of the first of `RULE` that matches: `qfi` rules from the number `to`. The last
// one matches every packet. `class` is the program that reads them.
pub const BY_RULE: u8 = 5;
// `TUNNEL`, for the frames of an Ethernet session.
pub const TUNNEL_OF_FRAMES: u8 = 6;

// The indexes of `PROGRAMS`.
pub const CLASSIFY: u32 = 0;
pub const CLASSIFY_FRAME: u32 = 1;
pub const TAKE_RULE: u32 = 2;
pub const TAKE_RULE_AT_FAR_END: u32 = 3;
pub const PROGRAMS_LEN: u32 = 4;

// `Action::container`.
pub const KEEP: u8 = 0;
pub const REMOVE: u8 = 1;
pub const SET: u8 = 2;

// The key of `ADDRESSES`: an IPv4 address, or an IPv6 network of 64 bits, behind a
// device. Or a TAP, of version 0 without an address.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct AddressKey {
    pub device: u32,
    pub version: u32,
    pub address: [u8; 8],
}

// The key of `ROUTES`, the other networks behind a device.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct RouteKey {
    pub device: u32,
    pub version: u32,
    pub address: [u8; 16],
}

// The key of `TUNNELS6`: a tunnel of an IPv6 address, in network order.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct Tunnel6Key {
    pub local: [u8; 16],
    pub teid: [u8; 4],
}

// The bits of a [`RouteKey`] in front of the address.
pub const ROUTE_BITS: u32 = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Action {
    pub kind: u8,
    pub container: u8,
    // The QFI, with the RQI in bit 0x40.
    pub qfi: u8,
    // The outer Traffic Class, without ECN.
    pub class: u8,
    // An element of `PEERS`, or the interface index of a device.
    pub to: u32,
    pub teid: [u8; 4],
    pub counter: u32,
    // Elements of `LIMITS`, the first one first. 0 is none.
    pub limits: [u32; 2],
}

// The packets of one tunnel, or to one network behind a device.
//
// An element of `SOURCES` changes only while no program can read its number. In a
// source that they can read, only `merged` changes.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct SourceState {
    // Its key: another key can take an element of a hash map while a program reads
    // the number in it. For a device, the prefix length follows the key.
    pub key: [u8; 20],
    // The number of one source of the session, the same in all of them.
    pub session: u32,
    // An address of the UE and its IPv6 network, behind each device of the session.
    // Or 0.
    pub ipv4: [u8; 4],
    pub ipv6: [u8; 8],
    // When a merged datagram of the tunnel arrived last, or 0.
    pub merged: u32,
    pub action: Action,
}

// An element of `RULE`, which changes only while no program can read its number.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct Rule {
    // It names the source of the packet as its local end.
    pub filter: Filter,
    // A bit for each QoS flow that matches, or 0 for any packet.
    pub qfis: u64,
    pub action: Action,
}

// The Ethernet parts of the filters of a source, by the number of its first rule.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct FrameFilters {
    pub entry: [EthernetFilter; RULES as usize],
}

// The two ends of the tunnels to another node, in network order. An IPv4 address has
// the first 4 octets.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Peer {
    pub local: [u8; 16],
    pub address: [u8; 16],
    // Whether they are IPv6 addresses.
    pub ipv6: u32,
    // The sum of all halves that are the same in each G-PDU: of the IPv4 header, or of
    // what the UDP checksum covers over IPv6.
    pub sum: u32,
    // The interface that Linux routes to the peer through, and its MTU: 0 if it is
    // gone. The programs leave a longer G-PDU to userspace.
    pub interface: u32,
    pub mtu: u32,
}

// A virtual schedule, which userspace and the programs share: what the fields mean is
// in `src/forwarding/limit.rs`.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Limit {
    pub octet: u64,
    pub burst: u64,
    pub next: u64,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Usage {
    pub packets: u64,
    pub octets: u64,
}

// The indexes of `FLAGS`, whose elements are 0 or 1.
//
// `ROUTES` has had an IPv6 network of more than 64 bits, which can be a part of one
// in `ADDRESSES`.
pub const LONG_ROUTES: u32 = 0;
// Userspace has a session with addresses that the programs do not know.
pub const OTHER_SESSIONS: u32 = 1;
pub const FLAGS_LEN: u32 = 2;

// The indexes of `COUNTS`.
pub const FORWARDED: u32 = 0;
pub const DISCARDED: u32 = 1;
pub const WRONG_ADDRESS: u32 = 2;
pub const UNKNOWN_ADDRESS: u32 = 3;
// Packets that a helper failed to change after the outer headers were gone.
pub const LOST: u32 = 4;
pub const LIMITED: u32 = 5;
pub const COUNTS_LEN: u32 = 6;
