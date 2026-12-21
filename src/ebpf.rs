//! The eBPF fast path of a gNB's or an eNB's tunnels: TCX programs that carry
//! the packets of a tunnel between its TUN and the network, in the kernel,
//! and the frames of an Ethernet session's TAP.
//!
//! [`FastPath`] knows nothing of an [`Endpoint`](crate::Endpoint): the
//! program drives it with what it gave the endpoint. [`FastPath::add_tun`]
//! puts a TUN on the fast path, once, and [`FastPath::shortcut`] gives it
//! its tunnels and the classes of its uplink ([`Shortcut`]), after
//! `install`, again after each `install` that changes a tunnel's remote end
//! or QFI, and at each change of the UE's QoS rules or TFTs. [`FastPath::end_shortcut`] leaves
//! the tunnels to userspace again, before the endpoint removes them, and
//! [`FastPath::remove_tun`] takes the TUN off the fast path before it closes.
//! What the programs leave alone still goes through userspace, the
//! endpoint's socket and the TUN's reader, which classes it by the same
//! short-cut once [`Endpoint::shortcut`](crate::Endpoint::shortcut) has it:
//! give the endpoint each short-cut too, the first before the TUN.
//!
//! [`BoundSockets`] binds the sockets of a program, and of its children, to
//! a TUN or to the VRF of TUNs, so that a program that knows nothing of
//! them sends through a tunnel, or spreads them over the TUNs or the VRFs of
//! several tunnels, in turn.
//!
//! ```no_run
//! use oxirush_gtp_u::ebpf::FastPath;
//! use oxirush_gtp_u::shortcut::Shortcut;
//! use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
//! use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> std::io::Result<()> {
//! let local = "192.0.2.1:2152".parse().unwrap();
//! let (gnb, _received) = Endpoint::bind(local).await?;
//! let fast_path = FastPath::load()?;
//!
//! let remote = RemoteTunnel::new("192.0.2.2:2152".parse().unwrap(), 0x1001);
//! let teid = gnb.install(1, 5, remote, Some(9), Payload::Ip)?;
//! let routing = Routing::UePolicy {
//!     addresses: Addresses::ipv4("10.45.0.2".parse().unwrap()),
//!     table: 100,
//!     priority: 100,
//! };
//! let shortcut = Shortcut::one(local, teid, remote, Some(9));
//! gnb.shortcut(1, 5, &shortcut)?;
//! let tun = gnb.attach_tun(1, 5, TunConfig::new("ue0", routing))?;
//! fast_path.add_tun(tun)?;
//! fast_path.shortcut(tun, &shortcut)?;
//!
//! // When the tunnel goes: its short-cut and its TUN first
//! fast_path.end_shortcut(tun);
//! fast_path.remove_tun(tun);
//! gnb.remove(1, 5);
//! # Ok(())
//! # }
//! ```
//!
//! It needs Linux 6.6 (TCX), `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_ADMIN`.
//! [TUNING.md](https://github.com/linouxis9/oxirush-gtp-u/blob/master/TUNING.md)
//! says what it sets of the host, and what a user may set for more packets
//! a second or a lower latency.
//!
//! # The programs
//!
//! [`FastPath::load`] loads four TCX programs:
//!
//! - `uplink`, at the egress of a TUN, hands the IPv4 and IPv6 packets of a
//!   short-cut tunnel to the stage. The stage is a veth pair without checksum offload,
//!   so that Linux splits the large segments of the UE's TCP stack and
//!   completes their checksums before the encapsulation. It has the largest
//!   MTU: whatever a TUN lets through crosses it.
//! - `encap`, at the far end of the stage, classes the packet by the
//!   filters of its TUN, as
//!   [`FilterList::uplink`](crate::filter::FilterList::uplink) does, into a
//!   tunnel with a QFI, or discards it. It writes the IPv4, UDP and GTP-U
//!   headers, with the PDU Session Container of an N3 tunnel, and sends the
//!   G-PDU out of the N3 interface. The G-PDU is the one the codec encodes.
//!   Its IPv4 header has DSCP 0, a TTL of 64, Don't Fragment and an
//!   identification of 0, and its UDP header port 2152 at both ends, as
//!   what the endpoint's socket sends but for the identification; its mark
//!   is 0 as theirs, whatever the inner packet's. Its ECN field is the inner
//!   packet's, as RFC 6040 §4.1 has a tunnel copy it, as the endpoint's
//!   socket does. Its UDP checksum is 0,
//!   where the socket's has one: IPv4 allows it, and TS 29.281 §4.4.2.0
//!   asks for a checksum over IPv6 only.
//! - `decap`, at the ingress of the N3 interface, delivers the G-PDUs of
//!   short-cut tunnels to their TUN, and the packets that `steer`
//!   decapsulated, by their metadata. It checks their IPv4 header as Linux
//!   does before it delivers a datagram, its checksum and its total length,
//!   and leaves to Linux one that Linux drops. It leaves to Linux a frame
//!   for another host's address, which a promiscuous interface receives,
//!   and a frame of a VLAN, which Linux gives the VLAN's interface. A
//!   G-PDU marked Congestion Experienced passes the mark down to an inner
//!   packet that is ECN-capable, ECT(0) or ECT(1), and a G-PDU of ECT(1)
//!   makes an ECT(0) packet ECT(1), as RFC 6040 §4.2 has a tunnel do, and
//!   the endpoint in userspace does too. It leaves to
//!   userspace an inner packet that is not ECN-capable, which the endpoint
//!   drops. It does not check the UDP
//!   checksum, which a TCX program cannot: it is not told whether Linux or
//!   the network card checked it, and that of a G-PDU from a socket of the
//!   same host, on loopback or a veth, is still to be completed there. The
//!   inner packet's own checksums are checked where it is delivered:
//!   removing the headers takes off a card's verdict on the outer one. It
//!   sends a TCP segment with a payload, but for an IPv4 fragment, through
//!   the stage the other way, from its far end to its near end, where Linux merges the
//!   segments of a flow as it merges what a network card receives (GRO):
//!   the UE's TCP stack then takes one large segment where it took many.
//!   The near end merges on a queue for each CPU, and the far end has no
//!   TSO, without which a veth merges nothing. The TUN's index, which the
//!   packet carries in its Ethernet source address, keeps the flows of two
//!   TUNs apart. Where Linux refuses these settings, `load` warns, and the
//!   TCP packets go to their TUN as they come.
//! - `deliver`, at the ingress of the stage's near end, sends what `decap`
//!   sent through the stage, merged, to its TUN: a frame whose destination
//!   address is all zeros and whose source address is `02:00` and the TUN's
//!   index. The stage's ends have the addresses `02:01:00:00:00:01` and
//!   `…:02` and no ARP, so that no frame of their own is taken for one of
//!   `decap`.
//! - `steer`, XDP in driver mode on an N3 interface whose driver runs it,
//!   decapsulates each G-PDU of a short-cut tunnel to the interface's own
//!   address by the rules of `decap`, marks its inner packet as `decap`
//!   does, and leaves that packet behind an Ethernet header whose
//!   destination address is all zeros, after metadata that name its TUN.
//!   Linux makes the packet's sk_buff, and merges the TCP segments of a
//!   flow (GRO) where a network card receives them: the UE's TCP stack then
//!   takes one large segment where it took many, without the stage. A
//!   driver that gives XDP no room for metadata, as ENA, gve, netvsc and
//!   vmxnet3, keeps the G-PDU whole, for `decap`. On the CPU that received
//!   it, a G-PDU loses its headers only where no checksum of its inner
//!   packet can go unchecked: a driver gives the sk_buff the card's verdict
//!   on the G-PDU's UDP checksum (CHECKSUM_UNNECESSARY, as ixgbe, i40e,
//!   bnxt, mlx5 and ice but on E830 do after XDP, and virtio_net where the
//!   host marks the data valid), which Linux would take for the inner TCP
//!   or UDP checksum. So `steer` decapsulates there a TCP segment or a UDP
//!   datagram, of the UDP length of its IP payload, whose own checksum
//!   holds where the G-PDU's does, which the headers alone say (RFC 1071),
//!   and an IPv4 UDP datagram without a checksum; it leaves any other G-PDU
//!   whole, for `decap`, which takes the verdict off as it removes the
//!   headers. While the CPU that runs `decap` does not keep up, `steer`
//!   hands each G-PDU to a CPU by the flow that it carries (a cpumap),
//!   where Linux makes its sk_buff and `decap` runs. The G-PDUs of a UPF
//!   share their addresses and ports, so a network card puts them on one
//!   queue, whose CPU would otherwise run `decap` for all of them. `steer`
//!   picks the CPU by the hash that `decap` gives the packet, among two
//!   CPUs after the first of N3's receive interrupts, as RPS picks one. A
//!   thread of the loader turns that on and off once a second
//!   ([`Options::steer_downlink`]). A veth, whose XDP in driver mode would
//!   lose the partial checksums of the packets of this host, a bond, whose
//!   slaves would run `steer` under their own indexes, for which it has no
//!   address, and an interface without a driver, as loopback, have no
//!   `steer`. No helper gives XDP the driver's verdict on a checksum, so
//!   two drivers' verdicts fall outside the rule above:
//!   - ice on E830, whose generic checksum gives CHECKSUM_COMPLETE, the
//!     card's sum of the frame: after `steer` that sum still covers the
//!     removed headers, so Linux finds it wrong, logs "hw csum failure"
//!     once, and checks the inner checksum itself, at the cost of that
//!     check for each G-PDU. A wrong inner checksum whose error is the
//!     negative of the removed headers' sum passes, about one in 65,535;
//!   - a driver that marks a tunnel's inner checksum checked as well,
//!     `csum_level` 1, as mlx5 and bnxt do for the tunnels that their cards
//!     recognize: after `steer` that level covers one checksum past the
//!     inner one, which the card did not check, where the inner packet is
//!     itself a UDP tunnel with a checksum (VXLAN, or GTP-U in GTP-U).
//!
//! The N3 interface of a tunnel is the one Linux routes it through, from the
//! endpoint's address to the peer's: the loopback interface for a peer on the
//! same host. The first `shortcut` through an interface has `decap` attached
//! to it on a thread of its own, which blocks for milliseconds: until it is
//! there, the downlink through that interface goes through userspace;
//! `steer` comes after `decap`, on the same thread.
//! `add_tun` returns at once, and a thread of the fast path attaches
//! `uplink` to the TUNs, one after another in their order: Linux waits for
//! RCU readers in each attach while it holds RTNL. Until a TUN has it, the
//! TUN's reader takes its uplink, while `decap` carries its downlink
//! ([`FastPathStats::uplinks_waiting`]). Neither attach holds what
//! `shortcut` and `end_shortcut` wait for, so a task that short-cuts tunnels
//! never waits for a program being attached.
//!
//! The programs leave to userspace: other messages than G-PDUs, unknown
//! TEIDs, extension headers other than one PDU Session Container, fragmented
//! G-PDUs, inner packets that are neither IPv4 nor IPv6, G-PDUs longer than
//! the MTU of N3 (the socket fragments them), and ICMP and ICMPv6 Echo
//! Replies, which a caller that pings through the endpoint expects on its
//! receiver. In the uplink they leave a packet that Linux does not let them
//! make longer: one that is not segmented and is longer than about 16 KiB
//! (`BPF_SKB_MAX_LEN` less the headers), or one that Linux marks as
//! encapsulated already, as some packets of a VXLAN or GRE tunnel that the
//! UE runs over its session are. In IPv6 they leave Router Solicitations and Advertisements
//! too, which a caller that asks for a prefix expects, and an inner packet
//! with an extension header (RFC 8200 §4), behind which one of them may be.
//! A fragment is left only when it is a part of an ICMP or ICMPv6 message,
//! which a caller reassembles to read ([`ip::Reassembly`](crate::ip::Reassembly)),
//! or of an IPv6 packet that begins with an extension header: the others go
//! to the TUN, where Linux reassembles them. What the programs leave also goes on to
//! the interface's other TCX programs and tc filters (`TC_ACT_UNSPEC`), so
//! several fast paths or other tools can share an N3 interface.
//! [`FastPath::stats`] counts the packets carried, returned as too long and
//! dropped.
//!
//! A TAP of an Ethernet session goes on the fast path as a TUN does, and its
//! G-PDUs carry its frames whole. A VLAN tag that Linux holds beside a
//! frame, as a VLAN device on the TAP sends it, goes into the frame.
//! `encap` classes a frame by the components of IP and of Ethernet, as
//! [`FilterList::uplink_frame`](crate::filter::FilterList::uplink_frame)
//! does. A frame shorter than 34 octets goes to the TAP's reader, and so do
//! the segments of a datagram of UDP GSO: through a TAP, which has no
//! checksum offload, Linux loses their checksum when a program makes room
//! in front of them. The programs merge no TCP of a TAP's downlink (GRO),
//! since the frames of two TAPs may share the header by which GRO merges,
//! and give a frame's G-PDU no ECN field.
//!
//! # What it needs and leaves
//!
//! The endpoint must be bound to an IPv4 address and port 2152, and a
//! tunnel's peer must be IPv4 on port 2152 too. An N3 interface where Linux
//! merges the UDP datagrams of a flow (`rx-gro-list`) gets no `decap`, and
//! a warning says so: the G-PDUs of a peer share their addresses and ports,
//! and `decap` would leave to userspace what Linux merged. The endpoint's
//! socket does not ask for such merges (`UDP_GRO`) either.
//!
//! Everything happens in the network namespace `load` was called in. `load`
//! fails without TCX or the capabilities and then leaves nothing behind. The programs' links go with
//! the process, whatever ends it. The stage, `oxs` with eight hexadecimal
//! digits, outlives a killed process; the next `load` in that namespace
//! removes it, as an `oxs` veth that is up and whose far end has the alias
//! `oxirush-gtp-u fast path stage` and no program left.
//!
//! The programs read a state of each short-cut TUN: its tunnels, its
//! filters and its own interface. The loader writes a state once and never
//! changes it: a change of the TUN is a new state, which the TUN's map entry
//! and those of its tunnels then name, so that a packet reads one state,
//! whole. A program checks that the state it found is its TUN's, and lists
//! the tunnel of a G-PDU: an element of a hash map that a program still
//! reads may be given to another key at once. A thread of `load` deletes
//! the former states once no program may read them: it makes Linux wait
//! for the programs that run, by an update of an array of maps of its own,
//! once for all the states retired meanwhile, and at most once every 10 ms,
//! as Linux interrupts every CPU for it (`synchronize_rcu_expedited`). A
//! short-cut never waits for it.
//!
//! `load` starts a thread that follows the MTU of the N3 interfaces, which
//! Linux announces over rtnetlink, and writes it into the short-cuts: a
//! program cannot read it but through a helper that is for GPL programs
//! alone, and the programs are Apache-2.0. It follows the Ethernet address
//! of an N3 interface of `steer` too, for which `steer` decapsulates. The
//! thread ends within a second of the last clone of the fast path. When it
//! loses the announcements it asks for each N3 interface again, and when
//! its socket fails it takes another, once a second at most: a second
//! failure within the second ends it, with a warning, and
//! [`FastPath::follows_mtus`] then has the error. From then on the
//! short-cuts keep the MTU that they have, and `steer` the address.
//!
//! # The CPUs of the downlink
//!
//! Two steps carry a downlink packet, each on a CPU of its own:
//!
//! 1. Decapsulation runs on the CPU that takes the interrupts of the
//!    receive queue of N3 on which the G-PDU arrived. A card with several
//!    queues picks one by the outer addresses and ports, so all G-PDUs from
//!    one port of a peer use one queue and one CPU. `steer` can give this
//!    step two CPUs more ([`Options::steer_downlink`]).
//! 2. The receive path of the UE's IP packet, up to the program's socket,
//!    runs on a CPU that Linux picks by the packet's own flow (RPS). A flow
//!    keeps its CPU, and so its order. The flows of a TUN use every CPU
//!    that the thread which called `load` and `add_tun` may use, without
//!    another limit. The number of queues of N3 or of the TUN does not
//!    change this.
//!
//! RPS is on where the process may write `rps_cpus`, as root may: `load`
//! and `add_tun` do so. Otherwise the devices are made with it, while
//! `net.core.rps_default_mask` has these CPUs for a moment: the TUNs that
//! this process makes after `load`, but not one that another program made.
//! Where Linux refuses both, `load` warns, and the CPU of the first step
//! does the second one too. A process that is killed at that moment leaves
//! `net.core.rps_default_mask` set.
//!
//! # The object
//!
//! The programs' source is `src/ebpf/programs.rs` and their object
//! `src/ebpf/gtpu.o`, and those of [`BoundSockets`] `src/ebpf/sockets.rs`
//! and `src/ebpf/sockets.o`: building the crate needs no nightly toolchain
//! and no eBPF linker. `ebpf/build.sh` rebuilds the objects, with the nightly
//! toolchain that `ebpf/rust-toolchain.toml` pins, `rust-src` and
//! `bpf-linker`; CI rebuilds them the same way with bpf-linker 0.11.1 and
//! fails when one differs from the committed one. The published crate has
//! these files too: in a copy of it, `ebpf/build.sh` rebuilds the objects
//! that it ships.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::CStr;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use aya::maps::{
    Array, ArrayOfMaps, CpuMap, HashMap as Map, IterableMap, Map as AnyMap, MapData, PerCpuArray,
    ProgramArray,
};
use aya::programs::tc::{SchedClassifierLinkId, TcAttachOptions};
use aya::programs::{LinkOrder, SchedClassifier, TcAttachType, Xdp, XdpMode};
use aya::{Ebpf, EbpfLoader, Pod};

use crate::RemoteTunnel;
use crate::filter::matcher::{EthernetFilter, Filter};
use crate::netlink::{Link, LinkEvents, Netlink};
use crate::path::lock;
use crate::shortcut::{self, Shortcut};
use crate::tun::{Versions, rps, versions_of};

mod bound;
pub use bound::BoundSockets;
mod layout;
use layout::{
    Carried, DISCARD, DOWNLINK_PACKETS, DownlinkKey, Entry, FILTERS, FRAMES, FrameFilters,
    NO_CONTAINER, NO_IPV4, NO_IPV6, STATE_NUMBERS, TUNNELS, Target, TunState, UPLINK_DISCARDS,
    UPLINK_DROPS, UPLINK_OVERSIZED, UPLINK_PACKETS,
};

/// Built from `ebpf/programs.rs` by the crate in `ebpf/` (`ebpf/build.sh`).
static OBJECT: &[u8] = aya::include_bytes_aligned!("ebpf/gtpu.o");

/// The stage is a veth pair `oxs<8 hexadecimal digits>a` and `…b`, with
/// random digits.
const STAGE: &str = "oxs";

/// How long to wait at most until the stage sends packets. It takes Linux
/// less than a millisecond on an idle host.
const STAGE_WAIT: Duration = Duration::from_secs(1);

/// The alias of the stage's far end: what tells a stage that a killed
/// process left from an interface of that name that is not one.
const STAGE_ALIAS: &str = "oxirush-gtp-u fast path stage";

// SAFETY: plain data without implicit padding.
unsafe impl Pod for TunState {}
// SAFETY: as above.
unsafe impl Pod for DownlinkKey {}
// SAFETY: as above.
unsafe impl Pod for FrameFilters {}

/// What the programs did with the packets, summed over the CPUs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FastPathStats {
    /// Uplink packets encapsulated and sent out of N3.
    pub uplink_packets: u64,
    /// Uplink packets too long for N3 once encapsulated, returned to the
    /// TUN's reader.
    pub uplink_oversized: u64,
    /// Uplink packets a program dropped: a helper failed. A packet whose
    /// short-cut ended after it left the TUN goes to the TUN's reader.
    pub uplink_drops: u64,
    /// Uplink packets that the filters of their TUN discard
    /// ([`shortcut::Target::Discard`], or no target).
    pub uplink_discards: u64,
    /// Downlink packets decapsulated into their TUN.
    pub downlink_packets: u64,
    /// The seconds that `steer` handed the downlink of N3 to the CPUs of
    /// its flows ([`Options::steer_downlink`]).
    pub steered_seconds: u64,
    /// The times that `steer` began or stopped to steer.
    pub steering_turns: u64,
    /// TUNs on the fast path whose `uplink` program is not on yet
    /// ([`FastPath::add_tun`]): their readers take their uplink.
    pub uplinks_waiting: u64,
    /// TUNs whose `uplink` program could not be attached: their readers
    /// take their uplink for as long as they are on the fast path.
    pub uplink_attach_failures: u64,
    /// TUNs that [`FastPath::remove_tun`] took off before their `uplink`
    /// was on: their readers took all their uplink.
    pub uplinks_removed_waiting: u64,
}

/// What [`FastPath::load_with`] sets up besides the programs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// While the CPU that receives an N3 interface cannot keep up, hand each
    /// G-PDU of a short-cut tunnel that it receives to one of two CPUs, by
    /// the flow that it carries, with the program `steer` (XDP in driver
    /// mode) where the interface's driver runs XDP: Linux then makes its
    /// sk_buff and `decap` runs there. Otherwise one CPU, that of the queue
    /// that the G-PDUs of a UPF arrive on, runs `decap` for all of that
    /// UPF's downlink. On by default.
    ///
    /// `steer` stays attached, and decapsulates there the G-PDUs of the
    /// short-cut tunnels to the interface's own address, for `decap`, where
    /// the driver gives XDP room for metadata: Linux then merges the TCP
    /// segments of a flow (GRO) where it receives them. It steers nothing
    /// until the CPU that runs `decap` cannot keep up in two seconds in a
    /// row: it runs out of
    /// its time or budget for the network card (`time_squeeze` of
    /// `/proc/net/softnet_stat`), or is 80 % busy in interrupts and
    /// softirqs. It steers from then on, until the downlink is under 0.85 of
    /// the highest rate that one CPU carried before for five seconds in a
    /// row. At a rate that one
    /// CPU carries, steering would cost two to four times the CPU per
    /// packet. A downlink that rises past what one CPU receives loses
    /// packets for about 2 to 3 seconds before `steer` begins to steer.
    /// [`FastPathStats::steering_turns`] counts the turns, each of which may
    /// reorder a few packets of a flow.
    ///
    /// A veth, whose XDP in driver mode would lose the partial checksums of
    /// the packets of this host, and an interface without a driver, as
    /// loopback, are never steered. Attaching XDP changes what some drivers
    /// do: virtio_net turns off the offloads that its host gives it on
    /// receive (merged TCP and UDP segments, and the checksum that the host
    /// checked), which `ethtool -k` does not show, and takes queues for
    /// XDP's own sends. [`FastPathStats::steered_seconds`] counts the
    /// seconds that it steered.
    pub steer_downlink: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            steer_downlink: true,
        }
    }
}

/// The loaded programs and their stage. Clones share them; dropping the last
/// one removes them.
#[derive(Clone)]
pub struct FastPath {
    inner: Arc<Inner>,
}

struct Inner {
    /// With the stage, which goes before the programs: what is still in it
    /// needs them.
    state: Mutex<State>,
    /// The programs and their links. An attach holds this lock alone;
    /// whoever takes both takes it first.
    programs: Mutex<Ebpf>,
    options: Options,
    /// Whether the thread that turns `steer` on and off runs.
    switching: AtomicBool,
    /// The seconds that `steer` steered.
    steered_seconds: AtomicU64,
    /// The times that `steer` began or stopped to steer.
    steering_turns: AtomicU64,
    /// Tells the thread that follows the MTU of the N3 interfaces to end.
    stop: Arc<AtomicBool>,
    /// The error that ended that thread, if one did.
    mtus: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
    /// The TUNs whose `uplink` program the thread of the TUNs' attaches is
    /// to attach, in their order, each with the number of its `add_tun`.
    uplinks: std::sync::mpsc::Sender<(u32, u64)>,
    /// The attaches of `uplink` that failed.
    uplink_attach_failures: AtomicU64,
}

impl Drop for Inner {
    /// Give every TUN back to its reader first: a TUN whose short-cut stays
    /// on while the programs and the stage go loses what it sends.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let state = (self.state.get_mut()).unwrap_or_else(std::sync::PoisonError::into_inner);
        let tuns: Vec<u32> = state.tuns.keys().copied().collect();
        for tun in tuns {
            state.end_shortcut(tun);
        }
    }
}

/// The bits of a state's number without those of its TUN.
const NUMBER: u32 = NO_IPV6 - 1;
const _: () = assert!(STATE_NUMBERS <= NUMBER);

/// The maps of the short-cuts, and what they hold in memory: the thread
/// that follows the MTU of the N3 interfaces looks at them for each link
/// that Linux announces, which a creation of a TUN is too, and a read of a
/// map is a system call an entry.
struct Shortcuts {
    /// `UPLINKS`: the state of each short-cut TUN.
    uplinks: Map<MapData, u32, u32>,
    /// `DOWNLINKS`: the state of the TUN of each short-cut tunnel.
    downlinks: Map<MapData, DownlinkKey, u32>,
    /// `STATES`: the states, by their number.
    states: Map<MapData, u32, TunState>,
    /// `FRAME_FILTERS`: the Ethernet components of a TAP's filters, by the
    /// number of its state.
    frame_filters: Map<MapData, u32, FrameFilters>,
    /// The short-cut TUNs.
    tuns: HashMap<u32, Resolved>,
    /// The TUN of each short-cut tunnel.
    owners: HashMap<DownlinkKey, u32>,
    /// The N3 interfaces of the tunnels, with their last MTU and the number
    /// of tunnels through each. A short-cut through one of them reads its
    /// MTU here: a request to Linux would take the lock of the network
    /// configuration (RTNL), which each attach of `uplink` holds through a
    /// grace period.
    n3s: HashMap<u32, (u16, usize)>,
    /// `N3_ADDRESSES`: the Ethernet address of each N3 interface for which
    /// `steer` decapsulates.
    n3_addresses: Map<MapData, u32, [u8; 8]>,
    /// The N3 interfaces for which `steer` decapsulates, with the address
    /// that `n3_addresses` has.
    steered: HashMap<u32, [u8; 6]>,
    /// The numbers below `next` that no state has, without the bits of a TUN.
    free: Vec<u32>,
    next: u32,
    /// The states that no map names any longer, which [`reclaim`] deletes
    /// once no program reads them.
    retired: Vec<u32>,
    /// Wakes [`reclaim`] for them.
    retiring: Arc<std::sync::Condvar>,
}

/// The state of a short-cut TUN, and its number in `STATES`.
#[derive(Clone)]
struct Resolved {
    /// With the bits of its TUN ([`bits`](Self::bits)).
    number: u32,
    /// Whether the TUN is a TAP, whose packets are Ethernet frames.
    frames: bool,
    /// The IP versions of the packets that the TUN carries.
    versions: Versions,
    /// The N3 address of the RAN node, in network order.
    local: [u8; 4],
    tunnels: Vec<Carried>,
    entries: Vec<Entry>,
    /// The Ethernet components of a TAP's entries, where one has any.
    ethernet: Option<Box<FrameFilters>>,
    otherwise: Target,
}

impl Resolved {
    /// The keys of the tunnels' downlink.
    fn keys(&self) -> Vec<DownlinkKey> {
        (self.tunnels.iter())
            .map(|tunnel| DownlinkKey {
                local: self.local,
                teid: tunnel.local_teid,
            })
            .collect()
    }

    /// The bits that the TUN adds to the number of its state.
    fn bits(&self) -> u32 {
        let lacks = |version: u8, bit| if self.versions.has(version) { 0 } else { bit };
        let frames = if self.frames { FRAMES } else { 0 };
        frames | lacks(4, NO_IPV4) | lacks(6, NO_IPV6)
    }

    /// The key of TUN `tun` in `UPLINKS`, and the mark of its packets at
    /// the stage: its index, with [`FRAMES`] for a TAP.
    fn mark(&self, tun: u32) -> u32 {
        if self.frames { tun | FRAMES } else { tun }
    }

    /// The state, for TUN `tun`.
    fn state(&self, tun: u32) -> Box<TunState> {
        // SAFETY: plain data of integers and arrays of them, which zeroes
        // make valid.
        let mut state: Box<TunState> = Box::new(unsafe { std::mem::zeroed() });
        state.tun = self.mark(tun);
        state.ethernet = u8::from(self.ethernet.is_some());
        state.local = self.local;
        state.tunnels = self.tunnels.len() as u8;
        state.filters = self.entries.len() as u8;
        state.otherwise = self.otherwise;
        state.tunnel[..self.tunnels.len()].copy_from_slice(&self.tunnels);
        state.entry[..self.entries.len()].copy_from_slice(&self.entries);
        state
    }
}

impl Shortcuts {
    /// Give TUN `tun` the state `resolved`, in place of the one it had: a
    /// new state, then the entries of its tunnels and its own, which name
    /// it. A TUN that had one of its tunnels goes back to userspace whole.
    /// On an error `tun` goes back to userspace.
    fn write(&mut self, tun: u32, resolved: Resolved) -> io::Result<()> {
        let keys = resolved.keys();
        for key in &keys {
            match self.owners.get(key) {
                Some(&other) if other != tun => self.remove(other),
                _ => {}
            }
        }
        let number = match self.free.pop() {
            Some(number) => number,
            None if self.next < STATE_NUMBERS => {
                self.next += 1;
                self.next - 1
            }
            None => {
                self.remove(tun);
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("the fast path has {STATE_NUMBERS} states already"),
                ));
            }
        };
        let number = number | resolved.bits();
        let former = self.tuns.remove(&tun);
        if let Some(former) = &former {
            // A TAP's former key, where the index was a TUN's.
            if former.frames != resolved.frames {
                let _ = self.uplinks.remove(&former.mark(tun));
            }
            self.forget(&former.tunnels);
            for key in former.keys() {
                if !keys.contains(&key) && self.owners.remove(&key).is_some() {
                    let _ = self.downlinks.remove(&key);
                }
            }
            self.retire(former.number);
        }
        for tunnel in &resolved.tunnels {
            let n3 = self.n3s.entry(tunnel.n3).or_insert((tunnel.mtu, 0));
            *n3 = (tunnel.mtu, n3.1 + 1);
        }
        let state = resolved.state(tun);
        let (mark, ethernet) = (resolved.mark(tun), resolved.ethernet.clone());
        self.tuns.insert(tun, Resolved { number, ..resolved });
        let result = self.publish(tun, mark, number, &state, ethernet.as_deref(), &keys);
        if result.is_err() {
            self.remove(tun);
        }
        result
    }

    /// The writes of [`write`](Self::write), in an order in which a packet
    /// finds no number of a state that is not there yet, nor a state whose
    /// Ethernet components are not there yet: of TUN `tun`, whose key in
    /// `UPLINKS` is `mark`.
    fn publish(
        &mut self,
        tun: u32,
        mark: u32,
        number: u32,
        state: &TunState,
        ethernet: Option<&FrameFilters>,
        keys: &[DownlinkKey],
    ) -> io::Result<()> {
        if let Some(ethernet) = ethernet {
            self.frame_filters
                .insert(number, ethernet, 0)
                .map_err(io::Error::other)?;
        }
        self.states
            .insert(number, state, 0)
            .map_err(io::Error::other)?;
        for key in keys {
            self.downlinks
                .insert(key, number, 0)
                .map_err(io::Error::other)?;
            self.owners.insert(*key, tun);
        }
        self.uplinks
            .insert(mark, number, 0)
            .map_err(io::Error::other)
    }

    /// Take TUN `tun`'s short-cut, if it has one: its entry, those of its
    /// tunnels, then its state, once no program reads it.
    fn remove(&mut self, tun: u32) {
        let Some(resolved) = self.tuns.remove(&tun) else {
            return;
        };
        let _ = self.uplinks.remove(&resolved.mark(tun));
        for key in resolved.keys() {
            if self.owners.get(&key) == Some(&tun) {
                self.owners.remove(&key);
                let _ = self.downlinks.remove(&key);
            }
        }
        self.retire(resolved.number);
        self.forget(&resolved.tunnels);
    }

    /// Leave state `number` to [`reclaim`], which no map names any longer.
    fn retire(&mut self, number: u32) {
        self.retired.push(number);
        self.retiring.notify_one();
    }

    fn forget(&mut self, tunnels: &[Carried]) {
        for tunnel in tunnels {
            if let Some((_, count)) = self.n3s.get_mut(&tunnel.n3) {
                *count -= 1;
                if *count == 0 {
                    self.n3s.remove(&tunnel.n3);
                }
            }
        }
    }

    /// The MTU of N3 interface `n3`, if a short-cut goes through it.
    fn mtu_of(&self, n3: u32) -> Option<u16> {
        self.n3s.get(&n3).map(|(mtu, _)| *mtu)
    }

    /// Give the short-cuts through N3 interface `n3` its MTU, `mtu`: a new
    /// state of each TUN that has a tunnel through it.
    fn apply_mtu(&mut self, n3: u32, mtu: u32) {
        for (tun, resolved) in with_mtu(&self.tuns, n3, mtu) {
            if let Err(error) = self.write(tun, resolved) {
                tracing::warn!(
                    "the fast path leaves interface {tun} to userspace: its state with \
                     the MTU of interface {n3} was not written: {error}"
                );
            }
        }
        if let Some((former, _)) = self.n3s.get_mut(&n3) {
            *former = u16::try_from(mtu).unwrap_or(u16::MAX);
        }
    }

    /// Have `steer` decapsulate the G-PDUs that N3 interface `name`
    /// receives for its own Ethernet address. The address is read under
    /// this lock, which the thread that follows the links takes for each
    /// announcement: no change of it goes unseen.
    fn decapsulate_for(&mut self, name: &str) -> io::Result<()> {
        let (index, address) = address_of(name)?;
        self.decapsulate_to(index, address)
    }

    /// Have `steer` decapsulate the G-PDUs that N3 interface `index`
    /// receives for Ethernet address `address`.
    fn decapsulate_to(&mut self, index: u32, address: [u8; 6]) -> io::Result<()> {
        if self.steered.get(&index) == Some(&address) {
            return Ok(());
        }
        let mut value = [0; 8];
        value[..6].copy_from_slice(&address);
        (self.n3_addresses)
            .insert(index, value, 0)
            .map_err(io::Error::other)?;
        self.steered.insert(index, address);
        Ok(())
    }
}

/// The states of the TUNs with a tunnel through N3 interface `n3` whose MTU
/// is not `mtu`, with it.
fn with_mtu(tuns: &HashMap<u32, Resolved>, n3: u32, mtu: u32) -> Vec<(u32, Resolved)> {
    let mtu = u16::try_from(mtu).unwrap_or(u16::MAX);
    let mut changed = Vec::new();
    for (tun, resolved) in tuns {
        let through = |tunnel: &Carried| tunnel.n3 == n3 && tunnel.mtu != mtu;
        if resolved.tunnels.iter().any(through) {
            let mut resolved = resolved.clone();
            for tunnel in resolved.tunnels.iter_mut().filter(|tunnel| through(tunnel)) {
                tunnel.mtu = mtu;
            }
            changed.push((*tun, resolved));
        }
    }
    changed
}

/// The least time between two waits of [`reclaim`]: each makes Linux
/// interrupt every CPU.
const RECLAIM_EVERY: Duration = Duration::from_millis(10);

/// Delete the retired states of `shortcuts` once no program reads them,
/// and give their numbers back, until `stop`. A program that read a number
/// before it was retired may still read its state: `reclaim` waits for
/// each such program to end, by an update of an array of maps of its own,
/// from which Linux returns once every program that was running then has
/// ended. One wait serves the states retired before it, at most one each
/// [`RECLAIM_EVERY`]. Where a wait fails, the states stay, and their
/// numbers with them.
///
/// Nothing else orders the deletion after the programs: it relies on
/// `maybe_wait_bpf_programs` (kernel/bpf/syscall.c), which waits for a
/// grace period of RCU after the update of an array or a hash of maps
/// (`synchronize_rcu`, or `synchronize_rcu_expedited` in Linux 7.0), and on
/// the programs of TC and XDP running in a read-side section of RCU. A
/// Linux that no longer waited there would let `reclaim` delete a state
/// that a program reads. No test tells that wait from none by its time: an
/// expedited grace period takes about 15 µs on an idle host of Linux 7.0.
fn reclaim(shortcuts: &Mutex<Shortcuts>, retiring: &std::sync::Condvar, stop: &AtomicBool) {
    let mut grace = match Grace::new() {
        Ok(grace) => grace,
        Err(error) => {
            tracing::warn!(
                "the fast path deletes no former state of a short-cut, whose number it \
                 does not use again: {error}"
            );
            return;
        }
    };
    while !stop.load(Ordering::Relaxed) {
        let batch = {
            let mut guard = lock(shortcuts);
            while guard.retired.is_empty() && !stop.load(Ordering::Relaxed) {
                guard = retiring
                    .wait_timeout(guard, Duration::from_secs(1))
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0;
            }
            std::mem::take(&mut guard.retired)
        };
        if batch.is_empty() {
            continue;
        }
        if let Err(error) = grace.wait() {
            tracing::warn!(
                "the fast path deletes no former state of a short-cut, whose number it does \
                 not use again: {error}"
            );
            return;
        }
        {
            let mut guard = lock(shortcuts);
            for number in batch {
                let _ = guard.states.remove(&number);
                if number & FRAMES != 0 {
                    let _ = guard.frame_filters.remove(&number);
                }
                guard.free.push(number & NUMBER);
            }
        }
        std::thread::sleep(RECLAIM_EVERY);
    }
}

/// An array of maps of one element, whose update makes Linux wait for
/// every eBPF program that runs.
struct Grace {
    outer: AnyMap,
    inner: Array<MapData, u32>,
}

impl Grace {
    fn new() -> io::Result<Self> {
        let inner = Array::<MapData, u32>::create(1, 0).map_err(io::Error::other)?;
        /// The members of `union bpf_attr` that `BPF_MAP_CREATE` reads, up
        /// to `inner_map_fd`.
        #[repr(C)]
        struct Attributes {
            map_type: u32,
            key_size: u32,
            value_size: u32,
            max_entries: u32,
            map_flags: u32,
            inner_map_fd: u32,
        }
        const BPF_MAP_CREATE: libc::c_long = 0;
        const BPF_MAP_TYPE_ARRAY_OF_MAPS: u32 = 12;
        let attributes = Attributes {
            map_type: BPF_MAP_TYPE_ARRAY_OF_MAPS,
            key_size: 4,
            value_size: 4,
            max_entries: 1,
            map_flags: 0,
            inner_map_fd: inner.map().fd().as_fd().as_raw_fd() as u32,
        };
        // SAFETY: the system call reads `attributes`, alive for the call.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_CREATE,
                &raw const attributes,
                size_of::<Attributes>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a descriptor that the system call just opened.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let outer = AnyMap::ArrayOfMaps(MapData::from_fd(fd).map_err(io::Error::other)?);
        Ok(Self { outer, inner })
    }

    /// Wait for every eBPF program that runs to end.
    fn wait(&mut self) -> io::Result<()> {
        let mut outer: ArrayOfMaps<&mut MapData, Array<MapData, u32>> =
            ArrayOfMaps::try_from(&mut self.outer).map_err(io::Error::other)?;
        outer.set(0, &self.inner, 0).map_err(io::Error::other)
    }
}

struct State {
    /// Shared with the thread that follows the MTU of the N3 interfaces,
    /// which takes this lock alone. Whoever takes both takes `state` first.
    shortcuts: Arc<Mutex<Shortcuts>>,
    stats: PerCpuArray<MapData, u64>,
    /// The N3 interfaces that have the `decap` program, or are getting it.
    n3s: HashSet<u32>,
    /// The TUN interfaces on the fast path, with their `uplink` program or
    /// waiting for it.
    tuns: HashMap<u32, Tun>,
    /// The `add_tun` calls that put a TUN on.
    added: u64,
    /// The TUNs of `tuns` whose `uplink` is not on yet.
    waiting: u64,
    /// The TUNs that went while they waited.
    removed_waiting: u64,
    /// Whether `/sys` shows this network namespace.
    in_sysfs: bool,
    /// Whether the fast path spreads what its TUNs receive ([`rps::spread`]).
    spreads: bool,
    /// Whether they do so from the start.
    _from_the_start: Option<rps::FromTheStart>,
    stage: Stage,
}

struct Tun {
    uplink: UplinkProgram,
    /// The number of the `add_tun` that put it on: a TUN that Linux gives
    /// the index of a former one has another.
    added: u64,
    /// Whether it is a TAP, whose packets are Ethernet frames.
    frames: bool,
    /// The IP versions of the packets that it carries.
    versions: Versions,
}

impl Tun {
    /// The program of its egress.
    fn program(&self) -> &'static str {
        if self.frames {
            "uplink_frame"
        } else {
            "uplink"
        }
    }
}

/// The `uplink` program of a TUN.
enum UplinkProgram {
    /// The thread of the TUNs' attaches is to attach it.
    Waiting,
    On(SchedClassifierLinkId),
    /// Its attach failed.
    Failed,
}

struct Stage {
    netlink: Netlink,
    index: u32,
}

impl Stage {
    /// Create the stage, and give the index of its far end too. On an error
    /// nothing of it is left.
    fn create(near: &str, far: &str) -> io::Result<(Self, u32)> {
        // Before the devices: once they are there, only their removal needs
        // Linux again.
        let mut netlink = Netlink::new()?;
        netlink
            .add_veth(near, far)
            .map_err(|error| context(error, "create the stage"))?;
        let index = netlink.index_of(near).or_else(|error| {
            // Another way to ask: without an index, the pair would stay.
            let name = std::ffi::CString::new(near)?;
            // SAFETY: a C string.
            match unsafe { libc::if_nametoindex(name.as_ptr()) } {
                0 => Err(error),
                index => Ok(index),
            }
        })?;
        // From here on the pair goes with `stage`.
        let mut stage = Self { netlink, index };
        let far_index = stage.netlink.index_of(far)?;
        Ok((stage, far_index))
    }

    /// Set both ends up, `far` the far one, and wait until they send packets.
    fn set_up(&mut self, far: u32) -> io::Result<()> {
        let ends = [self.index, far];
        for end in ends {
            self.netlink.set_up(end)?;
        }
        let start = Instant::now();
        for end in ends {
            while !self.netlink.sends(end)? {
                if start.elapsed() > STAGE_WAIT {
                    tracing::warn!(
                        "the stage of the fast path does not send after {STAGE_WAIT:?}: \
                         the first packets may be lost"
                    );
                    return Ok(());
                }
                std::thread::sleep(Duration::from_micros(100));
            }
        }
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = self.netlink.delete_link(self.index);
    }
}

impl FastPath {
    /// Load the programs and create the stage, a veth pair without checksum
    /// offload. The UEs' packets cross it before their encapsulation:
    /// transmitting through it splits the large segments of their TCP stack
    /// and completes their checksums. The TCP packets of the tunnels cross
    /// it the other way after their decapsulation, and are merged there.
    ///
    /// It fails without TCX (Linux 6.6) or without the rights to load eBPF
    /// programs and create interfaces, and leaves nothing behind then. It
    /// first removes the stage a killed process left in this network
    /// namespace: an `oxs` veth that is up and whose far end has the
    /// stage's alias and no TCX program. Everything else the fast path does must happen in the
    /// network namespace of this call.
    ///
    /// It steers the downlink of each N3 interface whose driver runs XDP
    /// ([`Options::steer_downlink`]).
    ///
    /// The call blocks while Linux loads the programs and sets the stage up,
    /// which can take a second or two on a busy host.
    pub fn load() -> io::Result<Self> {
        Self::load_with(Options::default())
    }

    /// [`load`](Self::load), with `options`.
    pub fn load_with(options: Options) -> io::Result<Self> {
        // Before anything is read of the links: a change of an MTU from
        // now on is announced to it.
        let events = LinkEvents::new()?;
        remove_stale_stages(&mut Netlink::new()?);
        let id = RandomState::new().build_hasher().finish() as u32;
        let (near, far) = (format!("{STAGE}{id:08x}a"), format!("{STAGE}{id:08x}b"));
        let (mut stage, mut far_index) = Stage::create(&near, &far)?;
        let in_sysfs = rps::in_sysfs(&far, far_index);
        let refused = rps::spread(&far, far_index).err();
        let mut from_the_start = None;
        if let Some(refused) = &refused {
            // Made again, the stage takes the default. Its near end does
            // too: the packets of a flow merged there go to the CPU that
            // their TUN sends them to anyway.
            drop(stage);
            let (spread, made) = rps::spread_from_the_start(|| Stage::create(&near, &far));
            (stage, far_index) = made?;
            match spread {
                Ok(()) => from_the_start = Some(rps::FromTheStart::new()?),
                Err(error) => tracing::warn!(
                    "the fast path does not spread the downlink over the CPUs: \
                     rps_cpus of {far}: {refused}, and {error}"
                ),
            }
        }
        let index = stage.index;
        // `uplink` redirects every packet to the near end by its index: the
        // TUNs and VRFs made from now on keep off its chain.
        crate::netlink::keep_chain(index);
        stage.netlink.set_alias(far_index, STAGE_ALIAS)?;
        for end in [index, far_index] {
            // Otherwise Linux announces their IPv6 addresses to the programs.
            match stage.netlink.disable_ipv6_addresses(end) {
                Err(error)
                    if !matches!(
                        error.raw_os_error(),
                        Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP)
                    ) =>
                {
                    return Err(error);
                }
                _ => {}
            }
        }
        ethtool(
            &near,
            &mut [ETHTOOL_STXCSUM, 0],
            "disable the stage's checksum offload",
        )?;
        // Linux's default for a veth. A far end that merged what it receives
        // would merge the UEs' segments that the near end split, which
        // `encap` would then find too long for N3.
        ethtool(
            &far,
            &mut [ETHTOOL_SGRO, 0],
            "turn GRO off at the stage's far end",
        )?;
        // Without it the TCP packets of the tunnels go to their TUNs as they
        // come.
        let merging = merge_at(&near, &far)
            .inspect_err(|error| {
                tracing::warn!("the fast path does not merge the tunnels' TCP packets: {error}")
            })
            .map_or(0, |()| far_index);

        let cpus = aya::util::nr_cpus().map_err(|(_, error)| error)? as u32;
        let mut ebpf = EbpfLoader::new()
            .override_global("STAGE", &index, true)
            .override_global("FAR", &merging, true)
            .map_max_entries("CPUS", cpus)
            .map_max_entries("TARGETS", cpus + 1)
            .load(OBJECT)
            .map_err(|error| other("load the eBPF programs", error))?;
        for name in [
            "uplink",
            "uplink_frame",
            "encap",
            "encap_frame",
            "decap",
            "deliver",
        ] {
            program(&mut ebpf, name)?
                .load()
                .map_err(|error| other("load the eBPF programs", error))?;
        }
        // `encap` hands a TAP's frame to `encap_frame`. The map stays with
        // `ebpf`: Linux empties a map of programs when its last descriptor
        // in userspace closes.
        let encap_frame = program(&mut ebpf, "encap_frame")?
            .fd()
            .map_err(|error| other("load the eBPF programs", error))?
            .try_clone()?;
        let frame_programs = (ebpf.map_mut("FRAME_PROGRAMS"))
            .ok_or_else(|| io::Error::other("no eBPF map FRAME_PROGRAMS"))?;
        ProgramArray::try_from(frame_programs)
            .and_then(|mut programs| programs.set(0, &encap_frame, 0))
            .map_err(|error| other("load the eBPF programs", error))?;
        if options.steer_downlink {
            xdp(&mut ebpf, "steer")?
                .load()
                .map_err(|error| other("load the eBPF programs", error))?;
        }
        attach(&mut ebpf, "encap", &far, TcAttachType::Ingress)?;
        attach(&mut ebpf, "deliver", &near, TcAttachType::Ingress)?;
        // Up only now: a stage that is up without its program is a dead
        // process's, which the next load removes.
        stage.set_up(far_index)?;
        let mut map = |name| {
            ebpf.take_map(name)
                .ok_or_else(|| io::Error::other(format!("no eBPF map {name}")))
        };
        let (uplinks, downlinks) = (map("UPLINKS")?, map("DOWNLINKS")?);
        let (states, stats) = (map("STATES")?, map("STATS")?);
        let (frame_filters, n3_addresses) = (map("FRAME_FILTERS")?, map("N3_ADDRESSES")?);
        let retiring = Arc::new(std::sync::Condvar::new());
        let shortcuts = Arc::new(Mutex::new(Shortcuts {
            uplinks: Map::try_from(uplinks).map_err(io::Error::other)?,
            downlinks: Map::try_from(downlinks).map_err(io::Error::other)?,
            states: Map::try_from(states).map_err(io::Error::other)?,
            frame_filters: Map::try_from(frame_filters).map_err(io::Error::other)?,
            tuns: HashMap::new(),
            owners: HashMap::new(),
            n3s: HashMap::new(),
            n3_addresses: Map::try_from(n3_addresses).map_err(io::Error::other)?,
            steered: HashMap::new(),
            free: Vec::new(),
            next: 0,
            retired: Vec::new(),
            retiring: retiring.clone(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let (shortcuts, stop) = (shortcuts.clone(), stop.clone());
            std::thread::Builder::new()
                .name("gtp-u fast path states".into())
                .spawn(move || reclaim(&shortcuts, &retiring, &stop))?;
        }
        let mtus = Arc::new(Mutex::new(None));
        let follow = {
            let (shortcuts, stop, ended) = (shortcuts.clone(), stop.clone(), mtus.clone());
            let mut links = Rtnetlink {
                events,
                requests: Netlink::new()?,
            };
            move || {
                if let Err(error) = follow_links(&*shortcuts, &stop, &mut links) {
                    tracing::warn!(
                        "the fast path no longer follows the MTU of the N3 interfaces: {error}"
                    );
                    *lock(&ended) = Some((error.kind(), error.to_string()));
                }
            }
        };
        std::thread::Builder::new()
            .name("gtp-u fast path".into())
            .spawn(follow)?;
        let state = State {
            shortcuts,
            stats: PerCpuArray::try_from(stats).map_err(io::Error::other)?,
            n3s: HashSet::new(),
            tuns: HashMap::new(),
            added: 0,
            waiting: 0,
            removed_waiting: 0,
            in_sysfs,
            spreads: refused.is_none(),
            _from_the_start: from_the_start,
            stage,
        };
        let (uplinks, to_attach) = std::sync::mpsc::channel();
        let inner = Arc::new(Inner {
            programs: Mutex::new(ebpf),
            options,
            state: Mutex::new(state),
            switching: AtomicBool::new(false),
            steered_seconds: AtomicU64::new(0),
            steering_turns: AtomicU64::new(0),
            stop,
            mtus,
            uplinks,
            uplink_attach_failures: AtomicU64::new(0),
        });
        let attaching = Arc::downgrade(&inner);
        std::thread::Builder::new()
            .name("gtp-u fast path TUNs".into())
            .spawn(move || attach_uplinks(&attaching, &to_attach))?;
        Ok(Self { inner })
    }

    /// Whether the thread that follows the MTU of the N3 interfaces still
    /// does: the error that ended it otherwise. From then on the short-cuts
    /// keep the MTU that they have, and a G-PDU that no longer fits a
    /// smaller one is dropped where Linux would have fragmented it; `steer`
    /// keeps the Ethernet address of its interface, and after a change
    /// leaves the G-PDUs to the new one whole, for `decap`. A new `load`
    /// has a thread of its own.
    pub fn follows_mtus(&self) -> io::Result<()> {
        match &*lock(&self.inner.mtus) {
            None => Ok(()),
            Some((kind, text)) => Err(io::Error::new(*kind, text.clone())),
        }
    }

    /// The packet counters.
    pub fn stats(&self) -> FastPathStats {
        let state = lock(&self.inner.state);
        let sum = |counter| {
            state
                .stats
                .get(&counter, 0)
                .map_or(0, |values| values.iter().sum())
        };
        FastPathStats {
            uplink_packets: sum(UPLINK_PACKETS),
            uplink_oversized: sum(UPLINK_OVERSIZED),
            uplink_drops: sum(UPLINK_DROPS),
            uplink_discards: sum(UPLINK_DISCARDS),
            downlink_packets: sum(DOWNLINK_PACKETS),
            steered_seconds: self.inner.steered_seconds.load(Ordering::Relaxed),
            steering_turns: self.inner.steering_turns.load(Ordering::Relaxed),
            uplinks_waiting: state.waiting,
            uplinks_removed_waiting: state.removed_waiting,
            uplink_attach_failures: self.inner.uplink_attach_failures.load(Ordering::Relaxed),
        }
    }

    /// Put TUN interface `tun` on the fast path
    /// ([`TunPort::index`](crate::tun::TunPort::index), or what
    /// [`Endpoint::attach_tun`](crate::Endpoint::attach_tun) returns): the
    /// programs carry its packets once [`shortcut`](Self::shortcut) gives it
    /// a tunnel. A TAP's packets are its Ethernet frames, which its G-PDUs
    /// carry whole. It returns at once: a thread of the fast path attaches the
    /// TUN's `uplink` program, after the TUNs added before it, each in about
    /// a grace period of RCU (milliseconds). Until then the TUN's reader
    /// takes its uplink ([`FastPathStats::uplinks_waiting`]). Call it once,
    /// when the TUN is created.
    ///
    /// Without root's rights, create the TUN after [`load`](Self::load), with
    /// this crate: another TUN has its whole downlink on the CPU that
    /// receives it.
    ///
    /// # Errors
    ///
    /// No device has the index.
    pub fn add_tun(&self, tun: u32) -> io::Result<()> {
        let name = name_of(tun)?;
        let frames = has_frames(&name)?;
        let (spreads, added) = {
            let mut state = lock(&self.inner.state);
            if state.tuns.contains_key(&tun) {
                return Ok(());
            }
            let namespace = state.stage.netlink.namespace();
            let versions = namespace.map_or(Versions::ALL, |space| versions_of(space, tun));
            state.added += 1;
            state.waiting += 1;
            let added = state.added;
            state.tuns.insert(
                tun,
                Tun {
                    uplink: UplinkProgram::Waiting,
                    added,
                    frames,
                    versions,
                },
            );
            (state.spreads, added)
        };
        // The thread ends only with the last clone, which this is not.
        let _ = self.inner.uplinks.send((tun, added));
        if spreads && let Err(error) = rps::spread(&name, tun) {
            tracing::warn!("TUN {name} does not spread the downlink over the CPUs: {error}");
        }
        Ok(())
    }

    /// Take TUN interface `tun` off the fast path, with its tunnel's
    /// short-cut. Call it before the TUN is closed, whose index another
    /// interface may then get. A TUN whose `uplink` is not on yet goes at
    /// once, and never gets it; one that has it waits for the attach of
    /// another TUN that the thread of the attaches is in, and for its own
    /// detach.
    pub fn remove_tun(&self, tun: u32) {
        {
            let mut state = lock(&self.inner.state);
            if !matches!(
                state.tuns.get(&tun),
                Some(Tun {
                    uplink: UplinkProgram::On(_),
                    ..
                })
            ) {
                state.end_shortcut(tun);
                if let Some(Tun {
                    uplink: UplinkProgram::Waiting,
                    ..
                }) = state.tuns.remove(&tun)
                {
                    state.waiting -= 1;
                    state.removed_waiting += 1;
                }
                return;
            }
        }
        // Its program is on, and only a remove takes it off.
        let mut programs = lock(&self.inner.programs);
        let removed = {
            let mut state = lock(&self.inner.state);
            state.end_shortcut(tun);
            state.tuns.remove(&tun)
        };
        if let Some(
            tun @ Tun {
                uplink: UplinkProgram::On(_),
                ..
            },
        ) = removed
            && let Ok(program) = program(&mut programs, tun.program())
            && let UplinkProgram::On(uplink) = tun.uplink
        {
            let _ = program.detach(uplink);
        }
    }

    /// The most tunnels of a [`Shortcut`] that the programs carry: the 11
    /// EPS bearers of a UE.
    pub const TUNNELS: usize = TUNNELS;

    /// The most uplink filters of a [`Shortcut`] that the programs carry,
    /// of direction uplink or both: twice the 16 that an SMF may assume for
    /// a PDU session (TS 24.501 §6.4.1.2).
    pub const FILTERS: usize = FILTERS;

    /// Carry in the kernel what [`Shortcut`] `shortcut` says through TUN
    /// interface `tun`, which [`add_tun`](Self::add_tun) put on the fast
    /// path: the downlink of each of its tunnels into the TUN, and each
    /// uplink packet of the TUN as [`Shortcut::target`] classes it. A
    /// packet discarded so is counted in
    /// [`FastPathStats::uplink_discards`], and one that the programs do not
    /// carry goes to the TUN's reader: one whose headers they do not read
    /// far enough (more than four IPv6 extension headers, or headers past
    /// the first 94 octets of the frame), one that does not fit N3, and
    /// every packet of a TUN whose short-cut they cannot carry. Give the
    /// endpoint whose TUN it is
    /// the same short-cut ([`Endpoint::shortcut`](crate::Endpoint::shortcut)):
    /// its reader then classes them with the same filters, and the
    /// downlink that `decap` leaves to the endpoint goes into the TUN.
    ///
    /// It replaces at once all that the TUN carried: a packet goes as the
    /// former short-cut says or as this one does, never by a mix of the
    /// two. A TUN that had one of the tunnels goes back to userspace whole,
    /// and the TUN's tunnels that `shortcut` leaves out go back to
    /// userspace. It asks Linux for the route to each peer and writes a map
    /// a TUN and an entry a tunnel, and waits for no program being
    /// attached, nor for the lock of the network configuration (RTNL),
    /// which an attach holds: only the first short-cut through an N3
    /// interface takes it, to read the interface's MTU. That first
    /// short-cut has `decap` attached to it on a thread of its own, and the
    /// downlink through that interface goes through userspace until it is
    /// there. If that attach fails, a warning says so, and the next
    /// short-cut through the interface tries again.
    ///
    /// Call it again after an `install` that changes a tunnel's remote end,
    /// at each change of the UE's QoS rules or TFTs, and
    /// [`end_shortcut`](Self::end_shortcut) before the endpoint removes the
    /// tunnels.
    ///
    /// # Errors
    ///
    /// On an error the tunnels stay in userspace, and `tun` loses the
    /// short-cut it had.
    ///
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): `shortcut` has no
    ///   tunnel, a target of no tunnel, or a QFI above 63.
    /// - [`Unsupported`](io::ErrorKind::Unsupported): `local` or a peer is
    ///   not on the GTP-U port or not IPv4, or `shortcut` has more than
    ///   [`TUNNELS`](Self::TUNNELS) tunnels or more than
    ///   [`FILTERS`](Self::FILTERS) uplink filters: userspace carries it.
    /// - [`NotFound`](io::ErrorKind::NotFound): `tun` is not on the fast path.
    /// - [`OutOfMemory`](io::ErrorKind::OutOfMemory): 65,536 TUNs are
    ///   short-cut already.
    /// - Another error: a route lookup or a map write failed, or the thread
    ///   that attaches `decap` could not start.
    pub fn shortcut(&self, tun: u32, shortcut: &Shortcut) -> io::Result<()> {
        let mut state = lock(&self.inner.state);
        let result = state.shortcut(tun, shortcut).and_then(|n3s| {
            for n3 in n3s {
                if !state.n3s.insert(n3) {
                    continue;
                }
                // `encap` redirects every packet to N3 by its index, and
                // Linux looks N3 up twice more to route it.
                crate::netlink::keep_chain(n3);
                if let Err(error) = self.attach_decap(n3) {
                    state.n3s.remove(&n3);
                    return Err(error);
                }
            }
            Ok(())
        });
        if result.is_err() {
            state.end_shortcut(tun);
        }
        result
    }

    /// Attach `decap` to N3 interface `n3` on a thread of its own, which
    /// takes the programs' lock alone. If the attach fails, the interface
    /// is left to the next short-cut through it. An interface where Linux
    /// merges the datagrams of a peer gets no `decap`, with one warning, and
    /// is not tried again: the G-PDUs of a peer share their addresses and
    /// ports, and `decap` leaves to userspace what Linux merged.
    fn attach_decap(&self, n3: u32) -> io::Result<()> {
        let inner = self.inner.clone();
        let attach_it = move || {
            let name = match name_of(n3) {
                Ok(name) if feature_on(&name, MERGES_DATAGRAMS).unwrap_or(false) => {
                    tracing::warn!(
                        "the downlink through interface {name} stays in userspace: Linux merges \
                         the G-PDUs of a peer there ({MERGES_DATAGRAMS}), which `decap` leaves \
                         to userspace; turn it off (ethtool -K {name} {MERGES_DATAGRAMS} off) \
                         before the fast path is loaded"
                    );
                    return;
                }
                name => name,
            };
            let attached = name.and_then(|name| {
                attach(
                    &mut lock(&inner.programs),
                    "decap",
                    &name,
                    TcAttachType::Ingress,
                )
                .map(|_| name)
            });
            match attached {
                Err(error) => {
                    tracing::warn!(
                        "the downlink through interface {n3} stays in userspace: {error}"
                    );
                    lock(&inner.state).n3s.remove(&n3);
                }
                Ok(name) => {
                    let ours = lock(&inner.state).in_sysfs;
                    if let Err(error) = steer_downlink(&inner, &name, ours) {
                        tracing::warn!("the downlink of interface {name} is not steered: {error}");
                    }
                }
            }
        };
        std::thread::Builder::new()
            .name("gtp-u fast path attach".into())
            .spawn(attach_it)
            .map(drop)
    }

    /// Leave the tunnel of TUN interface `tun` to userspace again, until its
    /// next short-cut: before the endpoint removes the tunnel, or when its UE
    /// leaves for another endpoint. The TUN's reader then carries every
    /// packet of the TUN, the endpoint's as the short-cut that
    /// [`Endpoint::shortcut`](crate::Endpoint::shortcut) gave it, which
    /// this leaves as it is.
    pub fn end_shortcut(&self, tun: u32) {
        lock(&self.inner.state).end_shortcut(tun);
    }
}

impl fmt::Debug for FastPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FastPath")
            .field("tuns", &lock(&self.inner.state).tuns.len())
            .finish()
    }
}

impl State {
    /// The routes of the tunnels of `shortcut` and its maps: the N3
    /// interfaces of its tunnels.
    fn shortcut(&mut self, tun: u32, shortcut: &Shortcut) -> io::Result<Vec<u32>> {
        shortcut.check()?;
        let unsupported = |what: String| Err(io::Error::new(io::ErrorKind::Unsupported, what));
        let local = match shortcut.local {
            SocketAddr::V4(local) if local.port() == crate::PORT => local,
            _ => {
                return unsupported(
                    "the fast path needs an endpoint of IPv4 on the GTP-U port".into(),
                );
            }
        };
        let Some((frames, versions)) = self.tuns.get(&tun).map(|tun| (tun.frames, tun.versions))
        else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface {tun} is not on the fast path"),
            ));
        };
        if shortcut.tunnels.len() > TUNNELS {
            return unsupported(format!(
                "a short-cut of {} tunnels: the fast path carries {TUNNELS} at most",
                shortcut.tunnels.len()
            ));
        }
        // A filter of the downlink alone is never evaluated for the uplink.
        // A TAP's has its Ethernet components beside, where one has any.
        let uplink =
            (shortcut.uplink.entries().iter()).filter(|(filter, _)| filter.direction().is_uplink());
        let mut entries = Vec::new();
        let mut ethernet = Vec::new();
        for (filter, target) in uplink {
            let (ip, frame) = match frames {
                true => filter.frame_filter(),
                false => (filter.ip_filter(), EthernetFilter::default()),
            };
            entries.push(Entry {
                filter: ip,
                target: target_of(*target),
                padding: [0; 6],
            });
            ethernet.push(frame);
        }
        if entries.len() > FILTERS {
            return unsupported(format!(
                "a short-cut of {} uplink filters: the fast path carries {FILTERS} at most",
                entries.len()
            ));
        }
        // The MTUs are read with the short-cuts locked: a change of one
        // that comes meanwhile is applied after, by `follow_mtus`. Linux is
        // asked only for the first short-cut through an interface.
        let shortcuts = self.shortcuts.clone();
        let mut shortcuts = lock(&shortcuts);
        let mut tunnels = Vec::with_capacity(shortcut.tunnels.len());
        for tunnel in &shortcut.tunnels {
            let (peer, n3) = self.n3(*local.ip(), tunnel.remote)?;
            let mtu = match shortcuts.mtu_of(n3) {
                Some(mtu) => mtu,
                None => u16::try_from(self.stage.netlink.mtu_of(n3)?).unwrap_or(u16::MAX),
            };
            tunnels.push(Carried {
                local_teid: tunnel.local_teid.to_be_bytes(),
                peer: peer.octets(),
                teid: tunnel.remote.teid.to_be_bytes(),
                n3,
                mtu,
                padding: [0; 2],
            });
        }
        let mut n3s: Vec<u32> = tunnels.iter().map(|tunnel| tunnel.n3).collect();
        n3s.sort_unstable();
        n3s.dedup();
        let ethernet = (ethernet.iter().any(|filter| filter.components != 0)).then(|| {
            let mut filters = Box::new(FrameFilters {
                entry: [EthernetFilter::default(); FILTERS],
            });
            filters.entry[..ethernet.len()].copy_from_slice(&ethernet);
            filters
        });
        let resolved = Resolved {
            number: 0,
            frames,
            versions,
            local: local.ip().octets(),
            tunnels,
            entries,
            ethernet,
            otherwise: (shortcut.uplink.unmatched())
                .map_or(target_of(shortcut::Target::Discard), |target| {
                    target_of(*target)
                }),
        };
        shortcuts.write(tun, resolved)?;
        Ok(n3s)
    }

    /// The peer of a tunnel and its N3 interface, the one Linux routes the
    /// tunnel through. It need not hold `local`, and it is loopback for a
    /// peer on this host, whatever their addresses: the interface holding
    /// `local` would lose the uplink there, and never see the downlink.
    fn n3(&mut self, local: Ipv4Addr, remote: RemoteTunnel) -> io::Result<(Ipv4Addr, u32)> {
        // The programs send to the GTP-U port of an IPv4 peer.
        let peer = match remote.address.ip().to_canonical() {
            IpAddr::V4(peer) if remote.address.port() == crate::PORT => peer,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the fast path needs a peer of IPv4 on the GTP-U port",
                ));
            }
        };
        let n3 = self.stage.netlink.route_interface(local, peer)?;
        Ok((peer, n3))
    }

    fn end_shortcut(&mut self, tun: u32) {
        lock(&self.shortcuts).remove(tun);
    }
}

/// A target as the programs read it.
fn target_of(target: shortcut::Target) -> Target {
    match target {
        shortcut::Target::Tunnel { index, qfi } => Target {
            tunnel: index as u8,
            qfi: qfi.unwrap_or(NO_CONTAINER),
        },
        shortcut::Target::Discard => Target {
            tunnel: DISCARD,
            qfi: NO_CONTAINER,
        },
    }
}

/// What the thread that follows the links reads: the announcements of the
/// links, and the answers to its requests.
trait Links {
    /// The links of the next announcement.
    fn next(&mut self) -> io::Result<Vec<Link>>;
    /// Listen to the announcements on a new socket.
    fn listen_again(&mut self) -> io::Result<()>;
    /// Link `index`.
    fn link(&mut self, index: u32) -> io::Result<Link>;
}

/// What it writes: the short-cuts through each N3 interface, and the
/// address for which `steer` decapsulates on each.
trait N3Links {
    /// The N3 interfaces of the short-cuts and of `steer`.
    fn n3s(&self) -> BTreeSet<u32>;
    /// Give the short-cuts through each interface of `changed` its MTU,
    /// and `steer` its Ethernet address.
    fn apply(&self, changed: Vec<Link>);
}

struct Rtnetlink {
    events: LinkEvents,
    requests: Netlink,
}

impl Links for Rtnetlink {
    fn next(&mut self) -> io::Result<Vec<Link>> {
        self.events.next()
    }

    fn listen_again(&mut self) -> io::Result<()> {
        self.events = LinkEvents::new()?;
        Ok(())
    }

    fn link(&mut self, index: u32) -> io::Result<Link> {
        self.requests.link(index)
    }
}

impl N3Links for Mutex<Shortcuts> {
    fn n3s(&self) -> BTreeSet<u32> {
        let shortcuts = lock(self);
        let steered = shortcuts.steered.keys();
        shortcuts.n3s.keys().chain(steered).copied().collect()
    }

    fn apply(&self, changed: Vec<Link>) {
        let mut shortcuts = lock(self);
        for link in changed {
            shortcuts.apply_mtu(link.index, link.mtu);
            if let Some(address) = link.address
                && shortcuts.steered.contains_key(&link.index)
                && let Err(error) = shortcuts.decapsulate_to(link.index, address)
            {
                tracing::warn!(
                    "`steer` keeps the former Ethernet address of interface {}: {error}",
                    link.index
                );
            }
        }
    }
}

/// Keep the MTU of each short-cut's N3 interface as Linux announces it,
/// until `stop`: `encap` leaves a G-PDU too long for it to userspace,
/// whose socket fragments it. A program reads no MTU of its own but
/// through a helper that is for GPL programs alone, `bpf_check_mtu`. Keep
/// the Ethernet address of each N3 interface of `steer` too, for which it
/// decapsulates: a G-PDU to the former address after a change is another
/// host's.
///
/// When announcements were lost it asks for every link again. An error that
/// the socket does not recover from gives it another, after which it asks
/// again too; a second such error within a second ends it, with that
/// error.
fn follow_links(
    uplinks: &impl N3Links,
    stop: &AtomicBool,
    links: &mut impl Links,
) -> io::Result<()> {
    let mut listened_again: Option<std::time::Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        let changed = match links.next() {
            Ok(changed) => changed,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
            Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => ask(uplinks, links),
            Err(error) => {
                if listened_again.is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(1))
                {
                    return Err(error);
                }
                tracing::warn!(
                    "the fast path lost the announcements of the links ({error}): it listens again"
                );
                links.listen_again()?;
                listened_again = Some(std::time::Instant::now());
                ask(uplinks, links)
            }
        };
        uplinks.apply(changed);
    }
    Ok(())
}

/// Each N3 interface of the short-cuts and of `steer`, asked again.
fn ask(uplinks: &impl N3Links, links: &mut impl Links) -> Vec<Link> {
    uplinks
        .n3s()
        .into_iter()
        .filter_map(|n3| links.link(n3).ok())
        .collect()
}

/// What a fast path that Linux refuses lacks.
const RIGHTS: &str = " (the fast path needs CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN)";

fn context(error: io::Error, what: &str) -> io::Error {
    let rights = match error.kind() {
        io::ErrorKind::PermissionDenied => RIGHTS,
        _ => "",
    };
    io::Error::new(error.kind(), format!("{what}: {error}{rights}"))
}

/// An aya error with its causes, the kernel's among them, each once: the
/// text of an error of aya often has that of its cause already. One that
/// Linux refused for want of a right is `PermissionDenied`, and says which
/// rights the fast path needs.
fn other(what: &str, error: impl std::error::Error) -> io::Error {
    let mut message = format!("{what}: {error}");
    let mut kind = io::ErrorKind::Other;
    let mut cause = error.source();
    while let Some(error) = cause {
        let text = error.to_string();
        if !message.contains(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        if let Some(error) = error.downcast_ref::<io::Error>()
            && error.kind() == io::ErrorKind::PermissionDenied
        {
            kind = io::ErrorKind::PermissionDenied;
        }
        cause = error.source();
    }
    if kind == io::ErrorKind::PermissionDenied {
        message.push_str(RIGHTS);
    }
    io::Error::new(kind, message)
}

fn program<'a>(ebpf: &'a mut Ebpf, name: &str) -> io::Result<&'a mut SchedClassifier> {
    ebpf.program_mut(name)
        .ok_or_else(|| io::Error::other(format!("no eBPF program {name}")))?
        .try_into()
        .map_err(io::Error::other)
}

/// XDP program `name`.
fn xdp<'a>(ebpf: &'a mut Ebpf, name: &str) -> io::Result<&'a mut Xdp> {
    ebpf.program_mut(name)
        .ok_or_else(|| io::Error::other(format!("no eBPF program {name}")))?
        .try_into()
        .map_err(io::Error::other)
}

/// Whether the downlink of an N3 interface whose driver is `driver` is
/// steered, with `options`: a veth, whose XDP in driver mode would lose the
/// partial checksums of the packets of this host, a bond, which runs XDP on
/// its slaves, under their indexes, for which `steer` has no address, and
/// an interface without a driver, as loopback, are not. Another driver
/// that runs no XDP refuses the attach.
fn steers(options: &Options, driver: Option<&str>) -> bool {
    options.steer_downlink && driver.is_some_and(|driver| driver != "veth" && driver != "bonding")
}

/// Steer the downlink of N3 interface `name` with `steer`, in driver mode,
/// over the CPUs of this thread but those of the interface's receive
/// interrupts, which run `steer` itself. `ours`: whether `/sys` shows this
/// network namespace, where those interrupts are read.
fn steer_downlink(inner: &Arc<Inner>, name: &str, ours: bool) -> io::Result<()> {
    if !steers(&inner.options, driver_of(name).as_deref()) {
        return Ok(());
    }
    let targets = targets(name, ours);
    if targets.len() < 2 {
        return Ok(());
    }
    let mut ebpf = lock(&inner.programs);
    {
        let cpus = ebpf
            .map_mut("CPUS")
            .ok_or_else(|| io::Error::other("no eBPF map CPUS"))?;
        let mut cpus: CpuMap<&mut MapData> = CpuMap::try_from(cpus).map_err(io::Error::other)?;
        for &cpu in &targets {
            cpus.set(cpu, CPU_QUEUE, None, 0)
                .map_err(io::Error::other)?;
        }
    }
    {
        let list =
            (ebpf.map_mut("TARGETS")).ok_or_else(|| io::Error::other("no eBPF map TARGETS"))?;
        let mut list: Array<&mut MapData, u32> = Array::try_from(list).map_err(io::Error::other)?;
        for (at, &cpu) in targets.iter().enumerate() {
            list.set(1 + at as u32, cpu, 0).map_err(io::Error::other)?;
        }
        list.set(0, targets.len() as u32, 0)
            .map_err(io::Error::other)?;
    }
    xdp(&mut ebpf, "steer")?
        .attach(name, XdpMode::Driver)
        .map_err(|error| other(&format!("attach steer to {name}"), error))?;
    drop(ebpf);
    // Until then `steer` finds no address of its interface, and passes
    // every frame.
    let shortcuts = lock(&inner.state).shortcuts.clone();
    lock(&shortcuts).decapsulate_for(name)?;
    tracing::info!(
        "the downlink of interface {name} goes to the CPU of its inner flow, over {} CPUs, \
         while the CPU that runs `decap` does not keep up",
        targets.len()
    );
    if !inner.switching.swap(true, Ordering::Relaxed) {
        let weak = Arc::downgrade(inner);
        std::thread::Builder::new()
            .name("gtp-u steering".into())
            .spawn(move || switch(&weak))?;
    }
    Ok(())
}

/// The seconds in a row in which the CPU that runs `decap` cannot keep up
/// with what N3 receives before `steer` steers: it runs out of its time or
/// budget for the card (`time_squeeze` of `/proc/net/softnet_stat`), which
/// it does in bursts near its limit, or spends [`BUSY`] of the second in
/// interrupts and softirqs, as it does under a load far past its limit,
/// where it squeezes no more.
const BURST_SECONDS: u32 = 2;
/// The share of a second in interrupts and softirqs at which the CPU that
/// runs `decap` cannot keep up.
const BUSY: f64 = 0.8;
/// The share of the rate at which `steer` began to steer under which the
/// downlink must stay for [`QUIET_SECONDS`] for it to stop.
const QUIET_SHARE: f64 = 0.85;
/// The seconds in a row that the downlink is under [`QUIET_SHARE`] of the
/// rate at which `steer` began to steer before it stops. Each turn moves the
/// packets of a flow to another CPU, which may reorder a few of them, so
/// the turns stay rare.
const QUIET_SECONDS: u32 = 5;

/// When `steer` steers, from one reading of the load of `decap` a second:
/// from the second second in a row in which the CPU that ran the most of
/// it could not keep up ([`BURST_SECONDS`]), until the fifth second in a row
/// in which the downlink is under [`QUIET_SHARE`] of the rate at that start:
/// the highest that one CPU carried before it, which a load far past its
/// limit can lower at the start itself. The receive CPU
/// cannot keep up in bursts before it is busy: on a virtio N3, the queue
/// overflows at a rate at which that CPU is a few percent busy. The rate
/// does not change when the downlink is steered, where the squeezes do:
/// `decap` then runs on other CPUs.
#[derive(Debug, Default)]
struct Switch {
    on: bool,
    /// The seconds in a row toward a turn.
    seconds: u32,
    /// The highest rate of the downlink while `steer` passed, since it
    /// last stopped: what one CPU carried.
    peak: f64,
    /// The downlink's rate when `steer` began to steer: the peak, or the
    /// rate of that second, whichever is higher.
    rate_on: f64,
    /// The turns, on and off.
    turns: u64,
}

impl Switch {
    /// One second: `squeezed`, whether the CPU that ran the most of `decap`
    /// ran out of its time or budget for the network card, and `rate`, the
    /// packets that `decap` carried a second on every CPU. Whether `steer`
    /// steers from now on.
    fn second(&mut self, squeezed: bool, rate: f64) -> bool {
        let toward = if self.on {
            rate < self.rate_on * QUIET_SHARE
        } else {
            self.peak = self.peak.max(rate);
            squeezed
        };
        self.seconds = if toward { self.seconds + 1 } else { 0 };
        let turn = if self.on {
            QUIET_SECONDS
        } else {
            BURST_SECONDS
        };
        if self.seconds >= turn {
            self.on = !self.on;
            self.seconds = 0;
            self.rate_on = self.peak.max(rate);
            self.peak = 0.0;
            self.turns += 1;
        }
        self.on
    }
}

/// What `decap` carried on each CPU, and the times that each CPU ran out of
/// its time or budget for the network card (`time_squeeze`), at `at`.
struct Load {
    at: Instant,
    packets: Vec<u64>,
    squeezes: HashMap<usize, u64>,
    /// The clock ticks (`USER_HZ`) that each CPU spent in interrupts and
    /// softirqs.
    softirq: HashMap<usize, u64>,
}

impl Load {
    fn read(inner: &Inner) -> Self {
        let packets = (lock(&inner.state).stats.get(&DOWNLINK_PACKETS, 0))
            .map_or(Vec::new(), |values| values.to_vec());
        let softnet = std::fs::read_to_string("/proc/net/softnet_stat").unwrap_or_default();
        let stat = std::fs::read_to_string("/proc/stat").unwrap_or_default();
        Self {
            at: Instant::now(),
            packets,
            squeezes: squeezes(&softnet),
            softirq: softirq(&stat),
        }
    }

    /// Since `before`: whether the CPU that ran the most of `decap` ran out
    /// of its time or budget for the network card, and the packets that
    /// `decap` carried a second.
    fn since(&self, before: &Self) -> (bool, f64) {
        let seconds = (self.at - before.at).as_secs_f64().max(0.001);
        let carried: Vec<u64> = (self.packets.iter().enumerate())
            .map(|(cpu, &now)| now.saturating_sub(before.packets.get(cpu).copied().unwrap_or(0)))
            .collect();
        let rate = carried.iter().sum::<u64>() as f64 / seconds;
        let busiest = (carried.iter().enumerate())
            .filter(|&(_, &packets)| packets > 0)
            .max_by_key(|&(_, &packets)| packets)
            .map(|(cpu, _)| cpu);
        // SAFETY: sysconf has no preconditions.
        let hertz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
        let short = busiest.is_some_and(|cpu| {
            let delta = |now: &HashMap<usize, u64>, then: &HashMap<usize, u64>| {
                let now = now.get(&cpu).copied().unwrap_or(0);
                now.saturating_sub(then.get(&cpu).copied().unwrap_or(0))
            };
            let busy = delta(&self.softirq, &before.softirq) as f64 / hertz / seconds;
            delta(&self.squeezes, &before.squeezes) > 0 || busy >= BUSY
        });
        (short, rate)
    }
}

/// The clock ticks that each CPU spent in interrupts and softirqs, from
/// `/proc/stat`.
fn softirq(stat: &str) -> HashMap<usize, u64> {
    (stat.lines())
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let cpu = fields.next()?.strip_prefix("cpu")?.parse().ok()?;
            // user nice system idle iowait irq softirq
            let times: Vec<u64> = fields.take(7).filter_map(|t| t.parse().ok()).collect();
            Some((cpu, times.get(5)? + times.get(6)?))
        })
        .collect()
}

/// The `time_squeeze` of each CPU, the third counter of its line of
/// `/proc/net/softnet_stat` (in hexadecimal), whose thirteenth counter is
/// the CPU.
fn squeezes(stat: &str) -> HashMap<usize, u64> {
    (stat.lines().enumerate())
        .filter_map(|(line, counters)| {
            let counters: Vec<u64> = (counters.split_whitespace())
                .map(|counter| u64::from_str_radix(counter, 16).ok())
                .collect::<Option<_>>()?;
            let cpu = counters.get(12).map_or(line, |&cpu| cpu as usize);
            Some((cpu, *counters.get(2)?))
        })
        .collect()
}

/// Turn `steer` on and off once a second ([`Switch`]), and count the
/// seconds that it steers, until the fast path goes.
fn switch(inner: &Weak<Inner>) {
    let mut switch = Switch::default();
    let Some(mut before) = inner.upgrade().map(|inner| Load::read(&inner)) else {
        return;
    };
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let Some(inner) = inner.upgrade() else {
            return;
        };
        if inner.stop.load(Ordering::Relaxed) {
            return;
        }
        let now = Load::read(&inner);
        let (squeezed, rate) = now.since(&before);
        before = now;
        let was = switch.on;
        let on = switch.second(squeezed, rate);
        inner.steering_turns.store(switch.turns, Ordering::Relaxed);
        if on != was {
            match set_steering(&inner, on) {
                Ok(()) if on => tracing::info!(
                    "the CPU that runs `decap` does not keep up with N3: the downlink goes \
                     to the CPUs of its flows, from {rate:.0} packets a second"
                ),
                Ok(()) => tracing::info!(
                    "the downlink is under {QUIET_SHARE} of the rate at which it was steered: \
                     `decap` runs on the CPU that receives it again, from {rate:.0} packets a \
                     second"
                ),
                Err(error) => tracing::warn!("steer the downlink: {error}"),
            }
        }
        if on {
            inner.steered_seconds.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Have `steer` steer, or pass every frame.
fn set_steering(inner: &Inner, on: bool) -> io::Result<()> {
    let mut ebpf = lock(&inner.programs);
    let map = (ebpf.map_mut("STEERING")).ok_or_else(|| io::Error::other("no eBPF map STEERING"))?;
    let mut flag: Array<&mut MapData, u32> = Array::try_from(map).map_err(io::Error::other)?;
    flag.set(0, u32::from(on), 0).map_err(io::Error::other)
}

/// The packets that each CPU of `steer` queues before Linux makes their
/// sk_buff there.
const CPU_QUEUE: u32 = 2048;

/// The driver of interface `name`, as `ethtool -i` names it: none for an
/// interface that names none, as loopback.
fn driver_of(name: &str) -> Option<String> {
    // The command, then the driver's name of 32 octets, its version, its
    // firmware's, the bus, the expansion ROM's (32 octets each), 12 reserved
    // octets and five counts.
    let mut info = [0u32; 49];
    info[0] = ETHTOOL_GDRVINFO;
    ethtool(name, &mut info, "read the device's driver").ok()?;
    let octets: Vec<u8> = info[1..9]
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .collect();
    let driver = octets.split(|&octet| octet == 0).next()?;
    (!driver.is_empty()).then(|| String::from_utf8_lossy(driver).into_owned())
}

/// The CPUs that `steer` spreads the downlink over: few, so that each
/// takes many packets a wake-up (a CPU of a cpumap wakes for each batch).
/// Two carry much more than one, at about the CPU per packet that one costs
/// near its limit; four carry little more than two, at more CPU.
const STEER_CPUS: usize = 2;

/// The [`STEER_CPUS`] CPUs that this thread may run on after the first that
/// takes the receive interrupts of interface `name`, but those that take
/// them, when others remain; from the first CPU where `/sys` is not of this
/// network namespace (`ours`).
fn targets(name: &str, ours: bool) -> Vec<u32> {
    // SAFETY: the set is plain data, which sched_getaffinity fills.
    let set = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return Vec::new();
        }
        set
    };
    // SAFETY: CPU_ISSET reads the set within its size.
    let allowed: Vec<u32> = (0..libc::CPU_SETSIZE as usize)
        .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
        .map(|cpu| cpu as u32)
        .collect();
    let interrupts = if ours {
        irq_cpus(name)
    } else {
        BTreeSet::new()
    };
    let mut rest: Vec<u32> = (allowed.iter().copied())
        .filter(|cpu| !interrupts.contains(cpu))
        .collect();
    if rest.is_empty() {
        rest = allowed;
    }
    // Those after the interrupts' first CPU, which are often of its core
    // and its node.
    let first = interrupts.first().copied().unwrap_or(0);
    let after = rest.iter().position(|&cpu| cpu > first).unwrap_or(0);
    rest.rotate_left(after);
    rest.truncate(STEER_CPUS);
    rest.sort_unstable();
    rest
}

/// The CPUs of the receive interrupts of interface `name`: those of the
/// input queues of a virtio device, the MSI interrupts of another.
fn irq_cpus(name: &str) -> BTreeSet<u32> {
    let Ok(device) = std::fs::read_link(format!("/sys/class/net/{name}/device")) else {
        return BTreeSet::new();
    };
    let device = (device.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let irqs: Vec<u32> = if device.starts_with("virtio") {
        let input = format!("{device}-input.");
        (std::fs::read_to_string("/proc/interrupts").unwrap_or_default())
            .lines()
            .filter(|line| line.contains(&input))
            .filter_map(|line| line.split(':').next()?.trim().parse().ok())
            .collect()
    } else {
        (std::fs::read_dir(format!("/sys/class/net/{name}/device/msi_irqs")).into_iter())
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .collect()
    };
    let mut cpus = BTreeSet::new();
    for irq in irqs {
        let list = std::fs::read_to_string(format!("/proc/irq/{irq}/effective_affinity_list"))
            .unwrap_or_default();
        for range in list.trim().split(',').filter(|range| !range.is_empty()) {
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            if let (Ok(first), Ok(last)) = (first.parse::<u32>(), last.parse::<u32>()) {
                cpus.extend(first..=last);
            }
        }
    }
    cpus
}

/// The thread of the TUNs' attaches: attach the `uplink` program of each
/// TUN that `to_attach` names and that waits for it, in their order, until
/// the fast path goes. Linux waits for a grace period of RCU in each attach
/// while it holds RTNL, which serializes them whatever the threads.
fn attach_uplinks(inner: &Weak<Inner>, to_attach: &std::sync::mpsc::Receiver<(u32, u64)>) {
    while let Ok((tun, added)) = to_attach.recv() {
        let Some(inner) = inner.upgrade() else {
            return;
        };
        let mut programs = lock(&inner.programs);
        // Whether the TUN of that `add_tun` is on the fast path and waits:
        // `remove_tun` may take it off meanwhile, and `add_tun` put on
        // another TUN of the same index.
        let waits = |state: &State| {
            (state.tuns.get(&tun))
                .filter(|tun| tun.added == added && matches!(tun.uplink, UplinkProgram::Waiting))
                .map(Tun::program)
        };
        let Some(name) = waits(&lock(&inner.state)) else {
            continue;
        };
        let attached = name_of(tun)
            .and_then(|interface| attach(&mut programs, name, &interface, TcAttachType::Egress));
        let mut state = lock(&inner.state);
        let waited = waits(&state).is_some();
        if waited {
            state.waiting -= 1;
        }
        match attached {
            Ok(link) if waited => {
                if let Some(entry) = state.tuns.get_mut(&tun) {
                    entry.uplink = UplinkProgram::On(link);
                }
            }
            // The program of a TUN that went meanwhile.
            Ok(link) => {
                drop(state);
                if let Ok(program) = program(&mut programs, name) {
                    let _ = program.detach(link);
                }
            }
            Err(_) if !waited => {}
            Err(error) => {
                if inner.uplink_attach_failures.fetch_add(1, Ordering::Relaxed) == 0 {
                    tracing::warn!(
                        "the uplink of TUN {tun} stays in userspace (further ones are only \
                         counted): {error}"
                    );
                }
                if let Some(entry) = state.tuns.get_mut(&tun) {
                    entry.uplink = UplinkProgram::Failed;
                }
            }
        }
    }
}

/// Attach program `name` to `interface` through TCX: the link goes with the
/// process, whatever ends it.
fn attach(
    ebpf: &mut Ebpf,
    name: &str,
    interface: &str,
    direction: TcAttachType,
) -> io::Result<SchedClassifierLinkId> {
    #[cfg(test)]
    tests::ATTACHES.pass(interface)?;
    program(ebpf, name)?
        .attach_with_options(
            interface,
            direction,
            TcAttachOptions::TcxOrder(LinkOrder::default()),
        )
        .map_err(|error| other(&format!("attach {name} to {interface}"), error))
}

/// Whether `name` is that of a stage's far end, which has the `encap`
/// program.
fn is_far_end(name: &str) -> bool {
    name.strip_prefix(STAGE)
        .and_then(|name| name.strip_suffix('b'))
        .is_some_and(|id| id.len() == 8 && id.bytes().all(|digit| digit.is_ascii_hexdigit()))
}

/// Delete the stages of processes that ended without dropping their fast
/// path: those that are up, whose far end has the stage's alias and has
/// lost its program, which went with its process. An interface that is
/// named as a stage is and has not the alias is not one.
fn remove_stale_stages(netlink: &mut Netlink) {
    // SAFETY: the array ends with a zero index and is freed below.
    let list = unsafe { libc::if_nameindex() };
    if list.is_null() {
        return;
    }
    let mut entry = list;
    // SAFETY: `entry` stays within the array, whose names are C strings.
    while unsafe { (*entry).if_index } != 0 {
        let (index, name) = unsafe { ((*entry).if_index, CStr::from_ptr((*entry).if_name)) };
        let stale = name.to_str().is_ok_and(|name| {
            is_far_end(name)
                && netlink.is_up_veth(index, STAGE_ALIAS)
                && SchedClassifier::query_tcx(name, TcAttachType::Ingress)
                    .is_ok_and(|(_, programs)| programs.is_empty())
        });
        if stale {
            let _ = netlink.delete_link(index);
        }
        entry = unsafe { entry.add(1) };
    }
    // SAFETY: allocated by if_nameindex.
    unsafe { libc::if_freenameindex(list) };
}

fn name_of(index: u32) -> io::Result<String> {
    let mut name = [0; libc::IFNAMSIZ];
    // SAFETY: the buffer holds IFNAMSIZ octets, as the call requires.
    if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: if_indextoname wrote a C string.
    Ok(unsafe { CStr::from_ptr(name.as_ptr()) }
        .to_string_lossy()
        .into_owned())
}

const ETHTOOL_GDRVINFO: u32 = 0x03;
const ETHTOOL_STXCSUM: u32 = 0x17;
const ETHTOOL_GSTRINGS: u32 = 0x1b;
const ETHTOOL_STSO: u32 = 0x1f;
const ETHTOOL_SGRO: u32 = 0x2c;
const ETHTOOL_GSSET_INFO: u32 = 0x37;
const ETHTOOL_GFEATURES: u32 = 0x3a;
const ETHTOOL_GCHANNELS: u32 = 0x3c;
const ETHTOOL_SCHANNELS: u32 = 0x3d;
/// The string set of the features, as `ethtool -k` names them.
const ETH_SS_FEATURES: u32 = 4;
/// The feature by which Linux merges the UDP datagrams of a flow that it
/// receives, whatever the socket asks (`NETIF_F_GRO_FRAGLIST`).
const MERGES_DATAGRAMS: &str = "rx-gro-list";

/// Run on device `name` the ethtool command whose structure is `data`,
/// which starts with the command; `what` names it in an error.
fn ethtool(name: &str, data: &mut [u32], what: &str) -> io::Result<()> {
    const SIOCETHTOOL: libc::Ioctl = 0x8946;
    // SAFETY: ifreq is plain data, for which all zeros is valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    request.ifr_ifru.ifru_data = data.as_mut_ptr().cast();
    // SAFETY: the data that the request points to outlives the call.
    unsafe { interface_ioctl(name, SIOCETHTOOL, &mut request) }.map_err(|e| context(e, what))
}

/// Run `ioctl` `code` on device `name` with `request`, whose name it sets.
///
/// # Safety
///
/// What `request` points to must be what `code` reads and writes.
unsafe fn interface_ioctl(
    name: &str,
    code: libc::Ioctl,
    request: &mut libc::ifreq,
) -> io::Result<()> {
    for (target, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *target = byte as libc::c_char;
    }
    // SAFETY: a new descriptor, owned from here on.
    let socket = unsafe {
        let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if socket < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(socket)
    };
    // SAFETY: the caller's.
    if unsafe { libc::ioctl(socket.as_raw_fd(), code, request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether device `name` is a TAP, or another device of Ethernet frames,
/// in place of a TUN, whose packets are IP packets.
fn has_frames(name: &str) -> io::Result<bool> {
    // SAFETY: ifreq is plain data, for which all zeros is valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // SAFETY: SIOCGIFHWADDR writes the address of the request's union.
    unsafe { interface_ioctl(name, libc::SIOCGIFHWADDR, &mut request) }?;
    // SAFETY: the call wrote the hardware address.
    let family = unsafe { request.ifr_ifru.ifru_hwaddr.sa_family };
    Ok(family == libc::ARPHRD_ETHER)
}

/// The index and the Ethernet address of device `name`.
fn address_of(name: &str) -> io::Result<(u32, [u8; 6])> {
    let read = |code| {
        // SAFETY: ifreq is plain data, for which all zeros is valid.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        // SAFETY: each code writes the union of the request.
        unsafe { interface_ioctl(name, code, &mut request) }
            .map_err(|error| context(error, "read the device's address"))?;
        Ok::<_, io::Error>(request)
    };
    // SAFETY: the member of the union that each code writes.
    let index = unsafe { read(libc::SIOCGIFINDEX)?.ifr_ifru.ifru_ifindex } as u32;
    // SAFETY: as above.
    let data = unsafe { read(libc::SIOCGIFHWADDR)?.ifr_ifru.ifru_hwaddr.sa_data };
    let mut address = [0; 6];
    for (target, &octet) in address.iter_mut().zip(&data) {
        *target = octet as u8;
    }
    Ok((index, address))
}

/// Whether device `name` has feature `feature` on, by the name that
/// `ethtool -k` gives it. A feature that Linux does not name is off.
fn feature_on(name: &str, feature: &str) -> io::Result<bool> {
    const NAME: usize = 32;
    // The command, a reserved word, the mask of the sets (64 bits), then
    // the number of names of each set in it.
    let mut info = [ETHTOOL_GSSET_INFO, 0, 1 << ETH_SS_FEATURES, 0, 0];
    ethtool(name, &mut info, "count the device's features")?;
    let count = info[4] as usize;
    // The command, the set and the number of names, then the names.
    let mut names = vec![0u32; 3 + count * NAME / 4];
    names[..3].copy_from_slice(&[ETHTOOL_GSTRINGS, ETH_SS_FEATURES, count as u32]);
    ethtool(name, &mut names, "name the device's features")?;
    let octets: Vec<u8> = names[3..]
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .collect();
    let Some(index) = octets
        .chunks(NAME)
        .position(|named| named.split(|&octet| octet == 0).next() == Some(feature.as_bytes()))
    else {
        return Ok(false);
    };
    // The command and the number of blocks, then for each block of 32
    // features the words available, requested, active and never changed.
    let blocks = count.div_ceil(32);
    let mut features = vec![0u32; 2 + 4 * blocks];
    features[..2].copy_from_slice(&[ETHTOOL_GFEATURES, blocks as u32]);
    ethtool(name, &mut features, "read the device's features")?;
    Ok(features[2 + 4 * (index / 32) + 2] & 1 << (index % 32) != 0)
}

/// Have the near end of the stage `near` and `far` merge what the far end
/// sends it (GRO), on as many queues as there are CPUs, each with its NAPI.
/// veth merges only what a device without TSO sends it.
fn merge_at(near: &str, far: &str) -> io::Result<()> {
    ethtool(near, &mut [ETHTOOL_SGRO, 1], "turn GRO on at the stage")?;
    ethtool(far, &mut [ETHTOOL_STSO, 0], "turn TSO off at the stage")?;
    // max_rx, max_tx, max_other, max_combined, rx_count, tx_count,
    // other_count, combined_count.
    for (end, count, max) in [(near, 5, 1), (far, 6, 2)] {
        let mut channels = [ETHTOOL_GCHANNELS, 0, 0, 0, 0, 0, 0, 0, 0];
        ethtool(end, &mut channels, "read the stage's queues")?;
        (channels[0], channels[count]) = (ETHTOOL_SCHANNELS, channels[max]);
        ethtool(end, &mut channels, "give the stage a queue for each CPU")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Payload;
    use crate::tun::{Addresses, Ipv6, Routing};

    mod classes;
    mod rights;

    use rights::{CAP_BPF, CAP_NET_ADMIN, with_rights};

    const CAP_PERFMON: u32 = 38;

    /// What [`RIGHTS`] names.
    const RIGHTS_OF_THE_FAST_PATH: [u32; 3] = [CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN];

    /// The links give the MTU of a link, as the thread that follows them asks
    /// for it once announcements were lost.
    #[test]
    fn the_links_give_the_mtu_of_a_link() {
        crate::bounded(|| {
            let mut links = Rtnetlink {
                events: LinkEvents::new().unwrap(),
                requests: Netlink::new().unwrap(),
            };
            let lo = links.requests.index_of("lo").unwrap();
            let mtu = std::fs::read_to_string("/sys/class/net/lo/mtu").unwrap();
            assert_eq!(
                links.link(lo).unwrap().mtu,
                mtu.trim().parse::<u32>().unwrap()
            );
        });
    }

    /// Move this thread to a network namespace of its own.
    fn isolate() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "a network namespace of its own: {}",
            io::Error::last_os_error()
        );
    }

    /// Listening again takes a new socket: the announcements that the old
    /// one held go with it.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn listening_again_leaves_what_the_old_socket_held() {
        isolate();
        let mut links = Rtnetlink {
            events: LinkEvents::new().unwrap(),
            requests: Netlink::new().unwrap(),
        };
        let status = std::process::Command::new("ip")
            .args(["link", "set", "lo", "mtu", "1400"])
            .status()
            .unwrap();
        assert!(status.success());
        links.listen_again().unwrap();
        let error = links.next().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    }

    /// A fast path says what ended the thread that follows the MTUs, gives
    /// that thread the N3 interfaces of its short-cuts, and stops it once
    /// it is dropped.
    #[test]
    #[ignore = "needs root"]
    fn a_fast_path_gives_its_thread_what_it_follows_and_stops_it() {
        crate::bounded(|| {
            isolate();
            let fast_path = FastPath::load().unwrap();
            fast_path.follows_mtus().unwrap();
            let ended = (io::ErrorKind::BrokenPipe, "the links went".to_owned());
            *lock(&fast_path.inner.mtus) = Some(ended.clone());
            let error = fast_path.follows_mtus().unwrap_err();
            assert_eq!((error.kind(), error.to_string()), ended);

            let shortcuts = lock(&fast_path.inner.state).shortcuts.clone();
            assert_eq!(shortcuts.n3s(), BTreeSet::new());
            let carried = carried(1, 5, 1500);
            lock(&shortcuts).write(9, resolved(vec![carried])).unwrap();
            let second = Carried {
                local_teid: [0, 0, 0, 2],
                ..carried
            };
            lock(&shortcuts).write(10, resolved(vec![second])).unwrap();
            assert_eq!(shortcuts.n3s(), BTreeSet::from([5]));
            lock(&shortcuts)
                .write(9, resolved(vec![Carried { n3: 6, ..carried }]))
                .unwrap();
            assert_eq!(shortcuts.n3s(), BTreeSet::from([5, 6]));
            lock(&shortcuts).apply_mtu(5, 1400);
            assert_eq!(lock(&shortcuts).mtu_of(5), Some(1400));
            assert_eq!(lock(&shortcuts).mtu_of(6), Some(1500));
            // The TUN through it has a new state, with the MTU.
            let number = lock(&shortcuts).tuns[&10].number;
            assert_eq!(state_of(&shortcuts, number).unwrap().tunnel[0].mtu, 1400);
            lock(&shortcuts).remove(10);
            assert_eq!(shortcuts.n3s(), BTreeSet::from([6]));
            // Its state goes once no program reads it.
            until("the state of a removed short-cut was not deleted", || {
                state_of(&shortcuts, number).is_none()
            });
            lock(&shortcuts).remove(9);
            assert_eq!(shortcuts.n3s(), BTreeSet::new());

            let stop = fast_path.inner.stop.clone();
            drop(fast_path);
            assert!(stop.load(Ordering::Relaxed));
        });
    }

    /// Where every attach passes, by the name of its interface: a test
    /// holds the attaches to an interface, or fails the next one. The tests
    /// run in parallel, each in a namespace of its own, so each names
    /// interfaces that no other test holds or fails.
    pub(super) static ATTACHES: Gate = Gate {
        state: Mutex::new(GateState {
            closed: BTreeSet::new(),
            failing: BTreeSet::new(),
            waiting: Vec::new(),
        }),
        changed: std::sync::Condvar::new(),
    };

    pub(super) struct Gate {
        state: Mutex<GateState>,
        changed: std::sync::Condvar,
    }

    /// The interfaces whose attaches wait, those whose next attach fails,
    /// and the interfaces of the attaches that wait.
    struct GateState {
        closed: BTreeSet<String>,
        failing: BTreeSet<String>,
        waiting: Vec<String>,
    }

    impl Gate {
        /// Fail if the next attach to `interface` is to fail, and wait while
        /// its attaches are held.
        pub(super) fn pass(&self, interface: &str) -> io::Result<()> {
            let mut state = lock(&self.state);
            if state.failing.remove(interface) {
                return Err(io::Error::other(format!(
                    "the test failed the attach to {interface}"
                )));
            }
            state.waiting.push(interface.to_owned());
            self.changed.notify_all();
            while state.closed.contains(interface) {
                state = self.changed.wait(state).unwrap();
            }
            let at = state
                .waiting
                .iter()
                .position(|waiting| waiting == interface);
            state.waiting.swap_remove(at.unwrap());
            Ok(())
        }

        fn close(&self, interface: &str) {
            lock(&self.state).closed.insert(interface.to_owned());
        }

        fn open(&self, interface: &str) {
            lock(&self.state).closed.remove(interface);
            self.changed.notify_all();
        }

        fn fail_next(&self, interface: &str) {
            lock(&self.state).failing.insert(interface.to_owned());
        }

        /// Wait until an attach to `interface` waits at the gate.
        fn held(&self, interface: &str) {
            let mut state = lock(&self.state);
            while !state.waiting.iter().any(|waiting| waiting == interface) {
                state = self.changed.wait(state).unwrap();
            }
        }
    }

    /// Wait up to two seconds for `done`.
    fn until(what: &str, done: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "{what}");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn decap_on(interface: &str) -> usize {
        SchedClassifier::query_tcx(interface, TcAttachType::Ingress)
            .unwrap()
            .1
            .len()
    }

    /// A short-cut and the end of a short-cut wait for no attach: not for
    /// the `uplink` program of a TUN that another thread puts on the fast
    /// path meanwhile, nor, for the first short-cut through an N3 interface,
    /// for the `decap` program of that interface, which it gets all the same.
    #[test]
    #[ignore = "needs root"]
    fn a_short_cut_waits_for_no_attach() {
        crate::bounded(|| {
            isolate();
            for args in [
                "link set lo up",
                "link add n3 type veth peer name n3-peer",
                "address add 192.0.2.1/24 dev n3",
                "link set n3 up",
                "link set n3-peer up",
            ] {
                let status = std::process::Command::new("ip")
                    .args(args.split(' '))
                    .status()
                    .unwrap();
                assert!(status.success(), "ip {args}");
            }
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .unwrap();
            let _runtime = runtime.enter();
            let tun = |name: &str, ue_address| {
                let routing = crate::tun::Routing::Upf { ue_address };
                crate::tun::TunPort::create(crate::tun::TunConfig::new(name, routing)).unwrap()
            };
            let decap = decap_on;
            // A short-cut of `tun` from `local` to `peer`, and its end, on
            // another thread: what they return.
            let shortcut = |fast_path: &FastPath, tun: u32, local: &str, peer: &str| {
                let (fast_path, (done, finished)) = (fast_path.clone(), std::sync::mpsc::channel());
                let local = local.parse().unwrap();
                let remote = RemoteTunnel::new(peer.parse().unwrap(), 0x1001);
                std::thread::spawn(move || {
                    let result = fast_path.shortcut(tun, &Shortcut::one(local, 1, remote, Some(9)));
                    fast_path.end_shortcut(tun);
                    let _ = done.send(result);
                });
                finished.recv_timeout(std::time::Duration::from_secs(2))
            };
            let fast_path = FastPath::load().unwrap();
            let first = tun("oxu1", Ipv4Addr::new(198, 18, 0, 2));
            fast_path.add_tun(first.index()).unwrap();
            let (lo, n3) = (
                ("127.0.0.1:2152", "127.0.0.8:2152"),
                ("192.0.2.1:2152", "192.0.2.8:2152"),
            );
            shortcut(&fast_path, first.index(), lo.0, lo.1)
                .unwrap()
                .unwrap();
            while decap("lo") == 0 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }

            ATTACHES.close("oxu2");
            ATTACHES.close("n3");
            let second = tun("oxu2", Ipv4Addr::new(198, 18, 0, 3));
            let adding = {
                let (fast_path, index) = (fast_path.clone(), second.index());
                std::thread::spawn(move || fast_path.add_tun(index))
            };
            ATTACHES.held("oxu2");
            let through_lo = shortcut(&fast_path, first.index(), lo.0, lo.1);
            let through_n3 = shortcut(&fast_path, first.index(), n3.0, n3.1);
            ATTACHES.open("oxu2");
            ATTACHES.open("n3");
            through_lo
                .expect("a short-cut waited for another TUN's attach")
                .unwrap();
            through_n3
                .expect("the first short-cut through an interface waited for its attach")
                .unwrap();
            adding.join().unwrap().unwrap();
            while decap("n3") == 0 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
    }

    /// `add_tun` returns before the TUN's `uplink` is on, and until it is,
    /// the TUN's reader takes what the TUN sends, short-cut or not: then the
    /// program carries it. A TUN that `remove_tun` takes off while it waits
    /// goes at once, while another TUN's attach is under way, and never gets
    /// its program.
    #[test]
    #[ignore = "needs root"]
    fn a_tun_waits_in_userspace_for_its_uplink() {
        crate::bounded(|| {
            isolate();
            let status = std::process::Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap();
            assert!(status.success());
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let fast_path = FastPath::load().unwrap();
            let tun = |name: &str, last: u8| {
                let _runtime = runtime.enter();
                let routing = crate::tun::Routing::UePolicy {
                    addresses: crate::tun::Addresses::ipv4(Ipv4Addr::new(198, 18, 0, last)),
                    table: 29100 + u32::from(last),
                    priority: 15100 + u32::from(last),
                };
                crate::tun::TunPort::create(crate::tun::TunConfig::new(name, routing)).unwrap()
            };
            let uplinks = |name: &str| {
                SchedClassifier::query_tcx(name, TcAttachType::Egress)
                    .unwrap()
                    .1
                    .len()
            };
            let (first, second) = (tun("oxw1", 2), tun("oxw2", 3));
            ATTACHES.close("oxw1");
            let start = Instant::now();
            fast_path.add_tun(first.index()).unwrap();
            fast_path.add_tun(second.index()).unwrap();
            assert!(start.elapsed() < Duration::from_secs(1));
            ATTACHES.held("oxw1");
            assert_eq!(fast_path.stats().uplinks_waiting, 2);

            let peer = std::net::UdpSocket::bind("127.0.0.8:2152").unwrap();
            peer.set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x1001);
            let local = "127.0.0.1:2152".parse().unwrap();
            fast_path
                .shortcut(first.index(), &Shortcut::one(local, 1, remote, Some(9)))
                .unwrap();
            let application = std::net::UdpSocket::bind("198.18.0.2:4000").unwrap();
            let server = "203.0.113.9:9";
            let mut packet = [0; 2048];
            application.send_to(b"waiting", server).unwrap();
            let read = runtime
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(2), first.recv(&mut packet)).await
                })
                .expect("the reader did not take the packet of a TUN that waits")
                .unwrap();
            assert!(packet[..read].ends_with(b"waiting"));

            let start = Instant::now();
            fast_path.remove_tun(second.index());
            assert!(start.elapsed() < Duration::from_secs(1));
            let stats = fast_path.stats();
            assert_eq!(stats.uplinks_waiting, 1);
            assert_eq!(stats.uplinks_removed_waiting, 1);
            ATTACHES.open("oxw1");
            until("the uplink of oxw1 came on", || {
                fast_path.stats().uplinks_waiting == 0 && uplinks("oxw1") == 1
            });

            application.send_to(b"carried", server).unwrap();
            let (length, _) = peer.recv_from(&mut packet).expect("no G-PDU on N3");
            assert!(packet[..length].ends_with(b"carried"));
            let reader = runtime.block_on(async {
                tokio::time::timeout(Duration::from_millis(200), first.recv(&mut packet)).await
            });
            assert!(reader.is_err(), "the reader took a packet of the program");
            assert_eq!(uplinks("oxw2"), 0);
            assert_eq!(fast_path.stats().uplink_attach_failures, 0);
        });
    }

    /// Until `decap` is on its N3 interface, the downlink of a short-cut
    /// tunnel comes through the endpoint's socket, and then through the
    /// kernel. An interface whose attach failed gets `decap` with the next
    /// short-cut through it.
    #[test]
    #[ignore = "needs root"]
    fn the_downlink_waits_in_userspace_for_its_program_which_a_failed_attach_does_not_lose() {
        crate::bounded(|| {
            isolate();
            for args in [
                "link set lo up",
                "link add n3r type veth peer name n3r-peer",
                "address add 192.0.2.1/24 dev n3r",
                "link set n3r up",
                "link set n3r-peer up",
            ] {
                let status = std::process::Command::new("ip")
                    .args(args.split(' '))
                    .status()
                    .unwrap();
                assert!(status.success(), "ip {args}");
            }
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let fast_path = FastPath::load().unwrap();
            let ue = Ipv4Addr::new(198, 18, 0, 2);
            let routing = crate::tun::Routing::UePolicy {
                addresses: crate::tun::Addresses::ipv4(ue),
                table: 29100,
                priority: 15100,
            };
            let port = {
                let _runtime = runtime.enter();
                crate::tun::TunPort::create(crate::tun::TunConfig::new("oxu3", routing)).unwrap()
            };
            fast_path.add_tun(port.index()).unwrap();

            // A failed attach leaves the interface to the next short-cut.
            let n3r = |fast_path: &FastPath| {
                let remote = RemoteTunnel::new("192.0.2.8:2152".parse().unwrap(), 0x2001);
                let local = "192.0.2.1:2152".parse().unwrap();
                fast_path.shortcut(port.index(), &Shortcut::one(local, 2, remote, Some(9)))
            };
            let index = Netlink::new().unwrap().index_of("n3r").unwrap();
            ATTACHES.fail_next("n3r");
            n3r(&fast_path).unwrap();
            until("the failed attach left the interface marked", || {
                !lock(&fast_path.inner.state).n3s.contains(&index)
            });
            assert_eq!(decap_on("n3r"), 0);
            n3r(&fast_path).unwrap();
            until(
                "the short-cut after a failed attach attached no decap",
                || decap_on("n3r") == 1,
            );
            fast_path.end_shortcut(port.index());

            // The downlink through loopback, before and after its decap.
            runtime.block_on(async {
                let (gnb, mut received) = crate::Endpoint::bind("127.0.0.1:2152".parse().unwrap())
                    .await
                    .unwrap();
                let peer = tokio::net::UdpSocket::bind("127.0.0.9:2152").await.unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
                ATTACHES.close("lo");
                let local = "127.0.0.1:2152".parse().unwrap();
                fast_path
                    .shortcut(port.index(), &Shortcut::one(local, teid, remote, Some(9)))
                    .unwrap();
                let inner = crate::ip::udp(
                    std::net::SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 9),
                    std::net::SocketAddrV4::new(ue, 9),
                    b"x",
                )
                .unwrap();
                let g_pdu = crate::Packet::downlink(teid, 9, inner).encode().unwrap();
                let second = std::time::Duration::from_secs(1);
                peer.send_to(&g_pdu, gnb.local_addr().unwrap())
                    .await
                    .unwrap();
                let seen = tokio::time::timeout(second, received.recv()).await;
                assert!(
                    seen.is_ok_and(|packet| packet.is_some()),
                    "the downlink was lost before decap"
                );
                assert_eq!(fast_path.stats().downlink_packets, 0);
                assert_eq!(decap_on("lo"), 0);

                ATTACHES.open("lo");
                until("decap was not attached to loopback", || decap_on("lo") == 1);
                peer.send_to(&g_pdu, gnb.local_addr().unwrap())
                    .await
                    .unwrap();
                let seen = tokio::time::timeout(second / 4, received.recv()).await;
                assert!(
                    seen.is_err(),
                    "the downlink came through userspace after decap"
                );
                assert_eq!(fast_path.stats().downlink_packets, 1);
            });
        });
    }

    /// Links whose announcements are scripted: once they have none left,
    /// the thread is told to stop.
    struct Scripted {
        next: std::collections::VecDeque<io::Result<Vec<Link>>>,
        listen_again: std::collections::VecDeque<io::Result<()>>,
        mtus: HashMap<u32, u32>,
        stop: Arc<AtomicBool>,
        listened_again: usize,
    }

    impl Links for Scripted {
        fn next(&mut self) -> io::Result<Vec<Link>> {
            self.next.pop_front().unwrap_or_else(|| {
                self.stop.store(true, Ordering::Relaxed);
                Err(io::ErrorKind::TimedOut.into())
            })
        }

        fn listen_again(&mut self) -> io::Result<()> {
            self.listened_again += 1;
            self.listen_again.pop_front().unwrap_or(Ok(()))
        }

        fn link(&mut self, index: u32) -> io::Result<Link> {
            let mtu = (self.mtus.get(&index)).ok_or(io::ErrorKind::NotFound)?;
            Ok(link(index, *mtu))
        }
    }

    /// A link without an Ethernet address.
    fn link(index: u32, mtu: u32) -> Link {
        Link {
            index,
            mtu,
            address: None,
        }
    }

    /// The short-cuts through N3 interfaces 3 and 7, and the MTUs that were
    /// applied.
    struct Applied(Mutex<Vec<(u32, u32)>>);

    impl N3Links for Applied {
        fn n3s(&self) -> BTreeSet<u32> {
            BTreeSet::from([3, 7])
        }

        fn apply(&self, changed: Vec<Link>) {
            lock(&self.0).extend(changed.iter().map(|link| (link.index, link.mtu)));
        }
    }

    fn scripted(next: Vec<io::Result<Vec<Link>>>, listen_again: Vec<io::Result<()>>) -> Scripted {
        Scripted {
            next: next.into(),
            listen_again: listen_again.into(),
            mtus: HashMap::from([(3, 1500), (7, 9000)]),
            stop: Arc::new(AtomicBool::new(false)),
            listened_again: 0,
        }
    }

    fn os(code: i32) -> io::Result<Vec<Link>> {
        Err(io::Error::from_raw_os_error(code))
    }

    /// Lost announcements, and a socket that fails once: the thread asks for
    /// every MTU again, and goes on.
    #[test]
    fn the_thread_that_follows_the_mtus_recovers_what_it_can() {
        let applied = Applied(Mutex::new(Vec::new()));
        let mut links = scripted(
            vec![
                Ok(vec![link(3, 1400)]),
                os(libc::ENOBUFS),
                os(libc::EBADF),
                Ok(vec![link(7, 1280)]),
            ],
            vec![],
        );
        let stop = links.stop.clone();
        follow_links(&applied, &stop, &mut links).unwrap();
        assert_eq!(links.listened_again, 1);
        assert_eq!(
            *lock(&applied.0),
            [
                (3, 1400),
                (3, 1500),
                (7, 9000),
                (3, 1500),
                (7, 9000),
                (7, 1280)
            ]
        );
    }

    /// A socket that fails again at once, or that cannot be had again, ends
    /// the thread with its error.
    #[test]
    fn the_thread_that_follows_the_mtus_ends_with_an_error_it_cannot_recover_from() {
        let applied = Applied(Mutex::new(Vec::new()));
        let mut links = scripted(vec![os(libc::EBADF), os(libc::EIO)], vec![]);
        let stop = links.stop.clone();
        let error = follow_links(&applied, &stop, &mut links).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert_eq!(links.listened_again, 1);

        let mut links = scripted(
            vec![os(libc::EBADF)],
            vec![Err(io::ErrorKind::PermissionDenied.into())],
        );
        let stop = links.stop.clone();
        let error = follow_links(&applied, &stop, &mut links).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn the_embedded_object_holds_what_the_loader_names() {
        // An ELF object for the eBPF machine (247), little-endian.
        assert_eq!(&OBJECT[..4], b"\x7fELF");
        assert_eq!(OBJECT[5], 1);
        assert_eq!(u16::from_le_bytes([OBJECT[18], OBJECT[19]]), 247);
        for name in [
            "uplink",
            "uplink_frame",
            "encap",
            "encap_frame",
            "decap",
            "UPLINKS",
            "DOWNLINKS",
            "FRAME_FILTERS",
            "FRAME_PROGRAMS",
            "STATS",
            "STAGE",
        ] {
            let symbol = format!("\0{name}\0");
            assert!(
                OBJECT
                    .windows(symbol.len())
                    .any(|window| window == symbol.as_bytes()),
                "no {name} in the object"
            );
        }
    }

    /// What a load without the rights says, as aya's errors have it: a
    /// cause whose text is in that of its error is not said again.
    #[test]
    fn an_error_says_each_of_its_causes_once() {
        #[derive(Debug)]
        struct Error(&'static str, Option<Box<Error>>);
        impl fmt::Display for Error {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.0)
            }
        }
        impl std::error::Error for Error {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.1.as_deref().map(|error| error as _)
            }
        }
        let kernel = Error("Operation not permitted (os error 1)", None);
        let map = Error("failed to create map `UPLINKS`", Some(Box::new(kernel)));
        let loader = Error(
            "map error: failed to create map `UPLINKS`",
            Some(Box::new(map)),
        );
        assert_eq!(
            other("load the eBPF programs", loader).to_string(),
            "load the eBPF programs: map error: failed to create map `UPLINKS`: \
             Operation not permitted (os error 1)"
        );
    }

    /// Linux refuses a load without the rights: the error says which.
    #[test]
    fn an_error_for_want_of_a_right_says_which_rights() {
        #[derive(Debug)]
        struct Error(io::Error);
        impl fmt::Display for Error {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("failed to create map `UPLINKS`")
            }
        }
        impl std::error::Error for Error {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let error = other(
            "load the eBPF programs",
            Error(io::Error::from_raw_os_error(libc::EPERM)),
        );
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "load the eBPF programs: failed to create map `UPLINKS`: \
             Operation not permitted (os error 1) \
             (the fast path needs CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN)"
        );
        let error = context(
            io::Error::from_raw_os_error(libc::EPERM),
            "create the stage",
        );
        assert_eq!(
            error.to_string(),
            "create the stage: Operation not permitted (os error 1) \
             (the fast path needs CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN)"
        );
    }

    /// A tunnel through N3 interface `n3` of MTU `mtu`, of local TEID
    /// `teid`.
    fn carried(teid: u32, n3: u32, mtu: u16) -> Carried {
        Carried {
            local_teid: teid.to_be_bytes(),
            peer: [127, 0, 0, 9],
            teid: [0, 0, 0x10, 1],
            n3,
            mtu,
            padding: [0; 2],
        }
    }

    /// The state of a TUN with `tunnels`, whose uplink goes into the first.
    fn resolved(tunnels: Vec<Carried>) -> Resolved {
        Resolved {
            number: 0,
            frames: false,
            versions: Versions::ALL,
            local: [127, 0, 0, 1],
            tunnels,
            entries: Vec::new(),
            ethernet: None,
            otherwise: target_of(shortcut::Target::Tunnel {
                index: 0,
                qfi: Some(9),
            }),
        }
    }

    /// State `number` of map `STATES`.
    fn state_of(shortcuts: &Mutex<Shortcuts>, number: u32) -> Option<TunState> {
        lock(shortcuts).states.get(&number, 0).ok()
    }

    /// The packets that interface `name` dropped when it was to send them.
    fn dropped(name: &str) -> u64 {
        let devices = std::fs::read_to_string("/proc/thread-self/net/dev").unwrap();
        let counters = (devices.lines())
            .find_map(|line| line.trim().strip_prefix(name)?.strip_prefix(':'))
            .unwrap();
        // Eight counters of what it received, then those of what it sent.
        let counter = counters.split_whitespace().nth(8 + 3).unwrap();
        counter.parse().unwrap()
    }

    /// Both ends of a stage that is up send: Linux drops what they send
    /// until a work of its own saw their carrier, which waits while other
    /// devices are made.
    #[test]
    #[ignore = "needs root"]
    fn a_stage_that_is_up_sends() {
        crate::bounded(|| {
            isolate();
            let stop = AtomicBool::new(false);
            let lost: u64 = std::thread::scope(|scope| {
                for name in ["oxa", "oxb"] {
                    let stop = &stop;
                    scope.spawn(move || {
                        while !stop.load(Ordering::Relaxed) {
                            drop(Stage::create(name, &format!("{name}far")).unwrap());
                        }
                    });
                }
                let lost = (0..20).map(|_| {
                    let (mut stage, far) = Stage::create("oxsa", "oxsb").unwrap();
                    stage.set_up(far).unwrap();
                    inject(stage.index, &[0; 60]);
                    inject(far, &[0; 60]);
                    dropped("oxsa") + dropped("oxsb")
                });
                let lost = lost.sum();
                stop.store(true, Ordering::Relaxed);
                lost
            });
            assert_eq!(lost, 0);
        });
    }

    /// An announced link that is no N3 of a short-cut, or whose MTU did not
    /// change, has nothing written; a TUN with a tunnel through it has the
    /// MTU in each such tunnel.
    #[test]
    fn a_change_of_mtu_is_for_the_short_cuts_through_its_link() {
        let tuns = HashMap::from([
            (10, resolved(vec![carried(1, 1, 1500)])),
            (11, resolved(vec![carried(2, 1, 9000), carried(3, 2, 9000)])),
            (12, resolved(vec![carried(4, 2, 1500)])),
        ]);
        let mut changed = with_mtu(&tuns, 1, 1500);
        changed.sort_by_key(|(tun, _)| *tun);
        let changed: Vec<(u32, Vec<(u32, u16)>)> = changed
            .into_iter()
            .map(|(tun, resolved)| {
                let tunnels = resolved.tunnels.iter();
                (tun, tunnels.map(|tunnel| (tunnel.n3, tunnel.mtu)).collect())
            })
            .collect();
        assert_eq!(changed, [(11, vec![(1, 1500), (2, 9000)])]);
        assert!(with_mtu(&tuns, 3, 1400).is_empty());
        // A loopback interface has 65536, more than an entry holds.
        let changed = with_mtu(&tuns, 2, 65536);
        assert_eq!(changed.len(), 2);
        assert!(changed.iter().all(|(_, resolved)| {
            (resolved.tunnels.iter()).any(|tunnel| tunnel.n3 == 2 && tunnel.mtu == u16::MAX)
        }));
    }

    #[test]
    fn map_layouts_have_no_implicit_padding() {
        assert_eq!(size_of::<Carried>(), 4 * 3 + 4 + 2 + 2);
        assert_eq!(size_of::<Target>(), 2);
        assert_eq!(size_of::<Entry>(), size_of::<Filter>() + 2 + 6);
        assert_eq!(
            size_of::<TunState>(),
            4 + 4
                + 1
                + 1
                + 2
                + 4
                + size_of::<Carried>() * TUNNELS
                + 4
                + size_of::<Entry>() * FILTERS
        );
        assert_eq!(std::mem::offset_of!(TunState, entry) % 8, 0);
        assert_eq!(size_of::<DownlinkKey>(), 8);
        // TEIDs and addresses are in network order, as in the packets.
        let key = resolved(vec![carried(0x0102_0304, 1, 1500)]).keys()[0];
        assert_eq!((key.local, key.teid), ([127, 0, 0, 1], [1, 2, 3, 4]));
    }

    #[test]
    fn only_the_far_end_of_this_crate_s_stages_is_looked_at() {
        assert!(is_far_end("oxs0000beefb"));
        for name in [
            "oxs0000beefa",
            "oxs4242b",
            "oxs0000beegb",
            "oxu0000beefb",
            "veth0000beefb",
            "oxsb",
        ] {
            assert!(!is_far_end(name), "{name}");
        }
    }

    #[test]
    fn a_peer_on_this_host_is_routed_through_loopback() {
        crate::bounded(|| {
            let mut netlink = Netlink::new().unwrap();
            let (local, peer) = (Ipv4Addr::new(127, 0, 0, 3), Ipv4Addr::new(127, 0, 0, 9));
            let n3 = netlink.route_interface(local, peer).unwrap();
            assert_eq!(name_of(n3).unwrap(), "lo");
            // TEST-NET-1 is nobody's address: nothing is sent from it.
            assert!(
                netlink
                    .route_interface(Ipv4Addr::new(192, 0, 2, 77), peer)
                    .is_err()
            );
        });
    }

    /// The downlink of an N3 interface is steered where its driver runs XDP
    /// in driver mode, never on a veth, a bond or an interface without a
    /// driver (loopback), and never with the option off.
    #[test]
    fn the_downlink_is_steered_by_the_driver_of_n3_unless_the_option_is_off() {
        let on = Options::default();
        let off = Options {
            steer_downlink: false,
        };
        assert!(on.steer_downlink);
        for driver in ["virtio_net", "mlx5_core", "ixgbe"] {
            assert!(steers(&on, Some(driver)), "{driver}");
            assert!(!steers(&off, Some(driver)), "{driver}");
        }
        assert!(!steers(&on, Some("veth")));
        assert!(!steers(&on, Some("bonding")));
        assert!(!steers(&on, None));
    }

    /// Run XDP program `fd` once on `frame` (BPF_PROG_TEST_RUN), received
    /// on loopback: its verdict, and the frame as it left it, from its
    /// metadata on.
    fn test_run(fd: i32, frame: &[u8]) -> (u32, Vec<u8>) {
        let mut out = vec![0; 4096];
        // The fields of `test` in union bpf_attr, up to `batch_size`.
        #[repr(C, align(8))]
        struct TestRun {
            prog_fd: u32,
            retval: u32,
            data_size_in: u32,
            data_size_out: u32,
            data_in: u64,
            data_out: u64,
            repeat: u32,
            duration: u32,
            ctx_size_in: u32,
            ctx_size_out: u32,
            ctx_in: u64,
            ctx_out: u64,
            flags: u32,
            cpu: u32,
            batch_size: u32,
            /// The kernel refuses an attribute whose octets past the fields
            /// that it knows are not zero: the padding is written.
            padding: u32,
        }
        const BPF_PROG_TEST_RUN: libc::c_long = 10;
        let mut attr = TestRun {
            prog_fd: fd as u32,
            retval: 0,
            data_size_in: frame.len() as u32,
            data_size_out: out.len() as u32,
            data_in: frame.as_ptr() as u64,
            data_out: out.as_mut_ptr() as u64,
            repeat: 1,
            duration: 0,
            ctx_size_in: 0,
            ctx_size_out: 0,
            ctx_in: 0,
            ctx_out: 0,
            flags: 0,
            cpu: 0,
            batch_size: 0,
            padding: 0,
        };
        // SAFETY: the attribute and the frame outlive the call, which
        // writes the attribute's out fields alone.
        let done = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_TEST_RUN,
                &raw mut attr,
                size_of::<TestRun>(),
            )
        };
        assert_eq!(done, 0, "{}", io::Error::last_os_error());
        out.truncate(attr.data_size_out as usize);
        (attr.retval, out)
    }

    /// Write the checksum of IPv4 header `header`, of 20 octets.
    fn set_checksum(header: &mut [u8]) {
        header[10..12].fill(0);
        let sum = header.chunks(2).fold(0u32, |sum, word| {
            sum + u32::from(u16::from_be_bytes([word[0], word[1]]))
        });
        let sum = (sum & 0xffff) + (sum >> 16);
        let sum = (sum & 0xffff) + (sum >> 16);
        header[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    }

    /// A G-PDU from 192.0.2.2 to 192.0.2.1 for TEID `teid`, around an IPv4
    /// UDP packet from 198.51.100.7:`port` to the UE; `fragment` sets the
    /// outer header's More Fragments flag.
    fn g_pdu(teid: u32, port: u16, fragment: bool) -> Vec<u8> {
        let mut inner = vec![
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 198, 51, 100, 7, 10, 45, 0, 2,
        ];
        inner.extend(port.to_be_bytes());
        inner.extend([0x30, 0x39, 0, 8, 0, 0]);
        let mut gtp = vec![0x30, 0xff];
        gtp.extend((inner.len() as u16).to_be_bytes());
        gtp.extend(teid.to_be_bytes());
        gtp.extend(inner);
        let mut udp = vec![0x08, 0x68, 0x08, 0x68];
        udp.extend((8 + gtp.len() as u16).to_be_bytes());
        udp.extend([0, 0]);
        udp.extend(gtp);
        let flags = if fragment { 0x20 } else { 0 };
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, flags, 0, 64, 17, 0, 0, 192, 0, 2, 2, 192, 0, 2, 1,
        ];
        ip[2..4].copy_from_slice(&(20 + udp.len() as u16).to_be_bytes());
        set_checksum(&mut ip);
        ip.extend(udp);
        let mut frame = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00];
        frame.extend(ip);
        frame
    }

    /// `steer` decapsulates a G-PDU of a short-cut tunnel to the address of
    /// its N3 interface: the inner packet goes on behind an Ethernet header
    /// that names its TUN, after metadata that `decap` reads, and, while the
    /// steering is on, to a CPU of `TARGETS`. Under Congestion Experienced,
    /// an ECN-capable inner packet takes the mark, and under ECT(1) an
    /// ECT(0) packet becomes ECT(1) (RFC 6040 §4.2). Any other frame passes as
    /// it came: a G-PDU of another TEID, in a fragment, of a VLAN, to
    /// another port or to another host's address, or around a packet of an IP
    /// version that the session does not have.
    #[test]
    #[ignore = "needs root"]
    fn steer_decapsulates_the_g_pdus_of_the_short_cut_tunnels() {
        crate::bounded(|| {
            isolate();
            let fast_path = FastPath::load().unwrap();
            let shortcuts = lock(&fast_path.inner.state).shortcuts.clone();
            let tunnel = carried(0x1001, 1, 1500);
            let write = |versions| {
                let state = Resolved {
                    versions,
                    local: [192, 0, 2, 1],
                    ..resolved(vec![tunnel])
                };
                lock(&shortcuts).write(9, state).unwrap();
            };
            write(Versions::ALL);
            let mut ebpf = lock(&fast_path.inner.programs);
            {
                let cpus = ebpf.map_mut("CPUS").unwrap();
                let mut cpus: CpuMap<&mut MapData> = CpuMap::try_from(cpus).unwrap();
                cpus.set(0, CPU_QUEUE, None, 0).unwrap();
                let list = ebpf.map_mut("TARGETS").unwrap();
                let mut list: Array<&mut MapData, u32> = Array::try_from(list).unwrap();
                list.set(1, 0, 0).unwrap();
                list.set(0, 1, 0).unwrap();
            }
            // A test run receives its frame on loopback, of index 1.
            (lock(&shortcuts).decapsulate_to(1, [2, 0, 0, 0, 0, 1])).unwrap();
            let fd = {
                use std::os::fd::AsFd as _;
                let steer = xdp(&mut ebpf, "steer").unwrap();
                steer.fd().unwrap().as_fd().as_raw_fd()
            };
            drop(ebpf);
            const XDP_PASS: u32 = 2;
            const XDP_REDIRECT: u32 = 4;
            // The frame of TUN 9 that `steer` leaves of the inner packet
            // `inner`, with its verdict.
            let decapsulated = |frame: &[u8], inner: &[u8], verdict: u32| {
                let (got, out) = test_run(fd, frame);
                assert_eq!(got, verdict);
                let word = |at: usize| u32::from_ne_bytes(out[at..at + 4].try_into().unwrap());
                assert_eq!((word(0), word(4)), (0x4f58_4755, 9), "the metadata");
                assert_ne!(word(8), 0, "the hash of the flow");
                let mut header = vec![0; 6];
                header.extend([2, 0, 0, 0, 0, 9, 0x08, 0x00]);
                assert_eq!(out[12..26], header);
                assert_eq!(out[26..], *inner);
            };
            // The inner packet of the G-PDUs that `g_pdu` writes.
            const INNER: usize = 14 + 20 + 8 + 8;
            let passes = |frame: &[u8]| assert_eq!(test_run(fd, frame), (XDP_PASS, frame.to_vec()));
            for on in [false, true] {
                set_steering(&fast_path.inner, on).unwrap();
                let verdict = if on { XDP_REDIRECT } else { XDP_PASS };
                for port in [53, 5001, 40000] {
                    let frame = g_pdu(0x1001, port, false);
                    decapsulated(&frame, &frame[INNER..], verdict);
                }
                let mut congested = g_pdu(0x1001, 53, false);
                congested[14 + 1] = 0b11;
                set_checksum(&mut congested[14..34]);
                // ECT(0), which becomes CE.
                congested[INNER + 1] = 0b10;
                set_checksum(&mut congested[INNER..INNER + 20]);
                let mut marked = congested[INNER..].to_vec();
                marked[1] = 0b11;
                set_checksum(&mut marked[..20]);
                decapsulated(&congested, &marked, verdict);
                // ECT(0) under ECT(1), which becomes ECT(1).
                let mut ect_1 = g_pdu(0x1001, 53, false);
                ect_1[14 + 1] = 0b01;
                set_checksum(&mut ect_1[14..34]);
                ect_1[INNER + 1] = 0b10;
                set_checksum(&mut ect_1[INNER..INNER + 20]);
                let mut left = ect_1[INNER..].to_vec();
                left[1] = 0b01;
                set_checksum(&mut left[..20]);
                decapsulated(&ect_1, &left, verdict);

                // An IPv4 packet for a session of IPv6 alone.
                write(Versions::of(&Routing::UePolicy {
                    addresses: Addresses::ipv6(Ipv6::InterfaceIdentifier(1)),
                    table: 1,
                    priority: 1,
                }));
                passes(&g_pdu(0x1001, 53, false));
                write(Versions::ALL);

                passes(&g_pdu(0x1002, 53, false));
                passes(&g_pdu(0x1001, 53, true));
                let mut tagged = g_pdu(0x1001, 53, false);
                tagged.splice(12..12, [0x81, 0x00, 0x00, 0x07]);
                passes(&tagged);
                let mut other = g_pdu(0x1001, 53, false);
                other[14 + 20 + 2..14 + 20 + 4].copy_from_slice(&2153_u16.to_be_bytes());
                passes(&other);
                let mut elsewhere = g_pdu(0x1001, 53, false);
                elsewhere[5] = 2;
                passes(&elsewhere);
            }
        });
    }

    /// The one's complement sum of `octets` in 16-bit words, the last one
    /// padded (RFC 1071), folded.
    fn sum(octets: &[u8]) -> u32 {
        let sum = octets.chunks(2).fold(0u32, |sum, word| {
            sum + u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]))
        });
        let sum = (sum & 0xffff) + (sum >> 16);
        (sum & 0xffff) + (sum >> 16)
    }

    /// The checksum of `segment`, of protocol `protocol` between the
    /// addresses `addresses` (source then destination, IPv4 or IPv6).
    fn l4_checksum(addresses: &[u8], protocol: u8, segment: &[u8]) -> [u8; 2] {
        let mut pseudo = addresses.to_vec();
        pseudo.extend([0, protocol]);
        pseudo.extend((segment.len() as u16).to_be_bytes());
        let sum = sum(&pseudo) + sum(segment);
        let sum = (sum & 0xffff) + (sum >> 16);
        (!(sum as u16)).to_be_bytes()
    }

    /// An IPv4 or IPv6 packet from 198.51.100.7 (2001:db8::7) to the UE of
    /// protocol `protocol` around `segment`, whose checksum, at `checksum`
    /// in the segment, is written, wrong where `wrong`.
    fn inner_packet(
        ipv4: bool,
        protocol: u8,
        segment: &[u8],
        checksum: usize,
        wrong: bool,
    ) -> Vec<u8> {
        let mut segment = segment.to_vec();
        let mut packet = if ipv4 {
            let mut header = vec![
                0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0, 198, 51, 100, 7, 10, 45, 0, 2,
            ];
            header[2..4].copy_from_slice(&((20 + segment.len()) as u16).to_be_bytes());
            set_checksum(&mut header);
            header
        } else {
            let mut header = vec![0x60, 0, 0, 0, 0, 0, protocol, 64];
            header[4..6].copy_from_slice(&(segment.len() as u16).to_be_bytes());
            header.extend([0x20, 0x01, 0x0d, 0xb8].iter().chain(&[0; 11]).chain(&[7]));
            header.extend([0x20, 0x01, 0x0d, 0xb8].iter().chain(&[0; 11]).chain(&[2]));
            header
        };
        let addresses = if ipv4 {
            packet[12..20].to_vec()
        } else {
            packet[8..40].to_vec()
        };
        segment[checksum..checksum + 2].fill(0);
        let mut written = l4_checksum(&addresses, protocol, &segment);
        if wrong {
            written[1] ^= 0x40;
        }
        segment[checksum..checksum + 2].copy_from_slice(&written);
        packet.extend(segment);
        packet
    }

    /// A G-PDU from 192.0.2.2 to 192.0.2.1 for TEID 0x1001 around `inner`,
    /// with a UDP checksum where `checksum`.
    fn g_pdu_around(inner: &[u8], checksum: bool) -> Vec<u8> {
        let mut gtp = vec![0x30, 0xff];
        gtp.extend((inner.len() as u16).to_be_bytes());
        gtp.extend(0x1001_u32.to_be_bytes());
        gtp.extend(inner);
        let mut udp = vec![0x08, 0x68, 0x08, 0x68];
        udp.extend((8 + gtp.len() as u16).to_be_bytes());
        udp.extend([0, 0]);
        udp.extend(gtp);
        if checksum {
            let written = l4_checksum(&[192, 0, 2, 2, 192, 0, 2, 1], 17, &udp);
            udp[6..8].copy_from_slice(&written);
        }
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 2, 192, 0, 2, 1,
        ];
        ip[2..4].copy_from_slice(&(20 + udp.len() as u16).to_be_bytes());
        set_checksum(&mut ip);
        ip.extend(udp);
        let mut frame = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00];
        frame.extend(ip);
        frame
    }

    /// A G-PDU that passes on its CPU loses its headers in `steer` only
    /// where no checksum of its inner packet can go unchecked: a driver
    /// gives its sk_buff the card's verdict on the outer UDP checksum, which
    /// Linux takes for the inner one. A TCP segment or a UDP datagram whose
    /// checksum holds, in a G-PDU whose UDP checksum holds, and an IPv4 UDP
    /// datagram without a checksum, lose them; one whose checksum is wrong,
    /// one in a G-PDU without a UDP checksum or with a wrong one, one that
    /// the G-PDU does not hold exactly, a UDP datagram whose UDP length is
    /// not its IP payload's, and another protocol keep them, for `decap`. A G-PDU that goes through the cpumap, whose sk_buff Linux
    /// makes without a verdict, loses them in each case.
    #[test]
    #[ignore = "needs root"]
    fn steer_decapsulates_a_passing_g_pdu_only_where_its_inner_checksum_holds() {
        crate::bounded(|| {
            isolate();
            let fast_path = FastPath::load().unwrap();
            let shortcuts = lock(&fast_path.inner.state).shortcuts.clone();
            let state = Resolved {
                local: [192, 0, 2, 1],
                ..resolved(vec![carried(0x1001, 1, 1500)])
            };
            lock(&shortcuts).write(9, state).unwrap();
            let mut ebpf = lock(&fast_path.inner.programs);
            {
                let cpus = ebpf.map_mut("CPUS").unwrap();
                let mut cpus: CpuMap<&mut MapData> = CpuMap::try_from(cpus).unwrap();
                cpus.set(0, CPU_QUEUE, None, 0).unwrap();
                let list = ebpf.map_mut("TARGETS").unwrap();
                let mut list: Array<&mut MapData, u32> = Array::try_from(list).unwrap();
                list.set(1, 0, 0).unwrap();
                list.set(0, 1, 0).unwrap();
            }
            (lock(&shortcuts).decapsulate_to(1, [2, 0, 0, 0, 0, 1])).unwrap();
            let fd = {
                use std::os::fd::AsFd as _;
                let steer = xdp(&mut ebpf, "steer").unwrap();
                steer.fd().unwrap().as_fd().as_raw_fd()
            };
            drop(ebpf);
            const XDP_PASS: u32 = 2;
            const XDP_REDIRECT: u32 = 4;
            const INNER: usize = 14 + 20 + 8 + 8;
            // A TCP segment with a payload, and a UDP datagram.
            let tcp: Vec<u8> = [
                0x30, 0x39, 0x13, 0x89, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff,
            ]
            .into_iter()
            .chain([0; 4])
            .chain(*b"payload of a segment")
            .collect();
            let udp: Vec<u8> = [0x30, 0x39, 0x13, 0x89, 0, 29, 0, 0]
                .into_iter()
                .chain(*b"a UDP datagram's text")
                .collect();
            let decapsulated = |frame: &[u8], verdict: u32| {
                let (got, out) = test_run(fd, frame);
                assert_eq!(got, verdict);
                let word = |at: usize| u32::from_ne_bytes(out[at..at + 4].try_into().unwrap());
                assert_eq!((word(0), word(4)), (0x4f58_4755, 9), "the metadata");
                assert_eq!(out[26..], frame[INNER..]);
            };
            let whole = |frame: &[u8]| assert_eq!(test_run(fd, frame), (XDP_PASS, frame.to_vec()));
            for on in [false, true] {
                set_steering(&fast_path.inner, on).unwrap();
                let verdict = if on { XDP_REDIRECT } else { XDP_PASS };
                // The inner packet loses its headers where it may, and keeps
                // them on its CPU where it may not.
                let check = |frame: &[u8], holds: bool| {
                    if holds || on {
                        decapsulated(frame, verdict);
                    } else {
                        whole(frame);
                    }
                };
                for ipv4 in [true, false] {
                    for (protocol, segment, at) in [(6, &tcp, 16), (17, &udp, 6)] {
                        let good = inner_packet(ipv4, protocol, segment, at, false);
                        let bad = inner_packet(ipv4, protocol, segment, at, true);
                        check(&g_pdu_around(&good, true), true);
                        check(&g_pdu_around(&bad, true), false);
                        check(&g_pdu_around(&good, false), false);
                        let mut wrong = g_pdu_around(&good, true);
                        wrong[14 + 20 + 7] ^= 0x01;
                        check(&wrong, false);
                        // Two octets past the inner packet, in the G-PDU.
                        let mut longer = good.clone();
                        longer.extend([0, 1]);
                        check(&g_pdu_around(&longer, true), false);
                    }
                    // A UDP datagram whose UDP length is one octet short of
                    // its IP payload, with a checksum over the payload:
                    // Linux checks it over its UDP length, where it fails.
                    let mut short = udp.clone();
                    short[5] -= 1;
                    let short = inner_packet(ipv4, 17, &short, 6, false);
                    check(&g_pdu_around(&short, true), false);
                    // An ICMP or ICMPv6 Echo Request.
                    let (protocol, kind) = if ipv4 { (1, 8) } else { (58, 128) };
                    let echo = [kind, 0, 0, 0, 0, 1, 0, 1, 0xaa, 0xbb];
                    let icmp = inner_packet(ipv4, protocol, &echo, 2, false);
                    check(&g_pdu_around(&icmp, true), false);
                }
                // An IPv4 UDP datagram without a checksum, in a G-PDU without one.
                let mut plain = inner_packet(true, 17, &udp, 6, false);
                plain[20 + 6..20 + 8].fill(0);
                check(&g_pdu_around(&plain, false), true);
            }
        });
    }

    /// Send `frame` out of interface `name`, whose peer receives it.
    fn inject_on(name: &str, frame: &[u8]) {
        inject(Netlink::new().unwrap().index_of(name).unwrap(), frame);
    }

    /// Send `frame` out of interface `index`.
    fn inject(index: u32, frame: &[u8]) {
        // SAFETY: no pointer.
        let socket =
            unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        assert!(socket >= 0, "packet socket: {}", io::Error::last_os_error());
        // SAFETY: a new descriptor, owned from here on.
        let socket = unsafe { OwnedFd::from_raw_fd(socket) };
        // SAFETY: plain data, for which all zeros is valid.
        let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        address.sll_family = libc::AF_PACKET as u16;
        address.sll_protocol = (libc::ETH_P_IP as u16).to_be();
        address.sll_ifindex = index as i32;
        address.sll_halen = 6;
        // SAFETY: the frame and the address outlive the call.
        let sent = unsafe {
            libc::sendto(
                socket.as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
                0,
                (&raw const address).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        assert_eq!(
            sent,
            frame.len() as isize,
            "send a frame: {}",
            io::Error::last_os_error()
        );
    }

    /// A G-PDU of a short-cut tunnel to the address of an N3 interface that
    /// runs `steer` reaches its UE, where the fast path, its TUN and the
    /// programs were made with [`RIGHTS`] alone. `decap` hands the packet that `steer`
    /// decapsulated to its TUN by its metadata, also where Linux would drop
    /// it as a frame to another host's address. A G-PDU to another host's
    /// address, which a promiscuous interface receives, stays as it came,
    /// and Linux drops it. A veth runs `steer` in driver mode here, which
    /// the loader does not give it.
    #[test]
    #[ignore = "needs root"]
    fn decap_hands_what_steer_decapsulated_to_its_tun() {
        crate::bounded(|| {
            isolate();
            for args in [
                "link set lo up",
                "link add n3x type veth peer name n3x-peer",
                "address add 192.0.2.1/24 dev n3x",
                "link set n3x up",
                "link set n3x-peer up",
            ] {
                let status = std::process::Command::new("ip")
                    .args(args.split(' '))
                    .status()
                    .unwrap();
                assert!(status.success(), "ip {args}");
            }
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let fast_path = with_rights(&RIGHTS_OF_THE_FAST_PATH, FastPath::load).unwrap();
            let ue = Ipv4Addr::new(198, 18, 0, 2);
            let routing = crate::tun::Routing::UeVrf {
                vrf: with_rights(&RIGHTS_OF_THE_FAST_PATH, || {
                    crate::tun::Vrf::create("oxr5", 29105)
                })
                .unwrap(),
                addresses: crate::tun::Addresses::ipv4(ue),
                metric: 1,
            };
            let port = {
                let _runtime = runtime.enter();
                let config = crate::tun::TunConfig::new("oxu5", routing);
                with_rights(&RIGHTS_OF_THE_FAST_PATH, || {
                    crate::tun::TunPort::create(config)
                })
                .unwrap()
            };
            with_rights(&RIGHTS_OF_THE_FAST_PATH, || fast_path.add_tun(port.index())).unwrap();
            let teid = 0x1001;
            let remote = RemoteTunnel::new("192.0.2.8:2152".parse().unwrap(), 0x2001);
            let local = "192.0.2.1:2152".parse().unwrap();
            let shortcut = Shortcut::one(local, teid, remote, Some(9));
            with_rights(&RIGHTS_OF_THE_FAST_PATH, || {
                fast_path.shortcut(port.index(), &shortcut)
            })
            .unwrap();
            until("decap is not on n3x", || decap_on("n3x") == 1);
            let (index, own) = address_of("n3x").unwrap();
            let shortcuts = lock(&fast_path.inner.state).shortcuts.clone();
            lock(&shortcuts).decapsulate_for("n3x").unwrap();
            {
                let mut ebpf = lock(&fast_path.inner.programs);
                let steer = xdp(&mut ebpf, "steer").unwrap();
                with_rights(&RIGHTS_OF_THE_FAST_PATH, || {
                    steer.attach("n3x", XdpMode::Driver)
                })
                .unwrap();
            }
            let server = std::net::SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
            let frame = |destination: [u8; 6], payload: &[u8]| {
                let inner =
                    crate::ip::udp(server, std::net::SocketAddrV4::new(ue, 9), payload).unwrap();
                let g_pdu = crate::Packet::downlink(teid, 9, inner).encode().unwrap();
                let outer = crate::ip::udp(
                    "192.0.2.8:2152".parse().unwrap(),
                    "192.0.2.1:2152".parse().unwrap(),
                    &g_pdu,
                )
                .unwrap();
                let mut frame = destination.to_vec();
                frame.extend([2, 0, 0, 0, 0, 8, 0x08, 0x00]);
                frame.extend(outer);
                frame
            };
            runtime.block_on(async {
                let socket = tokio::net::UdpSocket::bind("0.0.0.0:9").await.unwrap();
                socket.bind_device(Some(b"oxr5")).unwrap();
                let second = std::time::Duration::from_secs(1);
                let mut payload = [0; 16];
                let mut received = async |what: &str| {
                    let length = tokio::time::timeout(second, socket.recv(&mut payload))
                        .await
                        .unwrap_or_else(|_| panic!("the G-PDU {what} did not reach the UE"))
                        .unwrap();
                    assert_eq!(&payload[..length], what.as_bytes());
                };
                inject_on("n3x-peer", &frame(own, b"to n3x"));
                received("to n3x").await;
                let elsewhere = [2, 0, 0, 0, 0, 9];
                inject_on("n3x-peer", &frame(elsewhere, b"elsewhere"));
                // The address of another host, given to `steer` as N3's:
                // only the metadata take the packet to its TUN.
                (lock(&shortcuts).decapsulate_to(index, elsewhere)).unwrap();
                inject_on("n3x-peer", &frame(elsewhere, b"by its metadata"));
                received("by its metadata").await;
            });
            assert_eq!(fast_path.stats().downlink_packets, 2);
        });
    }

    /// `steer` steers from the second second in a row in which the CPU of
    /// `decap` cannot keep up with N3, and stops at the fifth in a row under
    /// 0.85 of the rate at which it began: a CPU that the steering relieves,
    /// or a rate that dips for less than five seconds, does not turn it
    /// off, and one second of squeezes at a time does not turn it on.
    #[test]
    fn steering_turns_on_after_two_seconds_of_squeezes_and_off_under_the_rate() {
        let mut switch = Switch::default();
        // (squeezed, packets a second), and the state after it.
        let seconds = [
            (false, 100e3, false),
            (true, 300e3, false),
            (false, 300e3, false),
            (true, 320e3, false),
            (true, 330e3, true),
            // Steered: the CPU of `decap` no longer runs short.
            (false, 600e3, true),
            (false, 270e3, true),
            (false, 270e3, true),
            (false, 300e3, true),
            (false, 270e3, true),
            (false, 260e3, true),
            (false, 200e3, true),
            (false, 200e3, true),
            (false, 200e3, false),
            // Off again, and squeezed one second at a time.
            (true, 300e3, false),
            (false, 100e3, false),
            (true, 300e3, false),
            (false, 100e3, false),
        ];
        for (at, &(squeezed, rate, on)) in seconds.iter().enumerate() {
            assert_eq!(switch.second(squeezed, rate), on, "second {at}");
        }
        assert_eq!(switch.turns, 2);
        // A load far past the limit: one CPU carried 200,000 packets a
        // second, then 150,000 once overrun. Steering stops under 0.85 of
        // the higher.
        let mut switch = Switch::default();
        for (rate, squeezed, on) in [
            (200e3, false, false),
            (150e3, true, false),
            (150e3, true, true),
            (600e3, false, true),
            (165e3, false, true),
            (160e3, false, true),
            (160e3, false, true),
            (160e3, false, true),
            (160e3, false, false),
        ] {
            assert_eq!(switch.second(squeezed, rate), on, "{rate}");
        }
    }

    /// The load since a reading: the CPU that carried the most of `decap`
    /// says whether it ran short, squeezed or busy, every CPU gives the
    /// rate.
    #[test]
    fn the_load_is_that_of_the_cpu_that_carried_the_most_of_decap() {
        let at = Instant::now();
        // SAFETY: sysconf has no preconditions.
        let hertz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        let before = Load {
            at,
            packets: vec![0, 100, 0],
            squeezes: HashMap::from([(0, 5), (1, 7), (2, 0)]),
            softirq: HashMap::from([(0, 0), (1, 10), (2, 0)]),
        };
        let mut now = Load {
            at: at + Duration::from_secs(2),
            packets: vec![1000, 400_100, 0],
            squeezes: HashMap::from([(0, 9), (1, 7), (2, 3)]),
            // CPU 1, which carried the most, half busy; CPU 0 busy.
            softirq: HashMap::from([(0, 2 * hertz), (1, 10 + hertz), (2, 2 * hertz)]),
        };
        let (short, rate) = now.since(&before);
        assert!(!short);
        assert!((rate - 200_500.0).abs() < 1.0, "{rate}");
        now.squeezes.insert(1, 8);
        assert!(now.since(&before).0, "squeezed");
        now.squeezes.insert(1, 7);
        now.softirq.insert(1, 10 + 2 * hertz * 9 / 10);
        assert!(now.since(&before).0, "busy");
        // Linux 7.0's line: 13 counters, the thirteenth the CPU.
        let stat = "00000010 00000000 00000003 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n\
                    00000020 00000000 0000000a 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000002\n";
        assert_eq!(squeezes(stat), HashMap::from([(0, 3), (2, 10)]));
    }

    /// `steer` decapsulates for the Ethernet address that its N3 interface
    /// has now: the thread that follows the links writes a new one, and
    /// asks for it again once announcements were lost. Another interface's
    /// address is not `steer`'s.
    #[test]
    #[ignore = "needs root"]
    fn steer_follows_the_ethernet_address_of_its_n3_interface() {
        crate::bounded(|| {
            isolate();
            let ip = |args: &str| {
                let status = std::process::Command::new("ip")
                    .args(args.split(' '))
                    .status()
                    .unwrap();
                assert!(status.success(), "ip {args}");
            };
            ip("link add n3m address 02:00:00:00:00:31 type veth peer name n3m-peer");
            let fast_path = FastPath::load().unwrap();
            let shortcuts = lock(&fast_path.inner.state).shortcuts.clone();
            lock(&shortcuts).decapsulate_for("n3m").unwrap();
            let (index, _) = address_of("n3m").unwrap();
            let (peer, _) = address_of("n3m-peer").unwrap();
            let written = |index| {
                let shortcuts = lock(&shortcuts);
                let value = shortcuts.n3_addresses.get(&index, 0).ok();
                value.map(|value| value[..6].to_vec())
            };
            assert_eq!(written(index), Some(vec![2, 0, 0, 0, 0, 0x31]));
            // Announced in this order.
            ip("link set n3m-peer address 02:00:00:00:00:33");
            ip("link set n3m address 02:00:00:00:00:32");
            until("steer kept the former address", || {
                written(index) == Some(vec![2, 0, 0, 0, 0, 0x32])
            });
            assert_eq!(written(peer), None);
            // Asked again, as after lost announcements.
            let mut links = Rtnetlink {
                events: LinkEvents::new().unwrap(),
                requests: Netlink::new().unwrap(),
            };
            ip("link set n3m address 02:00:00:00:00:34");
            let asked = ask(&*shortcuts, &mut links);
            assert_eq!(
                asked
                    .iter()
                    .map(|link| (link.index, link.address))
                    .collect::<Vec<_>>(),
                [(index, Some([2, 0, 0, 0, 0, 0x34]))]
            );
            shortcuts.apply(asked);
            assert_eq!(written(index), Some(vec![2, 0, 0, 0, 0, 0x34]));
        });
    }

    /// With the option on, a veth N3 is not steered: no XDP program on it.
    #[test]
    #[ignore = "needs root"]
    fn a_veth_n3_is_not_steered() {
        crate::bounded(|| {
            isolate();
            let status = std::process::Command::new("ip")
                .args("link add n3s type veth peer name n3s-peer".split(' '))
                .status()
                .unwrap();
            assert!(status.success());
            let fast_path = FastPath::load().unwrap();
            assert_eq!(driver_of("n3s").as_deref(), Some("veth"));
            steer_downlink(&fast_path.inner, "n3s", true).unwrap();
            let shown = std::process::Command::new("ip")
                .args("-d link show n3s".split(' '))
                .output()
                .unwrap();
            let shown = String::from_utf8_lossy(&shown.stdout);
            assert!(!shown.contains("xdp"), "{shown}");
        });
    }
}
