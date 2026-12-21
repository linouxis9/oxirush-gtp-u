//! Carries tunnel packets in the kernel, with eBPF programs.
//!
//! A [`FastPath`] moves packets between a TUN and the network without waking
//! your program. Give each TUN a [`Shortcut`], which says which tunnel each
//! packet of the TUN takes.
//!
//! [`BoundSockets`] makes another program send through a TUN or a VRF, without
//! a change to that program.
//!
//! # Examples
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
//! // Remove the TUN before its tunnel
//! fast_path.end_shortcut(tun);
//! fast_path.remove_tun(tun);
//! gnb.remove(1, 5);
//! # Ok(())
//! # }
//! ```
//!
//! # Requirements
//!
//! - Linux 6.6 or later, `CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON`.
//!   Otherwise, [`FastPath::load`] returns an error.
//! - IPv4 and port 2152 for the endpoint and its peers. Otherwise,
//!   [`FastPath::shortcut`] returns an error. The packets of the UE can be
//!   IPv6.
//! - `rx-gro-list` off on the network interface toward the peer. This is the
//!   default. If it is on, the downlink stays in userspace, and a warning is
//!   logged. Turn it off before you call `load`: the fast path does not look at
//!   it again.
//!
//! Call every method in the network namespace where you called `load`.
//!
//! The programs come prebuilt with the crate.
//!
//! # Packets that stay in userspace
//!
//! The programs leave some downlink packets to userspace, such as:
//!
//! - All packets of a network interface, until the first shortcut through it
//!   has attached its program.
//! - Messages other than G-PDUs.
//! - ICMP Echo Replies and router messages.
//! - IPv6 packets with a Hop-by-Hop Options, Routing or Destination Options
//!   header.
//!
//! And some uplink packets, such as:
//!
//! - All packets of a new TUN, until its program is attached.
//! - Packets that do not fit the MTU of the network interface.
//!
//! The endpoint carries these packets. For this, give it the same shortcut with
//! [`Endpoint::shortcut`](crate::Endpoint::shortcut), before you attach the
//! TUN. If you created the TUN with
//! [`TunPort::create`](crate::tun::TunPort::create), carry these packets
//! yourself.
//!
//! # Changes of a tunnel
//!
//! A shortcut has its own copy of the peer's address and TEID. After an
//! `install` that changes a tunnel, set the shortcut again, on the `FastPath`
//! and on the endpoint. Otherwise, the uplink still goes to the former peer. Do
//! the same after a change of the QoS rules.
//!
//! # Effects on the host
//!
//! [`FastPath::load`] creates a pair of veth interfaces, named `oxs`, eight
//! hexadecimal digits, and `a` or `b`. Dropping the last clone of the
//! `FastPath` removes them. If the process is killed, the next `load` in the
//! same namespace removes them. The programs always end with the process.
//!
//! The programs run on the TUNs and on the network interface toward the peer.
//! If its driver supports XDP, an XDP program runs there too, unless
//! [`Options::steer_downlink`] is off.
//!
//! The programs send G-PDUs with a UDP checksum of 0, and do not check the UDP
//! checksum of the G-PDUs that they receive.
//!
//! [TUNING.md](https://github.com/linouxis9/oxirush-gtp-u/blob/master/TUNING.md)
//! lists the host settings that make the fast path faster.
//!
//! # The CPUs of the downlink
//!
//! The downlink takes two steps:
//!
//! 1. A CPU removes the GTP-U header. It is the CPU that handles the receive
//!    queue of the network interface. The interface picks the queue by the
//!    outer addresses and ports, so all G-PDUs from one port of a peer use the
//!    same CPU. If it is too slow, [`Options::steer_downlink`] can spread this
//!    step over two CPUs.
//! 2. Linux receives the packet from the TUN and gives it to the program. It
//!    picks the CPU by the flow of the packet, among those that the thread
//!    which called [`load`](FastPath::load) and [`add_tun`](FastPath::add_tun)
//!    may use.
//!
//! Packets of one flow stay in order, except if only some of them are
//! fragments, or when step 1 starts or stops to use two CPUs.
//!
//! The second step uses receive packet steering (RPS). If Linux refuses it,
//! `load` logs a warning, and one CPU does both steps.
//!
//! Without root's rights, or if `/sys` shows another network namespace (as after
//! `unshare --net`), only the TUNs that this process creates after `load` get
//! RPS.
//!
//! To set RPS there, the crate changes `net.core.rps_default_mask` of the
//! network namespace while it creates a device. A device that another program
//! creates in this moment gets RPS too. If the process is killed in this moment,
//! the setting stays.
//!
//! # The object
//!
//! The crate contains the compiled programs, `gtpu.o` and `sockets.o` in
//! `src/ebpf`, and their source, `programs.rs` and `sockets.rs`. So you need no
//! nightly toolchain and no eBPF linker to build the crate.
//!
//! To rebuild them, run `ebpf/build.sh`. It needs `bpf-linker`, and the nightly
//! toolchain of `ebpf/rust-toolchain.toml` with `rust-src`. CI also rebuilds
//! them, and fails if the result differs.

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

// Built from `ebpf/programs.rs` by `ebpf/build.sh`.
static OBJECT: &[u8] = aya::include_bytes_aligned!("ebpf/gtpu.o");

// The stage is a veth pair `oxs<8 hexadecimal digits>a` and `…b`, with random
// digits.
const STAGE: &str = "oxs";

// The longest wait until the stage sends packets. On an idle host, this takes
// less than a millisecond.
const STAGE_WAIT: Duration = Duration::from_secs(1);

// The alias of the far end. It tells an old stage from another interface with
// such a name.
const STAGE_ALIAS: &str = "oxirush-gtp-u fast path stage";

// SAFETY: plain data without implicit padding.
unsafe impl Pod for TunState {}
// SAFETY: as above.
unsafe impl Pod for DownlinkKey {}
// SAFETY: as above.
unsafe impl Pod for FrameFilters {}

/// Packet counters of a [`FastPath`], returned by [`FastPath::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FastPathStats {
    /// Uplink packets that the programs sent.
    pub uplink_packets: u64,
    /// Uplink packets that were too long for the network interface. Userspace
    /// sends them.
    pub uplink_oversized: u64,
    /// Uplink packets that the programs dropped because of an error.
    pub uplink_drops: u64,
    /// Uplink packets that the shortcut discards
    /// ([`shortcut::Target::Discard`], or no matching filter).
    pub uplink_discards: u64,
    /// Downlink packets that the programs gave to a TUN.
    pub downlink_packets: u64,
    /// Seconds in which the downlink was spread over two CPUs
    /// ([`Options::steer_downlink`]).
    pub steered_seconds: u64,
    /// How often the spreading of the downlink started or stopped.
    pub steering_turns: u64,
    /// TUNs whose uplink program is not attached yet. Userspace carries their
    /// uplink.
    pub uplinks_waiting: u64,
    /// TUNs whose uplink program could not be attached. Userspace carries their
    /// uplink.
    pub uplink_attach_failures: u64,
    /// TUNs that were removed before their uplink program was attached.
    pub uplinks_removed_waiting: u64,
}

/// Settings of a [`FastPath`], for [`FastPath::load_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// Spreads the downlink over two CPUs when one is too slow. On by default.
    ///
    /// All G-PDUs from one peer usually arrive on one CPU. When this CPU is
    /// overloaded for two seconds in a row, an XDP program starts to spread the
    /// packets by flow. Until then, packets are lost. It stops when the rate
    /// stays low for five seconds. A few packets of a flow can be reordered
    /// when it starts or stops.
    ///
    /// It needs a network driver with XDP. It does not work on a veth, a bond
    /// or loopback, where one CPU carries all packets of a peer.
    ///
    /// Turn it off if the driver loses too much with XDP. For example,
    /// virtio_net turns off its receive offloads while an XDP program is
    /// attached, which `ethtool -k` does not show.
    ///
    /// On an Intel E830 card, Linux logs `hw csum failure` once, then checks the
    /// packets itself.
    ///
    /// [`FastPathStats::steered_seconds`] and [`FastPathStats::steering_turns`]
    /// show when it was active.
    pub steer_downlink: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            steer_downlink: true,
        }
    }
}

/// The eBPF programs that carry the packets of TUNs.
///
/// The [module text](self) has an example, the requirements and the limits.
///
/// Clones share the programs. Dropping the last clone removes them, and
/// userspace carries the packets again.
#[derive(Clone)]
pub struct FastPath {
    inner: Arc<Inner>,
}

struct Inner {
    // Dropped before the programs, because the packets in the stage need them.
    state: Mutex<State>,
    // An attach only locks this. Whoever locks this and `state` locks this
    // first.
    programs: Mutex<Ebpf>,
    options: Options,
    // Whether the thread that turns `steer` on and off runs.
    switching: AtomicBool,
    steered_seconds: AtomicU64,
    steering_turns: AtomicU64,
    // Stops the thread that follows the network interfaces.
    stop: Arc<AtomicBool>,
    // The error that ended this thread, if any.
    mtus: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
    // TUNs for the attaching thread, in order, each with the number of its
    // `add_tun`.
    uplinks: std::sync::mpsc::Sender<(u32, u64)>,
    uplink_attach_failures: AtomicU64,
}

impl Drop for Inner {
    // Ends the shortcuts first. A TUN that still has one loses its uplink while
    // the programs and the stage are removed.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let state = (self.state.get_mut()).unwrap_or_else(std::sync::PoisonError::into_inner);
        let tuns: Vec<u32> = state.tuns.keys().copied().collect();
        for tun in tuns {
            state.end_shortcut(tun);
        }
    }
}

// The bits of a state number, without those of its TUN.
const NUMBER: u32 = NO_IPV6 - 1;
const _: () = assert!(STATE_NUMBERS <= NUMBER);

// The maps, with a copy in memory. The thread that follows the network
// interfaces needs the copy for each announcement, and reading a map takes one
// system call per entry.
struct Shortcuts {
    // `UPLINKS`: the state number of each TUN.
    uplinks: Map<MapData, u32, u32>,
    // `DOWNLINKS`: the state number of each tunnel's TUN.
    downlinks: Map<MapData, DownlinkKey, u32>,
    // `STATES`: the states by number.
    states: Map<MapData, u32, TunState>,
    // `FRAME_FILTERS`: the Ethernet filters of a TAP by state number.
    frame_filters: Map<MapData, u32, FrameFilters>,
    tuns: HashMap<u32, Resolved>,
    // The TUN of each tunnel.
    owners: HashMap<DownlinkKey, u32>,
    // The MTU of each network interface, and the number of tunnels through it.
    // Asking Linux again would wait for the RTNL lock, which each attach of
    // `uplink` holds for a grace period.
    n3s: HashMap<u32, (u16, usize)>,
    // `N3_ADDRESSES`: the Ethernet address of each interface where `steer`
    // decapsulates.
    n3_addresses: Map<MapData, u32, [u8; 8]>,
    // A copy of `n3_addresses`.
    steered: HashMap<u32, [u8; 6]>,
    // Unused state numbers below `next`, without the bits of a TUN.
    free: Vec<u32>,
    next: u32,
    // States that no map names any more. `reclaim` deletes them once no program
    // reads them.
    retired: Vec<u32>,
    // Wakes `reclaim`.
    retiring: Arc<std::sync::Condvar>,
}

// The state of a TUN, and its number in `STATES`.
#[derive(Clone)]
struct Resolved {
    // With `bits`.
    number: u32,
    // Whether this is a TAP.
    frames: bool,
    versions: Versions,
    // The endpoint's address, in network order.
    local: [u8; 4],
    tunnels: Vec<Carried>,
    entries: Vec<Entry>,
    // The Ethernet filters of a TAP, if any.
    ethernet: Option<Box<FrameFilters>>,
    otherwise: Target,
}

impl Resolved {
    fn keys(&self) -> Vec<DownlinkKey> {
        (self.tunnels.iter())
            .map(|tunnel| DownlinkKey {
                local: self.local,
                teid: tunnel.local_teid,
            })
            .collect()
    }

    // What the TUN adds to its state number.
    fn bits(&self) -> u32 {
        let lacks = |version: u8, bit| if self.versions.has(version) { 0 } else { bit };
        let frames = if self.frames { FRAMES } else { 0 };
        frames | lacks(4, NO_IPV4) | lacks(6, NO_IPV6)
    }

    // The TUN's key in `UPLINKS` and the mark of its packets at the stage: its
    // index, with `FRAMES` for a TAP.
    fn mark(&self, tun: u32) -> u32 {
        if self.frames { tun | FRAMES } else { tun }
    }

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
    // Writes a new state, then the entries that name it. Another TUN that had
    // one of these tunnels goes back to userspace. So does `tun` on an error.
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
                    "too many shortcuts on the fast path",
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

    // Writes in an order in which a packet never finds the number of a state,
    // or of its Ethernet filters, that is not there yet.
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

    // Removes the entries that name the state, then retires the state.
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

    // Leaves the state to `reclaim`. No map may name it any more.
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

    fn mtu_of(&self, n3: u32) -> Option<u16> {
        self.n3s.get(&n3).map(|(mtu, _)| *mtu)
    }

    // Writes a new state for each TUN with a tunnel through `n3`.
    fn apply_mtu(&mut self, n3: u32, mtu: u32) {
        for (tun, resolved) in with_mtu(&self.tuns, n3, mtu) {
            if let Err(error) = self.write(tun, resolved) {
                tracing::warn!(
                    "userspace carries interface {tun}: cannot write the new MTU of interface \
                     {n3}: {error}"
                );
            }
        }
        if let Some((former, _)) = self.n3s.get_mut(&n3) {
            *former = u16::try_from(mtu).unwrap_or(u16::MAX);
        }
    }

    // Lets `steer` decapsulate the G-PDUs to the interface's own Ethernet
    // address. Reads the address under this lock, so that no change is missed.
    fn decapsulate_for(&mut self, name: &str) -> io::Result<()> {
        let (index, address) = address_of(name)?;
        self.decapsulate_to(index, address)
    }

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

// The states that need the new MTU, with it.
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

// The shortest time between two waits of `reclaim`. Each wait interrupts every
// CPU.
const RECLAIM_EVERY: Duration = Duration::from_millis(10);

// Deletes the retired states once no program reads them, until `stop`. A
// program that read a number before it was retired may still read the state, so
// `reclaim` waits for all running programs first. One wait serves all states
// retired before it. If a wait fails, the states stay.
//
// The wait relies on `maybe_wait_bpf_programs` (kernel/bpf/syscall.c): after an
// update of an array of maps, Linux waits for an RCU grace period, and TC and
// XDP programs run inside an RCU read section. If a later Linux did not wait
// there, `reclaim` could delete a state that a program reads. No test can see
// this: an expedited grace period takes about 15 µs on an idle host with Linux
// 7.0.
fn reclaim(shortcuts: &Mutex<Shortcuts>, retiring: &std::sync::Condvar, stop: &AtomicBool) {
    let mut grace = match Grace::new() {
        Ok(grace) => grace,
        Err(error) => {
            tracing::warn!("cannot free the memory of ended shortcuts: {error}");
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
            tracing::warn!("cannot free the memory of ended shortcuts: {error}");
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

// An array of maps with one element. Updating it makes Linux wait for every
// running eBPF program.
struct Grace {
    outer: AnyMap,
    inner: Array<MapData, u32>,
}

impl Grace {
    fn new() -> io::Result<Self> {
        let inner = Array::<MapData, u32>::create(1, 0).map_err(io::Error::other)?;
        // The start of `union bpf_attr` for `BPF_MAP_CREATE`, up to `inner_map_fd`.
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

    // Waits for every running eBPF program to end.
    fn wait(&mut self) -> io::Result<()> {
        let mut outer: ArrayOfMaps<&mut MapData, Array<MapData, u32>> =
            ArrayOfMaps::try_from(&mut self.outer).map_err(io::Error::other)?;
        outer.set(0, &self.inner, 0).map_err(io::Error::other)
    }
}

struct State {
    // Shared with the thread that follows the network interfaces, which only
    // locks this. Whoever locks both locks `state` first.
    shortcuts: Arc<Mutex<Shortcuts>>,
    stats: PerCpuArray<MapData, u64>,
    // The interfaces that have `decap`, or are getting it.
    n3s: HashSet<u32>,
    tuns: HashMap<u32, Tun>,
    // The number of `add_tun` calls so far.
    added: u64,
    // TUNs whose `uplink` is not attached yet.
    waiting: u64,
    // TUNs that were removed while they waited.
    removed_waiting: u64,
    // Whether `/sys` shows this network namespace.
    in_sysfs: bool,
    // Whether the fast path spreads what its TUNs receive.
    spreads: bool,
    // Whether they do so from the start.
    _from_the_start: Option<rps::FromTheStart>,
    stage: Stage,
}

struct Tun {
    uplink: UplinkProgram,
    // The number of its `add_tun`. It tells the TUN from a former one with the
    // same index.
    added: u64,
    // Whether this is a TAP.
    frames: bool,
    versions: Versions,
}

impl Tun {
    fn program(&self) -> &'static str {
        if self.frames {
            "uplink_frame"
        } else {
            "uplink"
        }
    }
}

enum UplinkProgram {
    Waiting,
    On(SchedClassifierLinkId),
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
            .map_err(|error| context(error, "create the veth pair of the fast path"))?;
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

    // Sets both ends up, and waits until they send packets.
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
    /// Loads the programs, with the default [`Options`].
    ///
    /// This call blocks. On a busy host, it can take a second or two, so call it
    /// on a blocking thread in async code, such as with
    /// `tokio::task::spawn_blocking`.
    ///
    /// # Errors
    ///
    /// Nothing stays on the host after an error.
    ///
    /// - [`PermissionDenied`](io::ErrorKind::PermissionDenied): `CAP_BPF`,
    ///   `CAP_NET_ADMIN` or `CAP_PERFMON` is missing.
    /// - Any other error of Linux, for example before Linux 6.6.
    pub fn load() -> io::Result<Self> {
        Self::load_with(Options::default())
    }

    /// Loads the programs with `options`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`load`](Self::load).
    pub fn load_with(options: Options) -> io::Result<Self> {
        // Listen before the first read, so that no change of an MTU is missed.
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
        // `uplink` redirects every packet to the near end by its index. New TUNs
        // and VRFs keep off its chain.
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
            "turn the checksum offload off at the near end of the veth pair",
        )?;
        // The default for a veth. If the far end merged packets, it would join the
        // segments that the near end split, and `encap` would find them too long.
        ethtool(
            &far,
            &mut [ETHTOOL_SGRO, 0],
            "turn GRO off at the far end of the veth pair",
        )?;
        // Without merging, each TCP packet goes to its TUN alone.
        let merging = merge_at(&near, &far)
            .inspect_err(|error| {
                tracing::warn!("the fast path does not merge TCP segments: {error}")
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
        // `encap` calls `encap_frame` for a TAP. `ebpf` keeps the map: Linux
        // empties a map of programs when its last descriptor closes.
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
        // Last, because the next `load` removes a stage that is up without its
        // program.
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
                    tracing::warn!("the fast path no longer follows changes of the MTU: {error}");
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

    /// Returns an error if the fast path no longer follows the changes of the
    /// network interfaces.
    ///
    /// A background thread reads each new MTU. If this thread fails, shortcuts
    /// keep the old MTU, and packets that are too long for a smaller one are
    /// dropped. Load a new `FastPath` to recover.
    ///
    /// # Errors
    ///
    /// Returns the error that ended the thread.
    pub fn follows_mtus(&self) -> io::Result<()> {
        match &*lock(&self.inner.mtus) {
            None => Ok(()),
            Some((kind, text)) => Err(io::Error::new(*kind, text.clone())),
        }
    }

    /// Returns the packet counters. Clones share them.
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

    /// Puts a TUN or TAP on the fast path.
    ///
    /// `tun` is the interface index, from
    /// [`Endpoint::attach_tun`](crate::Endpoint::attach_tun) or
    /// [`TunPort::index`](crate::tun::TunPort::index). Call this once for each
    /// new TUN. Then call [`shortcut`](Self::shortcut) to give it a tunnel.
    ///
    /// This returns before the uplink program is attached, which takes some
    /// milliseconds per TUN. Until then, userspace carries the uplink.
    /// [`FastPathStats::uplinks_waiting`] counts the TUNs that wait.
    ///
    /// Without root's rights, or if `/sys` shows another network namespace (as
    /// after `unshare --net`), create the TUN in this process, after
    /// [`load`](Self::load). Otherwise, the downlink of the TUN is not spread
    /// over the CPUs.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no device with this index.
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
        // The thread only ends with the last clone.
        let _ = self.inner.uplinks.send((tun, added));
        if spreads && let Err(error) = rps::spread(&name, tun) {
            tracing::warn!("TUN {name} does not spread the downlink over the CPUs: {error}");
        }
        Ok(())
    }

    /// Takes a TUN off the fast path, and ends its shortcut.
    ///
    /// Call this before you close the TUN, because Linux can give its index to
    /// another interface.
    ///
    /// It blocks for some milliseconds while Linux detaches the program. If the
    /// fast path is attaching the program of another TUN, it waits for that
    /// first.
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

    /// The largest number of tunnels in a [`Shortcut`]: the 11 bearers that a
    /// 4G UE can have.
    pub const TUNNELS: usize = TUNNELS;

    /// The largest number of uplink filters in a [`Shortcut`].
    pub const FILTERS: usize = FILTERS;

    /// Sets the tunnels of a TUN, and carries their packets in the kernel.
    ///
    /// It replaces the former shortcut of the TUN at once. A tunnel belongs to
    /// one TUN: if another TUN had one of these tunnels, that TUN goes back to
    /// userspace.
    ///
    /// Give the endpoint the same shortcut with
    /// [`Endpoint::shortcut`](crate::Endpoint::shortcut), for the packets that
    /// stay in userspace.
    ///
    /// Set the shortcut again after an `install` that changes a tunnel, and
    /// after a change of the QoS rules. Otherwise, the uplink still goes to the
    /// former peer. Call [`end_shortcut`](Self::end_shortcut) before you remove
    /// the tunnels.
    ///
    /// The first shortcut through a network interface attaches its program in
    /// the background. If this fails, a warning is logged, and userspace carries
    /// the downlink. The next shortcut through the interface tries again.
    ///
    /// # Errors
    ///
    /// After an error, the TUN has no shortcut, and userspace carries its
    /// packets.
    ///
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): `shortcut` has no
    ///   tunnels, an index out of range, or a QFI above 63.
    /// - [`Unsupported`](io::ErrorKind::Unsupported): an address is not IPv4 or
    ///   a port is not 2152, or there are more than [`TUNNELS`](Self::TUNNELS)
    ///   tunnels or [`FILTERS`](Self::FILTERS) uplink filters.
    /// - [`NotFound`](io::ErrorKind::NotFound): the TUN is not on the fast
    ///   path.
    /// - [`OutOfMemory`](io::ErrorKind::OutOfMemory): too many ended shortcuts
    ///   wait for their deletion.
    /// - Any other error of Linux, for example if there is no route to the
    ///   peer, or if the fast path already has 65,536 TUNs or tunnels.
    pub fn shortcut(&self, tun: u32, shortcut: &Shortcut) -> io::Result<()> {
        let mut state = lock(&self.inner.state);
        let result = state.shortcut(tun, shortcut).and_then(|n3s| {
            for n3 in n3s {
                if !state.n3s.insert(n3) {
                    continue;
                }
                // `encap` redirects every packet to this interface by its index,
                // and Linux looks it up twice more for the route.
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

    // Attaches `decap` on a thread of its own. After a failure, the next
    // shortcut through the interface tries again. An interface with
    // `rx-gro-list` gets a warning and no `decap`, and is not tried again:
    // `decap` leaves merged datagrams to userspace, and all G-PDUs of a peer
    // would be merged.
    fn attach_decap(&self, n3: u32) -> io::Result<()> {
        let inner = self.inner.clone();
        let attach_it = move || {
            let name = match name_of(n3) {
                Ok(name) if feature_on(&name, MERGES_DATAGRAMS).unwrap_or(false) => {
                    tracing::warn!(
                        "the downlink through interface {name} stays in userspace, because \
                         {MERGES_DATAGRAMS} is on: run `ethtool -K {name} {MERGES_DATAGRAMS} off` \
                         before you load the fast path"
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
                        tracing::warn!(
                            "the downlink of interface {name} uses one CPU per peer: {error}"
                        );
                    }
                }
            }
        };
        std::thread::Builder::new()
            .name("gtp-u fast path attach".into())
            .spawn(attach_it)
            .map(drop)
    }

    /// Ends the shortcut of a TUN. Userspace carries its packets until the next
    /// shortcut.
    ///
    /// Call this before you remove the tunnels, or before the UE moves to
    /// another endpoint. The shortcut of
    /// [`Endpoint::shortcut`](crate::Endpoint::shortcut) stays.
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
    // Returns the network interfaces of the tunnels.
    fn shortcut(&mut self, tun: u32, shortcut: &Shortcut) -> io::Result<Vec<u32>> {
        shortcut.check()?;
        let unsupported = |what: String| Err(io::Error::new(io::ErrorKind::Unsupported, what));
        let local = match shortcut.local {
            SocketAddr::V4(local) if local.port() == crate::PORT => local,
            _ => {
                return unsupported(
                    "invalid endpoint address: the fast path needs IPv4 and port 2152".into(),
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
                "too many tunnels in a shortcut: expected at most {TUNNELS}, found {}",
                shortcut.tunnels.len()
            ));
        }
        // Downlink filters never match an uplink packet. The Ethernet filters of a
        // TAP go beside.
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
                "too many uplink filters in a shortcut: expected at most {FILTERS}, found {}",
                entries.len()
            ));
        }
        // Read the MTUs under the lock, so that `follow_mtus` applies a change
        // after it. Only the first shortcut through an interface asks Linux.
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

    // The peer, and the interface that Linux routes the tunnel through. This is
    // not always the interface with `local`: for a peer on this host, it is
    // loopback.
    fn n3(&mut self, local: Ipv4Addr, remote: RemoteTunnel) -> io::Result<(Ipv4Addr, u32)> {
        // The programs send to the GTP-U port of an IPv4 peer.
        let peer = match remote.address.ip().to_canonical() {
            IpAddr::V4(peer) if remote.address.port() == crate::PORT => peer,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "invalid peer address: the fast path needs IPv4 and port 2152",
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

// What `follow_links` reads. A trait for the tests.
trait Links {
    // The links of the next announcement.
    fn next(&mut self) -> io::Result<Vec<Link>>;
    // Opens a new socket.
    fn listen_again(&mut self) -> io::Result<()>;
    fn link(&mut self, index: u32) -> io::Result<Link>;
}

// What `follow_links` writes. A trait for the tests.
trait N3Links {
    // The network interfaces of the shortcuts and of `steer`.
    fn n3s(&self) -> BTreeSet<u32>;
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
                    "cannot write the new Ethernet address of interface {}: {error}",
                    link.index
                );
            }
        }
    }
}

// Follows the MTU and the Ethernet address of each network interface, until
// `stop`. `encap` needs the MTU, because the helper that reads it
// (`bpf_check_mtu`) is for GPL programs only. `steer` needs the address,
// because a G-PDU to another address is for another host.
//
// After lost announcements it asks for all links. After another error it opens
// a new socket. A second error within a second ends it.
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
                    "lost announcements of network interfaces, listening again: {error}"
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

// Asks again for each network interface.
fn ask(uplinks: &impl N3Links, links: &mut impl Links) -> Vec<Link> {
    uplinks
        .n3s()
        .into_iter()
        .filter_map(|n3| links.link(n3).ok())
        .collect()
}

// Privileges, and what an error says if one is missing.
struct Rights {
    capabilities: &'static [u32],
    needed: &'static str,
}

// From linux/capability.h.
const CAP_NET_ADMIN: u32 = 12;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;

const RIGHTS: Rights = Rights {
    capabilities: &[CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN],
    needed: "CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN are needed in the initial user namespace",
};

impl Rights {
    // Whether this thread lacks one of them. Linux gives eBPF only to the
    // capabilities of the initial user namespace. `false` without /proc.
    fn missing(&self) -> bool {
        let read = |name| std::fs::read_to_string(format!("/proc/thread-self/{name}"));
        let (Ok(status), Ok(users)) = (read("status"), read("uid_map")) else {
            return false;
        };
        let effective = (status.lines())
            .find_map(|line| line.strip_prefix("CapEff:"))
            .and_then(|set| u64::from_str_radix(set.trim(), 16).ok());
        let lacks = |set: u64| (self.capabilities.iter()).any(|right| set >> right & 1 == 0);
        !users.split_whitespace().eq(["0", "0", "4294967295"]) || effective.is_some_and(lacks)
    }

    fn refused(&self, what: &str) -> io::Error {
        let message = format!("cannot {what}: {}", self.needed);
        io::Error::new(io::ErrorKind::PermissionDenied, message)
    }
}

fn context(error: io::Error, what: &str) -> io::Error {
    if error.kind() == io::ErrorKind::PermissionDenied && RIGHTS.missing() {
        return RIGHTS.refused(what);
    }
    io::Error::new(error.kind(), format!("cannot {what}: {error}"))
}

fn other(what: &str, error: impl std::error::Error) -> io::Error {
    loading(what, &error, &RIGHTS)
}

// The error of loading or attaching a program. Without the privileges, the
// error of aya is misleading: it finds a feature of Linux missing, or has the
// whole output of the verifier.
fn loading(what: &str, error: &dyn std::error::Error, rights: &Rights) -> io::Error {
    if rights.missing() {
        return rights.refused(what);
    }
    with_causes(what, error)
}

// Turns an aya error into an I/O error that names each cause once. aya often
// repeats a cause in its own text.
fn with_causes(what: &str, error: &dyn std::error::Error) -> io::Error {
    let mut message = format!("cannot {what}: {error}");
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
    io::Error::new(kind, message)
}

fn program<'a>(ebpf: &'a mut Ebpf, name: &str) -> io::Result<&'a mut SchedClassifier> {
    ebpf.program_mut(name)
        .ok_or_else(|| io::Error::other(format!("no eBPF program {name}")))?
        .try_into()
        .map_err(io::Error::other)
}

fn xdp<'a>(ebpf: &'a mut Ebpf, name: &str) -> io::Result<&'a mut Xdp> {
    ebpf.program_mut(name)
        .ok_or_else(|| io::Error::other(format!("no eBPF program {name}")))?
        .try_into()
        .map_err(io::Error::other)
}

// Whether to steer the downlink of an interface with this driver. Not on a
// veth, where XDP loses the partial checksums of this host's packets. Not on a
// bond, which runs XDP on its slaves, whose addresses `steer` does not have.
// Not without a driver, as loopback. Other drivers without XDP refuse the
// attach.
fn steers(options: &Options, driver: Option<&str>) -> bool {
    options.steer_downlink && driver.is_some_and(|driver| driver != "veth" && driver != "bonding")
}

// Spreads the downlink over the CPUs of this thread, except those that take the
// interface's receive interrupts and run `steer`. `ours` says whether `/sys`
// shows this network namespace.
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
    // Until then, `steer` passes every frame.
    let shortcuts = lock(&inner.state).shortcuts.clone();
    lock(&shortcuts).decapsulate_for(name)?;
    tracing::info!(
        "the downlink of interface {name} can use {} CPUs per peer when one is too slow",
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

// Seconds of overload in a row before `steer` starts. The CPU that runs `decap`
// is overloaded if it ran out of its time or budget for the card
// (`time_squeeze` in `/proc/net/softnet_stat`), as near its limit, or if it
// spent `BUSY` of the second in interrupts and softirqs, as far past it.
const BURST_SECONDS: u32 = 2;
const BUSY: f64 = 0.8;
// `steer` stops when the rate stays under this share of its rate at the start.
const QUIET_SHARE: f64 = 0.85;
// Seconds in a row for this. Each start or stop can reorder a few packets, so
// they must stay rare.
const QUIET_SECONDS: u32 = 5;

// Decides when `steer` runs, with one reading per second. The rate at the start
// is the highest that one CPU carried before, because an overloaded CPU can
// carry less. A CPU can lose packets before it is busy: the queue of a virtio
// card overflows while the CPU is a few percent busy. While `steer` runs, only
// the rate counts, because `decap` runs on other CPUs.
#[derive(Debug, Default)]
struct Switch {
    on: bool,
    // Seconds in a row toward the next change.
    seconds: u32,
    // The highest rate without `steer` since it last stopped.
    peak: f64,
    // The peak at the start, or the rate of that second if it is higher.
    rate_on: f64,
    turns: u64,
}

impl Switch {
    // Takes one reading, and returns whether `steer` runs from now on. `rate`
    // is in packets per second.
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

// Packets of `decap` and `time_squeeze` per CPU, at a time.
struct Load {
    at: Instant,
    packets: Vec<u64>,
    squeezes: HashMap<usize, u64>,
    // Clock ticks (`USER_HZ`) in interrupts and softirqs.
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

    // Whether the CPU with the most `decap` work was overloaded, and the rate
    // in packets per second.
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

// From `/proc/stat`.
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

// The third counter of each line of `/proc/net/softnet_stat`, in hexadecimal.
// The thirteenth is the CPU.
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

// Runs once a second until the fast path is dropped.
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
                    "spreading the downlink over several CPUs, at {rate:.0} packets per second"
                ),
                Ok(()) => tracing::info!(
                    "the downlink is back on one CPU per peer, at {rate:.0} packets per second"
                ),
                Err(error) => tracing::warn!("cannot change how the downlink is spread: {error}"),
            }
        }
        if on {
            inner.steered_seconds.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn set_steering(inner: &Inner, on: bool) -> io::Result<()> {
    let mut ebpf = lock(&inner.programs);
    let map = (ebpf.map_mut("STEERING")).ok_or_else(|| io::Error::other("no eBPF map STEERING"))?;
    let mut flag: Array<&mut MapData, u32> = Array::try_from(map).map_err(io::Error::other)?;
    flag.set(0, u32::from(on), 0).map_err(io::Error::other)
}

// Packets that a CPU of `steer` can queue before Linux makes their sk_buff.
const CPU_QUEUE: u32 = 2048;

// As `ethtool -i` names it. `None` for loopback.
fn driver_of(name: &str) -> Option<String> {
    // `struct ethtool_drvinfo`: the command, then the driver, version,
    // firmware, bus and expansion ROM (32 octets each), 12 reserved octets and
    // five counts.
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

// Two CPUs carry much more than one, at about the same CPU time per packet as
// one near its limit. Four carry little more than two. With few CPUs, each gets
// more packets per wake-up.
const STEER_CPUS: usize = 2;

// CPUs of this thread, without those that take the receive interrupts if others
// remain.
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
    // The next CPUs often share the core and the node.
    let first = interrupts.first().copied().unwrap_or(0);
    let after = rest.iter().position(|&cpu| cpu > first).unwrap_or(0);
    rest.rotate_left(after);
    rest.truncate(STEER_CPUS);
    rest.sort_unstable();
    rest
}

// From the input queues of a virtio device, or the MSI interrupts of another.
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

// The attaching thread: attaches `uplink` to each waiting TUN in order, until
// the fast path is dropped. One thread is enough: each attach holds RTNL for a
// grace period.
fn attach_uplinks(inner: &Weak<Inner>, to_attach: &std::sync::mpsc::Receiver<(u32, u64)>) {
    while let Ok((tun, added)) = to_attach.recv() {
        let Some(inner) = inner.upgrade() else {
            return;
        };
        let mut programs = lock(&inner.programs);
        // `remove_tun` can remove the TUN meanwhile, and `add_tun` can add another
        // one with the same index.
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
                        "the uplink of TUN {tun} stays in userspace, further failures are only counted: \
                         {error}"
                    );
                }
                if let Some(entry) = state.tuns.get_mut(&tun) {
                    entry.uplink = UplinkProgram::Failed;
                }
            }
        }
    }
}

// Attaches with TCX. The link ends with the process.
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

// The far end has the `encap` program.
fn is_far_end(name: &str) -> bool {
    name.strip_prefix(STAGE)
        .and_then(|name| name.strip_suffix('b'))
        .is_some_and(|id| id.len() == 8 && id.bytes().all(|digit| digit.is_ascii_hexdigit()))
}

// Deletes the stages of dead processes: they are up, and their far end has the
// alias but no program.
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
// The string set with the feature names of `ethtool -k`.
const ETH_SS_FEATURES: u32 = 4;
// Linux merges the UDP datagrams of a flow, whatever the socket asks
// (`NETIF_F_GRO_FRAGLIST`).
const MERGES_DATAGRAMS: &str = "rx-gro-list";

// `data` starts with the command. `what` names it in an error.
fn ethtool(name: &str, data: &mut [u32], what: &str) -> io::Result<()> {
    const SIOCETHTOOL: libc::Ioctl = 0x8946;
    // SAFETY: ifreq is plain data, for which all zeros is valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    request.ifr_ifru.ifru_data = data.as_mut_ptr().cast();
    // SAFETY: the data that the request points to outlives the call.
    unsafe { interface_ioctl(name, SIOCETHTOOL, &mut request) }.map_err(|e| context(e, what))
}

// Sets the name in `request`, and runs the ioctl `code`.
//
// # Safety
//
// `request` must point to what `code` reads and writes.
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

// Whether this is a TAP, or another Ethernet device.
fn has_frames(name: &str) -> io::Result<bool> {
    // SAFETY: ifreq is plain data, for which all zeros is valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // SAFETY: SIOCGIFHWADDR writes the address of the request's union.
    unsafe { interface_ioctl(name, libc::SIOCGIFHWADDR, &mut request) }?;
    // SAFETY: the call wrote the hardware address.
    let family = unsafe { request.ifr_ifru.ifru_hwaddr.sa_family };
    Ok(family == libc::ARPHRD_ETHER)
}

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

// By its name in `ethtool -k`. An unknown feature is off.
fn feature_on(name: &str, feature: &str) -> io::Result<bool> {
    const NAME: usize = 32;
    // The command, a reserved word, the mask of the sets (64 bits), then the
    // number of names in each set.
    let mut info = [ETHTOOL_GSSET_INFO, 0, 1 << ETH_SS_FEATURES, 0, 0];
    ethtool(name, &mut info, "count the device's features")?;
    let count = info[4] as usize;
    // The command, the set, the number of names, then the names.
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
    // The command, the number of blocks, then for each 32 features: available,
    // requested, active and never changed.
    let blocks = count.div_ceil(32);
    let mut features = vec![0u32; 2 + 4 * blocks];
    features[..2].copy_from_slice(&[ETHTOOL_GFEATURES, blocks as u32]);
    ethtool(name, &mut features, "read the device's features")?;
    Ok(features[2 + 4 * (index / 32) + 2] & 1 << (index % 32) != 0)
}

// Merges what the far end sends to the near end (GRO), with a NAPI per CPU.
// veth only merges packets from a device without TSO.
fn merge_at(near: &str, far: &str) -> io::Result<()> {
    ethtool(
        near,
        &mut [ETHTOOL_SGRO, 1],
        "turn GRO on at the near end of the veth pair",
    )?;
    ethtool(
        far,
        &mut [ETHTOOL_STSO, 0],
        "turn TSO off at the far end of the veth pair",
    )?;
    // max_rx, max_tx, max_other, max_combined, rx_count, tx_count,
    // other_count, combined_count.
    for (end, count, max) in [(near, 5, 1), (far, 6, 2)] {
        let mut channels = [ETHTOOL_GCHANNELS, 0, 0, 0, 0, 0, 0, 0, 0];
        ethtool(end, &mut channels, "read the queues of the veth pair")?;
        (channels[0], channels[count]) = (ETHTOOL_SCHANNELS, channels[max]);
        ethtool(
            end,
            &mut channels,
            "give the veth pair a queue for each CPU",
        )?;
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

    use rights::with_rights;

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

    fn isolate() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "a network namespace of its own: {}",
            io::Error::last_os_error()
        );
    }

    // The announcements of the old socket are gone.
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

    // Every attach passes here with the name of its interface, so a test can
    // hold it or make it fail. The tests run in parallel, and each uses
    // interfaces that no other test holds.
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

    // The held interfaces, those whose next attach fails, and those whose
    // attach waits.
    struct GateState {
        closed: BTreeSet<String>,
        failing: BTreeSet<String>,
        waiting: Vec<String>,
    }

    impl Gate {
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

        fn held(&self, interface: &str) {
            let mut state = lock(&self.state);
            while !state.waiting.iter().any(|waiting| waiting == interface) {
                state = self.changed.wait(state).unwrap();
            }
        }
    }

    // Waits for `done`, for at most two seconds.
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
            // Sets and ends a shortcut on another thread, and returns the results.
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

    // Also for a TUN that is removed while it waits: it never gets its program.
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

            // A failed attach leaves the interface to the next shortcut.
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

    // Scripted announcements. The thread stops after the last one.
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

    fn link(index: u32, mtu: u32) -> Link {
        Link {
            index,
            mtu,
            address: None,
        }
    }

    // The changes applied to interfaces 3 and 7.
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
            with_causes("load the eBPF programs", &loader).to_string(),
            "cannot load the eBPF programs: map error: failed to create map `UPLINKS`: \
             Operation not permitted (os error 1)"
        );
    }

    #[test]
    fn an_error_for_want_of_a_right_says_which_rights() {
        // As root, no right is missing.
        let error = RIGHTS.refused("load the eBPF programs");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "cannot load the eBPF programs: CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN are needed \
             in the initial user namespace"
        );
    }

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

    fn state_of(shortcuts: &Mutex<Shortcuts>, number: u32) -> Option<TunState> {
        lock(shortcuts).states.get(&number, 0).ok()
    }

    // The number of packets that interface `name` dropped instead of sending.
    fn dropped(name: &str) -> u64 {
        let devices = std::fs::read_to_string("/proc/thread-self/net/dev").unwrap();
        let counters = (devices.lines())
            .find_map(|line| line.trim().strip_prefix(name)?.strip_prefix(':'))
            .unwrap();
        // The eight receive counters come first.
        let counter = counters.split_whitespace().nth(8 + 3).unwrap();
        counter.parse().unwrap()
    }

    // Linux drops the packets of a new veth pair until it has seen the carrier.
    // This takes longer while other devices are created.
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

    // Runs an XDP program once on loopback (BPF_PROG_TEST_RUN), and returns its
    // verdict and the frame with its metadata.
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
            // The kernel refuses nonzero octets after the fields that it knows.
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

    fn set_checksum(header: &mut [u8]) {
        header[10..12].fill(0);
        let sum = header.chunks(2).fold(0u32, |sum, word| {
            sum + u32::from(u16::from_be_bytes([word[0], word[1]]))
        });
        let sum = (sum & 0xffff) + (sum >> 16);
        let sum = (sum & 0xffff) + (sum >> 16);
        header[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    }

    // An IPv4 UDP packet in a G-PDU. `fragment` sets More Fragments in the
    // outer header.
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

    // `steer` leaves the inner packet behind metadata and an Ethernet header,
    // on a CPU of `TARGETS` while it steers. Congestion marks move inside (RFC
    // 6040 §4.2). Other frames pass unchanged, and so does a packet of an IP
    // version that the session does not have.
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

                // An IPv4 packet in an IPv6 session.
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

    // RFC 1071.
    fn sum(octets: &[u8]) -> u32 {
        let sum = octets.chunks(2).fold(0u32, |sum, word| {
            sum + u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]))
        });
        let sum = (sum & 0xffff) + (sum >> 16);
        (sum & 0xffff) + (sum >> 16)
    }

    // Source and destination address, then the segment.
    fn l4_checksum(addresses: &[u8], protocol: u8, segment: &[u8]) -> [u8; 2] {
        let mut pseudo = addresses.to_vec();
        pseudo.extend([0, protocol]);
        pseudo.extend((segment.len() as u16).to_be_bytes());
        let sum = sum(&pseudo) + sum(segment);
        let sum = (sum & 0xffff) + (sum >> 16);
        (!(sum as u16)).to_be_bytes()
    }

    // `checksum` is the place of the checksum in the segment. `wrong` makes it
    // wrong.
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

    // A driver gives the sk_buff the card's verdict on the outer UDP checksum,
    // and Linux takes it for the inner one. So `steer` only removes the headers
    // of a G-PDU that stays on its CPU if the inner checksum holds. In a
    // cpumap, Linux makes the sk_buff without a verdict, so the headers can
    // always go.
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
                    // The UDP length is one octet short. The checksum covers the
                    // whole payload, so it fails over the UDP length.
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
                let mut plain = inner_packet(true, 17, &udp, 6, false);
                plain[20 + 6..20 + 8].fill(0);
                check(&g_pdu_around(&plain, false), true);
            }
        });
    }

    fn inject_on(name: &str, frame: &[u8]) {
        inject(Netlink::new().unwrap().index_of(name).unwrap(), frame);
    }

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

    // Without `CAP_PERFMON`, the verifier refuses the programs. Without `CAP_BPF`,
    // aya finds a feature of Linux missing.
    #[test]
    #[ignore = "needs root"]
    fn load_without_one_of_the_rights_says_which_are_needed() {
        crate::bounded(|| {
            isolate();
            for missing in RIGHTS.capabilities {
                let mut rights = RIGHTS.capabilities.to_vec();
                rights.retain(|right| right != missing);
                let error = with_rights(&rights, FastPath::load).err().unwrap();
                let message = error.to_string();
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{message}");
                assert!(message.ends_with(RIGHTS.needed), "{missing}: {message}");
            }
        });
    }

    // Also with metadata for a frame to another host's address. The loader
    // never puts `steer` on a veth; the test does.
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
            let fast_path = with_rights(RIGHTS.capabilities, FastPath::load).unwrap();
            let ue = Ipv4Addr::new(198, 18, 0, 2);
            let routing = crate::tun::Routing::UeVrf {
                vrf: with_rights(RIGHTS.capabilities, || {
                    crate::tun::Vrf::create("oxr5", 29105)
                })
                .unwrap(),
                addresses: crate::tun::Addresses::ipv4(ue),
                metric: 1,
            };
            let port = {
                let _runtime = runtime.enter();
                let config = crate::tun::TunConfig::new("oxu5", routing);
                with_rights(RIGHTS.capabilities, || crate::tun::TunPort::create(config)).unwrap()
            };
            with_rights(RIGHTS.capabilities, || fast_path.add_tun(port.index())).unwrap();
            let teid = 0x1001;
            let remote = RemoteTunnel::new("192.0.2.8:2152".parse().unwrap(), 0x2001);
            let local = "192.0.2.1:2152".parse().unwrap();
            let shortcut = Shortcut::one(local, teid, remote, Some(9));
            with_rights(RIGHTS.capabilities, || {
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
                with_rights(RIGHTS.capabilities, || steer.attach("n3x", XdpMode::Driver)).unwrap();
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
                // With the address of another host, only the metadata can bring the
                // packet to its TUN.
                (lock(&shortcuts).decapsulate_to(index, elsewhere)).unwrap();
                inject_on("n3x-peer", &frame(elsewhere, b"by its metadata"));
                received("by its metadata").await;
            });
            assert_eq!(fast_path.stats().downlink_packets, 2);
        });
    }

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
        // One CPU carried 200,000 packets a second, then 150,000 under overload.
        // The higher rate counts.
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
