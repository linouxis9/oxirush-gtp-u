//! Carries tunnel packets in the kernel, with eBPF programs.
//!
//! A [`FastPath`] moves packets between a TUN and the network without waking
//! your program. Give each TUN a [`Shortcut`], which says which tunnel each
//! packet of the TUN takes.
//!
//! In the kernel, it carries both directions of:
//!
//! - Several QoS flows of a PDU session.
//! - The default and the dedicated bearers of a 4G connection.
//! - A split PDU session, with a tunnel to each of its UPFs.
//! - The tunnels of both base stations of a UE in NR-DC.
//! - IPv4, IPv6 and Ethernet sessions.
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
//! let policy = Shortcut::one(local, teid, remote, Some(9));
//! gnb.shortcut(1, 5, &policy)?;
//! let tun = gnb.attach_tun(1, 5, TunConfig::new("ue0", routing))?;
//! fast_path.add_tun(tun)?;
//! fast_path.shortcut(tun, &policy)?;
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
//! - Linux 6.6 or later.
//! - `CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON` in the initial user
//!   namespace, so not in a rootless container.
//! - IPv4 and port 2152 for the endpoint and its peers. The packets of the UE
//!   can be IPv6.
//!
//! Without the first two, [`FastPath::load`] returns an error. Without the
//! third, [`FastPath::shortcut`] does.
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
//! - ICMP Echo Replies and router messages. With
//!   [`TunConfig::echo_replies`](crate::tun::TunConfig::echo_replies), the
//!   programs carry the Echo Replies.
//! - IPv6 packets with a Hop-by-Hop Options, Routing or Destination Options
//!   header.
//! - On loopback, the packets of a peer that sends several G-PDUs with one system
//!   call (`UDP_SEGMENT`).
//!
//! And some uplink packets, such as:
//!
//! - All packets of a new TUN, until its program is attached.
//! - Packets that are neither IPv4 nor IPv6.
//! - Packets that do not fit the MTU of the network interface.
//!
//! Give [`Endpoint::shortcut`](crate::Endpoint::shortcut) the same policy
//! before you attach the TUN. Even one tunnel needs this when its rules select
//! different QFIs or discard packets.
//!
//! For a TUN of [`DataPath`](crate::data_path::DataPath), install the same
//! shortcut there instead. For [`TunPort::create`](crate::tun::TunPort::create),
//! handle the remaining packets yourself.
//!
//! # Effects on the host
//!
//! [`FastPath::load`] creates a pair of veth interfaces, named `oxs`, eight
//! hexadecimal digits, and `a` or `b`. Dropping the last clone of the
//! `FastPath` removes them. If the process is killed, the next `load` in the
//! same namespace removes them. The programs always end with the process.
//!
//! The programs run on the TUNs and on the network interface toward the peer.
//!
//! A peer in a container on this host can send several G-PDUs with one system call.
//! They arrive as one datagram, which the veth pair splits. tcpdump then shows the
//! G-PDUs again on the network interface toward the peer.
//!
//! The programs send G-PDUs with a UDP checksum of 0, and do not check the UDP
//! checksum of the G-PDUs that they receive.
//!
//! While the programs carry the uplink of a TUN that this process created, the
//! checksum and segmentation offloads of the TUN are off, as `ethtool -k` shows.
//! This makes the uplink of UDP faster.
//!
//! When the shortcut ends, they are on again. Offloads that you turned off stay
//! off. Each change waits until no TUN was added or removed for 100 ms. Before
//! Linux 6.11, the offloads stay on, because an application cannot use
//! `UDP_SEGMENT` without them.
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
//!    same CPU.
//! 2. Linux receives the packet from the TUN and gives it to the program. It
//!    picks the CPU by the flow of the packet, among those that the thread
//!    which called [`load`](FastPath::load) and [`add_tun`](FastPath::add_tun)
//!    may use.
//!
//! Packets of one flow stay in order, except if only some of them are
//! fragments, or if the flow moves to the fast path or back.
//!
//! The second step uses receive packet steering (RPS). If Linux refuses it,
//! `load` logs a warning, and one CPU does both steps.
//!
//! Without root's rights, or if `/sys` shows another network namespace (as after
//! `unshare --net`), only the TUNs that this process creates after `load` get
//! RPS.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap};
use std::ffi::CStr;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aya::maps::{
    Array, ArrayOfMaps, HashMap as Map, IterableMap, Map as AnyMap, MapData, PerCpuArray,
    ProgramArray,
};
use aya::programs::tc::TcAttachOptions;
use aya::programs::{LinkOrder, SchedClassifier, TcAttachType};
use aya::{Ebpf, EbpfLoader, Pod};

use crate::RemoteTunnel;
use crate::filter::matcher::{EthernetFilter, Filter};
use crate::netlink::{Link, LinkChange, LinkEvents, Netlink};
use crate::path::lock;
use crate::shortcut::{self, Shortcut};
use crate::tun::sources::{Source, Sources};
use crate::tun::{Versions, made, rps};

mod bound;
pub use bound::{BoundSockets, BoundSocketsStats};
mod layout;
mod offloads;
use layout::{
    Carried, DISCARD, DOWNLINK_PACKETS, DownlinkKey, ECHO_REPLIES, Entry, FILTERS, FRAMES,
    FrameFilters, NO_CONTAINER, NO_IPV4, NO_IPV6, STATE_NUMBERS, TUNNELS, Target, TunState,
    UPLINK_DISCARDS, UPLINK_DROPS, UPLINK_OVERSIZED, UPLINK_PACKETS,
};
use offloads::Offloads;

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
// SAFETY: a table number followed by four octets, with no padding.
unsafe impl Pod for Source {}

/// Attachment of a program for one direction of a TUN.
#[derive(Debug)]
#[non_exhaustive]
pub enum Attachment {
    /// There is no shortcut to select the downlink interfaces.
    NoShortcut,
    /// At least one program is waiting to attach.
    Pending,
    /// All programs for this direction are attached.
    Attached,
    /// At least one program failed to attach. Userspace handles its packets.
    Failed(io::Error),
}

impl Attachment {
    // An empty list means no shortcut. A failure takes precedence over a wait.
    fn downlink(interfaces: impl IntoIterator<Item = Self>) -> Self {
        let mut status = Self::NoShortcut;
        for interface in interfaces {
            match interface {
                Self::Failed(_) => return interface,
                Self::Pending => status = Self::Pending,
                Self::Attached if matches!(status, Self::NoShortcut) => status = Self::Attached,
                _ => {}
            }
        }
        status
    }

    fn attached(self) -> io::Result<bool> {
        match self {
            Self::NoShortcut | Self::Pending => Ok(false),
            Self::Attached => Ok(true),
            Self::Failed(error) => Err(error),
        }
    }
}

/// The two directions of one TUN at the time of [`FastPath::status`].
#[derive(Debug)]
#[non_exhaustive]
pub struct FastPathStatus {
    /// The uplink program can attach before the TUN has a shortcut.
    pub uplink: Attachment,
    /// All interfaces used by the current shortcut. A failure takes precedence
    /// over an attachment still pending on another interface.
    pub downlink: Attachment,
}

impl FastPathStatus {
    /// Returns whether both directions have attached programs and a shortcut.
    ///
    /// Some packets still go through userspace. Verify delivery at the receiver.
    pub fn is_ready(&self) -> bool {
        matches!(self.uplink, Attachment::Attached) && matches!(self.downlink, Attachment::Attached)
    }
}

// A snapshot never queues behind a change to the same TUN or its shortcut.
fn read_now<T>(state: &Mutex<T>) -> io::Result<std::sync::MutexGuard<'_, T>> {
    match state.try_lock() {
        Ok(guard) => Ok(guard),
        Err(std::sync::TryLockError::Poisoned(error)) => Ok(error.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => Err(io::ErrorKind::WouldBlock.into()),
    }
}

/// Packet counters of a [`FastPath`], returned by [`FastPath::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FastPathStats {
    /// Uplink packets counted before redirect. Check delivery at the peer.
    pub uplink_packets: u64,
    /// Uplink packets that were too long for the network interface. Userspace
    /// sends them.
    pub uplink_oversized: u64,
    /// Uplink packets that the programs dropped because of an error.
    pub uplink_drops: u64,
    /// Uplink packets that the shortcut discards
    /// ([`shortcut::Target::Discard`], or no matching filter).
    pub uplink_discards: u64,
    /// Downlink packets counted before redirect to a TUN.
    pub downlink_packets: u64,
    /// TUNs whose uplink program is not attached yet. Userspace carries their
    /// uplink.
    pub uplinks_waiting: u64,
    /// Failed uplink attachment attempts since the fast path started.
    pub uplink_attach_failures: u64,
    /// TUNs that were removed before their uplink program was attached.
    pub uplinks_removed_waiting: u64,
    /// Network interfaces currently waiting for a downlink attachment.
    pub downlinks_waiting: u64,
    /// Network interfaces whose last downlink attachment failed.
    /// A retry changes the count as soon as it starts.
    pub downlinks_failed: u64,
}

impl FastPathStats {
    fn packets(mut read: impl FnMut(u32) -> io::Result<u64>) -> io::Result<Self> {
        Ok(Self {
            uplink_packets: read(UPLINK_PACKETS)?,
            uplink_oversized: read(UPLINK_OVERSIZED)?,
            uplink_drops: read(UPLINK_DROPS)?,
            uplink_discards: read(UPLINK_DISCARDS)?,
            downlink_packets: read(DOWNLINK_PACKETS)?,
            ..Self::default()
        })
    }
}

/// The eBPF programs that carry the packets of TUNs.
///
/// The [module text](self) has an example, the requirements and the limits.
///
/// Clones share the programs. Dropping the last clone removes them, and
/// userspace carries the packets again.
///
/// This drop blocks. It also waits for a program that is being attached, so in
/// async code drop the last clone with `tokio::task::spawn_blocking`.
#[derive(Clone)]
pub struct FastPath {
    // Dropped first: they use `inner`.
    threads: Arc<Threads>,
    inner: Arc<Inner>,
}

// The threads that attach programs and set offloads. They end when this is
// dropped, so the drop of the last `FastPath` removes the programs itself.
struct Threads {
    stop: Stop,
    // For the thread of `follow_tuns`.
    tasks: std::sync::mpsc::Sender<Task>,
    running: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl Threads {
    fn spawn(&self, name: &str, thread: impl FnOnce() + Send + 'static) -> io::Result<()> {
        let thread = std::thread::Builder::new()
            .name(name.into())
            .spawn(thread)?;
        let mut running = lock(&self.running);
        running.retain(|thread| !thread.is_finished());
        running.push(thread);
        Ok(())
    }
}

impl Drop for Threads {
    fn drop(&mut self) {
        self.stop.0.store(true, Ordering::Relaxed);
        let _ = self.tasks.send(Task::End);
        for thread in lock(&self.running).drain(..) {
            let _ = thread.join();
        }
    }
}

struct Inner {
    // Dropped before the programs, because the packets in the stage need them.
    state: Mutex<State>,
    // An attach only locks this. Whoever locks this and `state` locks this
    // first.
    programs: Mutex<Ebpf>,
    // The error that ended the thread that follows the network interfaces, if any.
    mtus: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
    uplink_attach_failures: AtomicU64,
    // Signals each change of `Tun::uplink`, and each TUN that goes.
    changed: tokio::sync::Notify,
}

// Ends the threads of `reclaim` and `follow_links` when it is dropped, also by a
// `load` that fails. They look at it each second.
struct Stop(Arc<AtomicBool>);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Drop for Inner {
    // Ends the shortcuts first. A TUN that still has one loses its uplink while
    // the programs and the stage are removed. Then takes `decap` off the network
    // interfaces: it would send the merged datagrams of the peers to a stage that
    // is gone.
    //
    // The datagrams that wait in the stage still arrive. Linux handles them at the
    // end of the same interrupt, and to detach a program takes longer than that.
    fn drop(&mut self) {
        let state = (self.state.get_mut()).unwrap_or_else(std::sync::PoisonError::into_inner);
        let tuns: Vec<u32> = state.tuns.keys().copied().collect();
        for tun in tuns {
            state.end_shortcut(tun);
        }
        lock(&state.shortcuts).decaps.programs.clear();
    }
}

// For the thread of `follow_tuns`.
enum Task {
    // Attach the uplink program of this TUN, with the number of its `add_tun`.
    Attach(u32, u64),
    // Look at the offload of this TUN: it has a first shortcut now, or none.
    Offload(u32),
    // The fast path is dropped.
    End,
}

// The bits of a state number, without those of its TUN.
const NUMBER: u32 = ECHO_REPLIES - 1;
const _: () = assert!(STATE_NUMBERS <= NUMBER);

// The maps, with a copy in memory. The thread that follows the network
// interfaces needs the copy for each announcement, and reading a map takes one
// system call per entry.
struct Shortcuts {
    // `UPLINKS`: the state number of each TUN.
    uplinks: Map<MapData, u32, u32>,
    // Assignments stay while the TUN has no shortcut.
    sources: Sources,
    ipv4_sources: Map<MapData, Source, u32>,
    // `DOWNLINKS`: the state number of each tunnel's TUN.
    downlinks: Map<MapData, DownlinkKey, u32>,
    // `STATES`: the states by number.
    states: Map<MapData, u32, TunState>,
    // `FRAME_FILTERS`: the Ethernet filters of a TAP by state number.
    frame_filters: Map<MapData, u32, FrameFilters>,
    tuns: HashMap<u32, Resolved>,
    // The TUN of each tunnel.
    owners: HashMap<DownlinkKey, u32>,
    // The downlink attachments stay cached until their interface disappears.
    decaps: DownlinkPrograms,
    // The MTU of each network interface, and the number of tunnels through it.
    // Asking Linux again would wait for the RTNL lock, which each attach of
    // `uplink` holds for a grace period.
    n3s: HashMap<u32, (u16, usize)>,
    // Unused state numbers below `next`, without the bits of a TUN.
    free: Vec<u32>,
    next: u32,
    // States that no map names any more. `reclaim` deletes them once no program
    // reads them.
    retired: Vec<u32>,
    // Wakes `reclaim`.
    retiring: Arc<std::sync::Condvar>,
    // For the tasks of the offloads. `None` if they stay on.
    offloads: Option<std::sync::mpsc::Sender<Task>>,
}

// The state of a TUN, and its number in `STATES`.
#[derive(Clone)]
struct Resolved {
    // With `bits`.
    number: u32,
    // Whether this is a TAP.
    frames: bool,
    versions: Versions,
    echo_replies: bool,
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
                local: tunnel.local,
                teid: tunnel.local_teid,
            })
            .collect()
    }

    // What the TUN adds to its state number.
    fn bits(&self) -> u32 {
        let lacks = |version: u8, bit| if self.versions.has(version) { 0 } else { bit };
        let frames = if self.frames { FRAMES } else { 0 };
        let echo_replies = if self.echo_replies { ECHO_REPLIES } else { 0 };
        frames | lacks(4, NO_IPV4) | lacks(6, NO_IPV6) | echo_replies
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
        state.tunnels = self.tunnels.len() as u8;
        state.filters = self.entries.len() as u8;
        state.otherwise = self.otherwise;
        state.tunnel[..self.tunnels.len()].copy_from_slice(&self.tunnels);
        state.entry[..self.entries.len()].copy_from_slice(&self.entries);
        state
    }
}

// Publish the new key before retiring the old one. Until the destination
// state agrees with the key the program returns the packet to its reader.
fn assign_source(
    sources: &mut Sources,
    tun: u32,
    source: Option<Source>,
    mut publish: impl FnMut(Source, Option<u32>) -> io::Result<()>,
) -> io::Result<()> {
    let old = match source {
        Some(next) => {
            let old = sources.set(tun, next);
            if let Err(error) = publish(next, sources.owner(next)) {
                sources.remove(tun);
                if let Some(old) = old {
                    sources.set(tun, old);
                }
                return Err(error);
            }
            old
        }
        None => sources.remove(tun),
    };
    if let Some(old) = old.filter(|old| Some(*old) != source)
        && let Err(error) = publish(old, sources.owner(old))
    {
        if let Some(next) = source {
            sources.set(tun, old);
            if let Err(undo) = publish(next, sources.owner(next)) {
                return Err(io::Error::other(format!(
                    "{error}, restoring the previous assignment failed: {undo}"
                )));
            }
        }
        return Err(error);
    }
    Ok(())
}

impl Shortcuts {
    fn source(&mut self, tun: u32, source: Option<Source>) -> io::Result<()> {
        if self.sources.get(tun) == source {
            return Ok(());
        }
        let map = &mut self.ipv4_sources;
        assign_source(&mut self.sources, tun, source, |key, owner| {
            let written = match owner {
                Some(owner) => map.insert(key, owner, 0),
                None => map.remove(&key),
            };
            written.map_err(|error| {
                io::Error::other(format!(
                    "update IPv4 source {} in table {} for TUN {tun}: {error}",
                    Ipv4Addr::from(key.address),
                    key.table,
                ))
            })
        })?;
        if source.is_some()
            && let Some(current) = self.tuns.get(&tun).cloned()
        {
            self.write(tun, current)?;
        }
        Ok(())
    }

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
        let mut state = resolved.state(tun);
        state.source = self.sources.get(tun).unwrap_or_default();
        // Merged datagrams of the TUN can still be in the stage.
        if let Some(former) = &former
            && let Ok(former) = self.states.get(&former.number, 0)
        {
            state.merged = former.merged;
        }
        let (mark, ethernet) = (resolved.mark(tun), resolved.ethernet.clone());
        self.tuns.insert(tun, Resolved { number, ..resolved });
        let result = self.publish(tun, mark, number, &state, ethernet.as_deref(), &keys);
        if result.is_err() {
            self.remove(tun);
        } else if former.is_none() {
            self.look_at_offload(tun);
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
        self.look_at_offload(tun);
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

    fn look_at_offload(&self, tun: u32) {
        if let Some(tasks) = &self.offloads {
            let _ = tasks.send(Task::Offload(tun));
        }
    }

    fn mtu_of(&self, n3: u32) -> Option<u16> {
        self.n3s.get(&n3).map(|(mtu, _)| *mtu)
    }

    fn remove_interface(&mut self, n3: u32) -> Option<DownlinkProgram> {
        let former = self.decaps.programs.remove(&n3);
        if !self.n3s.contains_key(&n3) {
            return former;
        }
        let affected = using_interface(&self.tuns, n3);
        tracing::warn!(
            "network interface {n3} was removed, userspace now carries {} shortcuts",
            affected.len()
        );
        for tun in affected {
            self.remove(tun);
        }
        former
    }

    // Writes a new state for each TUN with a tunnel through `n3`.
    fn apply_mtu(&mut self, n3: u32, mtu: u32) {
        if !self.n3s.contains_key(&n3) {
            return;
        }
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
}

// A split shortcut needs all its interfaces. Retire the entire shortcut.
fn using_interface(tuns: &HashMap<u32, Resolved>, n3: u32) -> Vec<u32> {
    tuns.iter()
        .filter(|(_, resolved)| resolved.tunnels.iter().any(|tunnel| tunnel.n3 == n3))
        .map(|(&tun, _)| tun)
        .collect()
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
// update of an array of maps, Linux waits for an RCU grace period, and TC
// programs run inside an RCU read section. If a later Linux did not wait
// there, `reclaim` could delete a state that a program reads. No test can see
// this: an expedited grace period takes about 15 µs on an idle host with Linux
// 7.0.
fn reclaim(
    mut grace: Grace,
    shortcuts: &Mutex<Shortcuts>,
    retiring: &std::sync::Condvar,
    stop: &AtomicBool,
) {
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

// Runs a `command` of bpf(2) that has no pointer in its attributes. The
// attributes are the start of `union bpf_attr`.
fn bpf(command: libc::c_long, attributes: &[u32]) -> io::Result<i32> {
    // SAFETY: the system call reads `attributes`, alive for the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            command,
            attributes.as_ptr(),
            size_of_val(attributes),
        )
    };
    match result {
        0.. => Ok(result as i32),
        _ => Err(io::Error::last_os_error()),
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
        const BPF_MAP_CREATE: libc::c_long = 0;
        const BPF_MAP_TYPE_ARRAY_OF_MAPS: u32 = 12;
        // The type, the sizes of a key and of a value, the number of entries, the
        // flags, and the inner map.
        let inner_map = inner.map().fd().as_fd().as_raw_fd() as u32;
        let attributes = [BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0, inner_map];
        let fd = bpf(BPF_MAP_CREATE, &attributes)?;
        // SAFETY: a descriptor that the system call just opened.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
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
    tuns: HashMap<u32, Tun>,
    // The number of `add_tun` calls so far.
    added: u64,
    // TUNs whose `uplink` is not attached yet.
    waiting: u64,
    // TUNs that were removed while they waited.
    removed_waiting: u64,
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
    echo_replies: bool,
    // Whether this process made it.
    made_here: bool,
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

enum DownlinkProgram {
    // The attempt distinguishes interfaces that reused the same index.
    Waiting(u64),
    On { _link: TcxLink },
    // The next shortcut through the interface tries again.
    Failed(io::ErrorKind, String),
}

#[derive(Default)]
struct DownlinkPrograms {
    programs: HashMap<u32, DownlinkProgram>,
    next: u64,
}

impl DownlinkPrograms {
    fn schedule(
        &mut self,
        interfaces: Vec<u32>,
        mut start: impl FnMut(u32, u64) -> io::Result<()>,
    ) -> io::Result<()> {
        for index in interfaces {
            if !matches!(
                self.programs.get(&index),
                None | Some(DownlinkProgram::Failed(..))
            ) {
                continue;
            }
            self.next += 1;
            self.programs
                .insert(index, DownlinkProgram::Waiting(self.next));
            if let Err(error) = start(index, self.next) {
                self.programs.remove(&index);
                return Err(error);
            }
        }
        Ok(())
    }

    fn waiting(&mut self, index: u32, attempt: u64) -> Option<&mut DownlinkProgram> {
        self.programs
            .get_mut(&index)
            .filter(|program| matches!(program, DownlinkProgram::Waiting(n) if *n == attempt))
    }

    fn status(&self, shortcut: Option<&Resolved>) -> Attachment {
        let tunnels = shortcut.into_iter().flat_map(|shortcut| &shortcut.tunnels);
        Attachment::downlink(tunnels.map(|tunnel| match self.programs.get(&tunnel.n3) {
            Some(DownlinkProgram::On { .. }) => Attachment::Attached,
            Some(DownlinkProgram::Failed(kind, text)) => {
                Attachment::Failed(io::Error::new(*kind, text.clone()))
            }
            Some(DownlinkProgram::Waiting(_)) | None => Attachment::Pending,
        }))
    }
}

enum UplinkProgram {
    Waiting,
    On { _link: TcxLink },
    Failed(io::ErrorKind, String),
}

// Attaches a program and returns its link.
const BPF_LINK_CREATE: libc::c_long = 28;
// The incoming and the outgoing packets of a network interface.
const BPF_TCX_INGRESS: u32 = 46;
const BPF_TCX_EGRESS: u32 = 47;

// The TCX link of a program on a network interface. The program leaves the
// interface when this drops, or when the process ends.
struct TcxLink(OwnedFd);

impl TcxLink {
    // `packets` is `BPF_TCX_INGRESS` or `BPF_TCX_EGRESS`.
    fn attach(program: &SchedClassifier, interface: u32, packets: u32) -> io::Result<Self> {
        let program = program.fd().map_err(io::Error::other)?;
        let program = program.as_fd().as_raw_fd() as u32;
        // The last number is for flags. Without one, the program comes last.
        let fd = bpf(BPF_LINK_CREATE, &[program, interface, packets, 0])?;
        // SAFETY: a descriptor that the system call just opened.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }
}

impl Drop for TcxLink {
    // To close the descriptor is not enough: a child process has a copy of it
    // until it runs its program.
    fn drop(&mut self) {
        const BPF_LINK_DETACH: libc::c_long = 34;
        let _ = bpf(BPF_LINK_DETACH, &[self.0.as_raw_fd() as u32]);
    }
}

struct Stage {
    netlink: Netlink,
    index: u32,
}

impl Stage {
    // Creates the stage, and also returns the index of its far end. After an
    // error, nothing of it stays.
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
                        "the veth pair of the fast path does not send after {STAGE_WAIT:?}: \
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
    /// Loads the programs.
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
        RIGHTS.check("load the eBPF programs")?;
        // Listen before the first read, so that no change of an MTU is missed.
        let events = LinkEvents::new()?;
        remove_stale_stages(&mut Netlink::new()?);
        let id = RandomState::new().build_hasher().finish() as u32;
        let (near, far) = (format!("{STAGE}{id:08x}a"), format!("{STAGE}{id:08x}b"));
        let (mut stage, mut far_index) = Stage::create(&near, &far)?;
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
                Err(error) if !crate::tun::without_ipv6(&error) => return Err(error),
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

        let mut ebpf = EbpfLoader::new()
            .override_global("STAGE", &index, true)
            .override_global("FAR", &merging, true)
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
        attach(&mut ebpf, "encap", &far)?;
        attach(&mut ebpf, "deliver", &near)?;
        // Last, because the next `load` removes a stage that is up without its
        // program.
        stage.netlink.set_up(index)?;
        let offloads = offloads::segments_without_offload(&near);
        stage.set_up(far_index)?;
        let mut map = |name| {
            ebpf.take_map(name)
                .ok_or_else(|| io::Error::other(format!("no eBPF map {name}")))
        };
        let (uplinks, downlinks) = (map("UPLINKS")?, map("DOWNLINKS")?);
        let (states, stats) = (map("STATES")?, map("STATS")?);
        let frame_filters = map("FRAME_FILTERS")?;
        let ipv4_sources = map("IPV4_SOURCES")?;
        let retiring = Arc::new(std::sync::Condvar::new());
        let (tasks, to_do) = std::sync::mpsc::channel();
        let shortcuts = Arc::new(Mutex::new(Shortcuts {
            uplinks: Map::try_from(uplinks).map_err(io::Error::other)?,
            sources: Sources::default(),
            ipv4_sources: Map::try_from(ipv4_sources).map_err(io::Error::other)?,
            downlinks: Map::try_from(downlinks).map_err(io::Error::other)?,
            states: Map::try_from(states).map_err(io::Error::other)?,
            frame_filters: Map::try_from(frame_filters).map_err(io::Error::other)?,
            tuns: HashMap::new(),
            owners: HashMap::new(),
            decaps: DownlinkPrograms::default(),
            n3s: HashMap::new(),
            free: Vec::new(),
            next: 0,
            retired: Vec::new(),
            retiring: retiring.clone(),
            offloads: offloads.then(|| tasks.clone()),
        }));
        let stop = Stop(Arc::new(AtomicBool::new(false)));
        {
            let grace = Grace::new()?;
            let (shortcuts, stop) = (shortcuts.clone(), stop.0.clone());
            std::thread::Builder::new()
                .name("gtp-u fast path states".into())
                .spawn(move || reclaim(grace, &shortcuts, &retiring, &stop))?;
        }
        let mtus = Arc::new(Mutex::new(None));
        let follow = {
            let (shortcuts, stop, ended) = (shortcuts.clone(), stop.0.clone(), mtus.clone());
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
            tuns: HashMap::new(),
            added: 0,
            waiting: 0,
            removed_waiting: 0,
            spreads: refused.is_none(),
            _from_the_start: from_the_start,
            stage,
        };
        let inner = Arc::new(Inner {
            programs: Mutex::new(ebpf),
            state: Mutex::new(state),
            mtus,
            uplink_attach_failures: AtomicU64::new(0),
            changed: tokio::sync::Notify::new(),
        });
        let stopped = stop.0.clone();
        let threads = Arc::new(Threads {
            stop,
            tasks,
            running: Mutex::default(),
        });
        let following = inner.clone();
        threads.spawn("gtp-u fast path TUNs", move || {
            follow_tuns(&following, &to_do, &stopped);
        })?;
        Ok(Self { threads, inner })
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
    pub fn check_mtus(&self) -> io::Result<()> {
        match &*lock(&self.inner.mtus) {
            None => Ok(()),
            Some((kind, text)) => Err(io::Error::new(*kind, text.clone())),
        }
    }

    /// Returns the current attachment state without waiting for a program or lock.
    ///
    /// This reads the last attachment results. When the watcher sees a network
    /// interface disappear, it ends each affected shortcut. Its downlink then
    /// reports [`Attachment::NoShortcut`]. Userspace handles the packets.
    ///
    /// Reinstall the shortcut after replacing the interface or changing the
    /// route. A route change alone does not generate an interface removal.
    ///
    /// # Errors
    ///
    /// - [`NotFound`](io::ErrorKind::NotFound) if the TUN is absent.
    /// - [`WouldBlock`](io::ErrorKind::WouldBlock) if another call holds the state.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use oxirush_gtp_u::ebpf::FastPath;
    /// use std::io;
    ///
    /// fn report(fast: &FastPath, tun: u32) -> io::Result<()> {
    ///     match fast.status(tun) {
    ///         Ok(status) if status.is_ready() => println!("both directions attached"),
    ///         Ok(status) => println!("up {:?}, down {:?}", status.uplink, status.downlink),
    ///         Err(error) if error.kind() == io::ErrorKind::WouldBlock => println!("check again later"),
    ///         Err(error) => return Err(error),
    ///     }
    ///     Ok(())
    /// }
    /// ```
    pub fn status(&self, tun: u32) -> io::Result<FastPathStatus> {
        let state = read_now(&self.inner.state)?;
        let uplink = state.uplink_status(tun)?;
        let shortcuts = read_now(&state.shortcuts)?;
        let downlink = shortcuts.decaps.status(shortcuts.tuns.get(&tun));
        Ok(FastPathStatus { uplink, downlink })
    }

    /// Returns the packet counters and attachment counts. Clones share them.
    ///
    /// The counters are read separately. Packets may arrive between reads.
    ///
    /// # Errors
    ///
    /// Returns an error if any counter could not be read.
    pub fn stats(&self) -> io::Result<FastPathStats> {
        let state = lock(&self.inner.state);
        let mut stats = FastPathStats::packets(|counter| {
            let values = state.stats.get(&counter, 0).map_err(io::Error::other)?;
            Ok(values.iter().sum())
        })?;
        stats.uplinks_waiting = state.waiting;
        stats.uplinks_removed_waiting = state.removed_waiting;
        stats.uplink_attach_failures = self.inner.uplink_attach_failures.load(Ordering::Relaxed);
        for program in lock(&state.shortcuts).decaps.programs.values() {
            match program {
                DownlinkProgram::Waiting(_) => stats.downlinks_waiting += 1,
                DownlinkProgram::Failed(..) => stats.downlinks_failed += 1,
                DownlinkProgram::On { .. } => {}
            }
        }
        Ok(stats)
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
    /// [`attached`](Self::attached) waits for it.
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
            let made = (namespace.ok()).and_then(|space| made(space, tun));
            let (versions, echo_replies) = made
                .map(|tun| (tun.versions, tun.echo_replies))
                .unwrap_or((Versions::ALL, false));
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
                    echo_replies,
                    made_here: made.is_some(),
                },
            );
            (state.spreads, added)
        };
        // The thread only ends with the last clone.
        let _ = self.threads.tasks.send(Task::Attach(tun, added));
        if spreads && let Err(error) = rps::spread(&name, tun) {
            tracing::warn!("TUN {name} does not spread the downlink over the CPUs: {error}");
        }
        Ok(())
    }

    /// Assigns an IPv4 source address to a TUN in a shared VRF.
    ///
    /// Call it for each IPv4 TUN after [`add_tun`](Self::add_tun) and
    /// before setting its shortcut. Use the interface index and the table
    /// of its [`Vrf`](crate::tun::Vrf). A packet from another registered
    /// TUN's address uses that TUN's filters and tunnel for the uplink.
    /// The downlinks stay on their original TUNs.
    ///
    /// The TUN's own and unknown sources keep its shortcut. If another
    /// source has several owners or no active shortcut, the original reader
    /// takes the packet. A new assignment replaces the old one.
    /// [`end_shortcut`](Self::end_shortcut) keeps the assignment.
    /// [`remove_tun`](Self::remove_tun) removes it.
    ///
    /// # Errors
    ///
    /// Returns [`NotFound`](io::ErrorKind::NotFound) for an unknown TUN,
    /// [`InvalidInput`](io::ErrorKind::InvalidInput) for a reserved table
    /// or a non-unicast address, [`Unsupported`](io::ErrorKind::Unsupported)
    /// for a TAP or a TUN without IPv4, or an error updating the maps.
    /// An error ends this TUN's shortcut.
    pub fn set_ipv4_source(&self, tun: u32, vrf_table: u32, address: Ipv4Addr) -> io::Result<()> {
        let state = lock(&self.inner.state);
        let device = state.tuns.get(&tun).ok_or_else(|| not_there(tun))?;
        let source = Source::new(tun, vrf_table, address, device.frames, device.versions);
        let mut shortcuts = lock(&state.shortcuts);
        let result = source.and_then(|source| shortcuts.source(tun, Some(source)));
        if result.is_err() {
            shortcuts.remove(tun);
        }
        result
    }

    /// Waits until the uplink program of a TUN is attached.
    ///
    /// # Errors
    ///
    /// - [`NotFound`](io::ErrorKind::NotFound): the TUN is not on the fast path,
    ///   or [`remove_tun`](Self::remove_tun) took it off meanwhile.
    /// - The error of Linux if the program could not be attached. Userspace then
    ///   carries the uplink until you remove the TUN and add it again.
    pub async fn attached(&self, tun: u32) -> io::Result<()> {
        loop {
            // Before the look at the TUN, so that no change is missed.
            let changed = self.inner.changed.notified();
            if lock(&self.inner.state).uplink_status(tun)?.attached()? {
                return Ok(());
            }
            changed.await;
        }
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
        let added = {
            let mut state = lock(&self.inner.state);
            let Some(Tun {
                uplink: UplinkProgram::On { .. },
                added,
                ..
            }) = state.tuns.get(&tun)
            else {
                state.retire_tun(tun);
                if let Some(Tun {
                    uplink: UplinkProgram::Waiting,
                    ..
                }) = state.tuns.remove(&tun)
                {
                    state.waiting -= 1;
                    state.removed_waiting += 1;
                }
                self.inner.changed.notify_waiters();
                return;
            };
            *added
        };
        // Its program is on. A concurrent removal may have freed the
        // interface index for a new TUN before we got the program lock.
        let _programs = lock(&self.inner.programs);
        let removed = {
            let mut state = lock(&self.inner.state);
            if state
                .tuns
                .get(&tun)
                .is_none_or(|current| current.added != added)
            {
                return;
            }
            state.retire_tun(tun);
            state.tuns.remove(&tun)
        };
        // Detach the program without `state`, and before the next attach.
        drop(removed);
        self.inner.changed.notify_waiters();
    }

    /// The largest number of tunnels in a [`Shortcut`]: 11.
    pub const TUNNELS: usize = TUNNELS;

    /// The largest number of uplink filters in a [`Shortcut`]: 32.
    pub const FILTERS: usize = FILTERS;

    /// Sets the tunnels of a TUN, and carries their packets in the kernel.
    ///
    /// It replaces the former shortcut of the TUN at once. A tunnel belongs to
    /// one TUN: if another TUN had one of these tunnels, that TUN goes back to
    /// userspace. The tunnels can be of
    /// [several endpoints](crate::shortcut::Tunnel::local()).
    ///
    /// First give the same shortcut to [`Endpoint::shortcut`](crate::Endpoint::shortcut)
    /// or [`DataPath::shortcut`](crate::data_path::DataPath::shortcut). Even with
    /// one tunnel, userspace needs the same QFI and discard rules.
    ///
    /// Set the shortcut again after an `install` that changes a tunnel, and
    /// after a change of the QoS rules or the network route to the peer.
    /// Otherwise, uplink packets may still take the old route.
    /// Call [`end_shortcut`](Self::end_shortcut) before removing a tunnel.
    ///
    /// The first shortcut through a network interface attaches its program in
    /// the background. [`downlink_attached`](Self::downlink_attached) waits for
    /// it. Until then, or if this fails, userspace carries the downlink. The next
    /// shortcut through the interface tries again.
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
        let result = state.shortcut(tun, shortcut, |n3, attempt| {
            // `encap` redirects every packet to this interface by its index,
            // and Linux looks it up twice more for the route.
            crate::netlink::keep_chain(n3);
            self.attach_decap(n3, attempt)
        });
        if result.is_err() {
            state.end_shortcut(tun);
        }
        drop(state);
        self.inner.changed.notify_waiters();
        result
    }

    // Attaches `decap` on a thread of its own.
    fn attach_decap(&self, n3: u32, attempt: u64) -> io::Result<()> {
        let inner = self.inner.clone();
        let attach_it = move || {
            let shortcuts = lock(&inner.state).shortcuts.clone();
            let mut programs = lock(&inner.programs);
            if lock(&shortcuts).decaps.waiting(n3, attempt).is_none() {
                return;
            }
            let attached = attach_link(&mut programs, "decap", n3, BPF_TCX_INGRESS);
            // The link may have disappeared while the attach was in progress.
            let mut shortcuts = lock(&shortcuts);
            let Some(slot) = shortcuts.decaps.waiting(n3, attempt) else {
                return;
            };
            *slot = match attached {
                Ok(link) => DownlinkProgram::On { _link: link },
                Err(error) => {
                    let why =
                        format!("the downlink through interface {n3} stays in userspace: {error}");
                    tracing::warn!("{why}");
                    DownlinkProgram::Failed(error.kind(), why)
                }
            };
            drop(shortcuts);
            inner.changed.notify_waiters();
        };
        self.threads.spawn("gtp-u fast path attach", attach_it)
    }

    /// Waits until the program of each network interface of a TUN's shortcut is
    /// attached.
    ///
    /// Without a shortcut, it waits for one.
    ///
    /// # Errors
    ///
    /// - [`NotFound`](io::ErrorKind::NotFound): the TUN is not on the fast path,
    ///   or [`remove_tun`](Self::remove_tun) took it off meanwhile.
    /// - The error of Linux if a program could not be attached. The next
    ///   [`shortcut`](Self::shortcut) through the interface tries again.
    pub async fn downlink_attached(&self, tun: u32) -> io::Result<()> {
        loop {
            // Before the look at the TUN, so that no change is missed.
            let changed = self.inner.changed.notified();
            if lock(&self.inner.state).downlink_attached(tun)? {
                return Ok(());
            }
            changed.await;
        }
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
    fn shortcut(
        &mut self,
        tun: u32,
        shortcut: &Shortcut,
        start: impl FnMut(u32, u64) -> io::Result<()>,
    ) -> io::Result<()> {
        shortcut.validate()?;
        let unsupported = |what: String| Err(io::Error::new(io::ErrorKind::Unsupported, what));
        let local = |tunnel| match shortcut.local_of(tunnel) {
            SocketAddr::V4(local) if local.port() == crate::PORT => Some(*local.ip()),
            _ => None,
        };
        let Some(locals) = (shortcut.tunnels.iter().map(local)).collect::<Option<Vec<_>>>() else {
            return unsupported(
                "invalid endpoint address: the fast path needs IPv4 and port 2152".into(),
            );
        };
        let Some(&Tun {
            frames,
            versions,
            echo_replies,
            ..
        }) = self.tuns.get(&tun)
        else {
            return Err(not_there(tun));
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
        // Read the MTUs under the lock, so that `follow_links` applies a change
        // after it. Only the first shortcut through an interface asks Linux.
        let shortcuts = self.shortcuts.clone();
        let mut shortcuts = lock(&shortcuts);
        let mut tunnels = Vec::with_capacity(shortcut.tunnels.len());
        for (tunnel, local) in shortcut.tunnels.iter().zip(locals) {
            let (peer, n3) = self.n3(local, tunnel.remote)?;
            let mtu = match shortcuts.mtu_of(n3) {
                Some(mtu) => mtu,
                None => u16::try_from(self.stage.netlink.mtu_of(n3)?).unwrap_or(u16::MAX),
            };
            tunnels.push(Carried {
                local: local.octets(),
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
            echo_replies,
            tunnels,
            entries,
            ethernet,
            otherwise: (shortcut.uplink.unmatched())
                .map_or(target_of(shortcut::Target::Discard), |target| {
                    target_of(*target)
                }),
        };
        shortcuts.write(tun, resolved)?;
        // Publish the attachment attempts under the same lock as the shortcut.
        shortcuts.decaps.schedule(n3s, start)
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

    fn retire_tun(&mut self, tun: u32) {
        let mut shortcuts = lock(&self.shortcuts);
        shortcuts.remove(tun);
        if let Err(error) = shortcuts.source(tun, None) {
            tracing::warn!("{error}");
        }
    }

    // Whether the programs carry the uplink of this TUN, and it goes with this
    // process. Another TUN would keep the change if this process were killed.
    fn takes_offload(&self, tun: u32) -> bool {
        (self.tuns.get(&tun))
            .is_some_and(|tun| tun.made_here && matches!(tun.uplink, UplinkProgram::On { .. }))
            && lock(&self.shortcuts).tuns.contains_key(&tun)
    }

    fn uplink_status(&self, tun: u32) -> io::Result<Attachment> {
        let tun = self.tuns.get(&tun).ok_or_else(|| not_there(tun))?;
        Ok(match &tun.uplink {
            UplinkProgram::Waiting => Attachment::Pending,
            UplinkProgram::On { .. } => Attachment::Attached,
            UplinkProgram::Failed(kind, text) => {
                Attachment::Failed(io::Error::new(*kind, text.clone()))
            }
        })
    }

    // `false` without a shortcut, or while a program is being attached.
    fn downlink_attached(&self, tun: u32) -> io::Result<bool> {
        if !self.tuns.contains_key(&tun) {
            return Err(not_there(tun));
        }
        let shortcuts = lock(&self.shortcuts);
        shortcuts.decaps.status(shortcuts.tuns.get(&tun)).attached()
    }
}

fn not_there(tun: u32) -> io::Error {
    let what = format!("interface {tun} is not on the fast path");
    io::Error::new(io::ErrorKind::NotFound, what)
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
    fn next(&mut self) -> io::Result<Vec<LinkChange>>;
    // Opens a new socket.
    fn listen_again(&mut self) -> io::Result<()>;
    fn link(&mut self, index: u32) -> io::Result<Link>;
}

// What `follow_links` writes. A trait for the tests.
trait N3Links {
    // The network interfaces of the shortcuts.
    fn n3s(&self) -> BTreeSet<u32>;
    fn apply(&self, changed: Vec<LinkChange>);
}

struct Rtnetlink {
    events: LinkEvents,
    requests: Netlink,
}

impl Links for Rtnetlink {
    fn next(&mut self) -> io::Result<Vec<LinkChange>> {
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
        shortcuts
            .n3s
            .keys()
            .chain(shortcuts.decaps.programs.keys())
            .copied()
            .collect()
    }

    fn apply(&self, changed: Vec<LinkChange>) {
        // Detach the programs after releasing the shortcut lock.
        let mut retired = Vec::new();
        let mut shortcuts = lock(self);
        for change in changed {
            match change {
                LinkChange::Mtu(link) => shortcuts.apply_mtu(link.index, link.mtu),
                LinkChange::Removed(index) => retired.extend(shortcuts.remove_interface(index)),
            }
        }
    }
}

// Follows the MTU of each network interface, until `stop`. `encap` needs it,
// because the helper that reads it (`bpf_check_mtu`) is for GPL programs only.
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
fn ask(uplinks: &impl N3Links, links: &mut impl Links) -> Vec<LinkChange> {
    uplinks
        .n3s()
        .into_iter()
        .filter_map(|n3| match links.link(n3) {
            Ok(link) => Some(LinkChange::Mtu(link)),
            Err(error)
                if error.raw_os_error() == Some(libc::ENODEV)
                    || error.kind() == io::ErrorKind::NotFound =>
            {
                Some(LinkChange::Removed(n3))
            }
            Err(error) => {
                tracing::warn!("cannot refresh network interface {n3}: {error}");
                None
            }
        })
        .collect()
}

// Privileges, and what an error says if one is missing.
struct Rights {
    capabilities: &'static [u32],
    needed: &'static str,
}

// From linux/capability.h.
const CAP_NET_ADMIN: u32 = 12;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;

const RIGHTS: Rights = Rights {
    capabilities: &[CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN],
    needed: "CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN are needed in the initial user namespace",
};

impl Rights {
    // Call this before aya. It looks for the features of Linux once in a
    // process. Without the rights, or without a free descriptor, it finds none.
    fn check(&self, what: &str) -> io::Result<()> {
        if self.missing() {
            return Err(self.refused(what));
        }
        // Eight descriptors, closed again: more than aya needs. Another thread
        // can still take them before aya does.
        let free: io::Result<Vec<_>> = (0..4).map(|_| io::pipe()).collect();
        drop(free.map_err(|error| context(error, what))?);
        aya::features();
        Ok(())
    }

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
        let lacks = |set: u64| {
            let has = |right: u32| set >> right & 1 == 1;
            // `CAP_SYS_ADMIN` includes the two rights of eBPF.
            (self.capabilities.iter())
                .any(|&right| !has(right) && (right == CAP_NET_ADMIN || !has(CAP_SYS_ADMIN)))
        };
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

// Attaches the uplink programs and sets the offloads of the TUNs, until the fast
// path is dropped. One thread is enough: each of these calls holds the RTNL lock,
// and an attach holds it for a grace period.
//
// The offloads wait until no TUN came or went for `QUIET`: the calls would make
// the set-up of the next TUNs slower, which needs the same lock.
fn follow_tuns(inner: &Inner, tasks: &std::sync::mpsc::Receiver<Task>, stop: &AtomicBool) {
    const QUIET: Duration = Duration::from_millis(100);
    let mut offloads = Offloads::default();
    let mut waiting = BTreeSet::new();
    let mut quiet = QUIET;
    loop {
        let task = if waiting.is_empty() {
            tasks.recv().map_err(|_| RecvTimeoutError::Disconnected)
        } else {
            tasks.recv_timeout(quiet)
        };
        // Tasks can still wait before the last one, `End`.
        if stop.load(Ordering::Relaxed) {
            return;
        }
        match task {
            Ok(task) => {
                quiet = QUIET;
                let tun = match task {
                    Task::Attach(tun, added) => {
                        attach_uplink_of(inner, tun, added);
                        tun
                    }
                    Task::Offload(tun) => tun,
                    Task::End => return,
                };
                waiting.insert(tun);
            }
            Err(RecvTimeoutError::Timeout) => {
                quiet = Duration::ZERO;
                let Some(tun) = waiting.pop_first() else {
                    continue;
                };
                let state = lock(&inner.state);
                if lock(&state.shortcuts).offloads.is_some() {
                    let takes = state.takes_offload(tun);
                    drop(state);
                    offloads.follow(tun, takes);
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn attach_uplink_of(inner: &Inner, tun: u32, added: u64) {
    let mut programs = lock(&inner.programs);
    // `remove_tun` can remove the TUN meanwhile, and `add_tun` can add another one
    // with the same index.
    let waits = |state: &State| {
        (state.tuns.get(&tun))
            .filter(|tun| tun.added == added && matches!(tun.uplink, UplinkProgram::Waiting))
            .map(Tun::program)
    };
    let Some(name) = waits(&lock(&inner.state)) else {
        return;
    };
    let attached = attach_link(&mut programs, name, tun, BPF_TCX_EGRESS);
    let mut state = lock(&inner.state);
    let waited = waits(&state).is_some();
    if waited {
        state.waiting -= 1;
    }
    match attached {
        Ok(link) if waited => {
            if let Some(entry) = state.tuns.get_mut(&tun) {
                entry.uplink = UplinkProgram::On { _link: link };
            }
        }
        // The program of a TUN that went meanwhile.
        Ok(link) => {
            drop(state);
            drop(link);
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
                entry.uplink = UplinkProgram::Failed(error.kind(), error.to_string());
            }
        }
    }
    inner.changed.notify_waiters();
}

// Attaches a program to an interface until the link drops.
fn attach_link(ebpf: &mut Ebpf, name: &str, index: u32, packets: u32) -> io::Result<TcxLink> {
    let interface = name_of(index)?;
    #[cfg(test)]
    tests::ATTACHES.pass(&interface)?;
    TcxLink::attach(program(ebpf, name)?, index, packets)
        .map_err(|error| context(error, &format!("attach {name} to {interface}")))
}

// Attaches a program with TCX to the incoming packets of an interface. It stays
// until `ebpf` drops, or until the process ends.
fn attach(ebpf: &mut Ebpf, name: &str, interface: &str) -> io::Result<()> {
    #[cfg(test)]
    tests::ATTACHES.pass(interface)?;
    program(ebpf, name)?
        .attach_with_options(
            interface,
            TcAttachType::Ingress,
            TcAttachOptions::TcxOrder(LinkOrder::default()),
        )
        .map_err(|error| other(&format!("attach {name} to {interface}"), error))?;
    Ok(())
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

const ETHTOOL_STXCSUM: u32 = 0x17;
const ETHTOOL_STSO: u32 = 0x1f;
const ETHTOOL_SGRO: u32 = 0x2c;
const ETHTOOL_GCHANNELS: u32 = 0x3c;
const ETHTOOL_SCHANNELS: u32 = 0x3d;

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

    // By its name in `ethtool -k`. An unknown feature is off.
    fn feature_on(name: &str, feature: &str) -> io::Result<bool> {
        const ETHTOOL_GSTRINGS: u32 = 0x1b;
        const ETHTOOL_GSSET_INFO: u32 = 0x37;
        const ETHTOOL_GFEATURES: u32 = 0x3a;
        // The string set with the feature names of `ethtool -k`.
        const ETH_SS_FEATURES: u32 = 4;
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
            fast_path.check_mtus().unwrap();
            let ended = (io::ErrorKind::BrokenPipe, "the links went".to_owned());
            *lock(&fast_path.inner.mtus) = Some(ended.clone());
            let error = fast_path.check_mtus().unwrap_err();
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

            let stop = fast_path.threads.stop.0.clone();
            drop(fast_path);
            assert!(stop.load(Ordering::Relaxed));
        });
    }

    // Otherwise, a datagram that arrives alone after a change of the shortcut
    // could overtake merged ones that are still in the stage.
    #[test]
    #[ignore = "needs root"]
    fn a_new_state_knows_of_the_merged_datagrams_of_its_tun() {
        crate::bounded(|| {
            isolate();
            let fast_path = FastPath::load().unwrap();
            let shortcuts = lock(&fast_path.inner.state).shortcuts.clone();
            let write = |teid| {
                let mut shortcuts = lock(&shortcuts);
                (shortcuts.write(9, resolved(vec![carried(teid, 5, 1500)]))).unwrap();
                shortcuts.tuns[&9].number
            };
            let first = write(1);
            let mut state = state_of(&shortcuts, first).unwrap();
            assert_eq!(state.merged, 0);
            // As `decap` does.
            state.merged = 7;
            lock(&shortcuts).states.insert(first, state, 0).unwrap();
            let second = write(2);
            assert_eq!(state_of(&shortcuts, second).unwrap().merged, 7);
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

    #[test]
    #[ignore = "needs root"]
    fn the_offloads_of_a_tun_are_off_while_the_programs_carry_its_uplink() {
        let _one = lock(&crate::data_path::SHARED);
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
            let local: SocketAddr = "127.0.0.1:2152".parse().unwrap();
            let remote = RemoteTunnel::new("127.0.0.8:2152".parse().unwrap(), 0x1001);
            let _entered = runtime.enter();
            let (gnb, _received) = runtime.block_on(crate::Endpoint::bind(local)).unwrap();
            let tun = |name: &str, session: u8| {
                let teid = gnb
                    .install(1, session, remote, Some(9), Payload::Ip)
                    .unwrap();
                let routing = Routing::UePolicy {
                    addresses: Addresses::ipv4(Ipv4Addr::new(198, 18, 0, session)),
                    table: 29100 + u32::from(session),
                    priority: 15100 + u32::from(session),
                };
                let config = crate::tun::TunConfig::new(name, routing);
                let tun = gnb.attach_tun(1, session, config).unwrap();
                (tun, Shortcut::one(local, teid, remote, Some(9)))
            };
            let ((first, one), (second, two)) = (tun("oxf1", 1), tun("oxf2", 2));
            // Of the checksum offload and of those that Linux changes with it.
            // They can change between two reads.
            let all = |name: &str, on: bool| {
                [
                    "tx-checksum-ip-generic",
                    "tx-tcp-segmentation",
                    "tx-tcp6-segmentation",
                    "tx-udp-segmentation",
                ]
                .iter()
                .all(|feature| feature_on(name, feature).unwrap() == on)
            };

            let fast_path = FastPath::load().unwrap();
            fast_path.add_tun(first).unwrap();
            until("the uplink of oxf1 came on", || {
                fast_path.stats().unwrap().uplinks_waiting == 0
            });
            std::thread::sleep(Duration::from_millis(300));
            assert!(all("oxf1", true), "off without a shortcut");
            // Before Linux 6.11, they stay on.
            if lock(&lock(&fast_path.inner.state).shortcuts)
                .offloads
                .is_none()
            {
                fast_path.shortcut(first, &one).unwrap();
                std::thread::sleep(Duration::from_millis(300));
                assert!(all("oxf1", true));
                return;
            }
            for _ in 0..2 {
                fast_path.shortcut(first, &one).unwrap();
                until("off with a shortcut", || all("oxf1", false));
                fast_path.end_shortcut(first);
                until("on without the shortcut", || all("oxf1", true));
            }
            fast_path.shortcut(first, &one).unwrap();
            until("off with a new shortcut", || all("oxf1", false));
            fast_path.remove_tun(first);
            until("on after remove_tun", || all("oxf1", true));
            fast_path.add_tun(first).unwrap();
            fast_path.shortcut(first, &one).unwrap();
            until("off once the uplink is on", || all("oxf1", false));

            // The second TUN takes the tunnel of the first.
            fast_path.add_tun(second).unwrap();
            fast_path.shortcut(second, &one).unwrap();
            until("the two TUNs changed", || {
                all("oxf1", true) && all("oxf2", false)
            });

            // The TUN of another program keeps its own.
            let _other = crate::tun::device::TunDevice::create("oxf3", 1, true, false).unwrap();
            let status = std::process::Command::new("ip")
                .args(["link", "set", "oxf3", "up"])
                .status()
                .unwrap();
            assert!(status.success());
            let index = Netlink::new().unwrap().index_of("oxf3").unwrap();
            fast_path.add_tun(index).unwrap();
            until("the uplink of oxf3 came on", || {
                fast_path.stats().unwrap().uplinks_waiting == 0
            });
            fast_path.shortcut(index, &one).unwrap();
            until("oxf2 has no shortcut", || all("oxf2", true));
            std::thread::sleep(Duration::from_millis(300));
            assert!(all("oxf3", true), "changed the TUN of another program");
            fast_path.shortcut(second, &one).unwrap();
            until("off again", || all("oxf2", false));

            // What the user turned off stays off.
            ethtool("oxf1", &mut [ETHTOOL_STXCSUM, 0], "test").unwrap();
            fast_path.shortcut(first, &two).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            drop(fast_path);
            assert!(all("oxf2", true), "off after the drop");
            assert!(all("oxf1", false), "turned on what the user turned off");
        });
    }

    // The uplink's program, then the downlink's, is held in its attach while the
    // last clone is dropped.
    #[test]
    #[ignore = "needs root"]
    fn a_drop_waits_for_the_program_that_is_being_attached() {
        crate::bounded(|| {
            isolate();
            for args in [
                "link set lo up",
                "link add n3d type veth peer name n3d-peer",
                "address add 192.0.2.1/24 dev n3d",
                "link set n3d up",
                "link set n3d-peer up",
                "tuntap add name oxd1 mode tun",
                "link set oxd1 up",
            ] {
                let status = std::process::Command::new("ip")
                    .args(args.split(' '))
                    .status()
                    .unwrap();
                assert!(status.success(), "ip {args}");
            }
            let tun = Netlink::new().unwrap().index_of("oxd1").unwrap();
            for held in ["oxd1", "n3d"] {
                let fast_path = FastPath::load().unwrap();
                let stage = lock(&fast_path.inner.state).stage.index;
                assert!(name_of(stage).is_ok());
                ATTACHES.close(held);
                fast_path.add_tun(tun).unwrap();
                let remote = RemoteTunnel::new("192.0.2.8:2152".parse().unwrap(), 0x2001);
                let local = "192.0.2.1:2152".parse().unwrap();
                fast_path
                    .shortcut(tun, &Shortcut::one(local, 2, remote, Some(9)))
                    .unwrap();
                ATTACHES.held(held);
                let opening = std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(200));
                    ATTACHES.open(held);
                });
                drop(fast_path);
                assert!(
                    name_of(stage).is_err(),
                    "{held}: the fast path is there after its drop"
                );
                let left = SchedClassifier::query_tcx("oxd1", TcAttachType::Egress);
                assert_eq!((left.unwrap().1.len(), decap_on("n3d")), (0, 0), "{held}");
                opening.join().unwrap();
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
            assert_eq!(fast_path.stats().unwrap().uplinks_waiting, 2);
            // It ends with a result, or still waits after the time.
            let attached = |tun: u32, wait: u64| {
                runtime.block_on(async {
                    let wait = Duration::from_millis(wait);
                    let ended = tokio::time::timeout(wait, fast_path.attached(tun)).await;
                    ended
                        .ok()
                        .map(|result| result.map_err(|error| error.kind()))
                })
            };
            assert_eq!(attached(first.index(), 50), None);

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
            std::thread::scope(|scope| {
                let ended = scope.spawn(|| {
                    let runtime = tokio::runtime::Builder::new_current_thread().build();
                    runtime
                        .unwrap()
                        .block_on(fast_path.attached(second.index()))
                });
                std::thread::sleep(Duration::from_millis(50));
                assert!(!ended.is_finished());
                fast_path.remove_tun(second.index());
                let error = ended.join().unwrap().unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::NotFound);
            });
            assert!(start.elapsed() < Duration::from_secs(1));
            let stats = fast_path.stats().unwrap();
            assert_eq!(stats.uplinks_waiting, 1);
            assert_eq!(stats.uplinks_removed_waiting, 1);
            ATTACHES.open("oxw1");
            assert_eq!(attached(first.index(), 2000), Some(Ok(())));
            assert_eq!(
                (fast_path.stats().unwrap().uplinks_waiting, uplinks("oxw1")),
                (0, 1)
            );

            application.send_to(b"carried", server).unwrap();
            let (length, _) = peer.recv_from(&mut packet).expect("no G-PDU on N3");
            assert!(packet[..length].ends_with(b"carried"));
            let reader = runtime.block_on(async {
                tokio::time::timeout(Duration::from_millis(200), first.recv(&mut packet)).await
            });
            assert!(reader.is_err(), "the reader took a packet of the program");
            assert_eq!(uplinks("oxw2"), 0);
            assert_eq!(fast_path.stats().unwrap().uplink_attach_failures, 0);

            ATTACHES.fail_next("oxw2");
            fast_path.add_tun(second.index()).unwrap();
            assert_eq!(
                attached(second.index(), 2000),
                Some(Err(io::ErrorKind::Other))
            );
            assert_eq!(fast_path.stats().unwrap().uplink_attach_failures, 1);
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
            let attached = || {
                runtime.block_on(async {
                    let long = std::time::Duration::from_secs(20);
                    let attached = fast_path.downlink_attached(port.index());
                    tokio::time::timeout(long, attached).await.unwrap()
                })
            };
            let waits = || {
                runtime.block_on(async {
                    let short = std::time::Duration::from_millis(100);
                    let attached = fast_path.downlink_attached(port.index());
                    tokio::time::timeout(short, attached).await.is_err()
                })
            };
            assert!(waits(), "no short-cut yet");
            ATTACHES.fail_next("n3r");
            n3r(&fast_path).unwrap();
            let error = attached().expect_err("the attach failed");
            assert!(error.to_string().contains("n3r"), "{error}");
            assert_eq!(decap_on("n3r"), 0);
            ATTACHES.close("n3r");
            n3r(&fast_path).unwrap();
            assert!(waits(), "the short-cut tries again");
            ATTACHES.open("n3r");
            attached().unwrap();
            assert_eq!(decap_on("n3r"), 1);
            fast_path.end_shortcut(port.index());
            assert!(waits(), "the short-cut ended");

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
                assert_eq!(fast_path.stats().unwrap().downlink_packets, 0);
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
                assert_eq!(fast_path.stats().unwrap().downlink_packets, 1);
            });
        });
    }

    // Scripted announcements. The thread stops after the last one.
    struct Scripted {
        next: std::collections::VecDeque<io::Result<Vec<LinkChange>>>,
        listen_again: std::collections::VecDeque<io::Result<()>>,
        mtus: HashMap<u32, u32>,
        link_error: Option<(u32, i32)>,
        stop: Arc<AtomicBool>,
        listened_again: usize,
    }

    impl Links for Scripted {
        fn next(&mut self) -> io::Result<Vec<LinkChange>> {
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
            if let Some((failed, code)) = self.link_error
                && failed == index
            {
                return Err(io::Error::from_raw_os_error(code));
            }
            let mtu = (self.mtus.get(&index)).ok_or(io::ErrorKind::NotFound)?;
            Ok(Link { index, mtu: *mtu })
        }
    }

    fn link(index: u32, mtu: u32) -> LinkChange {
        LinkChange::Mtu(Link { index, mtu })
    }

    // The changes applied to interfaces 3 and 7.
    struct Applied(Mutex<Vec<LinkChange>>);

    impl N3Links for Applied {
        fn n3s(&self) -> BTreeSet<u32> {
            BTreeSet::from([3, 7])
        }

        fn apply(&self, changed: Vec<LinkChange>) {
            lock(&self.0).extend(changed);
        }
    }

    fn scripted(
        next: Vec<io::Result<Vec<LinkChange>>>,
        listen_again: Vec<io::Result<()>>,
    ) -> Scripted {
        Scripted {
            next: next.into(),
            listen_again: listen_again.into(),
            mtus: HashMap::from([(3, 1500), (7, 9000)]),
            link_error: None,
            stop: Arc::new(AtomicBool::new(false)),
            listened_again: 0,
        }
    }

    fn os(code: i32) -> io::Result<Vec<LinkChange>> {
        Err(io::Error::from_raw_os_error(code))
    }

    #[test]
    fn a_refresh_reports_a_missing_network_interface() {
        let applied = Applied(Mutex::new(Vec::new()));
        let mut links = scripted(vec![], vec![]);
        // A missing interface is distinct from a failed read.
        links.link_error = Some((7, libc::EIO));
        assert_eq!(ask(&applied, &mut links), [link(3, 1500)]);
        links.link_error = Some((7, libc::ENODEV));
        assert_eq!(
            ask(&applied, &mut links),
            [link(3, 1500), LinkChange::Removed(7)]
        );
        links.link_error = None;
        links.mtus.remove(&7);
        assert_eq!(
            ask(&applied, &mut links),
            [link(3, 1500), LinkChange::Removed(7)]
        );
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
                link(3, 1400),
                link(3, 1500),
                link(7, 9000),
                link(3, 1500),
                link(7, 9000),
                link(7, 1280)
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

    #[test]
    fn attachment_summary_checks_every_interface() {
        use Attachment::{Attached, Failed, NoShortcut, Pending};
        let ready = |uplink, downlink| FastPathStatus { uplink, downlink }.is_ready();
        assert!(matches!(Attachment::downlink([]), NoShortcut));
        assert!(!ready(Attached, NoShortcut));
        assert!(!ready(Pending, Attached));
        assert!(ready(Attached, Attachment::downlink([Attached, Attached])));
        assert!(!ready(Attached, Attachment::downlink([Pending, Attached])));
        for first in [Pending, Attached] {
            let failure = Failed(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "interface 7",
            ));
            let downlink = Attachment::downlink([first, failure, Attached]);
            let error = downlink.attached().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(error.to_string(), "interface 7");
        }
        assert!(!Pending.attached().unwrap());
        assert!(!NoShortcut.attached().unwrap());
        assert!(Attached.attached().unwrap());
    }

    #[test]
    fn a_busy_status_returns_without_waiting() {
        let state = Mutex::new(1);
        let held = lock(&state);
        assert_eq!(
            read_now(&state).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(held);
        assert_eq!(*read_now(&state).unwrap(), 1);
    }

    #[test]
    fn counter_read_failure_is_distinct_from_zero() {
        let stats = FastPathStats::packets(|_| Ok(0)).unwrap();
        assert_eq!(stats, FastPathStats::default());
        let counters = [
            UPLINK_PACKETS,
            UPLINK_OVERSIZED,
            UPLINK_DROPS,
            UPLINK_DISCARDS,
            DOWNLINK_PACKETS,
        ];
        let stats = FastPathStats::packets(|id| Ok(u64::from(id) + 10)).unwrap();
        assert_eq!(
            [
                stats.uplink_packets,
                stats.uplink_oversized,
                stats.uplink_drops,
                stats.uplink_discards,
                stats.downlink_packets
            ],
            counters.map(|id| u64::from(id) + 10)
        );
        for missing in counters {
            let result = FastPathStats::packets(|counter| {
                if counter == missing {
                    Err(io::ErrorKind::PermissionDenied.into())
                } else {
                    Ok(1)
                }
            });
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
    }

    fn carried(teid: u32, n3: u32, mtu: u16) -> Carried {
        Carried {
            local: [127, 0, 0, 1],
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
            echo_replies: false,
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
    fn a_removed_interface_affects_only_its_shortcuts() {
        let tuns = HashMap::from([
            (10, resolved(vec![carried(1, 1, 1500)])),
            (11, resolved(vec![carried(2, 1, 1500), carried(3, 2, 1500)])),
            (12, resolved(vec![carried(4, 2, 1500)])),
        ]);
        let mut affected = using_interface(&tuns, 1);
        affected.sort_unstable();
        assert_eq!(affected, [10, 11]);
        assert!(using_interface(&tuns, 3).is_empty());
    }

    #[test]
    fn a_late_attachment_cannot_replace_the_result_for_a_reused_index() {
        let shortcut = resolved(vec![carried(1, 3, 1500)]);
        let mut decaps = DownlinkPrograms::default();
        let mut attempts = Vec::new();
        let mut start = |index, attempt| {
            attempts.push((index, attempt));
            Ok(())
        };
        decaps.schedule(vec![3, 7], &mut start).unwrap();
        decaps.programs.remove(&3);
        decaps.schedule(vec![3, 7], &mut start).unwrap();
        assert_eq!(attempts, [(3, 1), (7, 2), (3, 3)]);
        assert!(decaps.waiting(3, 1).is_none());
        assert!(decaps.waiting(7, 2).is_some());
        assert!(matches!(
            decaps.status(Some(&shortcut)),
            Attachment::Pending
        ));
        *decaps.waiting(3, 3).unwrap() =
            DownlinkProgram::Failed(io::ErrorKind::PermissionDenied, "interface 3".into());
        assert!(decaps.waiting(3, 1).is_none());
        assert!(matches!(
            decaps.status(Some(&shortcut)),
            Attachment::Failed(error) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        assert!(matches!(decaps.status(None), Attachment::NoShortcut));
        assert!(decaps.waiting(7, 2).is_some());
    }

    #[test]
    fn a_shortcut_can_retry_an_attachment_that_did_not_start() {
        let mut decaps = DownlinkPrograms::default();
        let error = decaps.schedule(vec![8], |_, _| Err(io::ErrorKind::OutOfMemory.into()));
        assert_eq!(error.unwrap_err().kind(), io::ErrorKind::OutOfMemory);
        assert!(decaps.programs.is_empty());
        decaps.schedule(vec![8], |_, _| Ok(())).unwrap();
        assert!(decaps.waiting(8, 2).is_some());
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
    fn a_source_can_move_and_a_refused_assignment_leaves_the_previous_owner() {
        let mut sources = Sources::default();
        let a = Source {
            table: 100,
            address: [192, 0, 2, 1],
        };
        let b = Source { table: 200, ..a };
        let mut map = HashMap::new();
        let mut set = |tun, source| {
            assign_source(&mut sources, tun, source, |key, owner| {
                match owner {
                    Some(tun) => {
                        map.insert(key, tun);
                    }
                    None => {
                        map.remove(&key);
                    }
                }
                Ok(())
            })
            .unwrap();
            (map.get(&a).copied(), map.get(&b).copied())
        };
        assert_eq!(set(1, Some(a)), (Some(1), None));
        assert_eq!(set(2, Some(b)), (Some(1), Some(2)));
        assert_eq!(set(2, Some(a)), (Some(0), None));
        assert_eq!(set(1, None), (Some(2), None));
        assert_eq!(set(1, None), (Some(2), None));

        let failed = assign_source(&mut sources, 2, Some(b), |_, _| {
            Err(io::Error::other("full"))
        });
        assert!(failed.is_err());
        assert_eq!(sources.get(2), Some(a));
        assert_eq!(sources.owner(a), Some(2));
        assert_eq!(sources.owner(b), None);

        // A failure removing the old key must also undo the new claim.
        let mut writes = Vec::new();
        let failed = assign_source(&mut sources, 2, Some(b), |key, owner| {
            writes.push((key, owner));
            if key == a {
                return Err(io::Error::other("cannot remove"));
            }
            Ok(())
        });
        assert!(failed.is_err());
        assert_eq!(sources.get(2), Some(a), "old key must keep its owner");
        assert_eq!(writes, [(b, Some(2)), (a, None), (b, None)]);
    }

    #[test]
    fn map_layouts_have_no_implicit_padding() {
        assert_eq!(size_of::<Carried>(), 4 * 4 + 4 + 2 + 2);
        assert_eq!(size_of::<Target>(), 2);
        assert_eq!(size_of::<Source>(), 8);
        assert_eq!(size_of::<Entry>(), size_of::<Filter>() + 2 + 6);
        assert_eq!(
            size_of::<TunState>(),
            4 + 1
                + 1
                + 2
                + 4
                + 4
                + size_of::<Source>()
                + size_of::<Carried>() * TUNNELS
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

    // aya looks for the features of Linux once in a process. Without the rights,
    // it finds none.
    #[test]
    #[ignore = "needs root"]
    fn load_works_after_a_load_without_the_rights() {
        const CHILD: &str = "OXIRUSH_GTP_U_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let test = "ebpf::tests::load_works_after_a_load_without_the_rights";
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--include-ignored", "--exact", test])
                .env(CHILD, "")
                .output()
                .unwrap();
            let report = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{report}");
            return;
        }
        crate::bounded(|| {
            isolate();
            with_rights(&[CAP_NET_ADMIN], FastPath::load).unwrap_err();
            with_rights(&[CAP_NET_ADMIN, CAP_SYS_ADMIN], FastPath::load).unwrap();
        });
    }
}
