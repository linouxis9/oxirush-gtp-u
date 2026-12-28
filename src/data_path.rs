//! Carries tunnel packets between TUNs and the network on dedicated threads.
//!
//! [`Endpoint::attach_tun`] is the simple way to connect a tunnel to a TUN, and
//! it uses the same threads. Use a [`DataPath`] if your program wants to handle
//! ping replies and router messages itself.
//!
//! To carry packets in the kernel, use
//! [`ebpf::FastPath`](crate::ebpf::FastPath).
//!
//! A UPF or an SGW-U forwards its sessions with [`DataPath::forward`]. The module
//! [`forwarding`](crate::forwarding) has its examples. The rest of this page is
//! about the TUNs of a base station.
//!
//! # Packets for your program
//!
//! The threads leave some packets to your program. If the UE needs them, write
//! them to the TUN. Without this, a `ping` through the TUN gets no reply.
//!
//! In the downlink, the endpoint gets them, and the receiver of
//! [`Endpoint::bind`] those of a tunnel. The threads leave packets such as:
//!
//! - ICMP Echo Replies, and fragments of ICMP messages, in IPv4 and IPv6. With
//!   [`TunConfig::echo_replies`], the threads carry them.
//! - Router Solicitations and Router Advertisements.
//! - IPv6 packets with a Hop-by-Hop Options, Routing or Destination Options
//!   header.
//! - Packets that are neither IPv4 nor IPv6, and Ethernet frames shorter than
//!   34 octets.
//! - Packets of an IP version that the session of the TUN does not have.
//!   [`TunPort::send`] drops them.
//! - G-PDUs with a wrong length, or with an extension header other than one PDU
//!   Session Container.
//! - G-PDUs of a tunnel that is in no shortcut and no session, and all other
//!   messages.
//!
//! The endpoint also gets packets that do not support ECN, if the network
//! marked their G-PDU as congested. It drops them, and counts them in
//! [`ce_on_not_ect`](crate::ReceiveStats::ce_on_not_ect).
//!
//! In the uplink, [`TunPort::recv`] returns the packets of a TUN that has no
//! shortcut, and those that are neither IPv4 nor IPv6.
//!
//! # Threads
//!
//! A `DataPath` starts one thread per available CPU, up to eight. Packets are
//! spread over the threads by flow, so one busy tunnel can use several CPUs.
//!
//! Packets of one flow stay in order, with the exceptions that
//! [`Endpoint::attach_tun`] lists. An End Marker waits for the other threads, so
//! that the endpoint gets it after the G-PDUs that came before it.
//!
//! Each TUN and each endpoint use one file descriptor per thread. Near the limit
//! of open files, a new endpoint uses a single one for all threads, as
//! [`Endpoint::attach_tun`] describes. Raise the limit if you create many TUNs
//! or endpoints.
//!
//! # Examples
//!
//! A [`Shortcut`] names the tunnels that a TUN carries.
//!
//! ```no_run
//! use oxirush_gtp_u::data_path::DataPath;
//! use oxirush_gtp_u::shortcut::Shortcut;
//! use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
//! use oxirush_gtp_u::{Endpoint, MessageType, Payload, RemoteTunnel};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> std::io::Result<()> {
//! let local = "192.0.2.1:2152".parse().unwrap();
//! let (gnb, mut received) = Endpoint::bind(local).await?;
//! let data_path = DataPath::new()?;
//! data_path.add_endpoint(&gnb)?;
//!
//! // UE 1, session 5: numbers that you choose
//! let remote = RemoteTunnel::new("192.0.2.2:2152".parse().unwrap(), 0x1001);
//! let teid = gnb.install(1, 5, remote, Some(9), Payload::Ip)?;
//! let routing = Routing::UePolicy {
//!     addresses: Addresses::ipv4("10.45.0.2".parse().unwrap()),
//!     table: 100,
//!     priority: 100,
//! };
//! let tun = data_path.create_tun(TunConfig::new("ue0", routing))?;
//! data_path.shortcut(tun.index(), &Shortcut::one(local, teid, remote, Some(9)))?;
//!
//! // Pass on what the threads leave, such as ping replies, until the tunnel ends
//! while let Some(message) = received.recv().await {
//!     match message.packet.message_type {
//!         MessageType::G_PDU => tun.send(&message.packet.payload).await?,
//!         MessageType::END_MARKER => break,
//!         _ => {}
//!     }
//! }
//!
//! // Remove the TUN before its tunnel
//! data_path.end_shortcut(tun.index());
//! data_path.remove_tun(tun.index());
//! tun.close()?;
//! gnb.remove(1, 5);
//! # Ok(())
//! # }
//! ```

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::mem::size_of;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak, mpsc};
use std::thread::JoinHandle;

use tokio::sync::mpsc as channel;
use tracing::{debug, error, warn};

// The eBPF programs of `DataPath::use_fast_path`, where the crate has them.
#[cfg(fast_path)]
use crate::ebpf::sessions as fast_path;
#[cfg(not(fast_path))]
mod fast_path;
mod forwarder;
mod numbers;
mod offload;
mod sessions;

use forwarder::{Device, Forwarder, Ways};
use numbers::Numbers;
use sessions::{Counter, From, Names, Session, Sessions, Source as SessionSource};

use crate::capture::{Disposition, Reason};
use crate::datagram::{Batch, reuse};
use crate::endpoint::{Delivery, Drained, Left};
use crate::forwarding::{Action, Event, Forwarding, HeldPacket, Usage};
use crate::path::lock;
use crate::shortcut::{Shortcut, Target};
use crate::tun::sources::{Source, Sources};
use crate::tun::{TunConfig, TunPort, Versions};
use crate::{Endpoint, Packet};

const THREADS: usize = 8;
// The packets that wait for `TunPort::recv`.
const LEFT: usize = 1024;
// Packets that a thread reads from a queue in a row.
const BURST: usize = 32;

// The longest wait of a call for the threads.
const TAKEN: std::time::Duration = std::time::Duration::from_secs(1);

// The longest wait of a round of End Markers for the other threads. A marker
// that arrives during a round waits for the next one too.
const DRAIN: std::time::Duration = std::time::Duration::from_millis(100);
// The events that wait for the receiver of `DataPath::events`.
const EVENTS: usize = 4096;
// The most End Markers of an endpoint that a thread keeps for its next round.
const NEXT: usize = 1024;
// The room for a packet of a TUN, and for the GTP-U header in front of it. The
// longest is an IPv6 packet that Linux joined, with a tag. From Linux 6.6.9 on, one
// of 65,536 octets or more is cut before it reaches the TUN.
const ROOM: usize = 40 + 65_535 + crate::tun::TAG;
const HEADER: usize = 16;

/// Counters of a [`DataPath`], from [`DataPath::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DataPathStats {
    /// Uplink packets that the threads sent as G-PDUs.
    pub uplink_packets: u64,
    /// Downlink packets that the threads wrote to TUNs.
    pub downlink_packets: u64,
    /// Uplink packets that the threads left to [`TunPort::recv`].
    pub uplink_left: u64,
    /// Received datagrams that the threads left to the endpoints.
    pub downlink_left: u64,
    /// Joined uplink packets that Linux gave to the threads. The threads cut
    /// each into packets of normal size.
    pub uplink_joined: u64,
    /// Joined downlink packets that the threads wrote to TUNs.
    pub downlink_joined: u64,
    /// Uplink packets that were dropped, because the socket did not take them
    /// or because too many waited for [`TunPort::recv`].
    pub uplink_drops: u64,
    /// Uplink packets that a shortcut discards ([`Target::Discard`]).
    pub uplink_discards: u64,
    /// Downlink packets that were dropped, because the TUN did not take them or
    /// because too many waited for the endpoint. Packets of a TUN that was just
    /// removed do not count.
    pub downlink_drops: u64,
    /// Threads that failed. [`Endpoint::data_path_ended`] waits for a failure
    /// and returns the reason.
    ///
    /// The endpoints then get all datagrams. But nothing reads the TUN queues
    /// of a failed thread. To go on, drop this `DataPath`, and add the endpoints
    /// to a new one.
    pub threads_ended: u64,
    /// The packets of [`forward`](DataPath::forward). The other counters do not
    /// have them.
    pub forwarding: ForwardingStats,
}

/// What happened to the packets of the sessions of [`DataPath::forward`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ForwardingStats {
    /// Packets that went into a tunnel or to a network device.
    pub forwarded: u64,
    /// Those of the forwarded packets that eBPF programs carried
    /// ([`DataPath::use_fast_path`]).
    pub forwarded_by_programs: u64,
    /// Packets that the program got as an [`Event::Packet`].
    pub held: u64,
    /// Packets that the rules discard.
    pub discarded: u64,
    /// Packets that exceeded a limit.
    pub limited: u64,
    /// Packets that a UE sent from an address that is not its own.
    pub wrong_source: u64,
    /// Packets from a network device for an address that no session has.
    pub unknown_address: u64,
    /// Packets that do not support ECN, dropped because the network marked their
    /// G-PDU as congested (RFC 6040 §4.2).
    pub congested: u64,
    /// Invalid G-PDUs, and empty ones for a network device.
    pub invalid: u64,
    /// Packets that Linux did not take, and packets for the program when too many
    /// events waited or nobody received them.
    pub lost: u64,
}

#[derive(Default)]
struct ForwardingCounters {
    forwarded: AtomicU64,
    held: AtomicU64,
    discarded: AtomicU64,
    limited: AtomicU64,
    wrong_source: AtomicU64,
    unknown_address: AtomicU64,
    congested: AtomicU64,
    invalid: AtomicU64,
    lost: AtomicU64,
}

#[derive(Default)]
struct Counters {
    uplink_packets: AtomicU64,
    downlink_packets: AtomicU64,
    uplink_left: AtomicU64,
    downlink_left: AtomicU64,
    uplink_joined: AtomicU64,
    downlink_joined: AtomicU64,
    uplink_drops: AtomicU64,
    uplink_discards: AtomicU64,
    downlink_drops: AtomicU64,
    threads_ended: AtomicU64,
    forwarding: ForwardingCounters,
    // The number of rounds of End Markers.
    #[cfg(test)]
    rounds: AtomicU64,
}

fn add(counter: &AtomicU64, count: u64) {
    if count > 0 {
        counter.fetch_add(count, Ordering::Relaxed);
    }
}

// Where the threads send the uplink packets of a target.
#[derive(Clone, Copy)]
struct Uplink {
    // Its Length field counts the header alone.
    header: [u8; HEADER],
    length: usize,
    // Whose socket sends it.
    endpoint: usize,
    to: SocketAddr,
}

// What a TUN with a shortcut carries. It is replaced as a whole: a thread uses
// the same one for a burst of packets.
struct Carried {
    shortcut: Shortcut,
    // The endpoint of each tunnel.
    endpoints: Vec<usize>,
    // Whether the TUN is a TAP.
    frames: bool,
    // The G-PDU of each tunnel among the targets.
    targets: Vec<(Target, Uplink)>,
    // Whether the TUN is from `Endpoint::attach_tun`.
    attached: bool,
}

// Who gets the packets that the eBPF programs do not carry.
#[derive(Clone)]
enum Owner {
    // A TUN of [`DataPath::create_tun`]: its reader, and the endpoint for the
    // downlink.
    Program(channel::Sender<Vec<u8>>),
    // A TUN of `attach_tun`: the threads carry them too.
    Endpoint(Arc<Delivery>),
}

impl Carried {
    // [`Shortcut::validate`] has accepted `shortcut`. `frames` is for a TAP.
    // `endpoint_at` gives the endpoint at an address, and whether its socket is
    // one of IPv6.
    fn new(
        shortcut: &Shortcut,
        frames: bool,
        endpoint_at: impl Fn(SocketAddr) -> io::Result<(usize, bool)>,
    ) -> io::Result<Self> {
        let endpoints = (shortcut.tunnels.iter())
            .map(|tunnel| endpoint_at(shortcut.local_of(tunnel)))
            .collect::<io::Result<Vec<_>>>()?;
        let mut targets: Vec<(Target, Uplink)> = Vec::new();
        let listed = (shortcut.uplink.entries().iter())
            .map(|(_, target)| target)
            .chain(shortcut.uplink.unmatched());
        for target in listed {
            let Target::Tunnel { index, qfi } = *target else {
                continue;
            };
            if targets.iter().any(|(known, _)| known == target) {
                continue;
            }
            let remote = shortcut.tunnels[index].remote;
            let (endpoint, ipv6) = endpoints[index];
            let packet = match qfi {
                Some(qfi) => Packet::uplink(remote.teid, qfi, &[][..]),
                None => Packet::g_pdu(remote.teid, &[][..]),
            };
            let encoded = packet.encode().map_err(io::Error::other)?;
            let mut header = [0; HEADER];
            header[..encoded.len()].copy_from_slice(&encoded);
            let uplink = Uplink {
                header,
                length: encoded.len(),
                endpoint,
                to: crate::path::destination(ipv6, remote.address),
            };
            targets.push((*target, uplink));
        }
        Ok(Self {
            shortcut: shortcut.clone(),
            endpoints: endpoints.into_iter().map(|(number, _)| number).collect(),
            frames,
            targets,
            attached: false,
        })
    }

    // The endpoint and the local TEID of each tunnel.
    fn downlinks(&self) -> impl Iterator<Item = (usize, u32)> {
        let teids = self.shortcut.tunnels.iter().map(|tunnel| tunnel.local_teid);
        self.endpoints.iter().copied().zip(teids)
    }

    // `None` discards the packet, or the frame of a TAP.
    fn uplink(&self, packet: &[u8]) -> Option<&Uplink> {
        let target = match self.frames {
            true => self.shortcut.target_frame(packet),
            false => self.shortcut.target(packet),
        };
        (self.targets.iter())
            .find(|(known, _)| *known == target)
            .map(|(_, uplink)| uplink)
    }
}

// What the threads look up for each packet.
#[derive(Default)]
struct Tables {
    // From an endpoint and its TEID to a TUN.
    downlinks: Numbers<(usize, u32), u32>,
    // From a TUN.
    uplinks: Numbers<u32, Arc<Carried>>,
    sources: Sources,
    sessions: Sessions,
    // A pause between the lookups of a read and its writes.
    #[cfg(test)]
    after_lookup: std::time::Duration,
}

// Only a packet for another session needs an entry. None leaves the
// packet to the ingress reader, with its original tag.
type Alternate = (usize, Option<Arc<Carried>>);

impl Tables {
    // Retire both directions under one write lock. A lookup already in flight
    // keeps the original queue, whose number the next device cannot reuse.
    fn take_back(&mut self, id: u32) {
        self.sources.remove(id);
        self.sessions.remove_tun(id);
        forget(self, id);
    }

    // One snapshot of the routes for the whole burst. Most TUNs have no
    // other sources and only look up their own shortcut.
    fn routes<'a>(
        &self,
        tun: u32,
        packets: impl Iterator<Item = &'a [u8]>,
        ready: impl Fn(&usize) -> bool,
        other: &mut Vec<Alternate>,
    ) -> Option<Arc<Carried>> {
        other.clear();
        let route = |id| {
            self.uplinks
                .get(&id)
                .filter(|route| route.endpoints.iter().all(&ready))
                .cloned()
        };
        let ingress = route(tun)?;
        if let Some(source) = self.sources.get(tun) {
            for (index, packet) in packets.enumerate() {
                if let Some(ip) = packet.first_chunk()
                    && let Some(key) = source.other(ip, packet.len() as u32)
                    && let Some(owner) = self.sources.owner(key)
                {
                    other.push((index, route(owner)));
                }
            }
        }
        Some(ingress)
    }
}

type Taken = mpsc::Sender<io::Result<()>>;

enum Command {
    Socket {
        endpoint: usize,
        member: Member,
        // Gets the result once the thread has the socket.
        taken: Taken,
    },
    // Drops the socket of an endpoint.
    Leave(usize),
    Tun {
        id: u32,
        queue: RawFd,
        // Whether this thread reads the queue.
        read: bool,
        port: TunPort,
        owner: Owner,
        // Gets the result once the thread has the queue.
        taken: Taken,
    },
    RemoveTun(u32),
    // Carry what the socket of `endpoint` holds, then decrease `waits` and wake
    // `home`: another thread holds an End Marker.
    Drain {
        endpoint: usize,
        waits: Arc<AtomicUsize>,
        home: Arc<OwnedFd>,
    },
    // As `Drain`, for `Endpoint::drain`. The End Markers that the thread holds go
    // to the endpoint before it drops `Drained`.
    Empty(usize, Drained),
    // The packets of the thread now follow the tables of the caller, which waits
    // until each thread has dropped its clone.
    Settle(Drained),
    Stop,
    // Makes the thread fail.
    #[cfg(test)]
    Fail,
    // Makes the thread wait.
    #[cfg(test)]
    Pause(std::time::Duration),
    // Makes the next descriptor that the thread is to read fail.
    #[cfg(test)]
    RefuseWatch,
}

struct Thread {
    commands: mpsc::Sender<Command>,
    wake: Arc<OwnedFd>,
    handle: Option<JoinHandle<()>>,
}

// Stops the thread and waits for its end, also if the data path fails to start.
impl Drop for Thread {
    fn drop(&mut self) {
        self.send(Command::Stop);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Thread {
    fn send(&self, command: Command) {
        if self.commands.send(command).is_ok() {
            wake(&self.wake);
        }
    }
}

// An endpoint whose address the threads read.
struct Address {
    local: SocketAddr,
    ipv6: bool,
    // The sockets of the threads: one each, or one for all.
    members: Vec<Weak<OwnedFd>>,
    delivery: Arc<Delivery>,
}

/// Threads that carry packets between TUNs and the network, in userspace.
///
/// The [module text](self) has an example, and lists the packets that the
/// threads leave to your program.
///
/// Dropping it stops the threads, and nothing reads its TUNs after that. So
/// remove the TUNs first. If an added endpoint had a TUN of
/// [`Endpoint::attach_tun`], the threads go on until this endpoint stops.
pub struct DataPath {
    core: Arc<Core>,
}

// Shared by the endpoints without a data path of their own, while one of them
// has a TUN of `attach_tun`.
static PROCESS: Mutex<Weak<Core>> = Mutex::new(Weak::new());

// Each unit test with a TUN of `attach_tun` holds this. They share the threads,
// and one test makes a thread fail.
#[cfg(test)]
pub(crate) static SHARED: Mutex<()> = Mutex::new(());

// The shared data path. The first caller starts it, and it starts anew after a
// thread failed.
//
// The threads start in the network namespace of `endpoint`. The caller can be in
// that of a UE, which its threads would keep alive.
pub(crate) fn process(endpoint: &Endpoint) -> io::Result<Arc<Core>> {
    let mut process = lock(&PROCESS);
    if let Some(core) = process.upgrade().filter(|core| !core.faulted()) {
        return Ok(core);
    }
    let mut core = reuse::beside(endpoint.socket(), Core::new)?;
    // The threads end by themselves after the last endpoint with a TUN (`Drop
    // for Core`). That endpoint does not wait for them.
    for thread in &mut core.threads {
        thread.handle = None;
    }
    let core = Arc::new(core);
    *process = Arc::downgrade(&core);
    Ok(core)
}

// The threads and what they read, held by a [`DataPath`] and by the endpoints
// with TUNs of `attach_tun`.
pub(crate) struct Core {
    threads: Vec<Thread>,
    tables: Arc<RwLock<Tables>>,
    // The sessions of `DataPath::forward`, by the caller's number.
    sessions: Mutex<HashMap<u64, Session>>,
    // Also have these sessions, after `DataPath::use_fast_path`.
    programs: OnceLock<fast_path::Programs>,
    events: Arc<Events>,
    // Whether the log has the warning about a TUN without offloads.
    plain: std::sync::atomic::AtomicBool,
    counters: Arc<Counters>,
    // The place of an endpoint that left is `None`.
    addresses: Mutex<Vec<Option<Address>>>,
    // The TUNs of `DataPath::create_tun` by interface index, with their
    // numbers.
    tuns: Mutex<HashMap<u32, (u32, TunPort)>>,
    // The number of the next TUN. The threads know a TUN by this number,
    // because TUNs of two network namespaces can have the same index.
    next: AtomicU32,
    // The number of descriptors that the queues of `attach_tun` and the sockets
    // of the threads use.
    descriptors: AtomicUsize,
}

impl Core {
    fn new() -> io::Result<Self> {
        let count = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(THREADS);
        let tables = Arc::new(RwLock::new(Tables::default()));
        let counters = Arc::new(Counters::default());
        let events = Arc::default();
        let threads = spawn(count, &tables, &counters, &events)?;
        Ok(Self {
            threads,
            tables,
            sessions: Mutex::default(),
            programs: OnceLock::new(),
            events,
            plain: std::sync::atomic::AtomicBool::default(),
            counters,
            addresses: Mutex::default(),
            tuns: Mutex::default(),
            next: AtomicU32::new(1),
            descriptors: AtomicUsize::new(0),
        })
    }

    // Whether a thread failed.
    fn faulted(&self) -> bool {
        self.counters.threads_ended.load(Ordering::Relaxed) > 0
    }

    // An error if a thread failed.
    fn check(&self) -> io::Result<()> {
        match self.faulted() {
            true => Err(io::Error::other("a thread of the data path ended")),
            false => Ok(()),
        }
    }

    fn names(&self) -> Members<'_> {
        Members {
            addresses: lock(&self.addresses),
            tuns: lock(&self.tuns),
            events: &self.events,
            programs: self.programs.get(),
        }
    }

    // Tells the program of an Error Indication for a tunnel of a session. Returns
    // `false` if no session sends there.
    pub(crate) fn indicated(&self, packet: &Packet<'_>) -> bool {
        let remote = crate::path::indicated_tunnel(packet);
        let known =
            remote.and_then(|(teid, peer)| view(&self.tables).sessions.sending_to(peer, teid));
        let Some((session, remote)) = known else {
            return false;
        };
        // If it is lost, the next G-PDU brings another one.
        tell(&self.events, Event::ErrorIndication { session, remote });
        true
    }

    // Tells the endpoints which tunnels of a session carry frames after a change.
    fn steer(&self, before: Option<&Session>, after: Option<&Session>) {
        let tunnels = |session: Option<&Session>| -> BTreeSet<(usize, u32)> {
            session
                .into_iter()
                .flat_map(Session::frame_tunnels)
                .collect()
        };
        let (before, after) = (tunnels(before), tunnels(after));
        let mut changes: HashMap<usize, Vec<(u32, bool)>> = HashMap::new();
        for tunnel in before.symmetric_difference(&after) {
            let (endpoint, teid) = *tunnel;
            let change = (teid, after.contains(tunnel));
            changes.entry(endpoint).or_default().push(change);
        }
        for (endpoint, tunnels) in changes {
            let found = {
                let addresses = lock(&self.addresses);
                let address = addresses.get(endpoint).and_then(Option::as_ref);
                address.and_then(|address| {
                    let socket = address.members.first()?.upgrade()?;
                    Some((address.delivery.clone(), socket))
                })
            };
            if let Some((delivery, socket)) = found {
                delivery.set_frames(tunnels, &*socket);
            }
        }
    }

    fn tables(&self) -> std::sync::RwLockWriteGuard<'_, Tables> {
        self.tables.write().unwrap_or_else(|e| e.into_inner())
    }

    // Lets the threads read the address of `endpoint`, and returns the endpoint's
    // number here once they do. A thread that fails tells `fault` why.
    pub(crate) fn join(
        &self,
        endpoint: &Endpoint,
        fault: &channel::Sender<String>,
    ) -> io::Result<usize> {
        let local = endpoint.local_addr()?;
        endpoint.share(true)?;
        let count = self.descriptors_of_next();
        let joined = reuse::beside(endpoint.socket(), || {
            (0..count)
                .map(|_| socket(local).map(Arc::new))
                .collect::<io::Result<Vec<_>>>()
        })
        .and_then(|sockets| {
            endpoint.steer(sockets.len() as u32)?;
            Ok(sockets)
        });
        let alone = || {
            if let Err(error) = endpoint.share(false) {
                warn!("cannot clear SO_REUSEPORT of endpoint {local}: {error}");
            }
        };
        // The sockets of the threads are closed, so no other socket shares the
        // address.
        let sockets = joined.inspect_err(|_| alone())?;
        let mut addresses = lock(&self.addresses);
        let free = addresses.iter().position(Option::is_none);
        let index = free.unwrap_or_else(|| {
            addresses.push(None);
            addresses.len() - 1
        });
        self.descriptors.fetch_add(count, Ordering::Relaxed);
        let delivery = endpoint.delivery();
        let (taken, has) = mpsc::channel();
        for (at, thread) in self.threads.iter().enumerate() {
            let turn = self.turn(at, index);
            thread.send(Command::Socket {
                endpoint: index,
                member: Member {
                    socket: sockets[turn % count].clone(),
                    read: turn < count,
                    alone: count == 1,
                    left: endpoint.left(),
                    delivery: delivery.clone(),
                    fault: fault.clone(),
                    _held: endpoint.socket().held(),
                },
                taken: taken.clone(),
            });
        }
        drop(taken);
        addresses[index] = Some(Address {
            local,
            ipv6: local.is_ipv6(),
            members: sockets.iter().map(Arc::downgrade).collect(),
            delivery: delivery.clone(),
        });
        drop(addresses);
        // Nobody reads the socket of a thread that has an error, or that failed.
        (self.taken(&has).and_then(|()| self.check())).inspect_err(|_| {
            self.leave(index);
            alone();
        })?;
        Ok(index)
    }

    // Waits until the threads have what a command gives them, or for an error.
    fn taken(&self, has: &mpsc::Receiver<io::Result<()>>) -> io::Result<()> {
        let until = std::time::Instant::now() + TAKEN;
        for _ in &self.threads {
            let left = until.saturating_duration_since(std::time::Instant::now());
            match has.recv_timeout(left) {
                Ok(taken) => taken?,
                // A thread that failed drops its commands, with their senders.
                Err(_) => break,
            }
        }
        Ok(())
    }

    // Stops the threads from reading an endpoint, without waiting for them. Each
    // drops the `Held` of the endpoint once it has left.
    //
    // Until then, a thread can still be in a system call, or hold packets:
    //
    // - A system call goes on with its socket or queue, and the address stays
    //   in use until it returns. So a G-PDU can go out late, but never from an
    //   address that another socket has.
    // - The next calls on the socket find an eventfd in its place
    //   ([`Address::close`]). The next writes go to a closed TUN, which has no
    //   route, or fail. The thread keeps both descriptors until it handles
    //   [`Command::Leave`] and [`Command::RemoveTun`], so no other file gets
    //   their numbers.
    // - A datagram that the thread holds finds no TUN, because the tables have
    //   none for this endpoint. If another endpoint takes the place, the thread
    //   does not know its TUNs before it handles the commands, which come in
    //   order. Numbers of TUNs are never used again.
    pub(crate) fn leave(&self, endpoint: usize) {
        let mut addresses = lock(&self.addresses);
        let Some(address) = addresses.get_mut(endpoint).and_then(Option::take) else {
            return;
        };
        let mut tables = self.tables();
        let tuns: Vec<u32> = (tables.uplinks.iter())
            .filter(|(_, carried)| carried.endpoints.contains(&endpoint))
            .map(|(tun, _)| *tun)
            .collect();
        for tun in tuns {
            forget(&mut tables, tun);
        }
        tables.downlinks.retain(|(of, _), _| *of != endpoint);
        tables.sessions.leave(endpoint);
        drop(tables);
        if let Some(programs) = self.programs.get() {
            programs.leave(address.local);
        }
        address.stop();
        address.close();
        self.descriptors
            .fetch_sub(address.members.len(), Ordering::Relaxed);
        // Before the place is free for another endpoint.
        for thread in &self.threads {
            thread.send(Command::Leave(endpoint));
        }
    }

    // Lets each thread carry what its socket of `endpoint` holds, and drop a
    // clone of `drained` then.
    pub(crate) fn drain(&self, endpoint: usize, drained: &Drained) {
        for thread in &self.threads {
            thread.send(Command::Empty(endpoint, drained.clone()));
        }
    }

    // Creates a TUN of `queues` queues with offloads. If Linux refuses that,
    // creates one of a single queue without offloads. Also returns the sender
    // for the TUN's reader.
    fn device(
        &self,
        config: TunConfig,
        queues: usize,
    ) -> io::Result<(TunPort, channel::Sender<Vec<u8>>)> {
        let tap = matches!(config.routing, crate::tun::Routing::UeEthernet { .. });
        let create = |config, queues, offloads| {
            let (left, left_rx) = channel::channel(LEFT);
            let port = TunPort::create_with(config, queues, Some(left_rx), offloads)?;
            Ok((port, left))
        };
        #[cfg(test)]
        if REFUSE_QUEUES.get() {
            return create(config, 1, false);
        }
        match create(config.clone(), queues, !tap) {
            // Linux without IFF_MULTI_QUEUE, IFF_VNET_HDR or TUNSETOFFLOAD.
            Err(error) if crate::tun::refused(&error) => {
                if !self.plain.swap(true, Ordering::Relaxed) {
                    warn!(
                        "each TUN of the data path uses one queue and no offloads, because Linux \
                         refused more: {error}"
                    );
                }
                create(config, 1, false)
            }
            result => result,
        }
    }

    // The place of thread `at` in the order of the threads for endpoint or TUN
    // `number`. For each number, another thread is the first.
    fn turn(&self, at: usize, number: usize) -> usize {
        let threads = self.threads.len();
        (at + threads - number % threads) % threads
    }

    // Gives TUN `id` to the threads, and returns once they have it. Every
    // thread writes to a queue, and the thread of each queue reads it. The
    // first queue goes to another thread for each TUN, so that TUNs of one
    // queue are spread over the threads.
    fn give(&self, id: u32, port: &TunPort, owner: &Owner) -> io::Result<()> {
        let queues = port.queues();
        let (taken, has) = mpsc::channel();
        for (at, thread) in self.threads.iter().enumerate() {
            let turn = self.turn(at, id as usize);
            thread.send(Command::Tun {
                id,
                queue: queues[turn % queues.len()],
                read: turn < queues.len(),
                port: port.clone(),
                owner: owner.clone(),
                taken: taken.clone(),
            });
        }
        drop(taken);
        self.taken(&has)
    }

    fn take_back(&self, id: u32) {
        self.tables().take_back(id);
        for thread in &self.threads {
            thread.send(Command::RemoveTun(id));
        }
    }

    // Creates a TUN for an endpoint. `shortcut` applies from the first packet.
    // Returns the TUN with its number.
    pub(crate) fn attach(
        &self,
        endpoint: usize,
        config: TunConfig,
        shortcut: &Shortcut,
        delivery: Arc<Delivery>,
    ) -> io::Result<(u32, TunPort)> {
        self.check()?;
        let ipv6 = lock(&self.addresses)
            .get(endpoint)
            .and_then(Option::as_ref)
            .is_some_and(|address| address.ipv6);
        let frames = matches!(config.routing, crate::tun::Routing::UeEthernet { .. });
        let mut carried = Carried::new(shortcut, frames, |_| Ok((endpoint, ipv6)))?;
        carried.attached = true;
        let (port, _) = self.device(config, self.descriptors_of_next())?;
        #[cfg(fast_path)]
        port.not_readable();
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.descriptors
            .fetch_add(port.queues().len(), Ordering::Relaxed);
        self.tables().uplinks.insert(id, Arc::new(carried));
        let given = self.give(id, &port, &Owner::Endpoint(delivery));
        // Nobody reads the queue of a thread that failed meanwhile.
        (given.and_then(|()| self.check())).inspect_err(|_| self.detach(id, &port))?;
        Ok((id, port))
    }

    // Ends the work of [`attach`](Self::attach).
    pub(crate) fn detach(&self, id: u32, port: &TunPort) {
        self.descriptors
            .fetch_sub(port.queues().len(), Ordering::Relaxed);
        self.take_back(id);
    }

    // The number of queues of the next TUN, or of sockets of the next endpoint:
    // one per thread, or a single one if the queues and the sockets would take
    // more than a quarter of the descriptors that the process may open.
    #[allow(unsafe_code)]
    fn descriptors_of_next(&self) -> usize {
        let threads = self.threads.len();
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: a limit, which the call fills.
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
        let taken = (self.descriptors.load(Ordering::Relaxed) + threads) as libc::rlim_t;
        if taken <= limit.rlim_cur / 4 {
            threads
        } else {
            1
        }
    }

    // Changes the shortcuts of TUNs of `attach_tun`, and the TUN of each local
    // TEID in `downlinks`, in one step.
    pub(crate) fn carry(
        &self,
        endpoint: usize,
        uplinks: Vec<(u32, Arc<Shortcut>)>,
        downlinks: Vec<(u32, Option<u32>)>,
    ) {
        let ipv6 = lock(&self.addresses)
            .get(endpoint)
            .and_then(Option::as_ref)
            .is_some_and(|address| address.ipv6);
        let mut tables = self.tables();
        for (tun, shortcut) in uplinks {
            let Some(old) = tables.uplinks.get_mut(&tun) else {
                continue;
            };
            match Carried::new(&shortcut, old.frames, |_| Ok((endpoint, ipv6))) {
                Ok(mut carried) => {
                    carried.attached = true;
                    *old = Arc::new(carried);
                }
                Err(error) => warn!("cannot change the tunnels of a TUN: {error}"),
            }
        }
        for (teid, tun) in downlinks {
            match tun {
                Some(tun) => tables.downlinks.insert((endpoint, teid), tun),
                None => tables.downlinks.remove(&(endpoint, teid)),
            };
        }
    }
}

impl DataPath {
    /// Starts the threads: one per available CPU, up to eight.
    ///
    /// The available CPUs are those that the calling thread may use. The threads
    /// run on the same CPUs.
    ///
    /// # Errors
    ///
    /// Returns the error of Linux if a thread cannot start.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            core: Arc::new(Core::new()?),
        })
    }

    /// Returns the number of threads.
    pub fn threads(&self) -> usize {
        self.core.threads.len()
    }

    /// Adds an endpoint, whose tunnels the TUNs of this data path can carry.
    ///
    /// Add the endpoint before its first [`attach_tun`](Endpoint::attach_tun).
    /// TUNs of `attach_tun` then use the threads of this data path.
    ///
    /// The threads open sockets with the endpoint's address, so its socket gets
    /// `SO_REUSEPORT`. Another process of the same user can then bind the same
    /// address and receive a part of the datagrams.
    ///
    /// It returns once all threads read the address, after one second at most.
    ///
    /// # Errors
    ///
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the endpoint has stopped.
    /// - [`AlreadyExists`](io::ErrorKind::AlreadyExists): the data path has an
    ///   endpoint with this address, or the endpoint uses other threads.
    /// - [`PermissionDenied`](io::ErrorKind::PermissionDenied): the calling
    ///   thread is in another network namespace than the endpoint, and has no
    ///   `CAP_SYS_ADMIN`.
    /// - The errors of opening a socket.
    /// - A thread of the data path has failed.
    pub fn add_endpoint(&self, endpoint: &Endpoint) -> io::Result<()> {
        let local = endpoint.local_addr()?;
        let known =
            (lock(&self.core.addresses).iter().flatten()).any(|address| address.local == local);
        if known {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("the data path already has endpoint {local}"),
            ));
        }
        endpoint.join(&self.core)
    }

    /// Creates a TUN or TAP whose packets the threads carry.
    ///
    /// It works as [`TunPort::create`] does, but [`TunPort::recv`] only returns
    /// the packets that the threads leave. When 1,024 packets wait there, new
    /// ones are dropped.
    ///
    /// Call [`shortcut`](Self::shortcut) to give the TUN its tunnels. For a
    /// session with
    /// [`Ipv6::InterfaceIdentifier`](crate::tun::Ipv6::InterfaceIdentifier),
    /// `recv` returns the Router Solicitations of Linux: send them into the
    /// tunnel.
    ///
    /// A TAP ([`Routing::UeEthernet`](crate::tun::Routing::UeEthernet)) has no
    /// segmentation offload: Linux gives it each TCP segment as a frame of its
    /// own.
    ///
    /// It returns once all threads have the TUN, after one second at most.
    ///
    /// # Errors
    ///
    /// - The errors of [`TunPort::create`].
    /// - A thread of the data path has failed.
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime.
    pub fn create_tun(&self, config: TunConfig) -> io::Result<TunPort> {
        self.core.check()?;
        let (port, left) = self.core.device(config, self.core.threads.len())?;
        let id = self.core.next.fetch_add(1, Ordering::Relaxed);
        // Otherwise, a G-PDU that arrives at once could go to the endpoint.
        let given = self.core.give(id, &port, &Owner::Program(left));
        // Nobody reads the queue of a thread that failed meanwhile. Linux sends a
        // Router Solicitation once the TUN has its link-local address.
        (given.and_then(|()| self.core.check()))
            .and_then(|()| port.add_link_local())
            .inspect_err(|_| self.core.take_back(id))?;
        lock(&self.core.tuns).insert(port.index(), (id, port.clone()));
        Ok(port)
    }

    /// Assigns an IPv4 source address to a TUN in a shared VRF.
    ///
    /// For an IPv4 packet, Linux picks the TUN of the VRF with the lowest metric,
    /// even if another session has the source address. After this call, such a
    /// packet uses the uplink filters and the tunnel of the TUN that has its
    /// address. The downlink of each tunnel stays on its own TUN.
    ///
    /// Call this for each IPv4 TUN before its shortcut. Use the interface index
    /// and the table of its [`Vrf`](crate::tun::Vrf). A new assignment replaces
    /// the old one. [`end_shortcut`](Self::end_shortcut) keeps the assignment.
    /// [`remove_tun`](Self::remove_tun) removes it.
    ///
    /// A packet from an unknown address uses the shortcut of the TUN that it came
    /// through. If several TUNs have the address, or its TUN has no shortcut, read
    /// the packet with [`TunPort::recv`] from the TUN that it came through. IPv6
    /// packets follow the routes of the VRF.
    ///
    /// # Errors
    ///
    /// Returns [`NotFound`](io::ErrorKind::NotFound) for an unknown TUN,
    /// [`InvalidInput`](io::ErrorKind::InvalidInput) for a reserved table
    /// or a non-unicast source and [`Unsupported`](io::ErrorKind::Unsupported)
    /// for a TAP or a TUN without IPv4. An error ends this TUN's shortcut.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use oxirush_gtp_u::data_path::DataPath;
    /// use oxirush_gtp_u::tun::{TunPort, Vrf};
    ///
    /// fn register(path: &DataPath, vrf: &Vrf, first: &TunPort, second: &TunPort)
    ///     -> std::io::Result<()>
    /// {
    ///     path.set_ipv4_source(first.index(), vrf.table(), [10, 45, 0, 2].into())?;
    ///     path.set_ipv4_source(second.index(), vrf.table(), [10, 45, 0, 3].into())
    /// }
    /// ```
    pub fn set_ipv4_source(&self, tun: u32, vrf_table: u32, address: Ipv4Addr) -> io::Result<()> {
        let tuns = lock(&self.core.tuns);
        let (id, port) = tuns.get(&tun).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("the data path has no TUN {tun}"),
            )
        })?;
        let source = Source::new(tun, vrf_table, address, port.frames(), port.versions());
        let mut tables = self.core.tables();
        let source = source.inspect_err(|_| forget(&mut tables, *id))?;
        tables.sources.set(*id, source);
        Ok(())
    }

    /// Sets the tunnels that a TUN carries.
    ///
    /// `tun` is the interface index of a TUN of
    /// [`create_tun`](Self::create_tun). The downlink of each tunnel goes to
    /// the TUN. Each uplink packet goes to the tunnel that [`Shortcut::target`]
    /// picks, or [`Shortcut::target_frame`] for a TAP.
    ///
    /// The tunnels can be of several endpoints of this data path, for example of
    /// the two base stations of a UE with dual connectivity: see
    /// [`Tunnel::local`](crate::shortcut::Tunnel::local()).
    ///
    /// The call replaces the former shortcut of the TUN in one step. If another
    /// TUN of `create_tun` had one of the tunnels, that TUN loses its whole
    /// shortcut. A TUN of [`Endpoint::attach_tun`] keeps its uplink, and loses
    /// the downlink of that tunnel.
    ///
    /// A shortcut has its own copy of the peer's address and TEID. After an
    /// [`install`](Endpoint::install) that changes a tunnel, or a change of the
    /// QoS rules, set the shortcut again. Before you remove a tunnel, call
    /// [`end_shortcut`](Self::end_shortcut).
    ///
    /// # Errors
    ///
    /// After an error, the TUN has no shortcut.
    ///
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): the shortcut has no
    ///   tunnel, a target without a tunnel, or a QFI above 63.
    /// - [`NotFound`](io::ErrorKind::NotFound): `tun` is not a TUN of this data
    ///   path, or no endpoint of this data path has the address of a tunnel.
    /// - [`AlreadyExists`](io::ErrorKind::AlreadyExists): a session of
    ///   [`forward`](Self::forward) has the TUN or a tunnel.
    pub fn shortcut(&self, tun: u32, shortcut: &Shortcut) -> io::Result<()> {
        let made = (lock(&self.core.tuns).get(&tun)).map(|(id, port)| (*id, port.frames()));
        // Until the tables have the shortcut, so that none of its endpoints leaves.
        let addresses = lock(&self.core.addresses);
        let carried = carried(&addresses, tun, made.map(|(_, frames)| frames), shortcut);
        let mut tables = self.core.tables();
        let Some((id, _)) = made else {
            return carried.map(drop);
        };
        forget(&mut tables, id);
        let carried = carried?;
        let forwarded = |(endpoint, teid)| tables.sessions.tunnel(endpoint, teid).is_some();
        if tables.sessions.network(id).is_some() || carried.downlinks().any(forwarded) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "cannot set the shortcut: a session of `forward` has its TUN or a tunnel",
            ));
        }
        for at in carried.downlinks() {
            // A TUN of `attach_tun` keeps its uplink.
            if let Some(&other) = tables.downlinks.get(&at)
                && !(tables.uplinks.get(&other)).is_some_and(|other| other.attached)
            {
                forget(&mut tables, other);
            }
        }
        for at in carried.downlinks() {
            tables.downlinks.insert(at, id);
        }
        tables.uplinks.insert(id, Arc::new(carried));
        Ok(())
    }

    /// Ends the shortcut of a TUN.
    ///
    /// [`TunPort::recv`] then returns its uplink packets, and the endpoint gets
    /// the downlink packets of its tunnels.
    pub fn end_shortcut(&self, tun: u32) {
        let id = lock(&self.core.tuns).get(&tun).map(|(id, _)| *id);
        if let Some(id) = id {
            forget(&mut self.core.tables(), id);
        }
    }

    /// Takes a TUN off the data path.
    ///
    /// Call this before you close the TUN, because Linux can give its index to
    /// another interface.
    pub fn remove_tun(&self, tun: u32) {
        let removed = lock(&self.core.tuns).remove(&tun);
        if let Some((id, _)) = removed {
            if let Some(programs) = self.core.programs.get() {
                programs.remove_device(tun);
            }
            self.core.take_back(id);
        }
    }

    /// Returns the counters.
    pub fn stats(&self) -> DataPathStats {
        let c = &self.core.counters;
        let programs = |counter| {
            let programs = self.core.programs.get();
            programs.map_or(0, |programs| programs.count(counter))
        };
        let by_programs = programs(fast_path::FORWARDED);
        DataPathStats {
            uplink_packets: c.uplink_packets.load(Ordering::Relaxed),
            downlink_packets: c.downlink_packets.load(Ordering::Relaxed),
            uplink_left: c.uplink_left.load(Ordering::Relaxed),
            downlink_left: c.downlink_left.load(Ordering::Relaxed),
            uplink_joined: c.uplink_joined.load(Ordering::Relaxed),
            downlink_joined: c.downlink_joined.load(Ordering::Relaxed),
            uplink_drops: c.uplink_drops.load(Ordering::Relaxed),
            uplink_discards: c.uplink_discards.load(Ordering::Relaxed),
            downlink_drops: c.downlink_drops.load(Ordering::Relaxed),
            threads_ended: c.threads_ended.load(Ordering::Relaxed),
            forwarding: ForwardingStats {
                forwarded: c.forwarding.forwarded.load(Ordering::Relaxed) + by_programs,
                forwarded_by_programs: by_programs,
                held: c.forwarding.held.load(Ordering::Relaxed),
                discarded: c.forwarding.discarded.load(Ordering::Relaxed)
                    + programs(fast_path::DISCARDED),
                limited: c.forwarding.limited.load(Ordering::Relaxed),
                wrong_source: c.forwarding.wrong_source.load(Ordering::Relaxed)
                    + programs(fast_path::WRONG_SOURCE),
                unknown_address: c.forwarding.unknown_address.load(Ordering::Relaxed)
                    + programs(fast_path::UNKNOWN_ADDRESS),
                congested: c.forwarding.congested.load(Ordering::Relaxed),
                invalid: c.forwarding.invalid.load(Ordering::Relaxed),
                lost: c.forwarding.lost.load(Ordering::Relaxed) + programs(fast_path::LOST),
            },
        }
    }

    /// Carries the packets of the sessions of [`forward`](Self::forward) in the
    /// kernel, with eBPF programs.
    ///
    /// Call it before the first `forward`, in the network namespace of the endpoints
    /// and the network devices. It blocks: on a busy host, it can take a second or
    /// two. `forward` then also blocks for some milliseconds when a session is the
    /// first one behind a network interface or a device.
    ///
    /// The threads carry what the programs leave, by the same rules.
    /// [`ForwardingStats::forwarded_by_programs`] says how much the programs carry.
    ///
    /// # Errors
    ///
    /// - [`PermissionDenied`](io::ErrorKind::PermissionDenied): `CAP_BPF`,
    ///   `CAP_NET_ADMIN` or `CAP_PERFMON` is missing.
    /// - The data path has a session.
    /// - Any other error of Linux, for example before Linux 6.6.
    #[cfg(fast_path)]
    #[cfg_attr(docsrs, doc(cfg(feature = "ebpf")))]
    pub fn use_fast_path(&self) -> io::Result<()> {
        let sessions = lock(&self.core.sessions);
        if self.core.programs.get().is_some() {
            return Ok(());
        }
        if !sessions.is_empty() {
            let what = "cannot use the fast path: the data path has sessions";
            return Err(io::Error::other(what));
        }
        let programs = fast_path::Programs::load()?;
        let _ = self.core.programs.set(programs);
        Ok(())
    }

    /// Forwards the packets of a session by these rules.
    ///
    /// `session` is a number that you choose. The call replaces the former rules
    /// of the session in one step, and keeps its counters. To wait until no packet
    /// takes the former rules, call [`settled`](Self::settled).
    ///
    /// Create the network devices with [`create_tun`](Self::create_tun), and add
    /// the endpoints of the tunnels with [`add_endpoint`](Self::add_endpoint). When
    /// one of them goes, so do the rules that need it.
    ///
    /// # Errors
    ///
    /// After an error, the session keeps its former rules.
    ///
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): the rules contradict
    ///   themselves, for example with a QFI above 63.
    /// - [`NotFound`](io::ErrorKind::NotFound): the data path has no such endpoint
    ///   or device.
    /// - [`AlreadyExists`](io::ErrorKind::AlreadyExists): another session has one of
    ///   the tunnels or addresses, or a [`shortcut`](Self::shortcut) has it.
    pub fn forward(&self, session: u64, forwarding: &Forwarding) -> io::Result<()> {
        forwarding.validate()?;
        let mut sessions = lock(&self.core.sessions);
        // Until the tables have the session, so that no endpoint and no TUN leaves.
        let names = self.core.names();
        let former = sessions.get(&session);
        let (new, sources) = Session::new(session, forwarding, former, &names)?;
        let mut tables = self.core.tables();
        for (from, _) in &sources {
            let taken = |by| {
                let what = format!("cannot forward session {session}: {from} belongs to {by}");
                io::Error::new(io::ErrorKind::AlreadyExists, what)
            };
            if let Some(other) = (tables.sessions.owner(from)).filter(|other| *other != session) {
                return Err(taken(format!("session {other}")));
            }
            let shortcut = match *from {
                From::Tunnel(endpoint, teid) => tables.downlinks.contains_key(&(endpoint, teid)),
                From::Network(tun, _) => tables.uplinks.contains_key(&tun),
            };
            if shortcut {
                return Err(taken("a shortcut".into()));
            }
        }
        if let Some(former) = former {
            tables.sessions.remove(former);
        }
        new.set_limits(forwarding);
        tables.sessions.insert(&new, sources);
        drop(tables);
        if let Some(programs) = self.core.programs.get() {
            programs.forward(session, forwarding, |number| {
                new.counter_of_programs(number)
            });
        }
        drop(names);
        self.core.steer(former, Some(&new));
        sessions.insert(session, new);
        Ok(())
    }

    /// Ends a session, and returns its traffic.
    ///
    /// It waits until the threads have carried the packets that they had.
    ///
    /// # Errors
    ///
    /// Returns [`NotFound`](io::ErrorKind::NotFound) for an unknown session.
    pub async fn end_forward(&self, session: u64) -> io::Result<Usage> {
        let ended =
            (lock(&self.core.sessions).remove(&session)).ok_or_else(|| unknown_session(session))?;
        // The programs first: they leave a packet to the threads if it has no session.
        if let Some(programs) = self.core.programs.get() {
            programs.end(session);
        }
        self.core.tables().sessions.remove(&ended);
        self.core.steer(Some(&ended), None);
        self.settled().await;
        Ok(ended.usage())
    }

    /// Returns the traffic of a session since its first
    /// [`forward`](Self::forward).
    ///
    /// # Errors
    ///
    /// Returns [`NotFound`](io::ErrorKind::NotFound) for an unknown session.
    pub fn usage(&self, session: u64) -> io::Result<Usage> {
        let sessions = lock(&self.core.sessions);
        let session = sessions
            .get(&session)
            .ok_or_else(|| unknown_session(session))?;
        Ok(session.usage())
    }

    /// Waits until no packet takes the rules from before the last
    /// [`forward`](Self::forward).
    ///
    /// Call it before you send an End Marker, which has to follow the last G-PDU
    /// of a tunnel (TS 29.281 §7.3.2).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use oxirush_gtp_u::data_path::DataPath;
    /// use oxirush_gtp_u::forwarding::Forwarding;
    /// use oxirush_gtp_u::{Endpoint, Packet, RemoteTunnel};
    ///
    /// // The UE moved from the base station at `old` to another one
    /// async fn switch_path(
    ///     data_path: &DataPath, n3: &Endpoint, session: u64, moved: &Forwarding, old: RemoteTunnel,
    /// ) -> std::io::Result<()> {
    ///     data_path.forward(session, moved)?;
    ///     data_path.settled().await;
    ///     n3.send_to(&Packet::end_marker(old.teid), old.address).await
    /// }
    /// ```
    pub async fn settled(&self) {
        let (settled, mut wait) = channel::channel(1);
        for thread in &self.core.threads {
            thread.send(Command::Settle(settled.clone()));
        }
        if let Some(programs) = self.core.programs.get() {
            programs.settle(settled.clone());
        }
        drop(settled);
        // Each thread drops its clone, also one that failed.
        while wait.recv().await.is_some() {}
    }

    /// Returns what the sessions tell the program: packets of
    /// [`Action::program`], and Error Indications.
    ///
    /// Up to 4,096 events wait. After that, and before the first call, new ones
    /// are lost and counted in [`ForwardingStats::lost`]. Another call ends the
    /// former receiver.
    pub fn events(&self) -> channel::Receiver<Event> {
        let (events, receiver) = channel::channel(EVENTS);
        *lock(&self.core.events) = Some(events);
        receiver
    }

    /// Sends a packet that the program held, with an action of its session.
    ///
    /// The action can name the limits and the counters of the session. A packet
    /// that a limit refuses is dropped and counted.
    ///
    /// To keep the order of the packets for a UE that was idle, first send those
    /// that you hold, then change the rules with [`forward`](Self::forward), and
    /// send those that arrived in between.
    ///
    /// # Errors
    ///
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput) and
    ///   [`NotFound`](io::ErrorKind::NotFound): as for `forward`.
    /// - Linux did not take the packet.
    pub fn send(&self, packet: &HeldPacket, action: &Action) -> io::Result<()> {
        let number = packet.session();
        let mut sessions = lock(&self.core.sessions);
        let names = self.core.names();
        let session = sessions
            .get_mut(&number)
            .ok_or_else(|| unknown_session(number))?;
        let rule = session.rule_of_a_send(action, &names)?;
        let mut forwarder = Forwarder::default();
        forwarder.held(&rule, packet, &names);
        // Without a wait for room in the socket.
        let mut waits = Waits {
            until: Some(std::time::Instant::now()),
            ..Waits::default()
        };
        let counters = &self.core.counters;
        match forwarder.finish(&names, &mut SendBuffers::default(), &mut waits, counters) {
            0 => Ok(()),
            _ => Err(io::Error::other("Linux did not take the packet")),
        }
    }
}

fn unknown_session(session: u64) -> io::Error {
    let what = format!("the data path has no session {session}");
    io::Error::new(io::ErrorKind::NotFound, what)
}

// The endpoints and the TUNs of a data path, which stay while this is held.
struct Members<'a> {
    addresses: std::sync::MutexGuard<'a, Vec<Option<Address>>>,
    tuns: std::sync::MutexGuard<'a, HashMap<u32, (u32, TunPort)>>,
    events: &'a Events,
    programs: Option<&'a fast_path::Programs>,
}

impl Names for Members<'_> {
    fn endpoint(&self, local: SocketAddr) -> io::Result<(usize, bool)> {
        endpoint_at(&self.addresses, local)
    }

    fn device(&self, index: u32) -> io::Result<(u32, bool)> {
        let (tun, port) = self.tuns.get(&index).ok_or_else(|| {
            let what = format!("the data path has no TUN {index}");
            io::Error::new(io::ErrorKind::NotFound, what)
        })?;
        Ok((*tun, port.frames()))
    }

    fn counter(&self) -> Counter {
        Counter::with(self.programs.and_then(fast_path::Programs::counter))
    }
}

impl Ways for Members<'_> {
    // The threads keep the socket while the endpoint is among the addresses.
    fn socket(&self, endpoint: usize) -> Option<RawFd> {
        let address = self.addresses.get(endpoint)?.as_ref()?;
        Some(address.members.first()?.upgrade()?.as_raw_fd())
    }

    fn device(&self, tun: u32) -> Option<Device> {
        let (_, port) = self.tuns.values().find(|(known, _)| *known == tun)?;
        Some(Device {
            queue: *port.queues().first()?,
            vnet: port.offloads().is_some(),
            uso: port.offloads().unwrap_or(false),
        })
    }

    fn tell(&self, event: Event) -> bool {
        tell(self.events, event)
    }
}

impl Address {
    // Gives the endpoint's socket all datagrams again, and lets another data path
    // take the endpoint.
    fn stop(&self) {
        let members: Vec<_> = self.members.iter().filter_map(Weak::upgrade).collect();
        let stop = || {
            if let Some(member) = members.first() {
                self.delivery.steering().stop(&**member)?;
            }
            members
                .iter()
                .try_for_each(|member| reuse::leave(&**member))
        };
        if let Err(error) = stop() {
            warn!(
                "cannot give all datagrams back to endpoint {}: {error}",
                self.local
            );
        }
    }

    // Closes the sockets of the threads. Each descriptor stays open until its
    // thread drops it, but becomes an eventfd that has nothing to read and
    // takes no message. A system call of a thread keeps the socket until it
    // returns, and a wait for room ends now.
    #[allow(unsafe_code)]
    fn close(&self) {
        // SAFETY: a call that makes a descriptor, which is checked.
        let empty = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if empty < 0 {
            // The threads close them as they run.
            return;
        }
        // SAFETY: a new descriptor, which nothing else owns.
        let empty = unsafe { OwnedFd::from_raw_fd(empty) };
        for member in self.members.iter().filter_map(Weak::upgrade) {
            // SAFETY: two open descriptors, the second a socket that only
            // the threads use. Linux wakes who polls the socket also where
            // `shutdown` answers ENOTCONN, as it does for one of UDP.
            unsafe {
                libc::shutdown(member.as_raw_fd(), libc::SHUT_RDWR);
                libc::dup3(empty.as_raw_fd(), member.as_raw_fd(), libc::O_CLOEXEC);
            }
        }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // The endpoints' sockets get all datagrams before the sockets of the
        // threads close. What waited for a thread is lost, and an End Marker that
        // arrives now can overtake G-PDUs that a thread holds. To keep their order,
        // the endpoint would have to wait for the threads.
        for address in lock(&self.addresses).iter().flatten() {
            address.stop();
        }
        // All stop at once, and each ends as it drops.
        for thread in &self.threads {
            thread.send(Command::Stop);
        }
    }
}

impl std::fmt::Debug for DataPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataPath")
            .field("threads", &self.core.threads.len())
            .finish()
    }
}

// The shortcut of a TUN of `create_tun`, with the endpoints among `addresses`.
// `frames` is `None` if the data path does not have the TUN, and `Some(true)`
// for a TAP.
fn carried(
    addresses: &[Option<Address>],
    tun: u32,
    frames: Option<bool>,
    shortcut: &Shortcut,
) -> io::Result<Carried> {
    shortcut.validate()?;
    let not_found = |what| io::Error::new(io::ErrorKind::NotFound, what);
    let Some(frames) = frames else {
        return Err(not_found(format!("the data path has no TUN {tun}")));
    };
    Carried::new(shortcut, frames, |local| endpoint_at(addresses, local))
}

// The number of the endpoint at an address, and whether its socket is of IPv6.
fn endpoint_at(addresses: &[Option<Address>], local: SocketAddr) -> io::Result<(usize, bool)> {
    (addresses.iter().enumerate())
        .find_map(|(index, address)| {
            let address = address.as_ref()?;
            (address.local == local).then_some((index, address.ipv6))
        })
        .ok_or_else(|| {
            let what = format!("the data path has no endpoint {local}");
            io::Error::new(io::ErrorKind::NotFound, what)
        })
}

// Ends the shortcut of a TUN.
fn forget(tables: &mut Tables, tun: u32) {
    let Some(carried) = tables.uplinks.remove(&tun) else {
        return;
    };
    for at in carried.downlinks() {
        if tables.downlinks.get(&at) == Some(&tun) {
            tables.downlinks.remove(&at);
        }
    }
}

#[cfg(test)]
thread_local! {
    // Refuses TUNs of several queues.
    static REFUSE_QUEUES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    // Refuses the next descriptor that this thread is to read.
    static REFUSE_WATCH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    // Refuses the sockets of the threads.
    static REFUSE_SOCKETS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    // The thread that cannot start.
    static REFUSE_THREAD: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

fn spawn(
    count: usize,
    tables: &Arc<RwLock<Tables>>,
    counters: &Arc<Counters>,
    events: &Arc<Events>,
) -> io::Result<Vec<Thread>> {
    let peers = Arc::new(std::sync::OnceLock::new());
    let threads = (0..count)
        .map(|index| {
            Worker::spawn(
                index,
                tables.clone(),
                counters.clone(),
                events.clone(),
                peers.clone(),
            )
        })
        .collect::<io::Result<Vec<_>>>()?;
    let _ = peers.set(
        (threads.iter())
            .map(|thread| (thread.commands.clone(), thread.wake.clone()))
            .collect(),
    );
    Ok(threads)
}

// The sender for the receiver of `DataPath::events`.
type Events = Mutex<Option<channel::Sender<Event>>>;

// Whether the program takes the event.
fn tell(events: &Events, event: Event) -> bool {
    (lock(events).as_ref()).is_some_and(|events| events.try_send(event).is_ok())
}

// For the messages of a thread to the others.
type Peers = std::sync::OnceLock<Vec<(mpsc::Sender<Command>, Arc<OwnedFd>)>>;

// The End Markers of an endpoint that wait until the other threads have carried
// what they read before them. A thread has one round per endpoint at a time, so
// the other threads do not wake up for each End Marker.
struct Round {
    endpoint: usize,
    markers: Vec<Left>,
    // The number of threads that have not answered.
    waits: Arc<AtomicUsize>,
    since: std::time::Instant,
    // The End Markers that arrived since, for the next round.
    next: Vec<Left>,
}

// A thread's socket for the address of an endpoint.
fn socket(local: SocketAddr) -> io::Result<OwnedFd> {
    #[cfg(test)]
    if REFUSE_SOCKETS.get() {
        return Err(io::Error::from_raw_os_error(libc::EMFILE));
    }
    let socket = reuse::member(local)?;
    crate::datagram::receive_options(&socket, local.is_ipv6())?;
    // Room for the sends of a burst. Without CAP_NET_ADMIN, the host limits it.
    let size = (8 << 20) as libc::c_int;
    if reuse::set_int(&socket, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, size).is_err() {
        reuse::set_int(&socket, libc::SOL_SOCKET, libc::SO_SNDBUF, size)?;
    }
    Ok(socket)
}

#[allow(unsafe_code)]
fn wake(fd: &OwnedFd) {
    let one: u64 = 1;
    // SAFETY: eight octets to an eventfd.
    let _ = unsafe { libc::write(fd.as_raw_fd(), (&raw const one).cast(), 8) };
}

// An endpoint that a thread carries.
struct Member {
    socket: Arc<OwnedFd>,
    // Whether the thread reads the socket. Every thread sends with it.
    read: bool,
    // Whether all threads share this socket.
    alone: bool,
    // The way to the endpoint's task, for what the thread does not carry.
    left: channel::Sender<Left>,
    delivery: Arc<Delivery>,
    // Takes the reason when the thread fails.
    fault: channel::Sender<String>,
    // Dropped after `socket`: a shutdown waits for it.
    _held: crate::datagram::Held,
}

// The state of a thread. `sockets` is indexed by endpoint.
struct Worker {
    epoll: OwnedFd,
    wake: Arc<OwnedFd>,
    commands: mpsc::Receiver<Command>,
    tables: Arc<RwLock<Tables>>,
    counters: Arc<Counters>,
    sockets: Vec<Option<Member>>,
    tuns: Numbers<u32, Queue>,
    batch: Batch,
    // A burst of a TUN's packets, each with room for its GTP-U header.
    packets: Vec<Vec<u8>>,
    // The packets that use another session of the VRF, in read order.
    other: Vec<Alternate>,
    // The G-PDUs of joined packets, cut.
    cut: Vec<u8>,
    lengths: Vec<usize>,
    messages: Vec<Message>,
    coalescer: offload::Coalescer,
    // For each datagram of a read.
    found: Vec<Found>,
    // The sources that `found` names.
    from: Vec<Arc<SessionSource>>,
    forwarder: Forwarder,
    events: Arc<Events>,
    waits: Waits,
    // True before the thread runs and after a normal stop. Any other end is a
    // failure: it is counted, and the endpoints get all datagrams.
    stopped: bool,
    // The failure, but for a panic.
    failure: Option<io::Error>,
    index: usize,
    peers: Arc<Peers>,
    // In order of arrival.
    rounds: Vec<Round>,
}

// Who carries a datagram.
#[derive(Clone, Copy)]
enum Found {
    // The task of the endpoint.
    Endpoint,
    // A TUN, and where the packet of the G-PDU starts.
    Tun(u32, usize),
    // A session of `DataPath::forward`, by its index in `Worker::from`.
    Session(u32),
}

impl Drop for Worker {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        add(&self.counters.threads_ended, 1);
        let reason = match &self.failure {
            Some(error) => format!("a thread of the data path cannot wait for packets: {error}"),
            None => "a thread of the data path panicked".into(),
        };
        // Any socket of the group can set its program.
        for member in self.sockets.iter().flatten() {
            if let Err(error) = member.delivery.steering().stop(&*member.socket) {
                warn!("cannot give all datagrams back to an endpoint: {error}");
            }
            // It has room for the first reason.
            let _ = member.fault.try_send(reason.clone());
        }
        error!(
            "{reason}; the endpoints get all datagrams, and the thread's queues of the TUNs stop \
             (threads_ended)"
        );
    }
}

// One uplink send: a datagram, or several G-PDUs with `UDP_SEGMENT`.
struct Message {
    // The index in `packets`, or `None` for `cut`.
    room: Option<usize>,
    start: usize,
    length: usize,
    // The length of each G-PDU, or 0 for a single one.
    segment: u16,
    count: usize,
    // The outer Traffic Class: DSCP and ECN.
    class: u8,
    // Whose socket sends it.
    endpoint: usize,
    to: SocketAddr,
}

// The most datagrams that every kernel takes at once, in a send with
// `UDP_SEGMENT` and in a write to a TUN: `UDP_MAX_SEGMENTS` before Linux 6.6.29
// and 6.8.8, which take 128.
const SEGMENTS: usize = 64;
// The longest UDP payload.
const DATAGRAM: usize = 65507;
// An Ethernet and an IPv4 header: `decap` has the same limit.
const SHORTEST_FRAME: usize = 14 + 20;

struct Queue {
    fd: RawFd,
    // Whether each packet has a `virtio_net_hdr`.
    vnet: bool,
    // Whether the TUN takes joined UDP datagrams.
    uso: bool,
    // Whether the TUN is a TAP.
    frames: bool,
    // Whether the threads carry Echo Replies and the fragments of ICMP messages.
    echo_replies: bool,
    versions: Versions,
    // Of `versions`, those that a tunnel may carry. The TUN's reader gets the
    // others.
    uplink: Versions,
    // Keeps the descriptor open.
    port: TunPort,
    owner: Owner,
}

const WAKE: u64 = u64::MAX;
const TUN: u64 = 1 << 32;

#[allow(unsafe_code)]
impl Worker {
    fn spawn(
        index: usize,
        tables: Arc<RwLock<Tables>>,
        counters: Arc<Counters>,
        events: Arc<Events>,
        peers: Arc<Peers>,
    ) -> io::Result<Thread> {
        let owned = |fd: libc::c_int| {
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: a new descriptor, which nothing else owns.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        };
        // SAFETY: calls that make descriptors, which `owned` checks.
        let epoll = owned(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
        // SAFETY: as above.
        let wake = owned(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) })?;
        let wake = Arc::new(wake);
        let (commands, receiver) = mpsc::channel();
        let worker = Worker {
            epoll,
            wake: wake.clone(),
            commands: receiver,
            tables,
            counters,
            sockets: Vec::new(),
            tuns: Numbers::default(),
            batch: Batch::new(),
            other: Vec::new(),
            packets: (0..BURST)
                .map(|_| vec![0; HEADER + offload::VNET + ROOM])
                .collect(),
            cut: Vec::new(),
            lengths: Vec::new(),
            messages: Vec::new(),
            coalescer: offload::Coalescer::new(),
            found: Vec::with_capacity(crate::datagram::DATAGRAMS),
            from: Vec::new(),
            forwarder: Forwarder::default(),
            events,
            waits: Waits::default(),
            // A worker whose thread does not start is no failure.
            stopped: true,
            failure: None,
            index,
            peers,
            rounds: Vec::new(),
        };
        worker.watch(worker.wake.as_raw_fd(), WAKE)?;
        #[cfg(test)]
        if REFUSE_THREAD.get() == Some(index) {
            return Err(io::Error::from_raw_os_error(libc::EAGAIN));
        }
        let handle = std::thread::Builder::new()
            .name(format!("gtp-u data {index}"))
            .spawn(move || worker.run())?;
        Ok(Thread {
            commands,
            wake,
            handle: Some(handle),
        })
    }

    fn watch(&self, fd: RawFd, token: u64) -> io::Result<()> {
        #[cfg(test)]
        if REFUSE_WATCH.take() {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let mut event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: token,
        };
        // SAFETY: an event, which the call copies.
        if unsafe { libc::epoll_ctl(self.epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut event) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn unwatch(&self, fd: RawFd) {
        // SAFETY: a descriptor that the epoll may hold.
        unsafe {
            libc::epoll_ctl(
                self.epoll.as_raw_fd(),
                libc::EPOLL_CTL_DEL,
                fd,
                std::ptr::null_mut(),
            );
        }
    }

    fn run(mut self) {
        self.stopped = false;
        // SAFETY: plain data, for which all zeros is valid.
        let mut events: [libc::epoll_event; 64] = unsafe { std::mem::zeroed() };
        let mut buffers = SendBuffers::default();
        loop {
            // SAFETY: room for the events, which the call writes.
            let ready = unsafe {
                libc::epoll_wait(
                    self.epoll.as_raw_fd(),
                    events.as_mut_ptr(),
                    events.len() as i32,
                    self.timeout(),
                )
            };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                self.failure = Some(error);
                return;
            }
            self.waits.until = None;
            for event in &events[..ready as usize] {
                let token = event.u64;
                if token == WAKE {
                    let mut count = 0u64;
                    // SAFETY: eight octets from an eventfd.
                    unsafe { libc::read(self.wake.as_raw_fd(), (&raw mut count).cast(), 8) };
                }
                // Between two events too: a new TUN waits for the thread.
                if !self.commands(&mut buffers) {
                    return;
                }
                if token == WAKE {
                    continue;
                }
                if token & TUN != 0 {
                    self.uplink(token as u32, &mut buffers);
                } else {
                    self.downlink(token as usize, &mut buffers);
                }
            }
            self.release(&mut buffers);
        }
    }

    // In milliseconds, until the End Markers of the first round have to go; -1
    // without a round.
    fn timeout(&self) -> libc::c_int {
        self.rounds.first().map_or(-1, |round| {
            let left = DRAIN.saturating_sub(round.since.elapsed());
            left.as_millis().max(1) as libc::c_int
        })
    }

    // Sends the endpoints the End Markers of each round that all threads
    // answered, or that waited for `DRAIN`.
    fn release(&mut self, buffers: &mut SendBuffers) {
        let (mut leaving, mut drops) = (0, 0);
        let mut relayed = Vec::new();
        let ended = |round: &mut Round| {
            round.waits.load(Ordering::Acquire) == 0 || round.since.elapsed() >= DRAIN
        };
        let ended: Vec<Round> = self.rounds.extract_if(.., ended).collect();
        for round in ended {
            if round.waits.load(Ordering::Acquire) != 0 {
                warn!(
                    "an End Marker can overtake G-PDUs of its tunnel: a thread of the data path \
                     did not answer within {DRAIN:?}"
                );
            }
            if let Some(Some(member)) = self.sockets.get(round.endpoint) {
                for marker in round.markers {
                    if let Left::Drained(_) = marker {
                        continue;
                    }
                    if let Left::Datagram(datagram, _, outer) = &marker
                        && let Some(teid) = end_marker(datagram)
                        && let Some(source) =
                            view(&self.tables).sessions.tunnel(round.endpoint, teid)
                    {
                        relayed.push((source.clone(), datagram.clone(), *outer));
                        continue;
                    }
                    match member.left.try_send(marker) {
                        Ok(()) => leaving += 1,
                        Err(channel::error::TrySendError::Full(_)) => drops += 1,
                        Err(channel::error::TrySendError::Closed(_)) => {}
                    }
                }
            }
            if !round.next.is_empty() {
                self.hold(round.endpoint, round.next);
            }
        }
        add(&self.counters.downlink_left, leaving);
        add(&self.counters.downlink_drops, drops);
        if relayed.is_empty() {
            return;
        }
        let ways = Threads {
            sockets: &self.sockets,
            tuns: &self.tuns,
            events: &self.events,
        };
        for (source, mut datagram, outer) in relayed {
            self.forwarder.g_pdu(&source, &mut datagram, outer, &ways);
        }
        self.forwarder
            .finish(&ways, buffers, &mut self.waits, &self.counters);
    }

    // Holds End Markers until the other threads have carried what their sockets
    // have. If the endpoint has a round already, they wait for the next one.
    fn hold(&mut self, endpoint: usize, mut markers: Vec<Left>) {
        let known = (self.rounds.iter_mut()).find(|round| round.endpoint == endpoint);
        if let Some(round) = known {
            let room = NEXT.saturating_sub(round.next.len());
            add(
                &self.counters.downlink_drops,
                markers.len().saturating_sub(room) as u64,
            );
            markers.truncate(room);
            round.next.append(&mut markers);
            return;
        }
        #[cfg(test)]
        add(&self.counters.rounds, 1);
        let peers = self.peers.get().map_or(&[][..], Vec::as_slice);
        let waits = Arc::new(AtomicUsize::new(peers.len().saturating_sub(1)));
        for (at, (commands, wakes)) in peers.iter().enumerate() {
            if at == self.index {
                continue;
            }
            let drain = Command::Drain {
                endpoint,
                waits: waits.clone(),
                home: self.wake.clone(),
            };
            if commands.send(drain).is_ok() {
                wake(wakes);
            } else {
                // A thread that ended reads nothing.
                waits.fetch_sub(1, Ordering::AcqRel);
            }
        }
        self.rounds.push(Round {
            endpoint,
            markers,
            waits,
            since: std::time::Instant::now(),
            next: Vec::new(),
        });
    }

    // Handles the waiting commands. Returns `false` to stop.
    fn commands(&mut self, buffers: &mut SendBuffers) -> bool {
        while let Ok(command) = self.commands.try_recv() {
            match command {
                Command::Socket {
                    endpoint,
                    member,
                    taken,
                } => {
                    let watched = if member.read {
                        self.watch(member.socket.as_raw_fd(), endpoint as u64)
                    } else {
                        Ok(())
                    };
                    if watched.is_ok() {
                        if self.sockets.len() <= endpoint {
                            self.sockets.resize_with(endpoint + 1, || None);
                        }
                        self.sockets[endpoint] = Some(member);
                    }
                    let _ = taken.send(watched);
                }
                Command::Leave(endpoint) => {
                    self.rounds.retain(|round| round.endpoint != endpoint);
                    if let Some(member) = self.sockets.get_mut(endpoint) {
                        *member = None;
                    }
                }
                Command::Tun {
                    id,
                    queue,
                    read,
                    port,
                    owner,
                    taken,
                } => {
                    let watched = if read {
                        self.watch(queue, TUN | u64::from(id))
                    } else {
                        Ok(())
                    };
                    if watched.is_ok() {
                        // A TAP carries frames, and the TUN of an endpoint has
                        // no reader.
                        let uplink = match owner {
                            Owner::Program(_) if !port.frames() => port.versions().ip_only(),
                            _ => port.versions(),
                        };
                        let queue = Queue {
                            fd: queue,
                            vnet: port.offloads().is_some(),
                            uso: port.offloads().unwrap_or(false),
                            frames: port.frames(),
                            echo_replies: port.echo_replies(),
                            versions: port.versions(),
                            uplink,
                            port,
                            owner,
                        };
                        self.tuns.insert(id, queue);
                    }
                    let _ = taken.send(watched);
                }
                Command::RemoveTun(id) => self.remove_tun(id),
                Command::Drain {
                    endpoint,
                    waits,
                    home,
                } => {
                    // What the socket held when the End Marker arrived, and what
                    // the thread had already read.
                    self.empty(endpoint, buffers);
                    waits.fetch_sub(1, Ordering::AcqRel);
                    wake(&home);
                }
                Command::Empty(endpoint, drained) => {
                    self.empty(endpoint, buffers);
                    let round = (self.rounds.iter_mut()).find(|round| round.endpoint == endpoint);
                    if let Some(round) = round {
                        round.next.push(Left::Drained(drained));
                    }
                }
                Command::Settle(settled) => drop(settled),
                Command::Stop => {
                    self.stopped = true;
                    return false;
                }
                #[cfg(test)]
                Command::Fail => panic!("a fault that a test makes"),
                #[cfg(test)]
                Command::Pause(pause) => std::thread::sleep(pause),
                #[cfg(test)]
                Command::RefuseWatch => REFUSE_WATCH.set(true),
            }
        }
        true
    }

    fn remove_tun(&mut self, id: u32) {
        if let Some(queue) = self.tuns.remove(&id) {
            self.unwatch(queue.fd);
        }
    }

    // Carries what the socket of the endpoint holds now.
    fn empty(&mut self, endpoint: usize, buffers: &mut SendBuffers) {
        let member = self.sockets.get(endpoint).and_then(Option::as_ref);
        let mut most = member.map_or(0, |member| crate::datagram::waiting(&member.socket));
        while most > 0 {
            let read = self.downlink(endpoint, buffers);
            if read < 4 * crate::datagram::DATAGRAMS {
                break;
            }
            most = most.saturating_sub(read);
        }
    }

    // Returns the number of datagrams that it read.
    fn downlink(&mut self, endpoint: usize, buffers: &mut SendBuffers) -> usize {
        let member = self.sockets.get(endpoint).and_then(Option::as_ref);
        let Some(member) = member.filter(|member| member.read) else {
            return 0;
        };
        let fd = member.socket.as_raw_fd();
        let left = member.left.clone();
        let (mut carried, mut leaving, mut errors) = (0, 0, 0);
        let (mut gone, mut read) = (false, 0);
        // Only if other threads read the endpoint too.
        let mut markers = Vec::new();
        let drain = !member.alone && self.peers.get().is_some_and(|peers| peers.len() > 1);
        // The queues of TUNs that went while the thread had them.
        let mut went: Vec<RawFd> = Vec::new();
        // The queues that refused packets, each once, and how many.
        let mut refused: Vec<(RawFd, u64)> = Vec::new();
        // Whether the TUN took the last write.
        let took = std::cell::Cell::new(true);
        // For TUNs of `attach_tun`: the datagrams, and one of the TUNs, whose
        // endpoint counts them.
        let (mut received, mut attached) = (0, None);
        // A write of `count` packets, joined or alone.
        let mut write = |queue: RawFd, packet: &[u8], count: u64| {
            // SAFETY: a packet to a TUN's queue.
            let written = unsafe { libc::write(queue, packet.as_ptr().cast(), packet.len()) };
            took.set(written >= 0);
            if written >= 0 {
                carried += count;
                return;
            }
            match io::Error::last_os_error().raw_os_error() {
                // The TUN was removed. Its packets do not count as drops.
                Some(libc::EBADFD) if !went.contains(&queue) => went.push(queue),
                Some(libc::EBADFD) => {}
                _ => match refused.iter_mut().find(|(known, _)| *known == queue) {
                    Some((_, refusals)) => *refusals += count,
                    None => refused.push((queue, count)),
                },
            }
        };
        for _ in 0..4 {
            let count = match self.batch.read_now(fd) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    debug!("data path socket: {error}");
                    break;
                }
            };
            read += count;
            // Holds the lock only for the lookups: a write to a TUN runs the
            // receive path of Linux.
            self.found.clear();
            self.from.clear();
            {
                let tables = view(&self.tables);
                for (datagram, _, outer) in self.batch.datagrams() {
                    let tun = teid(datagram).and_then(|teid| {
                        let tun = *tables.downlinks.get(&(endpoint, teid))?;
                        let queue = self.tuns.get(&tun)?;
                        if let Owner::Endpoint(_) = queue.owner {
                            return Some(Found::Tun(tun, payload(datagram)?));
                        }
                        let (_, start) = g_pdu(datagram)?;
                        let inner = &datagram[start..];
                        let carried = queue.versions.carry(inner)
                            && carried_inner(inner, outer, queue.frames, queue.echo_replies);
                        carried.then_some(Found::Tun(tun, start))
                    });
                    self.found.push(tun.unwrap_or_else(|| {
                        let source = (tables.sessions.has_tunnels())
                            .then(|| teid(datagram).or_else(|| end_marker(datagram)))
                            .flatten()
                            .and_then(|teid| tables.sessions.tunnel(endpoint, teid));
                        let Some(source) = source else {
                            return Found::Endpoint;
                        };
                        // Datagrams of one tunnel often follow each other.
                        if !self
                            .from
                            .last()
                            .is_some_and(|last| Arc::ptr_eq(last, source))
                        {
                            self.from.push(source.clone());
                        }
                        Found::Session(self.from.len() as u32 - 1)
                    }));
                }
            }
            #[cfg(test)]
            {
                // The guard goes before the wait, which a write waits for.
                let pause = view(&self.tables).after_lookup;
                std::thread::sleep(pause);
            }
            for ((datagram, from, outer), found) in self.batch.datagrams().zip(&self.found) {
                let session = match found {
                    Found::Session(index) => Some(&self.from[*index as usize]),
                    _ => None,
                };
                let found = match *found {
                    Found::Tun(tun, start) => self.tuns.get(&tun).map(|queue| (tun, queue, start)),
                    _ => None,
                };
                let queue = found.map(|(_, queue, start)| {
                    (queue.fd, queue.vnet, queue.uso, queue.frames, start)
                });
                let owner = found.map(|(tun, queue, _)| (tun, queue.versions, &queue.owner));
                if let (Some((tun, versions, Owner::Endpoint(delivery))), Some(queue)) =
                    (owner, queue)
                {
                    (received, attached) = (received + 1, Some(tun));
                    let (queue, vnet, uso, frames, start) = queue;
                    let teid = teid(datagram).unwrap_or_default();
                    // The datagram as it came, where the capture has the
                    // tunnel.
                    let captured = delivery.captures(teid).then(|| datagram.to_vec());
                    let dropped = if !versions.carry(&datagram[start..]) {
                        add(&delivery.counters().other_family_drops, 1);
                        Some(Reason::OtherFamily)
                    } else if !frames && !mark(datagram, outer) {
                        delivery.congested_not_ect(teid, from);
                        Some(Reason::NotEcnCapable)
                    } else {
                        let packet = &datagram[start..];
                        if !vnet {
                            write(queue, packet, 1);
                        } else if captured.is_some() {
                            self.coalescer.alone(queue, packet, &mut write);
                        } else {
                            self.coalescer.push(queue, packet, uso, &mut write);
                        }
                        None
                    };
                    if let Some(captured) = captured {
                        let disposition = match dropped {
                            Some(reason) => Disposition::Discarded(reason),
                            None if !took.get() => Disposition::Discarded(Reason::TunWrite),
                            None => Disposition::Tunnel,
                        };
                        delivery.give(teid, captured, from, disposition);
                    }
                    continue;
                }
                match queue {
                    Some((queue, true, uso, false, start)) if mark(datagram, outer) => {
                        self.coalescer
                            .push(queue, &datagram[start..], uso, &mut write);
                    }
                    // A frame has no ECN field, and is not joined.
                    Some((queue, _, _, frames, start)) if frames || mark(datagram, outer) => {
                        write(queue, &datagram[start..], 1);
                    }
                    _ => {
                        let ways = Threads {
                            sockets: &self.sockets,
                            tuns: &self.tuns,
                            events: &self.events,
                        };
                        let marker = end_marker(datagram);
                        // An End Marker waits for the other threads.
                        if let Some(source) = session
                            && !(drain && marker.is_some())
                            && self.forwarder.g_pdu(source, datagram, outer, &ways)
                        {
                            continue;
                        }
                        // Writes the joined packets first, so that an End Marker
                        // comes after the G-PDUs of its tunnel.
                        self.coalescer.flush(&mut write);
                        // One without a tunnel does not wait: the endpoint discards
                        // it.
                        if drain
                            && marker.is_some_and(|teid| {
                                session.is_some()
                                    || self.sockets[endpoint]
                                        .as_ref()
                                        .is_some_and(|member| member.delivery.has_tunnel(teid))
                            })
                        {
                            markers.push(Left::Datagram(datagram.to_vec(), from, outer));
                            continue;
                        }
                        match left.try_send(Left::Datagram(datagram.to_vec(), from, outer)) {
                            Ok(()) => leaving += 1,
                            Err(channel::error::TrySendError::Full(_)) => {
                                add(&self.counters.downlink_drops, 1);
                            }
                            // The endpoint shut down, and reads nothing.
                            Err(channel::error::TrySendError::Closed(_)) => gone = true,
                        }
                    }
                }
            }
            if !self.from.is_empty() {
                let ways = Threads {
                    sockets: &self.sockets,
                    tuns: &self.tuns,
                    events: &self.events,
                };
                (self.forwarder).finish(&ways, buffers, &mut self.waits, &self.counters);
            }
            if count < crate::datagram::DATAGRAMS {
                break;
            }
        }
        // A packet waits for the end of the round at most.
        self.coalescer.flush(&mut write);
        if !refused.is_empty() {
            // Linux refuses the packets of a TUN that is being deleted with EIO. If
            // the program has taken the TUN off the data path, they do not count as
            // drops. The TUN of each queue is found before the lock.
            let refused: Vec<(u32, u64)> = (refused.into_iter())
                .filter_map(|(queue, count)| {
                    let tun = (self.tuns.iter())
                        .find_map(|(tun, known)| (known.fd == queue).then_some(*tun))?;
                    Some((tun, count))
                })
                .collect();
            let tables = self.tables.read().unwrap_or_else(|e| e.into_inner());
            for (tun, count) in refused {
                if tables.uplinks.contains_key(&tun) {
                    errors += count;
                    if let Some(delivery) = self.delivery(tun) {
                        add(&delivery.counters().tun_drops, count);
                    }
                }
            }
        }
        for queue in went {
            let tun =
                (self.tuns.iter()).find_map(|(tun, known)| (known.fd == queue).then_some(*tun));
            if let Some(tun) = tun {
                self.remove_tun(tun);
            }
        }
        if gone {
            // Closes the socket, so the address is free once the endpoint's socket
            // closes too.
            self.unwatch(fd);
            self.sockets[endpoint] = None;
        }
        if !markers.is_empty() {
            self.hold(endpoint, markers);
        }
        if let Some(delivery) = attached.and_then(|tun| self.delivery(tun)) {
            add(&delivery.counters().received_datagrams, received);
        }
        add(&self.counters.downlink_packets, carried);
        add(&self.counters.downlink_left, leaving);
        add(
            &self.counters.downlink_joined,
            std::mem::take(&mut self.coalescer.joined),
        );
        add(&self.counters.downlink_drops, errors);
        read
    }

    // Carries what a queue of the TUN has.
    fn uplink(&mut self, tun: u32, buffers: &mut SendBuffers) {
        let Some(queue) = self.tuns.get(&tun) else {
            return;
        };
        let fd = queue.fd;
        // A packet without its `virtio_net_hdr` goes after a zero one.
        let vnet = if queue.vnet { 0 } else { offload::VNET };
        let mut lengths = [0usize; BURST];
        let mut count = 0;
        // A packet for the TUN's reader takes no place, but is a read too:
        // otherwise, a program that sends without a pause would keep the thread
        // here.
        for _ in 0..BURST {
            let room = &mut self.packets[count][HEADER..];
            room[..vnet].fill(0);
            let room = &mut room[vnet..];
            // SAFETY: room for a packet, which the call writes.
            let read = unsafe { libc::read(fd, room.as_mut_ptr().cast(), room.len()) };
            if read <= (offload::VNET - vnet) as isize {
                let error = io::Error::last_os_error();
                if read < 0 && error.kind() != io::ErrorKind::WouldBlock {
                    // The TUN is gone. No warning if the program removed it.
                    let tables = self.tables.read().unwrap_or_else(|e| e.into_inner());
                    // Each queue ends. The reader of the first one warns.
                    let first = queue.port.queues().first() == Some(&fd);
                    if first && tables.uplinks.contains_key(&tun) {
                        warn!(
                            "the data path no longer reads TUN {}: {error}",
                            queue.port.index()
                        );
                    }
                    drop(tables);
                    self.remove_tun(tun);
                }
                break;
            }
            let length = read as usize + vnet - offload::VNET;
            let packet = &self.packets[count][HEADER + offload::VNET..][..length];
            if !queue.uplink.carry(packet) {
                if let Owner::Program(left) = &queue.owner
                    && queue.versions.carry_sent(packet)
                {
                    let room = &self.packets[count];
                    leave(
                        left,
                        room,
                        length,
                        &mut self.cut,
                        &mut self.lengths,
                        &self.counters,
                    );
                }
                continue;
            }
            lengths[count] = length;
            count += 1;
        }
        if count == 0 {
            return;
        }
        let at = HEADER + offload::VNET;
        let packets = self
            .packets
            .iter()
            .zip(&lengths[..count])
            .map(|(room, length)| &room[at..at + length]);
        let carried = self
            .tables
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .routes(
                tun,
                packets,
                |endpoint| matches!(self.sockets.get(*endpoint), Some(Some(_))),
                &mut self.other,
            );
        let Some(carried) = carried else {
            if !self.forward(tun, &lengths[..count], buffers) {
                self.leave(tun, &lengths[..count]);
            }
            return;
        };
        // Leave packets before using the same scratch buffer for segmentation.
        if !self.other.is_empty()
            && let Some(Owner::Program(left)) = self.tuns.get(&tun).map(|queue| &queue.owner)
        {
            for (index, route) in &self.other {
                if route.is_none() {
                    leave(
                        left,
                        &self.packets[*index],
                        lengths[*index],
                        &mut self.cut,
                        &mut self.lengths,
                        &self.counters,
                    );
                }
            }
        }
        self.cut.clear();
        self.messages.clear();
        let mut discards = 0;
        let mut other = self.other.iter().peekable();
        for (index, length) in lengths[..count].iter().enumerate() {
            let carried = match other.next_if(|(at, _)| *at == index) {
                Some((_, Some(owner))) => owner,
                Some((_, None)) => continue,
                None => &carried,
            };
            let room = &mut self.packets[index];
            let vnet = offload::Vnet::read(&room[HEADER..at]);
            let Some(uplink) = carried.uplink(&room[at..at + length]) else {
                discards += if vnet.gso() {
                    // As many as Linux joined.
                    let first = self.cut.len();
                    self.lengths.clear();
                    offload::split(
                        vnet,
                        &room[at..at + length],
                        0,
                        &mut self.cut,
                        &mut self.lengths,
                    );
                    self.cut.truncate(first);
                    self.lengths.len()
                } else {
                    1
                };
                continue;
            };
            let gtp = uplink.length;
            // A frame has no ECN field: its G-PDU is Not-ECT.
            let ecn = match carried.frames {
                true => 0,
                false => crate::datagram::ecn_of(&room[at..at + length]),
            };
            if !vnet.gso() {
                // In its room, behind the tunnel's header.
                offload::finish(&mut room[at..at + length], vnet);
                let start = at - gtp;
                room[start..at].copy_from_slice(&uplink.header[..gtp]);
                let size = (gtp - 8 + length) as u16;
                room[start + 2..start + 4].copy_from_slice(&size.to_be_bytes());
                self.messages.push(Message {
                    room: Some(index),
                    start,
                    length: gtp + length,
                    segment: 0,
                    count: 1,
                    class: ecn,
                    endpoint: uplink.endpoint,
                    to: uplink.to,
                });
                continue;
            }
            add(&self.counters.uplink_joined, 1);
            let first = self.cut.len();
            self.lengths.clear();
            offload::split(
                vnet,
                &room[at..at + length],
                gtp,
                &mut self.cut,
                &mut self.lengths,
            );
            let mut offset = first;
            for length in &self.lengths {
                self.cut[offset..offset + gtp].copy_from_slice(&uplink.header[..gtp]);
                let size = (gtp - 8 + length) as u16;
                self.cut[offset + 2..offset + 4].copy_from_slice(&size.to_be_bytes());
                offset += gtp + length;
            }
            // As many G-PDUs a send as a datagram holds.
            let each = gtp + self.lengths[0];
            let most = (DATAGRAM / each).clamp(1, SEGMENTS);
            let mut start = first;
            for group in self.lengths.chunks(most) {
                let length: usize = group.iter().map(|length| gtp + length).sum();
                let segment = if group.len() > 1 { each as u16 } else { 0 };
                self.messages.push(Message {
                    room: None,
                    start,
                    length,
                    segment,
                    count: group.len(),
                    class: ecn,
                    endpoint: uplink.endpoint,
                    to: uplink.to,
                });
                start += length;
            }
        }
        self.other.clear();
        // One endpoint after the other. The packets of a flow keep their order,
        // because they all take the same tunnel.
        if !self.messages.is_sorted_by_key(|message| message.endpoint) {
            self.messages.sort_by_key(|message| message.endpoint);
        }
        let (mut sent, mut unsent) = (0, 0);
        for messages in (self.messages).chunk_by(|one, next| one.endpoint == next.endpoint) {
            let Some(Some(member)) = self.sockets.get(messages[0].endpoint) else {
                continue;
            };
            let (gone, left) = send(
                member.socket.as_raw_fd(),
                &self.packets,
                &self.cut,
                messages,
                buffers,
                &mut self.waits,
            );
            sent += gone;
            unsent += left;
        }
        add(&self.counters.uplink_packets, sent as u64);
        add(&self.counters.uplink_drops, unsent as u64);
        add(&self.counters.uplink_discards, discards as u64);
        if let Some(delivery) = self.delivery(tun) {
            add(&delivery.counters().tun_uplink_discards, discards as u64);
            add(&delivery.counters().tun_drops, unsent as u64);
        }
    }

    // Carries packets that Linux sent into a network device of the sessions.
    // Returns `false` for another TUN.
    fn forward(&mut self, tun: u32, lengths: &[usize], buffers: &mut SendBuffers) -> bool {
        let Some(queue) = self.tuns.get(&tun) else {
            return false;
        };
        let at = HEADER + offload::VNET;
        let packets = self.packets.iter().zip(lengths);
        let sources: Vec<Option<Arc<SessionSource>>> = {
            let tables = view(&self.tables);
            let network = tables.sessions.network(tun);
            if !queue.port.network() && network.is_none() {
                return false;
            }
            packets
                .map(|(room, length)| {
                    let packet = &room[at..at + length];
                    network?.source_of(packet, queue.frames).cloned()
                })
                .collect()
        };
        let ways = Threads {
            sockets: &self.sockets,
            tuns: &self.tuns,
            events: &self.events,
        };
        for ((room, length), source) in self.packets.iter().zip(lengths).zip(&sources) {
            let vnet = offload::Vnet::read(&room[HEADER..at]);
            let packet = &room[at..at + length];
            self.forwarder
                .packet(source.as_deref(), vnet, packet, &ways);
        }
        self.forwarder
            .finish(&ways, buffers, &mut self.waits, &self.counters);
        true
    }

    // `None` for a TUN of `create_tun`.
    fn delivery(&self, tun: u32) -> Option<&Delivery> {
        match &self.tuns.get(&tun)?.owner {
            Owner::Endpoint(delivery) => Some(delivery),
            Owner::Program(_) => None,
        }
    }

    // Leaves the packets that the thread read to `TunPort::recv`, each of
    // normal size.
    fn leave(&mut self, tun: u32, lengths: &[usize]) {
        // A TUN of `attach_tun` has a shortcut until it closes.
        let Some(Owner::Program(left)) = self.tuns.get(&tun).map(|queue| &queue.owner) else {
            return;
        };
        for (room, length) in self.packets.iter().zip(lengths) {
            leave(
                left,
                room,
                *length,
                &mut self.cut,
                &mut self.lengths,
                &self.counters,
            );
        }
    }
}

fn view(tables: &RwLock<Tables>) -> std::sync::RwLockReadGuard<'_, Tables> {
    tables.read().unwrap_or_else(|e| e.into_inner())
}

// The ways out of a thread.
struct Threads<'a> {
    sockets: &'a [Option<Member>],
    tuns: &'a Numbers<u32, Queue>,
    events: &'a Events,
}

impl Ways for Threads<'_> {
    fn socket(&self, endpoint: usize) -> Option<RawFd> {
        let member = self.sockets.get(endpoint)?.as_ref()?;
        Some(member.socket.as_raw_fd())
    }

    fn device(&self, tun: u32) -> Option<Device> {
        self.tuns.get(&tun).map(|queue| Device {
            queue: queue.fd,
            vnet: queue.vnet,
            uso: queue.uso,
        })
    }

    fn tell(&self, event: Event) -> bool {
        tell(self.events, event)
    }
}

// Gives the TUN's reader the packet of `length` octets in `room`, cut to
// packets of normal size. Each has the tag of the packet.
fn leave(
    left: &channel::Sender<Vec<u8>>,
    room: &[u8],
    length: usize,
    cut: &mut Vec<u8>,
    lengths: &mut Vec<usize>,
    counters: &Counters,
) {
    let at = HEADER + offload::VNET;
    let (tag, packet) = {
        let packet = &room[at..at + length];
        packet.split_at(crate::tun::tag_of(packet).len())
    };
    let vnet = offload::Vnet::read(&room[HEADER..at]).after(tag.len());
    cut.clear();
    lengths.clear();
    offload::split(vnet, packet, tag.len(), cut, lengths);
    let mut offset = 0;
    for length in lengths.iter() {
        let end = offset + tag.len() + length;
        let mut packet = cut[offset..end].to_vec();
        packet[..tag.len()].copy_from_slice(tag);
        offset = end;
        match left.try_send(packet) {
            Ok(()) => add(&counters.uplink_left, 1),
            Err(_) => add(&counters.uplink_drops, 1),
        }
    }
}

// Limits how long a thread waits for room in a full socket.
#[derive(Default)]
struct Waits {
    // Set by the first wait of a round: 10 ms later, the waits of the round
    // end.
    until: Option<std::time::Instant>,
    // Sockets that were still full after a wait. A send does not wait for them
    // again until one succeeds.
    stalled: Vec<RawFd>,
}

// The arrays for `sendmmsg`, kept for the next send. Their pointers are only
// valid during a send.
#[derive(Default)]
struct SendBuffers {
    // One address for each run of messages to the same peer.
    names: Vec<(libc::sockaddr_storage, libc::socklen_t)>,
    parts: Vec<libc::iovec>,
    controls: Vec<[u64; 8]>,
    headers: Vec<libc::mmsghdr>,
}

// Sends `messages`, each to its peer with its Traffic Class. Returns the number of
// G-PDUs that were sent and that were not. For a full socket, see [`Waits`].
#[allow(unsafe_code)]
fn send(
    socket: RawFd,
    rooms: &[Vec<u8>],
    cut: &[u8],
    messages: &[Message],
    buffers: &mut SendBuffers,
    waits: &mut Waits,
) -> (usize, usize) {
    let count = messages.len();
    let SendBuffers {
        names,
        parts,
        controls,
        headers,
    } = buffers;
    // The G-PDUs of a tunnel, which all go to one peer.
    let runs = || messages.chunk_by(|one, next| one.to == next.to);
    names.clear();
    names.extend(runs().map(|run| reuse::socket_address(run[0].to)));
    // No pointer into these is taken before they have their room.
    if headers.len() < count {
        // SAFETY: plain data, for which all zeros is valid.
        headers.resize(count, unsafe { std::mem::zeroed() });
        // SAFETY: as above.
        parts.resize(count, unsafe { std::mem::zeroed() });
        controls.resize(count, [0; 8]);
    }
    let named = runs()
        .zip(&*names)
        .flat_map(|(run, name)| run.iter().map(move |message| (message, name)));
    for (index, (message, (name, name_length))) in named.enumerate() {
        let (level, kind) = match message.to {
            SocketAddr::V6(to) if to.ip().to_ipv4_mapped().is_none() => {
                (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
            }
            _ => (libc::IPPROTO_IP, libc::IP_TOS),
        };
        let bytes = match message.room {
            Some(room) => &rooms[room][message.start..message.start + message.length],
            None => &cut[message.start..message.start + message.length],
        };
        parts[index] = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        let header = &mut headers[index].msg_hdr;
        header.msg_name = (&raw const *name).cast_mut().cast();
        header.msg_namelen = *name_length;
        header.msg_iov = &raw mut parts[index];
        header.msg_iovlen = 1;
        header.msg_control = std::ptr::null_mut();
        header.msg_controllen = 0;
        if message.class == 0 && message.segment == 0 {
            continue;
        }
        // The macros read the length of the next message, which must be 0.
        controls[index] = [0; 8];
        header.msg_control = controls[index].as_mut_ptr().cast();
        header.msg_controllen = size_of::<[u64; 8]>();
        // SAFETY: at most two control messages, of an int and of a u16,
        // which the control buffer has room for, filled as the macros lay
        // them out.
        unsafe {
            let mut used = 0;
            let mut control = libc::CMSG_FIRSTHDR(header);
            if message.class != 0 {
                (*control).cmsg_level = level;
                (*control).cmsg_type = kind;
                (*control).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as usize;
                libc::CMSG_DATA(control)
                    .cast::<libc::c_int>()
                    .write_unaligned(libc::c_int::from(message.class));
                used += libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize;
                control = libc::CMSG_NXTHDR(header, control);
            }
            if message.segment != 0 {
                (*control).cmsg_level = libc::SOL_UDP;
                (*control).cmsg_type = libc::UDP_SEGMENT;
                (*control).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as u32) as usize;
                libc::CMSG_DATA(control)
                    .cast::<u16>()
                    .write_unaligned(message.segment);
                used += libc::CMSG_SPACE(size_of::<u16>() as u32) as usize;
            }
            header.msg_controllen = used;
        }
    }
    let (mut next, mut went, mut lost) = (0, 0, 0);
    // At most one wait per message, and 10 ms for the round: the thread must
    // also read its downlink.
    let mut waited = false;
    while next < count {
        // SAFETY: the messages point to buffers that outlive the call.
        let sent = unsafe {
            libc::sendmmsg(
                socket,
                headers[next..].as_mut_ptr(),
                (count - next) as u32,
                0,
            )
        };
        if let Ok(sent) = usize::try_from(sent)
            && sent > 0
        {
            went += (messages[next..next + sent].iter())
                .map(|message| message.count)
                .sum::<usize>();
            next += sent;
            waited = false;
            waits.stalled.retain(|stalled| *stalled != socket);
            continue;
        }
        let message = &messages[next];
        match io::Error::last_os_error().raw_os_error() {
            // The socket's buffer is full: it waits for room.
            Some(libc::EAGAIN | libc::ENOBUFS) if !waited => {
                waited = true;
                let now = std::time::Instant::now();
                let left = (waits.until)
                    .get_or_insert(now + std::time::Duration::from_millis(10))
                    .saturating_duration_since(now);
                if !left.is_zero() && !waits.stalled.contains(&socket) {
                    let mut ready = libc::pollfd {
                        fd: socket,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let left = left.as_millis().max(1) as libc::c_int;
                    // SAFETY: one pollfd, which the call writes.
                    let polled = unsafe { libc::poll(&raw mut ready, 1, left) };
                    if polled == 0 {
                        waits.stalled.push(socket);
                    } else if polled < 0
                        && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
                    {
                        // A signal ended the wait. Wait for the time that is left.
                        waited = false;
                    }
                    continue;
                }
                lost += message.count;
            }
            // Linux refuses to send these together, but sends them one by one:
            // G-PDUs larger than the MTU of the path (EINVAL, or EMSGSIZE from
            // Linux 6.14), and G-PDUs over IPsec or a device without checksum
            // offload (EIO).
            Some(libc::EINVAL | libc::EMSGSIZE | libc::EIO) if message.segment != 0 => {
                let header = &mut headers[next].msg_hdr;
                let segment = usize::from(message.segment);
                let (one, none) = apart(socket, header, segment, message.class != 0);
                went += one;
                lost += none;
            }
            // Skips a message that Linux refused.
            _ => lost += message.count,
        }
        next += 1;
        waited = false;
    }
    (went, lost)
}

// Sends the G-PDUs of `header` one by one. Each has `segment` octets, except
// the last. `class` says that the first control message is a Traffic Class. Returns
// the number of G-PDUs that were sent and that were not.
#[allow(unsafe_code)]
fn apart(socket: RawFd, header: &mut libc::msghdr, segment: usize, class: bool) -> (usize, usize) {
    // SAFETY: the message's one part, filled by `send`, whose bytes
    // outlive the call.
    let bytes = unsafe {
        let part = *header.msg_iov;
        std::slice::from_raw_parts(part.iov_base.cast::<u8>(), part.iov_len)
    };
    // The Traffic Class alone, without UDP_SEGMENT, which comes after it.
    if class {
        // SAFETY: a size computation.
        header.msg_controllen =
            unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) } as usize;
    } else {
        header.msg_control = std::ptr::null_mut();
        header.msg_controllen = 0;
    }
    let (mut went, mut lost) = (0, 0);
    for chunk in bytes.chunks(segment) {
        let mut one = libc::iovec {
            iov_base: chunk.as_ptr().cast_mut().cast(),
            iov_len: chunk.len(),
        };
        header.msg_iov = &raw mut one;
        // SAFETY: a header whose name, part and control outlive the call.
        if unsafe { libc::sendmsg(socket, header, 0) } < 0 {
            lost += 1;
        } else {
            went += 1;
        }
    }
    (went, lost)
}

/// For `cargo fuzz`, which builds the crate with `--cfg fuzzing`.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    use std::os::fd::RawFd;

    /// Cuts a joined packet. `vnet` is its `virtio_net_hdr`, in the byte order
    /// of the host. Returns the packets, each after `before` octets of room,
    /// and their lengths.
    pub fn split(vnet: &[u8; 10], packet: &[u8], before: usize) -> (Vec<u8>, Vec<usize>) {
        super::offload::fuzzing::split(vnet, packet, before)
    }

    /// For a packet that the threads may join with others: its protocol, and
    /// the offsets of its transport header and payload. UDP counts only with
    /// `udp`.
    pub fn read(packet: &[u8], udp: bool) -> Option<(u8, usize, usize)> {
        super::offload::fuzzing::read(packet, udp)
    }

    /// Returns what the threads write for `packets`: the queue, the octets with
    /// their `virtio_net_hdr`, and the number of packets in them.
    pub fn coalesce(packets: &[(RawFd, &[u8])], udp: bool) -> Vec<(RawFd, Vec<u8>, u64)> {
        super::offload::fuzzing::coalesce(packets, udp)
    }

    /// For a G-PDU that the threads carry into a TUN, or into a TAP for
    /// `frames`: its TEID, and where its packet starts.
    pub fn carried_downlink(
        datagram: &[u8],
        outer: u8,
        frames: bool,
        echo_replies: bool,
    ) -> Option<(u32, usize)> {
        super::carried_downlink(datagram, outer, frames, echo_replies)
    }
}

// For a G-PDU that the threads carry, as `decap` does: its TEID, and where its
// packet starts. `frames` is for a TAP.
#[cfg(any(test, fuzzing))]
fn carried_downlink(
    datagram: &[u8],
    outer: u8,
    frames: bool,
    echo_replies: bool,
) -> Option<(u32, usize)> {
    let (teid, start) = g_pdu(datagram)?;
    carried_inner(&datagram[start..], outer, frames, echo_replies).then_some((teid, start))
}

// `None` for a message other than a G-PDU.
fn teid(datagram: &[u8]) -> Option<u32> {
    teid_of(datagram, 0xff)
}

// The TEID of an End Marker.
fn end_marker(datagram: &[u8]) -> Option<u32> {
    teid_of(datagram, 0xfe)
}

// The TEID of a message of type `kind`.
#[inline]
fn teid_of(datagram: &[u8], kind: u8) -> Option<u32> {
    let header = datagram.get(..8)?;
    (header[0] & 0xf0 == 0x30 && header[1] == kind)
        .then(|| u32::from_be_bytes([header[4], header[5], header[6], header[7]]))
}

// Where the payload of a G-PDU starts, with any headers. `None` for a G-PDU
// that the endpoint has to handle: it is invalid or empty, or has an unknown
// extension header that the receiver must understand.
fn payload(datagram: &[u8]) -> Option<usize> {
    let start = match g_pdu(datagram) {
        Some((_, start)) => start,
        None => {
            let packet = Packet::decode(datagram).ok()?;
            if crate::path::not_understood(&packet) {
                return None;
            }
            datagram.len() - packet.payload.len()
        }
    };
    (start < datagram.len()).then_some(start)
}

// The TEID of a G-PDU, and where its packet starts. `None` if the length is
// wrong, or if it has other extension headers than one PDU Session Container.
fn g_pdu(datagram: &[u8]) -> Option<(u32, usize)> {
    let header = datagram.get(..8)?;
    if header[0] & 0xf0 != 0x30 || header[1] != 0xff {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if length + 8 != datagram.len() {
        return None;
    }
    let teid = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let start = if header[0] & 0x07 == 0 {
        8
    } else if header[0] & 0x04 == 0 {
        12
    } else {
        let container = datagram.get(8..16)?;
        if container[3] != crate::extension::PDU_SESSION_CONTAINER
            || container[4] != 1
            || container[7] != 0
            || !crate::psc::short(container[5], container[6])
        {
            return None;
        }
        16
    };
    // The optional fields that the flags announce are there.
    (start <= datagram.len()).then_some((teid, start))
}

// Whether the threads carry a packet, or a frame for `frames`. The module text
// lists the packets that they leave.
fn carried_inner(inner: &[u8], outer: u8, frames: bool, echo_replies: bool) -> bool {
    match frames {
        true => inner.len() >= SHORTEST_FRAME,
        false => carried_ip(inner, outer, echo_replies).is_some(),
    }
}

fn carried_ip(inner: &[u8], outer: u8, echo_replies: bool) -> Option<()> {
    let congested = outer == crate::datagram::CE;
    let first = *inner.first()?;
    match first >> 4 {
        4 => {
            let ip = inner.get(..20)?;
            let header = usize::from(ip[0] & 0x0f) * 4;
            let fragment = u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff;
            // ICMP: an Echo Reply, or a fragment.
            if !echo_replies
                && ip[9] == 1
                && (fragment != 0 || inner.get(header).is_none_or(|kind| *kind == 0))
            {
                return None;
            }
            if congested && ip[1] & 0b11 == 0 {
                return None;
            }
        }
        6 => {
            let ip = inner.get(..40)?;
            let extension = |next: u8| matches!(next, 0 | 43 | 44 | 60);
            match ip[6] {
                // Linux ignores router messages in fragments (RFC 6980 §5).
                44 => {
                    let next = inner.get(40);
                    if next.is_none_or(|next| *next == 58 && !echo_replies || extension(*next)) {
                        return None;
                    }
                }
                next if extension(next) => return None,
                58 if inner.get(40).is_none_or(|kind| {
                    matches!(kind, 133 | 134) || *kind == 129 && !echo_replies
                }) =>
                {
                    return None;
                }
                _ => {}
            }
            if congested && ip[1] >> 4 & 0b11 == 0 {
                return None;
            }
        }
        _ => return None,
    }
    Some(())
}

// Applies the outer ECN field to the inner packet (RFC 6040 §4.2). Returns
// `false` if the packet must be dropped.
fn mark(datagram: &mut [u8], outer: u8) -> bool {
    !crate::datagram::decapsulate(datagram, outer, |_| true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Payload;
    use crate::{OwnedPacket, RemoteTunnel, ip};
    use std::net::{Ipv6Addr, SocketAddrV4};
    use std::time::Duration;

    mod devices;
    mod forwarding;

    #[test]
    fn a_shared_vrf_uses_the_source_owners_uplink_and_keeps_each_downlink() {
        let local = "192.0.2.1:2152".parse().unwrap();
        let peer = "192.0.2.2:2152".parse().unwrap();
        let mut tables = Tables::default();
        for (tun, teid, qfi) in [(1, 21, None), (2, 22, Some(9))] {
            let rule = Shortcut::one(local, tun + 10, RemoteTunnel::new(peer, teid), qfi);
            let carried = Carried::new(&rule, false, |_| Ok((0, false))).unwrap();
            tables.uplinks.insert(tun, Arc::new(carried));
            tables.downlinks.insert((0, tun + 10), tun);
            let address = Ipv4Addr::new(198, 51, 100, tun as u8);
            tables.sources.set(
                tun,
                Source::new(tun, 100, address, false, Versions::ALL).unwrap(),
            );
        }
        let packet = |last| {
            ip::udp(
                SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, last), 1234),
                "203.0.113.1:7".parse().unwrap(),
                b"data",
            )
            .unwrap()
        };
        let selected = |tun: u32, packet: &[u8]| {
            let mut other = Vec::new();
            let ingress = tables.routes(tun, std::iter::once(packet), |_| true, &mut other)?;
            let carried = other.pop().map_or(Some(ingress), |(_, route)| route)?;
            let target = carried.uplink(packet)?;
            let header = Packet::decode(&target.header[..target.length]).unwrap();
            Some((header.teid, header.qfi()))
        };
        assert_eq!(selected(1, &packet(1)), Some((21, None)));
        assert_eq!(selected(1, &packet(2)), Some((22, Some(9))));
        assert_eq!(selected(2, &packet(1)), Some((21, None)));
        assert_eq!(selected(1, &packet(3)), Some((21, None)));
        assert_eq!(tables.downlinks.get(&(0, 11)), Some(&1));
        assert_eq!(tables.downlinks.get(&(0, 12)), Some(&2));

        // The second session keeps ownership while its shortcut is absent.
        forget(&mut tables, 2);
        let burst = [packet(1), packet(2), packet(3), packet(2)];
        let mut other = Vec::new();
        let routes = |tables: &Tables, other: &mut Vec<Alternate>| {
            tables.routes(1, burst.iter().map(Vec::as_slice), |_| true, other)
        };
        assert!(routes(&tables, &mut other).is_some());
        assert_eq!(other.iter().map(|(i, _)| *i).collect::<Vec<_>>(), [1, 3]);
        assert!(other.iter().all(|(_, route)| route.is_none()));
        tables.sources.remove(2);
        assert!(routes(&tables, &mut other).is_some());
        assert!(other.is_empty());
    }

    // `TUNSETIFF` refuses several queues, with the TUN's name in the error, and
    // `TUNSETOFFLOAD` refuses the offloads. An EINVAL of the routing does not
    // lead to a plain TUN.
    #[test]
    fn a_refusal_of_either_call_leads_to_a_plain_tun() {
        use crate::tun::{device_error, refused, routing_error};
        let einval = || io::Error::from_raw_os_error(libc::EINVAL);
        assert!(refused(&device_error(einval(), "create TUN oxu1")));
        let eperm = io::Error::from_raw_os_error(libc::EPERM);
        assert!(!refused(&device_error(eperm, "create TUN oxu1")));
        assert!(!refused(&routing_error(einval(), "give oxu1 the MTU 60")));
        assert!(!refused(&einval()));
        assert!(!refused(&io::Error::other("no code")));
    }

    // For example with an MTU under 68 octets, which gives EINVAL. The next
    // TUNs still have their queues and offloads.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_refused_routing_leaves_the_tuns_their_queues() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _runtime = runtime.enter();
            let data_path = DataPath::new().unwrap();
            let routing = || crate::tun::Routing::UePolicy {
                addresses: crate::tun::Addresses::ipv4([198, 19, 2, 1].into()),
                table: 29101,
                priority: 15101,
            };
            let error = data_path
                .create_tun(TunConfig::new("oxr1", routing()).with_mtu(60))
                .unwrap_err();
            assert_eq!(error.raw_os_error(), None, "{error}");
            assert!(!data_path.core.plain.load(Ordering::Relaxed), "{error}");
            let tun = data_path
                .create_tun(TunConfig::new("oxr1", routing()))
                .unwrap();
            assert_eq!(tun.queues().len(), data_path.core.threads.len());
        });
    }

    // Moves this thread to a new network namespace, and runs `ip` with each
    // line of `script`.
    fn namespace(script: &str) {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        run_ip(script);
    }

    fn run_ip(script: &str) {
        for line in script
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            let output = std::process::Command::new("ip")
                .args(line.split_whitespace())
                .output()
                .unwrap();
            assert!(output.status.success(), "ip {line}: {output:?}");
        }
    }

    // A thread can read it only after the TUN has another tunnel. The endpoint
    // gets it, as any G-PDU without a shortcut.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_g_pdu_after_its_end_marker_goes_to_the_endpoint_once_the_short_cut_moved() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, mut received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let ue = std::net::Ipv4Addr::new(198, 19, 1, 9);
                let routing = crate::tun::Routing::UePolicy {
                    addresses: crate::tun::Addresses::ipv4(ue),
                    table: 29109,
                    priority: 15109,
                };
                let tun = data_path
                    .create_tun(TunConfig::new("oxg9", routing))
                    .unwrap();
                let g_pdu = |teid: u32| {
                    let inner = ip::udp(
                        SocketAddrV4::new([203, 0, 113, 1].into(), 9000),
                        SocketAddrV4::new(ue, 9),
                        &[1; 100],
                    );
                    Packet::g_pdu(teid, inner.unwrap()).encode().unwrap()
                };
                let first = gnb.install(1, 1, remote, None, crate::Payload::Ip).unwrap();
                data_path
                    .shortcut(tun.index(), &Shortcut::one(local, first, remote, None))
                    .unwrap();
                peer.send_to(&Packet::end_marker(first).encode().unwrap(), local)
                    .unwrap();
                let message = tokio::time::timeout(Duration::from_secs(3), received.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(message.packet.message_type, crate::MessageType::END_MARKER);
                // A G-PDU after the End Marker, which the threads read late.
                for thread in &data_path.core.threads {
                    thread.send(Command::Pause(Duration::from_millis(100)));
                }
                peer.send_to(&g_pdu(first), local).unwrap();
                let second = gnb.install(1, 2, remote, None, crate::Payload::Ip).unwrap();
                data_path
                    .shortcut(tun.index(), &Shortcut::one(local, second, remote, None))
                    .unwrap();
                peer.send_to(&Packet::end_marker(second).encode().unwrap(), local)
                    .unwrap();
                let message = tokio::time::timeout(Duration::from_secs(3), received.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(message.packet.message_type, crate::MessageType::G_PDU);
                assert_eq!(message.packet.teid, first);
            });
        });
    }

    // A G-PDU that arrives at once goes into the TUN, not to the endpoint, even
    // if a thread is late.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_tun_is_every_threads_when_create_tun_returns() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, mut received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let teid = gnb.install(1, 1, remote, None, crate::Payload::Ip).unwrap();
                let ue = std::net::Ipv4Addr::new(198, 19, 1, 8);
                let routing = crate::tun::Routing::UePolicy {
                    addresses: crate::tun::Addresses::ipv4(ue),
                    table: 29108,
                    priority: 15108,
                };
                // The threads get their commands late, and the last one latest.
                let (last, others) = data_path.core.threads.split_last().unwrap();
                for thread in others {
                    thread.send(Command::Pause(Duration::from_millis(20)));
                }
                last.send(Command::Pause(Duration::from_millis(200)));
                let at = std::time::Instant::now();
                let tun = data_path
                    .create_tun(TunConfig::new("oxg8", routing))
                    .unwrap();
                assert!(
                    at.elapsed() >= Duration::from_millis(150),
                    "{:?}",
                    at.elapsed()
                );
                data_path
                    .shortcut(tun.index(), &Shortcut::one(local, teid, remote, None))
                    .unwrap();
                let inner = ip::udp(
                    SocketAddrV4::new([203, 0, 113, 1].into(), 9000),
                    SocketAddrV4::new(ue, 9),
                    &[1; 100],
                );
                let g_pdu = Packet::g_pdu(teid, inner.unwrap()).encode().unwrap();
                peer.send_to(&g_pdu, local).unwrap();
                std::thread::sleep(Duration::from_millis(100));
                assert!(received.try_recv().is_err());
                assert_eq!(
                    data_path.stats().downlink_packets,
                    1,
                    "{:?}",
                    data_path.stats()
                );
            });
        });
    }

    // With 32 flows mixed.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn the_datagrams_of_a_flow_in_the_reads_of_a_round_are_joined() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, _received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let teid = gnb.install(1, 1, remote, None, crate::Payload::Ip).unwrap();
                let ue = std::net::Ipv4Addr::new(198, 19, 1, 3);
                let routing = crate::tun::Routing::UePolicy {
                    addresses: crate::tun::Addresses::ipv4(ue),
                    table: 29103,
                    priority: 15103,
                };
                let tun = data_path
                    .create_tun(TunConfig::new("oxg3", routing))
                    .unwrap();
                assert!(tun.takes_joined_udp(), "Linux 6.2 at least");
                data_path
                    .shortcut(tun.index(), &Shortcut::one(local, teid, remote, None))
                    .unwrap();
                // The G-PDUs wait, and a thread reads them in one round.
                for thread in &data_path.core.threads {
                    thread.send(Command::Pause(Duration::from_millis(300)));
                }
                for index in 0..64u16 {
                    let server = SocketAddrV4::new([203, 0, 113, 1].into(), 9000 + index % 32);
                    let inner = ip::udp(server, SocketAddrV4::new(ue, 9), &[index as u8; 1200]);
                    let g_pdu = Packet::g_pdu(teid, inner.unwrap()).encode().unwrap();
                    peer.send_to(&g_pdu, local).unwrap();
                }
                std::thread::sleep(Duration::from_millis(600));
                let stats = data_path.stats();
                assert_eq!(stats.downlink_packets, 64, "{stats:?}");
                assert_eq!(stats.downlink_joined, 32, "{stats:?}");
            });
        });
    }

    // From 203.0.113.1:`port` to `ue`:9. The payload is `index`.
    fn tcp(port: u16, ue: std::net::Ipv4Addr, index: u16) -> Vec<u8> {
        let mut packet = ip::header([203, 0, 113, 1].into(), ue, 6, 42);
        packet.extend_from_slice(&port.to_be_bytes());
        packet.extend_from_slice(&9u16.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0]);
        packet.extend_from_slice(&index.to_be_bytes());
        packet
    }

    // An End Marker without a tunnel wakes no other thread. End Markers that
    // arrive together wake them once. The endpoint gets all of them.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn end_markers_ask_the_other_threads_once_at_a_time() {
        crate::bounded(|| {
            namespace("link set lo up");
            runtime().block_on(async {
                let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let mut capture = gnb.capture();
                let data_path = DataPath::new().unwrap();
                assert!(data_path.threads() > 1);
                data_path.add_endpoint(&gnb).unwrap();
                let rounds = || data_path.core.counters.rounds.load(Ordering::Relaxed);
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let send = |teid| {
                    let marker = Packet::end_marker(teid).encode().unwrap();
                    peer.send_to(&marker, local).unwrap();
                };
                let second = Duration::from_secs(1);
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                for unknown in (1..=100).map(|index| teid ^ index) {
                    send(unknown);
                    let captured = tokio::time::timeout(3 * second, capture.recv()).await;
                    let captured = captured.unwrap().unwrap();
                    let reason = Disposition::Discarded(Reason::NoTunnel);
                    assert_eq!(captured.disposition, reason);
                }
                assert_eq!(rounds(), 0);
                drop(capture);

                // One thread answers late, but before `DRAIN` ends. Each End Marker
                // comes in a read of its own.
                data_path.core.threads[0].send(Command::Pause(Duration::from_millis(80)));
                for _ in 0..50 {
                    send(teid);
                    std::thread::sleep(Duration::from_micros(100));
                }
                for _ in 0..50 {
                    let message = tokio::time::timeout(3 * second, received.recv()).await;
                    let message = message.unwrap().unwrap();
                    assert_eq!(message.packet.message_type, crate::MessageType::END_MARKER);
                }
                assert!((1..=3).contains(&rounds()), "{} rounds", rounds());
                assert_eq!(data_path.stats().downlink_drops, 0);
            });
        });
    }

    // With 64 TCP connections in one tunnel, spread over the threads. The
    // G-PDUs of each connection stay in order.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn an_end_marker_comes_after_what_every_thread_read_before_it() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, mut received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let data_path = DataPath::new().unwrap();
                assert!(data_path.threads() > 1);
                data_path.add_endpoint(&gnb).unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let ue = std::net::Ipv4Addr::new(198, 19, 1, 4);
                for round in 0..10u8 {
                    let teid = gnb
                        .install(1, round + 1, remote, None, crate::Payload::Ip)
                        .unwrap();
                    // The datagrams wait, and every thread reads its share at once.
                    for thread in &data_path.core.threads {
                        thread.send(Command::Pause(Duration::from_millis(100)));
                    }
                    for index in 0..192u16 {
                        let inner = tcp(1000 + index % 64, ue, index);
                        let g_pdu = Packet::g_pdu(teid, inner).encode().unwrap();
                        peer.send_to(&g_pdu, local).unwrap();
                    }
                    peer.send_to(&Packet::end_marker(teid).encode().unwrap(), local)
                        .unwrap();
                    let mut last = HashMap::new();
                    for count in 0..=192 {
                        let message = tokio::time::timeout(Duration::from_secs(3), received.recv())
                            .await
                            .unwrap()
                            .unwrap();
                        if count == 192 {
                            assert_eq!(message.packet.message_type, crate::MessageType::END_MARKER);
                            break;
                        }
                        let payload = &message.packet.payload;
                        assert_eq!(
                            message.packet.message_type,
                            crate::MessageType::G_PDU,
                            "round {round}, {count}"
                        );
                        let port = u16::from_be_bytes([payload[20], payload[21]]);
                        let index = u16::from_be_bytes([payload[40], payload[41]]);
                        if let Some(before) = last.insert(port, index) {
                            assert!(index > before, "round {round}: {index} after {before}");
                        }
                    }
                }
            });
        });
    }

    // Whatever their payload looks like, for a tunnel installed before the data
    // path has the endpoint, and for one installed after.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn the_g_pdus_of_a_tunnel_not_of_ip_keep_their_order() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, mut received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let before =
                    (gnb.install(1, 1, remote, None, crate::Payload::Unstructured)).unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                let after = gnb
                    .install(1, 2, remote, None, crate::Payload::Ethernet)
                    .unwrap();
                let ue = std::net::Ipv4Addr::new(198, 19, 1, 6);
                for teid in [before, after] {
                    for thread in &data_path.core.threads {
                        thread.send(Command::Pause(Duration::from_millis(100)));
                    }
                    // Payloads that a tunnel of IP would spread.
                    for index in 0..192u16 {
                        let inner = tcp(1000 + index % 64, ue, index);
                        let g_pdu = Packet::g_pdu(teid, inner).encode().unwrap();
                        peer.send_to(&g_pdu, local).unwrap();
                    }
                    for index in 0..192u16 {
                        let message = tokio::time::timeout(Duration::from_secs(3), received.recv())
                            .await
                            .unwrap()
                            .unwrap();
                        let payload = &message.packet.payload;
                        assert_eq!(u16::from_be_bytes([payload[40], payload[41]]), index);
                    }
                }
            });
        });
    }

    // Whole datagrams go by addresses and ports, and fragments by addresses
    // only. So each group keeps its order, but a fragment and a whole datagram
    // can overtake each other.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_udp_flow_and_the_fragments_of_a_datagram_keep_their_order() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, mut received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let teid = gnb.install(1, 1, remote, None, crate::Payload::Ip).unwrap();
                let ue = SocketAddrV4::new([198, 19, 1, 7].into(), 9);
                for thread in &data_path.core.threads {
                    thread.send(Command::Pause(Duration::from_millis(100)));
                }
                // Flow `flow` sends from port 1000 + `flow`. Only the first
                // fragment has a UDP header.
                for index in 0..192u16 {
                    let flow = (index % 64) as u8;
                    let data = [flow, (index >> 8) as u8, index as u8];
                    let inner = if index / 64 % 2 == 0 {
                        let server =
                            SocketAddrV4::new([203, 0, 113, 1].into(), 1000 + u16::from(flow));
                        ip::udp(server, ue, &data).unwrap()
                    } else {
                        let mut fragment = ip::header([203, 0, 113, 1].into(), *ue.ip(), 17, 23);
                        fragment[4..8].copy_from_slice(&[0, flow, 0, 1]);
                        fragment[10..12].fill(0);
                        let checksum = ip::checksum(&[&fragment]);
                        fragment[10..12].copy_from_slice(&checksum.to_be_bytes());
                        fragment.extend_from_slice(&data);
                        fragment
                    };
                    let g_pdu = Packet::g_pdu(teid, inner).encode().unwrap();
                    peer.send_to(&g_pdu, local).unwrap();
                }
                let mut last = HashMap::new();
                for _ in 0..192 {
                    let message = tokio::time::timeout(Duration::from_secs(3), received.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    let payload = &message.packet.payload;
                    let data = &payload[payload.len() - 3..];
                    let index = u16::from_be_bytes([data[1], data[2]]);
                    // The flow's whole datagrams, or its datagram's fragments.
                    let fragment = u16::from_be_bytes([payload[6], payload[7]]) & 0x3fff != 0;
                    if let Some(before) = last.insert((data[0], fragment), index) {
                        assert!(index > before, "flow {}: {index} after {before}", data[0]);
                    }
                }
            });
        });
    }

    // A frame with a UDP datagram of flow `flow`, whose server port is 1000 +
    // `flow`.
    fn udp_frame(flow: u8, data: &[u8]) -> Vec<u8> {
        let server = SocketAddrV4::new([203, 0, 113, 1].into(), 1000 + u16::from(flow));
        let ue = SocketAddrV4::new([198, 19, 1, 7].into(), 9);
        let packet = ip::udp(server, ue, data).unwrap();
        [
            &[2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00][..],
            &packet,
        ]
        .concat()
    }

    // The threads read different flows.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn the_frames_of_a_flow_of_a_tunnel_of_ethernet_keep_their_order() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, mut received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let teid = (gnb.install(1, 1, remote, None, crate::Payload::Ethernet)).unwrap();
                for thread in &data_path.core.threads {
                    thread.send(Command::Pause(Duration::from_millis(100)));
                }
                for index in 0..192u16 {
                    let flow = (index % 64) as u8;
                    let frame = udp_frame(flow, &[flow, (index >> 8) as u8, index as u8]);
                    let g_pdu = Packet::g_pdu(teid, frame).encode().unwrap();
                    peer.send_to(&g_pdu, local).unwrap();
                }
                let mut last = HashMap::new();
                for _ in 0..192 {
                    let message = tokio::time::timeout(Duration::from_secs(3), received.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    let payload = &message.packet.payload;
                    let data = &payload[payload.len() - 3..];
                    let index = u16::from_be_bytes([data[1], data[2]]);
                    if let Some(before) = last.insert(data[0], index) {
                        assert!(index > before, "flow {}: {index} after {before}", data[0]);
                    }
                }
            });
        });
    }

    // The threads read the frames by the flows of their packets.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn the_end_marker_of_a_tunnel_of_ethernet_comes_after_its_frames() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, mut received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                for round in 0..10u8 {
                    let teid = gnb
                        .install(1, round + 1, remote, None, crate::Payload::Ethernet)
                        .unwrap();
                    for thread in &data_path.core.threads {
                        thread.send(Command::Pause(Duration::from_millis(100)));
                    }
                    for index in 0..192u16 {
                        let frame = udp_frame((index % 64) as u8, &index.to_be_bytes());
                        let g_pdu = Packet::g_pdu(teid, frame).encode().unwrap();
                        peer.send_to(&g_pdu, local).unwrap();
                    }
                    peer.send_to(&Packet::end_marker(teid).encode().unwrap(), local)
                        .unwrap();
                    for index in 0..=192 {
                        let message = tokio::time::timeout(Duration::from_secs(3), received.recv())
                            .await
                            .unwrap()
                            .unwrap();
                        let end = message.packet.message_type == crate::MessageType::END_MARKER;
                        assert_eq!(end, index == 192, "round {round}, message {index}");
                    }
                }
            });
        });
    }

    // The threads read the connections of the tunnel by flow.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn the_end_marker_of_a_short_cut_tunnel_comes_after_what_every_thread_wrote() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, mut received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let ue = std::net::Ipv4Addr::new(198, 19, 1, 5);
                let routing = crate::tun::Routing::UePolicy {
                    addresses: crate::tun::Addresses::ipv4(ue),
                    table: 29105,
                    priority: 15105,
                };
                let tun = data_path
                    .create_tun(TunConfig::new("oxg5", routing))
                    .unwrap();
                let mut carried = 0;
                for round in 0..10u8 {
                    let teid = gnb
                        .install(1, round + 1, remote, None, crate::Payload::Ip)
                        .unwrap();
                    data_path
                        .shortcut(tun.index(), &Shortcut::one(local, teid, remote, None))
                        .unwrap();
                    for thread in &data_path.core.threads {
                        thread.send(Command::Pause(Duration::from_millis(100)));
                    }
                    for index in 0..192u16 {
                        let inner = tcp(1000 + index % 64, ue, index);
                        let g_pdu = Packet::g_pdu(teid, inner).encode().unwrap();
                        peer.send_to(&g_pdu, local).unwrap();
                    }
                    peer.send_to(&Packet::end_marker(teid).encode().unwrap(), local)
                        .unwrap();
                    let message = tokio::time::timeout(Duration::from_secs(3), received.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(message.packet.message_type, crate::MessageType::END_MARKER);
                    carried += 192;
                    let stats = data_path.stats();
                    assert_eq!(stats.downlink_packets, carried, "round {round}: {stats:?}");
                }
            });
        });
    }

    // A thread can still have G-PDUs of a TUN that is closed. Linux refuses
    // them with EBADFD.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn the_packets_of_a_tun_that_went_are_no_drop() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, _received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                let ue = std::net::Ipv4Addr::new(198, 19, 1, 1);
                let routing = crate::tun::Routing::UePolicy {
                    addresses: crate::tun::Addresses::ipv4(ue),
                    table: 29100,
                    priority: 15100,
                };
                let tun = data_path
                    .create_tun(TunConfig::new("oxg1", routing))
                    .unwrap();
                data_path
                    .shortcut(tun.index(), &Shortcut::one(local, teid, remote, None))
                    .unwrap();
                // The G-PDUs wait for the threads, and then the TUN is removed.
                // Each thread reads them before it notices.
                for thread in &data_path.core.threads {
                    thread.send(Command::Pause(Duration::from_millis(300)));
                }
                let server = SocketAddrV4::new([203, 0, 113, 1].into(), 9000);
                for index in 0..20u8 {
                    let inner = ip::udp(server, SocketAddrV4::new(ue, 9), &[index; 1200]);
                    let g_pdu = Packet::g_pdu(teid, inner.unwrap()).encode().unwrap();
                    peer.send_to(&g_pdu, local).unwrap();
                }
                let output = std::process::Command::new("ip")
                    .args(["link", "del", "oxg1"])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                std::thread::sleep(Duration::from_millis(600));
                let stats = data_path.stats();
                assert_eq!(stats.downlink_drops, 0, "{stats:?}");
            });
        });
    }

    // Linux refuses them with EIO: it sets a TUN down before it deletes it.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn the_packets_of_a_tun_taken_off_meanwhile_are_no_drop() {
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, _received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                let ue = std::net::Ipv4Addr::new(198, 19, 1, 2);
                let routing = crate::tun::Routing::UePolicy {
                    addresses: crate::tun::Addresses::ipv4(ue),
                    table: 29102,
                    priority: 15102,
                };
                let tun = data_path
                    .create_tun(TunConfig::new("oxg2", routing))
                    .unwrap();
                data_path
                    .shortcut(tun.index(), &Shortcut::one(local, teid, remote, None))
                    .unwrap();
                let output = std::process::Command::new("ip")
                    .args(["link", "set", "oxg2", "down"])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                data_path.core.tables.write().unwrap().after_lookup = Duration::from_millis(300);
                let server = SocketAddrV4::new([203, 0, 113, 1].into(), 9000);
                let inner = ip::udp(server, SocketAddrV4::new(ue, 9), &[1; 1200]);
                let g_pdu = Packet::g_pdu(teid, inner.unwrap()).encode().unwrap();
                peer.send_to(&g_pdu, local).unwrap();
                // A thread found the TUN, and waits to write to it.
                std::thread::sleep(Duration::from_millis(100));
                data_path.remove_tun(tun.index());
                std::thread::sleep(Duration::from_millis(500));
                let stats = data_path.stats();
                assert_eq!(stats.downlink_packets, 0, "{stats:?}");
                assert_eq!(stats.downlink_drops, 0, "{stats:?}");
                // Otherwise the thread looked for the TUN too late, which is
                // another case.
                assert_eq!(stats.downlink_left, 0, "{stats:?}");
            });
        });
    }

    // 10 ms at most for any number of sends: the thread must also read its
    // downlink.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_full_socket_holds_up_the_sends_for_a_bounded_time() {
        crate::bounded(|| {
            namespace(
                "link add d0 type dummy
                 addr add 10.98.0.1/24 dev d0
                 link set d0 up",
            );
            // A queue that sends nothing, so the socket stays full.
            let output = std::process::Command::new("tc")
                .args("qdisc add dev d0 root tbf rate 1kbit burst 1600 limit 1000000".split(' '))
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let socket = std::net::UdpSocket::bind("10.98.0.1:2152").unwrap();
            socket.set_nonblocking(true).unwrap();
            reuse::set_int(&socket, libc::SOL_SOCKET, libc::SO_SNDBUF, 4096).unwrap();
            let cut = vec![0x30; 32 * 1000];
            let to = "10.98.0.2:2152".parse().unwrap();
            let messages: Vec<Message> = (0..32)
                .map(|index| Message {
                    room: None,
                    start: index * 1000,
                    length: 1000,
                    segment: 0,
                    count: 1,
                    class: 0,
                    endpoint: 0,
                    to,
                })
                .collect();
            let started = std::time::Instant::now();
            let (went, lost) = send(
                socket.as_raw_fd(),
                &[],
                &cut,
                &messages,
                &mut SendBuffers::default(),
                &mut Waits::default(),
            );
            let took = started.elapsed();
            assert_eq!(went + lost, 32);
            assert!(lost > 0, "{went} went");
            assert!(took < Duration::from_millis(50), "{took:?}");
        });
    }

    // 10 ms for all TUNs of a round, and no wait in the next rounds. The queue
    // sends 125 octets per second, so a wait until it has room would take
    // seconds. The bounds of the test are between the two.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_full_socket_holds_up_the_sends_of_a_round_for_a_bounded_time() {
        crate::bounded(|| {
            namespace(
                "link add d0 type dummy
                 addr add 10.98.0.1/24 dev d0
                 link set d0 up",
            );
            // A queue that sends nothing, so the socket stays full.
            let output = std::process::Command::new("tc")
                .args("qdisc add dev d0 root tbf rate 1kbit burst 1600 limit 1000000".split(' '))
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let socket = std::net::UdpSocket::bind("10.98.0.1:2152").unwrap();
            socket.set_nonblocking(true).unwrap();
            reuse::set_int(&socket, libc::SOL_SOCKET, libc::SO_SNDBUF, 4096).unwrap();
            let cut = vec![0x30; 4 * 1000];
            let to = "10.98.0.2:2152".parse().unwrap();
            let messages: Vec<Message> = (0..4)
                .map(|index| Message {
                    room: None,
                    start: index * 1000,
                    length: 1000,
                    segment: 0,
                    count: 1,
                    class: 0,
                    endpoint: 0,
                    to,
                })
                .collect();
            let (mut buffers, mut waits) = (SendBuffers::default(), Waits::default());
            let started = std::time::Instant::now();
            // Eight TUNs in one round: only the first send waits.
            for _ in 0..8 {
                send(
                    socket.as_raw_fd(),
                    &[],
                    &cut,
                    &messages,
                    &mut buffers,
                    &mut waits,
                );
            }
            let took = started.elapsed();
            assert!(took < Duration::from_secs(1), "{took:?}");
            assert_eq!(waits.stalled, [socket.as_raw_fd()]);
            // The next rounds do not wait, even if a round could take an hour.
            for _ in 0..3 {
                waits.until = Some(std::time::Instant::now() + Duration::from_secs(3600));
                let started = std::time::Instant::now();
                for _ in 0..8 {
                    send(
                        socket.as_raw_fd(),
                        &[],
                        &cut,
                        &messages,
                        &mut buffers,
                        &mut waits,
                    );
                }
                let took = started.elapsed();
                assert!(took < Duration::from_secs(1), "{took:?}");
                assert_eq!(waits.stalled, [socket.as_raw_fd()]);
            }
        });
    }

    // The threads do not block the signals of the program.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_signal_during_a_wait_loses_no_g_pdu() {
        extern "C" fn nothing(_: libc::c_int) {}
        crate::bounded(|| {
            namespace(
                "link add d0 type dummy
                 addr add 10.98.0.1/24 dev d0
                 link set d0 up",
            );
            // The queue takes about 1 ms for each G-PDU.
            let output = std::process::Command::new("tc")
                .args("qdisc add dev d0 root tbf rate 8mbit burst 1600 limit 1000000".split(' '))
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let socket = std::net::UdpSocket::bind("10.98.0.1:2152").unwrap();
            socket.set_nonblocking(true).unwrap();
            reuse::set_int(&socket, libc::SOL_SOCKET, libc::SO_SNDBUF, 4096).unwrap();
            // SAFETY: a handler that does nothing, for a signal that no other
            // test uses.
            unsafe {
                libc::signal(
                    libc::SIGUSR2,
                    nothing as extern "C" fn(libc::c_int) as usize,
                )
            };
            // SAFETY: a call without an argument.
            let sender = unsafe { libc::pthread_self() };
            let sent = std::sync::atomic::AtomicBool::new(false);
            let (went, lost) = std::thread::scope(|scope| {
                scope.spawn(|| {
                    while !sent.load(Ordering::Relaxed) {
                        // SAFETY: the scope ends after this thread, in the
                        // thread that gets the signal.
                        unsafe { libc::pthread_kill(sender, libc::SIGUSR2) };
                        std::thread::sleep(Duration::from_micros(100));
                    }
                });
                let cut = vec![0x30; 32 * 1000];
                let messages: Vec<Message> = (0..32)
                    .map(|index| Message {
                        room: None,
                        start: index * 1000,
                        length: 1000,
                        segment: 0,
                        count: 1,
                        class: 0,
                        endpoint: 0,
                        to: "10.98.0.2:2152".parse().unwrap(),
                    })
                    .collect();
                let mut waits = Waits {
                    until: Some(std::time::Instant::now() + Duration::from_secs(10)),
                    ..Waits::default()
                };
                let buffers = &mut SendBuffers::default();
                let result = send(
                    socket.as_raw_fd(),
                    &[],
                    &cut,
                    &messages,
                    buffers,
                    &mut waits,
                );
                sent.store(true, Ordering::Relaxed);
                result
            });
            assert_eq!((went, lost), (32, 0));
        });
    }

    // 500 random sends of 1 to 32 messages, to three peers of both IP versions.
    // Each keeps its address, order, octets and ECN field, whatever the last
    // send left in the buffers.
    #[test]
    fn each_message_goes_as_it_is_whatever_the_sends_before_it() {
        crate::bounded(|| {
            let bind = |address: &str| {
                let socket = std::net::UdpSocket::bind(address).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                reuse::set_int(&socket, libc::SOL_SOCKET, libc::SO_RCVBUF, 1 << 20).unwrap();
                crate::datagram::receive_options(&socket, address.starts_with('[')).unwrap();
                socket
            };
            let peers = [bind("127.0.0.1:0"), bind("127.0.0.1:0"), bind("[::1]:0")];
            let mut batches = [Batch::new(), Batch::new(), Batch::new()];
            // One socket for both families, as an endpoint of [::] has.
            let socket = std::net::UdpSocket::bind("[::]:0").unwrap();
            let to = peers.each_ref().map(|peer| match peer.local_addr() {
                Ok(SocketAddr::V4(peer)) => {
                    SocketAddr::from((peer.ip().to_ipv6_mapped(), peer.port()))
                }
                peer => peer.unwrap(),
            });
            let mut state = 0x9e37_79b9u32;
            let mut random = |below: usize| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as usize % below
            };
            let (mut buffers, mut waits) = (SendBuffers::default(), Waits::default());
            for round in 0..500 {
                let (mut rooms, mut cut, mut messages) = (Vec::new(), Vec::new(), Vec::new());
                let mut expected = [const { Vec::new() }; 3];
                let mut peer = 0;
                for _ in 0..1 + random(32) {
                    // Runs of one peer, as those of a tunnel.
                    if random(4) == 0 {
                        peer = random(3);
                    }
                    let (segment, last) = (1 + random(200), 1 + random(200));
                    let (count, ecn) = (1 + random(3), random(4) as u8);
                    let length = (count - 1) * segment + last.min(segment);
                    let octets: Vec<u8> = (0..length).map(|_| random(256) as u8).collect();
                    for g_pdu in octets.chunks(segment) {
                        expected[peer].push((g_pdu.to_vec(), ecn));
                    }
                    let start = random(20);
                    let room = random(2) == 0;
                    let start = if room {
                        rooms.push([vec![0xee; start], octets].concat());
                        start
                    } else {
                        cut.extend_from_slice(&octets);
                        cut.len() - length
                    };
                    messages.push(Message {
                        room: room.then(|| rooms.len() - 1),
                        start,
                        length,
                        segment: if count > 1 { segment as u16 } else { 0 },
                        count,
                        class: ecn,
                        endpoint: 0,
                        to: to[peer],
                    });
                }
                let total = messages.iter().map(|message| message.count).sum();
                let sent = send(
                    socket.as_raw_fd(),
                    &rooms,
                    &cut,
                    &messages,
                    &mut buffers,
                    &mut waits,
                );
                assert_eq!(sent, (total, 0), "round {round}");
                for ((peer, batch), expected) in peers.iter().zip(&mut batches).zip(expected) {
                    let mut received = Vec::new();
                    while received.len() < expected.len() {
                        // Loopback may deliver them a moment later.
                        let mut octet = [0];
                        peer.peek(&mut octet).unwrap_or_else(|error| {
                            let (have, all) = (received.len(), expected.len());
                            panic!("round {round}: {have} of {all}: {error}")
                        });
                        batch.read_now(peer.as_raw_fd()).unwrap();
                        for (datagram, _, ecn) in batch.datagrams() {
                            received.push((datagram.to_vec(), ecn));
                        }
                    }
                    assert_eq!(received, expected, "round {round}");
                }
            }
        });
    }

    // As on a route with IPsec, where Linux refuses `UDP_SEGMENT` with EIO.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn g_pdus_that_linux_refuses_to_send_together_go_one_by_one() {
        crate::bounded(|| {
            namespace(
                "link add d0 type dummy
                 addr add 10.99.0.1/24 dev d0
                 link set d0 up
                 xfrm state add src 10.99.0.1 dst 10.99.0.2 proto esp spi 0x101 mode transport enc cbc(aes) 0x11111111111111111111111111111111 auth hmac(sha1) 0x2222222222222222222222222222222222222222
                 xfrm policy add src 10.99.0.1 dst 10.99.0.2 dir out tmpl proto esp mode transport",
            );
            let socket = std::net::UdpSocket::bind("10.99.0.1:2152").unwrap();
            let cut = vec![0x30; 300];
            let together = Message {
                room: None,
                start: 0,
                length: cut.len(),
                segment: 100,
                count: 3,
                class: 0,
                endpoint: 0,
                to: "10.99.0.2:2152".parse().unwrap(),
            };
            let sent = send(
                socket.as_raw_fd(),
                &[],
                &cut,
                &[together],
                &mut SendBuffers::default(),
                &mut Waits::default(),
            );
            assert_eq!(sent, (3, 0));
        });
    }

    // Compared with [`Shortcut::target`], on the packets that also test the
    // eBPF programs.
    #[test]
    fn each_uplink_packet_goes_in_the_g_pdu_of_its_target() {
        use crate::shortcut::corpus::{TEIDS, corpus};
        for (list, (shortcut, packets)) in corpus(32).iter().enumerate() {
            let carried = Carried::new(shortcut, false, |_| Ok((0, false))).unwrap();
            for packet in packets {
                let found = carried.uplink(packet).map(|uplink| {
                    let g_pdu = Packet::decode(&uplink.header[..uplink.length]).unwrap();
                    (g_pdu.teid, g_pdu.qfi(), uplink.to)
                });
                let expected = match shortcut.target(packet) {
                    Target::Tunnel { index, qfi } => {
                        Some((TEIDS[index], qfi, shortcut.tunnels[index].remote.address))
                    }
                    Target::Discard => None,
                };
                assert_eq!(found, expected, "list {list}, packet {packet:02x?}");
            }
        }
    }

    // Compared with [`Shortcut::target_frame`], on the frames that also test
    // the eBPF programs.
    #[test]
    fn each_uplink_frame_goes_in_the_g_pdu_of_its_target() {
        use crate::shortcut::corpus::{TEIDS, frame_corpus};
        for (list, (shortcut, frames)) in frame_corpus().iter().enumerate() {
            let carried = Carried::new(shortcut, true, |_| Ok((0, false))).unwrap();
            for frame in frames {
                let found = carried.uplink(frame).map(|uplink| {
                    let g_pdu = Packet::decode(&uplink.header[..uplink.length]).unwrap();
                    (g_pdu.teid, g_pdu.qfi(), uplink.to)
                });
                let expected = match shortcut.target_frame(frame) {
                    Target::Tunnel { index, qfi } => {
                        Some((TEIDS[index], qfi, shortcut.tunnels[index].remote.address))
                    }
                    Target::Discard => None,
                };
                assert_eq!(found, expected, "list {list}, frame {frame:02x?}");
            }
        }
    }

    // From 34 octets, whatever the first octets and the outer ECN field are.
    #[test]
    fn the_data_path_carries_a_frame_as_decap_does() {
        let carried = |frame: Vec<u8>, outer: u8| {
            let datagram = Packet::downlink(0x1001, 9, frame).encode().unwrap();
            carried_downlink(&datagram, outer, true, false)
        };
        // An Echo Reply in Ethernet, and a frame that looks like IPv4 without ECN,
        // in a G-PDU marked as congested.
        let mut frame = [&[2, 0, 0, 0, 0, 1][..], &[2, 0, 0, 0, 0, 2], &[0x08, 0x00]].concat();
        frame.extend(ipv4(1, 0));
        assert_eq!(carried(frame.clone(), 0), Some((0x1001, 16)));
        let ce = [&[0x45, 0][..], &frame[2..]].concat();
        assert_eq!(carried(ce, crate::datagram::CE), Some((0x1001, 16)));
        assert_eq!(carried(frame[..34].to_vec(), 0), Some((0x1001, 16)));
        assert_eq!(carried(frame[..33].to_vec(), 0), None);
    }

    fn ipv4(protocol: u8, kind: u8) -> Vec<u8> {
        let from = SocketAddrV4::new([198, 18, 0, 1].into(), 9);
        let to = SocketAddrV4::new([10, 45, 0, 2].into(), 4000);
        let mut packet = ip::udp(from, to, b"data").unwrap();
        packet[9] = protocol;
        packet[20] = kind;
        packet
    }

    fn ipv6(next: u8, kind: u8) -> Vec<u8> {
        let mut packet = vec![0x60, 0, 0, 0, 0, 8, next, 64];
        packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet.extend_from_slice(&[kind, 0, 0, 0, 0, 0, 0, 0]);
        packet
    }

    // What the reader gets of a packet that a thread leaves.
    fn left(vnet: [u8; offload::VNET], packet: &[u8]) -> Vec<Vec<u8>> {
        let room = [&[0; HEADER][..], &vnet, packet].concat();
        let (reader, mut packets) = channel::channel(8);
        let (mut cut, mut lengths) = (Vec::new(), Vec::new());
        let counters = Counters::default();
        leave(
            &reader,
            &room,
            packet.len(),
            &mut cut,
            &mut lengths,
            &counters,
        );
        std::iter::from_fn(|| packets.try_recv().ok()).collect()
    }

    #[test]
    fn each_packet_that_a_thread_leaves_has_the_tag_of_the_joined_one() {
        let mut joined = ip::header([10, 45, 0, 2].into(), [192, 0, 2, 1].into(), 6, 2520);
        joined.extend_from_slice(&[0x13, 0x88, 0, 9, 0, 0, 0, 1, 0, 0, 0, 1]);
        joined.extend_from_slice(&[0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0]);
        joined.extend((0..2500).map(|octet| octet as u8));
        // Of TCP over IPv4, without its checksum. The offsets of a
        // `virtio_net_hdr` count the tag.
        let vnet = |tag: u16| {
            let mut vnet = [1; offload::VNET];
            for (at, word) in [(2, tag + 40), (4, 1000), (6, tag + 20), (8, 16)] {
                vnet[at..at + 2].copy_from_slice(&u16::to_ne_bytes(word));
            }
            vnet
        };
        let tag = [0, 1, 5, 0];
        let packets = left(vnet(0), &joined);
        assert_eq!(packets.len(), 3);
        let tagged = |packet: &Vec<u8>| [&tag[..], packet].concat();
        let expected: Vec<_> = packets.iter().map(tagged).collect();
        assert_eq!(left(vnet(4), &tagged(&joined)), expected);
        // The first octets of a TAP's frame can look like a tag.
        let frame = [&[2, 0, 0, 0, 0, 1][..], &[7; 60]].concat();
        assert_eq!(left([0; offload::VNET], &frame), [frame]);
    }

    // Each thread reads its share of 100 flows late, and an End Marker waits for
    // the others. One flow has more than the 128 datagrams of a round of
    // `downlink`. Without a right to more, a socket holds about 400.
    #[test]
    fn a_drain_waits_for_every_thread_and_for_the_end_markers() {
        crate::bounded(|| {
            runtime().block_on(async {
                let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                for thread in &data_path.core.threads {
                    thread.send(Command::Pause(Duration::from_millis(50)));
                }
                let ue = std::net::Ipv4Addr::new(198, 19, 1, 4);
                let send = |packet: OwnedPacket| {
                    peer.send_to(&packet.encode().unwrap(), local).unwrap();
                };
                for index in 0..300u16 {
                    let port = if index < 100 { index } else { 0 };
                    send(Packet::g_pdu(teid, tcp(1000 + port, ue, index)));
                }
                send(Packet::end_marker(teid));
                let reader = tokio::spawn(async move {
                    let (mut g_pdus, mut last) = (0, None);
                    while let Some(message) = received.recv().await {
                        last = Some(message.packet.message_type);
                        g_pdus += u64::from(last == Some(crate::MessageType::G_PDU));
                    }
                    (g_pdus, last)
                });
                gnb.drain().await;
                gnb.remove_ue(1);
                let stats = gnb.stats();
                gnb.shutdown().await.unwrap();
                drop(gnb);
                let (g_pdus, last) = reader.await.unwrap();
                assert_eq!(stats.unknown_teid_g_pdus, 0);
                assert_eq!(stats.ignored_messages, 0, "the End Marker had no tunnel");
                assert_eq!(g_pdus + stats.queue_full_drops, 300);
                assert_eq!(last, Some(crate::MessageType::END_MARKER));
            });
        });
    }

    // Before that, no other socket can have its address (`SO_REUSEPORT`).
    #[test]
    fn an_endpoint_is_shared_once_a_data_path_reads_it() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (gnb, _received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let local = gnb.local_addr().unwrap();
            let refused = reuse::member(local).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::AddrInUse);
            let data_path = DataPath::new().unwrap();
            data_path.add_endpoint(&gnb).unwrap();
            reuse::member(local).unwrap();
        });
    }

    // And they do not count as failed.
    #[test]
    fn the_threads_of_a_data_path_that_cannot_start_end() {
        let tables = Arc::new(RwLock::new(Tables::default()));
        let counters = Arc::new(Counters::default());
        REFUSE_THREAD.set(Some(2));
        let started = spawn(3, &tables, &counters, &Arc::default());
        REFUSE_THREAD.set(None);
        assert!(started.is_err());
        // No thread holds them.
        assert_eq!(Arc::strong_count(&tables), 1);
        assert_eq!(Arc::strong_count(&counters), 1);
        assert_eq!(counters.threads_ended.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn an_endpoint_that_a_data_path_fails_to_read_is_not_shared() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (gnb, _received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let local = gnb.local_addr().unwrap();
            let data_path = DataPath::new().unwrap();
            REFUSE_SOCKETS.set(true);
            let refused = data_path.add_endpoint(&gnb);
            REFUSE_SOCKETS.set(false);
            assert!(refused.is_err());
            let refused = reuse::member(local).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::AddrInUse);
            // It is shared once a data path reads it.
            data_path.add_endpoint(&gnb).unwrap();
            reuse::member(local).unwrap();
        });
    }

    // A child process has copies of all descriptors until it runs its program:
    // here for 50 ms, those of the sockets of the former threads among them.
    #[test]
    fn an_endpoint_joins_again_while_a_child_process_starts() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (gnb, mut received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let local = gnb.local_addr().unwrap();
            let remote = RemoteTunnel::new("127.0.0.1:9".parse().unwrap(), 0x2001);
            let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
            let former = DataPath::new().unwrap();
            former.add_endpoint(&gnb).unwrap();
            // SAFETY: the child only makes system calls that are safe after a fork.
            let child = unsafe { libc::fork() };
            if child == 0 {
                unsafe {
                    libc::usleep(50_000);
                    libc::_exit(0);
                }
            }
            assert!(child > 0);
            drop(former);
            let data_path = DataPath::new().unwrap();
            data_path.add_endpoint(&gnb).unwrap();
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            for port in 0..64 {
                let server = SocketAddrV4::new([192, 0, 2, 1].into(), 1000 + port);
                let ue = SocketAddrV4::new([198, 51, 100, 7].into(), 9);
                let packet = ip::udp(server, ue, b"data").unwrap();
                let g_pdu = Packet::g_pdu(teid, packet).encode().unwrap();
                peer.send_to(&g_pdu, local).unwrap();
            }
            let mut arrived = 0;
            let second = Duration::from_secs(1);
            while arrived < 64 && tokio::time::timeout(second, received.recv()).await.is_ok() {
                arrived += 1;
            }
            // SAFETY: the child of this test, which nothing else waits for.
            unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
            assert_eq!(arrived, 64);
        });
    }

    // Packets that the threads hold do not count as drops, and the address is
    // free once the endpoint is gone.
    #[test]
    fn an_endpoint_that_shuts_down_leaves_its_address() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (gnb, received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let local = gnb.local_addr().unwrap();
            let data_path = DataPath::new().unwrap();
            data_path.add_endpoint(&gnb).unwrap();
            gnb.shutdown().await.unwrap();
            drop((gnb, received));
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while std::net::UdpSocket::bind(local).is_err() {
                // A G-PDU for each thread, which closes its socket.
                for teid in 0..2 * data_path.threads() as u32 {
                    let g_pdu = Packet::g_pdu(teid, b"late".to_vec());
                    let _ = peer.send_to(&g_pdu.encode().unwrap(), local);
                }
                assert!(std::time::Instant::now() < deadline, "{local} still bound");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let stats = data_path.stats();
            assert_eq!(
                (stats.downlink_drops, stats.threads_ended),
                (0, 0),
                "{stats:?}"
            );
        });
    }

    // For example after a timeout of the program.
    #[test]
    fn a_shutdown_after_a_dropped_one_waits_for_the_threads_too() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (gnb, _received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let data_path = DataPath::new().unwrap();
            data_path.add_endpoint(&gnb).unwrap();
            let pause = Duration::from_millis(500);
            for thread in &data_path.core.threads {
                thread.send(Command::Pause(pause));
            }
            let since = std::time::Instant::now();
            let first = tokio::time::timeout(Duration::from_millis(10), gnb.shutdown()).await;
            assert!(first.is_err(), "the threads are not ready");
            for _ in 0..2 {
                gnb.shutdown().await.unwrap();
                assert!(since.elapsed() >= pause, "{:?}", since.elapsed());
            }
        });
    }

    #[test]
    fn what_an_endpoint_does_not_take_is_a_downlink_drop() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (gnb, _received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let local = gnb.local_addr().unwrap();
            let data_path = DataPath::new().unwrap();
            data_path.add_endpoint(&gnb).unwrap();
            // The endpoint's task does not run before this one waits, so its queue
            // fills.
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let g_pdu = Packet::g_pdu(7, b"no tunnel".to_vec()).encode().unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while data_path.stats().downlink_drops == 0 {
                for _ in 0..1000 {
                    let _ = peer.send_to(&g_pdu, local);
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "{:?}",
                    data_path.stats()
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(data_path.stats().uplink_drops, 0);
        });
    }

    // A TUN with one queue and without offloads, as an old Linux gives.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_plain_tun_carries_both_ways() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let up = std::process::Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap();
        assert!(up.success());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (upf, _observed) =
                crate::upf_sim::UpfSimulator::bind("127.0.0.8:0".parse().unwrap())
                    .await
                    .unwrap();
            let (gnb, _received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let local = gnb.local_addr().unwrap();
            let data_path = DataPath::new().unwrap();
            data_path.add_endpoint(&gnb).unwrap();
            let remote = RemoteTunnel::new(upf.local_addr().unwrap(), 0x1001);
            let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
            upf.set_session(crate::upf_sim::Session::new(remote.teid, teid, local, 9))
                .unwrap();
            let ue = std::net::Ipv4Addr::new(198, 19, 1, 1);
            let routing = crate::tun::Routing::UePolicy {
                addresses: crate::tun::Addresses::ipv4(ue),
                table: 29100,
                priority: 15100,
            };
            REFUSE_QUEUES.set(true);
            let tun = data_path.create_tun(TunConfig::new("oxp1", routing));
            REFUSE_QUEUES.set(false);
            let tun = tun.unwrap();
            assert_eq!(tun.queues().len(), 1);
            assert!(!tun.takes_joined_udp());
            data_path
                .shortcut(tun.index(), &Shortcut::one(local, teid, remote, Some(9)))
                .unwrap();
            // The UPF's echo service reflects each datagram.
            let socket = tokio::net::UdpSocket::bind((ue, 0)).await.unwrap();
            let server = SocketAddrV4::new([203, 0, 113, 1].into(), 9000);
            for index in 0..100u16 {
                socket.send_to(&index.to_be_bytes(), server).await.unwrap();
            }
            let mut buffer = [0; 64];
            for index in 0..100u16 {
                let size = tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buffer[..size], index.to_be_bytes());
            }
            // A thread counts after its writes, so the UE can be faster.
            let counted = |stats: &DataPathStats| {
                stats.uplink_packets >= 100 && stats.downlink_packets >= 100
            };
            let mut stats = data_path.stats();
            for _ in 0..100 {
                if counted(&stats) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
                stats = data_path.stats();
            }
            assert!(counted(&stats), "{stats:?}");
            data_path.remove_tun(tun.index());
            tun.close().unwrap();
        });
    }

    #[test]
    fn a_thread_that_ends_is_counted_and_its_datagrams_go_to_the_endpoint() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (gnb, mut received) = crate::Endpoint::bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let local = gnb.local_addr().unwrap();
            let data_path = DataPath::new().unwrap();
            data_path.add_endpoint(&gnb).unwrap();
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let remote = crate::RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
            let teids: Vec<u32> = (1..=8)
                .map(|session| gnb.install(1, session, remote, None, Payload::Ip).unwrap())
                .collect();
            // The first thread, whose socket closes as it ends.
            data_path.core.threads[0].send(Command::Fail);
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while data_path.stats().threads_ended == 0 {
                assert!(std::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            for teid in &teids {
                let g_pdu = Packet::g_pdu(*teid, b"after".to_vec());
                peer.send_to(&g_pdu.encode().unwrap(), local).unwrap();
            }
            for _ in &teids {
                let message = tokio::time::timeout(Duration::from_secs(3), received.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(message.packet.payload, b"after");
            }
            let stats = data_path.stats();
            assert_eq!(stats.threads_ended, 1);
            // The endpoint's socket took them, and no thread left them.
            assert_eq!(stats.downlink_left, 0, "{stats:?}");
        });
    }

    // Without an error, the datagrams of this socket would wait there for ever.
    #[test]
    fn an_endpoint_whose_socket_a_thread_cannot_read_is_refused() {
        crate::bounded(|| {
            runtime().block_on(async {
                let address = "127.0.0.1:0".parse().unwrap();
                let (gnb, _received) = Endpoint::bind(address).await.unwrap();
                let (upf, _observed) = Endpoint::bind(address).await.unwrap();
                let data_path = DataPath::new().unwrap();
                data_path.core.threads[0].send(Command::RefuseWatch);
                let error = data_path.add_endpoint(&gnb).unwrap_err();
                assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
                // The endpoint gets its datagrams again, and can join later.
                upf.echo(gnb.local_addr().unwrap()).await.unwrap();
                data_path.add_endpoint(&gnb).unwrap();
                upf.echo(gnb.local_addr().unwrap()).await.unwrap();
            });
        });
    }

    // Another test can start a process that still holds the former socket until
    // its program runs.
    async fn bind_again(local: SocketAddr) -> Endpoint {
        let since = std::time::Instant::now();
        loop {
            match Endpoint::bind(local).await {
                Ok((endpoint, _)) => return endpoint,
                Err(error) => assert!(since.elapsed().as_millis() < 200, "{error}"),
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    fn ue_tun(ue: u8) -> TunConfig {
        let routing = crate::tun::Routing::UePolicy {
            addresses: crate::tun::Addresses::ipv4([198, 19, 3, ue].into()),
            table: 29100 + u32::from(ue),
            priority: 15100 + u32::from(ue),
        };
        TunConfig::new(format!("oxt{ue}"), routing)
    }

    // In the network namespace of this thread.
    fn has_tun(ue: u8) -> bool {
        let name = std::ffi::CString::new(format!("oxt{ue}")).unwrap();
        // SAFETY: a C string.
        unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
    }

    // Sends one datagram through the TUN of the UE to `peer`, and one to the
    // TEID.
    async fn both_ways(ue: u8, local: SocketAddr, teid: u32, peer: &tokio::net::UdpSocket) {
        let second = Duration::from_secs(3);
        let ue = SocketAddrV4::new([198, 19, 3, ue].into(), 4000);
        let server = SocketAddrV4::new([203, 0, 113, 1].into(), 9);
        let application = tokio::net::UdpSocket::bind(ue).await.unwrap();
        application.send_to(b"up", server).await.unwrap();
        let mut buffer = [0; 64];
        let received = tokio::time::timeout(second, peer.recv(&mut buffer)).await;
        assert!(received.expect("no uplink").unwrap() > 8);
        let packet = ip::udp(server, ue, b"down").unwrap();
        let g_pdu = Packet::g_pdu(teid, packet).encode().unwrap();
        peer.send_to(&g_pdu, local).await.unwrap();
        let received = tokio::time::timeout(second, application.recv(&mut buffer)).await;
        assert_eq!(received.expect("no downlink").unwrap(), 4);
    }

    // As a thread waits for room in a full socket.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_wait_for_room_ends_when_the_socket_closes() {
        crate::bounded(|| {
            namespace(
                "link add d0 type dummy
                 addr add 10.98.0.1/24 dev d0
                 link set d0 up",
            );
            // The queue sends nothing, so the socket stays full.
            let output = std::process::Command::new("tc")
                .args("qdisc add dev d0 root tbf rate 1kbit burst 1600 limit 1000000".split(' '))
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let local = "10.98.0.1:2152".parse().unwrap();
            let member = Arc::new(reuse::member(local).unwrap());
            reuse::set_int(&*member, libc::SOL_SOCKET, libc::SO_SNDBUF, 4096).unwrap();
            let (to, length) = reuse::socket_address("10.98.0.2:2152".parse().unwrap());
            let datagram = [0u8; 1000];
            // SAFETY: a datagram and an address that outlive the call.
            while unsafe {
                libc::sendto(
                    member.as_raw_fd(),
                    datagram.as_ptr().cast(),
                    datagram.len(),
                    0,
                    (&raw const to).cast(),
                    length,
                )
            } > 0
            {}
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let other = "10.98.0.1:0".parse().unwrap();
            let (endpoint, _received) = runtime.block_on(Endpoint::bind(other)).unwrap();
            let address = Address {
                local,
                ipv6: false,
                members: vec![Arc::downgrade(&member)],
                delivery: endpoint.delivery(),
            };
            let waits = member.clone();
            let waiting = std::thread::spawn(move || {
                let mut ready = libc::pollfd {
                    fd: waits.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: one pollfd, which the call writes.
                unsafe { libc::poll(&raw mut ready, 1, 3000) }
            });
            std::thread::sleep(Duration::from_millis(100));
            assert!(!waiting.is_finished(), "the socket has room");
            let closed = std::time::Instant::now();
            address.close();
            assert_eq!(waiting.join().unwrap(), 1);
            let took = closed.elapsed();
            assert!(took < Duration::from_secs(1), "{took:?}");
        });
    }

    // Its address is free at once. A shutdown waits, but blocks no other task.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_dropped_endpoint_waits_for_no_thread() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let pause = Duration::from_secs(2);
                let peer = tokio::net::UdpSocket::bind("127.0.0.9:0").await.unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let local: SocketAddr = "127.0.0.1:2152".parse().unwrap();
                let bind = async || {
                    let gnb = bind_again(local).await;
                    gnb.install_with_teid(1, 1, 7, remote, None, Payload::Ip)
                        .unwrap();
                    gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
                    both_ways(1, local, 7, &peer).await;
                    gnb
                };
                // Another endpoint keeps the threads.
                let (kept, _received) = Endpoint::bind("127.0.0.2:0".parse().unwrap())
                    .await
                    .unwrap();
                let teid = kept.install(1, 1, remote, None, Payload::Ip).unwrap();
                kept.attach_tun(1, 1, ue_tun(2)).unwrap();
                let gnb = bind().await;
                let core = shared();
                let hold = || {
                    for thread in &core.threads {
                        thread.send(Command::Pause(pause));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                    std::time::Instant::now()
                };
                let since = hold();
                drop(gnb);
                // The endpoint's tasks end as the runtime runs.
                tokio::time::sleep(Duration::from_millis(10)).await;
                let gnb = bind_again(local).await;
                // `drop` waits for the RTNL lock of Linux, which others can hold.
                assert!(since.elapsed() < pause * 3 / 4, "{:?}", since.elapsed());
                drop(gnb);
                tokio::time::sleep(Duration::from_millis(10)).await;

                let gnb = bind().await;
                let since = hold();
                let mut turns = 0;
                let turn = async {
                    loop {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                        turns += 1;
                    }
                };
                tokio::select! {
                    stopped = gnb.shutdown() => stopped.unwrap(),
                    () = turn => {}
                }
                assert!(since.elapsed() >= pause / 2, "{:?}", since.elapsed());
                assert!(turns > 10, "{turns}");
                drop(gnb);
                bind().await;
                both_ways(2, kept.local_addr().unwrap(), teid, &peer).await;
            });
        });
    }

    // All endpoints of the process lose their TUNs. The next TUNs use new
    // threads.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn the_tuns_close_where_a_thread_ends_and_the_next_have_new_threads() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let peer = tokio::net::UdpSocket::bind("127.0.0.9:0").await.unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let mut endpoints = Vec::new();
                for ue in 1..=2u8 {
                    let address = SocketAddr::from(([127, 0, 0, ue], 0));
                    let (gnb, received) = Endpoint::bind(address).await.unwrap();
                    let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                    gnb.attach_tun(1, 1, ue_tun(ue)).unwrap();
                    both_ways(ue, gnb.local_addr().unwrap(), teid, &peer).await;
                    endpoints.push((ue, gnb, teid, received));
                }
                let core = shared();
                core.threads[0].send(Command::Fail);
                for (ue, ..) in &endpoints {
                    let closed = async {
                        while has_tun(*ue) {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    };
                    let closed = tokio::time::timeout(Duration::from_secs(3), closed).await;
                    closed.expect("the TUN is open");
                }
                for (ue, gnb, teid, received) in &mut endpoints {
                    // Its tunnel is there, without a TUN.
                    let local = gnb.local_addr().unwrap();
                    let g_pdu = Packet::g_pdu(*teid, b"none".to_vec()).encode().unwrap();
                    peer.send_to(&g_pdu, local).await.unwrap();
                    let message = tokio::time::timeout(Duration::from_secs(3), received.recv());
                    assert_eq!(message.await.unwrap().unwrap().packet.payload, b"none");
                    gnb.attach_tun(1, 1, ue_tun(*ue)).unwrap();
                    both_ways(*ue, local, *teid, &peer).await;
                }
                assert!(!Arc::ptr_eq(&core, &shared()));
            });
        });
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_plain_tun_of_an_endpoint_carries_both_ways() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let peer = tokio::net::UdpSocket::bind("127.0.0.9:0").await.unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                REFUSE_QUEUES.set(true);
                let attached = gnb.attach_tun(1, 1, ue_tun(1));
                REFUSE_QUEUES.set(false);
                attached.unwrap();
                let core = shared();
                // The threads' sockets, and one queue.
                assert_eq!(
                    core.descriptors.load(Ordering::Relaxed),
                    core.threads.len() + 1
                );
                both_ways(1, gnb.local_addr().unwrap(), teid, &peer).await;
            });
        });
    }

    // No TUN is left, and no thread reads the endpoint, so its address is not
    // shared.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn an_attach_that_fails_leaves_nothing() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let local = gnb.local_addr().unwrap();
                let peer = tokio::net::UdpSocket::bind("127.0.0.9:0").await.unwrap();
                let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
                let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                let sockets = || {
                    REFUSE_SOCKETS.set(true);
                    let refused = gnb.attach_tun(1, 1, ue_tun(1));
                    REFUSE_SOCKETS.set(false);
                    refused
                };
                let thread = || {
                    REFUSE_THREAD.set(Some(2));
                    let refused = gnb.attach_tun(1, 1, ue_tun(1));
                    REFUSE_THREAD.set(None);
                    refused
                };
                let mtu = || gnb.attach_tun(1, 1, ue_tun(1).with_mtu(60));
                let tunnel = || gnb.attach_tun(1, 2, ue_tun(1));
                let attaches: [&dyn Fn() -> io::Result<u32>; 4] =
                    [&sockets, &thread, &mtu, &tunnel];
                for (case, attach) in attaches.iter().enumerate() {
                    let error = attach().unwrap_err();
                    crate::tun::wait_removed(Duration::from_secs(3));
                    assert!(!has_tun(1), "{case}: {error}");
                    let process = lock(&PROCESS).upgrade();
                    assert!(process.is_none(), "{case}: threads of {error}");
                    let shares = reuse::member(local);
                    assert!(shares.is_err(), "{case}: the address is shared");
                    // The endpoint goes on without a TUN.
                    let g_pdu = Packet::g_pdu(teid, b"none".to_vec()).encode().unwrap();
                    peer.send_to(&g_pdu, local).await.unwrap();
                    let message = tokio::time::timeout(Duration::from_secs(3), received.recv());
                    assert_eq!(message.await.unwrap().unwrap().packet.payload, b"none");
                }
                gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
                both_ways(1, local, teid, &peer).await;
            });
        });
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    // Whether the TUN of UE `ue` is still there after 300 ms.
    async fn stays(ue: u8) -> bool {
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            if !has_tun(ue) {
                return false;
            }
        }
        true
    }

    // The data path that the endpoints share.
    fn shared() -> Arc<Core> {
        lock(&PROCESS).upgrade().expect("the process has threads")
    }

    // A TUN that the program attaches again, on new threads, stays.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn two_threads_that_end_close_the_tuns_once() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            runtime().block_on(async {
                let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 0x3001);
                let address = "127.0.0.1:0".parse().unwrap();
                let (gnb, _received) = Endpoint::bind(address).await.unwrap();
                gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
                let core = shared();
                core.threads[1].send(Command::Pause(Duration::from_millis(100)));
                core.threads[1].send(Command::Fail);
                core.threads[0].send(Command::Fail);
                while has_tun(1) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                // Until the second thread has failed too.
                std::thread::sleep(Duration::from_millis(200));
                gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
                assert!(!shared().faulted());
                assert!(stays(1).await, "the TUN on the new threads closed");
            });
        });
    }

    // Whether the call still waits.
    async fn waits(endpoint: &Endpoint) -> bool {
        let short = Duration::from_millis(100);
        (tokio::time::timeout(short, endpoint.data_path_ended()).await).is_err()
    }

    // The TUN is closed when the call returns, so the program can attach it again
    // at once.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn an_endpoint_returns_why_its_threads_ended() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 0x3001);
                let address = "127.0.0.1:0".parse().unwrap();
                let (gnb, _received) = Endpoint::bind(address).await.unwrap();
                gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                for round in 0..10 {
                    gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
                    assert!(round > 0 || waits(&gnb).await, "nothing failed");
                    shared().threads[0].send(Command::Fail);
                    // The failure comes during the call, or before it.
                    let ended = if round % 2 == 0 {
                        gnb.data_path_ended().await
                    } else {
                        while has_tun(1) {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        let gnb = gnb.clone();
                        let ended = async move { gnb.data_path_ended().await };
                        tokio::spawn(ended).await.unwrap()
                    };
                    let error = ended.expect_err("a thread failed");
                    assert_eq!(error.to_string(), "a thread of the data path panicked");
                }
            });
        });
    }

    #[test]
    fn each_endpoint_of_a_data_path_returns_why_its_threads_ended() {
        crate::bounded(|| {
            runtime().block_on(async {
                let first = DataPath::new().unwrap();
                let mut endpoints = Vec::new();
                for host in 1..=3u8 {
                    let address = SocketAddr::from(([127, 0, 0, host], 0));
                    endpoints.push(Endpoint::bind(address).await.unwrap());
                }
                let gnbs: Vec<&Endpoint> = endpoints.iter().map(|(gnb, _)| gnb).collect();
                assert!(waits(gnbs[0]).await, "no data path yet");
                first.add_endpoint(gnbs[0]).unwrap();
                first.add_endpoint(gnbs[1]).unwrap();
                assert!(waits(gnbs[0]).await, "nothing failed");
                first.core.threads[0].send(Command::Fail);
                for gnb in &gnbs[..2] {
                    let error = gnb.data_path_ended().await.expect_err("a thread failed");
                    assert_eq!(error.to_string(), "a thread of the data path panicked");
                }
                // The socket of the failed thread would get datagrams.
                let late = first.add_endpoint(gnbs[2]).expect_err("a thread failed");
                assert_eq!(late.to_string(), "a thread of the data path ended");
                drop(first);

                let next = DataPath::new().unwrap();
                for gnb in &gnbs {
                    next.add_endpoint(gnb).unwrap();
                    assert!(waits(gnb).await, "nothing failed since");
                }
                let (stopped, ended) = tokio::join!(gnbs[0].shutdown(), gnbs[0].data_path_ended());
                stopped.unwrap();
                ended.unwrap();
                gnbs[0].data_path_ended().await.unwrap();
                assert!(waits(gnbs[1]).await, "another endpoint stopped");
            });
        });
    }

    // The next data path must not get the failure of the former one.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_thread_that_ended_closes_no_tun_of_the_next_data_path() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            runtime().block_on(async {
                let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 0x3001);
                let address = "127.0.0.1:0".parse().unwrap();
                let (gnb, _received) = Endpoint::bind(address).await.unwrap();
                gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                let first = DataPath::new().unwrap();
                first.add_endpoint(&gnb).unwrap();
                first.core.threads[0].send(Command::Fail);
                // The task that closes the TUNs does not run before the next `await`.
                while first.stats().threads_ended == 0 {
                    std::thread::sleep(Duration::from_millis(5));
                }
                drop(first);
                let next = DataPath::new().unwrap();
                next.add_endpoint(&gnb).unwrap();
                gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
                assert!(stays(1).await, "the TUN on the new threads closed");
                assert!(waits(&gnb).await, "the new threads have not failed");
            });
        });
    }

    // The attach fails, or the TUN closes with the other TUNs of the endpoint.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_tun_attached_while_a_thread_ends_does_not_stay() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 0x3001);
                let address = "127.0.0.1:0".parse().unwrap();
                let (gnb, _received) = Endpoint::bind(address).await.unwrap();
                for ran_id in [1, 2] {
                    gnb.install(ran_id, 1, remote, None, Payload::Ip).unwrap();
                }
                gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
                let core = shared();
                // The first thread fails while the attach waits for the second.
                core.threads[0].send(Command::Pause(Duration::from_millis(100)));
                core.threads[0].send(Command::Fail);
                core.threads[1].send(Command::Pause(Duration::from_millis(400)));
                let error = gnb.attach_tun(2, 1, ue_tun(2)).unwrap_err();
                assert_eq!(error.to_string(), "a thread of the data path ended");
                drop(core);
                while has_tun(1) || has_tun(2) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                gnb.attach_tun(2, 1, ue_tun(2)).unwrap();
            });
        });
    }

    // Nothing would carry a part of its packets.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_data_path_makes_no_tun_after_a_thread_ended() {
        crate::bounded(|| {
            namespace("link set lo up");
            runtime().block_on(async {
                let data_path = DataPath::new().unwrap();
                let threads = &data_path.core.threads;
                // The first thread fails while the call waits for the second.
                threads[0].send(Command::Pause(Duration::from_millis(100)));
                threads[0].send(Command::Fail);
                threads[1].send(Command::Pause(Duration::from_millis(400)));
                for _ in 0..2 {
                    let error = data_path.create_tun(ue_tun(1)).unwrap_err();
                    assert_eq!(error.to_string(), "a thread of the data path ended");
                    // Until the paused thread leaves it.
                    while has_tun(1) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            });
        });
    }

    // As above, for the first TUN of an endpoint: the failed thread never had
    // its socket.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_first_tun_attached_while_a_thread_ends_does_not_stay() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            runtime().block_on(async {
                let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 0x3001);
                let mut endpoints = Vec::new();
                for ue in 1..=2u8 {
                    let address = SocketAddr::from(([127, 0, 0, ue], 0));
                    let (gnb, received) = Endpoint::bind(address).await.unwrap();
                    gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                    endpoints.push((gnb, received));
                }
                endpoints[0].0.attach_tun(1, 1, ue_tun(1)).unwrap();
                let core = shared();
                core.threads[0].send(Command::Pause(Duration::from_millis(100)));
                core.threads[0].send(Command::Fail);
                let _ = endpoints[1].0.attach_tun(1, 1, ue_tun(2));
                assert!(core.faulted());
                drop(core);
                while has_tun(1) || has_tun(2) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                endpoints[1].0.attach_tun(1, 1, ue_tun(2)).unwrap();
            });
        });
    }

    // The program drops the data path whose thread failed, and adds the endpoint
    // to another one.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn an_endpoint_with_a_tun_joins_the_next_data_path_after_a_fault() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            runtime().block_on(async {
                let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 0x3001);
                let address = "127.0.0.1:0".parse().unwrap();
                let (gnb, _received) = Endpoint::bind(address).await.unwrap();
                gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
                let first = DataPath::new().unwrap();
                first.add_endpoint(&gnb).unwrap();
                gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
                first.core.threads[0].send(Command::Fail);
                while has_tun(1) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                drop(first);
                let next = DataPath::new().unwrap();
                next.add_endpoint(&gnb).unwrap();
                gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
            });
        });
    }

    // The failed thread still closes its TUNs, and the next `attach_tun` works.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_thread_ends_after_the_runtime_of_attach_tun() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            let home = runtime();
            let bound = Endpoint::bind("127.0.0.1:0".parse().unwrap());
            let (gnb, _received) = home.block_on(bound).unwrap();
            let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 0x3001);
            for ran_id in [1, 2] {
                gnb.install(ran_id, 1, remote, None, Payload::Ip).unwrap();
            }
            let other = runtime();
            other.block_on(async { gnb.attach_tun(1, 1, ue_tun(1)).unwrap() });
            drop(other);
            shared().threads[0].send(Command::Fail);
            home.block_on(async {
                while has_tun(1) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                gnb.attach_tun(2, 1, ue_tun(2)).unwrap();
            });
        });
    }

    // Even if the first `attach_tun` was called there. A thread would keep the
    // namespace alive.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn the_threads_are_in_no_namespace_of_a_ue() {
        let _one = lock(&SHARED);
        crate::bounded(|| {
            namespace("link set lo up");
            let own = || std::fs::File::open("/proc/thread-self/ns/net").unwrap();
            let home = own();
            runtime().block_on(async {
                let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 0x3001);
                let address = "127.0.0.1:0".parse().unwrap();
                let (gnb, _received) = Endpoint::bind(address).await.unwrap();
                for ran_id in [1, 2] {
                    gnb.install(ran_id, 1, remote, None, Payload::Ip).unwrap();
                }
                namespace("link set lo up");
                let of_ue = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
                gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
                // SAFETY: setns only changes this thread's namespace.
                let status = unsafe { libc::setns(home.as_raw_fd(), libc::CLONE_NEWNET) };
                assert_eq!(status, 0, "{}", io::Error::last_os_error());
                gnb.attach_tun(2, 1, ue_tun(2)).unwrap();
                gnb.remove(1, 1);
                crate::tun::wait_removed(Duration::from_secs(3));
                let holders: Vec<String> = std::fs::read_dir("/proc/self/task")
                    .unwrap()
                    .map(|task| task.unwrap().path())
                    .filter(|task| {
                        std::fs::read_link(task.join("ns/net")).is_ok_and(|its| its == of_ue)
                    })
                    .map(|task| std::fs::read_to_string(task.join("comm")).unwrap())
                    .collect();
                assert!(holders.is_empty(), "in the UE's namespace: {holders:?}");
            });
        });
    }

    // As the endpoint does (RFC 6040 §4.2): ECT(1) goes to an ECT(0) packet,
    // and congestion to a packet that supports ECN. A packet without ECN goes
    // to the endpoint, which drops it.
    #[test]
    fn the_data_path_passes_the_outer_ecn_field_down() {
        let inner = |ecn: u8| {
            let mut packet = ipv4(17, 0);
            packet[1] = ecn;
            Packet::downlink(0x1001, 9, packet).encode().unwrap()
        };
        for (outer, ecn, left) in [(0b01, 0b10, 0b01), (0b01, 0b01, 0b01), (0b10, 0b01, 0b01)] {
            let mut datagram = inner(ecn);
            assert!(mark(&mut datagram, outer));
            assert_eq!(datagram[16 + 1], left, "outer {outer:02b}, inner {ecn:02b}");
        }
        for ecn in [0b01, 0b10] {
            let mut datagram = inner(ecn);
            assert!(mark(&mut datagram, crate::datagram::CE));
            assert_eq!(datagram[16 + 1], crate::datagram::CE);
        }
        assert!(!mark(&mut inner(0), crate::datagram::CE));
    }

    #[test]
    fn a_short_container_must_fit_the_fields_it_announces() {
        let mut bytes = Packet::downlink(1, 9, ipv4(17, 0)).encode().unwrap();
        for flags in 0..=u8::MAX {
            for octet in 0..=u8::MAX {
                bytes[13] = flags;
                bytes[14] = octet;
                let parsed = Packet::decode(&bytes);
                let where_payload = parsed.as_ref().ok().map(|p| bytes.len() - p.payload.len());
                assert_eq!(payload(&bytes), where_payload, "{flags:02x} {octet:02x}");
                let carried = carried_downlink(&bytes, 0, false, false);
                if flags >> 4 > 1 {
                    // A future type stays with the endpoint, byte for byte.
                    assert_eq!(carried, None);
                    assert_eq!(parsed.unwrap().encode().unwrap(), bytes);
                } else {
                    assert_eq!(carried, where_payload.map(|start| (1, start)));
                }
            }
        }
    }

    #[test]
    fn the_data_path_leaves_what_the_programs_leave() {
        let carried = |packet: OwnedPacket, outer: u8| {
            carried_downlink(&packet.encode().unwrap(), outer, false, false)
        };
        let g_pdu = |inner: Vec<u8>| Packet::g_pdu(0x1001, inner);
        let n3 = |inner: Vec<u8>| Packet::downlink(0x1001, 9, inner);
        // Carried: UDP, TCP, an ICMP Echo Request and other ICMPv6, with or without
        // a PDU Session Container.
        assert_eq!(carried(g_pdu(ipv4(17, 0)), 0), Some((0x1001, 8)));
        assert_eq!(carried(n3(ipv4(17, 0)), 0), Some((0x1001, 16)));
        assert_eq!(carried(n3(ipv4(6, 0)), 0), Some((0x1001, 16)));
        assert_eq!(carried(n3(ipv4(1, 8)), 0), Some((0x1001, 16)));
        assert_eq!(carried(n3(ipv6(17, 0)), 0), Some((0x1001, 16)));
        assert_eq!(carried(n3(ipv6(58, 128)), 0), Some((0x1001, 16)));
        assert_eq!(carried(n3(ipv6(44, 17)), 0), Some((0x1001, 16)));
        // ECT(0) under CE: carried, the mark passed down.
        let mut ect = ipv4(17, 0);
        ect[1] = 0b10;
        assert!(carried(n3(ect), crate::datagram::CE).is_some());
        // Left: Echo Replies, ICMP fragments, router messages, IPv6 extension
        // headers, packets without ECN in a congested G-PDU, packets that are not
        // IP, other messages, and wrong lengths.
        assert_eq!(carried(n3(ipv4(1, 0)), 0), None);
        let mut fragment = ipv4(1, 8);
        fragment[6] = 0x20;
        assert_eq!(carried(n3(fragment), 0), None);
        for kind in [129, 133, 134] {
            assert_eq!(carried(n3(ipv6(58, kind)), 0), None);
        }
        for next in [0, 43, 60] {
            assert_eq!(carried(n3(ipv6(next, 0)), 0), None);
        }
        assert_eq!(carried(n3(ipv6(44, 58)), 0), None);
        assert_eq!(carried(n3(ipv6(44, 43)), 0), None);
        assert_eq!(carried(n3(ipv4(17, 0)), crate::datagram::CE), None);
        assert_eq!(carried(n3(vec![0x12; 30]), 0), None);
        assert_eq!(carried(Packet::echo_request(1), 0), None);
        let mut long = n3(ipv4(17, 0)).encode().unwrap();
        long.push(0);
        assert_eq!(carried_downlink(&long, 0, false, false), None);
        // Only a header, whose flags announce optional fields.
        for frames in [false, true] {
            assert_eq!(
                carried_downlink(&[0x32, 0xff, 0, 0, 0, 0, 0, 1], 0, frames, false),
                None
            );
        }
    }
}
