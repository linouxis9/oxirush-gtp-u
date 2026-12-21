//! The data path in userspace: threads that carry the packets of a tunnel
//! between its TUN and N3 without the program's tasks, as the eBPF fast
//! path does in the kernel.
//!
//! [`DataPath`] knows nothing of a UE or of a program's steps: the program
//! drives it with what it gave its endpoints, as it drives
//! [`ebpf::FastPath`](crate::ebpf::FastPath), with the same calls.
//! [`DataPath::add_endpoint`] has its threads read an endpoint's address
//! beside it, [`DataPath::create_tun`] makes a TUN that its threads read,
//! [`DataPath::shortcut`] gives a TUN tunnels of an endpoint and the
//! classes of its uplink among them, [`DataPath::end_shortcut`] leaves the
//! TUN to its reader again, and
//! [`DataPath::remove_tun`] takes the TUN off before it closes.
//!
//! ```no_run
//! use oxirush_gtp_u::data_path::DataPath;
//! use oxirush_gtp_u::shortcut::Shortcut;
//! use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
//! use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> std::io::Result<()> {
//! let local = "192.0.2.1:2152".parse().unwrap();
//! let (gnb, _received) = Endpoint::bind(local).await?;
//! let data_path = DataPath::new()?;
//! data_path.add_endpoint(&gnb)?;
//!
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
//! // When the tunnel goes: its short-cut and its TUN first
//! data_path.end_shortcut(tun.index());
//! data_path.remove_tun(tun.index());
//! tun.close()?;
//! gnb.remove(1, 5);
//! # Ok(())
//! # }
//! ```
//!
//! # The threads
//!
//! A data path has a thread for each CPU that the process may run on, eight
//! at most. Each thread has a socket of each endpoint's address, which
//! joins the endpoint's own (`SO_REUSEPORT`), and a queue of each TUN (a
//! TUN of several queues, `IFF_MULTI_QUEUE`), and carries both ways: what
//! its socket receives to its queue of the TUN, and what its queues give to
//! its socket. A program on the sockets of each address picks the socket of
//! each datagram: the endpoint's for a message other than a G-PDU, an End
//! Marker or a Tunnel Status, and for those the socket of a thread. The
//! G-PDU of a tunnel of IP ([`Payload::Ip`](crate::Payload)) whose packet
//! is plain IPv4 or IPv6 goes by the packet's flow, so that the flows of
//! one tunnel share the threads: a TCP segment or a UDP datagram by its
//! addresses and ports, any other packet and every fragment by its
//! addresses alone, as Linux picks the queue of a TUN that the same UE's
//! uplink goes out of, so that both ways order a flow alike. The fragments
//! of a datagram keep to one thread. A UDP flow is not kept in one order
//! where its packets go both ways of the hash: between a datagram that
//! came in fragments and one that came whole, and, in IPv6, between a
//! datagram with an extension header and one without. The G-PDU of a
//! tunnel of Ethernet goes so by the flow of its frame's packet, behind
//! the Ethernet header or one VLAN tag: a frame keeps its order with the
//! other frames of its packet's flow, not with every frame of its tunnel.
//! Every other G-PDU, an End Marker and a Tunnel Status go by their TEID,
//! in their order: those of an Unstructured tunnel, a frame that is not
//! IPv4 or IPv6 behind one tag at most or that ends before its packet's
//! ports, a G-PDU with a sequence number or with an extension header other
//! than one of 4 octets, and every G-PDU of an endpoint that has more than
//! 200 tunnels that do not carry IP. A thread passes what it leaves of
//! them to the endpoint through one queue. An End Marker waits until each other thread
//! has carried what its socket held when it came, 100 ms at most, so that
//! it comes after the G-PDUs of its tunnel, short-cut or not. Linux hands a
//! flow's uplink to the queue that its downlink came to, so both ways of a
//! flow keep to one thread. Each queue of a TUN is a descriptor: a process
//! that makes many TUNs raises its limit of open files.
//!
//! A TAP of an Ethernet session
//! ([`Routing::UeEthernet`](crate::tun::Routing::UeEthernet)) has a queue
//! for each thread too, but no offloads: Linux cuts what it sends into
//! frames before a thread reads them, and a thread writes each frame of the
//! downlink alone, where it joins the TCP segments and UDP datagrams of a
//! TUN's flow. It still reads and sends 32 at a time.
//!
//! # What it leaves
//!
//! It leaves what the eBPF programs leave, the same way. To the endpoint,
//! whose receiver gets them: messages other than G-PDUs, G-PDUs on a TEID
//! that no TUN short-cuts, with extension headers other than one PDU
//! Session Container, or whose length is not their datagram's, and inner
//! packets that are neither IPv4 nor IPv6, ICMP and ICMPv6 Echo Replies,
//! every fragment of an ICMP or ICMPv6 message, ICMPv6 Router Solicitations
//! and Advertisements, and an IPv6 packet with an extension header, or a
//! fragment of one that begins with an extension header. A G-PDU marked
//! Congestion Experienced passes the mark down to an inner packet that is
//! ECN-capable, and one of ECT(1) makes an ECT(0) packet ECT(1) (RFC 6040
//! §4.2); a Not-ECT packet under CE goes to the endpoint, which drops it. To the TUN's reader
//! ([`TunPort::recv`]): every packet of a TUN that short-cuts no tunnel.
//! Unlike the programs, it carries a packet of any length, and classes
//! every uplink packet itself, with [`Shortcut::target`], or
//! [`Shortcut::target_frame`] for a TAP's frame, however many tunnels and
//! filters its short-cut has.
//!
//! Into a TAP it carries the frame of a G-PDU of 34 octets or more, an
//! Ethernet and an IPv4 header, as `decap` does, and leaves a shorter one
//! to the endpoint. A frame has no ECN field: it goes into the TAP as it
//! came under any outer field, and its uplink G-PDU is Not-ECT.

use std::collections::HashMap;
use std::io;
use std::mem::size_of;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak, mpsc};
use std::thread::JoinHandle;

use tokio::sync::{Notify, mpsc as channel};
use tracing::{debug, error, warn};

mod numbers;
mod offload;

use numbers::Numbers;

use crate::datagram::{Batch, reuse};
use crate::endpoint::{Delivery, Left};
use crate::path::lock;
use crate::shortcut::{Shortcut, Target};
use crate::tap::{Disposition, Reason};
use crate::tun::{TunConfig, TunPort, Versions};
use crate::{Endpoint, Packet};

/// The threads of a data path at most.
const THREADS: usize = 8;
/// The packets of a TUN that its reader can lag behind before more are
/// dropped.
const LEFT: usize = 1024;
/// Packets a thread reads from a queue in a row.
const BURST: usize = 32;

/// How long `create_tun` waits for the threads to take the TUN's queues,
/// at most.
const TAKEN: std::time::Duration = std::time::Duration::from_secs(1);

/// How long an End Marker waits for the other threads to carry what they
/// read before it, at most.
const DRAIN: std::time::Duration = std::time::Duration::from_millis(100);
/// The End Markers of an endpoint that a thread holds for its next round, at
/// most.
const NEXT: usize = 1024;
/// The room of a packet of a TUN, and of the GTP-U header in front of it.
const ROOM: usize = 65536;
const HEADER: usize = 16;

/// Counters of a data path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DataPathStats {
    /// Packets of TUNs that the threads sent as G-PDUs.
    pub uplink_packets: u64,
    /// G-PDUs whose packets the threads wrote to TUNs.
    pub downlink_packets: u64,
    /// Packets of TUNs that the threads left to the TUNs' readers, but for
    /// those dropped (`uplink_drops`).
    pub uplink_left: u64,
    /// Datagrams that the threads left to the endpoints, but for those
    /// dropped (`downlink_drops`).
    pub downlink_left: u64,
    /// Packets that Linux gave the threads joined (TSO, USO), which they
    /// cut.
    pub uplink_joined: u64,
    /// Packets that the threads wrote to TUNs joined, as Linux's GRO joins
    /// them.
    pub downlink_joined: u64,
    /// Uplink packets that the threads dropped: a socket did not take
    /// them, or the TUN's reader that they were left to was that far
    /// behind.
    pub uplink_drops: u64,
    /// Uplink packets that the threads discarded, as their short-cut's
    /// [`Target::Discard`] has them; a packet that Linux joined counts as
    /// those it stands for.
    pub uplink_discards: u64,
    /// Downlink packets that the threads dropped: a TUN did not take them,
    /// or the endpoint that they were left to was that far behind. A packet
    /// of a TUN that went meanwhile is none, and nor is one of a TUN that
    /// `remove_tun` or `end_shortcut` took off the data path meanwhile.
    pub downlink_drops: u64,
    /// Threads that ended before the data path, by a fault that the log
    /// names. The endpoints then get every datagram, but the queues of the
    /// TUNs that such a thread read are no longer read.
    pub threads_ended: u64,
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
    /// The rounds of End Markers, for the tests.
    #[cfg(test)]
    rounds: AtomicU64,
}

fn add(counter: &AtomicU64, count: u64) {
    if count > 0 {
        counter.fetch_add(count, Ordering::Relaxed);
    }
}

/// Where the threads send an uplink packet of a target: a tunnel, with a
/// QFI or none.
#[derive(Clone, Copy)]
struct Uplink {
    /// The tunnel's GTP-U header, whose length is that of a header alone.
    header: [u8; HEADER],
    length: usize,
    to: SocketAddr,
}

/// What a short-cut TUN carries, as the threads read it. A short-cut is
/// replaced whole: the threads read one for a burst of packets.
struct Carried {
    endpoint: usize,
    shortcut: Shortcut,
    /// Whether the TUN is a TAP, whose packets are Ethernet frames.
    frames: bool,
    /// The G-PDU of each target of the short-cut that is a tunnel.
    targets: Vec<(Target, Uplink)>,
    /// Whether the TUN is one of `Endpoint::attach_tun`.
    attached: bool,
}

/// Whose TUN it is, which decides what the threads do with the packets that
/// the eBPF programs do not carry.
#[derive(Clone)]
enum Owner {
    /// The program that called [`DataPath::create_tun`]: its reader gets
    /// them, and the endpoint gets those of the downlink.
    Program(channel::Sender<Vec<u8>>),
    /// An endpoint that called `attach_tun`: the threads carry them.
    Endpoint(Arc<Delivery>),
}

impl Carried {
    /// What the threads read of `shortcut`, which
    /// [`Shortcut::check`] accepted, of the endpoint `endpoint`, which is
    /// IPv6 for `ipv6`, through a TAP for `frames`.
    fn new(endpoint: usize, ipv6: bool, shortcut: &Shortcut, frames: bool) -> io::Result<Self> {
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
                to: crate::path::destination(ipv6, remote.address),
            };
            targets.push((*target, uplink));
        }
        Ok(Self {
            endpoint,
            shortcut: shortcut.clone(),
            frames,
            targets,
            attached: false,
        })
    }

    /// Where uplink IP packet `packet`, or the TAP's frame, goes: `None` to
    /// be discarded.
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

/// What the threads read for each packet.
#[derive(Default)]
struct Tables {
    /// The TUN of each endpoint's TEID.
    downlinks: Numbers<(usize, u32), u32>,
    /// What each short-cut TUN carries.
    uplinks: Numbers<u32, Arc<Carried>>,
    /// How long a thread waits between its lookups of a read and its
    /// writes, which a test makes.
    #[cfg(test)]
    after_lookup: std::time::Duration,
}

enum Command {
    Socket {
        endpoint: usize,
        member: Member,
    },
    /// Drop the socket of an endpoint, then the sender.
    Leave(usize, channel::Sender<std::convert::Infallible>),
    Tun {
        id: u32,
        queue: RawFd,
        /// Whether the thread reads the queue.
        read: bool,
        port: TunPort,
        owner: Owner,
        /// Told when the thread has the queue, or that it cannot.
        taken: mpsc::Sender<io::Result<()>>,
    },
    RemoveTun(u32),
    /// Carry what the socket of `endpoint` holds, then take one from
    /// `waits` and wake `home`: an End Marker of another thread waits for
    /// it.
    Drain {
        endpoint: usize,
        waits: Arc<AtomicUsize>,
        home: Arc<OwnedFd>,
    },
    Stop,
    /// A fault of the thread, which a test makes.
    #[cfg(test)]
    Fail,
    /// A pause of the thread, which a test makes.
    #[cfg(test)]
    Pause(std::time::Duration),
}

struct Thread {
    commands: mpsc::Sender<Command>,
    wake: Arc<OwnedFd>,
    handle: Option<JoinHandle<()>>,
}

/// A thread stops and ends with its handle: also one that a data path
/// that failed to start had started.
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

/// An endpoint that the threads read beside it.
struct Address {
    local: SocketAddr,
    ipv6: bool,
    /// The sockets of the threads, while they hold them: one each, or one
    /// for all.
    members: Vec<Weak<OwnedFd>>,
    steering: Arc<reuse::Steering>,
}

/// The userspace data path of a gNB's or an eNB's tunnels. Dropping it
/// stops its threads; its TUNs then leave every packet to their readers no
/// longer: remove them first. The threads go on while an endpoint has a TUN
/// of [`Endpoint::attach_tun`] on them.
pub struct DataPath {
    core: Arc<Core>,
}

/// The data path of the endpoints whose program has none of its own, while
/// one of them has a TUN of `attach_tun`.
static PROCESS: Mutex<Weak<Core>> = Mutex::new(Weak::new());

/// Held by each unit test with a TUN of `attach_tun`: they share the
/// threads, which one of them has fail.
#[cfg(test)]
pub(crate) static SHARED: Mutex<()> = Mutex::new(());

/// Ends (`None`) once the threads have left an endpoint: nothing is sent.
pub(crate) type Released = channel::Receiver<std::convert::Infallible>;

/// The data path that the endpoints of the process share: started by the
/// first that needs it, and anew after one of its threads ended.
///
/// The threads start in the network namespace of `endpoint`, which its
/// socket keeps already, and not in the caller's, which may be a UE's: a
/// namespace lasts as long as a thread in it.
pub(crate) fn process(endpoint: &Endpoint) -> io::Result<Arc<Core>> {
    let mut process = lock(&PROCESS);
    if let Some(core) = process.upgrade().filter(|core| !core.faulted()) {
        return Ok(core);
    }
    let mut core = reuse::beside(endpoint.socket(), Core::new)?;
    // They end by themselves once the last endpoint of the process that has
    // or had a TUN is gone (`Drop for Core`), each after the event that it
    // handles: that endpoint waits for none.
    for thread in &mut core.threads {
        thread.handle = None;
    }
    let core = Arc::new(core);
    *process = Arc::downgrade(&core);
    Ok(core)
}

/// The threads of a data path and what they read, which a [`DataPath`] and
/// the endpoints with TUNs of `attach_tun` hold.
pub(crate) struct Core {
    threads: Vec<Thread>,
    tables: Arc<RwLock<Tables>>,
    /// Whether a TUN had to be plain, which the log said.
    plain: std::sync::atomic::AtomicBool,
    counters: Arc<Counters>,
    /// The endpoints. The place of one that left is free.
    addresses: Mutex<Vec<Option<Address>>>,
    /// The TUNs of `DataPath::create_tun`, with their numbers, by index.
    tuns: Mutex<HashMap<u32, (u32, TunPort)>>,
    /// The number of the next TUN. The threads know a TUN by its number:
    /// two network namespaces can have a TUN of the same index.
    next: AtomicU32,
    /// The descriptors of the queues of the TUNs of `attach_tun`, and of the
    /// threads' sockets.
    descriptors: AtomicUsize,
}

impl Core {
    fn new() -> io::Result<Self> {
        let count = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(THREADS);
        let tables = Arc::new(RwLock::new(Tables::default()));
        let counters = Arc::new(Counters::default());
        let threads = spawn(count, &tables, &counters)?;
        Ok(Self {
            threads,
            tables,
            plain: std::sync::atomic::AtomicBool::default(),
            counters,
            addresses: Mutex::default(),
            tuns: Mutex::default(),
            next: AtomicU32::new(1),
            descriptors: AtomicUsize::new(0),
        })
    }

    /// Whether a thread ended by a fault.
    fn faulted(&self) -> bool {
        self.counters.threads_ended.load(Ordering::Relaxed) > 0
    }

    fn tables(&self) -> std::sync::RwLockWriteGuard<'_, Tables> {
        self.tables.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Have the threads read the address of `endpoint` beside it, which
    /// they then know by the number returned. A thread that ends by a fault
    /// tells `fault`.
    pub(crate) fn join(&self, endpoint: &Endpoint, fault: &Arc<Notify>) -> io::Result<usize> {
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
        // The threads' sockets closed: no other socket joins the endpoint's.
        let sockets = joined.inspect_err(|_| {
            if let Err(error) = endpoint.share(false) {
                warn!("endpoint {local}: {error}");
            }
        })?;
        let mut addresses = lock(&self.addresses);
        let free = addresses.iter().position(Option::is_none);
        let index = free.unwrap_or_else(|| {
            addresses.push(None);
            addresses.len() - 1
        });
        self.descriptors.fetch_add(count, Ordering::Relaxed);
        let delivery = endpoint.delivery();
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
                    steering: endpoint.steering(),
                    fault: fault.clone(),
                },
            });
        }
        addresses[index] = Some(Address {
            local,
            ipv6: local.is_ipv6(),
            members: sockets.iter().map(Arc::downgrade).collect(),
            steering: endpoint.steering(),
        });
        Ok(index)
    }

    /// Have the threads read endpoint `endpoint` no longer. It waits for no
    /// thread: what it returns ends once each thread has left the endpoint.
    ///
    /// Until then a thread may be in a system call that it began before, or
    /// have datagrams and packets that it read:
    ///
    /// - The system call goes on with the socket or the queue that it has,
    ///   and the address stays in use until it ends. So a G-PDU goes out
    ///   late at most, and never from an address that another socket has.
    /// - Its next sends and reads find an eventfd in the socket's place
    ///   ([`Address::close`]). Its next writes go into the TUN that closed,
    ///   which has no route any more, or fail once Linux deleted it. Both
    ///   descriptors are the thread's until it handles [`Command::Leave`]
    ///   and [`Command::RemoveTun`], so no other file gets their numbers.
    /// - A datagram that it read finds no TUN: the tables have none of the
    ///   endpoint, and a TUN of an endpoint that takes the place is unknown
    ///   to the thread until it handles the commands, in their order. TUNs
    ///   never share a number.
    pub(crate) fn leave(&self, endpoint: usize) -> Option<Released> {
        let mut addresses = lock(&self.addresses);
        let address = addresses.get_mut(endpoint)?.take()?;
        let mut tables = self.tables();
        tables.downlinks.retain(|(of, _), _| *of != endpoint);
        tables
            .uplinks
            .retain(|_, carried| carried.endpoint != endpoint);
        drop(tables);
        address.stop();
        address.close();
        self.descriptors
            .fetch_sub(address.members.len(), Ordering::Relaxed);
        let (held, released) = channel::channel(1);
        // Before the place is free for another endpoint.
        for thread in &self.threads {
            thread.send(Command::Leave(endpoint, held.clone()));
        }
        Some(released)
    }

    /// Make a TUN of `queues` queues with offloads, or of one queue without
    /// them where Linux refuses that, and where its reader gets packets.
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
            // A Linux without IFF_MULTI_QUEUE, IFF_VNET_HDR or
            // TUNSETOFFLOAD: a TUN of one queue, plain.
            Err(error) if crate::tun::refused(&error) => {
                if !self.plain.swap(true, Ordering::Relaxed) {
                    warn!(
                        "TUNs of the data path: {error}; a TUN has one queue and no offloads, \
                         which one thread reads"
                    );
                }
                create(config, 1, false)
            }
            result => result,
        }
    }

    /// The turn of thread `at` for the sockets or the queues of number
    /// `number`: where there is one alone, it goes to another thread for
    /// each number.
    fn turn(&self, at: usize, number: usize) -> usize {
        let threads = self.threads.len();
        (at + threads - number % threads) % threads
    }

    /// Give the threads TUN `port` of number `id`. Every thread writes the
    /// downlink of the TUN to a queue, and the thread of each queue reads
    /// it: the first thread is another one for each TUN, so that the TUNs
    /// of one queue spread over the threads. It returns once every thread
    /// has its queue.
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
        // A thread that ended drops its commands, and with them its sender.
        drop(taken);
        let until = std::time::Instant::now() + TAKEN;
        for _ in &self.threads {
            let left = until.saturating_duration_since(std::time::Instant::now());
            match has.recv_timeout(left) {
                Ok(taken) => taken?,
                Err(_) => break,
            }
        }
        Ok(())
    }

    /// Take TUN `id` off the threads.
    fn take_back(&self, id: u32) {
        forget(&mut self.tables(), id);
        for thread in &self.threads {
            thread.send(Command::RemoveTun(id));
        }
    }

    /// Make a TUN of endpoint `endpoint`, whose uplink goes as `shortcut`
    /// says from the first packet, and return it with its number.
    pub(crate) fn attach(
        &self,
        endpoint: usize,
        config: TunConfig,
        shortcut: &Shortcut,
        delivery: Arc<Delivery>,
    ) -> io::Result<(u32, TunPort)> {
        if self.faulted() {
            return Err(io::Error::other("a thread of the data path ended"));
        }
        let ipv6 = lock(&self.addresses)
            .get(endpoint)
            .and_then(Option::as_ref)
            .is_some_and(|address| address.ipv6);
        let frames = matches!(config.routing, crate::tun::Routing::UeEthernet { .. });
        let mut carried = Carried::new(endpoint, ipv6, shortcut, frames)?;
        carried.attached = true;
        let (port, _) = self.device(config, self.descriptors_of_next())?;
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.descriptors
            .fetch_add(port.queues().len(), Ordering::Relaxed);
        self.tables().uplinks.insert(id, Arc::new(carried));
        let given = self.give(id, &port, &Owner::Endpoint(delivery));
        given.inspect_err(|_| self.detach(id, &port))?;
        Ok((id, port))
    }

    /// Take TUN `port` of `attach`, of number `id`, off the threads.
    pub(crate) fn detach(&self, id: u32, port: &TunPort) {
        self.descriptors
            .fetch_sub(port.queues().len(), Ordering::Relaxed);
        self.take_back(id);
    }

    /// The queues of the next TUN of `attach_tun`, or the threads' sockets of
    /// the next endpoint: one for each thread, or one alone where the queues
    /// and the sockets would take more than a quarter of the descriptors that
    /// the process may open.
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

    /// Replace the short-cuts of TUNs of `attach_tun` of endpoint
    /// `endpoint`, and the TUN that each local TEID of `downlinks` goes to,
    /// all at once.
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
            match Carried::new(endpoint, ipv6, &shortcut, old.frames) {
                Ok(mut carried) => {
                    carried.attached = true;
                    *old = Arc::new(carried);
                }
                Err(error) => warn!("TUN of the data path: {error}"),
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
    /// Start the threads of a data path: one for each CPU that the process
    /// may run on, eight at most.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            core: Arc::new(Core::new()?),
        })
    }

    /// The data path's threads.
    pub fn threads(&self) -> usize {
        self.core.threads.len()
    }

    /// Have the threads read the address of `endpoint` beside it: the
    /// G-PDUs of the tunnels that TUNs short-cut go to them, and they hand
    /// the endpoint what they leave.
    ///
    /// The endpoint's socket takes `SO_REUSEPORT`, and each thread binds its
    /// address again. Another process of the same user can then bind that
    /// address and port, take a share of its datagrams, and replace the
    /// program that picks their socket. An endpoint without a data path has
    /// no `SO_REUSEPORT`.
    ///
    /// # Errors
    ///
    /// [`AlreadyExists`](io::ErrorKind::AlreadyExists) for an address that
    /// the data path reads already, and the error of a socket that Linux
    /// refused.
    pub fn add_endpoint(&self, endpoint: &Endpoint) -> io::Result<()> {
        let local = endpoint.local_addr()?;
        let known =
            (lock(&self.core.addresses).iter().flatten()).any(|address| address.local == local);
        if known {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("the data path reads {local} already"),
            ));
        }
        endpoint.join(&self.core)
    }

    /// Make a TUN as [`TunPort::create`] does, which the threads read: a
    /// queue each. Its reader gets what they leave. A TAP
    /// ([`Routing::UeEthernet`](crate::tun::Routing::UeEthernet)) has no
    /// offloads: Linux cuts what it sends into frames before the threads
    /// read them, and the threads write each frame alone.
    ///
    /// # Errors
    ///
    /// As [`TunPort::create`].
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    pub fn create_tun(&self, config: TunConfig) -> io::Result<TunPort> {
        let (port, left) = self.core.device(config, self.core.threads.len())?;
        let id = self.core.next.fetch_add(1, Ordering::Relaxed);
        // None leaves to the endpoint a G-PDU of a short-cut that comes at
        // once.
        let given = self.core.give(id, &port, &Owner::Program(left));
        given.inspect_err(|_| self.core.take_back(id))?;
        lock(&self.core.tuns).insert(port.index(), (id, port.clone()));
        Ok(port)
    }

    /// Carry what [`Shortcut`] `shortcut` says through TUN `tun`, which
    /// the data path made: the downlink of each of its tunnels into the
    /// TUN, and each uplink packet of the TUN as [`Shortcut::target`]
    /// classes it, or each frame of a TAP as [`Shortcut::target_frame`]
    /// does. A packet discarded so is counted in
    /// [`DataPathStats::uplink_discards`].
    ///
    /// It replaces at once all that the TUN carried: a packet goes as the
    /// former short-cut says or as this one does, never by a mix of the
    /// two. A TUN that had one of the tunnels goes back to its reader
    /// whole, and the TUN's tunnels that `shortcut` leaves out go back to
    /// the endpoint. Call it again after an `install` that changes a
    /// tunnel's remote end, at each change of the UE's QoS rules or TFTs,
    /// and [`end_shortcut`](Self::end_shortcut) before the endpoint
    /// removes the tunnels.
    ///
    /// # Errors
    ///
    /// On an error the tunnels go to the endpoint, and `tun` to its reader.
    ///
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): `shortcut` has no
    ///   tunnel, a target of no tunnel, or a QFI above 63.
    /// - [`NotFound`](io::ErrorKind::NotFound): the data path did not make
    ///   `tun` or removed it, or does not read the endpoint at `local`.
    pub fn shortcut(&self, tun: u32, shortcut: &Shortcut) -> io::Result<()> {
        let made = (lock(&self.core.tuns).get(&tun)).map(|(id, port)| (*id, port.frames()));
        let carried = self.carried(tun, made.map(|(_, frames)| frames), shortcut);
        let mut tables = self.core.tables();
        let Some((id, _)) = made else {
            return carried.map(drop);
        };
        forget(&mut tables, id);
        let carried = carried?;
        let endpoint = carried.endpoint;
        for tunnel in &carried.shortcut.tunnels {
            let teid = (endpoint, tunnel.local_teid);
            // A TUN of `attach_tun` keeps its uplink.
            if let Some(&other) = tables.downlinks.get(&teid)
                && !(tables.uplinks.get(&other)).is_some_and(|other| other.attached)
            {
                forget(&mut tables, other);
            }
        }
        for tunnel in &carried.shortcut.tunnels {
            tables.downlinks.insert((endpoint, tunnel.local_teid), id);
        }
        tables.uplinks.insert(id, Arc::new(carried));
        Ok(())
    }

    /// What the threads are to read of `shortcut` through TUN `tun`, a TAP
    /// for `frames`, or no TUN of the data path for `None`.
    fn carried(&self, tun: u32, frames: Option<bool>, shortcut: &Shortcut) -> io::Result<Carried> {
        shortcut.check()?;
        let Some(frames) = frames else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("the data path has no TUN {tun}"),
            ));
        };
        let (endpoint, ipv6) = lock(&self.core.addresses)
            .iter()
            .enumerate()
            .find_map(|(index, address)| {
                let address = address.as_ref()?;
                (address.local == shortcut.local).then_some((index, address.ipv6))
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("the data path does not read {}", shortcut.local),
                )
            })?;
        Carried::new(endpoint, ipv6, shortcut, frames)
    }

    /// Leave the packets of TUN `tun` to its reader, until a short-cut.
    pub fn end_shortcut(&self, tun: u32) {
        let id = lock(&self.core.tuns).get(&tun).map(|(id, _)| *id);
        if let Some(id) = id {
            forget(&mut self.core.tables(), id);
        }
    }

    /// Take TUN `tun` off the data path, before it closes: Linux may give
    /// its index to another one.
    pub fn remove_tun(&self, tun: u32) {
        let removed = lock(&self.core.tuns).remove(&tun);
        if let Some((id, _)) = removed {
            self.core.take_back(id);
        }
    }

    /// The data path's counters.
    pub fn stats(&self) -> DataPathStats {
        let c = &self.core.counters;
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
        }
    }
}

impl Address {
    /// Give the endpoint's socket every datagram.
    fn stop(&self) {
        if let Some(member) = self.members.iter().find_map(Weak::upgrade)
            && let Err(error) = self.steering.stop(&*member)
        {
            warn!("data path of {}: {error}", self.local);
        }
    }

    /// Close the threads' sockets. Their descriptors stay the threads'
    /// until they drop them: each becomes one of an eventfd, which has
    /// nothing to read and takes no message. A system call that a thread is
    /// in keeps the socket until it ends, and a wait for room ends now.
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
        // The endpoints' sockets get every datagram again before the
        // threads' sockets close. What waited for a thread is lost, and an
        // End Marker that comes now can overtake the G-PDUs of its tunnel
        // that a thread holds: keeping their order would have the endpoint
        // wait for the threads, which it reads beside.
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

/// Leave TUN `tun` to its reader, and its tunnels to the endpoint.
fn forget(tables: &mut Tables, tun: u32) {
    let Some(carried) = tables.uplinks.remove(&tun) else {
        return;
    };
    for tunnel in &carried.shortcut.tunnels {
        let at = (carried.endpoint, tunnel.local_teid);
        if tables.downlinks.get(&at) == Some(&tun) {
            tables.downlinks.remove(&at);
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Whether TUNs of several queues are refused, which a test makes.
    static REFUSE_QUEUES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether the sockets of the threads are refused, which a test makes.
    static REFUSE_SOCKETS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The thread that cannot start, which a test makes.
    static REFUSE_THREAD: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Start `count` threads, which read `tables` and count in `counters`.
fn spawn(
    count: usize,
    tables: &Arc<RwLock<Tables>>,
    counters: &Arc<Counters>,
) -> io::Result<Vec<Thread>> {
    let peers = Arc::new(std::sync::OnceLock::new());
    let threads = (0..count)
        .map(|index| Worker::spawn(index, tables.clone(), counters.clone(), peers.clone()))
        .collect::<io::Result<Vec<_>>>()?;
    let _ = peers.set(
        (threads.iter())
            .map(|thread| (thread.commands.clone(), thread.wake.clone()))
            .collect(),
    );
    Ok(threads)
}

/// The threads of a data path, as each sends to the others: their commands
/// and their wake.
type Peers = std::sync::OnceLock<Vec<(mpsc::Sender<Command>, Arc<OwnedFd>)>>;

/// The End Markers of an endpoint that wait for the other threads to carry
/// what they read before them. A thread has one round for an endpoint at a
/// time, however many End Markers a peer sends.
struct Round {
    endpoint: usize,
    markers: Vec<Left>,
    /// The threads that have not answered.
    waits: Arc<AtomicUsize>,
    since: std::time::Instant,
    /// The End Markers that came since, for the round after it.
    next: Vec<Left>,
}

/// A socket of a thread on the address `local`.
fn socket(local: SocketAddr) -> io::Result<OwnedFd> {
    #[cfg(test)]
    if REFUSE_SOCKETS.get() {
        return Err(io::Error::from_raw_os_error(libc::EMFILE));
    }
    let socket = reuse::member(local)?;
    crate::datagram::receive_options(&socket, local.is_ipv6())?;
    // Room for the sends of a burst of the uplink: 8 MiB where the process
    // may have it (SO_SNDBUFFORCE), else what the host allows.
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

/// An endpoint that a thread carries.
struct Member {
    socket: Arc<OwnedFd>,
    /// Whether the thread reads the socket. It sends with it in any case.
    read: bool,
    /// Whether it is the only socket of the threads for the endpoint.
    alone: bool,
    /// Where the thread sends the datagrams that it does not carry.
    left: channel::Sender<Left>,
    delivery: Arc<Delivery>,
    /// The endpoint's program.
    steering: Arc<reuse::Steering>,
    /// Told when the thread ends by a fault.
    fault: Arc<Notify>,
}

/// What a thread has: its sockets by endpoint, and its queues by TUN.
struct Worker {
    epoll: OwnedFd,
    wake: Arc<OwnedFd>,
    commands: mpsc::Receiver<Command>,
    tables: Arc<RwLock<Tables>>,
    counters: Arc<Counters>,
    sockets: Vec<Option<Member>>,
    tuns: Numbers<u32, Queue>,
    batch: Batch,
    /// The packets of a TUN that a thread read in a row, each after room
    /// for its GTP-U header.
    packets: Vec<Vec<u8>>,
    /// The G-PDUs of the packets that Linux joined, cut.
    cut: Vec<u8>,
    lengths: Vec<usize>,
    messages: Vec<Message>,
    coalescer: offload::Coalescer,
    /// The TUN of each datagram of a read, and where its packet starts.
    found: Vec<Option<(u32, usize)>>,
    /// How long the uplink sends wait for room in a full socket.
    waits: Waits,
    /// Whether the data path stopped the thread, or it has not run yet: a
    /// thread that ends otherwise is counted, and gives the endpoints
    /// every datagram.
    stopped: bool,
    index: usize,
    peers: Arc<Peers>,
    /// The rounds of End Markers that the thread waits for, the oldest
    /// first.
    rounds: Vec<Round>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        add(&self.counters.threads_ended, 1);
        // The program of a group is any socket's of it to set.
        for member in self.sockets.iter().flatten() {
            if let Err(error) = member.steering.stop(&*member.socket) {
                warn!("data path thread: {error}");
            }
            member.fault.notify_one();
        }
        error!(
            "a thread of the data path ended: the endpoints get every datagram, and the TUN \
             queues that it read are no longer read (threads_ended)"
        );
    }
}

/// A datagram, or the G-PDUs of one send (`UDP_SEGMENT`), of the uplink.
struct Message {
    /// In a room of `packets` or, for `None`, in `cut`.
    room: Option<usize>,
    start: usize,
    length: usize,
    /// The length of each G-PDU, for several.
    segment: u16,
    count: usize,
    ecn: u8,
    to: SocketAddr,
}

/// The G-PDUs that one send takes at most (`UDP_SEGMENT`).
const SEGMENTS: usize = 64;
/// The longest UDP payload.
const DATAGRAM: usize = 65507;
/// The shortest frame of a TAP's downlink that the threads carry, as
/// `decap` does: an Ethernet and an IPv4 header.
const SHORTEST_FRAME: usize = 14 + 20;

struct Queue {
    fd: RawFd,
    /// Whether each packet has a `virtio_net_hdr`.
    vnet: bool,
    /// Whether the TUN takes UDP datagrams joined.
    uso: bool,
    /// Whether the TUN is a TAP, whose packets are Ethernet frames.
    frames: bool,
    /// The IP versions of the packets that the TUN carries.
    versions: Versions,
    /// Holds the queue's descriptor open.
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
            packets: (0..BURST)
                .map(|_| vec![0; HEADER + offload::VNET + ROOM])
                .collect(),
            cut: Vec::new(),
            lengths: Vec::new(),
            messages: Vec::new(),
            coalescer: offload::Coalescer::new(),
            found: Vec::with_capacity(crate::datagram::DATAGRAMS),
            waits: Waits::default(),
            // A worker whose thread does not start did not end by a fault.
            stopped: true,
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
                warn!("data path thread: {error}");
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
                if !self.commands() {
                    return;
                }
                if token == WAKE {
                    continue;
                }
                if token & TUN != 0 {
                    self.uplink(token as u32, &mut buffers);
                } else {
                    self.downlink(token as usize);
                }
            }
            self.release();
        }
    }

    /// The milliseconds until the End Markers of the first round go without
    /// the answers that they wait for, or none (-1).
    fn timeout(&self) -> libc::c_int {
        self.rounds.first().map_or(-1, |round| {
            let left = DRAIN.saturating_sub(round.since.elapsed());
            left.as_millis().max(1) as libc::c_int
        })
    }

    /// Hand the endpoints the End Markers of the rounds that the other
    /// threads answered, and of those that waited for them long enough.
    fn release(&mut self) {
        let (mut leaving, mut drops) = (0, 0);
        let ended = |round: &mut Round| {
            round.waits.load(Ordering::Acquire) == 0 || round.since.elapsed() >= DRAIN
        };
        let ended: Vec<Round> = self.rounds.extract_if(.., ended).collect();
        for round in ended {
            if round.waits.load(Ordering::Acquire) != 0 {
                warn!(
                    "data path thread: an End Marker went after {DRAIN:?} without the \
                     answer of every other thread: it may overtake G-PDUs of its tunnel"
                );
            }
            if let Some(Some(member)) = self.sockets.get(round.endpoint) {
                for datagram in round.markers {
                    match member.left.try_send(datagram) {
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
    }

    /// Hold End Markers of `endpoint` until every other thread carried what
    /// its socket holds: in a round of their own, or in the one after that
    /// of the endpoint.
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

    /// Take the commands that wait; `false` to stop.
    fn commands(&mut self) -> bool {
        while let Ok(command) = self.commands.try_recv() {
            match command {
                Command::Socket { endpoint, member } => {
                    if member.read
                        && let Err(error) = self.watch(member.socket.as_raw_fd(), endpoint as u64)
                    {
                        warn!("data path thread: {error}");
                        continue;
                    }
                    if self.sockets.len() <= endpoint {
                        self.sockets.resize_with(endpoint + 1, || None);
                    }
                    self.sockets[endpoint] = Some(member);
                }
                Command::Leave(endpoint, _held) => {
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
                        let queue = Queue {
                            fd: queue,
                            vnet: port.offloads().is_some(),
                            uso: port.offloads().unwrap_or(false),
                            frames: port.frames(),
                            versions: port.versions(),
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
                    // What the socket held when the End Marker came, and
                    // what the thread read of it.
                    for _ in 0..16 {
                        if self.downlink(endpoint) < 4 * crate::datagram::DATAGRAMS {
                            break;
                        }
                    }
                    waits.fetch_sub(1, Ordering::AcqRel);
                    wake(&home);
                }
                Command::Stop => {
                    self.stopped = true;
                    return false;
                }
                #[cfg(test)]
                Command::Fail => panic!("a fault that a test makes"),
                #[cfg(test)]
                Command::Pause(pause) => std::thread::sleep(pause),
            }
        }
        true
    }

    fn remove_tun(&mut self, id: u32) {
        if let Some(queue) = self.tuns.remove(&id) {
            self.unwatch(queue.fd);
        }
    }

    /// Carry what the socket of `endpoint` received: how many datagrams it
    /// read.
    fn downlink(&mut self, endpoint: usize) -> usize {
        let member = self.sockets.get(endpoint).and_then(Option::as_ref);
        let Some(member) = member.filter(|member| member.read) else {
            return 0;
        };
        let fd = member.socket.as_raw_fd();
        let left = member.left.clone();
        let (mut carried, mut leaving, mut errors) = (0, 0, 0);
        let (mut gone, mut read) = (false, 0);
        // The End Markers that wait for the other threads, where others
        // read datagrams of the address.
        let mut markers = Vec::new();
        let drain = !member.alone && self.peers.get().is_some_and(|peers| peers.len() > 1);
        // The queues of TUNs that went while the thread had them.
        let mut went: Vec<RawFd> = Vec::new();
        // The queues that refused packets, each once, and how many.
        let mut refused: Vec<(RawFd, u64)> = Vec::new();
        // Whether the TUN took the last write.
        let took = std::cell::Cell::new(true);
        // The datagrams for TUNs of `attach_tun`, and one of those TUNs:
        // its endpoint counts them.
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
                // The TUN went (its device removed): its packets are no
                // drop, as those of a TUN that the thread no longer has.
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
            // The TUN of each datagram, under the lock for no longer: the
            // writes to the TUNs run Linux's receive path.
            self.found.clear();
            {
                let tables = self.tables.read().unwrap_or_else(|e| e.into_inner());
                for (datagram, _, outer) in self.batch.datagrams() {
                    self.found.push(teid(datagram).and_then(|teid| {
                        let tun = *tables.downlinks.get(&(endpoint, teid))?;
                        let queue = self.tuns.get(&tun)?;
                        if let Owner::Endpoint(_) = queue.owner {
                            return Some((tun, payload(datagram)?));
                        }
                        let (_, start) = g_pdu(datagram)?;
                        let inner = &datagram[start..];
                        (queue.versions.carry(inner) && carried_inner(inner, outer, queue.frames))
                            .then_some((tun, start))
                    }));
                }
            }
            #[cfg(test)]
            {
                // The guard goes before the wait, which a write waits for.
                let pause = self.tables.read().unwrap().after_lookup;
                std::thread::sleep(pause);
            }
            for ((datagram, from, outer), found) in self.batch.datagrams().zip(&self.found) {
                let found = found.and_then(|(tun, start)| Some((tun, self.tuns.get(&tun)?, start)));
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
                    // The datagram as it came, where the tap has the tunnel.
                    let tapped = delivery.taps(teid).then(|| datagram.to_vec());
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
                        } else if tapped.is_some() {
                            self.coalescer.alone(queue, packet, &mut write);
                        } else {
                            self.coalescer.push(queue, packet, uso, &mut write);
                        }
                        None
                    };
                    if let Some(tapped) = tapped {
                        let disposition = match dropped {
                            Some(reason) => Disposition::Discarded(reason),
                            None if !took.get() => Disposition::Discarded(Reason::TunWrite),
                            None => Disposition::Tunnel,
                        };
                        delivery.give(teid, tapped, from, disposition);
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
                        // What the thread joined of the read goes first, so
                        // that an End Marker comes after the G-PDUs of its
                        // tunnel.
                        self.coalescer.flush(&mut write);
                        // An End Marker waits for the other threads, but
                        // for one of no tunnel, which the endpoint discards.
                        if drain
                            && end_marker(datagram).is_some_and(|teid| {
                                self.sockets[endpoint]
                                    .as_ref()
                                    .is_some_and(|member| member.delivery.has_tunnel(teid))
                            })
                        {
                            markers.push((datagram.to_vec(), from, outer));
                            continue;
                        }
                        match left.try_send((datagram.to_vec(), from, outer)) {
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
            if count < crate::datagram::DATAGRAMS {
                break;
            }
        }
        // What the thread joined of the round's reads: a packet waits for
        // the round's end at most.
        self.coalescer.flush(&mut write);
        if !refused.is_empty() {
            // A TUN that the program took off the data path meanwhile, as
            // it does before it deletes it: Linux refuses its packets (EIO
            // once it sets it down), which are no drop.
            // The TUN of each queue, before the lock.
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
            // Its socket closes: the address is free once the endpoint's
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

    /// Carry what queue `tun` has.
    fn uplink(&mut self, tun: u32, buffers: &mut SendBuffers) {
        let Some(queue) = self.tuns.get(&tun) else {
            return;
        };
        let fd = queue.fd;
        // A packet without its `virtio_net_hdr` goes after a zero one.
        let vnet = if queue.vnet { 0 } else { offload::VNET };
        let mut lengths = [0usize; BURST];
        let mut count = 0;
        while count < BURST {
            let room = &mut self.packets[count][HEADER..];
            room[..vnet].fill(0);
            let room = &mut room[vnet..];
            // SAFETY: room for a packet, which the call writes.
            let read = unsafe { libc::read(fd, room.as_mut_ptr().cast(), room.len()) };
            if read <= (offload::VNET - vnet) as isize {
                let error = io::Error::last_os_error();
                if read < 0 && error.kind() != io::ErrorKind::WouldBlock {
                    // The TUN went. The program may have taken it off the
                    // data path itself.
                    let tables = self.tables.read().unwrap_or_else(|e| e.into_inner());
                    // Every thread has a queue: the reader of the first says it.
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
            if !(queue.versions).carry(&self.packets[count][HEADER + offload::VNET..][..length]) {
                continue;
            }
            lengths[count] = length;
            count += 1;
        }
        if count == 0 {
            return;
        }
        // One short-cut for the burst, whichever replaces it meanwhile.
        let carried = (self.tables.read().unwrap_or_else(|e| e.into_inner()))
            .uplinks
            .get(&tun)
            .cloned();
        let socket = carried.and_then(|carried| {
            let member = self.sockets.get(carried.endpoint)?.as_ref()?;
            Some((carried, member.socket.as_raw_fd()))
        });
        let at = HEADER + offload::VNET;
        let Some((carried, socket)) = socket else {
            self.leave(tun, &lengths[..count]);
            return;
        };
        self.cut.clear();
        self.messages.clear();
        let mut discards = 0;
        for (index, length) in lengths[..count].iter().enumerate() {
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
                    ecn,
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
                    ecn,
                    to: uplink.to,
                });
                start += length;
            }
        }
        let (sent, unsent) = send(
            socket,
            &self.packets,
            &self.cut,
            &self.messages,
            buffers,
            &mut self.waits,
        );
        add(&self.counters.uplink_packets, sent as u64);
        add(&self.counters.uplink_drops, unsent as u64);
        add(&self.counters.uplink_discards, discards as u64);
        if let Some(delivery) = self.delivery(tun) {
            add(&delivery.counters().tun_uplink_discards, discards as u64);
            add(&delivery.counters().tun_drops, unsent as u64);
        }
    }

    /// The endpoint of TUN `tun`, for a TUN of `attach_tun`.
    fn delivery(&self, tun: u32) -> Option<&Delivery> {
        match &self.tuns.get(&tun)?.owner {
            Owner::Endpoint(delivery) => Some(delivery),
            Owner::Program(_) => None,
        }
    }

    /// Leave the packets of TUN `tun` that the thread read to the TUN's
    /// reader, each that Linux joined cut.
    fn leave(&mut self, tun: u32, lengths: &[usize]) {
        // A TUN of `attach_tun` has a short-cut until it closes.
        let Some(Owner::Program(left)) = self.tuns.get(&tun).map(|queue| &queue.owner) else {
            return;
        };
        let at = HEADER + offload::VNET;
        for (room, length) in self.packets.iter().zip(lengths) {
            let vnet = offload::Vnet::read(&room[HEADER..at]);
            self.cut.clear();
            self.lengths.clear();
            offload::split(
                vnet,
                &room[at..at + length],
                0,
                &mut self.cut,
                &mut self.lengths,
            );
            let mut offset = 0;
            for length in &self.lengths {
                let packet = self.cut[offset..offset + length].to_vec();
                offset += length;
                match left.try_send(packet) {
                    Ok(()) => add(&self.counters.uplink_left, 1),
                    Err(_) => add(&self.counters.uplink_drops, 1),
                }
            }
        }
    }
}

/// How long the sends of a thread wait for room in a full socket.
#[derive(Default)]
struct Waits {
    /// When the waits of the thread's round end, once one waited: 10 ms
    /// after the first.
    until: Option<std::time::Instant>,
    /// The sockets that a wait did not free, which the sends do not wait
    /// for until one of them goes.
    stalled: Vec<RawFd>,
}

/// What `sendmmsg` reads of the messages of a send, whose room a thread
/// keeps from one send to the next. The pointers in it are those of the
/// last send.
#[derive(Default)]
struct SendBuffers {
    /// The address of each run of messages to one peer.
    names: Vec<(libc::sockaddr_storage, libc::socklen_t)>,
    parts: Vec<libc::iovec>,
    controls: Vec<[u64; 8]>,
    headers: Vec<libc::mmsghdr>,
}

/// Send `messages` with `sendmmsg`, each to its peer with its ECN field: the
/// G-PDUs that went, and those that did not. A full socket's waits end at
/// `waits.until`, and a socket that stays full through a wait is not
/// waited for again until a send goes.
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
        if message.ecn == 0 && message.segment == 0 {
            continue;
        }
        // Zeros where the macros read the length of a message to come.
        controls[index] = [0; 8];
        header.msg_control = controls[index].as_mut_ptr().cast();
        header.msg_controllen = size_of::<[u64; 8]>();
        // SAFETY: at most two control messages, of an int and of a u16,
        // which the control buffer has room for, filled as the macros lay
        // them out.
        unsafe {
            let mut used = 0;
            let mut control = libc::CMSG_FIRSTHDR(header);
            if message.ecn != 0 {
                (*control).cmsg_level = level;
                (*control).cmsg_type = kind;
                (*control).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as usize;
                libc::CMSG_DATA(control)
                    .cast::<libc::c_int>()
                    .write_unaligned(libc::c_int::from(message.ecn));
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
    // A wait for each message at most, and 10 ms from the first wait of
    // `until`'s sends: the thread has its downlink to read too.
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
                        // A signal of the program: it waits for what is left.
                        waited = false;
                    }
                    continue;
                }
                lost += message.count;
            }
            // G-PDUs that Linux sends one by one but not together: larger
            // than the path's MTU (EINVAL, or EMSGSIZE from Linux 6.14),
            // which it sends in fragments, or on a route of IPsec or
            // through a device without checksum offload (EIO).
            Some(libc::EINVAL | libc::EMSGSIZE | libc::EIO) if message.segment != 0 => {
                let header = &mut headers[next].msg_hdr;
                let segment = usize::from(message.segment);
                let (one, none) = apart(socket, header, segment, message.ecn != 0);
                went += one;
                lost += none;
            }
            // A message that Linux refused is lost, and the next ones go.
            _ => lost += message.count,
        }
        next += 1;
        waited = false;
    }
    (went, lost)
}

/// Send the G-PDUs of `header`, of `segment` octets but for the last, one
/// by one, with its ECN field where it has one (`ecn`), the first of its
/// control messages: those that went, and those that did not.
#[allow(unsafe_code)]
fn apart(socket: RawFd, header: &mut libc::msghdr, segment: usize, ecn: bool) -> (usize, usize) {
    // SAFETY: the message's one part, filled by `send`, whose bytes
    // outlive the call.
    let bytes = unsafe {
        let part = *header.msg_iov;
        std::slice::from_raw_parts(part.iov_base.cast::<u8>(), part.iov_len)
    };
    // The ECN field alone, without UDP_SEGMENT, which comes after it.
    if ecn {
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

/// What `cargo fuzz` drives, which builds the crate with `--cfg fuzzing`:
/// how the threads cut and join the packets of a TUN with offloads, and
/// which G-PDUs they carry.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    use std::os::fd::RawFd;

    /// The packets that `packet`, after its `virtio_net_hdr` `vnet` (ten
    /// octets, in the host's byte order), stands for: each after `before`
    /// octets, and their lengths.
    pub fn split(vnet: &[u8; 10], packet: &[u8], before: usize) -> (Vec<u8>, Vec<usize>) {
        super::offload::fuzzing::split(vnet, packet, before)
    }

    /// The protocol of `packet`, where its upper-layer header starts and
    /// where its payload starts, where the threads may join it with others
    /// of its flow: UDP datagrams with `udp` alone.
    pub fn read(packet: &[u8], udp: bool) -> Option<(u8, usize, usize)> {
        super::offload::fuzzing::read(packet, udp)
    }

    /// What the threads write to the TUNs for `packets`, each with its
    /// queue, joined or alone, after its `virtio_net_hdr`, and the number
    /// of packets that each write stands for.
    pub fn coalesce(packets: &[(RawFd, &[u8])], udp: bool) -> Vec<(RawFd, Vec<u8>, u64)> {
        super::offload::fuzzing::coalesce(packets, udp)
    }

    /// The TEID of `datagram`, with outer ECN field `outer`, and where its
    /// inner packet starts, where the threads carry it into a TUN or, for
    /// `frames`, into a TAP.
    pub fn carried_downlink(datagram: &[u8], outer: u8, frames: bool) -> Option<(u32, usize)> {
        super::carried_downlink(datagram, outer, frames)
    }
}

/// The TEID of `datagram` and where its inner packet starts, where the data
/// path carries it, as the eBPF program `decap` does, into a TUN or, for
/// `frames`, into a TAP: a G-PDU that [`g_pdu`] takes, whose inner packet
/// [`carried_inner`] takes.
#[cfg(any(test, fuzzing))]
fn carried_downlink(datagram: &[u8], outer: u8, frames: bool) -> Option<(u32, usize)> {
    let (teid, start) = g_pdu(datagram)?;
    carried_inner(&datagram[start..], outer, frames).then_some((teid, start))
}

/// The TEID of `datagram`, for a G-PDU.
fn teid(datagram: &[u8]) -> Option<u32> {
    teid_of(datagram, 0xff)
}

/// The TEID of `datagram`, for an End Marker.
fn end_marker(datagram: &[u8]) -> Option<u32> {
    teid_of(datagram, 0xfe)
}

/// The TEID of `datagram`, for a message of type `kind`.
#[inline]
fn teid_of(datagram: &[u8], kind: u8) -> Option<u32> {
    let header = datagram.get(..8)?;
    (header[0] & 0xf0 == 0x30 && header[1] == kind)
        .then(|| u32::from_be_bytes([header[4], header[5], header[6], header[7]]))
}

/// Where the payload of the G-PDU `datagram` starts, whatever its headers.
/// `None` for one that the endpoint answers or gives to the program: it
/// does not decode, has an extension header that the endpoint must
/// understand and does not, or has no payload.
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

/// The TEID of `datagram` and where its inner packet starts, for a G-PDU
/// whose length is its datagram's, with no extension header or one PDU
/// Session Container.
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
        if container[3] != 0x85 || container[4] != 1 || container[7] != 0 {
            return None;
        }
        16
    };
    // The optional fields that the flags announce are there.
    (start <= datagram.len()).then_some((teid, start))
}

/// Whether the data path carries `inner`, the inner packet of a G-PDU of
/// outer ECN field `outer`, into its TUN, or, for `frames`, its TAP: an
/// IPv4 or IPv6 packet that is not one of those that the programs leave to
/// userspace (the module's list), or a frame as long as an Ethernet and an
/// IPv4 header at least, whatever its ECN field, as `decap` takes it.
fn carried_inner(inner: &[u8], outer: u8, frames: bool) -> bool {
    match frames {
        true => inner.len() >= SHORTEST_FRAME,
        false => carried_ip(inner, outer).is_some(),
    }
}

/// [`carried_inner`] for an IP packet.
fn carried_ip(inner: &[u8], outer: u8) -> Option<()> {
    let congested = outer == crate::datagram::CE;
    let first = *inner.first()?;
    match first >> 4 {
        4 => {
            let ip = inner.get(..20)?;
            let header = usize::from(ip[0] & 0x0f) * 4;
            let fragment = u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff;
            // ICMP: an Echo Reply, or a fragment.
            if ip[9] == 1 && (fragment != 0 || inner.get(header).is_none_or(|kind| *kind == 0)) {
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
                44 => {
                    let next = inner.get(40);
                    if next.is_none_or(|next| *next == 58 || extension(*next)) {
                        return None;
                    }
                }
                next if extension(next) => return None,
                58 if inner
                    .get(40)
                    .is_none_or(|kind| matches!(kind, 129 | 133 | 134)) =>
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

/// Pass the outer ECN field `outer` of the G-PDU of `datagram` down to its
/// inner packet (RFC 6040 §4.2): whether the packet goes on.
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

    /// Linux's refusal of a TUN of several queues, which `TUNSETIFF` gives
    /// with the name of the TUN, and of its offloads, which
    /// `TUNSETOFFLOAD` gives as it is, both lead to a TUN of one queue;
    /// an EINVAL of the TUN's routing does not.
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

    /// A TUN whose routing Linux refuses with EINVAL, as an MTU under
    /// IPv4's 68 octets, is no refusal of a TUN of several queues: it
    /// fails, and the TUNs after it keep their queues and offloads.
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

    /// Move this thread to a network namespace of its own, and run the
    /// commands of `ip` there, each a line of `script`.
    fn namespace(script: &str) {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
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

    /// A G-PDU that comes after its tunnel's End Marker, and that a thread
    /// reads only once the TUN short-cuts another tunnel, goes to the
    /// endpoint, as a G-PDU of no short-cut does: it can come before the
    /// next tunnel's End Marker.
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

    /// A TUN that `create_tun` returns is every thread's: a G-PDU of its
    /// short-cut that comes at once goes into it, not to the endpoint,
    /// however late a thread takes the TUN.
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
                // The threads take their commands late, and the last one
                // later than the others.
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

    /// A thread joins the datagrams of a flow that come in different reads
    /// of one round, of 32 flows that come interleaved.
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

    /// An IPv4 packet of TCP from 203.0.113.1:`port` to `ue`:9, with
    /// `index` as its payload.
    fn tcp(port: u16, ue: std::net::Ipv4Addr, index: u16) -> Vec<u8> {
        let mut packet = ip::header([203, 0, 113, 1].into(), ue, 6, 42);
        packet.extend_from_slice(&port.to_be_bytes());
        packet.extend_from_slice(&9u16.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0]);
        packet.extend_from_slice(&index.to_be_bytes());
        packet
    }

    /// End Markers cost the threads little, however many a peer sends: one
    /// of no tunnel asks no other thread, and those of a tunnel that come
    /// together ask them once. The endpoint gets each.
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
                let mut tap = gnb.tap();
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
                    let tapped = tokio::time::timeout(3 * second, tap.recv()).await;
                    let tapped = tapped.unwrap().unwrap();
                    let reason = Disposition::Discarded(Reason::NoTunnel);
                    assert_eq!(tapped.disposition, reason);
                }
                assert_eq!(rounds(), 0);
                drop(tap);

                // One thread answers late, within the wait of a round.
                data_path.core.threads[0].send(Command::Pause(Duration::from_millis(50)));
                for _ in 0..200 {
                    send(teid);
                }
                for _ in 0..200 {
                    let message = tokio::time::timeout(3 * second, received.recv()).await;
                    let message = message.unwrap().unwrap();
                    assert_eq!(message.packet.message_type, crate::MessageType::END_MARKER);
                }
                assert!((1..20).contains(&rounds()), "{} rounds", rounds());
                assert_eq!(data_path.stats().downlink_drops, 0);
            });
        });
    }

    /// The G-PDUs of the 64 TCP connections of a tunnel, which the threads
    /// read each by its flow, then its End Marker, which waits for the
    /// threads: the endpoint gets it after every G-PDU that came before it,
    /// those of each connection in their order.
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

    /// The G-PDUs of a tunnel that does not carry IP keep to one thread
    /// whatever their payload looks like, in their order: those of a tunnel
    /// installed before the data path read the endpoint, and those of one
    /// installed after.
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

    /// The whole datagrams of a UDP flow keep their order among themselves,
    /// and so do the fragments of a datagram: the threads read a whole
    /// datagram by its addresses and ports, and a fragment, which has no
    /// ports after the first, by its addresses. The order between the two
    /// is not kept: a fragment and a whole datagram of one flow can go to
    /// two threads, and either can pass the other.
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
                // Flow `flow` sends from port 1000 + `flow`; the fragment
                // after the first of a datagram has no UDP header.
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

    /// The frame of a UDP datagram of flow `flow` (its server's port
    /// 1000 + `flow`) of a tunnel of Ethernet, with `data`.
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

    /// The frames of each flow of a tunnel of Ethernet keep their order,
    /// though the threads read the flows apart.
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

    /// The End Marker of a tunnel of Ethernet, whose frames the threads
    /// read each by its packet's flow, comes after every frame before it.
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

    /// The End Marker of a short-cut tunnel whose connections the threads
    /// read each by its flow comes after every G-PDU before it is written.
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

    /// The G-PDUs of a TUN that went while a thread still had it, as when a
    /// session's TUN closes as its downlink comes, are no drop: Linux
    /// refuses them with EBADFD.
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
                // The G-PDUs wait for the threads, and the TUN goes after
                // they came: each thread reads them before it sees that.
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

    /// The G-PDUs of a TUN that the program took off the data path while
    /// a thread had them are no drop, though Linux refuses them: with EIO,
    /// as while it deletes the TUN, which it sets down first.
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
                // Nothing went to the endpoint: the thread found the TUN
                // before it was taken off, which is the case under test.
                assert_eq!(stats.downlink_left, 0, "{stats:?}");
            });
        });
    }

    /// A socket whose buffer stays full holds up a thread's sends for 10
    /// ms at most, whatever their number: the thread has its downlink to
    /// read too.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_full_socket_holds_up_the_sends_for_a_bounded_time() {
        crate::bounded(|| {
            namespace(
                "link add d0 type dummy
                 addr add 10.98.0.1/24 dev d0
                 link set d0 up",
            );
            // A queue that sends nothing: what the socket sent stays in it.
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
                    ecn: 0,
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

    /// A socket whose buffer stays full holds up the sends of a thread's
    /// round, one for each TUN that it reads, for 10 ms in all, and those
    /// of the next rounds not at all: the thread has its downlink to read
    /// too. The queue sends 125 octets a second, so a wait that the sends
    /// made would last until it frees room, seconds; the bounds of the
    /// test are far below that and far above what a loaded host adds.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_full_socket_holds_up_the_sends_of_a_round_for_a_bounded_time() {
        crate::bounded(|| {
            namespace(
                "link add d0 type dummy
                 addr add 10.98.0.1/24 dev d0
                 link set d0 up",
            );
            // A queue that sends nothing: what the socket sent stays in it.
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
                    ecn: 0,
                    to,
                })
                .collect();
            let (mut buffers, mut waits) = (SendBuffers::default(), Waits::default());
            let started = std::time::Instant::now();
            // The sends of eight TUNs, in one round: the first waits, until
            // the round's 10 ms end, and the others do not.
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
            // The wait did not free it: the next rounds do not wait, even
            // with a round's end an hour away.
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

    /// A signal that comes while a send waits for room loses no G-PDU: the
    /// threads block none of the program's signals.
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
            // A queue that takes about 1 ms for each G-PDU.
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
                        ecn: 0,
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

    /// Each G-PDU goes to the peer of its message, in order, with its octets
    /// and its ECN field, whatever the sends before it left in the room that
    /// the thread keeps: 500 sends of 1 to 32 messages at random, to three
    /// peers of both families, alone or several to a send.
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
                        ecn,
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

    /// Linux refuses G-PDUs sent together (`UDP_SEGMENT`) on a route of
    /// IPsec, with EIO: the data path sends them one by one.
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
                ecn: 0,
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

    /// On the corpus of the eBPF programs' classes, each uplink packet
    /// goes in the G-PDU of the target that [`Shortcut::target`] gives it,
    /// or is discarded.
    #[test]
    fn each_uplink_packet_goes_in_the_g_pdu_of_its_target() {
        use crate::shortcut::corpus::{TEIDS, corpus};
        for (list, (shortcut, packets)) in corpus(32).iter().enumerate() {
            let carried = Carried::new(0, false, shortcut, false).unwrap();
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

    /// On the corpus of frames of the eBPF programs' classes, each frame of
    /// a TAP goes in the G-PDU of the target that
    /// [`Shortcut::target_frame`] gives it, or is discarded.
    #[test]
    fn each_uplink_frame_goes_in_the_g_pdu_of_its_target() {
        use crate::shortcut::corpus::{TEIDS, frame_corpus};
        for (list, (shortcut, frames)) in frame_corpus().iter().enumerate() {
            let carried = Carried::new(0, false, shortcut, true).unwrap();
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

    /// Into a TAP the data path carries the frame of a G-PDU as `decap`
    /// does: one of 34 octets at least, whatever its first octets read as
    /// and whatever the outer ECN field, which a frame does not have.
    #[test]
    fn the_data_path_carries_a_frame_as_decap_does() {
        let carried = |frame: Vec<u8>, outer: u8| {
            let datagram = Packet::downlink(0x1001, 9, frame).encode().unwrap();
            carried_downlink(&datagram, outer, true)
        };
        // An Echo Reply, which a TUN's tunnel leaves, after a header of
        // Ethernet, and a frame that reads as Not-ECT IPv4 under CE.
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

    /// An endpoint takes no other socket of its address (`SO_REUSEPORT`)
    /// until a data path reads it.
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

    /// When a thread of a data path cannot start, those that started end,
    /// and none is counted as a thread that ended by a fault.
    #[test]
    fn the_threads_of_a_data_path_that_cannot_start_end() {
        let tables = Arc::new(RwLock::new(Tables::default()));
        let counters = Arc::new(Counters::default());
        REFUSE_THREAD.set(Some(2));
        let started = spawn(3, &tables, &counters);
        REFUSE_THREAD.set(None);
        assert!(started.is_err());
        // No thread holds them.
        assert_eq!(Arc::strong_count(&tables), 1);
        assert_eq!(Arc::strong_count(&counters), 1);
        assert_eq!(counters.threads_ended.load(Ordering::Relaxed), 0);
    }

    /// An endpoint that a data path fails to read is shared with no other
    /// socket.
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

    /// What the threads read for an endpoint that shut down is not counted
    /// as dropped, and its address is free once the endpoint is gone.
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

    /// What the threads leave to an endpoint that is that far behind is a
    /// downlink drop.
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
            // The task that hands the endpoint what the threads left does
            // not run until this one waits: their queue fills.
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

    /// A TUN of one queue without offloads, which a Linux without them
    /// gives, carries both ways as one of several does.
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
            // A thread counts what it wrote after its writes, which the UE
            // may have read before.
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

    /// A thread that ends before the data path is counted, and the
    /// endpoint's socket then takes every datagram, which no thread reads.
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

    /// Bind `local`, whose last socket a process that another test starts
    /// may hold until it runs its program.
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

    /// A UE of the endpoints' TUNs, by number.
    fn ue_tun(ue: u8) -> TunConfig {
        let routing = crate::tun::Routing::UePolicy {
            addresses: crate::tun::Addresses::ipv4([198, 19, 3, ue].into()),
            table: 29100 + u32::from(ue),
            priority: 15100 + u32::from(ue),
        };
        TunConfig::new(format!("oxt{ue}"), routing)
    }

    /// Whether this thread's namespace has the TUN of UE `ue`.
    fn has_tun(ue: u8) -> bool {
        let name = std::ffi::CString::new(format!("oxt{ue}")).unwrap();
        // SAFETY: a C string.
        unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
    }

    /// Whether a datagram of UE `ue` reaches `peer` in a tunnel, and one
    /// of the tunnel `teid` the UE.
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

    /// A thread that waits for room in a full socket ends its wait when the
    /// socket closes.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_wait_for_room_ends_when_the_socket_closes() {
        crate::bounded(|| {
            namespace(
                "link add d0 type dummy
                 addr add 10.98.0.1/24 dev d0
                 link set d0 up",
            );
            // A queue that sends nothing: what the socket sent stays in it.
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
            let address = Address {
                local,
                ipv6: false,
                members: vec![Arc::downgrade(&member)],
                steering: Arc::default(),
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

    /// An endpoint that is dropped waits for no thread, whatever each does,
    /// and its address is free. One that is shut down waits, and blocks no
    /// other task.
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
                let pause = Duration::from_secs(1);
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
                assert!(since.elapsed() < pause / 2, "{:?}", since.elapsed());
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

    /// A thread that ends by a fault closes the TUNs of the process's
    /// endpoints. The next TUN of each goes to new threads.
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

    /// Where Linux refuses a TUN of several queues, the TUN of
    /// `attach_tun` has one, which a thread reads.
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

    /// An `attach_tun` that fails leaves nothing: no TUN, and no thread
    /// that reads the endpoint, whose address another socket then cannot
    /// share.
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
                    crate::tun::retired(Duration::from_secs(3));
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

    /// Whether the TUN of UE `ue` is still there after a third of a second.
    async fn stays(ue: u8) -> bool {
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            if !has_tun(ue) {
                return false;
            }
        }
        true
    }

    /// The threads that the endpoints of the process share.
    fn shared() -> Arc<Core> {
        lock(&PROCESS).upgrade().expect("the process has threads")
    }

    /// Two threads that end one after the other close the TUNs once: the one
    /// that the program attaches again, on new threads, stays.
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
                // The second thread ends too.
                std::thread::sleep(Duration::from_millis(200));
                gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
                assert!(!shared().faulted());
                assert!(stays(1).await, "the TUN on the new threads closed");
            });
        });
    }

    /// A thread of a `DataPath` that ended, before the program dropped the
    /// `DataPath` and made another, closes no TUN of the new one.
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
                while first.stats().threads_ended == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                drop(first);
                let next = DataPath::new().unwrap();
                next.add_endpoint(&gnb).unwrap();
                gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
                assert!(stays(1).await, "the TUN on the new threads closed");
            });
        });
    }

    /// A thread that ends closes the TUNs, and the next `attach_tun` works,
    /// also where the runtime that `attach_tun` was called on is gone.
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
                let stayed = stays(1).await;
                let next = gnb.attach_tun(2, 1, ue_tun(2));
                assert!(
                    !stayed && next.is_ok(),
                    "the TUN stayed open: {stayed}; the next one: {next:?}"
                );
            });
        });
    }

    /// The threads keep no network namespace of a UE alive: here the one that
    /// the first `attach_tun` was called from, whose TUN is gone.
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
                crate::tun::retired(Duration::from_secs(3));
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

    /// The data path passes the outer ECN field down as the endpoint does
    /// (RFC 6040 §4.2): ECT(1) to an ECT(0) packet, CE to an ECN-capable
    /// one; it leaves a Not-ECT packet under CE to the endpoint, which
    /// drops it.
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

    /// The data path carries what `decap` carries and leaves the rest.
    #[test]
    fn the_data_path_leaves_what_the_programs_leave() {
        let carried = |packet: OwnedPacket, outer: u8| {
            carried_downlink(&packet.encode().unwrap(), outer, false)
        };
        let g_pdu = |inner: Vec<u8>| Packet::g_pdu(0x1001, inner);
        let n3 = |inner: Vec<u8>| Packet::downlink(0x1001, 9, inner);
        // Carried: UDP, TCP, an ICMP Echo Request, ICMPv6 that is not an
        // Echo Reply, RS or RA; with no extension header or with a PDU
        // Session Container.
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
        // Left: an Echo Reply, an ICMP fragment, ICMPv6 Echo Reply, RS, RA,
        // an IPv6 extension header, a fragment of ICMPv6 or behind an
        // extension header, Not-ECT under CE, neither IPv4 nor IPv6, a
        // message that is not a G-PDU, a length that is not the datagram's.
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
        assert_eq!(carried_downlink(&long, 0, false), None);
        // A G-PDU of its header alone, whose flags say that optional
        // fields follow.
        for frames in [false, true] {
            assert_eq!(
                carried_downlink(&[0x32, 0xff, 0, 0, 0, 0, 0, 1], 0, frames),
                None
            );
        }
    }
}
