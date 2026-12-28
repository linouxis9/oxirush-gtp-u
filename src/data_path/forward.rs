//! The calls of a [`DataPath`] for the sessions of a UPF or an SGW-U.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::mpsc as channel;

use super::events::Queue;
use super::forwarder::{Device, Forwarder, Ways};
use super::sessions::{Counter, Ingress, Limit, Names, Prefix, Session};
use super::{
    Address, Command, Core, DataPath, Events, SendBuffers, Waits, add, endpoint_at, fast_path,
    hosts_of, io, tell, view,
};
use crate::Packet;
use crate::forwarding::{Action, Event, Forwarding, HeldPacket, Usage};
use crate::path::lock;
use crate::tun::TunPort;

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
    /// Packets that a UE sent from an address that is not its own, or to the address
    /// of an endpoint ([`Action::network`]).
    pub wrong_address: u64,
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

impl ForwardingStats {
    fn each(&mut self) -> [&mut u64; 10] {
        [
            &mut self.forwarded,
            &mut self.forwarded_by_programs,
            &mut self.held,
            &mut self.discarded,
            &mut self.limited,
            &mut self.wrong_address,
            &mut self.unknown_address,
            &mut self.congested,
            &mut self.invalid,
            &mut self.lost,
        ]
    }
}

// In the order of `ForwardingStats::each`.
#[derive(Default)]
pub(super) struct ForwardingCounters([AtomicU64; 10]);

impl ForwardingCounters {
    pub(super) fn add(&self, mut stats: ForwardingStats) {
        for (counter, count) in self.0.iter().zip(stats.each()) {
            add(counter, *count);
        }
    }

    // With the packets of the programs.
    pub(super) fn read(&self, programs: Option<&fast_path::Programs>) -> ForwardingStats {
        let mut stats = ForwardingStats::default();
        for (counter, count) in self.0.iter().zip(stats.each()) {
            *count = counter.load(Ordering::Relaxed);
        }
        if let Some(programs) = programs {
            stats.forwarded_by_programs = programs.count(fast_path::FORWARDED);
            stats.forwarded += stats.forwarded_by_programs;
            stats.discarded += programs.count(fast_path::DISCARDED);
            stats.limited += programs.count(fast_path::LIMITED);
            stats.wrong_address += programs.count(fast_path::WRONG_ADDRESS);
            stats.unknown_address += programs.count(fast_path::UNKNOWN_ADDRESS);
            stats.lost += programs.count(fast_path::LOST);
        }
        stats
    }
}

impl DataPath {
    /// Carries the packets of the sessions of [`forward`](Self::forward) in the
    /// kernel, with eBPF programs.
    ///
    /// The programs take and send G-PDUs before the firewall and the IPsec policies of
    /// Linux, which the threads obey. Filter N3 and N9 in front of this host, and do not
    /// call this where Linux protects them with IPsec: the G-PDUs would leave in clear.
    ///
    /// Call it before the first `forward`, in the network namespace of the endpoints
    /// and the network devices. It blocks: on a busy host, it can take a second or
    /// two. `forward` then also blocks for some milliseconds when a session is the
    /// first one behind a network interface or a device.
    ///
    /// The threads carry what the programs leave, by the same rules, counters and
    /// limits. [`ForwardingStats::forwarded_by_programs`] says how much the programs
    /// carry. They leave these packets:
    ///
    /// - End Markers, and packets for the program.
    /// - G-PDUs with another extension header than a PDU Session Container of 4 octets.
    /// - Packets that are longer than the MTU towards the peer.
    /// - To a peer with an IPv6 address: packets without a TCP or UDP checksum, such as
    ///   ICMP and fragments.
    /// - All packets of some sessions. The log says why. Such a session has a tunnel at
    ///   another port than 2152 or at a link-local address, or a peer without a route.
    ///   Or it has more than 31 filters for one tunnel or address.
    ///
    /// The programs do not check the UDP checksum of a G-PDU. Between IPv4 addresses, they
    /// send none. To an IPv6 address, they compute it from the TCP or UDP checksum of the
    /// packet: if that one is wrong, so is the other, and the peer drops the G-PDU.
    /// `forwarded` counts it.
    ///
    /// When Linux routes a peer through another interface, call `forward` again for the
    /// sessions with that peer. The programs follow changes of the MTU themselves.
    ///
    /// If a [`FastPath`](crate::ebpf::FastPath) or the programs of another `DataPath` use
    /// the same network interface, packets can change their order there: a G-PDU that
    /// arrives alone can overtake those that Linux merged before it (GRO).
    ///
    /// # Memory
    ///
    /// The kernel allocates about 120 MB in this call. All sessions together can have
    /// 524,287 tunnels and addresses, and as many counters and limits.
    ///
    /// A session then takes about 80 octets for each tunnel and address. A counter takes
    /// 90 octets, and 16 more for each CPU. For 100,000 sessions of an anchor with two
    /// counters, this is 85 MB with 16 CPUs, and 210 MB with 56.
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
        // Until the next endpoint finds the programs.
        let addresses = lock(&self.core.addresses);
        programs.set_hosts(&hosts_of(&addresses))?;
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
    /// the endpoints of the tunnels with [`add_endpoint`](Self::add_endpoint). When a
    /// device goes, the packets for it are [`lost`](ForwardingStats::lost). When an
    /// endpoint goes, so do all rules for the packets from its tunnels, and the rules
    /// that send in them. Call `forward` again once there is another one.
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
                Ingress::Tunnel(endpoint, teid) => tables.downlinks.contains_key(&(endpoint, teid)),
                Ingress::Network(tun, _) => tables.uplinks.contains_key(&tun),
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
            programs.forward(session, forwarding, &new);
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
        let ended = {
            // Until all is removed: the session can start again at once.
            let mut sessions = lock(&self.core.sessions);
            let ended = (sessions.remove(&session)).ok_or_else(|| unknown_session(session))?;
            // The programs first: they leave a packet to the threads if it has no
            // session.
            if let Some(programs) = self.core.programs.get() {
                programs.end(session);
            }
            self.core.tables().sessions.remove(&ended);
            self.core.steer(Some(&ended), None);
            ended
        };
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
    /// Up to 4,096 events wait, 128 of one session. After that, and before the first
    /// call, new ones are lost, and the packets among them are counted in
    /// [`ForwardingStats::lost`]. Another call ends the former receiver.
    pub fn events(&self) -> channel::Receiver<Event> {
        let (queue, receiver) = Queue::new();
        *lock(&self.core.events) = Some(queue);
        receiver
    }

    /// Sends a packet that the program held, with an action of its session.
    ///
    /// The action can name the limits and the counters of the session. A packet
    /// that a limit refuses is dropped and counted.
    ///
    /// For a UE that was idle, first send the packets that you hold, then change the
    /// rules with [`forward`](Self::forward), and send those that arrived in between.
    /// The first packets by the new rules can overtake these.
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

impl Core {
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
        // Also those that stay: an endpoint that started again knows none.
        for tunnel in before.union(&after) {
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

    fn limit(&self) -> Limit {
        Limit::with(self.programs.and_then(fast_path::Programs::limit))
    }
}

impl Ways for Members<'_> {
    fn socket(&self, endpoint: usize) -> Option<Arc<OwnedFd>> {
        let address = self.addresses.get(endpoint)?.as_ref()?;
        address.members.first()?.upgrade()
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

    fn hosts(&self) -> impl Iterator<Item = Prefix> {
        hosts_of(&self.addresses).into_iter().map(Prefix::host)
    }
}
