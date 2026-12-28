//! The eBPF programs that forward the sessions of a
//! [`DataPath`](crate::data_path::DataPath), and what their maps hold.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd};
use std::ptr::NonNull;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use aya::maps::lpm_trie::Key as Prefix;
use aya::maps::{
    Array, HashMap as Map, LpmTrie, MapData, PerCpuArray, PerCpuHashMap, PerCpuValues,
};
use aya::{Ebpf, Pod};

use super::layout::DownlinkKey;
use super::{
    BPF_TCX_EGRESS, BPF_TCX_INGRESS, Grace, LOAD, Loaded, N3Links, Object, RIGHTS, Rtnetlink,
    Stage, Stop, TcxLink, attach_link, follow_links, name_of,
};
use crate::endpoint::Drained;
use crate::filter::matcher::{EthernetFilter, Filter};
use crate::filter::{Direction, FilterList, PacketFilter};
use crate::forwarding::limit::Schedule;
use crate::forwarding::{Action, Container, Forwarding, Origin, Volume, Way, oriented};
use crate::netlink::{LinkChange, LinkEvents, Netlink};
use crate::path::lock;
use crate::tun::rps;

#[path = "forward_layout.rs"]
#[allow(dead_code)]
mod layout;
use layout::{
    AddressKey, COUNTERS_MAX, FrameFilters, LIMITS_MAX, LONG_ROUTES, OTHER_SESSIONS, PEERS_MAX,
    Peer, ROUTE_BITS, RULES, RULES_MAX, RouteKey, Rule, SOURCES_MAX, SourceState, Tunnel6Key,
    Usage,
};
pub(crate) use layout::{DISCARDED, FORWARDED, LIMITED, LOST, UNKNOWN_ADDRESS, WRONG_ADDRESS};

// Built from `ebpf/forward.rs` by `ebpf/build.sh`.
static OBJECT: &[u8] = aya::include_bytes_aligned!("forward.o");

const PROGRAMS: Object = Object {
    octets: OBJECT,
    far: "far_end",
    near: "near_end",
    others: &["from_tunnel", "from_network", "from_tap"],
    // In the order of `CLASSIFY` and the others.
    called: (
        "PROGRAMS",
        &[
            "classify",
            "classify_frame",
            "take_rule",
            "take_rule_at_far_end",
        ],
    ),
};

// SAFETY: plain data without implicit padding, as a test checks.
unsafe impl Pod for AddressKey {}
// SAFETY: as above.
unsafe impl Pod for RouteKey {}
// SAFETY: as above.
unsafe impl Pod for Tunnel6Key {}
// SAFETY: as above.
unsafe impl Pod for SourceState {}
// SAFETY: as above.
unsafe impl Pod for Rule {}
// SAFETY: as above.
unsafe impl Pod for FrameFilters {}
// SAFETY: as above.
unsafe impl Pod for Peer {}
// SAFETY: as above.
unsafe impl Pod for Usage {}

// Why the maps cannot take a session, which then stays in userspace.
type Why = Box<dyn std::error::Error>;

/// The programs of a data path. Dropping it takes them off the interfaces.
pub(crate) struct Programs {
    // Dropped first. The threads end with it.
    _stop: Stop,
    state: Arc<Mutex<State>>,
    numbers: Arc<Mutex<Numbers>>,
    limits: Arc<Limits>,
    tasks: Sender<Task>,
}

struct State {
    // The programs of the interfaces and the devices are dropped before the stage.
    //
    // By interface index, with the MTU.
    interfaces: HashMap<u32, (u32, TcxLink)>,
    // With the number of sessions that have the device.
    devices: HashMap<u32, (usize, TcxLink)>,
    stage: Stage,
    ebpf: Ebpf,
    // Whether devices need a call to spread what they receive over the CPUs.
    spreads: bool,
    _from_the_start: Option<rps::FromTheStart>,

    tunnels: Map<MapData, DownlinkKey, u32>,
    tunnels6: Map<MapData, Tunnel6Key, u32>,
    addresses: Map<MapData, AddressKey, u32>,
    routes: LpmTrie<MapData, RouteKey, u32>,
    hosts: Map<MapData, [u8; 16], u8>,
    flags: Array<MapData, u32>,
    sources: Array<MapData, SourceState>,
    rules: Array<MapData, Rule>,
    peers: Array<MapData, Peer>,
    counts: PerCpuArray<MapData, u64>,

    sessions: HashMap<u64, Session>,
    // The sessions that userspace carries alone.
    others: HashSet<u64>,
    // Whether the log says why it does.
    warned: bool,
    known: HashMap<Ends, KnownPeer>,
    numbers: Arc<Mutex<Numbers>>,
    tasks: Sender<Task>,
}

// The local address of a tunnel, and the peer's.
type Ends = (IpAddr, IpAddr);

struct KnownPeer {
    number: u32,
    interface: u32,
    // The number of sessions that send to it.
    sessions: usize,
}

// What the maps have of a session.
#[derive(Default)]
struct Session {
    // With the numbers of the sources.
    keys: Vec<(Key, u32)>,
    // The first number of the rules of a source, and how many they are.
    rules: Vec<(u32, u32)>,
    peers: Vec<Ends>,
    devices: Vec<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    Tunnel(DownlinkKey),
    Tunnel6(Tunnel6Key),
    Address(AddressKey),
    // With the length of the prefix.
    Route(RouteKey, u32),
}

impl Key {
    fn tunnel(local: IpAddr, teid: u32) -> Self {
        let teid = teid.to_be_bytes();
        match local {
            IpAddr::V4(local) => Self::Tunnel(DownlinkKey {
                local: local.octets(),
                teid,
            }),
            IpAddr::V6(local) => Self::Tunnel6(Tunnel6Key {
                local: local.octets(),
                teid,
            }),
        }
    }

    fn tap(device: u32) -> Self {
        Self::Address(AddressKey {
            device,
            version: 0,
            address: [0; 8],
        })
    }

    fn network(device: u32, address: IpAddr, length: u8) -> Self {
        let mut octets = [0; 16];
        let (version, whole) = match address {
            IpAddr::V4(address) => {
                octets[..4].copy_from_slice(&address.octets());
                (4, 32)
            }
            IpAddr::V6(address) => {
                octets = address.octets();
                (6, 64)
            }
        };
        let host = u128::MAX.checked_shr(length.into()).unwrap_or(0);
        let octets = (u128::from_be_bytes(octets) & !host).to_be_bytes();
        if length == whole {
            let mut address = [0; 8];
            address.copy_from_slice(&octets[..8]);
            return Self::Address(AddressKey {
                device,
                version,
                address,
            });
        }
        let key = RouteKey {
            device,
            version,
            address: octets,
        };
        Self::Route(key, length.into())
    }

    // `SourceState::key`.
    fn octets(self) -> [u8; 20] {
        let mut key = [0; 20];
        let mut write =
            |at: usize, octets: &[u8]| key[at..at + octets.len()].copy_from_slice(octets);
        match self {
            Self::Tunnel(tunnel) => {
                write(0, &tunnel.local);
                write(4, &tunnel.teid);
            }
            Self::Tunnel6(tunnel) => {
                write(0, &tunnel.local);
                write(16, &tunnel.teid);
            }
            Self::Address(AddressKey {
                device,
                version,
                address,
            }) => {
                write(0, &device.to_ne_bytes());
                write(4, &version.to_ne_bytes());
                write(8, &address);
            }
            Self::Route(
                RouteKey {
                    device,
                    version,
                    address,
                },
                length,
            ) => {
                write(0, &device.to_ne_bytes());
                write(4, &version.to_ne_bytes());
                write(8, &address[..8]);
                write(16, &length.to_ne_bytes());
            }
        }
        key
    }
}

// The numbers of the elements of the maps. One that a program could have read is
// used again after all running programs have ended.
struct Numbers {
    sources: Pool,
    rules: Pool,
    peers: Pool,
    counters: Pool,
    limits: Pool,
    usage: PerCpuHashMap<MapData, u32, Usage>,
    frame_filters: Map<MapData, u32, FrameFilters>,
}

// The numbers of a map, in rows of 1, 2, 4 and so on to `RULES`.
struct Pool {
    // The lowest number that was never used.
    next: u32,
    most: u32,
    // The first numbers of the free rows, by the logarithm of their length.
    free: [Vec<u32>; RULES.ilog2() as usize + 1],
}

impl Pool {
    // Numbers from 1, below `most`.
    fn new(most: u32) -> Self {
        Self {
            next: 1,
            most,
            free: Default::default(),
        }
    }

    // The first of `count` numbers in a row. When no row of this length is free and all
    // numbers were used, takes a part of a longer row. Its parts are never joined again:
    // after many short lists of rules, a long one can find the map full.
    fn take(&mut self, count: u32) -> Result<u32, Why> {
        let log = count.next_power_of_two().ilog2() as usize;
        let length = 1 << log;
        if self.free[log].is_empty() && self.most - self.next >= length {
            self.next += length;
            return Ok(self.next - length);
        }
        let mut rows = self.free[log..].iter_mut().zip(log..);
        let (number, longer) = rows
            .find_map(|(row, log)| Some((row.pop()?, log)))
            .ok_or("a map is full")?;
        for log in log..longer {
            self.give(number + (1 << log), 1 << log);
        }
        Ok(number)
    }

    fn give(&mut self, number: u32, count: u32) {
        self.free[count.next_power_of_two().ilog2() as usize].push(number);
    }
}

// For the thread of `reclaim`.
enum Task {
    Retire(Number),
    // Wait for the running programs, then drop this.
    Settle(Drained),
}

enum Number {
    Source(u32),
    Rules(u32, u32),
    Peer(u32),
    Counter(u32),
    Limit(u32),
}

/// The elements of the maps that a session has.
pub(crate) trait Elements {
    fn counter(&self, number: u16) -> Option<u32>;
    fn limit(&self, number: u16) -> Option<u32>;
}

/// An element of `USAGE`.
pub(crate) struct Counter {
    number: u32,
    numbers: Arc<Mutex<Numbers>>,
    tasks: Sender<Task>,
}

impl Counter {
    pub(crate) fn number(&self) -> u32 {
        self.number
    }

    pub(crate) fn volume(&self) -> Volume {
        let usage = lock(&self.numbers).usage.get(&self.number, 0);
        let mut volume = Volume::default();
        for cpu in usage.iter().flat_map(|cpus| cpus.iter()) {
            volume.packets += cpu.packets;
            volume.octets += cpu.octets;
        }
        volume
    }
}

impl Drop for Counter {
    fn drop(&mut self) {
        let _ = self.tasks.send(Task::Retire(Number::Counter(self.number)));
    }
}

/// An element of `LIMITS`.
pub(crate) struct Limit {
    number: u32,
    limits: Arc<Limits>,
    tasks: Sender<Task>,
}

impl Limit {
    pub(crate) fn number(&self) -> u32 {
        self.number
    }

    pub(crate) fn schedule(&self) -> &Schedule {
        // SAFETY: `LIMITS` has this element, and stays mapped with `limits`.
        unsafe { self.limits.0.add(self.number as usize).as_ref() }
    }
}

impl Drop for Limit {
    fn drop(&mut self) {
        let _ = self.tasks.send(Task::Retire(Number::Limit(self.number)));
    }
}

// The memory of `LIMITS`. Linux keeps the map while it is mapped.
struct Limits(NonNull<Schedule>);

// SAFETY: all access is atomic, here and in the programs.
unsafe impl Send for Limits {}
// SAFETY: as above.
unsafe impl Sync for Limits {}

impl Limits {
    const SIZE: usize = LIMITS_MAX as usize * size_of::<Schedule>();

    fn new(map: &aya::maps::Map) -> io::Result<Self> {
        let aya::maps::Map::Array(map) = map else {
            return Err(io::Error::other("the eBPF map LIMITS is no array"));
        };
        let access = libc::PROT_READ | libc::PROT_WRITE;
        let descriptor = map.fd().as_fd().as_raw_fd();
        // SAFETY: a new mapping, of the length of the array.
        let start = unsafe {
            let anywhere = std::ptr::null_mut();
            libc::mmap(
                anywhere,
                Self::SIZE,
                access,
                libc::MAP_SHARED,
                descriptor,
                0,
            )
        };
        match NonNull::new(start.cast()) {
            Some(start) if start.as_ptr() != libc::MAP_FAILED.cast() => Ok(Self(start)),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

impl Drop for Limits {
    fn drop(&mut self) {
        // SAFETY: the mapping of `new`, which no `Limit` uses any more.
        unsafe { libc::munmap(self.0.as_ptr().cast(), Self::SIZE) };
    }
}

impl Programs {
    pub(crate) fn load() -> io::Result<Self> {
        RIGHTS.check(LOAD)?;
        // Listen before the first read, so that no change of an MTU is missed.
        let mut links = Rtnetlink {
            events: LinkEvents::new()?,
            requests: Netlink::new()?,
        };
        let Loaded {
            mut ebpf,
            stage,
            spreads,
            from_the_start,
            ..
        } = PROGRAMS.load()?;
        let mut map = |name| {
            ebpf.take_map(name)
                .ok_or_else(|| io::Error::other(format!("no eBPF map {name}")))
        };
        let (tunnels, addresses, routes) = (map("TUNNELS")?, map("ADDRESSES")?, map("ROUTES")?);
        let (tunnels6, hosts) = (map("TUNNELS6")?, map("HOSTS")?);
        let (flags, sources, peers) = (map("FLAGS")?, map("SOURCES")?, map("PEERS")?);
        let (usage, counts) = (map("USAGE")?, map("COUNTS")?);
        let (rules, frame_filters) = (map("RULE")?, map("FRAME_FILTERS")?);
        let limits = Arc::new(Limits::new(&map("LIMITS")?)?);
        let numbers = Arc::new(Mutex::new(Numbers {
            sources: Pool::new(SOURCES_MAX),
            rules: Pool::new(RULES_MAX),
            peers: Pool::new(PEERS_MAX),
            counters: Pool::new(COUNTERS_MAX),
            limits: Pool::new(LIMITS_MAX),
            usage: PerCpuHashMap::try_from(usage).map_err(io::Error::other)?,
            frame_filters: Map::try_from(frame_filters).map_err(io::Error::other)?,
        }));
        let (tasks, to_do) = std::sync::mpsc::channel();
        let grace = Grace::new()?;
        let reclaimed = numbers.clone();
        std::thread::Builder::new()
            .name("gtp-u sessions".into())
            .spawn(move || reclaim(grace, &reclaimed, &to_do))?;
        let state = Arc::new(Mutex::new(State {
            interfaces: HashMap::new(),
            devices: HashMap::new(),
            stage,
            ebpf,
            spreads,
            _from_the_start: from_the_start,
            tunnels: Map::try_from(tunnels).map_err(io::Error::other)?,
            tunnels6: Map::try_from(tunnels6).map_err(io::Error::other)?,
            addresses: Map::try_from(addresses).map_err(io::Error::other)?,
            routes: LpmTrie::try_from(routes).map_err(io::Error::other)?,
            hosts: Map::try_from(hosts).map_err(io::Error::other)?,
            flags: Array::try_from(flags).map_err(io::Error::other)?,
            sources: Array::try_from(sources).map_err(io::Error::other)?,
            rules: Array::try_from(rules).map_err(io::Error::other)?,
            peers: Array::try_from(peers).map_err(io::Error::other)?,
            counts: PerCpuArray::try_from(counts).map_err(io::Error::other)?,
            sessions: HashMap::new(),
            others: HashSet::new(),
            warned: false,
            known: HashMap::new(),
            numbers: numbers.clone(),
            tasks: tasks.clone(),
        }));
        let stop = Stop(Arc::default());
        let (stopped, followed) = (stop.0.clone(), Arc::downgrade(&state));
        std::thread::Builder::new()
            .name("gtp-u session links".into())
            .spawn(move || {
                if let Err(error) = follow_links(&followed, &stopped, &mut links) {
                    tracing::warn!("the sessions no longer follow changes of the MTU: {error}");
                }
            })?;
        Ok(Self {
            _stop: stop,
            state,
            numbers,
            limits,
            tasks,
        })
    }

    /// A new counter, or `None` if there is no room for one.
    pub(crate) fn counter(&self) -> Option<Counter> {
        let mut numbers = lock(&self.numbers);
        let number = numbers.counters.take(1).ok()?;
        let zeros = vec![Usage::default(); aya::util::nr_cpus().ok()?];
        let zeros = PerCpuValues::try_from(zeros).ok()?;
        if numbers.usage.insert(number, zeros, 0).is_err() {
            numbers.counters.give(number, 1);
            return None;
        }
        Some(Counter {
            number,
            numbers: self.numbers.clone(),
            tasks: self.tasks.clone(),
        })
    }

    /// A new limit, or `None` if there is no room for one.
    pub(crate) fn limit(&self) -> Option<Limit> {
        let limit = Limit {
            number: lock(&self.numbers).limits.take(1).ok()?,
            limits: self.limits.clone(),
            tasks: self.tasks.clone(),
        };
        // What passed the limit that had the element before.
        limit.schedule().next.store(0, Ordering::Relaxed);
        Some(limit)
    }

    /// Refuses the packets of a UE to these addresses, which are those of all
    /// endpoints.
    pub(crate) fn set_hosts(&self, hosts: &[IpAddr]) -> io::Result<()> {
        let hosts = hosts.iter().map(|host| match host.to_canonical() {
            IpAddr::V4(host) => host.to_ipv6_mapped().octets(),
            IpAddr::V6(host) => host.octets(),
        });
        let hosts: HashSet<[u8; 16]> = hosts.collect();
        let map = &mut lock(&self.state).hosts;
        let known: Vec<[u8; 16]> = map.keys().filter_map(Result::ok).collect();
        for host in known.iter().filter(|host| !hosts.contains(*host)) {
            map.remove(host).map_err(io::Error::other)?;
        }
        for host in hosts {
            map.insert(host, 0, 0).map_err(io::Error::other)?;
        }
        Ok(())
    }

    /// Carries the packets of a session by `forwarding`, which is valid. If the
    /// maps cannot take it, userspace carries it alone.
    pub(crate) fn forward(&self, session: u64, forwarding: &Forwarding, elements: &impl Elements) {
        lock(&self.state).forward(session, forwarding, elements);
    }

    pub(crate) fn end(&self, session: u64) {
        let mut state = lock(&self.state);
        if let Some(ended) = state.sessions.remove(&session) {
            state.withdraw(ended, &[]);
        }
        state.set_other(session, false);
    }

    /// Leaves the sessions of an endpoint to userspace.
    pub(crate) fn leave(&self, endpoint: SocketAddr) {
        let local = endpoint.ip().to_canonical();
        let its_own = |key: &Key| match (key, local) {
            (Key::Tunnel(key), IpAddr::V4(local)) => key.local == local.octets(),
            (Key::Tunnel6(key), IpAddr::V6(local)) => key.local == local.octets(),
            _ => false,
        };
        lock(&self.state).leave_to_userspace(|session| {
            session.peers.iter().any(|(own, _)| *own == local)
                || session.keys.iter().any(|(key, _)| its_own(key))
        });
    }

    /// Leaves the sessions of a device to userspace.
    pub(crate) fn remove_device(&self, device: u32) {
        lock(&self.state).leave_to_userspace(|session| session.devices.contains(&device));
    }

    /// Drops `settled` once no program uses the rules from before the call.
    pub(crate) fn settle(&self, settled: Drained) {
        let _ = self.tasks.send(Task::Settle(settled));
    }

    /// The packets of a counter such as [`FORWARDED`].
    pub(crate) fn count(&self, counter: u32) -> u64 {
        // To read an element of this map only fails without memory.
        let cpus = lock(&self.state).counts.get(&counter, 0);
        cpus.map_or(0, |cpus| cpus.iter().sum())
    }
}

impl State {
    fn forward(&mut self, number: u64, forwarding: &Forwarding, elements: &dyn Elements) {
        let former = self.sessions.remove(&number).unwrap_or_default();
        let mut session = Session::default();
        if let Err(why) = self.write(&mut session, &former, forwarding, elements) {
            if self.warned {
                tracing::debug!("userspace carries session {number} alone: {why}");
            } else {
                self.warned = true;
                tracing::warn!(
                    "userspace carries session {number} alone, further ones are debug messages: \
                     {why}"
                );
            }
            self.set_other(number, true);
            self.withdraw(session, &[]);
            self.withdraw(former, &[]);
            return;
        }
        self.withdraw(former, &session.keys);
        self.sessions.insert(number, session);
        self.set_other(number, false);
    }

    // Writes the sources of a session, then their keys. `session` has what is
    // written so far, also after an error.
    fn write(
        &mut self,
        session: &mut Session,
        former: &Session,
        forwarding: &Forwarding,
        elements: &dyn Elements,
    ) -> Result<(), Why> {
        let mut sources = Vec::new();
        for (origin, rules) in &forwarding.sources {
            let action = self.rules(session, origin, rules, forwarding.has_frames(), elements)?;
            match origin {
                Origin::Tunnel { local, teid } => {
                    sources.push((Key::tunnel(address_of(*local)?, *teid), action));
                }
                Origin::Network { device, addresses } if addresses.is_empty() => {
                    self.device(session, *device, "from_tap")?;
                    sources.push((Key::tap(*device), action));
                }
                Origin::Network { device, addresses } => {
                    self.device(session, *device, "from_network")?;
                    sources.extend((addresses.iter()).map(|(address, length)| {
                        (Key::network(*device, *address, *length), action)
                    }));
                }
            }
        }
        let keys: Vec<Key> = sources.iter().map(|(key, _)| *key).collect();
        let (ipv4, ipv6) = (everywhere(session, &keys, 4), everywhere(session, &keys, 6));
        let numbers = {
            let mut numbers = lock(&self.numbers);
            let mut taken = Vec::new();
            for _ in &sources {
                match numbers.sources.take(1) {
                    Ok(number) => taken.push(number),
                    Err(why) => {
                        for number in taken {
                            numbers.sources.give(number, 1);
                        }
                        return Err(why);
                    }
                }
            }
            taken
        };
        // A number that is not in `session.keys` yet is lost after an error. That
        // needs a failure of Linux, not a full map.
        for ((key, action), number) in sources.into_iter().zip(&numbers) {
            let merged = (former.keys.iter())
                .find(|(known, _)| *known == key)
                .map(|(_, former)| self.sources.get(former, 0))
                .transpose()?
                .map_or(0, |former| former.merged);
            let source = SourceState {
                key: key.octets(),
                session: numbers[0],
                ipv4: [ipv4[0], ipv4[1], ipv4[2], ipv4[3]],
                ipv6,
                merged,
                action,
            };
            self.sources.set(*number, source, 0)?;
            session.keys.push((key, *number));
            match key {
                Key::Tunnel(key) => self.tunnels.insert(key, number, 0)?,
                Key::Tunnel6(key) => self.tunnels6.insert(key, number, 0)?,
                Key::Address(key) => self.addresses.insert(key, number, 0)?,
                Key::Route(route, length) => {
                    if route.version == 6 && length > 64 {
                        self.flags.set(LONG_ROUTES, 1, 0)?;
                    }
                    let prefix = Prefix::new(ROUTE_BITS + length, route);
                    self.routes.insert(&prefix, number, 0)?;
                }
            }
        }
        Ok(())
    }

    // Takes the maps' part of a session away, but for the keys that are in `kept`.
    fn withdraw(&mut self, session: Session, kept: &[(Key, u32)]) {
        for (key, number) in session.keys {
            if !kept.iter().any(|(kept, _)| *kept == key) {
                // One that is not there: an insertion failed.
                let _ = match key {
                    Key::Tunnel(key) => self.tunnels.remove(&key),
                    Key::Tunnel6(key) => self.tunnels6.remove(&key),
                    Key::Address(key) => self.addresses.remove(&key),
                    Key::Route(route, length) => {
                        self.routes.remove(&Prefix::new(ROUTE_BITS + length, route))
                    }
                };
            }
            self.retire(Number::Source(number));
        }
        for (first, count) in session.rules {
            self.retire(Number::Rules(first, count));
        }
        for ends in session.peers {
            let Some(peer) = self.known.get_mut(&ends) else {
                continue;
            };
            peer.sessions -= 1;
            if peer.sessions == 0 {
                let number = peer.number;
                self.known.remove(&ends);
                self.retire(Number::Peer(number));
            }
        }
        for device in session.devices {
            if let Some((sessions, _)) = self.devices.get_mut(&device) {
                *sessions -= 1;
                if *sessions == 0 {
                    self.devices.remove(&device);
                }
            }
        }
    }

    fn retire(&self, number: Number) {
        let _ = self.tasks.send(Task::Retire(number));
    }

    fn leave_to_userspace(&mut self, which: impl Fn(&Session) -> bool) {
        let numbers: Vec<u64> = (self.sessions.iter())
            .filter(|(_, session)| which(session))
            .map(|(number, _)| *number)
            .collect();
        for number in numbers {
            self.set_other(number, true);
            if let Some(session) = self.sessions.remove(&number) {
                self.withdraw(session, &[]);
            }
        }
    }

    // Notes whether userspace carries a session alone.
    fn set_other(&mut self, session: u64, other: bool) {
        let had = !self.others.is_empty();
        match other {
            true => self.others.insert(session),
            false => self.others.remove(&session),
        };
        let has = !self.others.is_empty();
        if had != has
            && let Err(error) = self.flags.set(OTHER_SESSIONS, u32::from(has), 0)
        {
            tracing::warn!("cannot tell the programs of session {session}: {error}");
        }
    }

    // The one action of a source, or its rules.
    fn rules(
        &mut self,
        session: &mut Session,
        origin: &Origin,
        rules: &FilterList<Action>,
        frames: bool,
        elements: &dyn Elements,
    ) -> Result<layout::Action, Why> {
        let otherwise = rules.unmatched().copied().unwrap_or(Action::discard());
        let mut rules = oriented(origin, rules);
        if rules.is_empty() {
            return self.action(session, origin, &otherwise, frames, elements);
        }
        rules.push((PacketFilter::new(Direction::Bidirectional), otherwise));
        let count = rules.len() as u32;
        if count > RULES {
            return Err(format!("a source has more than {} filters", RULES - 1).into());
        }
        let first = lock(&self.numbers).rules.take(count)?;
        session.rules.push((first, count));
        let mut filters = FrameFilters {
            entry: [EthernetFilter::default(); RULES as usize],
        };
        for ((number, entry), (filter, action)) in (first..).zip(&mut filters.entry).zip(&rules) {
            let (ip, ethernet) = filter.frame_filter();
            *entry = ethernet;
            let rule = Rule {
                filter: ip,
                qfis: filter.qfi_bits(),
                action: self.action(session, origin, action, frames, elements)?,
            };
            self.rules.set(number, rule, 0)?;
        }
        if rules.iter().any(|(filter, _)| filter.reads_frames()) {
            let mut numbers = lock(&self.numbers);
            numbers.frame_filters.insert(first, filters, 0)?;
        }
        Ok(layout::Action {
            kind: layout::BY_RULE,
            qfi: count as u8,
            class: match frames {
                true => layout::CLASSIFY_FRAME,
                false => layout::CLASSIFY,
            } as u8,
            to: first,
            ..LEAVE
        })
    }

    fn action(
        &mut self,
        session: &mut Session,
        origin: &Origin,
        action: &Action,
        frames: bool,
        elements: &dyn Elements,
    ) -> Result<layout::Action, Why> {
        let mut state = LEAVE;
        match action.way {
            Way::Program => return Ok(state),
            Way::Discard => state.kind = layout::DISCARD,
            Way::Network { device } => {
                // From one device to another.
                if matches!(origin, Origin::Network { .. }) {
                    return Ok(state);
                }
                state.kind = match frames {
                    true => layout::FRAMES,
                    false => layout::NETWORK,
                };
                state.to = device;
            }
            Way::Tunnel {
                local,
                remote,
                container,
                dscp,
            } => {
                let ends = (address_of(local)?, address_of(remote.address)?);
                state.kind = match frames {
                    true => layout::TUNNEL_OF_FRAMES,
                    false => layout::TUNNEL,
                };
                state.to = self.peer(session, ends)?;
                state.teid = remote.teid.to_be_bytes();
                state.class = dscp << 2;
                match container {
                    Container::Keep => {}
                    Container::Remove => state.container = layout::REMOVE,
                    Container::Set { qfi, rqi } => {
                        state.container = layout::SET;
                        state.qfi = qfi | u8::from(rqi) << 6;
                    }
                }
            }
        }
        for (limit, number) in state.limits.iter_mut().zip(action.limits) {
            if let Some(number) = number {
                *limit = (elements.limit(number)).ok_or("there is no room for its limits")?;
            }
        }
        if let Some(number) = action.counter {
            state.counter =
                (elements.counter(number)).ok_or("there is no room for its counters")?;
        }
        Ok(state)
    }

    // The number of a peer. Asks Linux for the route each time, as it can change.
    fn peer(&mut self, session: &mut Session, ends: Ends) -> Result<u32, Why> {
        if session.peers.contains(&ends) {
            return Ok(self.known[&ends].number);
        }
        let (local, address) = ends;
        let interface = self.stage.netlink.route_interface(local, address)?;
        let mtu = self.interface(interface)?;
        let peer = match self.known.entry(ends) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(unknown) => unknown.insert(KnownPeer {
                number: lock(&self.numbers).peers.take(1)?,
                interface,
                sessions: 0,
            }),
        };
        peer.interface = interface;
        peer.sessions += 1;
        session.peers.push(ends);
        self.peers
            .set(peer.number, peer_of(ends, interface, mtu), 0)?;
        Ok(peer.number)
    }

    // The MTU of a network interface, once `from_tunnel` is on it.
    fn interface(&mut self, index: u32) -> Result<u32, Why> {
        if let Some((mtu, _)) = self.interfaces.get(&index) {
            return Ok(*mtu);
        }
        let link = attach_link(&mut self.ebpf, "from_tunnel", index, BPF_TCX_INGRESS)?;
        let mtu = self.stage.netlink.mtu_of(index)?;
        self.interfaces.insert(index, (mtu, link));
        Ok(mtu)
    }

    // Has a program on a device of the session.
    fn device(&mut self, session: &mut Session, index: u32, program: &str) -> Result<(), Why> {
        if session.devices.contains(&index) {
            return Ok(());
        }
        if let Some((sessions, _)) = self.devices.get_mut(&index) {
            *sessions += 1;
        } else {
            let link = attach_link(&mut self.ebpf, program, index, BPF_TCX_EGRESS)?;
            let name = name_of(index)?;
            if self.spreads
                && let Err(error) = rps::spread(&name, index)
            {
                tracing::warn!("{name} does not spread its packets over the CPUs: {error}");
            }
            self.devices.insert(index, (1, link));
        }
        session.devices.push(index);
        Ok(())
    }
}

// The action of the packets that the programs leave.
const LEAVE: layout::Action = layout::Action {
    kind: layout::LEAVE,
    container: layout::KEEP,
    qfi: 0,
    class: 0,
    to: 0,
    teid: [0; 4],
    counter: 0,
    limits: [0; 2],
};

// The programs carry tunnels at port 2152. A link-local address needs an interface,
// which they do not compare.
fn address_of(end: SocketAddr) -> Result<IpAddr, Why> {
    let address = end.ip().to_canonical();
    let link_local = matches!(address, IpAddr::V6(address) if address.is_unicast_link_local());
    match end.port() == crate::PORT && !address.is_unspecified() && !link_local {
        true => Ok(address),
        false => Err(format!("the programs carry no tunnel at {end}").into()),
    }
}

fn peer_of((local, address): Ends, interface: u32, mtu: u32) -> Peer {
    let octets = |address| {
        let mut octets = [0; 16];
        match address {
            IpAddr::V4(address) => octets[..4].copy_from_slice(&address.octets()),
            IpAddr::V6(address) => octets = address.octets(),
        }
        octets
    };
    let ipv6 = local.is_ipv6();
    let (local, address) = (octets(local), octets(address));
    let fixed = match ipv6 {
        // The first octet, "don't fragment", the TTL and the protocol.
        false => 0x4500 + 0x4000 + (64 << 8 | 17),
        // The protocol and the ports.
        true => 17 + 2 * u32::from(crate::PORT),
    };
    let halves = [local, address].concat();
    let halves = halves.as_chunks::<2>().0.iter();
    Peer {
        local,
        address,
        ipv6: ipv6.into(),
        sum: fixed
            + halves
                .map(|half| u32::from(u16::from_be_bytes(*half)))
                .sum::<u32>(),
        interface,
        mtu,
    }
}

// An address of the UE, of an IP version, that it has behind each of its devices. Or
// zeros. Most packets are from there.
fn everywhere(session: &Session, keys: &[Key], version: u32) -> [u8; 8] {
    let own = keys.iter().filter_map(|key| match key {
        Key::Address(key) if key.version == version => Some(key),
        _ => None,
    });
    (own.clone())
        .map(|key| key.address)
        .find(|address| {
            (session.devices.iter()).all(|device| {
                (own.clone()).any(|key| key.address == *address && key.device == *device)
            })
        })
        .unwrap_or_default()
}

// Follows the MTU of the network interfaces, until the programs are dropped.
impl N3Links for Weak<Mutex<State>> {
    fn n3s(&self) -> BTreeSet<u32> {
        let state = self.upgrade();
        state.map_or_else(BTreeSet::new, |state| {
            lock(&state).interfaces.keys().copied().collect()
        })
    }

    fn apply(&self, changed: Vec<LinkChange>) {
        let Some(state) = self.upgrade() else {
            return;
        };
        let mut state = lock(&state);
        let state = &mut *state;
        for change in changed {
            // Userspace carries what is for an interface that is gone.
            let (index, mtu) = match change {
                LinkChange::Mtu(link) => (link.index, link.mtu),
                LinkChange::Removed(index) => (index, 0),
            };
            let Some((known, _)) = state.interfaces.get_mut(&index) else {
                continue;
            };
            *known = mtu;
            if mtu == 0 {
                state.interfaces.remove(&index);
            }
            for (ends, peer) in state
                .known
                .iter()
                .filter(|(_, peer)| peer.interface == index)
            {
                if let Err(error) = state.peers.set(peer.number, peer_of(*ends, index, mtu), 0) {
                    tracing::warn!("cannot write the new MTU of interface {index}: {error}");
                }
            }
        }
    }
}

// Frees numbers once no program can still use them, and tells who waits for that.
//
// It relies on Linux waiting for all running programs after an update of an array
// of maps, as the reclaim of the shortcuts does. Each wait interrupts every CPU:
// the numbers of many changes share one.
fn reclaim(mut grace: Grace, numbers: &Mutex<Numbers>, tasks: &Receiver<Task>) {
    const TOGETHER: Duration = Duration::from_millis(10);
    while let Ok(first) = tasks.recv() {
        let (mut retired, mut waiting) = (Vec::new(), Vec::new());
        let end = Instant::now() + TOGETHER;
        let mut next = Some(first);
        while let Some(task) = next {
            match task {
                Task::Retire(number) => retired.push(number),
                Task::Settle(settled) => waiting.push(settled),
            }
            // Who waits for the programs does not wait for more numbers.
            let more = match waiting.is_empty() {
                true => end.saturating_duration_since(Instant::now()),
                false => Duration::ZERO,
            };
            next = tasks.recv_timeout(more).ok();
        }
        if let Err(error) = grace.wait() {
            tracing::warn!("cannot free the memory of ended sessions: {error}");
            return;
        }
        let mut numbers = lock(numbers);
        for number in retired {
            match number {
                Number::Source(number) => numbers.sources.give(number, 1),
                Number::Rules(first, count) => {
                    // Most rules have no Ethernet filters.
                    let _ = numbers.frame_filters.remove(&first);
                    numbers.rules.give(first, count);
                }
                Number::Peer(number) => numbers.peers.give(number, 1),
                Number::Limit(number) => numbers.limits.give(number, 1),
                Number::Counter(number) => {
                    let _ = numbers.usage.remove(&number);
                    numbers.counters.give(number, 1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::mem::offset_of;
    use std::net::Ipv4Addr;

    use super::*;
    use crate::RemoteTunnel;

    #[test]
    fn map_layouts_have_no_implicit_padding() {
        assert_eq!(size_of::<AddressKey>(), 4 + 4 + 8);
        assert_eq!(size_of::<RouteKey>() * 8, (ROUTE_BITS + 128) as usize);
        assert_eq!(size_of::<layout::Action>(), 4 + 5 * 4);
        assert_eq!(size_of::<SourceState>(), 20 + 4 + 4 + 8 + 4 + 24);
        assert_eq!(
            size_of::<Rule>(),
            size_of::<Filter>() + 8 + size_of::<layout::Action>()
        );
        assert_eq!(size_of::<Tunnel6Key>(), 20);
        assert_eq!(size_of::<Peer>(), 2 * 16 + 4 * 4);
        assert_eq!(size_of::<Usage>(), 16);
        assert_eq!(size_of::<layout::Limit>(), size_of::<Schedule>());
        assert_eq!(
            offset_of!(layout::Limit, octet),
            offset_of!(Schedule, octet)
        );
        assert_eq!(
            offset_of!(layout::Limit, burst),
            offset_of!(Schedule, burst)
        );
        assert_eq!(offset_of!(layout::Limit, next), offset_of!(Schedule, next));
    }

    #[test]
    fn a_network_has_the_key_of_its_length() {
        let key = |address: &str, length| Key::network(3, address.parse().unwrap(), length);
        let one = key("10.45.0.2", 32);
        assert!(matches!(one, Key::Address(key) if key.address == [10, 45, 0, 2, 0, 0, 0, 0]));
        // Host bits do not matter.
        assert!(key("2001:db8:45:2::7", 64) == key("2001:db8:45:2::", 64));
        assert!(matches!(key("2001:db8::", 64), Key::Address(key) if key.version == 6));
        let network = key("10.99.0.7", 24);
        assert!(network == key("10.99.0.0", 24));
        assert!(matches!(network, Key::Route(key, 24) if key.address[..4] == [10, 99, 0, 0]));
        assert!(matches!(key("0.0.0.0", 0), Key::Route(_, 0)));
        assert!(matches!(key("2001:db8::1", 128), Key::Route(key, 128) if key.address[15] == 1));
    }

    fn ip(arguments: &str) {
        let status = std::process::Command::new("ip")
            .args(arguments.split(' '))
            .status();
        assert!(status.unwrap().success(), "ip {arguments}");
    }

    fn until(what: &str, done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(5), "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    // In a network namespace of its own, with peers behind `oxsp` and a device.
    fn programs() -> (Programs, u32) {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        for line in [
            "link add oxsp type dummy",
            "addr add 192.0.2.1/24 dev oxsp",
            "link set oxsp up",
            "link add oxsn type dummy",
            "link set oxsn up",
        ] {
            ip(line);
        }
        let device = Netlink::new().unwrap().index_of("oxsn").unwrap();
        (Programs::load().unwrap(), device)
    }

    // What the sessions of a test share.
    struct Shared {
        counter: Counter,
        limit: Limit,
    }

    impl Shared {
        fn new(programs: &Programs) -> Self {
            Self {
                counter: programs.counter().unwrap(),
                limit: programs.limit().unwrap(),
            }
        }
    }

    impl Elements for Shared {
        fn counter(&self, _: u16) -> Option<u32> {
            Some(self.counter.number())
        }

        fn limit(&self, _: u16) -> Option<u32> {
            Some(self.limit.number())
        }
    }

    // An anchor of the UE with this number.
    fn anchor(device: u32, ue: u32) -> Forwarding {
        let n3 = "192.0.2.1:2152".parse().unwrap();
        let gnb = RemoteTunnel::new("192.0.2.9:2152".parse().unwrap(), ue);
        let address = Ipv4Addr::from(0x0a2d_0000 + ue).into();
        let mut anchor =
            Forwarding::new().from_tunnel(n3, ue, Action::network_of(device).counter(1));
        let origin = Origin::Network {
            device,
            addresses: vec![(address, 32)],
        };
        let down = Action::tunnel(n3, gnb).qfi(9).limit(1);
        anchor.sources.push((origin, down.into()));
        anchor
    }

    #[test]
    #[ignore = "needs CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON"]
    fn an_ended_session_leaves_nothing_in_the_maps() {
        crate::bounded(|| {
            let (programs, device) = programs();
            let shared = Shared::new(&programs);
            for round in 0..200 {
                for ue in 1..=5 {
                    programs.forward(ue.into(), &anchor(device, ue), &shared);
                }
                if round % 10 == 9 {
                    let (settled, mut wait) = tokio::sync::mpsc::channel(1);
                    programs.settle(settled);
                    assert!(wait.blocking_recv().is_none());
                }
            }
            {
                let state = lock(&programs.state);
                assert_eq!(state.sessions.len(), 5);
                assert_eq!(state.tunnels.keys().count(), 5);
                assert_eq!(state.known.len(), 1);
                assert_eq!(state.devices[&device].0, 5);
                // The numbers of the former sources are used again.
                assert!(lock(&state.numbers).sources.next < 500);
            }
            let without_a_route = Forwarding::new().from_tunnel(
                "192.0.2.1:2152".parse().unwrap(),
                1,
                Action::tunnel(
                    "192.0.2.1:2152".parse().unwrap(),
                    RemoteTunnel::new("203.0.113.1:2152".parse().unwrap(), 1),
                ),
            );
            programs.forward(1, &without_a_route, &shared);
            assert_eq!(
                lock(&programs.state).flags.get(&OTHER_SESSIONS, 0).unwrap(),
                1
            );
            programs.end(1);
            programs.end(2);
            programs.remove_device(device);
            shared.limit.schedule().next.store(7, Ordering::Relaxed);
            drop(shared);
            let state = lock(&programs.state);
            assert_eq!(state.sessions.len(), 0);
            assert_eq!(state.tunnels.keys().count(), 0);
            assert_eq!(state.addresses.keys().count(), 0);
            assert!(state.known.is_empty() && state.devices.is_empty());
            // The sessions of the device are userspace's.
            assert_eq!(state.others.len(), 3);
            drop(state);
            until("the numbers come back", || {
                let numbers = lock(&programs.numbers);
                let all = |pool: &Pool| {
                    let rows = pool.free.iter().zip(0..);
                    let free: u32 = rows.map(|(row, log)| (row.len() as u32) << log).sum();
                    free == pool.next - 1
                };
                all(&numbers.sources)
                    && all(&numbers.rules)
                    && numbers.frame_filters.keys().count() == 0
                    && all(&numbers.peers)
                    && all(&numbers.counters)
                    && all(&numbers.limits)
                    && numbers.usage.keys().count() == 0
            });
            // The next limit with the number starts anew.
            let next = Shared::new(&programs).limit;
            assert_eq!(
                (next.number(), next.schedule().next.load(Ordering::Relaxed)),
                (1, 0)
            );
        });
    }

    #[test]
    fn a_long_row_gives_its_numbers_to_short_ones() {
        let mut pool = Pool::new(1 + 64);
        let long = [pool.take(32).unwrap(), pool.take(20).unwrap()];
        assert!(pool.take(1).is_err());
        pool.give(long[0], 32);
        pool.give(long[1], 20);
        let mut numbers: Vec<u32> = (0..16)
            .map(|_| pool.take(3).unwrap())
            .flat_map(|first| first..first + 4)
            .collect();
        numbers.sort_unstable();
        assert_eq!(numbers, Vec::from_iter(1..=64));
        assert!(pool.take(1).is_err());
    }

    #[test]
    #[ignore = "needs CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON"]
    fn the_programs_follow_the_mtu_of_an_interface() {
        crate::bounded(|| {
            let (programs, device) = programs();
            programs.forward(1, &anchor(device, 1), &Shared::new(&programs));
            let mtu = || {
                let state = lock(&programs.state);
                let number = state.known.values().next().unwrap().number;
                state.peers.get(&number, 0).unwrap().mtu
            };
            assert_eq!(mtu(), 1500);
            ip("link set oxsp mtu 1400");
            until("the new MTU", || mtu() == 1400);
            ip("link delete oxsp");
            until("the interface goes", || mtu() == 0);
            assert!(lock(&programs.state).interfaces.is_empty());
        });
    }
}
