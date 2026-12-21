//! The global IPv6 addresses of the TUNs: one watcher for each network
//! namespace, a thread that Linux announces the addresses of its links to,
//! and that tells each TUN its own.
//!
//! Linux announces an address again each time a Router Advertisement
//! refreshes its lifetimes: the watcher keeps the addresses that it has seen
//! on each TUN, so that each is told, and has its rule or its route, once.
//! Announcements that found the socket full are lost (`ENOBUFS`): it then
//! asks Linux for every address. For the prefix of each address, a TUN in
//! policy mode gets a rule by source, which goes with the address, or with
//! the TUN; a TUN of a VRF that has more than one session of IPv6 gets a
//! default route from that prefix in the VRF's table, which goes with the
//! address, or with the TUN's device.

use super::error::context;
use crate::netlink::{AddressEvents, Ipv6Address, Netlink, Rule, SourceRoute};
use crate::path::lock;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// A network namespace: the device and the inode of its file.
pub(super) type Namespace = (u64, u64);

/// The watcher of each network namespace that has a TUN with IPv6.
static WATCHERS: Mutex<Vec<(Namespace, Arc<Watcher>)>> = Mutex::new(Vec::new());

struct Watcher {
    tuns: Mutex<HashMap<u32, Watched>>,
    /// Set when its last TUN goes, after which its thread ends.
    stop: AtomicBool,
}

/// What a TUN gets for the prefix of each of its global IPv6 addresses.
#[derive(Clone, Copy, Debug)]
pub(super) enum BySource {
    /// A rule by source to the TUN's table, at `priority`: policy mode.
    Rule { table: u32, priority: u32 },
    /// A default route from the prefix through the TUN, in the VRF's
    /// `table`, with the session's `metric`.
    Route { table: u32, metric: u32 },
}

/// The rule or the route of one prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    Rule(Rule),
    Route(SourceRoute),
}

impl Entry {
    fn add(self, netlink: &mut Netlink) -> io::Result<()> {
        #[cfg(test)]
        if tests::REFUSED.get() {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        match self {
            Entry::Rule(rule) => netlink.add_rule(rule),
            Entry::Route(route) => netlink.add_source_route(route),
        }
    }

    fn delete(self, netlink: &mut Netlink) -> io::Result<()> {
        match self {
            Entry::Rule(rule) => netlink.delete_rule(rule),
            Entry::Route(route) => netlink.delete_source_route(route),
        }
    }
}

/// What the watcher keeps of a TUN.
struct Watched {
    index: u32,
    /// The addresses seen there, with the length of their prefix.
    seen: BTreeMap<Ipv6Addr, u8>,
    by_source: Option<BySource>,
    addresses: watch::Sender<Vec<Ipv6Addr>>,
}

impl Watched {
    /// The rule or the route of `address/prefix`.
    fn entry(&self, address: Ipv6Addr, prefix: u8) -> Option<Entry> {
        let source = masked(address, prefix);
        self.by_source.map(|by_source| match by_source {
            BySource::Rule { table, priority } => Entry::Rule(Rule {
                source: IpAddr::V6(source),
                prefix,
                table,
                priority,
            }),
            BySource::Route { table, metric } => Entry::Route(SourceRoute {
                source,
                prefix,
                index: self.index,
                table,
                metric,
            }),
        })
    }

    /// The rules by source of every address seen: the routes go with the
    /// TUN's device.
    fn all_rules(&self) -> Vec<Rule> {
        let mut rules: Vec<Rule> = self
            .seen
            .iter()
            .filter_map(|(&address, &prefix)| match self.entry(address, prefix) {
                Some(Entry::Rule(rule)) => Some(rule),
                _ => None,
            })
            .collect();
        rules.dedup();
        rules
    }

    fn has_entry(&self, entry: Entry) -> bool {
        self.seen
            .iter()
            .any(|(&address, &prefix)| self.entry(address, prefix) == Some(entry))
    }

    /// Take `address/prefix` among the TUN's addresses, once its prefix has
    /// its rule or its route, which `netlink` adds where no address seen has
    /// brought it. An address whose rule or route Linux refuses is not
    /// taken: the next announcement of it tries again.
    fn take(&mut self, address: Ipv6Addr, prefix: u8, netlink: &mut Netlink) -> io::Result<()> {
        if self.seen.contains_key(&address) {
            return Ok(());
        }
        let entry = self.entry(address, prefix);
        if let Some(entry) = entry.filter(|&entry| !self.has_entry(entry)) {
            match entry.add(netlink) {
                Err(error) if error.raw_os_error() != Some(libc::EEXIST) => {
                    return Err(context(error, format_args!("add {entry:?}")));
                }
                _ => {}
            }
        }
        self.seen.insert(address, prefix);
        self.publish();
        Ok(())
    }

    fn publish(&self) {
        let addresses: Vec<Ipv6Addr> = self.seen.keys().copied().collect();
        self.addresses.send_if_modified(|current| {
            let modified = *current != addresses;
            *current = addresses;
            modified
        });
    }
}

fn masked(address: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let bits = u128::from(address);
    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    Ipv6Addr::from(bits & mask)
}

/// A TUN's place with the watcher of its namespace.
#[cfg_attr(test, derive(Clone))]
pub(super) struct Registration {
    watcher: Arc<Watcher>,
    index: u32,
}

/// Watch the global IPv6 addresses of link `index` of this thread's network
/// namespace, each of whose prefixes gets what `by_source` says. Linux
/// announces to the watcher every address added from now on; a TUN is told
/// of an address once its prefix has its rule or its route.
pub(super) fn register(
    index: u32,
    by_source: Option<BySource>,
) -> io::Result<(Registration, watch::Receiver<Vec<Ipv6Addr>>)> {
    let namespace = namespace()?;
    let (addresses, receiver) = watch::channel(Vec::new());
    let watched = Watched {
        index,
        seen: BTreeMap::new(),
        by_source,
        addresses,
    };
    let mut watchers = lock(&WATCHERS);
    let watcher = match watchers.iter().find(|(id, _)| *id == namespace) {
        Some((_, watcher)) => watcher.clone(),
        None => {
            let watcher = start()?;
            watchers.push((namespace, watcher.clone()));
            watcher
        }
    };
    lock(&watcher.tuns).insert(index, watched);
    Ok((Registration { watcher, index }, receiver))
}

/// Give TUN `index` of this thread's network namespace what `by_source`
/// says for the prefix of each of its global IPv6 addresses: from now on,
/// and with `netlink` for each address already seen.
pub(super) fn route_by_source(
    index: u32,
    by_source: BySource,
    netlink: &mut Netlink,
) -> io::Result<()> {
    let namespace = namespace()?;
    let watchers = lock(&WATCHERS);
    let Some((_, watcher)) = watchers.iter().find(|(id, _)| *id == namespace) else {
        return Ok(());
    };
    let mut tuns = lock(&watcher.tuns);
    let Some(watched) = tuns.get_mut(&index) else {
        return Ok(());
    };
    watched.by_source = Some(by_source);
    let mut entries: Vec<Entry> = watched
        .seen
        .iter()
        .filter_map(|(&address, &prefix)| watched.entry(address, prefix))
        .collect();
    entries.dedup();
    for entry in entries {
        match entry.add(netlink) {
            Err(error) if error.raw_os_error() != Some(libc::EEXIST) => {
                return Err(context(error, format_args!("add {entry:?}")));
            }
            _ => {}
        }
    }
    Ok(())
}

impl Registration {
    /// Tell the TUN of `address/128`, which the caller gave it: the prefix
    /// has its rule or its route when this returns, whenever the watcher
    /// hears of the address.
    pub(super) fn written(&self, address: Ipv6Addr, netlink: &mut Netlink) -> io::Result<()> {
        (lock(&self.watcher.tuns).get_mut(&self.index))
            .map_or(Ok(()), |watched| watched.take(address, 128, netlink))
    }

    /// Stop watching the TUN, and remove the rules of its addresses with
    /// `netlink`: the first failure is returned. Its routes go with its
    /// device.
    pub(super) fn close(self, netlink: &mut Netlink) -> io::Result<()> {
        let watched = {
            let mut watchers = lock(&WATCHERS);
            let mut tuns = lock(&self.watcher.tuns);
            let watched = tuns.remove(&self.index);
            if tuns.is_empty() {
                watchers.retain(|(_, watcher)| !Arc::ptr_eq(watcher, &self.watcher));
                self.watcher.stop.store(true, Ordering::Relaxed);
            }
            watched
        };
        let mut failure = None;
        for rule in watched
            .map(|watched| watched.all_rules())
            .unwrap_or_default()
        {
            match netlink.delete_rule(rule) {
                Err(error) if !matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {
                    failure.get_or_insert(error);
                }
                _ => {}
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

pub(super) fn namespace() -> io::Result<Namespace> {
    let file = std::fs::metadata("/proc/thread-self/ns/net")?;
    Ok((file.dev(), file.ino()))
}

/// A watcher of this thread's network namespace, and its thread, which is in
/// that namespace too.
fn start() -> io::Result<Arc<Watcher>> {
    let events = AddressEvents::new()?;
    let requests = Netlink::new()?;
    let watcher = Arc::new(Watcher {
        tuns: Mutex::new(HashMap::new()),
        stop: AtomicBool::new(false),
    });
    #[cfg(test)]
    if tests::DEAF.get() {
        return Ok(watcher);
    }
    let thread = watcher.clone();
    std::thread::Builder::new()
        .name("gtp-u addresses".into())
        .spawn(move || {
            if let Err(error) = thread.run(events, requests) {
                tracing::warn!(
                    "the global IPv6 addresses of the TUNs are no longer watched: {error}"
                );
            }
        })?;
    Ok(watcher)
}

impl Watcher {
    /// Tell each TUN the addresses that Linux announces, until `stop`. When
    /// announcements were lost it asks for every address. An error that the
    /// socket does not recover from gives it another, after which it asks
    /// again too; a second such error within a second ends it, with that
    /// error.
    fn run(&self, mut events: AddressEvents, mut requests: Netlink) -> io::Result<()> {
        let mut listened_again: Option<Instant> = None;
        while !self.stop.load(Ordering::Relaxed) {
            match events.next() {
                Ok(changes) => self.apply(&mut requests, changes),
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                    self.ask(&mut requests)?;
                }
                Err(error) => {
                    if listened_again.is_some_and(|at| at.elapsed() < Duration::from_secs(1)) {
                        return Err(error);
                    }
                    tracing::warn!(
                        "the watcher of the IPv6 addresses lost the announcements ({error}): \
                         it listens again"
                    );
                    events = AddressEvents::new()?;
                    listened_again = Some(Instant::now());
                    self.ask(&mut requests)?;
                }
            }
        }
        Ok(())
    }

    /// Every address that Linux has, against those seen on each TUN. The
    /// TUNs are locked before the list is read: an address that is written
    /// to a TUN meanwhile is taken after it, and is not missed in the list.
    fn ask(&self, requests: &mut Netlink) -> io::Result<()> {
        let mut tuns = lock(&self.tuns);
        let present = requests.ipv6_addresses()?;
        #[cfg(test)]
        tests::listed();
        let changes = changes(&tuns, &present);
        change(&mut tuns, requests, changes);
        Ok(())
    }

    fn apply(&self, requests: &mut Netlink, changes: Vec<(Ipv6Address, bool)>) {
        change(&mut lock(&self.tuns), requests, changes);
    }
}

/// Take the addresses that Linux added to each TUN of `tuns`, and forget
/// those that it removed.
fn change(
    tuns: &mut HashMap<u32, Watched>,
    requests: &mut Netlink,
    changes: Vec<(Ipv6Address, bool)>,
) {
    for (change, added) in changes {
        let Some(watched) = tuns.get_mut(&change.index) else {
            continue;
        };
        if added {
            if let Err(error) = watched.take(change.address, change.prefix, requests) {
                tracing::warn!("{error}");
            }
            continue;
        }
        if watched.seen.remove(&change.address).is_none() {
            continue;
        }
        let entry = watched.entry(change.address, change.prefix);
        if let Some(entry) = entry.filter(|&entry| !watched.has_entry(entry)) {
            match entry.delete(requests) {
                Err(error) if !matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {
                    tracing::warn!("remove {entry:?}: {error}");
                }
                _ => {}
            }
        }
        watched.publish();
    }
}

/// What `present`, every address of the namespace, adds to the addresses
/// seen on each TUN of `tuns`, and removes.
fn changes(tuns: &HashMap<u32, Watched>, present: &[Ipv6Address]) -> Vec<(Ipv6Address, bool)> {
    let mut changes: Vec<(Ipv6Address, bool)> = present
        .iter()
        .filter(|address| tuns.contains_key(&address.index))
        .map(|&address| (address, true))
        .collect();
    for (&index, watched) in tuns {
        for (&address, &prefix) in &watched.seen {
            let gone = !present
                .iter()
                .any(|seen| seen.index == index && seen.address == address);
            if gone {
                changes.push((
                    Ipv6Address {
                        index,
                        address,
                        prefix,
                    },
                    false,
                ));
            }
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::{Addresses, Ipv6, Routing, TunConfig, TunPort, Vrf};

    thread_local! {
        /// Set by a test whose watcher hears of no address, as one that has
        /// had no CPU yet.
        pub(super) static DEAF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Set by a test on whose thread Linux refuses every rule and route
        /// by source.
        pub(super) static REFUSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// What a test does once `ask` has read the list of the addresses.
        static LISTED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn listed() {
        if let Some(then) = LISTED.take() {
            then();
        }
    }

    /// An index that no device has.
    const NO_DEVICE: u32 = i32::MAX as u32;

    /// A watcher without its thread, and its TUN `NO_DEVICE`.
    fn one_tun(
        by_source: Option<BySource>,
    ) -> (Arc<Watcher>, Registration, watch::Receiver<Vec<Ipv6Addr>>) {
        let (mut tun, addresses) = watched(by_source);
        tun.index = NO_DEVICE;
        let watcher = Arc::new(Watcher {
            tuns: Mutex::new(HashMap::from([(NO_DEVICE, tun)])),
            stop: AtomicBool::new(false),
        });
        let registration = Registration {
            watcher: watcher.clone(),
            index: NO_DEVICE,
        };
        (watcher, registration, addresses)
    }

    /// A written address that Linux gives no route by source is an error,
    /// also when the watcher heard of the address first and failed too, and
    /// is not among the TUN's addresses.
    #[test]
    fn a_written_address_without_its_route_is_an_error() {
        // A route through no device: Linux refuses it.
        let (watcher, registration, addresses) = one_tun(Some(BySource::Route {
            table: 32013,
            metric: 10,
        }));
        let mut netlink = Netlink::new().unwrap();
        let announced = address(NO_DEVICE, "2001:db8:46::2", 128);
        for heard_first in [false, true] {
            if heard_first {
                watcher.apply(&mut netlink, vec![(announced, true)]);
            }
            registration
                .written(announced.address, &mut netlink)
                .expect_err("no route by source, and no error");
            assert_eq!(*addresses.borrow(), Vec::<Ipv6Addr>::new());
        }
    }

    /// The watcher that lost announcements asks for every address: one that
    /// a TUN gets once the list is read stays among the TUN's addresses.
    #[test]
    fn an_address_written_after_the_list_was_read_stays() {
        let (watcher, registration, addresses) = one_tun(None);
        let written: Ipv6Addr = "2001:db8:46::2".parse().unwrap();
        let write = {
            let watcher = watcher.clone();
            let done = std::rc::Rc::new(std::cell::Cell::new(false));
            move || {
                // As soon as the lock of the TUNs lets it
                if !done.get() && watcher.tuns.try_lock().is_ok() {
                    done.set(true);
                    registration
                        .written(written, &mut Netlink::new().unwrap())
                        .unwrap();
                }
            }
        };
        LISTED.set(Some(Box::new(write.clone())));
        watcher.ask(&mut Netlink::new().unwrap()).unwrap();
        write();
        assert_eq!(*addresses.borrow(), [written]);
    }

    /// `create` returns the error, and leaves no TUN.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_tun_whose_written_address_gets_no_rule_is_not_made() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "a network namespace of its own: {}",
            io::Error::last_os_error()
        );
        DEAF.set(true);
        REFUSED.set(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _runtime = runtime.enter();
        let routing = Routing::UePolicy {
            addresses: Addresses::ipv6(Ipv6::Address("2001:db8:46::2".parse().unwrap())),
            table: 32014,
            priority: 15014,
        };
        let error = TunPort::create(TunConfig::new("oxrefused", routing))
            .expect_err("a TUN whose address has no rule");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert!(error.to_string().contains("2001:db8:46::2"), "{error}");
        crate::tun::retired(Duration::from_secs(10));
        let devices = std::fs::read_to_string("/proc/thread-self/net/dev").unwrap();
        assert!(!devices.contains("oxrefused"), "{devices}");
    }

    /// A written IPv6 address has its rule by source, or its route by source
    /// in a VRF of two sessions, and is among the TUN's addresses when
    /// `create` returns, before the watcher hears of it.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_written_address_is_routed_once_the_tun_is_made() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "a network namespace of its own: {}",
            io::Error::last_os_error()
        );
        DEAF.set(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _runtime = runtime.enter();
        let ip = |arguments: &str| {
            let output = std::process::Command::new("ip")
                .args(arguments.split(' '))
                .output()
                .unwrap();
            assert!(output.status.success(), "ip {arguments}");
            String::from_utf8(output.stdout).unwrap()
        };
        let create = |name: &str, address: &str, routing: &dyn Fn(Addresses) -> Routing| {
            let address: Ipv6Addr = address.parse().unwrap();
            let routing = routing(Addresses::ipv6(Ipv6::Address(address)));
            let port = TunPort::create(TunConfig::new(name, routing)).unwrap();
            assert_eq!(*port.ipv6_addresses().borrow(), [address], "{name}");
            port
        };

        let policy = create("oxdeaf1", "2001:db8:46::2", &|addresses| {
            Routing::UePolicy {
                addresses,
                table: 32011,
                priority: 15011,
            }
        });
        let rules = ip("-6 rule show");
        assert!(
            rules.contains("15011:\tfrom 2001:db8:46::2 lookup 32011"),
            "{rules}"
        );
        policy.close().unwrap();
        let rules = ip("-6 rule show");
        assert!(!rules.contains("15011"), "{rules}");

        let vrf = Vrf::create("oxdeaf", 32012).unwrap();
        let session = |name, address, metric| {
            create(name, address, &|addresses| Routing::UeVrf {
                vrf: vrf.clone(),
                addresses,
                metric,
            })
        };
        let first = session("oxdeaf2", "2001:db8:47::2", 10);
        let second = session("oxdeaf3", "2001:db8:48::2", 20);
        let routes = ip("-6 route show table 32012");
        for route in [
            "default from 2001:db8:47::2 dev oxdeaf2",
            "default from 2001:db8:48::2 dev oxdeaf3",
        ] {
            assert!(routes.contains(route), "{route} is not in\n{routes}");
        }
        second.close().unwrap();
        first.close().unwrap();
    }

    fn watched(by_source: Option<BySource>) -> (Watched, watch::Receiver<Vec<Ipv6Addr>>) {
        let (addresses, receiver) = watch::channel(Vec::new());
        let watched = Watched {
            index: 7,
            seen: BTreeMap::new(),
            by_source,
            addresses,
        };
        (watched, receiver)
    }

    fn address(index: u32, text: &str, prefix: u8) -> Ipv6Address {
        Ipv6Address {
            index,
            address: text.parse().unwrap(),
            prefix,
        }
    }

    /// The rule of an address is for its prefix: one rule for two addresses
    /// of one prefix, which goes with the last of them.
    #[test]
    fn the_rule_of_an_address_is_for_its_prefix() {
        let (mut tun, _) = watched(Some(BySource::Rule {
            table: 100,
            priority: 20000,
        }));
        let first: Ipv6Addr = "2001:db8:46::1111:2222:3333:4444".parse().unwrap();
        let Some(Entry::Rule(rule)) = tun.entry(first, 64) else {
            panic!("a rule");
        };
        assert_eq!(rule.source, "2001:db8:46::".parse::<IpAddr>().unwrap());
        assert_eq!((rule.prefix, rule.table, rule.priority), (64, 100, 20000));
        tun.seen.insert(first, 64);
        tun.seen.insert("2001:db8:46::5".parse().unwrap(), 64);
        tun.seen.insert("2001:db8:64::7".parse().unwrap(), 128);
        assert_eq!(tun.all_rules().len(), 2);
        assert!(tun.has_entry(Entry::Rule(rule)));
        tun.seen.remove(&first);
        assert!(tun.has_entry(Entry::Rule(rule)));
        let (vrf, _) = watched(None);
        assert_eq!(vrf.entry(first, 64), None);
    }

    /// In a VRF, the route of an address is a default route from its
    /// prefix through the TUN, in the VRF's table, with the session's
    /// metric: no rule goes with the TUN.
    #[test]
    fn the_route_of_an_address_is_from_its_prefix() {
        let (mut tun, _) = watched(Some(BySource::Route {
            table: 100,
            metric: 2,
        }));
        let address: Ipv6Addr = "2001:db8:48::1111:2222:3333:4444".parse().unwrap();
        assert_eq!(
            tun.entry(address, 64),
            Some(Entry::Route(SourceRoute {
                source: "2001:db8:48::".parse().unwrap(),
                prefix: 64,
                index: 7,
                table: 100,
                metric: 2,
            }))
        );
        tun.seen.insert(address, 64);
        assert!(tun.all_rules().is_empty());
    }

    /// After lost announcements, every address of the namespace gives the
    /// addresses of the TUNs that were added and those that went, and none
    /// of another link.
    #[test]
    fn asking_again_gives_what_was_added_and_what_went() {
        let mut tuns = HashMap::new();
        let (mut seven, _) = watched(None);
        seven.seen.insert("2001:db8:46::1".parse().unwrap(), 64);
        seven.seen.insert("2001:db8:47::1".parse().unwrap(), 64);
        tuns.insert(7, seven);
        tuns.insert(9, watched(None).0);
        let present = [
            address(7, "2001:db8:46::1", 64),
            address(7, "2001:db8:48::1", 64),
            address(9, "2001:db8:64::9", 128),
            address(2, "2001:db8:ffff::1", 64),
        ];
        let mut found = changes(&tuns, &present);
        found.sort_by_key(|(address, added)| (address.index, address.address, *added));
        assert_eq!(
            found,
            [
                (address(7, "2001:db8:46::1", 64), true),
                (address(7, "2001:db8:47::1", 64), false),
                (address(7, "2001:db8:48::1", 64), true),
                (address(9, "2001:db8:64::9", 128), true),
            ]
        );
    }

    /// A TUN is told each address once, however often Linux announces it,
    /// and that it went.
    #[test]
    fn each_address_is_told_once() {
        let watcher = Watcher {
            tuns: Mutex::new(HashMap::new()),
            stop: AtomicBool::new(false),
        };
        let (tun, mut receiver) = watched(None);
        lock(&watcher.tuns).insert(7, tun);
        // No rule is written in VRF mode: the socket is never used.
        let mut requests = Netlink::new().unwrap();
        let first = address(7, "2001:db8:46::1", 64);
        watcher.apply(&mut requests, vec![(first, true)]);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(*receiver.borrow_and_update(), [first.address]);
        watcher.apply(
            &mut requests,
            vec![(first, true), (address(8, "2001:db8:99::1", 64), true)],
        );
        assert!(!receiver.has_changed().unwrap());
        watcher.apply(&mut requests, vec![(first, false)]);
        assert!(receiver.has_changed().unwrap());
        assert!(receiver.borrow_and_update().is_empty());
    }
}
