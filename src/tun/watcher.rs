//! Watches the global IPv6 addresses of the TUNs, with one thread per network
//! namespace.
//!
//! Linux announces an address again each time that a Router Advertisement
//! refreshes it, so the watcher remembers the addresses that it has seen. If
//! the socket overflows (`ENOBUFS`), the watcher asks Linux for all addresses.
//!
//! The prefix of each address gets a rule by source in policy mode. In a VRF
//! with several IPv6 sessions, it gets a default route by source.

use super::error::context;
use crate::netlink::{AddressEvents, Ipv6Address, Netlink, Rule, SourceRoute};
use crate::path::lock;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{fmt, io};
use tokio::sync::watch;

// The device and the inode of the namespace's file.
pub(super) type Namespace = (u64, u64);

static WATCHERS: Mutex<Vec<(Namespace, Arc<Watcher>)>> = Mutex::new(Vec::new());

struct Watcher {
    tuns: Mutex<HashMap<u32, Watched>>,
    // Set when the last TUN goes.
    stop: AtomicBool,
    // Whether the thread failed. It changes under the lock of `WATCHERS`.
    failed: AtomicBool,
    // Test: makes the thread fail.
    #[cfg(test)]
    broken: AtomicBool,
}

// What the prefix of each address gets.
#[derive(Clone, Copy, Debug)]
pub(super) enum BySource {
    // Policy mode.
    Rule { table: u32, priority: u32 },
    // In a VRF.
    Route { table: u32, metric: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    Rule(Rule),
    Route(SourceRoute),
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Entry::Rule(Rule {
                source,
                prefix,
                table,
                priority,
            }) => write!(f, "rule {priority} from {source}/{prefix} to table {table}"),
            Entry::Route(SourceRoute {
                source,
                prefix,
                table,
                ..
            }) => write!(f, "default route from {source}/{prefix} to table {table}"),
        }
    }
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

struct Watched {
    index: u32,
    // With the prefix length.
    seen: BTreeMap<Ipv6Addr, u8>,
    by_source: Option<BySource>,
    addresses: watch::Sender<Vec<Ipv6Addr>>,
}

impl Watched {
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

    // Only rules: the routes go with the device.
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

    // Adds the rule or route first. On an error the address is not recorded, so
    // the next announcement tries again.
    fn take(&mut self, address: Ipv6Addr, prefix: u8, netlink: &mut Netlink) -> io::Result<()> {
        if self.seen.contains_key(&address) {
            return Ok(());
        }
        let entry = self.entry(address, prefix);
        if let Some(entry) = entry.filter(|&entry| !self.has_entry(entry)) {
            match entry.add(netlink) {
                Err(error) if error.raw_os_error() != Some(libc::EEXIST) => {
                    return Err(context(error, format_args!("add {entry}")));
                }
                _ => {}
            }
        }
        self.seen.insert(address, prefix);
        self.publish();
        Ok(())
    }

    // Ends the receivers. Without the empty list, `Receiver::wait_for` would find
    // the last addresses after the end too.
    fn end(&mut self) {
        self.addresses.send_replace(Vec::new());
        self.addresses = watch::Sender::new(Vec::new());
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

#[cfg_attr(test, derive(Clone))]
pub(super) struct Registration {
    watcher: Arc<Watcher>,
    index: u32,
}

// A TUN is told of an address once its prefix has its rule or route.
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
            let watcher = Arc::new(Watcher::new(HashMap::new()));
            follow(&watcher)?;
            watchers.push((namespace, watcher.clone()));
            watcher
        }
    };
    if watcher.failed.load(Ordering::Relaxed) {
        follow(&watcher)?;
        watcher.failed.store(false, Ordering::Relaxed);
    }
    lock(&watcher.tuns).insert(index, watched);
    Ok((Registration { watcher, index }, receiver))
}

// Applies to the addresses already seen and to later ones.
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
                return Err(context(error, format_args!("add {entry}")));
            }
            _ => {}
        }
    }
    Ok(())
}

impl Registration {
    // For an address that the caller added itself. The rule or route is in
    // place on return.
    pub(super) fn written(&self, address: Ipv6Addr, netlink: &mut Netlink) -> io::Result<()> {
        (lock(&self.watcher.tuns).get_mut(&self.index))
            .map_or(Ok(()), |watched| watched.take(address, 128, netlink))
    }

    // Removes the rules and returns the first error. The routes go with the
    // device.
    pub(super) fn close(self, netlink: &mut Netlink) -> io::Result<()> {
        let watched = {
            let mut watchers = lock(&WATCHERS);
            let mut tuns = lock(&self.watcher.tuns);
            let mut watched = tuns.remove(&self.index);
            if let Some(watched) = &mut watched {
                watched.end();
            }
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

// Starts the thread, in the network namespace of this thread.
fn follow(watcher: &Arc<Watcher>) -> io::Result<()> {
    let events = AddressEvents::new()?;
    let mut requests = Netlink::new()?;
    // What a former thread missed.
    let behind = !lock(&watcher.tuns).is_empty() && !watcher.ask(&mut requests)?;
    #[cfg(test)]
    if tests::DEAF.get() {
        return Ok(());
    }
    let thread = watcher.clone();
    std::thread::Builder::new()
        .name("gtp-u addresses".into())
        .spawn(move || {
            if let Err(error) = thread.run(events, requests, behind) {
                tracing::warn!(
                    "new IPv6 addresses of the TUNs get no rule or route any more: {error}"
                );
                thread.fail();
            }
        })?;
    Ok(())
}

impl Watcher {
    fn new(tuns: HashMap<u32, Watched>) -> Self {
        Self {
            tuns: Mutex::new(tuns),
            stop: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            #[cfg(test)]
            broken: AtomicBool::new(false),
        }
    }

    // Ends the receivers. The next TUN starts a new thread.
    fn fail(&self) {
        // No TUN registers meanwhile.
        let _watchers = lock(&WATCHERS);
        self.failed.store(true, Ordering::Relaxed);
        for watched in lock(&self.tuns).values_mut() {
            watched.end();
        }
    }

    // Runs until `stop`. After lost announcements (`behind`) it asks for all
    // addresses until it gets a complete list. After another error it opens a new
    // socket. A second error within a second ends it.
    fn run(
        &self,
        mut events: AddressEvents,
        mut requests: Netlink,
        mut behind: bool,
    ) -> io::Result<()> {
        let mut listened_again: Option<Instant> = None;
        while !self.stop.load(Ordering::Relaxed) {
            #[cfg(test)]
            if self.broken.load(Ordering::Relaxed) {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            match events.next() {
                Ok(changes) => self.apply(&mut requests, changes),
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => behind = true,
                Err(error) => {
                    if listened_again.is_some_and(|at| at.elapsed() < Duration::from_secs(1)) {
                        return Err(error);
                    }
                    tracing::warn!(
                        "lost announcements of IPv6 addresses, listening again: {error}"
                    );
                    events = AddressEvents::new()?;
                    listened_again = Some(Instant::now());
                    behind = true;
                }
            }
            if behind {
                behind = !self.ask(&mut requests)?;
            }
        }
        Ok(())
    }

    // Returns `false`, and changes nothing, if Linux gave no complete list: other
    // addresses or devices changed meanwhile.
    //
    // Locks the TUNs before it reads the list, so that an address written in
    // the meantime is not taken for a removed one.
    fn ask(&self, requests: &mut Netlink) -> io::Result<bool> {
        let mut tuns = lock(&self.tuns);
        let present = match requests.ipv6_addresses() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(false),
            present => present?,
        };
        #[cfg(test)]
        tests::listed();
        let changes = changes(&tuns, &present);
        change(&mut tuns, requests, changes);
        Ok(true)
    }

    fn apply(&self, requests: &mut Netlink, changes: Vec<(Ipv6Address, bool)>) {
        change(&mut lock(&self.tuns), requests, changes);
    }
}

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
                    tracing::warn!("cannot remove {entry}: {error}");
                }
                _ => {}
            }
        }
        watched.publish();
    }
}

// Compares all addresses of the namespace with the ones seen, and returns the
// added (true) and the removed ones.
fn changes(tuns: &HashMap<u32, Watched>, present: &[Ipv6Address]) -> Vec<(Ipv6Address, bool)> {
    let mut changes: Vec<(Ipv6Address, bool)> = present
        .iter()
        .filter(|address| tuns.contains_key(&address.index))
        .map(|&address| (address, true))
        .collect();
    let active: HashSet<_> = changes
        .iter()
        .map(|(entry, _)| (entry.index, entry.address))
        .collect();
    for (&index, watched) in tuns {
        for (&address, &prefix) in &watched.seen {
            if !active.contains(&(index, address)) {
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
        // Test: the watcher hears nothing.
        pub(super) static DEAF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        // Test: Linux refuses rules and routes by source.
        pub(super) static REFUSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        // Test: runs after `ask` has read the list.
        static LISTED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn listed() {
        if let Some(then) = LISTED.take() {
            then();
        }
    }

    // No device has this index.
    const NO_DEVICE: u32 = i32::MAX as u32;

    fn one_tun(
        by_source: Option<BySource>,
    ) -> (Arc<Watcher>, Registration, watch::Receiver<Vec<Ipv6Addr>>) {
        let (mut tun, addresses) = watched(by_source);
        tun.index = NO_DEVICE;
        let watcher = Arc::new(Watcher::new(HashMap::from([(NO_DEVICE, tun)])));
        let registration = Registration {
            watcher: watcher.clone(),
            index: NO_DEVICE,
        };
        (watcher, registration, addresses)
    }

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
            let error = registration
                .written(announced.address, &mut netlink)
                .expect_err("no route by source, and no error")
                .to_string();
            assert!(
                error.starts_with(
                    "cannot add default route from 2001:db8:46::2/128 to table 32013: "
                ),
                "{error}"
            );
            assert_eq!(*addresses.borrow(), Vec::<Ipv6Addr>::new());
        }
    }

    #[test]
    fn a_rule_is_written_as_a_person_reads_it() {
        let rule = Entry::Rule(Rule {
            source: "2001:db8:46::".parse().unwrap(),
            prefix: 64,
            table: 7,
            priority: 100,
        });
        assert_eq!(
            rule.to_string(),
            "rule 100 from 2001:db8:46::/64 to table 7"
        );
    }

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
        assert!(watcher.ask(&mut Netlink::new().unwrap()).unwrap());
        write();
        assert_eq!(*addresses.borrow(), [written]);
    }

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
        crate::tun::wait_removed(Duration::from_secs(10));
        let devices = std::fs::read_to_string("/proc/thread-self/net/dev").unwrap();
        assert!(!devices.contains("oxrefused"), "{devices}");
    }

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

    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn the_receivers_end_with_the_thread_and_the_next_tun_has_a_new_one() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ip = |arguments: &str| {
            let output = std::process::Command::new("ip")
                .args(arguments.split(' '))
                .output()
                .unwrap();
            assert!(output.status.success(), "ip {arguments}");
            String::from_utf8(output.stdout).unwrap()
        };
        let create = |name: &str, address: &str, table| {
            let routing = Routing::UePolicy {
                addresses: Addresses::ipv6(Ipv6::Address(address.parse().unwrap())),
                table,
                priority: table,
            };
            TunPort::create(TunConfig::new(name, routing)).unwrap()
        };
        runtime.block_on(async {
            let long = Duration::from_secs(10);
            let wait = |mut receiver: watch::Receiver<Vec<Ipv6Addr>>, address: &str| {
                let address: Ipv6Addr = address.parse().unwrap();
                async move {
                    let seen = receiver.wait_for(|seen| seen.contains(&address));
                    let seen = tokio::time::timeout(long, seen).await;
                    seen.expect("no change and no end").is_ok()
                }
            };
            let first = create("oxend1", "2001:db8:46::2", 15021);
            let watcher = {
                let namespace = namespace().unwrap();
                let watchers = lock(&WATCHERS);
                let found = watchers.iter().find(|(id, _)| *id == namespace);
                found.unwrap().1.clone()
            };
            watcher.broken.store(true, Ordering::Relaxed);
            assert!(!wait(first.ipv6_addresses(), "2001:db8:47::2").await);
            assert!(!wait(first.ipv6_addresses(), "2001:db8:46::2").await);

            ip("-6 address add 2001:db8:47::2/64 dev oxend1 nodad");
            assert!(!ip("-6 rule show").contains("2001:db8:47::/64"));
            watcher.broken.store(false, Ordering::Relaxed);
            let second = create("oxend2", "2001:db8:48::2", 15022);
            assert!(ip("-6 rule show").contains("from 2001:db8:47::/64 lookup 15021"));
            ip("-6 address add 2001:db8:49::2/64 dev oxend2 nodad");
            assert!(wait(second.ipv6_addresses(), "2001:db8:49::2").await);
            first.close().unwrap();
            assert!(!ip("-6 rule show").contains("15021"));
        });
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

    // The same addresses recur on different interfaces. Only some of
    // them move, so looking up an address without its index is wrong.
    #[test]
    fn recovery_keeps_dump_order_and_removes_only_the_missing_address_pairs() {
        let mut tuns = HashMap::new();
        let mut present = Vec::new();
        for index in 1..=100 {
            let (mut tun, _) = watched(None);
            tun.index = index;
            for host in 1..=100 {
                let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host);
                let prefix = if host % 2 == 0 { 64 } else { 128 };
                tun.seen.insert(address, prefix);
                present.push(Ipv6Address {
                    index,
                    address,
                    prefix,
                });
            }
            tuns.insert(index, tun);
        }
        present.reverse();
        assert!(
            changes(&tuns, &present)
                .into_iter()
                .eq(present.iter().map(|&entry| (entry, true)))
        );

        let mut missing = BTreeMap::new();
        for entry in &mut present {
            let host = entry.address.segments()[7];
            if (entry.index + u32::from(host)).is_multiple_of(4) {
                missing.insert((entry.index, entry.address), entry.prefix);
                entry.address = Ipv6Addr::from(u128::from(entry.address) + 256);
                entry.prefix = 96;
            }
        }
        assert_eq!(missing.len(), 2_500);
        let known = present.len();
        present.push(address(101, "2001:db8::1", 64));
        let found = changes(&tuns, &present);
        let (added, removed) = found.split_at(known);
        assert!(
            added
                .iter()
                .copied()
                .eq(present[..known].iter().map(|&entry| (entry, true)))
        );
        for &(entry, added) in removed {
            assert!(!added);
            assert_eq!(
                missing.remove(&(entry.index, entry.address)),
                Some(entry.prefix)
            );
        }
        assert!(missing.is_empty());
    }

    #[test]
    fn interrupted_listings_leave_the_last_addresses_in_place() {
        let (mut requests, replies) = crate::netlink::fixture::pair();
        let (tun, mut receiver) = watched(None);
        let watcher = Watcher::new(HashMap::from([(7, tun)]));
        let first = address(7, "2001:db8:46::1", 64);
        watcher.apply(&mut requests, vec![(first, true)]);
        assert_eq!(*receiver.borrow_and_update(), [first.address]);
        for sequence in 1..=3 {
            replies.done(sequence, netlink_packet_core::NLM_F_DUMP_INTR, 0);
        }
        assert!(!watcher.ask(&mut requests).unwrap());
        assert!(!receiver.has_changed().unwrap());
        assert_eq!(*receiver.borrow(), [first.address]);
        replies.done(4, 0, 0);
        assert!(watcher.ask(&mut requests).unwrap());
        assert!(receiver.borrow().is_empty());
    }

    #[test]
    fn the_thread_asks_again_after_interrupted_listings() {
        let (watcher, _registration, addresses) = one_tun(None);
        let (mut requests, replies) = crate::netlink::fixture::pair();
        let first = address(NO_DEVICE, "2001:db8:46::1", 64);
        watcher.apply(&mut requests, vec![(first, true)]);
        for sequence in 1..=3 {
            replies.done(sequence, netlink_packet_core::NLM_F_DUMP_INTR, 0);
        }
        replies.done(4, 0, 0);
        let events = AddressEvents::new().unwrap();
        let thread = watcher.clone();
        let thread = std::thread::spawn(move || thread.run(events, requests, true));
        let until = Instant::now() + Duration::from_secs(10);
        while !addresses.borrow().is_empty() && !thread.is_finished() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        watcher.stop.store(true, Ordering::Relaxed);
        thread.join().unwrap().unwrap();
        assert!(addresses.borrow().is_empty());
    }

    #[test]
    fn each_address_is_told_once() {
        let watcher = Watcher::new(HashMap::new());
        let (tun, mut receiver) = watched(None);
        lock(&watcher.tuns).insert(7, tun);
        // The socket is not used in a VRF.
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
