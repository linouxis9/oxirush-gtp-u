//! The global IPv6 addresses of the TUNs: one watcher for each network
//! namespace, a thread that Linux announces the addresses of its links to,
//! and that tells each TUN its own.
//!
//! Linux announces an address again each time a Router Advertisement
//! refreshes its lifetimes: the watcher keeps the addresses that it has seen
//! on each TUN, so that each is told, and has its rule, once. Announcements
//! that found the socket full are lost (`ENOBUFS`): it then asks Linux for
//! every address. A TUN in policy mode gets a rule by source for the prefix
//! of each address, which goes with the address, or with the TUN.

use crate::netlink::{AddressEvents, Ipv6Address, Netlink, Rule};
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
type Namespace = (u64, u64);

/// The watcher of each network namespace that has a TUN with IPv6.
static WATCHERS: Mutex<Vec<(Namespace, Arc<Watcher>)>> = Mutex::new(Vec::new());

struct Watcher {
    tuns: Mutex<HashMap<u32, Watched>>,
    /// Set when its last TUN goes, after which its thread ends.
    stop: AtomicBool,
}

/// What the watcher keeps of a TUN.
struct Watched {
    /// The addresses seen there, with the length of their prefix.
    seen: BTreeMap<Ipv6Addr, u8>,
    /// The table and the priority of the rules by source, in policy mode.
    rules: Option<(u32, u32)>,
    addresses: watch::Sender<Vec<Ipv6Addr>>,
}

impl Watched {
    /// The rule by source of `address/prefix`, in policy mode.
    fn rule(&self, address: Ipv6Addr, prefix: u8) -> Option<Rule> {
        self.rules.map(|(table, priority)| Rule {
            source: IpAddr::V6(masked(address, prefix)),
            prefix,
            table,
            priority,
        })
    }

    /// The rules by source of every address seen.
    fn all_rules(&self) -> Vec<Rule> {
        let mut rules: Vec<Rule> = self
            .seen
            .iter()
            .filter_map(|(&address, &prefix)| self.rule(address, prefix))
            .collect();
        rules.dedup();
        rules
    }

    fn has_rule(&self, rule: Rule) -> bool {
        self.seen
            .iter()
            .any(|(&address, &prefix)| self.rule(address, prefix) == Some(rule))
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
pub(super) struct Registration {
    watcher: Arc<Watcher>,
    index: u32,
}

/// Watch the global IPv6 addresses of link `index` of this thread's network
/// namespace, with the rules of `rules` (a table and a priority) in policy
/// mode. Linux announces to the watcher every address added from now on.
pub(super) fn register(
    index: u32,
    rules: Option<(u32, u32)>,
) -> io::Result<(Registration, watch::Receiver<Vec<Ipv6Addr>>)> {
    let namespace = namespace()?;
    let (addresses, receiver) = watch::channel(Vec::new());
    let watched = Watched {
        seen: BTreeMap::new(),
        rules,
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

impl Registration {
    /// Stop watching the TUN, and remove the rules of its addresses with
    /// `netlink`: the first failure is returned.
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

fn namespace() -> io::Result<Namespace> {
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

    /// Every address that Linux has, against those seen on each TUN.
    fn ask(&self, requests: &mut Netlink) -> io::Result<()> {
        let present = requests.ipv6_addresses()?;
        let changes = changes(&lock(&self.tuns), &present);
        self.apply(requests, changes);
        Ok(())
    }

    fn apply(&self, requests: &mut Netlink, changes: Vec<(Ipv6Address, bool)>) {
        let mut tuns = lock(&self.tuns);
        for (change, added) in changes {
            let Some(watched) = tuns.get_mut(&change.index) else {
                continue;
            };
            let rule = watched.rule(change.address, change.prefix);
            if added {
                if watched.seen.contains_key(&change.address) {
                    continue;
                }
                let new_rule = rule.filter(|&rule| !watched.has_rule(rule));
                watched.seen.insert(change.address, change.prefix);
                if let Some(rule) = new_rule {
                    match requests.add_rule(rule) {
                        Err(error) if error.raw_os_error() != Some(libc::EEXIST) => {
                            tracing::warn!("add the rule {rule:?}: {error}");
                        }
                        _ => {}
                    }
                }
            } else {
                if watched.seen.remove(&change.address).is_none() {
                    continue;
                }
                if let Some(rule) = rule.filter(|&rule| !watched.has_rule(rule)) {
                    match requests.delete_rule(rule) {
                        Err(error)
                            if !matches!(
                                error.raw_os_error(),
                                Some(libc::ENOENT | libc::ESRCH)
                            ) =>
                        {
                            tracing::warn!("remove the rule {rule:?}: {error}");
                        }
                        _ => {}
                    }
                }
            }
            watched.publish();
        }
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

    fn watched(rules: Option<(u32, u32)>) -> (Watched, watch::Receiver<Vec<Ipv6Addr>>) {
        let (addresses, receiver) = watch::channel(Vec::new());
        let watched = Watched {
            seen: BTreeMap::new(),
            rules,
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
        let (mut tun, _) = watched(Some((100, 20000)));
        let first: Ipv6Addr = "2001:db8:46::1111:2222:3333:4444".parse().unwrap();
        let rule = tun.rule(first, 64).unwrap();
        assert_eq!(rule.source, "2001:db8:46::".parse::<IpAddr>().unwrap());
        assert_eq!((rule.prefix, rule.table, rule.priority), (64, 100, 20000));
        tun.seen.insert(first, 64);
        tun.seen.insert("2001:db8:46::5".parse().unwrap(), 64);
        tun.seen.insert("2001:db8:64::7".parse().unwrap(), 128);
        assert_eq!(tun.all_rules().len(), 2);
        assert!(tun.has_rule(rule));
        tun.seen.remove(&first);
        assert!(tun.has_rule(rule));
        let (vrf, _) = watched(None);
        assert_eq!(vrf.rule(first, 64), None);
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
