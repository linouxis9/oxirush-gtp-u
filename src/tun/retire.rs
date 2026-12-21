//! The removal of the devices that TUNs and VRFs leave, in batches.
//!
//! Linux removes the devices of one deletion together, behind one wait for
//! RCU readers or a few (`unregister_netdevice_many`), and the deletion of
//! a device group is one deletion. Removed one at a time, a TUN takes about
//! 15 ms and a VRF 30 ms; removed by group, a TUN takes a millisecond or
//! two. A VRF still waits for RCU readers twice of its own
//! (`vrf_dev_uninit`, drivers/net/vrf.c), about 25 ms, unless the host
//! expedites RCU.
//!
//! So a device that a [`TunPort`](super::TunPort) or a [`Vrf`](super::Vrf)
//! leaves goes to a thread of the process. It gathers what comes within
//! [`GATHER`], then, in each network namespace, puts the TUNs in a device
//! group of the process's own and deletes the group, [`TUNS`] at most at a
//! time, and the VRFs after them, [`VRFS`] at most at a time: a deletion
//! holds the RTNL lock, which every change of a device waits for.

use super::vrf::remove_routes;
use crate::netlink::Netlink;
use crate::path::lock;
use std::collections::HashSet;
use std::fs::File;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long the thread gathers devices after the first, unless a caller
/// waits for one.
const GATHER: Duration = Duration::from_millis(10);

/// The most TUNs of one deletion: about 60 ms of the RTNL lock.
const TUNS: usize = 256;

/// The most VRFs of one deletion: under a second of the RTNL lock.
const VRFS: usize = 32;

/// A device to remove.
pub(super) struct Device {
    /// Its index: a device that another one replaced by its name, after
    /// something else removed it, is gone.
    pub index: u32,
    pub name: String,
    pub altname: Option<String>,
    /// The table of its routes: a TUN's routing's, a VRF's own; none for
    /// a TAP, which has no route.
    pub table: Option<u32>,
    pub kind: Kind,
}

pub(super) enum Kind {
    /// A TUN, which a descriptor of it keeps until its group goes: Linux
    /// removes a TUN alone when its last descriptor closes.
    Tun { _kept: File },
    /// A VRF, whose table's unreachable routes go after it.
    Vrf,
}

struct Item {
    id: u64,
    namespace: u64,
    /// A socket of the device's network namespace.
    netlink: Netlink,
    device: Device,
}

struct State {
    started: bool,
    next: u64,
    waiting: Vec<Item>,
    /// The devices that the thread took and has not removed yet: their ID,
    /// names and table.
    removing: Vec<(u64, String, Option<String>, Option<u32>)>,
    /// A caller waits: the thread gathers no more.
    hurry: bool,
}

static STATE: Mutex<State> = Mutex::new(State {
    started: false,
    next: 0,
    waiting: Vec::new(),
    removing: Vec::new(),
    hurry: false,
});
/// The thread waits for work on it.
static WORK: Condvar = Condvar::new();
/// The callers wait for removals on it.
static DONE: Condvar = Condvar::new();

/// Hand `device` to the thread, with a socket of `netlink`'s namespace, in
/// which it removes the device. A device that it cannot take, on Linux
/// before 5.14, which does not name a socket's namespace, or without a
/// descriptor or a thread left, comes back, to be removed at once.
pub(super) fn retire(netlink: &Netlink, device: Device) -> Result<(), Device> {
    let Ok((namespace, netlink)) = netlink
        .namespace()
        .and_then(|namespace| Ok((namespace, netlink.try_clone()?)))
    else {
        return Err(device);
    };
    let mut state = lock(&STATE);
    if !state.started {
        let thread = std::thread::Builder::new()
            .name("tun-retirer".into())
            .spawn(run);
        if thread.is_err() {
            return Err(device);
        }
        state.started = true;
    }
    let id = state.next;
    state.next += 1;
    state.waiting.push(Item {
        id,
        namespace,
        netlink,
        device,
    });
    WORK.notify_one();
    Ok(())
}

/// Wait until no device that waits to be removed has one of `names` as its
/// name or alternative name, or `table` as its table: a device or a route
/// made for them now would clash with it.
pub(super) fn clear(names: &[&str], table: Option<u32>) {
    let clashes = |name: &str, altname: Option<&str>, of: Option<u32>| {
        table.is_some() && table == of || names.iter().any(|&n| n == name || Some(n) == altname)
    };
    let mut state = lock(&STATE);
    loop {
        let waiting = state.waiting.iter().map(|item| &item.device);
        let clash = waiting
            .map(|device| (&*device.name, device.altname.as_deref(), device.table))
            .chain((state.removing.iter()).map(|(_, n, a, t)| (&**n, a.as_deref(), *t)))
            .any(|(name, altname, table)| clashes(name, altname, table));
        if !clash {
            return;
        }
        state = hurry(state, None);
    }
}

/// Wait, `timeout` at most, until every device that a
/// [`TunPort`](super::TunPort) or a [`Vrf`](super::Vrf) of this process
/// left is removed, and return how many are left: 0 once all are.
///
/// The devices of a TUN and of a VRF go in the background, in batches,
/// which takes less than half the time that removing each alone takes.
/// Each VRF still takes about 25 ms, unless the host expedites RCU
/// (`/sys/kernel/rcu_expedited`). A process waits for them before it ends:
/// it would leave its VRFs, which [`Vrf::create`](super::Vrf::create)
/// removes when it makes one of the same name.
pub fn retired(timeout: Duration) -> usize {
    let deadline = Instant::now().checked_add(timeout);
    let mut state = lock(&STATE);
    loop {
        let left = state.waiting.len() + state.removing.len();
        let now = Instant::now();
        if left == 0 || deadline.is_some_and(|deadline| deadline <= now) {
            return left;
        }
        state = hurry(state, deadline.map(|deadline| deadline - now));
    }
}

/// Have the thread take what waits at once, and wait for a removal,
/// `timeout` at most.
fn hurry(mut state: MutexGuard<'_, State>, timeout: Option<Duration>) -> MutexGuard<'_, State> {
    state.hurry = true;
    WORK.notify_one();
    match timeout {
        Some(timeout) => {
            DONE.wait_timeout(state, timeout)
                .unwrap_or_else(PoisonError::into_inner)
                .0
        }
        None => DONE.wait(state).unwrap_or_else(PoisonError::into_inner),
    }
}

fn run() {
    let group = group();
    loop {
        let batch = take();
        // The TUNs of each namespace first: a VRF with a device in it
        // releases each, which takes longer.
        let mut namespaces: Vec<(u64, Vec<Item>, Vec<Item>)> = Vec::new();
        for item in batch {
            let index = match namespaces.iter().position(|(n, ..)| *n == item.namespace) {
                Some(index) => index,
                None => {
                    namespaces.push((item.namespace, Vec::new(), Vec::new()));
                    namespaces.len() - 1
                }
            };
            let (_, tuns, vrfs) = &mut namespaces[index];
            match item.device.kind {
                Kind::Tun { .. } => tuns.push(item),
                Kind::Vrf => vrfs.push(item),
            }
        }
        for (_, tuns, vrfs) in namespaces {
            for (items, most) in [(tuns, TUNS), (vrfs, VRFS)] {
                let mut items = items.into_iter();
                loop {
                    let chunk: Vec<Item> = items.by_ref().take(most).collect();
                    if chunk.is_empty() {
                        break;
                    }
                    remove(chunk, group);
                }
            }
        }
    }
}

/// The devices that wait, once [`GATHER`] has passed after the first, or
/// a caller waits.
fn take() -> Vec<Item> {
    let mut state = lock(&STATE);
    while state.waiting.is_empty() {
        state = WORK.wait(state).unwrap_or_else(PoisonError::into_inner);
    }
    let deadline = Instant::now() + GATHER;
    loop {
        let now = Instant::now();
        if state.hurry || deadline <= now {
            break;
        }
        state = (WORK.wait_timeout(state, deadline - now))
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
    state.hurry = false;
    let batch = std::mem::take(&mut state.waiting);
    let taken = batch.iter().map(|item| {
        let Device {
            name,
            altname,
            table,
            ..
        } = &item.device;
        (item.id, name.clone(), altname.clone(), *table)
    });
    state.removing.extend(taken);
    batch
}

/// Remove `chunk`, devices of one namespace, as device group `group`, and
/// the routes of its VRFs' tables.
fn remove(mut chunk: Vec<Item>, group: u32) {
    let started = Instant::now();
    let devices: Vec<(u32, String, Option<u32>)> = (chunk.iter())
        .map(|item| {
            let Device { index, name, .. } = &item.device;
            match item.device.kind {
                Kind::Tun { .. } => (*index, name.clone(), None),
                Kind::Vrf => (*index, name.clone(), item.device.table),
            }
        })
        .collect();
    let netlink = &mut chunk[0].netlink;
    let mut marked = Vec::with_capacity(devices.len());
    for (index, name, table) in &devices {
        // A device that something else removed can leave its index to
        // another one.
        let marking = match netlink.name_of(*index) {
            Ok(Some(found)) if found == *name => netlink.set_group(*index, group),
            Ok(_) => continue,
            Err(error) => Err(error),
        };
        match marking {
            Ok(()) => marked.push((name, table)),
            // Gone already.
            Err(error) if error.raw_os_error() == Some(libc::ENODEV) => {}
            Err(error) => tracing::warn!("cannot remove device {name}: {error}"),
        }
    }
    if !marked.is_empty() {
        match netlink.delete_group(group) {
            Err(error) if error.raw_os_error() != Some(libc::ENODEV) => {
                tracing::warn!("cannot remove {} devices: {error}", marked.len());
            }
            _ => {
                for (name, table) in marked {
                    if let Some(table) = table {
                        remove_routes(netlink, *table, name);
                    }
                }
            }
        }
    }
    tracing::debug!(
        "removed {} devices in {:?}",
        devices.len(),
        started.elapsed()
    );
    let ids: HashSet<u64> = chunk.iter().map(|item| item.id).collect();
    // The descriptors of the TUNs and the sockets go before the callers
    // hear of it.
    drop(chunk);
    let mut state = lock(&STATE);
    state.removing.retain(|(id, ..)| !ids.contains(id));
    DONE.notify_all();
}

/// The device group of this process: a random one, above those that a
/// host names by hand.
fn group() -> u32 {
    let mut group = [0_u8; 4];
    // SAFETY: getrandom writes at most 4 octets into `group`, which
    // outlives the call.
    let got = unsafe { libc::getrandom(group.as_mut_ptr().cast(), group.len(), 0) };
    let random = match got {
        4 => u32::from_ne_bytes(group),
        _ => std::process::id().wrapping_mul(0x9e37_79b9),
    };
    random | 0x8000_0000
}
