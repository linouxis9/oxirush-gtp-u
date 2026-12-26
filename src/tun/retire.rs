//! Removes the devices of dropped TUNs and VRFs, on a background thread.
//!
//! Linux removes the devices of a group together, which is much faster: a TUN
//! takes about 15 ms alone and 1 or 2 ms in a group. A VRF takes about 30 ms
//! alone and 25 ms in a group, because it waits for RCU twice (`vrf_dev_uninit`
//! in drivers/net/vrf.c), unless the host expedites RCU.
//!
//! The thread collects devices for `GATHER`, and then removes the TUNs and
//! after them the VRFs of each network namespace. A removal holds the RTNL
//! lock, so `TUNS` and `VRFS` limit its size. The thread ends when no device is
//! left, and the next one starts another thread.

use super::routing::remove_link;
use super::vrf::{Owner, remove_routes};
use crate::netlink::Netlink;
use crate::path::lock;
use std::collections::HashSet;
use std::fs::File;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

// How long the thread collects devices after the first one.
const GATHER: Duration = Duration::from_millis(10);

// About 60 ms of the RTNL lock.
const TUNS: usize = 256;

// Less than a second of the RTNL lock.
const VRFS: usize = 32;

pub(super) struct Device {
    // Another device can have the same name by now, but not the same index.
    pub index: u32,
    pub name: String,
    pub altname: Option<String>,
    // The table of its routes. `None` for a TAP.
    pub table: Option<u32>,
    pub kind: Kind,
}

pub(super) enum Kind {
    // The descriptor keeps the TUN until its group is removed. Linux removes a
    // TUN when its last descriptor closes.
    Tun { _kept: File },
    // The unreachable routes of its table are removed after it. The VRF belongs
    // to this process until then.
    Vrf { _owner: Arc<Owner> },
}

struct Item {
    id: u64,
    namespace: u64,
    // In the network namespace of the device.
    netlink: Netlink,
    device: Device,
}

struct State {
    started: bool,
    next: u64,
    waiting: Vec<Item>,
    // ID, name, alternative name and table of the devices that the thread is
    // removing.
    removing: Vec<(u64, String, Option<String>, Option<u32>)>,
    // A caller waits: do not collect more devices.
    hurry: bool,
}

static STATE: Mutex<State> = Mutex::new(State {
    started: false,
    next: 0,
    waiting: Vec::new(),
    removing: Vec::new(),
    hurry: false,
});
// Wakes the thread.
static WORK: Condvar = Condvar::new();
// Wakes the callers.
static DONE: Condvar = Condvar::new();

// Returns the device if the thread cannot take it: on Linux before 5.14, which
// cannot tell the namespace of a socket, or without a free descriptor or
// thread.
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

// Waits until no device to be removed has one of these names or this table.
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

static FAILURES: AtomicU64 = AtomicU64::new(0);

/// Number of failed link and VRF route removals in this process.
///
/// A failed batch counts only if individual removal also fails. Each
/// failed default route counts separately. See the warning log for the
/// affected device and table. Other threads can add to this count.
pub fn removal_failures() -> u64 {
    FAILURES.load(Ordering::Relaxed)
}

pub(super) fn record_failure() {
    FAILURES.fetch_add(1, Ordering::Relaxed);
}

/// Waits up to `timeout` for pending TUN and VRF removals.
///
/// Returns the number of devices still queued or being removed in this process.
/// A zero count means the worker finished. Removal errors are logged and do
/// not count as pending work. See [`removal_failures`].
///
/// Call this before exiting. If you need to verify cleanup, also check the
/// links, rules and routes in each device's network namespace.
pub fn wait_removed(timeout: Duration) -> usize {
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

// Tells the thread to start now, and waits for it.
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
    while let Some(batch) = take() {
        // The TUNs first: removing a VRF that still has devices takes longer.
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
                Kind::Vrf { .. } => vrfs.push(item),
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

// Waits for `GATHER`, unless a caller is waiting. Without a device it ends the
// thread, which would keep the network namespace that it started in.
fn take() -> Option<Vec<Item>> {
    let mut state = lock(&STATE);
    if state.waiting.is_empty() {
        state.started = false;
        state.hurry = false;
        return None;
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
    Some(batch)
}

// All devices of `chunk` are in one namespace.
fn remove(mut chunk: Vec<Item>, group: u32) {
    let started = Instant::now();
    let devices: Vec<(u32, String, Option<u32>)> = (chunk.iter())
        .map(|item| {
            let Device { index, name, .. } = &item.device;
            match item.device.kind {
                Kind::Tun { .. } => (*index, name.clone(), None),
                Kind::Vrf { .. } => (*index, name.clone(), item.device.table),
            }
        })
        .collect();
    let netlink = &mut chunk[0].netlink;
    let mut marked = Vec::with_capacity(devices.len());
    let mut retry = Vec::new();
    for device @ (index, name, _) in &devices {
        let marking = match netlink.name_of(*index) {
            Ok(Some(found)) if found == *name => netlink.set_group(*index, group),
            Ok(_) => continue,
            Err(error) => Err(error),
        };
        match marking {
            Ok(()) => marked.push(device),
            Err(error) if error.raw_os_error() == Some(libc::ENODEV) => {}
            Err(_) => retry.push(device),
        }
    }
    if !marked.is_empty() {
        match netlink.delete_group(group) {
            Ok(()) => {
                for (_, name, table) in marked {
                    if let Some(table) = table {
                        remove_routes(netlink, *table, name);
                    }
                }
            }
            Err(_) => retry.extend(marked),
        }
    }
    // A group operation can fail after removing only some links.
    // Recheck the index and name before deleting each remaining link.
    for (index, name, table) in retry {
        match remove_link(netlink, *index, name) {
            Ok(true) => {
                if let Some(table) = table {
                    remove_routes(netlink, *table, name);
                }
            }
            Ok(false) => {}
            Err(error) => {
                record_failure();
                tracing::warn!("cannot remove device {name} (table {table:?}): {error}");
            }
        }
    }
    tracing::debug!(
        "processed {} device removals in {:?}",
        devices.len(),
        started.elapsed()
    );
    let ids: HashSet<u64> = chunk.iter().map(|item| item.id).collect();
    // Close the descriptors before the callers wake up.
    drop(chunk);
    let mut state = lock(&STATE);
    state.removing.retain(|(id, ..)| !ids.contains(id));
    DONE.notify_all();
}

// A random group, above the ones that people usually choose.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::fixture::{self, Replies};
    use netlink_packet_core::{ErrorMessage, NetlinkMessage, NetlinkPayload};
    use netlink_packet_route::{
        RouteNetlinkMessage,
        link::{LinkAttribute, LinkMessage},
    };
    use std::{io, num::NonZeroI32};

    fn ack(replies: &Replies, sequence: u32, errno: i32) {
        let mut ack = ErrorMessage::default();
        ack.code = NonZeroI32::new(-errno);
        replies.send(sequence, 0, NetlinkPayload::Error(ack));
    }

    fn link(replies: &Replies, sequence: u32, name: &str) {
        let mut link = LinkMessage::default();
        link.header.index = 7;
        link.attributes.push(LinkAttribute::IfName(name.to_owned()));
        replies.send(sequence, 0, RouteNetlinkMessage::NewLink(link).into());
        ack(replies, sequence, 0);
    }

    fn requests(replies: &Replies) -> Vec<RouteNetlinkMessage> {
        let mut requests = Vec::new();
        loop {
            let mut bytes = Vec::with_capacity(4096);
            match replies.0.recv(&mut bytes, libc::MSG_DONTWAIT) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return requests,
                result => result.unwrap(),
            };
            let request = NetlinkMessage::deserialize(&bytes).unwrap();
            let NetlinkPayload::InnerMessage(request) = request.payload else {
                panic!("no request")
            };
            requests.push(request);
        }
    }

    #[test]
    fn a_failed_route_removal_is_recorded_and_the_other_family_is_tried() {
        let (mut netlink, replies) = fixture::pair();
        ack(&replies, 1, libc::EPERM);
        ack(&replies, 2, libc::ESRCH);
        let before = removal_failures();
        remove_routes(&mut netlink, 3344, "vrf7");
        assert!(removal_failures() > before);
        assert!(matches!(
            requests(&replies).as_slice(),
            [
                RouteNetlinkMessage::DelRoute(_),
                RouteNetlinkMessage::DelRoute(_)
            ]
        ));
    }

    #[test]
    fn a_link_that_has_gone_needs_no_delete() {
        let (mut netlink, replies) = fixture::pair();
        ack(&replies, 1, libc::ENODEV);
        assert!(remove_link(&mut netlink, 7, "tun7").unwrap());
        assert!(matches!(
            requests(&replies).as_slice(),
            [RouteNetlinkMessage::GetLink(_)]
        ));
    }

    #[test]
    fn retry_failed_groups_and_marks_only_for_devices_we_still_own() {
        for (mark, name) in [(0, "tun7"), (libc::EPERM, "tun7"), (0, "other")] {
            let (netlink, replies) = fixture::pair();
            link(&replies, 1, "tun7");
            ack(&replies, 2, mark);
            let retry = if mark == 0 {
                ack(&replies, 3, libc::EIO);
                4
            } else {
                3
            };
            link(&replies, retry, name);
            ack(&replies, retry + 1, 0);
            let device = Device {
                index: 7,
                name: "tun7".into(),
                altname: None,
                table: None,
                kind: Kind::Tun {
                    _kept: File::open("/dev/null").unwrap(),
                },
            };
            let item = Item {
                id: u64::MAX,
                namespace: 1,
                netlink,
                device,
            };
            remove(vec![item], 99);
            let requests = requests(&replies);
            assert!(matches!(
                requests.get(retry as usize - 1),
                Some(RouteNetlinkMessage::GetLink(_))
            ));
            if name == "tun7" {
                assert!(
                    matches!(requests.last(), Some(RouteNetlinkMessage::DelLink(link)) if link.header.index == 7)
                );
            } else {
                assert_eq!(requests.len(), retry as usize);
            }
        }
    }
}
