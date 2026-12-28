//! The tunnels of an endpoint, and their TUNs.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::BuildHasher;
use std::io;
use std::net::IpAddr;
#[cfg(all(target_os = "linux", feature = "tun"))]
use std::net::Ipv6Addr;
use std::sync::Mutex;
#[cfg(all(target_os = "linux", feature = "tun"))]
use std::sync::{Arc, Weak};

#[cfg(all(target_os = "linux", feature = "tun"))]
use tokio::sync::watch;

#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::data_path::Core;
use crate::path::lock;
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::shortcut::Shortcut;
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::tun::TunPort;
use crate::{InformationElement, Packet};

use super::{LocalTunnel, Payload, RemoteTunnel};

pub(super) type SessionKey = (u32, u8);

#[derive(Clone, Copy)]
pub(super) struct Route {
    pub(super) local_teid: u32,
    pub(super) remote: RemoteTunnel,
    pub(super) qfi: Option<u8>,
    pub(super) payload: Payload,
}

impl Route {
    pub(super) fn uplink<'a>(&self, payload: &'a [u8]) -> Packet<'a> {
        uplink(self.remote.teid, self.qfi, payload)
    }
}

// An uplink G-PDU, with a PDU Session Container if there is a QFI.
pub(super) fn uplink(teid: u32, qfi: Option<u8>, payload: &[u8]) -> Packet<'_> {
    match qfi {
        Some(qfi) => Packet::uplink(teid, qfi, payload),
        None => Packet::g_pdu(teid, payload),
    }
}

// The TUN or TAP of a tunnel, with its number in the data path. Dropping it
// closes the device.
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(super) struct TunAttachment {
    pub(super) port: TunPort,
    pub(super) threads: Weak<Core>,
    pub(super) id: u32,
}

#[cfg(all(target_os = "linux", feature = "tun"))]
impl TunAttachment {
    // Release the worker queues once, before closing the port.
    fn release(&mut self, replacements: impl IntoIterator<Item = ((usize, u32), Option<u32>)>) {
        if let Some(threads) = std::mem::take(&mut self.threads).upgrade() {
            threads.detach(self.id, &self.port, replacements);
        }
    }
}

#[cfg(all(target_os = "linux", feature = "tun"))]
impl Drop for TunAttachment {
    fn drop(&mut self) {
        self.release([]);
        if let Err(error) = self.port.close() {
            tracing::warn!("{error}");
        }
    }
}

// No tunnel has a TUN without the feature.
#[cfg(not(all(target_os = "linux", feature = "tun")))]
pub(super) enum TunAttachment {}

#[derive(Default)]
pub(super) struct RouteTable {
    routes: Mutex<Routes>,
}

// The peer's end of a tunnel as an Error Indication names it. An IPv4-mapped
// address is written as IPv4.
type RemoteKey = (u32, IpAddr);

fn remote_key(remote: &RemoteTunnel) -> RemoteKey {
    (remote.teid, remote.address.ip().to_canonical())
}

#[derive(Default)]
struct Routes {
    // Consecutive keys for a UE let remove_ue visit just that UE's sessions.
    by_session: BTreeMap<SessionKey, Route>,
    by_teid: HashMap<u32, SessionKey>,
    // The non-IP tunnels, by local TEID.
    not_ip: BTreeMap<u32, Payload>,
    // Since `not_ip` was last read.
    not_ip_changed: bool,
    // Several tunnels can have the same peer's end.
    by_remote: HashMap<RemoteKey, BTreeSet<SessionKey>>,
    teids: Teids,
    tuns: HashMap<SessionKey, TunAttachment>,
    // The tunnels that have logged a drop because of a congestion mark.
    congested_not_ect: HashSet<SessionKey>,
    // The captured tunnels, with their drops at a full capture.
    captured: HashMap<SessionKey, u64>,
    // By the tunnel of the TUN, also before the TUN exists.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    shortcuts: HashMap<SessionKey, Arc<Shortcut>>,
    // From the local TEID of a tunnel in a shortcut to the tunnel of the TUN.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    carried: HashMap<u32, SessionKey>,
    // Set with the first TUN.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    threads: Option<Threads>,
    // The tunnels to which a unit test gave a mark instead of a device.
    #[cfg(test)]
    marked: HashSet<SessionKey>,
}

// The data path of the endpoint's TUNs.
#[cfg(all(target_os = "linux", feature = "tun"))]
struct Threads {
    core: Weak<Core>,
    // The number of the endpoint there.
    endpoint: usize,
    local: std::net::SocketAddr,
}

// Creates local TEIDs. A TEID alone identifies a tunnel, so a peer that can
// guess one can send into another tunnel. Each TEID is a SipHash of a counter,
// with a random key.
#[derive(Default)]
struct Teids {
    key: RandomState,
    drawn: u64,
}

impl Teids {
    fn next(&mut self) -> u32 {
        self.drawn += 1;
        // The low half of the hash.
        self.key.hash_one(self.drawn) as u32
    }
}

// The first candidate that is not 0 and not in use.
fn first_free(mut candidates: impl FnMut() -> u32, live: impl Fn(u32) -> bool) -> u32 {
    loop {
        let teid = candidates();
        if teid != 0 && !live(teid) {
            return teid;
        }
    }
}

impl Routes {
    fn allocate_teid(&mut self) -> u32 {
        let by_teid = &self.by_teid;
        first_free(|| self.teids.next(), |teid| by_teid.contains_key(&teid))
    }

    // Removes a tunnel from the indexes. The caller updates its shortcut.
    fn take(&mut self, key: SessionKey) -> Option<Route> {
        let route = self.by_session.remove(&key)?;
        self.by_teid.remove(&route.local_teid);
        self.not_ip_changed |= self.not_ip.remove(&route.local_teid).is_some();
        let remote = remote_key(&route.remote);
        if let Some(tunnels) = self.by_remote.get_mut(&remote) {
            tunnels.remove(&key);
            if tunnels.is_empty() {
                self.by_remote.remove(&remote);
            }
        }
        Some(route)
    }

    fn insert(&mut self, key: SessionKey, route: Route) {
        let old = self.take(key);
        self.by_session.insert(key, route);
        self.by_teid.insert(route.local_teid, key);
        // `take` removed the entry of the tunnel, so the program is always written
        // again.
        if route.payload != Payload::Ip {
            self.not_ip.insert(route.local_teid, route.payload);
            self.not_ip_changed = true;
        }
        (self.by_remote.entry(remote_key(&route.remote)))
            .or_default()
            .insert(key);
        #[cfg(all(target_os = "linux", feature = "tun"))]
        {
            // In one step, so that no G-PDU of the tunnel misses its TUN.
            let retired = old
                .map(|old| old.local_teid)
                .filter(|&teid| teid != route.local_teid);
            let owner = retired
                .and_then(|teid| self.withdraw(teid))
                .filter(|&owner| owner != key);
            self.tell(
                owner.into_iter().chain([key]),
                retired.into_iter().chain([route.local_teid]),
            );
        }
        #[cfg(not(all(target_os = "linux", feature = "tun")))]
        let _ = old;
    }

    // Tells the threads the shortcuts of the tunnels `keys`, and the TUN of
    // each local TEID in `teids`.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn tell(
        &self,
        keys: impl IntoIterator<Item = SessionKey>,
        teids: impl IntoIterator<Item = u32>,
    ) {
        let Some(threads) = &self.threads else {
            return;
        };
        let Some(core) = threads.core.upgrade() else {
            return;
        };
        let uplinks = (keys.into_iter())
            .filter_map(|key| Some((self.tuns.get(&key)?.id, self.uplink(key, threads.local)?)))
            .collect();
        let downlinks = (teids.into_iter())
            .map(|teid| (teid, self.downlink_tun(teid)))
            .collect();
        core.carry(threads.endpoint, uplinks, downlinks);
    }

    // The shortcut of a TUN, or one with its own tunnel only.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn uplink(&self, key: SessionKey, local: std::net::SocketAddr) -> Option<Arc<Shortcut>> {
        if let Some(shortcut) = self.shortcuts.get(&key) {
            return Some(shortcut.clone());
        }
        let route = self.by_session.get(&key)?;
        let one = Shortcut::one(local, route.local_teid, route.remote, route.qfi);
        Some(Arc::new(one))
    }

    // The number of the TUN that gets the downlink of a tunnel.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn downlink_tun(&self, local_teid: u32) -> Option<u32> {
        let key = *self.by_teid.get(&local_teid)?;
        let owner = self.downlink_owner(local_teid, key);
        self.tuns.get(&owner).map(|tun| tun.id)
    }

    // The local TEIDs of a tunnel and of all tunnels in its shortcut.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn teids(&self, key: SessionKey) -> BTreeSet<u32> {
        let shortcut = self.shortcuts.get(&key).into_iter();
        (shortcut.flat_map(|shortcut| &shortcut.tunnels))
            .map(|tunnel| tunnel.local_teid)
            .chain(self.by_session.get(&key).map(|route| route.local_teid))
            .collect()
    }

    // Whether a tunnel can get a TUN, or a TAP for `frames`. It must carry the
    // right payload, have no device, and be in no other shortcut.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn tun_slot(&self, key: SessionKey, frames: bool) -> io::Result<()> {
        let Some(route) = self.by_session.get(&key) else {
            return Err(no_tunnel(key));
        };
        let (device, wanted) = match frames {
            true => ("a TAP", Payload::Ethernet),
            false => ("a TUN", Payload::Ip),
        };
        if route.payload != wanted {
            let (ran_id, session_id) = key;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "cannot attach {device} to RAN UE {ran_id} session {session_id}: expected a \
                     tunnel of {}, found {}",
                    wanted.describe(),
                    route.payload.describe()
                ),
            ));
        }
        let (ran_id, session_id) = key;
        if self.has_device(key) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("RAN UE {ran_id} session {session_id} already has a TUN"),
            ));
        }
        if let Some(&(owner_ran, owner_session)) =
            (self.carried.get(&route.local_teid)).filter(|owner| **owner != key)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "the shortcut of RAN UE {owner_ran} session {owner_session} already carries \
                     RAN UE {ran_id} session {session_id}"
                ),
            ));
        }
        Ok(())
    }

    // The tunnel whose TUN gets the downlink: the one whose shortcut has the
    // tunnel, if it has a TUN, or the tunnel itself.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn downlink_owner(&self, local_teid: u32, key: SessionKey) -> SessionKey {
        (self.carried.get(&local_teid).copied())
            .filter(|owner| self.has_device(*owner))
            .unwrap_or(key)
    }

    // Also counts the mark of a unit test.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn has_device(&self, key: SessionKey) -> bool {
        #[cfg(test)]
        if self.marked.contains(&key) {
            return true;
        }
        self.tuns.contains_key(&key)
    }

    fn take_device(&mut self, key: SessionKey) -> Option<TunAttachment> {
        #[cfg(test)]
        self.marked.remove(&key);
        self.tuns.remove(&key)
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn end_shortcut(&mut self, key: SessionKey) {
        if let Some(shortcut) = self.shortcuts.remove(&key) {
            for tunnel in &shortcut.tunnels {
                if self.carried.get(&tunnel.local_teid) == Some(&key) {
                    self.carried.remove(&tunnel.local_teid);
                }
            }
        }
    }

    // The TUN can belong to another session or UE. Its filters must discard
    // traffic for the retired tunnel until the caller supplies new rules.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn withdraw(&mut self, teid: u32) -> Option<SessionKey> {
        let owner = self.carried.remove(&teid)?;
        let shortcut = self.shortcuts.get_mut(&owner)?;
        *shortcut = Arc::new(shortcut.without(|id| id == teid));
        Some(owner)
    }

    // A tunnel cannot change its payload while a device or a shortcut has it.
    fn keeps_its_device(&self, key: SessionKey, payload: Payload) -> io::Result<()> {
        #[cfg(all(target_os = "linux", feature = "tun"))]
        if let Some(route) = self.by_session.get(&key)
            && route.payload != payload
        {
            let (ran_id, session_id) = key;
            let device = match self.carried.get(&route.local_teid) {
                Some(&(owner_ran, owner_session)) if (owner_ran, owner_session) != key => {
                    format!("the shortcut of RAN UE {owner_ran} session {owner_session}")
                }
                _ if self.has_device(key) => "its device".to_owned(),
                Some(_) => "its shortcut".to_owned(),
                None => return Ok(()),
            };
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "cannot change the payload of RAN UE {ran_id} session {session_id}: {device} \
                     carries {}, not {}",
                    route.payload.describe(),
                    payload.describe()
                ),
            ));
        }
        #[cfg(not(all(target_os = "linux", feature = "tun")))]
        let _ = (key, payload);
        Ok(())
    }
}

#[cfg(all(target_os = "linux", feature = "tun"))]
fn no_device((ran_id, session_id): SessionKey) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("RAN UE {ran_id} session {session_id} has no TUN"),
    )
}

pub(super) fn no_tunnel((ran_id, session_id): SessionKey) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("no tunnel for RAN UE {ran_id} session {session_id}"),
    )
}

impl RouteTable {
    pub(super) fn install(
        &self,
        key: SessionKey,
        remote: RemoteTunnel,
        qfi: Option<u8>,
        payload: Payload,
    ) -> io::Result<u32> {
        let routes = &mut *lock(&self.routes);
        routes.keeps_its_device(key, payload)?;
        let local_teid = match routes.by_session.get(&key) {
            Some(route) => route.local_teid,
            None => routes.allocate_teid(),
        };
        routes.insert(
            key,
            Route {
                local_teid,
                remote,
                qfi,
                payload,
            },
        );
        Ok(local_teid)
    }

    pub(super) fn install_with_teid(
        &self,
        key: SessionKey,
        local_teid: u32,
        remote: RemoteTunnel,
        qfi: Option<u8>,
        payload: Payload,
    ) -> io::Result<()> {
        crate::path::local_teid(local_teid)?;
        if let Some(qfi) = qfi {
            crate::path::qfi(qfi)?;
        }
        let mut routes = lock(&self.routes);
        if routes
            .by_teid
            .get(&local_teid)
            .is_some_and(|owner| *owner != key)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("local TEID {local_teid:#010x} is already used by another tunnel"),
            ));
        }
        routes.keeps_its_device(key, payload)?;
        routes.insert(
            key,
            Route {
                local_teid,
                remote,
                qfi,
                payload,
            },
        );
        Ok(())
    }

    // Whether this is the first drop because of a congestion mark since the
    // tunnel was installed.
    pub(super) fn first_congested_not_ect(&self, key: SessionKey) -> bool {
        lock(&self.routes).congested_not_ect.insert(key)
    }

    pub(super) fn route(&self, key: SessionKey) -> Option<Route> {
        lock(&self.routes).by_session.get(&key).copied()
    }

    pub(super) fn local_tunnel(&self, key: SessionKey) -> Option<LocalTunnel> {
        let (ran_id, session_id) = key;
        let teid = lock(&self.routes).by_session.get(&key)?.local_teid;
        Some(LocalTunnel {
            ran_id,
            session_id,
            teid,
        })
    }

    // The choice stays when the tunnel is installed again.
    pub(super) fn capture_tunnel(&self, key: SessionKey, on: bool) -> io::Result<()> {
        let mut routes = lock(&self.routes);
        if !routes.by_session.contains_key(&key) {
            return Err(no_tunnel(key));
        }
        if on {
            routes.captured.entry(key).or_insert(0);
        } else {
            routes.captured.remove(&key);
        }
        Ok(())
    }

    // `None` if the tunnel is not captured.
    pub(super) fn capture_tunnel_drops(&self, key: SessionKey) -> Option<u64> {
        lock(&self.routes).captured.get(&key).copied()
    }

    pub(super) fn captured(&self, key: SessionKey) -> bool {
        lock(&self.routes).captured.contains_key(&key)
    }

    pub(super) fn capture_drop(&self, key: SessionKey) {
        if let Some(drops) = lock(&self.routes).captured.get_mut(&key) {
            *drops += 1;
        }
    }

    // The non-IP tunnels, by local TEID.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(super) fn not_ip(&self) -> Vec<(u32, Payload)> {
        let mut routes = lock(&self.routes);
        routes.not_ip_changed = false;
        routes
            .not_ip
            .iter()
            .map(|(teid, payload)| (*teid, *payload))
            .collect()
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(super) fn not_ip_changed(&self) -> bool {
        lock(&self.routes).not_ip_changed
    }

    pub(super) fn session(&self, local_teid: u32) -> Option<SessionKey> {
        lock(&self.routes).by_teid.get(&local_teid).copied()
    }

    // An unknown TEID counts as IP.
    pub(super) fn carries_ip(&self, local_teid: u32) -> bool {
        let routes = lock(&self.routes);
        let key = routes.by_teid.get(&local_teid);
        let route = key.and_then(|key| routes.by_session.get(key));
        route.is_none_or(|route| route.payload == Payload::Ip)
    }

    // The payload of the first tunnel with this peer's end, by RAN UE and
    // session.
    pub(super) fn payload_to(&self, remote: &RemoteTunnel) -> Option<Payload> {
        let routes = lock(&self.routes);
        let key = routes.by_remote.get(&remote_key(remote))?.first()?;
        routes.by_session.get(key).map(|route| route.payload)
    }

    // Closes the TUN of the tunnel, and returns its local TEID.
    pub(super) fn remove(&self, key: SessionKey) -> Option<u32> {
        // Closing a TUN is netlink I/O, so it waits until the lock is released.
        let (route, _tun) = {
            let mut routes = lock(&self.routes);
            routes.congested_not_ect.remove(&key);
            routes.captured.remove(&key);
            #[cfg(all(target_os = "linux", feature = "tun"))]
            let teids = routes.teids(key);
            #[cfg(all(target_os = "linux", feature = "tun"))]
            routes.end_shortcut(key);
            let removed = (routes.take(key)?, routes.take_device(key));
            #[cfg(all(target_os = "linux", feature = "tun"))]
            {
                let owner = routes.withdraw(removed.0.local_teid);
                routes.tell(owner, teids);
            }
            removed
        };
        Some(route.local_teid)
    }

    // Closes the TUNs of the tunnels, and returns their local TEIDs.
    pub(super) fn remove_ue(&self, ran_id: u32) -> Vec<u32> {
        let mut routes = lock(&self.routes);
        let keys: Vec<_> = routes
            .by_session
            .range((ran_id, u8::MIN)..=(ran_id, u8::MAX))
            .map(|(&key, _)| key)
            .collect();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        let mut carried = BTreeSet::new();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        for key in &keys {
            carried.extend(routes.teids(*key));
        }
        let _tuns: Vec<_> = (keys.iter())
            .filter_map(|key| routes.take_device(*key))
            .collect();
        for key in &keys {
            routes.congested_not_ect.remove(key);
            routes.captured.remove(key);
            #[cfg(all(target_os = "linux", feature = "tun"))]
            routes.end_shortcut(*key);
        }
        let teids: Vec<u32> = keys
            .into_iter()
            .filter_map(|key| routes.take(key))
            .map(|route| route.local_teid)
            .collect();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        {
            let owners: BTreeSet<_> = teids
                .iter()
                .filter_map(|&teid| routes.withdraw(teid))
                .collect();
            routes.tell(owners, carried);
        }
        // As above: the TUNs close after it.
        drop(routes);
        teids
    }

    // Keeps the shortcuts.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(super) fn close_devices(&self) {
        let mut routes = lock(&self.routes);
        let _tuns = std::mem::take(&mut routes.tuns);
        // As above: the TUNs close after the lock is released.
        routes.threads = None;
        drop(routes);
    }

    // Also ends the shortcuts.
    pub(super) fn close_tuns(&self) {
        let mut routes = lock(&self.routes);
        #[cfg(all(target_os = "linux", feature = "tun"))]
        {
            routes.shortcuts.clear();
            routes.carried.clear();
            routes.threads = None;
        }
        #[cfg(test)]
        routes.marked.clear();
        let _tuns = std::mem::take(&mut routes.tuns);
        // As above: the TUNs close after the lock is released.
        drop(routes);
    }

    // Checks that a tunnel can get a TUN, or a TAP for `frames`, and returns
    // the shortcut of the device.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(super) fn tun_slot(
        &self,
        key: SessionKey,
        frames: bool,
        local: std::net::SocketAddr,
    ) -> io::Result<Arc<Shortcut>> {
        let routes = lock(&self.routes);
        routes.tun_slot(key, frames)?;
        routes.uplink(key, local).ok_or_else(|| no_tunnel(key))
    }

    // Checks again that the tunnel can get the device, and stores it.
    // `endpoint` is the number of the endpoint in the data path.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(super) fn attach_tun(
        &self,
        key: SessionKey,
        tun: TunAttachment,
        frames: bool,
        endpoint: usize,
        local: std::net::SocketAddr,
    ) -> io::Result<()> {
        let mut routes = lock(&self.routes);
        // On an error, `tun` closes after the lock is released, because parameters
        // are dropped after locals.
        routes.tun_slot(key, frames)?;
        routes.threads = Some(Threads {
            core: tun.threads.clone(),
            endpoint,
            local,
        });
        routes.tuns.insert(key, tun);
        routes.tell([key], routes.teids(key));
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(super) fn detach_tun(&self, key: SessionKey) -> io::Result<()> {
        let mut routes = lock(&self.routes);
        if !routes.by_session.contains_key(&key) {
            return Err(no_tunnel(key));
        }
        if !routes.has_device(key) {
            return Err(no_device(key));
        }
        let mut device = routes.take_device(key);
        if let Some(device) = &mut device {
            // A carried tunnel may have its own device to return to.
            let replacements = routes.teids(key).into_iter().filter_map(|teid| {
                let endpoint = routes.threads.as_ref()?.endpoint;
                Some(((endpoint, teid), routes.downlink_tun(teid)))
            });
            device.release(replacements);
        }
        // Closing the device needs netlink I/O.
        drop(routes);
        device.map_or(Ok(()), |device| device.port.close())
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(super) fn ipv6_addresses(
        &self,
        key: SessionKey,
    ) -> io::Result<watch::Receiver<Vec<Ipv6Addr>>> {
        let routes = lock(&self.routes);
        if !routes.by_session.contains_key(&key) {
            return Err(no_tunnel(key));
        }
        let tun = routes.tuns.get(&key).ok_or_else(|| no_device(key))?;
        Ok(tun.port.ipv6_addresses())
    }

    // [`Shortcut::validate`] has accepted `shortcut`. The TUN does not have to
    // exist yet. Another shortcut that has one of the tunnels loses it, and
    // discards its packets.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(super) fn shortcut(&self, key: SessionKey, shortcut: Shortcut) -> io::Result<()> {
        let mut routes = lock(&self.routes);
        let routes = &mut *routes;
        let (ran_id, session_id) = key;
        let owner = routes.by_session.get(&key).ok_or_else(|| no_tunnel(key))?;
        for tunnel in &shortcut.tunnels {
            let teid = tunnel.local_teid;
            let carried = (routes.by_teid.get(&teid)).and_then(|key| routes.by_session.get(key));
            let Some(carried) = carried else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no tunnel with local TEID {teid:#010x}"),
                ));
            };
            if carried.payload != owner.payload {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "invalid tunnel in the shortcut of RAN UE {ran_id} session {session_id}: \
                         expected {}, found {} (local TEID {teid:#010x})",
                        owner.payload.describe(),
                        carried.payload.describe()
                    ),
                ));
            }
        }
        let mut teids = routes.teids(key);
        teids.extend(shortcut.tunnels.iter().map(|tunnel| tunnel.local_teid));
        routes.end_shortcut(key);
        let taken = |teid| {
            shortcut
                .tunnels
                .iter()
                .any(|tunnel| tunnel.local_teid == teid)
        };
        let others: BTreeSet<SessionKey> = (shortcut.tunnels.iter())
            .filter_map(|tunnel| routes.carried.get(&tunnel.local_teid).copied())
            .collect();
        for &other in &others {
            if let Some(kept) = routes.shortcuts.get(&other) {
                let kept = Arc::new(kept.without(taken));
                routes.shortcuts.insert(other, kept);
            }
        }
        for tunnel in &shortcut.tunnels {
            routes.carried.insert(tunnel.local_teid, key);
        }
        routes.shortcuts.insert(key, Arc::new(shortcut));
        routes.tell(others.into_iter().chain([key]), teids);
        Ok(())
    }

    pub(super) fn len(&self) -> usize {
        lock(&self.routes).by_session.len()
    }

    // An Error Indication names the peer's TEID and address, not ours. If
    // several tunnels match, the first by RAN UE and session counts.
    pub(super) fn error_indication_session(&self, packet: &Packet<'_>) -> Option<SessionKey> {
        let elements = packet.information_elements().ok()?;
        let teid = elements.iter().find_map(|element| match element {
            InformationElement::TeidDataI(teid) => Some(*teid),
            _ => None,
        })?;
        let peer = elements.iter().find_map(|element| match element {
            InformationElement::GtpUPeerAddress(address) => Some(*address),
            _ => None,
        })?;
        let remote = (teid, peer.to_canonical());
        lock(&self.routes)
            .by_remote
            .get(&remote)
            .and_then(|tunnels| tunnels.first().copied())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teid_allocation_skips_zero_and_live_teids() {
        crate::bounded(|| {
            let mut candidates = [0, 7, 9, 0, 9, 11].into_iter();
            let live = |teid| teid == 7;
            assert_eq!(first_free(|| candidates.next().unwrap(), live), 9);
            assert_eq!(first_free(|| candidates.next().unwrap(), live), 9);
            assert_eq!(first_free(|| candidates.next().unwrap(), live), 11);
            // The next two TEIDs are in use.
            let mut routes = Routes::default();
            let mut copy = Teids {
                key: routes.teids.key.clone(),
                drawn: 0,
            };
            let next: Vec<u32> = (0..3).map(|_| copy.next()).collect();
            routes.by_teid.insert(next[0], (1, 1));
            routes.by_teid.insert(next[1], (1, 2));
            assert_eq!(routes.allocate_teid(), next[2]);
        });
    }

    #[test]
    fn the_table_counts_its_tunnels_and_gives_each_route() {
        crate::bounded(|| {
            let table = RouteTable::default();
            assert_eq!(table.len(), 0);
            let teid = table
                .install((1, 5), remote("192.0.2.1:2152", 44), Some(9), Payload::Ip)
                .unwrap();
            assert_eq!(table.len(), 1);
            let route = table.route((1, 5)).unwrap();
            assert_eq!(
                (route.local_teid, route.remote.teid, route.qfi),
                (teid, 44, Some(9))
            );
            assert!(table.route((1, 6)).is_none());
        });
    }

    #[test]
    fn local_teids_cannot_be_told_from_one_another() {
        crate::bounded(|| {
            let teids = |table: &RouteTable| -> Vec<u32> {
                (0..100)
                    .map(|session| {
                        table
                            .install(
                                (1, session),
                                remote("192.0.2.1:2152", 44),
                                None,
                                Payload::Ip,
                            )
                            .unwrap()
                    })
                    .collect()
            };
            let (first, second) = (teids(&RouteTable::default()), teids(&RouteTable::default()));
            assert_ne!(first[..3], [1, 2, 3]);
            // Neither one after the other, nor what another endpoint gives.
            let next = first
                .windows(2)
                .filter(|pair| pair[1] == pair[0].wrapping_add(1));
            assert_eq!(next.count(), 0, "{first:x?}");
            assert_ne!(first, second);
            let mut unique = first.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(unique.len(), 100);
        });
    }

    #[test]
    fn replacement_and_removal_keep_both_indexes_consistent() {
        let table = RouteTable::default();
        let remote = RemoteTunnel {
            address: "127.0.0.1:2152".parse().unwrap(),
            teid: 42,
        };
        table
            .install_with_teid((1, 5), 7, remote, Some(9), Payload::Ip)
            .unwrap();
        table
            .install_with_teid((1, 5), 8, remote, None, Payload::Ip)
            .unwrap();
        assert_eq!(table.session(7), None);
        assert_eq!(table.session(8), Some((1, 5)));
        assert_eq!(
            table
                .install((1, 5), remote, Some(10), Payload::Ip)
                .unwrap(),
            8
        );
        assert_eq!(table.route((1, 5)).unwrap().qfi, Some(10));
        table.remove_ue(1);
        assert_eq!(table.session(8), None);
        assert_eq!(table.len(), 0);
    }

    fn remote(address: &str, teid: u32) -> RemoteTunnel {
        RemoteTunnel::new(address.parse().unwrap(), teid)
    }

    // For an Error Indication with TEID `teid` from `peer`.
    fn indicated(table: &RouteTable, teid: u32, peer: &str) -> Option<SessionKey> {
        let indication = Packet::error_indication(teid, peer.parse().unwrap());
        table.error_indication_session(&indication)
    }

    // The three maps have the same tunnels.
    fn assert_indexed(table: &RouteTable, tunnels: usize) {
        let routes = lock(&table.routes);
        assert_eq!(routes.by_session.len(), tunnels);
        assert_eq!(routes.by_teid.len(), tunnels);
        let by_remote: usize = routes.by_remote.values().map(BTreeSet::len).sum();
        assert_eq!(by_remote, tunnels);
        for (key, route) in &routes.by_session {
            assert_eq!(routes.by_teid.get(&route.local_teid), Some(key));
            assert!(routes.by_remote[&remote_key(&route.remote)].contains(key));
        }
    }

    #[test]
    fn an_error_indication_finds_the_tunnel_to_the_far_end_it_names() {
        crate::bounded(|| {
            let table = RouteTable::default();
            table
                .install((1, 5), remote("192.0.2.1:2152", 44), Some(9), Payload::Ip)
                .unwrap();
            // A dual-stack socket reports an IPv4 peer as IPv4-mapped.
            table
                .install(
                    (2, 5),
                    remote("[::ffff:192.0.2.2]:2152", 44),
                    Some(9),
                    Payload::Ip,
                )
                .unwrap();
            table
                .install((3, 5), remote("[2001:db8::3]:2152", 44), None, Payload::Ip)
                .unwrap();
            assert_indexed(&table, 3);
            for (peer, key) in [
                ("192.0.2.1", (1, 5)),
                ("::ffff:192.0.2.1", (1, 5)),
                ("192.0.2.2", (2, 5)),
                ("::ffff:192.0.2.2", (2, 5)),
                ("2001:db8::3", (3, 5)),
            ] {
                assert_eq!(indicated(&table, 44, peer), Some(key), "{peer}");
                // Another TEID of that peer is another tunnel's, or nobody's.
                assert_eq!(indicated(&table, 45, peer), None, "{peer}");
            }
            assert_eq!(indicated(&table, 44, "192.0.2.3"), None);
            assert_eq!(indicated(&table, 44, "2001:db8::4"), None);
        });
    }

    #[test]
    fn a_tunnel_is_found_by_its_current_far_end_only() {
        crate::bounded(|| {
            let table = RouteTable::default();
            let local_teid = table
                .install((1, 5), remote("192.0.2.1:2152", 44), Some(9), Payload::Ip)
                .unwrap();
            // A second call for the same tunnel changes the peer's end.
            assert_eq!(
                table
                    .install((1, 5), remote("192.0.2.1:2152", 45), Some(9), Payload::Ip)
                    .unwrap(),
                local_teid
            );
            assert_eq!(indicated(&table, 44, "192.0.2.1"), None);
            assert_eq!(indicated(&table, 45, "192.0.2.1"), Some((1, 5)));
            assert_indexed(&table, 1);
            // Another address with the same TEID, then the first one again.
            table
                .install((1, 5), remote("192.0.2.9:2152", 45), None, Payload::Ip)
                .unwrap();
            assert_eq!(indicated(&table, 45, "192.0.2.1"), None);
            assert_eq!(indicated(&table, 45, "192.0.2.9"), Some((1, 5)));
            table
                .install((1, 5), remote("192.0.2.9:2152", 45), None, Payload::Ip)
                .unwrap();
            assert_eq!(indicated(&table, 45, "192.0.2.9"), Some((1, 5)));
            assert_indexed(&table, 1);
            // A local TEID that something else assigned replaces the tunnel.
            table
                .install_with_teid((1, 5), 77, remote("192.0.2.9:2152", 46), None, Payload::Ip)
                .unwrap();
            assert_eq!(indicated(&table, 45, "192.0.2.9"), None);
            assert_eq!(indicated(&table, 46, "192.0.2.9"), Some((1, 5)));
            assert_indexed(&table, 1);
            // A refused one leaves it as it was.
            table
                .install((2, 5), remote("192.0.2.9:2152", 47), None, Payload::Ip)
                .unwrap();
            let local_teid = table.route((2, 5)).unwrap().local_teid;
            assert!(
                table
                    .install_with_teid(
                        (1, 5),
                        local_teid,
                        remote("192.0.2.9:2152", 48),
                        None,
                        Payload::Ip
                    )
                    .is_err()
            );
            assert_eq!(indicated(&table, 46, "192.0.2.9"), Some((1, 5)));
            assert_eq!(indicated(&table, 48, "192.0.2.9"), None);
            assert_indexed(&table, 2);
            assert_eq!(table.remove((1, 5)), Some(77));
            assert_eq!(indicated(&table, 46, "192.0.2.9"), None);
            assert_eq!(table.remove((1, 5)), None);
            assert_indexed(&table, 1);
        });
    }

    #[test]
    fn tunnels_to_one_far_end_are_found_one_after_the_other() {
        crate::bounded(|| {
            let table = RouteTable::default();
            // As while a peer has not said its TEID yet.
            for key in [(2, 1), (1, 9), (1, 5), (3, 0)] {
                table
                    .install(key, remote("192.0.2.1:2152", 0), Some(9), Payload::Ip)
                    .unwrap();
            }
            assert_indexed(&table, 4);
            for key in [(1, 5), (1, 9), (2, 1), (3, 0)] {
                assert_eq!(indicated(&table, 0, "192.0.2.1"), Some(key));
                table.remove(key);
            }
            assert_eq!(indicated(&table, 0, "192.0.2.1"), None);
            assert_indexed(&table, 0);
        });
    }

    // Tunnels (1, 5), (1, 6), (2, 5) and (2, 6), and their local TEIDs in this
    // order.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn four_tunnels() -> (RouteTable, [u32; 4]) {
        let table = RouteTable::default();
        let teids = [(1, 5), (1, 6), (2, 5), (2, 6)].map(|key| {
            let far = remote("192.0.2.1:2152", 0x100 + u32::from(key.1));
            table.install(key, far, Some(9), Payload::Ip).unwrap()
        });
        (table, teids)
    }

    // A shortcut that sends every packet to the last tunnel.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn last_of(teids: &[u32]) -> Shortcut {
        let tunnels = (teids.iter())
            .map(|teid| crate::shortcut::Tunnel::new(*teid, remote("192.0.2.1:2152", 7)))
            .collect();
        let last = crate::shortcut::Target::Tunnel {
            index: teids.len() - 1,
            qfi: None,
        };
        let uplink = crate::filter::FilterList::new().otherwise(last);
        Shortcut::new("192.0.2.9:2152".parse().unwrap(), tunnels, uplink)
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn owner(table: &RouteTable, key: SessionKey) -> SessionKey {
        let routes = lock(&table.routes);
        routes.downlink_owner(routes.by_session[&key].local_teid, key)
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn mark_device(table: &RouteTable, key: SessionKey) {
        lock(&table.routes).marked.insert(key);
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    #[test]
    fn detaching_keeps_the_tunnel_capture_and_policy_for_the_next_device() {
        let (table, teids) = four_tunnels();
        let key = (1, 5);
        let other = (1, 6);
        table.capture_tunnel(key, true).unwrap();
        let policy = last_of(&teids[..2]);
        let local = policy.local;
        mark_device(&table, other);
        table.shortcut(key, policy.clone()).unwrap();
        mark_device(&table, key);
        assert_eq!(owner(&table, other), key);

        table.detach_tun(key).unwrap();
        assert_eq!(owner(&table, other), other);
        assert_eq!(table.route(key).unwrap().local_teid, teids[0]);
        assert!(table.captured(key));
        assert_eq!(*table.tun_slot(key, false, local).unwrap(), policy);
        for missing in [key, (9, 9)] {
            assert_eq!(
                table.detach_tun(missing).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
        }
        mark_device(&table, key);
        assert_eq!(owner(&table, other), key);
    }

    // From the moment that the TUN exists. A shortcut that takes a tunnel
    // leaves the rest of the other shortcut. An install with the same TEID
    // keeps the shortcut, and one with another TEID does not.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    #[test]
    fn the_downlink_of_a_short_cut_s_tunnel_goes_to_its_tun() {
        crate::bounded(|| {
            let (table, teids) = four_tunnels();
            mark_device(&table, (1, 6));
            table.shortcut((1, 5), last_of(&teids[..2])).unwrap();
            assert_eq!(owner(&table, (1, 6)), (1, 6));
            mark_device(&table, (1, 5));
            assert_eq!(owner(&table, (1, 6)), (1, 5));
            // A tunnel of the shortcut gets no device of its own.
            assert_eq!(
                lock(&table.routes)
                    .tun_slot((1, 6), false)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::AlreadyExists
            );
            // In the shortcut of (2, 5), whose device is there.
            mark_device(&table, (2, 5));
            table
                .shortcut((2, 5), last_of(&[teids[2], teids[1]]))
                .unwrap();
            assert_eq!(owner(&table, (1, 6)), (2, 5));
            assert_eq!(owner(&table, (1, 5)), (1, 5));
            let kept = lock(&table.routes).shortcuts[&(1, 5)].clone();
            assert_eq!(kept.target(&[0x45]), crate::shortcut::Target::Discard);
            // Installed again: with its TEID, and with another.
            let far = remote("192.0.2.1:2152", 0x106);
            table.install((1, 6), far, Some(5), Payload::Ip).unwrap();
            assert_eq!(owner(&table, (1, 6)), (2, 5));
            (table.install_with_teid((1, 6), 0x77, far, Some(5), Payload::Ip)).unwrap();
            assert_eq!(owner(&table, (1, 6)), (1, 6));
        });
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    #[test]
    fn a_released_tunnel_leaves_no_uplink_to_its_peer() {
        use crate::shortcut::Target;
        for key in [(1, 6), (2, 6), (2, 5)] {
            let (table, teids) = four_tunnels();
            let owner = (1, 5);
            let shared = table.route(key).unwrap().local_teid;
            let shortcut = last_of(&[teids[0], shared]);
            let local = shortcut.local;
            let target = || {
                lock(&table.routes)
                    .uplink(owner, local)
                    .unwrap()
                    .target(&[])
            };
            table.shortcut(owner, shortcut).unwrap();
            assert_eq!(
                target(),
                Target::Tunnel {
                    index: 1,
                    qfi: None
                }
            );
            let far = remote("192.0.2.1:2152", 7);
            match key {
                (1, 6) => assert_eq!(table.remove(key), Some(shared)),
                (2, 6) => assert!(table.remove_ue(2).contains(&shared)),
                _ => table
                    .install_with_teid(key, 0x77, far, None, Payload::Ip)
                    .unwrap(),
            }
            assert_eq!(target(), Target::Discard, "{key:?}");
            // Reusing the TEID gives the former owner no claim to the tunnel.
            table
                .install_with_teid((3, 5), shared, far, None, Payload::Ip)
                .unwrap();
            assert_eq!(target(), Target::Discard);
            assert!(!lock(&table.routes).carried.contains_key(&shared));
        }
    }

    // After that, the downlink of the tunnels goes to their own devices.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    #[test]
    fn a_short_cut_ends_with_its_tunnel_its_ue_and_the_devices() {
        crate::bounded(|| {
            let (table, teids) = four_tunnels();
            let short_cuts = |table: &RouteTable| {
                let routes = lock(&table.routes);
                (routes.shortcuts.len(), routes.carried.len())
            };
            for key in [(1, 5), (2, 5), (2, 6)] {
                mark_device(&table, key);
            }
            // (1, 5) carries (2, 6), of another UE.
            table
                .shortcut((1, 5), last_of(&[teids[0], teids[3]]))
                .unwrap();
            assert_eq!(owner(&table, (2, 6)), (1, 5));
            table.remove_ue(1);
            assert_eq!(owner(&table, (2, 6)), (2, 6));
            assert_eq!(short_cuts(&table), (0, 0));

            table
                .shortcut((2, 5), last_of(&[teids[2], teids[3]]))
                .unwrap();
            assert_eq!(owner(&table, (2, 6)), (2, 5));
            table.remove((2, 5));
            assert_eq!(owner(&table, (2, 6)), (2, 6));
            assert_eq!(short_cuts(&table), (0, 0));

            let far = remote("192.0.2.1:2152", 0x105);
            table.install((2, 5), far, Some(9), Payload::Ip).unwrap();
            mark_device(&table, (2, 5));
            let teid = table.route((2, 5)).unwrap().local_teid;
            table.shortcut((2, 5), last_of(&[teid, teids[3]])).unwrap();
            assert_eq!(owner(&table, (2, 6)), (2, 5));
            table.close_tuns();
            assert_eq!(short_cuts(&table), (0, 0));
            assert_eq!(owner(&table, (2, 6)), (2, 6));
            assert!(!lock(&table.routes).has_device((2, 6)));
        });
    }

    // Because the ECN field is read from IP packets only.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    #[test]
    fn a_tunnel_of_a_short_cut_keeps_its_payload() {
        crate::bounded(|| {
            let table = RouteTable::default();
            let far = remote("192.0.2.1:2152", 7);
            let teids = [(1, 5), (1, 6)]
                .map(|key| table.install(key, far, None, Payload::Ethernet).unwrap());
            table.shortcut((1, 5), last_of(&teids)).unwrap();
            let error = table.install((1, 6), far, None, Payload::Ip).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(!table.carries_ip(teids[1]));
            let mismatched = table.install((1, 7), far, None, Payload::Ip).unwrap();
            let error = table.shortcut((1, 5), last_of(&[teids[0], mismatched]));
            assert_eq!(error.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            assert!(table.carries_ip(mismatched));
        });
    }

    #[test]
    fn removing_a_ue_removes_its_tunnels_and_no_other() {
        crate::bounded(|| {
            let table = RouteTable::default();
            let mut teids = Vec::new();
            for session in [0, 5, 255] {
                teids.push(
                    table
                        .install(
                            (7, session),
                            remote("192.0.2.1:2152", 44),
                            Some(9),
                            Payload::Ip,
                        )
                        .unwrap(),
                );
            }
            table
                .install((6, 255), remote("192.0.2.1:2152", 44), Some(9), Payload::Ip)
                .unwrap();
            table
                .install((8, 0), remote("192.0.2.1:2152", 44), Some(9), Payload::Ip)
                .unwrap();
            let mut removed = table.remove_ue(7);
            removed.sort_unstable();
            teids.sort_unstable();
            assert_eq!(removed, teids);
            assert!(table.remove_ue(7).is_empty());
            assert_indexed(&table, 2);
            assert!(table.route((6, 255)).is_some());
            assert!(table.route((8, 0)).is_some());
            assert_eq!(indicated(&table, 44, "192.0.2.1"), Some((6, 255)));
            assert!(table.remove_ue(u32::MAX).is_empty());
            assert_eq!(table.remove_ue(6).len(), 1);
            assert_eq!(table.remove_ue(8).len(), 1);
            assert_indexed(&table, 0);
        });
    }
}
