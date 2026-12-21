use super::error::context;
use super::retire::{self, Device, Kind};
use super::routing::{remove_link, validate_name, validate_table, write_setting};
use super::watcher::{self, BySource};
use crate::netlink::{LAST_METRIC, Netlink, SourceRoute};
use crate::path::lock;
use std::fmt;
use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex, OnceLock};

// The alias of a VRF starts with this, and ends with the ID of the process.
const ALIAS: &str = "oxirush-gtp-u UE";

/// A Linux VRF for the sessions of one UE.
///
/// The TUNs of the UE join it with [`Routing::UeVrf`](super::Routing::UeVrf). A
/// program that you run in it, for example with `ip vrf exec NAME ping ...`,
/// uses the UE's sessions and no other network of the host.
///
/// If the UE has several sessions, a packet takes the one with the lowest
/// metric. In IPv6, a packet from the address of another session takes that
/// session. In IPv4 it does not. To use another IPv4 session, bind the socket to
/// its TUN, for example with `ping -I NAME`.
///
/// A second IPv6 session needs a kernel with `CONFIG_IPV6_SUBTREES`. Without
/// it, adding the session fails with
/// [`Unsupported`](io::ErrorKind::Unsupported).
///
/// Clones share the VRF, and each of its TUNs holds a clone. Dropping the last
/// clone removes the VRF. [`retired`](super::retired) waits for the removal.
///
/// # Examples
///
/// ```no_run
/// use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig, TunPort, Vrf};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> std::io::Result<()> {
/// // The VRF of a UE, named by its IMSI, and the TUN of its first session
/// let vrf = Vrf::create("208930000000001", 1001)?;
/// let routing = Routing::UeVrf {
///     vrf: vrf.clone(),
///     addresses: Addresses::ipv4("10.45.0.2".parse().unwrap()),
///     metric: 1,
/// };
/// let tun = TunPort::create(TunConfig::new("oxu0000000101", routing))?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Vrf {
    inner: Arc<Inner>,
}

struct Inner {
    name: String,
    index: u32,
    table: u32,
    // A netlink socket stays in the namespace of its creation.
    netlink: Mutex<Netlink>,
    ipv6: Mutex<Vec<Ipv6Session>>,
}

struct Ipv6Session {
    // The index of the TUN.
    index: u32,
    metric: u32,
    // Whether its prefixes have routes by source.
    routed: bool,
}

impl Vrf {
    /// Creates a VRF.
    ///
    /// - `name` has 1 to 15 ASCII letters, digits, `_` or `-`.
    /// - `table` is a routing table for this VRF only. It must not be 0 or 253
    ///   to 255.
    ///
    /// If a former process of this crate left a VRF of the same name, this
    /// replaces it. A process in another PID namespace can look like a former
    /// one: its VRF is replaced too, if it has no TUN yet.
    ///
    /// It blocks until Linux answers, and needs `CAP_NET_ADMIN`. If a dropped
    /// VRF of the same name or table is not removed yet, it waits for that too.
    ///
    /// # Errors
    ///
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): `name` or `table` is
    ///   invalid.
    /// - [`AlreadyExists`](io::ErrorKind::AlreadyExists): another device has
    ///   the name, another running process has a VRF of this name, or another
    ///   VRF has the table.
    /// - [`PermissionDenied`](io::ErrorKind::PermissionDenied): the process
    ///   does not have `CAP_NET_ADMIN`.
    /// - Any other error of Linux.
    pub fn create(name: impl Into<String>, table: u32) -> io::Result<Self> {
        let name = name.into();
        validate_name(&name)?;
        validate_table(table)?;
        retire::clear(&[&name], Some(table));
        let mut netlink = Netlink::new()?;
        // Another device can have the chosen index. Linux gives the same error as
        // for a name in use.
        let add = |netlink: &mut Netlink| loop {
            let at = crate::netlink::free_index();
            match netlink.add_vrf(&name, table, at) {
                Err(error)
                    if at != 0
                        && matches!(error.raw_os_error(), Some(libc::EEXIST | libc::EBUSY))
                        && netlink.alias_of(&name)?.is_none() => {}
                result => break result,
            }
        };
        let index = match add(&mut netlink) {
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                remove_stale(&mut netlink, &name)?;
                add(&mut netlink)
            }
            result => result,
        }
        .map_err(|e| context(e, format_args!("add VRF {name} for table {table}")))?;
        if let Err(error) = own_table(&mut netlink, index, &name, table) {
            let _ = netlink.delete_link(index);
            return Err(error);
        }
        // Dropping `vrf` cleans up from here on.
        let vrf = Self {
            inner: Arc::new(Inner {
                name,
                index,
                table,
                netlink: Mutex::new(netlink),
                ipv6: Mutex::new(Vec::new()),
            }),
        };
        vrf.configure()?;
        Ok(vrf)
    }

    fn configure(&self) -> io::Result<()> {
        let Inner {
            name,
            index,
            netlink,
            ..
        } = &*self.inner;
        let mut netlink = lock(netlink);
        let alias = format!("{ALIAS} {}", std::process::id());
        netlink
            .set_alias(*index, &alias)
            .map_err(|e| context(e, format_args!("set the alias of VRF {name}")))?;
        // A host that disables IPv6 by default also disables it on the VRF.
        write_setting(name, "disable_ipv6", "0")
            .map_err(|e| context(e, format_args!("enable IPv6 on VRF {name}")))?;
        netlink
            .set_up(*index)
            .map_err(|e| context(e, format_args!("set VRF {name} up")))
    }

    /// Returns the interface name.
    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// Returns the interface index, in the network namespace where the VRF was
    /// created.
    pub fn index(&self) -> u32 {
        self.inner.index
    }

    /// Returns the routing table.
    pub fn table(&self) -> u32 {
        self.inner.table
    }

    // From the second IPv6 session on, each prefix gets a default route by
    // source. The older sessions get theirs before the new default route can
    // take their packets.
    pub(super) fn add_ipv6_session(
        &self,
        netlink: &mut Netlink,
        index: u32,
        metric: u32,
    ) -> io::Result<()> {
        let mut sessions = lock(&self.inner.ipv6);
        if !sessions.is_empty() {
            check_routes_by_source(netlink, index, self.inner.table)?;
        }
        sessions.push(Ipv6Session {
            index,
            metric,
            routed: false,
        });
        if sessions.len() < 2 {
            return Ok(());
        }
        for session in sessions.iter_mut().filter(|session| !session.routed) {
            let by_source = BySource::Route {
                table: self.inner.table,
                metric: session.metric,
            };
            watcher::route_by_source(session.index, by_source, netlink)?;
            session.routed = true;
        }
        Ok(())
    }

    // Its routes go with the TUN.
    pub(super) fn remove_ipv6_session(&self, index: u32) {
        lock(&self.inner.ipv6).retain(|session| session.index != index);
    }
}

// Checks once per process for `CONFIG_IPV6_SUBTREES`, with a route from the
// discard prefix (RFC 6666). Linux refuses it as invalid without the option.
fn check_routes_by_source(netlink: &mut Netlink, index: u32, table: u32) -> io::Result<()> {
    static ROUTES_BY_SOURCE: OnceLock<bool> = OnceLock::new();
    #[cfg(test)]
    let stubbed = WITHOUT_SUBTREES.get();
    #[cfg(not(test))]
    let stubbed = false;
    let routes = match ROUTES_BY_SOURCE.get() {
        _ if stubbed => false,
        Some(&routes) => routes,
        None => {
            let probe = SourceRoute {
                source: Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0),
                prefix: 64,
                index,
                table,
                metric: LAST_METRIC - 1,
            };
            let routes = match netlink.add_source_route(probe) {
                Ok(()) => {
                    netlink.delete_source_route(probe)?;
                    true
                }
                Err(error) if error.raw_os_error() == Some(libc::EINVAL) => false,
                Err(error) => return Err(error),
            };
            *ROUTES_BY_SOURCE.get_or_init(|| routes)
        }
    };
    if routes {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a second IPv6 session in a VRF needs a kernel with CONFIG_IPV6_SUBTREES",
        ))
    }
}

#[cfg(test)]
thread_local! {
    // Set by a test.
    static WITHOUT_SUBTREES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// Adds the two unreachable routes. If the table already has one, it belongs to
// another VRF (an error) or to a process that ended (replaced).
fn own_table(netlink: &mut Netlink, index: u32, name: &str, table: u32) -> io::Result<()> {
    let mut added = Vec::new();
    let result = [false, true].into_iter().try_for_each(|ipv6| {
        let result = match netlink.add_unreachable_default_route(ipv6, table, false) {
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                let vrfs = (netlink.vrfs())
                    .map_err(|e| context(e, format_args!("list the VRFs for VRF {name}")))?;
                let other = vrfs
                    .iter()
                    .find(|&&(other, _, of)| other != index && of == table);
                if let Some((_, other, _)) = other {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("cannot add VRF {name}: VRF {other} already uses table {table}"),
                    ));
                }
                netlink.add_unreachable_default_route(ipv6, table, true)
            }
            result => result,
        };
        match result {
            // A kernel without IPv6 has no IPv6 to refuse.
            Err(error) if ipv6 && error.raw_os_error() == Some(libc::EAFNOSUPPORT) => Ok(()),
            Err(error) => Err(context(
                error,
                format_args!("add the unreachable default route of table {table}"),
            )),
            Ok(()) => {
                added.push(ipv6);
                Ok(())
            }
        }
    });
    if result.is_err() {
        for ipv6 in added {
            let _ = netlink.delete_unreachable_default_route(ipv6, table);
        }
    }
    result
}

// Why a device that has none of the crate's aliases stays.
fn foreign(alias: Option<&str>) -> String {
    match alias {
        Some(alias) => format!("another program has a device with this name (alias {alias:?})"),
        None => "another program has a device with this name".to_owned(),
    }
}

// Fails with `AlreadyExists` if the device is not a VRF that a former process
// left.
fn remove_stale(netlink: &mut Netlink, name: &str) -> io::Result<()> {
    let in_use = |why: String| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("cannot add VRF {name}: {why}"),
        )
    };
    let Some((index, alias)) = netlink.alias_of(name)? else {
        // Gone since: the name is free.
        return Ok(());
    };
    let process = alias
        .as_deref()
        .and_then(|alias| alias.strip_prefix(ALIAS))
        .and_then(|process| process.strip_prefix(' '))
        .and_then(|process| process.parse::<libc::pid_t>().ok())
        .filter(|&process| process > 0);
    let Some(process) = process else {
        return Err(in_use(foreign(alias.as_deref())));
    };
    if !gone(process) {
        return Err(in_use(format!(
            "process {process} has a VRF with this name"
        )));
    }
    // The TUNs of a process go with it. A VRF that still has one belongs to a
    // process in another PID namespace.
    if netlink.has_ports(index)? {
        return Err(in_use(format!(
            "the VRF of the ended process {process} still has a device"
        )));
    }
    let vrfs = netlink.vrfs()?;
    match netlink.delete_link(index) {
        Err(error) if error.raw_os_error() != Some(libc::ENODEV) => {
            return Err(context(
                error,
                format_args!("remove VRF {name} of the ended process {process}"),
            ));
        }
        _ => {}
    }
    // Its table's routes, unless another VRF has the table.
    let table = vrfs
        .iter()
        .find_map(|&(of, _, table)| (of == index).then_some(table));
    if let Some(table) = table
        && !vrfs
            .iter()
            .any(|&(of, _, other)| of != index && other == table)
    {
        remove_routes(netlink, table, name);
    }
    Ok(())
}

// Whether no process has the ID `process`.
pub(crate) fn gone(process: libc::pid_t) -> bool {
    // SAFETY: signal 0 sends nothing: it only asks whether the process is.
    let sent = unsafe { libc::kill(process, 0) };
    sent != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

pub(super) fn remove_routes(netlink: &mut Netlink, table: u32, name: &str) {
    for ipv6 in [false, true] {
        match netlink.delete_unreachable_default_route(ipv6, table) {
            // Gone already, or no IPv6 in the kernel.
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ESRCH | libc::ENOENT | libc::EAFNOSUPPORT)
                ) => {}
            Err(error) => tracing::warn!(
                "cannot remove the unreachable default route of table {table} of VRF {name}: {error}"
            ),
            Ok(()) => {}
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        let netlink = self
            .netlink
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let device = Device {
            index: self.index,
            name: self.name.clone(),
            altname: None,
            table: Some(self.table),
            kind: Kind::Vrf,
        };
        if retire::retire(netlink, device).is_ok() {
            return;
        }
        match remove_link(netlink, self.index, &self.name) {
            Ok(()) => remove_routes(netlink, self.table, &self.name),
            Err(error) => tracing::warn!("cannot remove VRF {}: {error}", self.name),
        }
    }
}

impl PartialEq for Vrf {
    // Clones are equal.
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl Eq for Vrf {}

impl fmt::Debug for Vrf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vrf")
            .field("name", &self.inner.name)
            .field("index", &self.inner.index)
            .field("table", &self.inner.table)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::{Addresses, Ipv6, Routing, TunConfig, TunPort};

    #[test]
    fn a_device_of_another_program_is_named_with_its_alias() {
        assert_eq!(
            foreign(Some("uplink")),
            "another program has a device with this name (alias \"uplink\")"
        );
        assert_eq!(foreign(None), "another program has a device with this name");
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn an_index_or_a_name_that_another_device_has() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "a network namespace of its own: {}",
            io::Error::last_os_error()
        );
        // The chains are shared by the process, so all tests use this one.
        crate::netlink::keep_chain(4 * 256 + 191);
        // The next two indexes that the crate would ask for.
        let next = |after: u32| {
            (after + 1..)
                .find(|&index| !crate::netlink::chain_kept(index))
                .unwrap()
        };
        let first = next(crate::netlink::free_index());
        let taken = [first, next(first)];
        let mut netlink = Netlink::new().unwrap();
        for (n, index) in taken.into_iter().enumerate() {
            let name = format!("oxtaken{n}");
            assert_eq!(
                netlink.add_vrf(&name, 32001 + n as u32, index).unwrap(),
                index
            );
        }
        let vrf = Vrf::create("oxnext", 32003).unwrap();
        assert!(
            vrf.inner.index > taken[1],
            "{vrf:?} after indexes {taken:?}"
        );
        let error = Vrf::create("oxtaken0", 32004).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn one_session_of_ipv6_needs_no_routes_by_source() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "a network namespace of its own: {}",
            io::Error::last_os_error()
        );
        WITHOUT_SUBTREES.set(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _runtime = runtime.enter();
        let vrf = Vrf::create("oxsubtrees", 32005).unwrap();
        let session = |name: &str, address: &str, metric| {
            let routing = Routing::UeVrf {
                vrf: vrf.clone(),
                addresses: Addresses::ipv6(Ipv6::Address(address.parse().unwrap())),
                metric,
            };
            TunPort::create(TunConfig::new(name, routing))
        };
        let routes_by_source = || {
            let output = std::process::Command::new("ip")
                .args(["-6", "route", "show", "table", "32005"])
                .output()
                .unwrap();
            assert!(output.status.success());
            let routes = String::from_utf8(output.stdout).unwrap();
            assert!(routes.contains("default dev oxsub1"), "{routes}");
            routes
                .lines()
                .filter(|line| line.contains(" from "))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let first = session("oxsub1", "2001:db8:46::2", 10).unwrap();
        assert_eq!(routes_by_source(), Vec::<String>::new());
        let error = session("oxsub2", "2001:db8:48::2", 20).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
        assert_eq!(
            error.to_string(),
            "cannot add the IPv6 source route via oxsub2: a second IPv6 session in a VRF \
             needs a kernel with CONFIG_IPV6_SUBTREES"
        );
        assert_eq!(routes_by_source(), Vec::<String>::new());
        first.close().unwrap();
    }
}
