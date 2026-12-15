//! A UE's VRF, which the TUNs of its sessions share.

use super::error::context;
use super::retire::{self, Device, Kind};
use super::routing::{remove_link, validate_name, validate_table, write_setting};
use crate::netlink::Netlink;
use crate::path::lock;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};

/// What the alias of a VRF of this crate starts with, before the ID of the
/// process that made it.
const ALIAS: &str = "oxirush-gtp-u UE";

/// A UE's VRF: an L3 master device for a routing table, which the TUNs of
/// the UE's sessions join ([`Routing::UeVrf`](super::Routing::UeVrf)). A
/// program bound to it (`ip vrf exec`, `SO_BINDTODEVICE`) leaves by the
/// UE's default session of each family.
///
/// Its table has an unreachable default route for IPv4 and one for IPv6,
/// after any other route (Documentation/networking/vrf.rst): a family that
/// none of the UE's sessions has is refused in the VRF ("No route to
/// host"), and never carried by the host's own routes. The table is the
/// VRF's own: no other VRF may have it, and its two routes go with the VRF.
///
/// Clones share the VRF, and each TUN in it holds one: the last clone to go
/// hands it to the thread that removes the devices of TUNs and VRFs in
/// batches, in the network namespace of its creation
/// ([`retired`](super::retired)). A UE that keeps a clone while it has a
/// TUN, and drops it with its last TUN, has its VRF as long as it has a
/// TUN.
///
/// ```no_run
/// use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig, TunPort, Vrf};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> std::io::Result<()> {
/// // The VRF of a UE, named by its IMSI, and the TUN of its first session.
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
}

impl Vrf {
    /// Create VRF `name`, 1 to 15 ASCII letters, digits, `_` or `-` (an
    /// IMSI's digits), for `table`, which is not 0 or 253..=255. Its alias
    /// is `oxirush-gtp-u UE PID`, with this process's ID. It needs
    /// `CAP_NET_ADMIN`, and blocks while it waits for the kernel's
    /// acknowledgements.
    ///
    /// A VRF of that name that a process of this crate left, when it ended
    /// without removing it, is removed first: its alias names a process that
    /// no longer exists, and no device is in it, since the TUNs of a process
    /// go with it. Any other device of that name is an
    /// [`AlreadyExists`](io::ErrorKind::AlreadyExists) error: a device of
    /// another program, or the VRF of a process that runs, whose ID the
    /// error gives. A process ID that another process has taken since keeps
    /// the VRF: the error then names that process. The processes are those
    /// that this process sees: the VRF of a process in another PID
    /// namespace is kept while a device is in it, but between its creation
    /// and its first TUN it is taken for an ended process's. The routes of
    /// the table of such a VRF go with it.
    ///
    /// A table that another VRF has is an
    /// [`AlreadyExists`](io::ErrorKind::AlreadyExists) error, which names
    /// that VRF. The unreachable routes that a table has without a VRF, which
    /// a process that ended while it removed its VRF left, are replaced.
    ///
    /// A device of that name, or a VRF of that table, that this process
    /// left and that waits to be removed goes first. Where the process has a
    /// fast path, the VRF takes an index of its own, far above those that
    /// Linux gives, and none on the chains of the fast path's stage and N3
    /// interfaces, as a [`TunPort`](super::TunPort) takes none there.
    pub fn create(name: impl Into<String>, table: u32) -> io::Result<Self> {
        let name = name.into();
        validate_name(&name)?;
        validate_table(table)?;
        retire::clear(&[&name], Some(table));
        let mut netlink = Netlink::new()?;
        // Off the chains that the fast path keeps, at an index that another
        // device may have: Linux then refuses it as it refuses a name that
        // another device has.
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
        // From here on, dropping it removes the VRF and its table's routes.
        let vrf = Self {
            inner: Arc::new(Inner {
                name,
                index,
                table,
                netlink: Mutex::new(netlink),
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
            .map_err(|e| context(e, format_args!("give VRF {name} its alias")))?;
        // A host that turns IPv6 off by default turns it off on the VRF too,
        // which then carries no IPv6 of a socket bound to it.
        write_setting(name, "disable_ipv6", "0")
            .map_err(|e| context(e, format_args!("enable IPv6 on VRF {name}")))?;
        netlink
            .set_up(*index)
            .map_err(|e| context(e, format_args!("set VRF {name} up")))
    }

    /// The VRF's name.
    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// The VRF's interface index, in the network namespace of its
    /// creation.
    pub fn index(&self) -> u32 {
        self.inner.index
    }

    /// The VRF's routing table.
    pub fn table(&self) -> u32 {
        self.inner.table
    }
}

/// Give `table`, VRF `name`'s, its two unreachable routes. A table that has
/// one already is another VRF's, which is an error, or has the routes that a
/// process left while it removed its VRF, which are replaced. Only then are
/// the VRFs listed: a fleet's VRFs are made without a list each.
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
                        format!(
                            "add VRF {name} for table {table}: the table is that of VRF {other}"
                        ),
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

/// Remove device `name` if it is a VRF that a process of this crate left:
/// any other is an `AlreadyExists` error.
fn remove_stale(netlink: &mut Netlink, name: &str) -> io::Result<()> {
    let in_use = |whose: String| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("add VRF {name}: a device of that name exists, {whose}"),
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
        return Err(in_use(format!(
            "which another program made (its alias is {alias:?})"
        )));
    };
    // SAFETY: signal 0 sends nothing: it only asks whether the process is.
    let gone = unsafe { libc::kill(process, 0) } != 0
        && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    if !gone {
        return Err(in_use(format!("the VRF of process {process}, which runs")));
    }
    // The TUNs of a process go with it: a VRF with a device in it is that
    // of a process that this one does not see, in another PID namespace.
    if netlink.has_ports(index)? {
        return Err(in_use(format!(
            "the VRF of process {process}, which this process does not see, and which a device is in"
        )));
    }
    let vrfs = netlink.vrfs()?;
    match netlink.delete_link(index) {
        Err(error) if error.raw_os_error() != Some(libc::ENODEV) => {
            return Err(context(
                error,
                format_args!("remove VRF {name} of process {process}, which ended"),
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

/// Remove the unreachable routes of `table`, VRF `name`'s.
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
                "remove the unreachable default route of table {table}, VRF {name}'s: {error}"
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
            Err(error) => tracing::warn!("remove VRF {}: {error}", self.name),
        }
    }
}

impl PartialEq for Vrf {
    /// The same VRF: clones of one [`Vrf::create`].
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

    /// Where the fast path keeps a chain, a VRF whose index another device
    /// has is made at the next index of its own, and a VRF whose name the
    /// device of another program has is an `AlreadyExists` error.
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
        // The chain that the tests of the chains keep: they are the process's.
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
}
