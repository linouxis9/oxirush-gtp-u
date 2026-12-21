//! Namespace-bound ownership of a TUN's routing resources.

use super::error::{context, invalid};
use super::retire::{self, Device, Kind};
use super::watcher::{self, BySource, Registration};
use super::{Addresses, Ipv6, Routing, TunConfig, Vrf};
use crate::netlink::{LAST_METRIC, MAIN_TABLE, Netlink, Rule};
use crate::path::lock;
use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::BorrowedFd;
use std::sync::Mutex;
use tokio::sync::watch;

pub(super) fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return Err(invalid(format!(
            "interface name {name:?} must have 1 to 15 bytes"
        )));
    }
    if !name
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        return Err(invalid(format!(
            "interface name {name:?} has characters other than letters, digits, _ and -"
        )));
    }
    Ok(())
}

/// An alternative name as Linux takes it (`dev_valid_name`): 1 to 127
/// octets, not `.` or `..`, without `/`, `:` or white space.
fn validate_altname(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() >= 128 || name == "." || name == ".." {
        return Err(invalid(format!(
            "alternative name {name:?} must have 1 to 127 bytes, and not be . or .."
        )));
    }
    if name
        .bytes()
        .any(|c| c == b'/' || c == b':' || c.is_ascii_whitespace())
    {
        return Err(invalid(format!(
            "alternative name {name:?} has a /, a : or white space"
        )));
    }
    Ok(())
}

pub(super) fn validate_table(table: u32) -> io::Result<()> {
    // Unspecified, default, main and local.
    if table == 0 || (253..=255).contains(&table) {
        return Err(invalid(format!("routing table {table} is reserved")));
    }
    Ok(())
}

fn validate_addresses(addresses: &Addresses) -> io::Result<()> {
    if addresses.ipv4.is_none() && addresses.ipv6.is_none() {
        return Err(invalid(
            "a UE session has an IPv4 address, an IPv6 one or both".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn validate(config: &TunConfig) -> io::Result<()> {
    validate_name(&config.name)?;
    if let Some(altname) = &config.altname {
        validate_altname(altname)?;
    }
    match &config.routing {
        Routing::UePolicy {
            addresses,
            table,
            priority,
        } => {
            validate_addresses(addresses)?;
            validate_table(*table)?;
            if !(1..32766).contains(priority) {
                return Err(invalid(format!(
                    "rule priority {priority} is outside 1..=32765"
                )));
            }
        }
        Routing::UeVrf {
            addresses, metric, ..
        } => {
            validate_addresses(addresses)?;
            if *metric >= LAST_METRIC {
                return Err(invalid(format!(
                    "metric {metric} is not below {LAST_METRIC}, that of the VRF's unreachable defaults"
                )));
            }
        }
        Routing::Upf { .. } | Routing::UeEthernet { .. } => {}
    }
    if let Some(mtu) = config.mtu
        && mtu < IPV6_MIN_MTU
        && ipv6_of(&config.routing).is_some()
    {
        return Err(invalid(format!(
            "MTU {mtu} is below {IPV6_MIN_MTU}, the least of IPv6, which the TUN has"
        )));
    }
    Ok(())
}

/// The least MTU of a link of IPv6 (RFC 8200 §5).
const IPV6_MIN_MTU: u32 = 1280;

/// The IPv6 of a UE session's addresses.
fn ipv6_of(routing: &Routing) -> Option<Ipv6> {
    match routing {
        Routing::UePolicy { addresses, .. } | Routing::UeVrf { addresses, .. } => addresses.ipv6,
        Routing::Upf { .. } | Routing::UeEthernet { .. } => None,
    }
}

/// Write `value` into the IPv6 setting `key` of device `name`, in the
/// network namespace of this thread. A setting that this kernel does not
/// have is a `NotFound` error. One that has the value already is no error
/// where /proc/sys is read-only, as in a container.
pub(super) fn write_setting(name: &str, key: &str, value: &str) -> io::Result<()> {
    let path = format!("/proc/sys/net/ipv6/conf/{name}/{key}");
    match std::fs::write(&path, value) {
        Err(error)
            if error.kind() == io::ErrorKind::ReadOnlyFilesystem
                && std::fs::read_to_string(&path).is_ok_and(|has| has.trim() == value) =>
        {
            Ok(())
        }
        result => result,
    }
}

/// Turn IPv6 off on device `name` of index `index`, which is down: whether
/// it is off. Where the kernel has no IPv6, there is nothing to do.
///
/// Where /proc/sys is read-only, the device gets no IPv6 address instead.
/// Linux then sends no Router Solicitation through it, but still sends MLD
/// reports from `::`: for the all-routers group on a host that forwards
/// IPv6, and for each group that a program joins on the device.
fn disable_ipv6(name: &str, index: u32, netlink: &mut Netlink) -> io::Result<bool> {
    match write_setting(name, "disable_ipv6", "1") {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::ReadOnlyFilesystem => {
            netlink.disable_ipv6_addresses(index).map(|()| false)
        }
        result => result.map(|()| true),
    }
}

/// The IPv6 settings of the TUN of a session with IPv6, in the order in
/// which they are written. They decide which packets Linux sends through
/// it by itself, and how it takes a Router Advertisement; a new device has
/// the host's defaults, which may be any.
const IPV6_SETTINGS: [(&str, &str); 17] = [
    ("disable_ipv6", "0"),
    // No link-local address of the kernel's own: `add_link_local` gives it.
    ("addr_gen_mode", "1"),
    // A host that forwards had the device join the all-routers group, and
    // would report it once the device is up: 0 leaves the group, in MLDv1
    // mode (below), where a leave of a group that was never reported is
    // not reported.
    ("forwarding", "0"),
    // Router Advertisements are taken, even if `all.forwarding` changes.
    ("accept_ra", "2"),
    // The kernel's own Router Solicitations, as include/net/addrconf.h has
    // them: without one, a core that answers a solicitation alone never
    // gives the prefix.
    ("router_solicitations", "-1"),
    ("router_solicitation_interval", "4"),
    ("router_solicitation_max_interval", "3600"),
    ("router_solicitation_delay", "1"),
    // The address of each prefix, and only that one.
    ("autoconf", "1"),
    ("accept_ra_pinfo", "1"),
    ("max_addresses", "16"),
    ("accept_ra_min_lft", "0"),
    ("ra_honor_pio_pflag", "0"),
    ("use_tempaddr", "0"),
    // The MTU of the Router Advertisement is the TUN's IPv6 MTU.
    ("accept_ra_mtu", "1"),
    // No route of the Router Advertisement: the default routes are the
    // routing's, and a Route Information option installs nothing.
    ("accept_ra_defrtr", "0"),
    ("accept_ra_rt_info_max_plen", "0"),
];

/// Write [`IPV6_SETTINGS`] on device `name`, which is down, between
/// `force_mld_version` 1 and that setting's own value again. A setting
/// that this kernel does not have is left: it cannot be set wrongly.
fn write_ipv6_settings(name: &str) -> io::Result<()> {
    let path = format!("/proc/sys/net/ipv6/conf/{name}/force_mld_version");
    let version = std::fs::read_to_string(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "a session with IPv6 needs a kernel with IPv6",
            )
        } else {
            error
        }
    })?;
    std::fs::write(&path, "1").map_err(|error| {
        if error.kind() == io::ErrorKind::ReadOnlyFilesystem {
            context(error, "IPv6 and TAPs need a writable /proc/sys")
        } else {
            error
        }
    })?;
    for (key, value) in IPV6_SETTINGS {
        match write_setting(name, key, value) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            result => result.map_err(|e| context(e, format_args!("set {key} to {value}")))?,
        }
    }
    std::fs::write(&path, version.trim())
}

/// The link-local address of the interface identifier `identifier`.
fn link_local(identifier: u64) -> Ipv6Addr {
    Ipv6Addr::from((0xfe80_u128 << 112) | u128::from(identifier))
}

pub(super) struct RoutingLease {
    name: String,
    /// The interface identifier of the link-local address, which
    /// `add_link_local` adds.
    identifier: Option<u64>,
    addresses: watch::Receiver<Vec<Ipv6Addr>>,
    /// Whether the TUN has no IPv6, but Linux may send IPv6 packets into it.
    ignores_ipv6: bool,
    cleanup: Mutex<Cleanup>,
}

/// What `close` removes. The TUN's addresses, routes and alternative name
/// go with it.
struct Cleanup {
    // A netlink socket remains in its creation namespace even when the
    // port moves to a task running in another namespace.
    netlink: Netlink,
    index: Option<u32>,
    /// The table of the TUN's routes; none for a TAP.
    table: Option<u32>,
    /// The TUN's alternative name, which `set_altname` replaces.
    altname: Option<String>,
    rule: Option<Rule>,
    /// The TUN's place with the watcher of its IPv6 addresses, which has the
    /// rules of their prefixes.
    watched: Option<Registration>,
    /// The TUN's clone of its VRF.
    vrf: Option<Vrf>,
}

pub(super) fn remove_link(netlink: &mut Netlink, index: u32, name: &str) -> io::Result<()> {
    // An externally removed interface can leave its index to another one.
    if netlink.name_of(index)?.as_deref() != Some(name) {
        return Ok(());
    }
    match netlink.delete_link(index) {
        Err(error) if error.raw_os_error() == Some(libc::ENODEV) => Ok(()),
        result => result,
    }
}

/// The table of the routes of a TUN of `routing`; none for a TAP, which
/// has no route.
pub(super) fn table_of(routing: &Routing) -> Option<u32> {
    match routing {
        Routing::UePolicy { table, .. } => Some(*table),
        Routing::UeVrf { vrf, .. } => Some(vrf.table()),
        Routing::Upf { .. } => Some(MAIN_TABLE),
        Routing::UeEthernet { .. } => None,
    }
}

impl RoutingLease {
    /// Set up the routing of TUN `index`, whose descriptor is `device`. On
    /// an error, what was set up goes.
    pub(super) fn create(
        config: TunConfig,
        netlink: Netlink,
        index: u32,
        device: BorrowedFd<'_>,
    ) -> io::Result<Self> {
        let TunConfig {
            name,
            routing,
            altname,
            mtu,
        } = config;
        let ipv6 = ipv6_of(&routing);
        let identifier = match ipv6 {
            Some(Ipv6::InterfaceIdentifier(identifier)) => Some(identifier),
            _ => None,
        };
        // A TUN without IPv6 has no address, ever.
        let (_, addresses) = watch::channel(Vec::new());
        let mut lease = Self {
            name,
            identifier,
            addresses,
            ignores_ipv6: false,
            cleanup: Mutex::new(Cleanup {
                netlink,
                index: Some(index),
                table: table_of(&routing),
                altname: None,
                rule: None,
                watched: None,
                vrf: None,
            }),
        };
        if let Err(error) = lease.configure(routing, ipv6.is_some(), altname, mtu) {
            if let Err(error) = lease.close(device) {
                tracing::warn!("{error}");
            }
            return Err(error);
        }
        Ok(lease)
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn ignores_ipv6(&self) -> bool {
        self.ignores_ipv6
    }

    pub(super) fn ipv6_addresses(&self) -> watch::Receiver<Vec<Ipv6Addr>> {
        self.addresses.clone()
    }

    fn configure(
        &mut self,
        routing: Routing,
        ipv6: bool,
        altname: Option<String>,
        mtu: Option<u32>,
    ) -> io::Result<()> {
        let Cleanup {
            netlink,
            index,
            altname: saved_altname,
            table: _,
            rule: saved_rule,
            watched,
            vrf: saved_vrf,
        } = self
            .cleanup
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let index = index.expect("new TUN has an interface index");
        let name = &self.name;
        // What the prefix of each IPv6 address gets in policy mode; in a
        // VRF, the VRF gives it from its second session of IPv6 on.
        let by_source = match &routing {
            Routing::UePolicy {
                table, priority, ..
            } => Some(BySource::Rule {
                table: *table,
                priority: *priority,
            }),
            _ => None,
        };
        // While the TUN is down, the MTU first: a new one gives IPv6 the
        // link's again.
        if let Some(mtu) = mtu {
            netlink
                .set_mtu(index, mtu)
                .map_err(|e| context(e, format_args!("give {name} the MTU {mtu}")))?;
        }
        if ipv6 {
            write_ipv6_settings(name)
                .map_err(|e| context(e, format_args!("set up IPv6 on {name}")))?;
            // Before any IPv6 address: the watcher hears of each.
            let (registration, addresses) = watcher::register(index, by_source)
                .map_err(|e| context(e, format_args!("watch the IPv6 addresses of {name}")))?;
            *watched = Some(registration);
            self.addresses = addresses;
        } else if let Routing::UeEthernet { .. } = routing {
            // A TAP keeps IPv6 for what a user gives it, but gets no
            // link-local address of Linux's own: Linux sends no duplicate
            // address detection, Router Solicitation or MLD report into
            // the session by itself.
            write_ipv6_settings(name)
                .map_err(|e| context(e, format_args!("set up IPv6 on {name}")))?;
        } else {
            // The TUN has no IPv6: Linux sends no Router Solicitation through
            // it, and no MLD report, which a host that forwards IPv6 sends
            // for a new device as it comes up.
            let disabled = disable_ipv6(name, index, netlink)
                .map_err(|e| context(e, format_args!("disable IPv6 on {name}")))?;
            self.ignores_ipv6 = !disabled;
        }
        // A UE session's addresses, and the table and the metric of its
        // default routes; or the UE address of the test peer's session, and
        // nothing for a TAP.
        let session = match routing {
            Routing::UePolicy {
                addresses, table, ..
            } => Ok((addresses, table, None)),
            Routing::UeVrf {
                vrf,
                addresses,
                metric,
            } => {
                netlink
                    .set_controller(index, vrf.index())
                    .map_err(|e| context(e, format_args!("put {name} in VRF {}", vrf.name())))?;
                let table = vrf.table();
                *saved_vrf = Some(vrf);
                Ok((addresses, table, Some(metric)))
            }
            Routing::Upf { ue_address } => Err(Some(ue_address)),
            Routing::UeEthernet { vrf } => {
                if let Some(vrf) = vrf {
                    netlink.set_controller(index, vrf.index()).map_err(|e| {
                        context(e, format_args!("put {name} in VRF {}", vrf.name()))
                    })?;
                    *saved_vrf = Some(vrf);
                }
                Err(None)
            }
        };
        if let Ok((addresses, ..)) = &session {
            if let Some(address) = addresses.ipv4 {
                netlink
                    .add_address(index, address.into(), 32)
                    .map_err(|e| context(e, format_args!("add {address}/32 to {name}")))?;
            }
            if let Some(Ipv6::Address(address)) = addresses.ipv6 {
                netlink
                    .add_address(index, address.into(), 128)
                    .map_err(|e| context(e, format_args!("add {address}/128 to {name}")))?;
            }
        }
        if let Some(altname) = &altname {
            netlink
                .add_altname(index, altname)
                .map_err(|e| context(e, format_args!("give {name} the altname {altname}")))?;
        }
        *saved_altname = altname;
        // A TUN never stops its queue, so a qdisc would hold no packet: the
        // host's default one (fq_codel takes about 68 KiB) is not made.
        netlink
            .set_noqueue(index)
            .map_err(|e| context(e, format_args!("give {name} no queue")))?;
        // A session of IPv4 has the loose reverse path filter: a strict one
        // drops the downlink of a session of a VRF that is not the VRF's
        // default, whose source the VRF's table routes back by the default.
        if matches!(&session, Ok((addresses, ..)) if addresses.ipv4.is_some()) {
            netlink.set_up_with_loose_rp_filter(index)
        } else {
            netlink.set_up(index)
        }
        .map_err(|e| context(e, format_args!("set {name} up")))?;
        let (addresses, table, metric) = match session {
            Ok(session) => session,
            Err(Some(ue_address)) => {
                return netlink
                    .add_route(ue_address, index, MAIN_TABLE)
                    .map_err(|e| context(e, format_args!("add route {ue_address}/32 via {name}")));
            }
            Err(None) => return Ok(()),
        };
        // Before the TUN's default route of IPv6: a session that becomes
        // the VRF's default of IPv6 takes no other session's packets.
        if let (Some(metric), Some(vrf), Some(_)) = (metric, saved_vrf.as_ref(), addresses.ipv6) {
            vrf.add_ipv6_session(netlink, index, metric)
                .map_err(|e| context(e, format_args!("route IPv6 by source through {name}")))?;
        }
        let families = [
            (false, addresses.ipv4.is_some()),
            (true, addresses.ipv6.is_some()),
        ];
        for (ipv6, _) in families.into_iter().filter(|(_, has)| *has) {
            netlink
                .add_default_route(ipv6, index, table, metric)
                .map_err(|e| {
                    let family = if ipv6 { "IPv6" } else { "IPv4" };
                    context(
                        e,
                        format_args!("add the {family} default route via {name} to table {table}"),
                    )
                })?;
        }
        if let (Some(Ipv6::Address(address)), Some(watched)) = (addresses.ipv6, &watched) {
            watched.written(address, netlink)?;
        }
        if let (Some(address), Some(BySource::Rule { table, priority })) =
            (addresses.ipv4, by_source)
        {
            let rule = Rule {
                source: address.into(),
                prefix: 32,
                table,
                priority,
            };
            netlink.add_rule(rule).map_err(|e| {
                context(
                    e,
                    format_args!("add rule {priority}: from {address} lookup {table}"),
                )
            })?;
            *saved_rule = Some(rule);
        }
        Ok(())
    }

    /// Give the TUN its link-local address, if its session has an interface
    /// identifier.
    pub(super) fn add_link_local(&self) -> io::Result<()> {
        let Some(identifier) = self.identifier else {
            return Ok(());
        };
        let mut cleanup = lock(&self.cleanup);
        let Cleanup { netlink, index, .. } = &mut *cleanup;
        let Some(index) = *index else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("TUN {} is closed", self.name),
            ));
        };
        let address = link_local(identifier);
        netlink
            .add_address(index, IpAddr::V6(address), 64)
            .map_err(|e| context(e, format_args!("add {address}/64 to {}", self.name)))
    }

    /// Give the TUN the alternative name `altname` in place of the one that
    /// it has, or none. The old name goes first, so that the new one may be
    /// a name that the TUN had.
    pub(super) fn set_altname(&self, altname: Option<&str>) -> io::Result<()> {
        if let Some(altname) = altname {
            validate_altname(altname)?;
            retire::clear(&[altname], None);
        }
        let mut cleanup = lock(&self.cleanup);
        let Cleanup {
            netlink,
            index,
            altname: current,
            ..
        } = &mut *cleanup;
        let Some(index) = *index else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("TUN {} is closed", self.name),
            ));
        };
        if current.as_deref() == altname {
            return Ok(());
        }
        if let Some(old) = current.as_deref() {
            netlink.delete_altname(index, old).map_err(|e| {
                context(e, format_args!("take the altname {old} from {}", self.name))
            })?;
            *current = None;
        }
        if let Some(altname) = altname {
            netlink.add_altname(index, altname).map_err(|e| {
                context(e, format_args!("give {} the altname {altname}", self.name))
            })?;
            *current = Some(altname.to_owned());
        }
        Ok(())
    }

    /// Remove the TUN's rules and its watch, once, hand the TUN to the
    /// retirer with a descriptor of `device`, its own, and drop its VRF:
    /// what could not be removed is forgotten, and the first failure
    /// returned. A TUN that the retirer cannot take is removed at once.
    pub(super) fn close(&self, device: BorrowedFd<'_>) -> io::Result<()> {
        let mut cleanup = lock(&self.cleanup);
        let Cleanup {
            netlink,
            index,
            table,
            altname,
            rule,
            watched,
            vrf,
        } = &mut *cleanup;
        let mut failure = None;
        if let (Some(vrf), Some(index)) = (vrf.as_ref(), *index) {
            vrf.remove_ipv6_session(index);
        }
        if let Some(rule) = rule.take() {
            match netlink.delete_rule(rule) {
                Err(error) if !matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {
                    failure = Some(context(
                        error,
                        format_args!("remove rule of TUN {}", self.name),
                    ));
                }
                _ => {}
            }
        }
        if let Some(watched) = watched.take()
            && let Err(error) = watched.close(netlink)
        {
            failure.get_or_insert_with(|| {
                context(
                    error,
                    format_args!("remove the IPv6 rules of TUN {}", self.name),
                )
            });
        }
        if let Some(index) = index.take() {
            let retired = device.try_clone_to_owned().ok().map(|kept| {
                let device = Device {
                    index,
                    name: self.name.clone(),
                    altname: altname.clone(),
                    table: *table,
                    kind: Kind::Tun {
                        _kept: File::from(kept),
                    },
                };
                retire::retire(netlink, device)
            });
            if !matches!(retired, Some(Ok(())))
                && let Err(error) = remove_link(netlink, index, &self.name)
            {
                failure.get_or_insert_with(|| {
                    context(error, format_args!("remove TUN {}", self.name))
                });
            }
        }
        // The last of its TUNs and clones removes the VRF.
        drop(vrf.take());
        failure.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name has 1 to 15 octets, each a letter, a digit, `_` or `-`.
    #[test]
    fn a_name_has_letters_digits_underscores_and_hyphens() {
        for name in ["ox", "ox_upf-1", "a23456789012345"] {
            assert!(validate_name(name).is_ok(), "{name}");
        }
        for name in ["", "a234567890123456", "ox.upf", "ox upf", "ox/upf"] {
            let error = validate_name(name).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}");
        }
    }

    /// A link that the kernel does not remove, as the loopback interface, is that error:
    /// one that has gone already (`ENODEV`) alone is none. As root, in a network namespace
    /// of its own.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_link_that_the_kernel_does_not_remove_is_its_error() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "a network namespace of its own: {}",
            io::Error::last_os_error()
        );
        let mut netlink = Netlink::new().unwrap();
        let lo = netlink.index_of("lo").unwrap();
        let error = remove_link(&mut netlink, lo, "lo").unwrap_err();
        assert_ne!(error.raw_os_error(), Some(libc::ENODEV), "{error}");
    }
}
