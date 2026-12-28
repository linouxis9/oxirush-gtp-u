//! The routing of a TUN, and its removal.

use super::error::{context, invalid};
use super::retire::{self, Device, Kind};
use super::watcher::{self, BySource, Registration};
use super::{Addresses, Ipv6, Routing, TunConfig, Vrf};
use crate::netlink::{LAST_METRIC, MAIN_TABLE, Netlink, Rule};
use crate::path::lock;
use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::BorrowedFd;
use std::sync::Mutex;
use tokio::sync::watch;

pub(super) fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return Err(invalid(format!(
            "invalid interface name: expected 1 to 15 characters, found {name:?}"
        )));
    }
    if !name
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        return Err(invalid(format!(
            "invalid interface name: expected letters, digits, _ and -, found {name:?}"
        )));
    }
    Ok(())
}

// The rules of Linux (`dev_valid_name`).
fn validate_altname(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() >= 128 || name == "." || name == ".." {
        return Err(invalid(format!(
            "invalid alternative name: expected 1 to 127 bytes, neither . nor .., found {name:?}"
        )));
    }
    if name
        .bytes()
        .any(|c| c == b'/' || c == b':' || c.is_ascii_whitespace())
    {
        return Err(invalid(format!(
            "invalid alternative name: expected no /, : or white space, found {name:?}"
        )));
    }
    Ok(())
}

pub(super) fn validate_table(table: u32) -> io::Result<()> {
    // Unspecified, default, main and local.
    if table == 0 || (253..=255).contains(&table) {
        return Err(invalid(format!(
            "invalid routing table: {table} is reserved"
        )));
    }
    Ok(())
}

fn validate_addresses(addresses: &Addresses) -> io::Result<()> {
    if addresses.ipv4.is_none() && addresses.ipv6.is_none() {
        return Err(invalid(
            "missing address: expected an IPv4 address, an IPv6 address or both".to_owned(),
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
                    "invalid rule priority: expected 1 to 32765, found {priority}"
                )));
            }
        }
        Routing::UeVrf {
            addresses, metric, ..
        } => {
            validate_addresses(addresses)?;
            if *metric >= LAST_METRIC {
                return Err(invalid(format!(
                    "invalid metric: expected less than {LAST_METRIC}, found {metric}"
                )));
            }
        }
        Routing::Network { pools } => {
            if pools.is_empty() {
                return Err(invalid("missing pool: expected at least one".to_owned()));
            }
            for (address, length) in pools {
                let most = if address.is_ipv4() { 32 } else { 128 };
                if *length > most {
                    return Err(invalid(format!(
                        "invalid pool {address}/{length}: expected a prefix length up to {most}"
                    )));
                }
            }
        }
        Routing::Upf { .. } | Routing::UeEthernet { .. } => {}
    }
    if let Some(mtu) = config.mtu
        && mtu < IPV6_MIN_MTU
        && config.routing.least_mtu() > 0
    {
        return Err(invalid(format!(
            "invalid MTU: expected at least {IPV6_MIN_MTU} for IPv6, found {mtu}"
        )));
    }
    Ok(())
}

// RFC 8200 §5.
const IPV6_MIN_MTU: u32 = 1280;

// What fits an N3 of 1,500 octets, with the headers of IPv6, of UDP, and of GTP-U with
// a PDU Session Container.
const NETWORK_MTU: u32 = 1500 - 40 - 8 - 16;

impl Routing {
    // The smallest MTU that a session of this routing can have.
    pub(crate) fn least_mtu(&self) -> u32 {
        match self {
            Self::Network { pools } if pools.iter().any(|(pool, _)| pool.is_ipv6()) => IPV6_MIN_MTU,
            _ if ipv6_of(self).is_some() => IPV6_MIN_MTU,
            _ => 0,
        }
    }
}

fn ipv6_of(routing: &Routing) -> Option<Ipv6> {
    match routing {
        Routing::UePolicy { addresses, .. } | Routing::UeVrf { addresses, .. } => addresses.ipv6,
        Routing::Upf { .. } | Routing::Network { .. } | Routing::UeEthernet { .. } => None,
    }
}

// In the network namespace of this thread. `NotFound` if the kernel does not
// have the setting. With a read-only /proc/sys, as in a container, a setting
// that has the value already is no error.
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

// Does nothing on a kernel without IPv6.
//
// With a read-only /proc/sys, the device gets no IPv6 address instead. Linux
// then sends no Router Solicitation, but it still sends MLD reports from `::`:
// for the all-routers group on a host that forwards IPv6, and for each group
// that a program joins on the device. The TUN drops them (`Versions`).
fn disable_ipv6(name: &str, index: u32, netlink: &mut Netlink) -> io::Result<()> {
    match write_setting(name, "disable_ipv6", "1") {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::ReadOnlyFilesystem => {
            netlink.disable_ipv6_addresses(index)
        }
        result => result,
    }
}

// The IPv6 settings of a TUN, in the order of their writes. They decide what
// Linux sends on its own, and how it takes a Router Advertisement. A new device
// has the defaults of the host, which can be anything.
const IPV6_SETTINGS: [(&str, &str); 17] = [
    ("disable_ipv6", "0"),
    // No link-local address of the kernel's own: `add_link_local` gives it.
    ("addr_gen_mode", "1"),
    // A forwarding host joins the all-routers group and reports it when the
    // device comes up. 0 leaves the group. In MLDv1 mode (below), leaving a
    // group that was never reported sends nothing.
    ("forwarding", "0"),
    // Router Advertisements are taken, even if `all.forwarding` changes.
    ("accept_ra", "2"),
    // Unlimited Router Solicitations (include/net/addrconf.h). Without one, a
    // core that only answers solicitations never gives the prefix.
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
    // Take no route from a Router Advertisement: the crate sets the default
    // routes.
    ("accept_ra_defrtr", "0"),
    ("accept_ra_rt_info_max_plen", "0"),
];

// The device must be down. `force_mld_version` is 1 during the writes. Skips a
// setting that the kernel does not have.
fn write_ipv6_settings(name: &str) -> io::Result<()> {
    let path = format!("/proc/sys/net/ipv6/conf/{name}/force_mld_version");
    let version = std::fs::read_to_string(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::new(io::ErrorKind::Unsupported, "the kernel has no IPv6")
        } else {
            error
        }
    })?;
    std::fs::write(&path, "1").map_err(|error| {
        if error.kind() == io::ErrorKind::ReadOnlyFilesystem {
            io::Error::new(
                error.kind(),
                format!("IPv6 and TAPs need a writable /proc/sys: {error}"),
            )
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

fn link_local(identifier: u64) -> Ipv6Addr {
    Ipv6Addr::from((0xfe80_u128 << 112) | u128::from(identifier))
}

pub(super) struct RoutingLease {
    name: String,
    // For `add_link_local`.
    identifier: Option<u64>,
    addresses: watch::Receiver<Vec<Ipv6Addr>>,
    cleanup: Mutex<Cleanup>,
}

// What `close` removes. The addresses, routes and alternative name go with the
// device.
struct Cleanup {
    // A netlink socket stays in its namespace, also if the port moves to a
    // thread in another one.
    netlink: Netlink,
    index: Option<u32>,
    // `None` for a TAP.
    table: Option<u32>,
    altname: Option<String>,
    rule: Option<Rule>,
    // The watcher also holds the rules of the IPv6 prefixes.
    watched: Option<Registration>,
    vrf: Option<Vrf>,
}

// False when the index now belongs to a different device.
pub(super) fn remove_link(netlink: &mut Netlink, index: u32, name: &str) -> io::Result<bool> {
    match netlink.name_of(index)? {
        None => return Ok(true),
        Some(found) if found != name => return Ok(false),
        Some(_) => {}
    }
    match netlink.delete_link(index) {
        Err(error) if error.raw_os_error() == Some(libc::ENODEV) => Ok(true),
        result => result.map(|()| true),
    }
}

// `None` for a TAP, which has no routes.
pub(super) fn table_of(routing: &Routing) -> Option<u32> {
    match routing {
        Routing::UePolicy { table, .. } => Some(*table),
        Routing::UeVrf { vrf, .. } => Some(vrf.table()),
        Routing::Upf { .. } | Routing::Network { .. } => Some(MAIN_TABLE),
        Routing::UeEthernet { .. } => None,
    }
}

impl RoutingLease {
    // Undoes everything on an error.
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
            // Only a fast path reads it.
            echo_replies: _,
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
        // What the prefix of each IPv6 address gets. In a VRF, only from its second
        // IPv6 session on.
        let by_source = match &routing {
            Routing::UePolicy {
                table, priority, ..
            } => Some(BySource::Rule {
                table: *table,
                priority: *priority,
            }),
            _ => None,
        };
        // Set the MTU while the TUN is down, because a new MTU resets the one of
        // IPv6.
        let network = matches!(routing, Routing::Network { .. });
        if let Some(mtu) = mtu.or(network.then_some(NETWORK_MTU)) {
            netlink
                .set_mtu(index, mtu)
                .map_err(|e| context(e, format_args!("set the MTU of {name} to {mtu}")))?;
        }
        if ipv6 {
            write_ipv6_settings(name)
                .map_err(|e| context(e, format_args!("set up IPv6 on {name}")))?;
            // Before any IPv6 address: the watcher hears of each.
            let (registration, addresses) = watcher::register(index, by_source)
                .map_err(|e| context(e, format_args!("watch the IPv6 addresses of {name}")))?;
            *watched = Some(registration);
            self.addresses = addresses;
        } else if matches!(routing, Routing::UeEthernet { .. }) || routing.least_mtu() > 0 {
            // A TAP keeps IPv6 for the addresses that a user adds, and the network
            // side of a UPF for its routes. They get no link-local address, so Linux
            // sends nothing on its own.
            write_ipv6_settings(name)
                .map_err(|e| context(e, format_args!("set up IPv6 on {name}")))?;
        } else {
            // Without IPv6, Linux sends no Router Solicitation, and no MLD report
            // on a host that forwards IPv6.
            disable_ipv6(name, index, netlink)
                .map_err(|e| context(e, format_args!("disable IPv6 on {name}")))?;
        }
        // The networks to route to a device without a session's addresses.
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
            Routing::Upf { ue_address } => Err(vec![(ue_address.into(), 32)]),
            Routing::Network { pools } => Err(pools),
            Routing::UeEthernet { vrf } => {
                if let Some(vrf) = vrf {
                    netlink.set_controller(index, vrf.index()).map_err(|e| {
                        context(e, format_args!("put {name} in VRF {}", vrf.name()))
                    })?;
                    *saved_vrf = Some(vrf);
                }
                Err(Vec::new())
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
            netlink.add_altname(index, altname).map_err(|e| {
                context(
                    e,
                    format_args!("add the alternative name {altname} to {name}"),
                )
            })?;
        }
        *saved_altname = altname;
        // A TUN never stops its queue, so a qdisc would never hold a packet. Skip
        // the default one, which takes memory (about 68 KiB for fq_codel).
        netlink
            .set_noqueue(index)
            .map_err(|e| context(e, format_args!("remove the qdisc of {name}")))?;
        // Use the loose reverse path filter. The strict one drops the downlink of a
        // VRF's other sessions, because the route back to its source goes through
        // the default session.
        if matches!(&session, Ok((addresses, ..)) if addresses.ipv4.is_some()) {
            netlink.set_up_with_loose_rp_filter(index)
        } else {
            netlink.set_up(index)
        }
        .map_err(|e| context(e, format_args!("set {name} up")))?;
        let (addresses, table, metric) = match session {
            Ok(session) => session,
            Err(networks) => {
                for (address, length) in networks {
                    netlink
                        .add_route(address, length, index, MAIN_TABLE)
                        .map_err(|e| {
                            context(e, format_args!("add route {address}/{length} via {name}"))
                        })?;
                }
                return Ok(());
            }
        };
        // Before the default route, so that a new default session does not take the
        // packets of the others.
        if let (Some(metric), Some(vrf), Some(_)) = (metric, saved_vrf.as_ref(), addresses.ipv6) {
            vrf.add_ipv6_session(netlink, index, metric)
                .map_err(|e| context(e, format_args!("add the IPv6 source route via {name}")))?;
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
            netlink
                .add_rule(rule)
                .map_err(|e| rule_refused(e, address, table, priority))?;
            *saved_rule = Some(rule);
        }
        Ok(())
    }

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
        match netlink.add_address(index, IpAddr::V6(address), 64) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            result => {
                result.map_err(|e| context(e, format_args!("add {address}/64 to {}", self.name)))
            }
        }
    }

    // Removes the old name first, so that the new one can be a name that the
    // TUN had.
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
                context(
                    e,
                    format_args!("remove the alternative name {old} of {}", self.name),
                )
            })?;
            *current = None;
        }
        if let Some(altname) = altname {
            netlink.add_altname(index, altname).map_err(|e| {
                context(
                    e,
                    format_args!("add the alternative name {altname} to {}", self.name),
                )
            })?;
            *current = Some(altname.to_owned());
        }
        Ok(())
    }

    // Tries each step once and returns the first error. If the background
    // thread cannot take the TUN, removes it at once.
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
                        format_args!("remove the rule of TUN {}", self.name),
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

fn rule_refused(error: io::Error, address: Ipv4Addr, table: u32, priority: u32) -> io::Error {
    let what = format!("add rule {priority} from {address} to table {table}");
    if error.raw_os_error() != Some(libc::EEXIST) {
        return context(error, what);
    }
    let kind = error.kind();
    let remedy = format!("if a killed process left it, run `ip rule del priority {priority}`");
    io::Error::new(kind, format!("cannot {what}: {error} ({remedy})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_that_is_there_already_says_how_to_remove_it() {
        let refused = |code| {
            let error = io::Error::from_raw_os_error(code);
            rule_refused(error, Ipv4Addr::new(10, 45, 0, 2), 7, 100)
        };
        let error = refused(libc::EEXIST);
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            error.to_string(),
            "cannot add rule 100 from 10.45.0.2 to table 7: File exists (os error 17) \
             (if a killed process left it, run `ip rule del priority 100`)"
        );
        assert_eq!(
            refused(libc::EPERM).to_string(),
            "cannot add rule 100 from 10.45.0.2 to table 7: Operation not permitted (os error 1) \
             (CAP_NET_ADMIN is needed)"
        );
    }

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

    // `ENODEV` counts as removed. Needs root.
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
