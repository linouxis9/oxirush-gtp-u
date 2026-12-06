//! Namespace-bound ownership of a TUN's routing resources.

use super::error::{context, invalid};
use super::{Routing, TunConfig};
use crate::netlink::{MAIN_TABLE, Netlink, Rule};
use crate::path::lock;
use std::io;
use std::sync::Mutex;

fn validate_name(name: &str) -> io::Result<()> {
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

fn validate_table(table: u32) -> io::Result<()> {
    // Unspecified, default, main and local.
    if table == 0 || (253..=255).contains(&table) {
        return Err(invalid(format!("routing table {table} is reserved")));
    }
    Ok(())
}

pub(super) fn validate(config: &TunConfig) -> io::Result<()> {
    validate_name(&config.name)?;
    match &config.routing {
        Routing::UePolicy {
            table, priority, ..
        } => {
            validate_table(*table)?;
            if !(1..32766).contains(priority) {
                return Err(invalid(format!(
                    "rule priority {priority} is outside 1..=32765"
                )));
            }
        }
        Routing::UeVrf {
            table, vrf_name, ..
        } => {
            validate_table(*table)?;
            validate_name(vrf_name)?;
        }
        Routing::Upf { .. } => {}
    }
    Ok(())
}

pub(super) struct RoutingLease {
    name: String,
    cleanup: Mutex<Cleanup>,
}

/// What `close` removes. The TUN's address and routes go with it.
struct Cleanup {
    // A netlink socket remains in its creation namespace even when the
    // port moves to a task running in another namespace.
    netlink: Netlink,
    index: Option<u32>,
    rule: Option<Rule>,
    vrf: Option<(u32, String)>,
}

fn remove_link(netlink: &mut Netlink, index: u32, name: &str) -> io::Result<()> {
    // An externally removed interface can leave its index to another one.
    if netlink.name_of(index)?.as_deref() != Some(name) {
        return Ok(());
    }
    match netlink.delete_link(index) {
        Err(error) if error.raw_os_error() == Some(libc::ENODEV) => Ok(()),
        result => result,
    }
}

impl RoutingLease {
    pub(super) fn create(
        name: String,
        netlink: Netlink,
        index: u32,
        routing: Routing,
    ) -> io::Result<Self> {
        let lease = Self {
            name,
            cleanup: Mutex::new(Cleanup {
                netlink,
                index: Some(index),
                rule: None,
                vrf: None,
            }),
        };
        lease.configure(routing)?;
        Ok(lease)
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    fn configure(&self, routing: Routing) -> io::Result<()> {
        let mut cleanup = lock(&self.cleanup);
        let Cleanup {
            netlink,
            index,
            rule: saved_rule,
            vrf: saved_vrf,
        } = &mut *cleanup;
        let index = index.expect("new TUN has an interface index");
        let name = &self.name;
        // The routing is IPv4 only, and the TUN has no IPv6: Linux sends no
        // router solicitation through it, and no MLD report, which a host
        // that forwards IPv6 sends for a new device as it comes up. A
        // kernel without IPv6 has none to disable.
        disable_ipv6(name).map_err(|e| context(e, format_args!("disable IPv6 on {name}")))?;
        match routing {
            Routing::UePolicy {
                address,
                table,
                priority,
            } => {
                netlink
                    .add_address(index, address)
                    .map_err(|e| context(e, format_args!("add {address}/32 to {name}")))?;
                netlink
                    .set_up(index)
                    .map_err(|e| context(e, format_args!("set {name} up")))?;
                netlink.add_route(None, index, table).map_err(|e| {
                    context(
                        e,
                        format_args!("add default route via {name} to table {table}"),
                    )
                })?;
                let rule = Rule {
                    source: address,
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
            Routing::UeVrf {
                address,
                table,
                vrf_name,
            } => {
                let vrf = netlink.add_vrf(&vrf_name, table).map_err(|e| {
                    context(e, format_args!("add VRF {vrf_name} for table {table}"))
                })?;
                *saved_vrf = Some((vrf, vrf_name.clone()));
                netlink
                    .set_controller(index, vrf)
                    .map_err(|e| context(e, format_args!("put {name} in VRF {vrf_name}")))?;
                netlink
                    .add_address(index, address)
                    .map_err(|e| context(e, format_args!("add {address}/32 to {name}")))?;
                netlink
                    .set_up(index)
                    .map_err(|e| context(e, format_args!("set {name} up")))?;
                netlink
                    .set_up(vrf)
                    .map_err(|e| context(e, format_args!("set {vrf_name} up")))?;
                netlink.add_route(None, index, table).map_err(|e| {
                    context(
                        e,
                        format_args!("add default route via {name} to table {table}"),
                    )
                })?;
            }
            Routing::Upf { ue_address } => {
                netlink
                    .set_up(index)
                    .map_err(|e| context(e, format_args!("set {name} up")))?;
                netlink
                    .add_route(Some(ue_address), index, MAIN_TABLE)
                    .map_err(|e| {
                        context(e, format_args!("add route {ue_address}/32 via {name}"))
                    })?;
            }
        }
        Ok(())
    }

    /// Remove the TUN, its rule and its VRF, once: what could not be removed
    /// is forgotten, and the first failure returned.
    pub(super) fn close(&self) -> io::Result<()> {
        let mut cleanup = lock(&self.cleanup);
        let Cleanup {
            netlink,
            index,
            rule,
            vrf,
        } = &mut *cleanup;
        let mut failure = None;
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
        if let Some(index) = index.take()
            && let Err(error) = remove_link(netlink, index, &self.name)
        {
            failure.get_or_insert_with(|| context(error, format_args!("remove TUN {}", self.name)));
        }
        if let Some((index, name)) = vrf.take()
            && let Err(error) = remove_link(netlink, index, &name)
        {
            failure.get_or_insert_with(|| {
                context(error, format_args!("remove VRF of TUN {}", self.name))
            });
        }
        failure.map_or(Ok(()), Err)
    }
}

impl Drop for RoutingLease {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            tracing::warn!("{error}");
        }
    }
}

/// Turn IPv6 off on device `name`, which is down, in the network namespace
/// of this thread: where the kernel has no IPv6, there is nothing to do.
fn disable_ipv6(name: &str) -> io::Result<()> {
    match std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1") {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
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
