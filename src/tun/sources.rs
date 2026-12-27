//! IPv4 source ownership within a VRF.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;

use super::{Versions, routing};

mod key;
pub(crate) use key::Source;

impl Source {
    pub(crate) fn new(
        tun: u32,
        table: u32,
        address: Ipv4Addr,
        frames: bool,
        versions: Versions,
    ) -> io::Result<Self> {
        routing::validate_table(table)?;
        if address.is_unspecified() || address.is_broadcast() || address.is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("expected a unicast IPv4 source on TUN {tun}, found {address}"),
            ));
        }
        if frames || !versions.has(4) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("interface {tun} is not an IPv4 TUN"),
            ));
        }
        Ok(Self {
            table,
            address: address.octets(),
        })
    }
}

// Assignments outlive individual shortcuts. If a destination has no
// shortcut, its packets have to reach the original TUN's reader.
#[derive(Default)]
pub(crate) struct Sources {
    assigned: HashMap<u32, Source>,
    owners: HashMap<Source, Vec<u32>>,
}

impl Sources {
    pub(crate) fn get(&self, tun: u32) -> Option<Source> {
        self.assigned.get(&tun).copied()
    }

    // None keeps the ingress. Zero, never a TUN number, asks its reader
    // to decide because more than one session owns the source.
    pub(crate) fn owner(&self, source: Source) -> Option<u32> {
        self.owners.get(&source).map(|tuns| match tuns.as_slice() {
            [tun] => *tun,
            _ => 0,
        })
    }

    pub(crate) fn set(&mut self, tun: u32, source: Source) -> Option<Source> {
        if self.get(tun) == Some(source) {
            return Some(source);
        }
        let old = self.remove(tun);
        self.owners.entry(source).or_default().push(tun);
        self.assigned.insert(tun, source);
        old
    }

    pub(crate) fn remove(&mut self, tun: u32) -> Option<Source> {
        let source = self.assigned.remove(&tun)?;
        if let Some(tuns) = self.owners.get_mut(&source) {
            tuns.retain(|&id| id != tun);
            if tuns.is_empty() {
                self.owners.remove(&source);
            }
        }
        Some(source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(table: u32, last: u8) -> Source {
        Source::new(
            1,
            table,
            Ipv4Addr::new(192, 0, 2, last),
            false,
            Versions::ALL,
        )
        .unwrap()
    }

    #[test]
    fn separate_vrfs_can_assign_the_same_address_and_reuse_a_tun() {
        let mut sources = Sources::default();
        let a = source(100, 1);
        let b = source(200, 1);
        sources.set(1, a);
        sources.set(2, b);
        assert_eq!(sources.owner(a), Some(1));
        assert_eq!(sources.owner(b), Some(2));
        assert_eq!(sources.set(1, b), Some(a));
        assert_eq!(sources.owner(a), None);
        assert_eq!(sources.owner(b), Some(0));
        sources.set(1, b);
        sources.set(3, b);
        sources.remove(2);
        assert_eq!(sources.owner(b), Some(0));
        assert_eq!(sources.remove(1), Some(b));
        assert_eq!(sources.remove(1), None);
        assert_eq!(sources.owner(b), Some(3));
        sources.set(1, source(200, 2));
        assert_eq!(sources.owner(b), Some(3));
        sources.remove(3);
        assert_eq!(sources.owner(b), None);
        assert_eq!(sources.get(1), Some(source(200, 2)));
        sources.remove(1);
        assert!(sources.owners.is_empty());
    }

    #[test]
    fn only_a_complete_ipv4_packet_can_select_another_source() {
        let ours = source(100, 1);
        let mut ip = [0; 20];
        ip[0] = 0x45;
        ip[3] = 20;
        assert_eq!(ours.other(&ip, 20), None);
        ip[12..16].copy_from_slice(&ours.address);
        assert_eq!(ours.other(&ip, 20), None);
        ip[15] = 2;
        ip[7] = 1; // a later fragment
        assert_eq!(ours.other(&ip, 20), Some(source(100, 2)));
        for (first, length, available) in [
            (0x45, 19, 20),
            (0x45, 21, 20),
            (0x44, 20, 20),
            (0x46, 20, 24),
            (0x65, 20, 40),
            (0, 20, 20),
        ] {
            ip[0] = first;
            ip[3] = length;
            assert_eq!(ours.other(&ip, available), None);
        }
    }

    #[test]
    fn reserved_tables_non_unicast_sources_and_non_ipv4_devices_are_refused() {
        let check = |table, ip, frames, versions| {
            Source::new(9, table, ip, frames, versions)
                .unwrap_err()
                .kind()
        };
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        for table in [0, 253, 254, 255] {
            assert_eq!(
                check(table, ip, false, Versions::ALL),
                io::ErrorKind::InvalidInput
            );
        }
        for address in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            assert_eq!(
                check(100, address, false, Versions::ALL),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            check(100, ip, true, Versions::ALL),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            check(100, ip, false, Versions(1 << 6)),
            io::ErrorKind::Unsupported
        );
    }
}
