//! Tells an [`Endpoint`](crate::Endpoint::shortcut), a
//! [`DataPath`](crate::data_path::DataPath) or a
//! [`FastPath`](crate::ebpf::FastPath) which tunnel each packet of a TUN takes.
//!
//! A [`Shortcut`] lists the tunnels of a TUN, and the packet filters that pick
//! one of them for an uplink packet. The downlink of every listed tunnel goes
//! into the TUN.
//!
//! | To carry | List | `qfi` of a [`Target::Tunnel`] |
//! | --- | --- | --- |
//! | Several QoS flows | One tunnel | The QoS flow |
//! | Dedicated bearers | One tunnel per bearer | `None` |
//! | A split PDU session | Each of its tunnels | The QoS flow |
//! | NR-DC | The tunnels of both base stations, with [`Tunnel::local`](Tunnel::local()) for the second | The QoS flow |
//!
//! # Examples
//!
//! ```
//! use oxirush_gtp_u::RemoteTunnel;
//! use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
//! use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
//!
//! // A 4G session with a default bearer and a dedicated bearer, which carries UDP to port 5060
//! let (enb, sgw) = ("10.33.0.2:2152".parse()?, "10.33.0.4:2152".parse()?);
//! let tunnels = vec![
//!     Tunnel::new(0x0101, RemoteTunnel::new(sgw, 0x2001)),
//!     Tunnel::new(0x0102, RemoteTunnel::new(sgw, 0x2002)),
//! ];
//! let sip = PacketFilter::new(Direction::Uplink).protocol(17).remote_ports(5060, 5060);
//! let uplink = FilterList::new()
//!     .with(sip, Target::Tunnel { index: 1, qfi: None })
//!     .otherwise(Target::Tunnel { index: 0, qfi: None });
//! let shortcut = Shortcut::new(enb, tunnels, uplink);
//! shortcut.validate()?;
//!
//! let ue = "10.45.0.2:5060".parse()?;
//! let invite = oxirush_gtp_u::ip::udp(ue, "192.0.2.1:5060".parse()?, b"INVITE")?;
//! assert_eq!(shortcut.target(&invite), Target::Tunnel { index: 1, qfi: None });
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::io;
use std::net::SocketAddr;

use crate::RemoteTunnel;
use crate::filter::FilterList;

#[cfg(test)]
pub(crate) mod corpus;

/// The destination of an uplink packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Target {
    /// Sends the packet into a tunnel.
    Tunnel {
        /// The index of the tunnel in [`Shortcut::tunnels`].
        index: usize,
        /// The QoS flow, or `None` for a 4G tunnel.
        qfi: Option<u8>,
    },
    /// Discards the packet.
    Discard,
}

/// A tunnel of a [`Shortcut`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tunnel {
    /// The address of the tunnel's endpoint, or `None` for
    /// [`Shortcut::local`].
    pub local: Option<SocketAddr>,
    /// The TEID of the downlink, which the endpoint assigned.
    pub local_teid: u32,
    /// The peer's address and TEID, for the uplink.
    pub remote: RemoteTunnel,
}

impl Tunnel {
    /// Creates a tunnel of the endpoint at [`Shortcut::local`].
    pub fn new(local_teid: u32, remote: RemoteTunnel) -> Self {
        Self {
            local: None,
            local_teid,
            remote,
        }
    }

    /// Sets the endpoint of the tunnel, if it is another one: with dual
    /// connectivity, the master node and the secondary node each have tunnels
    /// of the UE.
    pub fn local(mut self, address: SocketAddr) -> Self {
        self.local = Some(address);
        self
    }
}

/// The tunnels of a TUN, and the rules that pick one for each uplink packet.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Shortcut {
    /// The address of the endpoint. A tunnel can have
    /// [another one](Tunnel::local()).
    pub local: SocketAddr,
    /// The tunnels. Their downlink goes into the TUN.
    pub tunnels: Vec<Tunnel>,
    /// The filters that pick the destination of an uplink packet.
    ///
    /// A packet that no filter matches is discarded, unless
    /// [`FilterList::otherwise`] sets a target.
    pub uplink: FilterList<Target>,
}

impl Shortcut {
    /// Creates a shortcut.
    pub fn new(local: SocketAddr, tunnels: Vec<Tunnel>, uplink: FilterList<Target>) -> Self {
        Self {
            local,
            tunnels,
            uplink,
        }
    }

    /// Creates a shortcut with one tunnel for every packet.
    ///
    /// `qfi` is the QoS flow, or `None` for a 4G tunnel.
    pub fn one(local: SocketAddr, local_teid: u32, remote: RemoteTunnel, qfi: Option<u8>) -> Self {
        Self::new(
            local,
            vec![Tunnel::new(local_teid, remote)],
            FilterList::new().otherwise(Target::Tunnel { index: 0, qfi }),
        )
    }

    // The address of the endpoint of `tunnel`.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn local_of(&self, tunnel: &Tunnel) -> SocketAddr {
        tunnel.local.unwrap_or(self.local)
    }

    /// Returns the destination of an uplink IP packet.
    pub fn target(&self, packet: &[u8]) -> Target {
        self.uplink
            .uplink(packet)
            .copied()
            .unwrap_or(Target::Discard)
    }

    /// Returns the destination of an uplink Ethernet frame.
    pub fn target_frame(&self, frame: &[u8]) -> Target {
        self.uplink
            .uplink_frame(frame)
            .copied()
            .unwrap_or(Target::Discard)
    }

    // Removes the tunnels that another shortcut took. Their uplink packets are
    // discarded.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn without(&self, taken: impl Fn(u32) -> bool) -> Self {
        let kept = |target: &Target| match *target {
            Target::Tunnel { index, .. }
                if (self.tunnels.get(index)).is_some_and(|tunnel| taken(tunnel.local_teid)) =>
            {
                Target::Discard
            }
            target => target,
        };
        let mut uplink = FilterList::new();
        for (filter, target) in self.uplink.entries() {
            uplink.push(*filter, kept(target));
        }
        if let Some(target) = self.uplink.unmatched() {
            uplink = uplink.otherwise(kept(target));
        }
        Self::new(self.local, self.tunnels.clone(), uplink)
    }

    /// Checks the tunnel list and uplink targets without installing the shortcut.
    ///
    /// The endpoint or data path checks its own addresses, devices and limits
    /// when you install the shortcut.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidInput`](io::ErrorKind::InvalidInput) for an empty tunnel
    /// list, a target index outside that list or a QFI above 63.
    pub fn validate(&self) -> io::Result<()> {
        let invalid = |what: String| Err(io::Error::new(io::ErrorKind::InvalidInput, what));
        if self.tunnels.is_empty() {
            return invalid("invalid shortcut: expected at least one tunnel".into());
        }
        if self
            .uplink
            .entries()
            .iter()
            .any(|(filter, _)| filter.has_qfis())
        {
            return invalid("invalid shortcut filter: the packets of a TUN have no QFI".into());
        }
        let targets = (self.uplink.entries().iter())
            .map(|(_, target)| target)
            .chain(self.uplink.unmatched());
        for target in targets {
            if let Target::Tunnel { index, qfi } = *target {
                if index >= self.tunnels.len() {
                    return invalid(format!(
                        "invalid shortcut target: expected a tunnel index below {}, found {index}",
                        self.tunnels.len()
                    ));
                }
                if let Some(qfi) = qfi {
                    crate::path::qfi(qfi)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::{Direction, PacketFilter};

    fn shortcut(tunnels: usize, uplink: FilterList<Target>) -> Shortcut {
        let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 1);
        let tunnels = (1..=tunnels as u32).map(|teid| Tunnel::new(teid, remote));
        Shortcut::new("127.0.0.1:2152".parse().unwrap(), tunnels.collect(), uplink)
    }

    #[test]
    fn a_short_cut_without_its_tunnels_or_with_a_wrong_qfi_is_refused() {
        let to = |index, qfi| Target::Tunnel { index, qfi };
        let any = PacketFilter::new(Direction::Uplink);
        let refused = [
            shortcut(0, FilterList::new().otherwise(Target::Discard)),
            shortcut(2, FilterList::new().otherwise(to(2, None))),
            shortcut(2, FilterList::new().with(any, to(2, None))),
            shortcut(1, FilterList::new().otherwise(to(0, Some(64)))),
            shortcut(1, FilterList::new().with(any, to(0, Some(64)))),
        ];
        for shortcut in refused {
            let error = shortcut.validate().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{shortcut:?}");
        }
        let accepted = shortcut(
            2,
            FilterList::new()
                .with(any, to(1, Some(63)))
                .otherwise(Target::Discard),
        );
        accepted.validate().unwrap();
    }

    #[test]
    fn a_packet_without_a_target_is_discarded() {
        let udp = PacketFilter::new(Direction::Uplink).protocol(17);
        let shortcut = shortcut(
            1,
            FilterList::new().with(
                udp,
                Target::Tunnel {
                    index: 0,
                    qfi: None,
                },
            ),
        );
        let ue = "10.45.0.2:4000".parse().unwrap();
        let datagram = crate::ip::udp(ue, "192.0.2.1:53".parse().unwrap(), b"x").unwrap();
        assert_eq!(
            shortcut.target(&datagram),
            Target::Tunnel {
                index: 0,
                qfi: None
            }
        );
        assert_eq!(shortcut.target(&[0x45, 0, 0, 20]), Target::Discard);
    }
}
