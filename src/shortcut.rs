//! What a TUN carries when a backend short-cuts it, past the TUN's reader:
//! [`FastPath`](crate::ebpf::FastPath) in the kernel and
//! [`DataPath`](crate::data_path::DataPath) in threads of its own. A
//! [`Shortcut`] has the tunnels of one endpoint whose downlink goes into the
//! TUN, and the classes of the TUN's uplink packets among them, by the
//! packet filters of the UE's QoS rules or TFTs.
//!
//! ```
//! use oxirush_gtp_u::RemoteTunnel;
//! use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
//! use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
//!
//! // A PDN connection with its default bearer and a dedicated bearer for the
//! // UE's UDP to port 5060, whose downlink both go into one TUN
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

/// Where an uplink packet of a short-cut TUN goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    /// In the tunnel of index `index` of [`Shortcut::tunnels`], with a PDU
    /// Session Container of QoS flow `qfi`, or none for `None` (S1-U).
    Tunnel {
        /// The tunnel's index.
        index: usize,
        /// The QFI of the packet.
        qfi: Option<u8>,
    },
    /// Nowhere: the UE discards it, as where its rules give it a class that
    /// its node has no resource for. A backend counts it.
    Discard,
}

/// A tunnel of a short-cut TUN: the local TEID of its downlink, and the
/// remote end of its uplink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tunnel {
    /// The endpoint's TEID of the tunnel.
    pub local_teid: u32,
    /// The peer's end.
    pub remote: RemoteTunnel,
}

impl Tunnel {
    /// The tunnel of local TEID `local_teid` toward `remote`.
    pub fn new(local_teid: u32, remote: RemoteTunnel) -> Self {
        Self { local_teid, remote }
    }
}

/// What a short-cut TUN carries: tunnels of the endpoint at `local`, whose
/// downlink goes into the TUN, and its uplink, each packet of which goes as
/// [`target`](Self::target) says.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Shortcut {
    /// The endpoint's address.
    pub local: SocketAddr,
    /// The tunnels.
    pub tunnels: Vec<Tunnel>,
    /// The targets of the uplink packets: the filters of the UE's QoS rules
    /// or TFTs in the order of its walk, and the target of a packet that
    /// matches none, if any.
    pub uplink: FilterList<Target>,
}

impl Shortcut {
    /// What a TUN carries: `tunnels`, of the endpoint at `local`, and the
    /// uplink as `uplink` classes it.
    pub fn new(local: SocketAddr, tunnels: Vec<Tunnel>, uplink: FilterList<Target>) -> Self {
        Self {
            local,
            tunnels,
            uplink,
        }
    }

    /// One tunnel, which takes every uplink packet with QoS flow `qfi`: a
    /// session whose one uplink filter matches all, or that no rule
    /// classes.
    pub fn one(local: SocketAddr, local_teid: u32, remote: RemoteTunnel, qfi: Option<u8>) -> Self {
        Self::new(
            local,
            vec![Tunnel::new(local_teid, remote)],
            FilterList::new().otherwise(Target::Tunnel { index: 0, qfi }),
        )
    }

    /// The target of the TUN's uplink IP packet `packet`: that of
    /// [`FilterList::uplink`], or [`Target::Discard`] where it has none.
    pub fn target(&self, packet: &[u8]) -> Target {
        self.uplink
            .uplink(packet)
            .copied()
            .unwrap_or(Target::Discard)
    }

    /// The target of a TAP's uplink frame `frame`: that of
    /// [`FilterList::uplink_frame`], or [`Target::Discard`] where it has
    /// none.
    pub fn target_frame(&self, frame: &[u8]) -> Target {
        self.uplink
            .uplink_frame(frame)
            .copied()
            .unwrap_or(Target::Discard)
    }

    /// This short-cut without the tunnels whose local TEIDs `taken` says
    /// another short-cut took: the packets that it would send in one of
    /// them are discarded.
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

    /// What both backends refuse, with
    /// [`InvalidInput`](io::ErrorKind::InvalidInput): no tunnel, a target of
    /// no tunnel, a QFI above 63.
    pub(crate) fn check(&self) -> io::Result<()> {
        let invalid = |what: String| Err(io::Error::new(io::ErrorKind::InvalidInput, what));
        if self.tunnels.is_empty() {
            return invalid("invalid shortcut: expected at least one tunnel".into());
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

    /// Both backends refuse a short-cut without a tunnel, a target of no
    /// tunnel, and a QFI above 63, in a filter's target as in the target of
    /// a packet that matches none.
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
            let error = shortcut.check().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{shortcut:?}");
        }
        let accepted = shortcut(
            2,
            FilterList::new()
                .with(any, to(1, Some(63)))
                .otherwise(Target::Discard),
        );
        accepted.check().unwrap();
    }

    /// A packet that matches no filter and has no target of its own is
    /// discarded.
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
