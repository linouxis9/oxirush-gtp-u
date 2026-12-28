//! Tells a [`DataPath`](crate::data_path::DataPath) how to forward the packets
//! of a UPF or an SGW-U.
//!
//! A [`Forwarding`] has the rules of one session: where its packets come from,
//! and the [`Action`] for each. A program that speaks PFCP makes one from the
//! packet detection rules of a session. Do not confuse it with
//! [`upf_sim::Session`](crate::upf_sim::Session), a session of the test UPF,
//! which answers the UE itself.
//!
//! | Node | Packets from | Go to |
//! | --- | --- | --- |
//! | 5G anchor | N3 | N6 |
//! | | N6 | N3, with a QFI |
//! | Intermediate UPF | N3 | N9, or N6 for some filters |
//! | | N9 | N3 |
//! | SGW-U | S1-U | S5-U |
//! | | S5-U | S1-U, or the program while the UE is idle |
//!
//! # Examples
//!
//! The anchor of a 5G session:
//!
//! ```no_run
//! use std::net::{IpAddr, SocketAddr};
//!
//! use oxirush_gtp_u::data_path::DataPath;
//! use oxirush_gtp_u::forwarding::{Action, Forwarding};
//! use oxirush_gtp_u::tun::{Routing, TunConfig};
//! use oxirush_gtp_u::{Endpoint, RemoteTunnel};
//!
//! // Numbers that you choose
//! const SESSION: u64 = 7;
//! const UPLINK: u16 = 1;
//! const DOWNLINK: u16 = 2;
//! const AMBR: u16 = 1;
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> std::io::Result<()> {
//! let n3: SocketAddr = "192.0.2.1:2152".parse().unwrap();
//! let (endpoint, _received) = Endpoint::bind(n3).await?;
//! let data_path = DataPath::new()?;
//! data_path.add_endpoint(&endpoint)?;
//!
//! // One device for all sessions. Linux routes the UE addresses to it
//! let pools = vec![("10.45.0.0".parse().unwrap(), 16)];
//! let n6 = data_path.create_tun(TunConfig::new("n6", Routing::Network { pools }))?;
//!
//! let ue: IpAddr = "10.45.0.2".parse().unwrap();
//! let gnb = RemoteTunnel::new("192.0.2.9:2152".parse().unwrap(), 0x2001);
//! let anchor = Forwarding::new()
//!     .limit(AMBR, 100_000_000) // bit/s
//!     .from_tunnel(n3, 0x11, Action::network(&n6).counter(UPLINK))
//!     .from_network(&n6, &[(ue, 32)], Action::tunnel(n3, gnb).qfi(9).limit(AMBR).counter(DOWNLINK));
//! data_path.forward(SESSION, &anchor)?;
//!
//! let usage = data_path.usage(SESSION)?;
//! println!("{} octets to the UE", usage.counter(DOWNLINK).octets);
//! # Ok(())
//! # }
//! ```
//!
//! An uplink classifier (TS 23.501 §5.6.4.2) sends the packets for some servers
//! to a local network, and the others to the anchor:
//!
//! ```no_run
//! # use std::net::{IpAddr, SocketAddr};
//! # use oxirush_gtp_u::RemoteTunnel;
//! use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
//! # use oxirush_gtp_u::forwarding::{Action, Forwarding};
//! # use oxirush_gtp_u::tun::TunPort;
//!
//! # fn classifier(
//! #     n3: SocketAddr, n9: SocketAddr, n6: &TunPort, ue: IpAddr, gnb: RemoteTunnel, anchor: RemoteTunnel,
//! # ) -> Forwarding {
//! let edge = PacketFilter::new(Direction::Bidirectional)
//!     .remote_ipv4([198, 51, 100, 0].into(), [255, 255, 255, 0].into());
//! let uplink = FilterList::from(Action::tunnel(n9, anchor)).with(edge, Action::network(n6));
//! let to_gnb = Action::tunnel(n3, gnb);
//! Forwarding::new()
//!     .from_tunnel(n3, 0x12, uplink)
//!     .from_tunnel(n9, 0x13, to_gnb) // keeps the QFI of the anchor
//!     .from_network(n6, &[(ue, 32)], to_gnb.qfi(9))
//! # }
//! ```

use std::io;
use std::net::{IpAddr, SocketAddr};

use crate::RemoteTunnel;
use crate::filter::{Direction, FilterList, PacketFilter};
use crate::tun::TunPort;

#[cfg(test)]
pub(crate) mod cases;
pub(crate) mod limit;

/// The rules of one session of a UPF or an SGW-U.
///
/// The [module text](self) has examples. Give it to
/// [`DataPath::forward`](crate::data_path::DataPath::forward).
///
/// # Filters
///
/// The rules of a source are one [`Action`], or a [`FilterList`] with an action
/// for each filter. A packet that no filter matches is discarded, unless
/// [`FilterList::otherwise`] sets an action.
///
/// The [`Direction`] of a filter says which end of a packet is the UE:
///
/// | Source | `Uplink` | `Bidirectional` | `Downlink` |
/// | --- | --- | --- | --- |
/// | A tunnel | The UE sent the packet | As `Uplink` | The packet is for the UE |
/// | A network device | Never matches | As `Downlink` | The packet is for the UE |
///
/// The filters read Ethernet frames if the session has a TAP or is
/// [`ethernet`](Self::ethernet), and IP packets if not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Forwarding {
    pub(crate) sources: Vec<(Origin, FilterList<Action>)>,
    // In bits a second.
    pub(crate) limits: Vec<(u16, u64)>,
    // A session with a TAP is one of Ethernet without this.
    pub(crate) ethernet: bool,
}

// Where the packets of a rule come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    Tunnel {
        local: SocketAddr,
        teid: u32,
    },
    // The interface index of a device, and the networks behind the UE.
    Network {
        device: u32,
        addresses: Vec<(IpAddr, u8)>,
    },
}

impl Forwarding {
    /// Creates a session without packets.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the rules for the G-PDUs that arrive in a tunnel.
    ///
    /// `local` is the address of an endpoint of the data path, and not the
    /// unspecified address. `teid` is the TEID that you gave the peer. The endpoint
    /// itself must have no tunnel with this TEID.
    ///
    /// An End Marker with a QFI goes on to the tunnels that the rules have for this
    /// QoS flow, and one without a QFI to all tunnels of the rules. If there is none,
    /// it is discarded. The data path does not tell your program of End Markers.
    pub fn from_tunnel(
        mut self,
        local: SocketAddr,
        teid: u32,
        rules: impl Into<FilterList<Action>>,
    ) -> Self {
        let origin = Origin::Tunnel { local, teid };
        self.sources.push((origin, rules.into()));
        self
    }

    /// Adds the rules for the packets that Linux sends into a network device.
    ///
    /// The packets are those for the `addresses`: the UE's own, and the networks
    /// behind the UE. Each has a prefix length, usually 32 or 64. The longest
    /// prefix wins, also between sessions.
    ///
    /// The session also uses the addresses as a check: [`Action::network`] drops
    /// what the UE sends from another address.
    ///
    /// For an Ethernet session, give it a TAP of its own and no address. Put the
    /// TAPs into a Linux bridge. The MTU of each TAP has to leave room for the
    /// Ethernet header and the headers of the tunnel: 1,422 fits an N3 of 1,500
    /// octets.
    pub fn from_network(
        self,
        device: &TunPort,
        addresses: &[(IpAddr, u8)],
        rules: impl Into<FilterList<Action>>,
    ) -> Self {
        self.with_device(device.index(), addresses, rules.into())
    }

    pub(crate) fn with_device(
        mut self,
        device: u32,
        addresses: &[(IpAddr, u8)],
        rules: FilterList<Action>,
    ) -> Self {
        let addresses = addresses.to_vec();
        let origin = Origin::Network { device, addresses };
        self.sources.push((origin, rules));
        self
    }

    /// Adds a rate limit, which [`Action::limit`] names by its number.
    ///
    /// All rules of the session with this number share the limit. It counts the
    /// octets of the packets in the tunnels, and drops the packets that exceed
    /// it. A limit keeps its state when
    /// [`forward`](crate::data_path::DataPath::forward) changes the session.
    ///
    /// After a pause, the packets of 100 ms at this rate pass at once, and at
    /// least 15,000 octets.
    pub fn limit(mut self, number: u16, bits_per_second: u64) -> Self {
        self.limits.push((number, bits_per_second));
        self
    }

    /// Makes this an Ethernet session, whose tunnels carry frames.
    ///
    /// A session with a TAP is one already. Set it where all packets go from tunnel
    /// to tunnel, so that the filters read the frames: for an uplink classifier or
    /// an intermediate UPF.
    pub fn ethernet(mut self) -> Self {
        self.ethernet = true;
        self
    }

    // Whether its tunnels carry Ethernet frames. A source without addresses is a TAP.
    pub(crate) fn has_frames(&self) -> bool {
        let a_tap = |origin: &Origin| matches!(origin, Origin::Network { addresses, .. } if addresses.is_empty());
        self.ethernet || self.sources.iter().any(|(origin, _)| a_tap(origin))
    }

    // What needs no data path to check.
    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.sources.is_empty() {
            return Err(invalid("invalid session: expected at least one source"));
        }
        for (at, (number, rate)) in self.limits.iter().enumerate() {
            if *rate < 8 {
                return Err(invalid(format!(
                    "invalid limit {number}: expected at least 8 bit/s, found {rate}"
                )));
            }
            if self.limits[..at].iter().any(|(other, _)| other == number) {
                return Err(invalid(format!("the session has limit {number} twice")));
            }
        }
        for (origin, _) in &self.sources {
            let addresses = match origin {
                Origin::Tunnel { teid: 0, .. } => return Err(invalid("invalid TEID 0")),
                Origin::Tunnel { local, .. } => {
                    specified(*local)?;
                    continue;
                }
                Origin::Network { addresses, .. } => addresses,
            };
            for (address, length) in addresses {
                let most = if address.is_ipv4() { 32 } else { 128 };
                if *length > most {
                    return Err(invalid(format!(
                        "invalid prefix length of {address}: expected at most {most}, found \
                         {length}"
                    )));
                }
            }
        }
        Ok(())
    }
}

// A UE could reach the unspecified address through any other address of the host. See
// `Action::network`.
fn specified(local: SocketAddr) -> io::Result<()> {
    match local.ip().to_canonical().is_unspecified() {
        true => Err(invalid(format!(
            "invalid endpoint {local}: expected one with an address of this host"
        ))),
        false => Ok(()),
    }
}

pub(crate) fn invalid(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what.into())
}

// The filters of a source in one form: each names the source of the packet as its
// local end. A filter that can match no packet of the source is left out.
pub(crate) fn oriented(origin: &Origin, rules: &FilterList<Action>) -> Vec<(PacketFilter, Action)> {
    let network = matches!(origin, Origin::Network { .. });
    (rules.entries().iter())
        .filter(|(filter, _)| !filter.matches_nothing())
        .filter_map(|(filter, action)| {
            let filter = match filter.direction() {
                Direction::Uplink if network => return None,
                Direction::Uplink => *filter,
                Direction::Bidirectional if !network => *filter,
                _ => filter.exchanged(),
            };
            Some((filter, *action))
        })
        .collect()
}

/// What happens to a packet of a session.
///
/// The action comes first, and its settings after it:
/// `Action::tunnel(n3, gnb).qfi(9)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Action {
    pub(crate) way: Way,
    pub(crate) counter: Option<u16>,
    pub(crate) limits: [Option<u16>; 2],
    // Of the calls that made this action.
    mistake: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Way {
    Discard,
    Program,
    Network {
        device: u32,
    },
    Tunnel {
        local: SocketAddr,
        remote: RemoteTunnel,
        container: Container,
        dscp: u8,
    },
}

// The PDU Session Container of a G-PDU that is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Container {
    // As it arrived.
    Keep,
    Remove,
    Set { qfi: u8, rqi: bool },
}

impl Action {
    // The rest needs the session: its limits and its devices.
    pub(crate) fn validate(&self) -> io::Result<()> {
        if let Some(mistake) = self.mistake {
            return Err(invalid(format!("invalid action: {mistake}")));
        }
        if self.way == Way::Discard && self.limits[0].is_some() {
            return Err(invalid(
                "invalid action: expected no limit for a packet to discard",
            ));
        }
        let Way::Tunnel {
            local,
            remote,
            container,
            dscp,
        } = self.way
        else {
            return Ok(());
        };
        specified(local)?;
        let version = |address: SocketAddr| address.ip().to_canonical().is_ipv4();
        if version(local) != version(remote.address) {
            return Err(invalid(format!(
                "invalid tunnel: endpoint {local} cannot send to {}",
                remote.address
            )));
        }
        if let Container::Set { qfi, .. } = container {
            crate::path::qfi(qfi)?;
        }
        if dscp > 63 {
            return Err(invalid(format!(
                "invalid DSCP: expected at most 63, found {dscp}"
            )));
        }
        Ok(())
    }

    fn new(way: Way) -> Self {
        Self {
            way,
            counter: None,
            limits: [None; 2],
            mistake: None,
        }
    }

    /// Sends the packet in a tunnel, from the endpoint at `local` to `remote`.
    ///
    /// A packet from another tunnel keeps its PDU Session Container, with its QFI.
    /// For a packet from a network device, set the QFI with [`qfi`](Self::qfi) in
    /// 5G. In 4G there is none.
    pub fn tunnel(local: SocketAddr, remote: RemoteTunnel) -> Self {
        Self::new(Way::Tunnel {
            local,
            remote,
            container: Container::Keep,
            dscp: 0,
        })
    }

    /// Gives the packet to Linux through a network device, as if it arrived
    /// there. Linux then routes it.
    ///
    /// The packet is dropped if its source is not an address of the session
    /// behind this device: see [`Forwarding::from_network`]. So is a packet to the
    /// address of an endpoint of the data path, where the UE could write into the
    /// tunnels of other sessions. For the other addresses of this host, see
    /// [`Routing::Network`](crate::tun::Routing::Network).
    ///
    /// A TAP has none of these checks: give its bridge no IP address.
    pub fn network(device: &TunPort) -> Self {
        Self::network_of(device.index())
    }

    // As `network`, by the interface index.
    pub(crate) fn network_of(device: u32) -> Self {
        Self::new(Way::Network { device })
    }

    /// Gives the packet to your program, as an [`Event::Packet`].
    ///
    /// Use it to page an idle UE: [`DataPath::send`](crate::data_path::DataPath::send)
    /// then sends the packet. To answer a Router Solicitation, send a G-PDU of your
    /// own with [`Endpoint::send_to`](crate::Endpoint::send_to), which has no limits
    /// and no counters.
    ///
    /// With a [`limit`](Self::limit), a flood for one UE costs your program less.
    pub fn program() -> Self {
        Self::new(Way::Program)
    }

    /// Discards the packet.
    pub fn discard() -> Self {
        Self::new(Way::Discard)
    }

    /// Sends the packet in this QoS flow, 0 to 63.
    ///
    /// The QFI of a PDU Session Container that arrived changes, and its other
    /// fields stay. A packet without one gets a DL PDU SESSION INFORMATION
    /// (TS 38.415 §5.5.2.1).
    pub fn qfi(self, qfi: u8) -> Self {
        self.with_container(Container::Set { qfi, rqi: false })
    }

    /// Sets the Reflective QoS Indicator, after [`qfi`](Self::qfi).
    ///
    /// The UE then sends the answers in the same QoS flow. An uplink container
    /// has no such field, and stays without it.
    pub fn rqi(mut self) -> Self {
        match &mut self.way {
            Way::Tunnel {
                container: Container::Set { rqi, .. },
                ..
            } => *rqi = true,
            _ => self.mistake = Some("expected a QFI before rqi"),
        }
        self
    }

    /// Removes the PDU Session Container, for a tunnel of 4G.
    pub fn without_container(self) -> Self {
        self.with_container(Container::Remove)
    }

    fn with_container(mut self, new: Container) -> Self {
        match &mut self.way {
            Way::Tunnel { container, .. } => *container = new,
            _ => self.mistake = Some("expected a tunnel for a QFI or without_container"),
        }
        self
    }

    /// Sets the DSCP of the outer IP header, 0 to 63. By default, it is 0.
    pub fn dscp(mut self, value: u8) -> Self {
        match &mut self.way {
            Way::Tunnel { dscp, .. } => *dscp = value,
            _ => self.mistake = Some("expected a tunnel for a DSCP"),
        }
        self
    }

    /// Applies the [limit](Forwarding::limit) with this number.
    ///
    /// Call it twice for the limit of a QoS flow and that of the session. A
    /// packet has to pass both.
    pub fn limit(mut self, number: u16) -> Self {
        match self.limits.iter_mut().find(|limit| limit.is_none()) {
            Some(limit) => *limit = Some(number),
            None => self.mistake = Some("expected at most two limits"),
        }
        self
    }

    /// Counts the packets that take this action.
    ///
    /// [`Usage::counter`] returns the count by the same number. Several rules of
    /// a session can share a number. The packets are counted after the limits.
    ///
    /// A packet for your program is not counted yet: give the number again to the
    /// action of [`DataPath::send`](crate::data_path::DataPath::send). Here, it
    /// becomes [`HeldPacket::counter`].
    pub fn counter(mut self, number: u16) -> Self {
        self.counter = Some(number);
        self
    }
}

/// The packets and octets that a counter of a session counted.
///
/// The octets are those of the packets in the tunnels, without the headers of
/// GTP-U.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Volume {
    /// The number of packets.
    pub packets: u64,
    /// The number of octets.
    pub octets: u64,
}

/// The traffic of a session, from
/// [`DataPath::usage`](crate::data_path::DataPath::usage).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    // By number.
    pub(crate) counters: std::collections::BTreeMap<u16, Volume>,
}

impl Usage {
    /// Returns the volume of the actions with this [number](Action::counter).
    ///
    /// The volume is zero if no action had the number.
    pub fn counter(&self, number: u16) -> Volume {
        self.counters.get(&number).copied().unwrap_or_default()
    }

    /// Returns each number with its volume.
    pub fn counters(&self) -> impl Iterator<Item = (u16, Volume)> + '_ {
        (self.counters.iter()).map(|(number, volume)| (*number, *volume))
    }
}

/// What a data path tells the program about its sessions, from
/// [`DataPath::events`](crate::data_path::DataPath::events).
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
    /// A packet whose action is [`Action::program`].
    Packet(HeldPacket),
    /// A peer does not know the tunnel in which the session sends (TS 29.281
    /// §7.3.1).
    ErrorIndication {
        /// The number of the session.
        session: u64,
        /// The peer's end of the tunnel, as the action names it.
        remote: RemoteTunnel,
    },
}

/// A packet that an [`Action::program`] gave to the program.
///
/// Send it with [`DataPath::send`](crate::data_path::DataPath::send), or drop it.
#[derive(Clone, PartialEq, Eq)]
pub struct HeldPacket {
    pub(crate) session: u64,
    pub(crate) counter: Option<u16>,
    // As it arrived: a G-PDU, or a packet of a device.
    pub(crate) octets: Vec<u8>,
    // Where the packet starts.
    pub(crate) start: usize,
    // Whether it is an Ethernet frame.
    pub(crate) frame: bool,
    pub(crate) qfi: Option<u8>,
    // For the G-PDU that carries it.
    pub(crate) ecn: u8,
}

impl HeldPacket {
    /// Returns the number of the session.
    pub fn session(&self) -> u64 {
        self.session
    }

    /// Returns the [counter](Action::counter) of the action, which tells the
    /// rules of a session apart.
    pub fn counter(&self) -> Option<u16> {
        self.counter
    }

    /// Returns the QFI of the G-PDU, if it had one.
    pub fn qfi(&self) -> Option<u8> {
        self.qfi
    }

    /// Returns the IP packet, or the Ethernet frame.
    pub fn payload(&self) -> &[u8] {
        &self.octets[self.start..]
    }
}

impl std::fmt::Debug for HeldPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldPacket")
            .field("session", &self.session)
            .field("counter", &self.counter)
            .field("qfi", &self.qfi)
            .field("length", &self.payload().len())
            .finish()
    }
}
