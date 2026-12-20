//! ICMPv6 messages in IPv6 packets: the Echo Request and Reply (RFC 4443
//! §4), the Router Solicitation and Advertisement and the Neighbor
//! Solicitation and Advertisement (RFC 4861 §4.1 to §4.4), with the options
//! of RFC 4861 §4.6 and the Route Information option (RFC 4191 §2.3).

use std::net::{IpAddr, Ipv6Addr};

use super::{Echo, EchoKind};
use crate::error::truncated;
use crate::ip::{Expected, checksum};
use crate::{Error, Part};

/// The Next Header of ICMPv6 (RFC 4443 §1).
const ICMPV6: u8 = 58;
const IPV6_HEADER_LEN: usize = 40;
const ICMPV6_HEADER_LEN: usize = 4;
const ECHO_REQUEST: u8 = 128;
const ECHO_REPLY: u8 = 129;
const ROUTER_SOLICITATION: u8 = 133;
const ROUTER_ADVERTISEMENT: u8 = 134;
const NEIGHBOR_SOLICITATION: u8 = 135;
const NEIGHBOR_ADVERTISEMENT: u8 = 136;
/// The Hop Limit of every Neighbor Discovery message, which a receiver
/// checks so that none comes from beyond the link (RFC 4861 §6.1, §7.1).
const ND_HOP_LIMIT: u8 = 255;
/// The Hop Limit of the other messages that [`Icmpv6::new`] makes, as Linux
/// gives its own.
const HOP_LIMIT: u8 = 64;
const SOURCE_LINK_LAYER_ADDRESS: u8 = 1;
const TARGET_LINK_LAYER_ADDRESS: u8 = 2;
const PREFIX_INFORMATION: u8 = 3;
const MTU: u8 = 5;
const ROUTE_INFORMATION: u8 = 24;
/// The content of a Prefix Information option: what follows its Type and
/// its Length of 4 (RFC 4861 §4.6.2).
const PREFIX_INFORMATION_LEN: usize = 30;
/// The content of an MTU option, whose Length is 1 (RFC 4861 §4.6.4).
const MTU_LEN: usize = 6;
/// The content of a Route Information option before its Prefix (RFC 4191
/// §2.3).
const ROUTE_INFORMATION_LEN: usize = 6;
/// The longest option: a Length of 255 units of 8 octets.
const MAX_OPTION_LEN: usize = 255 * 8;

/// `ff02::1`, the all-nodes multicast address of the link (RFC 4291
/// §2.7.1), to which a router sends an advertisement that no solicitation
/// from a unicast address asked for.
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// `ff02::2`, the all-routers multicast address of the link (RFC 4291
/// §2.7.1), to which a host sends its Router Solicitation.
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);

/// An ICMPv6 message in its IPv6 packet: the fields of the IPv6 header
/// (RFC 8200 §3) and the message.
///
/// ```
/// use oxirush_gtp_u::icmp::{Icmpv6, Icmpv6Message, PrefixInformation, RouterAdvertisement};
///
/// // The advertisement of a router of a PDU session, with the session's /64
/// let mut advertisement = RouterAdvertisement::default();
/// advertisement.router_lifetime = 1800;
/// advertisement.prefixes.push(PrefixInformation::new("2001:db8:64:1::".parse()?, 64));
/// let router = "fe80::1".parse()?;
/// let ue = "fe80::1111:2222:3333:4444".parse()?;
/// let packet = Icmpv6::new(router, ue, advertisement).encode()?;
///
/// // What the UE reads of it
/// let read = Icmpv6::decode(&packet)?;
/// assert_eq!((read.source, read.hop_limit), (router, 255));
/// let Icmpv6Message::RouterAdvertisement(advertisement) = &read.message else {
///     unreachable!("a Router Advertisement");
/// };
/// assert_eq!(advertisement.prefixes[0].prefix_length, 64);
/// assert!(advertisement.prefixes[0].autonomous);
/// assert_eq!(read.validate(), Ok(()));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// With the feature `tree`, it converts to a tree with the names of the
/// RFCs, and back:
///
/// ```
/// # #[cfg(feature = "tree")] {
/// use oxirush_gtp_u::icmp::Icmpv6;
/// use oxirush_gtp_u::tree;
///
/// // Names match without case or punctuation
/// let written = tree!({
///     "message": "neighbor solicitation",
///     "source address": "fe80::1111:2222:3333:4444",
///     "destination address": "fe80::1",
///     "target address": "fe80::1"
/// });
/// let solicitation = tree::from_value::<Icmpv6>(&written)?;
/// assert_eq!(solicitation.encode()?.len(), 40 + 24);
/// # }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Icmpv6 {
    /// The Source Address of the IPv6 header.
    pub source: Ipv6Addr,
    /// Its Destination Address.
    pub destination: Ipv6Addr,
    /// Its Hop Limit: 255 for a message of Neighbor Discovery, which a
    /// receiver checks, and 64 for another from [`Icmpv6::new`].
    pub hop_limit: u8,
    /// Its Traffic Class.
    pub traffic_class: u8,
    /// Its Flow Label, 20 bits.
    pub flow_label: u32,
    /// The ICMPv6 message.
    pub message: Icmpv6Message,
}

/// An ICMPv6 message, by its type (RFC 4443 §2.1).
///
/// The Reserved fields of a message and of its options are written as zero
/// and are not read, as RFC 4861 has a receiver ignore them, and so are the
/// flags of the later documents that this type has no member for (the H
/// and P flags of a Router Advertisement). A Prefix Information option
/// keeps its flags and its Reserved fields, and reads back octet for octet.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Icmpv6Message {
    /// Type 128, code 0 (RFC 4443 §4.1).
    EchoRequest(EchoMessage),
    /// Type 129, code 0 (RFC 4443 §4.2).
    EchoReply(EchoMessage),
    /// Type 133, code 0 (RFC 4861 §4.1).
    RouterSolicitation(RouterSolicitation),
    /// Type 134, code 0 (RFC 4861 §4.2).
    RouterAdvertisement(RouterAdvertisement),
    /// Type 135, code 0 (RFC 4861 §4.3).
    NeighborSolicitation(NeighborSolicitation),
    /// Type 136, code 0 (RFC 4861 §4.4).
    NeighborAdvertisement(NeighborAdvertisement),
    /// A message of another type, or of another code: what follows its
    /// checksum, as received. A type and a code that have a variant of
    /// their own are refused when it is encoded ([`Error::InvalidType`]).
    Other {
        /// The Type.
        kind: u8,
        /// The Code.
        code: u8,
        /// The Message Body.
        body: Vec<u8>,
    },
}

/// The Identifier, the Sequence Number and the Data of an ICMPv6 Echo
/// Request or Reply (RFC 4443 §4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EchoMessage {
    /// The Identifier, which a reply has of its request.
    pub identifier: u16,
    /// The Sequence Number, which a reply has of its request.
    pub sequence: u16,
    /// The Data, which a reply has of its request.
    pub payload: Vec<u8>,
}

/// A Router Solicitation (RFC 4861 §4.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RouterSolicitation {
    /// The Source Link-Layer Address option: the address with the padding
    /// of its option, a multiple of 8 octets less 2. A point-to-point link,
    /// as a PDU session, has none.
    pub source_link_layer_address: Option<Vec<u8>>,
    /// The other options, in their order.
    pub other_options: Vec<NdOption>,
}

/// A Router Advertisement (RFC 4861 §4.2), with its options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RouterAdvertisement {
    /// Cur Hop Limit: the Hop Limit that the hosts give their packets, 0
    /// for none.
    pub cur_hop_limit: u8,
    /// M, the Managed address configuration flag.
    pub managed: bool,
    /// O, the Other configuration flag.
    pub other_configuration: bool,
    /// Prf, the Default Router Preference (RFC 4191 §2.2).
    pub preference: Preference,
    /// Router Lifetime, in seconds: 0 for a router that is no default
    /// router.
    pub router_lifetime: u16,
    /// Reachable Time, in milliseconds, 0 for none.
    pub reachable_time: u32,
    /// Retrans Timer, in milliseconds, 0 for none.
    pub retrans_timer: u32,
    /// The Source Link-Layer Address option, as in a
    /// [`RouterSolicitation`].
    pub source_link_layer_address: Option<Vec<u8>>,
    /// The MTU option: the MTU of the link.
    pub mtu: Option<u32>,
    /// The Prefix Information options, in their order.
    pub prefixes: Vec<PrefixInformation>,
    /// The Route Information options (RFC 4191 §2.3), in their order.
    pub routes: Vec<RouteInformation>,
    /// The other options, in their order: those of other types, and those
    /// of the types above whose length is not theirs or that come again
    /// where the message has one alone.
    pub other_options: Vec<NdOption>,
}

/// A Neighbor Solicitation (RFC 4861 §4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NeighborSolicitation {
    /// The Target Address: the address whose link-layer address is asked.
    pub target: Ipv6Addr,
    /// The Source Link-Layer Address option, as in a
    /// [`RouterSolicitation`].
    pub source_link_layer_address: Option<Vec<u8>>,
    /// The other options, in their order.
    pub other_options: Vec<NdOption>,
}

/// A Neighbor Advertisement (RFC 4861 §4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NeighborAdvertisement {
    /// R, the Router flag.
    pub router: bool,
    /// S, the Solicited flag: the advertisement answers a solicitation.
    pub solicited: bool,
    /// O, the Override flag.
    pub override_flag: bool,
    /// The Target Address.
    pub target: Ipv6Addr,
    /// The Target Link-Layer Address option: the address with the padding
    /// of its option, a multiple of 8 octets less 2.
    pub target_link_layer_address: Option<Vec<u8>>,
    /// The other options, in their order.
    pub other_options: Vec<NdOption>,
}

/// A Prefix Information option (RFC 4861 §4.6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PrefixInformation {
    /// Prefix Length: the leading bits of `prefix` that are the prefix.
    pub prefix_length: u8,
    /// L, the on-link flag.
    pub on_link: bool,
    /// A, the autonomous address-configuration flag: a host makes an
    /// address of the prefix (RFC 4862 §5.5.3).
    pub autonomous: bool,
    /// R, the Router Address flag (RFC 6275 §7.2): `prefix` is a whole
    /// address of the router.
    pub router_address: bool,
    /// P, the DHCPv6-PD preferred flag (RFC 9762): the network prefers that
    /// a host asks for a prefix of its own by DHCPv6 Prefix Delegation.
    pub dhcpv6_pd_preferred: bool,
    /// Reserved1: the four low bits of the flags' octet, which a sender
    /// sets to zero. A value of more than 4 bits is not encoded.
    pub reserved1: u8,
    /// Valid Lifetime, in seconds; `u32::MAX` is infinity.
    pub valid_lifetime: u32,
    /// Preferred Lifetime, in seconds; `u32::MAX` is infinity.
    pub preferred_lifetime: u32,
    /// Reserved2, which a sender sets to zero.
    pub reserved2: u32,
    /// Prefix.
    pub prefix: Ipv6Addr,
}

/// A Route Information option (RFC 4191 §2.3).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RouteInformation {
    /// Prefix Length.
    pub prefix_length: u8,
    /// Prf, the preference of the route.
    pub preference: Preference,
    /// Route Lifetime, in seconds; `u32::MAX` is infinity.
    pub route_lifetime: u32,
    /// Prefix: the bits after its length are zero in what a router sends.
    pub prefix: Ipv6Addr,
}

/// An option of a Neighbor Discovery message of a type that has no member
/// of its own there, or that is not as its member reads it (RFC 4861 §4.6).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NdOption {
    /// The Type.
    pub kind: u8,
    /// What follows the Type and the Length: a multiple of 8 octets less 2.
    pub content: Vec<u8>,
}

/// The two bits of a preference, of a router or of a route (RFC 4191 §2.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Preference {
    /// 01.
    High,
    /// 00, what a router that does not say has.
    #[default]
    Medium,
    /// 11.
    Low,
    /// 10, which a receiver reads as `Medium`.
    Reserved,
}

impl Preference {
    fn from_bits(bits: u8) -> Self {
        match bits & 3 {
            0b01 => Preference::High,
            0b00 => Preference::Medium,
            0b11 => Preference::Low,
            _ => Preference::Reserved,
        }
    }

    fn bits(self) -> u8 {
        match self {
            Preference::High => 0b01,
            Preference::Medium => 0b00,
            Preference::Low => 0b11,
            Preference::Reserved => 0b10,
        }
    }
}

impl EchoMessage {
    /// The fields of an Echo Request or Reply.
    pub fn new(identifier: u16, sequence: u16, payload: &[u8]) -> Self {
        Self {
            identifier,
            sequence,
            payload: payload.to_vec(),
        }
    }
}

impl NeighborSolicitation {
    /// A solicitation for `target`, without an option.
    pub fn new(target: Ipv6Addr) -> Self {
        Self {
            target,
            source_link_layer_address: None,
            other_options: Vec::new(),
        }
    }
}

impl NeighborAdvertisement {
    /// An advertisement of `target`, without a flag and without an option.
    pub fn new(target: Ipv6Addr) -> Self {
        Self {
            router: false,
            solicited: false,
            override_flag: false,
            target,
            target_link_layer_address: None,
            other_options: Vec::new(),
        }
    }
}

impl PrefixInformation {
    /// The prefix of `prefix_length` bits of `prefix`, on the link and for
    /// addresses of its own, with the lifetimes that RFC 4861 §6.2.1 gives
    /// a router by default: 30 days valid, 7 days preferred.
    pub fn new(prefix: Ipv6Addr, prefix_length: u8) -> Self {
        Self {
            prefix_length,
            on_link: true,
            autonomous: true,
            router_address: false,
            dhcpv6_pd_preferred: false,
            reserved1: 0,
            valid_lifetime: 2_592_000,
            preferred_lifetime: 604_800,
            reserved2: 0,
            prefix,
        }
    }
}

impl RouteInformation {
    /// The route to the prefix of `prefix_length` bits of `prefix`, of
    /// medium preference and of infinite lifetime.
    pub fn new(prefix: Ipv6Addr, prefix_length: u8) -> Self {
        Self {
            prefix_length,
            preference: Preference::Medium,
            route_lifetime: u32::MAX,
            prefix,
        }
    }
}

impl NdOption {
    /// An option of type `kind` with `content` after its Length.
    pub fn new(kind: u8, content: &[u8]) -> Self {
        Self {
            kind,
            content: content.to_vec(),
        }
    }
}

macro_rules! message_from {
    ($($variant:ident),*) => {$(
        impl From<$variant> for Icmpv6Message {
            fn from(message: $variant) -> Self {
                Icmpv6Message::$variant(message)
            }
        }
    )*};
}
message_from!(
    RouterSolicitation,
    RouterAdvertisement,
    NeighborSolicitation,
    NeighborAdvertisement
);

impl Icmpv6Message {
    /// The Type.
    pub fn kind(&self) -> u8 {
        match self {
            Icmpv6Message::EchoRequest(_) => ECHO_REQUEST,
            Icmpv6Message::EchoReply(_) => ECHO_REPLY,
            Icmpv6Message::RouterSolicitation(_) => ROUTER_SOLICITATION,
            Icmpv6Message::RouterAdvertisement(_) => ROUTER_ADVERTISEMENT,
            Icmpv6Message::NeighborSolicitation(_) => NEIGHBOR_SOLICITATION,
            Icmpv6Message::NeighborAdvertisement(_) => NEIGHBOR_ADVERTISEMENT,
            Icmpv6Message::Other { kind, .. } => *kind,
        }
    }

    /// The Code: 0 but for a message of another type.
    pub fn code(&self) -> u8 {
        match self {
            Icmpv6Message::Other { code, .. } => *code,
            _ => 0,
        }
    }

    /// The name that its document gives the message, as "Router
    /// Advertisement", but for a message of another type.
    pub fn name(&self) -> Option<&'static str> {
        typed_name(self.kind(), self.code())
    }

    /// Whether it is a message of Neighbor Discovery, whose Hop Limit is
    /// 255.
    pub fn is_neighbor_discovery(&self) -> bool {
        matches!(
            self,
            Icmpv6Message::RouterSolicitation(_)
                | Icmpv6Message::RouterAdvertisement(_)
                | Icmpv6Message::NeighborSolicitation(_)
                | Icmpv6Message::NeighborAdvertisement(_)
        )
    }

    /// The Hop Limit that [`Icmpv6::new`] gives the message.
    pub(crate) fn default_hop_limit(&self) -> u8 {
        match self.is_neighbor_discovery() {
            true => ND_HOP_LIMIT,
            false => HOP_LIMIT,
        }
    }
}

/// The name of the message of type `kind` and code `code` that has a
/// variant of its own.
pub(crate) fn typed_name(kind: u8, code: u8) -> Option<&'static str> {
    if code != 0 {
        return None;
    }
    Some(match kind {
        ECHO_REQUEST => "Echo Request",
        ECHO_REPLY => "Echo Reply",
        ROUTER_SOLICITATION => "Router Solicitation",
        ROUTER_ADVERTISEMENT => "Router Advertisement",
        NEIGHBOR_SOLICITATION => "Neighbor Solicitation",
        NEIGHBOR_ADVERTISEMENT => "Neighbor Advertisement",
        _ => return None,
    })
}

impl Icmpv6 {
    /// `message` from `source` to `destination`, with a Hop Limit of 255
    /// for a message of Neighbor Discovery and of 64 for another, a Traffic
    /// Class and a Flow Label of 0.
    ///
    /// ```
    /// use oxirush_gtp_u::icmp::{self, Icmpv6, RouterSolicitation};
    ///
    /// // The Router Solicitation of a UE, from the link-local address of its
    /// // interface identifier
    /// let ue = "fe80::1111:2222:3333:4444".parse()?;
    /// let solicitation = Icmpv6::new(ue, icmp::ALL_ROUTERS, RouterSolicitation::default());
    /// let packet = solicitation.encode()?;
    /// assert_eq!(packet.len(), 40 + 8);
    /// assert_eq!((packet[6], packet[7], packet[40]), (58, 255, 133));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new(source: Ipv6Addr, destination: Ipv6Addr, message: impl Into<Icmpv6Message>) -> Self {
        let message = message.into();
        Self {
            source,
            destination,
            hop_limit: message.default_hop_limit(),
            traffic_class: 0,
            flow_label: 0,
            message,
        }
    }

    /// The IPv6 packet, with the checksum of the ICMPv6 message (RFC 4443
    /// §2.3).
    ///
    /// A Flow Label of more than 20 bits, and a packet longer than its
    /// Payload Length can say, are [`Error::OutOfRange`]; an option whose
    /// length is not a multiple of 8 octets is [`Error::InvalidLength`]; a
    /// message of [`Icmpv6Message::Other`], or an option of
    /// `other_options`, that would be read as one of a variant or a member
    /// of its own is [`Error::InvalidType`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.flow_label > 0xf_ffff {
            return Err(Error::OutOfRange {
                what: Part::FlowLabel,
                value: self.flow_label.into(),
                max: 0xf_ffff,
            });
        }
        let mut bytes = Vec::with_capacity(IPV6_HEADER_LEN + 64);
        let version = 0x6000_0000 | u32::from(self.traffic_class) << 20 | self.flow_label;
        bytes.extend_from_slice(&version.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, ICMPV6, self.hop_limit]);
        bytes.extend_from_slice(&self.source.octets());
        bytes.extend_from_slice(&self.destination.octets());
        bytes.extend_from_slice(&[self.message.kind(), self.message.code(), 0, 0]);
        self.message.write_body(&mut bytes)?;
        let length = bytes.len() - IPV6_HEADER_LEN;
        let payload_length = u16::try_from(length).map_err(|_| Error::OutOfRange {
            what: Part::Ipv6Packet,
            value: length as u64,
            max: u64::from(u16::MAX),
        })?;
        bytes[4..6].copy_from_slice(&payload_length.to_be_bytes());
        let message = &bytes[IPV6_HEADER_LEN..];
        let sum = icmpv6_checksum(&self.source, &self.destination, message, false);
        bytes[IPV6_HEADER_LEN + 2..IPV6_HEADER_LEN + 4].copy_from_slice(&sum.to_be_bytes());
        Ok(bytes)
    }

    /// The ICMPv6 message of an IPv6 packet whose Next Header is ICMPv6 and
    /// whose checksum is valid. What follows the Payload Length, as the
    /// padding of a link, is not read.
    ///
    /// A message of a type of [`Icmpv6Message`] that is shorter than its
    /// fixed part is [`Error::Truncated`], and so is an option that goes
    /// past its end; an option of Length 0 is [`Error::InvalidLength`], as
    /// RFC 4861 §4.6 has a receiver discard its message. The checks of
    /// RFC 4861 §6.1 and §7.1 on what the message says are
    /// [`validate`](Self::validate)'s.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let packet = parse_ipv6(bytes)?;
        let icmp = icmpv6(&packet)?;
        let message = Icmpv6Message::read(icmp[0], icmp[1], icmp)?;
        Ok(Self {
            source: packet.source,
            destination: packet.destination,
            hop_limit: packet.hop_limit,
            traffic_class: packet.traffic_class,
            flow_label: packet.flow_label,
            message,
        })
    }

    /// Whether a host takes the message, by the checks of RFC 4861 §6.1.1,
    /// §6.1.2, §7.1.1 and §7.1.2 that [`decode`](Self::decode) does not
    /// make, and of RFC 4291 §2.7: a message of Neighbor Discovery has a
    /// Hop Limit of 255 and comes from no multicast address; a Router
    /// Advertisement comes from a link-local address; the Target
    /// Address of a Neighbor Solicitation or Advertisement is no multicast
    /// address; an advertisement to a multicast address is not solicited; a
    /// solicitation from the unspecified address has no Source Link-Layer
    /// Address option, and a Neighbor Solicitation from it goes to a
    /// solicited-node multicast address. A message of no Neighbor Discovery
    /// passes.
    ///
    /// ```
    /// use oxirush_gtp_u::icmp::{Icmpv6, RouterAdvertisement};
    /// use oxirush_gtp_u::{Error, ip::Expected};
    ///
    /// let (router, ue) = ("fe80::1".parse()?, "fe80::2".parse()?);
    /// let mut advertisement = Icmpv6::new(router, ue, RouterAdvertisement::default());
    /// assert_eq!(advertisement.validate(), Ok(()));
    /// // One that crossed a router
    /// advertisement.hop_limit = 254;
    /// assert_eq!(advertisement.validate(), Err(Error::UnexpectedPacket(Expected::HopLimit255)));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn validate(&self) -> Result<(), Error> {
        let refuse = |expected| Err(Error::UnexpectedPacket(expected));
        if !self.message.is_neighbor_discovery() {
            return Ok(());
        }
        if self.hop_limit != ND_HOP_LIMIT {
            return refuse(Expected::HopLimit255);
        }
        if self.source.is_multicast() {
            return refuse(Expected::UnicastSource);
        }
        let unspecified = self.source.is_unspecified();
        match &self.message {
            Icmpv6Message::RouterSolicitation(solicitation) => {
                if unspecified && solicitation.source_link_layer_address.is_some() {
                    return refuse(Expected::UnspecifiedSource);
                }
            }
            Icmpv6Message::RouterAdvertisement(_) => {
                if !self.source.is_unicast_link_local() {
                    return refuse(Expected::LinkLocalSource);
                }
            }
            Icmpv6Message::NeighborSolicitation(solicitation) => {
                if solicitation.target.is_multicast() {
                    return refuse(Expected::UnicastTarget);
                }
                let solicited_node = self.destination.octets()[..13]
                    == [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff];
                if unspecified
                    && (solicitation.source_link_layer_address.is_some() || !solicited_node)
                {
                    return refuse(Expected::UnspecifiedSource);
                }
            }
            Icmpv6Message::NeighborAdvertisement(advertisement) => {
                if advertisement.target.is_multicast() {
                    return refuse(Expected::UnicastTarget);
                }
                if self.destination.is_multicast() && advertisement.solicited {
                    return refuse(Expected::UnsolicitedToMulticast);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl Icmpv6Message {
    /// The message of type `kind` and code `code` that `icmp`, its octets
    /// from its Type, holds.
    fn read(kind: u8, code: u8, icmp: &[u8]) -> Result<Self, Error> {
        // The fixed part of the message, from its Type, and what follows it.
        let fixed = |length: usize| match icmp.split_at_checked(length) {
            Some(split) => Ok(split),
            None => Err(truncated(Part::Icmpv6Message, length, icmp)),
        };
        let word = |octets: &[u8]| u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
        Ok(match (kind, code) {
            (ECHO_REQUEST | ECHO_REPLY, 0) => {
                let (fixed, payload) = fixed(8)?;
                let echo = EchoMessage {
                    identifier: u16::from_be_bytes([fixed[4], fixed[5]]),
                    sequence: u16::from_be_bytes([fixed[6], fixed[7]]),
                    payload: payload.to_vec(),
                };
                match kind {
                    ECHO_REQUEST => Icmpv6Message::EchoRequest(echo),
                    _ => Icmpv6Message::EchoReply(echo),
                }
            }
            (ROUTER_SOLICITATION, 0) => {
                let (_, options) = fixed(8)?;
                let mut solicitation = RouterSolicitation::default();
                for (kind, content) in options_of(options)? {
                    match kind {
                        SOURCE_LINK_LAYER_ADDRESS
                            if solicitation.source_link_layer_address.is_none() =>
                        {
                            solicitation.source_link_layer_address = Some(content.to_vec());
                        }
                        _ => solicitation
                            .other_options
                            .push(NdOption::new(kind, content)),
                    }
                }
                Icmpv6Message::RouterSolicitation(solicitation)
            }
            (ROUTER_ADVERTISEMENT, 0) => {
                let (fixed, options) = fixed(16)?;
                let mut advertisement = RouterAdvertisement {
                    cur_hop_limit: fixed[4],
                    managed: fixed[5] & 0x80 != 0,
                    other_configuration: fixed[5] & 0x40 != 0,
                    preference: Preference::from_bits(fixed[5] >> 3),
                    router_lifetime: u16::from_be_bytes([fixed[6], fixed[7]]),
                    reachable_time: word(&fixed[8..12]),
                    retrans_timer: word(&fixed[12..16]),
                    ..RouterAdvertisement::default()
                };
                for (kind, content) in options_of(options)? {
                    if !advertisement.take(kind, content) {
                        advertisement
                            .other_options
                            .push(NdOption::new(kind, content));
                    }
                }
                Icmpv6Message::RouterAdvertisement(advertisement)
            }
            (NEIGHBOR_SOLICITATION, 0) => {
                let (fixed, options) = fixed(24)?;
                let mut solicitation = NeighborSolicitation::new(address(&fixed[8..24]));
                for (kind, content) in options_of(options)? {
                    match kind {
                        SOURCE_LINK_LAYER_ADDRESS
                            if solicitation.source_link_layer_address.is_none() =>
                        {
                            solicitation.source_link_layer_address = Some(content.to_vec());
                        }
                        _ => solicitation
                            .other_options
                            .push(NdOption::new(kind, content)),
                    }
                }
                Icmpv6Message::NeighborSolicitation(solicitation)
            }
            (NEIGHBOR_ADVERTISEMENT, 0) => {
                let (fixed, options) = fixed(24)?;
                let mut advertisement = NeighborAdvertisement::new(address(&fixed[8..24]));
                advertisement.router = fixed[4] & 0x80 != 0;
                advertisement.solicited = fixed[4] & 0x40 != 0;
                advertisement.override_flag = fixed[4] & 0x20 != 0;
                for (kind, content) in options_of(options)? {
                    match kind {
                        TARGET_LINK_LAYER_ADDRESS
                            if advertisement.target_link_layer_address.is_none() =>
                        {
                            advertisement.target_link_layer_address = Some(content.to_vec());
                        }
                        _ => advertisement
                            .other_options
                            .push(NdOption::new(kind, content)),
                    }
                }
                Icmpv6Message::NeighborAdvertisement(advertisement)
            }
            _ => Icmpv6Message::Other {
                kind,
                code,
                body: icmp[ICMPV6_HEADER_LEN..].to_vec(),
            },
        })
    }

    /// Write what follows the checksum.
    fn write_body(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Icmpv6Message::EchoRequest(echo) | Icmpv6Message::EchoReply(echo) => {
                out.extend_from_slice(&echo.identifier.to_be_bytes());
                out.extend_from_slice(&echo.sequence.to_be_bytes());
                out.extend_from_slice(&echo.payload);
            }
            Icmpv6Message::RouterSolicitation(solicitation) => {
                out.extend_from_slice(&[0; 4]);
                let link_layer = solicitation.source_link_layer_address.as_deref();
                write_link_layer(out, SOURCE_LINK_LAYER_ADDRESS, link_layer)?;
                let typed = |option: &NdOption| {
                    option.kind == SOURCE_LINK_LAYER_ADDRESS && link_layer.is_none()
                };
                write_others(out, &solicitation.other_options, typed)?;
            }
            Icmpv6Message::RouterAdvertisement(advertisement) => {
                let flags = u8::from(advertisement.managed) << 7
                    | u8::from(advertisement.other_configuration) << 6
                    | advertisement.preference.bits() << 3;
                out.extend_from_slice(&[advertisement.cur_hop_limit, flags]);
                out.extend_from_slice(&advertisement.router_lifetime.to_be_bytes());
                out.extend_from_slice(&advertisement.reachable_time.to_be_bytes());
                out.extend_from_slice(&advertisement.retrans_timer.to_be_bytes());
                advertisement.write_options(out)?;
            }
            Icmpv6Message::NeighborSolicitation(solicitation) => {
                out.extend_from_slice(&[0; 4]);
                out.extend_from_slice(&solicitation.target.octets());
                let link_layer = solicitation.source_link_layer_address.as_deref();
                write_link_layer(out, SOURCE_LINK_LAYER_ADDRESS, link_layer)?;
                let typed = |option: &NdOption| {
                    option.kind == SOURCE_LINK_LAYER_ADDRESS && link_layer.is_none()
                };
                write_others(out, &solicitation.other_options, typed)?;
            }
            Icmpv6Message::NeighborAdvertisement(advertisement) => {
                let flags = u8::from(advertisement.router) << 7
                    | u8::from(advertisement.solicited) << 6
                    | u8::from(advertisement.override_flag) << 5;
                out.extend_from_slice(&[flags, 0, 0, 0]);
                out.extend_from_slice(&advertisement.target.octets());
                let link_layer = advertisement.target_link_layer_address.as_deref();
                write_link_layer(out, TARGET_LINK_LAYER_ADDRESS, link_layer)?;
                let typed = |option: &NdOption| {
                    option.kind == TARGET_LINK_LAYER_ADDRESS && link_layer.is_none()
                };
                write_others(out, &advertisement.other_options, typed)?;
            }
            Icmpv6Message::Other { kind, code, body } => {
                if typed_name(*kind, *code).is_some() {
                    return Err(Error::InvalidType {
                        what: Part::Icmpv6Message,
                        kind: *kind,
                    });
                }
                out.extend_from_slice(body);
            }
        }
        Ok(())
    }
}

impl RouterAdvertisement {
    /// Take the option of type `kind` and content `content` into the member
    /// that has it, if it is one, as it is read.
    fn take(&mut self, kind: u8, content: &[u8]) -> bool {
        match kind {
            SOURCE_LINK_LAYER_ADDRESS if self.source_link_layer_address.is_none() => {
                self.source_link_layer_address = Some(content.to_vec());
            }
            MTU if content.len() == MTU_LEN && self.mtu.is_none() => {
                self.mtu = Some(u32::from_be_bytes([
                    content[2], content[3], content[4], content[5],
                ]));
            }
            PREFIX_INFORMATION if content.len() == PREFIX_INFORMATION_LEN => {
                self.prefixes.push(PrefixInformation {
                    prefix_length: content[0],
                    on_link: content[1] & 0x80 != 0,
                    autonomous: content[1] & 0x40 != 0,
                    router_address: content[1] & 0x20 != 0,
                    dhcpv6_pd_preferred: content[1] & 0x10 != 0,
                    reserved1: content[1] & 0x0f,
                    valid_lifetime: u32::from_be_bytes([
                        content[2], content[3], content[4], content[5],
                    ]),
                    preferred_lifetime: u32::from_be_bytes([
                        content[6], content[7], content[8], content[9],
                    ]),
                    reserved2: u32::from_be_bytes([
                        content[10],
                        content[11],
                        content[12],
                        content[13],
                    ]),
                    prefix: address(&content[14..30]),
                });
            }
            ROUTE_INFORMATION if route_information_fits(content) => {
                let mut prefix = [0; 16];
                let octets = &content[ROUTE_INFORMATION_LEN..];
                prefix[..octets.len()].copy_from_slice(octets);
                self.routes.push(RouteInformation {
                    prefix_length: content[0],
                    preference: Preference::from_bits(content[1] >> 3),
                    route_lifetime: u32::from_be_bytes([
                        content[2], content[3], content[4], content[5],
                    ]),
                    prefix: prefix.into(),
                });
            }
            _ => return false,
        }
        true
    }

    /// Write the options: those of the members in the order of RFC 4861
    /// §4.2, the Route Information options, then the others.
    fn write_options(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let link_layer = self.source_link_layer_address.as_deref();
        write_link_layer(out, SOURCE_LINK_LAYER_ADDRESS, link_layer)?;
        if let Some(mtu) = self.mtu {
            out.extend_from_slice(&[MTU, 1, 0, 0]);
            out.extend_from_slice(&mtu.to_be_bytes());
        }
        for prefix in &self.prefixes {
            if prefix.reserved1 > 0x0f {
                return Err(Error::OutOfRange {
                    what: Part::Reserved1,
                    value: prefix.reserved1.into(),
                    max: 0x0f,
                });
            }
            let flags = u8::from(prefix.on_link) << 7
                | u8::from(prefix.autonomous) << 6
                | u8::from(prefix.router_address) << 5
                | u8::from(prefix.dhcpv6_pd_preferred) << 4
                | prefix.reserved1;
            out.extend_from_slice(&[PREFIX_INFORMATION, 4, prefix.prefix_length, flags]);
            out.extend_from_slice(&prefix.valid_lifetime.to_be_bytes());
            out.extend_from_slice(&prefix.preferred_lifetime.to_be_bytes());
            out.extend_from_slice(&prefix.reserved2.to_be_bytes());
            out.extend_from_slice(&prefix.prefix.octets());
        }
        for route in &self.routes {
            let octets = route.prefix.octets();
            // The prefix length says the octets of the prefix that the
            // option has (RFC 4191 §2.3); a bit set after them takes more,
            // so that the option reads back as it is.
            let needed = match route.prefix_length {
                0 => 0,
                1..=64 => 8,
                _ => 16,
            };
            let set = match octets.iter().rposition(|octet| *octet != 0) {
                Some(8..) => 16,
                Some(_) => 8,
                None => 0,
            };
            let length = needed.max(set);
            let flags = route.preference.bits() << 3;
            out.extend_from_slice(&[
                ROUTE_INFORMATION,
                (length / 8 + 1) as u8,
                route.prefix_length,
                flags,
            ]);
            out.extend_from_slice(&route.route_lifetime.to_be_bytes());
            out.extend_from_slice(&octets[..length]);
        }
        let typed = |option: &NdOption| match option.kind {
            SOURCE_LINK_LAYER_ADDRESS => link_layer.is_none(),
            MTU => option.content.len() == MTU_LEN && self.mtu.is_none(),
            PREFIX_INFORMATION => option.content.len() == PREFIX_INFORMATION_LEN,
            ROUTE_INFORMATION => route_information_fits(&option.content),
            _ => false,
        };
        write_others(out, &self.other_options, typed)
    }
}

/// Whether `content` is that of a Route Information option, as RFC 4191
/// §2.3 has its Length follow its Prefix Length: 3 for a prefix longer than
/// 64 bits, 2 or 3 for one of 1 to 64 bits, and 1 to 3 for none.
fn route_information_fits(content: &[u8]) -> bool {
    let Some(&prefix_length) = content.first() else {
        return false;
    };
    match content.len().checked_sub(ROUTE_INFORMATION_LEN) {
        Some(16) => true,
        Some(8) => prefix_length <= 64,
        Some(0) => prefix_length == 0,
        _ => false,
    }
}

/// The options of `octets`: the type and the content of each.
fn options_of(mut octets: &[u8]) -> Result<Vec<(u8, &[u8])>, Error> {
    let mut options = Vec::new();
    while !octets.is_empty() {
        let Some([kind, length]) = octets.first_chunk::<2>() else {
            return Err(truncated(Part::NdOption, 2, octets));
        };
        let length = usize::from(*length) * 8;
        if length == 0 {
            return Err(Error::InvalidLength {
                what: Part::NdOption,
                length: 0,
                expected: 8,
            });
        }
        let Some((option, rest)) = octets.split_at_checked(length) else {
            return Err(truncated(Part::NdOption, length, octets));
        };
        options.push((*kind, &option[2..]));
        octets = rest;
    }
    Ok(options)
}

/// Write the option of type `kind` whose content is `content`, a multiple
/// of 8 octets less 2.
fn write_option(out: &mut Vec<u8>, kind: u8, content: &[u8]) -> Result<(), Error> {
    let length = content.len() + 2;
    if length > MAX_OPTION_LEN {
        return Err(Error::OutOfRange {
            what: Part::NdOption,
            value: length as u64,
            max: MAX_OPTION_LEN as u64,
        });
    }
    if !length.is_multiple_of(8) {
        return Err(Error::InvalidLength {
            what: Part::NdOption,
            length,
            expected: length.next_multiple_of(8),
        });
    }
    out.extend_from_slice(&[kind, (length / 8) as u8]);
    out.extend_from_slice(content);
    Ok(())
}

/// Write the link-layer address option of type `kind`, if there is one.
fn write_link_layer(out: &mut Vec<u8>, kind: u8, address: Option<&[u8]>) -> Result<(), Error> {
    match address {
        Some(address) => write_option(out, kind, address),
        None => Ok(()),
    }
}

/// Write the options of `others` in their order, but one that `typed` says
/// would be read into a member of the message: [`Error::InvalidType`].
fn write_others(
    out: &mut Vec<u8>,
    others: &[NdOption],
    typed: impl Fn(&NdOption) -> bool,
) -> Result<(), Error> {
    for option in others {
        if typed(option) {
            return Err(Error::InvalidType {
                what: Part::NdOption,
                kind: option.kind,
            });
        }
        write_option(out, option.kind, &option.content)?;
    }
    Ok(())
}

/// The IPv6 address of the 16 octets `octets`.
fn address(octets: &[u8]) -> Ipv6Addr {
    let mut address = [0; 16];
    address.copy_from_slice(octets);
    Ipv6Addr::from(address)
}

/// The fields of an IPv6 packet that the helpers read.
struct Ipv6Packet<'a> {
    traffic_class: u8,
    flow_label: u32,
    next_header: u8,
    hop_limit: u8,
    source: Ipv6Addr,
    destination: Ipv6Addr,
    /// The payload, without the padding of a link after its Payload Length.
    payload: &'a [u8],
}

/// The IPv6 packet of `bytes`: version 6, and as long as its Payload Length
/// says. A jumbogram, whose Payload Length is 0, has no payload here.
fn parse_ipv6(bytes: &[u8]) -> Result<Ipv6Packet<'_>, Error> {
    let Some(header) = bytes.first_chunk::<IPV6_HEADER_LEN>() else {
        return Err(truncated(Part::Ipv6Header, IPV6_HEADER_LEN, bytes));
    };
    if header[0] >> 4 != 6 {
        return Err(Error::UnexpectedPacket(Expected::Ipv6));
    }
    let total = IPV6_HEADER_LEN + usize::from(u16::from_be_bytes([header[4], header[5]]));
    if total > bytes.len() {
        return Err(truncated(Part::Ipv6Packet, total, bytes));
    }
    let first = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    Ok(Ipv6Packet {
        traffic_class: (first >> 20) as u8,
        flow_label: first & 0xf_ffff,
        next_header: header[6],
        hop_limit: header[7],
        source: address(&header[8..24]),
        destination: address(&header[24..40]),
        payload: &bytes[IPV6_HEADER_LEN..total],
    })
}

/// The ICMPv6 message of `packet`, from its Type: one of Next Header 58,
/// of four octets at least, whose checksum is valid.
fn icmpv6<'a>(packet: &Ipv6Packet<'a>) -> Result<&'a [u8], Error> {
    if packet.next_header != ICMPV6 {
        return Err(Error::UnexpectedPacket(Expected::Icmpv6));
    }
    let icmp = packet.payload;
    let Some(head) = icmp.first_chunk::<ICMPV6_HEADER_LEN>() else {
        return Err(truncated(Part::Icmpv6Message, ICMPV6_HEADER_LEN, icmp));
    };
    let (source, destination) = (&packet.source, &packet.destination);
    if icmpv6_checksum(source, destination, icmp, false) != 0 {
        return Err(Error::InvalidChecksum {
            what: Part::Icmpv6Message,
            received: u16::from_be_bytes([head[2], head[3]]),
            computed: icmpv6_checksum(source, destination, icmp, true),
        });
    }
    Ok(icmp)
}

/// The checksum of the ICMPv6 message `message`, after the pseudo-header of
/// its IPv6 packet (RFC 8200 §8.1): over the whole message, or with
/// `without_checksum` over the message without its Checksum field, which
/// gives the checksum that the message should have.
fn icmpv6_checksum(
    source: &Ipv6Addr,
    destination: &Ipv6Addr,
    message: &[u8],
    without_checksum: bool,
) -> u16 {
    let length = message.len();
    let mut pseudo_header = [0; 40];
    pseudo_header[..16].copy_from_slice(&source.octets());
    pseudo_header[16..32].copy_from_slice(&destination.octets());
    pseudo_header[32..36].copy_from_slice(&(length as u32).to_be_bytes());
    pseudo_header[39] = ICMPV6;
    match without_checksum {
        false => checksum(&[&pseudo_header, message]),
        true => checksum(&[&pseudo_header, &message[..2], &message[4..]]),
    }
}

/// The ICMPv6 Echo message of an IPv6 packet, for [`super::parse_echo`].
pub(super) fn parse_echo(bytes: &[u8]) -> Result<Echo<'_>, Error> {
    let packet = parse_ipv6(bytes)?;
    if packet.next_header != ICMPV6 {
        return Err(Error::UnexpectedPacket(Expected::Icmpv6));
    }
    let Some(head) = packet.payload.first_chunk::<8>() else {
        return Err(truncated(Part::Icmpv6Message, 8, packet.payload));
    };
    let kind = match head[..2] {
        [ECHO_REQUEST, 0] => EchoKind::Request,
        [ECHO_REPLY, 0] => EchoKind::Reply,
        _ => return Err(Error::UnexpectedPacket(Expected::Echo)),
    };
    let icmp = icmpv6(&packet)?;
    Ok(Echo {
        source: IpAddr::V6(packet.source),
        destination: IpAddr::V6(packet.destination),
        kind,
        identifier: u16::from_be_bytes([head[4], head[5]]),
        sequence: u16::from_be_bytes([head[6], head[7]]),
        payload: &icmp[8..],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const UE: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x1111, 0x2222, 0x3333, 0x4444);
    const ROUTER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

    /// An advertisement with every member, as a router of a PDU session
    /// could send it.
    fn advertisement() -> RouterAdvertisement {
        let mut advertisement = RouterAdvertisement {
            cur_hop_limit: 64,
            managed: true,
            other_configuration: true,
            preference: Preference::High,
            router_lifetime: 1800,
            reachable_time: 30_000,
            retrans_timer: 1_000,
            source_link_layer_address: Some(vec![2, 0, 0, 0, 0, 1]),
            mtu: Some(1400),
            ..RouterAdvertisement::default()
        };
        let prefix = "2001:db8:64:1::".parse().unwrap();
        advertisement
            .prefixes
            .push(PrefixInformation::new(prefix, 64));
        let mut route = RouteInformation::new("2001:db8:46::".parse().unwrap(), 48);
        route.preference = Preference::Low;
        advertisement.routes.push(route);
        advertisement
            .routes
            .push(RouteInformation::new(Ipv6Addr::UNSPECIFIED, 0));
        advertisement
            .other_options
            .push(NdOption::new(25, &[0; 22]));
        advertisement
    }

    #[test]
    fn a_router_solicitation_has_the_octets_of_rfc_4861() {
        crate::bounded(|| {
            let packet = Icmpv6::new(UE, ALL_ROUTERS, RouterSolicitation::default())
                .encode()
                .unwrap();
            let mut expected = vec![0x60, 0, 0, 0, 0, 8, 58, 255];
            expected.extend_from_slice(&UE.octets());
            expected.extend_from_slice(&ALL_ROUTERS.octets());
            // The checksum over the pseudo-header, worked out apart.
            expected.extend_from_slice(&[133, 0, 0xd2, 0x8c, 0, 0, 0, 0]);
            assert_eq!(packet, expected);
            let read = Icmpv6::decode(&packet).unwrap();
            assert_eq!(
                read,
                Icmpv6::new(UE, ALL_ROUTERS, RouterSolicitation::default())
            );
            assert_eq!(read.validate(), Ok(()));
        });
    }

    #[test]
    fn each_message_reads_as_it_was_written() {
        crate::bounded(|| {
            let mut solicitation = NeighborSolicitation::new(ROUTER);
            solicitation.source_link_layer_address = Some(vec![2, 0, 0, 0, 0, 2]);
            let mut advertisement = NeighborAdvertisement::new(ROUTER);
            (advertisement.router, advertisement.solicited) = (true, true);
            advertisement.override_flag = true;
            advertisement.target_link_layer_address = Some(vec![2, 0, 0, 0, 0, 1]);
            advertisement
                .other_options
                .push(NdOption::new(14, &[1, 2, 3, 4, 5, 6]));
            let echo = EchoMessage::new(0x4f58, 7, b"ping!");
            for message in [
                Icmpv6Message::RouterSolicitation(RouterSolicitation::default()),
                Icmpv6Message::RouterAdvertisement(self::advertisement()),
                Icmpv6Message::NeighborSolicitation(solicitation),
                Icmpv6Message::NeighborAdvertisement(advertisement),
                Icmpv6Message::EchoRequest(echo.clone()),
                Icmpv6Message::EchoReply(echo),
                Icmpv6Message::Other {
                    kind: 143,
                    code: 0,
                    body: vec![0, 0, 0, 0],
                },
                Icmpv6Message::Other {
                    kind: ROUTER_ADVERTISEMENT,
                    code: 1,
                    body: vec![],
                },
            ] {
                let mut written = Icmpv6::new(UE, ROUTER, message);
                written.traffic_class = 0xb8;
                written.flow_label = 0xf_ffff;
                let packet = written.encode().unwrap();
                // Link padding after the Payload Length is not read.
                let mut padded = packet.clone();
                padded.extend_from_slice(&[0; 6]);
                assert_eq!(Icmpv6::decode(&padded), Ok(written.clone()));
                let echo = written.message.kind() <= ECHO_REPLY;
                assert_eq!(parse_echo(&packet).is_ok(), echo);
            }
        });
    }

    #[test]
    fn a_prefix_information_reads_back_octet_for_octet() {
        crate::bounded(|| {
            let mut icmp = vec![ROUTER_ADVERTISEMENT, 0, 0, 0];
            icmp.extend_from_slice(&[0; 12]);
            // L, A, R and P, and the four bits of Reserved1; Reserved2.
            icmp.extend_from_slice(&[PREFIX_INFORMATION, 4, 64, 0xff, 0, 0, 0x0e, 0x10]);
            icmp.extend_from_slice(&[0, 0, 0x07, 0x08, 0xde, 0xad, 0xbe, 0xef]);
            let prefix: Ipv6Addr = "2001:db8:64:1::".parse().unwrap();
            icmp.extend_from_slice(&prefix.octets());
            let message = Icmpv6Message::read(ROUTER_ADVERTISEMENT, 0, &icmp).unwrap();
            let Icmpv6Message::RouterAdvertisement(read) = &message else {
                panic!("a Router Advertisement");
            };
            let information = &read.prefixes[0];
            assert!(information.on_link && information.autonomous);
            assert!(information.router_address && information.dhcpv6_pd_preferred);
            assert_eq!(
                (information.reserved1, information.reserved2),
                (0x0f, 0xdead_beef)
            );
            let mut written = vec![message.kind(), message.code(), 0, 0];
            message.write_body(&mut written).unwrap();
            assert_eq!(written, icmp);
            // R and P alone, each where RFC 6275 and RFC 9762 put it.
            let mut advertisement = RouterAdvertisement::default();
            let mut information = PrefixInformation::new(prefix, 64);
            (information.on_link, information.autonomous) = (false, false);
            information.router_address = true;
            advertisement.prefixes.push(information.clone());
            information.router_address = false;
            information.dhcpv6_pd_preferred = true;
            advertisement.prefixes.push(information);
            let message = Icmpv6Message::RouterAdvertisement(advertisement);
            let mut written = Vec::new();
            message.write_body(&mut written).unwrap();
            assert_eq!((written[15], written[47]), (0x20, 0x10));
        });
    }

    #[test]
    fn a_reserved1_of_more_than_four_bits_is_refused() {
        crate::bounded(|| {
            let mut advertisement = RouterAdvertisement::default();
            let mut information = PrefixInformation::new("2001:db8::".parse().unwrap(), 64);
            information.reserved1 = 0x10;
            advertisement.prefixes.push(information);
            assert_eq!(
                Icmpv6::new(ROUTER, UE, advertisement).encode(),
                Err(Error::OutOfRange {
                    what: Part::Reserved1,
                    value: 0x10,
                    max: 0x0f,
                })
            );
        });
    }

    #[test]
    fn an_option_that_its_member_does_not_read_is_kept_as_it_is() {
        crate::bounded(|| {
            let options: [(u8, &[u8]); 7] = [
                // A second MTU, a Prefix Information of another length, a
                // Route Information whose Length is short for its prefix.
                (MTU, &[0, 0, 0, 0, 5, 0xdc]),
                (MTU, &[0, 0, 0, 0, 5, 0x78]),
                (PREFIX_INFORMATION, &[0; 38]),
                (
                    ROUTE_INFORMATION,
                    &[65, 0, 0, 0, 0, 1, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0],
                ),
                (ROUTE_INFORMATION, &[1, 0, 0, 0, 0, 1]),
                (SOURCE_LINK_LAYER_ADDRESS, &[2, 0, 0, 0, 0, 1]),
                (SOURCE_LINK_LAYER_ADDRESS, &[2, 0, 0, 0, 0, 2]),
            ];
            let mut icmp = vec![ROUTER_ADVERTISEMENT, 0, 0, 0];
            icmp.extend_from_slice(&[0; 12]);
            for (kind, content) in options {
                icmp.extend_from_slice(&[kind, ((content.len() + 2) / 8) as u8]);
                icmp.extend_from_slice(content);
            }
            let Icmpv6Message::RouterAdvertisement(read) =
                Icmpv6Message::read(ROUTER_ADVERTISEMENT, 0, &icmp).unwrap()
            else {
                panic!("a Router Advertisement");
            };
            assert_eq!(read.mtu, Some(1500));
            assert_eq!(read.source_link_layer_address, Some(vec![2, 0, 0, 0, 0, 1]));
            assert!(read.prefixes.is_empty() && read.routes.is_empty());
            let kinds: Vec<u8> = read
                .other_options
                .iter()
                .map(|option| option.kind)
                .collect();
            let expected = [MTU, PREFIX_INFORMATION, ROUTE_INFORMATION];
            assert_eq!(
                kinds,
                [
                    &expected[..],
                    &[ROUTE_INFORMATION, SOURCE_LINK_LAYER_ADDRESS]
                ]
                .concat()
            );
            // They are written after the members, and read back the same.
            let written = Icmpv6::new(ROUTER, UE, read);
            assert_eq!(Icmpv6::decode(&written.encode().unwrap()), Ok(written));
        });
    }

    #[test]
    fn a_route_information_option_is_as_long_as_its_prefix() {
        crate::bounded(|| {
            let lengths = |prefix: &str, prefix_length| {
                let mut advertisement = RouterAdvertisement::default();
                let prefix = prefix.parse().unwrap();
                advertisement
                    .routes
                    .push(RouteInformation::new(prefix, prefix_length));
                let packet = Icmpv6::new(ROUTER, UE, advertisement.clone())
                    .encode()
                    .unwrap();
                let read = Icmpv6::decode(&packet).unwrap().message;
                assert_eq!(read, Icmpv6Message::RouterAdvertisement(advertisement));
                packet[57]
            };
            // RFC 4191 §2.3: 1 for no prefix, 2 for up to 64 bits, 3 beyond.
            assert_eq!(lengths("::", 0), 1);
            assert_eq!(lengths("2001:db8::", 32), 2);
            assert_eq!(lengths("2001:db8::", 64), 2);
            assert_eq!(lengths("2001:db8:0:0:8000::", 65), 3);
            // A bit set after the length takes the octets that hold it.
            assert_eq!(lengths("2001:db8::1", 32), 3);
        });
    }

    #[test]
    fn what_the_encoder_cannot_write_is_refused() {
        crate::bounded(|| {
            let encode = |message: Icmpv6Message| Icmpv6::new(UE, ROUTER, message).encode();
            // A type of a variant of its own, kept as octets.
            assert_eq!(
                encode(Icmpv6Message::Other {
                    kind: NEIGHBOR_SOLICITATION,
                    code: 0,
                    body: vec![0; 20],
                }),
                Err(Error::InvalidType {
                    what: Part::Icmpv6Message,
                    kind: NEIGHBOR_SOLICITATION,
                })
            );
            // An option that its member would read.
            let mut advertisement = RouterAdvertisement::default();
            advertisement
                .other_options
                .push(NdOption::new(MTU, &[0; 6]));
            assert_eq!(
                encode(advertisement.clone().into()),
                Err(Error::InvalidType {
                    what: Part::NdOption,
                    kind: MTU,
                })
            );
            advertisement.mtu = Some(1500);
            assert!(encode(advertisement.into()).is_ok());
            let mut solicitation = RouterSolicitation::default();
            solicitation.other_options.push(NdOption::new(1, &[0; 6]));
            assert!(encode(solicitation.clone().into()).is_err());
            solicitation.source_link_layer_address = Some(vec![0; 6]);
            assert!(encode(solicitation.into()).is_ok());
            // A link-layer address that no option length holds.
            let mut advertisement = NeighborAdvertisement::new(UE);
            advertisement.target_link_layer_address = Some(vec![0; 5]);
            assert_eq!(
                encode(advertisement.clone().into()),
                Err(Error::InvalidLength {
                    what: Part::NdOption,
                    length: 7,
                    expected: 8,
                })
            );
            advertisement.target_link_layer_address = Some(vec![0; 2046]);
            assert_eq!(
                encode(advertisement.into()),
                Err(Error::OutOfRange {
                    what: Part::NdOption,
                    value: 2048,
                    max: 2040,
                })
            );
            // A Flow Label of 21 bits, and a message that no Payload Length
            // says.
            let mut flow = Icmpv6::new(UE, ROUTER, RouterSolicitation::default());
            flow.flow_label = 0x10_0000;
            assert_eq!(
                flow.encode(),
                Err(Error::OutOfRange {
                    what: Part::FlowLabel,
                    value: 0x10_0000,
                    max: 0xf_ffff,
                })
            );
            let long = EchoMessage::new(0, 0, &[0; 65_535 - 7]);
            assert_eq!(
                encode(Icmpv6Message::EchoRequest(long)),
                Err(Error::OutOfRange {
                    what: Part::Ipv6Packet,
                    value: 65_536,
                    max: 65_535,
                })
            );
            assert!(
                encode(Icmpv6Message::EchoRequest(EchoMessage::new(
                    0,
                    0,
                    &[0; 65_535 - 8]
                )))
                .is_ok()
            );
        });
    }

    #[test]
    fn what_is_no_icmpv6_message_is_refused() {
        crate::bounded(|| {
            let packet = Icmpv6::new(ROUTER, UE, advertisement()).encode().unwrap();
            for length in 0..IPV6_HEADER_LEN {
                assert_eq!(
                    Icmpv6::decode(&packet[..length]),
                    Err(Error::Truncated {
                        what: Part::Ipv6Header,
                        needed: 40,
                        available: length,
                    })
                );
            }
            assert_eq!(
                Icmpv6::decode(&packet[..packet.len() - 1]),
                Err(Error::Truncated {
                    what: Part::Ipv6Packet,
                    needed: packet.len(),
                    available: packet.len() - 1,
                })
            );
            let mut version = packet.clone();
            version[0] = 0x45;
            assert_eq!(
                Icmpv6::decode(&version),
                Err(Error::UnexpectedPacket(Expected::Ipv6))
            );
            let mut udp = packet.clone();
            udp[6] = 17;
            assert_eq!(
                Icmpv6::decode(&udp),
                Err(Error::UnexpectedPacket(Expected::Icmpv6))
            );
            // The error has the checksum of the message and the one that its
            // octets give.
            let mut corrupt = packet.clone();
            corrupt[44] ^= 1;
            let mut made = Icmpv6::decode(&packet).unwrap();
            if let Icmpv6Message::RouterAdvertisement(advertisement) = &mut made.message {
                advertisement.cur_hop_limit ^= 1;
            }
            let made = made.encode().unwrap();
            let field = |packet: &[u8]| u16::from_be_bytes([packet[42], packet[43]]);
            assert_eq!(
                Icmpv6::decode(&corrupt),
                Err(Error::InvalidChecksum {
                    what: Part::Icmpv6Message,
                    received: field(&packet),
                    computed: field(&made),
                })
            );
            // A message shorter than its fixed part, with a valid checksum.
            let short = |kind: u8, length: usize| {
                let mut icmp = vec![kind, 0, 0, 0];
                icmp.resize(length, 0);
                if length >= 4 {
                    let sum = icmpv6_checksum(&ROUTER, &UE, &icmp, false);
                    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
                }
                let mut bytes = vec![0x60, 0, 0, 0, 0, length as u8, 58, 255];
                bytes.extend_from_slice(&ROUTER.octets());
                bytes.extend_from_slice(&UE.octets());
                bytes.extend_from_slice(&icmp);
                Icmpv6::decode(&bytes)
            };
            for (kind, needed) in [
                (ECHO_REQUEST, 8),
                (ROUTER_SOLICITATION, 8),
                (ROUTER_ADVERTISEMENT, 16),
                (NEIGHBOR_SOLICITATION, 24),
                (NEIGHBOR_ADVERTISEMENT, 24),
            ] {
                assert_eq!(
                    short(kind, needed - 1),
                    Err(Error::Truncated {
                        what: Part::Icmpv6Message,
                        needed,
                        available: needed - 1,
                    })
                );
            }
            assert_eq!(
                short(1, 3),
                Err(Error::Truncated {
                    what: Part::Icmpv6Message,
                    needed: 4,
                    available: 3,
                })
            );
            assert!(short(1, 4).is_ok());
            // An option of no length, and one that goes past the message.
            let option = |octets: &[u8]| {
                let mut icmp = vec![ROUTER_SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
                icmp.extend_from_slice(octets);
                Icmpv6Message::read(ROUTER_SOLICITATION, 0, &icmp)
            };
            let zero = Err(Error::InvalidLength {
                what: Part::NdOption,
                length: 0,
                expected: 8,
            });
            assert_eq!(option(&[1, 0, 0, 0, 0, 0, 0, 0]), zero);
            let past = Err(Error::Truncated {
                what: Part::NdOption,
                needed: 16,
                available: 8,
            });
            assert_eq!(option(&[1, 2, 0, 0, 0, 0, 0, 0]), past);
            let cut = Err(Error::Truncated {
                what: Part::NdOption,
                needed: 2,
                available: 1,
            });
            assert_eq!(option(&[1]), cut);
        });
    }

    #[test]
    fn a_host_takes_what_rfc_4861_has_it_take() {
        crate::bounded(|| {
            let check = |source, destination, message: Icmpv6Message| {
                Icmpv6::new(source, destination, message).validate()
            };
            let refused = |expected| Err(Error::UnexpectedPacket(expected));
            let advertisement = Icmpv6Message::from(RouterAdvertisement::default());
            assert_eq!(check(ROUTER, ALL_NODES, advertisement.clone()), Ok(()));
            let global = "2001:db8::1".parse().unwrap();
            assert_eq!(
                check(global, ALL_NODES, advertisement.clone()),
                refused(Expected::LinkLocalSource)
            );
            let mut routed = Icmpv6::new(ROUTER, ALL_NODES, advertisement);
            routed.hop_limit = 64;
            assert_eq!(routed.validate(), refused(Expected::HopLimit255));
            // A solicitation from the unspecified address.
            let unspecified = Ipv6Addr::UNSPECIFIED;
            let mut solicitation = RouterSolicitation::default();
            assert_eq!(
                check(unspecified, ALL_ROUTERS, solicitation.clone().into()),
                Ok(())
            );
            solicitation.source_link_layer_address = Some(vec![0; 6]);
            assert_eq!(
                check(unspecified, ALL_ROUTERS, solicitation.into()),
                refused(Expected::UnspecifiedSource)
            );
            let solicited_node = "ff02::1:ff33:4444".parse().unwrap();
            let neighbor = NeighborSolicitation::new(UE);
            assert_eq!(
                check(unspecified, solicited_node, neighbor.clone().into()),
                Ok(())
            );
            assert_eq!(
                check(unspecified, UE, neighbor.clone().into()),
                refused(Expected::UnspecifiedSource)
            );
            assert_eq!(check(ROUTER, UE, neighbor.clone().into()), Ok(()));
            // No packet comes from a multicast address (RFC 4291 §2.7).
            let group = "ff80::1".parse().unwrap();
            assert_eq!(
                check(group, solicited_node, neighbor.into()),
                refused(Expected::UnicastSource)
            );
            assert_eq!(
                check(group, ALL_ROUTERS, RouterSolicitation::default().into()),
                refused(Expected::UnicastSource)
            );
            assert_eq!(
                check(ROUTER, UE, NeighborSolicitation::new(ALL_NODES).into()),
                refused(Expected::UnicastTarget)
            );
            // A solicited advertisement goes to its solicitor alone.
            let mut advertisement = NeighborAdvertisement::new(ROUTER);
            advertisement.solicited = true;
            assert_eq!(check(ROUTER, UE, advertisement.clone().into()), Ok(()));
            assert_eq!(
                check(ROUTER, ALL_NODES, advertisement.clone().into()),
                refused(Expected::UnsolicitedToMulticast)
            );
            advertisement.target = ALL_ROUTERS;
            assert_eq!(
                check(ROUTER, UE, advertisement.into()),
                refused(Expected::UnicastTarget)
            );
            // An echo is no message of Neighbor Discovery.
            let mut echo = Icmpv6::new(
                UE,
                ROUTER,
                Icmpv6Message::EchoRequest(EchoMessage::default()),
            );
            assert_eq!(echo.hop_limit, 64);
            echo.hop_limit = 1;
            assert_eq!(echo.validate(), Ok(()));
        });
    }

    #[test]
    fn an_icmpv6_echo_has_its_reply() {
        crate::bounded(|| {
            let (ue, server): (Ipv6Addr, Ipv6Addr) = (
                "2001:db8:64:1::2".parse().unwrap(),
                "2001:db8:46::10".parse().unwrap(),
            );
            let request = super::super::echo_request(ue, server, 0x4f58, 3, b"ping!").unwrap();
            assert_eq!(request.len(), 40 + 8 + 5);
            let read = super::super::parse_echo(&request).unwrap();
            assert_eq!(
                (read.source, read.destination, read.kind),
                (IpAddr::V6(ue), IpAddr::V6(server), EchoKind::Request)
            );
            assert_eq!(
                (read.identifier, read.sequence, read.payload),
                (0x4f58, 3, &b"ping!"[..])
            );
            let reply = super::super::reply_to(&request).unwrap();
            let echo = super::super::parse_echo(&reply).unwrap();
            assert_eq!(
                (echo.source, echo.destination, echo.kind, echo.payload),
                (
                    IpAddr::V6(server),
                    IpAddr::V6(ue),
                    EchoKind::Reply,
                    &b"ping!"[..]
                )
            );
            assert_eq!(super::super::reply_to(&reply), None);
            // The same message as `Icmpv6` writes it.
            let typed = Icmpv6::new(
                ue,
                server,
                Icmpv6Message::EchoRequest(EchoMessage::new(0x4f58, 3, b"ping!")),
            );
            assert_eq!(typed.encode().unwrap(), request);
            // What is no echo, or no ICMPv6, or of two families.
            let solicitation = Icmpv6::new(UE, ALL_ROUTERS, RouterSolicitation::default());
            let solicitation = solicitation.encode().unwrap();
            assert_eq!(
                super::super::parse_echo(&solicitation),
                Err(Error::UnexpectedPacket(Expected::Echo))
            );
            let mut corrupt = request.clone();
            corrupt[50] ^= 1;
            assert!(matches!(
                super::super::parse_echo(&corrupt),
                Err(Error::InvalidChecksum {
                    what: Part::Icmpv6Message,
                    ..
                })
            ));
            assert_eq!(
                super::super::parse_echo(&request[..47]),
                Err(Error::Truncated {
                    what: Part::Ipv6Packet,
                    needed: 53,
                    available: 47,
                })
            );
            let source = IpAddr::from(std::net::Ipv4Addr::new(10, 45, 0, 2));
            assert_eq!(
                super::super::echo_request(source, IpAddr::V6(server), 0, 0, b""),
                Err(Error::AddressFamilies {
                    source,
                    destination: IpAddr::V6(server),
                })
            );
        });
    }

    #[test]
    fn a_preference_keeps_its_two_bits() {
        for bits in 0..4 {
            assert_eq!(Preference::from_bits(bits).bits(), bits);
        }
        assert_eq!(Preference::from_bits(0b01), Preference::High);
        assert_eq!(Preference::default().bits(), 0);
    }
}
