//! ICMP and ICMPv6 messages of a UE.
//!
//! [`echo_request`], [`reply_to`] and [`parse_echo`] make and read pings, in
//! IPv4 and in IPv6. [`Icmpv6`] encodes and decodes pings, Router Solicitations
//! and Advertisements, and Neighbor Solicitations and Advertisements.
//!
//! # Examples
//!
//! ```
//! use std::net::IpAddr;
//!
//! use oxirush_gtp_u::icmp::{self, EchoKind};
//!
//! // The UE sends a ping, the server replies, and the UE reads the reply
//! let (ue, server): (IpAddr, IpAddr) = ("10.45.0.2".parse()?, "192.0.2.1".parse()?);
//! let request = icmp::echo_request(ue, server, 0x4f58, 1, b"ping")?;
//! let reply = icmp::reply_to(&request).ok_or("no reply")?;
//! let echo = icmp::parse_echo(&reply)?;
//! assert_eq!((echo.kind, echo.source, echo.destination), (EchoKind::Reply, server, ue));
//! assert_eq!((echo.identifier, echo.sequence, echo.payload), (0x4f58, 1, b"ping".as_slice()));
//!
//! // The same functions take IPv6 addresses
//! let (ue, server): (IpAddr, IpAddr) = ("2001:db8:64:1::2".parse()?, "2001:db8:46::10".parse()?);
//! let reply = icmp::reply_to(&icmp::echo_request(ue, server, 0x4f58, 2, b"ping")?).ok_or("no reply")?;
//! assert_eq!(icmp::parse_echo(&reply)?.destination, ue);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A router advertises the prefix of a session, from which the UE builds its
//! IPv6 address:
//!
//! ```
//! use oxirush_gtp_u::icmp::{Icmpv6, Icmpv6Message, PrefixInformation, RouterAdvertisement};
//!
//! let mut advertisement = RouterAdvertisement::default();
//! advertisement.router_lifetime = 1800;
//! advertisement.prefixes.push(PrefixInformation::new("2001:db8:64:1::".parse()?, 64));
//! let ue = "fe80::1111:2222:3333:4444".parse()?;
//! let packet = Icmpv6::new("fe80::1".parse()?, ue, advertisement).encode()?;
//!
//! // The UE checks the message before it uses it
//! let read = Icmpv6::decode(&packet)?;
//! read.validate()?;
//! let Icmpv6Message::RouterAdvertisement(advertisement) = &read.message else {
//!     return Err("expected a Router Advertisement".into());
//! };
//! assert!(advertisement.prefixes[0].autonomous);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::net::IpAddr;

use crate::error::truncated;
use crate::ip::{Expected, checksum, header, parse, total_length};
use crate::{Error, Part};

#[cfg(feature = "tree")]
mod tree;
mod v6;

pub use v6::{
    ALL_NODES, ALL_ROUTERS, EchoMessage, Icmpv6, Icmpv6Message, NdOption, NeighborAdvertisement,
    NeighborSolicitation, Preference, PrefixInformation, RouteInformation, RouterAdvertisement,
    RouterSolicitation,
};

const ICMP: u8 = 1;
const HEADER_LEN: usize = 20;
const ECHO_HEADER_LEN: usize = 8;
const ECHO_REQUEST: u8 = 8;
const ECHO_REPLY: u8 = 0;

/// The type of an Echo message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EchoKind {
    /// An Echo Request.
    Request,
    /// An Echo Reply.
    Reply,
}

/// An ICMP or ICMPv6 Echo message, returned by [`parse_echo`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echo<'a> {
    /// The source address of the IP packet.
    pub source: IpAddr,
    /// The destination address of the IP packet.
    pub destination: IpAddr,
    /// Whether this is a request or a reply.
    pub kind: EchoKind,
    /// The Identifier. A reply has the one of its request.
    pub identifier: u16,
    /// The Sequence Number. A reply has the one of its request.
    pub sequence: u16,
    /// The data. A reply has the data of its request.
    pub payload: &'a [u8],
}

fn echo(
    source: IpAddr,
    destination: IpAddr,
    kind: EchoKind,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let (source, destination) = match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => (source, destination),
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let message = EchoMessage::new(identifier, sequence, payload);
            let message = match kind {
                EchoKind::Request => Icmpv6Message::EchoRequest(message),
                EchoKind::Reply => Icmpv6Message::EchoReply(message),
            };
            return Icmpv6::new(source, destination, message).encode();
        }
        (source, destination) => {
            return Err(Error::AddressFamilies {
                source,
                destination,
            });
        }
    };
    let total_length = total_length(HEADER_LEN + ECHO_HEADER_LEN + payload.len())?;
    let mut bytes = header(source, destination, ICMP, total_length);
    let kind = match kind {
        EchoKind::Request => ECHO_REQUEST,
        EchoKind::Reply => ECHO_REPLY,
    };
    bytes.extend_from_slice(&[kind, 0, 0, 0]);
    bytes.extend_from_slice(&identifier.to_be_bytes());
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(payload);
    let icmp_checksum = checksum(&[&bytes[HEADER_LEN..]]);
    bytes[HEADER_LEN + 2..HEADER_LEN + 4].copy_from_slice(&icmp_checksum.to_be_bytes());
    Ok(bytes)
}

/// Builds a ping request.
///
/// Two IPv4 addresses give an ICMP message in an IPv4 packet. Two IPv6
/// addresses give an ICMPv6 message in an IPv6 packet.
///
/// # Errors
///
/// - [`Error::AddressFamilies`]: one address is IPv4 and the other is IPv6.
/// - [`Error::OutOfRange`]: the payload is too long for one IP packet.
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::icmp;
///
/// let request = icmp::echo_request("10.45.0.2".parse()?, "192.0.2.1".parse()?, 1, 1, b"ping")?;
/// assert_eq!(icmp::parse_echo(&request)?.payload, b"ping");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn echo_request(
    source: IpAddr,
    destination: IpAddr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    echo(
        source,
        destination,
        EchoKind::Request,
        identifier,
        sequence,
        payload,
    )
}

/// Parses a ping request or reply in an IPv4 or IPv6 packet.
///
/// # Errors
///
/// - [`Error::Truncated`] or [`Error::InvalidLength`]: the packet is
///   incomplete, or a length is wrong.
/// - [`Error::UnexpectedPacket`]: the packet is not an Echo message, or is an
///   IPv4 fragment.
/// - [`Error::InvalidChecksum`]: a checksum is wrong.
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::icmp;
/// use oxirush_gtp_u::ip::Expected;
/// use oxirush_gtp_u::{Error, Part};
///
/// let localhost = std::net::Ipv4Addr::LOCALHOST.into();
/// let mut request = icmp::echo_request(localhost, localhost, 1, 1, b"ping")?;
/// assert_eq!(icmp::parse_echo(&request)?.payload, b"ping");
///
/// // A changed octet fails the checksum
/// request[30] ^= 1;
/// let error = icmp::parse_echo(&request).unwrap_err();
/// assert!(matches!(error, Error::InvalidChecksum { what: Part::IcmpMessage, .. }));
///
/// // A UDP packet is not a ping
/// let (source, destination) = ("127.0.0.1:1".parse()?, "127.0.0.1:2".parse()?);
/// let udp = oxirush_gtp_u::ip::udp(source, destination, b"")?;
/// assert_eq!(icmp::parse_echo(&udp), Err(Error::UnexpectedPacket(Expected::Icmp)));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn parse_echo(bytes: &[u8]) -> Result<Echo<'_>, Error> {
    if bytes.first().is_some_and(|first| first >> 4 == 6) {
        return v6::parse_echo(bytes);
    }
    let packet = parse(bytes)?;
    if packet.protocol != ICMP {
        return Err(Error::UnexpectedPacket(Expected::Icmp));
    }
    let icmp = packet.payload;
    let Some(echo_header) = icmp.first_chunk::<ECHO_HEADER_LEN>() else {
        return Err(truncated(Part::IcmpMessage, ECHO_HEADER_LEN, icmp));
    };
    let kind = match echo_header[..2] {
        [ECHO_REQUEST, 0] => EchoKind::Request,
        [ECHO_REPLY, 0] => EchoKind::Reply,
        _ => return Err(Error::UnexpectedPacket(Expected::Echo)),
    };
    if checksum(&[icmp]) != 0 {
        return Err(Error::InvalidChecksum {
            what: Part::IcmpMessage,
            received: u16::from_be_bytes([echo_header[2], echo_header[3]]),
            computed: checksum(&[&icmp[..2], &icmp[4..]]),
        });
    }
    Ok(Echo {
        source: packet.source.into(),
        destination: packet.destination.into(),
        kind,
        identifier: u16::from_be_bytes([echo_header[4], echo_header[5]]),
        sequence: u16::from_be_bytes([echo_header[6], echo_header[7]]),
        payload: &icmp[ECHO_HEADER_LEN..],
    })
}

/// Builds the reply to a ping request.
///
/// Returns `None` if `request` is not a valid Echo Request.
pub fn reply_to(request: &[u8]) -> Option<Vec<u8>> {
    let echo = parse_echo(request)
        .ok()
        .filter(|echo| echo.kind == EchoKind::Request)?;
    self::echo(
        echo.destination,
        echo.source,
        EchoKind::Reply,
        echo.identifier,
        echo.sequence,
        echo.payload,
    )
    .ok()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn request(payload: &[u8]) -> Vec<u8> {
        let (source, destination) = (Ipv4Addr::new(10, 60, 0, 2), Ipv4Addr::new(192, 0, 2, 1));
        echo_request(source.into(), destination.into(), 0x1234, 7, payload).unwrap()
    }

    #[test]
    fn an_echo_request_has_its_reply() {
        crate::bounded(|| {
            let request = request(b"ping");
            let reply = reply_to(&request).unwrap();
            assert_eq!(reply[12..16], request[16..20]);
            assert_eq!(reply[16..20], request[12..16]);
            assert_eq!(reply[20..22], [ECHO_REPLY, 0]);
            assert_eq!(reply[24..], request[24..]);
            assert_eq!(checksum(&[&reply[..20]]), 0);
            assert_eq!(checksum(&[&reply[20..]]), 0);
            // A reply, a UDP packet, a cut or a corrupt request have none.
            assert_eq!(reply_to(&reply), None);
            let udp = crate::ip::udp(
                "10.60.0.2:1".parse().unwrap(),
                "192.0.2.1:2".parse().unwrap(),
                b"x",
            );
            assert_eq!(reply_to(&udp.unwrap()), None);
            assert_eq!(reply_to(&request[..27]), None);
            let mut corrupt = request.clone();
            corrupt[28] ^= 1;
            assert_eq!(reply_to(&corrupt), None);
            let mut code = request.clone();
            code[21] = 1;
            let sum = checksum(&[&code[20..22], &code[24..]]);
            code[22..24].copy_from_slice(&sum.to_be_bytes());
            assert_eq!(reply_to(&code), None);
        });
    }

    #[test]
    fn a_request_and_its_reply_read_as_they_were_written() {
        crate::bounded(|| {
            let (ue, server) = (Ipv4Addr::new(10, 60, 0, 2), Ipv4Addr::new(192, 0, 2, 1));
            // An odd payload: the ICMP checksum pads its last octet.
            let request = request(b"ping!");
            assert_eq!(request.len(), 20 + 8 + 5);
            let read = Echo {
                source: ue.into(),
                destination: server.into(),
                kind: EchoKind::Request,
                identifier: 0x1234,
                sequence: 7,
                payload: b"ping!",
            };
            assert_eq!(parse_echo(&request), Ok(read));
            let reply = reply_to(&request).unwrap();
            assert_eq!(
                parse_echo(&reply),
                Ok(Echo {
                    source: server.into(),
                    destination: ue.into(),
                    kind: EchoKind::Reply,
                    ..read
                })
            );
        });
    }

    #[test]
    fn what_is_no_echo_is_refused() {
        crate::bounded(|| {
            let request = request(b"ping");
            // The error has the checksum of the message and the one that its
            // octets give: that of a message made with them.
            let mut corrupt = request.clone();
            corrupt[31] ^= 1;
            let made = echo_request(
                Ipv4Addr::new(10, 60, 0, 2).into(),
                Ipv4Addr::new(192, 0, 2, 1).into(),
                0x1234,
                7,
                b"pinf",
            )
            .unwrap();
            let field = |packet: &[u8]| u16::from_be_bytes([packet[22], packet[23]]);
            assert_eq!(
                parse_echo(&corrupt),
                Err(Error::InvalidChecksum {
                    what: Part::IcmpMessage,
                    received: field(&request),
                    computed: field(&made),
                })
            );
            // An ICMP message shorter than the header of an Echo.
            let mut short = request[..27].to_vec();
            short[2..4].copy_from_slice(&27u16.to_be_bytes());
            short[10..12].fill(0);
            let sum = checksum(&[&short[..20]]);
            short[10..12].copy_from_slice(&sum.to_be_bytes());
            assert_eq!(
                parse_echo(&short),
                Err(Error::Truncated {
                    what: Part::IcmpMessage,
                    needed: 8,
                    available: 7,
                })
            );
            // Another type, or another code.
            let mut other = request.clone();
            other[20] = 3;
            assert_eq!(
                parse_echo(&other),
                Err(Error::UnexpectedPacket(Expected::Echo))
            );
            let mut code = request.clone();
            code[21] = 1;
            assert_eq!(
                parse_echo(&code),
                Err(Error::UnexpectedPacket(Expected::Echo))
            );
            // What the IPv4 header refuses is refused first.
            assert_eq!(
                parse_echo(&request[..19]),
                Err(Error::Truncated {
                    what: Part::Ipv4Header,
                    needed: 20,
                    available: 19,
                })
            );
        });
    }

    #[test]
    fn an_echo_longer_than_an_ipv4_packet_is_refused() {
        crate::bounded(|| {
            let localhost = Ipv4Addr::LOCALHOST.into();
            assert_eq!(
                echo_request(localhost, localhost, 0, 0, &[0; 65_536 - 28]),
                Err(Error::OutOfRange {
                    what: Part::Ipv4Packet,
                    value: 65_536,
                    max: 65_535,
                })
            );
            assert!(echo_request(localhost, localhost, 0, 0, &[0; 65_535 - 28]).is_ok());
        });
    }
}
