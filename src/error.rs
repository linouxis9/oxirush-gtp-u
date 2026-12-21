use std::fmt;

use crate::ip::Expected;
use crate::{InformationElementType, MessageType};

/// Why a GTP-U message, or an inner IP packet, cannot be decoded or encoded.
///
/// An error names the part of the message that is wrong and has the numbers
/// that disagree:
///
/// ```
/// use oxirush_gtp_u::{Error, Packet, Part};
///
/// // A G-PDU of one octet, whose Length field says nine
/// let error = Packet::decode(&[0x30, 0xff, 0, 9, 0x12, 0x34, 0x56, 0x78, 0x45]).unwrap_err();
/// assert_eq!(
///     error,
///     Error::Truncated { what: Part::Message, needed: 9, available: 1 }
/// );
/// assert_eq!(
///     error.to_string(),
///     "truncated GTP-U message: expected 9 octets after the header (Length field), found 1"
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ends inside `what`.
    Truncated {
        /// The part that is cut short.
        what: Part,
        /// The octets that it needs from where it starts, or that the field
        /// being read needs.
        needed: usize,
        /// The octets that are left there.
        available: usize,
    },
    /// `what` has a length that its content, its format or the input does
    /// not allow.
    InvalidLength {
        /// The part with that length.
        what: Part,
        /// The length that it has or states, in octets. That of an extension
        /// header counts its length and next type octets.
        length: usize,
        /// The length that it must have: the one that its content or the
        /// input gives, or the nearest one that its format allows.
        expected: usize,
    },
    /// The first octet is not that of a GTPv1-U message: version 1,
    /// protocol type GTP (not GTP').
    UnsupportedVersion(u8),
    /// `what` holds a value that its encoding cannot carry.
    OutOfRange {
        /// The field, or the part whose length is the value.
        what: Part,
        /// The value.
        value: u64,
        /// The largest value that the encoding carries.
        max: u64,
    },
    /// A value that is kept as octets (`Other`) has a type under which it
    /// cannot be kept: one that the format does not have, or one that has a
    /// variant of its own.
    InvalidType {
        /// What is kept as octets.
        what: Part,
        /// Its type.
        kind: u8,
    },
    /// A field is given without the one that says it is there: the Burst
    /// Size or the Time To Next Burst of DL PDU Session Information without
    /// its PPI, whose octet has their flags.
    Missing(Part),
    /// `what` is not as its format says: the New IE Flags of
    /// [`UnknownNewIes`](crate::UnknownNewIes).
    Malformed(Part),
    /// A chain of more extension headers than a message is decoded or
    /// encoded with ([`MAX_EXTENSION_HEADERS`](crate::MAX_EXTENSION_HEADERS)).
    TooManyExtensionHeaders {
        /// That limit.
        max: usize,
    },
    /// The room in front of a payload is shorter than the header that
    /// [`Packet::encode_header`](crate::Packet::encode_header) writes there.
    NoRoom {
        /// The length of the header.
        needed: usize,
        /// The octets of room.
        available: usize,
    },
    /// A TV information element of unknown type. Its length is not
    /// encoded, so the rest of the message cannot be parsed.
    UnknownInformationElement(InformationElementType),
    /// A message of this type has no information elements: a G-PDU
    /// carries a T-PDU, and nothing else (TS 29.281 §7.1).
    NoInformationElements(MessageType),
    /// An IP packet that is not what the helper handles.
    UnexpectedPacket(Expected),
    /// A packet is asked for from a source and to a destination of two
    /// families, IPv4 and IPv6.
    AddressFamilies {
        /// The source.
        source: std::net::IpAddr,
        /// The destination.
        destination: std::net::IpAddr,
    },
    /// A checksum does not match.
    InvalidChecksum {
        /// What the checksum covers.
        what: Part,
        /// The checksum in the packet.
        received: u16,
        /// The one that its octets give.
        computed: u16,
    },
}

/// The part of a message that an [`Error`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Part {
    /// The mandatory header, 8 octets (TS 29.281 §5.1).
    Header,
    /// The message after its mandatory header: what the Length field counts.
    Message,
    /// The Length field of the header, 16 bits.
    Length,
    /// The Sequence Number, N-PDU Number and Next Extension Header Type,
    /// which are present together.
    OptionalHeader,
    /// An extension header (TS 29.281 §5.2.1).
    ExtensionHeader,
    /// The UDP Port extension header.
    UdpPort,
    /// The PDCP PDU Number extension header.
    PdcpPduNumber,
    /// The Long PDCP PDU Number extension header, and its number of 18
    /// bits.
    LongPdcpPduNumber,
    /// The Service Class Indicator extension header.
    ServiceClassIndicator,
    /// The RAN Container extension header.
    RanContainer,
    /// The Xw RAN Container extension header.
    XwRanContainer,
    /// The NR RAN Container extension header.
    NrRanContainer,
    /// The PDU Set Information Container extension header.
    PduSetInformationContainer,
    /// The PDU Session Container (TS 38.415 §5.5.2).
    PduSessionContainer,
    /// The QoS Flow Identifier, 6 bits.
    Qfi,
    /// The Paging Policy Indicator, 3 bits.
    Ppi,
    /// The Burst Size, 24 bits.
    BurstSize,
    /// The DL QFI Sequence Number, 24 bits.
    DlQfiSequenceNumber,
    /// The UL QFI Sequence Number, 24 bits.
    UlQfiSequenceNumber,
    /// The New IE Flags of UL PDU Session Information.
    NewIeFlags,
    /// An information element (TS 29.281 §8).
    InformationElement,
    /// The Cause information element.
    Cause,
    /// The Recovery information element.
    Recovery,
    /// The Tunnel Endpoint Identifier Data I information element.
    TeidDataI,
    /// The GTP-U Peer Address information element.
    GtpUPeerAddress,
    /// The Extension Header Type List information element.
    ExtensionHeaderTypeList,
    /// The Private Extension information element.
    PrivateExtension,
    /// The header of an inner IPv4 packet.
    Ipv4Header,
    /// An inner IPv4 packet: what its Total Length counts.
    Ipv4Packet,
    /// The header of a UDP datagram.
    UdpHeader,
    /// A UDP datagram: what its Length counts.
    UdpDatagram,
    /// An ICMP message: what its IPv4 packet carries.
    IcmpMessage,
    /// The header of an IPv6 packet, 40 octets (RFC 8200 §3).
    Ipv6Header,
    /// An IPv6 packet: its header and what its Payload Length counts.
    Ipv6Packet,
    /// The Flow Label of an IPv6 header, 20 bits.
    FlowLabel,
    /// An ICMPv6 message: what its IPv6 packet carries (RFC 4443 §2.1).
    Icmpv6Message,
    /// An option of a Neighbor Discovery message (RFC 4861 §4.6).
    NdOption,
    /// The Reserved1 field of a Prefix Information option: 4 bits, since
    /// RFC 6275 §7.2 and RFC 9762 took two of the 6 of RFC 4861 §4.6.2.
    Reserved1,
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Part::Header => "GTP-U header",
            Part::Message => "GTP-U message",
            Part::Length => "GTP-U Length",
            Part::OptionalHeader => "GTP-U optional header",
            Part::ExtensionHeader => "extension header",
            Part::UdpPort => "UDP Port extension header",
            Part::PdcpPduNumber => "PDCP PDU Number extension header",
            Part::LongPdcpPduNumber => "Long PDCP PDU Number",
            Part::ServiceClassIndicator => "Service Class Indicator extension header",
            Part::RanContainer => "RAN Container",
            Part::XwRanContainer => "Xw RAN Container",
            Part::NrRanContainer => "NR RAN Container",
            Part::PduSetInformationContainer => "PDU Set Information Container",
            Part::PduSessionContainer => "PDU Session Container",
            Part::Qfi => "QFI",
            Part::Ppi => "PPI",
            Part::BurstSize => "Burst Size",
            Part::DlQfiSequenceNumber => "DL QFI Sequence Number",
            Part::UlQfiSequenceNumber => "UL QFI Sequence Number",
            Part::NewIeFlags => "New IE Flags",
            Part::InformationElement => "information element",
            Part::Cause => "Cause",
            Part::Recovery => "Recovery",
            Part::TeidDataI => "Tunnel Endpoint Identifier Data I",
            Part::GtpUPeerAddress => "GTP-U Peer Address",
            Part::ExtensionHeaderTypeList => "Extension Header Type List",
            Part::PrivateExtension => "Private Extension",
            Part::Ipv4Header => "IPv4 header",
            Part::Ipv4Packet => "IPv4 packet",
            Part::UdpHeader => "UDP header",
            Part::UdpDatagram => "UDP datagram",
            Part::IcmpMessage => "ICMP message",
            Part::Ipv6Header => "IPv6 header",
            Part::Ipv6Packet => "IPv6 packet",
            Part::FlowLabel => "Flow Label",
            Part::Icmpv6Message => "ICMPv6 message",
            Part::NdOption => "Neighbor Discovery option",
            Part::Reserved1 => "Reserved1 of a Prefix Information option",
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            // The two lengths of a message: the mistake of a vector written
            // by hand.
            Error::Truncated {
                what: Part::Message,
                needed,
                available,
            } => write!(
                f,
                "truncated GTP-U message: expected {needed} octets after the header (Length field), \
                 found {available}"
            ),
            Error::InvalidLength {
                what: Part::Message,
                length,
                expected,
            } => write!(
                f,
                "invalid GTP-U Length field: expected {expected}, found {length}"
            ),
            Error::Truncated {
                what,
                needed,
                available,
            } => write!(
                f,
                "truncated {what}: expected {needed} octets, found {available}"
            ),
            Error::InvalidLength {
                what,
                length,
                expected,
            } => write!(
                f,
                "invalid {what} length: expected {expected} octets, found {length}"
            ),
            Error::UnsupportedVersion(flags) => {
                write!(
                    f,
                    "invalid GTP-U header: expected a first octet of 0x30 to 0x3f, found {flags:#04x}"
                )
            }
            Error::OutOfRange { what, value, max } => {
                write!(f, "invalid {what}: expected at most {max}, found {value}")
            }
            Error::InvalidType { what, kind } => {
                write!(
                    f,
                    "invalid {what}: type {kind} ({kind:#04x}) is not allowed here"
                )
            }
            Error::Missing(what) => write!(f, "missing {what}"),
            Error::Malformed(what) => write!(f, "malformed {what}"),
            Error::TooManyExtensionHeaders { max } => {
                write!(f, "too many extension headers: expected at most {max}")
            }
            Error::NoRoom { needed, available } => write!(
                f,
                "no room for the GTP-U header: expected {needed} octets in front of the \
                 payload, found {available}"
            ),
            Error::UnknownInformationElement(kind) => {
                write!(f, "unknown TV information element type {}", kind.0)
            }
            Error::NoInformationElements(message) => {
                write!(f, "no information elements in a {message}")
            }
            Error::UnexpectedPacket(expected) => write!(f, "unexpected packet: {expected}"),
            Error::AddressFamilies {
                source,
                destination,
            } => write!(
                f,
                "invalid addresses: expected two of IPv4 or two of IPv6, found {source} and {destination}"
            ),
            Error::InvalidChecksum {
                what,
                received,
                computed,
            } => write!(
                f,
                "invalid {what} checksum: expected {computed:#06x}, found {received:#06x}"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// As [`InvalidData`](std::io::ErrorKind::InvalidData), so that `?` also
/// works on the codec's results where an endpoint's are returned.
impl From<Error> for std::io::Error {
    fn from(error: Error) -> Self {
        Self::new(std::io::ErrorKind::InvalidData, error)
    }
}

/// `what` ends before the `needed` octets that `available` should have.
pub(crate) fn truncated(what: Part, needed: usize, available: &[u8]) -> Error {
    Error::Truncated {
        what,
        needed,
        available: available.len(),
    }
}

/// The length, counted in octets, of an extension header whose content is
/// `content` octets long, and the nearest one that the format allows: a
/// multiple of 4.
pub(crate) fn header_length(what: Part, content: usize) -> Error {
    let length = content + 2;
    Error::InvalidLength {
        what,
        length,
        expected: length.next_multiple_of(4),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_io_error_keeps_the_codec_error() {
        let codec = Error::Truncated {
            what: Part::Header,
            needed: 8,
            available: 3,
        };
        let error = std::io::Error::from(codec.clone());
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            error.get_ref().and_then(|inner| inner.downcast_ref()),
            Some(&codec)
        );
    }

    #[test]
    fn an_error_says_its_part_and_its_numbers() {
        for (error, text) in [
            (
                Error::Truncated {
                    what: Part::ExtensionHeader,
                    needed: 8,
                    available: 5,
                },
                "truncated extension header: expected 8 octets, found 5",
            ),
            (
                Error::InvalidLength {
                    what: Part::UdpPort,
                    length: 8,
                    expected: 4,
                },
                "invalid UDP Port extension header length: expected 4 octets, found 8",
            ),
            (
                Error::UnsupportedVersion(0x50),
                "invalid GTP-U header: expected a first octet of 0x30 to 0x3f, found 0x50",
            ),
            // GTP' has version 1 too
            (
                crate::Packet::decode(&[0x20, 1, 0, 0, 0, 0, 0, 0]).unwrap_err(),
                "invalid GTP-U header: expected a first octet of 0x30 to 0x3f, found 0x20",
            ),
            (
                Error::OutOfRange {
                    what: Part::Qfi,
                    value: 64,
                    max: 63,
                },
                "invalid QFI: expected at most 63, found 64",
            ),
            (
                Error::InvalidType {
                    what: Part::ExtensionHeader,
                    kind: 0x85,
                },
                "invalid extension header: type 133 (0x85) is not allowed here",
            ),
            (Error::Missing(Part::Ppi), "missing PPI"),
            (Error::Malformed(Part::NewIeFlags), "malformed New IE Flags"),
            (
                Error::TooManyExtensionHeaders { max: 16 },
                "too many extension headers: expected at most 16",
            ),
            (
                Error::NoRoom {
                    needed: 16,
                    available: 8,
                },
                "no room for the GTP-U header: expected 16 octets in front of the payload, found 8",
            ),
            (
                Error::UnknownInformationElement(InformationElementType(6)),
                "unknown TV information element type 6",
            ),
            (
                Error::NoInformationElements(MessageType::G_PDU),
                "no information elements in a G-PDU",
            ),
            (
                Error::UnexpectedPacket(Expected::Udp),
                "unexpected packet: not UDP",
            ),
            (
                Error::UnexpectedPacket(Expected::HopLimit255),
                "unexpected packet: a Neighbor Discovery message with a Hop Limit other than 255",
            ),
            (
                Error::AddressFamilies {
                    source: "10.45.0.2".parse().unwrap(),
                    destination: "2001:db8::1".parse().unwrap(),
                },
                "invalid addresses: expected two of IPv4 or two of IPv6, found 10.45.0.2 and 2001:db8::1",
            ),
            (
                Error::InvalidChecksum {
                    what: Part::UdpDatagram,
                    received: 0x1234,
                    computed: 0x0abc,
                },
                "invalid UDP datagram checksum: expected 0x0abc, found 0x1234",
            ),
        ] {
            assert_eq!(error.to_string(), text);
        }
    }

    // None of these types has a variant of its own.
    #[test]
    fn a_type_that_is_not_allowed_is_named() {
        use crate::icmp::{Icmpv6, NdOption, RouterAdvertisement};
        use crate::{ExtensionHeader, ExtensionHeaderType, InformationElement, Packet};

        let mut packet = Packet::g_pdu(1, []);
        packet.extension_headers = vec![ExtensionHeader::Other {
            kind: ExtensionHeaderType(0),
            content: vec![0, 0].into(),
        }]
        .into();
        assert_eq!(
            packet.encode().unwrap_err().to_string(),
            "invalid extension header: type 0 (0x00) is not allowed here"
        );

        let element = InformationElement::Other {
            kind: InformationElementType(6),
            value: vec![],
        };
        assert_eq!(
            InformationElement::encode_all(&[element])
                .unwrap_err()
                .to_string(),
            "invalid information element: type 6 (0x06) is not allowed here"
        );

        // The MTU option has a field.
        let mut advertisement = RouterAdvertisement::default();
        advertisement.other_options.push(NdOption::new(5, &[0; 6]));
        let router = "fe80::1".parse().unwrap();
        let host = "fe80::2".parse().unwrap();
        assert_eq!(
            Icmpv6::new(router, host, advertisement)
                .encode()
                .unwrap_err()
                .to_string(),
            "invalid Neighbor Discovery option: type 5 (0x05) is not allowed here"
        );
    }
}
