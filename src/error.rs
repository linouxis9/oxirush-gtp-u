use std::fmt;

use crate::ip::Expected;
use crate::{InformationElementType, MessageType};

/// An error from encoding or decoding a message or an inner IP packet.
///
/// It names the [`Part`] that is wrong, and holds the numbers that disagree. It
/// converts to an [`std::io::Error`] of kind
/// [`InvalidData`](std::io::ErrorKind::InvalidData).
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::{Error, Packet, Part};
///
/// // A G-PDU with one octet of payload and a Length field of nine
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
        /// The part that is incomplete.
        what: Part,
        /// The number of octets that the part needs, as far as they are known.
        ///
        /// Both numbers count from the start of the part.
        needed: usize,
        /// The number of octets that are there.
        available: usize,
    },
    /// `what` has a wrong length.
    InvalidLength {
        /// The part with the wrong length.
        what: Part,
        /// Its length in octets.
        ///
        /// For an extension header, this includes the length octet and the next
        /// type octet.
        length: usize,
        /// The length that it must have, or the nearest valid one.
        expected: usize,
    },
    /// The message is not GTP version 1, or it is GTP'. Holds the first octet.
    UnsupportedVersion(u8),
    /// A value does not fit its field.
    OutOfRange {
        /// The field, or the part whose length does not fit.
        what: Part,
        /// The value, or the length in octets.
        value: u64,
        /// The largest valid value.
        max: u64,
    },
    /// An `Other` value has a type that is invalid, or that has its own
    /// variant.
    InvalidType {
        /// The part that holds the `Other` value.
        what: Part,
        /// Its type.
        kind: u8,
    },
    /// A field needs another field that is absent.
    ///
    /// The Burst Size and the Time To Next Burst of
    /// [`DownlinkPduSessionInformation`](crate::DownlinkPduSessionInformation)
    /// need its PPI.
    Missing(Part),
    /// The New IE Flags of [`UnknownNewIes`](crate::UnknownNewIes) are
    /// inconsistent.
    Malformed(Part),
    /// The message has more than
    /// [`MAX_EXTENSION_HEADERS`](crate::MAX_EXTENSION_HEADERS) extension
    /// headers.
    TooManyExtensionHeaders {
        /// The limit.
        max: usize,
    },
    /// The buffer in front of the payload is too short for
    /// [`Packet::encode_header`](crate::Packet::encode_header).
    NoRoom {
        /// The length of the header.
        needed: usize,
        /// The length of the buffer.
        available: usize,
    },
    /// The type of an information element is unknown, so its length is unknown
    /// too.
    ///
    /// The rest of the message cannot be decoded.
    UnknownInformationElement(InformationElementType),
    /// The message is a G-PDU, which has no information elements.
    NoInformationElements(MessageType),
    /// The IP packet is not of the expected kind.
    UnexpectedPacket(Expected),
    /// The source and the destination have different IP versions.
    AddressFamilies {
        /// The source address.
        source: std::net::IpAddr,
        /// The destination address.
        destination: std::net::IpAddr,
    },
    /// A checksum does not match.
    InvalidChecksum {
        /// The part that the checksum covers.
        what: Part,
        /// The checksum in the packet.
        received: u16,
        /// The correct checksum.
        computed: u16,
    },
}

/// The part of a message that an [`Error`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Part {
    /// The mandatory header, 8 octets (TS 29.281 §5.1).
    Header,
    /// The message after its mandatory header.
    Message,
    /// The Length field of the header, 16 bits.
    Length,
    /// The Sequence Number, N-PDU Number and Next Extension Header Type.
    OptionalHeader,
    /// An extension header (TS 29.281 §5.2.1).
    ExtensionHeader,
    /// The UDP Port extension header.
    UdpPort,
    /// The PDCP PDU Number extension header.
    PdcpPduNumber,
    /// The Long PDCP PDU Number extension header, 18 bits.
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
    /// The header of an IPv4 packet.
    Ipv4Header,
    /// An IPv4 packet, up to its Total Length.
    Ipv4Packet,
    /// The header of a UDP datagram.
    UdpHeader,
    /// A UDP datagram, up to its Length.
    UdpDatagram,
    /// An ICMP message.
    IcmpMessage,
    /// The header of an IPv6 packet, 40 octets.
    Ipv6Header,
    /// An IPv6 packet, up to its Payload Length.
    Ipv6Packet,
    /// The Flow Label of an IPv6 header, 20 bits.
    FlowLabel,
    /// An ICMPv6 message.
    Icmpv6Message,
    /// An option of a Neighbor Discovery message (RFC 4861 §4.6).
    NdOption,
    /// The Reserved1 field of a Prefix Information option, 4 bits.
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
            Error::OutOfRange {
                what:
                    what @ (Part::ExtensionHeader
                    | Part::InformationElement
                    | Part::ExtensionHeaderTypeList
                    | Part::Ipv4Packet
                    | Part::Ipv6Packet
                    | Part::NdOption),
                value,
                max,
            } => write!(
                f,
                "invalid {what} length: expected at most {max} octets, found {value}"
            ),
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

/// Converts to an error of kind
/// [`InvalidData`](std::io::ErrorKind::InvalidData).
impl From<Error> for std::io::Error {
    fn from(error: Error) -> Self {
        Self::new(std::io::ErrorKind::InvalidData, error)
    }
}

pub(crate) fn truncated(what: Part, needed: usize, available: &[u8]) -> Error {
    Error::Truncated {
        what,
        needed,
        available: available.len(),
    }
}

// An extension header with `content` octets, against the nearest multiple of 4.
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
                crate::icmp::echo_request(
                    std::net::Ipv4Addr::LOCALHOST.into(),
                    std::net::Ipv4Addr::LOCALHOST.into(),
                    0,
                    0,
                    &[0; 70_000],
                )
                .unwrap_err(),
                "invalid IPv4 packet length: expected at most 65535 octets, found 70028",
            ),
            (
                crate::Packet::g_pdu(1, vec![0; 65_536])
                    .encode()
                    .unwrap_err(),
                "invalid GTP-U Length: expected at most 65535, found 65536",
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
