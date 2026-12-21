//! GTP-U information elements (TS 29.281 §8), the content of signalling
//! messages.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::truncated;
use crate::octets::Octets;
use crate::types::Teid;
use crate::{Cause, Error, ExtensionHeaderType, InformationElementType, Part};

/// A GTP-U information element (TS 29.281 §8).
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::InformationElement;
///
/// // An Error Indication names the G-PDU that caused it
/// let elements = [
///     InformationElement::TeidDataI(0x1001),
///     InformationElement::GtpUPeerAddress("127.0.0.10".parse().unwrap()),
/// ];
/// let octets = InformationElement::encode_all(&elements)?;
/// assert_eq!(InformationElement::decode_all(&octets)?, elements);
/// assert_eq!(
///     format!("{elements:?}"),
///     "[TeidDataI(0x00001001), GtpUPeerAddress(127.0.0.10)]"
/// );
/// # Ok::<(), oxirush_gtp_u::Error>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InformationElement {
    /// Cause (TS 29.060 §7.7.1): why a node refused a request.
    ///
    /// GTP-U uses it in the Echo Response to a malformed Echo Request.
    Cause(Cause),
    /// Recovery: a restart counter. GTP-U sends 0 and ignores the received
    /// value.
    Recovery(u8),
    /// Tunnel Endpoint Identifier Data I: the TEID of the G-PDU that caused an
    /// Error Indication.
    TeidDataI(u32),
    /// GTP-U Peer Address: the address that this G-PDU was sent to.
    GtpUPeerAddress(IpAddr),
    /// Extension Header Type List: the extension header types that a node
    /// supports.
    ///
    /// Encoding fails with more than 255 types.
    ExtensionHeaderTypeList(Vec<ExtensionHeaderType>),
    /// Private Extension: vendor-specific information.
    PrivateExtension {
        /// The Extension Identifier, a private enterprise number.
        identifier: u16,
        /// The Extension Value.
        value: Vec<u8>,
    },
    /// An information element of any other type, kept as received.
    ///
    /// A later version of the crate may add a variant for the type. Encoding it
    /// as `Other` then fails.
    Other {
        /// The type.
        kind: InformationElementType,
        /// The value. Types below 128 have a fixed length (TS 29.060 table 37).
        value: Vec<u8>,
    },
}

const CAUSE: u8 = InformationElementType::CAUSE.0;
const RECOVERY: u8 = InformationElementType::RECOVERY.0;
const TEID_DATA_I: u8 = InformationElementType::TEID_DATA_I.0;
const GTP_U_PEER_ADDRESS: u8 = InformationElementType::GTP_U_PEER_ADDRESS.0;
const EXTENSION_HEADER_TYPE_LIST: u8 = InformationElementType::EXTENSION_HEADER_TYPE_LIST.0;
const PRIVATE_EXTENSION: u8 = InformationElementType::PRIVATE_EXTENSION.0;

impl InformationElement {
    /// Returns the type of the element.
    pub fn kind(&self) -> InformationElementType {
        match self {
            InformationElement::Cause(_) => InformationElementType::CAUSE,
            InformationElement::Recovery(_) => InformationElementType::RECOVERY,
            InformationElement::TeidDataI(_) => InformationElementType::TEID_DATA_I,
            InformationElement::GtpUPeerAddress(_) => InformationElementType::GTP_U_PEER_ADDRESS,
            InformationElement::ExtensionHeaderTypeList(_) => {
                InformationElementType::EXTENSION_HEADER_TYPE_LIST
            }
            InformationElement::PrivateExtension { .. } => {
                InformationElementType::PRIVATE_EXTENSION
            }
            InformationElement::Other { kind, .. } => *kind,
        }
    }

    /// Decodes a sequence of information elements.
    ///
    /// [`Packet::information_elements`](crate::Packet::information_elements)
    /// calls this on the payload of a message.
    ///
    /// # Errors
    ///
    /// - [`Error::Truncated`]: the input ends inside an element.
    /// - [`Error::InvalidLength`]: an element has a wrong length.
    /// - [`Error::UnknownInformationElement`]: a type below 128 is unknown.
    pub fn decode_all(mut bytes: &[u8]) -> Result<Vec<Self>, Error> {
        let mut elements = Vec::new();
        while let Some((&kind, rest)) = bytes.split_first() {
            let (element, rest) = match kind {
                CAUSE => {
                    let (&cause, rest) = rest
                        .split_first()
                        .ok_or_else(|| truncated(Part::Cause, 2, bytes))?;
                    (InformationElement::Cause(Cause(cause)), rest)
                }
                RECOVERY => {
                    let (&counter, rest) = rest
                        .split_first()
                        .ok_or_else(|| truncated(Part::Recovery, 2, bytes))?;
                    (InformationElement::Recovery(counter), rest)
                }
                TEID_DATA_I => {
                    let (teid, rest) = rest
                        .split_first_chunk::<4>()
                        .ok_or_else(|| truncated(Part::TeidDataI, 5, bytes))?;
                    (
                        InformationElement::TeidDataI(u32::from_be_bytes(*teid)),
                        rest,
                    )
                }
                EXTENSION_HEADER_TYPE_LIST => {
                    let list = Part::ExtensionHeaderTypeList;
                    let (&length, rest) = rest
                        .split_first()
                        .ok_or_else(|| truncated(list, 2, bytes))?;
                    let length = usize::from(length);
                    let (types, rest) = rest
                        .split_at_checked(length)
                        .ok_or_else(|| truncated(list, 2 + length, bytes))?;
                    let types = types.iter().copied().map(ExtensionHeaderType).collect();
                    (InformationElement::ExtensionHeaderTypeList(types), rest)
                }
                128.. => {
                    let element = Part::InformationElement;
                    let (length, rest) = rest
                        .split_first_chunk::<2>()
                        .ok_or_else(|| truncated(element, 3, bytes))?;
                    let length = usize::from(u16::from_be_bytes(*length));
                    let (value, rest) = rest
                        .split_at_checked(length)
                        .ok_or_else(|| truncated(element, 3 + length, bytes))?;
                    (Self::decode_tlv(kind, value)?, rest)
                }
                _ => {
                    let length = tv_length(kind).ok_or(Error::UnknownInformationElement(
                        InformationElementType(kind),
                    ))?;
                    let (value, rest) = rest
                        .split_at_checked(length)
                        .ok_or_else(|| truncated(Part::InformationElement, 1 + length, bytes))?;
                    (
                        InformationElement::Other {
                            kind: InformationElementType(kind),
                            value: value.to_vec(),
                        },
                        rest,
                    )
                }
            };
            elements.push(element);
            bytes = rest;
        }
        Ok(elements)
    }

    fn decode_tlv(kind: u8, value: &[u8]) -> Result<Self, Error> {
        Ok(match kind {
            GTP_U_PEER_ADDRESS => InformationElement::GtpUPeerAddress(
                if let Ok(octets) = <[u8; 4]>::try_from(value) {
                    Ipv4Addr::from(octets).into()
                } else if let Ok(octets) = <[u8; 16]>::try_from(value) {
                    Ipv6Addr::from(octets).into()
                } else {
                    // An IPv4 address or an IPv6 one.
                    return Err(Error::InvalidLength {
                        what: Part::GtpUPeerAddress,
                        length: value.len(),
                        expected: if value.len() < 10 { 4 } else { 16 },
                    });
                },
            ),
            PRIVATE_EXTENSION => {
                let (identifier, value) =
                    value.split_first_chunk::<2>().ok_or(Error::InvalidLength {
                        what: Part::PrivateExtension,
                        length: value.len(),
                        expected: 2,
                    })?;
                InformationElement::PrivateExtension {
                    identifier: u16::from_be_bytes(*identifier),
                    value: value.to_vec(),
                }
            }
            _ => InformationElement::Other {
                kind: InformationElementType(kind),
                value: value.to_vec(),
            },
        })
    }

    /// Encodes a sequence of information elements in the given order.
    ///
    /// TS 29.281 §8.1 asks for ascending order of type. The crate does not sort
    /// them.
    ///
    /// # Errors
    ///
    /// - [`Error::OutOfRange`]: a value is too long.
    /// - [`Error::InvalidLength`]: an `Other` element of a type below 128 has a
    ///   wrong length.
    /// - [`Error::InvalidType`]: the type of an `Other` element is invalid or
    ///   has its own variant.
    pub fn encode_all(elements: &[Self]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        for element in elements {
            element.encode(&mut out)?;
        }
        Ok(out)
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.push(self.kind().0);
        match self {
            InformationElement::Cause(cause) => out.push(cause.0),
            InformationElement::Recovery(counter) => out.push(*counter),
            InformationElement::TeidDataI(teid) => out.extend_from_slice(&teid.to_be_bytes()),
            InformationElement::ExtensionHeaderTypeList(types) => {
                let length = u8::try_from(types.len()).map_err(|_| Error::OutOfRange {
                    what: Part::ExtensionHeaderTypeList,
                    value: types.len() as u64,
                    max: u64::from(u8::MAX),
                })?;
                out.push(length);
                out.extend(types.iter().map(|kind| kind.0));
            }
            InformationElement::GtpUPeerAddress(IpAddr::V4(address)) => {
                push_tlv(out, &[&address.octets()])?;
            }
            InformationElement::GtpUPeerAddress(IpAddr::V6(address)) => {
                push_tlv(out, &[&address.octets()])?;
            }
            InformationElement::PrivateExtension { identifier, value } => {
                push_tlv(out, &[&identifier.to_be_bytes(), value])?;
            }
            InformationElement::Other { kind, value } => {
                let refused = Error::InvalidType {
                    what: Part::InformationElement,
                    kind: kind.0,
                };
                match kind.0 {
                    CAUSE
                    | RECOVERY
                    | TEID_DATA_I
                    | GTP_U_PEER_ADDRESS
                    | EXTENSION_HEADER_TYPE_LIST
                    | PRIVATE_EXTENSION => return Err(refused),
                    128.. => push_tlv(out, &[value])?,
                    tv => {
                        let length = tv_length(tv).ok_or(refused)?;
                        if value.len() != length {
                            return Err(Error::InvalidLength {
                                what: Part::InformationElement,
                                length: value.len(),
                                expected: length,
                            });
                        }
                        out.extend_from_slice(value);
                    }
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for InformationElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InformationElement::Cause(cause) => f.debug_tuple("Cause").field(cause).finish(),
            InformationElement::Recovery(counter) => {
                f.debug_tuple("Recovery").field(counter).finish()
            }
            InformationElement::TeidDataI(teid) => {
                f.debug_tuple("TeidDataI").field(&Teid(*teid)).finish()
            }
            InformationElement::GtpUPeerAddress(address) => {
                f.debug_tuple("GtpUPeerAddress").field(address).finish()
            }
            InformationElement::ExtensionHeaderTypeList(types) => f
                .debug_tuple("ExtensionHeaderTypeList")
                .field(types)
                .finish(),
            InformationElement::PrivateExtension { identifier, value } => f
                .debug_struct("PrivateExtension")
                .field("identifier", identifier)
                .field("value", &Octets::borrowed(value))
                .finish(),
            InformationElement::Other { kind, value } => f
                .debug_struct("Other")
                .field("kind", kind)
                .field("value", &Octets::borrowed(value))
                .finish(),
        }
    }
}

// TS 29.060 V19.0.0 table 37.
fn tv_length(kind: u8) -> Option<usize> {
    match kind {
        1 | 8 | 11 | 13..=15 | 19..=21 | 23 | 24 | 29 => Some(1),
        2 => Some(8),
        3 => Some(6),
        4 | 5 | 16 | 17 | 127 => Some(4),
        9 => Some(28),
        12 => Some(3),
        18 => Some(5),
        22 => Some(9),
        25..=28 => Some(2),
        _ => None,
    }
}

// A length of two octets, then `parts`.
fn push_tlv(out: &mut Vec<u8>, parts: &[&[u8]]) -> Result<(), Error> {
    let length = parts.iter().map(|part| part.len()).sum::<usize>();
    let length = u16::try_from(length).map_err(|_| Error::OutOfRange {
        what: Part::InformationElement,
        value: length as u64,
        max: u64::from(u16::MAX),
    })?;
    out.extend_from_slice(&length.to_be_bytes());
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // 4 below 10 octets, 16 from 10 on.
    #[test]
    fn a_peer_address_of_another_length_is_refused_with_the_nearer_one() {
        for (length, expected) in [(0, 4), (5, 4), (9, 4), (10, 16), (15, 16), (17, 16)] {
            let mut bytes = vec![GTP_U_PEER_ADDRESS];
            bytes.extend_from_slice(&(length as u16).to_be_bytes());
            bytes.resize(3 + length, 0);
            assert_eq!(
                InformationElement::decode_all(&bytes),
                Err(Error::InvalidLength {
                    what: Part::GtpUPeerAddress,
                    length,
                    expected
                }),
                "{length} octets"
            );
        }
    }

    #[test]
    fn a_truncated_element_counts_its_octets_from_its_type() {
        // Cause, Recovery and TEID Data I, an Extension Header Type List and a
        // GTP-U Peer Address, the last two also cut before their length
        for (wire, what, needed) in [
            (&[1u8][..], Part::Cause, 2),
            (&[14], Part::Recovery, 2),
            (&[16, 0, 0], Part::TeidDataI, 5),
            (&[141], Part::ExtensionHeaderTypeList, 2),
            (&[141, 3, 0x85], Part::ExtensionHeaderTypeList, 5),
            (&[133, 0], Part::InformationElement, 3),
            (&[133, 0, 4, 10, 0], Part::InformationElement, 7),
        ] {
            // Another element in front does not count
            let wire = [&[14, 0], wire].concat();
            let available = wire.len() - 2;
            let error = InformationElement::decode_all(&wire).unwrap_err();
            assert_eq!(
                error,
                Error::Truncated {
                    what,
                    needed,
                    available
                }
            );
            assert_eq!(
                error.to_string(),
                format!("truncated {what}: expected {needed} octets, found {available}")
            );
        }
    }

    #[test]
    fn every_known_tv_ie_has_its_specified_length() {
        // TS 29.060 V19.0.0 table 37, excluding the separately typed
        // Cause (1), Recovery (14) and Tunnel Endpoint Identifier Data I (16).
        let types = [
            (2, 8),
            (3, 6),
            (4, 4),
            (5, 4),
            (8, 1),
            (9, 28),
            (11, 1),
            (12, 3),
            (13, 1),
            (15, 1),
            (17, 4),
            (18, 5),
            (19, 1),
            (20, 1),
            (21, 1),
            (22, 9),
            (23, 1),
            (24, 1),
            (25, 2),
            (26, 2),
            (27, 2),
            (28, 2),
            (29, 1),
            (127, 4),
        ];
        for (kind, length) in types {
            let element = InformationElement::Other {
                kind: InformationElementType(kind),
                value: vec![0xaa; length],
            };
            let mut wire = vec![kind];
            wire.extend_from_slice(&vec![0xaa; length]);
            assert_eq!(
                InformationElement::encode_all(std::slice::from_ref(&element)).unwrap(),
                wire
            );
            assert_eq!(
                InformationElement::decode_all(&wire).unwrap(),
                vec![element]
            );
            for cut in 1..wire.len() {
                assert_eq!(
                    InformationElement::decode_all(&wire[..cut]),
                    Err(Error::Truncated {
                        what: Part::InformationElement,
                        needed: 1 + length,
                        available: cut
                    })
                );
            }
            for wrong in [length - 1, length + 1] {
                assert_eq!(
                    InformationElement::encode_all(&[InformationElement::Other {
                        kind: InformationElementType(kind),
                        value: vec![0xaa; wrong]
                    }]),
                    Err(Error::InvalidLength {
                        what: Part::InformationElement,
                        length: wrong,
                        expected: length
                    }),
                );
            }
        }
        for kind in [0, 6, 7, 10, 30, 116, 117, 126, 255, 133, 141, 1, 14, 16] {
            assert_eq!(
                InformationElement::encode_all(&[InformationElement::Other {
                    kind: InformationElementType(kind),
                    value: vec![]
                }]),
                Err(Error::InvalidType {
                    what: Part::InformationElement,
                    kind
                }),
            );
        }
    }
}
