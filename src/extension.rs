//! GTP-U extension headers (TS 29.281 §5.2) and the PDU Session Container
//! content (TS 38.415 §5.5.2).

use std::fmt;

use crate::error::{header_length, truncated};
use crate::octets::Octets;
use crate::psc::{DOWNLINK, UPLINK};
use crate::{Error, ExtensionHeaderType, MAX_EXTENSION_HEADERS, Part};

// Implemented by a buffer and by a counter, so one encoder writes a message and
// measures it.
pub(crate) trait EncodeBuffer {
    fn len(&self) -> usize;
    fn push(&mut self, byte: u8);
    fn extend_from_slice(&mut self, bytes: &[u8]);
    fn set(&mut self, index: usize, byte: u8);
}

impl EncodeBuffer for Vec<u8> {
    fn len(&self) -> usize {
        Vec::len(self)
    }
    fn push(&mut self, byte: u8) {
        Vec::push(self, byte);
    }
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        Vec::extend_from_slice(self, bytes);
    }
    fn set(&mut self, index: usize, byte: u8) {
        self[index] = byte;
    }
}

#[derive(Default)]
pub(crate) struct EncodedLength(pub(crate) usize);

impl EncodeBuffer for EncodedLength {
    fn len(&self) -> usize {
        self.0
    }
    fn push(&mut self, _: u8) {
        self.0 += 1;
    }
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.0 += bytes.len();
    }
    fn set(&mut self, _: usize, _: u8) {}
}

/// A GTP-U extension header (TS 29.281 V19.2.0 §5.2).
///
/// The headers of a decoded message borrow the datagram.
/// [`into_owned`](Self::into_owned) copies a header.
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::{ExtensionHeader, ExtensionHeaderType, Packet};
///
/// // A PDU Session Container, then a header of a type that the crate does not know
/// let mut packet = Packet::uplink(0x1234_5678, 9, vec![0x45]);
/// packet.extension_headers.push(ExtensionHeader::Other {
///     kind: ExtensionHeaderType(0x21),
///     content: vec![7, 0].into(),
/// });
/// let octets = packet.encode()?;
/// let decoded = Packet::decode(&octets)?;
/// let kinds: Vec<_> = decoded.extension_headers.iter().map(|header| header.kind()).collect();
/// assert_eq!(kinds, [ExtensionHeaderType::PDU_SESSION_CONTAINER, ExtensionHeaderType(0x21)]);
/// let other = decoded.extension_headers.get(1).ok_or("no second header")?;
/// assert!(!other.comprehension_required());
///
/// // `Debug` prints the octets of an unknown header
/// assert_eq!(
///     format!("{other:?}"),
///     "Other { kind: ExtensionHeaderType(0x21), content: 2 octets 0700 }"
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtensionHeader<'a> {
    /// UDP Port: the source port of the G-PDU that an Error Indication is
    /// about.
    UdpPort(u16),
    /// PDU Session Container: the QoS flow of a G-PDU in 5G.
    PduSessionContainer(PduSessionContainer<'a>),
    /// PDCP PDU Number (§5.2.2.2): the PDCP sequence number of a packet that is
    /// forwarded during a handover.
    ///
    /// LTE uses 15 bits and NR uses 12. The other bits are kept as received.
    PdcpPduNumber(u16),
    /// Long PDCP PDU Number (§5.2.2.2A): the same for a sequence number of 18
    /// bits.
    LongPdcpPduNumber {
        /// The PDCP sequence number, 18 bits.
        number: u32,
        /// Uses type 0x82 of earlier releases instead of 0x03.
        legacy_type: bool,
    },
    /// Service Class Indicator (§5.2.2.3), for GERAN.
    ///
    /// Values below 128 are specific to the operator.
    ServiceClassIndicator(u8),
    /// RAN Container (§5.2.2.4), used between eNBs.
    ///
    /// Holds a frame of TS 36.425 with its padding. The length plus 2 must be a
    /// multiple of 4.
    RanContainer(Octets<'a>),
    /// Xw RAN Container (§5.2.2.5), used between an eNB and a WLAN termination.
    ///
    /// Holds a frame of TS 36.465 with its padding. The length plus 2 must be a
    /// multiple of 4.
    XwRanContainer(Octets<'a>),
    /// NR RAN Container (§5.2.2.6), used on X2-U, Xn-U and F1-U.
    ///
    /// Holds a frame of TS 38.425 with its padding. The length plus 2 must be a
    /// multiple of 4.
    NrRanContainer(Octets<'a>),
    /// PDU Set Information Container (§5.2.2.8), used on N3, N9, Xn-U and F1-U.
    PduSetInformationContainer {
        /// A frame of TS 38.415 §6.5.2 with its padding. The length plus 2 must be
        /// a multiple of 4.
        content: Octets<'a>,
        /// Uses type 0x86 of earlier versions instead of 0x04.
        legacy_type: bool,
    },
    /// An extension header of any other type, kept as received.
    ///
    /// A later version of the crate may add a variant for the type. Encoding it
    /// as `Other` then fails.
    Other {
        /// The type. It must not be 0 or one of [`TYPES`](Self::TYPES).
        kind: ExtensionHeaderType,
        /// The content, without the length octet and the next type octet. The
        /// length plus 2 must be a multiple of 4.
        content: Octets<'a>,
    },
}

/// An [`ExtensionHeader`] that borrows nothing.
pub type OwnedExtensionHeader = ExtensionHeader<'static>;

const LONG_PDCP_PDU_NUMBER: u8 = ExtensionHeaderType::LONG_PDCP_PDU_NUMBER.0;
const PDU_SET_INFORMATION_CONTAINER: u8 = ExtensionHeaderType::PDU_SET_INFORMATION_CONTAINER.0;
const SERVICE_CLASS_INDICATOR: u8 = ExtensionHeaderType::SERVICE_CLASS_INDICATOR.0;
const UDP_PORT: u8 = ExtensionHeaderType::UDP_PORT.0;
const RAN_CONTAINER: u8 = ExtensionHeaderType::RAN_CONTAINER.0;
const LONG_PDCP_PDU_NUMBER_LEGACY: u8 = ExtensionHeaderType::LONG_PDCP_PDU_NUMBER_LEGACY.0;
const XW_RAN_CONTAINER: u8 = ExtensionHeaderType::XW_RAN_CONTAINER.0;
const NR_RAN_CONTAINER: u8 = ExtensionHeaderType::NR_RAN_CONTAINER.0;
pub(crate) const PDU_SESSION_CONTAINER: u8 = ExtensionHeaderType::PDU_SESSION_CONTAINER.0;
const PDU_SET_INFORMATION_CONTAINER_LEGACY: u8 =
    ExtensionHeaderType::PDU_SET_INFORMATION_CONTAINER_LEGACY.0;
const PDCP_PDU_NUMBER: u8 = ExtensionHeaderType::PDCP_PDU_NUMBER.0;

const U18: u32 = 0x3_ffff;

impl ExtensionHeader<'_> {
    /// The extension header types that have a variant.
    ///
    /// A later version may add types.
    pub const TYPES: &'static [ExtensionHeaderType] = &[
        ExtensionHeaderType::LONG_PDCP_PDU_NUMBER,
        ExtensionHeaderType::PDU_SET_INFORMATION_CONTAINER,
        ExtensionHeaderType::SERVICE_CLASS_INDICATOR,
        ExtensionHeaderType::UDP_PORT,
        ExtensionHeaderType::RAN_CONTAINER,
        ExtensionHeaderType::LONG_PDCP_PDU_NUMBER_LEGACY,
        ExtensionHeaderType::XW_RAN_CONTAINER,
        ExtensionHeaderType::NR_RAN_CONTAINER,
        ExtensionHeaderType::PDU_SESSION_CONTAINER,
        ExtensionHeaderType::PDU_SET_INFORMATION_CONTAINER_LEGACY,
        ExtensionHeaderType::PDCP_PDU_NUMBER,
    ];

    /// Returns the type of the header.
    pub fn kind(&self) -> ExtensionHeaderType {
        match self {
            ExtensionHeader::UdpPort(_) => ExtensionHeaderType::UDP_PORT,
            ExtensionHeader::PduSessionContainer(_) => ExtensionHeaderType::PDU_SESSION_CONTAINER,
            ExtensionHeader::PdcpPduNumber(_) => ExtensionHeaderType::PDCP_PDU_NUMBER,
            ExtensionHeader::LongPdcpPduNumber { legacy_type, .. } => match legacy_type {
                false => ExtensionHeaderType::LONG_PDCP_PDU_NUMBER,
                true => ExtensionHeaderType::LONG_PDCP_PDU_NUMBER_LEGACY,
            },
            ExtensionHeader::ServiceClassIndicator(_) => {
                ExtensionHeaderType::SERVICE_CLASS_INDICATOR
            }
            ExtensionHeader::RanContainer(_) => ExtensionHeaderType::RAN_CONTAINER,
            ExtensionHeader::XwRanContainer(_) => ExtensionHeaderType::XW_RAN_CONTAINER,
            ExtensionHeader::NrRanContainer(_) => ExtensionHeaderType::NR_RAN_CONTAINER,
            ExtensionHeader::PduSetInformationContainer { legacy_type, .. } => match legacy_type {
                false => ExtensionHeaderType::PDU_SET_INFORMATION_CONTAINER,
                true => ExtensionHeaderType::PDU_SET_INFORMATION_CONTAINER_LEGACY,
            },
            ExtensionHeader::Other { kind, .. } => *kind,
        }
    }

    /// Returns whether the endpoint of a tunnel that does not know this type must
    /// discard the message (TS 29.281 §5.2.1).
    pub fn comprehension_required(&self) -> bool {
        self.kind().comprehension_required()
    }

    /// Copies the header, so that it no longer borrows the datagram.
    pub fn into_owned(self) -> OwnedExtensionHeader {
        match self {
            ExtensionHeader::UdpPort(port) => ExtensionHeader::UdpPort(port),
            ExtensionHeader::PduSessionContainer(container) => {
                ExtensionHeader::PduSessionContainer(container.into_owned())
            }
            ExtensionHeader::PdcpPduNumber(number) => ExtensionHeader::PdcpPduNumber(number),
            ExtensionHeader::LongPdcpPduNumber {
                number,
                legacy_type,
            } => ExtensionHeader::LongPdcpPduNumber {
                number,
                legacy_type,
            },
            ExtensionHeader::ServiceClassIndicator(indicator) => {
                ExtensionHeader::ServiceClassIndicator(indicator)
            }
            ExtensionHeader::RanContainer(content) => {
                ExtensionHeader::RanContainer(content.into_owned())
            }
            ExtensionHeader::XwRanContainer(content) => {
                ExtensionHeader::XwRanContainer(content.into_owned())
            }
            ExtensionHeader::NrRanContainer(content) => {
                ExtensionHeader::NrRanContainer(content.into_owned())
            }
            ExtensionHeader::PduSetInformationContainer {
                content,
                legacy_type,
            } => ExtensionHeader::PduSetInformationContainer {
                content: content.into_owned(),
                legacy_type,
            },
            ExtensionHeader::Other { kind, content } => ExtensionHeader::Other {
                kind,
                content: content.into_owned(),
            },
        }
    }

    pub(crate) fn as_borrowed(&self) -> ExtensionHeader<'_> {
        match self {
            ExtensionHeader::UdpPort(port) => ExtensionHeader::UdpPort(*port),
            ExtensionHeader::PduSessionContainer(container) => {
                ExtensionHeader::PduSessionContainer(container.as_borrowed())
            }
            ExtensionHeader::PdcpPduNumber(number) => ExtensionHeader::PdcpPduNumber(*number),
            ExtensionHeader::LongPdcpPduNumber {
                number,
                legacy_type,
            } => ExtensionHeader::LongPdcpPduNumber {
                number: *number,
                legacy_type: *legacy_type,
            },
            ExtensionHeader::ServiceClassIndicator(indicator) => {
                ExtensionHeader::ServiceClassIndicator(*indicator)
            }
            ExtensionHeader::RanContainer(content) => {
                ExtensionHeader::RanContainer(content.reborrow())
            }
            ExtensionHeader::XwRanContainer(content) => {
                ExtensionHeader::XwRanContainer(content.reborrow())
            }
            ExtensionHeader::NrRanContainer(content) => {
                ExtensionHeader::NrRanContainer(content.reborrow())
            }
            ExtensionHeader::PduSetInformationContainer {
                content,
                legacy_type,
            } => ExtensionHeader::PduSetInformationContainer {
                content: content.reborrow(),
                legacy_type: *legacy_type,
            },
            ExtensionHeader::Other { kind, content } => ExtensionHeader::Other {
                kind: *kind,
                content: content.reborrow(),
            },
        }
    }

    // `next` is the type of the next header.
    pub(crate) fn encode(&self, next: u8, out: &mut impl EncodeBuffer) -> Result<(), Error> {
        let start = out.len();
        out.push(0); // length, set below
        match self {
            ExtensionHeader::UdpPort(port) => out.extend_from_slice(&port.to_be_bytes()),
            ExtensionHeader::PduSessionContainer(container) => container.encode(out)?,
            ExtensionHeader::PdcpPduNumber(number) => {
                out.extend_from_slice(&number.to_be_bytes());
            }
            ExtensionHeader::LongPdcpPduNumber { number, .. } => {
                check(Part::LongPdcpPduNumber, Some(*number), U18)?;
                out.extend_from_slice(&number.to_be_bytes()[1..]);
                out.extend_from_slice(&[0; 3]);
            }
            ExtensionHeader::ServiceClassIndicator(indicator) => {
                out.extend_from_slice(&[*indicator, 0]);
            }
            ExtensionHeader::RanContainer(content) => octets(Part::RanContainer, content, out)?,
            ExtensionHeader::XwRanContainer(content) => {
                octets(Part::XwRanContainer, content, out)?;
            }
            ExtensionHeader::NrRanContainer(content) => {
                octets(Part::NrRanContainer, content, out)?;
            }
            ExtensionHeader::PduSetInformationContainer { content, .. } => {
                octets(Part::PduSetInformationContainer, content, out)?;
            }
            ExtensionHeader::Other { kind, content } => {
                if kind.0 == 0 || Self::TYPES.contains(kind) {
                    return Err(Error::InvalidType {
                        what: Part::ExtensionHeader,
                        kind: kind.0,
                    });
                }
                octets(Part::ExtensionHeader, content, out)?;
            }
        }
        // Padding of the typed contents to a multiple of 4 octets.
        while !(out.len() - start + 1).is_multiple_of(4) {
            out.push(0);
        }
        out.push(next);
        // The length octet counts units of 4 octets.
        let octets = out.len() - start;
        let length = u8::try_from(octets / 4).map_err(|_| Error::OutOfRange {
            what: Part::ExtensionHeader,
            value: octets as u64,
            max: 4 * u64::from(u8::MAX),
        })?;
        out.set(start, length);
        Ok(())
    }
}

impl<'a> ExtensionHeader<'a> {
    pub(crate) fn decode(kind: u8, content: &'a [u8]) -> Result<Self, Error> {
        match kind {
            UDP_PORT => match *content {
                [high, low] => Ok(ExtensionHeader::UdpPort(u16::from_be_bytes([high, low]))),
                _ => Err(Error::InvalidLength {
                    what: Part::UdpPort,
                    length: content.len() + 2,
                    expected: 4,
                }),
            },
            PDU_SESSION_CONTAINER => {
                PduSessionContainer::decode(content).map(ExtensionHeader::PduSessionContainer)
            }
            PDCP_PDU_NUMBER => match *content {
                [high, low] => Ok(ExtensionHeader::PdcpPduNumber(u16::from_be_bytes([
                    high, low,
                ]))),
                _ => Err(fixed_length(Part::PdcpPduNumber, content, 4)),
            },
            LONG_PDCP_PDU_NUMBER | LONG_PDCP_PDU_NUMBER_LEGACY => match *content {
                // Six bits and three octets are spare.
                [high, middle, low, _, _, _] => Ok(ExtensionHeader::LongPdcpPduNumber {
                    number: u32::from_be_bytes([0, high, middle, low]) & U18,
                    legacy_type: kind == LONG_PDCP_PDU_NUMBER_LEGACY,
                }),
                _ => Err(fixed_length(Part::LongPdcpPduNumber, content, 8)),
            },
            SERVICE_CLASS_INDICATOR => match *content {
                [indicator, _spare] => Ok(ExtensionHeader::ServiceClassIndicator(indicator)),
                _ => Err(fixed_length(Part::ServiceClassIndicator, content, 4)),
            },
            RAN_CONTAINER => Ok(ExtensionHeader::RanContainer(content.into())),
            XW_RAN_CONTAINER => Ok(ExtensionHeader::XwRanContainer(content.into())),
            NR_RAN_CONTAINER => Ok(ExtensionHeader::NrRanContainer(content.into())),
            PDU_SET_INFORMATION_CONTAINER | PDU_SET_INFORMATION_CONTAINER_LEGACY => {
                Ok(ExtensionHeader::PduSetInformationContainer {
                    content: content.into(),
                    legacy_type: kind == PDU_SET_INFORMATION_CONTAINER_LEGACY,
                })
            }
            _ => Ok(ExtensionHeader::Other {
                kind: ExtensionHeaderType(kind),
                content: content.into(),
            }),
        }
    }
}

/// The extension headers of a message, in order.
///
/// The headers of a decoded message stay in the datagram until you read them.
/// [`to_mut`](Self::to_mut) decodes them into a list that you can change.
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::{ExtensionHeader, Packet, PduSessionContainer};
///
/// let mut packet = Packet::uplink(0x1001, 9, vec![0x45]);
/// packet.extension_headers.push(ExtensionHeader::UdpPort(2152));
/// let octets = packet.encode()?;
///
/// let decoded = Packet::decode(&octets)?;
/// assert_eq!(decoded.extension_headers.len(), 2);
/// assert_eq!(decoded.extension_headers.get(1), Some(ExtensionHeader::UdpPort(2152)));
/// assert_eq!(decoded.extension_headers, packet.extension_headers);
///
/// // Remove the last header
/// let mut changed = decoded;
/// changed.extension_headers.to_mut().pop();
/// assert_eq!(changed.extension_headers, [ExtensionHeader::PduSessionContainer(
///     PduSessionContainer::uplink(9),
/// )]);
/// # Ok::<(), oxirush_gtp_u::Error>(())
/// ```
#[derive(Clone)]
pub struct ExtensionHeaders<'a>(Chain<'a>);

/// [`ExtensionHeaders`] that borrow nothing.
pub type OwnedExtensionHeaders = ExtensionHeaders<'static>;

#[derive(Clone)]
enum Chain<'a> {
    // Headers of a datagram, already checked. `octets` starts at the length
    // octet of the first header, and `count` is at least 1.
    Read {
        first: u8,
        count: u8,
        octets: Octets<'a>,
    },
    // Headers added by the program.
    Listed(Vec<ExtensionHeader<'a>>),
}

impl<'a> ExtensionHeaders<'a> {
    /// Creates an empty list.
    #[inline]
    pub const fn new() -> Self {
        Self(Chain::Listed(Vec::new()))
    }

    // A PDU Session Container with a QFI and nothing else, from a static table,
    // so that nothing is allocated. `None` for a QFI above 63.
    #[inline]
    pub(crate) fn container(pdu_type: u8, qfi: u8) -> Option<Self> {
        let octets = CONTAINERS
            .get(usize::from(pdu_type))?
            .get(usize::from(qfi))?;
        Some(Self(Chain::Read {
            first: PDU_SESSION_CONTAINER,
            count: 1,
            octets: Octets::borrowed(octets),
        }))
    }

    // Returns the headers and the octets after them. `first` is the type of the
    // first header.
    #[inline]
    pub(crate) fn decode(first: u8, octets: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        if first == 0 {
            return Ok((Self::new(), octets));
        }
        Self::read(first, octets)
    }

    fn read(first: u8, octets: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        // The most common chain: one container without optional fields.
        if first == PDU_SESSION_CONTAINER
            && let Some((header @ &[1, flags, octet, 0], payload)) = octets.split_first_chunk::<4>()
            && crate::psc::short(flags, octet)
        {
            let chain = Chain::Read {
                first,
                count: 1,
                octets: Octets::borrowed(header),
            };
            return Ok((Self(chain), payload));
        }
        Self::read_each(first, octets)
    }

    // Any other chain, one header at a time.
    #[inline(never)]
    fn read_each(first: u8, octets: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let (mut next, mut rest, mut count) = (first, octets, 0);
        while next != 0 {
            if usize::from(count) == MAX_EXTENSION_HEADERS {
                return Err(TOO_MANY);
            }
            let (content, following, after) = split(rest)?;
            ExtensionHeader::decode(next, content)?;
            (next, rest, count) = (following, after, count + 1);
        }
        let octets = &octets[..octets.len() - rest.len()];
        let chain = Chain::Read {
            first,
            count,
            octets: octets.into(),
        };
        Ok((Self(chain), rest))
    }

    // TS 29.281 §5.2.1, Figure 5.2.1-2. A relay removes 01 headers.
    // Edit the checked chain directly to keep even spare bits and padding
    // in the other headers. Only a removal needs a copy.
    #[cfg(feature = "endpoint")]
    pub(crate) fn retain_for_relay(&mut self) {
        let local = |kind: u8| kind >> 6 == 0b01;
        let Chain::Read {
            first,
            count,
            octets,
        } = &mut self.0
        else {
            self.to_mut().retain(|header| !local(header.kind().0));
            return;
        };
        let mut kind = *first;
        let mut start = 0;
        while kind != 0 {
            let end = start + usize::from(octets[start]) * 4;
            let next = octets[end - 1];
            if local(kind) {
                if start == 0 {
                    *first = next;
                } else {
                    octets[start - 1] = next;
                }
                octets.copy_within(end.., start);
                octets.truncate(octets.len() - (end - start));
                *count -= 1;
            } else {
                start = end;
            }
            kind = next;
        }
        if *count == 0 {
            *self = Self::new();
        }
    }

    /// Returns the number of headers.
    #[inline]
    pub fn len(&self) -> usize {
        match &self.0 {
            Chain::Read { count, .. } => usize::from(*count),
            Chain::Listed(headers) => headers.len(),
        }
    }

    /// Returns `true` if there are no headers.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns an iterator over the headers.
    pub fn iter(&self) -> ExtensionHeadersIter<'_> {
        match &self.0 {
            Chain::Read { first, octets, .. } => ExtensionHeadersIter(Walk::Read {
                next: *first,
                rest: octets,
            }),
            Chain::Listed(headers) => ExtensionHeadersIter(Walk::Listed(headers.iter())),
        }
    }

    /// Returns the first header, if there is one.
    pub fn first(&self) -> Option<ExtensionHeader<'_>> {
        self.iter().next()
    }

    /// Returns the header at `index`, if there is one.
    pub fn get(&self, index: usize) -> Option<ExtensionHeader<'_>> {
        self.iter().nth(index)
    }

    /// Adds a header after the others.
    pub fn push(&mut self, header: ExtensionHeader<'a>) {
        self.to_mut().push(header);
    }

    /// Returns the headers as a list to change.
    ///
    /// The headers of a decoded message are decoded into the list first.
    pub fn to_mut(&mut self) -> &mut Vec<ExtensionHeader<'a>> {
        if let Chain::Read { first, octets, .. } = &self.0 {
            let listed = match octets.as_borrowed() {
                Some(octets) => Walk::read(*first, octets).collect(),
                None => (Walk::read(*first, octets))
                    .map(ExtensionHeader::into_owned)
                    .collect(),
            };
            self.0 = Chain::Listed(listed);
        }
        match &mut self.0 {
            Chain::Listed(headers) => headers,
            Chain::Read { .. } => unreachable!("read headers became a list above"),
        }
    }

    /// Copies the headers, so that they no longer borrow the datagram.
    pub fn into_owned(self) -> OwnedExtensionHeaders {
        ExtensionHeaders(match self.0 {
            Chain::Read {
                first,
                count,
                octets,
            } => Chain::Read {
                first,
                count,
                octets: match table_container(first, count, &octets) {
                    Some(container) => Octets::borrowed(container),
                    None => octets.into_owned(),
                },
            },
            Chain::Listed(headers) => Chain::Listed(
                headers
                    .into_iter()
                    .map(ExtensionHeader::into_owned)
                    .collect(),
            ),
        })
    }

    pub(crate) fn pdu_session_container(&self) -> Option<PduSessionContainer<'_>> {
        match &self.0 {
            Chain::Read { first, octets, .. } => {
                let content = container_octets(*first, octets)?;
                Some(PduSessionContainer::decode(content).expect(CHECKED))
            }
            Chain::Listed(headers) => headers.iter().find_map(|header| match header {
                ExtensionHeader::PduSessionContainer(container) => Some(container.as_borrowed()),
                _ => None,
            }),
        }
    }

    // The QFI has the same place in downlink and uplink information (TS 38.415
    // §5.5.2.1, §5.5.2.2).
    #[inline]
    pub(crate) fn qfi(&self) -> Option<u8> {
        match &self.0 {
            Chain::Read { first, octets, .. } => {
                // Behind the length of the first header, if that is the one
                let content = match *first {
                    PDU_SESSION_CONTAINER => &octets[1..],
                    first => container_octets(first, octets)?,
                };
                // PDU Type 0 or 1, whose two octets the decoder read
                (content[0] >> 4 <= 1).then(|| content[1] & 0x3f)
            }
            Chain::Listed(_) => self.pdu_session_container()?.qfi(),
        }
    }

    // The Next Extension Header Type of the message's header: 0 for no header.
    #[inline]
    pub(crate) fn first_kind(&self) -> u8 {
        match &self.0 {
            Chain::Read { first, .. } => *first,
            Chain::Listed(headers) => headers.first().map_or(0, |header| header.kind().0),
        }
    }

    // The octets of a chain that is one short PDU Session Container.
    #[inline]
    pub(crate) fn container_alone(&self) -> Option<&[u8; 4]> {
        match &self.0 {
            Chain::Read {
                first: PDU_SESSION_CONTAINER,
                octets,
                ..
            } => octets.as_slice().try_into().ok(),
            _ => None,
        }
    }

    // Runs every check that `encode` needs.
    #[inline]
    pub(crate) fn encoded_len(&self) -> Result<usize, Error> {
        match &self.0 {
            Chain::Read { octets, .. } => Ok(octets.len()),
            Chain::Listed(headers) if headers.is_empty() => Ok(0),
            Chain::Listed(headers) => listed_len(headers),
        }
    }

    #[inline]
    pub(crate) fn encode(&self, out: &mut impl EncodeBuffer) -> Result<(), Error> {
        match &self.0 {
            Chain::Read { octets, .. } => out.extend_from_slice(octets),
            Chain::Listed(headers) if headers.is_empty() => {}
            Chain::Listed(headers) => encode_listed(headers, out)?,
        }
        Ok(())
    }
}

#[inline(never)]
fn listed_len(headers: &[ExtensionHeader<'_>]) -> Result<usize, Error> {
    let mut length = EncodedLength::default();
    encode_listed(headers, &mut length)?;
    Ok(length.0)
}

fn encode_listed(
    headers: &[ExtensionHeader<'_>],
    out: &mut impl EncodeBuffer,
) -> Result<(), Error> {
    if headers.len() > MAX_EXTENSION_HEADERS {
        return Err(TOO_MANY);
    }
    for (index, header) in headers.iter().enumerate() {
        let next = headers.get(index + 1).map_or(0, |next| next.kind().0);
        header.encode(next, out)?;
    }
    Ok(())
}

// The short container of each PDU type and QFI: length, PDU type, QFI, no next
// header.
static CONTAINERS: [[[u8; 4]; 64]; 2] = {
    let mut containers = [[[0; 4]; 64]; 2];
    let mut pdu_type = 0;
    while pdu_type < 2 {
        let mut qfi = 0;
        while qfi < 64 {
            containers[pdu_type][qfi] = [1, (pdu_type as u8) << 4, qfi as u8, 0];
            qfi += 1;
        }
        pdu_type += 1;
    }
    containers
};

// The entry of `CONTAINERS` with these octets, so that an owned message needs
// no copy.
fn table_container(first: u8, count: u8, octets: &[u8]) -> Option<&'static [u8]> {
    if first != PDU_SESSION_CONTAINER || count != 1 || octets.len() != 4 {
        return None;
    }
    let container = CONTAINERS
        .get(usize::from(octets[1] >> 4))?
        .get(usize::from(octets[2]))?;
    (container[..] == *octets).then_some(&container[..])
}

fn container_octets(first: u8, octets: &[u8]) -> Option<&[u8]> {
    let (mut next, mut rest) = (first, octets);
    while next != 0 {
        let (content, following, after) = split(rest).expect(CHECKED);
        if next == PDU_SESSION_CONTAINER {
            return Some(content);
        }
        (next, rest) = (following, after);
    }
    None
}

const CHECKED: &str = "the decoder checked the extension headers";

const TOO_MANY: Error = Error::TooManyExtensionHeaders {
    max: MAX_EXTENSION_HEADERS,
};

// Splits the first header off `rest`: its content, the type of the next header,
// and the octets after it.
pub(crate) fn split(rest: &[u8]) -> Result<(&[u8], u8, &[u8]), Error> {
    let Some(&units) = rest.first() else {
        return Err(truncated(Part::ExtensionHeader, 4, rest));
    };
    let size = usize::from(units) * 4;
    if size == 0 {
        return Err(Error::InvalidLength {
            what: Part::ExtensionHeader,
            length: 0,
            expected: 4,
        });
    }
    let Some((header, after)) = rest.split_at_checked(size) else {
        return Err(truncated(Part::ExtensionHeader, size, rest));
    };
    Ok((&header[1..size - 1], header[size - 1], after))
}

impl Default for ExtensionHeaders<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for ExtensionHeaders<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl Eq for ExtensionHeaders<'_> {}

impl PartialEq<[ExtensionHeader<'_>]> for ExtensionHeaders<'_> {
    fn eq(&self, other: &[ExtensionHeader<'_>]) -> bool {
        self.len() == other.len()
            && self
                .iter()
                .zip(other)
                .all(|(header, other)| header == *other)
    }
}

impl<const N: usize> PartialEq<[ExtensionHeader<'_>; N]> for ExtensionHeaders<'_> {
    fn eq(&self, other: &[ExtensionHeader<'_>; N]) -> bool {
        *self == other[..]
    }
}

impl PartialEq<Vec<ExtensionHeader<'_>>> for ExtensionHeaders<'_> {
    fn eq(&self, other: &Vec<ExtensionHeader<'_>>) -> bool {
        *self == other[..]
    }
}

impl fmt::Debug for ExtensionHeaders<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> From<Vec<ExtensionHeader<'a>>> for ExtensionHeaders<'a> {
    fn from(headers: Vec<ExtensionHeader<'a>>) -> Self {
        Self(Chain::Listed(headers))
    }
}

impl<'a> FromIterator<ExtensionHeader<'a>> for ExtensionHeaders<'a> {
    fn from_iter<I: IntoIterator<Item = ExtensionHeader<'a>>>(headers: I) -> Self {
        Self(Chain::Listed(headers.into_iter().collect()))
    }
}

impl<'a> Extend<ExtensionHeader<'a>> for ExtensionHeaders<'a> {
    fn extend<I: IntoIterator<Item = ExtensionHeader<'a>>>(&mut self, headers: I) {
        self.to_mut().extend(headers);
    }
}

impl<'s> IntoIterator for &'s ExtensionHeaders<'_> {
    type Item = ExtensionHeader<'s>;
    type IntoIter = ExtensionHeadersIter<'s>;

    fn into_iter(self) -> ExtensionHeadersIter<'s> {
        self.iter()
    }
}

/// An iterator over [`ExtensionHeaders`], returned by
/// [`ExtensionHeaders::iter`].
#[derive(Clone)]
pub struct ExtensionHeadersIter<'s>(Walk<'s>);

#[derive(Clone)]
enum Walk<'s> {
    Read { next: u8, rest: &'s [u8] },
    Listed(std::slice::Iter<'s, ExtensionHeader<'s>>),
}

impl<'s> Walk<'s> {
    fn read(first: u8, octets: &'s [u8]) -> Self {
        Walk::Read {
            next: first,
            rest: octets,
        }
    }
}

impl<'s> Iterator for Walk<'s> {
    type Item = ExtensionHeader<'s>;

    fn next(&mut self) -> Option<ExtensionHeader<'s>> {
        match self {
            Walk::Read { next, rest } => {
                if *next == 0 {
                    return None;
                }
                let (content, following, after) = split(rest).expect(CHECKED);
                let header = ExtensionHeader::decode(*next, content).expect(CHECKED);
                (*next, *rest) = (following, after);
                Some(header)
            }
            Walk::Listed(headers) => headers.next().map(ExtensionHeader::as_borrowed),
        }
    }
}

impl<'s> Iterator for ExtensionHeadersIter<'s> {
    type Item = ExtensionHeader<'s>;

    fn next(&mut self) -> Option<ExtensionHeader<'s>> {
        self.0.next()
    }
}

fn fixed_length(what: Part, content: &[u8], expected: usize) -> Error {
    Error::InvalidLength {
        what,
        length: content.len() + 2,
        expected,
    }
}

// Content kept as octets already has its padding.
fn octets(what: Part, content: &[u8], out: &mut impl EncodeBuffer) -> Result<(), Error> {
    if !(content.len() + 2).is_multiple_of(4) {
        return Err(header_length(what, content.len()));
    }
    out.extend_from_slice(content);
    Ok(())
}

/// The content of a PDU Session Container (TS 38.415 V19.1.0 §5.5.2).
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::{DownlinkPduSessionInformation, Packet, PduSessionContainer};
///
/// // Downlink information with the Reflective QoS Indicator
/// let mut information = DownlinkPduSessionInformation::new(9);
/// information.rqi = true;
/// let packet = Packet::g_pdu(0x2001, vec![0x45])
///     .with_pdu_session_container(PduSessionContainer::Downlink(information));
/// let octets = packet.encode()?;
/// let decoded = Packet::decode(&octets)?;
/// let Some(PduSessionContainer::Downlink(read)) = decoded.pdu_session_container() else {
///     return Err("expected downlink information".into());
/// };
/// assert_eq!((read.qfi, read.rqi), (9, true));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PduSessionContainer<'a> {
    /// DL PDU Session Information (PDU type 0).
    Downlink(DownlinkPduSessionInformation),
    /// UL PDU Session Information (PDU type 1).
    Uplink(UplinkPduSessionInformation<'a>),
    /// Any other PDU type, kept as received.
    ///
    /// Holds the content from the PDU type octet to the padding. The length
    /// plus 2 must be a multiple of 4.
    Other(Octets<'a>),
}

/// A [`PduSessionContainer`] that borrows nothing.
pub type OwnedPduSessionContainer = PduSessionContainer<'static>;

impl PduSessionContainer<'_> {
    /// Creates downlink information of QoS flow `qfi` (0 to 63).
    pub fn downlink(qfi: u8) -> Self {
        PduSessionContainer::Downlink(DownlinkPduSessionInformation::new(qfi))
    }

    /// Creates uplink information of QoS flow `qfi` (0 to 63).
    pub fn uplink(qfi: u8) -> Self {
        PduSessionContainer::Uplink(UplinkPduSessionInformation::new(qfi))
    }

    /// Returns the QoS flow, or `None` if the PDU type is unknown.
    pub fn qfi(&self) -> Option<u8> {
        match self {
            PduSessionContainer::Downlink(information) => Some(information.qfi),
            PduSessionContainer::Uplink(information) => Some(information.qfi),
            PduSessionContainer::Other(_) => None,
        }
    }

    /// Changes the QoS flow, and returns the former one.
    ///
    /// Returns `None` and changes nothing if the PDU type is unknown. Encoding
    /// fails if `qfi` is above 63.
    pub fn set_qfi(&mut self, qfi: u8) -> Option<u8> {
        match self {
            PduSessionContainer::Downlink(information) => {
                Some(std::mem::replace(&mut information.qfi, qfi))
            }
            PduSessionContainer::Uplink(information) => {
                Some(std::mem::replace(&mut information.qfi, qfi))
            }
            PduSessionContainer::Other(_) => None,
        }
    }

    /// Copies the container, so that it no longer borrows the datagram.
    pub fn into_owned(self) -> OwnedPduSessionContainer {
        match self {
            PduSessionContainer::Downlink(information) => {
                PduSessionContainer::Downlink(information)
            }
            PduSessionContainer::Uplink(information) => {
                PduSessionContainer::Uplink(information.into_owned())
            }
            PduSessionContainer::Other(content) => PduSessionContainer::Other(content.into_owned()),
        }
    }

    fn as_borrowed(&self) -> PduSessionContainer<'_> {
        match self {
            PduSessionContainer::Downlink(information) => {
                PduSessionContainer::Downlink(information.clone())
            }
            PduSessionContainer::Uplink(information) => {
                PduSessionContainer::Uplink(information.as_borrowed())
            }
            PduSessionContainer::Other(content) => PduSessionContainer::Other(content.reborrow()),
        }
    }

    fn encode(&self, out: &mut impl EncodeBuffer) -> Result<(), Error> {
        match self {
            PduSessionContainer::Downlink(information) => information.encode(out),
            PduSessionContainer::Uplink(information) => information.encode(out),
            PduSessionContainer::Other(content) => match content.first() {
                Some(first) if (content.len() + 2).is_multiple_of(4) => {
                    if first >> 4 <= 1 {
                        return Err(Error::InvalidType {
                            what: Part::PduSessionContainer,
                            kind: first >> 4,
                        });
                    }
                    out.extend_from_slice(content);
                    Ok(())
                }
                // No content is a container of 2 octets, where the least is 4.
                _ => Err(header_length(Part::PduSessionContainer, content.len())),
            },
        }
    }
}

impl<'a> PduSessionContainer<'a> {
    pub(crate) fn decode(content: &'a [u8]) -> Result<Self, Error> {
        let Some(first) = content.first() else {
            return Err(truncated(Part::PduSessionContainer, 2, content));
        };
        match first >> 4 {
            DOWNLINK => {
                DownlinkPduSessionInformation::decode(content).map(PduSessionContainer::Downlink)
            }
            UPLINK => UplinkPduSessionInformation::decode(content).map(PduSessionContainer::Uplink),
            _ => Ok(PduSessionContainer::Other(content.into())),
        }
    }
}

/// DL PDU Session Information (TS 38.415 §5.5.2.1).
///
/// Encoding fails if a value does not fit its field. Time stamps are 64-bit NTP
/// timestamps.
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::{DownlinkPduSessionInformation, Packet, PduSessionContainer};
///
/// let mut information = DownlinkPduSessionInformation::new(9);
/// information.rqi = true;
/// information.dl_qfi_sequence_number = Some(1);
/// let downlink = Packet::g_pdu(0x9abc_def0, b"an IP packet")
///     .with_pdu_session_container(PduSessionContainer::Downlink(information.clone()));
///
/// let octets = downlink.encode()?;
/// let decoded = Packet::decode(&octets)?;
/// let container = decoded.pdu_session_container();
/// assert_eq!(container, Some(PduSessionContainer::Downlink(information)));
/// # Ok::<(), oxirush_gtp_u::Error>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DownlinkPduSessionInformation {
    /// The QoS Flow Identifier, 0 to 63.
    pub qfi: u8,
    /// The Reflective QoS Indicator.
    pub rqi: bool,
    /// The Paging Policy Indicator, 0 to 7.
    pub ppi: Option<u8>,
    /// The DL Sending Time Stamp.
    pub dl_sending_time_stamp: Option<u64>,
    /// The DL QFI Sequence Number, 24 bits.
    pub dl_qfi_sequence_number: Option<u32>,
    /// The DL MBS QFI Sequence Number.
    pub dl_mbs_qfi_sequence_number: Option<u32>,
    /// The Burst Size, 24 bits. It needs `ppi`.
    pub burst_size: Option<u32>,
    /// The Time To Next Burst, in tenths of a millisecond. It needs `ppi`.
    pub time_to_next_burst: Option<u16>,
}

impl DownlinkPduSessionInformation {
    /// Creates information of QoS flow `qfi` (0 to 63), without optional
    /// fields.
    pub fn new(qfi: u8) -> Self {
        Self {
            qfi,
            ..Self::default()
        }
    }

    fn decode(content: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(content);
        let flags = reader.u8()?;
        let octet = reader.u8()?;
        let ppi_octet = if octet & 0x80 != 0 {
            Some(reader.u8()?)
        } else {
            None
        };
        let dl_sending_time_stamp = reader.u64_if(flags & 0x08 != 0)?;
        let dl_qfi_sequence_number = reader.u24_if(flags & 0x04 != 0)?;
        let dl_mbs_qfi_sequence_number = reader.u32_if(flags & 0x02 != 0)?;
        let burst_size = reader.u24_if(ppi_octet.is_some_and(|ppi| ppi & 0x02 != 0))?;
        let time_to_next_burst = reader.u16_if(ppi_octet.is_some_and(|ppi| ppi & 0x01 != 0))?;
        // What follows the present fields is padding.
        Ok(Self {
            qfi: octet & 0x3f,
            rqi: octet & 0x40 != 0,
            ppi: ppi_octet.map(|ppi| ppi >> 5),
            dl_sending_time_stamp,
            dl_qfi_sequence_number,
            dl_mbs_qfi_sequence_number,
            burst_size,
            time_to_next_burst,
        })
    }

    fn encode(&self, out: &mut impl EncodeBuffer) -> Result<(), Error> {
        check_qfi(self.qfi)?;
        check(Part::Ppi, self.ppi.map(u32::from), 7)?;
        check(Part::DlQfiSequenceNumber, self.dl_qfi_sequence_number, U24)?;
        check(Part::BurstSize, self.burst_size, U24)?;
        if self.ppi.is_none() && (self.burst_size.is_some() || self.time_to_next_burst.is_some()) {
            return Err(Error::Missing(Part::Ppi));
        }
        out.push(
            flag(self.dl_sending_time_stamp.is_some(), 0x08)
                | flag(self.dl_qfi_sequence_number.is_some(), 0x04)
                | flag(self.dl_mbs_qfi_sequence_number.is_some(), 0x02),
        );
        out.push(flag(self.ppi.is_some(), 0x80) | flag(self.rqi, 0x40) | self.qfi);
        if let Some(ppi) = self.ppi {
            out.push(
                ppi << 5
                    | flag(self.burst_size.is_some(), 0x02)
                    | flag(self.time_to_next_burst.is_some(), 0x01),
            );
        }
        if let Some(time_stamp) = self.dl_sending_time_stamp {
            out.extend_from_slice(&time_stamp.to_be_bytes());
        }
        if let Some(sequence) = self.dl_qfi_sequence_number {
            out.extend_from_slice(&sequence.to_be_bytes()[1..]);
        }
        if let Some(sequence) = self.dl_mbs_qfi_sequence_number {
            out.extend_from_slice(&sequence.to_be_bytes());
        }
        if let Some(size) = self.burst_size {
            out.extend_from_slice(&size.to_be_bytes()[1..]);
        }
        if let Some(time) = self.time_to_next_burst {
            out.extend_from_slice(&time.to_be_bytes());
        }
        Ok(())
    }
}

/// UL PDU Session Information (TS 38.415 §5.5.2.2).
///
/// Encoding fails if `qfi` or `ul_qfi_sequence_number` does not fit its field.
/// Time stamps are 64-bit NTP timestamps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct UplinkPduSessionInformation<'a> {
    /// The QoS Flow Identifier, 0 to 63.
    pub qfi: u8,
    /// The time stamps of QoS monitoring.
    pub time_stamps: Option<UplinkTimeStamps>,
    /// The DL Delay Result, in milliseconds.
    pub dl_delay_result: Option<u32>,
    /// The UL Delay Result, in milliseconds.
    pub ul_delay_result: Option<u32>,
    /// The UL QFI Sequence Number, 24 bits.
    pub ul_qfi_sequence_number: Option<u32>,
    /// The N3/N9 Delay Result, in milliseconds.
    pub n3_n9_delay_result: Option<u32>,
    /// The D1 UL PDCP Delay Result Ind.
    ///
    /// It says whether the UL Delay Result includes the UL PDCP packet average
    /// delay.
    pub d1_ul_pdcp_delay_result_ind: Option<bool>,
    /// The UL Congestion Information, in hundredths of a percent.
    ///
    /// The valid range is 0 to 10,000. The crate does not check it.
    pub ul_congestion_information: Option<u16>,
    /// The DL Congestion Information, in hundredths of a percent. The crate
    /// does not check it.
    pub dl_congestion_information: Option<u16>,
    /// The UL Available Bitrate of the QoS flow, in kbit/s.
    ///
    /// The valid range is 0 to 4,000,000,000. The crate does not check it.
    pub ul_available_bitrate: Option<u32>,
    /// The DL Available Bitrate of the QoS flow, in kbit/s. The crate does not
    /// check it.
    pub dl_available_bitrate: Option<u32>,
    /// Fields of later releases, kept as received.
    pub unknown_new_ies: Option<UnknownNewIes<'a>>,
}

/// [`UplinkPduSessionInformation`] that borrows nothing.
pub type OwnedUplinkPduSessionInformation = UplinkPduSessionInformation<'static>;

/// Fields of [`UplinkPduSessionInformation`] that this crate does not decode.
///
/// They come from releases later than TS 38.415 V19.1.0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnknownNewIes<'a> {
    /// The New IE Flags, with flags 0 to 4 cleared.
    ///
    /// The first octet must not be 0. Bit 7 of an octet says that another one
    /// follows.
    pub flags: Octets<'a>,
    /// The octets of the fields, with the padding of the container.
    ///
    /// With them, the length of the whole container plus 2 must be a multiple
    /// of 4. Otherwise, encoding fails with [`Error::InvalidLength`].
    pub content: Octets<'a>,
}

/// [`UnknownNewIes`] that borrow nothing.
pub type OwnedUnknownNewIes = UnknownNewIes<'static>;

impl UnknownNewIes<'_> {
    /// Copies the fields, so that they no longer borrow the datagram.
    pub fn into_owned(self) -> OwnedUnknownNewIes {
        UnknownNewIes {
            flags: self.flags.into_owned(),
            content: self.content.into_owned(),
        }
    }
}

/// The QoS monitoring time stamps of [`UplinkPduSessionInformation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UplinkTimeStamps {
    /// The DL Sending Time Stamp Repeated.
    pub dl_sending_repeated: u64,
    /// The DL Received Time Stamp.
    pub dl_received: u64,
    /// The UL Sending Time Stamp.
    pub ul_sending: u64,
}

// New IE Flags 0 to 4.
const KNOWN_NEW_IES: u8 = 0x1f;

impl UplinkPduSessionInformation<'_> {
    /// Creates information of QoS flow `qfi` (0 to 63), without optional
    /// fields.
    pub fn new(qfi: u8) -> Self {
        Self {
            qfi,
            ..Self::default()
        }
    }

    /// Copies the information, so that it no longer borrows the datagram.
    pub fn into_owned(self) -> OwnedUplinkPduSessionInformation {
        let known = self.known();
        UplinkPduSessionInformation {
            unknown_new_ies: self.unknown_new_ies.map(UnknownNewIes::into_owned),
            ..known
        }
    }

    fn as_borrowed(&self) -> UplinkPduSessionInformation<'_> {
        UplinkPduSessionInformation {
            unknown_new_ies: self.unknown_new_ies.as_ref().map(|unknown| UnknownNewIes {
                flags: unknown.flags.reborrow(),
                content: unknown.content.reborrow(),
            }),
            ..self.known()
        }
    }

    fn known<'b>(&self) -> UplinkPduSessionInformation<'b> {
        UplinkPduSessionInformation {
            qfi: self.qfi,
            time_stamps: self.time_stamps,
            dl_delay_result: self.dl_delay_result,
            ul_delay_result: self.ul_delay_result,
            ul_qfi_sequence_number: self.ul_qfi_sequence_number,
            n3_n9_delay_result: self.n3_n9_delay_result,
            d1_ul_pdcp_delay_result_ind: self.d1_ul_pdcp_delay_result_ind,
            ul_congestion_information: self.ul_congestion_information,
            dl_congestion_information: self.dl_congestion_information,
            ul_available_bitrate: self.ul_available_bitrate,
            dl_available_bitrate: self.dl_available_bitrate,
            unknown_new_ies: None,
        }
    }
}

impl<'a> UplinkPduSessionInformation<'a> {
    fn decode(content: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(content);
        let flags = reader.u8()?;
        let octet = reader.u8()?;
        let time_stamps = if flags & 0x08 != 0 {
            Some(UplinkTimeStamps {
                dl_sending_repeated: reader.u64()?,
                dl_received: reader.u64()?,
                ul_sending: reader.u64()?,
            })
        } else {
            None
        };
        let dl_delay_result = reader.u32_if(flags & 0x04 != 0)?;
        let ul_delay_result = reader.u32_if(flags & 0x02 != 0)?;
        let ul_qfi_sequence_number = reader.u24_if(flags & 0x01 != 0)?;
        let n3_n9_delay_result = reader.u32_if(octet & 0x80 != 0)?;
        let (mut d1_ul_pdcp_delay_result_ind, mut unknown_new_ies) = (None, None);
        let (mut ul_congestion_information, mut dl_congestion_information) = (None, None);
        let (mut ul_available_bitrate, mut dl_available_bitrate) = (None, None);
        if octet & 0x40 != 0 {
            // The New IE Flags, with their extension octets, before the IEs.
            let at_flags = reader.rest;
            let first = reader.u8()?;
            let mut last = first;
            while last & 0x80 != 0 {
                last = reader.u8()?;
            }
            let flags = &at_flags[..at_flags.len() - reader.rest.len()];
            if first & 0x01 != 0 {
                d1_ul_pdcp_delay_result_ind = Some(reader.u8()? & 0x01 != 0);
            }
            ul_congestion_information = reader.u16_if(first & 0x02 != 0)?;
            dl_congestion_information = reader.u16_if(first & 0x04 != 0)?;
            ul_available_bitrate = reader.u32_if(first & 0x08 != 0)?;
            dl_available_bitrate = reader.u32_if(first & 0x10 != 0)?;
            // Only the flags of later releases are kept.
            let unknown = first & !KNOWN_NEW_IES;
            if unknown != 0 {
                let flags = match first & KNOWN_NEW_IES {
                    0 => Octets::borrowed(flags),
                    _ => {
                        let mut cleared = flags.to_vec();
                        cleared[0] = unknown;
                        cleared.into()
                    }
                };
                unknown_new_ies = Some(UnknownNewIes {
                    flags,
                    content: reader.rest.into(),
                });
            }
        }
        // Otherwise what follows the present fields is padding.
        Ok(Self {
            qfi: octet & 0x3f,
            time_stamps,
            dl_delay_result,
            ul_delay_result,
            ul_qfi_sequence_number,
            n3_n9_delay_result,
            d1_ul_pdcp_delay_result_ind,
            ul_congestion_information,
            dl_congestion_information,
            ul_available_bitrate,
            dl_available_bitrate,
            unknown_new_ies,
        })
    }

    fn encode(&self, out: &mut impl EncodeBuffer) -> Result<(), Error> {
        let start = out.len();
        check_qfi(self.qfi)?;
        check(Part::UlQfiSequenceNumber, self.ul_qfi_sequence_number, U24)?;
        let known_new_ies = flag(self.d1_ul_pdcp_delay_result_ind.is_some(), 0x01)
            | flag(self.ul_congestion_information.is_some(), 0x02)
            | flag(self.dl_congestion_information.is_some(), 0x04)
            | flag(self.ul_available_bitrate.is_some(), 0x08)
            | flag(self.dl_available_bitrate.is_some(), 0x10);
        if let Some(unknown) = &self.unknown_new_ies {
            let flags = &unknown.flags;
            let chained = flags
                .iter()
                .enumerate()
                .all(|(index, flags_octet)| (flags_octet & 0x80 != 0) == (index + 1 < flags.len()));
            if flags
                .first()
                .is_none_or(|first| *first == 0 || first & KNOWN_NEW_IES != 0)
                || !chained
            {
                return Err(Error::Malformed(Part::NewIeFlags));
            }
        }
        let new_ie_flag = known_new_ies != 0 || self.unknown_new_ies.is_some();
        out.push(
            0x10 | flag(self.time_stamps.is_some(), 0x08)
                | flag(self.dl_delay_result.is_some(), 0x04)
                | flag(self.ul_delay_result.is_some(), 0x02)
                | flag(self.ul_qfi_sequence_number.is_some(), 0x01),
        );
        out.push(
            flag(self.n3_n9_delay_result.is_some(), 0x80) | flag(new_ie_flag, 0x40) | self.qfi,
        );
        if let Some(time_stamps) = &self.time_stamps {
            out.extend_from_slice(&time_stamps.dl_sending_repeated.to_be_bytes());
            out.extend_from_slice(&time_stamps.dl_received.to_be_bytes());
            out.extend_from_slice(&time_stamps.ul_sending.to_be_bytes());
        }
        for delay in [self.dl_delay_result, self.ul_delay_result]
            .into_iter()
            .flatten()
        {
            out.extend_from_slice(&delay.to_be_bytes());
        }
        if let Some(sequence) = self.ul_qfi_sequence_number {
            out.extend_from_slice(&sequence.to_be_bytes()[1..]);
        }
        if let Some(delay) = self.n3_n9_delay_result {
            out.extend_from_slice(&delay.to_be_bytes());
        }
        if new_ie_flag {
            match &self.unknown_new_ies {
                Some(unknown) => {
                    out.push(unknown.flags[0] | known_new_ies);
                    out.extend_from_slice(&unknown.flags[1..]);
                }
                None => out.push(known_new_ies),
            }
            if let Some(included) = self.d1_ul_pdcp_delay_result_ind {
                out.push(u8::from(included));
            }
            for congestion in [
                self.ul_congestion_information,
                self.dl_congestion_information,
            ]
            .into_iter()
            .flatten()
            {
                out.extend_from_slice(&congestion.to_be_bytes());
            }
            for bitrate in [self.ul_available_bitrate, self.dl_available_bitrate]
                .into_iter()
                .flatten()
            {
                out.extend_from_slice(&bitrate.to_be_bytes());
            }
            if let Some(unknown) = &self.unknown_new_ies {
                out.extend_from_slice(&unknown.content);
                // Padding added to it would decode as part of it.
                if !(out.len() - start + 2).is_multiple_of(4) {
                    return Err(header_length(Part::PduSessionContainer, out.len() - start));
                }
            }
        }
        Ok(())
    }
}

fn flag(set: bool, bit: u8) -> u8 {
    if set { bit } else { 0 }
}

pub(crate) const U24: u32 = 0xff_ffff;

pub(crate) fn check_qfi(qfi: u8) -> Result<(), Error> {
    check(Part::Qfi, Some(u32::from(qfi)), 63)
}

pub(crate) fn check(what: Part, value: Option<u32>, max: u32) -> Result<(), Error> {
    match value {
        Some(value) if value > max => Err(Error::OutOfRange {
            what,
            value: u64::from(value),
            max: u64::from(max),
        }),
        _ => Ok(()),
    }
}

// Reads the fields of a PDU Session Container in order.
struct Reader<'a> {
    content: &'a [u8],
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(content: &'a [u8]) -> Self {
        Self {
            content,
            rest: content,
        }
    }

    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (field, rest) = self.rest.split_first_chunk::<N>().ok_or_else(|| {
            let read = self.content.len() - self.rest.len();
            truncated(Part::PduSessionContainer, read + N, self.content)
        })?;
        self.rest = rest;
        Ok(*field)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take::<1>()?[0])
    }

    fn u64(&mut self) -> Result<u64, Error> {
        self.take().map(u64::from_be_bytes)
    }

    fn u16_if(&mut self, present: bool) -> Result<Option<u16>, Error> {
        if !present {
            return Ok(None);
        }
        self.take().map(|field| Some(u16::from_be_bytes(field)))
    }

    fn u24_if(&mut self, present: bool) -> Result<Option<u32>, Error> {
        if !present {
            return Ok(None);
        }
        let [a, b, c] = self.take()?;
        Ok(Some(u32::from_be_bytes([0, a, b, c])))
    }

    fn u32_if(&mut self, present: bool) -> Result<Option<u32>, Error> {
        if !present {
            return Ok(None);
        }
        self.take().map(|field| Some(u32::from_be_bytes(field)))
    }

    fn u64_if(&mut self, present: bool) -> Result<Option<u64>, Error> {
        if !present {
            return Ok(None);
        }
        self.u64().map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Chain, DownlinkPduSessionInformation, ExtensionHeaders, PDU_SESSION_CONTAINER,
        PduSessionContainer,
    };
    use crate::Packet;

    // Both readers give the same headers, payload and errors, for every value
    // of the two octets.
    #[test]
    fn a_chain_is_read_at_once_as_it_is_a_header_at_a_time() {
        for flags in 0..=u16::MAX {
            let [first, second] = flags.to_be_bytes();
            for chain in [
                &[1, first, second, 0, 0x45, 0, 0, 0][..],
                &[1, first, second, 0x40, 1, 0x08, 0x68, 0],
                &[2, first, second, 0, 0, 0, 0, 0, 0x45],
                &[1, first, second, 0],
                &[1, first, second],
            ] {
                assert_eq!(
                    ExtensionHeaders::read(PDU_SESSION_CONTAINER, chain),
                    ExtensionHeaders::read_each(PDU_SESSION_CONTAINER, chain),
                    "{chain:02x?}"
                );
            }
        }
    }

    #[test]
    fn an_owned_message_borrows_the_container_of_its_qfi_from_the_table() {
        let datagram = Packet::uplink(0x1001, 9, b"ip").encode().unwrap();
        let mut information = DownlinkPduSessionInformation::new(9);
        information.rqi = true;
        let other = Packet::g_pdu(0x1001, b"ip")
            .with_pdu_session_container(PduSessionContainer::Downlink(information))
            .encode()
            .unwrap();
        for (packet, borrowed) in [
            (Packet::uplink(0x1001, 9, b"ip"), true),
            (Packet::downlink(0x1001, 63, b"ip"), true),
            (Packet::decode(&datagram).unwrap(), true),
            (Packet::decode(&other).unwrap(), false),
        ] {
            let owned = packet.into_owned();
            let Chain::Read { octets, .. } = &owned.extension_headers.0 else {
                panic!("the headers became a list");
            };
            assert_eq!(octets.is_borrowed(), borrowed, "{owned:?}");
        }
    }
}
