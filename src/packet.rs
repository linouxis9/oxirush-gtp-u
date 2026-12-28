//! The GTP-U header and messages (TS 29.281 §5.1, §6, §7).

use std::fmt;
use std::net::IpAddr;

use crate::error::truncated;
use crate::extension::{EncodeBuffer, PDU_SESSION_CONTAINER};
use crate::octets::Octets;
use crate::psc::{DOWNLINK, UPLINK};
use crate::types::Teid;
use crate::{
    Error, ExtensionHeader, ExtensionHeaderType, ExtensionHeaders, InformationElement, MessageType,
    Part, PduSessionContainer,
};

#[cfg(feature = "tree")]
mod tree;

// Version 1, protocol type GTP.
const VERSION_1_GTP: u8 = 0x30;
const E: u8 = 0x04;
const S: u8 = 0x02;
const PN: u8 = 0x01;
const MANDATORY_LEN: usize = 8;
const OPTIONAL_LEN: usize = 4;

/// A GTP-U message: a header, extension headers and a payload.
///
/// A decoded message borrows the datagram, and decoding allocates nothing.
/// [`into_owned`](Packet::into_owned) copies the message, to store it or to
/// send it to another task.
///
/// Encoding a decoded message gives a message with the same value. The octets
/// can differ from the received ones, for example in spare bits.
///
/// `Debug` prints the TEID and the payload in hexadecimal.
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::{MessageType, Packet};
///
/// # fn main() -> Result<(), oxirush_gtp_u::Error> {
/// let packet = Packet::uplink(0x1234_5678, 9, b"an IP packet");
/// let octets = packet.encode()?;
///
/// let decoded = Packet::decode(&octets)?;
/// assert_eq!(decoded, packet);
/// assert_eq!(decoded.message_type, MessageType::G_PDU);
/// assert_eq!(decoded.teid, 0x1234_5678);
/// assert_eq!(decoded.qfi(), Some(9));
/// # Ok(())
/// # }
/// ```
///
/// ```
/// # use oxirush_gtp_u::Packet;
/// let packet = Packet::g_pdu(0x1001, vec![0x45, 0, 0, 0x1c]);
/// assert_eq!(
///     format!("{packet:?}"),
///     "Packet { message_type: G-PDU (255), teid: 0x00001001, sequence: None, \
///      n_pdu_number: None, extension_headers: [], payload: 4 octets 4500001c }"
/// );
/// ```
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Packet<'a> {
    /// The message type, such as [`MessageType::G_PDU`].
    pub message_type: MessageType,
    /// The Tunnel Endpoint Identifier that the receiver assigned.
    ///
    /// It is 0 in path management messages and in an Error Indication.
    pub teid: u32,
    /// The Sequence Number, if the S flag is set.
    pub sequence: Option<u16>,
    /// The N-PDU Number, if the PN flag is set.
    pub n_pdu_number: Option<u8>,
    /// The extension headers, in order.
    pub extension_headers: ExtensionHeaders<'a>,
    /// The user packet of a G-PDU, or the encoded information elements of
    /// another message.
    ///
    /// [`information_elements`](Packet::information_elements) decodes the
    /// elements.
    pub payload: Octets<'a>,
}

/// A [`Packet`] that borrows nothing.
///
/// [`Packet::into_owned`] returns one, and an endpoint delivers its messages as
/// `OwnedPacket`s.
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::{OwnedPacket, Packet};
///
/// // An owned message can move to another thread
/// let octets = Packet::uplink(0x1001, 9, vec![0x45]).encode()?;
/// let packet: OwnedPacket = Packet::decode(&octets)?.into_owned();
/// let thread = std::thread::spawn(move || packet.teid);
/// assert_eq!(thread.join().ok(), Some(0x1001));
/// # Ok::<(), oxirush_gtp_u::Error>(())
/// ```
pub type OwnedPacket = Packet<'static>;

impl fmt::Debug for Packet<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Packet")
            .field("message_type", &self.message_type)
            .field("teid", &Teid(self.teid))
            .field("sequence", &self.sequence)
            .field("n_pdu_number", &self.n_pdu_number)
            .field("extension_headers", &self.extension_headers)
            .field("payload", &self.payload)
            .finish()
    }
}

impl<'a> Packet<'a> {
    /// Creates a message without optional header fields.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::{MessageType, Packet};
    ///
    /// // Flags, message type, length, TEID, then the payload
    /// let packet = Packet::new(MessageType::G_PDU, 0x1001, b"an IP packet");
    /// let octets = packet.encode()?;
    /// assert_eq!(octets[..8], [0x30, 0xff, 0x00, 0x0c, 0x00, 0x00, 0x10, 0x01]);
    /// assert_eq!(&octets[8..], b"an IP packet");
    /// # Ok::<(), oxirush_gtp_u::Error>(())
    /// ```
    #[inline]
    pub fn new(message_type: MessageType, teid: u32, payload: impl Into<Octets<'a>>) -> Self {
        Self {
            message_type,
            teid,
            sequence: None,
            n_pdu_number: None,
            extension_headers: ExtensionHeaders::new(),
            payload: payload.into(),
        }
    }

    /// Creates a G-PDU without extension headers, as used in 4G.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::Packet;
    ///
    /// // A header of eight octets, then the packet
    /// let octets = Packet::g_pdu(0x1234_5678, b"an IP packet").encode()?;
    /// assert_eq!(octets[..8], [0x30, 0xff, 0x00, 0x0c, 0x12, 0x34, 0x56, 0x78]);
    /// # Ok::<(), oxirush_gtp_u::Error>(())
    /// ```
    #[inline]
    pub fn g_pdu(teid: u32, payload: impl Into<Octets<'a>>) -> Self {
        Self::new(MessageType::G_PDU, teid, payload)
    }

    /// Creates an uplink G-PDU of QoS flow `qfi`, as a gNB sends it.
    ///
    /// Encoding fails if `qfi` is above 63.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::Packet;
    ///
    /// // The header, the PDU Session Container of QFI 9, then the packet
    /// let uplink = Packet::uplink(0x1234_5678, 9, b"an IP packet");
    /// let octets = uplink.encode()?;
    /// assert_eq!(octets[..8], [0x34, 0xff, 0x00, 0x14, 0x12, 0x34, 0x56, 0x78]);
    /// assert_eq!(octets[8..16], [0x00, 0x00, 0x00, 0x85, 0x01, 0x10, 0x09, 0x00]);
    /// assert_eq!(uplink.qfi(), Some(9));
    /// # Ok::<(), oxirush_gtp_u::Error>(())
    /// ```
    #[inline]
    pub fn uplink(teid: u32, qfi: u8, payload: impl Into<Octets<'a>>) -> Self {
        match ExtensionHeaders::container(UPLINK, qfi) {
            Some(extension_headers) => Self {
                extension_headers,
                ..Self::g_pdu(teid, payload)
            },
            None => Self::g_pdu(teid, payload)
                .with_pdu_session_container(PduSessionContainer::uplink(qfi)),
        }
    }

    /// Creates a downlink G-PDU of QoS flow `qfi`, as a UPF sends it.
    ///
    /// Encoding fails if `qfi` is above 63.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::{Packet, PduSessionContainer};
    ///
    /// let octets = Packet::downlink(0x2001, 9, vec![0x45]).encode()?;
    /// let downlink = Packet::decode(&octets)?;
    /// let container = downlink.pdu_session_container();
    /// assert!(matches!(container, Some(PduSessionContainer::Downlink(_))));
    /// assert_eq!(downlink.qfi(), Some(9));
    /// # Ok::<(), oxirush_gtp_u::Error>(())
    /// ```
    #[inline]
    pub fn downlink(teid: u32, qfi: u8, payload: impl Into<Octets<'a>>) -> Self {
        match ExtensionHeaders::container(DOWNLINK, qfi) {
            Some(extension_headers) => Self {
                extension_headers,
                ..Self::g_pdu(teid, payload)
            },
            None => Self::g_pdu(teid, payload)
                .with_pdu_session_container(PduSessionContainer::downlink(qfi)),
        }
    }

    /// Sets the PDU Session Container, before the other extension headers.
    ///
    /// It replaces a container that the packet has. Use it when the container has
    /// more fields than a QFI.
    #[inline]
    pub fn with_pdu_session_container(mut self, container: PduSessionContainer<'a>) -> Self {
        let headers = self.extension_headers.to_mut();
        headers.retain(|header| !matches!(header, ExtensionHeader::PduSessionContainer(_)));
        headers.insert(0, ExtensionHeader::PduSessionContainer(container));
        self
    }

    /// Returns the PDU Session Container, if there is one.
    #[inline]
    pub fn pdu_session_container(&self) -> Option<PduSessionContainer<'_>> {
        self.extension_headers.pdu_session_container()
    }

    /// Returns the PDU Session Container to change it, if there is one.
    ///
    /// This decodes the extension headers into a list, as
    /// [`ExtensionHeaders::to_mut`] does.
    pub fn pdu_session_container_mut(&mut self) -> Option<&mut PduSessionContainer<'a>> {
        self.pdu_session_container()?;
        self.extension_headers
            .to_mut()
            .iter_mut()
            .find_map(|header| match header {
                ExtensionHeader::PduSessionContainer(container) => Some(container),
                _ => None,
            })
    }

    /// Returns the QoS flow of the PDU Session Container, if there is one.
    #[inline]
    pub fn qfi(&self) -> Option<u8> {
        self.extension_headers.qfi()
    }

    /// Changes the QoS flow of the PDU Session Container, and returns the
    /// former one.
    ///
    /// Returns `None` and changes nothing if the message has no container with
    /// a QFI. Encoding fails if `qfi` is above 63.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::Packet;
    ///
    /// // Move a G-PDU to another QoS flow
    /// let mut packet = Packet::uplink(0x1234_5678, 9, vec![0x45]);
    /// assert_eq!(packet.set_qfi(5), Some(9));
    /// assert_eq!(packet.qfi(), Some(5));
    ///
    /// // A G-PDU of a 4G tunnel has no QFI
    /// assert_eq!(Packet::g_pdu(0x1234_5678, vec![0x45]).set_qfi(5), None);
    /// ```
    pub fn set_qfi(&mut self, qfi: u8) -> Option<u8> {
        self.qfi()?;
        self.pdu_session_container_mut()?.set_qfi(qfi)
    }

    /// Decodes the message in a UDP datagram.
    ///
    /// `datagram` is the whole payload of the UDP datagram. The message borrows
    /// it. Decoding never panics, whatever the octets are.
    ///
    /// # Errors
    ///
    /// - [`Error::Truncated`]: the datagram ends too early.
    /// - [`Error::InvalidLength`]: the datagram is longer than its Length field
    ///   says, or an extension header has a wrong length.
    /// - [`Error::UnsupportedVersion`]: the datagram is not GTP version 1, or it
    ///   is GTP'.
    /// - [`Error::TooManyExtensionHeaders`]: there are more than
    ///   [`MAX_EXTENSION_HEADERS`](crate::MAX_EXTENSION_HEADERS).
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::{Error, Packet};
    ///
    /// let octets = Packet::uplink(0x1234_5678, 9, b"an IP packet").encode()?;
    /// let packet = Packet::decode(&octets)?;
    /// assert_eq!((packet.teid, packet.qfi()), (0x1234_5678, Some(9)));
    /// assert_eq!(packet.payload, &octets[16..]);
    ///
    /// // A datagram that ends inside the header
    /// assert!(Packet::decode(&octets[..6]).is_err());
    /// # Ok::<(), Error>(())
    /// ```
    #[inline]
    pub fn decode(datagram: &'a [u8]) -> Result<Self, Error> {
        let Some((header, rest)) = datagram.split_first_chunk::<MANDATORY_LEN>() else {
            return Err(truncated(Part::Header, MANDATORY_LEN, datagram));
        };
        let flags = header[0];
        // Version 1 and protocol type 1; the spare bit is not evaluated.
        if flags & 0xf0 != VERSION_1_GTP {
            return Err(Error::UnsupportedVersion(flags));
        }
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if rest.len() < length {
            return Err(truncated(Part::Message, length, rest));
        }
        if rest.len() > length {
            return Err(Error::InvalidLength {
                what: Part::Message,
                length,
                expected: rest.len(),
            });
        }
        let message_type = MessageType(header[1]);
        let teid = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let (mut sequence, mut n_pdu_number, mut next) = (None, None, 0);
        let mut rest = rest;
        if flags & (E | S | PN) != 0 {
            let Some((optional, after)) = rest.split_first_chunk::<OPTIONAL_LEN>() else {
                return Err(truncated(Part::OptionalHeader, OPTIONAL_LEN, rest));
            };
            rest = after;
            if flags & S != 0 {
                sequence = Some(u16::from_be_bytes([optional[0], optional[1]]));
            }
            if flags & PN != 0 {
                n_pdu_number = Some(optional[2]);
            }
            if flags & E != 0 {
                next = optional[3];
            }
        }
        let (extension_headers, payload) = ExtensionHeaders::decode(next, rest)?;
        Ok(Packet {
            message_type,
            teid,
            sequence,
            n_pdu_number,
            extension_headers,
            payload: Octets::borrowed(payload),
        })
    }

    /// Copies the message, so that it no longer borrows the datagram.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::{OwnedPacket, Packet};
    ///
    /// // Reuse one receive buffer, and keep the G-PDUs of QoS flow 5
    /// let datagrams = [Packet::uplink(1, 5, vec![1]), Packet::uplink(1, 9, vec![2])];
    /// let datagrams = [datagrams[0].encode()?, datagrams[1].encode()?];
    /// let mut buffer = [0; 2048];
    /// let mut kept: Vec<OwnedPacket> = Vec::new();
    /// for datagram in &datagrams {
    ///     buffer[..datagram.len()].copy_from_slice(datagram);
    ///     let packet = Packet::decode(&buffer[..datagram.len()])?;
    ///     if packet.qfi() == Some(5) {
    ///         kept.push(packet.into_owned());
    ///     }
    /// }
    /// assert_eq!(kept.len(), 1);
    /// assert_eq!(kept[0].payload, [1].as_slice());
    /// # Ok::<(), oxirush_gtp_u::Error>(())
    /// ```
    #[inline]
    pub fn into_owned(self) -> OwnedPacket {
        Packet {
            message_type: self.message_type,
            teid: self.teid,
            sequence: self.sequence,
            n_pdu_number: self.n_pdu_number,
            extension_headers: self.extension_headers.into_owned(),
            payload: self.payload.into_owned(),
        }
    }
}

impl Packet<'static> {
    /// Creates an Echo Request.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::{MessageType, Packet};
    ///
    /// // The TEID is 0, and the sequence number is 7
    /// let octets = Packet::echo_request(7).encode()?;
    /// assert_eq!(octets, [0x32, 0x01, 0x00, 0x04, 0, 0, 0, 0, 0x00, 0x07, 0, 0]);
    /// assert_eq!(Packet::decode(&octets)?.message_type, MessageType::ECHO_REQUEST);
    /// # Ok::<(), oxirush_gtp_u::Error>(())
    /// ```
    pub fn echo_request(sequence: u16) -> Self {
        Self::signalling(MessageType::ECHO_REQUEST, sequence, &[])
    }

    /// Creates the Echo Response to an Echo Request with this sequence number.
    pub fn echo_response(sequence: u16) -> Self {
        Self::signalling(
            MessageType::ECHO_RESPONSE,
            sequence,
            &[InformationElement::Recovery(0)],
        )
    }

    /// Creates an Error Indication for a G-PDU of an unknown tunnel.
    ///
    /// `teid` is the TEID of the G-PDU, and `peer` the address that it was sent
    /// to.
    pub fn error_indication(teid: u32, peer: IpAddr) -> Self {
        Self::signalling(
            MessageType::ERROR_INDICATION,
            0,
            &[
                InformationElement::TeidDataI(teid),
                InformationElement::GtpUPeerAddress(peer),
            ],
        )
    }

    /// Creates a Supported Extension Headers Notification.
    ///
    /// `types` lists the extension header types that the sender supports.
    ///
    /// # Panics
    ///
    /// Panics if `types` has more than 255 entries.
    pub fn supported_extension_headers_notification(types: &[ExtensionHeaderType]) -> Self {
        assert!(
            types.len() <= 255,
            "an Extension Header Type List has at most 255 types"
        );
        Self::signalling(
            MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION,
            0,
            &[InformationElement::ExtensionHeaderTypeList(types.to_vec())],
        )
    }

    /// Creates an End Marker, the last message on a tunnel before a path
    /// switch.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::{MessageType, Packet};
    ///
    /// let octets = Packet::end_marker(0x2001).encode()?;
    /// assert_eq!(octets, [0x30, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x20, 0x01]);
    /// assert_eq!(Packet::decode(&octets)?.message_type, MessageType::END_MARKER);
    /// # Ok::<(), oxirush_gtp_u::Error>(())
    /// ```
    pub fn end_marker(teid: u32) -> Self {
        Self::new(MessageType::END_MARKER, teid, Vec::new())
    }

    // TS 29.281 §5.1: TEID 0 and the S flag.
    fn signalling(
        message_type: MessageType,
        sequence: u16,
        elements: &[InformationElement],
    ) -> Self {
        let payload = InformationElement::encode_all(elements)
            .expect("the elements of the constructors above always encode");
        let mut packet = Self::new(message_type, 0, payload);
        packet.sequence = Some(sequence);
        packet
    }
}

impl Packet<'_> {
    /// Encodes `elements` as the payload.
    ///
    /// # Errors
    ///
    /// The payload does not change on an error.
    ///
    /// - [`Error::NoInformationElements`]: the message is a G-PDU.
    /// - The errors of [`InformationElement::encode_all`].
    pub fn set_information_elements(
        &mut self,
        elements: &[InformationElement],
    ) -> Result<(), Error> {
        if self.message_type == MessageType::G_PDU {
            return Err(Error::NoInformationElements(self.message_type));
        }
        self.payload = InformationElement::encode_all(elements)?.into();
        Ok(())
    }

    /// Decodes the payload as information elements.
    ///
    /// # Errors
    ///
    /// - [`Error::NoInformationElements`]: the message is a G-PDU.
    /// - The errors of [`InformationElement::decode_all`].
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::{InformationElement, Packet};
    ///
    /// let response = Packet::echo_response(7);
    /// assert_eq!(response.information_elements()?, [InformationElement::Recovery(0)]);
    /// assert!(Packet::g_pdu(1, vec![0x45]).information_elements().is_err());
    /// # Ok::<(), oxirush_gtp_u::Error>(())
    /// ```
    pub fn information_elements(&self) -> Result<Vec<InformationElement>, Error> {
        if self.message_type == MessageType::G_PDU {
            return Err(Error::NoInformationElements(self.message_type));
        }
        InformationElement::decode_all(&self.payload)
    }

    /// Returns the tunnel that an Error Indication names, or `None` for another
    /// message or a missing information element.
    ///
    /// The TEID is that of the G-PDU that caused it. The address is the one that
    /// this G-PDU was sent to.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::Packet;
    ///
    /// let upf = "192.0.2.8".parse()?;
    /// let octets = Packet::error_indication(0x1001, upf).encode()?;
    /// assert_eq!(Packet::decode(&octets)?.indicated_tunnel(), Some((0x1001, upf)));
    /// assert_eq!(Packet::end_marker(0x1001).indicated_tunnel(), None);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn indicated_tunnel(&self) -> Option<(u32, IpAddr)> {
        if self.message_type != MessageType::ERROR_INDICATION {
            return None;
        }
        let elements = self.information_elements().ok()?;
        let teid = elements.iter().find_map(|element| match element {
            InformationElement::TeidDataI(teid) => Some(*teid),
            _ => None,
        })?;
        let peer = elements.iter().find_map(|element| match element {
            InformationElement::GtpUPeerAddress(address) => Some(*address),
            _ => None,
        })?;
        Some((teid, peer.to_canonical()))
    }

    /// Encodes the message into a new buffer.
    ///
    /// # Errors
    ///
    /// - [`Error::OutOfRange`]: a value does not fit its field, or the message
    ///   is too long.
    /// - [`Error::InvalidLength`], [`Error::InvalidType`], [`Error::Missing`]
    ///   or [`Error::Malformed`]: an extension header has invalid content.
    /// - [`Error::TooManyExtensionHeaders`]: there are more than
    ///   [`MAX_EXTENSION_HEADERS`](crate::MAX_EXTENSION_HEADERS).
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::Packet;
    ///
    /// // Flags, message type, length, TEID, then the payload
    /// let octets = Packet::g_pdu(0x1001, b"an IP packet").encode()?;
    /// assert_eq!(octets[..8], [0x30, 0xff, 0x00, 0x0c, 0x00, 0x00, 0x10, 0x01]);
    /// assert_eq!(&octets[8..], b"an IP packet");
    /// # Ok::<(), oxirush_gtp_u::Error>(())
    /// ```
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Returns the length of the encoded message.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`encode`](Packet::encode).
    pub fn encoded_len(&self) -> Result<usize, Error> {
        let header = self.header_len()?;
        length_field(header, self.payload.len())?;
        Ok(header + self.payload.len())
    }

    /// Returns the length of the encoded header, with its extension headers.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`encode`](Packet::encode), but ignores the
    /// length of the payload.
    #[inline]
    pub fn header_len(&self) -> Result<usize, Error> {
        let optional = self.sequence.is_some()
            || self.n_pdu_number.is_some()
            || self.extension_headers.first_kind() != 0;
        let fixed = if optional {
            MANDATORY_LEN + OPTIONAL_LEN
        } else {
            MANDATORY_LEN
        };
        Ok(fixed + self.extension_headers.encoded_len()?)
    }

    /// Appends the encoded message to `out`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`encode`](Packet::encode). `out` does not
    /// change on an error.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::Packet;
    ///
    /// // Use one buffer for every message
    /// let mut buffer = Vec::with_capacity(1500);
    /// for payload in [b"one".as_slice(), b"two"] {
    ///     buffer.clear();
    ///     Packet::uplink(0x1234_5678, 9, payload).encode_into(&mut buffer)?;
    ///     assert_eq!(buffer.len(), 16 + 3);
    /// }
    /// # Ok::<(), oxirush_gtp_u::Error>(())
    /// ```
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let payload = &*self.payload;
        match self.short_header(payload.len()) {
            Some(Short::Plain(header)) => append(&header, payload, out),
            Some(Short::Container(header)) => append(&header, payload, out),
            None => {
                let header = self.header_len()?;
                let length = length_field(header, payload.len())?;
                out.reserve(header + payload.len());
                self.write_header(length, out).expect(CHECKED);
                out.extend_from_slice(payload);
            }
        }
        Ok(())
    }

    /// Writes the header in front of a payload that is already in a buffer.
    ///
    /// The header goes to the end of `headroom`, just before the payload of
    /// `payload_len` octets. Returns the length of the header.
    ///
    /// `self.payload` is ignored, so one `Packet` can write the header of every
    /// G-PDU of a tunnel.
    ///
    /// # Errors
    ///
    /// - [`Error::NoRoom`]: `headroom` is shorter than the header. Nothing is
    ///   written.
    /// - The errors of [`encode`](Packet::encode).
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::Packet;
    ///
    /// // Leave 16 octets of room in front of the IP packet
    /// const ROOM: usize = 16;
    /// let header = Packet::uplink(0x1234_5678, 9, &[][..]);
    /// let mut buffer = [0; 2048];
    /// let ip = b"an IP packet";
    /// buffer[ROOM..ROOM + ip.len()].copy_from_slice(ip);
    /// let length = header.encode_header(ip.len(), &mut buffer[..ROOM])?;
    /// let datagram = &buffer[ROOM - length..ROOM + ip.len()];
    /// assert_eq!(datagram, Packet::uplink(0x1234_5678, 9, ip.as_slice()).encode()?);
    /// # Ok::<(), oxirush_gtp_u::Error>(())
    /// ```
    #[inline]
    pub fn encode_header(&self, payload_len: usize, headroom: &mut [u8]) -> Result<usize, Error> {
        match self.short_header(payload_len) {
            Some(Short::Plain(header)) => prepend(header, headroom),
            Some(Short::Container(header)) => prepend(header, headroom),
            None => self.encode_any_header(payload_len, headroom),
        }
    }

    // The header of most G-PDUs, built at once: without optional fields, or
    // with one short PDU Session Container. `None` for any other header.
    #[inline]
    fn short_header(&self, payload_len: usize) -> Option<Short> {
        if self.sequence.is_some() || self.n_pdu_number.is_some() {
            return None;
        }
        let [t0, t1, t2, t3] = self.teid.to_be_bytes();
        let kind = self.message_type.0;
        if let Some(&[c0, c1, c2, c3]) = self.extension_headers.container_alone() {
            let length = length_field(MANDATORY_LEN + OPTIONAL_LEN + 4, payload_len).ok()?;
            let [high, low] = length.to_be_bytes();
            return Some(Short::Container([
                VERSION_1_GTP | E,
                kind,
                high,
                low,
                t0,
                t1,
                t2,
                t3,
                0,
                0,
                0,
                PDU_SESSION_CONTAINER,
                c0,
                c1,
                c2,
                c3,
            ]));
        }
        if !self.extension_headers.is_empty() {
            return None;
        }
        let [high, low] = length_field(MANDATORY_LEN, payload_len).ok()?.to_be_bytes();
        Some(Short::Plain([
            VERSION_1_GTP,
            kind,
            high,
            low,
            t0,
            t1,
            t2,
            t3,
        ]))
    }

    #[inline(never)]
    fn encode_any_header(&self, payload_len: usize, headroom: &mut [u8]) -> Result<usize, Error> {
        let header = self.header_len()?;
        let length = length_field(header, payload_len)?;
        let Some(at) = headroom.len().checked_sub(header) else {
            return Err(Error::NoRoom {
                needed: header,
                available: headroom.len(),
            });
        };
        let mut out = Slice {
            octets: &mut headroom[at..],
            at: 0,
        };
        self.write_header(length, &mut out).expect(CHECKED);
        Ok(header)
    }

    #[inline]
    fn write_header(&self, length: u16, out: &mut impl EncodeBuffer) -> Result<(), Error> {
        let first = self.extension_headers.first_kind();
        let mut flags = VERSION_1_GTP;
        if first != 0 {
            flags |= E;
        }
        if self.sequence.is_some() {
            flags |= S;
        }
        if self.n_pdu_number.is_some() {
            flags |= PN;
        }
        let [high, low] = length.to_be_bytes();
        let [t0, t1, t2, t3] = self.teid.to_be_bytes();
        let [s0, s1] = self.sequence.unwrap_or(0).to_be_bytes();
        let n_pdu_number = self.n_pdu_number.unwrap_or(0);
        let fixed = [
            flags,
            self.message_type.0,
            high,
            low,
            t0,
            t1,
            t2,
            t3,
            s0,
            s1,
            n_pdu_number,
            first,
        ];
        if flags & (E | S | PN) != 0 {
            out.extend_from_slice(&fixed);
        } else {
            out.extend_from_slice(&fixed[..MANDATORY_LEN]);
        }
        self.extension_headers.encode(out)
    }
}

enum Short {
    Plain([u8; 8]),
    Container([u8; 16]),
}

#[inline]
fn append(header: &[u8], payload: &[u8], out: &mut Vec<u8>) {
    out.reserve(header.len() + payload.len());
    out.extend_from_slice(header);
    out.extend_from_slice(payload);
}

#[inline]
fn prepend<const N: usize>(header: [u8; N], headroom: &mut [u8]) -> Result<usize, Error> {
    let available = headroom.len();
    let Some(room) = headroom.last_chunk_mut() else {
        return Err(Error::NoRoom {
            needed: N,
            available,
        });
    };
    *room = header;
    Ok(N)
}

// `header_len` runs every check of the header.
const CHECKED: &str = "header_len ran the checks of the header";

// The Length field: the octets after the mandatory header.
#[inline]
fn length_field(header: usize, payload: usize) -> Result<u16, Error> {
    // Saturates, so that a huge length is still reported.
    let length = (header - MANDATORY_LEN).saturating_add(payload);
    u16::try_from(length).map_err(|_| Error::OutOfRange {
        what: Part::Length,
        value: length as u64,
        max: u64::from(u16::MAX),
    })
}

// Writes into a slice of exactly the header's length.
struct Slice<'a> {
    octets: &'a mut [u8],
    at: usize,
}

impl EncodeBuffer for Slice<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.at
    }
    #[inline]
    fn push(&mut self, byte: u8) {
        self.octets[self.at] = byte;
        self.at += 1;
    }
    #[inline]
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.octets[self.at..self.at + bytes.len()].copy_from_slice(bytes);
        self.at += bytes.len();
    }
    #[inline]
    fn set(&mut self, index: usize, byte: u8) {
        self.octets[index] = byte;
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::{
        DownlinkPduSessionInformation, InformationElementType, UnknownNewIes,
        UplinkPduSessionInformation, UplinkTimeStamps,
    };

    #[test]
    fn a_g_pdu_of_a_qfi_holds_and_encodes_the_container_of_that_qfi() {
        for qfi in 0..=64 {
            let built = [
                Packet::uplink(0x1001, qfi, b"ip"),
                Packet::downlink(0x1001, qfi, b"ip"),
            ];
            let written = [
                PduSessionContainer::uplink(qfi),
                PduSessionContainer::downlink(qfi),
            ]
            .map(|container| Packet::g_pdu(0x1001, b"ip").with_pdu_session_container(container));
            for (built, written) in built.iter().zip(&written) {
                assert_eq!(built, written, "QFI {qfi}");
                assert_eq!(built.encode(), written.encode(), "QFI {qfi}");
                assert_eq!(built.header_len(), written.header_len(), "QFI {qfi}");
                assert_eq!(built.qfi(), written.qfi(), "QFI {qfi}");
                assert_eq!(
                    built.pdu_session_container(),
                    written.pdu_session_container()
                );
                let mut headroom = [0; 16];
                let header = built.encode_header(2, &mut headroom);
                assert_eq!(header, written.encode_header(2, &mut [0; 16]), "QFI {qfi}");
                if qfi < 64 {
                    let octets = built.encode().unwrap();
                    assert_eq!(&Packet::decode(&octets).unwrap(), built);
                }
            }
            assert_eq!(built[0].encode().is_err(), qfi > 63);
        }
    }

    // TS 29.281 section 5.2.1, note 4: it should be the first header.
    #[test]
    fn a_packet_has_one_pdu_session_container_before_its_other_headers() {
        let container = || PduSessionContainer::downlink(5);
        let port = || ExtensionHeader::UdpPort(2152);
        let mut others = Packet::downlink(1, 9, b"ip");
        others.extension_headers.push(port());
        let mut behind = Packet::g_pdu(1, b"ip");
        behind.extension_headers.push(port());
        let received = others.encode().unwrap();
        for (packet, headers) in [
            (Packet::g_pdu(1, b"ip"), 1),
            (Packet::downlink(1, 9, b"ip"), 1),
            (others.clone(), 2),
            (behind, 2),
            (Packet::decode(&received).unwrap(), 2),
        ] {
            let packet = packet.with_pdu_session_container(container());
            assert_eq!(packet.qfi(), Some(5));
            let expected = [ExtensionHeader::PduSessionContainer(container()), port()];
            let written: Vec<_> = packet.extension_headers.iter().collect();
            assert_eq!(written, expected[..headers], "{packet:?}");
        }
    }

    // For any container, field, payload length and room.
    #[test]
    fn a_header_written_at_once_is_the_one_written_by_field() {
        let same = |packet: &Packet<'_>, payload: usize, room: usize| {
            let (mut once, mut by_field) = ([0xaa; 24], [0xaa; 24]);
            let written = packet.encode_header(payload, &mut once[..room]);
            let expected = packet.encode_any_header(payload, &mut by_field[..room]);
            assert_eq!(written, expected, "{packet:?} {payload} {room}");
            assert_eq!(once, by_field, "{packet:?} {payload} {room}");
            written
        };
        let payload = [0x45; 5];
        let mut at_once = 0;
        for flags in 0..=u16::MAX {
            let [first, second] = flags.to_be_bytes();
            let mut octets = hex("34 ff 0000 12345678 0000 00 85 01 0000 00");
            octets[3] = 8 + payload.len() as u8;
            (octets[13], octets[14]) = (first, second);
            octets.extend_from_slice(&payload);
            let Ok(packet) = Packet::decode(&octets) else {
                continue;
            };
            assert_eq!(same(&packet, payload.len(), 24), Ok(16));
            assert_eq!(packet.encode().unwrap(), octets, "{flags:#06x}");
            at_once += usize::from(matches!(packet.short_header(0), Some(Short::Container(_))));
        }
        assert!(at_once > 1000, "{at_once}");
        let packet = Packet::uplink(u32::MAX, 63, &[][..]);
        let mut others = vec![packet.clone(), Packet::g_pdu(7, &[][..])];
        others.push(Packet {
            message_type: MessageType::END_MARKER,
            ..packet.clone()
        });
        others.push(Packet {
            sequence: Some(0x0102),
            ..packet.clone()
        });
        others.push(Packet {
            n_pdu_number: Some(3),
            ..packet.clone()
        });
        let mut twice = packet;
        let second = ExtensionHeader::PduSessionContainer(PduSessionContainer::uplink(1));
        twice.extension_headers.push(second);
        others.push(twice);
        for packet in &others {
            let header = packet.header_len().unwrap();
            for room in 0..=24 {
                assert_eq!(same(packet, 1400, room).is_ok(), room >= header);
            }
            // The Length field holds what follows the mandatory header.
            let most = usize::from(u16::MAX) + MANDATORY_LEN - header;
            for payload in [0, 1, most - 1, most, most + 1, usize::MAX] {
                assert_eq!(same(packet, payload, 24).is_ok(), payload <= most);
            }
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text
            .bytes()
            .filter(u8::is_ascii_hexdigit)
            .map(|digit| (digit as char).to_digit(16).unwrap() as u8)
            .collect();
        digits
            .chunks(2)
            .map(|pair| pair[0] << 4 | pair[1])
            .collect()
    }

    // A G-PDU of go-gtp v0.8.12, changed and sent again.
    #[test]
    fn what_has_a_getter_has_a_setter() {
        crate::bounded(|| {
            let wire = hex(
                "34ff0029 11223344 00000085 01100900 45000021 00004000 40116e9c \
                 0a2d0002 c0000201 0fa00007 000de02a 68656c6c 6f",
            );
            let mut packet = Packet::decode(&wire).unwrap();
            packet.teid = 0x5566_7788;
            assert_eq!(packet.set_qfi(5), Some(9));
            assert_eq!(packet.qfi(), Some(5));
            let mut changed = wire.clone();
            changed[4..8].copy_from_slice(&[0x55, 0x66, 0x77, 0x88]);
            changed[14] = 5;
            assert_eq!(packet.encode().unwrap(), changed);
            // The container itself, as its getter gives it.
            if let Some(PduSessionContainer::Uplink(information)) =
                packet.pdu_session_container_mut()
            {
                information.qfi = 7;
                information.ul_qfi_sequence_number = Some(3);
            }
            assert_eq!(packet.qfi(), Some(7));
            assert_eq!(
                packet.pdu_session_container().unwrap(),
                PduSessionContainer::Uplink({
                    let mut information = UplinkPduSessionInformation::new(7);
                    information.ul_qfi_sequence_number = Some(3);
                    information
                })
            );
            // A message without a container, and a container of another type,
            // have no QFI to change.
            let mut plain = Packet::g_pdu(1, vec![0x45]);
            assert_eq!(plain.set_qfi(5), None);
            assert_eq!(plain, Packet::g_pdu(1, vec![0x45]));
            let mut other = PduSessionContainer::Other(vec![0x20, 0].into());
            assert_eq!(other.set_qfi(5), None);
            let mut downlink = PduSessionContainer::downlink(1);
            assert_eq!(downlink.set_qfi(2), Some(1));
            assert_eq!(downlink.qfi(), Some(2));
            // A signalling message's elements, as `information_elements` reads them.
            let mut indication = Packet::new(MessageType::ERROR_INDICATION, 0, Vec::new());
            let elements = [
                InformationElement::TeidDataI(0x1001),
                InformationElement::GtpUPeerAddress(Ipv4Addr::new(192, 0, 2, 1).into()),
            ];
            indication.set_information_elements(&elements).unwrap();
            assert_eq!(indication.information_elements().unwrap(), elements);
            let refused = [InformationElement::Other {
                kind: InformationElementType::RECOVERY,
                value: vec![0],
            }];
            assert!(indication.set_information_elements(&refused).is_err());
            assert_eq!(indication.information_elements().unwrap(), elements);
        });
    }

    #[test]
    fn a_message_has_sixteen_extension_headers_at_most() {
        crate::bounded(|| {
            let mut packet = Packet::g_pdu(1, vec![0x45]);
            packet.extension_headers =
                vec![ExtensionHeader::UdpPort(2152); crate::MAX_EXTENSION_HEADERS].into();
            let bytes = packet.encode().unwrap();
            assert_eq!(packet.encoded_len(), Ok(bytes.len()));
            assert_eq!(Packet::decode(&bytes).unwrap(), packet);
            packet
                .extension_headers
                .push(ExtensionHeader::UdpPort(2152));
            let too_many = Error::TooManyExtensionHeaders {
                max: crate::MAX_EXTENSION_HEADERS,
            };
            assert_eq!(packet.encode(), Err(too_many.clone()));
            assert_eq!(packet.encoded_len(), Err(too_many));
        });
    }

    /// An extension header whose length octet says that it has none.
    const NO_OCTETS: Error = Error::InvalidLength {
        what: Part::ExtensionHeader,
        length: 0,
        expected: 4,
    };

    // `packet` encodes as `wire`, and `wire` decodes as `packet`.
    fn round_trip(packet: &Packet<'_>, wire: &str) {
        let wire = hex(wire);
        assert_eq!(packet.encode().unwrap(), wire, "encoding of {packet:?}");
        assert_eq!(packet.encoded_len().unwrap(), wire.len());
        let mut appended = vec![0xaa, 0xbb];
        packet.encode_into(&mut appended).unwrap();
        assert_eq!(&appended[2..], wire);
        assert_eq!(&appended[..2], &[0xaa, 0xbb]);
        // The header in place, in front of the payload in the same buffer.
        let header = packet.header_len().unwrap();
        assert_eq!(header, wire.len() - packet.payload.len());
        let mut buffer = vec![0x55; 64];
        buffer.extend_from_slice(&packet.payload);
        assert_eq!(
            packet.encode_header(packet.payload.len(), &mut buffer[..64]),
            Ok(header)
        );
        assert_eq!(&buffer[64 - header..], wire);
        assert_eq!(
            packet.encode_header(packet.payload.len(), &mut buffer[..header - 1]),
            Err(Error::NoRoom {
                needed: header,
                available: header - 1
            })
        );
        let decoded = Packet::decode(&wire).unwrap();
        assert_eq!(&decoded, packet);
        assert!(decoded.payload.is_borrowed());
        assert_eq!(
            decoded.payload.as_ptr(),
            wire[wire.len() - decoded.payload.len()..].as_ptr()
        );
        assert_eq!(decoded.encode().unwrap(), wire);
        assert_eq!(decoded.encoded_len().unwrap(), wire.len());
        assert_eq!(decoded.header_len().unwrap(), header);
        let owned: OwnedPacket = decoded.into_owned();
        assert_eq!(owned, *packet);
        assert_eq!(owned.encode().unwrap(), wire);
    }

    #[test]
    fn constructors_accept_owned_buffers_slices_and_arrays() {
        let payload = [0x45, 0, 1];
        let owned: OwnedPacket = Packet::g_pdu(1, payload.to_vec());
        let borrowed = Packet::g_pdu(1, &payload[..]);
        let array = Packet::g_pdu(1, payload);
        let literal = Packet::g_pdu(1, b"\x45\x00\x01");
        let cow = Packet::g_pdu(1, std::borrow::Cow::Borrowed(&payload[..]));
        assert!(borrowed.payload.is_borrowed() && literal.payload.is_borrowed());
        assert!(!owned.payload.is_borrowed() && !array.payload.is_borrowed());
        for packet in [&borrowed, &array, &literal, &cow] {
            assert_eq!(packet.encode().unwrap(), owned.encode().unwrap());
        }
        assert_eq!(borrowed.into_owned(), owned);
        let empty = Packet::uplink(1, 9, vec![]);
        assert_eq!(empty.qfi(), Some(9));
    }

    #[test]
    fn invalid_encoding_leaves_reusable_buffer_unchanged() {
        crate::bounded(|| {
            let mut invalid_extension = Packet::g_pdu(1, vec![1]);
            invalid_extension
                .extension_headers
                .push(ExtensionHeader::Other {
                    kind: ExtensionHeaderType(0x21),
                    content: vec![0; 1022].into(),
                });
            for packet in [
                Packet::g_pdu(1, vec![0; 65536]),
                invalid_extension,
                Packet::uplink(1, 64, vec![]),
            ] {
                let mut buffer = Vec::with_capacity(32);
                buffer.extend_from_slice(&[0xaa, 0xbb]);
                let capacity = buffer.capacity();
                assert!(packet.encoded_len().is_err());
                assert!(packet.encode_into(&mut buffer).is_err());
                assert_eq!(buffer, [0xaa, 0xbb]);
                assert_eq!(buffer.capacity(), capacity);
            }
        });
    }

    #[test]
    fn signalling_messages_on_the_wire() {
        // S=1, TEID 0; the Echo Response carries Recovery with counter 0.
        round_trip(&Packet::echo_request(5), "32 01 0004 00000000 0005 00 00");
        round_trip(
            &Packet::echo_response(5),
            "32 02 0006 00000000 0005 00 00 0e00",
        );
        round_trip(
            &Packet::error_indication(42, Ipv4Addr::LOCALHOST.into()),
            "32 1a 0010 00000000 0000 00 00 10 0000002a 85 0004 7f000001",
        );
        round_trip(
            &Packet::supported_extension_headers_notification(&[
                ExtensionHeaderType::UDP_PORT,
                ExtensionHeaderType::PDU_SESSION_CONTAINER,
            ]),
            "32 1f 0008 00000000 0000 00 00 8d 02 40 85",
        );
        round_trip(&Packet::end_marker(7), "30 fe 0000 00000007");
    }

    #[test]
    fn g_pdus_on_the_wire() {
        crate::bounded(|| {
            round_trip(
                &Packet::g_pdu(0x1234_5678, vec![0x45]),
                "30 ff 0001 12345678 45",
            );
            round_trip(
                &Packet::uplink(0x1234_5678, 9, vec![0x45]),
                "34 ff 0009 12345678 0000 00 85 01 10 09 00 45",
            );
            round_trip(
                &Packet::downlink(1, 63, vec![0x60]),
                "34 ff 0009 00000001 0000 00 85 01 00 3f 00 60",
            );
            let packet = Packet::uplink(1, 9, vec![]);
            assert_eq!(packet.qfi(), Some(9));
            assert_eq!(Packet::g_pdu(1, vec![]).qfi(), None);
        });
    }

    #[test]
    fn every_pdu_session_container_field() {
        crate::bounded(|| {
            let mut downlink = DownlinkPduSessionInformation::new(5);
            downlink.rqi = true;
            downlink.ppi = Some(3);
            downlink.dl_sending_time_stamp = Some(0x0102_0304_0506_0708);
            downlink.dl_qfi_sequence_number = Some(0x0a_0b0c);
            downlink.dl_mbs_qfi_sequence_number = Some(0x1122_3344);
            let mut packet = Packet::g_pdu(1, vec![]);
            packet
                .extension_headers
                .push(ExtensionHeader::PduSessionContainer(
                    PduSessionContainer::Downlink(downlink),
                ));
            round_trip(
                &packet,
                "34 ff 0018 00000001 0000 00 85
                 05 0e c5 60 0102030405060708 0a0b0c 11223344 00",
            );

            let mut uplink = UplinkPduSessionInformation::new(7);
            uplink.time_stamps = Some(UplinkTimeStamps {
                dl_sending_repeated: 1,
                dl_received: 2,
                ul_sending: 3,
            });
            uplink.dl_delay_result = Some(4);
            uplink.ul_delay_result = Some(5);
            uplink.ul_qfi_sequence_number = Some(6);
            uplink.n3_n9_delay_result = Some(7);
            uplink.d1_ul_pdcp_delay_result_ind = Some(true);
            uplink.ul_congestion_information = Some(9574);
            uplink.dl_congestion_information = Some(1000);
            packet.extension_headers = vec![ExtensionHeader::PduSessionContainer(
                PduSessionContainer::Uplink(uplink.clone()),
            )]
            .into();
            // New IE Flags 0 to 2, D1 UL PDCP Delay Result Ind, UL and DL
            // Congestion Information, padding.
            round_trip(
                &packet,
                "34 ff 0038 00000001 0000 00 85
                 0d 1f c7 0000000000000001 0000000000000002 0000000000000003
                 00000004 00000005 000006 00000007 07 01 2566 03e8 000000 00",
            );

            // A later release's New IE Flag 5 and an extension octet.
            let mut uplink = UplinkPduSessionInformation::new(7);
            uplink.d1_ul_pdcp_delay_result_ind = Some(false);
            uplink.unknown_new_ies = Some(UnknownNewIes {
                flags: vec![0xa0, 0x01].into(),
                // A new IE of three octets, and the padding.
                content: vec![0xaa, 0xbb, 0xcc, 0x00, 0x00].into(),
            });
            packet.extension_headers = vec![ExtensionHeader::PduSessionContainer(
                PduSessionContainer::Uplink(uplink.clone()),
            )]
            .into();
            round_trip(
                &packet,
                "34 ff 0010 00000001 0000 00 85 03 10 47 a1 01 00 aabbcc0000 00",
            );
            // No octet, a first octet without a flag, one with a flag that has a
            // field of its own (0, 3 or 4), an E bit without the octet that it
            // announces, and an octet that no E bit announces.
            for flags in [
                vec![],
                vec![0x00],
                vec![0x21],
                vec![0x28],
                vec![0x30],
                vec![0xa0],
                vec![0x20, 0x01],
            ] {
                uplink.unknown_new_ies = Some(UnknownNewIes {
                    flags: flags.into(),
                    content: vec![].into(),
                });
                packet.extension_headers = vec![ExtensionHeader::PduSessionContainer(
                    PduSessionContainer::Uplink(uplink.clone()),
                )]
                .into();
                assert_eq!(packet.encode(), Err(Error::Malformed(Part::NewIeFlags)));
            }
        });
    }

    /// The UL and DL Available Bitrate of TS 38.415 V19.1.0, which figure
    /// 5.5.2.2-1 puts after the congestion information: New IE Flags 3 and
    /// 4, four octets each, in kbit/s.
    #[test]
    fn uplink_available_bitrates_on_the_wire() {
        crate::bounded(|| {
            let container = |uplink: &UplinkPduSessionInformation| {
                Packet::g_pdu(1, vec![]).with_pdu_session_container(PduSessionContainer::Uplink(
                    uplink.clone().into_owned(),
                ))
            };
            let mut uplink = UplinkPduSessionInformation::new(7);
            uplink.ul_available_bitrate = Some(1_000_000);
            uplink.dl_available_bitrate = Some(4_000_000_000);
            // The New IE Flag, flags 3 and 4, the two bitrates, padding.
            round_trip(
                &container(&uplink),
                "34 ff 0014 00000001 0000 00 85
                 04 10 47 18 000f4240 ee6b2800 000000 00",
            );
            // Each alone.
            uplink.dl_available_bitrate = None;
            round_trip(
                &container(&uplink),
                "34 ff 0010 00000001 0000 00 85  03 10 47 08 000f4240 000000 00",
            );
            uplink.ul_available_bitrate = None;
            uplink.dl_available_bitrate = Some(u32::MAX);
            round_trip(
                &container(&uplink),
                "34 ff 0010 00000001 0000 00 85  03 10 47 10 ffffffff 000000 00",
            );
            // After the three IEs of the flags before theirs, and before those
            // of a later release.
            uplink.d1_ul_pdcp_delay_result_ind = Some(true);
            uplink.ul_congestion_information = Some(9574);
            uplink.dl_congestion_information = Some(1000);
            uplink.ul_available_bitrate = Some(0x0102_0304);
            uplink.dl_available_bitrate = Some(0x0506_0708);
            uplink.unknown_new_ies = Some(UnknownNewIes {
                flags: vec![0x20].into(),
                // A new IE of three octets, and the padding.
                content: vec![0xaa, 0xbb, 0xcc, 0, 0, 0].into(),
            });
            round_trip(
                &container(&uplink),
                "34 ff 001c 00000001 0000 00 85
                 06 10 47 3f 01 2566 03e8 01020304 05060708 aabbcc 000000 00",
            );
            // Flag 4 announces a bitrate where the container has its padding.
            assert_eq!(
                Packet::decode(&hex(
                    "34 ff 0010 00000001 0000 00 85  03 10 47 18 000f4240 000000 00"
                )),
                Err(Error::Truncated {
                    what: Part::PduSessionContainer,
                    needed: 11,
                    available: 10
                })
            );
        });
    }

    #[test]
    fn downlink_burst_information_round_trips() {
        crate::bounded(|| {
            // TS 38.415 V19.1.0 figure 5.5.2.1-1: PPP=1, PPI=3,
            // BSSI=1, TTNBI=1, BSSize=0x010203, TTNB=0x0405.
            let wire = hex("34 ff 0010 00000001 0000 00 85
                 03 00 85 63 010203 0405 0000 00");
            let packet = Packet::decode(&wire).unwrap();
            assert_eq!(packet.encode().unwrap(), wire);
            let Some(PduSessionContainer::Downlink(information)) = packet.pdu_session_container()
            else {
                panic!("not DL PDU Session Information");
            };
            assert_eq!(information.burst_size, Some(0x01_0203));
            assert_eq!(information.time_to_next_burst, Some(0x0405));

            // All combinations of the optional fields, including interactions
            // with timestamps and both sequence numbers.
            for flags in 0u8..64 {
                let mut information = DownlinkPduSessionInformation::new(63);
                information.ppi = (flags & 1 != 0).then_some(7);
                information.dl_sending_time_stamp = (flags & 2 != 0).then_some(u64::MAX);
                information.dl_qfi_sequence_number = (flags & 4 != 0).then_some(0xff_ffff);
                information.dl_mbs_qfi_sequence_number = (flags & 8 != 0).then_some(u32::MAX);
                information.burst_size = (flags & 16 != 0).then_some(0xff_ffff);
                information.time_to_next_burst = (flags & 32 != 0).then_some(u16::MAX);
                let mut packet = Packet::g_pdu(1, vec![0x45]);
                packet
                    .extension_headers
                    .push(ExtensionHeader::PduSessionContainer(
                        PduSessionContainer::Downlink(information),
                    ));
                if flags & 1 == 0 && flags & 48 != 0 {
                    assert_eq!(packet.encode(), Err(Error::Missing(Part::Ppi)));
                } else {
                    let wire = packet.encode().unwrap();
                    let decoded = Packet::decode(&wire).unwrap();
                    assert_eq!(decoded, packet);
                    assert_eq!(decoded.encode().unwrap(), wire);
                }
            }
        });
    }

    #[test]
    fn downlink_burst_information_rejects_invalid_fields() {
        // BSSize ends after the QFI Sequence Number, beyond the container,
        // and so does TTNB after BSSize.
        for (content, needed) in [("04 85 02 000001", 9), ("00 85 03 010203", 8)] {
            assert_eq!(
                Packet::decode(&hex(&format!(
                    "34 ff 000c 00000001 0000 00 85 02 {content} 00"
                ))),
                Err(Error::Truncated {
                    what: Part::PduSessionContainer,
                    needed,
                    available: 6
                }),
            );
        }
        let mut information = DownlinkPduSessionInformation::new(1);
        information.ppi = Some(0);
        information.burst_size = Some(0x100_0000);
        let mut packet = Packet::g_pdu(1, vec![]);
        packet
            .extension_headers
            .push(ExtensionHeader::PduSessionContainer(
                PduSessionContainer::Downlink(information),
            ));
        assert_eq!(
            packet.encode(),
            Err(Error::OutOfRange {
                what: Part::BurstSize,
                value: 0x100_0000,
                max: 0xff_ffff
            })
        );
    }

    #[test]
    fn extension_header_chain_and_optional_fields() {
        crate::bounded(|| {
            let mut packet = Packet::g_pdu(3, vec![0xaa]);
            packet.sequence = Some(0x0102);
            packet.n_pdu_number = Some(0x33);
            packet.extension_headers = vec![
                ExtensionHeader::UdpPort(2152),
                ExtensionHeader::PduSessionContainer(PduSessionContainer::downlink(1)),
                ExtensionHeader::ServiceClassIndicator(7),
                // Unknown and comprehension-required: kept for the endpoint to reject.
                ExtensionHeader::Other {
                    kind: ExtensionHeaderType(0xe0),
                    content: vec![1, 2, 3, 4, 5, 6].into(),
                },
            ]
            .into();
            round_trip(
                &packet,
                "37 ff 0019 00000003 0102 33 40
                 01 0868 85  01 0001 20  01 0700 e0  02 010203040506 00  aa",
            );
            let headers = &packet.extension_headers;
            assert!(headers.get(3).unwrap().comprehension_required());
            assert!(!headers.get(2).unwrap().comprehension_required());
        });
    }

    #[test]
    fn a_chain_that_ends_badly_is_an_error_wherever_it_does() {
        // The chain above: four headers, at octets 12, 16, 20 and 24.
        let wire = hex("37 ff 0019 00000003 0102 33 40
             01 0868 85  01 0001 20  01 0700 e0  02 010203040506 00  aa");
        assert_eq!(Packet::decode(&wire).unwrap().extension_headers.len(), 4);
        // The message ends inside the chain, or where another header is due.
        for end in 12..32 {
            let mut short = wire[..end].to_vec();
            short[2..4].copy_from_slice(&((end - 8) as u16).to_be_bytes());
            // The header that is cut starts at a multiple of 4. The last
            // one says that it is 8 octets long, once its first octet is
            // there; one that is not there at all needs 4 at least.
            let (start, needed) = if end > 24 { (24, 8) } else { (end / 4 * 4, 4) };
            assert_eq!(
                Packet::decode(&short),
                Err(Error::Truncated {
                    what: Part::ExtensionHeader,
                    needed,
                    available: end - start
                }),
                "{end} octets"
            );
        }
        for start in [12, 16, 20, 24] {
            // A header of no octets would never end the chain.
            let mut empty = wire.clone();
            empty[start] = 0;
            assert_eq!(Packet::decode(&empty), Err(NO_OCTETS));
            // A header longer than what is left of the message.
            let mut beyond = wire.clone();
            beyond[start] = 0xff;
            assert_eq!(
                Packet::decode(&beyond),
                Err(Error::Truncated {
                    what: Part::ExtensionHeader,
                    needed: 4 * 0xff,
                    available: wire.len() - start
                })
            );
        }
        // The last header names a next one, and the payload is not one.
        let mut next = wire.clone();
        next[31] = 0x40;
        assert_eq!(
            Packet::decode(&next),
            Err(Error::Truncated {
                what: Part::ExtensionHeader,
                needed: 4 * 0xaa,
                available: 1
            })
        );
    }

    #[test]
    fn follows_the_receiver_rules_of_section_5_1() {
        // E=0: the next extension header type is not interpreted.
        let wire = hex("32 ff 0005 00000001 0007 99 85 45");
        let packet = Packet::decode(&wire).unwrap();
        assert_eq!(packet.sequence, Some(7));
        assert_eq!(packet.n_pdu_number, None);
        assert!(packet.extension_headers.is_empty());
        assert_eq!(packet.payload, vec![0x45]);
        // S=0: the sequence number is not interpreted either.
        let wire = hex("31 ff 0004 00000001 0007 99 00");
        let packet = Packet::decode(&wire).unwrap();
        assert_eq!((packet.sequence, packet.n_pdu_number), (None, Some(0x99)));
        // The spare bit is not evaluated.
        assert!(Packet::decode(&hex("38 ff 0000 00000001")).is_ok());
    }

    #[test]
    fn rejects_malformed_messages() {
        crate::bounded(|| {
            let wire = Packet::uplink(1, 3, vec![0x45]).encode().unwrap();
            for length in 0..wire.len() {
                assert!(
                    Packet::decode(&wire[..length]).is_err(),
                    "prefix of {length}"
                );
            }
            let mut longer = wire.clone();
            longer.push(0);
            assert_eq!(
                Packet::decode(&longer),
                Err(Error::InvalidLength {
                    what: Part::Message,
                    length: 9,
                    expected: 10
                })
            );
            for first in [0x50, 0x20, 0x10] {
                assert_eq!(
                    Packet::decode(&hex(&format!("{first:02x} ff 0000 00000001"))),
                    Err(Error::UnsupportedVersion(first))
                );
            }
            let mut zero_length = wire.clone();
            zero_length[12] = 0;
            assert_eq!(Packet::decode(&zero_length), Err(NO_OCTETS));
            let mut beyond = wire;
            beyond[12] = 3;
            assert_eq!(
                Packet::decode(&beyond),
                Err(Error::Truncated {
                    what: Part::ExtensionHeader,
                    needed: 12,
                    available: 5
                })
            );
            // A UDP Port extension header longer than its port.
            assert_eq!(
                Packet::decode(&hex("34 ff 000c 00000001 0000 00 40 02 0868 00000000 00")),
                Err(Error::InvalidLength {
                    what: Part::UdpPort,
                    length: 8,
                    expected: 4
                })
            );
            // PPP announces a PPI octet the container does not have.
            assert_eq!(
                Packet::decode(&hex("34 ff 0008 00000001 0000 00 85 01 00 80 00")),
                Err(Error::Truncated {
                    what: Part::PduSessionContainer,
                    needed: 3,
                    available: 2
                })
            );
            // The flags announce a time stamp of 8 octets.
            assert_eq!(
                Packet::decode(&hex("34 ff 0008 00000001 0000 00 85 01 08 09 00"))
                    .unwrap_err()
                    .to_string(),
                "truncated PDU Session Container: expected 10 octets, found 2"
            );
        });
    }

    #[test]
    fn rejects_values_it_cannot_encode() {
        let mut packet = Packet::downlink(1, 64, vec![]);
        assert_eq!(
            packet.encode(),
            Err(Error::OutOfRange {
                what: Part::Qfi,
                value: 64,
                max: 63
            })
        );
        // Content kept as received must include its padding, or it would not
        // decode back to the same value.
        let unpadded = |container| {
            let mut packet = Packet::g_pdu(1, vec![]);
            packet
                .extension_headers
                .push(ExtensionHeader::PduSessionContainer(container));
            packet.encode()
        };
        // The lengths are those of the extension header, with its length and
        // next type octets.
        let container = |length, expected| Error::InvalidLength {
            what: Part::PduSessionContainer,
            length,
            expected,
        };
        assert_eq!(
            unpadded(PduSessionContainer::Other(vec![0x20].into())),
            Err(container(3, 4))
        );
        assert_eq!(
            unpadded(PduSessionContainer::Other(vec![].into())),
            Err(container(2, 4))
        );
        assert_eq!(
            unpadded(PduSessionContainer::Other(vec![0x10, 0].into())),
            Err(Error::InvalidType {
                what: Part::PduSessionContainer,
                kind: 1
            })
        );
        let mut uplink = UplinkPduSessionInformation::new(1);
        uplink.unknown_new_ies = Some(UnknownNewIes {
            flags: vec![0x20].into(),
            content: vec![].into(),
        });
        assert_eq!(
            unpadded(PduSessionContainer::Uplink(uplink.clone())),
            Err(container(5, 8))
        );
        uplink.unknown_new_ies.as_mut().unwrap().content = vec![0; 3].into();
        assert!(unpadded(PduSessionContainer::Uplink(uplink.clone())).is_ok());
        uplink.ul_congestion_information = Some(1);
        assert_eq!(
            unpadded(PduSessionContainer::Uplink(uplink)),
            Err(container(10, 12))
        );
        let mut downlink = DownlinkPduSessionInformation::new(1);
        downlink.dl_mbs_qfi_sequence_number = Some(1);
        assert!(unpadded(PduSessionContainer::Downlink(downlink)).is_ok());
        // Congestion Information above 10000 is not checked: it can arrive.
        let mut congested = UplinkPduSessionInformation::new(1);
        congested.dl_congestion_information = Some(u16::MAX);
        assert!(unpadded(PduSessionContainer::Uplink(congested)).is_ok());
        packet.extension_headers = vec![ExtensionHeader::Other {
            kind: ExtensionHeaderType(0),
            content: vec![0, 0].into(),
        }]
        .into();
        let kept = |kind| Error::InvalidType {
            what: Part::ExtensionHeader,
            kind,
        };
        assert_eq!(packet.encode(), Err(kept(0)));
        // A type that has a variant of its own is not kept as octets.
        for &kind in ExtensionHeader::TYPES {
            packet.extension_headers = vec![ExtensionHeader::Other {
                kind,
                content: vec![0, 0].into(),
            }]
            .into();
            assert_eq!(packet.encode(), Err(kept(kind.0)));
        }
        packet.extension_headers = vec![ExtensionHeader::Other {
            kind: ExtensionHeaderType(0x21),
            content: vec![0].into(),
        }]
        .into();
        assert_eq!(
            packet.encode(),
            Err(Error::InvalidLength {
                what: Part::ExtensionHeader,
                length: 3,
                expected: 4
            })
        );
        packet.extension_headers = vec![ExtensionHeader::Other {
            kind: ExtensionHeaderType(0x21),
            content: vec![0; 1022].into(),
        }]
        .into();
        assert_eq!(
            packet.encode(),
            Err(Error::OutOfRange {
                what: Part::ExtensionHeader,
                value: 1024,
                max: 1020
            })
        );
        let mut downlink = DownlinkPduSessionInformation::new(1);
        downlink.ppi = Some(8);
        packet.extension_headers = vec![ExtensionHeader::PduSessionContainer(
            PduSessionContainer::Downlink(downlink),
        )]
        .into();
        assert_eq!(
            packet.encode(),
            Err(Error::OutOfRange {
                what: Part::Ppi,
                value: 8,
                max: 7
            })
        );
        assert_eq!(
            Packet::g_pdu(1, vec![0; 65536]).encode(),
            Err(Error::OutOfRange {
                what: Part::Length,
                value: 65536,
                max: 65535
            })
        );
        assert!(Packet::g_pdu(1, vec![0; 65535]).encode().is_ok());
    }

    /// The headers of a handover, and those that carry the frames of a RAN
    /// protocol, as figures 5.2.2.2-1 to 5.2.2.6-1 of TS 29.281 draw them.
    #[test]
    fn handover_and_forwarding_headers_on_the_wire() {
        crate::bounded(|| {
            let with = |header| {
                let mut packet = Packet::g_pdu(0x2001, vec![0x45]);
                packet.extension_headers.push(header);
                packet
            };
            // A PDCP PDU Number of 12 bits, between NG-RAN nodes.
            round_trip(
                &with(ExtensionHeader::PdcpPduNumber(0x0abc)),
                "34 ff 0009 00002001 0000 00 c0  01 0abc 00  45",
            );
            // 18 bits, then three spare octets: with the type of this release
            // and with that of earlier ones.
            for (legacy_type, kind) in [(false, "03"), (true, "82")] {
                let header = ExtensionHeader::LongPdcpPduNumber {
                    number: 0x2_abcd,
                    legacy_type,
                };
                round_trip(
                    &with(header),
                    &format!("34 ff 000d 00002001 0000 00 {kind}  02 02abcd 000000 00  45"),
                );
            }
            round_trip(
                &with(ExtensionHeader::ServiceClassIndicator(7)),
                "34 ff 0009 00002001 0000 00 20  01 07 00 00  45",
            );
            for (header, kind) in [
                (ExtensionHeader::RanContainer(vec![0xaa, 0xbb].into()), "81"),
                (
                    ExtensionHeader::XwRanContainer(vec![0xaa, 0xbb].into()),
                    "83",
                ),
                (
                    ExtensionHeader::NrRanContainer(vec![0xaa, 0xbb].into()),
                    "84",
                ),
            ] {
                assert!(header.comprehension_required());
                round_trip(
                    &with(header),
                    &format!("34 ff 0009 00002001 0000 00 {kind}  01 aabb 00  45"),
                );
            }
            // A frame of flow control, which a G-PDU carries without a T-PDU.
            let mut frame = Packet::g_pdu(0x2001, vec![]);
            frame
                .extension_headers
                .push(ExtensionHeader::NrRanContainer(
                    vec![1, 2, 3, 4, 5, 6].into(),
                ));
            round_trip(&frame, "34 ff 000c 00002001 0000 00 84  02 010203040506 00");
            // The End Marker of a forwarding tunnel between 5GS and EPS has the
            // PDU Session Container (§7.3.2).
            round_trip(
                &Packet::end_marker(0x2001)
                    .with_pdu_session_container(PduSessionContainer::downlink(9)),
                "34 fe 0008 00002001 0000 00 85  01 0009 00",
            );
        });
    }

    #[test]
    fn handover_headers_follow_the_receiver_and_the_sender_rules() {
        let decode = |wire: &str| Packet::decode(&hex(wire)).map(Packet::into_owned);
        let headers = |wire: &str| {
            let packet = decode(wire).unwrap();
            let headers = packet.extension_headers.iter();
            headers.map(ExtensionHeader::into_owned).collect::<Vec<_>>()
        };
        // Spare bits and octets that a sender set are not evaluated.
        assert_eq!(
            headers("34 ff 000c 00002001 0000 00 03  02 feabcd 112233 00"),
            [ExtensionHeader::LongPdcpPduNumber {
                number: 0x2_abcd,
                legacy_type: false
            }]
        );
        assert_eq!(
            headers("34 ff 0008 00002001 0000 00 20  01 87 ff 00"),
            [ExtensionHeader::ServiceClassIndicator(0x87)]
        );
        // All 16 bits of a PDCP PDU Number are kept: UTRAN uses them.
        assert_eq!(
            headers("34 ff 0008 00002001 0000 00 c0  01 ffff 00"),
            [ExtensionHeader::PdcpPduNumber(0xffff)]
        );
        // Each of the three has one length.
        for (kind, what, expected) in [
            ("c0", Part::PdcpPduNumber, 4),
            ("20", Part::ServiceClassIndicator, 4),
            ("03", Part::LongPdcpPduNumber, 8),
            ("82", Part::LongPdcpPduNumber, 8),
        ] {
            let other = if expected == 4 {
                "02 000000000000 00"
            } else {
                "01 0000 00"
            };
            let length = 4 + other.split_whitespace().map(str::len).sum::<usize>() / 2;
            assert_eq!(
                decode(&format!(
                    "34 ff {length:04x} 00002001 0000 00 {kind}  {other}"
                )),
                Err(Error::InvalidLength {
                    what,
                    length: 12 - expected,
                    expected
                })
            );
        }
        let encode = |header| {
            let mut packet = Packet::g_pdu(1, vec![]);
            packet.extension_headers.push(header);
            packet.encode()
        };
        assert_eq!(
            encode(ExtensionHeader::LongPdcpPduNumber {
                number: 0x4_0000,
                legacy_type: false
            }),
            Err(Error::OutOfRange {
                what: Part::LongPdcpPduNumber,
                value: 0x4_0000,
                max: 0x3_ffff
            })
        );
        // A container has its padding, as a header that is kept as octets.
        for (header, what) in [
            (
                ExtensionHeader::RanContainer(vec![1].into()),
                Part::RanContainer,
            ),
            (
                ExtensionHeader::XwRanContainer(vec![].into()),
                Part::XwRanContainer,
            ),
            (
                ExtensionHeader::NrRanContainer(vec![1, 2, 3].into()),
                Part::NrRanContainer,
            ),
        ] {
            let length = match &header {
                ExtensionHeader::RanContainer(content)
                | ExtensionHeader::XwRanContainer(content)
                | ExtensionHeader::NrRanContainer(content) => content.len() + 2,
                _ => unreachable!(),
            };
            assert_eq!(
                encode(header),
                Err(Error::InvalidLength {
                    what,
                    length,
                    expected: 4 * length.div_ceil(4)
                })
            );
        }
    }

    // Type 0x04 of this release and 0x86 of earlier ones, after a PDU Session
    // Container.
    #[test]
    fn a_pdu_set_information_container_keeps_its_frame() {
        crate::bounded(|| {
            let frame = vec![0x02, 0x26, 0xa5, 0x03, 0x07, 0x01, 0x02, 0x03, 0, 0];
            let header = |legacy_type| ExtensionHeader::PduSetInformationContainer {
                content: frame.clone().into(),
                legacy_type,
            };
            let mut packet = Packet::downlink(0x2001, 9, vec![0x45]);
            packet.extension_headers.push(header(false));
            round_trip(
                &packet,
                "34 ff 0015 00002001 0000 00 85  01 0009 04  03 02 26a5 03 07 010203 0000 00  45",
            );
            packet.extension_headers.to_mut()[1] = header(true);
            round_trip(
                &packet,
                "34 ff 0015 00002001 0000 00 85  01 0009 86  03 02 26a5 03 07 010203 0000 00  45",
            );
            assert_eq!(
                format!("{:?}", header(true)),
                "PduSetInformationContainer { content: 10 octets 0226a503070102030000, legacy_type: true }"
            );
        });
        let mut packet = Packet::downlink(0x2001, 9, vec![0x45]);
        packet
            .extension_headers
            .push(ExtensionHeader::PduSetInformationContainer {
                content: vec![0x00].into(),
                legacy_type: false,
            });
        assert_eq!(
            packet.encode(),
            Err(Error::InvalidLength {
                what: Part::PduSetInformationContainer,
                length: 3,
                expected: 4
            })
        );
    }

    #[test]
    fn information_elements() {
        let elements = vec![
            InformationElement::Recovery(0),
            InformationElement::TeidDataI(9),
            InformationElement::GtpUPeerAddress("2001:db8::1".parse().unwrap()),
            InformationElement::ExtensionHeaderTypeList(vec![
                ExtensionHeaderType::PDU_SESSION_CONTAINER,
            ]),
            InformationElement::Other {
                kind: InformationElementType::GTP_U_TUNNEL_STATUS_INFORMATION,
                value: vec![1, 2, 3, 4],
            },
            InformationElement::PrivateExtension {
                identifier: 0x1234,
                value: vec![5],
            },
        ];
        let wire = InformationElement::encode_all(&elements).unwrap();
        assert_eq!(
            wire,
            hex("0e00 1000000009 850010 20010db8000000000000000000000001
                 8d0185 e6000401020304 ff0003123405")
        );
        assert_eq!(InformationElement::decode_all(&wire).unwrap(), elements);
        for length in 1..wire.len() {
            // Every cut falls inside an element except the element ends.
            let ends = [2, 7, 26, 29, 36, 42];
            assert_eq!(
                InformationElement::decode_all(&wire[..length]).is_ok(),
                ends.contains(&length),
                "prefix of {length}"
            );
        }
        assert_eq!(
            InformationElement::decode_all(&[6, 0]),
            Err(Error::UnknownInformationElement(InformationElementType(6)))
        );
        for kind in [14, 133, 141, 255] {
            let other = InformationElement::Other {
                kind: InformationElementType(kind),
                value: vec![1],
            };
            assert_eq!(
                InformationElement::encode_all(&[other]),
                Err(Error::InvalidType {
                    what: Part::InformationElement,
                    kind
                })
            );
        }
        for (wire, length, expected) in [
            ("85 0003 010203", 3, 4),
            ("85 0005 0102030405", 5, 4),
            ("85 000f 0102030405060708090a0b0c0d0e0f", 15, 16),
        ] {
            assert_eq!(
                InformationElement::decode_all(&hex(wire)),
                Err(Error::InvalidLength {
                    what: Part::GtpUPeerAddress,
                    length,
                    expected
                })
            );
        }
        let echo = Packet::echo_response(1);
        assert_eq!(
            echo.information_elements().unwrap(),
            vec![InformationElement::Recovery(0)]
        );
    }
}
