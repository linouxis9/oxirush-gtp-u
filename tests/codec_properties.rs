use std::net::IpAddr;

use oxirush_gtp_u::{
    Cause, DownlinkPduSessionInformation, Error, ExtensionHeader, ExtensionHeaderType,
    InformationElement, InformationElementType, MessageType, OwnedExtensionHeader, OwnedOctets,
    OwnedPacket, OwnedPduSessionContainer, OwnedUnknownNewIes, OwnedUplinkPduSessionInformation,
    Packet, Part, PduSessionContainer, UplinkPduSessionInformation, UplinkTimeStamps, ip,
};
use proptest::collection::vec;
use proptest::option::of;
use proptest::prelude::*;

fn downlink() -> impl Strategy<Value = OwnedPduSessionContainer> {
    (
        0u8..64,
        any::<bool>(),
        of(0u8..8),
        of(any::<u64>()),
        of(0u32..1 << 24),
        of(any::<u32>()),
        (of(0u32..1 << 24), of(any::<u16>())),
    )
        .prop_map(
            |(qfi, rqi, ppi, time_stamp, sequence, mbs_sequence, burst)| {
                let mut information = DownlinkPduSessionInformation::new(qfi);
                information.rqi = rqi;
                information.ppi = ppi;
                information.dl_sending_time_stamp = time_stamp;
                information.dl_qfi_sequence_number = sequence;
                information.dl_mbs_qfi_sequence_number = mbs_sequence;
                if ppi.is_some() {
                    (information.burst_size, information.time_to_next_burst) = burst;
                }
                PduSessionContainer::Downlink(information)
            },
        )
}

/// With `valid`, values the encoder accepts: raw content padded. Without,
/// also unpadded, to check what the encoder lets through.
fn uplink(valid: bool) -> impl Strategy<Value = OwnedPduSessionContainer> {
    (
        0u8..64,
        of(any::<[u64; 3]>()),
        of(any::<u32>()),
        of(any::<u32>()),
        of(0u32..1 << 24),
        of(any::<u32>()),
        (of(any::<bool>()), of(any::<u16>()), of(any::<u16>())),
        (of(any::<u32>()), of(any::<u32>())),
        of((0u8..4, vec(any::<u8>(), 0..8))),
    )
        .prop_map(
            move |(qfi, time_stamps, dl, ul, sequence, n3_n9, known, bitrates, unknown)| {
                let mut information = UplinkPduSessionInformation::new(qfi);
                information.time_stamps =
                    time_stamps.map(|[dl_sending_repeated, dl_received, ul_sending]| {
                        UplinkTimeStamps {
                            dl_sending_repeated,
                            dl_received,
                            ul_sending,
                        }
                    });
                information.dl_delay_result = dl;
                information.ul_delay_result = ul;
                information.ul_qfi_sequence_number = sequence;
                information.n3_n9_delay_result = n3_n9;
                let (d1, ul_congestion, dl_congestion) = known;
                information.d1_ul_pdcp_delay_result_ind = d1;
                information.ul_congestion_information = ul_congestion;
                information.dl_congestion_information = dl_congestion;
                let (ul_bitrate, dl_bitrate) = bitrates;
                information.ul_available_bitrate = ul_bitrate;
                information.dl_available_bitrate = dl_bitrate;
                // Unknown flags 5 and 6, or an extension octet; decoding keeps the
                // padding in the content, so include it.
                information.unknown_new_ies = unknown.map(|(flags, mut content)| {
                    let flags = match flags {
                        0 => vec![0x80, 0x01],     // an extension octet
                        flags => vec![flags << 5], // New IE Flags 5 and 6
                    };
                    let mut length = 2
                        + time_stamps.map_or(0, |_| 24)
                        + dl.map_or(0, |_| 4)
                        + ul.map_or(0, |_| 4)
                        + sequence.map_or(0, |_| 3)
                        + n3_n9.map_or(0, |_| 4)
                        + flags.len()
                        + d1.map_or(0, |_| 1)
                        + ul_congestion.map_or(0, |_| 2)
                        + dl_congestion.map_or(0, |_| 2)
                        + ul_bitrate.map_or(0, |_| 4)
                        + dl_bitrate.map_or(0, |_| 4)
                        + content.len();
                    while valid && (length + 2) % 4 != 0 {
                        content.push(0);
                        length += 1;
                    }
                    oxirush_gtp_u::UnknownNewIes {
                        flags: flags.into(),
                        content: content.into(),
                    }
                });
                PduSessionContainer::Uplink(information)
            },
        )
}

/// With `valid`, content whose length plus 2 is a multiple of 4, as on the
/// wire; without, any length.
fn content(valid: bool) -> impl Strategy<Value = Vec<u8>> {
    (0usize..6, 0usize..4).prop_flat_map(move |(units, extra)| {
        let extra = if valid { 0 } else { extra };
        vec(any::<u8>(), units * 4 + 2 + extra)
    })
}

fn extension_header(valid: bool) -> impl Strategy<Value = OwnedExtensionHeader> {
    prop_oneof![
        any::<u16>().prop_map(ExtensionHeader::UdpPort),
        any::<u16>().prop_map(ExtensionHeader::PdcpPduNumber),
        (0u32..1 << 18, any::<bool>()).prop_map(|(number, legacy_type)| {
            ExtensionHeader::LongPdcpPduNumber {
                number,
                legacy_type,
            }
        }),
        any::<u8>().prop_map(ExtensionHeader::ServiceClassIndicator),
        content(valid).prop_map(|content| ExtensionHeader::RanContainer(content.into())),
        content(valid).prop_map(|content| ExtensionHeader::XwRanContainer(content.into())),
        content(valid).prop_map(|content| ExtensionHeader::NrRanContainer(content.into())),
        (content(valid), any::<bool>()).prop_map(|(content, legacy_type)| {
            ExtensionHeader::PduSetInformationContainer {
                content: content.into(),
                legacy_type,
            }
        }),
        downlink().prop_map(ExtensionHeader::PduSessionContainer),
        uplink(valid).prop_map(ExtensionHeader::PduSessionContainer),
        (2u8..16, content(valid)).prop_map(|(pdu_type, mut content)| {
            content[0] = pdu_type << 4 | (content[0] & 0x0f);
            ExtensionHeader::PduSessionContainer(PduSessionContainer::Other(content.into()))
        }),
        (
            (1u8..=255).prop_filter("typed", |kind| {
                !ExtensionHeader::TYPES.contains(&ExtensionHeaderType(*kind))
            }),
            content(valid)
        )
            .prop_map(|(kind, content)| ExtensionHeader::Other {
                kind: ExtensionHeaderType(kind),
                content: content.into()
            }),
    ]
}

/// A message with no extension header, one, or a chain of up to five, given
/// to it one at a time or as a `Vec`.
fn packet(valid: bool) -> impl Strategy<Value = OwnedPacket> {
    (
        any::<u8>(),
        any::<u32>(),
        of(any::<u16>()),
        of(any::<u8>()),
        vec(extension_header(valid), 0..6),
        vec(any::<u8>(), 0..64),
    )
        .prop_map(
            |(message_type, teid, sequence, n_pdu_number, headers, payload)| {
                let mut packet = Packet::new(MessageType(message_type), teid, payload);
                packet.sequence = sequence;
                packet.n_pdu_number = n_pdu_number;
                packet.extension_headers = headers.into();
                packet
            },
        )
}

fn information_element() -> impl Strategy<Value = InformationElement> {
    prop_oneof![
        any::<u8>().prop_map(|cause| InformationElement::Cause(Cause(cause))),
        any::<u8>().prop_map(InformationElement::Recovery),
        any::<u32>().prop_map(InformationElement::TeidDataI),
        proptest::sample::select(vec![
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
        ])
        .prop_flat_map(|(kind, length)| {
            vec(any::<u8>(), length).prop_map(move |value| InformationElement::Other {
                kind: InformationElementType(kind),
                value,
            })
        }),
        any::<IpAddr>().prop_map(InformationElement::GtpUPeerAddress),
        vec(any::<u8>().prop_map(ExtensionHeaderType), 0..8)
            .prop_map(InformationElement::ExtensionHeaderTypeList),
        (any::<u16>(), vec(any::<u8>(), 0..8)).prop_map(|(identifier, value)| {
            InformationElement::PrivateExtension { identifier, value }
        }),
        (
            (128u8..255).prop_filter("typed", |kind| ![133, 141].contains(kind)),
            vec(any::<u8>(), 0..8)
        )
            .prop_map(|(kind, value)| InformationElement::Other {
                kind: InformationElementType(kind),
                value
            }),
    ]
}

/// A GTP-U header with a consistent length and any flags, and a random rest.
fn plausible_message() -> impl Strategy<Value = Vec<u8>> {
    (0u8..16, any::<u8>(), vec(any::<u8>(), 0..96)).prop_map(|(flags, message_type, rest)| {
        let mut bytes = vec![0x30 | flags, message_type];
        bytes.extend_from_slice(&(rest.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 1]);
        bytes.extend_from_slice(&rest);
        bytes
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn decode_inverts_encode(packet in packet(true)) {
        let bytes = packet.encode().unwrap();
        let mut buffer = Vec::with_capacity(bytes.len() + 1);
        buffer.push(0xaa);
        packet.encode_into(&mut buffer).unwrap();
        prop_assert_eq!(&buffer[1..], &bytes);
        prop_assert_eq!(packet.encoded_len().unwrap(), bytes.len());
        // The header in place, in front of the payload.
        let header = packet.header_len().unwrap();
        let mut room = vec![0; header];
        room.extend_from_slice(&packet.payload);
        prop_assert_eq!(packet.encode_header(packet.payload.len(), &mut room[..header]), Ok(header));
        prop_assert_eq!(&room, &bytes);
        // The decoded message borrows its payload and encodes as it came.
        let decoded = Packet::decode(&bytes).unwrap();
        prop_assert!(decoded.payload.is_borrowed());
        prop_assert_eq!(decoded.payload.as_ptr(), bytes[header..].as_ptr());
        prop_assert_eq!(decoded.encode().unwrap(), bytes.clone());
        prop_assert_eq!(decoded.encoded_len().unwrap(), bytes.len());
        prop_assert_eq!(&decoded, &packet);
        // The QFI read from the container's octets is the decoded one.
        prop_assert_eq!(decoded.qfi(), packet.qfi());
        // Its headers decoded into a list encode the same.
        let mut listed = decoded.clone();
        listed.extension_headers.to_mut();
        prop_assert_eq!(listed.encode().unwrap(), bytes.clone());
        prop_assert_eq!(decoded.into_owned(), packet);
    }

    /// A chain of extension headers that is cut short, or that has a header
    /// of no octets, is an error wherever in the chain that is.
    #[test]
    fn a_chain_that_ends_badly_is_an_error(
        headers in vec(extension_header(true), 1..7),
        cut in any::<prop::sample::Index>(),
        emptied in any::<prop::sample::Index>(),
    ) {
        let mut packet = Packet::g_pdu(1, vec![]);
        packet.extension_headers = headers.clone().into();
        let bytes = packet.encode().unwrap();
        // The octets of the chain, of which the message keeps a part
        let chain = 12..bytes.len();
        let end = chain.start + cut.index(chain.len());
        let mut short = bytes[..end].to_vec();
        short[2..4].copy_from_slice(&((end - 8) as u16).to_be_bytes());
        prop_assert!(Packet::decode(&short).is_err());
        // The length octet of one header of the chain, set to none
        let mut start = chain.start;
        for header in &headers[..emptied.index(headers.len())] {
            let mut alone = Packet::g_pdu(1, vec![]);
            alone.extension_headers.push(header.clone());
            start += alone.encode().unwrap().len() - 12;
        }
        let mut empty = bytes.clone();
        empty[start] = 0;
        prop_assert_eq!(
            Packet::decode(&empty),
            Err(Error::InvalidLength {
                what: Part::ExtensionHeader,
                length: 0,
                expected: 4
            })
        );
    }

    /// The information of an uplink container, its new IEs of later
    /// releases and their octets are kept after the datagram, in their owned
    /// types.
    #[test]
    fn an_uplink_container_is_kept_after_its_datagram(container in uplink(true)) {
        let PduSessionContainer::Uplink(sent) = &container else { unreachable!() };
        let mut packet = Packet::g_pdu(1, vec![]);
        packet.extension_headers.push(ExtensionHeader::PduSessionContainer(container.clone()));
        let bytes = packet.encode().unwrap();
        let decoded = Packet::decode(&bytes).unwrap();
        let Some(PduSessionContainer::Uplink(information)) = decoded.pdu_session_container() else {
            panic!("no uplink container");
        };
        let unknown: Option<OwnedUnknownNewIes> =
            information.unknown_new_ies.clone().map(|unknown| unknown.into_owned());
        let flags: Option<OwnedOctets> =
            information.unknown_new_ies.clone().map(|unknown| unknown.flags.into_owned());
        let kept: OwnedUplinkPduSessionInformation = information.into_owned();
        drop(bytes);
        prop_assert_eq!(&kept, sent);
        prop_assert_eq!(unknown.as_ref(), sent.unknown_new_ies.as_ref());
        prop_assert_eq!(flags.as_ref(), sent.unknown_new_ies.as_ref().map(|unknown| &unknown.flags));
        for unknown in unknown.iter().chain(&kept.unknown_new_ies) {
            prop_assert!(!unknown.flags.is_borrowed() && !unknown.content.is_borrowed());
        }
    }

    #[test]
    fn whatever_encodes_decodes_to_the_same_value(packet in packet(false)) {
        if let Ok(bytes) = packet.encode() {
            prop_assert_eq!(Packet::decode(&bytes).unwrap(), packet);
        }
    }

    #[test]
    fn decoded_messages_encode_to_what_decodes_the_same(bytes in prop_oneof![
        plausible_message(),
        vec(any::<u8>(), 0..64),
    ]) {
        if let Ok(packet) = Packet::decode(&bytes) {
            let encoded = packet.encode().unwrap();
            prop_assert!(encoded.len() <= bytes.len());
            prop_assert_eq!(Packet::decode(&encoded).unwrap(), packet.clone());
            // Each header decoded, then written by its own encoder.
            let mut listed = packet;
            listed.extension_headers.to_mut();
            let encoded = listed.encode().unwrap();
            prop_assert!(encoded.len() <= bytes.len());
            prop_assert_eq!(Packet::decode(&encoded).unwrap(), listed);
        }
    }

    #[test]
    fn information_elements_round_trip(elements in vec(information_element(), 0..6)) {
        let bytes = InformationElement::encode_all(&elements).unwrap();
        prop_assert_eq!(InformationElement::decode_all(&bytes).unwrap(), elements);
    }

    #[test]
    fn decoders_accept_any_input(bytes in vec(any::<u8>(), 0..96)) {
        if let Ok(elements) = InformationElement::decode_all(&bytes) {
            let encoded = InformationElement::encode_all(&elements).unwrap();
            prop_assert_eq!(encoded, bytes.clone());
        }
        let _ = ip::parse_udp(&bytes);
    }
}

/// Information elements as a signalling message has them: in the ascending
/// order of their types, each once but the Private Extension.
#[cfg(feature = "tree")]
fn elements_in_their_order() -> impl Strategy<Value = Vec<InformationElement>> {
    vec(information_element(), 0..8).prop_map(|mut elements| {
        elements.sort_by_key(InformationElement::kind);
        elements.dedup_by(|later, earlier| {
            later.kind() == earlier.kind()
                && later.kind() != InformationElementType::PRIVATE_EXTENSION
        });
        elements
    })
}

#[cfg(feature = "tree")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// Every message comes back from its tree, whatever its payload: its
    /// information elements by their octets where a map does not hold them.
    #[test]
    fn a_message_comes_back_from_its_tree(packet in packet(true)) {
        let written = oxirush_gtp_u::tree::Tree::to_tree(&packet);
        let read: Packet = oxirush_gtp_u::tree::from_value(&written).unwrap();
        prop_assert_eq!(read, packet);
    }

    /// The elements of a signalling message in the order of their types are
    /// a map, member by member, and come back from it.
    #[test]
    fn elements_in_their_order_are_a_map(
        message_type in (0u8..255),
        elements in elements_in_their_order(),
    ) {
        let mut packet = Packet::new(MessageType(message_type), 0, Vec::new());
        packet.set_information_elements(&elements).unwrap();
        let written = oxirush_gtp_u::tree::Tree::to_tree(&packet);
        let ies = written["ies"].as_object().unwrap();
        prop_assert!(!ies.contains_key("octets"), "{}", written);
        let extensions = elements.iter().filter(|element| {
            element.kind() == InformationElementType::PRIVATE_EXTENSION
        });
        let lists = usize::from(extensions.count() > 0);
        let others = elements.iter().filter(|element| {
            element.kind() != InformationElementType::PRIVATE_EXTENSION
        });
        prop_assert_eq!(ies.len(), others.count() + lists);
        let read: Packet = oxirush_gtp_u::tree::from_value(&written).unwrap();
        prop_assert_eq!(read, packet);
    }
}
