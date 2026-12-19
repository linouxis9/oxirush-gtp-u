//! Decoding never panics, and what decodes encodes back to the same thing,
//! whatever its chain of extension headers.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxirush_gtp_u::{InformationElement, Packet, ip};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(packet) = Packet::decode(bytes) {
        // The payload is left in the datagram, and the copy is the same message
        assert!(packet.payload.is_borrowed());
        assert_eq!(packet.clone().into_owned(), packet);
        // The QFI read from the container's octets is the decoded one
        let container = packet.pdu_session_container();
        assert_eq!(
            packet.qfi(),
            container.and_then(|container| container.qfi())
        );
        let encoded = packet.encode().expect("a decoded message encodes");
        assert!(encoded.len() <= bytes.len());
        assert_eq!(Packet::decode(&encoded).as_ref(), Ok(&packet));
        // The header written in front of the payload is the same header
        let header = packet.header_len().expect("a decoded header encodes");
        let mut room = vec![0; header];
        room.extend_from_slice(&packet.payload);
        let written = packet.encode_header(packet.payload.len(), &mut room[..header]);
        assert_eq!(written, Ok(header));
        assert_eq!(room, encoded);
        // A header takes four octets of the datagram at least
        let headers: Vec<_> = packet.extension_headers.iter().collect();
        assert_eq!(headers.len(), packet.extension_headers.len());
        assert!(headers.len() <= bytes.len() / 4);
        // Each header decoded and written by its own encoder: the same list,
        // given one at a time or as a `Vec`, which encodes to the same octets
        let mut rebuilt = packet.clone();
        rebuilt.extension_headers = headers.iter().cloned().collect();
        assert_eq!(rebuilt, packet);
        let listed = rebuilt.encode().expect("decoded headers encode");
        assert!(listed.len() <= bytes.len());
        assert_eq!(Packet::decode(&listed).as_ref(), Ok(&packet));
        rebuilt.extension_headers = headers.into();
        assert_eq!(rebuilt, packet);
        assert_eq!(rebuilt.encode().as_ref(), Ok(&listed));
        if let Ok(elements) = packet.information_elements() {
            let encoded =
                InformationElement::encode_all(&elements).expect("decoded elements encode");
            assert_eq!(encoded, packet.payload);
        }
    }
    let _ = ip::parse_udp(bytes);
});
