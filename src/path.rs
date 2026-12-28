//! Path management of TS 29.281, for every node.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, MutexGuard, PoisonError};

use tokio::net::UdpSocket;
use tracing::debug;

use crate::capture::{Disposition, Reason, Reply};
use crate::datagram::DatagramSocket;
use crate::{Cause, ExtensionHeader, InformationElement, MessageType, OwnedPacket, Packet};

#[derive(Debug)]
enum PathAction {
    Forward,
    Discard(Reason),
    // Within the limit of replies.
    Reply {
        packet: OwnedPacket,
        to: SocketAddr,
        discard_reason: Option<Reason>,
    },
    // Within the limit of replies to messages without a tunnel.
    Notify {
        packet: OwnedPacket,
        to: SocketAddr,
        discard_reason: Reason,
    },
}

// Handles Echo Requests and unknown extension headers (TS 29.281 §5.2.1).
// Returns `None` for a message that needs more.
pub(crate) async fn answer(
    socket: &DatagramSocket,
    packet: &Packet<'_>,
    from: SocketAddr,
    relay: impl FnOnce(u32) -> bool,
) -> Option<(Disposition, Option<Reply>)> {
    let discarded = |reason| {
        debug!("GTP-U: dropped a message from {from}: {reason}");
        Disposition::Discarded(reason)
    };
    let action = classify(packet, from, socket.indication_port(), relay);
    Some(match action {
        PathAction::Forward => return None,
        PathAction::Discard(reason) => (discarded(reason), None),
        PathAction::Reply {
            packet,
            to,
            discard_reason,
        } => {
            let disposition = discard_reason.map_or(Disposition::Path, discarded);
            (disposition, Some(socket.send_reply(&packet, to).await))
        }
        PathAction::Notify {
            packet,
            to,
            discard_reason,
        } => {
            let disposition = discarded(discard_reason);
            (disposition, Some(socket.send_reply(&packet, to).await))
        }
    })
}

// For the fuzz targets, which have no socket. The flag says whether the message
// ends here.
#[cfg(fuzzing)]
pub(crate) fn reply(
    packet: &Packet<'_>,
    from: SocketAddr,
) -> (Option<(OwnedPacket, SocketAddr)>, bool) {
    match classify(packet, from, crate::PORT, |_| false) {
        PathAction::Forward => (None, false),
        PathAction::Discard(_) => (None, true),
        PathAction::Reply { packet, to, .. } | PathAction::Notify { packet, to, .. } => {
            (Some((packet, to)), true)
        }
    }
}

// Whether the receiver must understand an extension header that it does not.
pub(crate) fn not_understood(packet: &Packet<'_>) -> bool {
    unknown_required(packet, 0x80)
}

// As above, for a node that relays the message: neither of the ends of the tunnel.
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) fn not_understood_by_a_relay(packet: &Packet<'_>) -> bool {
    unknown_required(packet, 0xc0)
}

fn unknown_required(packet: &Packet<'_>, mask: u8) -> bool {
    packet.extension_headers.iter().any(
        |header| matches!(header, ExtensionHeader::Other { kind, .. } if kind.0 & mask == mask),
    )
}

// `port` is the destination port of a Notification.
fn classify(
    packet: &Packet<'_>,
    from: SocketAddr,
    port: u16,
    relay: impl FnOnce(u32) -> bool,
) -> PathAction {
    // TS 29.281 §5.2.1. Only the endpoint needs to understand 10 headers.
    // Ask for the relay role only when an unknown header could require it.
    if not_understood(packet)
        && (packet.message_type != MessageType::G_PDU
            || unknown_required(packet, 0xc0)
            || !relay(packet.teid))
    {
        let reason = Reason::ExtensionHeader;
        if matches!(
            packet.message_type,
            MessageType::ECHO_REQUEST | MessageType::G_PDU
        ) {
            // The types with a variant. Messages with other optional types are
            // delivered too.
            let notification =
                Packet::supported_extension_headers_notification(ExtensionHeader::TYPES);
            return PathAction::Notify {
                packet: notification,
                to: at_port(from, port),
                discard_reason: reason,
            };
        }
        return PathAction::Discard(reason);
    }
    // TS 29.281 §9.1 and TS 29.060 §11.1.10: ascending order of type. The codec
    // keeps the received order.
    if packet.message_type != MessageType::G_PDU
        && packet.information_elements().is_ok_and(|elements| {
            elements
                .windows(2)
                .any(|pair| pair[0].kind() > pair[1].kind())
        })
    {
        let reason = Reason::IesOutOfOrder;
        if packet.message_type == MessageType::ECHO_REQUEST {
            // TS 29.060 §11.1.10 asks for Cause 193. The Echo Response keeps its
            // mandatory Recovery.
            let response = echo_error_response(packet.sequence.unwrap_or(0));
            return PathAction::Reply {
                packet: response,
                to: from,
                discard_reason: Some(reason),
            };
        }
        return PathAction::Discard(reason);
    }
    if packet.message_type == MessageType::ECHO_REQUEST {
        let response = Packet::echo_response(packet.sequence.unwrap_or(0));
        return PathAction::Reply {
            packet: response,
            to: from,
            discard_reason: None,
        };
    }
    PathAction::Forward
}

// Answers a complete Echo Request with a wrong Length (TS 29.060 §11.1.2).
// Truncated headers and other versions get no reply.
pub(crate) async fn answer_length_error(
    socket: &DatagramSocket,
    bytes: &[u8],
    from: SocketAddr,
) -> Option<Reply> {
    let response = length_error_response(bytes)?;
    Some(socket.send_reply(&response, from).await)
}

pub(crate) fn length_error_response(bytes: &[u8]) -> Option<OwnedPacket> {
    let header = bytes.first_chunk::<8>()?;
    let flags = header[0];
    if flags & 0xf0 != 0x30 || header[1] != MessageType::ECHO_REQUEST.0 {
        return None;
    }
    let header_length = if flags & 0x07 != 0 { 12 } else { 8 };
    if bytes.len() < header_length {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if length == bytes.len() - 8 {
        return None;
    }
    let sequence = if flags & 0x02 != 0 {
        u16::from_be_bytes([bytes[8], bytes[9]])
    } else {
        0
    };
    Some(echo_error_response(sequence))
}

fn echo_error_response(sequence: u16) -> OwnedPacket {
    let mut response = Packet::echo_response(sequence);
    response.payload = InformationElement::encode_all(&[
        InformationElement::Cause(Cause::INVALID_MESSAGE_FORMAT),
        InformationElement::Recovery(0),
    ])
    .expect("fixed-length Cause and Recovery IEs encode")
    .into();
    response
}

// The reply to a G-PDU of an unknown tunnel (TS 29.281 §7.3.1), sent to `port`.
// `None` for TEID 0.
pub(crate) fn error_indication(
    socket: &UdpSocket,
    teid: u32,
    from: SocketAddr,
    port: u16,
) -> Option<(OwnedPacket, SocketAddr)> {
    if teid == 0 {
        return None;
    }
    let Ok(local) = socket
        .local_addr()
        .map(|address| address.ip().to_canonical())
    else {
        debug!("GTP-U: no local address toward {from} for an Error Indication");
        return None;
    };
    let mut indication = Packet::error_indication(teid, local);
    indication
        .extension_headers
        .push(ExtensionHeader::UdpPort(from.port()));
    Some((indication, at_port(from, port)))
}

// Keeps the flow information and the scope of an IPv6 address.
fn at_port(mut address: SocketAddr, port: u16) -> SocketAddr {
    address.set_port(port);
    address
}

pub(crate) async fn send(socket: &UdpSocket, packet: &Packet<'_>, to: SocketAddr) -> Reply {
    let Ok(octets) = packet.encode() else {
        return Reply::Failed;
    };
    if let Err(error) = socket.send_to(&octets, to).await {
        debug!("GTP-U: reply to {to} failed: {error}");
        return Reply::Failed;
    }
    let to = canonical(to);
    Reply::Sent { octets, to }
}

// An IPv6 socket needs an IPv4 address in its mapped form.
pub(crate) fn destination(ipv6_socket: bool, address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V4(ip) if ipv6_socket => {
            SocketAddr::new(ip.to_ipv6_mapped().into(), address.port())
        }
        _ => address,
    }
}

// Turns an IPv4-mapped address into the IPv4 address.
pub(crate) fn canonical(address: SocketAddr) -> SocketAddr {
    match address.ip().to_canonical() {
        IpAddr::V4(ip) => SocketAddr::new(ip.into(), address.port()),
        IpAddr::V6(_) => address,
    }
}

// Some systems report the ICMP errors of earlier datagrams on a receive.
pub(crate) fn transient(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionRefused, ConnectionReset, Interrupted};
    matches!(
        error.kind(),
        ConnectionRefused | ConnectionReset | Interrupted
    )
}

// TS 29.281 §5.1 allows zero only for the peer's TEID.
pub(crate) fn local_teid(teid: u32) -> std::io::Result<()> {
    if teid == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid local TEID: 0 is not allowed (TS 29.281 §5.1)",
        ));
    }
    Ok(())
}

// Fails with the error that encoding would give.
pub(crate) fn qfi(qfi: u8) -> std::io::Result<()> {
    crate::extension::check_qfi(qfi)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
}

// The TEID and the address of the peer that an Error Indication names.
pub(crate) fn indicated_tunnel(packet: &Packet<'_>) -> Option<(u32, IpAddr)> {
    let elements = packet.information_elements().ok()?;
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

// The data stays consistent even if a holder panicked.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ExtensionHeaderType;
    use crate::PORT;
    use std::net::{Ipv4Addr, SocketAddrV6};

    #[test]
    fn the_errors_of_an_earlier_datagram_are_transient() {
        use std::io::{Error, ErrorKind};
        let earlier = [
            ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionReset,
            ErrorKind::Interrupted,
        ];
        for kind in earlier {
            assert!(transient(&Error::from(kind)), "{kind:?}");
        }
        let of_the_socket = [
            ErrorKind::Other,
            ErrorKind::NotConnected,
            ErrorKind::InvalidInput,
            ErrorKind::OutOfMemory,
        ];
        for kind in of_the_socket {
            assert!(!transient(&Error::from(kind)), "{kind:?}");
        }
    }

    #[test]
    fn an_ipv6_socket_reaches_an_ipv4_peer_at_its_mapped_address() {
        let peer: SocketAddr = "192.0.2.1:2152".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:2152".parse().unwrap();
        assert_eq!(destination(true, peer), mapped);
        assert_eq!(destination(false, peer), peer);
        let ipv6: SocketAddr = "[2001:db8::1]:2152".parse().unwrap();
        assert_eq!(destination(true, ipv6), ipv6);
    }

    #[test]
    fn path_decisions_preserve_reply_ports_and_discard_policy() {
        let from: SocketAddr = "[fe80::1%7]:49152".parse().unwrap();
        match classify(&Packet::echo_request(42), from, PORT, |_| false) {
            PathAction::Reply {
                packet,
                to,
                discard_reason,
            } => {
                assert_eq!(to, from);
                assert_eq!(packet, Packet::echo_response(42));
                assert_eq!(discard_reason, None);
            }
            other => panic!("unexpected action: {other:?}"),
        }
        let mut packet = Packet::g_pdu(1, vec![]);
        packet.extension_headers.push(ExtensionHeader::Other {
            kind: ExtensionHeaderType(0xc5),
            content: vec![0, 0].into(),
        });
        match classify(&packet, from, 2153, |_| false) {
            PathAction::Notify { packet, to, .. } => {
                assert_eq!(to, at_port(from, 2153));
                assert_eq!(
                    packet.message_type,
                    MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION
                );
            }
            other => panic!("unexpected action: {other:?}"),
        }
        packet.message_type = MessageType::END_MARKER;
        assert!(matches!(
            classify(&packet, from, PORT, |_| false),
            PathAction::Discard(_)
        ));
        assert!(matches!(
            classify(&Packet::g_pdu(1, vec![1]), from, PORT, |_| false),
            PathAction::Forward
        ));
    }

    #[test]
    fn ies_of_one_type_in_a_row_are_in_order() {
        let from: SocketAddr = "192.0.2.1:2152".parse().unwrap();
        let mut request = Packet::echo_request(42);
        let extension = |identifier| InformationElement::PrivateExtension {
            identifier,
            value: vec![],
        };
        request.payload = InformationElement::encode_all(&[extension(1), extension(2)])
            .unwrap()
            .into();
        match classify(&request, from, PORT, |_| false) {
            PathAction::Reply {
                packet,
                discard_reason,
                ..
            } => {
                assert_eq!(packet, Packet::echo_response(42));
                assert_eq!(discard_reason, None);
            }
            other => panic!("unexpected action: {other:?}"),
        }
    }

    #[test]
    fn malformed_echo_length_classification_requires_a_complete_supported_header() {
        let valid = Packet::echo_request(42).encode().unwrap();
        assert!(length_error_response(&valid).is_none());
        let mut invalid = valid.clone();
        invalid[3] += 1;
        let response = length_error_response(&invalid).unwrap();
        assert_eq!(response.sequence, Some(42));
        assert_eq!(
            response.information_elements().unwrap()[0],
            InformationElement::Cause(Cause::INVALID_MESSAGE_FORMAT)
        );
        for end in 0..invalid.len() {
            assert!(length_error_response(&invalid[..end]).is_none());
        }
        invalid[0] = 0x52;
        assert!(length_error_response(&invalid).is_none());
        // The response has sequence number 0.
        let response = length_error_response(&[0x30, 1, 0, 1, 0, 0, 0, 0]).unwrap();
        assert_eq!(response.sequence, Some(0));
    }

    #[test]
    fn path_reply_port_preserves_native_ipv6_metadata() {
        let address = SocketAddr::V6(SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            49152,
            0x12345,
            7,
        ));
        let mut expected = address;
        expected.set_port(PORT);
        assert_eq!(at_port(address, PORT), expected);
    }

    #[test]
    fn canonicalization_preserves_native_ipv6_and_converts_mapped_ipv4() {
        let address = SocketAddr::V6(SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            2152,
            0x12345,
            7,
        ));
        assert_eq!(canonical(address), address);

        let ipv4 = Ipv4Addr::new(192, 0, 2, 1);
        let native = SocketAddr::new(ipv4.into(), 2152);
        assert_eq!(canonical(native), native);
        let mapped = SocketAddr::V6(SocketAddrV6::new(ipv4.to_ipv6_mapped(), 2152, 0, 0));
        assert_eq!(canonical(mapped), native);
    }
}
