//! The capture of an endpoint and of the test peer: each line of the table of
//! what a socket does with a datagram, and the rules of its queue.
// Tests that need a second loopback address are left out on macOS.
#![cfg(not(target_os = "macos"))]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use oxirush_gtp_u::capture::{CapturedDatagram, Disposition, Reason, Reply};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{
    Endpoint, ExtensionHeader, ExtensionHeaderType, InformationElement, LocalTunnel, MessageType,
    Packet, Payload, ReceivedPacket, RemoteTunnel,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc::Receiver;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(2);

async fn captured<T>(capture: &mut Receiver<CapturedDatagram<T>>) -> CapturedDatagram<T> {
    let next = timeout(WAIT, capture.recv()).await;
    next.expect("a datagram in the capture")
        .expect("the capture is open")
}

/// Whether `receiver` has nothing for a while.
async fn quiet<T>(receiver: &mut Receiver<T>) -> bool {
    timeout(Duration::from_millis(200), receiver.recv())
        .await
        .is_err()
}

/// The kind of a reply that was sent, its octets decoded, and where it went.
fn sent(reply: &Option<Reply>) -> (MessageType, Packet<'_>, SocketAddr) {
    let Some(Reply::Sent { octets, to }) = reply else {
        panic!("a reply that was sent: {reply:?}");
    };
    let packet = Packet::decode(octets).unwrap();
    (packet.message_type, packet, *to)
}

/// A G-PDU with an extension header that a node must comprehend and does
/// not, or another message with it.
fn with_unknown_header(mut packet: Packet) -> Vec<u8> {
    packet.extension_headers.push(ExtensionHeader::Other {
        kind: ExtensionHeaderType(0xc5),
        content: vec![0, 0].into(),
    });
    packet.encode().unwrap()
}

/// A message whose information elements are out of the order of their
/// types: Recovery after TEID Data I.
fn out_of_order(message_type: MessageType) -> Vec<u8> {
    let mut packet = Packet::new(message_type, 0, vec![16, 0, 0, 0x50, 1, 14, 0]);
    packet.sequence = Some(3);
    packet.encode().unwrap()
}

/// An endpoint with the tunnel of RAN UE 1, session 5, to a peer at
/// 127.0.0.`host`, and its capture open.
struct Gnb {
    endpoint: Endpoint,
    received: Receiver<ReceivedPacket>,
    capture: Receiver<CapturedDatagram<LocalTunnel>>,
    peer: UdpSocket,
    remote: RemoteTunnel,
    teid: u32,
}

impl Gnb {
    async fn new(host: u8) -> Self {
        let (endpoint, received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, host), 0))
            .await
            .unwrap();
        let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x5001);
        let teid = endpoint
            .install(1, 5, remote, Some(9), Payload::Ip)
            .unwrap();
        let capture = endpoint.capture();
        Self {
            endpoint,
            received,
            capture,
            peer,
            remote,
            teid,
        }
    }

    async fn send(&self, octets: &[u8]) {
        let to = self.endpoint.local_addr().unwrap();
        self.peer.send_to(octets, to).await.unwrap();
    }

    /// Send `octets` `count` times, at the pace at which the socket reads
    /// them, so that its buffer drops none.
    async fn flood(&self, octets: &[u8], count: u64) {
        let start = self.endpoint.stats().received_datagrams;
        for sent in 1..=count {
            self.send(octets).await;
            if sent % 64 == 0 || sent == count {
                let deadline = tokio::time::Instant::now() + WAIT;
                while self.endpoint.stats().received_datagrams < start + sent {
                    assert!(tokio::time::Instant::now() < deadline);
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        }
    }

    /// The tunnel of RAN UE 1, session 5, as the capture names it.
    fn tunnel(&self) -> Option<(u32, u8, u32)> {
        Some((1, 5, self.teid))
    }

    /// What the capture has for `octets`: their tunnel, the disposition and the
    /// reply; the octets and where they came from are checked.
    async fn capture(
        &mut self,
        octets: &[u8],
    ) -> (Option<(u32, u8, u32)>, Disposition, Option<Reply>) {
        self.send(octets).await;
        let datagram = captured(&mut self.capture).await;
        assert_eq!(datagram.octets, octets);
        assert_eq!(datagram.from, self.peer.local_addr().unwrap());
        let tunnel =
            (datagram.tunnel).map(|tunnel| (tunnel.ran_id, tunnel.session_id, tunnel.teid));
        (tunnel, datagram.disposition, datagram.reply)
    }
}

/// Each line of the table, on an endpoint: the tunnel that a datagram
/// names, what the socket did with it, and the reply that it drew.
#[tokio::test]
async fn an_endpoint_s_capture_has_what_the_socket_did_with_each_datagram() {
    let mut gnb = Gnb::new(71).await;
    let peer = gnb.peer.local_addr().unwrap();
    let user_plane_port = SocketAddr::new(peer.ip(), oxirush_gtp_u::PORT);
    let discarded = Disposition::Discarded;

    // Octets that do not decode, and an Echo Request whose Length is wrong
    assert_eq!(
        gnb.capture(&[0x30, 0xff]).await,
        (None, discarded(Reason::Undecodable), None)
    );
    let mut wrong_length = Packet::echo_request(4).encode().unwrap();
    wrong_length[3] += 1;
    let (tunnel, disposition, reply) = gnb.capture(&wrong_length).await;
    assert_eq!(
        (tunnel, disposition),
        (None, discarded(Reason::Undecodable))
    );
    let (kind, response, to) = sent(&reply);
    assert_eq!((kind, to), (MessageType::ECHO_RESPONSE, peer));
    assert!(
        response
            .information_elements()
            .unwrap()
            .contains(&InformationElement::Cause(
                oxirush_gtp_u::Cause::INVALID_MESSAGE_FORMAT
            ))
    );

    // An Echo Request, one whose IEs are out of their order, one with an
    // extension header that the socket must comprehend
    let (tunnel, disposition, reply) = gnb
        .capture(&Packet::echo_request(5).encode().unwrap())
        .await;
    assert_eq!((tunnel, disposition), (None, Disposition::Path));
    assert_eq!(sent(&reply).1, Packet::echo_response(5));
    let (tunnel, disposition, reply) = gnb.capture(&out_of_order(MessageType::ECHO_REQUEST)).await;
    assert_eq!(
        (tunnel, disposition),
        (None, discarded(Reason::IesOutOfOrder))
    );
    assert_eq!(sent(&reply).0, MessageType::ECHO_RESPONSE);
    let notification = MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION;
    let (tunnel, disposition, reply) = gnb
        .capture(&with_unknown_header(Packet::echo_request(6)))
        .await;
    assert_eq!(
        (tunnel, disposition),
        (None, discarded(Reason::ExtensionHeader))
    );
    assert_eq!(
        (sent(&reply).0, sent(&reply).2),
        (notification, user_plane_port)
    );

    // A G-PDU of the tunnel with such a header, and another message
    let (tunnel, disposition, reply) = gnb
        .capture(&with_unknown_header(Packet::g_pdu(gnb.teid, vec![0x45])))
        .await;
    assert_eq!(
        (tunnel, disposition),
        (gnb.tunnel(), discarded(Reason::ExtensionHeader))
    );
    assert_eq!(sent(&reply).0, notification);
    let marker = with_unknown_header(Packet::end_marker(gnb.teid));
    assert_eq!(
        gnb.capture(&marker).await,
        (gnb.tunnel(), discarded(Reason::ExtensionHeader), None)
    );
    // An Error Indication with its GTP-U Peer Address before its TEID Data I
    let mut elements = vec![133, 0, 4, 127, 0, 0, 71, 16];
    elements.extend(gnb.remote.teid.to_be_bytes());
    let mut indication = Packet::new(MessageType::ERROR_INDICATION, 0, elements);
    indication.sequence = Some(1);
    assert_eq!(
        gnb.capture(&indication.encode().unwrap()).await,
        (gnb.tunnel(), discarded(Reason::IesOutOfOrder), None)
    );

    // An End Marker and a Tunnel Status of the tunnel, which the receiver of
    // `bind` does not have while the capture is open
    assert_eq!(
        gnb.capture(&Packet::end_marker(gnb.teid).encode().unwrap())
            .await,
        (gnb.tunnel(), Disposition::Tunnel, None)
    );
    let status = Packet::new(MessageType::TUNNEL_STATUS, gnb.teid, Vec::new());
    assert_eq!(
        gnb.capture(&status.encode().unwrap()).await,
        (gnb.tunnel(), Disposition::Tunnel, None)
    );
    // A G-PDU of no tunnel, and one on TEID 0, which draws no answer; an
    // End Marker of no tunnel
    let (tunnel, disposition, reply) = gnb
        .capture(&Packet::g_pdu(77, vec![0x45]).encode().unwrap())
        .await;
    assert_eq!((tunnel, disposition), (None, discarded(Reason::NoTunnel)));
    assert_eq!(
        (sent(&reply).0, sent(&reply).2),
        (MessageType::ERROR_INDICATION, user_plane_port)
    );
    let zero = Packet::g_pdu(0, vec![0x45]).encode().unwrap();
    assert_eq!(
        gnb.capture(&zero).await,
        (None, discarded(Reason::NoTunnel), None)
    );
    let marker = Packet::end_marker(77).encode().unwrap();
    assert_eq!(
        gnb.capture(&marker).await,
        (None, discarded(Reason::NoTunnel), None)
    );

    // An Error Indication of the far end of the tunnel, and of no tunnel
    let indication = Packet::error_indication(gnb.remote.teid, peer.ip());
    assert_eq!(
        gnb.capture(&indication.encode().unwrap()).await,
        (gnb.tunnel(), Disposition::Tunnel, None)
    );
    let indication = Packet::error_indication(gnb.remote.teid + 1, peer.ip());
    assert_eq!(
        gnb.capture(&indication.encode().unwrap()).await,
        (None, discarded(Reason::NamesNoTunnel), None)
    );

    // An Echo Response to no request, Notifications with and without
    // their list, and a message of another type
    let response = Packet::echo_response(9).encode().unwrap();
    assert_eq!(
        gnb.capture(&response).await,
        (None, discarded(Reason::NoRequest), None)
    );
    let listed = Packet::supported_extension_headers_notification(&[ExtensionHeaderType::UDP_PORT])
        .encode()
        .unwrap();
    assert_eq!(gnb.capture(&listed).await, (None, Disposition::Path, None));
    let unlisted = Packet::new(notification, 0, Vec::new()).encode().unwrap();
    assert_eq!(
        gnb.capture(&unlisted).await,
        (None, discarded(Reason::MissingIe), None)
    );
    let other = Packet::new(MessageType(3), 0, Vec::new()).encode().unwrap();
    assert_eq!(
        gnb.capture(&other).await,
        (None, discarded(Reason::UnknownType), None)
    );

    assert!(
        quiet(&mut gnb.received).await,
        "the receiver of bind has none of them"
    );
}

/// An Echo Response to a request of `echo` is path management.
#[tokio::test]
async fn an_echo_response_to_a_request_is_path_management() {
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (upf, _observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut capture = gnb.capture();
    gnb.echo(upf.local_addr().unwrap()).await.unwrap();
    let response = captured(&mut capture).await;
    assert_eq!(
        response.packet().unwrap().message_type,
        MessageType::ECHO_RESPONSE
    );
    assert_eq!(
        (response.tunnel, response.disposition),
        (None, Disposition::Path)
    );
    assert_eq!(response.from, upf.local_addr().unwrap());
}

/// The capture has the G-PDUs of the tunnels that were asked for, and the
/// receiver of `bind` those of the others; the mark is the tunnel's.
#[tokio::test]
async fn the_capture_has_the_g_pdus_of_the_tunnels_asked_for() {
    let mut gnb = Gnb::new(1).await;
    let other = gnb
        .endpoint
        .install(2, 1, gnb.remote, None, Payload::Ip)
        .unwrap();
    assert_eq!(gnb.endpoint.capture_tunnel_drops(1, 5), None);
    let error = gnb.endpoint.capture_tunnel(3, 1, true).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    gnb.endpoint.capture_tunnel(1, 5, true).unwrap();
    assert_eq!(gnb.endpoint.capture_tunnel_drops(1, 5), Some(0));
    let asked = Packet::downlink(gnb.teid, 9, vec![0x45, 1])
        .encode()
        .unwrap();
    assert_eq!(
        gnb.capture(&asked).await,
        (gnb.tunnel(), Disposition::Tunnel, None)
    );
    let not_asked = Packet::g_pdu(other, vec![0x45, 2]);
    gnb.send(&not_asked.encode().unwrap()).await;
    let received = timeout(WAIT, gnb.received.recv()).await.unwrap().unwrap();
    assert_eq!((received.ran_id, received.packet), (2, not_asked));
    assert!(quiet(&mut gnb.capture).await);
    assert!(quiet(&mut gnb.received).await);

    // Installed again, the tunnel keeps its mark; removed, it loses it
    gnb.endpoint
        .install(1, 5, gnb.remote, Some(9), Payload::Ip)
        .unwrap();
    assert_eq!(gnb.endpoint.capture_tunnel_drops(1, 5), Some(0));
    gnb.endpoint.remove(1, 5);
    gnb.endpoint
        .install(1, 5, gnb.remote, Some(9), Payload::Ip)
        .unwrap();
    assert_eq!(gnb.endpoint.capture_tunnel_drops(1, 5), None);
    gnb.endpoint.capture_tunnel(1, 5, true).unwrap();
    gnb.endpoint.capture_tunnel(1, 5, false).unwrap();
    assert_eq!(gnb.endpoint.capture_tunnel_drops(1, 5), None);
}

/// A second capture ends the first; a capture whose receiver was dropped loses
/// no datagram: the next one goes as on a socket without a capture.
#[tokio::test]
async fn a_dropped_capture_loses_no_datagram() {
    let mut gnb = Gnb::new(1).await;
    let mut second = gnb.endpoint.capture();
    assert!(timeout(WAIT, gnb.capture.recv()).await.unwrap().is_none());
    let marker = Packet::end_marker(gnb.teid);
    gnb.send(&marker.encode().unwrap()).await;
    assert_eq!(captured(&mut second).await.disposition, Disposition::Tunnel);
    drop(second);
    gnb.send(&marker.encode().unwrap()).await;
    let received = timeout(WAIT, gnb.received.recv()).await.unwrap().unwrap();
    assert_eq!(received.packet, marker);
}

/// The G-PDUs of a tunnel that find the capture with its last 256 places, and
/// no more, free are counted for the tunnel and in their class; the other
/// datagrams take those places.
#[tokio::test]
async fn a_full_capture_counts_its_drops_by_class_and_tunnel() {
    let mut gnb = Gnb::new(1).await;
    gnb.endpoint.capture_tunnel(1, 5, true).unwrap();
    let g_pdu = Packet::g_pdu(gnb.teid, vec![0x45]).encode().unwrap();
    gnb.flood(&g_pdu, 800).await;
    let marker = Packet::end_marker(gnb.teid).encode().unwrap();
    gnb.flood(&marker, 300).await;
    let stats = gnb.endpoint.capture_stats();
    assert_eq!(
        (stats.tunnel_g_pdu_drops, stats.other_drops),
        (800 - 768, 300 - 256)
    );
    assert_eq!(gnb.endpoint.capture_tunnel_drops(1, 5), Some(800 - 768));
    let mut kinds = Vec::new();
    while let Ok(datagram) = gnb.capture.try_recv() {
        kinds.push(datagram.packet().unwrap().message_type);
    }
    assert_eq!(kinds.len(), 1024);
    assert_eq!(
        kinds
            .iter()
            .filter(|kind| **kind == MessageType::G_PDU)
            .count(),
        768
    );
    assert!(quiet(&mut gnb.received).await);
}

/// A G-PDU of no tunnel that the socket did not answer, past its limit of
/// replies, is not in the capture: it is counted.
#[tokio::test]
async fn an_unanswered_g_pdu_of_no_tunnel_is_left_out() {
    let mut gnb = Gnb::new(73).await;
    let g_pdu = Packet::g_pdu(77, vec![0x45]).encode().unwrap();
    gnb.flood(&g_pdu, 1500).await;
    let stats = gnb.endpoint.capture_stats();
    assert!(gnb.endpoint.stats().suppressed_replies > 0);
    assert!(stats.refused_g_pdus_left_out >= gnb.endpoint.stats().suppressed_replies);
    let mut answered = 0;
    while let Ok(datagram) = gnb.capture.try_recv() {
        assert_eq!(sent(&datagram.reply).0, MessageType::ERROR_INDICATION);
        answered += 1;
    }
    assert_eq!(answered, 768);
    let kept = answered + stats.refused_g_pdu_drops;
    assert_eq!(kept + stats.refused_g_pdus_left_out, 1500);
}

/// A test peer with sessions 0x1001, of IPv4, and 0x1002 from a gNB at
/// 127.0.0.72, and its capture open.
struct Peer {
    upf: UpfSimulator,
    observed: Receiver<oxirush_gtp_u::upf_sim::UplinkPacket>,
    capture: Receiver<CapturedDatagram<Session>>,
    gnb: UdpSocket,
    session: Session,
}

impl Peer {
    async fn new() -> Self {
        let (upf, observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let gnb = UdpSocket::bind("127.0.0.72:0").await.unwrap();
        let session = Session::new(
            0x1001,
            RemoteTunnel::new(gnb.local_addr().unwrap(), 0x2001),
            9,
        )
        .without_ipv6();
        upf.set_session(session).unwrap();
        let other = Session::new(
            0x1002,
            RemoteTunnel::new(gnb.local_addr().unwrap(), 0x2002),
            9,
        );
        upf.set_session(other).unwrap();
        upf.set_echo_service(false);
        let capture = upf.capture();
        Self {
            upf,
            observed,
            capture,
            gnb,
            session,
        }
    }

    async fn capture(&mut self, octets: &[u8]) -> (Option<u32>, Disposition, Option<Reply>) {
        let to = self.upf.local_addr().unwrap();
        self.gnb.send_to(octets, to).await.unwrap();
        let datagram = captured(&mut self.capture).await;
        assert_eq!(datagram.octets, octets);
        let tunnel = datagram.tunnel.map(|session| session.uplink_teid);
        (tunnel, datagram.disposition, datagram.reply)
    }
}

/// Each line of the table, on the test peer, which names a session by its
/// uplink TEID, or by its downlink end for an Error Indication.
#[tokio::test]
async fn the_test_peer_s_capture_has_what_the_socket_did_with_each_datagram() {
    let mut peer = Peer::new().await;
    let gnb = peer.gnb.local_addr().unwrap();
    let discarded = Disposition::Discarded;
    let uplink = |teid| Packet::uplink(teid, 9, vec![0x45, 0]).encode().unwrap();

    // A G-PDU of a session asked for, and of one that was not
    peer.upf.capture_session(0x1001, true).unwrap();
    assert_eq!(peer.upf.capture_session_drops(0x1001), Some(0));
    assert_eq!(
        peer.capture(&uplink(0x1001)).await,
        (Some(0x1001), Disposition::Tunnel, None)
    );
    let to = peer.upf.local_addr().unwrap();
    peer.gnb.send_to(&uplink(0x1002), to).await.unwrap();
    let observed = timeout(WAIT, peer.observed.recv()).await.unwrap().unwrap();
    assert_eq!(observed.uplink_teid, 0x1002);
    assert!(quiet(&mut peer.capture).await);
    // An IPv6 packet of an IPv4 session
    let ipv6 = Packet::uplink(0x1001, 9, vec![0x60, 0]).encode().unwrap();
    assert_eq!(
        peer.capture(&ipv6).await,
        (Some(0x1001), discarded(Reason::OtherFamily), None)
    );
    assert!(quiet(&mut peer.observed).await);

    // A G-PDU of no session; End Markers of a session and of none
    let (tunnel, disposition, reply) = peer.capture(&uplink(0x1003)).await;
    assert_eq!((tunnel, disposition), (None, discarded(Reason::NoTunnel)));
    assert_eq!(sent(&reply).0, MessageType::ERROR_INDICATION);
    let marker = Packet::end_marker(0x1002).encode().unwrap();
    assert_eq!(
        peer.capture(&marker).await,
        (Some(0x1002), Disposition::Tunnel, None)
    );
    let marker = Packet::end_marker(0x1003).encode().unwrap();
    assert_eq!(
        peer.capture(&marker).await,
        (None, discarded(Reason::NoTunnel), None)
    );

    // Error Indications of a session's downlink end, of a suspended
    // session's, and of no session's
    let indication = Packet::error_indication(0x2001, gnb.ip()).encode().unwrap();
    assert_eq!(
        peer.capture(&indication).await,
        (Some(0x1001), Disposition::Tunnel, None)
    );
    peer.upf.suspend_downlink(0x1001).unwrap();
    assert_eq!(
        peer.capture(&indication).await,
        (None, discarded(Reason::NamesNoTunnel), None)
    );
    let elsewhere = IpAddr::from(Ipv4Addr::new(127, 0, 0, 99));
    let indication = Packet::error_indication(0x2002, elsewhere)
        .encode()
        .unwrap();
    assert_eq!(
        peer.capture(&indication).await,
        (None, discarded(Reason::NamesNoTunnel), None)
    );
    // The session as it was when the datagram came
    peer.upf.remove_session(0x1002);
    let indication = Packet::error_indication(0x2002, gnb.ip()).encode().unwrap();
    assert_eq!(
        peer.capture(&indication).await,
        (None, discarded(Reason::NamesNoTunnel), None)
    );

    // Path management and the others
    let (tunnel, disposition, reply) = peer
        .capture(&Packet::echo_request(1).encode().unwrap())
        .await;
    assert_eq!((tunnel, disposition), (None, Disposition::Path));
    assert_eq!(sent(&reply).1, Packet::echo_response(1));
    let response = Packet::echo_response(1).encode().unwrap();
    assert_eq!(
        peer.capture(&response).await,
        (None, discarded(Reason::NoRequest), None)
    );
    let notification = MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION;
    let listed = Packet::supported_extension_headers_notification(&[ExtensionHeaderType::UDP_PORT])
        .encode()
        .unwrap();
    assert_eq!(peer.capture(&listed).await, (None, Disposition::Path, None));
    let unlisted = Packet::new(notification, 0, Vec::new()).encode().unwrap();
    assert_eq!(
        peer.capture(&unlisted).await,
        (None, discarded(Reason::MissingIe), None)
    );
    let other = Packet::new(MessageType(3), 0, Vec::new()).encode().unwrap();
    assert_eq!(
        peer.capture(&other).await,
        (None, discarded(Reason::UnknownType), None)
    );
    assert_eq!(
        peer.capture(&[1, 2, 3]).await,
        (None, discarded(Reason::Undecodable), None)
    );
    let (tunnel, disposition, reply) = peer
        .capture(&with_unknown_header(Packet::g_pdu(0x1001, vec![0x45])))
        .await;
    assert_eq!(
        (tunnel, disposition),
        (Some(0x1001), discarded(Reason::ExtensionHeader))
    );
    assert_eq!(sent(&reply).0, notification);
    let (tunnel, disposition, reply) = peer.capture(&out_of_order(MessageType::ECHO_REQUEST)).await;
    assert_eq!(
        (tunnel, disposition),
        (None, discarded(Reason::IesOutOfOrder))
    );
    assert_eq!(sent(&reply).0, MessageType::ECHO_RESPONSE);
    assert!(quiet(&mut peer.observed).await);

    // The mark stays when the session is set again, and goes with it
    peer.upf.set_session(peer.session).unwrap();
    assert_eq!(peer.upf.capture_session_drops(0x1001), Some(0));
    peer.upf.remove_session(0x1001);
    assert_eq!(peer.upf.capture_session_drops(0x1001), None);
    let error = peer.upf.capture_session(0x1001, true).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}

/// An IPv4 packet whose ECN field is `ecn`, with its header checksum.
#[cfg(target_os = "linux")]
fn ipv4(ecn: u8) -> Vec<u8> {
    let from = std::net::SocketAddrV4::new([203, 0, 113, 9].into(), 9);
    let to = std::net::SocketAddrV4::new([198, 18, 0, 2].into(), 4000);
    let mut packet = oxirush_gtp_u::ip::udp(from, to, b"data").unwrap();
    packet[1] = ecn;
    packet[10..12].fill(0);
    let sum = (packet[..20].chunks(2))
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet
}

/// A G-PDU marked Congestion Experienced is in the capture as it was received:
/// an ECN-capable packet took the mark and went to its tunnel, another was
/// dropped.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_congested_g_pdu_is_in_the_capture_as_it_was_received() {
    use std::os::fd::AsRawFd;
    let mut gnb = Gnb::new(74).await;
    let congestion_experienced: libc::c_int = 0b11;
    // SAFETY: an int option of a socket that outlives the call.
    let set = unsafe {
        libc::setsockopt(
            gnb.peer.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_TOS,
            (&raw const congestion_experienced).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
    gnb.endpoint.capture_tunnel(1, 5, true).unwrap();
    let capable = Packet::g_pdu(gnb.teid, ipv4(0b10)).encode().unwrap();
    assert_eq!(
        gnb.capture(&capable).await,
        (gnb.tunnel(), Disposition::Tunnel, None)
    );
    let not_capable = Packet::g_pdu(gnb.teid, ipv4(0)).encode().unwrap();
    assert_eq!(
        gnb.capture(&not_capable).await,
        (
            gnb.tunnel(),
            Disposition::Discarded(Reason::NotEcnCapable),
            None
        )
    );
    assert_eq!(gnb.endpoint.stats().ce_on_not_ect, 1);
    // A tunnel whose G-PDUs the capture does not have gives the receiver the
    // packet with its mark.
    gnb.endpoint.capture_tunnel(1, 5, false).unwrap();
    gnb.send(&capable).await;
    let received = timeout(WAIT, gnb.received.recv()).await.unwrap().unwrap();
    assert_eq!(received.packet.payload, ipv4(0b11));
    assert!(quiet(&mut gnb.capture).await);
}
