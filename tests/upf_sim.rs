// Tests that need a second loopback address are left out on macOS.
#![cfg_attr(target_os = "macos", allow(unused_imports))]

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{
    Endpoint, Error, ExtensionHeader, ExtensionHeaderType, InformationElement, MessageType, Packet,
    Part, PduSessionContainer, RemoteTunnel, ip,
};
use tokio::net::UdpSocket;
use tokio::time::timeout;

#[tokio::test]
async fn rejects_wildcard_bind_addresses() {
    for address in ["0.0.0.0:0", "[::]:0", "[::ffff:0.0.0.0]:0"] {
        let error = UpfSimulator::bind(address.parse().unwrap())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

/// What `bind` binds on port 2152, once it is free: the same test in another
/// process may hold the address, as when cargo-mutants tests several mutants
/// at once.
async fn on_port_2152<T, F: Future<Output = std::io::Result<T>>>(mut bind: impl FnMut() -> F) -> T {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        match bind().await {
            Err(error)
                if error.kind() == std::io::ErrorKind::AddrInUse
                    && std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            bound => return bound.unwrap(),
        }
    }
}

const WAIT: Duration = Duration::from_secs(2);

fn udp(payload: &[u8]) -> Vec<u8> {
    ip::udp(
        SocketAddrV4::new(Ipv4Addr::new(10, 60, 0, 2), 1234),
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40900),
        payload,
    )
    .unwrap()
}

async fn next<T>(receiver: &mut tokio::sync::mpsc::Receiver<T>) -> T {
    timeout(WAIT, receiver.recv()).await.unwrap().unwrap()
}

async fn reply(socket: &UdpSocket) -> Packet {
    let mut buffer = [0; 2048];
    let (size, _) = timeout(WAIT, socket.recv_from(&mut buffer))
        .await
        .expect("no reply")
        .unwrap();
    Packet::decode(&buffer[..size]).unwrap()
}

/// The echo service answers a PDU session of N3 in a G-PDU with its PDU
/// Session Container and QFI, and an E-RAB of S1-U in one with no
/// extension header.
#[tokio::test]
async fn the_downlink_of_n3_has_its_qos_flow_and_that_of_s1_u_none() {
    let (upf, _upf_rx) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (ran, mut ran_rx) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let address = upf.local_addr().unwrap();
    for (session, qfi) in [(1, Some(9)), (2, None)] {
        let remote = RemoteTunnel {
            address,
            teid: 0x1000 + session,
        };
        let local = ran.install(1, session as u8, remote, qfi).unwrap();
        let provisioned = match qfi {
            Some(qfi) => Session::new(remote.teid, local, ran.local_addr().unwrap(), qfi),
            None => Session::s1_u(remote.teid, local, ran.local_addr().unwrap()),
        };
        upf.set_session(provisioned).unwrap();
        ran.send(1, session as u8, udp(b"echo")).await.unwrap();
        let downlink = next(&mut ran_rx).await;
        assert_eq!(downlink.packet.teid, local);
        assert_eq!(downlink.packet.qfi(), qfi);
        match qfi {
            Some(qfi) => assert_eq!(
                downlink.packet.pdu_session_container(),
                Some(&PduSessionContainer::downlink(qfi))
            ),
            None => assert!(downlink.packet.extension_headers.is_empty()),
        }
    }
}

#[tokio::test]
async fn n3_packets_follow_the_target_after_a_path_switch() {
    let (upf, mut upf_rx) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (source, mut source_rx) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (target, mut target_rx) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel {
        address: upf.local_addr().unwrap(),
        teid: 0x1234_5678,
    };
    let source_teid = source.install(1, 1, remote, Some(9)).unwrap();
    upf.set_session(Session::new(
        remote.teid,
        source_teid,
        source.local_addr().unwrap(),
        9,
    ))
    .unwrap();
    source.send(1, 1, udp(b"before handover")).await.unwrap();
    assert_eq!(next(&mut upf_rx).await.uplink_teid, remote.teid);
    let before = next(&mut source_rx).await;
    assert_eq!(
        ip::parse_udp(&before.packet.payload).unwrap().2,
        b"before handover"
    );
    assert_eq!(
        before.packet.pdu_session_container(),
        Some(&PduSessionContainer::downlink(9))
    );

    let target_teid = target.install(2, 1, remote, Some(9)).unwrap();
    upf.switch_downlink(remote.teid, target.local_addr().unwrap(), target_teid)
        .await
        .unwrap();
    // The old path ends with an End Marker.
    let marker = next(&mut source_rx).await;
    assert_eq!(
        (
            marker.ran_id,
            marker.packet.message_type,
            marker.packet.teid
        ),
        (1, MessageType::END_MARKER, source_teid)
    );
    source.remove(1, 1);
    target.send(2, 1, udp(b"after handover")).await.unwrap();
    assert_eq!(next(&mut upf_rx).await.from, target.local_addr().unwrap());
    let after = next(&mut target_rx).await;
    assert_eq!(
        ip::parse_udp(&after.packet.payload).unwrap().2,
        b"after handover"
    );
    assert!(
        timeout(Duration::from_millis(50), source_rx.recv())
            .await
            .is_err()
    );
    // Switching to the same path sends no End Marker, even written as an
    // IPv4-mapped address.
    let target_address = target.local_addr().unwrap();
    let mapped = match target_address.ip() {
        std::net::IpAddr::V4(ip) => {
            std::net::SocketAddr::new(ip.to_ipv6_mapped().into(), target_address.port())
        }
        std::net::IpAddr::V6(_) => target_address,
    };
    for address in [target_address, mapped] {
        upf.switch_downlink(remote.teid, address, target_teid)
            .await
            .unwrap();
    }
    assert!(
        timeout(Duration::from_millis(50), target_rx.recv())
            .await
            .is_err()
    );
}

/// An End Marker that cannot be sent: the error is returned, and the session
/// stays switched.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_failed_end_marker_leaves_the_session_switched() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // An IPv4 socket cannot send to the IPv6 address of the old path.
    upf.set_session(Session::new(1, 2, "[2001:db8::1]:2152".parse().unwrap(), 9))
        .unwrap();
    assert!(
        upf.switch_downlink(1, target.local_addr().unwrap(), 3)
            .await
            .is_err()
    );
    assert_eq!(upf.session(1).unwrap().downlink_teid, 3);
    upf.send_downlink(1, vec![0x45]).await.unwrap();
    assert_eq!(reply(&target).await.teid, 3);
    // Switching to the path that the session has sends nothing.
    upf.switch_downlink(1, target.local_addr().unwrap(), 3)
        .await
        .unwrap();
    let mut buffer = [0; 128];
    assert!(
        timeout(Duration::from_millis(50), target.recv_from(&mut buffer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_qfi_above_63_is_refused_and_leaves_the_session_as_it_was() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    upf.set_session(Session::new(1, 2, address, 9)).unwrap();
    // A session is made with any QFI, and refused where it is given: for
    // the TEID of a session that exists and for a new one, whether the QFI
    // came through `new` or through the field.
    let mut changed = Session::new(1, 2, address, 9);
    changed.qfi = Some(64);
    for session in [changed, Session::new(5, 6, address, 64)] {
        let error = upf.set_session(session).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        // The error of the codec, which a G-PDU with that QFI gets.
        assert_eq!(
            error.get_ref().and_then(|inner| inner.downcast_ref()),
            Some(&qfi_error(64))
        );
        assert_eq!(
            Packet::downlink(2, 64, vec![0x45]).encode(),
            Err(qfi_error(64))
        );
    }
    assert_eq!(upf.session(5), None);
    upf.send_downlink(1, vec![0x45]).await.unwrap();
    assert_eq!(reply(&target).await.qfi(), Some(9));
    // 63 is the highest QFI.
    upf.set_session(Session::new(5, 6, address, 63)).unwrap();
}

fn qfi_error(qfi: u64) -> Error {
    Error::OutOfRange {
        what: Part::Qfi,
        value: qfi,
        max: 63,
    }
}

#[tokio::test]
async fn observer_drops_are_counted_without_delaying_path_management() {
    let (upf, observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    upf.set_session(Session::new(1, 2, peer.local_addr().unwrap(), 9))
        .unwrap();
    let address = upf.local_addr().unwrap();
    let pdu = Packet::uplink(1, 9, vec![0x45]).encode().unwrap();
    // Pace each datagram until it is queued/dropped, so this tests the
    // library's bounded observer queue rather than the kernel UDP buffer.
    for total in 1..=257 {
        peer.send_to(&pdu, address).await.unwrap();
        timeout(WAIT, async {
            while upf.stats().received_datagrams < total {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    peer.send_to(&Packet::echo_request(7).encode().unwrap(), address)
        .await
        .unwrap();
    assert_eq!(reply(&peer).await.sequence, Some(7));
    peer.send_to(&[0], address).await.unwrap();
    timeout(WAIT, async {
        while upf.stats().malformed_datagrams == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(observed);
    peer.send_to(&pdu, address).await.unwrap();
    timeout(WAIT, async {
        while upf.stats().receiver_closed_drops == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let stats = upf.stats();
    assert_eq!(stats.received_datagrams, 260);
    assert_eq!(stats.queue_full_drops, 1);
    assert_eq!(stats.receiver_closed_drops, 1);
    assert_eq!(stats.malformed_datagrams, 1);
    assert_eq!(stats.path_messages, 1);
    upf.shutdown().await.unwrap();
    assert_eq!(upf.stats(), stats);
}

#[tokio::test]
async fn shutdown_stops_all_clones() {
    let (upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let other = upf.clone();
    let address = upf.local_addr().unwrap();
    upf.set_session(Session::new(1, 2, address, 9)).unwrap();
    assert!(upf.is_running());
    upf.shutdown().await.unwrap();
    assert!(!other.is_running());
    other.shutdown().await.unwrap();
    // The sessions go with it
    assert_eq!(other.session(1), None);
    assert_eq!(
        format!("{other:?}"),
        format!("UpfSimulator {{ local_addr: Some({address}), sessions: 0 }}")
    );
    assert_eq!(timeout(WAIT, observed.recv()).await.unwrap(), None);
    assert_eq!(
        other.send_downlink(1, vec![]).await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        other
            .switch_downlink(1, address, 3)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
    assert!(UdpSocket::bind(address).await.is_err());
    drop(upf);
    drop(other);
    UdpSocket::bind(address).await.unwrap();
}

/// The UPF's Error Indication reaches a gNB endpoint on port 2152, here
/// 127.0.0.27 (macOS has no loopback address but 127.0.0.1).
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn error_indication_from_the_upf_reaches_the_tunnel() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (gnb, mut received) =
        on_port_2152(|| Endpoint::bind("127.0.0.27:2152".parse().unwrap())).await;
    let remote = RemoteTunnel {
        address: upf.local_addr().unwrap(),
        teid: 0x3030,
    };
    let downlink_teid = gnb.install(4, 2, remote, Some(9)).unwrap();
    upf.set_session(Session::new(
        remote.teid,
        downlink_teid,
        gnb.local_addr().unwrap(),
        9,
    ))
    .unwrap();
    upf.remove_session(remote.teid);
    gnb.send(4, 2, udp(b"to a session the UPF lost"))
        .await
        .unwrap();
    let indication = next(&mut received).await;
    assert_eq!((indication.ran_id, indication.session_id), (4, 2));
    assert_eq!(
        indication.packet.message_type,
        MessageType::ERROR_INDICATION
    );
    assert_eq!(indication.from.ip(), remote.address.ip());
}

#[tokio::test]
async fn built_in_n6_reflects_icmp_echo() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel {
        address: upf.local_addr().unwrap(),
        teid: 0x1020,
    };
    let downlink_teid = gnb.install(1, 1, remote, Some(9)).unwrap();
    upf.set_session(Session::new(
        remote.teid,
        downlink_teid,
        gnb.local_addr().unwrap(),
        9,
    ))
    .unwrap();
    // An ICMP Echo Request of 10.60.0.2 to 192.0.2.1, identifier 0x1234,
    // sequence number 4, with its checksums.
    let request = [
        0x45, 0, 0, 32, 0, 0, 0x40, 0, 64, 1, 0x6e, 0x9e, 10, 60, 0, 2, 192, 0, 2, 1, // IPv4
        8, 0, 0x17, 0xf5, 0x12, 0x34, 0, 4, b'e', b'c', b'h', b'o', // ICMP
    ];
    gnb.send(1, 1, request).await.unwrap();
    let reply = next(&mut received).await.packet.payload;
    // The addresses swapped, type 0, and the identifier, the sequence
    // number and the data of the request.
    assert_eq!(
        (&reply[12..16], &reply[16..20]),
        (&request[16..20], &request[12..16])
    );
    assert_eq!(reply[20..22], [0, 0]);
    assert_eq!(reply[24..], request[24..]);
}

#[tokio::test]
async fn answers_echo_requests() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gnb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    gnb.send_to(
        &Packet::echo_request(9).encode().unwrap(),
        upf.local_addr().unwrap(),
    )
    .await
    .unwrap();
    let response = reply(&gnb).await;
    assert_eq!(
        (response.message_type, response.sequence),
        (MessageType::ECHO_RESPONSE, Some(9))
    );
}

/// The Error Indication goes to port 2152 of the gNB, here 127.0.0.26
/// (macOS has no loopback address but 127.0.0.1).
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn sends_error_indication_for_an_unknown_uplink_teid() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gnb_listener = on_port_2152(|| UdpSocket::bind("127.0.0.26:2152")).await;
    let gnb = UdpSocket::bind("127.0.0.26:0").await.unwrap();
    gnb.send_to(
        &Packet::uplink(77, 9, vec![0x45]).encode().unwrap(),
        upf.local_addr().unwrap(),
    )
    .await
    .unwrap();
    let indication = reply(&gnb_listener).await;
    assert_eq!(indication.message_type, MessageType::ERROR_INDICATION);
    assert_eq!(
        indication.information_elements().unwrap(),
        vec![
            InformationElement::TeidDataI(77),
            InformationElement::GtpUPeerAddress(Ipv4Addr::LOCALHOST.into()),
        ]
    );
}

/// The Error Indications and the Notifications of the test peer go to the
/// port that it is given, and an Echo Response to the port of its request.
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn its_indications_and_notifications_go_to_the_port_that_it_is_given() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gnb_listener = UdpSocket::bind("127.0.0.28:0").await.unwrap();
    let gnb = UdpSocket::bind("127.0.0.28:0").await.unwrap();
    upf.set_indication_and_notification_port(gnb_listener.local_addr().unwrap().port());
    upf.set_session(Session::new(10, 20, gnb.local_addr().unwrap(), 5))
        .unwrap();
    let to = upf.local_addr().unwrap();
    let send = |packet: Packet| {
        let gnb = &gnb;
        async move { gnb.send_to(&packet.encode().unwrap(), to).await.unwrap() }
    };
    send(Packet::uplink(77, 9, vec![0x45])).await;
    let indication = reply(&gnb_listener).await;
    assert_eq!(indication.message_type, MessageType::ERROR_INDICATION);
    // A G-PDU of the session with a header that the peer must comprehend
    // and does not
    let mut unknown = Packet::g_pdu(10, udp(b"x"));
    unknown.extension_headers.push(ExtensionHeader::Other {
        kind: ExtensionHeaderType(0xc5),
        content: vec![0, 0],
    });
    send(unknown).await;
    let notification = reply(&gnb_listener).await;
    assert_eq!(
        notification.message_type,
        MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION
    );
    send(Packet::echo_request(4)).await;
    assert_eq!(reply(&gnb).await.message_type, MessageType::ECHO_RESPONSE);
}

/// Octets go from the test peer's socket as they are written, whether or
/// not they are a message.
#[tokio::test]
async fn octets_go_from_the_test_peer_as_written() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gnb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let octets = [0x32, 0xff, 0, 0, 0, 0, 0, 7];
    let to = gnb.local_addr().unwrap();
    upf.send_octets(&octets, to).await.unwrap();
    let mut buffer = [0; 64];
    let (size, from) = timeout(WAIT, gnb.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (&buffer[..size], from),
        (&octets[..], upf.local_addr().unwrap())
    );
    upf.shutdown().await.unwrap();
    let error = upf.send_octets(&octets, to).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

/// A suspended session takes its uplink, and sends no downlink until it has
/// a path again: the echo service's replies are dropped and counted, and a
/// program's send is refused.
#[tokio::test]
async fn a_suspended_session_sends_no_downlink() {
    let (upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gnb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let session = Session::new(10, 20, gnb.local_addr().unwrap(), 5);
    upf.set_session(session).unwrap();
    assert_eq!(upf.suspended_downlink_drops(10), None);
    assert_eq!(
        upf.suspend_downlink(11).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    upf.suspend_downlink(10).unwrap();
    assert_eq!(upf.suspended_downlink_drops(10), Some(0));
    assert_eq!(upf.session(10), Some(session));
    let to = upf.local_addr().unwrap();
    for _ in 0..2 {
        let uplink = Packet::uplink(10, 5, udp(b"x"));
        gnb.send_to(&uplink.encode().unwrap(), to).await.unwrap();
        assert_eq!(next(&mut observed).await.packet, uplink);
    }
    // A second call changes nothing
    upf.suspend_downlink(10).unwrap();
    assert_eq!(upf.suspended_downlink_drops(10), Some(2));
    assert_eq!(
        upf.send_downlink(10, udp(b"y")).await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(upf.suspended_downlink_drops(10), Some(2));
    // A path again, with no End Marker: the downlink comes on it
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    upf.switch_downlink(10, target.local_addr().unwrap(), 30)
        .await
        .unwrap();
    assert_eq!(upf.suspended_downlink_drops(10), None);
    upf.send_downlink(10, udp(b"z")).await.unwrap();
    assert_eq!(reply(&target).await.teid, 30);
    let mut buffer = [0; 64];
    assert!(
        timeout(Duration::from_millis(200), gnb.recv(&mut buffer))
            .await
            .is_err(),
        "the old path has nothing, End Marker or echo"
    );
    // `set_session` gives a path too, and `remove_session` removes it
    upf.suspend_downlink(10).unwrap();
    upf.set_session(session).unwrap();
    assert_eq!(upf.suspended_downlink_drops(10), None);
    upf.suspend_downlink(10).unwrap();
    upf.remove_session(10);
    assert_eq!(upf.suspended_downlink_drops(10), None);
    assert_eq!(
        upf.suspend_downlink(10).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

#[tokio::test]
async fn sends_downlink_packets_and_rejects_unknown_sessions() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gnb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    upf.set_session(Session::new(10, 20, gnb.local_addr().unwrap(), 5))
        .unwrap();
    upf.send_downlink(10, &[0x60, 0][..]).await.unwrap();
    let downlink = reply(&gnb).await;
    assert_eq!((downlink.teid, downlink.qfi()), (20, Some(5)));
    assert_eq!(downlink.payload, vec![0x60, 0]);

    let missing = upf.send_downlink(11, vec![]).await.unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    let missing = upf
        .switch_downlink(11, gnb.local_addr().unwrap(), 1)
        .await
        .unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    upf.remove_session(10);
    assert_eq!(
        upf.send_downlink(10, vec![]).await.unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

// macOS has no loopback address but 127.0.0.1 by default.
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn accepts_uplink_from_another_address_of_the_gnb() {
    let (upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gnb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other_address = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    upf.set_session(Session::new(10, 20, gnb.local_addr().unwrap(), 5))
        .unwrap();
    other_address
        .send_to(
            &Packet::uplink(10, 5, udp(b"x")).encode().unwrap(),
            upf.local_addr().unwrap(),
        )
        .await
        .unwrap();
    let uplink = next(&mut observed).await;
    assert_eq!(
        (uplink.uplink_teid, uplink.from),
        (10, other_address.local_addr().unwrap())
    );
    // The echo reply still goes to the session's gNB address.
    assert_eq!(reply(&gnb).await.teid, 20);
}

/// A program that answers the UE for N6 itself turns the echo service off:
/// the gNB then gets its answer alone, and not the echo before it.
#[tokio::test]
async fn a_program_that_answers_for_n6_turns_the_echo_service_off() {
    let (upf, mut uplinks) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    assert!(upf.echo_service());
    upf.set_echo_service(false);
    assert!(!upf.echo_service());
    let (gnb, mut downlinks) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let teid = gnb
        .install(
            1,
            5,
            RemoteTunnel::new(upf.local_addr().unwrap(), 0x1001),
            Some(9),
        )
        .unwrap();
    upf.set_session(Session::new(0x1001, teid, gnb.local_addr().unwrap(), 9))
        .unwrap();
    gnb.send(1, 5, udp(b"ping")).await.unwrap();
    let uplink = next(&mut uplinks).await;
    let (from, to, payload) = ip::parse_udp(&uplink.packet.payload).unwrap();
    assert_eq!(payload, b"ping");
    upf.send_downlink(0x1001, ip::udp(to, from, b"pong").unwrap())
        .await
        .unwrap();
    let downlink = next(&mut downlinks).await;
    assert_eq!(ip::parse_udp(&downlink.packet.payload).unwrap().2, b"pong");
    assert!(
        timeout(Duration::from_millis(200), downlinks.recv())
            .await
            .is_err()
    );
    // Turned on again, it answers.
    upf.set_echo_service(true);
    gnb.send(1, 5, udp(b"ping")).await.unwrap();
    let downlink = next(&mut downlinks).await;
    assert_eq!(ip::parse_udp(&downlink.packet.payload).unwrap().2, b"ping");
}

/// A simulator that is dropped stops, and leaves its address to another.
#[tokio::test]
async fn a_dropped_simulator_lets_its_address_go() {
    let (upf, receiver) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let address = upf.local_addr().unwrap();
    drop((upf, receiver));
    tokio::time::sleep(Duration::from_millis(50)).await;
    UpfSimulator::bind(address).await.unwrap();
}
