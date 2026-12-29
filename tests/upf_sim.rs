// Tests that need a second loopback address are left out on macOS.
#![cfg_attr(target_os = "macos", allow(unused_imports))]

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use oxirush_gtp_u::icmp::{
    self, EchoMessage, Icmpv6, Icmpv6Message, NeighborAdvertisement, NeighborSolicitation,
    PrefixInformation, RouterSolicitation,
};
use oxirush_gtp_u::upf_sim::{self, Session, UpfSimulator, UplinkPacket};
use oxirush_gtp_u::{
    Endpoint, Error, ExtensionHeader, ExtensionHeaderType, InformationElement, MessageType,
    OwnedPacket, Packet, Part, Payload, PduSessionContainer, RemoteTunnel, ip,
};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::time::timeout;

#[cfg(target_os = "linux")]
mod outer_ecn;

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

async fn reply(socket: &UdpSocket) -> OwnedPacket {
    let mut buffer = [0; 2048];
    let (size, _) = timeout(WAIT, socket.recv_from(&mut buffer))
        .await
        .expect("no reply")
        .unwrap();
    Packet::decode(&buffer[..size]).unwrap().into_owned()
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
        let local = ran
            .install(1, session as u8, remote, qfi, Payload::Ip)
            .unwrap();
        let provisioned = match qfi {
            Some(qfi) => Session::new(
                remote.teid,
                RemoteTunnel::new(ran.local_addr().unwrap(), local),
                qfi,
            ),
            None => Session::s1_u(
                remote.teid,
                RemoteTunnel::new(ran.local_addr().unwrap(), local),
            ),
        };
        upf.set_session(provisioned).unwrap();
        ran.send(1, session as u8, udp(b"echo")).await.unwrap();
        let downlink = next(&mut ran_rx).await;
        assert_eq!(downlink.packet.teid, local);
        assert_eq!(downlink.packet.qfi(), qfi);
        match qfi {
            Some(qfi) => assert_eq!(
                downlink.packet.pdu_session_container(),
                Some(PduSessionContainer::downlink(qfi))
            ),
            None => assert!(downlink.packet.extension_headers.is_empty()),
        }
    }
}

/// The answer to a packet of another QoS flow than the session's is in that
/// flow. A packet with no QoS flow has the answer in the session's flow, and
/// so has the downlink that no packet asked for. S1-U has no QoS flow.
#[tokio::test]
async fn the_echo_service_answers_in_the_qos_flow_of_the_packet() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let ran = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = ran.local_addr().unwrap();
    upf.set_session(Session::new(1, RemoteTunnel::new(address, 0x11), 9))
        .unwrap();
    upf.set_session(Session::s1_u(2, RemoteTunnel::new(address, 0x12)))
        .unwrap();
    for (uplink, answered) in [
        (Packet::uplink(1, 9, udp(b"echo")), Some(9)),
        (Packet::uplink(1, 2, udp(b"echo")), Some(2)),
        (Packet::g_pdu(1, udp(b"echo")), Some(9)),
        (Packet::uplink(2, 2, udp(b"echo")), None),
    ] {
        ran.send_to(&uplink.encode().unwrap(), upf.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(reply(&ran).await.qfi(), answered);
    }
    upf.send_downlink(1, udp(b"downlink")).await.unwrap();
    assert_eq!(reply(&ran).await.qfi(), Some(9));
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
    let source_teid = source.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    upf.set_session(Session::new(
        remote.teid,
        RemoteTunnel::new(source.local_addr().unwrap(), source_teid),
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
        Some(PduSessionContainer::downlink(9))
    );

    let target_teid = target.install(2, 1, remote, Some(9), Payload::Ip).unwrap();
    upf.switch_downlink(
        remote.teid,
        RemoteTunnel::new(target.local_addr().unwrap(), target_teid),
    )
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
        upf.switch_downlink(remote.teid, RemoteTunnel::new(address, target_teid))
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
    upf.set_session(Session::new(
        1,
        RemoteTunnel::new("[2001:db8::1]:2152".parse().unwrap(), 2),
        9,
    ))
    .unwrap();
    assert!(
        upf.switch_downlink(1, RemoteTunnel::new(target.local_addr().unwrap(), 3))
            .await
            .is_err()
    );
    assert_eq!(upf.session(1).unwrap().remote.teid, 3);
    upf.send_downlink(1, vec![0x45]).await.unwrap();
    assert_eq!(reply(&target).await.teid, 3);
    // Switching to the path that the session has sends nothing.
    upf.switch_downlink(1, RemoteTunnel::new(target.local_addr().unwrap(), 3))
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
    upf.set_session(Session::new(1, RemoteTunnel::new(address, 2), 9))
        .unwrap();
    // A session is made with any QFI, and refused where it is given: for
    // the TEID of a session that exists and for a new one, whether the QFI
    // came through `new` or through the field.
    let mut changed = Session::new(1, RemoteTunnel::new(address, 2), 9);
    changed.qfi = Some(64);
    for session in [changed, Session::new(5, RemoteTunnel::new(address, 6), 64)] {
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
    upf.set_session(Session::new(5, RemoteTunnel::new(address, 6), 63))
        .unwrap();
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
    upf.set_session(Session::new(
        1,
        RemoteTunnel::new(peer.local_addr().unwrap(), 2),
        9,
    ))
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
    upf.set_session(Session::new(1, RemoteTunnel::new(address, 2), 9))
        .unwrap();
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
            .switch_downlink(1, RemoteTunnel::new(address, 3))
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
    let downlink_teid = gnb.install(4, 2, remote, Some(9), Payload::Ip).unwrap();
    upf.set_session(Session::new(
        remote.teid,
        RemoteTunnel::new(gnb.local_addr().unwrap(), downlink_teid),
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

/// The datagrams that `socket`, of IPv4, dropped because it was full. Only
/// Linux says it.
fn dropped(socket: &UdpSocket) -> Option<u64> {
    let std::net::SocketAddr::V4(local) = socket.local_addr().unwrap() else {
        return None;
    };
    let address = u32::from_ne_bytes(local.ip().octets());
    let local = format!("{address:08X}:{:04X}", local.port());
    let sockets = std::fs::read_to_string("/proc/net/udp").ok()?;
    let mut lines = sockets.lines().map(str::split_whitespace);
    let mut fields = lines.find(|fields| fields.clone().nth(1) == Some(&local))?;
    fields.next_back()?.parse().ok()
}

/// The test UPF answers on one thread while another switches the path. Each path
/// has its own TEID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_g_pdu_of_a_former_path_comes_after_its_end_marker() {
    let (upf, _received) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gnb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = gnb.local_addr().unwrap();
    upf.set_session(Session::new(1, RemoteTunnel::new(address, 1), 9))
        .unwrap();
    let to = upf.local_addr().unwrap();
    let request = Packet::uplink(1, 9, udp(b"x")).encode().unwrap();
    // At most 16 requests wait for their answer: together a tenth of the
    // smallest receive buffer. A full socket would lose an End Marker.
    let room = Arc::new(Semaphore::new(16));
    let free = room.clone();
    let ue = tokio::spawn(async move {
        let ue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        loop {
            free.acquire().await.unwrap().forget();
            ue.send_to(&request, to).await.unwrap();
        }
    });
    let mut buffer = [0; 2048];
    let (mut ended, mut answers) = (0, 0);
    for teid in 2..=5000 {
        upf.switch_downlink(1, RemoteTunnel::new(address, teid))
            .await
            .unwrap();
        let marker = async {
            while ended < teid - 1 {
                let size = gnb.recv(&mut buffer).await.unwrap();
                let packet = Packet::decode(&buffer[..size]).unwrap();
                match packet.message_type {
                    MessageType::END_MARKER => ended = packet.teid,
                    _ => {
                        assert!(packet.teid > ended, "path {} after its end", packet.teid);
                        answers += 1;
                        room.add_permits(1);
                    }
                }
            }
        };
        assert!(
            timeout(5 * WAIT, marker).await.is_ok(),
            "no End Marker of path {}; datagrams that the socket dropped: {:?}",
            teid - 1,
            dropped(&gnb)
        );
    }
    ue.abort();
    assert!(answers > 0);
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
    let downlink_teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    upf.set_session(Session::new(
        remote.teid,
        RemoteTunnel::new(gnb.local_addr().unwrap(), downlink_teid),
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

/// A test peer and a gNB socket with session 0x1001 of `session`, whose
/// downlink comes on TEID 0x2001 in QoS flow 9.
async fn session_of(
    session: impl FnOnce(Session) -> Session,
) -> (
    UpfSimulator,
    tokio::sync::mpsc::Receiver<UplinkPacket>,
    UdpSocket,
) {
    let (upf, observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gnb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = gnb.local_addr().unwrap();
    upf.set_session(session(Session::new(
        0x1001,
        RemoteTunnel::new(address, 0x2001),
        9,
    )))
    .unwrap();
    (upf, observed, gnb)
}

/// Send `packet` on the uplink of session 0x1001.
async fn uplink(upf: &UpfSimulator, gnb: &UdpSocket, packet: Vec<u8>) {
    let uplink = Packet::uplink(0x1001, 9, packet).encode().unwrap();
    gnb.send_to(&uplink, upf.local_addr().unwrap())
        .await
        .unwrap();
}

/// The ICMPv6 message of the next downlink G-PDU of session 0x1001.
async fn downlink_icmpv6(gnb: &UdpSocket) -> Icmpv6 {
    let downlink = reply(gnb).await;
    assert_eq!((downlink.teid, downlink.qfi()), (0x2001, Some(9)));
    Icmpv6::decode(&downlink.payload).unwrap()
}

/// Whether `gnb` receives nothing for a while.
async fn quiet(gnb: &UdpSocket) -> bool {
    let mut buffer = [0; 2048];
    timeout(Duration::from_millis(200), gnb.recv(&mut buffer))
        .await
        .is_err()
}

const PREFIX: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x64, 1, 0, 0, 0, 0);
const UE: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x1111, 0x2222, 0x3333, 0x4444);

/// The test peer answers the Router Solicitation of an IPv6 session with a
/// Router Advertisement of its /64, as TS 29.061 §11.2.1.3.2 has a gateway
/// write it, and sends none that nothing asked for.
#[tokio::test]
async fn a_router_solicitation_has_the_advertisement_of_the_session_s_prefix() {
    let (upf, mut observed, gnb) = session_of(|session| session.with_ipv6(PREFIX)).await;
    assert!(quiet(&gnb).await, "an advertisement that nothing asked for");
    let solicitation = Icmpv6::new(UE, icmp::ALL_ROUTERS, RouterSolicitation::default());
    uplink(&upf, &gnb, solicitation.encode().unwrap()).await;
    let advertisement = downlink_icmpv6(&gnb).await;
    advertisement.validate().unwrap();
    assert_eq!(
        (advertisement.source, advertisement.destination),
        (upf_sim::ROUTER_ADDRESS, icmp::ALL_NODES)
    );
    let Icmpv6Message::RouterAdvertisement(advertisement) = advertisement.message else {
        panic!("a Router Advertisement: {advertisement:?}");
    };
    assert!(!advertisement.managed && !advertisement.other_configuration);
    assert!(advertisement.router_lifetime > 0);
    let mut prefix = PrefixInformation::new(PREFIX, 64);
    prefix.on_link = false;
    prefix.valid_lifetime = u32::MAX;
    prefix.preferred_lifetime = u32::MAX;
    assert_eq!(advertisement.prefixes, [prefix]);
    // The solicitation goes to no N6, and is observed
    assert_eq!(
        next(&mut observed).await.packet.payload,
        solicitation.encode().unwrap()
    );
    assert!(quiet(&gnb).await);
}

/// The test peer answers a Neighbor Solicitation of its own link-local
/// address with a Neighbor Advertisement (TS 23.501 §5.8.2.2.3), and drops
/// one of another address.
#[tokio::test]
async fn a_neighbor_solicitation_of_the_gateway_has_its_advertisement() {
    let (upf, _observed, gnb) = session_of(|session| session.with_ipv6(PREFIX)).await;
    let router = upf_sim::ROUTER_ADDRESS;
    let solicitation = Icmpv6::new(UE, router, NeighborSolicitation::new(router));
    uplink(&upf, &gnb, solicitation.encode().unwrap()).await;
    let advertisement = downlink_icmpv6(&gnb).await;
    advertisement.validate().unwrap();
    assert_eq!(
        (advertisement.source, advertisement.destination),
        (router, UE)
    );
    let mut expected = NeighborAdvertisement::new(router);
    (expected.router, expected.solicited, expected.override_flag) = (true, true, true);
    assert_eq!(
        advertisement.message,
        Icmpv6Message::NeighborAdvertisement(expected)
    );
    // From the unspecified address, to all nodes and not solicited
    let solicited_node = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 1);
    let duplicate = Icmpv6::new(
        Ipv6Addr::UNSPECIFIED,
        solicited_node,
        NeighborSolicitation::new(router),
    );
    uplink(&upf, &gnb, duplicate.encode().unwrap()).await;
    let advertisement = downlink_icmpv6(&gnb).await;
    advertisement.validate().unwrap();
    assert_eq!(advertisement.destination, icmp::ALL_NODES);
    let Icmpv6Message::NeighborAdvertisement(advertisement) = advertisement.message else {
        panic!("a Neighbor Advertisement");
    };
    assert!(!advertisement.solicited);
    // Of another address, and of the UE's own (its duplicate detection)
    for target in [Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2), UE] {
        let solicitation = Icmpv6::new(UE, target, NeighborSolicitation::new(target));
        uplink(&upf, &gnb, solicitation.encode().unwrap()).await;
    }
    // A solicitation that a router does not take: its hop limit is not 255
    let mut forwarded = solicitation.clone();
    forwarded.hop_limit = 64;
    uplink(&upf, &gnb, forwarded.encode().unwrap()).await;
    assert!(quiet(&gnb).await);
}

/// The test peer carries the packets of the families that a session has,
/// and drops and counts the others: here IPv6 on an IPv4 session, and IPv4
/// on an IPv6 one. The ICMPv6 echo is reflected on an IPv6 session.
#[tokio::test]
async fn a_session_carries_its_families_alone() {
    let echo = |source, destination| {
        let request = EchoMessage::new(7, 1, b"ping");
        let message = Icmpv6Message::EchoRequest(request);
        Icmpv6::new(source, destination, message).encode().unwrap()
    };
    let global = Ipv6Addr::new(0x2001, 0xdb8, 0x64, 1, 0, 0, 0, 2);
    let server = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let (upf, mut observed, gnb) = session_of(Session::without_ipv6).await;
    uplink(&upf, &gnb, echo(global, server)).await;
    let solicitation = Icmpv6::new(UE, icmp::ALL_ROUTERS, RouterSolicitation::default());
    uplink(&upf, &gnb, solicitation.encode().unwrap()).await;
    for _ in 0..2 {
        next(&mut observed).await;
    }
    assert!(quiet(&gnb).await);
    assert_eq!(upf.stats().other_family_drops, 2);

    let (upf, _observed, gnb) =
        session_of(|session| session.with_ipv6(PREFIX).without_ipv4()).await;
    uplink(&upf, &gnb, udp(b"x")).await;
    assert!(quiet(&gnb).await);
    assert_eq!(upf.stats().other_family_drops, 1);
    uplink(&upf, &gnb, echo(global, server)).await;
    let reply = downlink_icmpv6(&gnb).await;
    assert_eq!((reply.source, reply.destination), (server, global));
    assert!(matches!(reply.message, Icmpv6Message::EchoReply(_)));

    // IPv4v6 carries both
    let (upf, _observed, gnb) = session_of(|session| session.with_ipv6(PREFIX)).await;
    uplink(&upf, &gnb, udp(b"x")).await;
    assert_eq!(ip::parse_udp(&reply_payload(&gnb).await).unwrap().2, b"x");
    uplink(&upf, &gnb, echo(global, server)).await;
    downlink_icmpv6(&gnb).await;
    assert_eq!(upf.stats().other_family_drops, 0);

    // A session of Session::new carries both, and the peer is not the
    // gateway of its IPv6: a Router Solicitation has no answer
    let (upf, mut observed, gnb) = session_of(|session| session).await;
    uplink(&upf, &gnb, echo(global, server)).await;
    let reply = downlink_icmpv6(&gnb).await;
    assert!(matches!(reply.message, Icmpv6Message::EchoReply(_)));
    uplink(&upf, &gnb, solicitation.encode().unwrap()).await;
    for _ in 0..2 {
        next(&mut observed).await;
    }
    assert!(quiet(&gnb).await);
    assert_eq!(upf.stats().other_family_drops, 0);
}

async fn reply_payload(gnb: &UdpSocket) -> Vec<u8> {
    reply(gnb).await.payload.into_vec()
}

#[tokio::test]
async fn zero_is_only_valid_for_the_peers_teid() {
    use oxirush_gtp_u::capture::{Disposition, Reason};

    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let ran = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = ran.local_addr().unwrap();
    upf.set_indication_and_notification_port(address.port());
    for session in [
        Session::s1_u(0, RemoteTunnel::new(address, 7)),
        Session::new(0, RemoteTunnel::new(address, 7), 9),
    ] {
        let error = upf.set_session(session).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(upf.session(0).is_none());
    }
    let mut capture = upf.capture();
    let unknown = Packet::uplink(0, 9, udp(b"unknown")).encode().unwrap();
    ran.send_to(&unknown, upf.local_addr().unwrap())
        .await
        .unwrap();
    let copy = next(&mut capture).await;
    assert_eq!(copy.octets, unknown);
    assert_eq!(copy.disposition, Disposition::Discarded(Reason::NoTunnel));
    assert_eq!(copy.reply, None);
    assert_eq!(upf.stats().unknown_teid_g_pdus, 1);
    for session in [
        Session::s1_u(1, RemoteTunnel::new(address, 0)),
        Session::new(2, RemoteTunnel::new(address, 0), 9),
    ] {
        upf.set_session(session).unwrap();
        upf.send_downlink(session.uplink_teid, udp(b"data"))
            .await
            .unwrap();
        let packet = reply(&ran).await;
        assert_eq!(
            (packet.message_type, packet.teid, packet.qfi()),
            (MessageType::G_PDU, 0, session.qfi)
        );
    }
}

/// A prefix that is no /64, and a session of no family, are refused.
#[tokio::test]
async fn a_session_has_a_family_and_a_prefix_of_64_bits() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let gnb = "127.0.0.1:2152".parse().unwrap();
    let session = Session::new(1, RemoteTunnel::new(gnb, 2), 9);
    let not_64 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let mut prefix_without_ipv6 = session.with_ipv6(PREFIX);
    prefix_without_ipv6.ipv6 = false;
    for refused in [
        session.with_ipv6(not_64),
        session.without_ipv4().without_ipv6(),
        prefix_without_ipv6,
    ] {
        let error = upf.set_session(refused).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    }
    assert_eq!(upf.session(1), None);
    // without_ipv6 takes the prefix away
    let ipv4 = session.with_ipv6(PREFIX).without_ipv6();
    assert_eq!((ipv4.ipv6, ipv4.ipv6_prefix), (false, None));
    upf.set_session(ipv4).unwrap();
}

const UE_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 2];
/// An 802.1Q C-TAG of VID 100, which an answer keeps.
const C_TAG: [u8; 4] = [0x81, 0x00, 0x00, 100];

/// A frame of the UE to `destination`, with [`C_TAG`].
fn frame(destination: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    [
        &destination[..],
        &UE_MAC,
        &C_TAG,
        &ethertype.to_be_bytes(),
        payload,
    ]
    .concat()
}

/// An ARP request (1) or reply (2) of IPv4 over Ethernet.
fn arp(
    operation: u8,
    (sender, sender_ip): ([u8; 6], Ipv4Addr),
    (target, target_ip): ([u8; 6], Ipv4Addr),
) -> Vec<u8> {
    let header = [0, 1, 0x08, 0, 6, 4, 0, operation];
    [
        &header[..],
        &sender,
        &sender_ip.octets(),
        &target,
        &target_ip.octets(),
    ]
    .concat()
}

/// The test peer answers on an Ethernet session the ARP requests and the
/// Neighbor Solicitations of any address, from its own MAC address, in the
/// UE's VLAN; it leaves alone those by which the UE checks its own address.
#[tokio::test]
async fn an_ethernet_session_answers_arp_and_neighbor_solicitations_of_any_address() {
    let (upf, mut observed, gnb) = session_of(Session::ethernet).await;
    let peer = upf_sim::ETHERNET_ADDRESS;
    let (ue, other) = (Ipv4Addr::new(192, 168, 1, 2), Ipv4Addr::new(192, 168, 1, 9));
    let request = arp(1, (UE_MAC, ue), ([0; 6], other));
    uplink(&upf, &gnb, frame([0xff; 6], 0x0806, &request)).await;
    let answer = reply(&gnb).await;
    assert_eq!((answer.teid, answer.qfi()), (0x2001, Some(9)));
    let expected = [
        &UE_MAC[..],
        &peer,
        &C_TAG,
        &[0x08, 0x06],
        &arp(2, (peer, other), (UE_MAC, ue)),
    ]
    .concat();
    assert_eq!(answer.payload, expected);
    // A probe of the UE's address, and an announcement of it
    let probe = arp(1, (UE_MAC, Ipv4Addr::UNSPECIFIED), ([0; 6], ue));
    let announcement = arp(1, (UE_MAC, ue), ([0; 6], ue));
    for request in [probe, announcement] {
        uplink(&upf, &gnb, frame([0xff; 6], 0x0806, &request)).await;
    }
    assert!(quiet(&gnb).await);

    let (ue6, other6) = (
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9),
    );
    let solicited_node = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 9);
    let group = [0x33, 0x33, 0xff, 0, 0, 9];
    let solicitation = Icmpv6::new(ue6, solicited_node, NeighborSolicitation::new(other6));
    let solicitation = solicitation.encode().unwrap();
    uplink(&upf, &gnb, frame(group, 0x86dd, &solicitation)).await;
    let answer = reply_payload(&gnb).await;
    assert_eq!(
        answer[..18],
        [&UE_MAC[..], &peer, &C_TAG, &[0x86, 0xdd]].concat()
    );
    let advertisement = Icmpv6::decode(&answer[18..]).unwrap();
    advertisement.validate().unwrap();
    assert_eq!(
        (advertisement.source, advertisement.destination),
        (other6, ue6)
    );
    let mut expected = NeighborAdvertisement::new(other6);
    (expected.solicited, expected.override_flag) = (true, true);
    expected.target_link_layer_address = Some(peer.to_vec());
    assert_eq!(
        advertisement.message,
        Icmpv6Message::NeighborAdvertisement(expected)
    );
    // The duplicate address detection of the UE's address, and a
    // solicitation from a multicast address, which no packet comes from
    let duplicate = Icmpv6::new(
        Ipv6Addr::UNSPECIFIED,
        solicited_node,
        NeighborSolicitation::new(ue6),
    );
    let multicast = Ipv6Addr::new(0xff80, 0, 0, 0, 0, 0, 0, 1);
    let from_group = Icmpv6::new(multicast, solicited_node, NeighborSolicitation::new(other6));
    for solicitation in [duplicate, from_group] {
        let solicitation = solicitation.encode().unwrap();
        uplink(&upf, &gnb, frame(group, 0x86dd, &solicitation)).await;
    }
    assert!(quiet(&gnb).await);
    // Each goes to no N6, and is observed
    for _ in 0..6 {
        next(&mut observed).await;
    }
    assert_eq!(upf.stats().other_family_drops, 0);
}

#[test]
fn echo_helpers_build_replies_without_a_socket() {
    let datagram = udp(b"hello");
    let echo = upf_sim::echo_service(&datagram).unwrap();
    let (source, destination, payload) = ip::parse_udp(&datagram).unwrap();
    assert_eq!(ip::parse_udp(&echo), Ok((destination, source, payload)));

    let request = frame(PEER_MAC, 0x0800, &datagram);
    let reply = upf_sim::echo_frame(&request).unwrap();
    assert_eq!(reply[..6], UE_MAC);
    assert_eq!(reply[6..12], PEER_MAC);
    assert_eq!(reply[12..18], request[12..18]);
    assert_eq!(reply[18..], echo);
    assert_eq!(upf_sim::echo_frame(&request[..17]), None);
    assert_eq!(
        upf_sim::echo_frame(&frame(PEER_MAC, 0x0806, &datagram)),
        None
    );

    let ping = icmp::echo_request(
        "2001:db8::1".parse().unwrap(),
        "2001:db8::2".parse().unwrap(),
        7,
        42,
        b"data",
    )
    .unwrap();
    let reply = upf_sim::echo_frame(&frame(PEER_MAC, 0x86dd, &ping)).unwrap();
    let echo = icmp::parse_echo(&reply[18..]).unwrap();
    assert_eq!(echo.kind, icmp::EchoKind::Reply);
    assert_eq!((echo.identifier, echo.sequence), (7, 42));
    assert_eq!(upf_sim::echo_frame(&reply), None);
}

/// The echo service of an Ethernet session answers the IP packet of a frame
/// in a frame back to the UE, with the MAC addresses swapped and its tags,
/// and leaves alone a frame of another EtherType.
#[tokio::test]
async fn an_ethernet_session_echoes_in_frames() {
    let (upf, _observed, gnb) = session_of(Session::ethernet).await;
    uplink(&upf, &gnb, frame(PEER_MAC, 0x0800, &udp(b"x"))).await;
    let answer = reply_payload(&gnb).await;
    assert_eq!(
        answer[..18],
        [&UE_MAC[..], &PEER_MAC, &C_TAG, &[0x08, 0x00]].concat()
    );
    let (source, destination, payload) = ip::parse_udp(&answer[18..]).unwrap();
    assert_eq!(
        (source, destination, payload),
        (
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40900),
            SocketAddrV4::new(Ipv4Addr::new(10, 60, 0, 2), 1234),
            &b"x"[..]
        )
    );
    // To a group: from the test peer's own address
    let (ue6, server6) = (
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
    );
    let message = Icmpv6Message::EchoRequest(EchoMessage::new(7, 1, b"ping"));
    let echo = Icmpv6::new(ue6, server6, message).encode().unwrap();
    uplink(&upf, &gnb, frame([0x33, 0x33, 0, 0, 0, 1], 0x86dd, &echo)).await;
    let answer = reply_payload(&gnb).await;
    assert_eq!(answer[..12], [UE_MAC, upf_sim::ETHERNET_ADDRESS].concat());
    let reply = Icmpv6::decode(&answer[18..]).unwrap();
    assert!(matches!(reply.message, Icmpv6Message::EchoReply(_)));
    // An ARP reply, and a frame of LLDP
    let ue = Ipv4Addr::new(192, 168, 1, 2);
    let arp_reply = arp(2, (UE_MAC, ue), (PEER_MAC, ue));
    uplink(&upf, &gnb, frame(PEER_MAC, 0x0806, &arp_reply)).await;
    uplink(&upf, &gnb, frame(PEER_MAC, 0x88cc, &[0; 32])).await;
    assert!(quiet(&gnb).await);
}

/// A frame has no ECN field (RFC 6040 is for IP in IP): an Ethernet
/// session's uplink G-PDU marked Congestion Experienced reaches the echo
/// service as it came, and the G-PDU of its answer is Not-ECT, whatever the
/// first octets of a destination address, which no IP header begins.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_ethernet_session_s_frames_have_no_ecn_field() {
    let (upf, _observed, gnb) = session_of(Session::ethernet).await;
    outer_ecn::option(&gnb, libc::IP_TOS, 0b11);
    outer_ecn::option(&gnb, libc::IP_RECVTOS, 1);
    // The peer's address reads as the start of an IPv4 header of Not-ECT,
    // of ECT(1) and of IPv6 of Not-ECT; the UE's, where the answer goes,
    // as one of Congestion Experienced.
    let addresses = [
        ([0x46, 0, 0, 0, 0, 2], [0x46, 0x03, 0, 0, 0, 1]),
        ([0x46, 0x01, 0, 0, 0, 2], [0x46, 0x03, 0, 0, 0, 1]),
        ([0x66, 0, 0, 0, 0, 2], [0x66, 0x30, 0, 0, 0, 1]),
    ];
    for (peer, ue) in addresses {
        let frame = [&peer[..], &ue, &[0x08, 0x00], &udp(b"x")].concat();
        uplink(&upf, &gnb, frame).await;
        let (datagram, ecn) = timeout(WAIT, outer_ecn::receive(&gnb))
            .await
            .unwrap_or_else(|_| panic!("no answer to a frame to {peer:02x?}"));
        let answer = Packet::decode(&datagram).unwrap().payload;
        assert_eq!(answer[..12], [ue, peer].concat());
        assert_eq!(ecn, 0, "the answer to {ue:02x?}");
    }
    assert_eq!(upf.stats().ce_on_not_ect, 0);
}

/// An Ethernet session carries frames, of neither family of IP, and has
/// no TUN.
#[tokio::test]
async fn an_ethernet_session_has_no_family_of_ip_and_no_tun() {
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let session = Session::new(
        1,
        RemoteTunnel::new("127.0.0.1:2152".parse().unwrap(), 2),
        9,
    )
    .ethernet();
    assert!(session.ethernet && !session.ipv4 && !session.ipv6);
    let error = upf.set_session(session.with_ipv6(PREFIX)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    upf.set_session(session).unwrap();
    #[cfg(all(target_os = "linux", feature = "tun"))]
    {
        let routing = oxirush_gtp_u::tun::Routing::Upf {
            ue_address: Ipv4Addr::new(10, 60, 0, 2),
        };
        let config = oxirush_gtp_u::tun::TunConfig::new("oxe0", routing);
        let error = upf.attach_tun(1, config).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
    }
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
    upf.set_session(Session::new(
        10,
        RemoteTunnel::new(gnb.local_addr().unwrap(), 20),
        5,
    ))
    .unwrap();
    let to = upf.local_addr().unwrap();
    let send = |packet: OwnedPacket| {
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
        content: vec![0, 0].into(),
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

#[tokio::test]
async fn a_configured_downlink_qfi_can_differ_from_the_uplink() {
    let (upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let to = upf.local_addr().unwrap();
    let serving = peer.local_addr().unwrap();
    let session = Session::new(1, RemoteTunnel::new(serving, 2), 9);
    for (route, expected) in [
        (session, Some(5)),
        (session.with_fixed_qfi(), Some(9)),
        (Session::s1_u(1, RemoteTunnel::new(serving, 2)), None),
    ] {
        upf.set_session(route).unwrap();
        let uplink = Packet::uplink(1, 5, udp(b"flow"));
        peer.send_to(&uplink.encode().unwrap(), to).await.unwrap();
        let sent = next(&mut observed).await;
        assert_eq!(sent.packet.qfi(), Some(5));
        assert_eq!(reply(&peer).await.qfi(), expected);
        upf.send_reply(&sent, &udp(b"custom")).await.unwrap();
        assert_eq!(reply(&peer).await.qfi(), expected);
    }
    upf.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_delayed_reply_follows_the_session_but_not_a_reused_teid() {
    let (upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    upf.set_echo_service(false);
    let initial = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let session = Session::new(10, RemoteTunnel::new(initial.local_addr().unwrap(), 20), 5);
    upf.set_session(session).unwrap();
    let uplink = Packet::uplink(10, 7, udp(b"request"));
    initial
        .send_to(&uplink.encode().unwrap(), upf.local_addr().unwrap())
        .await
        .unwrap();
    let request = next(&mut observed).await;
    upf.switch_downlink(10, RemoteTunnel::new(target.local_addr().unwrap(), 30))
        .await
        .unwrap();
    assert_eq!(reply(&initial).await.message_type, MessageType::END_MARKER);
    upf.send_reply(&request, &udp(b"answer")).await.unwrap();
    let answer = reply(&target).await;
    assert_eq!((answer.teid, answer.qfi()), (30, Some(7)));
    assert_eq!(answer.payload.as_ref(), udp(b"answer").as_slice());
    upf.suspend_downlink(10).unwrap();
    assert_eq!(
        upf.send_reply(&request, &udp(b"late"))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(upf.suspended_downlink_drops(10), Some(1));
    let old = upf.session(10);
    assert_eq!(
        upf.update_downlink(10, RemoteTunnel::new(session.remote.address, 40), Some(64))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(upf.session(10), old);
    assert_eq!(upf.suspended_downlink_drops(10), Some(1));
    upf.update_downlink(10, RemoteTunnel::new(session.remote.address, 40), None)
        .unwrap();
    upf.send_reply(&request, &udp(b"resumed")).await.unwrap();
    let answer = reply(&initial).await;
    assert_eq!((answer.teid, answer.qfi()), (40, None));
    upf.update_downlink(
        10,
        RemoteTunnel::new(target.local_addr().unwrap(), 50),
        Some(3),
    )
    .unwrap();
    upf.send_downlink(10, udp(b"new flow")).await.unwrap();
    let answer = reply(&target).await;
    assert_eq!((answer.teid, answer.qfi()), (50, Some(3)));
    let mut buffer = [0; 128];
    assert_eq!(
        initial.try_recv(&mut buffer).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    upf.remove_session(10);
    upf.set_session(session).unwrap();
    assert_eq!(
        upf.send_reply(&request, &udp(b"late"))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    upf.shutdown().await.unwrap();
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
    let session = Session::new(10, RemoteTunnel::new(gnb.local_addr().unwrap(), 20), 5);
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
    upf.switch_downlink(10, RemoteTunnel::new(target.local_addr().unwrap(), 30))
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
    upf.set_session(Session::new(
        10,
        RemoteTunnel::new(gnb.local_addr().unwrap(), 20),
        5,
    ))
    .unwrap();
    upf.send_downlink(10, &[0x60, 0][..]).await.unwrap();
    let downlink = reply(&gnb).await;
    assert_eq!((downlink.teid, downlink.qfi()), (20, Some(5)));
    assert_eq!(downlink.payload, vec![0x60, 0]);

    let missing = upf.send_downlink(11, vec![]).await.unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    let missing = upf
        .switch_downlink(11, RemoteTunnel::new(gnb.local_addr().unwrap(), 1))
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
    upf.set_session(Session::new(
        10,
        RemoteTunnel::new(gnb.local_addr().unwrap(), 20),
        5,
    ))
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
            Payload::Ip,
        )
        .unwrap();
    upf.set_session(Session::new(
        0x1001,
        RemoteTunnel::new(gnb.local_addr().unwrap(), teid),
        9,
    ))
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
    // An address of its own: another test cannot take the port meanwhile. macOS
    // has only 127.0.0.1.
    let address = if cfg!(target_os = "macos") {
        "127.0.0.1:0"
    } else {
        "127.0.0.31:0"
    };
    let (upf, receiver) = UpfSimulator::bind(address.parse().unwrap()).await.unwrap();
    let address = upf.local_addr().unwrap();
    drop((upf, receiver));
    tokio::time::sleep(Duration::from_millis(50)).await;
    UpfSimulator::bind(address).await.unwrap();
}

/// Each direction has its own local TEID and the receiving peer's TEID.
#[tokio::test]
async fn a_relay_forwards_both_directions_without_echoing() {
    let (upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let to = upf.local_addr().unwrap();
    let left = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let right = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up = Session::relay(10, RemoteTunnel::new(right.local_addr().unwrap(), 20));
    let down = Session::relay(30, RemoteTunnel::new(left.local_addr().unwrap(), 40));
    upf.set_session(up).unwrap();
    upf.set_session(down).unwrap();
    for (from, destination, route, sequence) in [
        (&left, &right, up, Some(0x1234)),
        (&right, &left, down, None),
    ] {
        let mut packet = Packet::g_pdu(route.uplink_teid, udp(b"unchanged"));
        packet.sequence = sequence;
        from.send_to(&packet.encode().unwrap(), to).await.unwrap();
        let seen = next(&mut observed).await;
        assert_eq!(seen.packet, packet);
        assert_eq!(seen.from, from.local_addr().unwrap());
        packet.teid = route.remote.teid;
        assert_eq!(reply(destination).await, packet);
    }
    upf.shutdown().await.unwrap();
}

/// The End Marker of a relayed stream follows its last G-PDU, with its
/// extension headers (TS 29.281 §7.3.2). That of another session ends there.
#[tokio::test]
async fn a_relay_forwards_an_end_marker_after_the_last_packet() {
    use oxirush_gtp_u::capture::{Disposition, Reason};

    let (upf, _observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut capture = upf.capture();
    let to = upf.local_addr().unwrap();
    let left = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let right = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = right.local_addr().unwrap();
    let relay = Session::relay(10, RemoteTunnel::new(peer, 20));
    let anchor = Session::s1_u(30, RemoteTunnel::new(peer, 40));
    upf.set_session(relay).unwrap();
    upf.set_session(anchor).unwrap();
    let marker = |teid| {
        let mut marker = Packet::end_marker(teid);
        marker.extension_headers = Packet::downlink(teid, 9, &[][..]).extension_headers;
        marker
    };
    for packet in [
        marker(30),
        Packet::downlink(10, 9, udp(b"last")),
        marker(10),
    ] {
        left.send_to(&packet.encode().unwrap(), to).await.unwrap();
    }
    assert_eq!(reply(&right).await, Packet::downlink(20, 9, udp(b"last")));
    assert_eq!(reply(&right).await, marker(20));
    for session in [anchor, relay] {
        let captured = next(&mut capture).await;
        assert_eq!(captured.tunnel, Some(session));
        assert_eq!(captured.disposition, Disposition::Tunnel);
    }
    assert_eq!(upf.stats().ignored_messages, 1);

    upf.suspend_downlink(10).unwrap();
    left.send_to(&marker(10).encode().unwrap(), to)
        .await
        .unwrap();
    assert_eq!(
        next(&mut capture).await.disposition,
        Disposition::Discarded(Reason::RelaySend)
    );
    assert_eq!(upf.stats().relay_drops, 1);
}

/// Include spare octets in known headers. Decoding the values and encoding
/// them again would lose those octets.
#[tokio::test]
async fn a_relay_keeps_the_extension_bytes_for_the_next_peer() {
    use oxirush_gtp_u::capture::Disposition;

    let (upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut capture = upf.capture();
    let left = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let right = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let route = Session::relay(1, RemoteTunnel::new(right.local_addr().unwrap(), 2));
    upf.set_session(route).unwrap();
    upf.capture_session(1, true).unwrap();

    // S=1 with sequence 0, N-PDU number 7 and an opaque payload.
    let wire = |teid, headers: &[u8]| {
        let payload = [0x01, 0x02, 0x03];
        let length = (3 + headers.len() + payload.len()) as u8;
        let head = [0x37, 0xff, 0, length, 0, 0, 0, teid, 0, 0, 7];
        [head.as_slice(), headers, &payload].concat()
    };
    // 0x40 and 0x74 end here. 0x21 and 0x91 are unknown but forwarded.
    // 0xc0 is the PDCP PDU Number. The existing 0x85 stays as received.
    let incoming = wire(
        1,
        &[
            0x85, 1, 0x10, 9, 0x40, 1, 0x08, 0x68, 0x20, 1, 4, 0xfe, 0x21, 1, 1, 2, 0x91, 1, 3, 4,
            0xc0, 1, 5, 6, 0x82, 2, 0xff, 8, 9, 10, 11, 12, 0x74, 1, 13, 14, 0,
        ],
    );
    let outgoing = wire(
        2,
        &[
            0x85, 1, 0x10, 9, 0x20, 1, 4, 0xfe, 0x21, 1, 1, 2, 0x91, 1, 3, 4, 0xc0, 1, 5, 6, 0x82,
            2, 0xff, 8, 9, 10, 11, 12, 0,
        ],
    );
    let to = upf.local_addr().unwrap();
    left.send_to(&incoming, to).await.unwrap();
    let seen = next(&mut capture).await;
    assert_eq!(seen.tunnel, Some(route));
    assert_eq!(seen.disposition, Disposition::Tunnel);
    assert_eq!(seen.octets, incoming);
    let mut buffer = [0; 128];
    let size = timeout(WAIT, right.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], outgoing);
    assert!(observed.try_recv().is_err());

    // The test UPF captures a received End Marker and forwards it.
    let marker = Packet::end_marker(1).encode().unwrap();
    left.send_to(&marker, to).await.unwrap();
    assert_eq!(reply(&right).await, Packet::end_marker(2));
    let seen = next(&mut capture).await;
    assert_eq!(seen.tunnel, Some(route));
    assert_eq!(seen.octets, marker);

    // Once the last extension goes away, there is no optional header left.
    let mut packet = Packet::g_pdu(1, udp(b"plain"));
    packet
        .extension_headers
        .push(ExtensionHeader::UdpPort(2152));
    left.send_to(&packet.encode().unwrap(), to).await.unwrap();
    assert_eq!(reply(&right).await, Packet::g_pdu(2, udp(b"plain")));
    assert_eq!(next(&mut capture).await.packet().unwrap(), packet);
}

#[tokio::test]
async fn a_relay_refuses_unknown_required_headers_and_reports_the_drop() {
    use oxirush_gtp_u::capture::{Disposition, Reason, Reply};

    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut capture = upf.capture();
    let left = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let right = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = right.local_addr().unwrap();
    upf.set_indication_and_notification_port(left.local_addr().unwrap().port());
    upf.set_session(Session::relay(1, RemoteTunnel::new(peer, 2)))
        .unwrap();
    upf.set_session(Session::s1_u(3, RemoteTunnel::new(peer, 4)))
        .unwrap();
    let to = upf.local_addr().unwrap();

    // An endpoint needs to understand 10. A relay needs to understand 11
    // even if another header on the same packet is only for the endpoint.
    for (teid, types) in [(3, &[0x91][..]), (1, &[0x91, 0xc5][..])] {
        let mut packet = Packet::g_pdu(teid, udp(b"refused"));
        for &kind in types {
            packet.extension_headers.push(ExtensionHeader::Other {
                kind: ExtensionHeaderType(kind),
                content: vec![1, 2].into(),
            });
        }
        left.send_to(&packet.encode().unwrap(), to).await.unwrap();
        let seen = next(&mut capture).await;
        assert_eq!(seen.tunnel, upf.session(teid));
        assert_eq!(
            seen.disposition,
            Disposition::Discarded(Reason::ExtensionHeader)
        );
        assert!(matches!(seen.reply, Some(Reply::Sent { .. })));
        assert_eq!(
            reply(&left).await,
            Packet::supported_extension_headers_notification(ExtensionHeader::TYPES)
        );
    }
    assert_eq!(upf.stats().extension_header_drops, 2);
    assert_eq!(upf.stats().relay_drops, 0);

    let valid = Packet::g_pdu(1, udp(b"first"));
    left.send_to(&valid.encode().unwrap(), to).await.unwrap();
    assert_eq!(reply(&right).await, Packet::g_pdu(2, udp(b"first")));
}

#[tokio::test]
async fn a_relay_moves_suspends_and_retires_one_direction() {
    use oxirush_gtp_u::capture::{Disposition, Reason};

    let (upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut capture = upf.capture();
    let left = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let right = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = right.local_addr().unwrap();
    let route = Session::relay(10, RemoteTunnel::new(peer, 20));
    assert!(route.is_relay());
    assert_eq!(
        upf.set_session(Session::relay(0, RemoteTunnel::new(peer, 20)))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    upf.set_session(route).unwrap();
    upf.suspend_downlink(10).unwrap();
    let mut marked = route;
    marked.qfi = Some(9);
    for invalid in [
        marked,
        route.ethernet(),
        route.with_ipv6("2001:db8::".parse().unwrap()),
    ] {
        assert_eq!(
            upf.set_session(invalid).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        upf.update_downlink(10, RemoteTunnel::new(peer, 30), Some(9))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(upf.session(10), Some(route));

    let to = upf.local_addr().unwrap();
    upf.capture_session(10, true).unwrap();
    let dropped = Packet::g_pdu(10, udp(b"suspended"));
    left.send_to(&dropped.encode().unwrap(), to).await.unwrap();
    assert_eq!(
        next(&mut capture).await.disposition,
        Disposition::Discarded(Reason::RelaySend)
    );
    assert_eq!(upf.suspended_downlink_drops(10), Some(1));
    assert_eq!(upf.stats().relay_drops, 1);

    // Updating to a peer TEID of zero is valid. Switching an active
    // direction sends the End Marker on its old path.
    upf.update_downlink(10, RemoteTunnel::new(peer, 0), None)
        .unwrap();
    upf.capture_session(10, false).unwrap();
    let packet = Packet::g_pdu(10, udp(b"active"));
    left.send_to(&packet.encode().unwrap(), to).await.unwrap();
    let earlier = next(&mut observed).await;
    upf.switch_downlink(10, RemoteTunnel::new(left.local_addr().unwrap(), 40))
        .await
        .unwrap();
    assert_eq!(reply(&right).await, Packet::g_pdu(0, udp(b"active")));
    assert_eq!(reply(&right).await, Packet::end_marker(0));
    left.send_to(&packet.encode().unwrap(), to).await.unwrap();
    assert_eq!(reply(&left).await, Packet::g_pdu(40, udp(b"active")));
    upf.remove_session(10);
    assert!(upf.session(10).is_none());
    upf.set_session(Session::s1_u(10, RemoteTunnel::new(peer, 50)))
        .unwrap();
    assert_eq!(
        upf.send_reply(&earlier, b"late").await.unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    left.send_to(&packet.encode().unwrap(), to).await.unwrap();
    let echo = upf_sim::echo_service(&packet.payload).unwrap();
    assert_eq!(reply(&right).await, Packet::g_pdu(50, echo));
}

// An IPv4 socket cannot send to an IPv6 peer. Correcting the peer
// restores delivery without replacing the session.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_relay_distinguishes_a_family_drop_from_a_failed_send() {
    use oxirush_gtp_u::capture::{Disposition, Reason};

    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut capture = upf.capture();
    let to = upf.local_addr().unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let route = Session::relay(1, RemoteTunnel::new("[::1]:2152".parse().unwrap(), 2));
    upf.set_session(route.without_ipv4()).unwrap();
    upf.capture_session(1, true).unwrap();
    let wire = Packet::g_pdu(1, udp(b"payload")).encode().unwrap();
    peer.send_to(&wire, to).await.unwrap();
    assert_eq!(
        next(&mut capture).await.disposition,
        Disposition::Discarded(Reason::OtherFamily)
    );
    assert_eq!(upf.stats().other_family_drops, 1);
    assert_eq!(upf.stats().relay_drops, 0);

    upf.set_session(route).unwrap();
    peer.send_to(&wire, to).await.unwrap();
    assert_eq!(
        next(&mut capture).await.disposition,
        Disposition::Discarded(Reason::RelaySend)
    );
    assert_eq!(upf.stats().relay_drops, 1);
    upf.update_downlink(1, RemoteTunnel::new(peer.local_addr().unwrap(), 3), None)
        .unwrap();
    peer.send_to(&wire, to).await.unwrap();
    assert_eq!(next(&mut capture).await.disposition, Disposition::Tunnel);
    assert_eq!(reply(&peer).await, Packet::g_pdu(3, udp(b"payload")));
}

// The preceding packet has reached its receiver, so the simulator is
// waiting for the next one when the capture opens or closes.
#[tokio::test]
async fn a_capture_change_takes_effect_on_the_next_datagram() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    upf.set_echo_service(false);
    upf.set_session(Session::s1_u(
        1,
        RemoteTunnel::new(peer.local_addr().unwrap(), 2),
    ))
    .unwrap();
    upf.capture_session(1, true).unwrap();
    let to = upf.local_addr().unwrap();
    for (number, capture) in [(1, false), (2, true), (3, false)] {
        let mut captured = capture.then(|| upf.capture());
        let packet = Packet::g_pdu(1, udp(&[number]));
        peer.send_to(&packet.encode().unwrap(), to).await.unwrap();
        if let Some(receiver) = &mut captured {
            tokio::select! {
                datagram = next(receiver) => assert_eq!(datagram.packet().unwrap(), packet),
                _ = observed.recv() => panic!("a packet bypassed the newly opened capture"),
            }
        } else {
            assert_eq!(next(&mut observed).await.packet, packet);
        }
    }
    assert_eq!(upf.capture_session_drops(1), Some(0));
}

#[tokio::test]
async fn an_uplink_qfi_rule_is_independent_of_downlink_marking() {
    use oxirush_gtp_u::capture::Disposition;

    let ran = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (upf, _observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut capture = upf.capture();
    let to = upf.local_addr().unwrap();
    let session = Session::new(1, RemoteTunnel::new(ran.local_addr().unwrap(), 0), 9)
        .with_fixed_qfi()
        .with_uplink_qfis([5, 0])
        .unwrap();
    let mut invalid = session;
    invalid.uplink_teid = 0;
    assert_eq!(
        upf.set_session(invalid).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(upf.session(0).is_none());
    upf.set_session(session).unwrap();
    upf.capture_session(1, true).unwrap();
    for (qfi, accepted) in [
        (Some(5), true),
        (Some(7), false),
        (Some(9), false),
        (None, false),
        (Some(0), true),
    ] {
        let data = udp(&[qfi.unwrap_or(255)]);
        let packet = match qfi {
            Some(flow) => Packet::uplink(1, flow, &data[..]),
            None => Packet::g_pdu(1, &data[..]),
        };
        ran.send_to(&packet.encode().unwrap(), to).await.unwrap();
        let seen = next(&mut capture).await;
        assert_eq!(
            seen.disposition == Disposition::Tunnel,
            accepted,
            "incoming QFI {qfi:?}"
        );
        if accepted {
            let expected = upf_sim::echo_service(&data).unwrap();
            assert_eq!(reply(&ran).await, Packet::downlink(0, 9, expected));
        } else {
            assert_eq!(
                seen.disposition,
                Disposition::Discarded(oxirush_gtp_u::capture::Reason::UplinkFilter)
            );
        }
    }
    assert_eq!(upf.stats().uplink_filter_drops, 3);
}

#[tokio::test]
async fn uplink_sources_and_qfi_are_both_checked_after_a_path_update() {
    use oxirush_gtp_u::capture::{Disposition, Reason};

    let ran = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = ran.local_addr().unwrap();
    let (upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut capture = upf.capture();
    let to = upf.local_addr().unwrap();
    let v4 = Ipv4Addr::new(10, 60, 0, 2);
    let prefix = "2001:db8:1::".parse().unwrap();
    let session = Session::new(1, RemoteTunnel::new(peer, 2), 9)
        .with_fixed_qfi()
        .with_uplink_qfis([5])
        .unwrap()
        .with_uplink_ipv4(v4)
        .with_uplink_ipv6(prefix, 65)
        .unwrap();
    assert_eq!(session.ipv6_prefix, None);
    upf.set_session(session).unwrap();
    upf.capture_session(1, true).unwrap();
    upf.update_downlink(1, RemoteTunnel::new(peer, 3), Some(7))
        .unwrap();

    let ping = |source| {
        let request = Icmpv6Message::EchoRequest(EchoMessage::new(7, 1, b"ping"));
        Icmpv6::new(source, "2001:db8:2::1".parse().unwrap(), request)
            .encode()
            .unwrap()
    };
    let other = ip::udp(
        "10.60.0.3:1234".parse().unwrap(),
        "192.0.2.1:40900".parse().unwrap(),
        b"other",
    )
    .unwrap();
    for (qfi, data, accepted) in [
        (5, other, false),
        (7, udp(b"other flow"), false),
        (5, udp(b"correct"), true),
        (5, ping("2001:db8:1:0:8000::1".parse().unwrap()), false),
        (5, ping("2001:db8:1:0:7fff::1".parse().unwrap()), true),
    ] {
        let packet = Packet::uplink(1, qfi, &data[..]);
        ran.send_to(&packet.encode().unwrap(), to).await.unwrap();
        let seen = next(&mut capture).await;
        assert_eq!(seen.packet().unwrap(), packet);
        if accepted {
            assert_eq!(seen.disposition, Disposition::Tunnel);
            assert_eq!(
                reply(&ran).await,
                Packet::downlink(3, 7, upf_sim::echo_service(&data).unwrap())
            );
        } else {
            assert_eq!(
                seen.disposition,
                Disposition::Discarded(Reason::UplinkFilter)
            );
        }
    }
    assert_eq!(upf.stats().uplink_filter_drops, 3);
    assert_eq!(upf.stats().other_family_drops, 0);

    // Refused packets cannot become delayed replies from the observer.
    upf.capture_session(1, false).unwrap();
    let plain = Packet::g_pdu(1, udp(b"missing QFI"));
    let admitted = Packet::uplink(1, 5, udp(b"observed"));
    for packet in [&plain, &admitted] {
        ran.send_to(&packet.encode().unwrap(), to).await.unwrap();
    }
    assert_eq!(next(&mut observed).await.packet, admitted);
    assert_eq!(upf.stats().uplink_filter_drops, 4);
    assert_eq!(reply(&ran).await.qfi(), Some(7));

    // Replacing the session without filters clears both restrictions.
    upf.set_session(Session::new(1, RemoteTunnel::new(peer, 4), 9))
        .unwrap();
    ran.send_to(&plain.encode().unwrap(), to).await.unwrap();
    assert_eq!(next(&mut observed).await.packet, plain);
    assert_eq!(reply(&ran).await.qfi(), Some(9));
    assert_eq!(upf.stats().uplink_filter_drops, 4);
    assert_eq!(
        upf.set_session(session.ethernet()).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(upf.session(1).unwrap().remote.teid, 4);
}
