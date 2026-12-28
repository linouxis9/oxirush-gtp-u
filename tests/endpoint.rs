// Tests that need a second loopback address are left out on macOS.
#![cfg_attr(target_os = "macos", allow(unused_imports))]

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use oxirush_gtp_u::upf_sim::UpfSimulator;
use oxirush_gtp_u::{
    Cause, Endpoint, Error, ExtensionHeader, ExtensionHeaderType, InformationElement, MessageType,
    OwnedPacket, Packet, Part, Payload, PduSessionContainer, ReceivedPacket, RemoteTunnel,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc::Receiver;
use tokio::time::timeout;

#[cfg(target_os = "linux")]
mod outer_ecn;

const WAIT: Duration = Duration::from_secs(2);
const QUIET: Duration = Duration::from_millis(100);

/// An endpoint prints its address and how many tunnels it has.
#[tokio::test]
async fn an_endpoint_prints_its_address_and_its_tunnels() {
    let (endpoint, _) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let address = endpoint.local_addr().unwrap();
    assert_eq!(
        format!("{endpoint:?}"),
        format!("Endpoint {{ local_addr: Some({address}), tunnels: 0 }}")
    );
}

#[tokio::test]
async fn custom_packet_send_preserves_fields_and_source_socket() {
    let (endpoint, _, peer, _) = setup().await;
    let mut packet = Packet::g_pdu(44, &[0x45][..]);
    packet.sequence = Some(123);
    packet.extension_headers.push(ExtensionHeader::UdpPort(42));
    endpoint
        .send_to(&packet, peer.local_addr().unwrap())
        .await
        .unwrap();
    let mut buffer = [0; 128];
    let (size, from) = timeout(WAIT, peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, endpoint.local_addr().unwrap());
    assert_eq!(
        Packet::decode(&buffer[..size]).unwrap(),
        packet.into_owned()
    );
}

/// Octets go from the socket as they are written, whether or not they are a
/// message, and an IPv6 socket reaches an IPv4 peer.
#[tokio::test]
async fn octets_go_from_the_socket_as_written() {
    let (endpoint, _, peer, _) = setup().await;
    // A G-PDU whose Length is one octet short, which `send_to` cannot write
    let octets = [0x30, 0xff, 0, 1, 0, 0, 0, 7, 0x45, 0];
    let to = peer.local_addr().unwrap();
    endpoint.send_octets(&octets, to).await.unwrap();
    let mut buffer = [0; 128];
    let (size, from) = timeout(WAIT, peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (&buffer[..size], from),
        (&octets[..], endpoint.local_addr().unwrap())
    );
    #[cfg(target_os = "linux")]
    {
        let (mapped, _) = Endpoint::bind("[::ffff:127.0.0.1]:0".parse().unwrap())
            .await
            .unwrap();
        mapped.send_octets(&octets, to).await.unwrap();
        let size = timeout(WAIT, peer.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], &octets[..]);
    }
    endpoint.shutdown().await.unwrap();
    let error = endpoint.send_octets(&octets, to).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(error.to_string(), "the endpoint has stopped");
}

#[tokio::test]
async fn explicit_local_teids_are_validated_and_replace_routes_atomically() {
    let (endpoint, mut received, peer, original) = setup().await;
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid: 44,
    };
    endpoint
        .install_with_teid(7, 1, 99, remote, None, Payload::Ip)
        .unwrap();
    assert_ne!(original, 99);
    assert_eq!(endpoint.local_teid(7, 1), Some(99));
    assert_eq!(
        endpoint
            .install_with_teid(8, 1, 99, remote, None, Payload::Ip)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(
        endpoint
            .install_with_teid(7, 1, 0, remote, None, Payload::Ip)
            .is_err()
    );
    assert!(
        endpoint
            .install_with_teid(7, 1, 100, remote, Some(64), Payload::Ip)
            .is_err()
    );
    assert_eq!(endpoint.local_teid(7, 1), Some(99));
    send(&peer, &endpoint, &Packet::g_pdu(99, vec![1])).await;
    assert_eq!(delivered(&mut received).await.packet.teid, 99);
}

/// An endpoint whose receiver has ended is not running, though nothing shut
/// it down: here the runtime of the receiver has ended.
#[test]
fn an_endpoint_whose_receiver_ended_is_not_running() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let bound = runtime.block_on(Endpoint::bind("127.0.0.1:0".parse().unwrap()));
    let (endpoint, _received) = bound.unwrap();
    assert!(endpoint.is_running());
    drop(runtime);
    assert!(!endpoint.is_running());
}

#[test]
fn an_endpoint_whose_runtime_ended_says_so() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let first = runtime();
    let bound = first.block_on(Endpoint::bind("127.0.0.1:0".parse().unwrap()));
    let (endpoint, _received) = bound.unwrap();
    drop(first);
    assert!(!endpoint.is_running());
    let ended = async {
        let ended = endpoint.data_path_ended();
        timeout(Duration::from_secs(5), ended).await
    };
    let error = runtime().block_on(ended).expect("it ends").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{error}");
}

#[tokio::test]
async fn shutdown_is_shared_and_awaits_receiver_completion() {
    let (endpoint, mut received, peer, teid) = setup().await;
    let clone = endpoint.clone();
    assert!(endpoint.is_running());
    endpoint.shutdown().await.unwrap();
    assert!(!clone.is_running());
    assert!(received.recv().await.is_none());
    clone.shutdown().await.unwrap();
    assert_eq!(
        clone
            .send_to(&Packet::echo_request(1), peer.local_addr().unwrap())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );

    // A surviving clone can inspect and release its old routes, but cannot
    // install a new one or replace the route of an existing tunnel.
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 45);
    let add = clone.install(8, 1, remote, None, Payload::Ip);
    let replace = clone.install_with_teid(7, 1, 99, remote, None, Payload::Ip);
    assert_eq!(
        (add.map_err(|e| e.kind()), replace.map_err(|e| e.kind())),
        (
            Err(io::ErrorKind::BrokenPipe),
            Err(io::ErrorKind::BrokenPipe)
        )
    );
    assert_eq!(endpoint.local_teid(8, 1), None);
    assert_eq!(endpoint.local_teid(7, 1), Some(teid));
    #[cfg(all(target_os = "linux", feature = "tun"))]
    {
        use oxirush_gtp_u::{data_path::DataPath, shortcut::Shortcut};

        let policy = Shortcut::one(clone.local_addr().unwrap(), teid, remote, None);
        let error = clone.shortcut(7, 1, &policy).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        let path = DataPath::new().unwrap();
        let error = path.add_endpoint(&clone).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        timeout(WAIT, clone.shutdown()).await.unwrap().unwrap();
    }
    clone.remove(7, 1);
    assert_eq!(endpoint.local_teid(7, 1), None);
}

/// Binds, shuts down and drops an endpoint 3,000 times on one address. Returns
/// the number of binds that find the address in use.
fn refused_binds(threads: usize, supervise: bool) -> usize {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut address = "127.0.0.1:0".parse().unwrap();
        let mut refused = 0;
        for round in 0..3000 {
            let (endpoint, _received) = loop {
                match Endpoint::bind(address).await {
                    Ok(bound) => break bound,
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => refused += 1,
                    Err(error) => panic!("{error}"),
                }
            };
            address = endpoint.local_addr().unwrap();
            if supervise {
                let peer = silent.local_addr().unwrap();
                endpoint.supervise(peer).unwrap();
                if round % 2 == 0 {
                    endpoint.end_supervision(peer);
                }
            }
            endpoint.shutdown().await.unwrap();
        }
        refused
    })
}

#[test]
fn an_address_is_free_once_an_endpoint_was_shut_down_and_dropped() {
    for threads in [1, 4] {
        for supervise in [false, true] {
            let refused = refused_binds(threads, supervise);
            assert_eq!(refused, 0, "{threads} threads, supervise: {supervise}");
        }
    }
}

/// Otherwise the first timer panics in a task, which nobody sees.
#[test]
fn bind_panics_in_a_runtime_without_timers() {
    let bind = |upf: bool| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let address = "127.0.0.1:0".parse().unwrap();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match upf {
            true => runtime.block_on(UpfSimulator::bind(address)).map(drop),
            false => runtime.block_on(Endpoint::bind(address)).map(drop),
        }));
        *panic.unwrap_err().downcast::<String>().unwrap()
    };
    for upf in [false, true] {
        let panic = bind(upf);
        assert!(panic.contains("timers are disabled"), "{panic}");
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_does_not_wait_for_ever_for_a_runtime_that_does_not_run() {
    let idle = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let bound = std::thread::scope(|scope| {
        let bind = || idle.block_on(Endpoint::bind("127.0.0.1:0".parse().unwrap()));
        scope.spawn(bind).join().unwrap()
    });
    let (endpoint, _received) = bound.unwrap();
    let error = endpoint.shutdown().await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(!endpoint.is_running());
    // Its tasks go with the runtime.
    std::thread::spawn(move || drop(idle)).join().unwrap();
    endpoint.shutdown().await.unwrap();
}

#[tokio::test]
async fn counters_distinguish_malformed_closed_and_path_messages() {
    let (endpoint, received, peer, teid) = setup().await;
    drop(received);
    peer.send_to(&[0], endpoint.local_addr().unwrap())
        .await
        .unwrap();
    send(&peer, &endpoint, &Packet::g_pdu(teid, vec![1])).await;
    send(&peer, &endpoint, &Packet::echo_request(7)).await;
    assert_eq!(reply(&peer).await.sequence, Some(7));
    let stats = endpoint.stats();
    assert_eq!(stats.received_datagrams, 3);
    assert_eq!(stats.malformed_datagrams, 1);
    assert_eq!(stats.receiver_closed_drops, 1);
    assert_eq!(stats.path_messages, 1);
}

/// The descriptor of this process's loopback UDP socket on `port`: its inode
/// in /proc/thread-self/net/udp, among the sockets of /proc/self/fd.
#[cfg(target_os = "linux")]
fn udp_descriptor(port: u16) -> std::os::fd::RawFd {
    let local = format!("{:08X}:{port:04X}", u32::from_ne_bytes([127, 0, 0, 1]));
    let table = std::fs::read_to_string("/proc/thread-self/net/udp").unwrap();
    let inode = table
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.get(1) == Some(&local.as_str())).then(|| fields[9].to_owned())
        })
        .expect("the socket is listed");
    let socket = format!("socket:[{inode}]");
    let descriptors = std::fs::read_dir("/proc/self/fd").unwrap();
    descriptors
        .filter_map(Result::ok)
        .find(|entry| {
            std::fs::read_link(entry.path()).is_ok_and(|target| target.to_str() == Some(&socket))
        })
        .and_then(|entry| entry.file_name().to_str()?.parse().ok())
        .expect("the process has the socket")
}

/// The receiver goes on after the error of an earlier datagram: here the port
/// unreachable that answers a datagram sent to a closed port. Linux reports it
/// to an unconnected socket that asks for errors (IP_RECVERR), as Windows does
/// to each UDP socket.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_receiver_goes_on_after_the_error_of_an_earlier_datagram() {
    let (endpoint, mut received, peer, teid) = setup().await;
    let fd = udp_descriptor(endpoint.local_addr().unwrap().port());
    let on: libc::c_int = 1;
    // SAFETY: the option is an int, which `on` is, of its size, on a socket
    // of this process.
    let set = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_RECVERR,
            (&raw const on).cast(),
            size_of_val(&on) as libc::socklen_t,
        )
    };
    assert_eq!(set, 0, "{}", io::Error::last_os_error());
    let closed = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    endpoint
        .send_to(&Packet::end_marker(1), closed)
        .await
        .unwrap();
    // The error is there before the G-PDU that follows it
    let mut wait = libc::pollfd {
        fd,
        events: 0,
        revents: 0,
    };
    // SAFETY: one pollfd, which lives through the call.
    assert_eq!(unsafe { libc::poll(&mut wait, 1, 5000) }, 1);
    assert_ne!(wait.revents & libc::POLLERR, 0);
    send(&peer, &endpoint, &Packet::g_pdu(teid, vec![0x45])).await;
    assert_eq!(delivered(&mut received).await.packet.payload, [0x45]);
    assert!(endpoint.is_running());
}

/// An endpoint and a peer socket, both on 127.0.0.1, with the tunnel of RAN
/// UE 7 and PDU session 1 between them. Returns the tunnel's local TEID.
async fn setup() -> (Endpoint, Receiver<ReceivedPacket>, UdpSocket, u32) {
    let (endpoint, received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid: 44,
    };
    let local_teid = endpoint
        .install(7, 1, remote, Some(9), Payload::Ip)
        .unwrap();
    (endpoint, received, peer, local_teid)
}

async fn send(from: &UdpSocket, endpoint: &Endpoint, packet: &Packet<'_>) {
    from.send_to(&packet.encode().unwrap(), endpoint.local_addr().unwrap())
        .await
        .unwrap();
}

async fn reply(socket: &UdpSocket) -> OwnedPacket {
    let mut buffer = [0; 2048];
    let (size, _) = timeout(WAIT, socket.recv_from(&mut buffer))
        .await
        .expect("no reply")
        .unwrap();
    Packet::decode(&buffer[..size]).unwrap().into_owned()
}

/// A socket on port 2152 of 127.0.0.`host`, where Error Indications and
/// Supported Extension Headers Notifications go (TS 29.281 §4.4.2.4,
/// §4.4.2.5), and one on another port of that address to send from. Each
/// test takes its own address; macOS has no loopback address but 127.0.0.1.
/// The same test in another process may hold the address, as when
/// cargo-mutants tests several mutants at once: the socket waits until it is
/// free.
#[cfg(not(target_os = "macos"))]
async fn user_plane_peer(host: u8) -> (UdpSocket, UdpSocket) {
    let address = Ipv4Addr::new(127, 0, 0, host);
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let listener = loop {
        match UdpSocket::bind((address, oxirush_gtp_u::PORT)).await {
            Err(error)
                if error.kind() == io::ErrorKind::AddrInUse
                    && std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            bound => break bound.expect("port 2152 of the test address is free"),
        }
    };
    let sender = UdpSocket::bind((address, 0)).await.unwrap();
    (listener, sender)
}

async fn quiet(socket: &UdpSocket) -> bool {
    let mut buffer = [0; 2048];
    timeout(QUIET, socket.recv_from(&mut buffer)).await.is_err()
}

async fn delivered(received: &mut Receiver<ReceivedPacket>) -> ReceivedPacket {
    timeout(WAIT, received.recv())
        .await
        .expect("nothing delivered")
        .unwrap()
}

#[tokio::test]
async fn carries_g_pdus_both_ways() {
    let (endpoint, mut received, peer, local_teid) = setup().await;
    endpoint.send(7, 1, &[0x45, 0][..]).await.unwrap();
    let uplink = reply(&peer).await;
    assert_eq!(
        (uplink.teid, uplink.payload.as_slice()),
        (44, [0x45, 0].as_slice())
    );
    assert_eq!(
        uplink.pdu_session_container(),
        Some(PduSessionContainer::uplink(9))
    );
    send(
        &peer,
        &endpoint,
        &Packet::downlink(local_teid, 9, vec![0x45, 1]),
    )
    .await;
    let downlink = delivered(&mut received).await;
    assert_eq!((downlink.ran_id, downlink.session_id), (7, 1));
    assert_eq!(downlink.from, peer.local_addr().unwrap());
    assert_eq!(downlink.packet.qfi(), Some(9));
    assert_eq!(downlink.packet.payload, vec![0x45, 1]);
}

#[tokio::test]
async fn answers_echo_requests() {
    let (endpoint, _received, peer, _) = setup().await;
    send(&peer, &endpoint, &Packet::echo_request(77)).await;
    let response = reply(&peer).await;
    assert_eq!(response.message_type, MessageType::ECHO_RESPONSE);
    assert_eq!((response.teid, response.sequence), (0, Some(77)));
    assert_eq!(
        response.information_elements().unwrap(),
        vec![InformationElement::Recovery(0)]
    );
    // Without a sequence number, the response still has one.
    send(
        &peer,
        &endpoint,
        &Packet::new(MessageType::ECHO_REQUEST, 0, vec![]),
    )
    .await;
    assert_eq!(reply(&peer).await.sequence, Some(0));
}

#[tokio::test]
async fn rejects_wildcard_bind_addresses() {
    for address in ["0.0.0.0:0", "[::]:0", "[::ffff:0.0.0.0]:0"] {
        let error = Endpoint::bind(address.parse().unwrap()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn answers_out_of_sequence_echo_request_with_error_cause() {
    let (endpoint, _, peer, _) = setup().await;
    let mut request = Packet::echo_request(77);
    request.payload = InformationElement::encode_all(&[
        InformationElement::PrivateExtension {
            identifier: 1,
            value: vec![],
        },
        InformationElement::Recovery(0),
    ])
    .unwrap()
    .into();
    send(&peer, &endpoint, &request).await;
    let response = reply(&peer).await;
    assert_eq!(
        (response.message_type, response.sequence),
        (MessageType::ECHO_RESPONSE, Some(77))
    );
    assert_eq!(
        response.information_elements().unwrap(),
        vec![
            InformationElement::Cause(Cause::INVALID_MESSAGE_FORMAT),
            InformationElement::Recovery(0),
        ]
    );
    let wire = response.encode().unwrap();
    assert_eq!(Packet::decode(&wire).unwrap().encode().unwrap(), wire);
}

#[tokio::test]
async fn answers_echo_request_length_errors_with_error_cause() {
    // All E/S/PN combinations and both values of the ignored spare bit.
    let (endpoint, _, peer, _) = setup().await;
    for flags in 0u8..16 {
        let mut request = Packet::echo_request(77);
        request.payload = vec![255, 0, 2, 0, 1].into(); // Private Extension.
        let mut wire = request.encode().unwrap();
        wire[0] = 0x30 | flags;
        if flags & 7 == 0 {
            wire.drain(8..12);
        }
        let actual_length = (wire.len() - 8) as u16;
        for length in [actual_length - 1, actual_length + 1] {
            wire[2..4].copy_from_slice(&length.to_be_bytes());
            peer.send_to(&wire, endpoint.local_addr().unwrap())
                .await
                .unwrap();
            // TS 29.060 section 11.1.2, imported by TS 29.281 section 9.1.
            let response = reply(&peer).await;
            assert_eq!(response.sequence, Some(if flags & 2 != 0 { 77 } else { 0 }));
            assert_eq!(
                response.information_elements().unwrap(),
                vec![
                    InformationElement::Cause(Cause::INVALID_MESSAGE_FORMAT),
                    InformationElement::Recovery(0),
                ]
            );
        }
    }
    let mut unsupported = Packet::echo_request(77).encode().unwrap();
    unsupported[0] = 0x52;
    unsupported[2..4].copy_from_slice(&0u16.to_be_bytes());
    let truncated = &unsupported[..7];
    for wire in [truncated, &unsupported, &[0x32, 1, 0, 0, 0, 0, 0, 0][..]] {
        peer.send_to(wire, endpoint.local_addr().unwrap())
            .await
            .unwrap();
        assert!(quiet(&peer).await);
    }
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn specific_echo_response_uses_the_request_destination() {
    let (endpoint, _) = Endpoint::bind("127.0.0.2:0".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = std::net::SocketAddr::new(
        Ipv4Addr::new(127, 0, 0, 2).into(),
        endpoint.local_addr().unwrap().port(),
    );
    peer.send_to(&Packet::echo_request(1).encode().unwrap(), destination)
        .await
        .unwrap();
    let mut buffer = [0; 100];
    let (_, from) = timeout(WAIT, peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    // TS 29.281 section 4.4.3.2 requires copying the destination address.
    assert_eq!(from, destination);
}

#[tokio::test]
async fn keeps_answering_echo_while_the_receiver_lags() {
    let (endpoint, _unread, peer, local_teid) = setup().await;
    // More than the receiver's queue of 256.
    let downlink = Packet::downlink(local_teid, 9, vec![0x45; 32]);
    for _ in 0..400 {
        send(&peer, &endpoint, &downlink).await;
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(QUIET).await;
    send(&peer, &endpoint, &Packet::echo_request(1)).await;
    let response = reply(&peer).await;
    assert_eq!(
        (response.message_type, response.sequence),
        (MessageType::ECHO_RESPONSE, Some(1))
    );
    assert!(endpoint.stats().queue_full_drops > 0);
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn sends_error_indication_for_an_unknown_teid() {
    let (endpoint, mut received, _peer, _) = setup().await;
    let (listener, sender) = user_plane_peer(21).await;
    send(&sender, &endpoint, &Packet::downlink(999, 9, vec![0x45])).await;
    // To port 2152, with the G-PDU's source port in the UDP Port header.
    let indication = reply(&listener).await;
    assert_eq!(indication.message_type, MessageType::ERROR_INDICATION);
    assert_eq!((indication.teid, indication.sequence), (0, Some(0)));
    assert_eq!(
        indication.extension_headers,
        [ExtensionHeader::UdpPort(
            sender.local_addr().unwrap().port()
        )]
    );
    assert_eq!(
        indication.information_elements().unwrap(),
        vec![
            InformationElement::TeidDataI(999),
            InformationElement::GtpUPeerAddress(Ipv4Addr::LOCALHOST.into()),
        ]
    );
    assert!(quiet(&sender).await);
    // Not for TEID 0.
    send(&sender, &endpoint, &Packet::g_pdu(0, vec![0x45])).await;
    assert!(quiet(&listener).await);
    assert!(received.try_recv().is_err());
}

/// The Error Indication names the actual destination address.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn error_indication_names_the_specific_socket_s_address() {
    let (endpoint, _received) = Endpoint::bind("127.0.0.2:0".parse().unwrap())
        .await
        .unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let (listener, sender) = user_plane_peer(22).await;
    let to = (Ipv4Addr::new(127, 0, 0, 2), port);
    sender
        .send_to(&Packet::g_pdu(5, vec![]).encode().unwrap(), to)
        .await
        .unwrap();
    assert!(
        reply(&listener)
            .await
            .information_elements()
            .unwrap()
            .contains(&InformationElement::GtpUPeerAddress(
                Ipv4Addr::new(127, 0, 0, 2).into()
            ))
    );
}

#[tokio::test]
async fn delivers_the_peer_s_error_indication_to_its_tunnel() {
    let (endpoint, mut received, peer, _) = setup().await;
    let peer_ip = peer.local_addr().unwrap().ip();
    send(&peer, &endpoint, &Packet::error_indication(44, peer_ip)).await;
    let indication = delivered(&mut received).await;
    assert_eq!((indication.ran_id, indication.session_id), (7, 1));
    assert_eq!(
        indication.packet.message_type,
        MessageType::ERROR_INDICATION
    );
    // One naming another tunnel is not delivered.
    send(&peer, &endpoint, &Packet::error_indication(45, peer_ip)).await;
    assert!(timeout(QUIET, received.recv()).await.is_err());
}

#[tokio::test]
async fn discards_error_indication_with_out_of_sequence_ies() {
    let (endpoint, mut received, peer, _) = setup().await;
    let mut indication = Packet::error_indication(44, peer.local_addr().unwrap().ip());
    let mut elements = indication.information_elements().unwrap();
    elements.reverse();
    indication.payload = InformationElement::encode_all(&elements).unwrap().into();
    send(&peer, &endpoint, &indication).await;
    // TS 29.281 section 9.1 imports TS 29.060 section 11.1.10.
    assert!(timeout(QUIET, received.recv()).await.is_err());
}

#[tokio::test]
async fn skips_known_unexpected_tv_ie_in_error_indication() {
    let (endpoint, mut received, peer, _) = setup().await;
    let mut indication = Packet::error_indication(44, peer.local_addr().unwrap().ip());
    // Cause (type 1, one value octet) is known in TS 29.060 section 7.7.1
    // but unexpected here. Section 11.1.11 requires skipping it.
    indication.payload = [&[1, 128], indication.payload.as_slice()].concat().into();
    send(&peer, &endpoint, &indication).await;
    let received = delivered(&mut received).await;
    assert_eq!((received.ran_id, received.session_id), (7, 1));
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn rejects_an_unsupported_required_extension_header() {
    let (endpoint, mut received, _peer, local_teid) = setup().await;
    let (listener, sender) = user_plane_peer(23).await;
    let unsupported = ExtensionHeader::Other {
        kind: ExtensionHeaderType(0xc5),
        content: vec![0, 0].into(),
    };
    // A G-PDU or a request gets a notification at port 2152 and is dropped.
    let mut packet = Packet::downlink(local_teid, 9, vec![0x45]);
    packet.extension_headers.push(unsupported.clone());
    let mut request = Packet::echo_request(1);
    request.extension_headers.push(unsupported.clone());
    for message in [&packet, &request] {
        send(&sender, &endpoint, message).await;
        let notification = reply(&listener).await;
        assert_eq!(
            notification.message_type,
            MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION
        );
        assert_eq!(
            notification.information_elements().unwrap(),
            vec![InformationElement::ExtensionHeaderTypeList(
                ExtensionHeader::TYPES.to_vec()
            )]
        );
        assert!(quiet(&sender).await);
    }
    assert!(timeout(QUIET, received.recv()).await.is_err());
    // Other messages are only dropped (TS 29.281 §5.2.1).
    let mut marker = Packet::end_marker(local_teid);
    marker.extension_headers.push(unsupported.clone());
    let mut response = Packet::echo_response(1);
    response.extension_headers.push(unsupported);
    for message in [&marker, &response] {
        send(&sender, &endpoint, message).await;
    }
    assert!(quiet(&listener).await);
    assert!(timeout(QUIET, received.recv()).await.is_err());
    // A header that needs no comprehension is ignored.
    packet.extension_headers.to_mut()[1] = ExtensionHeader::Other {
        kind: ExtensionHeaderType(0x45),
        content: vec![0, 0].into(),
    };
    send(&sender, &endpoint, &packet).await;
    assert_eq!(delivered(&mut received).await.packet, packet);
}

/// What a handover forwards has a PDCP PDU Number, and the RAN protocols
/// have containers, which a receiver must understand: an endpoint delivers
/// the G-PDU with them, and sends no notification.
#[tokio::test]
async fn delivers_g_pdus_with_the_headers_of_a_handover_and_of_the_ran_protocols() {
    let (endpoint, mut received, peer, local_teid) = setup().await;
    for header in [
        ExtensionHeader::PdcpPduNumber(0x0abc),
        ExtensionHeader::LongPdcpPduNumber {
            number: 0x2_abcd,
            legacy_type: false,
        },
        ExtensionHeader::LongPdcpPduNumber {
            number: 0x2_abcd,
            legacy_type: true,
        },
        ExtensionHeader::ServiceClassIndicator(7),
        ExtensionHeader::RanContainer(vec![0xaa, 0xbb].into()),
        ExtensionHeader::XwRanContainer(vec![0xaa, 0xbb].into()),
        ExtensionHeader::NrRanContainer(vec![1, 2, 3, 4, 5, 6].into()),
        ExtensionHeader::PduSetInformationContainer {
            content: vec![0x00, 0x24, 0, 0, 0, 0].into(),
            legacy_type: false,
        },
        ExtensionHeader::PduSetInformationContainer {
            content: vec![0x00, 0x24, 0, 0, 0, 0].into(),
            legacy_type: true,
        },
    ] {
        let mut packet = Packet::downlink(local_teid, 9, vec![0x45, 1]);
        packet.extension_headers.push(header.clone());
        send(&peer, &endpoint, &packet).await;
        let message = delivered(&mut received).await;
        assert_eq!((message.ran_id, message.session_id), (7, 1));
        assert_eq!(message.packet, packet);
        assert_eq!(
            message.packet.extension_headers.get(1),
            Some(header.clone())
        );
    }
    // A frame of the NR user plane protocol comes without a T-PDU.
    let mut frame = Packet::g_pdu(local_teid, vec![]);
    frame
        .extension_headers
        .push(ExtensionHeader::NrRanContainer(
            vec![1, 2, 3, 4, 5, 6].into(),
        ));
    send(&peer, &endpoint, &frame).await;
    assert_eq!(delivered(&mut received).await.packet, frame);
    // Nothing went back to the sender, and nothing was counted as handled
    // for the path.
    assert!(quiet(&peer).await);
    assert_eq!(endpoint.stats().path_messages, 0);
    assert_eq!(endpoint.stats().received_datagrams, 10);
}

/// The TEID alone identifies the tunnel: free5GC's UPF, for one, sends
/// downlink from another address than its N3 F-TEID's.
// macOS has no loopback address but 127.0.0.1 by default.
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn accepts_g_pdus_from_another_address_of_the_peer() {
    let (endpoint, mut received, _peer, local_teid) = setup().await;
    let other_address = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let downlink = Packet::downlink(local_teid, 9, vec![0x45]);
    send(&other_address, &endpoint, &downlink).await;
    assert_eq!(delivered(&mut received).await.packet, downlink);
}

#[tokio::test]
async fn delivers_end_markers() {
    let (endpoint, mut received, peer, local_teid) = setup().await;
    send(&peer, &endpoint, &Packet::end_marker(local_teid)).await;
    let marker = delivered(&mut received).await;
    assert_eq!(
        (marker.ran_id, marker.packet.message_type),
        (7, MessageType::END_MARKER)
    );
    // An End Marker for an unknown tunnel gets no Error Indication.
    send(&peer, &endpoint, &Packet::end_marker(999)).await;
    assert!(quiet(&peer).await);
}

/// Waits until the socket of an endpoint holds what was sent to it, and blocks
/// the runtime meanwhile, so that no task of the endpoint reads it. macOS and
/// Windows may deliver a datagram on loopback after the send.
fn arrive() {
    std::thread::sleep(QUIET);
}

/// The socket holds the G-PDUs when the UE leaves.
#[tokio::test]
async fn a_drain_before_a_removal_delivers_what_the_socket_holds() {
    let (endpoint, mut received, peer, local_teid) = setup().await;
    let peer = peer.into_std().unwrap();
    let local = endpoint.local_addr().unwrap();
    let send = |index: u8| {
        let g_pdu = Packet::downlink(local_teid, 9, vec![index]);
        peer.send_to(&g_pdu.encode().unwrap(), local).unwrap();
    };
    (0..200).for_each(send);
    arrive();
    timeout(WAIT, endpoint.drain()).await.unwrap();
    endpoint.remove_ue(7);
    for index in 0..200 {
        let packet = received.try_recv().expect("a G-PDU was lost").packet;
        assert_eq!(*packet.payload, [index]);
    }
    assert_eq!(endpoint.stats().unknown_teid_g_pdus, 0);
    // A later one has no tunnel.
    send(200);
    arrive();
    timeout(WAIT, endpoint.drain()).await.unwrap();
    assert_eq!(endpoint.stats().unknown_teid_g_pdus, 1);
    assert!(received.try_recv().is_err());
    // A stopped endpoint has nothing to wait for.
    endpoint.shutdown().await.unwrap();
    timeout(WAIT, endpoint.drain()).await.unwrap();
}

/// Windows reports the ICMP error of an earlier datagram on a receive.
#[tokio::test]
async fn a_drain_reads_on_after_an_icmp_error() {
    let (endpoint, mut received, peer, local_teid) = setup().await;
    // No system gives this port to a socket that asks for any.
    let nobody = "127.0.0.1:1".parse().unwrap();
    let g_pdu = Packet::downlink(local_teid, 9, b"last");
    for _ in 0..3 {
        endpoint.send_to(&g_pdu, nobody).await.unwrap();
        send(&peer, &endpoint, &g_pdu).await;
    }
    arrive();
    timeout(WAIT, endpoint.drain()).await.unwrap();
    endpoint.remove_ue(7);
    for _ in 0..3 {
        assert_eq!(received.try_recv().unwrap().packet, g_pdu);
    }
}

#[tokio::test]
async fn s1u_tunnels_send_plain_g_pdus() {
    let (endpoint, mut received, peer, _) = setup().await;
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid: 60,
    };
    let local_teid = endpoint.install(9, 5, remote, None, Payload::Ip).unwrap();
    assert_eq!(endpoint.local_teid(9, 5), Some(local_teid));
    endpoint.send(9, 5, vec![0x45]).await.unwrap();
    let uplink = reply(&peer).await;
    assert_eq!((uplink.teid, uplink.payload.as_slice()), (60, &[0x45][..]));
    assert!(uplink.extension_headers.is_empty());
    // Downlink G-PDUs reach the E-RAB's tunnel.
    send(&peer, &endpoint, &Packet::g_pdu(local_teid, vec![0x46])).await;
    let packet = timeout(WAIT, received.recv()).await.unwrap().unwrap();
    assert_eq!((packet.ran_id, packet.session_id), (9, 5));
    assert_eq!(packet.packet.payload, vec![0x46]);
}

#[tokio::test]
async fn install_and_remove_tunnels() {
    let (endpoint, _received, _peer, local_teid) = setup().await;
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let moved = RemoteTunnel {
        address: other.local_addr().unwrap(),
        teid: 50,
    };
    // Reinstalling keeps the TEID and moves the uplink.
    assert_eq!(
        endpoint.install(7, 1, moved, Some(5), Payload::Ip).unwrap(),
        local_teid
    );
    endpoint.send(7, 1, vec![0x45]).await.unwrap();
    let uplink = reply(&other).await;
    assert_eq!((uplink.teid, uplink.qfi()), (50, Some(5)));

    let second = endpoint.install(7, 2, moved, Some(5), Payload::Ip).unwrap();
    let third = endpoint.install(8, 1, moved, Some(5), Payload::Ip).unwrap();
    assert_eq!(
        [local_teid, second, third].len(),
        std::collections::HashSet::from([local_teid, second, third]).len()
    );
    endpoint.remove_ue(7);
    assert_eq!(endpoint.local_teid(7, 1), None);
    assert_eq!(endpoint.local_teid(7, 2), None);
    assert_eq!(endpoint.local_teid(8, 1), Some(third));
    let error = endpoint.send(7, 1, vec![]).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    // The removed tunnel's G-PDUs get an Error Indication.
    #[cfg(not(target_os = "macos"))]
    {
        let (listener, sender) = user_plane_peer(25).await;
        send(&sender, &endpoint, &Packet::g_pdu(local_teid, vec![0x45])).await;
        assert_eq!(
            reply(&listener).await.message_type,
            MessageType::ERROR_INDICATION
        );
    }
    endpoint.remove(8, 1);
    assert_eq!(endpoint.local_teid(8, 1), None);
}

#[tokio::test]
async fn a_qfi_above_63_is_refused_and_leaves_the_tunnel_as_it_was() {
    let (endpoint, _received, peer, local_teid) = setup().await;
    let other = RemoteTunnel::new("127.0.0.1:9".parse().unwrap(), 50);
    // On the tunnel that exists and on a new one.
    let codec = Error::OutOfRange {
        what: Part::Qfi,
        value: 64,
        max: 63,
    };
    for (ran_id, session_id) in [(7, 1), (8, 1)] {
        // With the TEID that the endpoint assigns, and with one that the
        // caller does: the error of the codec, which a G-PDU with that QFI
        // gets.
        for error in [
            endpoint
                .install(ran_id, session_id, other, Some(64), Payload::Ip)
                .unwrap_err(),
            endpoint
                .install_with_teid(ran_id, session_id, 900, other, Some(64), Payload::Ip)
                .unwrap_err(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(
                error.get_ref().and_then(|inner| inner.downcast_ref()),
                Some(&codec)
            );
        }
    }
    assert_eq!(Packet::uplink(44, 64, vec![0x45]).encode(), Err(codec));
    assert_eq!(endpoint.local_teid(8, 1), None);
    assert_eq!(endpoint.local_teid(7, 1), Some(local_teid));
    endpoint.send(7, 1, vec![0x45]).await.unwrap();
    let uplink = reply(&peer).await;
    assert_eq!((uplink.teid, uplink.qfi()), (44, Some(9)));
    // 63 is the highest QFI.
    endpoint
        .install(8, 1, other, Some(63), Payload::Ip)
        .unwrap();
}

/// Both are refused before anything is made, so without any right to. The TUN would have
/// the name of the loopback interface: a TUN that were made, as root, fails otherwise.
#[cfg(all(target_os = "linux", feature = "tun"))]
#[tokio::test]
async fn a_tun_needs_its_tunnel_and_a_running_endpoint() {
    use oxirush_gtp_u::tun::{Routing, TunConfig};

    let (endpoint, _received, _peer, _) = setup().await;
    let tun = || {
        let ue_address = Ipv4Addr::new(198, 18, 0, 2);
        TunConfig::new("lo", Routing::Upf { ue_address })
    };
    let error = endpoint.attach_tun(8, 1, tun()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    // A TUN carries IP packets, a TAP Ethernet frames, and no device the
    // octets of an unstructured session.
    let tap = || TunConfig::new("lo", Routing::UeEthernet { vrf: None });
    let remote = RemoteTunnel::new("127.0.0.1:2152".parse().unwrap(), 1);
    endpoint
        .install(8, 2, remote, None, Payload::Ethernet)
        .unwrap();
    endpoint
        .install(8, 3, remote, None, Payload::Unstructured)
        .unwrap();
    for (ran_id, session_id, config) in [(7, 1, tap()), (8, 2, tun()), (8, 3, tun()), (8, 3, tap())]
    {
        let error = endpoint.attach_tun(ran_id, session_id, config).unwrap_err();
        let what = format!("RAN UE {ran_id} session {session_id}");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{what}");
    }
    endpoint.shutdown().await.unwrap();
    let error = endpoint.attach_tun(7, 1, tun()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

/// A tunnel that a short-cut carries gets no TUN of its own: its downlink
/// goes into the TUN of the short-cut.
#[cfg(all(target_os = "linux", feature = "tun"))]
#[tokio::test]
async fn a_tunnel_of_a_short_cut_gets_no_tun_of_its_own() {
    use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
    use oxirush_gtp_u::tun::{Routing, TunConfig};

    let (endpoint, _received, _peer, _) = setup().await;
    let remote = RemoteTunnel::new("127.0.0.1:2152".parse().unwrap(), 1);
    let first = endpoint.install(8, 5, remote, None, Payload::Ip).unwrap();
    let second = endpoint.install(8, 6, remote, None, Payload::Ip).unwrap();
    let tunnels = vec![Tunnel::new(first, remote), Tunnel::new(second, remote)];
    let all = Target::Tunnel {
        index: 0,
        qfi: None,
    };
    let uplink = oxirush_gtp_u::filter::FilterList::new().otherwise(all);
    let local = endpoint.local_addr().unwrap();
    (endpoint.shortcut(8, 5, &Shortcut::new(local, tunnels, uplink))).unwrap();
    let ue_address = Ipv4Addr::new(198, 18, 0, 2);
    let tun = TunConfig::new("lo", Routing::Upf { ue_address });
    let error = endpoint.attach_tun(8, 6, tun).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
    assert!(error.to_string().contains("RAN UE 8 session 5"), "{error}");
}

/// Congestion Experienced on a G-PDU of a tunnel that a short-cut carries
/// is taken as on the tunnel's own: an ECN-capable packet takes the mark,
/// and one that is not is dropped and counted.
#[cfg(all(target_os = "linux", feature = "tun"))]
#[tokio::test]
async fn congestion_on_a_tunnel_of_a_short_cut_is_taken_as_on_its_own() {
    use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};

    let (endpoint, mut received, peer, first) = setup().await;
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 45);
    let second = endpoint
        .install(7, 2, remote, Some(9), Payload::Ip)
        .unwrap();
    let tunnels = vec![
        Tunnel::new(first, RemoteTunnel::new(peer.local_addr().unwrap(), 44)),
        Tunnel::new(second, remote),
    ];
    let all = Target::Tunnel {
        index: 0,
        qfi: Some(9),
    };
    let uplink = oxirush_gtp_u::filter::FilterList::new().otherwise(all);
    let local = endpoint.local_addr().unwrap();
    (endpoint.shortcut(7, 1, &Shortcut::new(local, tunnels, uplink))).unwrap();

    outer_ecn::option(&peer, libc::IP_TOS, 0b11);
    let downlink = |ecn| Packet::downlink(second, 9, outer_ecn::ipv4(ecn));
    send(&peer, &endpoint, &downlink(0)).await;
    send(&peer, &endpoint, &downlink(0b10)).await;
    let came = delivered(&mut received).await;
    assert_eq!(came.packet.teid, second);
    assert_eq!(came.packet.payload, outer_ecn::ipv4(0b11));
    assert_eq!(endpoint.stats().ce_on_not_ect, 1);
}

/// The MTU of a TAP leaves room in its G-PDUs for the header of its
/// frames, which Linux does not count in a link's MTU.
#[cfg(all(target_os = "linux", feature = "tun"))]
#[tokio::test]
async fn a_tap_s_mtu_leaves_room_for_the_header_of_its_frames() {
    let (endpoint, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    // A UPF on this host: a path of 1,500 octets.
    let remote = RemoteTunnel::new("127.0.0.8:2152".parse().unwrap(), 1);
    let tunnels = [
        (Payload::Ip, Some(9), 1500 - 20 - 8 - 16),
        (Payload::Ethernet, Some(9), 1500 - 20 - 8 - 16 - 14),
        (Payload::Ethernet, None, 1500 - 20 - 8 - 8 - 14),
    ];
    for (session, (payload, qfi, mtu)) in (1..).zip(tunnels) {
        endpoint.install(1, session, remote, qfi, payload).unwrap();
        let what = format!("{payload:?}, QFI {qfi:?}");
        assert_eq!(endpoint.tun_mtu(1, session).unwrap(), mtu, "{what}");
    }
}

#[tokio::test]
async fn works_over_ipv6() {
    let (endpoint, mut received) = Endpoint::bind("[::1]:0".parse().unwrap()).await.unwrap();
    let peer = UdpSocket::bind("[::1]:0").await.unwrap();
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid: 45,
    };
    let local_teid = endpoint
        .install(3, 2, remote, Some(1), Payload::Ip)
        .unwrap();
    endpoint.send(3, 2, vec![0x60, 0]).await.unwrap();
    assert_eq!(reply(&peer).await.teid, 45);
    send(
        &peer,
        &endpoint,
        &Packet::downlink(local_teid, 1, vec![0x60, 1]),
    )
    .await;
    assert_eq!(delivered(&mut received).await.packet.payload, vec![0x60, 1]);
}

/// A socket on an IPv4-mapped IPv6 address serves IPv4 peers, which it sees as IPv4-mapped
/// addresses (Linux sockets are dual-stack by default).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn ipv4_mapped_socket_serves_ipv4_peers() {
    let (endpoint, mut received) = Endpoint::bind("[::ffff:127.0.0.1]:0".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid: 46,
    };
    let local_teid = endpoint
        .install(4, 1, remote, Some(2), Payload::Ip)
        .unwrap();
    endpoint.send(4, 1, vec![0x45]).await.unwrap();
    assert_eq!(reply(&peer).await.teid, 46);
    let port = endpoint.local_addr().unwrap().port();
    let downlink = Packet::downlink(local_teid, 2, vec![0x45, 2]);
    peer.send_to(&downlink.encode().unwrap(), (Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let packet = delivered(&mut received).await;
    assert_eq!(packet.packet, downlink);
    // Reported as IPv4, not IPv4-mapped.
    assert_eq!(packet.from, peer.local_addr().unwrap());
    // Its Error Indication names the IPv4 address.
    let (listener, sender) = user_plane_peer(24).await;
    sender
        .send_to(
            &Packet::g_pdu(999, vec![]).encode().unwrap(),
            (Ipv4Addr::LOCALHOST, port),
        )
        .await
        .unwrap();
    assert!(
        reply(&listener)
            .await
            .information_elements()
            .unwrap()
            .contains(&InformationElement::GtpUPeerAddress(
                Ipv4Addr::LOCALHOST.into()
            ))
    );
}

#[tokio::test]
async fn keeps_working_without_a_receiver() {
    let (endpoint, received, peer, local_teid) = setup().await;
    drop(received);
    send(
        &peer,
        &endpoint,
        &Packet::downlink(local_teid, 9, vec![0x45]),
    )
    .await;
    send(&peer, &endpoint, &Packet::echo_request(3)).await;
    assert_eq!(reply(&peer).await.sequence, Some(3));
    endpoint.send(7, 1, vec![0x45]).await.unwrap();
    assert_eq!(reply(&peer).await.teid, 44);
}

#[tokio::test]
async fn releases_the_socket_when_dropped() {
    let (endpoint, received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let address = endpoint.local_addr().unwrap();
    let clone = endpoint.clone();
    drop(endpoint);
    // A clone keeps it open.
    assert!(UdpSocket::bind(address).await.is_err());
    drop((clone, received));
    tokio::task::yield_now().await; // let the aborted task release its socket
    Endpoint::bind(address).await.unwrap();
}

/// The ECN field of a tunnel's packets, as RFC 6040 has a tunnel endpoint
/// treat it: the uplink G-PDU has its packet's ECN field (§4.1); the
/// Congestion Experienced mark of a downlink G-PDU goes down to an
/// ECN-capable packet, and a packet that is not ECN-capable is dropped and
/// counted (§4.2).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_ecn_field_crosses_the_tunnel_both_ways() {
    use std::os::fd::AsRawFd;
    let (endpoint, mut received, peer, local_teid) = setup().await;
    let option = |name: libc::c_int, value: libc::c_int| {
        // SAFETY: an int and its length.
        let status = unsafe {
            libc::setsockopt(
                peer.as_raw_fd(),
                libc::IPPROTO_IP,
                name,
                (&raw const value).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
    };
    // An IPv4 packet of ECN field `ecn`, with its header checksum.
    let packet = |ecn: u8| {
        let mut packet = vec![0x45, 0xb8 | ecn, 0, 20, 0, 0, 0, 0, 64, 59, 0, 0];
        packet.extend_from_slice(&[203, 0, 113, 9, 198, 18, 0, 2]);
        let sum = (packet.chunks(2))
            .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
            .sum::<u32>();
        let sum = (sum & 0xffff) + (sum >> 16);
        let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet
    };

    // The peer reads the TOS octet of what it receives.
    option(libc::IP_RECVTOS, 1);
    for ecn in 0..4 {
        endpoint.send(7, 1, packet(ecn)).await.unwrap();
        let mut buffer = [0u8; 256];
        let mut control = [0u64; 8];
        let mut part = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        // SAFETY: plain data, for which all zeros is valid.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &raw mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control);
        let receive = || {
            // SAFETY: the message points to buffers that outlive the call.
            match unsafe { libc::recvmsg(peer.as_raw_fd(), &raw mut message, 0) } {
                -1 => Err(io::Error::last_os_error()),
                size => Ok(size),
            }
        };
        let received = peer.async_io(tokio::io::Interest::READABLE, receive);
        assert!(timeout(WAIT, received).await.unwrap().unwrap() > 0);
        // SAFETY: the control message that recvmsg wrote: one octet.
        let tos = unsafe { *libc::CMSG_DATA(libc::CMSG_FIRSTHDR(&raw const message)) };
        assert_eq!(tos, ecn, "the uplink G-PDU of a packet of ECN field {ecn}");
    }

    // The peer marks what it sends ECT(1), which goes down to an ECT(0)
    // packet alone, then ECT(0), which changes nothing (RFC 6040 §4.2).
    let downlink = |ecn| Packet::downlink(local_teid, 9, packet(ecn));
    for (outer, ect_0) in [(0b01, 0b01), (0b10, 0b10)] {
        option(libc::IP_TOS, outer);
        for (inner, left) in [(0, 0), (0b01, 0b01), (0b10, ect_0), (0b11, 0b11)] {
            send(&peer, &endpoint, &downlink(inner)).await;
            let came = delivered(&mut received).await.packet.payload;
            assert_eq!(came, packet(left), "outer {outer:02b}, inner {inner:02b}");
        }
    }

    // The peer marks what it sends Congestion Experienced.
    option(libc::IP_TOS, 0b11);
    send(&peer, &endpoint, &downlink(0b10)).await;
    assert_eq!(delivered(&mut received).await.packet.payload, packet(0b11));
    send(&peer, &endpoint, &downlink(0)).await;
    send(&peer, &endpoint, &downlink(0b01)).await;
    // The second goes, the first was dropped.
    assert_eq!(delivered(&mut received).await.packet.payload, packet(0b11));
    assert_eq!(endpoint.stats().ce_on_not_ect, 1);
}

/// A tunnel whose payload is not IP has no ECN field to carry: its G-PDUs
/// are Not-ECT, sent in the tunnel or to its far end, and Congestion
/// Experienced on one that comes leaves its payload as it came, though the
/// payload reads as an IPv4 header that is ECN-capable, or that is not.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_tunnel_that_carries_no_ip_has_no_ecn_field() {
    for payload in [Payload::Ethernet, Payload::Unstructured] {
        let (endpoint, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 44);
        let local_teid = endpoint.install(7, 1, remote, Some(9), payload).unwrap();
        // A frame to 46:xx:00:00:00:01, whose first two octets read as an
        // IPv4 header of ECN field `ecn`.
        let frame = |ecn: u8| {
            let addresses = [0x46, ecn, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2];
            [&addresses[..], &[0x08, 0x00], &[0; 46]].concat()
        };
        outer_ecn::option(&peer, libc::IP_RECVTOS, 1);
        endpoint.send(7, 1, frame(0b01)).await.unwrap();
        assert_eq!(outer_ecn::receive(&peer).await.1, 0, "{payload:?}");
        let uplink = Packet::uplink(44, 9, frame(0b10));
        endpoint.send_to(&uplink, remote.address).await.unwrap();
        assert_eq!(outer_ecn::receive(&peer).await.1, 0, "{payload:?}");

        outer_ecn::option(&peer, libc::IP_TOS, 0b11);
        for ecn in [0, 0b10] {
            send(
                &peer,
                &endpoint,
                &Packet::downlink(local_teid, 9, frame(ecn)),
            )
            .await;
            let came = delivered(&mut received).await.packet.payload;
            assert_eq!(came, frame(ecn), "{payload:?}");
        }
        assert_eq!(endpoint.stats().ce_on_not_ect, 0);
    }
}
