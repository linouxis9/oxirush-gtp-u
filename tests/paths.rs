//! The paths of an endpoint: its Echo Requests and their responses, the
//! supervision of a path, Tunnel Status, and its peers' Supported Extension
//! Headers Notifications (TS 29.281 §7.2, §7.3.3, §11; TS 23.007 §20.3.1).

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxirush_gtp_u::upf_sim::UpfSimulator;
use oxirush_gtp_u::{
    Endpoint, ExtensionHeaderType, InformationElement, InformationElementType, MessageType, Packet,
    PathEvent, PathTimers, Payload, RemoteTunnel,
};
use tokio::net::UdpSocket;
use tokio::sync::broadcast;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(2);

/// A peer that answers the Echo Requests from the `answer_from`-th on, and
/// none while `silent`, and keeps their sequence numbers.
struct Peer {
    address: SocketAddr,
    socket: Arc<UdpSocket>,
    silent: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<u16>>>,
}

async fn peer(answer_from: usize) -> Peer {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let silent = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::new(AtomicUsize::new(0));
    tokio::spawn({
        let (socket, silent, requests) = (socket.clone(), silent.clone(), requests.clone());
        async move {
            let mut buffer = [0; 2048];
            while let Ok((size, from)) = socket.recv_from(&mut buffer).await {
                let Ok(packet) = Packet::decode(&buffer[..size]) else {
                    continue;
                };
                if packet.message_type != MessageType::ECHO_REQUEST {
                    continue;
                }
                let sequence = packet.sequence.unwrap();
                requests.lock().unwrap().push(sequence);
                if seen.fetch_add(1, Ordering::Relaxed) >= answer_from
                    && !silent.load(Ordering::Relaxed)
                {
                    let response = Packet::echo_response(sequence).encode().unwrap();
                    socket.send_to(&response, from).await.unwrap();
                }
            }
        }
    });
    Peer {
        address: socket.local_addr().unwrap(),
        socket,
        silent,
        requests,
    }
}

/// Timers of tens of milliseconds, for tests.
fn fast(t3_response: u64, n3_requests: u32, interval: u64) -> PathTimers {
    let mut timers = PathTimers::default();
    timers.t3_response = Duration::from_millis(t3_response);
    timers.n3_requests = n3_requests;
    timers.interval = Duration::from_millis(interval);
    timers
}

async fn event(events: &mut broadcast::Receiver<PathEvent>) -> PathEvent {
    timeout(WAIT, events.recv())
        .await
        .expect("no path event")
        .unwrap()
}

#[tokio::test]
async fn echo_gives_the_round_trip_and_the_response() {
    let (gnb, _) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut events = gnb.path_events();
    let round_trip = gnb.echo(upf.local_addr().unwrap()).await.unwrap();
    assert!(round_trip < WAIT);
    match event(&mut events).await {
        PathEvent::EchoResponse {
            from,
            round_trip: of_event,
            packet,
            ..
        } => {
            assert_eq!(from, upf.local_addr().unwrap());
            assert_eq!(of_event, round_trip);
            assert_eq!(
                packet.information_elements().unwrap(),
                [InformationElement::Recovery(0)]
            );
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn echo_requires_the_response_to_come_from_the_request_port() {
    use oxirush_gtp_u::capture::{Disposition, Reason};

    let (gnb, _) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut capture = gnb.capture();
    let mut events = gnb.path_events();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    let answer = async {
        let mut bytes = [0; 64];
        let (size, from) = peer.recv_from(&mut bytes).await.unwrap();
        let sequence = Packet::decode(&bytes[..size]).unwrap().sequence.unwrap();
        let response = Packet::echo_response(sequence).encode().unwrap();
        other.send_to(&response, from).await.unwrap();
        let wrong = capture.recv().await.unwrap();
        assert_eq!(wrong.from, other.local_addr().unwrap());
        assert_eq!(wrong.disposition, Disposition::Discarded(Reason::NoRequest));
        assert!(events.try_recv().is_err());
        peer.send_to(&response, from).await.unwrap();
        let right = capture.recv().await.unwrap();
        assert_eq!(right.from, address);
        assert_eq!(right.disposition, Disposition::Path);
        assert!(
            matches!(event(&mut events).await, PathEvent::EchoResponse { from, .. } if from == address)
        );
    };
    let (result, ()) = timeout(WAIT, async { tokio::join!(gnb.echo(address), answer) })
        .await
        .unwrap();
    assert!(result.unwrap() < WAIT);
}

#[tokio::test]
async fn echo_reports_missing_and_truncated_recovery_and_ignores_the_counter() {
    let (gnb, _) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    let mut capture = gnb.capture();
    for fields in [vec![], vec![14], vec![14, 255], vec![14, 0]] {
        let answer = async {
            let mut bytes = [0; 64];
            let (size, from) = peer.recv_from(&mut bytes).await.unwrap();
            let sequence = Packet::decode(&bytes[..size]).unwrap().sequence.unwrap();
            let mut response = Packet::echo_response(sequence);
            response.payload = fields.clone().into();
            let datagram = response.encode().unwrap();
            peer.send_to(&datagram, from).await.unwrap();
            let copy = capture.recv().await.unwrap();
            assert_eq!(copy.octets, datagram);
        };
        let (result, ()) = timeout(WAIT, async { tokio::join!(gnb.echo(address), answer) })
            .await
            .unwrap();
        if fields.len() < 2 {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        } else {
            assert!(result.unwrap() < WAIT);
        }
    }
}

/// An Echo Request goes again each T3-RESPONSE, with its sequence number,
/// N3-REQUESTS times in all.
#[tokio::test]
async fn echo_sends_its_request_again_and_times_out() {
    let (gnb, _) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    gnb.set_path_timers(fast(50, 3, 1000)).unwrap();
    let silent = peer(usize::MAX).await;
    let start = Instant::now();
    let error = gnb.echo(silent.address).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() >= Duration::from_millis(150));
    assert!(error.to_string().contains("3 Echo Requests"), "{error}");
    let requests = silent.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 3);
    assert!(requests.iter().all(|sequence| *sequence == requests[0]));

    // A peer that answers the second time.
    let late = peer(1).await;
    gnb.echo(late.address).await.unwrap();
    assert_eq!(late.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn an_echo_that_waits_ends_when_the_endpoint_shuts_down() {
    let (gnb, _) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let silent = peer(usize::MAX).await;
    let echo = gnb.echo(silent.address);
    let shutdown = async {
        while silent.requests.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        gnb.shutdown().await.unwrap();
    };
    // Otherwise it waits 15 s for the response
    let (error, ()) = timeout(WAIT, async { tokio::join!(echo, shutdown) })
        .await
        .expect("the echo ends");
    assert_eq!(error.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    let error = gnb.echo(silent.address).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_supervised_path_goes_down_and_comes_back() {
    let (gnb, _) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    gnb.set_path_timers(fast(30, 2, 100)).unwrap();
    let upf = peer(0).await;
    let mut events = gnb.path_events();
    gnb.supervise(upf.address).unwrap();
    assert!(matches!(
        event(&mut events).await,
        PathEvent::EchoResponse { .. }
    ));
    let state = gnb.path_state(upf.address).unwrap();
    assert!(state.up && state.unanswered == 0 && state.round_trip.is_some());

    // Two expiries of a request do not exceed N3-REQUESTS; the first of
    // the next does.
    upf.silent.store(true, Ordering::Relaxed);
    assert_eq!(
        event(&mut events).await,
        PathEvent::Down { peer: upf.address }
    );
    let state = gnb.path_state(upf.address).unwrap();
    assert!(!state.up && state.unanswered >= 3, "{state:?}");

    upf.silent.store(false, Ordering::Relaxed);
    loop {
        match event(&mut events).await {
            PathEvent::Up { peer } => break assert_eq!(peer, upf.address),
            PathEvent::EchoResponse { .. } => {}
            other => panic!("{other:?}"),
        }
    }
    let state = gnb.path_state(upf.address).unwrap();
    assert!(state.up && state.unanswered == 0);

    gnb.end_supervision(upf.address);
    assert_eq!(gnb.path_state(upf.address), None);
    let sent = upf.requests.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(upf.requests.lock().unwrap().len(), sent);
}

/// A response that answers no request is a duplicate (TS 29.281 §11).
#[tokio::test]
async fn an_echo_response_without_its_request_is_discarded() {
    let (gnb, _) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut events = gnb.path_events();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let response = Packet::echo_response(7).encode().unwrap();
    stranger
        .send_to(&response, gnb.local_addr().unwrap())
        .await
        .unwrap();
    // Answered twice: the second response is a duplicate.
    let upf = peer(0).await;
    gnb.echo(upf.address).await.unwrap();
    let sequence = upf.requests.lock().unwrap()[0];
    let duplicate = Packet::echo_response(sequence).encode().unwrap();
    upf.socket
        .send_to(&duplicate, gnb.local_addr().unwrap())
        .await
        .unwrap();
    assert!(matches!(
        event(&mut events).await,
        PathEvent::EchoResponse { .. }
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(events.try_recv().is_err());
    assert_eq!(gnb.stats().ignored_messages, 2);
}

/// A peer's notification is delivered, and the tunnels go on.
#[tokio::test]
async fn a_peers_notification_is_delivered() {
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let upf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (to, address) = (gnb.local_addr().unwrap(), upf.local_addr().unwrap());
    gnb.install(1, 5, RemoteTunnel::new(address, 7), Some(9), Payload::Ip)
        .unwrap();
    let mut events = gnb.path_events();
    let notification =
        Packet::supported_extension_headers_notification(&[ExtensionHeaderType::UDP_PORT]);
    upf.send_to(&notification.encode().unwrap(), to)
        .await
        .unwrap();
    assert_eq!(
        event(&mut events).await,
        PathEvent::SupportedExtensionHeaders {
            from: address,
            types: vec![ExtensionHeaderType::UDP_PORT]
        }
    );
    gnb.send(1, 5, vec![0x45]).await.unwrap();
    let mut buffer = [0; 256];
    let size = timeout(WAIT, upf.recv(&mut buffer)).await.unwrap().unwrap();
    assert_eq!(Packet::decode(&buffer[..size]).unwrap().qfi(), Some(9));
}

/// A Tunnel Status on a tunnel's TEID goes to the receiver with the
/// tunnel; on another TEID it is ignored (TS 29.281 §7.3.3).
#[tokio::test]
async fn a_tunnel_status_is_delivered_with_its_tunnel() {
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let upf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let teid = gnb
        .install(
            1,
            5,
            RemoteTunnel::new(upf.local_addr().unwrap(), 7),
            Some(9),
            Payload::Ip,
        )
        .unwrap();
    let status = |teid| {
        let information = InformationElement::Other {
            kind: InformationElementType::GTP_U_TUNNEL_STATUS_INFORMATION,
            value: vec![1],
        };
        let elements = InformationElement::encode_all(&[information]).unwrap();
        Packet::new(MessageType::TUNNEL_STATUS, teid, elements)
            .encode()
            .unwrap()
    };
    let to = gnb.local_addr().unwrap();
    upf.send_to(&status(teid.wrapping_add(1).max(1)), to)
        .await
        .unwrap();
    upf.send_to(&status(teid), to).await.unwrap();
    let delivered = timeout(WAIT, received.recv()).await.unwrap().unwrap();
    assert_eq!((delivered.ran_id, delivered.session_id), (1, 5));
    assert_eq!(delivered.packet.message_type, MessageType::TUNNEL_STATUS);
    assert_eq!(gnb.stats().ignored_messages, 1);
}

#[test]
fn timers_that_send_nothing_are_refused() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (gnb, _) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        for timers in [fast(50, 0, 100), fast(0, 3, 100), fast(50, 3, 0)] {
            let error = gnb.set_path_timers(timers).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(
                (error.to_string()).ends_with("of the path timers: expected more than 0, found 0"),
                "{error}"
            );
        }
        assert_eq!(gnb.path_timers(), PathTimers::default());
        // Timers that send are taken
        gnb.set_path_timers(fast(50, 3, 100)).unwrap();
        assert_eq!(gnb.path_timers(), fast(50, 3, 100));
    });
}

// A program can call `supervise` in another runtime, or in none.
#[test]
fn paths_are_checked_in_the_runtime_of_bind() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let home = runtime();
    let (gnb, first, second) = home.block_on(async {
        let bound = Endpoint::bind("127.0.0.1:0".parse().unwrap()).await;
        (bound.unwrap().0, peer(0).await, peer(0).await)
    });
    gnb.set_path_timers(fast(20, 1, 50)).unwrap();
    let other = runtime();
    other.block_on(async { gnb.supervise(first.address).unwrap() });
    drop(other);
    gnb.supervise(second.address).unwrap();
    home.block_on(async {
        for upf in [first, second] {
            let checked = async {
                while upf.requests.lock().unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            timeout(WAIT, checked).await.expect("no Echo Request");
        }
    });
    drop(home);
    let last = "127.0.0.9:2152".parse().unwrap();
    let error = gnb.supervise(last).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(gnb.path_state(last).is_none());
}
