// Sessions between tunnels, with sockets of the loopback interface.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use super::*;
use crate::capture::{CapturedDatagram, Reply};
use crate::filter::{Direction, FilterList, PacketFilter};
use crate::forwarding::{Action, Forwarding};
use crate::{
    Endpoint, ExtensionHeader, ExtensionHeaderType, LocalTunnel, MessageType, OwnedPacket, Packet,
    ReceivedPacket, RemoteTunnel,
};

const WAIT: Duration = Duration::from_secs(5);
const SESSION: u64 = 7;

struct Upf {
    data_path: DataPath,
    n3: Endpoint,
    n9: Endpoint,
    from_n3: channel::Receiver<ReceivedPacket>,
}

impl Upf {
    async fn new(n3: &str, n9: &str) -> Self {
        let (n3, from_n3) = Endpoint::bind(n3.parse().unwrap()).await.unwrap();
        let (n9, _) = Endpoint::bind(n9.parse().unwrap()).await.unwrap();
        let data_path = DataPath::new().unwrap();
        data_path.add_endpoint(&n3).unwrap();
        data_path.add_endpoint(&n9).unwrap();
        Self {
            data_path,
            n3,
            n9,
            from_n3,
        }
    }

    async fn local() -> Self {
        Self::new("127.0.0.1:0", "127.0.0.1:0").await
    }

    fn n3(&self) -> SocketAddr {
        self.n3.local_addr().unwrap()
    }

    fn n9(&self) -> SocketAddr {
        self.n9.local_addr().unwrap()
    }

    // An intermediate UPF: TEID 0x11 on N3 goes to `anchor`, and 0x12 on N9 to
    // `gnb`.
    fn relay(&self, gnb: RemoteTunnel, anchor: RemoteTunnel) -> Forwarding {
        Forwarding::new()
            .from_tunnel(
                self.n3(),
                0x11,
                Action::tunnel(self.n9(), anchor).counter(1),
            )
            .from_tunnel(self.n9(), 0x12, Action::tunnel(self.n3(), gnb).counter(2))
    }
}

fn peer(address: &str) -> UdpSocket {
    let socket = UdpSocket::bind(address).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket
}

fn tunnel_of(peer: &UdpSocket, teid: u32) -> RemoteTunnel {
    RemoteTunnel::new(peer.local_addr().unwrap(), teid)
}

fn receive(peer: &UdpSocket) -> (OwnedPacket, SocketAddr) {
    let mut datagram = [0; 2048];
    let (length, from) = peer.recv_from(&mut datagram).unwrap();
    let packet = Packet::decode(&datagram[..length]).unwrap();
    (packet.into_owned(), from)
}

// The `index`th packet of a UE, in one of its 16 flows.
fn numbered(index: u16) -> Vec<u8> {
    let ue = SocketAddrV4::new([10, 45, 0, 2].into(), 4000 + index % 16);
    let server = SocketAddrV4::new([203, 0, 113, 1].into(), 9000);
    ip::udp(ue, server, &index.to_be_bytes().repeat(100)).unwrap()
}

async fn both_ways(n3: &str, n9: &str) {
    let upf = Upf::new(n3, n9).await;
    let (gnb, anchor) = (peer(n3), peer(n9));
    let relay = upf.relay(tunnel_of(&gnb, 0x21), tunnel_of(&anchor, 0x22));
    upf.data_path.forward(SESSION, &relay).unwrap();
    // One flow, so that one thread carries it in its order.
    for index in 0..400 {
        let index = index * 16;
        let up = Packet::uplink(0x11, 9, numbered(index)).encode().unwrap();
        gnb.send_to(&up, upf.n3()).unwrap();
        let (up, from) = receive(&anchor);
        assert_eq!(up, Packet::uplink(0x22, 9, numbered(index)));
        assert_eq!(from, upf.n9());

        let down = Packet::downlink(0x12, 5, numbered(index)).encode().unwrap();
        anchor.send_to(&down, upf.n9()).unwrap();
        let (down, from) = receive(&gnb);
        assert_eq!(down, Packet::downlink(0x21, 5, numbered(index)));
        assert_eq!(from, upf.n3());
    }
    let usage = upf.data_path.end_forward(SESSION).await.unwrap();
    for counter in [1, 2] {
        let volume = usage.counter(counter);
        assert_eq!(volume.packets, 400);
        assert_eq!(volume.octets, 400 * numbered(0).len() as u64);
    }
    let stats = upf.data_path.stats();
    let expected = ForwardingStats {
        forwarded: 800,
        ..ForwardingStats::default()
    };
    assert_eq!(stats.forwarding, expected);
    // The counters of the TUNs have nothing.
    assert_eq!((stats.uplink_packets, stats.downlink_packets), (0, 0));
    assert_eq!((stats.downlink_left, stats.downlink_drops), (0, 0));

    // Without the session, the endpoint answers for the tunnel.
    let mut answers = upf.n3.capture();
    let g_pdu = Packet::uplink(0x11, 9, numbered(0)).encode().unwrap();
    gnb.send_to(&g_pdu, upf.n3()).unwrap();
    assert_eq!(answer(&mut answers).await, MessageType::ERROR_INDICATION);
}

// The type of the next answer of an endpoint.
async fn answer(answers: &mut channel::Receiver<CapturedDatagram<LocalTunnel>>) -> MessageType {
    let answered = tokio::time::timeout(WAIT, answers.recv()).await.unwrap();
    match answered.unwrap().reply {
        Some(Reply::Sent { octets, .. }) => Packet::decode(&octets).unwrap().message_type,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_session_forwards_from_tunnel_to_tunnel_both_ways() {
    both_ways("127.0.0.1:0", "127.0.0.1:0").await;
}

#[tokio::test]
async fn a_session_forwards_from_ipv4_to_ipv6_and_back() {
    both_ways("127.0.0.1:0", "[::1]:0").await;
}

// The G-PDUs of one tunnel arrive in all threads, which are not equally fast.
// The peer gets the End Marker after all of them.
#[tokio::test]
async fn an_end_marker_follows_the_g_pdus_of_all_threads() {
    let upf = Upf::local().await;
    let (gnb, anchor) = (peer("127.0.0.1:0"), peer("127.0.0.1:0"));
    let relay = upf.relay(tunnel_of(&gnb, 0x21), tunnel_of(&anchor, 0x22));
    upf.data_path.forward(SESSION, &relay).unwrap();
    for round in 0..10 {
        for (index, thread) in upf.data_path.core.threads.iter().enumerate() {
            let pause = (index as u64 + round) % 3 * 40;
            thread.send(Command::Pause(Duration::from_millis(pause)));
        }
        for index in 0..192 {
            let g_pdu = Packet::uplink(0x11, 9, numbered(index)).encode().unwrap();
            gnb.send_to(&g_pdu, upf.n3()).unwrap();
        }
        let marker = Packet::end_marker(0x11).encode().unwrap();
        gnb.send_to(&marker, upf.n3()).unwrap();
        let mut next = [0; 16];
        for index in 0..192_usize {
            let (packet, _) = receive(&anchor);
            assert_eq!(
                packet.message_type,
                MessageType::G_PDU,
                "round {round}, {index}"
            );
            // Each flow keeps its order.
            let number = u16::from_be_bytes([packet.payload[28], packet.payload[29]]);
            let flow = usize::from(number % 16);
            assert_eq!(number / 16, next[flow], "round {round}, flow {flow}");
            next[flow] += 1;
        }
        assert_eq!(receive(&anchor).0, Packet::end_marker(0x22));
    }
}

// After `settled`, nothing goes to the former base station, so the End Marker
// that the program sends is the last message there.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_follows_the_end_marker_of_a_path_switch() {
    let upf = Upf::local().await;
    let anchor = std::sync::Arc::new(peer("127.0.0.1:0"));
    let peers = [peer("127.0.0.1:0"), peer("127.0.0.1:0")];
    let tunnels = [tunnel_of(&peers[0], 0x20), tunnel_of(&peers[1], 0x30)];
    let sessions = tunnels.map(|gnb| upf.relay(gnb, tunnel_of(&anchor, 0x22)));
    upf.data_path.forward(SESSION, &sessions[0]).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sender = {
        let (anchor, stop, to) = (anchor.clone(), stop.clone(), upf.n9());
        std::thread::spawn(move || {
            let mut index = 0u16;
            while !stop.load(Ordering::Relaxed) {
                let g_pdu = Packet::downlink(0x12, 9, numbered(index)).encode().unwrap();
                anchor.send_to(&g_pdu, to).unwrap();
                index = index.wrapping_add(1);
                std::thread::sleep(Duration::from_micros(20));
            }
        })
    };
    for round in 1..=20 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let (new, old) = (round % 2, (round + 1) % 2);
        upf.data_path.forward(SESSION, &sessions[new]).unwrap();
        upf.data_path.settled().await;
        // On a busy machine the buffer can be full, with no room for the marker.
        peers[old].set_nonblocking(true).unwrap();
        while peers[old].recv_from(&mut [0; 2048]).is_ok() {}
        peers[old].set_nonblocking(false).unwrap();
        let marker = Packet::end_marker(tunnels[old].teid);
        upf.n3.send_to(&marker, tunnels[old].address).await.unwrap();
        while receive(&peers[old]).0.message_type != MessageType::END_MARKER {}
        tokio::time::sleep(Duration::from_millis(5)).await;
        peers[old].set_nonblocking(true).unwrap();
        let after = peers[old].recv_from(&mut [0; 2048]);
        assert!(after.is_err(), "round {round}");
        peers[old].set_nonblocking(false).unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    sender.join().unwrap();
}

// The way of an SGW-U or a UPF with a UE in CM-IDLE.
#[tokio::test]
async fn the_program_holds_the_packets_of_an_idle_ue() {
    let upf = Upf::local().await;
    let (gnb, anchor) = (peer("127.0.0.1:0"), peer("127.0.0.1:0"));
    let idle = Forwarding::new().from_tunnel(upf.n9(), 0x12, Action::program().counter(3));
    upf.data_path.forward(SESSION, &idle).unwrap();
    let send = |index: u16| {
        let g_pdu = Packet::downlink(0x12, 5, numbered(index)).encode().unwrap();
        anchor.send_to(&g_pdu, upf.n9()).unwrap();
    };

    // Nobody receives the events yet.
    send(0);
    let lost = || upf.data_path.stats().forwarding.lost;
    wait_until(|| lost() == 1).await;

    let mut events = upf.data_path.events();
    let mut held = Vec::new();
    for index in 1..=20 {
        send(index * 16);
        let Event::Packet(packet) = next(&mut events).await else {
            panic!("expected a packet");
        };
        assert_eq!(packet.session(), SESSION);
        assert_eq!((packet.counter(), packet.qfi()), (Some(3), Some(5)));
        assert_eq!(packet.payload(), numbered(index * 16));
        held.push(packet);
    }
    // The UE answered the paging.
    let way = Action::tunnel(upf.n3(), tunnel_of(&gnb, 0x21));
    for packet in &held {
        upf.data_path.send(packet, &way.qfi(9).counter(4)).unwrap();
    }
    let connected = Forwarding::new().from_tunnel(upf.n9(), 0x12, way.counter(4));
    upf.data_path.forward(SESSION, &connected).unwrap();
    send(21 * 16);
    for index in 1..=21 {
        let (packet, from) = receive(&gnb);
        let qfi = if index <= 20 { 9 } else { 5 };
        assert_eq!(packet, Packet::downlink(0x21, qfi, numbered(index * 16)));
        assert_eq!(from, upf.n3());
    }

    // An action that names nothing of the session is refused.
    let unknown = upf.data_path.send(&held[0], &way.limit(9)).unwrap_err();
    assert_eq!(unknown.kind(), io::ErrorKind::InvalidInput);
    // Another call ends the former receiver.
    let _events = upf.data_path.events();
    assert!(events.recv().await.is_none());
    let usage = upf.data_path.end_forward(SESSION).await.unwrap();
    // Those that the program sent, not those that it got.
    assert_eq!(usage.counter(3).packets, 0);
    assert_eq!(usage.counter(4).packets, 21);
    let gone = upf.data_path.send(&held[0], &way).unwrap_err();
    assert_eq!(gone.kind(), io::ErrorKind::NotFound);
}

async fn next(events: &mut channel::Receiver<Event>) -> Event {
    let event = tokio::time::timeout(WAIT, events.recv()).await;
    event.unwrap().unwrap()
}

async fn wait_until(done: impl Fn() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("it did not happen in 5 seconds");
}

#[tokio::test]
async fn an_error_indication_goes_to_the_session_that_sends_there() {
    let mut upf = Upf::local().await;
    let (gnb, anchor) = (peer("127.0.0.1:0"), peer("127.0.0.1:0"));
    let relay = upf.relay(tunnel_of(&gnb, 0x21), tunnel_of(&anchor, 0x22));
    upf.data_path.forward(SESSION, &relay).unwrap();
    let mut events = upf.data_path.events();
    let host = "127.0.0.1".parse().unwrap();
    let indication = Packet::error_indication(0x22, host).encode().unwrap();
    anchor.send_to(&indication, upf.n9()).unwrap();
    let Event::ErrorIndication { session, remote } = next(&mut events).await else {
        panic!("expected an Error Indication");
    };
    assert_eq!((session, remote), (SESSION, tunnel_of(&anchor, 0x22)));

    // One for a tunnel of the endpoint goes to its receiver as before.
    let remote = tunnel_of(&gnb, 0x99);
    upf.n3
        .install(1, 1, remote, None, crate::Payload::Ip)
        .unwrap();
    let indication = Packet::error_indication(0x99, host).encode().unwrap();
    gnb.send_to(&indication, upf.n3()).unwrap();
    let received = tokio::time::timeout(WAIT, upf.from_n3.recv()).await;
    let packet = received.unwrap().unwrap().packet;
    assert_eq!(packet.message_type, MessageType::ERROR_INDICATION);
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn an_unknown_extension_header_gets_the_notification() {
    let upf = Upf::local().await;
    let (gnb, anchor) = (peer("127.0.0.1:0"), peer("127.0.0.1:0"));
    let relay = upf.relay(tunnel_of(&gnb, 0x21), tunnel_of(&anchor, 0x22));
    upf.data_path.forward(SESSION, &relay).unwrap();
    let mut answers = upf.n3.capture();
    let send = |mut packet: Packet<'_>| {
        (packet.extension_headers.to_mut()).push(ExtensionHeader::Other {
            kind: ExtensionHeaderType(0xc1),
            content: vec![1, 2].into(),
        });
        gnb.send_to(&packet.encode().unwrap(), upf.n3()).unwrap();
    };
    send(Packet::g_pdu(0x11, numbered(0)));
    let expected = MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION;
    assert_eq!(answer(&mut answers).await, expected);
    // The endpoint discards an End Marker, and counts it.
    send(Packet::end_marker(0x11));
    let marker = tokio::time::timeout(WAIT, answers.recv()).await;
    let expected = Disposition::Discarded(Reason::ExtensionHeader);
    assert_eq!(marker.unwrap().unwrap().disposition, expected);
}

#[tokio::test]
async fn a_tunnel_belongs_to_one_session() {
    let upf = Upf::local().await;
    let (gnb, anchor) = (peer("127.0.0.1:0"), peer("127.0.0.1:0"));
    let relay = upf.relay(tunnel_of(&gnb, 0x21), tunnel_of(&anchor, 0x22));
    let data_path = &upf.data_path;
    data_path.forward(SESSION, &relay).unwrap();
    let error = data_path.forward(8, &relay).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    let what = "cannot forward session 8: TEID 0x00000011 belongs to session 7";
    assert_eq!(error.to_string(), what);
    // The refused session has nothing.
    assert_eq!(
        data_path.usage(8).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    let ended = data_path.end_forward(8).await.unwrap_err();
    assert_eq!(ended.kind(), io::ErrorKind::NotFound);

    // A change can move a tunnel to another session in two steps.
    let half = Forwarding::new().from_tunnel(upf.n3(), 0x11, Action::discard());
    data_path.forward(SESSION, &half).unwrap();
    let other = Forwarding::new().from_tunnel(upf.n9(), 0x12, Action::discard().counter(1));
    data_path.forward(8, &other).unwrap();
    let g_pdu = Packet::g_pdu(0x12, numbered(0)).encode().unwrap();
    anchor.send_to(&g_pdu, upf.n9()).unwrap();
    wait_until(|| data_path.usage(8).unwrap().counter(1).packets == 1).await;
    // The end of the first one leaves the other as it is.
    data_path.end_forward(SESSION).await.unwrap();
    anchor.send_to(&g_pdu, upf.n9()).unwrap();
    wait_until(|| data_path.usage(8).unwrap().counter(1).packets == 2).await;
}

// The rules of an endpoint go with it. The endpoint that stays answers for its
// tunnel, so that the peer ends it too.
#[tokio::test]
async fn an_endpoint_that_stops_takes_its_rules_along() {
    let upf = Upf::local().await;
    let (gnb, anchor) = (peer("127.0.0.1:0"), peer("127.0.0.1:0"));
    let relay = upf.relay(tunnel_of(&gnb, 0x21), tunnel_of(&anchor, 0x22));
    upf.data_path.forward(SESSION, &relay).unwrap();
    upf.n9.shutdown().await.unwrap();
    let mut answers = upf.n3.capture();
    let g_pdu = Packet::uplink(0x11, 9, numbered(0)).encode().unwrap();
    gnb.send_to(&g_pdu, upf.n3()).unwrap();
    assert_eq!(answer(&mut answers).await, MessageType::ERROR_INDICATION);
    let error = upf.data_path.forward(SESSION, &relay).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    upf.data_path.end_forward(SESSION).await.unwrap();
}

#[tokio::test]
async fn each_flow_of_an_anchor_has_its_bearer() {
    let upf = Upf::local().await;
    let (enb, anchor) = (peer("127.0.0.1:0"), peer("127.0.0.1:0"));
    let bearer = |teid| Action::tunnel(upf.n3(), tunnel_of(&enb, teid)).without_container();
    let voice = PacketFilter::new(Direction::Downlink).qfis([1, 2]);
    let rules = FilterList::from(bearer(0x50)).with(voice, bearer(0x51));
    let session = Forwarding::new().from_tunnel(upf.n9(), 0x12, rules);
    upf.data_path.forward(SESSION, &session).unwrap();
    for (qfi, teid) in [(1, 0x51), (2, 0x51), (9, 0x50)] {
        let g_pdu = Packet::downlink(0x12, qfi, numbered(0)).encode().unwrap();
        anchor.send_to(&g_pdu, upf.n9()).unwrap();
        assert_eq!(receive(&enb).0, Packet::g_pdu(teid, numbered(0)));
    }
}

// Linux spreads the flows of an Ethernet session over the threads, and those
// of another tunnel that carries frames by its TEID.
#[tokio::test]
async fn the_flows_of_an_ethernet_session_use_all_threads() {
    let bind = async |local| Endpoint::bind(local).await.map(|(endpoint, _)| endpoint);
    let upf = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let local = upf.local_addr().unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&upf).unwrap();
    let gnb = peer("127.0.0.1:0");
    let sockets_in_use = || {
        for thread in &data_path.core.threads {
            thread.send(Command::Pause(Duration::from_millis(100)));
        }
        std::thread::sleep(Duration::from_millis(20));
        for port in 0..64 {
            let from = SocketAddrV4::new([192, 0, 2, 1].into(), 4000 + port);
            let packet = ip::udp(from, from, b"x").unwrap();
            let frame = [&[2; 12][..], &[8, 0], &packet].concat();
            let g_pdu = Packet::g_pdu(0x11, frame).encode().unwrap();
            gnb.send_to(&g_pdu, local).unwrap();
        }
        let addresses = lock(&data_path.core.addresses);
        let members = &addresses[0].as_ref().unwrap().members;
        (members.iter().filter_map(Weak::upgrade))
            .filter(|member| crate::datagram::waiting(&**member) > 0)
            .count()
    };
    let all = lock(&data_path.core.addresses)[0]
        .as_ref()
        .unwrap()
        .members
        .len();
    let session = Forwarding::new().from_tunnel(local, 0x11, Action::discard());
    let ethernet = session.clone().ethernet();
    data_path.forward(1, &session).unwrap();
    assert_eq!(sockets_in_use(), 1);
    data_path.settled().await;
    data_path.forward(1, &ethernet).unwrap();
    assert_eq!(sockets_in_use(), all);
    data_path.settled().await;

    // The endpoint starts again at its address, as after an error.
    upf.shutdown().await.unwrap();
    drop(upf);
    let mut again = bind(local).await;
    for _ in 0..500 {
        // A thread can still have the address.
        if again.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        again = bind(local).await;
    }
    let upf = again.unwrap();
    data_path.add_endpoint(&upf).unwrap();
    data_path.forward(1, &ethernet).unwrap();
    assert_eq!(sockets_in_use(), all);
    data_path.settled().await;
    data_path.end_forward(1).await.unwrap();
    assert_eq!(sockets_in_use(), 1);
}

// The first packet of an idle UE reaches the program, whatever another UE sends. A
// limit also applies to the packets for the program.
#[tokio::test]
async fn the_packets_of_one_session_leave_room_for_the_events_of_others() {
    let upf = Upf::local().await;
    let gnb = peer("127.0.0.1:0");
    let limited = Action::program().limit(1);
    for (session, teid, action) in [
        (1, 0x11, Action::program()),
        (2, 0x12, Action::program()),
        (3, 0x13, limited),
    ] {
        let idle = Forwarding::new()
            .limit(1, 8_000)
            .from_tunnel(upf.n3(), teid, action);
        upf.data_path.forward(session, &idle).unwrap();
    }
    let mut events = upf.data_path.events();
    let stats = || upf.data_path.stats().forwarding;
    let send = |teid, count| {
        for index in 0..count {
            let packet = numbered(index).repeat(5);
            let g_pdu = Packet::uplink(teid, 9, packet).encode().unwrap();
            gnb.send_to(&g_pdu, upf.n3()).unwrap();
        }
    };
    send(0x11, 200);
    wait_until(|| stats().held + stats().lost == 200).await;
    assert_eq!((stats().held, stats().lost), (128, 72));
    send(0x12, 1);
    // 15,000 octets pass, and one packet more.
    send(0x13, 100);
    wait_until(|| stats().held + stats().limited == 229).await;
    let mut counts = [0; 4];
    while let Ok(Event::Packet(packet)) = events.try_recv() {
        counts[packet.session() as usize] += 1;
    }
    assert_eq!(counts[1..3], [128, 1]);
    assert!((14..=16).contains(&counts[3]), "{counts:?}");
}

// While a session ends, `forward` can start it again with the same number.
#[tokio::test]
async fn a_session_that_starts_while_it_ends_has_its_rules() {
    let upf = Upf::local().await;
    let session = Forwarding::new().from_tunnel(upf.n3(), 0x11, Action::discard());
    for _ in 0..3000 {
        upf.data_path.forward(SESSION, &session).unwrap();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread().build();
                barrier.wait();
                let ended = upf.data_path.end_forward(SESSION);
                runtime.unwrap().block_on(ended).unwrap();
            });
            barrier.wait();
            upf.data_path.forward(SESSION, &session).unwrap();
        });
        let known = upf.data_path.usage(SESSION).is_ok();
        let carried = (view(&upf.data_path.core.tables).sessions)
            .tunnel(0, 0x11)
            .is_some();
        assert_eq!(known, carried);
        if known {
            upf.data_path.end_forward(SESSION).await.unwrap();
        }
    }
}
