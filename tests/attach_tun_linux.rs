//! Tests of `Endpoint::attach_tun`, whose TUNs the threads of a data path
//! carry. They need root, and each moves its thread to a new network
//! namespace first:
//! `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo test --features
//! tun --test attach_tun_linux -- --ignored`.

#![cfg(target_os = "linux")]

use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, SystemTime};

use oxirush_gtp_u::capture::{Disposition, Reason};
use oxirush_gtp_u::data_path::DataPath;
use oxirush_gtp_u::filter::FilterList;
use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, TunPort};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, MessageType, OwnedPacket, Packet, Payload, RemoteTunnel, ip};
use tokio::net::UdpSocket;
use tokio::sync::mpsc::Receiver;
use tokio::time::timeout;

mod downlink;
mod packet_socket;
mod versions;

use downlink::{N6, SERVER6, UE, UE6, enter, fragments, fragments4, ipv6, n3_veth, udp6};
use packet_socket::{capture, captured, inject_as, until};
use versions::read_only_settings;

const SECOND: Duration = Duration::from_secs(1);

fn isolate() {
    // SAFETY: unshare only changes this thread's namespaces.
    let status = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    ip(&["link", "set", "lo", "up"]);
}

fn ip(args: &[&str]) {
    let output = std::process::Command::new("ip")
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "ip {args:?}: {output:?}");
}

/// The TUN of the UE of the shared packets, in both IP versions.
fn ue_tun(name: &str) -> TunConfig {
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4v6(UE, Ipv6::Address(UE6)),
        table: 29100,
        priority: 15100,
    };
    TunConfig::new(name, routing)
}

/// An endpoint with a tunnel that has TUN `oxu1`: the endpoint, its
/// receiver, its peer and the tunnel's local TEID.
async fn attached() -> (
    Endpoint,
    Receiver<oxirush_gtp_u::ReceivedPacket>,
    UdpSocket,
    u32,
) {
    let (gnb, received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    gnb.attach_tun(1, 1, ue_tun("oxu1")).unwrap();
    (gnb, received, peer, teid)
}

async fn send(peer: &UdpSocket, gnb: &Endpoint, packet: &Packet<'_>) {
    let datagram = packet.encode().unwrap();
    let to = gnb.local_addr().unwrap();
    peer.send_to(&datagram, to).await.unwrap();
}

/// The packets that the TUN of `tun` got, once there are `count`.
async fn packets(tun: &std::os::fd::OwnedFd, count: usize) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    for _ in 0..300 {
        packets.extend(captured(tun));
        if packets.len() >= count {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    packets
}

/// The next G-PDU that `peer` gets.
async fn uplink(peer: &UdpSocket) -> OwnedPacket {
    let mut datagram = vec![0; 65535];
    let size = timeout(3 * SECOND, peer.recv(&mut datagram))
        .await
        .expect("no G-PDU")
        .unwrap();
    Packet::decode(&datagram[..size]).unwrap().into_owned()
}

/// The G-PDUs of `teid` that a program with a `DataPath` of its own sees,
/// and those that the threads carry for it too.
fn every_kind(teid: u32) -> Vec<(&'static str, OwnedPacket)> {
    let rare = downlink::left(teid, teid ^ 1).into_iter();
    let echo_replies = downlink::echo_replies(teid);
    let plain = downlink::carried(teid).into_iter();
    rare.filter(|(_, packet)| packet.teid == teid)
        .chain(echo_replies)
        .chain(plain.map(|packet| ("a packet that every path carries", packet)))
        .collect()
}

/// Every G-PDU of the tunnel that has a payload goes into the TUN, whatever
/// its packet and its extension headers, and none to the receiver. The
/// endpoint counts each as received.
#[tokio::test]
#[ignore = "needs root"]
async fn every_g_pdu_with_a_payload_goes_into_the_tun() {
    isolate();
    let (gnb, mut received, peer, teid) = attached().await;
    let tun = capture("oxu1");
    let kinds = every_kind(teid);
    assert!(kinds.len() > 20);
    for (at, (what, packet)) in kinds.iter().enumerate() {
        captured(&tun);
        send(&peer, &gnb, packet).await;
        // Linux may answer the packet of the UE through the TUN.
        let seen = packets(&tun, 1).await;
        assert!(seen.contains(&packet.payload.to_vec()), "{what}: {seen:?}");
        // A thread counts a packet after it wrote it.
        for _ in 0..100 {
            if gnb.stats().received_datagrams > at as u64 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(gnb.stats().received_datagrams, at as u64 + 1, "{what}");
    }
    assert!(received.try_recv().is_err(), "a G-PDU reached the receiver");
}

/// The packets of one flow enter the TUN in the order in which they came,
/// those that go through the full decoder among the others.
#[tokio::test]
#[ignore = "needs root"]
async fn ordinary_and_rare_packets_of_a_flow_stay_in_order() {
    isolate();
    let (gnb, _received, peer, teid) = attached().await;
    let tun = capture("oxu1");
    let mut sent = Vec::new();
    for round in 0..60u8 {
        let icmp = |kind: u8| {
            let data = [kind, 0, 0, 0, 0, 0, 0, round, 0, 0, 0, 0, 0, 0, 0, kind];
            ipv6(*SERVER6.ip(), UE6, 58, &data)
        };
        let echo = |kind: u8| {
            let (from, to) = (SocketAddrV4::new(N6, 0), SocketAddrV4::new(UE, 0));
            let mut packet = ip::udp(from, to, &[round; 24]).unwrap();
            (packet[9], packet[20]) = (1, kind);
            downlink::checksummed(packet)
        };
        // Echo Requests and Replies, whole and in fragments, between the
        // same addresses, with the header of 5GS and that of EPS.
        let [first, last] = fragments(&icmp(129), 8, u32::from(round));
        let [first4, last4] = fragments4(&echo(0), 16);
        for packet in [
            icmp(128),
            icmp(129),
            first,
            last,
            echo(8),
            echo(0),
            first4,
            last4,
        ] {
            sent.push(packet);
        }
    }
    // As fast as the peer can, in bursts that a socket holds.
    for burst in sent.chunks(64) {
        for (at, packet) in burst.iter().enumerate() {
            let g_pdu = match at % 2 {
                0 => Packet::downlink(teid, 9, packet.clone()),
                _ => Packet::g_pdu(teid, packet.clone()),
            };
            send(&peer, &gnb, &g_pdu).await;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let seen = packets(&tun, sent.len()).await;
    for version in [4, 6] {
        let of = |packets: &[Vec<u8>]| -> Vec<Vec<u8>> {
            let to_ue = |packet: &&Vec<u8>| {
                packet[0] >> 4 == version && (packet[16..20] == UE.octets() || version == 6)
            };
            let sent = |packet: &&Vec<u8>| sent.contains(packet);
            packets.iter().filter(to_ue).filter(sent).cloned().collect()
        };
        assert!(of(&seen) == of(&sent), "IPv{version} out of order or lost");
    }
}

/// What is not the TUN's goes to the endpoint: a message that is no G-PDU, a
/// G-PDU without a payload, and those that draw an answer.
#[tokio::test]
#[ignore = "needs root"]
async fn the_endpoint_keeps_what_is_not_the_tun_s() {
    isolate();
    let (gnb, mut received, peer, teid) = attached().await;
    let tun = capture("oxu1");
    let empty = Packet::downlink(teid, 9, Vec::new());
    for packet in [empty, Packet::end_marker(teid)] {
        send(&peer, &gnb, &packet).await;
        let seen = timeout(3 * SECOND, received.recv()).await.unwrap().unwrap();
        assert_eq!(seen.packet, packet);
    }
    // TS 29.281 has the answer go to port 2152 of the peer.
    let answers = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let answer = async |datagram: &[u8], kind: MessageType| {
        let to = gnb.local_addr().unwrap();
        peer.send_to(datagram, to).await.unwrap();
        assert_eq!(uplink(&answers).await.message_type, kind);
    };
    let packet = ip::udp(SocketAddrV4::new(N6, 9), SocketAddrV4::new(UE, 9), b"x").unwrap();
    let unknown = Packet::g_pdu(teid ^ 1, packet.clone()).encode().unwrap();
    answer(&unknown, MessageType::ERROR_INDICATION).await;
    // An extension header of an unknown type that must be understood: the
    // type 0xc7 in place of the PDU Session Container's.
    let mut header = Packet::downlink(teid, 9, packet).encode().unwrap();
    assert_eq!(header[11], 0x85);
    header[11] = 0xc7;
    let notification = MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION;
    answer(&header, notification).await;
    assert!(captured(&tun).is_empty(), "a packet reached the TUN");
}

/// The receiver reports the address of a Router Advertisement, and a packet that
/// is sent from it at once goes into the tunnel. It ends with the TUN. Each
/// endpoint has its own, also for a session of the same numbers.
#[tokio::test]
#[ignore = "needs root"]
async fn an_endpoint_reports_each_ipv6_address_once_packets_from_it_go_into_the_tun() {
    isolate();
    let not_found = |gnb: &Endpoint, text: &str| {
        let error = gnb.ipv6_addresses(1, 5).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(error.to_string(), text);
    };
    let mut endpoints = Vec::new();
    for number in [1, 2] {
        let any = "127.0.0.1:0".parse().unwrap();
        let (gnb, received) = Endpoint::bind(any).await.unwrap();
        let (upf, observed) = UpfSimulator::bind(any).await.unwrap();
        not_found(&gnb, "no tunnel for RAN UE 1 session 5");
        endpoints.push((number, gnb, received, upf, observed));
    }
    for round in 0..5 {
        let mut receivers = Vec::new();
        for (number, gnb, _, upf, _) in &endpoints {
            let remote = RemoteTunnel::new(upf.local_addr().unwrap(), 0x1001);
            let teid = gnb.install(1, 5, remote, Some(9), Payload::Ip).unwrap();
            not_found(gnb, "RAN UE 1 session 5 has no TUN");
            let prefix = Ipv6Addr::new(0x2001, 0xdb8, round, *number, 0, 0, 0, 0);
            let session = Session::new(
                0x1001,
                RemoteTunnel::new(gnb.local_addr().unwrap(), teid),
                9,
            );
            upf.set_session(session.with_ipv6(prefix)).unwrap();
            let routing = Routing::UePolicy {
                addresses: Addresses::ipv6(Ipv6::InterfaceIdentifier(7)),
                table: 29100 + u32::from(*number),
                priority: 15100,
            };
            let config = TunConfig::new(format!("oxu{number}"), routing);
            gnb.attach_tun(1, 5, config).unwrap();
            receivers.push((prefix, gnb.ipv6_addresses(1, 5).unwrap()));
        }
        for ((_, _, _, _, observed), (prefix, addresses)) in
            endpoints.iter_mut().zip(&mut receivers)
        {
            let known = timeout(5 * SECOND, addresses.wait_for(|known| !known.is_empty()));
            let known = known.await.expect("no address").unwrap().clone();
            let ue = Ipv6Addr::from(u128::from(*prefix) | 7);
            let application = std::net::UdpSocket::bind((known[0], 4000)).unwrap();
            application.send_to(b"at once", SERVER6).unwrap();
            assert_eq!(known, [ue]);
            // After the Router Solicitation.
            let sent = async {
                loop {
                    let packet = observed.recv().await.unwrap().packet.payload;
                    if packet.ends_with(b"at once") {
                        break packet;
                    }
                }
            };
            let sent = timeout(10 * SECOND, sent).await;
            let sent = sent.expect("not in the tunnel");
            assert_eq!(sent[8..24], ue.octets());
        }
        // The TUN of the first endpoint closes, and that of the second stays.
        let mut second = receivers.pop().unwrap().1;
        let mut first = receivers.pop().unwrap().1;
        let ended = async |receiver: &mut tokio::sync::watch::Receiver<Vec<Ipv6Addr>>| {
            while timeout(SECOND, receiver.changed()).await.unwrap().is_ok() {}
            assert!(receiver.borrow().is_empty());
        };
        endpoints[0].1.remove(1, 5);
        not_found(&endpoints[0].1, "no tunnel for RAN UE 1 session 5");
        ended(&mut first).await;
        assert!(second.has_changed().is_ok() && !second.borrow().is_empty());
        endpoints[1].1.remove(1, 5);
        ended(&mut second).await;
    }

    // A TUN without IPv6.
    let gnb = &endpoints[0].1;
    let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 0x1001);
    gnb.install(1, 5, remote, None, Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    gnb.attach_tun(1, 5, TunConfig::new("oxu4", routing))
        .unwrap();
    let mut addresses = gnb.ipv6_addresses(1, 5).unwrap();
    assert!(addresses.borrow().is_empty());
    addresses.changed().await.unwrap_err();
}

/// A thread applies RFC 6040 to what it writes: a packet that is
/// ECN-capable takes the mark, and one that is not is dropped and counted.
#[tokio::test]
#[ignore = "needs root"]
async fn a_congested_packet_that_is_not_ecn_capable_is_dropped_and_counted() {
    isolate();
    let (gnb, _received, peer, teid) = attached().await;
    let tun = capture("oxu1");
    downlink::mark_ce(&peer, true);
    // The full decoder's too: with a second extension header.
    let mut cases = downlink::congested(teid);
    for (what, carried, packet) in downlink::congested(teid) {
        let mut packet = packet;
        let port = oxirush_gtp_u::ExtensionHeader::UdpPort(2152);
        packet.extension_headers.push(port);
        cases.push((what, carried, packet));
    }
    let mut drops = 0;
    for (what, carried, packet) in cases {
        captured(&tun);
        send(&peer, &gnb, &packet).await;
        drops += u64::from(!carried);
        // Linux's answer, an ICMP message, holds the packet too.
        let to_ue = |packet: &&Vec<u8>| match packet[0] >> 4 {
            4 => packet[9] == 17,
            _ => packet[6] == 17,
        };
        let ecn = |packet: &Vec<u8>| match packet[0] >> 4 {
            4 => packet[1] & 0b11,
            _ => packet[1] >> 4 & 0b11,
        };
        let expected = if carried { vec![0b11] } else { vec![] };
        let mut seen: Vec<u8> = Vec::new();
        until(|| {
            seen.extend(captured(&tun).iter().filter(to_ue).map(ecn));
            seen == expected && gnb.stats().ce_on_not_ect == drops
        })
        .await;
        assert_eq!(seen, expected, "{what}");
        assert_eq!(gnb.stats().ce_on_not_ect, drops, "{what}");
    }
}

/// A capture that asked for the tunnel has a copy of each of its G-PDUs, as it
/// was received, with what became of it, and the TUN has the packets.
#[tokio::test]
#[ignore = "needs root"]
async fn a_capture_has_a_copy_of_each_g_pdu_of_the_tun() {
    isolate();
    let (gnb, mut received, peer, teid) = attached().await;
    let tun = capture("oxu1");
    gnb.capture_tunnel(1, 1, true).unwrap();
    downlink::reject_short_containers(&gnb, &peer, teid).await;
    assert!(captured(&tun).is_empty());
    let mut capture = gnb.capture();
    let next = async |capture: &mut Receiver<_>| -> oxirush_gtp_u::capture::CapturedDatagram<_> {
        timeout(3 * SECOND, capture.recv()).await.unwrap().unwrap()
    };
    for (what, packet) in every_kind(teid) {
        captured(&tun);
        send(&peer, &gnb, &packet).await;
        let copy = next(&mut capture).await;
        assert_eq!(copy.octets, packet.encode().unwrap(), "{what}");
        assert_eq!(copy.disposition, Disposition::Tunnel, "{what}");
        assert_eq!(copy.from, peer.local_addr().unwrap());
        let tunnel: oxirush_gtp_u::LocalTunnel = copy.tunnel.unwrap();
        assert_eq!((tunnel.ran_id, tunnel.teid), (1, teid));
        let seen = packets(&tun, 1).await;
        assert!(seen.contains(&packet.payload.to_vec()), "{what}: {seen:?}");
    }
    // The copy is the datagram before RFC 6040 changed its packet.
    downlink::mark_ce(&peer, true);
    for (what, carried, packet) in downlink::congested(teid) {
        send(&peer, &gnb, &packet).await;
        let copy = next(&mut capture).await;
        assert_eq!(copy.octets, packet.encode().unwrap(), "{what}");
        let expected = match carried {
            true => Disposition::Tunnel,
            false => Disposition::Discarded(Reason::NotEcnCapable),
        };
        assert_eq!(copy.disposition, expected, "{what}");
    }
    downlink::mark_ce(&peer, false);
    // Linux takes no packet of a TUN that is down.
    ip(&["link", "set", "oxu1", "down"]);
    let (_, packet) = &every_kind(teid)[0];
    send(&peer, &gnb, packet).await;
    let refused = Disposition::Discarded(Reason::TunWrite);
    assert_eq!(next(&mut capture).await.disposition, refused);
    until(|| gnb.stats().tun_drops == 1).await;
    assert_eq!(gnb.stats().tun_drops, 1);
    assert!(received.try_recv().is_err());
}

/// Every uplink packet of the UE goes into the tunnel, in its order, the
/// rare ones too.
#[tokio::test]
#[ignore = "needs root"]
async fn every_uplink_packet_goes_into_the_tunnel() {
    isolate();
    let (_gnb, _received, peer, _teid) = attached().await;
    let from6 = |to: SocketAddrV6| udp6(SocketAddrV6::new(UE6, 9, 0, 0), to, &[6; 24]);
    let mut echo = ip::udp(SocketAddrV4::new(UE, 0), SocketAddrV4::new(N6, 0), b"ping").unwrap();
    echo[9] = 1;
    let echo = downlink::checksummed(echo);
    let icmpv6 = |kind: u8| ipv6(UE6, *SERVER6.ip(), 58, &[kind, 0, 0, 0, 0, 0, 0, 0]);
    let behind = |next: u8| {
        ipv6(
            UE6,
            *SERVER6.ip(),
            next,
            &[58, 0, 0, 0, 0, 0, 0, 0, 129, 0, 0, 0],
        )
    };
    let mut sent = vec![echo.clone(), from6(SERVER6)];
    sent.extend(fragments4(&echo, 8));
    sent.extend([128, 129, 133, 134].map(icmpv6));
    sent.extend([0, 43, 60].map(behind));
    sent.extend(fragments(&from6(SERVER6), 16, 5));
    for packet in &sent {
        let protocol = match packet[0] >> 4 {
            4 => libc::ETH_P_IP,
            _ => libc::ETH_P_IPV6,
        };
        inject_as(c"oxu1", protocol, packet);
        // Linux's own multicast reports of the UE's IPv6 aside.
        let seen = loop {
            let g_pdu = uplink(&peer).await;
            assert_eq!((g_pdu.teid, g_pdu.qfi()), (0x3001, Some(9)));
            if g_pdu.payload.get(24) != Some(&0xff) || g_pdu.payload[0] >> 4 == 4 {
                break g_pdu;
            }
        };
        assert_eq!(&seen.payload[..], &packet[..]);
    }
}

/// The downlink of a bearer that a shortcut took goes back to the bearer's own TUN.
#[tokio::test]
#[ignore = "needs root"]
async fn detaching_a_tun_returns_a_carried_tunnel_to_its_own() {
    isolate();
    let (gnb, mut received, peer, teid) = attached().await;
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3002);
    let other = gnb.install(1, 2, remote, Some(9), Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4([10, 46, 0, 2].into()),
        table: 29101,
        priority: 15101,
    };
    gnb.attach_tun(1, 2, TunConfig::new("oxu2", routing))
        .unwrap();
    let tunnels = vec![Tunnel::new(teid, remote), Tunnel::new(other, remote)];
    let uplink = FilterList::new().otherwise(Target::Discard);
    let shortcut = Shortcut::new(gnb.local_addr().unwrap(), tunnels, uplink);
    gnb.shortcut(1, 1, &shortcut).unwrap();
    let payload = ip::udp(SocketAddrV4::new(N6, 7), SocketAddrV4::new(UE, 9), b"down").unwrap();
    for name in ["oxu1", "oxu2"] {
        let tun = capture(name);
        send(&peer, &gnb, &Packet::downlink(other, 9, &payload)).await;
        let seen = packets(&tun, 1).await;
        assert!(seen.contains(&payload), "{name}: {seen:?}");
        if name == "oxu1" {
            gnb.detach_tun(1, 1).unwrap();
        }
    }
    assert!(received.try_recv().is_err(), "a G-PDU reached the receiver");
}

/// A tunnel that is installed again keeps its TUN, also while its downlink
/// comes: none of it reaches the receiver.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root"]
async fn a_tunnel_installed_again_under_traffic_keeps_its_downlink_in_the_tun() {
    isolate();
    let (gnb, mut received, peer, teid) = attached().await;
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let packet = ip::udp(SocketAddrV4::new(N6, 9), SocketAddrV4::new(UE, 9), b"x").unwrap();
    let g_pdu = Packet::downlink(teid, 9, packet).encode().unwrap();
    let to = gnb.local_addr().unwrap();
    let sending = tokio::spawn(async move {
        for burst in 0..200 {
            for _ in 0..32 {
                peer.send_to(&g_pdu, to).await.unwrap();
            }
            if burst % 8 == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    });
    let mut installs = 0;
    while !sending.is_finished() {
        let qfi = Some((installs % 60) as u8);
        assert_eq!(gnb.install(1, 1, remote, qfi, Payload::Ip).unwrap(), teid);
        installs += 1;
        tokio::task::yield_now().await;
    }
    sending.await.unwrap();
    assert!(installs > 100, "{installs}");
    assert!(received.try_recv().is_err(), "a G-PDU missed the TUN");
}

/// TUNs in two network namespaces can have one interface index: each
/// carries its own tunnel. The endpoints are bound in a third namespace,
/// where neither `attach_tun` is called, as for UEs in namespaces of their
/// own.
#[tokio::test]
#[ignore = "needs root"]
async fn tuns_in_other_namespaces_than_their_endpoints_carry_both_ways() {
    isolate();
    let home = std::fs::File::open("/proc/thread-self/ns/net").unwrap();
    let mut ues = Vec::new();
    for host in 1..=2u8 {
        enter(&home);
        let address = SocketAddr::from(([127, 0, 0, host], 2152));
        let (gnb, received) = Endpoint::bind(address).await.unwrap();
        let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
        let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3000 + u32::from(host));
        let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
        isolate();
        let index = gnb.attach_tun(1, 1, ue_tun("oxu1")).unwrap();
        let application = UdpSocket::bind((UE, 4000)).await.unwrap();
        ues.push((gnb, received, peer, remote.teid, teid, index, application));
    }
    assert_eq!(ues[0].5, ues[1].5, "the same index");
    let server = SocketAddrV4::new(N6, 9);
    for (gnb, _received, peer, remote, teid, _, application) in &ues {
        application.send_to(b"up", server).await.unwrap();
        let g_pdu = uplink(peer).await;
        assert_eq!(g_pdu.teid, *remote);
        let (from, _, payload) = ip::parse_udp(&g_pdu.payload).unwrap();
        assert_eq!((from.port(), payload), (4000, b"up".as_slice()));
        let ue = SocketAddrV4::new(UE, 4000);
        let answer = ip::udp(server, ue, &teid.to_be_bytes()).unwrap();
        send(peer, gnb, &Packet::g_pdu(*teid, answer)).await;
        let mut buffer = [0; 64];
        let size = timeout(3 * SECOND, application.recv(&mut buffer))
            .await
            .expect("no downlink")
            .unwrap();
        assert_eq!(&buffer[..size], teid.to_be_bytes());
    }
}

/// An endpoint that the program added to a data path of its own has its TUN
/// on that one, whose threads go on after the program dropped it.
#[tokio::test]
#[ignore = "needs root"]
async fn an_endpoint_of_a_program_s_data_path_has_its_tun_there() {
    isolate();
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&gnb).unwrap();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    gnb.attach_tun(1, 1, ue_tun("oxu1")).unwrap();
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let server = SocketAddrV4::new(N6, 9);
    application.send_to(b"up", server).await.unwrap();
    uplink(&peer).await;
    until(|| data_path.stats().uplink_packets >= 1).await;
    assert!(data_path.stats().uplink_packets >= 1);
    drop(data_path);
    application.send_to(b"up", server).await.unwrap();
    uplink(&peer).await;
    // The TUN's threads read the endpoint already.
    let (other, _received) = Endpoint::bind("127.0.0.2:0".parse().unwrap())
        .await
        .unwrap();
    other.install(1, 1, remote, None, Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4([198, 18, 0, 3].into()),
        table: 29101,
        priority: 15101,
    };
    other
        .attach_tun(1, 1, TunConfig::new("oxu2", routing))
        .unwrap();
    let refused = DataPath::new().unwrap().add_endpoint(&other).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
}

/// An endpoint dropped under traffic both ways, or shut down first, and
/// another of its address with the same tunnel: the drop waits for no
/// thread, the address is free soon after, or at once after a shutdown, and
/// nothing of a tunnel that is gone comes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root"]
async fn an_endpoint_dropped_under_traffic_makes_way_for_the_next() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
    const TEID: u32 = 0x7001;
    const ROUNDS: u32 = 40;
    isolate();
    let namespace = n3_veth("1500");
    let here = std::fs::File::open("/proc/thread-self/ns/net").unwrap();
    enter(&namespace);
    let peer = Arc::new(std::net::UdpSocket::bind("10.98.0.2:2152").unwrap());
    enter(&here);
    peer.set_read_timeout(Some(SECOND)).unwrap();
    stamp(&peer);
    let local: SocketAddr = "10.98.0.1:2152".parse().unwrap();
    // The round, which is the far end's TEID of the tunnel.
    let round = Arc::new(AtomicU32::new(1));
    let mut threads = Vec::new();
    let mut thread = |work: Box<dyn Fn(u32) + Send>| {
        let (round, here) = (round.clone(), here.try_clone().unwrap());
        threads.push(std::thread::spawn(move || {
            enter(&here);
            while let now @ 1..=ROUNDS = round.load(SeqCst) {
                work(now);
            }
        }));
    };
    let to_ue = peer.clone();
    thread(Box::new(move |now| {
        for port in 0..256u16 {
            let (from, to) = (SocketAddrV4::new(N6, port), SocketAddrV4::new(UE, 9));
            let packet = ip::udp(from, to, &now.to_be_bytes()).unwrap();
            let g_pdu = Packet::g_pdu(TEID, packet).encode().unwrap();
            let _ = to_ue.send_to(&g_pdu, local);
        }
    }));
    // The UE's address comes and goes with the TUN.
    thread(Box::new(|_| {
        if let Ok(ue) = std::net::UdpSocket::bind((UE, 0)) {
            for _ in 0..64 {
                let _ = ue.send_to(b"up", (N6, 9));
            }
        }
    }));
    // When the last G-PDU to each TEID came.
    let uplinks = Arc::new(std::sync::Mutex::new(vec![None; ROUNDS as usize + 1]));
    let seen = uplinks.clone();
    thread(Box::new(move |_| {
        if let Some((teid, at)) = stamped(&peer) {
            let last = &mut seen.lock().unwrap()[teid as usize];
            *last = (*last).max(Some(at));
        }
    }));
    let (mut longest, mut taken) = (Duration::ZERO, Duration::ZERO);
    // When each endpoint was dropped, and when the next was bound.
    let (mut dropped, mut bound) = (Vec::new(), vec![SystemTime::now()]);
    for now in 1..=ROUNDS {
        round.store(now, SeqCst);
        let since = std::time::Instant::now();
        let (gnb, _received) = loop {
            match Endpoint::bind(local).await {
                Ok(bound) => break bound,
                Err(error) => assert!(since.elapsed() < SECOND, "{error}"),
            }
        };
        bound.push(SystemTime::now());
        if now > 1 {
            taken = taken.max(since.elapsed());
        }
        let remote = RemoteTunnel::new("10.98.0.2:2152".parse().unwrap(), now);
        gnb.install_with_teid(1, 1, TEID, remote, Some(9), Payload::Ip)
            .unwrap();
        gnb.attach_tun(1, 1, ue_tun("oxu1")).unwrap();
        let tun = capture("oxu1");
        let (mut up, mut down) = (false, false);
        for _ in 0..1000 {
            up |= uplinks.lock().unwrap()[now as usize].is_some();
            down |= received_by_ue(&tun, now);
            if up && down {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(up && down, "{now}: uplink {up}, downlink {down}");
        if now % 2 == 0 {
            gnb.shutdown().await.unwrap();
        }
        let drops = std::time::Instant::now();
        drop(gnb);
        longest = longest.max(drops.elapsed());
        dropped.push(SystemTime::now());
    }
    round.store(0, SeqCst);
    for thread in threads {
        thread.join().unwrap();
    }
    // A thread may be in a send when the endpoint goes, which holds the
    // address: once another socket has it, no G-PDU leaves from the old one.
    let mut late = Duration::ZERO;
    let uplinks = uplinks.lock().unwrap();
    for round in 1..ROUNDS as usize {
        let last = uplinks[round].unwrap();
        assert!(
            last <= bound[round + 1],
            "{round}: a G-PDU after its endpoint"
        );
        late = late.max(last.duration_since(dropped[round - 1]).unwrap_or_default());
    }
    println!("the longest drop {longest:?}, bound again {taken:?}, the last G-PDU {late:?}");
}

/// Whether the TUN of `tun` got a packet for the UE that round `round` sent.
fn received_by_ue(tun: &std::os::fd::OwnedFd, round: u32) -> bool {
    let of_round =
        |packet: &Vec<u8>| packet[16..20] == UE.octets() && packet[28..32] == round.to_be_bytes();
    captured(tun).iter().any(of_round)
}

/// The TEID of the next G-PDU that `peer` gets, and when it came to Linux.
fn stamped(peer: &std::net::UdpSocket) -> Option<(u32, SystemTime)> {
    let mut datagram = [0u8; 2048];
    let mut control = [0u64; 8];
    let mut part = libc::iovec {
        iov_base: datagram.as_mut_ptr().cast(),
        iov_len: datagram.len(),
    };
    // SAFETY: plain data, for which all zeros is valid; then a call with
    // buffers that outlive it, and the control message that it wrote.
    unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &raw mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control);
        let size = libc::recvmsg(std::os::fd::AsRawFd::as_raw_fd(peer), &raw mut message, 0);
        let size = usize::try_from(size).ok()?;
        let stamp = libc::CMSG_FIRSTHDR(&raw const message);
        assert!(!stamp.is_null() && (*stamp).cmsg_type == libc::SCM_TIMESTAMPNS);
        let stamp: libc::timespec = libc::CMSG_DATA(stamp)
            .cast::<libc::timespec>()
            .read_unaligned();
        let at = Duration::new(stamp.tv_sec as u64, stamp.tv_nsec as u32);
        let teid = Packet::decode(&datagram[..size]).unwrap().teid;
        Some((teid, SystemTime::UNIX_EPOCH + at))
    }
}

/// Have Linux say when each datagram of `socket` came.
fn stamp(socket: &std::net::UdpSocket) {
    let on: libc::c_int = 1;
    // SAFETY: an int and its length.
    let status = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(socket),
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPNS,
            (&raw const on).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
}

/// In a container with a read-only /proc/sys a session of IPv4 has its TUN,
/// and none of the IPv6 packets of Linux goes into the tunnel. A session of
/// IPv6 has none, and the error says why.
#[tokio::test]
#[ignore = "needs root"]
async fn a_read_only_proc_sys_leaves_ipv4() {
    isolate();
    // Linux then sends an MLD report for each new device.
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").unwrap();
    read_only_settings();
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
    let error = gnb.attach_tun(1, 1, ue_tun("oxu1")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ReadOnlyFilesystem);
    assert!(error.to_string().contains("/proc/sys"), "{error}");

    let ipv4 = |name: &str, ue: std::net::Ipv4Addr| {
        let routing = Routing::UePolicy {
            addresses: Addresses::ipv4(ue),
            table: 29100 + u32::from(ue.octets()[3]),
            priority: 15100,
        };
        TunConfig::new(name, routing)
    };
    let index = gnb.attach_tun(1, 1, ipv4("oxu2", UE)).unwrap();
    // A program's own TUN too.
    let ue = std::net::Ipv4Addr::new(198, 18, 0, 3);
    let port = TunPort::create(ipv4("oxu3", ue)).unwrap();
    let tun = capture("oxu2");
    let program = std::net::UdpSocket::bind("[::]:0").unwrap();
    let group = "ff02::fb".parse().unwrap();
    for index in [index, port.index()] {
        program.join_multicast_v6(&group, index).unwrap();
    }
    // Linux repeats a report within a second.
    tokio::time::sleep(SECOND + SECOND / 2).await;
    let reports = captured(&tun);
    assert!(
        reports.iter().any(|packet| packet[0] >> 4 == 6),
        "no report"
    );
    let server = SocketAddrV4::new(N6, 9);
    for (ue, port) in [(UE, None), (ue, Some(&port))] {
        let application = UdpSocket::bind((ue, 0)).await.unwrap();
        application.send_to(b"up", server).await.unwrap();
        let packet = match port {
            None => uplink(&peer).await.payload.to_vec(),
            Some(port) => {
                let mut packet = vec![0; 2048];
                let received = timeout(3 * SECOND, port.recv(&mut packet)).await;
                let size = received.expect("no packet").unwrap();
                packet.truncate(size);
                packet
            }
        };
        assert_eq!(ip::parse_udp(&packet).unwrap().2, b"up");
    }
    let packet = ip::udp(server, SocketAddrV4::new(UE, 9), b"down").unwrap();
    captured(&tun);
    send(&peer, &gnb, &Packet::g_pdu(teid, packet.clone())).await;
    assert!(packets(&tun, 1).await.contains(&packet));
}

/// The TUNs of `attach_tun` carry the packets of their session's own IP
/// version alone.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tun_carries_the_ip_version_of_its_session_alone() {
    isolate();
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    versions::each_session_has_its_own_alone(&gnb, |_, _| {}).await;
}

/// A program's own TUN reads and writes the packets of its session's own IP
/// version alone.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tun_port_has_the_ip_version_of_its_session_alone() {
    isolate();
    for version in versions::before_and_in_a_container() {
        let port = TunPort::create(versions::tun("oxu1", version)).unwrap();
        let tun = capture("oxu1");
        let [own, other] = [version, version ^ 2];
        for packet in [versions::up(other), versions::up(own)] {
            inject_as(c"oxu1", versions::protocol(&packet), &packet);
        }
        let mut packet = vec![0; 2048];
        let received = timeout(3 * SECOND, port.recv(&mut packet)).await;
        packet.truncate(received.expect("no packet").unwrap());
        assert_eq!(packet, versions::up(own), "IPv{version}");
        captured(&tun);
        for packet in [versions::down(other), versions::down(own)] {
            port.send(&packet).await.unwrap();
        }
        let seen = versions::downs(&tun);
        assert_eq!(seen, [versions::down(own)], "IPv{version}");
    }
}
