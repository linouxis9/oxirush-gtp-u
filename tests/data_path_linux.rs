//! Tests of the userspace data path. They need `CAP_NET_ADMIN`, and each
//! moves its thread to a new network namespace first. As root:
//! `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo test --features
//! tun --test data_path_linux -- --ignored`.

#![cfg(target_os = "linux")]

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use oxirush_gtp_u::data_path::DataPath;
use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, Vrf};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, Packet, Payload, RemoteTunnel, ip};
use tokio::net::UdpSocket;
use tokio::time::timeout;

mod base_stations;
mod downlink;
mod outer_ecn;
mod packet_socket;
mod versions;
mod vrf_sources;

use packet_socket::until;

fn isolate() {
    // SAFETY: unshare only changes this thread's namespaces.
    let status = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    let output = std::process::Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and the vrf module"]
async fn a_vrf_uses_the_unique_ipv4_source_owners_shortcut() {
    isolate();
    let (gnb, _rx) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let path = DataPath::new().unwrap();
    path.add_endpoint(&gnb).unwrap();
    vrf_sources::check(
        &gnb,
        |config| path.create_tun(config).unwrap(),
        |tun, table, address| path.set_ipv4_source(tun, table, address),
        |tun, shortcut| path.shortcut(tun, shortcut).unwrap(),
        |tun| path.remove_tun(tun),
    )
    .await;
    assert!(path.stats().uplink_packets >= 7);
}

fn ue_tun(name: &str, host: u8) -> TunConfig {
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(Ipv4Addr::new(198, 19, 1, host)),
        table: 29100 + u32::from(host),
        priority: 15100 + u32::from(host),
    };
    TunConfig::new(name, routing)
}

/// A UDP socket of the UE at 198.19.1.`host`.
async fn ue_socket(host: u8) -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::new(198, 19, 1, host), 0))
        .await
        .unwrap()
}

const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 9000);

/// A short-cut tunnel carries both ways in the data path's threads, in its
/// order; the endpoint's receiver gets what the data path leaves, and the
/// TUN's reader what a TUN without a short-cut gives.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn the_data_path_carries_a_short_cut_tunnel_both_ways() {
    isolate();
    let (upf, _observed) = UpfSimulator::bind("127.0.0.8:0".parse().unwrap())
        .await
        .unwrap();
    let local = "127.0.0.1:0".parse().unwrap();
    let (gnb, mut received) = Endpoint::bind(local).await.unwrap();
    let local = gnb.local_addr().unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&gnb).unwrap();
    let error = data_path.add_endpoint(&gnb).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    // A second endpoint of the address is still refused.
    assert_eq!(
        Endpoint::bind(local).await.unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );

    let remote = RemoteTunnel::new(upf.local_addr().unwrap(), 0x1001);
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    upf.set_session(Session::new(remote.teid, RemoteTunnel::new(local, teid), 9))
        .unwrap();
    let tun = data_path.create_tun(ue_tun("oxd1", 1)).unwrap();
    // Linux 6.2 and later give it the datagrams of a flow joined.
    assert!(tun.takes_joined_udp());
    let error = data_path
        .shortcut(
            tun.index() + 1000,
            &Shortcut::one(local, teid, remote, Some(9)),
        )
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);

    // Without a short-cut, the TUN's reader gets the uplink.
    let ue = ue_socket(1).await;
    ue.send_to(b"before", SERVER).await.unwrap();
    let mut buffer = [0; 2048];
    let size = timeout(Duration::from_secs(3), tun.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let (_, to, payload) = ip::parse_udp(&buffer[..size]).unwrap();
    assert_eq!((to, payload), (SERVER, b"before".as_slice()));

    // With it, the threads carry both ways: the UPF's echo service
    // reflects each datagram, which comes back in its order.
    data_path
        .shortcut(tun.index(), &Shortcut::one(local, teid, remote, Some(9)))
        .unwrap();
    for index in 0..200u16 {
        ue.send_to(&index.to_be_bytes(), SERVER).await.unwrap();
    }
    for index in 0..200u16 {
        let size = timeout(Duration::from_secs(3), ue.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], index.to_be_bytes());
    }
    // A thread counts a burst once it has written it: the UE may read the
    // packets first.
    let mut stats = data_path.stats();
    for _ in 0..100 {
        if stats.uplink_packets >= 200 && stats.downlink_packets >= 200 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        stats = data_path.stats();
    }
    assert!(
        stats.uplink_packets >= 200 && stats.downlink_packets >= 200,
        "{stats:?}"
    );

    // What the data path leaves goes to the endpoint: an Echo Request,
    // which it answers, and an ICMP Echo Reply on the tunnel, which its
    // receiver gets.
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    peer.send_to(&Packet::echo_request(7).encode().unwrap(), local)
        .await
        .unwrap();
    let size = timeout(Duration::from_secs(3), peer.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let response = Packet::decode(&buffer[..size]).unwrap();
    assert_eq!(response, Packet::echo_response(7));
    let ue_address = SocketAddrV4::new(Ipv4Addr::new(198, 19, 1, 1), 1);
    let mut reply = ip::udp(SERVER, ue_address, b"x").unwrap();
    (reply[9], reply[20]) = (1, 0);
    let reply = Packet::downlink(teid, 9, reply);
    peer.send_to(&reply.encode().unwrap(), local).await.unwrap();
    let message = timeout(Duration::from_secs(3), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(message.packet, reply);

    // Its end leaves the uplink to the TUN's reader again.
    data_path.end_shortcut(tun.index());
    ue.send_to(b"after", SERVER).await.unwrap();
    let size = timeout(Duration::from_secs(3), tun.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ip::parse_udp(&buffer[..size]).unwrap().2, b"after");

    data_path.remove_tun(tun.index());
    tun.close().unwrap();
    drop(data_path);
    // The endpoint gets every G-PDU again.
    let g_pdu = Packet::g_pdu(teid, b"late".to_vec());
    peer.send_to(&g_pdu.encode().unwrap(), local).await.unwrap();
    let message = timeout(Duration::from_secs(3), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(message.packet.payload, b"late");
}

/// The data path leaves to the endpoint what the eBPF programs leave, and
/// carries what they carry: the same G-PDUs as their test.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn the_data_path_leaves_and_carries_what_the_programs_do() {
    isolate();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let local = gnb.local_addr().unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&gnb).unwrap();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let other = gnb.install(2, 1, remote, Some(9), Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4v6(downlink::UE, Ipv6::Address(downlink::UE6)),
        table: 29100,
        priority: 15100,
    };
    let tun = data_path
        .create_tun(TunConfig::new("oxu1", routing))
        .unwrap();
    data_path
        .shortcut(tun.index(), &Shortcut::one(local, teid, remote, Some(9)))
        .unwrap();

    downlink::reject_short_containers(&gnb, &peer, teid).await;
    let echo_replies = downlink::echo_replies(teid);
    for (what, packet) in downlink::left(teid, other).into_iter().chain(echo_replies) {
        peer.send_to(&packet.encode().unwrap(), local)
            .await
            .unwrap();
        let seen = timeout(Duration::from_secs(3), received.recv()).await;
        assert!(seen.is_ok(), "{what} did not reach the endpoint");
    }
    assert_eq!(data_path.stats().downlink_packets, 0);
    let carried = downlink::carried(teid);
    let count = carried.len() as u64;
    for packet in carried {
        peer.send_to(&packet.encode().unwrap(), local)
            .await
            .unwrap();
    }
    until(|| data_path.stats().downlink_packets == count).await;
    assert!(received.try_recv().is_err());
    assert_eq!(data_path.stats().downlink_packets, count);

    // Congestion Experienced.
    downlink::mark_ce(&peer, true);
    for (what, carried, packet) in downlink::congested(teid) {
        let before = (
            data_path.stats().downlink_packets,
            gnb.stats().ce_on_not_ect,
        );
        peer.send_to(&packet.encode().unwrap(), local)
            .await
            .unwrap();
        let expected = if carried { (1, 0) } else { (0, 1) };
        let mut counted = (0, 0);
        until(|| {
            counted = (
                data_path.stats().downlink_packets - before.0,
                gnb.stats().ce_on_not_ect - before.1,
            );
            counted == expected
        })
        .await;
        assert_eq!(counted, expected, "{what}");
    }
}

/// A TUN with `echo_replies` gets them from the threads.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn the_data_path_carries_the_echo_replies_of_a_tun_that_asks_for_them() {
    isolate();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let local = gnb.local_addr().unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&gnb).unwrap();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let other = gnb.install(2, 1, remote, Some(9), Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4v6(downlink::UE, Ipv6::Address(downlink::UE6)),
        table: 29100,
        priority: 15100,
    };
    let config = TunConfig::new("oxu1", routing).with_echo_replies();
    let tun = data_path.create_tun(config).unwrap();
    data_path
        .shortcut(tun.index(), &Shortcut::one(local, teid, remote, Some(9)))
        .unwrap();

    for (count, (what, packet)) in (1..).zip(downlink::echo_replies(teid)) {
        peer.send_to(&packet.encode().unwrap(), local)
            .await
            .unwrap();
        until(|| data_path.stats().downlink_packets == count).await;
        assert_eq!(data_path.stats().downlink_packets, count, "{what}");
    }
    assert!(received.try_recv().is_err());
    // The rest is the endpoint's as before.
    for (what, packet) in downlink::left(teid, other) {
        peer.send_to(&packet.encode().unwrap(), local)
            .await
            .unwrap();
        let seen = timeout(Duration::from_secs(3), received.recv()).await;
        assert!(seen.is_ok(), "{what} did not reach the endpoint");
    }
}

/// The data path leaves to the endpoint a G-PDU of an IP version that the
/// TUN's session does not have, and carries no such packet of the TUN.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tun_of_the_data_path_has_the_ip_version_of_its_session_alone() {
    isolate();
    let (gnb, mut received, data_path, peer) = endpoint_and_peer().await;
    let local = gnb.local_addr().unwrap();
    for version in [4, 6] {
        let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
        let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
        let tun = data_path
            .create_tun(versions::tun("oxu1", version))
            .unwrap();
        data_path
            .shortcut(tun.index(), &Shortcut::one(local, teid, remote, Some(9)))
            .unwrap();
        let seen = packet_socket::capture("oxu1");
        for version in [version ^ 2, version] {
            let g_pdu = Packet::downlink(teid, 9, versions::down(version));
            peer.send_to(&g_pdu.encode().unwrap(), local).await.unwrap();
        }
        let left = timeout(Duration::from_secs(3), received.recv()).await;
        assert_eq!(
            left.unwrap().unwrap().packet.payload,
            versions::down(version ^ 2)
        );
        let mut packets = Vec::new();
        until(|| {
            packets.extend(versions::downs(&seen));
            !packets.is_empty()
        })
        .await;
        assert!(received.try_recv().is_err());
        assert_eq!(packets, [versions::down(version)]);

        let ups = [version ^ 2, version].map(versions::up);
        for up in &ups {
            packet_socket::inject_as(c"oxu1", versions::protocol(up), up);
        }
        // Linux also answers the downlink packet, whose port is closed, with an
        // ICMP error.
        let mut datagram = vec![0; 2048];
        let carried = loop {
            let size = timeout(Duration::from_secs(3), peer.recv(&mut datagram)).await;
            let g_pdu = Packet::decode(&datagram[..size.unwrap().unwrap()]).unwrap();
            if ups.iter().any(|up| g_pdu.payload == *up) {
                break g_pdu.payload.into_vec();
            }
        };
        assert_eq!(carried, ups[1]);
        data_path.remove_tun(tun.index());
        tun.close().unwrap();
    }
}

/// A packet of a TUN that is neither IPv4 nor IPv6 goes to the TUN's reader,
/// as the eBPF programs leave it, though the short-cut has a target for a
/// packet that no filter matches.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn the_data_path_leaves_a_packet_that_is_not_ip_to_the_tun_s_reader() {
    isolate();
    let (gnb, _received, data_path, peer) = endpoint_and_peer().await;
    let local = gnb.local_addr().unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let tun = data_path.create_tun(versions::tun("oxu1", 4)).unwrap();
    data_path
        .shortcut(tun.index(), &Shortcut::one(local, teid, remote, Some(9)))
        .unwrap();
    // An EtherType for local experiments, and a payload of no IP version.
    let other = [0u8; 60];
    packet_socket::inject_as(c"oxu1", 0x88b5, &other);
    let mut packet = vec![0; 2048];
    let read = timeout(Duration::from_secs(1), tun.recv(&mut packet)).await;
    let mut datagram = vec![0; 2048];
    let sent = peer.try_recv(&mut datagram).ok();
    assert_eq!(sent, None, "a G-PDU carries the packet");
    assert_eq!(packet[..read.unwrap().unwrap()], other);
}

/// The End Marker of a tunnel that no TUN short-cuts reaches the endpoint's
/// receiver after the G-PDUs that came before it, as on one socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN"]
async fn an_end_marker_comes_after_the_g_pdus_of_its_tunnel() {
    isolate();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let local = gnb.local_addr().unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&gnb).unwrap();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    for round in 0..20u8 {
        let teid = gnb
            .install(1, round + 1, remote, None, Payload::Ip)
            .unwrap();
        // More than a task of Tokio takes before it yields (128), fewer than
        // the receiver holds (256).
        for index in 0..200u16 {
            let g_pdu = Packet::g_pdu(teid, index.to_be_bytes().to_vec());
            peer.send_to(&g_pdu.encode().unwrap(), local).await.unwrap();
        }
        peer.send_to(&Packet::end_marker(teid).encode().unwrap(), local)
            .await
            .unwrap();
        for index in 0..=200u16 {
            let message = timeout(Duration::from_secs(3), received.recv())
                .await
                .unwrap()
                .unwrap();
            if index < 200 {
                assert_eq!(message.packet.payload, index.to_be_bytes(), "round {round}");
            } else {
                assert_eq!(
                    message.packet.message_type,
                    oxirush_gtp_u::MessageType::END_MARKER,
                    "round {round}"
                );
            }
        }
    }
}

/// A TCP stream both ways through a tunnel of the data path, behind an N3
/// of 1,500 octets: Linux gives the data path its segments joined, which it
/// cuts into G-PDUs that each fit N3, and the data path gives Linux the
/// segments of the downlink joined. The stream arrives byte for byte.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tcp_stream_crosses_the_data_path_both_ways() {
    tcp_stream(None).await;
}

/// A TCP stream through a TUN whose MTU is larger than what fits one G-PDU
/// on N3: Linux refuses the sends of several G-PDUs (`UDP_SEGMENT`) larger
/// than its path's MTU, and the data path sends them one by one, which
/// Linux fragments. The stream arrives byte for byte.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tcp_stream_crosses_a_tun_larger_than_n3() {
    tcp_stream(Some(1500)).await;
}

/// 4 MiB each way through a TUN of the MTU that fits N3, or `tun_mtu`.
async fn tcp_stream(tun_mtu: Option<u32>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    isolate();
    let upf_namespace = downlink::n3_veth("1500");
    let gnb_namespace = std::fs::File::open("/proc/thread-self/ns/net").unwrap();
    downlink::enter(&upf_namespace);
    let (upf, _observed) = UpfSimulator::bind("10.98.0.2:2152".parse().unwrap())
        .await
        .unwrap();
    downlink::enter(&gnb_namespace);
    let output = std::process::Command::new("ip")
        .args(["addr", "add", "198.18.0.1/32", "dev", "lo"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let (gnb, _received) = Endpoint::bind("10.98.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let local = gnb.local_addr().unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&gnb).unwrap();
    let remote = RemoteTunnel::new(upf.local_addr().unwrap(), 0x1001);
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    upf.set_session(Session::new(remote.teid, RemoteTunnel::new(local, teid), 9))
        .unwrap();
    let n6 = TunConfig::new(
        "oxn1",
        Routing::Upf {
            ue_address: downlink::UE,
        },
    );
    upf.attach_tun(remote.teid, n6).unwrap();
    let mtu = tun_mtu.unwrap_or(gnb.tun_mtu(1, 1).unwrap());
    let routing = Routing::UeVrf {
        vrf: Vrf::create("oxr1", 29100).unwrap(),
        addresses: Addresses::ipv4(downlink::UE),
        metric: 1,
    };
    let tun = data_path
        .create_tun(TunConfig::new("oxu1", routing).with_mtu(mtu))
        .unwrap();
    data_path
        .shortcut(tun.index(), &Shortcut::one(local, teid, remote, Some(9)))
        .unwrap();
    for args in [
        ["rule", "add", "pref", "32765", "table", "local"],
        ["rule", "del", "pref", "0", "", ""],
    ] {
        let args: Vec<&str> = args.into_iter().filter(|arg| !arg.is_empty()).collect();
        let output = std::process::Command::new("ip")
            .args(&args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    let listener = tokio::net::TcpListener::bind((downlink::N6, 5001))
        .await
        .unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = vec![0; 4 << 20];
        stream.read_exact(&mut data).await.unwrap();
        stream.write_all(&data).await.unwrap();
    });
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind_device(Some(b"oxr1")).unwrap();
    let mut stream = timeout(
        Duration::from_secs(3),
        socket.connect((downlink::N6, 5001).into()),
    )
    .await
    .unwrap()
    .unwrap();
    let sent: Vec<u8> = (0..4 << 20).map(|i| (i % 251) as u8).collect();
    let mut echoed = vec![0; sent.len()];
    timeout(Duration::from_secs(10), async {
        stream.write_all(&sent).await.unwrap();
        stream.read_exact(&mut echoed).await.unwrap();
    })
    .await
    .expect("the stream stalled");
    assert!(sent == echoed, "TCP data changed in the tunnel");
    server.await.unwrap();
    let stats = data_path.stats();
    assert_eq!(
        (stats.uplink_drops, stats.downlink_drops),
        (0, 0),
        "{stats:?}"
    );
    // 4 MiB each way, in G-PDUs of at most 1,500 octets of packet.
    assert!(
        stats.uplink_packets > 2700 && stats.downlink_packets > 2700,
        "{stats:?}"
    );
    // Linux joined segments of the uplink, and the data path those of the
    // downlink.
    assert!(
        stats.uplink_joined > 0 && stats.downlink_joined > 0,
        "{stats:?}"
    );
    data_path.remove_tun(tun.index());
}

/// Send `datagrams` to `to` from `socket` with one `sendmmsg`, so that they
/// wait together for one read.
fn send_together(socket: &std::net::UdpSocket, datagrams: &[Vec<u8>], to: std::net::SocketAddr) {
    use std::os::fd::AsRawFd;
    let SocketAddr::V4(to) = to else {
        unreachable!()
    };
    // SAFETY: plain data, for which all zeros is valid.
    let mut name: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    name.sin_family = libc::AF_INET as libc::sa_family_t;
    name.sin_port = to.port().to_be();
    name.sin_addr.s_addr = u32::from(*to.ip()).to_be();
    let mut parts: Vec<libc::iovec> = (datagrams.iter())
        .map(|datagram| libc::iovec {
            iov_base: datagram.as_ptr().cast_mut().cast(),
            iov_len: datagram.len(),
        })
        .collect();
    let mut headers: Vec<libc::mmsghdr> = (parts.iter_mut())
        .map(|part| {
            // SAFETY: plain data, for which all zeros is valid.
            let mut header: libc::mmsghdr = unsafe { std::mem::zeroed() };
            header.msg_hdr.msg_name = (&raw mut name).cast();
            header.msg_hdr.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
            header.msg_hdr.msg_iov = part;
            header.msg_hdr.msg_iovlen = 1;
            header
        })
        .collect();
    // SAFETY: the headers point to buffers that outlive the call.
    let sent = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            headers.as_mut_ptr(),
            headers.len() as u32,
            0,
        )
    };
    assert_eq!(
        sent,
        datagrams.len() as i32,
        "{}",
        io::Error::last_os_error()
    );
}

/// The End Marker of a short-cut tunnel reaches the endpoint's receiver
/// once the G-PDUs that came before it are in the TUN, also those that the
/// data path joins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs CAP_NET_ADMIN"]
async fn the_end_marker_of_a_short_cut_tunnel_comes_after_its_g_pdus_in_the_tun() {
    isolate();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let local = gnb.local_addr().unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&gnb).unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let tun = data_path.create_tun(ue_tun("oxd1", 1)).unwrap();
    let ue = std::net::UdpSocket::bind((Ipv4Addr::new(198, 19, 1, 1), 0)).unwrap();
    ue.set_nonblocking(true).unwrap();
    let SocketAddr::V4(at) = ue.local_addr().unwrap() else {
        unreachable!()
    };
    let mut buffer = [0; 2048];
    for round in 0..250u8 {
        let teid = gnb
            .install(1, round + 1, remote, None, Payload::Ip)
            .unwrap();
        data_path
            .shortcut(tun.index(), &Shortcut::one(local, teid, remote, Some(9)))
            .unwrap();
        // G-PDUs that the data path joins, its End Marker, and G-PDUs
        // after it, which the thread reads with them.
        let g_pdu = |index: u8| {
            let inner = ip::udp(SERVER, at, &[index; 1200]).unwrap();
            Packet::g_pdu(teid, inner).encode().unwrap()
        };
        let mut datagrams: Vec<Vec<u8>> = (0..10).map(g_pdu).collect();
        datagrams.push(Packet::end_marker(teid).encode().unwrap());
        datagrams.extend((10..31).map(g_pdu));
        send_together(&peer, &datagrams, local);
        // A G-PDU that an earlier round sent after its End Marker, and that
        // a thread read once the TUN short-cut this round's tunnel, comes to
        // the endpoint, as a G-PDU of no short-cut does.
        let message = loop {
            let message = timeout(Duration::from_secs(3), received.recv())
                .await
                .unwrap()
                .unwrap();
            if message.packet.message_type != oxirush_gtp_u::MessageType::G_PDU
                || message.packet.teid == teid
            {
                break message;
            }
        };
        assert_eq!(
            message.packet.message_type,
            oxirush_gtp_u::MessageType::END_MARKER,
            "round {round}: teid {:x} (this {teid:x}), length {}, payload {:?}, {:?}",
            message.packet.teid,
            message.packet.payload.len(),
            &message.packet.payload[..message.packet.payload.len().min(30)],
            data_path.stats()
        );
        // The ten before it at least.
        let mut count = 0;
        while ue.recv(&mut buffer).is_ok() {
            count += 1;
        }
        assert!(
            count >= 10,
            "round {round}: {count}, {:?}",
            data_path.stats()
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
        while ue.recv(&mut buffer).is_ok() {}
    }
}

/// A short-cut TUN of the UE at 198.19.1.1, whose tunnel's G-PDUs a peer
/// sends: the endpoint's receiver, the data path, the TUN, the peer, the
/// local TEID, and where the UE's socket is.
async fn short_cut_downlink() -> (
    tokio::sync::mpsc::Receiver<oxirush_gtp_u::ReceivedPacket>,
    Endpoint,
    DataPath,
    oxirush_gtp_u::tun::TunPort,
    std::net::UdpSocket,
    u32,
    SocketAddrV4,
) {
    let (gnb, received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let local = gnb.local_addr().unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&gnb).unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.9:0").unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
    let tun = data_path.create_tun(ue_tun("oxd1", 1)).unwrap();
    data_path
        .shortcut(tun.index(), &Shortcut::one(local, teid, remote, Some(9)))
        .unwrap();
    let ue = SocketAddrV4::new(Ipv4Addr::new(198, 19, 1, 1), 9);
    (received, gnb, data_path, tun, peer, teid, ue)
}

/// Twenty G-PDUs of one flow to `ue`, which the data path joins.
fn one_flow(teid: u32, ue: SocketAddrV4) -> Vec<Vec<u8>> {
    (0..20u8)
        .map(|index| {
            let inner = ip::udp(SERVER, ue, &[index; 1200]).unwrap();
            Packet::g_pdu(teid, inner).encode().unwrap()
        })
        .collect()
}

/// The G-PDUs that a TUN does not take, also those that the data path
/// joined, are each a drop, and none is carried.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn each_packet_that_a_tun_does_not_take_is_a_drop() {
    isolate();
    let (_received, gnb, data_path, tun, peer, teid, ue) = short_cut_downlink().await;
    // A TUN that is down refuses what is written to it (EIO).
    let output = std::process::Command::new("ip")
        .args(["link", "set", "oxd1", "down"])
        .output()
        .unwrap();
    assert!(output.status.success());
    send_together(&peer, &one_flow(teid, ue), gnb.local_addr().unwrap());
    until(|| data_path.stats().downlink_drops == 20).await;
    let stats = data_path.stats();
    assert_eq!(
        (stats.downlink_packets, stats.downlink_drops),
        (0, 20),
        "{stats:?}"
    );
    data_path.remove_tun(tun.index());
}

/// The G-PDU in `datagram`: its TEID, its QFI, and the UDP datagram that it
/// carries, its destination port and its payload.
fn g_pdu(datagram: &[u8]) -> (u32, Option<u8>, u16, Vec<u8>) {
    let packet = Packet::decode(datagram).unwrap();
    let (_, to, payload) = ip::parse_udp(&packet.payload).unwrap();
    (packet.teid, packet.qfi(), to.port(), payload.to_vec())
}

/// An endpoint on the data path, with a peer at 127.0.0.9.
async fn endpoint_and_peer() -> (
    Endpoint,
    tokio::sync::mpsc::Receiver<oxirush_gtp_u::ReceivedPacket>,
    DataPath,
    UdpSocket,
) {
    let (gnb, received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&gnb).unwrap();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    (gnb, received, data_path, peer)
}

/// A TAP of an Ethernet session on the data path: the threads carry its
/// frames whole both ways, as the eBPF programs do. The G-PDU of a frame is
/// Not-ECT whatever its first octets read as, and a frame under Congestion
/// Experienced goes into the TAP as it came. A frame shorter than 34
/// octets goes to the endpoint, and a filter of a VLAN's tag discards the
/// VLAN's frames, counted.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn the_data_path_carries_a_tap_s_frames_both_ways() {
    isolate();
    let (gnb, mut received, data_path, peer) = endpoint_and_peer().await;
    let local = gnb.local_addr().unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let teid = gnb
        .install(1, 1, remote, Some(9), Payload::Ethernet)
        .unwrap();
    let routing = Routing::UeEthernet { vrf: None };
    let tap = data_path
        .create_tun(TunConfig::new("oxe1", routing))
        .unwrap();
    data_path
        .shortcut(tap.index(), &Shortcut::one(local, teid, remote, Some(9)))
        .unwrap();
    let kept = packet_socket::capture("oxe1");
    let name = std::ffi::CString::new("oxe1").unwrap();
    // A frame to 46:xx:00:00:00:01, whose first two octets read as an IPv4
    // header of ECN field `ecn`.
    let frame = |ecn: u8| {
        let addresses = [0x46, ecn, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2];
        [&addresses[..], &[0x08, 0x00], &[7; 46]].concat()
    };
    let wait = |done: &dyn Fn(oxirush_gtp_u::data_path::DataPathStats) -> bool| {
        for _ in 0..300 {
            if done(data_path.stats()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("{:?}", data_path.stats());
    };

    // Up: a frame that Linux sends out of the TAP.
    outer_ecn::option(&peer, libc::IP_RECVTOS, 1);
    packet_socket::inject_as(&name, libc::ETH_P_IP, &frame(0b10));
    let (datagram, ecn) = timeout(Duration::from_secs(3), outer_ecn::receive(&peer))
        .await
        .unwrap();
    let g_pdu = Packet::decode(&datagram).unwrap();
    assert_eq!((g_pdu.teid, g_pdu.qfi(), ecn), (0x3001, Some(9), 0));
    assert_eq!(g_pdu.payload, frame(0b10));

    // Down, under Congestion Experienced: the frame goes in as it came.
    outer_ecn::option(&peer, libc::IP_TOS, 0b11);
    let downlink = |frame: Vec<u8>| Packet::downlink(teid, 9, frame).encode().unwrap();
    peer.send_to(&downlink(frame(0)), local).await.unwrap();
    wait(&|stats| stats.downlink_packets == 1);
    assert!(packet_socket::captured(&kept).contains(&frame(0)));
    // A frame shorter than 34 octets goes to the endpoint.
    let short = frame(0)[..33].to_vec();
    peer.send_to(&downlink(short.clone()), local).await.unwrap();
    let left = timeout(Duration::from_secs(3), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (left.packet.teid, &left.packet.payload[..]),
        (teid, &short[..])
    );

    // A filter of the VLAN's tag discards its frames; the rest goes on.
    let uplink = FilterList::new()
        .with(
            PacketFilter::new(Direction::Uplink).c_tag_vid(100),
            Target::Discard,
        )
        .otherwise(Target::Tunnel {
            index: 0,
            qfi: Some(9),
        });
    let tunnels = vec![Tunnel::new(teid, remote)];
    let shortcut = Shortcut::new(local, tunnels, uplink);
    data_path.shortcut(tap.index(), &shortcut).unwrap();
    let tagged = [&frame(0)[..12], &[0x81, 0, 0, 100], &frame(0)[12..]].concat();
    packet_socket::inject_as(&name, libc::ETH_P_8021Q, &tagged);
    wait(&|stats| stats.uplink_discards == 1);
    packet_socket::inject_as(&name, libc::ETH_P_IP, &frame(0));
    let (datagram, _) = timeout(Duration::from_secs(3), outer_ecn::receive(&peer))
        .await
        .unwrap();
    assert_eq!(Packet::decode(&datagram).unwrap().payload, frame(0));
    // The thread counts a G-PDU after it sent it.
    wait(&|stats| stats.uplink_packets == 2);
    let stats = data_path.stats();
    assert_eq!(
        (
            stats.uplink_packets,
            stats.downlink_packets,
            stats.downlink_left
        ),
        (2, 1, 1),
        "{stats:?}"
    );
    assert_eq!((stats.uplink_drops, stats.downlink_drops), (0, 0));
    assert!(received.try_recv().is_err());
    assert_eq!(stats.uplink_left, 0);
}

/// An uplink packet of a short-cut TUN that its filters give no tunnel, or
/// that matches none and has no target of its own, is discarded and
/// counted: neither the peer nor the TUN's reader gets it.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn an_uplink_packet_without_a_tunnel_is_discarded_and_counted() {
    isolate();
    let (gnb, _received, data_path, peer) = endpoint_and_peer().await;
    let local = gnb.local_addr().unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let port = |port| PacketFilter::new(Direction::Uplink).remote_ports(port, port);
    let uplink = FilterList::new()
        .with(
            port(SERVER.port()),
            Target::Tunnel {
                index: 0,
                qfi: Some(9),
            },
        )
        .with(port(9001), Target::Discard);
    let tun = data_path.create_tun(ue_tun("oxd1", 1)).unwrap();
    let shortcut = Shortcut::new(local, vec![Tunnel::new(1, remote)], uplink);
    data_path.shortcut(tun.index(), &shortcut).unwrap();

    let ue = ue_socket(1).await;
    let to = |port| SocketAddrV4::new(*SERVER.ip(), port);
    ue.send_to(b"by its filter", to(9001)).await.unwrap();
    ue.send_to(b"by none", to(9002)).await.unwrap();
    ue.send_to(b"carried", SERVER).await.unwrap();
    let mut buffer = [0; 2048];
    let size = timeout(Duration::from_secs(3), peer.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        g_pdu(&buffer[..size]),
        (0x3001, Some(9), SERVER.port(), b"carried".to_vec())
    );
    until(|| data_path.stats().uplink_discards == 2).await;
    assert!(peer.try_recv(&mut buffer).is_err());
    assert!(
        timeout(Duration::from_millis(100), tun.recv(&mut buffer))
            .await
            .is_err()
    );
    let stats = data_path.stats();
    assert_eq!(
        (
            stats.uplink_discards,
            stats.uplink_packets,
            stats.uplink_left
        ),
        (2, 1, 0),
        "{stats:?}"
    );
}

/// A TUN short-cuts several tunnels of an endpoint: a G-PDU on the local
/// TEID of each reaches it, and each uplink packet goes in the tunnel of
/// its target. A tunnel that the short-cut of another TUN takes moves
/// there, and the TUN that had it goes back to its reader whole; a tunnel
/// that the next short-cut leaves out goes back to the endpoint.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tun_short_cuts_several_tunnels_by_their_local_teids() {
    isolate();
    let (gnb, mut received, data_path, peer) = endpoint_and_peer().await;
    let local = gnb.local_addr().unwrap();
    let remote = |teid| RemoteTunnel::new(peer.local_addr().unwrap(), teid);
    let first = gnb
        .install(1, 1, remote(0x3001), Some(9), Payload::Ip)
        .unwrap();
    let second = gnb
        .install(1, 2, remote(0x3002), Some(5), Payload::Ip)
        .unwrap();
    let tunnels = vec![
        Tunnel::new(first, remote(0x3001)),
        Tunnel::new(second, remote(0x3002)),
    ];
    let sip = PacketFilter::new(Direction::Uplink)
        .protocol(17)
        .remote_ports(5060, 5060);
    let uplink = FilterList::new()
        .with(
            sip,
            Target::Tunnel {
                index: 1,
                qfi: Some(5),
            },
        )
        .otherwise(Target::Tunnel {
            index: 0,
            qfi: Some(9),
        });
    let tun = data_path.create_tun(ue_tun("oxd1", 1)).unwrap();
    data_path
        .shortcut(tun.index(), &Shortcut::new(local, tunnels, uplink))
        .unwrap();

    // The uplink, each packet in the tunnel of its target.
    let ue = ue_socket(1).await;
    ue.send_to(b"data", SERVER).await.unwrap();
    let sip_server = SocketAddrV4::new(*SERVER.ip(), 5060);
    ue.send_to(b"invite", sip_server).await.unwrap();
    let mut buffer = [0; 2048];
    let mut seen = Vec::new();
    for _ in 0..2 {
        let size = timeout(Duration::from_secs(3), peer.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        seen.push(g_pdu(&buffer[..size]));
    }
    seen.sort();
    assert_eq!(
        seen,
        [
            (0x3001, Some(9), SERVER.port(), b"data".to_vec()),
            (0x3002, Some(5), 5060, b"invite".to_vec()),
        ]
    );

    // The downlink of both tunnels, into the TUN.
    let at = |ue: &UdpSocket| match ue.local_addr().unwrap() {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => unreachable!(),
    };
    let down = |teid, ue: SocketAddrV4, payload: &[u8]| {
        let inner = ip::udp(SERVER, ue, payload).unwrap();
        Packet::downlink(teid, 9, inner).encode().unwrap()
    };
    for (teid, payload) in [(first, b"one"), (second, b"two")] {
        peer.send_to(&down(teid, at(&ue), payload), local)
            .await
            .unwrap();
        let size = timeout(Duration::from_secs(3), ue.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], payload);
    }

    // Another TUN takes the second tunnel, which reaches it; the first TUN
    // goes back to its reader whole, and the endpoint gets the first
    // tunnel.
    let other = data_path.create_tun(ue_tun("oxd2", 2)).unwrap();
    let ue2 = ue_socket(2).await;
    data_path
        .shortcut(
            other.index(),
            &Shortcut::one(local, second, remote(0x3002), Some(5)),
        )
        .unwrap();
    peer.send_to(&down(second, at(&ue2), b"moved"), local)
        .await
        .unwrap();
    let size = timeout(Duration::from_secs(3), ue2.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"moved");
    peer.send_to(&down(first, at(&ue), b"left"), local)
        .await
        .unwrap();
    let message = timeout(Duration::from_secs(3), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(message.packet.teid, first);
    ue.send_to(b"to the reader", SERVER).await.unwrap();
    let size = timeout(Duration::from_secs(3), tun.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ip::parse_udp(&buffer[..size]).unwrap().2, b"to the reader");

    // A short-cut of the other TUN without the second tunnel gives it back
    // to the endpoint.
    data_path
        .shortcut(
            other.index(),
            &Shortcut::one(local, first, remote(0x3001), Some(9)),
        )
        .unwrap();
    peer.send_to(&down(second, at(&ue2), b"left too"), local)
        .await
        .unwrap();
    let message = timeout(Duration::from_secs(3), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(message.packet.teid, second);
    peer.send_to(&down(first, at(&ue2), b"here"), local)
        .await
        .unwrap();
    let size = timeout(Duration::from_secs(3), ue2.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"here");
    let stats = data_path.stats();
    assert_eq!(
        (stats.uplink_drops, stats.downlink_drops),
        (0, 0),
        "{stats:?}"
    );
}

/// A TUN carries the tunnels of two endpoints: each uplink packet leaves from
/// the address of its tunnel, and a flow moves between them. Without one of the
/// endpoints, the TUN has no shortcut.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tun_carries_the_tunnels_of_two_base_stations() {
    isolate();
    let data_path = Arc::new(DataPath::new().unwrap());
    let mut stations = base_stations::BaseStations::new(&data_path).await;
    let tun = stations.tun.index();
    let set = {
        let data_path = data_path.clone();
        move |shortcut: &Shortcut| data_path.shortcut(tun, shortcut).unwrap()
    };
    stations.a_flow_moves(&set).await;
    stations.a_flow_moves_under_traffic(set).await;
    let stats = data_path.stats();
    let lost = (
        stats.uplink_drops,
        stats.uplink_discards,
        stats.downlink_drops,
    );
    assert_eq!(lost, (0, 0, 0), "{stats:?}");

    stations.stop_the_secondary_node().await;
    assert!(stations.the_reader_gets_the_uplink().await);
    // A tunnel at an address without an endpoint is refused.
    let error = data_path
        .shortcut(tun, &stations.shortcut(0, 5))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_eq!(
        error.to_string(),
        "the data path has no endpoint 127.0.0.2:2152"
    );
}

/// A short-cut replaced while the threads carry the TUN's uplink: each
/// packet goes as the former short-cut says or as the new one does, never
/// by the filters of one and the tunnels of the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_packet_goes_by_the_former_short_cut_or_the_new_one_never_by_both() {
    isolate();
    let (gnb, _received, data_path, peer) = endpoint_and_peer().await;
    let data_path = Arc::new(data_path);
    let local = gnb.local_addr().unwrap();
    let remote = |teid| RemoteTunnel::new(peer.local_addr().unwrap(), teid);
    let tunnels = vec![
        Tunnel::new(1, remote(0x6101)),
        Tunnel::new(2, remote(0x6102)),
    ];
    let udp = PacketFilter::new(Direction::Uplink).protocol(17);
    let list = |udp_to, udp_qfi, other_to, other_qfi| {
        let uplink = FilterList::new()
            .with(
                udp,
                Target::Tunnel {
                    index: udp_to,
                    qfi: Some(udp_qfi),
                },
            )
            .otherwise(Target::Tunnel {
                index: other_to,
                qfi: Some(other_qfi),
            });
        Shortcut::new(local, tunnels.clone(), uplink)
    };
    // The UDP packets go as (TEID, QFI) (0x6101, 1) by the first and
    // (0x6102, 3) by the second; a mix would give (0x6101, 3) or
    // (0x6102, 1).
    let lists = [list(0, 1, 1, 2), list(1, 3, 0, 4)];
    let tun = data_path.create_tun(ue_tun("oxd1", 1)).unwrap();
    let index = tun.index();
    data_path.shortcut(index, &lists[1]).unwrap();
    // The swaps go on until the packets have gone by both short-cuts, 10 s
    // at most, so that they overlap the traffic.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let swapping = {
        let (data_path, stop) = (data_path.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut turn = 0;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                data_path.shortcut(index, &lists[turn % 2]).unwrap();
                turn += 1;
                std::thread::yield_now();
            }
        })
    };
    let ue = ue_socket(1).await;
    // How many G-PDUs went as each (TEID, QFI).
    let mut seen = std::collections::BTreeMap::new();
    let take = |seen: &mut std::collections::BTreeMap<_, u64>, datagram: &[u8]| {
        let (teid, qfi, ..) = g_pdu(datagram);
        *seen.entry((teid, qfi)).or_insert(0) += 1;
    };
    let mut datagram = vec![0; 2048];
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while seen.len() < 2 && std::time::Instant::now() < deadline {
        for _ in 0..32 {
            ue.send_to(&[5; 64], SERVER).await.unwrap();
        }
        while let Ok(length) = peer.try_recv(&mut datagram) {
            take(&mut seen, &datagram[..length]);
        }
        tokio::task::yield_now().await;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    swapping.join().unwrap();
    while let Ok(Ok(length)) = timeout(Duration::from_millis(100), peer.recv(&mut datagram)).await {
        take(&mut seen, &datagram[..length]);
    }
    let kinds: Vec<(u32, Option<u8>)> = seen.keys().copied().collect();
    assert_eq!(kinds, [(0x6101, Some(1)), (0x6102, Some(3))], "{seen:?}");
    let stats = data_path.stats();
    assert_eq!(stats.uplink_drops, 0, "{stats:?}");
    data_path.remove_tun(index);
}
