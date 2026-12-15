//! Tests of the userspace data path. They need `CAP_NET_ADMIN`, and each
//! moves its thread to a new network namespace first. As root:
//! `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo test --features
//! tun --test data_path_linux -- --ignored`.

#![cfg(target_os = "linux")]

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use oxirush_gtp_u::data_path::DataPath;
use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, Packet, RemoteTunnel, ip};
use tokio::net::UdpSocket;
use tokio::time::timeout;

mod downlink;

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
    let teid = gnb.install(1, 1, remote, Some(9)).unwrap();
    upf.set_session(Session::new(remote.teid, teid, local, 9))
        .unwrap();
    let tun = data_path.create_tun(ue_tun("oxd1", 1)).unwrap();
    let error = data_path
        .shortcut(tun.index() + 1000, local, teid, remote, Some(9))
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
        .shortcut(tun.index(), local, teid, remote, Some(9))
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
    let stats = data_path.stats();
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
    let teid = gnb.install(1, 1, remote, Some(9)).unwrap();
    let other = gnb.install(2, 1, remote, Some(9)).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(downlink::UE),
        table: 29100,
        priority: 15100,
    };
    let tun = data_path
        .create_tun(TunConfig::new("oxu1", routing))
        .unwrap();
    data_path
        .shortcut(tun.index(), local, teid, remote, Some(9))
        .unwrap();

    for (what, packet) in downlink::left(teid, other) {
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
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(received.try_recv().is_err());
    assert_eq!(data_path.stats().downlink_packets, count);
}
