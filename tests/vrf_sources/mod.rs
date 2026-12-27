//! Source selection at the TUN whose route Linux chose. Both backends
//! receive the same packets on the same interface.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig, TunPort, Vrf};
use oxirush_gtp_u::{Endpoint, Packet, Payload, RemoteTunnel, ip};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::packet_socket::{capture, captured, inject_as, until};

const FIRST: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const SECOND: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const WAIT: Duration = Duration::from_secs(3);

fn uplink(source: Ipv4Addr, port: u16) -> Vec<u8> {
    let packet = ip::udp(
        SocketAddrV4::new(source, 1234),
        SocketAddrV4::new(SERVER, port),
        b"data",
    )
    .unwrap();
    inject_as(c"oxsrc1", libc::ETH_P_IP, &packet);
    packet
}

async fn at_peer(peer: &UdpSocket, source: Ipv4Addr, port: u16, teid: u32, qfi: Option<u8>) {
    let sent = uplink(source, port);
    let mut buffer = [0; 128];
    let len = timeout(WAIT, peer.recv(&mut buffer))
        .await
        .expect("no G-PDU at the peer")
        .unwrap();
    let received = Packet::decode(&buffer[..len]).unwrap();
    assert_eq!((received.teid, received.qfi()), (teid, qfi));
    assert_eq!(&*received.payload, sent);
}

async fn at_reader(ingress: &TunPort) {
    let sent = uplink(SECOND, 9000);
    let mut buffer = [0; 128];
    let len = timeout(WAIT, ingress.recv(&mut buffer))
        .await
        .expect("no packet at the ingress reader")
        .unwrap();
    assert_eq!(&buffer[..len], sent);
}

pub async fn check(
    gnb: &Endpoint,
    create: impl Fn(TunConfig) -> TunPort,
    assign: impl Fn(u32, u32, Ipv4Addr) -> io::Result<()>,
    shortcut: impl Fn(u32, &Shortcut),
    remove: impl Fn(u32),
) {
    let local = gnb.local_addr().unwrap();
    let peer = UdpSocket::bind("127.0.0.8:2152").await.unwrap();
    let remote = |teid| RemoteTunnel::new(peer.local_addr().unwrap(), teid);
    gnb.install_with_teid(1, 1, 11, remote(21), None, Payload::Ip)
        .unwrap();
    gnb.install_with_teid(1, 2, 12, remote(22), Some(9), Payload::Ip)
        .unwrap();
    let vrf = Vrf::create("oxvrf1", 29100).unwrap();
    let other = Vrf::create("oxvrf2", 29101).unwrap();
    let port = |name, vrf: &Vrf, ip, metric| {
        create(TunConfig::new(
            name,
            Routing::UeVrf {
                vrf: vrf.clone(),
                addresses: Addresses::ipv4(ip),
                metric,
            },
        ))
    };
    let ingress = port("oxsrc1", &vrf, FIRST, 1);
    let owner = port("oxsrc2", &vrf, SECOND, 2);
    let duplicate = port("oxsrc3", &other, SECOND, 1);
    let (a, b, c) = (ingress.index(), owner.index(), duplicate.index());
    assign(a, vrf.table(), FIRST).unwrap();
    assign(b, vrf.table(), SECOND).unwrap();
    assign(c, other.table(), SECOND).unwrap();
    shortcut(a, &Shortcut::one(local, 11, remote(21), None));

    // The address is assigned but its owner has no shortcut yet.
    at_reader(&ingress).await;
    let udp = PacketFilter::new(Direction::Uplink)
        .protocol(17)
        .remote_ports(9000, 9000);
    let rules = FilterList::new()
        .with(
            udp,
            Target::Tunnel {
                index: 0,
                qfi: Some(9),
            },
        )
        .otherwise(Target::Tunnel {
            index: 0,
            qfi: Some(5),
        });
    let second = Shortcut::new(local, vec![Tunnel::new(12, remote(22))], rules);
    shortcut(b, &second);
    at_peer(&peer, FIRST, 9000, 21, None).await;
    at_peer(&peer, SECOND, 9000, 22, Some(9)).await;
    at_peer(&peer, SECOND, 9001, 22, Some(5)).await;

    // An active owner's new address replaces the old one immediately.
    let moved = Ipv4Addr::new(198, 51, 100, 4);
    assign(b, vrf.table(), moved).unwrap();
    at_peer(&peer, SECOND, 9000, 21, None).await;
    at_peer(&peer, moved, 9000, 22, Some(9)).await;
    assign(b, vrf.table(), SECOND).unwrap();

    // Change the registration only. The duplicate now conflicts.
    assign(c, vrf.table(), SECOND).unwrap();
    at_reader(&ingress).await;
    remove(c);
    remove(c);
    assert_eq!(
        assign(c, vrf.table(), SECOND).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    at_peer(&peer, SECOND, 9000, 22, Some(9)).await;

    // A replacement takes effect on the next packet. A rejected
    // assignment leaves the original reader in charge.
    shortcut(b, &Shortcut::one(local, 12, remote(23), Some(7)));
    at_peer(&peer, SECOND, 9000, 23, Some(7)).await;
    assert_eq!(
        assign(b, 0, SECOND).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    at_reader(&ingress).await;
    assign(b, vrf.table(), SECOND).unwrap();
    shortcut(b, &second);

    // The uplink arrived on A, but the downlink stays on B.
    let seen = capture("oxsrc2");
    let down = ip::udp(
        SocketAddrV4::new(SERVER, 9000),
        SocketAddrV4::new(SECOND, 1234),
        b"down",
    )
    .unwrap();
    let wire = Packet::downlink(12, 9, &down[..]).encode().unwrap();
    peer.send_to(&wire, local).await.unwrap();
    let mut arrived = false;
    until(|| {
        arrived |= captured(&seen).contains(&down);
        arrived
    })
    .await;
    assert!(arrived, "downlink on the source owner's TUN");
    remove(b);
    remove(a);
    gnb.remove(1, 1);
    gnb.remove(1, 2);
    for port in [duplicate, owner, ingress] {
        port.close().unwrap();
    }
}
