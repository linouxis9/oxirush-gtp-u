//! Tests of the sessions of a UPF with real network devices. They need
//! `CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON`, and each moves its thread to a new
//! network namespace first. As root:
//! `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo test --features ebpf
//! --test forwarding_linux -- --ignored`.

#![cfg(fast_path)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::Duration;

use oxirush_gtp_u::data_path::DataPath;
use oxirush_gtp_u::ebpf::FastPath;
use oxirush_gtp_u::forwarding::{Action, Forwarding};
use oxirush_gtp_u::shortcut::Shortcut;
use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, TunPort};
use oxirush_gtp_u::{Endpoint, ExtensionHeader, OwnedPacket, Packet, Payload, RemoteTunnel, ip};

mod downlink;
mod packet_socket;

use downlink::{enter, udp6};
use packet_socket::until;

const WAIT: Duration = Duration::from_secs(5);
const UE: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 2);
const UE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x45, 2, 0, 0, 0, 7);
const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const SERVER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);

/// What carries the packets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    Threads,
    Programs,
}

impl By {
    fn data_path(self) -> DataPath {
        let data_path = DataPath::new().unwrap();
        if self == Self::Programs {
            data_path.use_fast_path().unwrap();
        }
        data_path
    }

    /// Checks that the threads carried `most` packets at most, if this is not their
    /// test.
    fn check(self, data_path: &DataPath, most: u64) {
        let stats = data_path.stats().forwarding;
        let by_threads = stats.forwarded - stats.forwarded_by_programs;
        match self {
            Self::Threads => assert_eq!(stats.forwarded_by_programs, 0),
            Self::Programs => assert!(by_threads <= most, "{stats:?}"),
        }
    }
}

/// Runs each test with the threads and with the eBPF programs.
macro_rules! by_both {
    ($($test:ident();)*) => {
        mod by_threads {
            $(
                #[tokio::test]
                #[ignore = "needs CAP_NET_ADMIN"]
                async fn $test() {
                    super::$test(super::By::Threads).await;
                }
            )*
        }

        mod by_programs {
            $(
                #[tokio::test]
                #[ignore = "needs CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON"]
                async fn $test() {
                    super::$test(super::By::Programs).await;
                }
            )*
        }
    };
}

by_both! {
    a_tcp_stream_crosses_a_base_station_and_an_anchor();
    an_ipv6_stream_crosses_a_base_station_and_an_anchor();
    a_tcp_stream_crosses_an_n3_of_ipv6();
    an_ipv6_stream_crosses_an_n3_of_ipv6();
    one_device_serves_all_sessions();
    a_ue_does_not_reach_the_tunnels_of_others();
    a_limit_holds_in_both_directions();
    a_packet_counts_for_both_limits_or_for_none();
    a_bridge_joins_the_taps_of_ethernet_sessions();
    a_tcp_stream_crosses_an_ethernet_session();
}

fn run(command: &str) {
    let mut words = command.split(' ');
    let output = std::process::Command::new(words.next().unwrap())
        .args(words)
        .output()
        .unwrap();
    assert!(output.status.success(), "{command}: {output:?}");
}

/// A network namespace with the servers of N6.
fn isolate() {
    // SAFETY: unshare only changes this thread's namespaces.
    let status = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    run("ip link set lo up");
    run(&format!("ip addr add {SERVER}/32 dev lo"));
    run(&format!("ip addr add {SERVER6}/128 dev lo nodad"));
}

fn n6(data_path: &DataPath) -> TunPort {
    let pools = vec![
        // Host bits do not matter.
        (IpAddr::from([10, 45, 0, 1]), 16),
        ([10, 99, 0, 0].into(), 24),
        ("2001:db8:45::".parse().unwrap(), 48),
    ];
    data_path
        .create_tun(TunConfig::new("oxn6", Routing::Network { pools }))
        .unwrap()
}

fn peer(address: impl std::net::ToSocketAddrs) -> UdpSocket {
    let socket = UdpSocket::bind(address).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket
}

fn receive(peer: &UdpSocket) -> OwnedPacket {
    let mut datagram = [0; 2048];
    let length = peer.recv(&mut datagram).unwrap();
    Packet::decode(&datagram[..length]).unwrap().into_owned()
}

fn nothing_at(peer: &UdpSocket) -> bool {
    peer.set_nonblocking(true).unwrap();
    let nothing = peer.recv(&mut [0; 2048]).is_err();
    peer.set_nonblocking(false).unwrap();
    nothing
}

/// What the tunnels carry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Inner {
    Ipv4,
    Ipv6,
    Ethernet,
}

/// Whether a base station uses the N3 interface of the anchor too, and when it attached
/// its programs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BaseStation {
    None,
    First,
    Last,
}

/// Attaches the programs of a base station to `oxn3a`.
fn base_station() -> (FastPath, TunPort) {
    run("ip addr add 10.98.0.3/24 dev oxn3a");
    let fast_path = FastPath::load().unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4([10, 46, 0, 2].into()),
        table: 29102,
        priority: 15102,
    };
    let tun = TunPort::create(TunConfig::new("oxbs", routing)).unwrap();
    fast_path.add_tun(tun.index()).unwrap();
    let up = RemoteTunnel::new("10.98.0.2:2152".parse().unwrap(), 0x41);
    let shortcut = Shortcut::one("10.98.0.3:2152".parse().unwrap(), 0x31, up, Some(9));
    fast_path.shortcut(tun.index(), &shortcut).unwrap();
    (fast_path, tun)
}

async fn tcp_stream(by: By, outer6: bool, inner: Inner) {
    tcp_stream_beside(by, outer6, inner, BaseStation::None).await;
}

/// A stream of a UE behind a base station of this crate, through the anchor to a
/// server on N6 and back. Linux joins the segments of both directions, and the
/// two data paths cut them into G-PDUs.
async fn tcp_stream_beside(by: By, outer6: bool, inner: Inner, other: BaseStation) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    isolate();
    let ran = downlink::n3_veth("1500");
    let core = std::fs::File::open("/proc/thread-self/ns/net").unwrap();
    run("ip addr add fd98::1/64 dev oxn3a nodad");
    enter(&ran);
    run("ip link set lo up");
    run("ip addr add fd98::2/64 dev oxn3b nodad");
    let (gnb_address, n3_address) = match outer6 {
        false => ("10.98.0.2:2152", "10.98.0.1:2152"),
        true => ("[fd98::2]:2152", "[fd98::1]:2152"),
    };
    let n3: SocketAddr = n3_address.parse().unwrap();

    // The base station.
    let (gnb, _from_gnb) = Endpoint::bind(gnb_address.parse().unwrap()).await.unwrap();
    let ran_path = DataPath::new().unwrap();
    ran_path.add_endpoint(&gnb).unwrap();
    let up = RemoteTunnel::new(n3, 0x11);
    let (payload, routing) = match inner {
        Inner::Ethernet => (Payload::Ethernet, Routing::UeEthernet { vrf: None }),
        _ => {
            let routing = Routing::UePolicy {
                addresses: Addresses::ipv4v6(UE, Ipv6::Address(UE6)),
                table: 29101,
                priority: 15101,
            };
            (Payload::Ip, routing)
        }
    };
    let teid = gnb.install(1, 1, up, Some(9), payload).unwrap();
    let mtu = gnb.tun_mtu(1, 1).unwrap();
    let ue = ran_path
        .create_tun(TunConfig::new("oxue", routing).with_mtu(mtu))
        .unwrap();
    let shortcut = Shortcut::one(gnb.local_addr().unwrap(), teid, up, Some(9));
    ran_path.shortcut(ue.index(), &shortcut).unwrap();
    if inner == Inner::Ethernet {
        run("ip addr add 192.168.77.2/24 dev oxue");
    }

    // The anchor.
    enter(&core);
    let (endpoint, _from_n3) = Endpoint::bind(n3).await.unwrap();
    let data_path = by.data_path();
    data_path.add_endpoint(&endpoint).unwrap();
    let addresses = [(UE.into(), 32), (UE6.into(), 64)];
    let (device, addresses) = match inner {
        Inner::Ethernet => {
            let config = TunConfig::new("oxe1", Routing::UeEthernet { vrf: None }).with_mtu(mtu);
            let tap = data_path.create_tun(config).unwrap();
            run("ip addr add 192.168.77.1/24 dev oxe1");
            (tap, &[][..])
        }
        _ => (n6(&data_path), &addresses[..]),
    };
    let mut _other = (other == BaseStation::First).then(base_station);
    let gnb_end = RemoteTunnel::new(gnb.local_addr().unwrap(), teid);
    let anchor = Forwarding::new()
        .from_tunnel(n3, 0x11, Action::network(&device).counter(1))
        .from_network(
            &device,
            addresses,
            Action::tunnel(n3, gnb_end).qfi(9).counter(2),
        );
    data_path.forward(7, &anchor).unwrap();
    if other == BaseStation::Last {
        _other = Some(base_station());
    }

    let (server, from): (SocketAddr, SocketAddr) = match inner {
        Inner::Ipv4 => ((SERVER, 5001).into(), (UE, 0).into()),
        Inner::Ipv6 => ((SERVER6, 5001).into(), (UE6, 0).into()),
        Inner::Ethernet => (
            ([192, 168, 77, 1], 5001).into(),
            ([192, 168, 77, 2], 0).into(),
        ),
    };
    // The segments that the UE receives fit N3 too.
    let listener = tokio::net::TcpListener::bind(server).await.unwrap();
    let answer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = vec![0; 4 << 20];
        stream.read_exact(&mut data).await.unwrap();
        stream.write_all(&data).await.unwrap();
    });
    enter(&ran);
    let socket = match inner {
        Inner::Ipv6 => tokio::net::TcpSocket::new_v6().unwrap(),
        _ => tokio::net::TcpSocket::new_v4().unwrap(),
    };
    socket.bind(from).unwrap();
    let connected = tokio::time::timeout(WAIT, socket.connect(server)).await;
    let mut stream = connected.unwrap().unwrap();
    let sent: Vec<u8> = (0..4 << 20).map(|i| (i % 251) as u8).collect();
    let mut echoed = vec![0; sent.len()];
    let exchange = async {
        stream.write_all(&sent).await.unwrap();
        stream.read_exact(&mut echoed).await.unwrap();
    };
    (tokio::time::timeout(4 * WAIT, exchange).await).expect("the stream stalled");
    assert!(sent == echoed, "TCP data changed in the tunnel");
    answer.await.unwrap();

    let stats = data_path.stats();
    let forwarding = stats.forwarding;
    // 4 MiB each way, in packets of at most 1,500 octets.
    assert!(forwarding.forwarded > 5_500, "{stats:?}");
    assert_eq!(forwarding.lost, 0, "{stats:?}");
    assert_eq!(
        (forwarding.wrong_address, forwarding.unknown_address),
        (0, 0)
    );
    by.check(&data_path, 20);
    let usage = data_path.end_forward(7).await.unwrap();
    for counter in [1, 2] {
        let volume = usage.counter(counter);
        assert!(
            volume.octets > 4 << 20 && volume.packets > 2_700,
            "{usage:?}"
        );
    }
}

async fn a_tcp_stream_crosses_a_base_station_and_an_anchor(by: By) {
    tcp_stream(by, false, Inner::Ipv4).await;
}

async fn an_ipv6_stream_crosses_a_base_station_and_an_anchor(by: By) {
    tcp_stream(by, false, Inner::Ipv6).await;
}

async fn a_tcp_stream_crosses_an_ethernet_session(by: By) {
    tcp_stream(by, false, Inner::Ethernet).await;
}

async fn a_tcp_stream_crosses_an_n3_of_ipv6(by: By) {
    tcp_stream(by, true, Inner::Ipv4).await;
}

async fn an_ipv6_stream_crosses_an_n3_of_ipv6(by: By) {
    tcp_stream(by, true, Inner::Ipv6).await;
}

#[tokio::test]
#[ignore = "needs CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON"]
async fn the_programs_of_a_base_station_share_n3() {
    tcp_stream_beside(By::Programs, false, Inner::Ipv4, BaseStation::First).await;
}

#[tokio::test]
#[ignore = "needs CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON"]
async fn the_programs_of_a_later_base_station_share_n3() {
    tcp_stream_beside(By::Programs, false, Inner::Ipv4, BaseStation::Last).await;
}

/// Two UPFs of one host have their programs at the same interface. The second one has a
/// second link: a tunnel of it gets merged datagrams there, and then one alone at the
/// shared interface, where the programs of the first one run before its own.
#[tokio::test]
#[ignore = "needs CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON"]
async fn the_programs_of_two_data_paths_share_n3() {
    isolate();
    let ran = downlink::n3_veth("1500");
    // SAFETY: gettid has no preconditions.
    let here = unsafe { libc::gettid() };
    let peers = std::thread::spawn(move || {
        enter(&ran);
        run(&format!(
            "ip link add oxn3d type veth peer name oxn3c netns {here}"
        ));
        run("ip addr add 10.97.0.2/24 dev oxn3d");
        run("ip link set oxn3d up");
        run("ip rule add from 10.97.0.2 table 97");
        run("ip route add default dev oxn3d table 97");
        [peer("10.98.0.2:2152"), peer("10.97.0.2:2152")]
    });
    let [on_a, on_b] = peers.join().unwrap();
    run("ip addr add 10.97.0.1/24 dev oxn3c");
    run("ip link set oxn3c up");
    run("ip addr add 10.98.0.3/24 dev oxn3a");

    let mut upfs = Vec::new();
    for (n3, peers) in [
        ("10.98.0.3:2152", &[&on_a][..]),
        ("10.98.0.1:2152", &[&on_a, &on_b]),
    ] {
        let n3: SocketAddr = n3.parse().unwrap();
        let (endpoint, _from_n3) = Endpoint::bind(n3).await.unwrap();
        let data_path = By::Programs.data_path();
        data_path.add_endpoint(&endpoint).unwrap();
        for (teid, peer) in (0x11..).zip(peers) {
            let back = RemoteTunnel::new(peer.local_addr().unwrap(), 0x21);
            let relay = Forwarding::new().from_tunnel(n3, teid, Action::tunnel(n3, back));
            data_path.forward(teid.into(), &relay).unwrap();
        }
        upfs.push((data_path, endpoint));
    }
    let n3: SocketAddr = "10.98.0.1:2152".parse().unwrap();
    let g_pdu = Packet::g_pdu(0x11, vec![7; 100]).encode().unwrap();
    let size = g_pdu.len() as libc::c_int;
    // SAFETY: an int and its length.
    let status = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&on_b),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            (&raw const size).cast(),
            size_of_val(&size) as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    on_b.send_to(&g_pdu.repeat(4), n3).unwrap();
    for _ in 0..4 {
        assert_eq!(receive(&on_a).teid, 0x21);
    }
    let received = || {
        let devices = std::fs::read_to_string("/proc/thread-self/net/dev").unwrap();
        let packets = devices.lines().skip(2).map(|line| {
            let packets = line.split_whitespace().nth(2);
            packets.unwrap().parse::<u64>().unwrap()
        });
        packets.sum::<u64>()
    };
    let before = received();
    on_a.send_to(&g_pdu, n3).unwrap();
    assert_eq!(receive(&on_a).teid, 0x21);
    // At N3, once through the stage, at N3 again.
    let packets = received() - before;
    assert!(packets < 10, "one datagram arrived {packets} times");
    By::Programs.check(&upfs[1].0, 0);
}

struct Anchor {
    data_path: DataPath,
    n3: SocketAddr,
    n6: TunPort,
    _endpoint: Endpoint,
}

impl Anchor {
    async fn new(by: By) -> Self {
        Self::at(by, Ipv4Addr::LOCALHOST).await
    }

    async fn at(by: By, n3: Ipv4Addr) -> Self {
        isolate();
        let (endpoint, _) = Endpoint::bind((n3, 2152).into()).await.unwrap();
        let data_path = by.data_path();
        data_path.add_endpoint(&endpoint).unwrap();
        Self {
            n3: endpoint.local_addr().unwrap(),
            n6: n6(&data_path),
            data_path,
            _endpoint: endpoint,
        }
    }
}

/// Sends back what the servers get.
fn echo(address: impl std::net::ToSocketAddrs) {
    let server = UdpSocket::bind(address).unwrap();
    std::thread::spawn(move || {
        let mut data = [0; 2048];
        while let Ok((length, from)) = server.recv_from(&mut data) {
            server.send_to(&data[..length], from).unwrap();
        }
    });
}

/// The sessions share one device. Each gets the packets for its address, its
/// prefix and the network behind it.
async fn one_device_serves_all_sessions(by: By) {
    let anchor = Anchor::new(by).await;
    let (n3, n6) = (anchor.n3, &anchor.n6);
    echo((SERVER, 9000));
    echo((SERVER6, 9000));
    let gnb = peer("127.0.0.9:2152");
    let gnb_address = gnb.local_addr().unwrap();
    let address = |number: u32| Ipv4Addr::from(0x0a2d_0000 + number);
    let prefix = |number: u16, host| Ipv6Addr::new(0x2001, 0xdb8, 0x45, number, 0, 0, 0, host);
    for number in 1..=100_u16 {
        let addresses = [
            (address(number.into()).into(), 32),
            (prefix(number, 0).into(), 64),
        ];
        // The first has the network behind it.
        let addresses = match number {
            1 => [&addresses[..], &[([10, 99, 0, 0].into(), 24)]].concat(),
            _ => addresses.to_vec(),
        };
        let down = RemoteTunnel::new(gnb_address, 0x2000 + u32::from(number));
        let session = Forwarding::new()
            .from_tunnel(n3, 0x1000 + u32::from(number), Action::network(n6))
            .from_network(n6, &addresses, Action::tunnel(n3, down).qfi(9));
        anchor.data_path.forward(number.into(), &session).unwrap();
    }
    let server = SocketAddrV4::new(SERVER, 9000);
    let server6 = SocketAddrV6::new(SERVER6, 9000, 0, 0);
    let ask = |number: u16, packet: Vec<u8>| {
        let g_pdu = Packet::uplink(0x1000 + u32::from(number), 9, packet);
        gnb.send_to(&g_pdu.encode().unwrap(), n3).unwrap();
    };
    for number in 1..=100_u16 {
        let ue = SocketAddrV4::new(address(number.into()), 4000);
        ask(number, ip::udp(ue, server, b"from the UE").unwrap());
        let answer = receive(&gnb);
        assert_eq!(answer.teid, 0x2000 + u32::from(number));
        assert_eq!(answer.qfi(), Some(9));
        let (from, to, data) = ip::parse_udp(&answer.payload).unwrap();
        assert_eq!((from, to, data), (server, ue, &b"from the UE"[..]));

        let ue = SocketAddrV6::new(prefix(number, number), 4000, 0, 0);
        ask(number, udp6(ue, server6, b"from the UE"));
        let answer = receive(&gnb);
        assert_eq!(answer.teid, 0x2000 + u32::from(number));
        assert_eq!(answer.payload[8..24], SERVER6.octets());
        assert_eq!(answer.payload[24..40], ue.ip().octets());
    }
    let behind = SocketAddrV4::new([10, 99, 0, 77].into(), 4000);
    ask(1, ip::udp(behind, server, b"x").unwrap());
    let answer = receive(&gnb);
    assert_eq!(answer.teid, 0x2001);
    assert_eq!(ip::parse_udp(&answer.payload).unwrap().1, behind);
    let stats = || anchor.data_path.stats().forwarding;
    // A thread counts its packets after they are sent.
    until(|| stats().forwarded == 402).await;
    let before = stats();
    assert_eq!(before.forwarded, 402);
    by.check(&anchor.data_path, 0);

    // The address of another session.
    ask(2, ip::udp(behind, server, b"x").unwrap());
    // An address of the pool that no session has.
    let nobody = UdpSocket::bind((SERVER, 0)).unwrap();
    nobody.send_to(b"x", (address(5000), 1)).unwrap();
    until(|| stats().wrong_address == 1 && stats().unknown_address == 1).await;
    assert_eq!((stats().wrong_address, stats().unknown_address), (1, 1));
    assert_eq!(stats().forwarded, before.forwarded);
    assert!(nothing_at(&gnb));

    // The sessions go with their device.
    let index = n6.index();
    anchor.data_path.remove_tun(index);
    ask(1, ip::udp(behind, server, b"x").unwrap());
    until(|| stats().lost == 1).await;
    assert_eq!(stats().lost, 1);
}

/// A UE sends a G-PDU of another session to the UPF itself, in a packet to N6.
async fn a_ue_does_not_reach_the_tunnels_of_others(by: By) {
    let anchor = Anchor::at(by, SERVER).await;
    let (n3, n6) = (anchor.n3, &anchor.n6);
    let gnb = peer("127.0.0.9:2152");
    let server = peer((SERVER, 9000));
    let other = Ipv4Addr::new(10, 45, 0, 3);
    for (session, address) in [(1, UE), (2, other)] {
        let down = RemoteTunnel::new(gnb.local_addr().unwrap(), 0x20 + session);
        let rules = Forwarding::new()
            .from_tunnel(n3, 0x10 + session, Action::network(n6).counter(1))
            .from_network(n6, &[(address.into(), 32)], Action::tunnel(n3, down));
        anchor.data_path.forward(session.into(), &rules).unwrap();
    }
    let g_pdu = |teid, from: SocketAddrV4, to: SocketAddrV4, data: &[u8]| {
        let packet = ip::udp(from, to, data).unwrap();
        Packet::g_pdu(teid, packet).encode().unwrap()
    };
    let to_server = SocketAddrV4::new(SERVER, 9000);
    let inner = g_pdu(0x12, SocketAddrV4::new(other, 4000), to_server, b"x");
    let to_upf = SocketAddrV4::new(SERVER, 2152);
    let sent = g_pdu(0x11, SocketAddrV4::new(UE, 2152), to_upf, &inner);
    gnb.send_to(&sent, n3).unwrap();
    let stats = || anchor.data_path.stats().forwarding;
    until(|| stats().wrong_address == 1).await;
    assert_eq!((stats().wrong_address, stats().forwarded), (1, 0));
    assert!(nothing_at(&server));
}

/// Linux has the routes of the pools, and sends nothing on its own.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn the_network_side_has_the_routes_of_its_pools() {
    // SAFETY: unshare only changes this thread's namespaces.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let output = |command: &str| {
        let mut words = command.split(' ');
        let command = std::process::Command::new(words.next().unwrap())
            .args(words)
            .output();
        String::from_utf8(command.unwrap().stdout).unwrap()
    };
    let data_path = DataPath::new().unwrap();
    let port = n6(&data_path);
    let routes = output("ip route show dev oxn6");
    assert!(routes.contains("10.45.0.0/16"), "{routes}");
    assert!(routes.contains("10.99.0.0/24"), "{routes}");
    let routes = output("ip -6 route show dev oxn6");
    assert!(routes.contains("2001:db8:45::/48"), "{routes}");
    assert_eq!(output("ip -6 addr show dev oxn6"), "");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(data_path.stats().forwarding.unknown_address, 0);
    data_path.remove_tun(port.index());

    let refused = |pools| {
        let config = TunConfig::new("oxn6", Routing::Network { pools });
        data_path.create_tun(config).unwrap_err().to_string()
    };
    assert!(refused(vec![]).contains("missing pool"));
    let long = refused(vec![([10, 0, 0, 0].into(), 33)]);
    assert!(long.contains("invalid pool 10.0.0.0/33"), "{long}");
}

/// The G-PDU of the longest packet of N6 fits N3.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn the_packets_of_n6_go_without_fragments() {
    isolate();
    let ran = downlink::n3_veth("1500");
    run("ip addr add fd98::1/64 dev oxn3a nodad");
    let core = std::fs::File::open("/proc/thread-self/ns/net").unwrap();
    enter(&ran);
    run("ip addr add fd98::2/64 dev oxn3b nodad");
    let gnb = peer("[fd98::2]:2152");
    enter(&core);
    let n3: SocketAddr = "[fd98::1]:2152".parse().unwrap();
    let (endpoint, _from_n3) = Endpoint::bind(n3).await.unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&endpoint).unwrap();
    let n6 = n6(&data_path);
    let down = RemoteTunnel::new(gnb.local_addr().unwrap(), 0x21);
    let way = Action::tunnel(n3, down).qfi(9);
    let session = Forwarding::new().from_network(&n6, &[(UE.into(), 32)], way);
    data_path.forward(1, &session).unwrap();
    let link = std::process::Command::new("ip")
        .args(["link", "show", "dev", "oxn6"])
        .output();
    let link = String::from_utf8(link.unwrap().stdout).unwrap();
    let mtu = link.split(' ').skip_while(|word| *word != "mtu").nth(1);
    let mtu: usize = mtu.unwrap().parse().unwrap();
    let server = UdpSocket::bind((SERVER, 9000)).unwrap();
    server.send_to(&vec![7; mtu - 28], (UE, 4000)).unwrap();
    assert_eq!(receive(&gnb).payload.len(), mtu);
    let counters = std::fs::read_to_string("/proc/thread-self/net/snmp6").unwrap();
    let created = (counters.lines()).find(|line| line.starts_with("Ip6FragCreates"));
    assert_eq!(created.unwrap().split_whitespace().nth(1), Some("0"));
}

/// A limit of the session drops what exceeds it, in each direction and over all
/// threads.
async fn a_limit_holds_in_both_directions(by: By) {
    let anchor = Anchor::new(by).await;
    let (n3, n6) = (anchor.n3, &anchor.n6);
    let gnb = peer("127.0.0.9:2152");
    let down = RemoteTunnel::new(gnb.local_addr().unwrap(), 0x21);
    // The first packets that pass have 15,000 octets, and one packet more.
    let session = Forwarding::new()
        .limit(1, 80_000)
        .limit(2, 80_000)
        .from_tunnel(n3, 0x11, Action::network(n6).limit(1).counter(1))
        .from_network(
            n6,
            &[(UE.into(), 32)],
            Action::tunnel(n3, down).limit(2).counter(2),
        );
    anchor.data_path.forward(1, &session).unwrap();
    let server = peer((SERVER, 9000));
    for index in 0..100_u16 {
        let ue = SocketAddrV4::new(UE, 4000 + index);
        let packet = ip::udp(ue, SocketAddrV4::new(SERVER, 9000), &[7; 972]).unwrap();
        assert_eq!(packet.len(), 1000);
        let g_pdu = Packet::g_pdu(0x11, packet).encode().unwrap();
        gnb.send_to(&g_pdu, n3).unwrap();
        server.send_to(&[7; 972], ue).unwrap();
    }
    let stats = || anchor.data_path.stats().forwarding;
    until(|| stats().forwarded + stats().limited == 200).await;
    let usage = anchor.data_path.usage(1).unwrap();
    for (counter, receiver) in [(1, &server), (2, &gnb)] {
        let packets = usage.counter(counter).packets;
        // In 100 ms, one more packet passes.
        assert!((16..=20).contains(&packets), "{usage:?}");
        for _ in 0..packets {
            receiver.recv(&mut [0; 2048]).unwrap();
        }
        assert!(nothing_at(receiver));
    }
    by.check(&anchor.data_path, 0);
    // Threads carry a G-PDU with such a header, by the same limit: one packet passes in
    // 100 ms.
    let before = stats().limited;
    let (ue, to) = (SocketAddrV4::new(UE, 4000), SocketAddrV4::new(SERVER, 9000));
    let packet = ip::udp(ue, to, &[7; 972]).unwrap();
    let mut g_pdu = Packet::g_pdu(0x11, packet);
    g_pdu.extension_headers = vec![ExtensionHeader::ServiceClassIndicator(1)].into();
    for _ in 0..10 {
        gnb.send_to(&g_pdu.encode().unwrap(), n3).unwrap();
    }
    until(|| stats().forwarded + stats().limited == 210).await;
    assert!(stats().limited - before >= 5, "{:?}", stats());
}

/// The UE has a limit of its own for the uplink, and one for both directions.
async fn a_packet_counts_for_both_limits_or_for_none(by: By) {
    let anchor = Anchor::new(by).await;
    let (n3, n6) = (anchor.n3, &anchor.n6);
    let gnb = peer("127.0.0.9:2152");
    let down = RemoteTunnel::new(gnb.local_addr().unwrap(), 0x21);
    // At once, 31 packets of 1,000 octets pass the first one, and 16 the second one.
    let session = Forwarding::new()
        .limit(1, 2_400_000)
        .limit(2, 80_000)
        .from_tunnel(n3, 0x11, Action::network(n6).limit(1).limit(2))
        .from_network(
            n6,
            &[(UE.into(), 32)],
            Action::tunnel(n3, down).limit(1).counter(2),
        );
    anchor.data_path.forward(1, &session).unwrap();
    let server = peer((SERVER, 9000));
    let ue = SocketAddrV4::new(UE, 4000);
    let packet = ip::udp(ue, SocketAddrV4::new(SERVER, 9000), &[7; 972]).unwrap();
    let g_pdu = Packet::g_pdu(0x11, packet).encode().unwrap();
    let stats = || anchor.data_path.stats().forwarding;
    for _ in 0..100 {
        gnb.send_to(&g_pdu, n3).unwrap();
    }
    until(|| stats().forwarded + stats().limited == 100).await;
    assert!((16..=20).contains(&stats().forwarded), "{:?}", stats());
    let limited = stats().limited;
    for _ in 0..12 {
        server.send_to(&[7; 972], ue).unwrap();
    }
    until(|| anchor.data_path.usage(1).unwrap().counter(2).packets == 12).await;
    assert_eq!(stats().limited, limited);
    by.check(&anchor.data_path, 0);
}

/// The TAPs of three Ethernet sessions in one bridge, which learns their
/// addresses (TS 23.501 §5.8.2.5.3).
async fn a_bridge_joins_the_taps_of_ethernet_sessions(by: By) {
    let anchor = Anchor::new(by).await;
    let n3 = anchor.n3;
    run("ip link add oxbr type bridge stp_state 0 forward_delay 0 mcast_snooping 0");
    run("sysctl -qw net.ipv6.conf.oxbr.disable_ipv6=1");
    run("ip link set oxbr up");
    let mut taps = Vec::new();
    let gnbs = [
        peer("127.0.0.9:2152"),
        peer("127.0.0.10:2152"),
        peer("127.0.0.11:2152"),
    ];
    for (number, gnb) in (1..).zip(&gnbs) {
        let routing = Routing::UeEthernet { vrf: None };
        let config = TunConfig::new(format!("oxe{number}"), routing);
        let tap = anchor.data_path.create_tun(config).unwrap();
        run(&format!("ip link set oxe{number} master oxbr"));
        let down = RemoteTunnel::new(gnb.local_addr().unwrap(), 0x20 + number);
        let session = Forwarding::new()
            .from_tunnel(n3, 0x10 + number, Action::network(&tap).counter(1))
            .from_network(&tap, &[], Action::tunnel(n3, down).qfi(1).counter(2));
        anchor.data_path.forward(number.into(), &session).unwrap();
        taps.push(tap);
    }
    // The bridge listens on a new port only after its state changed.
    tokio::time::sleep(Duration::from_millis(500)).await;
    for gnb in &gnbs {
        while !nothing_at(gnb) {}
    }
    let mac = |ue: u8| [2, 0, 0, 0, 0, ue];
    let frame = |to: [u8; 6], from: [u8; 6], data: u8| {
        let mut frame = [&to[..], &from[..], &[0x88, 0xb5]].concat();
        frame.resize(60, data);
        frame
    };
    let send = |ue: usize, frame: &[u8]| {
        let g_pdu = Packet::uplink(0x11 + ue as u32, 1, frame.to_vec());
        gnbs[ue].send_to(&g_pdu.encode().unwrap(), n3).unwrap();
    };
    let expect = |ue: usize, frame: &[u8]| {
        let teid = 0x21 + ue as u32;
        assert_eq!(
            receive(&gnbs[ue]),
            Packet::downlink(teid, 1, frame.to_vec())
        );
    };
    // A broadcast goes to all others.
    let who = frame([0xff; 6], mac(1), 1);
    send(0, &who);
    expect(1, &who);
    expect(2, &who);
    // The bridge has learnt the first address, and learns the second.
    let answer = frame(mac(1), mac(2), 2);
    send(1, &answer);
    expect(0, &answer);
    let more = frame(mac(2), mac(1), 3);
    send(0, &more);
    expect(1, &more);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(gnbs.iter().all(nothing_at));
    let usage = anchor.data_path.usage(1).unwrap();
    assert_eq!(
        (usage.counter(1).packets, usage.counter(1).octets),
        (2, 120)
    );
    by.check(&anchor.data_path, 0);
}
