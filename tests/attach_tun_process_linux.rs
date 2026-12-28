//! The threads and the descriptors that the TUNs of `Endpoint::attach_tun`
//! take of the process, which each test has for itself. They need root:
//! `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo test --features
//! tun --test attach_tun_process_linux -- --ignored`.

#![cfg(target_os = "linux")]

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use oxirush_gtp_u::tun::{self, Addresses, Routing, TunConfig};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, Packet, Payload, RemoteTunnel, ip};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const SECOND: Duration = Duration::from_secs(1);
const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);

/// The threads of the process that carry TUNs.
fn threads() -> usize {
    let tasks = std::fs::read_dir("/proc/self/task").unwrap();
    let name = |task: io::Result<std::fs::DirEntry>| {
        std::fs::read_to_string(task.ok()?.path().join("comm")).ok()
    };
    (tasks.filter_map(name))
        .filter(|name| name.starts_with("gtp-u data"))
        .count()
}

/// Wait until the threads that carry TUNs and the TUNs are gone.
async fn gone() {
    for _ in 0..100 {
        if threads() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(threads(), 0);
    assert_eq!(tun::wait_removed(3 * SECOND), 0);
}

/// Take the turn of one test, once what the test before had is gone: they
/// count what the process has.
async fn turn() -> tokio::sync::MutexGuard<'static, ()> {
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let turn = ONE.lock().await;
    gone().await;
    turn
}

fn isolate() {
    // SAFETY: unshare only changes this thread's namespaces.
    let status = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    let up = std::process::Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status();
    assert!(up.unwrap().success());
}

/// Give the process a limit of `files` open files.
fn most_files(files: libc::rlim_t) {
    let limit = libc::rlimit {
        rlim_cur: files,
        rlim_max: files,
    };
    // SAFETY: a limit that outlives the call.
    let status = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
}

/// Whether another socket of this user can share `address` (`SO_REUSEPORT`).
fn shared(address: SocketAddr) -> bool {
    let SocketAddr::V4(address) = address else {
        panic!("{address}")
    };
    // SAFETY: a new descriptor, closed below, and values that outlive the
    // calls.
    unsafe {
        let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        let on: libc::c_int = 1;
        let size = size_of::<libc::c_int>() as libc::socklen_t;
        libc::setsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            (&raw const on).cast(),
            size,
        );
        let mut name: libc::sockaddr_in = std::mem::zeroed();
        name.sin_family = libc::AF_INET as u16;
        name.sin_port = address.port().to_be();
        name.sin_addr.s_addr = u32::from(*address.ip()).to_be();
        let size = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let bound = libc::bind(socket, (&raw const name).cast(), size) == 0;
        libc::close(socket);
        bound
    }
}

fn ue(number: u16) -> Ipv4Addr {
    let [high, low] = number.to_be_bytes();
    Ipv4Addr::new(198, 18, high, low)
}

fn ue_tun(number: u16) -> TunConfig {
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(ue(number)),
        table: 29000 + u32::from(number),
        priority: 15000 + u32::from(number),
    };
    TunConfig::new(format!("oxu{number}"), routing)
}

/// Whether the TUN of UE `number` carries a datagram each way.
async fn both_ways(gnb: &Endpoint, peer: &UdpSocket, number: u16) {
    flow(gnb, peer, number, 4000).await;
}

// The same, for the UDP port `port` of the UE.
async fn flow(gnb: &Endpoint, peer: &UdpSocket, number: u16, port: u16) {
    let application = UdpSocket::bind((ue(number), port)).await.unwrap();
    application.send_to(b"up", SERVER).await.unwrap();
    let mut buffer = [0; 2048];
    let received = timeout(3 * SECOND, peer.recv_from(&mut buffer)).await;
    let (size, from) = received.expect("no uplink").unwrap();
    assert_eq!(from, gnb.local_addr().unwrap());
    let g_pdu = Packet::decode(&buffer[..size]).unwrap();
    assert_eq!(g_pdu.teid, u32::from(number));
    let teid = gnb.local_teid(u32::from(number), 1).unwrap();
    let packet = ip::udp(SERVER, SocketAddrV4::new(ue(number), port), b"down").unwrap();
    let g_pdu = Packet::g_pdu(teid, packet).encode().unwrap();
    peer.send_to(&g_pdu, from).await.unwrap();
    let received = timeout(3 * SECOND, application.recv(&mut buffer)).await;
    assert_eq!(received.expect("no downlink").unwrap(), 4);
}

#[tokio::test]
#[ignore = "needs root"]
async fn the_tuns_take_no_more_of_the_process_than_they_need() {
    let _turn = turn().await;
    isolate();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let to = peer.local_addr().unwrap();
    let bind = async |address: &str| {
        let bound = Endpoint::bind(address.parse().unwrap()).await;
        bound.unwrap().0
    };
    let attach = |gnb: &Endpoint, number: u16| {
        let remote = RemoteTunnel::new(to, number.into());
        gnb.install(number.into(), 1, remote, None, Payload::Ip)
            .unwrap();
        gnb.attach_tun(number.into(), 1, ue_tun(number)).unwrap();
    };

    // An endpoint without a TUN has no thread, and its address is its own.
    let gnb = bind("127.0.0.1:0").await;
    let local = gnb.local_addr().unwrap();
    assert_eq!(threads(), 0);
    assert!(!shared(local));

    // The first TUN starts the threads, which every endpoint shares.
    attach(&gnb, 1);
    let started = threads();
    assert!((1..=8).contains(&started), "{started}");
    assert!(shared(local));
    let other = bind("127.0.0.2:0").await;
    attach(&other, 2);
    assert_eq!(threads(), started);
    both_ways(&gnb, &peer, 1).await;
    both_ways(&other, &peer, 2).await;

    // They end with the last endpoint that had a TUN.
    drop(gnb);
    both_ways(&other, &peer, 2).await;
    assert_eq!(threads(), started);
    drop(other);
    gone().await;

    // 200 TUNs fit in the limit of open files that most processes have.
    most_files(1024);
    let gnb = bind("127.0.0.3:0").await;
    for number in 1..=200 {
        attach(&gnb, number);
    }
    for number in [1, 100, 200] {
        both_ways(&gnb, &peer, number).await;
    }
    // A TUN that goes gives its descriptors back to the next.
    for number in 1..=200 {
        gnb.remove(number, 1);
    }
    tun::wait_removed(3 * SECOND);
    for number in 1..=200 {
        attach(&gnb, number);
    }
    both_ways(&gnb, &peer, 200).await;
}

/// 150 endpoints with a TUN each fit in the limit of open files that most
/// processes have: the first take a socket and a queue for each thread, and
/// the others one of each, with which every thread carries both ways.
#[tokio::test]
#[ignore = "needs root"]
async fn many_endpoints_with_a_tun_each_fit_in_the_limit_of_files() {
    let _turn = turn().await;
    isolate();
    most_files(1024);
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let to = peer.local_addr().unwrap();
    let mut endpoints = Vec::new();
    for number in 1..=150u16 {
        let address = SocketAddr::from((Ipv4Addr::new(127, 1, 0, number as u8), 0));
        let (gnb, received) = Endpoint::bind(address).await.unwrap();
        let remote = RemoteTunnel::new(to, number.into());
        gnb.install(number.into(), 1, remote, None, Payload::Ip)
            .unwrap();
        if let Err(error) = gnb.attach_tun(number.into(), 1, ue_tun(number)) {
            panic!("endpoint {number}: {error}");
        }
        endpoints.push((gnb, received));
    }
    // Eight in a row, so that each thread is the one that reads.
    for number in (1..=2).chain(143..=150) {
        both_ways(&endpoints[usize::from(number) - 1].0, &peer, number).await;
    }
    drop(endpoints);
    tun::wait_removed(3 * SECOND);
}

/// Also with a TUN, whose tasks and threads use the socket too. A process that
/// another test starts would hold the socket for a moment, before its `exec`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn an_address_is_free_once_an_endpoint_was_shut_down_and_dropped() {
    let _turn = turn().await;
    isolate();
    let address = "127.0.0.1:2152".parse().unwrap();
    let peer = "127.0.0.8:2152".parse().unwrap();
    for round in 0..20 {
        let bound = Endpoint::bind(address).await;
        let (gnb, _received) = bound.unwrap_or_else(|error| panic!("round {round}: {error}"));
        let remote = RemoteTunnel::new(peer, 0x1001);
        gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
        gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
        gnb.shutdown().await.unwrap();
    }
}

/// The task of its TUN has the socket too. Few of the rounds fail without the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn an_address_is_free_once_a_test_upf_was_shut_down_and_dropped() {
    let _turn = turn().await;
    isolate();
    let address = "127.0.0.8:2152".parse().unwrap();
    for round in 0..300 {
        let bound = UpfSimulator::bind(address).await;
        let (upf, _observed) = bound.unwrap_or_else(|error| panic!("round {round}: {error}"));
        let gnb = "127.0.0.1:2152".parse().unwrap();
        upf.set_session(Session::new(1, RemoteTunnel::new(gnb, 1), 9))
            .unwrap();
        let routing = Routing::Upf { ue_address: ue(1) };
        upf.attach_tun(1, TunConfig::new("oxu1", routing)).unwrap();
        upf.shutdown().await.unwrap();
    }
}

/// The times that the threads which carry TUNs woke up.
#[cfg(fast_path)]
fn wakes() -> u64 {
    let tasks = std::fs::read_dir("/proc/self/task").unwrap();
    let status =
        tasks.filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("status")).ok());
    (status.filter(|status| status.starts_with("Name:\tgtp-u data")))
        .map(|status| {
            let line = (status.lines())
                .find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
                .unwrap();
            line.trim().parse::<u64>().unwrap()
        })
        .sum()
}

/// The threads sleep while a fast path carries the packets of their TUN,
/// and carry them again when it goes.
#[cfg(fast_path)]
#[tokio::test]
#[ignore = "needs root"]
async fn the_threads_sleep_while_a_fast_path_carries_their_tun() {
    use oxirush_gtp_u::ebpf::FastPath;
    use oxirush_gtp_u::shortcut::Shortcut;
    const PACKETS: u64 = 2000;
    let _turn = turn().await;
    isolate();
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let local = gnb.local_addr().unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 1);
    let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
    let tun = gnb.attach_tun(1, 1, ue_tun(1)).unwrap();
    both_ways(&gnb, &peer, 1).await;
    // Alone, they sleep.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = wakes();
    tokio::time::sleep(SECOND).await;
    let idle = wakes() - before;

    let fast_path = FastPath::load().unwrap();
    fast_path.add_tun(tun).unwrap();
    let shortcut = Shortcut::one(local, teid, remote, None);
    fast_path.shortcut(tun, &shortcut).unwrap();
    let application = UdpSocket::bind((ue(1), 0)).await.unwrap();
    let to = application.local_addr().unwrap();
    let SocketAddr::V4(to) = to else {
        panic!("{to}")
    };
    let packet = ip::udp(SERVER, to, b"down").unwrap();
    let g_pdu = Packet::g_pdu(teid, packet).encode().unwrap();
    let round_trip = async || {
        let mut buffer = [0; 2048];
        application.send_to(b"up", SERVER).await.unwrap();
        let received = timeout(3 * SECOND, peer.recv(&mut buffer)).await;
        received.expect("no uplink").unwrap();
        peer.send_to(&g_pdu, local).await.unwrap();
        let received = timeout(3 * SECOND, application.recv(&mut buffer)).await;
        received.expect("no downlink").unwrap();
    };
    // Until the programs are attached.
    for _ in 0..1000 {
        let stats = fast_path.stats().unwrap();
        if stats.uplink_packets > 0 && stats.downlink_packets > 0 {
            break;
        }
        round_trip().await;
    }
    let (carried, before) = (fast_path.stats().unwrap(), wakes());
    for _ in 0..PACKETS {
        round_trip().await;
    }
    let (stats, woke) = (fast_path.stats().unwrap(), wakes() - before);
    println!("{idle} wakes in a second of nothing, {woke} for {PACKETS} round trips");
    assert_eq!(stats.uplink_packets - carried.uplink_packets, PACKETS);
    assert_eq!(stats.downlink_packets - carried.downlink_packets, PACKETS);
    // Linux's own packets into the TUN apart.
    assert!(idle < 20 && woke < 20, "{idle} and {woke}");
    drop(fast_path);
    both_ways(&gnb, &peer, 1).await;
}

// The number of UDP sockets with the port of `gnb`.
fn sockets(gnb: &Endpoint) -> usize {
    let port = format!(":{:04X} ", gnb.local_addr().unwrap().port());
    let sockets = std::fs::read_to_string("/proc/thread-self/net/udp").unwrap();
    sockets.lines().filter(|line| line.contains(&port)).count()
}

// The threads share one socket of an endpoint, because the process may open few
// files. Another thread carries each TUN. The last TUN is made when more files
// can be opened again, so it has a queue for each thread.
#[tokio::test]
#[ignore = "needs root"]
async fn one_socket_serves_every_thread() {
    let _turn = turn().await;
    isolate();
    most_files(256);
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let remote = |number: u16| RemoteTunnel::new(peer.local_addr().unwrap(), number.into());
    let attach = |gnb: &Endpoint, number: u16| {
        (gnb.install(number.into(), 1, remote(number), None, Payload::Ip)).unwrap();
        gnb.attach_tun(number.into(), 1, ue_tun(number)).unwrap();
    };
    let bind = async |number: u8| {
        let address = SocketAddr::from(([127, 1, 0, number], 0));
        Endpoint::bind(address).await.unwrap()
    };
    // The TUNs may use 64 files.
    let mut others = Vec::new();
    let mut used = 0;
    while used + threads() <= 64 {
        let number = others.len() as u8 + 1;
        others.push(bind(number).await);
        attach(&others.last().unwrap().0, number.into());
        used += 2 * threads();
    }
    let (gnb, received) = bind(100).await;
    for number in 101..=109 {
        attach(&gnb, number);
    }
    assert_eq!(sockets(&gnb), 2, "its own socket, and that of the threads");
    drop(others);
    assert_eq!(tun::wait_removed(3 * SECOND), 0);
    attach(&gnb, 110);
    for number in 101..=110 {
        for port in 4000..4016 {
            flow(&gnb, &peer, number, port).await;
        }
    }
    // The address is free again.
    let local = gnb.local_addr().unwrap();
    gnb.shutdown().await.unwrap();
    drop((gnb, received));
    Endpoint::bind(local).await.unwrap();
}
