//! Fast path tests. They need root and Linux 6.6, and each moves its thread
//! to new network and mount namespaces first, so they leave the host's
//! networking alone: `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo
//! test --features ebpf --test ebpf_linux -- --ignored`.

// Linux, on a little-endian architecture of aya: see build.rs.
#![cfg(fast_path)]

use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use aya::programs::{SchedClassifier, TcAttachType};
use oxirush_gtp_u::data_path::DataPath;
use oxirush_gtp_u::ebpf::{BoundSockets, FastPath};
use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::icmp::{self, Icmpv6, Icmpv6Message, PrefixInformation, RouterAdvertisement};
use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, TunPort, Vrf};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, MessageType, Packet, Payload, RemoteTunnel, ip};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, UdpSocket};
use tokio::process::Command;
use tokio::time::timeout;

mod arrival;
mod base_stations;
mod downlink;
mod packet_socket;
#[path = "../src/ebpf/tests/rights.rs"]
mod rights;
mod versions;
mod vrf_sources;
use arrival::Before;
use downlink::{
    N6, SERVER6, UE, UE6, checksummed, enter, fragments, fragments4, ipv6, n3_veth, udp6,
};
use packet_socket::{capture, captured, inject_as, until};
use rights::with_rights;

// From linux/capability.h.
const CAP_NET_ADMIN: u32 = 12;
const CAP_BPF: u32 = 39;

const SECOND: Duration = Duration::from_secs(3);
const UPF: &str = "127.0.0.8:2152";

/// Move this thread, and the processes it starts, to a new network
/// namespace with loopback up, and to a mount namespace whose `/sys` shows
/// it, as on a host: the fast path then spreads its downlink over the CPUs.
fn isolate() {
    // SAFETY: unshare only changes this thread's namespaces.
    let status = unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) };
    assert_eq!(
        status,
        0,
        "new network and mount namespaces need root: {}",
        io::Error::last_os_error()
    );
    // What is mounted from here on stays in this mount namespace.
    mount(None, c"/", None, libc::MS_REC | libc::MS_PRIVATE);
    mount(Some(c"sysfs"), c"/sys", Some(c"sysfs"), 0);
    ip(&["link", "set", "lo", "up"]);
}

fn mount(source: Option<&CStr>, target: &CStr, kind: Option<&CStr>, flags: libc::c_ulong) {
    let pointer = |name: Option<&CStr>| name.map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: the C strings outlive the call.
    let status = unsafe {
        libc::mount(
            pointer(source),
            target.as_ptr(),
            pointer(kind),
            flags,
            std::ptr::null(),
        )
    };
    assert_eq!(
        status,
        0,
        "mount {target:?}: {}",
        io::Error::last_os_error()
    );
}

/// The interfaces named as stages are, sorted: a stage's near end first.
fn stages() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("oxs"))
        .collect();
    names.sort();
    names
}

/// The CPUs that share what `interface` receives (RPS), as a bitmap.
fn rps_cpus(interface: &str) -> u128 {
    let path = format!("/sys/class/net/{interface}/queues/rx-0/rps_cpus");
    let mask = std::fs::read_to_string(path).unwrap();
    u128::from_str_radix(&mask.trim().replace(',', ""), 16).unwrap()
}

fn ip(args: &[&str]) {
    let output = std::process::Command::new("ip")
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ip {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn exists(name: &str) -> bool {
    let name = CString::new(name).unwrap();
    // SAFETY: `name` is NUL-terminated and outlives the call.
    unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
}

/// Whether device `name` is gone, once the devices that this process
/// dropped are removed.
fn gone(name: &str) -> bool {
    let left = oxirush_gtp_u::tun::wait_removed(std::time::Duration::from_secs(30));
    assert_eq!(left, 0, "{left} devices still to remove after 30 s");
    !exists(name)
}

/// The TCX programs of `interface` in one direction.
fn programs(interface: &str, direction: TcAttachType) -> usize {
    SchedClassifier::query_tcx(interface, direction)
        .unwrap()
        .1
        .len()
}

fn ingress_programs(interface: &str) -> usize {
    programs(interface, TcAttachType::Ingress)
}

/// Wait until `interface` has no program in `direction`. A program stays
/// attached until the last descriptor of its link closes, and a process that
/// another test's thread starts at that moment holds a copy of every
/// descriptor until it runs its program.
fn detached(interface: &str, direction: TcAttachType) {
    let start = std::time::Instant::now();
    while programs(interface, direction) > 0 {
        assert!(start.elapsed() < SECOND, "{interface} kept its program");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Wait until `interface` has `count` ingress programs: a fast path attaches
/// `decap` on a thread of its own.
fn decap_on(interface: &str, count: usize) {
    let start = std::time::Instant::now();
    while ingress_programs(interface) < count {
        assert!(
            start.elapsed() < SECOND,
            "{interface} did not get its program"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The interface that Linux routes the packets from `local` to `peer`
/// through.
fn route_interface(local: Ipv4Addr, peer: std::net::IpAddr) -> String {
    let output = std::process::Command::new("ip")
        .args(["-o", "route", "get", &peer.to_string()])
        .args(["from", &local.to_string()])
        .output()
        .unwrap();
    let route = String::from_utf8(output.stdout).unwrap();
    let mut words = route.split_whitespace();
    words.find(|word| *word == "dev");
    words.next().expect("a route to the peer").to_owned()
}

async fn ping(args: &[&str]) {
    let child = Command::new("ping")
        .args(["-n", "-c", "1", "-W", "3"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let output = child.wait_with_output().await.unwrap();
    assert!(
        output.status.success(),
        "ping {args:?}: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn bind(address: &str) -> Endpoint {
    let (endpoint, mut received) = Endpoint::bind(address.parse().unwrap()).await.unwrap();
    // Nobody reads the receiver here: what the programs leave is dropped.
    tokio::spawn(async move { while received.recv().await.is_some() {} });
    endpoint
}

#[tokio::test]
#[ignore = "needs root, Linux 6.6 and the vrf module"]
async fn a_vrf_uses_the_unique_ipv4_source_owners_shortcut() {
    isolate();
    let path = FastPath::load().unwrap();
    let gnb = bind("127.0.0.1:2152").await;
    vrf_sources::check(
        &gnb,
        |config| {
            let port = TunPort::create(config).unwrap();
            add_tun(&path, port.index());
            port
        },
        |tun, table, address| path.set_ipv4_source(tun, table, address),
        |tun, shortcut| {
            path.shortcut(tun, shortcut).unwrap();
            decap_on("lo", 1);
        },
        |tun| path.remove_tun(tun),
    )
    .await;
    assert!(path.stats().unwrap().uplink_packets >= 7);
}

/// A UE TUN on the fast path, in its VRF: its addresses are local in the
/// VRF only, as the UPF's N6 is in the same namespace.
fn ue_tun(fast_path: &FastPath, addresses: Addresses) -> TunPort {
    let routing = Routing::UeVrf {
        vrf: Vrf::create("oxr1", 29100).unwrap(),
        addresses,
        metric: 1,
    };
    let port = TunPort::create(TunConfig::new("oxu1", routing)).unwrap();
    add_tun(fast_path, port.index());
    // The VRF's table goes before the namespace's own addresses, N6 among
    // them, as Documentation/networking/vrf.rst has it.
    ip(&["rule", "add", "pref", "32765", "table", "local"]);
    ip(&["rule", "del", "pref", "0"]);
    port
}

/// Put TUN interface `tun` on the fast path, and wait until its `uplink`
/// is on, which `add_tun` does not.
fn add_tun(fast_path: &FastPath, tun: u32) {
    fast_path.add_tun(tun).unwrap();
    let until = std::time::Instant::now() + 5 * SECOND;
    while fast_path.stats().unwrap().uplinks_waiting > 0 {
        assert!(
            std::time::Instant::now() < until,
            "the uplink of TUN {tun} is not on"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The time of one RCU grace period, which `membarrier(MEMBARRIER_CMD_GLOBAL)`
/// waits for: the median of five. None where the call is refused.
fn grace_period() -> Option<Duration> {
    let mut times: Vec<Duration> = Vec::new();
    for _ in 0..5 {
        let start = std::time::Instant::now();
        // SAFETY: membarrier takes no pointer.
        let status =
            unsafe { libc::syscall(libc::SYS_membarrier, libc::MEMBARRIER_CMD_GLOBAL, 0, 0) };
        if status != 0 {
            return None;
        }
        times.push(start.elapsed());
    }
    times.sort();
    Some(times[2])
}

/// Short-cut the tunnel of RAN UE `ran_id` and session `session_id`
/// through `tun`, with the remote end and QFI that `install` gave it, and
/// wait until its N3 interface has a `decap` program.
fn shortcut(
    fast_path: &FastPath,
    endpoint: &Endpoint,
    (ran_id, session_id): (u32, u8),
    remote: RemoteTunnel,
    qfi: Option<u8>,
    tun: u32,
) -> io::Result<()> {
    let SocketAddr::V4(local) = endpoint.local_addr().unwrap() else {
        panic!("an IPv4 endpoint");
    };
    let teid = endpoint.local_teid(ran_id, session_id).unwrap();
    fast_path.shortcut(tun, &Shortcut::one(local.into(), teid, remote, qfi))?;
    decap_on(&route_interface(*local.ip(), remote.address.ip()), 1);
    Ok(())
}

/// The N3 interface gets its program with the first short-cut through it,
/// and only then.
#[tokio::test]
#[ignore = "needs root"]
async fn the_first_short_cut_through_an_n3_interface_attaches_its_program() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let gnb = bind("127.0.0.1:2152").await;
    let remote = RemoteTunnel {
        address: UPF.parse().unwrap(),
        teid: 0x1001,
    };
    gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    assert_eq!(ingress_programs("lo"), 0);
    let port = ue_tun(&fast_path, Addresses::ipv4(UE));
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
    assert_eq!(ingress_programs("lo"), 1);
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
    assert_eq!(ingress_programs("lo"), 1);
}

/// A TAP of an Ethernet session on the fast path: Linux's ARP and ping
/// through it, and through a VLAN of it, go up and come down in the kernel,
/// frames whole, with the tag that Linux holds beside a frame put in it; a
/// datagram of UDP GSO goes up through the TAP's reader, as frames of one
/// segment each, checksummed; a filter of the VLAN's tag then discards the
/// VLAN's frames.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tap_is_carried_in_the_kernel_with_its_tags() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel {
        address: UPF.parse().unwrap(),
        teid: 0x1001,
    };
    let downlink_teid = gnb
        .install(1, 1, remote, Some(9), Payload::Ethernet)
        .unwrap();
    let (upf, mut observed) = UpfSimulator::bind(UPF.parse().unwrap()).await.unwrap();
    let session = Session::new(
        remote.teid,
        RemoteTunnel::new(gnb.local_addr().unwrap(), downlink_teid),
        9,
    );
    upf.set_session(session.ethernet()).unwrap();
    let routing = Routing::UeEthernet { vrf: None };
    let port = TunPort::create(TunConfig::new("oxt1", routing)).unwrap();
    add_tun(&fast_path, port.index());
    assert_eq!(programs("oxt1", TcAttachType::Egress), 1);
    ip(&["addr", "add", "192.168.77.2/24", "dev", "oxt1"]);
    ip(&[
        "link", "add", "link", "oxt1", "name", "oxt1.100", "type", "vlan", "id", "100",
    ]);
    // Linux sends nothing of its own through the VLAN: no IPv6 there.
    std::fs::write("/proc/sys/net/ipv6/conf/oxt1.100/disable_ipv6", "1").unwrap();
    ip(&["addr", "add", "192.168.78.2/24", "dev", "oxt1.100"]);
    ip(&["link", "set", "oxt1.100", "up"]);
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
    // What reaches userspace: the endpoint's receiver, the TAP's reader,
    // which hands its frames to the endpoint.
    let userspace = Arc::new(AtomicU64::new(0));
    let readers = [
        tokio::spawn({
            let userspace = userspace.clone();
            async move {
                while received.recv().await.is_some() {
                    userspace.fetch_add(1, Ordering::Relaxed);
                }
            }
        }),
        tokio::spawn({
            let (port, userspace, gnb) = (port.clone(), userspace.clone(), gnb.clone());
            async move {
                let mut frame = vec![0; 65535];
                while let Ok(size) = port.recv(&mut frame).await {
                    userspace.fetch_add(1, Ordering::Relaxed);
                    gnb.send(1, 1, &frame[..size]).await.unwrap();
                }
            }
        }),
    ];

    // ARP and the Echo Request go up, their answers come down.
    ping(&["-I", "oxt1", "192.168.77.1"]).await;
    let stats = fast_path.stats().unwrap();
    assert!(
        stats.uplink_packets >= 2 && stats.downlink_packets >= 2,
        "{stats:?}"
    );
    while observed.try_recv().is_ok() {}
    // UDP GSO, whose checksum Linux leaves to the segments where a device
    // has no checksum offload: the TAP's reader takes its segments.
    let socket = std::net::UdpSocket::bind("192.168.77.2:0").unwrap();
    let segment: libc::c_int = 1000;
    // SAFETY: the option's value outlives the call, which reads its size.
    let status = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&socket),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            (&raw const segment).cast(),
            size_of_val(&segment) as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    let data: Vec<u8> = (0..8000).map(|i| (i % 251) as u8).collect();
    if segments_sent(socket.send_to(&data, "192.168.77.1:9")) {
        let mut carried = Vec::new();
        while carried.len() < data.len() {
            let uplink = timeout(SECOND, observed.recv()).await.unwrap().unwrap();
            let frame = &uplink.packet.payload;
            assert_eq!(frame[12..14], [0x08, 0x00], "{frame:02x?}");
            let (_, server, payload) = ip::parse_udp(&frame[14..]).unwrap();
            assert_eq!((server.port(), payload.len()), (9, 1000));
            carried.extend_from_slice(payload);
        }
        assert!(carried == data, "the segments changed in the tunnel");
        assert_eq!(userspace.swap(0, Ordering::Relaxed), 8);
    }
    // Through the VLAN: the UPF sees the tag in the frame, and answers in it.
    ping(&["-I", "oxt1.100", "192.168.78.1"]).await;
    let mut tags = Vec::new();
    while let Ok(uplink) = observed.try_recv() {
        tags.push(uplink.packet.payload[12..16].to_vec());
    }
    assert!(tags.contains(&vec![0x81, 0x00, 0x00, 100]), "{tags:02x?}");
    let stats = fast_path.stats().unwrap();
    assert!(
        stats.uplink_packets >= 4 && stats.downlink_packets >= 4,
        "{stats:?}"
    );
    assert_eq!((stats.uplink_drops, stats.uplink_oversized), (0, 0));
    assert_eq!(userspace.load(Ordering::Relaxed), 0);

    // A filter of the VLAN's tag discards its frames; the rest goes on.
    let SocketAddr::V4(local) = gnb.local_addr().unwrap() else {
        panic!("an IPv4 endpoint");
    };
    let uplink = FilterList::new()
        .with(
            PacketFilter::new(Direction::Uplink).c_tag_vid(100),
            Target::Discard,
        )
        .otherwise(Target::Tunnel {
            index: 0,
            qfi: Some(9),
        });
    let tunnels = vec![Tunnel::new(gnb.local_teid(1, 1).unwrap(), remote)];
    let list = Shortcut::new(local.into(), tunnels, uplink);
    fast_path.shortcut(port.index(), &list).unwrap();
    ip(&["neigh", "flush", "dev", "oxt1.100"]);
    let vlan = Command::new("ping")
        .args(["-n", "-c", "1", "-W", "1", "-I", "oxt1.100", "192.168.78.1"])
        .output()
        .await
        .unwrap();
    assert!(!vlan.status.success());
    assert!(fast_path.stats().unwrap().uplink_discards >= 1);
    ping(&["-I", "oxt1", "192.168.77.1"]).await;
    assert_eq!(userspace.load(Ordering::Relaxed), 0);
    for reader in readers {
        reader.abort();
    }
}

/// TCP over a TAP of an Ethernet session, whose large segments the stage
/// splits behind the frame's header: 1 MiB each way between the UE's VRF
/// and the VRF of a data network, whose TAP a UPF of this test's bridges to
/// the tunnel.
#[tokio::test]
#[ignore = "needs root"]
async fn tcp_over_a_tap_is_carried_in_the_kernel() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let gnb = bind("127.0.0.1:2152").await;
    let remote = RemoteTunnel {
        address: UPF.parse().unwrap(),
        teid: 0x1001,
    };
    let downlink_teid = gnb
        .install(1, 1, remote, Some(9), Payload::Ethernet)
        .unwrap();
    let tap = |name: &str, vrf: &str, table: u32| {
        let vrf = Some(Vrf::create(vrf, table).unwrap());
        TunPort::create(TunConfig::new(name, Routing::UeEthernet { vrf })).unwrap()
    };
    let ue = tap("oxt1", "oxr1", 29100);
    let network = tap("oxt2", "oxr2", 29101);
    add_tun(&fast_path, ue.index());
    ip(&["addr", "add", "192.168.77.2/24", "dev", "oxt1"]);
    ip(&["addr", "add", "192.168.77.1/24", "dev", "oxt2"]);
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), ue.index()).unwrap();
    // The UPF: the frames of the uplink go into the data network's TAP, and
    // those of the TAP come down. Nothing reads the UE's TAP.
    let upf = Arc::new(UdpSocket::bind(UPF).await.unwrap());
    let to_gnb = gnb.local_addr().unwrap();
    let bridges = [
        tokio::spawn({
            let (upf, network) = (upf.clone(), network.clone());
            async move {
                let mut datagram = vec![0; 65535];
                while let Ok(size) = upf.recv(&mut datagram).await {
                    let packet = Packet::decode(&datagram[..size]).unwrap();
                    network.send(&packet.payload).await.unwrap();
                }
            }
        }),
        tokio::spawn({
            let (upf, network) = (upf.clone(), network.clone());
            async move {
                let mut frame = vec![0; 65535];
                while let Ok(size) = network.recv(&mut frame).await {
                    let packet = Packet::downlink(downlink_teid, 9, frame[..size].to_vec());
                    upf.send_to(&packet.encode().unwrap(), to_gnb)
                        .await
                        .unwrap();
                }
            }
        }),
    ];

    let server = TcpSocket::new_v4().unwrap();
    server.bind_device(Some(b"oxr2")).unwrap();
    server.bind("192.168.77.1:5001".parse().unwrap()).unwrap();
    let listener = server.listen(1).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = vec![0; 1 << 20];
        stream.read_exact(&mut data).await.unwrap();
        stream.write_all(&data).await.unwrap();
    });
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind_device(Some(b"oxr1")).unwrap();
    let address = "192.168.77.1:5001".parse().unwrap();
    let mut stream = timeout(SECOND, socket.connect(address))
        .await
        .unwrap()
        .unwrap();
    let sent: Vec<u8> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
    let mut echoed = vec![0; sent.len()];
    timeout(4 * SECOND, async {
        stream.write_all(&sent).await.unwrap();
        stream.read_exact(&mut echoed).await.unwrap();
    })
    .await
    .unwrap();
    assert!(sent == echoed, "TCP data changed in the tunnel");
    server.await.unwrap();
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_drops, stats.uplink_oversized), (0, 0));
    assert!(
        stats.uplink_packets > 700 && stats.downlink_packets > 700,
        "{stats:?}"
    );
    for bridge in bridges {
        bridge.abort();
    }
    drop(ue);
}

/// The downlink of a UPF is one flow of G-PDUs, which one CPU receives, as
/// a network card's queue has it: the packets that they carry spread over
/// the CPUs that receive what the TUN receives, by their own flows.
///
/// `make` makes the fast path and the UE's TUN.
async fn one_upf_spreads(make: impl FnOnce() -> (FastPath, TunPort)) {
    let cpus = std::thread::available_parallelism().unwrap().get();
    assert!(cpus >= 2, "the test needs two CPUs");
    // Not Linux's own, to see it come back.
    std::fs::write(RPS_DEFAULT_MASK, "1").unwrap();
    let before = std::fs::read_to_string(RPS_DEFAULT_MASK).unwrap();
    let (fast_path, port) = make();
    let default = std::fs::read_to_string(RPS_DEFAULT_MASK).unwrap();
    assert_eq!(default, before, "the mask of the devices to come");
    let gnb = bind("127.0.0.1:2152").await;
    let remote = RemoteTunnel {
        address: UPF.parse().unwrap(),
        teid: 0x1001,
    };
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
    // One UPF: one socket, whose packets carry one hash.
    let upf = std::net::UdpSocket::bind(UPF).unwrap();
    upf.connect("127.0.0.1:2152").unwrap();
    let cpus = cpus_of_inner_flows(teid, 32, |packet| upf.send(packet).map(drop)).await;
    assert_eq!(fast_path.stats().unwrap().downlink_packets, 32 * 8);
    assert!(cpus.len() > 1, "every inner flow on CPU {cpus:?}");
}

/// The CPUs that received the datagrams of `flows` flows to the UE, which
/// `send` sends in G-PDUs to tunnel `teid`: eight of each flow, one flow
/// after the other. The datagrams of a flow come in their order.
async fn cpus_of_inner_flows(
    teid: u32,
    flows: usize,
    send: impl Fn(&[u8]) -> io::Result<()>,
) -> std::collections::BTreeSet<libc::c_int> {
    const EACH: u8 = 8;
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let mut sockets = Vec::new();
    for _ in 0..flows {
        // The UE's address is local in its VRF alone. Linux keeps the CPU
        // that received a datagram for a connected socket only.
        let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        socket.bind_device(Some(b"oxr1")).unwrap();
        socket.connect(server).await.unwrap();
        sockets.push(socket);
    }
    for number in 0..EACH {
        for socket in &sockets {
            let SocketAddr::V4(ue) = socket.local_addr().unwrap() else {
                panic!("an IPv4 socket");
            };
            let inner = ip::udp(server, ue, &[number]).unwrap();
            send(&Packet::g_pdu(teid, inner).encode().unwrap()).unwrap();
        }
    }
    let mut cpus = std::collections::BTreeSet::new();
    for (flow, socket) in sockets.iter().enumerate() {
        for number in 0..EACH {
            let mut payload = [0; 16];
            let size = timeout(SECOND, socket.recv(&mut payload))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(payload[..size], [number], "flow {flow}");
        }
        // The CPU that received the datagram for the socket.
        let mut cpu: libc::c_int = -1;
        let mut length = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: an int and its length, which the call fills.
        let status = unsafe {
            libc::getsockopt(
                std::os::fd::AsRawFd::as_raw_fd(socket),
                libc::SOL_SOCKET,
                libc::SO_INCOMING_CPU,
                (&raw mut cpu).cast(),
                &mut length,
            )
        };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
        cpus.insert(cpu);
    }
    cpus
}

/// The CPUs that the queues of a new device spread what they receive over.
const RPS_DEFAULT_MASK: &str = "/proc/sys/net/core/rps_default_mask";

/// The capabilities that a fast path says it needs.
const RIGHTS_OF_THE_FAST_PATH: [u32; 3] = [CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN];
const CAP_PERFMON: u32 = 38;

/// The CPUs that this process may use, as a bitmap.
fn allowed_cpus() -> u128 {
    // SAFETY: the set is plain data, which sched_getaffinity fills, and
    // CPU_ISSET reads it within its size.
    unsafe {
        let mut cpus: libc::cpu_set_t = std::mem::zeroed();
        let status = libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut cpus);
        assert_eq!(status, 0);
        (0..128).fold(0, |mask, cpu| {
            mask | u128::from(libc::CPU_ISSET(cpu, &cpus)) << cpu
        })
    }
}

#[tokio::test]
#[ignore = "needs root"]
async fn the_downlink_of_one_upf_spreads_over_the_cpus_of_its_tun_by_its_inner_flows() {
    isolate();
    one_upf_spreads(|| {
        let fast_path = FastPath::load().unwrap();
        let port = ue_tun(&fast_path, Addresses::ipv4(UE));
        (fast_path, port)
    })
    .await;
}

/// It spreads so too for a user other than root, who may not write
/// `rps_cpus`: the devices of the fast path spread what they receive from
/// their creation, and no other device does.
#[tokio::test]
#[ignore = "needs root"]
async fn the_downlink_spreads_for_a_user_other_than_root() {
    isolate();
    let tun = |name: &str| {
        let routing = Routing::UePolicy {
            addresses: Addresses::ipv4(Ipv4Addr::new(10, 46, 0, 2)),
            table: 29200,
            priority: 29200,
        };
        TunPort::create(TunConfig::new(name, routing)).unwrap()
    };
    let user = |make: &dyn Fn() -> TunPort| with_rights(&RIGHTS_OF_THE_FAST_PATH, make);
    one_upf_spreads(|| {
        let default = rps_cpus("lo");
        drop(user(&|| tun("oxu8")));
        with_rights(&RIGHTS_OF_THE_FAST_PATH, || {
            let refused = std::fs::write("/sys/class/net/lo/queues/rx-0/rps_cpus", "1");
            let refused = refused.unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
            // The stage is made twice. Neither is left where `load` fails
            // after that: here at the programs, without CAP_PERFMON.
            let refused = with_rights(&[CAP_BPF, CAP_NET_ADMIN], FastPath::load);
            assert_eq!(
                refused.err().unwrap().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(stages(), Vec::<String>::new());
            let fast_path = FastPath::load().unwrap();
            let port = ue_tun(&fast_path, Addresses::ipv4(UE));
            let stage = stages();
            assert_eq!(stage.len(), 2, "one stage: {stage:?}");
            for device in [&stage[1], "oxu1"] {
                assert_eq!(rps_cpus(device), allowed_cpus(), "{device}");
            }
            assert_eq!(rps_cpus("lo"), default);
            (fast_path, port)
        })
    })
    .await;
    // Once the fast path is gone, a TUN is as Linux makes it. One of its
    // threads may hold it for a moment more.
    let start = std::time::Instant::now();
    while !stages().is_empty() {
        assert!(start.elapsed() < SECOND, "the stage stays: {:?}", stages());
        std::thread::sleep(Duration::from_millis(1));
    }
    let port = user(&|| tun("oxu9"));
    assert_eq!(rps_cpus("oxu9"), 1);
    drop(port);
}

/// It spreads whatever the queue of N3 that the UPF's flow came on: Linux
/// keeps the number of that queue with a packet, and the TUN has one queue.
#[tokio::test]
#[ignore = "needs root"]
async fn the_downlink_spreads_from_every_queue_of_n3() {
    isolate();
    let queues = ["numtxqueues", "4", "numrxqueues", "4"];
    let peers: Vec<std::net::UdpSocket> = {
        // SAFETY: gettid has no preconditions.
        let here = unsafe { libc::gettid() }.to_string();
        std::thread::spawn(move || {
            // SAFETY: unshare only changes this thread's namespace.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            let veth = ["type", "veth", "peer", "name", "oxn3a", "netns", &here];
            ip(&[
                &["link", "add", "oxn3b"],
                &queues[..],
                &veth[..],
                &queues[..],
            ]
            .concat());
            ip(&["addr", "add", "10.98.0.2/24", "dev", "oxn3b"]);
            ip(&["link", "set", "oxn3b", "up"]);
            let flow = |_| {
                let socket = std::net::UdpSocket::bind("10.98.0.2:0").unwrap();
                socket.connect("10.98.0.1:2152").unwrap();
                socket
            };
            (0..16).map(flow).collect()
        })
        .join()
        .unwrap()
    };
    ip(&["addr", "add", "10.98.0.1/24", "dev", "oxn3a"]);
    ip(&["link", "set", "oxn3a", "up"]);
    let fast_path = FastPath::load().unwrap();
    let gnb = bind("10.98.0.1:2152").await;
    let remote = RemoteTunnel {
        address: "10.98.0.2:2152".parse().unwrap(),
        teid: 0x1001,
    };
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let port = ue_tun(&fast_path, Addresses::ipv4(UE));
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
    for (flow, peer) in peers.iter().enumerate() {
        let send = |packet: &[u8]| peer.send(packet).map(drop);
        let cpus = cpus_of_inner_flows(teid, 16, send).await;
        assert!(cpus.len() > 1, "each packet of flow {flow} on CPU {cpus:?}");
    }
    assert_eq!(fast_path.stats().unwrap().downlink_packets, 16 * 16 * 8);
}

/// A namespace of `unshare --net` alone, whose devices the caller's `/sys`
/// does not show: the devices spread what they receive there too.
#[tokio::test]
#[ignore = "needs root"]
async fn the_downlink_spreads_where_sys_shows_another_namespace() {
    // SAFETY: unshare only changes this thread's namespaces.
    let status = unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    mount(None, c"/", None, libc::MS_REC | libc::MS_PRIVATE);
    ip(&["link", "set", "lo", "up"]);
    one_upf_spreads(|| {
        let fast_path = FastPath::load().unwrap();
        let port = ue_tun(&fast_path, Addresses::ipv4(UE));
        (fast_path, port)
    })
    .await;
}

/// The downlink of a UE's session that is not its VRF's default of IPv4
/// reaches the session on the fast path, where the host filters reverse
/// paths strictly: the VRF's table routes its source back by the default
/// session, but the TUN's own filter is loose.
#[tokio::test]
#[ignore = "needs root"]
async fn the_downlink_of_a_session_beside_the_default_passes_a_strict_reverse_path_filter() {
    isolate();
    for scope in ["all", "default"] {
        std::fs::write(format!("/proc/sys/net/ipv4/conf/{scope}/rp_filter"), "1").unwrap();
    }
    let fast_path = FastPath::load().unwrap();
    let gnb = bind("127.0.0.1:2152").await;
    let remote = RemoteTunnel {
        address: UPF.parse().unwrap(),
        teid: 0x1002,
    };
    let teid = gnb.install(1, 2, remote, Some(9), Payload::Ip).unwrap();
    let vrf = Vrf::create("oxr1", 29100).unwrap();
    let second = Ipv4Addr::new(10, 46, 0, 2);
    let mut ports = Vec::new();
    for (name, address, metric) in [("oxu1", UE, 1), ("oxu2", second, 2)] {
        let routing = Routing::UeVrf {
            vrf: vrf.clone(),
            addresses: Addresses::ipv4(address),
            metric,
        };
        let port = TunPort::create(TunConfig::new(name, routing)).unwrap();
        add_tun(&fast_path, port.index());
        ports.push(port);
    }
    ip(&["rule", "add", "pref", "32765", "table", "local"]);
    ip(&["rule", "del", "pref", "0"]);
    let rp_filter = std::fs::read_to_string("/proc/sys/net/ipv4/conf/oxu2/rp_filter").unwrap();
    assert_eq!(rp_filter.trim(), "2");
    shortcut(&fast_path, &gnb, (1, 2), remote, Some(9), ports[1].index()).unwrap();
    let upf = UdpSocket::bind(UPF).await.unwrap();
    upf.connect("127.0.0.1:2152").await.unwrap();
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    // The address is local in the VRF alone: a socket of the VRF takes
    // what comes to it.
    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    socket.bind_device(Some(b"oxr1")).unwrap();
    let ue = SocketAddrV4::new(second, socket.local_addr().unwrap().port());
    let inner = ip::udp(server, ue, b"downlink").unwrap();
    upf.send(&Packet::g_pdu(teid, inner).encode().unwrap())
        .await
        .unwrap();
    let mut payload = [0; 16];
    let length = timeout(SECOND, socket.recv(&mut payload))
        .await
        .expect("the downlink of the second session reaches it")
        .unwrap();
    assert_eq!(&payload[..length], b"downlink");
    assert_eq!(fast_path.stats().unwrap().downlink_packets, 1);
}

/// The fragments of an IPv6 datagram go to the TUN in the kernel, where
/// Linux reassembles the datagram, and are hashed on their addresses alone,
/// as IPv4 fragments are: the fragments of every datagram between two
/// addresses are taken on one CPU, where whole datagrams spread over the
/// CPUs by their ports.
#[tokio::test]
#[ignore = "needs root"]
async fn the_fragments_of_an_ipv6_datagram_reach_the_tun_on_one_cpu() {
    isolate();
    let cpus = std::thread::available_parallelism().unwrap().get();
    assert!(cpus >= 2, "the test needs two CPUs");
    let fast_path = FastPath::load().unwrap();
    let gnb = bind("127.0.0.1:2152").await;
    let remote = RemoteTunnel {
        address: UPF.parse().unwrap(),
        teid: 0x1001,
    };
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let port = ue_tun(&fast_path, Addresses::ipv4v6(UE, Ipv6::Address(UE6)));
    let mut addresses = port.ipv6_addresses();
    let have = timeout(SECOND, addresses.wait_for(|have| have.contains(&UE6))).await;
    assert!(matches!(have, Ok(Ok(_))), "the TUN has no {UE6}");
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
    let upf = UdpSocket::bind(UPF).await.unwrap();
    upf.connect("127.0.0.1:2152").await.unwrap();
    let (mut whole, mut fragmented) = (
        std::collections::BTreeSet::new(),
        std::collections::BTreeSet::new(),
    );
    for id in 0..32u8 {
        let socket = UdpSocket::bind("[::]:0").await.unwrap();
        socket.bind_device(Some(b"oxr1")).unwrap();
        socket.connect(SERVER6).await.unwrap();
        let SocketAddr::V6(ue) = socket.local_addr().unwrap() else {
            panic!("an IPv6 socket");
        };
        let mut payload = [0; 64];
        let datagram = udp6(SERVER6, ue, b"whole");
        upf.send(&Packet::g_pdu(teid, datagram).encode().unwrap())
            .await
            .unwrap();
        let length = timeout(SECOND, socket.recv(&mut payload)).await;
        assert_eq!(length.unwrap().unwrap(), 5);
        whole.insert(incoming_cpu(&socket));
        // The fragment that comes last completes the datagram on its CPU:
        // the last one, or the first, every other datagram.
        let mut parts = fragments(&udp6(SERVER6, ue, &[id; 48]), 32, u32::from(id));
        if id % 2 == 1 {
            parts.reverse();
        }
        for fragment in parts {
            upf.send(&Packet::g_pdu(teid, fragment).encode().unwrap())
                .await
                .unwrap();
        }
        let length = timeout(SECOND, socket.recv(&mut payload)).await;
        assert_eq!(length.unwrap().unwrap(), 48, "datagram {id}");
        assert_eq!(payload[..48], [id; 48]);
        fragmented.insert(incoming_cpu(&socket));
    }
    assert_eq!(fast_path.stats().unwrap().downlink_packets, 32 * 3);
    assert!(whole.len() > 1, "every whole datagram on CPU {whole:?}");
    assert_eq!(fragmented.len(), 1, "fragments on CPUs {fragmented:?}");
}

/// The CPU that received the last datagram for connected socket `socket`.
fn incoming_cpu(socket: &UdpSocket) -> libc::c_int {
    let mut cpu: libc::c_int = -1;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: an int and its length, which the call fills.
    let status = unsafe {
        libc::getsockopt(
            std::os::fd::AsRawFd::as_raw_fd(socket),
            libc::SOL_SOCKET,
            libc::SO_INCOMING_CPU,
            (&raw mut cpu).cast(),
            &mut length,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    cpu
}

/// The test UPF with a session whose N6 is a TUN of the namespace.
async fn upf(
    uplink_teid: u32,
    downlink_teid: u32,
    gnb: &Endpoint,
) -> (
    UpfSimulator,
    tokio::sync::mpsc::Receiver<oxirush_gtp_u::upf_sim::UplinkPacket>,
) {
    let (upf, observed) = UpfSimulator::bind(UPF.parse().unwrap()).await.unwrap();
    upf.set_session(Session::new(
        uplink_teid,
        RemoteTunnel::new(gnb.local_addr().unwrap(), downlink_teid),
        9,
    ))
    .unwrap();
    let routing = Routing::Upf { ue_address: UE };
    upf.attach_tun(uplink_teid, TunConfig::new("oxn1", routing))
        .unwrap();
    (upf, observed)
}

#[tokio::test]
#[ignore = "needs root"]
async fn a_tunnel_is_carried_in_the_kernel_once_its_tun_sent_through_userspace() {
    isolate();
    ip(&["addr", "add", "198.18.0.1/32", "dev", "lo"]);
    // A stage whose process is gone has lost its program and goes with the
    // next load. One that is not up yet belongs to a process still loading;
    // a veth with such a name and without the stage's alias, and an
    // interface of another kind, are not stages: they stay.
    let veth = |name: &str, up: bool, alias: bool| {
        let (near, far) = (format!("{name}a"), format!("{name}b"));
        ip(&["link", "add", &near, "type", "veth", "peer", "name", &far]);
        if alias {
            ip(&[
                "link",
                "set",
                &far,
                "alias",
                "oxirush-gtp-u fast path stage",
            ]);
        }
        if up {
            ip(&["link", "set", &near, "up"]);
            ip(&["link", "set", &far, "up"]);
        }
    };
    veth("oxs0000dead", true, true);
    veth("oxs0000beef", false, true);
    veth("oxs0000f00d", true, false);
    ip(&["tuntap", "add", "name", "oxs0000cafeb", "mode", "tun"]);
    ip(&["link", "set", "oxs0000cafeb", "up"]);
    let before = stages();
    let fast_path = FastPath::load().unwrap();
    assert!(gone("oxs0000deada"));
    assert!(exists("oxs0000beefa") && exists("oxs0000f00da") && exists("oxs0000cafeb"));
    let stage: Vec<String> = stages()
        .into_iter()
        .filter(|name| !before.contains(name))
        .collect();
    assert_eq!(stage.len(), 2, "{stage:?}");
    let alias = std::fs::read_to_string(format!("/sys/class/net/{}/ifalias", stage[1])).unwrap();
    assert_eq!(alias.trim_end(), "oxirush-gtp-u fast path stage");
    // The CPUs of this process share what the stage's far end receives.
    assert_ne!(rps_cpus(&stage[1]), 0);
    assert_eq!(rps_cpus("oxs0000cafeb"), 0);
    let stage = stage[0].clone();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel {
        address: UPF.parse().unwrap(),
        teid: 0x1001,
    };
    let downlink_teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let (_upf, _observed) = upf(remote.teid, downlink_teid, &gnb).await;
    let port = ue_tun(&fast_path, Addresses::ipv4(UE));
    assert_ne!(rps_cpus(port.name()), 0);

    // The N3 interface gets its program with a first short-cut.
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
    fast_path.end_shortcut(port.index());

    // The userspace path, as an application runs it: what the TUN's reader gets
    // goes to N3, and short-cuts its tunnel, and what the endpoint's socket
    // gets goes to the TUN.
    let (up, down) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let uplink = tokio::spawn({
        let (gnb, port, up) = (gnb.clone(), port.clone(), up.clone());
        let fast_path = fast_path.clone();
        async move {
            let mut packet = vec![0; 65535];
            while let Ok(size) = port.recv(&mut packet).await {
                up.fetch_add(1, Ordering::Relaxed);
                gnb.send(1, 1, &packet[..size]).await.unwrap();
                shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
            }
        }
    });
    let downlink = tokio::spawn({
        let (port, down) = (port.clone(), down.clone());
        async move {
            while let Some(packet) = received.recv().await {
                down.fetch_add(1, Ordering::Relaxed);
                port.send(&packet.packet.payload).await.unwrap();
            }
        }
    });
    let userspace = || (up.load(Ordering::Relaxed), down.load(Ordering::Relaxed));
    let kernel = || {
        let stats = fast_path.stats().unwrap();
        assert_eq!((stats.uplink_drops, stats.uplink_oversized), (0, 0));
        (stats.uplink_packets, stats.downlink_packets)
    };

    // The first packet of the TUN goes through userspace, the next ones do
    // not. Echo Replies always come through the endpoint's socket.
    ping(&["-I", "oxr1", "198.18.0.1"]).await;
    assert_eq!((userspace(), kernel()), ((1, 1), (0, 0)));
    assert_eq!(ingress_programs("lo"), 1);
    ping(&["-I", "oxr1", "198.18.0.1"]).await;
    assert_eq!((userspace(), kernel()), ((1, 2), (1, 0)));
    // From N6: the Echo Request comes down and its reply goes up.
    ping(&["-I", "198.18.0.1", "198.18.0.2"]).await;
    assert_eq!((userspace(), kernel()), ((1, 2), (2, 1)));

    // TCP, whose large segments the stage splits: 1 MiB each way.
    let listener = TcpListener::bind((N6, 5001)).await.unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = vec![0; 1 << 20];
        stream.read_exact(&mut data).await.unwrap();
        stream.write_all(&data).await.unwrap();
    });
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind_device(Some(b"oxr1")).unwrap();
    let mut stream = timeout(SECOND, socket.connect((N6, 5001).into()))
        .await
        .unwrap()
        .unwrap();
    let sent: Vec<u8> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
    let mut echoed = vec![0; sent.len()];
    timeout(4 * SECOND, async {
        stream.write_all(&sent).await.unwrap();
        stream.read_exact(&mut echoed).await.unwrap();
    })
    .await
    .unwrap();
    assert!(sent == echoed, "TCP data changed in the tunnel");
    server.await.unwrap();
    assert_eq!(userspace(), (1, 2));
    let (uplink_packets, downlink_packets) = kernel();
    assert!(uplink_packets > 700 && downlink_packets > 700);

    // Nothing is left: no program, no stage.
    uplink.abort();
    downlink.abort();
    assert!(uplink.await.unwrap_err().is_cancelled());
    assert!(downlink.await.unwrap_err().is_cancelled());
    drop(gnb);
    drop(fast_path);
    detached("lo", TcAttachType::Ingress);
    assert!(gone(&stage));
}

#[tokio::test]
#[ignore = "needs root"]
async fn the_short_cut_follows_handover_modification_and_release() {
    isolate();
    ip(&["addr", "add", "198.18.0.1/32", "dev", "lo"]);
    let fast_path = FastPath::load().unwrap();
    let source = bind("127.0.0.1:2152").await;
    let target = bind("127.0.0.2:2152").await;
    let remote = RemoteTunnel {
        address: UPF.parse().unwrap(),
        teid: 0x2001,
    };
    let source_teid = source.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let (upf, mut observed) = upf(remote.teid, source_teid, &source).await;
    let port = ue_tun(&fast_path, Addresses::ipv4(UE));
    shortcut(&fast_path, &source, (1, 1), remote, Some(9), port.index()).unwrap();
    // The UPF sees the Echo Reply to its N6, from the serving node.
    let mut exchange = async |from: &str, qfi: u8| {
        ping(&["-I", "198.18.0.1", "198.18.0.2"]).await;
        let packet = timeout(SECOND, observed.recv()).await.unwrap().unwrap();
        assert_eq!(packet.from, from.parse::<SocketAddr>().unwrap());
        assert_eq!(
            (packet.uplink_teid, packet.packet.qfi()),
            (0x2001, Some(qfi))
        );
    };
    exchange("127.0.0.1:2152", 9).await;

    // Handover: the target's tunnel has another TEID and N3 address. The
    // source's routes go later, which leaves the target's short-cut.
    let target_teid = target.install(7, 1, remote, Some(9), Payload::Ip).unwrap();
    fast_path.end_shortcut(port.index());
    shortcut(&fast_path, &target, (7, 1), remote, Some(9), port.index()).unwrap();
    upf.switch_downlink(
        remote.teid,
        RemoteTunnel::new(target.local_addr().unwrap(), target_teid),
    )
    .await
    .unwrap();
    exchange("127.0.0.2:2152", 9).await;
    source.remove_ue(1);
    exchange("127.0.0.2:2152", 9).await;
    // Modification: the uplink gets another QFI, and its short-cut too.
    target.install(7, 1, remote, Some(5), Payload::Ip).unwrap();
    shortcut(&fast_path, &target, (7, 1), remote, Some(5), port.index()).unwrap();
    exchange("127.0.0.2:2152", 5).await;
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_packets, stats.downlink_packets), (4, 4));

    // Release: the TUN's packets reach its reader again.
    fast_path.end_shortcut(port.index());
    target.remove(7, 1);
    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    socket.bind_device(Some(b"oxr1")).unwrap();
    socket.send_to(b"released", (N6, 9)).await.unwrap();
    let mut packet = vec![0; 2048];
    let size = timeout(SECOND, port.recv(&mut packet))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ip::parse_udp(&packet[..size]).unwrap().2, b"released");
    assert_eq!(fast_path.stats().unwrap().uplink_packets, 4);
}

#[tokio::test]
#[ignore = "needs root"]
async fn tunnels_keep_their_teids_and_qfis_apart_and_match_the_encoder() {
    isolate();
    // A 1500-octet N3: one G-PDU below is too long for it.
    ip(&["link", "set", "lo", "mtu", "1500"]);
    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let mut ports = Vec::new();
    for i in 1..=6u8 {
        // Every third tunnel is an S1-U one, without PDU Session Container.
        let qfi = (i % 3 != 0).then_some(i);
        let remote = RemoteTunnel {
            address: peer.local_addr().unwrap(),
            teid: 0x7000 + u32::from(i),
        };
        let teid = gnb
            .install(u32::from(i), 1, remote, qfi, Payload::Ip)
            .unwrap();
        let address = Ipv4Addr::new(198, 19, 1, i);
        let address6 = Ipv6Addr::new(0x2001, 0xdb8, 0x19, u16::from(i), 0, 0, 0, 1);
        let routing = Routing::UePolicy {
            addresses: Addresses::ipv4v6(address, Ipv6::Address(address6)),
            table: 29100 + u32::from(i),
            priority: 15100 + u32::from(i),
        };
        let port = TunPort::create(TunConfig::new(format!("oxm{i}"), routing)).unwrap();
        // Without the TUN on the fast path its tunnel stays in userspace.
        let key = (u32::from(i), 1);
        let error = shortcut(&fast_path, &gnb, key, remote, qfi, port.index()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        add_tun(&fast_path, port.index());
        shortcut(&fast_path, &gnb, key, remote, qfi, port.index()).unwrap();
        ports.push((port, address, address6, remote.teid, teid, qfi));
    }
    let mut datagram = vec![0; 2048];
    let counted = || format!("{:?} {:?}", fast_path.stats().unwrap(), gnb.stats());
    for (_, address, address6, uplink_teid, downlink_teid, qfi) in &ports {
        let application = UdpSocket::bind((*address, 4000)).await.unwrap();
        let before = Before::now(counted);
        application.send_to(b"uplink", server).await.unwrap();
        let (size, from) = before
            .arrival("the IPv4 uplink", peer.recv_from(&mut datagram))
            .await
            .unwrap();
        assert_eq!(from, gnb.local_addr().unwrap());
        // The programs' G-PDU is the one the endpoint's encoder writes.
        let packet = Packet::decode(&datagram[..size]).unwrap();
        let expected = match qfi {
            Some(qfi) => Packet::uplink(*uplink_teid, *qfi, packet.payload.clone()),
            None => Packet::g_pdu(*uplink_teid, packet.payload.clone()),
        };
        assert_eq!(expected.encode().unwrap(), &datagram[..size]);
        let (source, destination, payload) = ip::parse_udp(&packet.payload).unwrap();
        assert_eq!(
            (source, destination),
            (SocketAddrV4::new(*address, 4000), server)
        );
        assert_eq!(payload, b"uplink");

        let reply = ip::udp(server, source, b"downlink").unwrap();
        let reply = match qfi {
            Some(qfi) => Packet::downlink(*downlink_teid, *qfi, reply),
            None => Packet::g_pdu(*downlink_teid, reply),
        };
        let before = Before::now(counted);
        peer.send_to(&reply.encode().unwrap(), from).await.unwrap();
        let (size, from) = before
            .arrival("the IPv4 downlink", application.recv_from(&mut datagram))
            .await
            .unwrap();
        assert_eq!((&datagram[..size], from), (&b"downlink"[..], server.into()));

        // The same in IPv6.
        let application = UdpSocket::bind((*address6, 4000)).await.unwrap();
        let before = Before::now(counted);
        application.send_to(b"uplink6", SERVER6).await.unwrap();
        let (size, from) = before
            .arrival("the IPv6 uplink", peer.recv_from(&mut datagram))
            .await
            .unwrap();
        let packet = Packet::decode(&datagram[..size]).unwrap();
        let expected = match qfi {
            Some(qfi) => Packet::uplink(*uplink_teid, *qfi, packet.payload.clone()),
            None => Packet::g_pdu(*uplink_teid, packet.payload.clone()),
        };
        assert_eq!(expected.encode().unwrap(), &datagram[..size]);
        let source = SocketAddrV6::new(*address6, 4000, 0, 0);
        assert_eq!(
            unlabelled(&packet.payload),
            udp6(source, SERVER6, b"uplink6")
        );

        let reply = udp6(SERVER6, source, b"downlink6");
        let reply = match qfi {
            Some(qfi) => Packet::downlink(*downlink_teid, *qfi, reply),
            None => Packet::g_pdu(*downlink_teid, reply),
        };
        let before = Before::now(counted);
        peer.send_to(&reply.encode().unwrap(), from).await.unwrap();
        let (size, from) = before
            .arrival("the IPv6 downlink", application.recv_from(&mut datagram))
            .await
            .unwrap();
        assert_eq!(
            (&datagram[..size], from),
            (&b"downlink6"[..], SERVER6.into())
        );
    }
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_packets, stats.downlink_packets), (12, 12));
    assert_eq!((stats.uplink_oversized, stats.uplink_drops), (0, 0));
    assert!(received.try_recv().is_err(), "a G-PDU reached userspace");

    // A packet that fills the TUN's MTU does not fit N3 with its GTP-U
    // header: it is the TUN's reader that gets it, for the endpoint's socket.
    let (port, address, address6, ..) = &ports[0];
    let application = UdpSocket::bind((*address, 4001)).await.unwrap();
    application.send_to(&[7; 1472], server).await.unwrap();
    let size = timeout(SECOND, port.recv(&mut datagram))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ip::parse_udp(&datagram[..size]).unwrap().2, [7; 1472]);
    let application = UdpSocket::bind((*address6, 4001)).await.unwrap();
    application.send_to(&[7; 1452], SERVER6).await.unwrap();
    let size = timeout(SECOND, port.recv(&mut datagram))
        .await
        .unwrap()
        .unwrap();
    let source = SocketAddrV6::new(*address6, 4001, 0, 0);
    assert_eq!(
        unlabelled(&datagram[..size]),
        udp6(source, SERVER6, &[7; 1452])
    );
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_packets, stats.uplink_oversized), (12, 2));

    // A TUN taken off the fast path leaves nothing of its tunnel behind: its
    // packets are for its reader.
    for (port, address, ..) in &ports {
        assert_eq!(programs(port.name(), TcAttachType::Egress), 1);
        fast_path.remove_tun(port.index());
        detached(port.name(), TcAttachType::Egress);
        let application = UdpSocket::bind((*address, 4002)).await.unwrap();
        application.send_to(b"closed", server).await.unwrap();
        let size = timeout(SECOND, port.recv(&mut datagram))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ip::parse_udp(&datagram[..size]).unwrap().2, b"closed");
    }
    assert_eq!(fast_path.stats().unwrap().uplink_packets, 12);
}

#[tokio::test]
#[ignore = "needs root"]
async fn only_plain_g_pdus_of_short_cut_tunnels_leave_userspace() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid: 0x3001,
    };
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let other = gnb.install(2, 1, remote, Some(9), Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4v6(UE, Ipv6::Address(UE6)),
        table: 29100,
        priority: 15100,
    };
    let port = TunPort::create(TunConfig::new("oxu1", routing)).unwrap();
    add_tun(&fast_path, port.index());
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();

    downlink::reject_short_containers(&gnb, &peer, teid).await;
    let echo_replies = downlink::echo_replies(teid);
    for (what, packet) in downlink::left(teid, other).into_iter().chain(echo_replies) {
        peer.send_to(&packet.encode().unwrap(), gnb.local_addr().unwrap())
            .await
            .unwrap();
        let seen = timeout(SECOND, received.recv()).await;
        assert!(seen.is_ok(), "{what} did not reach userspace");
    }
    assert_eq!(fast_path.stats().unwrap().downlink_packets, 0);
    let carried = downlink::carried(teid);
    let count = carried.len() as u64;
    for packet in carried {
        peer.send_to(&packet.encode().unwrap(), gnb.local_addr().unwrap())
            .await
            .unwrap();
    }
    until(|| fast_path.stats().unwrap().downlink_packets == count).await;
    assert!(received.try_recv().is_err());
    assert_eq!(fast_path.stats().unwrap().downlink_packets, count);
    // Congestion Experienced: the same as the data path's.
    downlink::mark_ce(&peer, true);
    for (what, carried, packet) in downlink::congested(teid) {
        let before = (
            fast_path.stats().unwrap().downlink_packets,
            gnb.stats().ce_on_not_ect,
        );
        peer.send_to(&packet.encode().unwrap(), gnb.local_addr().unwrap())
            .await
            .unwrap();
        let expected = if carried { (1, 0) } else { (0, 1) };
        let mut counted = (0, 0);
        until(|| {
            counted = (
                fast_path.stats().unwrap().downlink_packets - before.0,
                gnb.stats().ce_on_not_ect - before.1,
            );
            counted == expected
        })
        .await;
        assert_eq!(counted, expected, "{what}");
    }
    downlink::mark_ce(&peer, false);

    // A TUN with a longer MTU than a veth's default: its packets cross the
    // stage all the same.
    ip(&["link", "set", "oxu1", "mtu", "9000"]);
    let application = UdpSocket::bind((UE, 4003)).await.unwrap();
    application.send_to(&[5; 4000], (N6, 9)).await.unwrap();
    let mut datagram = vec![0; 8192];
    let long = timeout(SECOND, async {
        loop {
            let size = peer.recv(&mut datagram).await.unwrap();
            let packet = Packet::decode(&datagram[..size]).unwrap();
            if ip::parse_udp(&packet.payload).is_ok_and(|(.., payload)| payload == [5; 4000]) {
                break;
            }
        }
    })
    .await;
    assert!(long.is_ok(), "the stage dropped a 4028-octet packet");
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_oversized, stats.uplink_drops), (0, 0));
}

/// A TUN with `echo_replies` gets them from the programs.
#[tokio::test]
#[ignore = "needs root"]
async fn the_programs_carry_the_echo_replies_of_a_tun_that_asks_for_them() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let other = gnb.install(2, 1, remote, Some(9), Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4v6(UE, Ipv6::Address(UE6)),
        table: 29100,
        priority: 15100,
    };
    let config = TunConfig::new("oxu1", routing).with_echo_replies();
    let port = TunPort::create(config).unwrap();
    add_tun(&fast_path, port.index());
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();

    for (count, (what, packet)) in (1..).zip(downlink::echo_replies(teid)) {
        peer.send_to(&packet.encode().unwrap(), gnb.local_addr().unwrap())
            .await
            .unwrap();
        until(|| fast_path.stats().unwrap().downlink_packets == count).await;
        assert_eq!(fast_path.stats().unwrap().downlink_packets, count, "{what}");
    }
    assert!(received.try_recv().is_err());
    // The rest is the endpoint's as before.
    for (what, packet) in downlink::left(teid, other) {
        peer.send_to(&packet.encode().unwrap(), gnb.local_addr().unwrap())
            .await
            .unwrap();
        let seen = timeout(SECOND, received.recv()).await;
        assert!(seen.is_ok(), "{what} did not reach userspace");
    }
}

/// A packet of a TUN that is neither IPv4 nor IPv6 goes to the TUN's reader.
#[tokio::test]
#[ignore = "needs root"]
async fn a_packet_that_is_not_ip_goes_to_the_tun_s_reader() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (_gnb, peer, port, _) = short_cut_tunnel(&fast_path, 0x3001).await;
    let other = [0u8; 60];
    packet_socket::inject_as(c"oxu1", 0x88b5, &other);
    let mut packet = vec![0; 2048];
    let read = timeout(SECOND, port.recv(&mut packet)).await;
    assert!(peer.try_recv(&mut [0; 2048]).is_err());
    assert_eq!(packet[..read.unwrap().unwrap()], other);
}

/// A UE's tunnel through a TUN on the fast path, to a peer on this host:
/// the endpoint, the peer's socket and the TUN.
async fn short_cut_tunnel(fast_path: &FastPath, teid: u32) -> (Endpoint, UdpSocket, TunPort, u32) {
    short_cut_tunnel_with(fast_path, teid, |config| config).await
}

/// [`short_cut_tunnel`] through a TUN of the configuration that `tun` makes
/// of the default.
async fn short_cut_tunnel_with(
    fast_path: &FastPath,
    teid: u32,
    tun: impl FnOnce(TunConfig) -> TunConfig,
) -> (Endpoint, UdpSocket, TunPort, u32) {
    let (gnb, received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    // Nobody reads the receiver here: what the programs leave is dropped.
    tokio::spawn(async move {
        let mut received = received;
        while received.recv().await.is_some() {}
    });
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid,
    };
    let local_teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4v6(UE, Ipv6::Address(UE6)),
        table: 29100,
        priority: 15100,
    };
    let port = TunPort::create(tun(TunConfig::new("oxu1", routing))).unwrap();
    add_tun(fast_path, port.index());
    shortcut(fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
    (gnb, peer, port, local_teid)
}

/// A TCP stream through a TUN of the MTU that its tunnel gives it, 8,956
/// octets, behind an N3 of 9,000, both ways, carried by the fast path
/// (`fast`) or by the endpoint in userspace: it arrives byte for byte, and
/// each G-PDU on N3 holds its whole inner packet, none fragmented, the
/// largest as long as N3's MTU.
async fn a_tcp_stream_crosses_a_jumbo_n3(fast: bool) {
    isolate();
    // The UPF in a network namespace of its own, behind a veth of 9,000.
    let upf_namespace = n3_veth("9000");
    ip(&["addr", "add", "198.18.0.1/32", "dev", "lo"]);
    let capture = capture("oxn3a");

    let gnb_namespace = std::fs::File::open("/proc/thread-self/ns/net").unwrap();
    enter(&upf_namespace);
    let (upf, _observed) = UpfSimulator::bind("10.98.0.2:2152".parse().unwrap())
        .await
        .unwrap();
    enter(&gnb_namespace);
    let fast_path = fast.then(|| FastPath::load().unwrap());
    let gnb = bind("10.98.0.1:2152").await;
    let remote = RemoteTunnel {
        address: upf.local_addr().unwrap(),
        teid: 0x1001,
    };
    let downlink_teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let session = Session::new(
        remote.teid,
        RemoteTunnel::new(gnb.local_addr().unwrap(), downlink_teid),
        9,
    );
    upf.set_session(session).unwrap();
    let n6 = TunConfig::new("oxn1", Routing::Upf { ue_address: UE }).with_mtu(9000);
    upf.attach_tun(remote.teid, n6).unwrap();
    let mtu = gnb.tun_mtu(1, 1).unwrap();
    assert_eq!(mtu, 9000 - 20 - 8 - 16);
    let routing = Routing::UeVrf {
        vrf: Vrf::create("oxr1", 29100).unwrap(),
        addresses: Addresses::ipv4(UE),
        metric: 1,
    };
    let config = TunConfig::new("oxu1", routing).with_mtu(mtu);
    let _port = match &fast_path {
        Some(fast_path) => {
            let port = TunPort::create(config).unwrap();
            add_tun(fast_path, port.index());
            shortcut(fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
            Some(port)
        }
        None => {
            gnb.attach_tun(1, 1, config).unwrap();
            None
        }
    };
    ip(&["rule", "add", "pref", "32765", "table", "local"]);
    ip(&["rule", "del", "pref", "0"]);

    let listener = TcpListener::bind((N6, 5001)).await.unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = vec![0; 1 << 20];
        stream.read_exact(&mut data).await.unwrap();
        stream.write_all(&data).await.unwrap();
    });
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind_device(Some(b"oxr1")).unwrap();
    let mut stream = timeout(SECOND, socket.connect((N6, 5001).into()))
        .await
        .unwrap()
        .unwrap();
    let sent: Vec<u8> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
    let mut echoed = vec![0; sent.len()];
    timeout(4 * SECOND, async {
        stream.write_all(&sent).await.unwrap();
        stream.read_exact(&mut echoed).await.unwrap();
    })
    .await
    .expect("the stream stalled");
    assert!(sent == echoed, "TCP data changed in the tunnel");
    server.await.unwrap();
    if let Some(fast_path) = &fast_path {
        let stats = fast_path.stats().unwrap();
        assert_eq!((stats.uplink_oversized, stats.uplink_drops), (0, 0));
        assert!(stats.uplink_packets > 100 && stats.downlink_packets > 100);
    }

    // What N3 carried, both ways.
    let (mut g_pdus, mut largest) = (0, 0);
    for frame in captured(&capture) {
        if frame[12..14] != [0x08, 0x00] {
            continue;
        }
        let outer = &frame[14..];
        let total = usize::from(u16::from_be_bytes([outer[2], outer[3]]));
        assert_eq!(outer[6] & 0x3f | outer[7], 0, "a fragment on N3");
        if outer[9] != 17 || outer[22..24] != [0x08, 0x68] {
            continue;
        }
        // The threads send several G-PDUs at once, which the veth does not
        // cut (UDP_SEGMENT).
        let mut datagrams = &outer[28..total];
        while !datagrams.is_empty() {
            let size = 8 + usize::from(u16::from_be_bytes([datagrams[2], datagrams[3]]));
            let (datagram, rest) = datagrams.split_at(size);
            datagrams = rest;
            let packet = Packet::decode(datagram).unwrap();
            let inner = &packet.payload;
            let length = usize::from(u16::from_be_bytes([inner[2], inner[3]]));
            assert_eq!(length, inner.len(), "a G-PDU without its whole packet");
            (g_pdus, largest) = (g_pdus + 1, largest.max(28 + size));
        }
    }
    assert!(g_pdus > 200, "{g_pdus} G-PDUs");
    assert_eq!(largest, 9000);
}

#[tokio::test]
#[ignore = "needs root"]
async fn a_tcp_stream_crosses_a_jumbo_n3_on_the_fast_path() {
    a_tcp_stream_crosses_a_jumbo_n3(true).await;
}

#[tokio::test]
#[ignore = "needs root"]
async fn a_tcp_stream_crosses_a_jumbo_n3_in_userspace() {
    a_tcp_stream_crosses_a_jumbo_n3(false).await;
}

/// The fast path follows the MTU of N3, which Linux announces: a packet
/// that no longer fits once N3's shrank is the TUN's reader's, whose socket
/// fragments the G-PDU.
#[tokio::test]
#[ignore = "needs root"]
async fn a_packet_that_no_longer_fits_n3_once_its_mtu_shrank_is_left_to_userspace() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (_gnb, peer, port, _) = short_cut_tunnel(&fast_path, 0x5001).await;
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let mut datagram = vec![0; 4096];

    // 1500 octets, the TUN's MTU, and the G-PDU's headers fit the 65536 of
    // the loopback interface.
    application.send_to(&[7; 1472], server).await.unwrap();
    let size = timeout(SECOND, peer.recv(&mut datagram))
        .await
        .expect("the G-PDU did not reach the peer")
        .unwrap();
    assert_eq!(size, 16 + 1500);
    assert_eq!(fast_path.stats().unwrap().uplink_packets, 1);

    // The same packet once the loopback interface has 1500, and the
    // thread of the fast path has heard of it.
    ip(&["link", "set", "lo", "mtu", "1500"]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    application.send_to(&[8; 1472], server).await.unwrap();
    let size = timeout(SECOND, port.recv(&mut datagram))
        .await
        .expect("the TUN's reader did not get the packet")
        .unwrap();
    assert_eq!(ip::parse_udp(&datagram[..size]).unwrap().2, [8; 1472]);
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_packets, stats.uplink_oversized), (1, 1));
    fast_path.check_mtus().unwrap();
}

/// A packet that a helper refuses to make longer, which leaves it as it
/// was, is the TUN's reader's: Linux lets a program make a packet that is
/// not segmented as long as `BPF_SKB_MAX_LEN` (16,064 octets with pages of
/// 4 KiB), so `uplink` cannot give a frame header to one of 17,000 octets,
/// and `encap` cannot push the G-PDU's 44 octets of headers onto one of
/// 16,040. `encap` is refused as well for the packet of a tunnel that the UE
/// runs over its session, VXLAN or GRE, which Linux marks as encapsulated.
#[tokio::test]
#[ignore = "needs root"]
async fn a_packet_that_the_programs_cannot_make_longer_is_left_to_userspace() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let mtu = |config: TunConfig| config.with_mtu(20000);
    let (_gnb, _peer, port, _) = short_cut_tunnel_with(&fast_path, 0x5201, mtu).await;
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let mut packet = vec![0; 1 << 15];
    for (length, fill) in [(16040, 1), (17000, 2)] {
        let payload = vec![fill; length - 28];
        application.send_to(&payload, server).await.unwrap();
        let size = timeout(SECOND, port.recv(&mut packet))
            .await
            .expect("the TUN's reader did not get the packet")
            .unwrap();
        assert_eq!(ip::parse_udp(&packet[..size]).unwrap().2, payload);
    }
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_packets, stats.uplink_drops), (0, 0));
}

/// A packet that left the TUN for the stage while its tunnel's short-cut
/// ended goes to the TUN's reader: no packet is lost at a handover.
#[tokio::test]
#[ignore = "needs root"]
async fn a_packet_whose_short_cut_ends_on_its_way_is_left_to_userspace() {
    isolate();
    let fast_path = Arc::new(FastPath::load().unwrap());
    let (gnb, peer, port, _) = short_cut_tunnel(&fast_path, 0x5101).await;
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid: 0x5101,
    };
    let SocketAddr::V4(local) = gnb.local_addr().unwrap() else {
        panic!("an IPv4 endpoint");
    };
    let teid = gnb.local_teid(1, 1).unwrap();
    let tun = port.index();
    let toggling = {
        let fast_path = fast_path.clone();
        std::thread::spawn(move || {
            for _ in 0..2000 {
                fast_path.end_shortcut(tun);
                fast_path
                    .shortcut(tun, &Shortcut::one(local.into(), teid, remote, Some(9)))
                    .unwrap();
            }
        })
    };
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let (mut sent, mut read) = (0u64, 0u64);
    let mut packet = vec![0; 2048];
    while !toggling.is_finished() {
        for _ in 0..32 {
            application.send_to(&[5; 64], server).await.unwrap();
            sent += 1;
        }
        // What the TUN's reader got meanwhile.
        while let Ok(Ok(_)) = timeout(Duration::ZERO, port.recv(&mut packet)).await {
            read += 1;
        }
    }
    toggling.join().unwrap();
    while let Ok(Ok(_)) = timeout(Duration::from_millis(100), port.recv(&mut packet)).await {
        read += 1;
    }
    let stats = fast_path.stats().unwrap();
    assert_eq!(stats.uplink_drops, 0);
    assert_eq!(stats.uplink_packets + read, sent);
}

/// Have Linux deliver to the sockets of this namespace an injected frame
/// from a loopback address ([`inject`]): it drops one that does not come
/// from this host's own output otherwise, as a local source
/// (`accept_local`) and as one of 127.0.0.0/8 (`route_localnet`).
fn deliver_injected_frames() {
    for device in ["all", "lo"] {
        for setting in ["accept_local", "route_localnet"] {
            let path = format!("/proc/sys/net/ipv4/conf/{device}/{setting}");
            std::fs::write(path, "1").unwrap();
        }
    }
}

/// Send `frame` out of the loopback interface, which receives it as from a
/// peer, with whatever its headers have.
fn inject(frame: &[u8]) {
    inject_on(c"lo", frame);
}

/// Send `frame` out of interface `name`.
fn inject_on(name: &CStr, frame: &[u8]) {
    inject_as(name, libc::ETH_P_IP, frame);
}

/// Send IP packet `packet` out of TUN `name`, as Linux sends a packet that
/// it routes there.
fn send_out_of(name: &CStr, packet: &[u8]) {
    let protocol = if packet[0] >> 4 == 6 {
        libc::ETH_P_IPV6
    } else {
        libc::ETH_P_IP
    };
    inject_as(name, protocol, packet);
}

/// An IPv6 packet with the flow label that Linux gives a flow zeroed.
fn unlabelled(packet: &[u8]) -> Vec<u8> {
    let mut packet = packet.to_vec();
    packet[1] &= 0xf0;
    packet[2..4].fill(0);
    packet
}

/// `decap` checks the outer IPv4 header as Linux does before it delivers a
/// datagram: one that Linux would drop is left to it, and not carried to
/// the TUN.
#[tokio::test]
#[ignore = "needs root"]
async fn a_g_pdu_whose_ipv4_header_linux_refuses_is_not_carried() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (_gnb, _peer, _port, teid) = short_cut_tunnel(&fast_path, 0x6001).await;
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let inner = ip::udp(server, SocketAddrV4::new(UE, 4000), b"downlink").unwrap();
    let gtp = Packet::downlink(teid, 9, inner).encode().unwrap();
    let (peer, local) = (
        SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 9), 2152),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2152),
    );
    let outer = ip::udp(peer, local, &gtp).unwrap();
    let frame = |ip: &[u8]| [&[0; 12][..], &[0x08, 0x00], ip].concat();
    let mut datagram = [0; 64];

    // As a peer sends it.
    inject(&frame(&outer));
    let size = timeout(SECOND, application.recv(&mut datagram))
        .await
        .expect("the injected G-PDU did not reach the UE")
        .unwrap();
    assert_eq!(&datagram[..size], b"downlink");
    assert_eq!(fast_path.stats().unwrap().downlink_packets, 1);

    // A header checksum that does not add up, and a total length longer
    // than the frame, whose checksum does.
    let mut corrupted = outer.clone();
    corrupted[10] ^= 0xff;
    let mut long = outer.clone();
    long[2..4].copy_from_slice(&(outer.len() as u16 + 4).to_be_bytes());
    for refused in [corrupted, checksummed(long)] {
        inject(&frame(&refused));
        let quiet = timeout(Duration::from_millis(300), application.recv(&mut datagram)).await;
        assert!(quiet.is_err(), "the UE got what Linux refuses");
    }
    assert_eq!(fast_path.stats().unwrap().downlink_packets, 1);
}

/// A G-PDU in a frame that is not for the N3 interface's own sockets is left
/// to Linux: one for another host's address, which a promiscuous N3
/// receives and Linux drops, and one of a VLAN, which Linux gives the VLAN's
/// interface. `decap` carried both; the TUN dropped the second as a frame of
/// a VLAN that it does not have.
#[tokio::test]
#[ignore = "needs root"]
async fn a_g_pdu_in_a_frame_that_is_not_for_this_host_is_not_carried() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (_gnb, _peer, _port, teid) = short_cut_tunnel(&fast_path, 0x6101).await;
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let inner = ip::udp(server, SocketAddrV4::new(UE, 4000), b"downlink").unwrap();
    let gtp = Packet::downlink(teid, 9, inner).encode().unwrap();
    let (peer, local) = (
        SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 9), 2152),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2152),
    );
    let outer = ip::udp(peer, local, &gtp).unwrap();
    // The loopback interface's address is all zeros.
    let other_host = [&[2, 0x42, 0, 0, 0, 1][..], &[0; 6], &[0x08, 0x00], &outer].concat();
    let vlan = [&[0; 12][..], &[0x81, 0x00, 0x00, 0x05, 0x08, 0x00], &outer].concat();
    let mut datagram = [0; 64];
    for frame in [other_host, vlan] {
        inject(&frame);
        let quiet = timeout(Duration::from_millis(300), application.recv(&mut datagram)).await;
        assert!(
            quiet.is_err(),
            "the UE got a G-PDU of a frame for another host"
        );
    }
    assert_eq!(fast_path.stats().unwrap().downlink_packets, 0);
}

/// `deliver` takes from the stage what `decap` sent through it, whose
/// destination address is all zeros, and nothing else: not a frame of the
/// far end's own, which Linux sends to a group or to a neighbour, whatever
/// its source address.
#[tokio::test]
#[ignore = "needs root"]
async fn the_stage_delivers_only_what_decap_sent_through_it() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (_gnb, _peer, port, _) = short_cut_tunnel(&fast_path, 0x6201).await;
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let packet = ip::udp(server, SocketAddrV4::new(UE, 4000), b"merged").unwrap();
    let far = CString::new(stages()[1].clone()).unwrap();
    // The source address that `decap` writes: 02:00 and the TUN's index.
    let source = [&[2, 0][..], &port.index().to_be_bytes()].concat();
    let frame = |destination: [u8; 6]| [&destination[..], &source, &[0x08, 0x00], &packet].concat();
    let mut datagram = [0; 64];

    inject_on(&far, &frame([0; 6]));
    let size = timeout(SECOND, application.recv(&mut datagram))
        .await
        .expect("the stage did not deliver what decap sends through it")
        .unwrap();
    assert_eq!(&datagram[..size], b"merged");

    // To a neighbour: the near end takes the frame for another host's.
    inject_on(&far, &frame([2, 0x42, 0, 0, 0, 1]));
    let quiet = timeout(Duration::from_millis(300), application.recv(&mut datagram)).await;
    assert!(
        quiet.is_err(),
        "the stage delivered a frame that decap did not send"
    );
}

/// The ends of the stage have addresses of their own, whose first two
/// octets are not those that `decap` writes, and no ARP.
#[tokio::test]
#[ignore = "needs root"]
async fn the_ends_of_the_stage_have_addresses_apart_from_decap_s_and_no_arp() {
    isolate();
    let _fast_path = FastPath::load().unwrap();
    let ends = stages();
    let addresses: Vec<String> = (ends.iter())
        .map(|end| std::fs::read_to_string(format!("/sys/class/net/{end}/address")).unwrap())
        .collect();
    assert_eq!(addresses, ["02:01:00:00:00:01\n", "02:01:00:00:00:02\n"]);
    for end in &ends {
        let flags = std::fs::read_to_string(format!("/sys/class/net/{end}/flags")).unwrap();
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).unwrap();
        assert_ne!(flags & libc::IFF_NOARP as u32, 0, "{end} has ARP");
    }
}

/// The ECN field of the packets of a tunnel, as RFC 6040 has a tunnel
/// endpoint treat it in its normal mode: `encap` copies the inner packet's
/// into the G-PDU's IPv4 header (§4.1), whose DSCP stays 0, and `decap`
/// passes a Congestion Experienced mark of the G-PDU down to an inner packet
/// that is ECN-capable (§4.2), whose IPv4 checksum it brings up to date. It
/// leaves to the endpoint a packet that is not, which the endpoint drops
/// and counts.
#[tokio::test]
#[ignore = "needs root"]
async fn the_ecn_field_crosses_the_tunnel_both_ways() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (gnb, peer, _port, teid) = short_cut_tunnel(&fast_path, 0x6301).await;
    // The G-PDUs that `decap` leaves reach the endpoint.
    deliver_injected_frames();
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let mut datagram = [0; 256];

    // Not-ECT, ECT(1), ECT(0) and CE, each with a DSCP that stays inside.
    let n3 = capture("lo");
    for ecn in 0..4 {
        let tos: libc::c_int = 0xb8 | ecn;
        // SAFETY: an int and its length.
        let status = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&application),
                libc::IPPROTO_IP,
                libc::IP_TOS,
                (&raw const tos).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
        application.send_to(b"uplink", server).await.unwrap();
        timeout(SECOND, peer.recv(&mut datagram))
            .await
            .unwrap()
            .unwrap();
    }
    let mut outer: Vec<u8> = (captured(&n3).iter())
        .filter(|frame| frame[12..14] == [0x08, 0x00] && frame[14 + 9] == 17)
        .filter(|frame| frame[14 + 22..14 + 24] == [0x08, 0x68])
        .map(|frame| frame[14 + 1])
        .collect();
    // The loopback interface shows each frame as sent and as received.
    outer.dedup();
    assert_eq!(outer, [0, 1, 2, 3]);
    assert_eq!(fast_path.stats().unwrap().uplink_packets, 4);

    // A G-PDU of each ECN field around an inner packet of each.
    let (from, to) = (
        SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 9), 2152),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2152),
    );
    let tun = capture("oxu1");
    let mut carried = 0;
    for outer in 0..4u8 {
        for inner in 0..4u8 {
            let mut packet = ip::udp(server, SocketAddrV4::new(UE, 4000), b"downlink").unwrap();
            packet[1] = inner;
            let gtp = Packet::downlink(teid, 9, checksummed(packet))
                .encode()
                .unwrap();
            let mut g_pdu = ip::udp(from, to, &gtp).unwrap();
            g_pdu[1] = outer;
            inject(&[&[0; 12][..], &[0x08, 0x00], &checksummed(g_pdu)].concat());
            let taken = timeout(Duration::from_millis(300), application.recv(&mut datagram)).await;
            if outer == 0b11 && inner == 0 {
                assert!(taken.is_err(), "the UE got a Not-ECT packet under CE");
                continue;
            }
            // The UE takes the others, so their IPv4 checksum adds up.
            taken.expect("the UE did not get the packet").unwrap();
            carried += 1;
        }
    }
    // An IPv6 packet of each ECN field in a G-PDU of CE, which no socket
    // takes: the TUN has no IPv6.
    for inner in 0..4u8 {
        let mut packet = ipv6(SERVER6.ip().to_owned(), UE6, 59, &[]);
        packet[1] = inner << 4;
        let gtp = Packet::downlink(teid, 9, packet).encode().unwrap();
        let mut g_pdu = ip::udp(from, to, &gtp).unwrap();
        g_pdu[1] = 0b11;
        inject(&[&[0; 12][..], &[0x08, 0x00], &checksummed(g_pdu)].concat());
        carried += u64::from(inner != 0);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let inner: Vec<u8> = (captured(&tun).iter())
        .filter_map(|packet| match packet[0] >> 4 {
            4 if packet[22..24] == 4000u16.to_be_bytes() => Some(packet[1] & 0b11),
            6 => Some(packet[1] >> 4 & 0b11),
            _ => None,
        })
        .collect();
    // ECT(1) goes down to ECT(0), CE to ECT(1) and ECT(0); a Not-ECT packet
    // under CE is dropped (RFC 6040 §4.2).
    let expected: [&[u8]; 5] = [
        &[0, 1, 2, 3],
        &[0, 1, 1, 3],
        &[0, 1, 2, 3],
        &[3, 3, 3],
        &[3, 3, 3],
    ];
    assert_eq!(inner, expected.concat());
    assert_eq!(fast_path.stats().unwrap().downlink_packets, carried);
    assert_eq!(gnb.stats().ce_on_not_ect, 2);
}

/// The ones' complement sum of `octets`, as a checksum.
fn internet_checksum(octets: &[u8]) -> u16 {
    let sum = octets
        .chunks(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)])))
        .sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    !((sum & 0xffff) + (sum >> 16)) as u16
}

/// A TCP segment of `payload` from `source` to `destination`, with sequence
/// number `sequence`, as a sender's stack writes a segment of a stream: in
/// IPv4 with Identification `id` and Don't Fragment set.
fn tcp_segment(
    source: SocketAddr,
    destination: SocketAddr,
    id: u16,
    sequence: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = [
        &source.port().to_be_bytes()[..],
        &destination.port().to_be_bytes(),
        &sequence.to_be_bytes(),
        &1u32.to_be_bytes(),
        // A header of 20 octets, ACK, a window, the checksum and no urgent
        // pointer.
        &[0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0],
        payload,
    ]
    .concat();
    let length = tcp.len() as u16;
    let pseudo = match (source.ip(), destination.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => [
            &source.octets()[..],
            &destination.octets(),
            &[0, 6],
            &length.to_be_bytes(),
        ]
        .concat(),
        (IpAddr::V6(source), IpAddr::V6(destination)) => [
            &source.octets()[..],
            &destination.octets(),
            &u32::from(length).to_be_bytes(),
            &[0, 0, 0, 6],
        ]
        .concat(),
        _ => unreachable!("two families"),
    };
    let sum = internet_checksum(&[pseudo, tcp.clone()].concat());
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let ip = [
                &[0x45, 0][..],
                &(20 + length).to_be_bytes(),
                &id.to_be_bytes(),
                &[0x40, 0, 64, 6, 0, 0],
                &source.octets(),
                &destination.octets(),
            ]
            .concat();
            checksummed([ip, tcp].concat())
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => ipv6(source, destination, 6, &tcp),
        _ => unreachable!("two families"),
    }
}

/// The TCP segments that the tunnels bring down are merged on their way to
/// their TUNs, as a network card merges what it receives (GRO): a burst of
/// segments of a flow reaches its TUN in fewer packets, its octets in their
/// order. The segments of two TUNs whose UEs share an address and the flow
/// are not merged together. A packet of another protocol is not merged, nor
/// a segment with no payload, an ACK, which has nothing to merge.
#[tokio::test]
#[ignore = "needs root"]
async fn the_tcp_segments_of_a_tunnel_reach_its_tun_merged() {
    isolate();
    // The peer behind a veth, N3, which takes a burst of G-PDUs at once, as
    // a network card's queue gives them: one send of the peer's socket,
    // which Linux splits into datagrams when the veth transmits it.
    // SAFETY: gettid has no preconditions.
    let here = unsafe { libc::gettid() }.to_string();
    let peer = std::thread::spawn(move || {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let veth = ["type", "veth", "peer", "name", "oxn3a", "netns", &here];
        ip(&[&["link", "add", "oxn3b"], &veth[..]].concat());
        let off = ["-K", "oxn3b", "tx-udp-segmentation", "off"];
        assert!(
            std::process::Command::new("ethtool")
                .args(off)
                .status()
                .unwrap()
                .success()
        );
        ip(&["addr", "add", "10.98.0.2/24", "dev", "oxn3b"]);
        ip(&["link", "set", "oxn3b", "up"]);
        std::net::UdpSocket::bind("10.98.0.2:2152").unwrap()
    })
    .join()
    .unwrap();
    ip(&["addr", "add", "10.98.0.1/24", "dev", "oxn3a"]);
    ip(&["link", "set", "oxn3a", "up"]);
    let fast_path = FastPath::load().unwrap();
    let near = stages()
        .into_iter()
        .find(|name| name.ends_with('a'))
        .unwrap();
    let gnb = bind("10.98.0.1:2152").await;
    let mut tunnels = Vec::new();
    for ue in 1..=2u8 {
        let remote = RemoteTunnel {
            address: peer.local_addr().unwrap(),
            teid: 0x7000 + u32::from(ue),
        };
        let teid = gnb
            .install(u32::from(ue), 1, remote, Some(9), Payload::Ip)
            .unwrap();
        let routing = Routing::UeVrf {
            vrf: Vrf::create(format!("oxr{ue}"), 29100 + u32::from(ue)).unwrap(),
            addresses: Addresses::ipv4v6(UE, Ipv6::Address(UE6)),
            metric: 1,
        };
        let port = TunPort::create(TunConfig::new(format!("oxu{ue}"), routing)).unwrap();
        add_tun(&fast_path, port.index());
        let session = (u32::from(ue), 1);
        shortcut(&fast_path, &gnb, session, remote, Some(9), port.index()).unwrap();
        tunnels.push((teid, capture(port.name()), port));
    }
    let stage = capture(&near);
    let gnb = gnb.local_addr().unwrap();
    let server = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 80));
    let datagram = ip::udp(
        SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 80),
        SocketAddrV4::new(UE, 4001),
        b"downlink",
    )
    .unwrap();
    let g_pdu = Packet::downlink(tunnels[0].0, 9, datagram)
        .encode()
        .unwrap();
    peer.send_to(&g_pdu, gnb).unwrap();
    // A stream in each family for each UE, of eight segments: their packets
    // have one length, 1,040 octets, so that one send carries them all.
    let flows = [
        (server, SocketAddr::from((UE, 4000)), 1000),
        (SocketAddr::V6(SERVER6), SocketAddr::from((UE6, 4000)), 980),
    ];
    let octets = |ue: usize, size: usize| -> Vec<u8> {
        (0..8 * size).map(|i| (i % 251 + ue) as u8).collect()
    };
    // An ACK of each family to the first UE, which has nothing to merge.
    for (source, destination, size) in flows {
        let ack = tcp_segment(source, destination, 9, 8 * size as u32, b"");
        let g_pdu = Packet::downlink(tunnels[0].0, 9, ack).encode().unwrap();
        peer.send_to(&g_pdu, gnb).unwrap();
    }
    let mut burst = Vec::new();
    for segment in 0..8 {
        for (index, (teid, ..)) in tunnels.iter().enumerate() {
            for (source, destination, size) in flows {
                let payload = &octets(index, size)[segment * size..][..size];
                let sequence = (segment * size) as u32;
                let inner = tcp_segment(source, destination, segment as u16, sequence, payload);
                burst.push(Packet::downlink(*teid, 9, inner).encode().unwrap());
            }
        }
    }
    let size = burst[0].len() as libc::c_int;
    assert!(burst.iter().all(|g_pdu| g_pdu.len() == size as usize));
    // SAFETY: an int and its length.
    let status = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&peer),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            (&raw const size).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    peer.send_to(&burst.concat(), gnb).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    for (index, (_, capture, port)) in tunnels.iter().enumerate() {
        let received = captured(capture);
        for (source, _, size) in flows {
            // Where the source address and the protocol are, and the length
            // of the headers.
            let (from, at, protocol, skip) = match source.ip() {
                IpAddr::V4(ip) => (ip.octets().to_vec(), 12..16, 9, 40),
                IpAddr::V6(ip) => (ip.octets().to_vec(), 8..24, 6, 60),
            };
            let packets: Vec<&Vec<u8>> = received
                .iter()
                .filter(|packet| packet.len() > skip && packet[at.clone()] == from[..])
                .filter(|packet| packet[protocol] == 6)
                .collect();
            let stream: Vec<u8> = packets
                .iter()
                .flat_map(|packet| packet[skip..].to_vec())
                .collect();
            let name = port.name();
            assert!(
                stream == octets(index, size),
                "{name}: the stream from {source} changed"
            );
            assert!(
                packets.len() < 8,
                "{name}: {} packets from {source}",
                packets.len()
            );
            let acks = (received.iter())
                .filter(|packet| packet.len() == skip && packet[at.clone()] == from[..])
                .count();
            assert_eq!(acks, usize::from(index == 0), "{name}: ACKs from {source}");
        }
    }
    // What `decap` sent through the stage: the frames of its source
    // address. The uplink crosses the stage the other way.
    let merged: Vec<Vec<u8>> = captured(&stage)
        .into_iter()
        .filter(|frame| frame[6..8] == [0x02, 0x00])
        .collect();
    assert!(!merged.is_empty());
    // A TCP segment with a payload, behind headers of 20 octets.
    let data = |frame: &Vec<u8>| match [frame[12], frame[13]] {
        [0x08, 0x00] => frame[23] == 6 && frame.len() > 14 + 40,
        [0x86, 0xdd] => frame[20] == 6 && frame.len() > 14 + 60,
        _ => false,
    };
    assert!(
        merged.iter().all(data),
        "a packet of another protocol, or with no payload, crossed the stage"
    );
    assert_eq!(fast_path.stats().unwrap().downlink_packets, 35);
}

/// A G-PDU whose headers are not in the linear part of its packet, as a
/// network card or a splice leaves them in pages, is carried as any other.
#[tokio::test]
#[ignore = "needs root"]
async fn a_g_pdu_whose_headers_are_in_pages_is_carried() {
    use std::os::fd::AsRawFd;
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (_gnb, peer, _port, teid) = short_cut_tunnel(&fast_path, 0x6101).await;
    peer.connect("127.0.0.1:2152").await.unwrap();
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let inner = ip::udp(server, SocketAddrV4::new(UE, 4000), b"downlink").unwrap();
    let gtp = Packet::downlink(teid, 9, inner).encode().unwrap();
    // Spliced from a pipe, the payload of the datagram stays in the pipe's
    // page: the linear part of the packet ends with its UDP header.
    let mut pipe = [0; 2];
    // SAFETY: two descriptors, which the call fills; then the message and
    // its length; then the descriptors, without offsets.
    unsafe {
        assert_eq!(libc::pipe(pipe.as_mut_ptr()), 0);
        let written = libc::write(pipe[1], gtp.as_ptr().cast(), gtp.len());
        assert_eq!(written, gtp.len() as isize);
        let (none, out) = (std::ptr::null_mut(), peer.as_raw_fd());
        let spliced = libc::splice(pipe[0], none, out, none, gtp.len(), 0);
        assert_eq!(
            spliced,
            gtp.len() as isize,
            "{}",
            io::Error::last_os_error()
        );
        libc::close(pipe[0]);
        libc::close(pipe[1]);
    }
    let mut datagram = [0; 64];
    let size = timeout(SECOND, application.recv(&mut datagram))
        .await
        .expect("the spliced G-PDU did not reach the UE")
        .unwrap();
    assert_eq!(&datagram[..size], b"downlink");
    assert_eq!(fast_path.stats().unwrap().downlink_packets, 1);
}

#[tokio::test]
#[ignore = "needs root"]
async fn a_peer_on_this_host_is_reached_through_loopback_whatever_its_address() {
    isolate();
    // N3 addresses that are not loopback ones, on a device that carries
    // nothing: Linux routes between them through `lo`.
    ip(&["link", "add", "oxdummy", "type", "dummy"]);
    ip(&["addr", "add", "10.99.0.1/24", "dev", "oxdummy"]);
    ip(&["addr", "add", "10.99.0.2/24", "dev", "oxdummy"]);
    ip(&["link", "set", "oxdummy", "up"]);
    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("10.99.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("10.99.0.2:2152").await.unwrap();
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid: 0x4001,
    };
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    let port = TunPort::create(TunConfig::new("oxu1", routing)).unwrap();
    add_tun(&fast_path, port.index());
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();

    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    application.send_to(b"uplink", server).await.unwrap();
    let mut datagram = vec![0; 2048];
    let (size, from) = timeout(SECOND, peer.recv_from(&mut datagram))
        .await
        .expect("the uplink did not reach a peer on this host")
        .unwrap();
    assert_eq!(from, gnb.local_addr().unwrap());
    let packet = Packet::decode(&datagram[..size]).unwrap();
    assert_eq!(ip::parse_udp(&packet.payload).unwrap().2, b"uplink");
    let reply = ip::udp(server, SocketAddrV4::new(UE, 4000), b"downlink").unwrap();
    let reply = Packet::downlink(teid, 9, reply).encode().unwrap();
    peer.send_to(&reply, from).await.unwrap();
    let size = timeout(SECOND, application.recv(&mut datagram))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&datagram[..size], b"downlink");
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_packets, stats.downlink_packets), (1, 1));
    assert!(received.try_recv().is_err(), "a G-PDU reached userspace");
}

#[tokio::test]
#[ignore = "needs root"]
async fn a_peer_on_another_host_is_reached_through_the_interface_of_its_route() {
    isolate();
    // The N3 address is on a device that carries nothing, and the peer in
    // another network namespace, behind a veth: N3 is that veth.
    ip(&["link", "add", "oxdummy", "type", "dummy"]);
    ip(&["addr", "add", "10.99.0.1/32", "dev", "oxdummy"]);
    ip(&["link", "set", "oxdummy", "up"]);
    // SAFETY: gettid has no preconditions.
    let here = unsafe { libc::gettid() }.to_string();
    let peer = std::thread::spawn(move || {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let veth = ["type", "veth", "peer", "name", "oxn3a", "netns", &here];
        ip(&[&["link", "add", "oxn3b"], &veth[..]].concat());
        ip(&["addr", "add", "10.98.0.2/24", "dev", "oxn3b"]);
        ip(&["link", "set", "oxn3b", "up"]);
        ip(&["route", "add", "10.99.0.1/32", "via", "10.98.0.1"]);
        // The socket stays in the namespace it was made in.
        std::net::UdpSocket::bind("10.98.0.2:2152").unwrap()
    })
    .join()
    .unwrap();
    peer.set_nonblocking(true).unwrap();
    let peer = UdpSocket::from_std(peer).unwrap();
    ip(&["addr", "add", "10.98.0.1/24", "dev", "oxn3a"]);
    ip(&["link", "set", "oxn3a", "up"]);

    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("10.99.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid: 0x4001,
    };
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    let port = TunPort::create(TunConfig::new("oxu1", routing)).unwrap();
    add_tun(&fast_path, port.index());
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
    let decap = ["oxn3a", "oxdummy", "lo"].map(ingress_programs);
    assert_eq!(decap, [1, 0, 0]);

    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    application.send_to(b"uplink", server).await.unwrap();
    let mut datagram = vec![0; 2048];
    let (size, from) = timeout(SECOND, peer.recv_from(&mut datagram))
        .await
        .expect("the uplink did not leave through the route to the peer")
        .unwrap();
    assert_eq!(from, gnb.local_addr().unwrap());
    let packet = Packet::decode(&datagram[..size]).unwrap();
    assert_eq!(ip::parse_udp(&packet.payload).unwrap().2, b"uplink");
    // As through the TUN's writer, Linux checks the inner packet: one whose
    // payload changed on the way does not reach the application.
    let reply = ip::udp(server, SocketAddrV4::new(UE, 4000), b"downlink").unwrap();
    let mut damaged = reply.clone();
    *damaged.last_mut().unwrap() ^= 1;
    for inner in [damaged, reply] {
        let reply = Packet::downlink(teid, 9, inner).encode().unwrap();
        peer.send_to(&reply, from).await.unwrap();
    }
    let size = timeout(SECOND, application.recv(&mut datagram))
        .await
        .expect("the downlink did not come back through the route to the peer")
        .unwrap();
    assert_eq!(&datagram[..size], b"downlink");
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_packets, stats.downlink_packets), (1, 2));
    assert!(received.try_recv().is_err(), "a G-PDU reached userspace");
}

#[tokio::test]
#[ignore = "needs root"]
async fn two_fast_paths_share_an_n3_interface() {
    isolate();
    // As two processes on one host, or two containers on its network: each
    // has its stage, and what one's programs do not handle reaches the
    // other's.
    let fast_paths = [FastPath::load().unwrap(), FastPath::load().unwrap()];
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let mut applications = Vec::new();
    for (i, fast_path) in (1u8..).zip(&fast_paths) {
        let gnb = bind(&format!("127.0.0.{i}:2152")).await;
        let remote = RemoteTunnel {
            address: peer.local_addr().unwrap(),
            teid: 0x5000 + u32::from(i),
        };
        let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
        let address = Ipv4Addr::new(198, 19, 2, i);
        let routing = Routing::UePolicy {
            addresses: Addresses::ipv4(address),
            table: 29100 + u32::from(i),
            priority: 15100 + u32::from(i),
        };
        let port = TunPort::create(TunConfig::new(format!("oxm{i}"), routing)).unwrap();
        add_tun(fast_path, port.index());
        shortcut(fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
        let application = UdpSocket::bind((address, 4000)).await.unwrap();
        applications.push((gnb, port, teid, address, application));
    }
    decap_on("lo", 2);
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let mut datagram = vec![0; 2048];
    for (gnb, _, teid, address, application) in &applications {
        let reply = ip::udp(server, SocketAddrV4::new(*address, 4000), b"downlink").unwrap();
        let reply = Packet::downlink(*teid, 9, reply).encode().unwrap();
        peer.send_to(&reply, gnb.local_addr().unwrap())
            .await
            .unwrap();
        let size = timeout(SECOND, application.recv(&mut datagram))
            .await
            .expect("the first fast path kept the second one's G-PDU from its program")
            .unwrap();
        assert_eq!(&datagram[..size], b"downlink");
    }
    for fast_path in &fast_paths {
        assert_eq!(fast_path.stats().unwrap().downlink_packets, 1);
    }
}

/// A policy-routed TUN of a UE at `address`, on the fast path.
fn policy_tun(fast_path: &FastPath, name: &str, address: Ipv4Addr, table: u32) -> TunPort {
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(address),
        table,
        priority: 15100 + (table - 29100),
    };
    let port = TunPort::create(TunConfig::new(name, routing)).unwrap();
    add_tun(fast_path, port.index());
    port
}

/// A TUN has one tunnel's short-cut. Given a second tunnel's, it leaves the
/// first's: the downlink of the first is the endpoint's again.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tun_given_another_tunnel_leaves_the_first() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let tunnel = |teid| RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid,
    };
    let first = gnb
        .install(1, 1, tunnel(0x6101), Some(9), Payload::Ip)
        .unwrap();
    gnb.install(2, 1, tunnel(0x6102), Some(9), Payload::Ip)
        .unwrap();
    let address = Ipv4Addr::new(198, 19, 4, 2);
    let port = policy_tun(&fast_path, "oxn1", address, 29103);
    shortcut(
        &fast_path,
        &gnb,
        (1, 1),
        tunnel(0x6101),
        Some(9),
        port.index(),
    )
    .unwrap();
    shortcut(
        &fast_path,
        &gnb,
        (2, 1),
        tunnel(0x6102),
        Some(9),
        port.index(),
    )
    .unwrap();

    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let downlink = ip::udp(server, SocketAddrV4::new(address, 4000), b"downlink").unwrap();
    let downlink = Packet::downlink(first, 9, downlink).encode().unwrap();
    peer.send_to(&downlink, gnb.local_addr().unwrap())
        .await
        .unwrap();
    let delivered = timeout(SECOND, received.recv())
        .await
        .expect("the first tunnel's downlink is the endpoint's")
        .unwrap();
    assert_eq!((delivered.ran_id, delivered.packet.teid), (1, first));
}

/// A tunnel given another local TEID, and short-cut again, leaves the
/// short-cut of the old one: a downlink to the old TEID reaches no TUN, and is
/// the endpoint's, which has no tunnel of it.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tunnel_given_another_local_teid_leaves_the_short_cut_of_the_old_one() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid: 0x6201,
    };
    gnb.install_with_teid(1, 1, 0x7001, remote, Some(9), Payload::Ip)
        .unwrap();
    let address = Ipv4Addr::new(198, 19, 5, 2);
    let port = policy_tun(&fast_path, "oxt1", address, 29104);
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
    gnb.install_with_teid(1, 1, 0x7002, remote, Some(9), Payload::Ip)
        .unwrap();
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();

    let application = UdpSocket::bind((address, 4000)).await.unwrap();
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let downlink = ip::udp(server, SocketAddrV4::new(address, 4000), b"old TEID").unwrap();
    let downlink = Packet::downlink(0x7001, 9, downlink).encode().unwrap();
    peer.send_to(&downlink, gnb.local_addr().unwrap())
        .await
        .unwrap();
    let counted = async {
        while gnb.stats().unknown_teid_g_pdus == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(SECOND, counted)
        .await
        .expect("the endpoint has the old TEID's downlink");
    let mut datagram = vec![0; 2048];
    let reached = timeout(Duration::from_millis(100), application.recv(&mut datagram)).await;
    assert!(reached.is_err(), "the old TEID's downlink reached the TUN");
}

/// The programs send to the GTP-U port of a peer: a tunnel to another port
/// of it gets no short-cut.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tunnel_to_another_port_gets_no_short_cut() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let gnb = bind("127.0.0.1:2152").await;
    let remote = RemoteTunnel {
        address: "127.0.0.8:2153".parse().unwrap(),
        teid: 0x1001,
    };
    gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let port = ue_tun(&fast_path, Addresses::ipv4(UE));
    let error = shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
}

/// Whether device `name` computes the checksums of what it sends, as
/// SIOCETHTOOL says.
fn tx_checksum(name: &str) -> u32 {
    ethtool_value(name, 0x16)
}

/// The value that ethtool command `command` (`ETHTOOL_G…`) reads of device
/// `name`.
fn ethtool_value(name: &str, command: u32) -> u32 {
    const SIOCETHTOOL: libc::Ioctl = 0x8946;
    let mut value = [command, 0];
    // SAFETY: ifreq is plain data, for which all zeros is valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (target, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *target = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_data = value.as_mut_ptr().cast();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    // SAFETY: the request and the value it points to outlive the call.
    let status = unsafe {
        libc::ioctl(
            std::os::fd::AsRawFd::as_raw_fd(&socket),
            SIOCETHTOOL,
            &mut request,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    value[1]
}

/// The near end of the stage, `oxs…a`, which the UEs' packets are sent
/// through before their encapsulation, has its TX checksum offload off: the
/// packets leave it with their checksums.
#[tokio::test]
#[ignore = "needs root"]
async fn the_stage_completes_the_checksums_of_what_it_sends() {
    isolate();
    let _fast_path = FastPath::load().unwrap();
    let near: Vec<String> = stages()
        .into_iter()
        .filter(|name| name.ends_with('a'))
        .collect();
    assert_eq!(near.len(), 1, "{near:?}");
    assert_eq!(tx_checksum(&near[0]), 0, "{}", near[0]);
}

/// GRO is on at the near end of the stage alone: the far end, which `encap`
/// is at, merges nothing, so that the UEs' segments that the near end split
/// stay as short as N3 takes them.
#[tokio::test]
#[ignore = "needs root"]
async fn the_stage_merges_at_its_near_end_alone() {
    isolate();
    let _fast_path = FastPath::load().unwrap();
    let ends = stages();
    let gro: Vec<u32> = ends.iter().map(|end| ethtool_value(end, 0x2b)).collect();
    assert_eq!(gro, [1, 0], "{ends:?}");
}

/// The datagrams of a peer reach their TUNs in the order in which it sent
/// them, where some arrive merged: from a veth, if the peer sends them with
/// `UDP_SEGMENT`, or because the interface merges them (`rx-gro-list`).
///
/// The programs carry them all and count each once, also where a merged
/// datagram has those of two tunnels. An Echo Reply among them goes to
/// userspace, which checks the UDP checksum of its G-PDU.
async fn merged_datagrams_arrive_in_order(by_the_interface: bool) {
    const ROUNDS: usize = 200;
    const PARTS: usize = 8;
    isolate();
    let peer_namespace = n3_veth("1500");
    if by_the_interface {
        ethtool(&["-K", "oxn3a", "gro", "on", "rx-gro-list", "on"]);
    }
    // One receive queue. Otherwise, a veth receives on the CPU of the sender.
    std::fs::write("/sys/class/net/oxn3a/queues/rx-0/rps_cpus", "1").unwrap();
    let peer = std::thread::spawn(move || {
        enter(&peer_namespace);
        if by_the_interface {
            ethtool(&["-K", "oxn3b", "tx-udp-segmentation", "off"]);
        }
        std::net::UdpSocket::bind("10.98.0.2:2152").unwrap()
    })
    .join()
    .unwrap();
    // Linux before 6.6.121 keeps a part of the sender's buffer for each datagram
    // that `rx-gro-list` merged and that is cut again. The buffer lasts for all.
    set(&peer, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, 8 << 20);
    let capture = capture("oxn3a");

    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("10.98.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let mut ues = Vec::new();
    for (ran_id, address) in [(1, UE), (2, Ipv4Addr::new(198, 19, 3, 2))] {
        let remote = RemoteTunnel::new("10.98.0.2:2152".parse().unwrap(), 0x7000 + ran_id);
        let teid = gnb
            .install(ran_id, 1, remote, Some(9), Payload::Ip)
            .unwrap();
        let name = format!("oxu{ran_id}");
        let port = policy_tun(&fast_path, &name, address, 29100 + ran_id);
        shortcut(&fast_path, &gnb, (ran_id, 1), remote, Some(9), port.index()).unwrap();
        let socket = UdpSocket::bind((address, 4000)).await.unwrap();
        ues.push((teid, address, port, socket));
    }

    let server = Ipv4Addr::new(203, 0, 113, 9);
    let sending = async {
        let mut sent = [0u32; 2];
        let mut next = |ue: usize| {
            let (teid, address, ..) = &ues[ue];
            let mut payload = [0; 100];
            payload[..4].copy_from_slice(&sent[ue].to_be_bytes());
            sent[ue] += 1;
            let to = SocketAddrV4::new(*address, 4000);
            let packet = ip::udp(SocketAddrV4::new(server, 9), to, &payload).unwrap();
            Packet::downlink(*teid, 9, packet).encode().unwrap()
        };
        for round in 0..ROUNDS {
            // The first datagram of a merged one is of either tunnel in turn, and
            // so is the single datagram behind it.
            let first = round % 2;
            let mut parts: Vec<_> = (0..PARTS).map(|part| next((first + part) % 2)).collect();
            if round == ROUNDS / 2 {
                let (teid, address, ..) = &ues[first];
                let request =
                    icmp::echo_request((*address).into(), server.into(), 7, 1, &[0; 100]).unwrap();
                let reply = icmp::reply_to(&request).unwrap();
                parts.insert(3, Packet::downlink(*teid, 9, reply).encode().unwrap());
            }
            segment_size(&peer, parts[0].len());
            peer.send_to(&parts.concat(), "10.98.0.1:2152").unwrap();
            segment_size(&peer, 0);
            peer.send_to(&next(first), "10.98.0.1:2152").unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let (left, replies) = (AtomicU64::new(0), AtomicU64::new(0));
    let userspace = async {
        while let Some(packet) = received.recv().await {
            let payload = &packet.packet.payload;
            if icmp::parse_echo(payload).is_ok() {
                replies.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // As a program does with what the fast path leaves.
            left.fetch_add(1, Ordering::Relaxed);
            let (.., port, _) = &ues[packet.ran_id as usize - 1];
            port.send(payload).await.unwrap();
        }
    };
    // Half of the parts of each round, and the single datagram of every other.
    let expected = ROUNDS * PARTS / 2 + ROUNDS / 2;
    let arriving = async |socket: &UdpSocket| {
        let mut numbers = Vec::new();
        let mut payload = [0; 128];
        while numbers.len() < expected {
            let Ok(length) = timeout(SECOND, socket.recv(&mut payload)).await else {
                break;
            };
            assert_eq!(length.unwrap(), 100);
            numbers.push(u32::from_be_bytes(payload[..4].try_into().unwrap()));
        }
        numbers
    };
    let arrived = tokio::select! {
        () = userspace => unreachable!("the endpoint is open"),
        ((), first, second) = async {
            tokio::join!(sending, arriving(&ues[0].3), arriving(&ues[1].3))
        } => [first, second],
    };

    for (ue, numbers) in arrived.iter().enumerate() {
        // Where a datagram came after a later one, and those around it.
        let overtaken: Vec<_> = (1..numbers.len())
            .filter(|&at| numbers[at] < numbers[at - 1])
            .map(|at| &numbers[at.saturating_sub(4)..(at + 4).min(numbers.len())])
            .collect();
        assert!(overtaken.is_empty(), "UE {}: {overtaken:?}", ue + 1);
        assert_eq!(numbers.len(), expected, "UE {}", ue + 1);
    }
    let left = left.into_inner();
    assert_eq!((left, replies.into_inner()), (0, 1), "in userspace");
    assert_eq!(
        fast_path.stats().unwrap().downlink_packets,
        2 * expected as u64
    );
    let longest = captured(&capture).iter().map(Vec::len).max();
    assert!(longest > Some(1_000), "no datagram was merged: {longest:?}");
}

#[tokio::test]
#[ignore = "needs root"]
async fn the_merged_datagrams_of_a_peer_arrive_in_order() {
    merged_datagrams_arrive_in_order(false).await;
}

#[tokio::test]
#[ignore = "needs root"]
async fn what_the_interface_merges_arrives_in_order() {
    merged_datagrams_arrive_in_order(true).await;
}

/// Runs `ethtool` with these arguments.
fn ethtool(args: &[&str]) {
    let status = std::process::Command::new("ethtool").args(args).status();
    assert!(status.expect("ethtool").success(), "ethtool {args:?}");
}

/// Linux cuts what this socket sends to datagrams of `size` octets, or sends it
/// whole with 0.
fn segment_size(socket: &std::net::UdpSocket, size: usize) {
    set(
        socket,
        libc::SOL_UDP,
        libc::UDP_SEGMENT,
        size as libc::c_int,
    );
}

/// No downlink is lost when the fast path is dropped while merged datagrams
/// arrive, also while a child process starts: userspace carries what the programs
/// no longer do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root"]
async fn a_drop_of_the_fast_path_loses_no_merged_datagram() {
    const SENDS: u32 = 4_000;
    const PARTS: u32 = 4;
    isolate();
    let peer_namespace = n3_veth("1500");
    let peer = std::thread::spawn(move || {
        enter(&peer_namespace);
        std::net::UdpSocket::bind("10.98.0.2:2152").unwrap()
    })
    .join()
    .unwrap();
    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("10.98.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel::new("10.98.0.2:2152".parse().unwrap(), 0x7001);
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let port = policy_tun(&fast_path, "oxu1", UE, 29100);
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), port.index()).unwrap();
    let ue = UdpSocket::bind((UE, 4000)).await.unwrap();
    set(&ue, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, 8 << 20);

    let sending = std::thread::spawn(move || {
        for send in 0..SENDS {
            let parts: Vec<_> = (send * PARTS..(send + 1) * PARTS)
                .map(|number| {
                    let mut payload = [0; 100];
                    payload[..4].copy_from_slice(&number.to_be_bytes());
                    let (from, to) = ("203.0.113.9:9".parse(), SocketAddrV4::new(UE, 4000));
                    let packet = ip::udp(from.unwrap(), to, &payload).unwrap();
                    Packet::downlink(teid, 9, packet).encode().unwrap()
                })
                .collect();
            segment_size(&peer, parts[0].len());
            peer.send_to(&parts.concat(), "10.98.0.1:2152").unwrap();
            std::thread::sleep(Duration::from_micros(100));
        }
    });
    let left = AtomicU64::new(0);
    let userspace = async {
        while let Some(packet) = received.recv().await {
            left.fetch_add(1, Ordering::Relaxed);
            port.send(&packet.packet.payload).await.unwrap();
        }
    };
    let arriving = async {
        let mut fast_path = Some(fast_path);
        let mut numbers = std::collections::BTreeSet::new();
        let mut payload = [0; 128];
        while numbers.len() < (SENDS * PARTS) as usize {
            let Ok(length) = timeout(SECOND, ue.recv(&mut payload)).await else {
                break;
            };
            assert_eq!(length.unwrap(), 100);
            numbers.insert(u32::from_be_bytes(payload[..4].try_into().unwrap()));
            if numbers.len() as u32 > SENDS * PARTS / 2
                && let Some(fast_path) = fast_path.take()
            {
                assert!(fast_path.stats().unwrap().downlink_packets > 0);
                std::thread::spawn(move || {
                    let _child = Child::start();
                    drop(fast_path);
                    std::thread::sleep(Duration::from_millis(50));
                });
            }
        }
        numbers
    };
    let arrived = tokio::select! {
        () = userspace => unreachable!("the endpoint is open"),
        arrived = arriving => arrived,
    };
    sending.join().unwrap();
    let lost: Vec<u32> = (0..SENDS * PARTS)
        .filter(|n| !arrived.contains(n))
        .collect();
    // This test reads the endpoint's queue, and may be late on a busy host.
    let late = gnb.stats().queue_full_drops;
    assert_eq!(lost.len() as u64, late, "lost: {lost:?}");
    assert!(left.into_inner() > 0, "userspace carried none");
}

/// The endpoint's socket does not ask Linux to merge the datagrams that it
/// receives (`UDP_GRO`): the G-PDUs of a peer would reach `decap` merged,
/// which would send them through the stage to cut them.
#[tokio::test]
#[ignore = "needs root"]
async fn the_endpoint_s_socket_does_not_merge_datagrams() {
    isolate();
    let gnb = bind("127.0.0.1:2152").await;
    let address = gnb.local_addr().unwrap();
    let mut found = 0;
    for fd in std::fs::read_dir("/proc/self/fd").unwrap() {
        let Ok(fd) = fd
            .unwrap()
            .file_name()
            .into_string()
            .unwrap()
            .parse::<i32>()
        else {
            continue;
        };
        // SAFETY: plain data, for which all zeros is valid.
        let mut name: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut length = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: the address and its length outlive the call.
        let named = unsafe { libc::getsockname(fd, (&raw mut name).cast(), &mut length) };
        let bound = SocketAddr::from((
            Ipv4Addr::from(u32::from_be(name.sin_addr.s_addr)),
            u16::from_be(name.sin_port),
        ));
        if named != 0 || i32::from(name.sin_family) != libc::AF_INET || bound != address {
            continue;
        }
        let (mut merges, mut size) = (0i32, size_of::<i32>() as libc::socklen_t);
        // SAFETY: the value and its size outlive the call.
        let status = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_UDP,
                libc::UDP_GRO,
                (&raw mut merges).cast(),
                &mut size,
            )
        };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
        assert_eq!(merges, 0);
        found += 1;
    }
    // The endpoint's, and those of the endpoints of tests that run at the
    // same time, each in a network namespace of its own.
    assert!(found >= 1, "no socket of the endpoint");
}

/// A tunnel has one short-cut. Given to a second TUN, as when a UE's TUN is
/// made anew before the old one closes, it leaves the first, whose closing
/// then takes nothing from the second; ended, it leaves the second too.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tunnel_given_to_another_tun_leaves_the_first() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let remote = RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid: 0x6001,
    };
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let old = policy_tun(&fast_path, "oxm1", Ipv4Addr::new(198, 19, 3, 1), 29101);
    let address = Ipv4Addr::new(198, 19, 3, 2);
    let new = policy_tun(&fast_path, "oxm2", address, 29102);
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), old.index()).unwrap();
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), new.index()).unwrap();
    fast_path.remove_tun(old.index());

    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let application = UdpSocket::bind((address, 4000)).await.unwrap();
    let reply = ip::udp(server, SocketAddrV4::new(address, 4000), b"downlink").unwrap();
    let reply = Packet::downlink(teid, 9, reply).encode().unwrap();
    peer.send_to(&reply, gnb.local_addr().unwrap())
        .await
        .unwrap();
    let mut datagram = vec![0; 2048];
    let size = timeout(SECOND, application.recv(&mut datagram))
        .await
        .expect("the downlink left the new TUN's short-cut")
        .unwrap();
    assert_eq!(&datagram[..size], b"downlink");
    assert!(received.try_recv().is_err(), "a G-PDU reached userspace");

    fast_path.end_shortcut(new.index());
    gnb.remove(1, 1);
    application.send_to(b"uplink", server).await.unwrap();
    timeout(SECOND, new.recv(&mut datagram))
        .await
        .expect("the ended short-cut still carried the new TUN's uplink")
        .unwrap();
    assert_eq!(fast_path.stats().unwrap().uplink_packets, 0);
}

#[tokio::test]
#[ignore = "needs root"]
async fn detaching_and_reattaching_keeps_the_tunnel_and_its_fallback_policy() {
    isolate();
    let fast = FastPath::load().unwrap();
    let local = "127.0.0.1:2152".parse().unwrap();
    let (gnb, mut received) = Endpoint::bind(local).await.unwrap();
    let (upf, mut observed) = UpfSimulator::bind(UPF.parse().unwrap()).await.unwrap();
    let remote = RemoteTunnel::new(upf.local_addr().unwrap(), 0x7001);
    let teid = gnb.install(1, 5, remote, Some(9), Payload::Ip).unwrap();
    upf.set_session(Session::new(remote.teid, RemoteTunnel::new(local, teid), 9))
        .unwrap();
    // A missing policy would send the tunnel's default QFI 9.
    let policy = Shortcut::one(local, teid, remote, Some(5));
    gnb.shortcut(1, 5, &policy).unwrap();
    let server = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 7);
    let client = SocketAddrV4::new(UE, 4000);
    for pass in 0..2 {
        let routing = Routing::UePolicy {
            addresses: Addresses::ipv4(UE),
            table: 29100,
            priority: 15100,
        };
        let tun = gnb
            .attach_tun(1, 5, TunConfig::new("oxu1", routing))
            .unwrap();
        let application = UdpSocket::bind(client).await.unwrap();
        for accelerated in [false, true] {
            if accelerated {
                add_tun(&fast, tun);
                fast.shortcut(tun, &policy).unwrap();
                timeout(SECOND, fast.downlink_attached(tun))
                    .await
                    .unwrap()
                    .unwrap();
            }
            let sent = [pass, u8::from(accelerated)];
            application.send_to(&sent, server).await.unwrap();
            let at_peer = timeout(SECOND, observed.recv()).await.unwrap().unwrap();
            assert_eq!(
                (at_peer.uplink_teid, at_peer.packet.qfi()),
                (remote.teid, Some(5))
            );
            assert_eq!(ip::parse_udp(&at_peer.packet.payload).unwrap().2, sent);
            let mut packet = [0; 32];
            let n = timeout(SECOND, application.recv(&mut packet))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&packet[..n], sent);
            gnb.drain().await;
            assert!(received.try_recv().is_err());
            assert!(observed.try_recv().is_err());
            assert_eq!(
                application.try_recv(&mut packet).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        drop(application);
        fast.remove_tun(tun);
        gnb.detach_tun(1, 5).unwrap();
        let removed = fast.downlink_attached(tun).await.unwrap_err();
        assert_eq!(removed.kind(), io::ErrorKind::NotFound);
        assert_eq!(gnb.local_teid(1, 5), Some(teid));
        assert!(gone("oxu1"));

        let inner = ip::udp(server, client, &[pass, 2]).unwrap();
        upf.send_downlink(remote.teid, &inner).await.unwrap();
        let packet = timeout(SECOND, received.recv()).await.unwrap().unwrap();
        assert_eq!(packet.packet.teid, teid);
        assert_eq!(packet.packet.payload, inner);
    }
    let stats = fast.stats().unwrap();
    assert_eq!((stats.uplink_packets, stats.downlink_packets), (2, 2));
}

/// The index of a TUN that the endpoint attached puts it on the fast path
/// and short-cuts its tunnel.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tun_that_the_endpoint_attached_is_short_cut_by_its_index() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x7001);
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    let tun = gnb
        .attach_tun(1, 1, TunConfig::new("oxu1", routing))
        .unwrap();
    add_tun(&fast_path, tun);
    assert_eq!(programs("oxu1", TcAttachType::Egress), 1);
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), tun).unwrap();

    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let mut datagram = vec![0; 2048];
    application.send_to(b"uplink", server).await.unwrap();
    let (size, from) = timeout(SECOND, peer.recv_from(&mut datagram))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, gnb.local_addr().unwrap());
    let packet = Packet::decode(&datagram[..size]).unwrap();
    assert_eq!((packet.teid, packet.qfi()), (0x7001, Some(9)));
    assert_eq!(ip::parse_udp(&packet.payload).unwrap().2, b"uplink");
    let reply = ip::udp(server, SocketAddrV4::new(UE, 4000), b"downlink").unwrap();
    let reply = Packet::downlink(teid, 9, reply).encode().unwrap();
    peer.send_to(&reply, gnb.local_addr().unwrap())
        .await
        .unwrap();
    let size = timeout(SECOND, application.recv(&mut datagram))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&datagram[..size], b"downlink");
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_packets, stats.downlink_packets), (1, 1));
    assert!(received.try_recv().is_err(), "a G-PDU reached the receiver");

    fast_path.remove_tun(tun);
    gnb.remove(1, 1);
    assert!(gone("oxu1"));
    assert_eq!(format!("{fast_path:?}"), "FastPath { tuns: 0 }");
}

/// Sets its flags when it goes, also in a panic: a scope waits for the
/// threads that run until then.
struct Ends<'a>([&'a AtomicBool; 2]);

impl Drop for Ends<'_> {
    fn drop(&mut self) {
        for flag in self.0 {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

/// The packets that go one way through a tunnel, each with its number.
#[derive(Default)]
struct Stream {
    sent: AtomicU64,
    /// One past the greatest number that arrived.
    last: AtomicU64,
    arrived: std::sync::Mutex<std::collections::HashSet<u64>>,
}

impl Stream {
    /// Send packets with `send` until `stop`, at most 32 ahead of those that
    /// arrived: no queue on their way overflows.
    fn send(&self, stop: &AtomicBool, send: impl Fn(&[u8])) {
        self.send_many(stop, 1, |number| send(&number.to_be_bytes()));
    }

    /// [`send`](Self::send), with `count` packets in each call of `send`,
    /// which gets the number of the first, and two calls ahead at least.
    fn send_many(&self, stop: &AtomicBool, count: u64, mut send: impl FnMut(u64)) {
        let most = (2 * count).max(32);
        let mut stalled = std::time::Instant::now();
        while !stop.load(Ordering::Relaxed) {
            let sent = self.sent.load(Ordering::Relaxed);
            let ahead = sent.saturating_sub(self.last.load(Ordering::Relaxed));
            if ahead + count > most && stalled.elapsed() < SECOND {
                std::thread::sleep(Duration::from_micros(20));
                continue;
            }
            stalled = std::time::Instant::now();
            send(sent);
            self.sent.store(sent + count, Ordering::Relaxed);
        }
    }

    /// Note that packet `number` arrived.
    fn arrive(&self, number: u64) {
        self.last.fetch_max(number + 1, Ordering::Relaxed);
        self.arrived.lock().unwrap().insert(number);
    }

    /// Note the packets that `receive` gives, until `stop`.
    fn receive(&self, stop: &AtomicBool, mut receive: impl FnMut() -> Option<u64>) {
        while !stop.load(Ordering::Relaxed) {
            if let Some(number) = receive() {
                self.arrive(number);
            }
        }
    }

    /// Wait until `count` more packets were sent and arrived.
    fn wait(&self, count: u64) {
        let until = self.sent.load(Ordering::Relaxed) + count;
        let start = std::time::Instant::now();
        while self.last.load(Ordering::Relaxed) < until {
            assert!(start.elapsed() < 5 * SECOND, "no packet arrives");
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}

/// A child process that has copies of all descriptors, as each has until it runs
/// its program.
struct Child(libc::pid_t);

impl Child {
    fn start() -> Self {
        // SAFETY: the child only makes system calls, and the signal of `alarm` ends
        // it if the test does not.
        let child = unsafe { libc::fork() };
        if child == 0 {
            unsafe {
                libc::alarm(30);
                loop {
                    libc::pause();
                }
            }
        }
        assert!(child > 0);
        Self(child)
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        // SAFETY: the child of this test, which nothing else waits for.
        unsafe {
            libc::kill(self.0, libc::SIGKILL);
            libc::waitpid(self.0, std::ptr::null_mut(), 0);
        }
    }
}

/// A child process that starts must not keep the uplink program on the TUN.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tun_comes_back_while_a_child_process_starts() {
    isolate();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    let tun = TunPort::create(TunConfig::new("oxu1", routing)).unwrap();
    let fast_path = FastPath::load().unwrap();
    add_tun(&fast_path, tun.index());
    let child = Child::start();
    fast_path.remove_tun(tun.index());
    add_tun(&fast_path, tun.index());
    drop(child);
    assert_eq!(fast_path.stats().unwrap().uplink_attach_failures, 0);
}

/// A TUN loses no packet, either way, where the fast path takes it from the
/// threads of its endpoint and where it gives it back.
#[tokio::test]
#[ignore = "needs root"]
async fn no_packet_is_lost_where_the_fast_path_takes_a_tun_and_gives_it_back() {
    isolate();
    let gnb = bind("127.0.0.1:2152").await;
    let local = gnb.local_addr().unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.9:2152").unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x7001);
    let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    let tun = gnb
        .attach_tun(1, 1, TunConfig::new("oxu1", routing))
        .unwrap();
    let application = std::net::UdpSocket::bind((UE, 4000)).unwrap();
    application
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);

    let (up, down) = (Stream::default(), Stream::default());
    let (stop, end) = (AtomicBool::new(false), AtomicBool::new(false));
    // The switch that goes on, and the packets sent before each.
    let mut switches = Vec::new();
    std::thread::scope(|scope| {
        let _ends = Ends([&stop, &end]);
        scope.spawn(|| {
            up.send(&stop, |number| {
                application.send_to(number, server).unwrap();
            })
        });
        scope.spawn(|| {
            down.send(&stop, |number| {
                let packet = ip::udp(server, SocketAddrV4::new(UE, 4000), number).unwrap();
                let g_pdu = Packet::g_pdu(teid, packet).encode().unwrap();
                peer.send_to(&g_pdu, local).unwrap();
            })
        });
        scope.spawn(|| {
            up.receive(&end, || {
                let mut buffer = [0; 2048];
                let size = peer.recv(&mut buffer).ok()?;
                let g_pdu = Packet::decode(&buffer[..size]).unwrap();
                let (_, _, number) = ip::parse_udp(&g_pdu.payload).unwrap();
                Some(u64::from_be_bytes(number.try_into().unwrap()))
            })
        });
        scope.spawn(|| {
            down.receive(&end, || {
                let mut buffer = [0; 2048];
                let size = application.recv(&mut buffer).ok()?;
                Some(u64::from_be_bytes(buffer[..size].try_into().unwrap()))
            })
        });
        let mut switch = |name: &'static str| {
            up.wait(50);
            down.wait(50);
            let sent = |stream: &Stream| stream.sent.load(Ordering::Relaxed);
            switches.push((name, sent(&up), sent(&down)));
        };
        for _ in 0..8 {
            switch("load");
            let fast_path = FastPath::load().unwrap();
            for _ in 0..2 {
                switch("add_tun");
                fast_path.add_tun(tun).unwrap();
                for _ in 0..3 {
                    let before = fast_path.stats().unwrap();
                    switch("shortcut");
                    fast_path
                        .shortcut(tun, &Shortcut::one(local, teid, remote, None))
                        .unwrap();
                    let start = std::time::Instant::now();
                    loop {
                        let stats = fast_path.stats().unwrap();
                        if stats.uplink_packets > before.uplink_packets + 50
                            && stats.downlink_packets > before.downlink_packets + 50
                        {
                            break;
                        }
                        assert!(start.elapsed() < 10 * SECOND, "{stats:?}");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    switch("end_shortcut");
                    fast_path.end_shortcut(tun);
                }
                fast_path
                    .shortcut(tun, &Shortcut::one(local, teid, remote, None))
                    .unwrap();
                switch("remove_tun");
                fast_path.remove_tun(tun);
            }
            fast_path.add_tun(tun).unwrap();
            fast_path
                .shortcut(tun, &Shortcut::one(local, teid, remote, None))
                .unwrap();
            while fast_path.stats().unwrap().uplinks_waiting > 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
            switch("drop");
            drop(fast_path);
        }
        switch("end");
        stop.store(true, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(500));
        end.store(true, Ordering::Relaxed);
    });
    println!(
        "{} switches, {} uplink and {} downlink packets",
        switches.len(),
        up.sent.load(Ordering::Relaxed),
        down.sent.load(Ordering::Relaxed)
    );
    // The numbers of the lost packets, after the switch before each.
    let mut lost = String::new();
    for (way, stream) in [("uplink", &up), ("downlink", &down)] {
        let arrived = stream.arrived.lock().unwrap();
        for number in 0..stream.sent.load(Ordering::Relaxed) {
            if !arrived.contains(&number) {
                let after = (switches.iter())
                    .rfind(|(_, up, down)| *if way == "uplink" { up } else { down } <= number);
                lost += &format!("{way} packet {number}, after {after:?}\n");
            }
        }
    }
    assert!(lost.is_empty(), "lost:\n{lost}");
}

/// A TUN whose fast path is dropped loses no packet of a large send
/// (`UDP_SEGMENT`). The stage segments it, so that many packets are in the
/// stage at any moment.
#[tokio::test]
#[ignore = "needs root"]
async fn no_packet_of_a_large_send_is_lost_where_the_fast_path_is_dropped() {
    const FLOWS: usize = 8;
    const SEGMENTS: u64 = 40;
    const SEGMENT: usize = 1200;
    const DROPS: usize = 10;
    isolate();
    let gnb = bind("127.0.0.1:2152").await;
    let local = gnb.local_addr().unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.9:2152").unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    // Room for all that is on its way.
    set(&peer, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, 8 << 20);
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x7001);
    let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    let tun = gnb
        .attach_tun(1, 1, TunConfig::new("oxu1", routing))
        .unwrap();
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let sockets: Vec<std::net::UdpSocket> = (0..FLOWS as u16)
        .map(|flow| {
            let socket = std::net::UdpSocket::bind((UE, 4000 + flow)).unwrap();
            set(
                &socket,
                libc::SOL_UDP,
                libc::UDP_SEGMENT,
                SEGMENT as libc::c_int,
            );
            socket
        })
        .collect();

    let flows: [Stream; FLOWS] = Default::default();
    let (stop, end) = (AtomicBool::new(false), AtomicBool::new(false));
    // What each flow had sent before each drop.
    let mut drops = Vec::new();
    std::thread::scope(|scope| {
        let _ends = Ends([&stop, &end]);
        for (flow, socket) in flows.iter().zip(&sockets) {
            let stop = &stop;
            scope.spawn(move || {
                let mut octets = vec![0; SEGMENTS as usize * SEGMENT];
                flow.send_many(stop, SEGMENTS, |first| {
                    for (number, segment) in (first..).zip(octets.chunks_mut(SEGMENT)) {
                        segment[..8].copy_from_slice(&number.to_be_bytes());
                    }
                    socket.send_to(&octets, server).unwrap();
                })
            });
        }
        scope.spawn(|| {
            let mut buffer = [0; 2048];
            while !end.load(Ordering::Relaxed) {
                let Ok(size) = peer.recv(&mut buffer) else {
                    continue;
                };
                let g_pdu = Packet::decode(&buffer[..size]).unwrap();
                let (from, _, payload) = ip::parse_udp(&g_pdu.payload).unwrap();
                let number = u64::from_be_bytes(payload[..8].try_into().unwrap());
                flows[usize::from(from.port() - 4000)].arrive(number);
            }
        });
        for _ in 0..DROPS {
            let fast_path = FastPath::load().unwrap();
            fast_path.add_tun(tun).unwrap();
            fast_path
                .shortcut(tun, &Shortcut::one(local, teid, remote, None))
                .unwrap();
            let start = std::time::Instant::now();
            while fast_path.stats().unwrap().uplink_packets < 2000 {
                assert!(
                    start.elapsed() < 10 * SECOND,
                    "{:?}",
                    fast_path.stats().unwrap()
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            drops.push(
                flows
                    .each_ref()
                    .map(|flow| flow.sent.load(Ordering::Relaxed)),
            );
            drop(fast_path);
        }
        for flow in &flows {
            flow.wait(SEGMENTS);
        }
        stop.store(true, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(500));
        end.store(true, Ordering::Relaxed);
    });
    let mut lost = String::new();
    for (at, flow) in flows.iter().enumerate() {
        let arrived = flow.arrived.lock().unwrap();
        let sent = 0..flow.sent.load(Ordering::Relaxed);
        for number in sent.filter(|number| !arrived.contains(number)) {
            let after = drops.iter().rposition(|sent| sent[at] <= number);
            lost += &format!("flow {at} packet {number}, after drop {after:?}\n");
        }
    }
    assert!(lost.is_empty(), "lost {}:\n{lost}", lost.lines().count());
}

/// Set option `name` of `level` of `socket` to `value`.
fn set(socket: &impl AsRawFd, level: libc::c_int, name: libc::c_int, value: libc::c_int) {
    // SAFETY: an int that outlives the call.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
}

/// The programs send from and receive on the GTP-U port only.
#[tokio::test]
#[ignore = "needs root"]
async fn an_endpoint_on_another_port_gets_no_short_cut() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let local = "127.0.0.1:2153".parse().unwrap();
    let remote = RemoteTunnel::new(UPF.parse().unwrap(), 0x1001);
    let error = fast_path
        .shortcut(1, &Shortcut::one(local, 0x2001, remote, Some(9)))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
}

/// The device that a socket made by this process is bound to, as
/// `SO_BINDTODEVICE` reads it; without allocating, so that a child may call
/// it between its fork and its exec. `false` where it is not `name`.
fn bound_to(name: &[u8]) -> bool {
    // SAFETY: a socket of this process, and a buffer of the call's length.
    unsafe {
        let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        let mut device = [0u8; libc::IFNAMSIZ];
        let mut length = device.len() as libc::socklen_t;
        let read = libc::getsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            device.as_mut_ptr().cast(),
            &mut length,
        );
        libc::close(socket);
        let length = (length as usize).min(device.len());
        read == 0 && device[..length].split(|&octet| octet == 0).next() == Some(name)
    }
}

/// The right to make a cgroup, whoever has the directory of the caller's own.
const CAP_DAC_OVERRIDE: u32 = 1;

/// The capabilities that `BoundSockets` says it needs.
const RIGHTS_OF_BOUND_SOCKETS: [u32; 3] = [CAP_BPF, CAP_NET_ADMIN, CAP_DAC_OVERRIDE];

/// A process that enters a `BoundSockets` has each socket that it makes
/// bound to the device; the caller's sockets are not, and the cgroup goes
/// with the value.
#[test]
#[ignore = "needs root"]
fn the_sockets_of_a_bound_cgroup_go_through_its_device() {
    isolate();
    // The `/sys` of `isolate` hides the cgroups.
    mount(Some(c"cgroup2"), c"/sys/fs/cgroup", Some(c"cgroup2"), 0);
    ip(&["link", "add", "oxv1", "type", "vrf", "table", "100"]);
    let index = std::fs::read_to_string("/sys/class/net/oxv1/ifindex").unwrap();
    let index = index.trim().parse().unwrap();
    let bound = with_rights(&RIGHTS_OF_BOUND_SOCKETS, || BoundSockets::new(index)).unwrap();
    let cgroup = bound.cgroup().to_owned();
    assert!(cgroup.join("cgroup.procs").exists(), "{cgroup:?}");
    let mut command = std::process::Command::new("true");
    bound.enter(&mut command);
    // SAFETY: the check allocates nothing, and _exit is safe to call
    // between a fork and an exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut command, || {
            libc::_exit(if bound_to(b"oxv1") { 0 } else { 1 })
        });
    }
    assert_eq!(
        command.status().unwrap().code(),
        Some(0),
        "the child's socket"
    );
    assert!(!bound_to(b"oxv1"), "the caller's socket");
    drop(bound);
    assert!(!cgroup.exists(), "{cgroup:?}");
}

/// The sockets of a process stay bound after the `BoundSockets` of its cgroup
/// is dropped, as after its owner was killed, also if the process closed the
/// descriptors that it inherited.
#[test]
#[ignore = "needs root"]
fn a_process_that_outlives_its_bound_sockets_stays_bound() {
    isolate();
    // The `/sys` of `isolate` hides the cgroups.
    mount(Some(c"cgroup2"), c"/sys/fs/cgroup", Some(c"cgroup2"), 0);
    ip(&["link", "add", "oxv1", "type", "vrf", "table", "100"]);
    let index = std::fs::read_to_string("/sys/class/net/oxv1/ifindex").unwrap();
    let bound = BoundSockets::new(index.trim().parse().unwrap()).unwrap();
    let cgroup = bound.cgroup().to_owned();
    let (dropped, mut drops) = std::io::pipe().unwrap();
    let mut command = std::process::Command::new("true");
    bound.enter(&mut command);
    let wait = dropped.as_raw_fd();
    // SAFETY: the check allocates nothing, and _exit is safe to call
    // between a fork and an exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut command, move || {
            libc::read(wait, [0u8].as_mut_ptr().cast(), 1);
            libc::close_range(3, libc::c_uint::MAX, 0);
            libc::_exit(if bound_to(b"oxv1") { 0 } else { 1 })
        });
    }
    // `status` returns when the process has ended.
    let process = std::thread::spawn(move || command.status().unwrap());
    let entered = || {
        !std::fs::read(cgroup.join("cgroup.procs"))
            .unwrap()
            .is_empty()
    };
    while !entered() {
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(bound);
    assert!(cgroup.exists(), "removed with a process in it");
    drops.write_all(&[0]).unwrap();
    let status = process.join().unwrap();
    std::fs::remove_dir(&cgroup).unwrap();
    assert_eq!(status.code(), Some(0), "the socket is not bound");
}

/// This process can open descriptors below `limit`.
fn limit_descriptors(limit: u64) {
    let limit = libc::rlimit {
        rlim_cur: limit,
        rlim_max: 4096,
    };
    // SAFETY: a limit, which the call copies.
    let set = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
    assert_eq!(set, 0, "{}", io::Error::last_os_error());
}

/// The descriptor that Linux gives next.
fn next_descriptor() -> u64 {
    std::fs::File::open("/dev/null").unwrap().as_raw_fd() as u64
}

/// aya looks for the features of Linux at the first load of a process, and keeps
/// the answer. Each number of free descriptors has a process of its own.
#[test]
#[ignore = "needs root"]
fn a_load_works_after_one_without_descriptors() {
    if let Ok(free) = std::env::var("FREE") {
        limit_descriptors(next_descriptor() + free.parse::<u64>().unwrap());
        FastPath::load().expect_err("too few descriptors");
        limit_descriptors(1024);
        FastPath::load().unwrap();
        return;
    }
    isolate();
    for free in 0..10 {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact"])
            .arg("a_load_works_after_one_without_descriptors")
            .env("FREE", free.to_string())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{free} free: {said}");
    }
}

/// A load that fails for want of descriptors leaves no thread and no descriptor,
/// also where it fails late. So a later load has them.
#[test]
#[ignore = "needs root"]
fn a_load_that_fails_leaves_nothing() {
    if std::env::var_os("LIMITED").is_none() {
        isolate();
        // Its limit is not for the other tests of this process.
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "a_load_that_fails_leaves_nothing"])
            .env("LIMITED", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let names = || {
        let threads = std::fs::read_dir("/proc/self/task").unwrap().flatten();
        let names = threads.map(|task| std::fs::read_to_string(task.path().join("comm")));
        (names.flatten())
            .filter(|name| name.starts_with("gtp-u fast path"))
            .collect::<Vec<_>>()
    };
    let descriptors = next_descriptor();
    let mut failed = 0;
    for free in 0.. {
        limit_descriptors(descriptors + free);
        let loaded = FastPath::load();
        limit_descriptors(1024);
        if loaded.is_ok() {
            break;
        }
        failed += 1;
        // A thread looks each second whether it has to end.
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while !names().is_empty() {
            assert!(std::time::Instant::now() < end, "{free}: {:?}", names());
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(next_descriptor(), descriptors, "{free} free descriptors");
    }
    assert!((8..60).contains(&failed), "{failed} loads failed");
}

/// A `BoundSockets` removes the empty cgroups of processes that have ended, and
/// no other. Two containers can both have a process 1, and a container that
/// starts again has the same one.
#[test]
#[ignore = "needs root"]
fn the_cgroup_of_a_process_that_was_killed_is_removed_later() {
    if std::env::var_os("IN_A_CONTAINER").is_some() {
        let bound = BoundSockets::new(1).unwrap();
        // The test harness only keeps what `println!` writes.
        let (process, cgroup) = (std::process::id(), bound.cgroup().display());
        writeln!(io::stdout(), "process {process} has: {cgroup}").unwrap();
        let _ = io::Read::read(&mut io::stdin(), &mut [0]);
        return;
    }
    isolate();
    // The `/sys` of `isolate` hides the cgroups.
    mount(Some(c"cgroup2"), c"/sys/fs/cgroup", Some(c"cgroup2"), 0);
    let start = || {
        let mut process = std::process::Command::new("unshare")
            .args(["--pid", "--fork", "--kill-child", "--"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "the_cgroup_of_a_process_that_was_killed_is_removed_later",
            ])
            .env("IN_A_CONTAINER", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = io::BufReader::new(process.stdout.as_mut().unwrap());
        let cgroup = (io::BufRead::lines(output).map(Result::unwrap))
            .find_map(|line| Some(line.split_once("process 1 has: ")?.1.to_owned()))
            .expect("the process ended first");
        (process, std::path::PathBuf::from(cgroup))
    };
    let (mut first, left) = start();
    let (mut second, kept) = start();
    assert!(left.exists() && kept.exists());
    first.kill().unwrap();
    first.wait().unwrap();
    // `kill` returns before the end of process 1.
    let end = std::time::Instant::now() + Duration::from_secs(20);
    while left.exists() {
        assert!(std::time::Instant::now() < end, "{left:?}");
        drop(BoundSockets::new(1).unwrap());
    }
    assert!(kept.exists());
    second.kill().unwrap();
    second.wait().unwrap();
    while kept.exists() {
        drop(BoundSockets::new(1).unwrap());
    }
}

/// `downlink_attached` ends when its TUN leaves the fast path, before and after
/// the uplink's program is attached.
#[tokio::test]
#[ignore = "needs root"]
async fn a_removed_tun_ends_the_wait_for_its_downlink() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    let port = TunPort::create(TunConfig::new("oxu1", routing)).unwrap();
    let tun = port.index();
    for attached in [false, true] {
        fast_path.add_tun(tun).unwrap();
        if attached {
            fast_path.attached(tun).await.unwrap();
        }
        let wait = timeout(Duration::from_secs(5), fast_path.downlink_attached(tun));
        // The wait is polled first, so that it waits when the TUN goes.
        let remove = async { fast_path.remove_tun(tun) };
        let (ended, ()) = tokio::join!(wait, remove);
        let error = ended.expect("it still waits").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
    }
}

/// A process of a `BoundSockets` cannot create another: the sockets would
/// have the device of the outer one.
#[test]
#[ignore = "needs root"]
fn a_bound_process_cannot_bind_sockets() {
    if std::env::var_os("IN_A_BOUND_CGROUP").is_some() {
        let error = BoundSockets::new(1).err().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::ResourceBusy, "{error}");
        return;
    }
    isolate();
    // The `/sys` of `isolate` hides the cgroups.
    mount(Some(c"cgroup2"), c"/sys/fs/cgroup", Some(c"cgroup2"), 0);
    let bound = BoundSockets::new(1).unwrap();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--ignored",
            "--exact",
            "a_bound_process_cannot_bind_sockets",
        ])
        .env("IN_A_BOUND_CGROUP", "1");
    assert!(bound.enter(&mut command).status().unwrap().success());
}

/// Whether Linux sent a message of `UDP_SEGMENT` through a device without a
/// checksum offload: a TAP, or a TUN of `TunPort::create`. Before Linux 6.11, it
/// returns `EIO`.
fn segments_sent(sent: io::Result<usize>) -> bool {
    match sent {
        Err(error) if error.raw_os_error() == Some(libc::EIO) => {
            eprintln!("skipped: no UDP_SEGMENT without a checksum offload on this Linux");
            false
        }
        sent => sent.map(|_| true).unwrap(),
    }
}

const TAG: [u8; 4] = [0, 1, 5, 0];

/// Sends `size` octets of `octet` in UDP from `UE` to `N6`, in a process of
/// `bound`. With `segment`, Linux cuts them to datagrams of that size.
fn send_in(bound: &BoundSockets, octet: u8, size: usize, segment: u16) -> io::Result<usize> {
    let mut command = std::process::Command::new("true");
    bound.enter(&mut command);
    let datagram = vec![octet; size];
    let source = std::net::SocketAddr::from((UE, 4000));
    // SAFETY: `UdpSocket` allocates nothing, and _exit is safe to call
    // between a fork and an exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut command, move || {
            let socket = std::net::UdpSocket::bind(source)?;
            let segment = libc::c_int::from(segment);
            let set = libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_UDP,
                libc::UDP_SEGMENT,
                (&raw const segment).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
            socket.send_to(&datagram, (N6, 9))?;
            libc::_exit(if set == 0 { 0 } else { 1 })
        });
    }
    assert!(command.status()?.success());
    Ok(size)
}

/// Returns the next UDP datagram from `UE` that `tun` returns, with its tag, and
/// adds each other packet to `others`.
async fn next_datagram(tun: &TunPort, others: &RefCell<Vec<String>>) -> (Vec<u8>, Vec<u8>) {
    let mut buffer = vec![0; 65535];
    loop {
        let length = tun.recv(&mut buffer).await.unwrap();
        let tagged = buffer[..length].strip_prefix(&TAG);
        let (tag, packet) = match tagged {
            Some(packet) => (TAG.to_vec(), packet),
            None => (Vec::new(), &buffer[..length]),
        };
        match ip::parse_udp(packet) {
            Ok((source, _, payload)) if *source.ip() == UE => return (tag, payload.to_vec()),
            parsed => {
                let parsed = parsed.map(|(source, to, _)| (source, to));
                let start = &buffer[..length.min(48)];
                (others.borrow_mut()).push(format!("{length} octets {start:02x?}: {parsed:?}"));
            }
        }
    }
}

/// The packets of a program in a tagged cgroup come to the TUN's reader with
/// the tag before their IP header, on a plain TUN and past each fast path.
/// The packets of other programs have no tag, and the fast paths carry them.
#[tokio::test]
#[ignore = "needs root"]
async fn the_packets_of_a_tagged_cgroup_come_to_the_reader_with_the_tag() {
    isolate();
    // The `/sys` of `isolate` hides the cgroups.
    mount(Some(c"cgroup2"), c"/sys/fs/cgroup", Some(c"cgroup2"), 0);
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001);
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let one = Shortcut::one(gnb.local_addr().unwrap(), teid, remote, Some(9));
    let config = || {
        let routing = Routing::UePolicy {
            addresses: Addresses::ipv4(UE),
            table: 29100,
            priority: 15100,
        };
        TunConfig::new("oxu1", routing).with_mtu(65535)
    };
    let fast_path = FastPath::load().unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&gnb).unwrap();
    for path in ["none", "programs", "threads"] {
        let tun = match path {
            "threads" => data_path.create_tun(config()).unwrap(),
            _ => TunPort::create(config()).unwrap(),
        };
        // Before and after the program of the TUN, which comes on its own
        // thread.
        let first = BoundSockets::tagged(tun.index(), TAG).unwrap();
        match path {
            "programs" => {
                add_tun(&fast_path, tun.index());
                fast_path.shortcut(tun.index(), &one).unwrap();
            }
            "threads" => data_path.shortcut(tun.index(), &one).unwrap(),
            _ => {}
        }
        let second = BoundSockets::tagged(tun.index(), TAG).unwrap();
        let others = RefCell::default();
        let counted = || {
            let (first, second) = (first.stats(), second.stats());
            let (programs, threads) = (fast_path.stats().unwrap(), data_path.stats());
            format!("{first:?} {second:?} {programs:?} {threads:?}, others: {others:#?}")
        };
        for bound in [&first, &second] {
            // One of normal size, then the most that Linux joins.
            let before = Before::now(counted);
            send_in(bound, 1, 100, 0).unwrap();
            let one = before
                .arrival(&format!("{path}: the first"), next_datagram(&tun, &others))
                .await;
            assert_eq!(one, (TAG.to_vec(), vec![1; 100]), "{path}");
            let before = Before::now(counted);
            // The TUN of the threads has the offload, so every Linux takes it.
            let joined = match send_in(bound, 2, 65_507, 1300) {
                sent if path == "threads" => sent.unwrap() > 0,
                sent => segments_sent(sent),
            };
            let joined = if joined { 51 } else { 0 };
            for n in 0..joined {
                let size = if n < 50 { 1300 } else { 507 };
                let what = format!("{path}: joined datagram {n}");
                let one = before.arrival(&what, next_datagram(&tun, &others)).await;
                assert_eq!(one, (TAG.to_vec(), vec![2; size]), "{path}");
            }
            let stats = bound.stats();
            assert_eq!((stats.tagged, stats.dropped), (1 + joined, 0), "{path}");
            // Linux has no room for the tag of such a long packet.
            send_in(bound, 3, 65_507, 0).unwrap();
            assert_eq!(bound.stats().dropped, 1, "{path}");
        }
        assert!(peer.try_recv(&mut [0; 2048]).is_err(), "{path} carried one");

        let other = UdpSocket::bind((UE, 4001)).await.unwrap();
        let before = Before::now(counted);
        other.send_to(&[3; 100], (N6, 9)).await.unwrap();
        let what = format!("{path}: the datagram without a tag");
        if path == "none" {
            let one = before.arrival(&what, next_datagram(&tun, &others)).await;
            assert_eq!(one, (vec![], vec![3; 100]));
        } else {
            let mut datagram = vec![0; 2048];
            let size = before.arrival(&what, peer.recv(&mut datagram)).await;
            let packet = Packet::decode(&datagram[..size.unwrap()]).unwrap();
            let (.., payload) = ip::parse_udp(&packet.payload).unwrap();
            assert_eq!(payload, [3; 100], "{path}");
        }
        drop((first, second));
        if path == "none" {
            detached("oxu1", TcAttachType::Egress);
        }
        tun.close().unwrap();
        while exists("oxu1") {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

/// Tagged packets that arrive without a pause do not keep a thread of the
/// `DataPath` at their TUN: `shutdown` needs every thread.
#[tokio::test]
#[ignore = "needs root"]
async fn a_flood_of_tagged_packets_does_not_stop_the_threads() {
    isolate();
    // The `/sys` of `isolate` hides the cgroups.
    mount(Some(c"cgroup2"), c"/sys/fs/cgroup", Some(c"cgroup2"), 0);
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let data_path = DataPath::new().unwrap();
    data_path.add_endpoint(&gnb).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    let tun = data_path
        .create_tun(TunConfig::new("oxu1", routing))
        .unwrap();
    let bound = Arc::new(BoundSockets::tagged(tun.index(), TAG).unwrap());
    // Each ends once the TUN is gone. None may start after that.
    let (mut started, start) = std::io::pipe().unwrap();
    let start = Arc::new(start);
    let floods: Vec<_> = (0..3)
        .map(|n| {
            let (bound, start) = (bound.clone(), start.clone());
            tokio::task::spawn_blocking(move || flood_in(&bound, 4000 + n, &start))
        })
        .collect();
    drop(start);
    let all = tokio::task::spawn_blocking(move || started.read_exact(&mut [0; 3]));
    all.await.unwrap().unwrap();
    while bound.stats().tagged < 10_000 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ended = gnb.shutdown().await;
    tun.close().unwrap();
    for flood in floods {
        flood.await.unwrap();
    }
    ended.unwrap();
}

/// Sends UDP from `port` of `UE` to `N6` in a process of `bound`, as much as
/// Linux takes, until the TUN is gone or 20 s have passed. Writes an octet to
/// `start` once it has its socket.
fn flood_in(bound: &BoundSockets, port: u16, start: &std::io::PipeWriter) {
    let mut command = std::process::Command::new("true");
    bound.enter(&mut command);
    let datagram = vec![7; 60_000];
    let end = std::time::Instant::now() + Duration::from_secs(20);
    let start = start.as_raw_fd();
    // SAFETY: `UdpSocket` allocates nothing, and the calls of libc are safe
    // between a fork and an exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut command, move || {
            let socket = std::net::UdpSocket::bind(std::net::SocketAddr::from((UE, port)))?;
            let segment: libc::c_int = 1200;
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_UDP,
                libc::UDP_SEGMENT,
                (&raw const segment).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::write(start, b"1".as_ptr().cast(), 1);
            while socket.send_to(&datagram, (N6, 9)).is_ok() && std::time::Instant::now() < end {}
            libc::_exit(0)
        });
    }
    assert!(command.status().unwrap().success());
}

/// A tag is refused where nobody takes it off: on a TUN of `attach_tun`, whose
/// endpoint would send it to the peer, on a TAP and on a VRF.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tag_needs_a_tun_with_a_reader() {
    isolate();
    // The `/sys` of `isolate` hides the cgroups.
    mount(Some(c"cgroup2"), c"/sys/fs/cgroup", Some(c"cgroup2"), 0);
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 0x3001);
    gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let routing = |table| Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table,
        priority: table,
    };
    let attached = gnb.attach_tun(1, 1, TunConfig::new("oxu1", routing(15100)));
    let vrf = Vrf::create("oxu2", 29200).unwrap();
    let tap = TunPort::create(TunConfig::new("oxu3", Routing::UeEthernet { vrf: None })).unwrap();
    for (device, named) in [
        (attached.unwrap(), "attach_tun"),
        (vrf.index(), "oxu2 is not a TUN"),
        (tap.index(), "oxu3 is not a TUN"),
    ] {
        let error = BoundSockets::tagged(device, TAG).err().expect(named);
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert!(error.to_string().contains(named), "{error}");
        // Without a tag, each is a device like others.
        BoundSockets::new(device).unwrap();
    }
    gnb.remove(1, 1);
    let read = TunPort::create(TunConfig::new("oxu4", routing(15200))).unwrap();
    BoundSockets::tagged(read.index(), TAG).unwrap();
}

/// The packets of a process have the tag after the `BoundSockets` is dropped,
/// and the program leaves the TUN with the process.
#[tokio::test]
#[ignore = "needs root"]
async fn a_process_that_outlives_its_bound_sockets_keeps_the_tag() {
    isolate();
    // The `/sys` of `isolate` hides the cgroups.
    mount(Some(c"cgroup2"), c"/sys/fs/cgroup", Some(c"cgroup2"), 0);
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    let tun = TunPort::create(TunConfig::new("oxu1", routing)).unwrap();
    let bound = BoundSockets::tagged(tun.index(), TAG).unwrap();
    let cgroup = bound.cgroup().to_owned();
    // A program of its own, as descriptors close when it starts.
    let mut command = std::process::Command::new("bash");
    let send = format!("read; echo late > /dev/udp/{N6}/9");
    command.args(["-c", &send]).stdin(Stdio::piped());
    let mut process = bound.enter(&mut command).spawn().unwrap();
    drop(bound);
    let others = RefCell::default();
    let before = Before::now(|| format!("others: {others:#?}"));
    process.stdin.take().unwrap().write_all(b"\n").unwrap();
    let one = before
        .arrival("the datagram", next_datagram(&tun, &others))
        .await;
    assert_eq!(one, (TAG.to_vec(), b"late\n".to_vec()));
    assert!(process.wait().unwrap().success());
    detached("oxu1", TcAttachType::Egress);
    std::fs::remove_dir(cgroup).unwrap();
}

/// Whether socket `socket` is bound to device `name`.
fn socket_bound_to(socket: libc::c_int, name: &[u8]) -> bool {
    let mut device = [0u8; libc::IFNAMSIZ];
    let mut length = device.len() as libc::socklen_t;
    // SAFETY: a buffer of the call's length.
    let read = unsafe {
        libc::getsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            device.as_mut_ptr().cast(),
            &mut length,
        )
    };
    let length = (length as usize).min(device.len());
    read == 0 && device[..length].split(|&octet| octet == 0).next() == Some(name)
}

/// A socket of `kind` (`SOCK_DGRAM`, `SOCK_STREAM`) that connects to `port`
/// of 192.0.2.1, or of 2001:db8::1 for `ipv6`.
fn connected(kind: libc::c_int, ipv6: bool, port: u16) -> libc::c_int {
    let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    // SAFETY: a new socket.
    let socket = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) };
    connect(socket, ipv6, port);
    socket
}

/// Connect `socket` to `port` of 192.0.2.1, or of 2001:db8::1 for `ipv6`.
/// The connection fails, as the VRFs have no route, after the program bound
/// the socket.
fn connect(socket: libc::c_int, ipv6: bool, port: u16) {
    // SAFETY: addresses of their length.
    unsafe {
        if ipv6 {
            let mut address: libc::sockaddr_in6 = std::mem::zeroed();
            address.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            address.sin6_port = port.to_be();
            address.sin6_addr.s6_addr = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            let length = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            libc::connect(socket, (&raw const address).cast(), length);
        } else {
            let mut address: libc::sockaddr_in = std::mem::zeroed();
            address.sin_family = libc::AF_INET as libc::sa_family_t;
            address.sin_port = port.to_be();
            address.sin_addr.s_addr = u32::from_be_bytes([192, 0, 2, 1]).to_be();
            let length = size_of::<libc::sockaddr_in>() as libc::socklen_t;
            libc::connect(socket, (&raw const address).cast(), length);
        }
    }
}

/// The sockets of a program that connect take the devices of a spreading
/// cgroup in turn, from the first, over TCP and UDP, IPv4 and IPv6: one to
/// the DNS port stays on the first and takes no turn, and one that the
/// program bound itself stays where it is.
#[test]
#[ignore = "needs root"]
fn the_sockets_of_a_spreading_cgroup_take_its_devices_in_turn() {
    isolate();
    // The `/sys` of `isolate` hides the cgroups.
    mount(Some(c"cgroup2"), c"/sys/fs/cgroup", Some(c"cgroup2"), 0);
    let mut devices = Vec::new();
    for (name, table) in [("oxv1", "100"), ("oxv2", "101"), ("oxv3", "102")] {
        ip(&["link", "add", name, "type", "vrf", "table", table]);
        ip(&["link", "set", name, "up"]);
        let index = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).unwrap();
        devices.push(index.trim().parse().unwrap());
    }
    let bound = with_rights(&RIGHTS_OF_BOUND_SOCKETS, || BoundSockets::spread(&devices)).unwrap();
    let mut command = std::process::Command::new("true");
    bound.enter(&mut command);
    // SAFETY: the checks allocate nothing, and _exit is safe to call between
    // a fork and an exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut command, || {
            let (udp, tcp) = (libc::SOCK_DGRAM, libc::SOCK_STREAM);
            // A socket that the program binds itself, before it connects.
            let own = libc::socket(libc::AF_INET, udp | libc::SOCK_CLOEXEC, 0);
            let name = b"oxv3\0";
            let length = name.len() as libc::socklen_t;
            libc::setsockopt(
                own,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                length,
            );
            let checks: [(libc::c_int, &[u8]); 8] = [
                (connected(udp, false, 9), b"oxv1"),
                (connected(udp, false, 53), b"oxv1"),
                (connected(tcp, false, 5201), b"oxv2"),
                (
                    {
                        connect(own, false, 9);
                        own
                    },
                    b"oxv3",
                ),
                (connected(udp, true, 9), b"oxv3"),
                (connected(tcp, true, 53), b"oxv1"),
                (connected(udp, false, 9), b"oxv1"),
                (connected(tcp, false, 9), b"oxv2"),
            ];
            let failed = checks
                .iter()
                .position(|&(socket, name)| !socket_bound_to(socket, name));
            libc::_exit(failed.map_or(0, |check| check as i32 + 1))
        });
    }
    assert_eq!(
        command.status().unwrap().code(),
        Some(0),
        "the first check that failed"
    );
}

/// `add_tun` returns before the TUN's `uplink` is on: a thread of the fast
/// path attaches the programs, one TUN after another, and Linux waits for a
/// grace period of RCU in each attach while it holds its lock of the network
/// configuration. Twenty TUNs go on in less than half the grace periods
/// that their attaches wait for, and get their programs after.
#[tokio::test]
#[ignore = "needs root"]
async fn add_tun_returns_before_the_uplink_of_its_tun_is_on() {
    isolate();
    if std::fs::read_to_string("/sys/kernel/rcu_expedited").is_ok_and(|value| value.trim() == "1") {
        eprintln!("skipped: the host expedites RCU, which shortens every wait");
        return;
    }
    let Some(grace) = grace_period() else {
        eprintln!("skipped: membarrier cannot wait for a grace period here");
        return;
    };
    let fast_path = FastPath::load().unwrap();
    const TUNS: u32 = 20;
    let ports: Vec<TunPort> = (0..TUNS)
        .map(|n| {
            let routing = Routing::UePolicy {
                addresses: Addresses::ipv4(Ipv4Addr::new(198, 18, 1, n as u8 + 1)),
                table: 29200 + n,
                priority: 15200 + n,
            };
            TunPort::create(TunConfig::new(format!("oxg{n}"), routing)).unwrap()
        })
        .collect();
    let start = std::time::Instant::now();
    for port in &ports {
        fast_path.add_tun(port.index()).unwrap();
    }
    let added = start.elapsed();
    let waiting = fast_path.stats().unwrap().uplinks_waiting;
    let bound = grace * TUNS / 2;
    assert!(
        added < bound,
        "{TUNS} TUNs took {added:?} to go on the fast path, against {bound:?}: a grace period \
         is {grace:?}"
    );
    assert!(waiting > 0, "every uplink was on when add_tun returned");
    let until = std::time::Instant::now() + 4 * grace * TUNS + 5 * SECOND;
    while fast_path.stats().unwrap().uplinks_waiting > 0 {
        assert!(
            std::time::Instant::now() < until,
            "the uplinks did not come on"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for port in &ports {
        assert_eq!(programs(port.name(), TcAttachType::Egress), 1);
        fast_path.remove_tun(port.index());
        detached(port.name(), TcAttachType::Egress);
    }
    let stats = fast_path.stats().unwrap();
    assert_eq!(stats.uplink_attach_failures, 0);
    assert_eq!(stats.uplinks_removed_waiting, 0);
}

/// A short-cut takes no lock of the network configuration (RTNL) but the
/// first through its N3 interface: the thread of the attaches holds that
/// lock through a grace period in each attach of `uplink`, and a RAN node
/// that short-cuts a tunnel would wait for it. Ten short-cuts are made while
/// that thread attaches. One that waits takes half a grace period on average;
/// the median of the ten takes less than a quarter, also on a busy machine.
#[tokio::test]
#[ignore = "needs root"]
async fn a_short_cut_waits_for_no_attach_of_an_uplink() {
    isolate();
    if std::fs::read_to_string("/sys/kernel/rcu_expedited").is_ok_and(|value| value.trim() == "1") {
        eprintln!("skipped: the host expedites RCU, which shortens every wait");
        return;
    }
    let Some(grace) = grace_period() else {
        eprintln!("skipped: membarrier cannot wait for a grace period here");
        return;
    };
    let fast_path = FastPath::load().unwrap();
    let local: SocketAddrV4 = "127.0.0.1:2152".parse().unwrap();
    let remote = RemoteTunnel::new("127.0.0.8:2152".parse().unwrap(), 0x1001);
    let ports: Vec<TunPort> = (0..40u8)
        .map(|n| {
            let routing = Routing::UePolicy {
                addresses: Addresses::ipv4(Ipv4Addr::new(198, 18, 2, n + 1)),
                table: 29300 + u32::from(n),
                priority: 15300 + u32::from(n),
            };
            TunPort::create(TunConfig::new(format!("oxs{n}"), routing)).unwrap()
        })
        .collect();
    // The first short-cut through loopback attaches `decap` to it, and reads
    // its MTU.
    add_tun(&fast_path, ports[0].index());
    fast_path
        .shortcut(
            ports[0].index(),
            &Shortcut::one(local.into(), 1, remote, None),
        )
        .unwrap();
    for port in &ports[1..] {
        fast_path.add_tun(port.index()).unwrap();
    }
    let mut shortcuts = Vec::new();
    for (teid, port) in (2..).zip(&ports[1..11]) {
        // The thread of the attaches takes the lock again meanwhile.
        std::thread::sleep(Duration::from_millis(2));
        let start = std::time::Instant::now();
        fast_path
            .shortcut(
                port.index(),
                &Shortcut::one(local.into(), teid, remote, None),
            )
            .unwrap();
        shortcuts.push(start.elapsed());
    }
    assert!(
        fast_path.stats().unwrap().uplinks_waiting > 0,
        "the attaches ended before the short-cuts"
    );
    shortcuts.sort();
    assert!(
        shortcuts[5] < grace / 4,
        "the short-cuts took {shortcuts:?} while the uplinks were attached: a grace period is \
         {grace:?}"
    );
}

/// Once the fast path has its stage and an N3, the TUNs and VRFs made after
/// take other chains of Linux's table of devices by index than the stage's
/// near end and N3, which Linux looks up for every packet of the uplink.
#[tokio::test]
#[ignore = "needs root"]
async fn tuns_and_vrfs_keep_off_the_chains_of_the_stage_and_n3() {
    isolate();
    // 300 TUNs hold about 900 descriptors, and the tests that run beside
    // this one share the process's limit: `sudo` gives some hosts a soft
    // limit of 1,024.
    let mut files = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let status = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut files) };
    assert_eq!(status, 0, "getrlimit: {}", io::Error::last_os_error());
    files.rlim_cur = files.rlim_max;
    let status = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &files) };
    assert_eq!(status, 0, "setrlimit: {}", io::Error::last_os_error());
    let fast_path = FastPath::load().unwrap();
    let (_gnb, _peer, port, _teid) = short_cut_tunnel(&fast_path, 0x7401).await;
    let near = stages()
        .into_iter()
        .find(|name| name.ends_with('a'))
        .unwrap();
    let index = |name: &str| -> u32 {
        std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    let kept = [index(&near) % 256, index("lo") % 256];
    let mut ports = vec![port];
    let mut vrfs = Vec::new();
    for n in 0..300u32 {
        let vrf = Vrf::create(format!("oxkv{n}"), 30000 + n).unwrap();
        vrfs.push(vrf.clone());
        let routing = Routing::UeVrf {
            vrf,
            addresses: Addresses::ipv4(Ipv4Addr::new(198, 19, (n >> 8) as u8, n as u8)),
            metric: 1,
        };
        ports.push(TunPort::create(TunConfig::new(format!("oxk{n}"), routing)).unwrap());
    }
    for port in &ports[1..] {
        assert!(
            !kept.contains(&(port.index() % 256)),
            "TUN {} on a kept chain",
            port.index()
        );
    }
    for vrf in &vrfs {
        let vrf_index = index(vrf.name());
        assert!(
            !kept.contains(&(vrf_index % 256)),
            "VRF {vrf_index} on a kept chain"
        );
    }
}

/// Once the fast path keeps chains, a VRF is made at an index of its own,
/// off them and above the indexes that Linux gives, which the TUNs keep: a
/// VRF that took one of those would lie among the TUNs made around it.
#[tokio::test]
#[ignore = "needs root"]
async fn a_vrf_takes_an_index_of_its_own() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (_gnb, _peer, port, _teid) = short_cut_tunnel(&fast_path, 0x7402).await;
    let near = stages()
        .into_iter()
        .find(|name| name.ends_with('a'))
        .unwrap();
    let index = |name: &str| -> u32 {
        std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    let kept = [index(&near) % 256, index("lo") % 256];
    let mut ports = vec![port];
    let mut vrfs = Vec::new();
    for n in 0..20u32 {
        let vrf = Vrf::create(format!("oxiv{n}"), 31000 + n).unwrap();
        vrfs.push(index(vrf.name()));
        let routing = Routing::UeVrf {
            vrf,
            addresses: Addresses::ipv4(Ipv4Addr::new(198, 20, 0, n as u8)),
            metric: 1,
        };
        ports.push(TunPort::create(TunConfig::new(format!("oxi{n}"), routing)).unwrap());
    }
    let last_tun = ports.iter().map(TunPort::index).max().unwrap();
    for vrf_index in vrfs {
        assert!(
            !kept.contains(&(vrf_index % 256)),
            "VRF {vrf_index} on a kept chain"
        );
        assert!(
            vrf_index > last_tun,
            "VRF {vrf_index} took an index that Linux gives, as the TUNs up to {last_tun}"
        );
    }
}

/// A UE's program that sends ten datagrams and a short one in one message
/// of UDP_SEGMENT gets eleven G-PDUs on N3, each with its datagram and with
/// its lengths and checksums right: Linux splits the message as it leaves
/// the stage, before `encap`.
#[tokio::test]
#[ignore = "needs root"]
async fn the_datagrams_of_a_udp_segment_send_leave_as_g_pdus_each() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (_gnb, peer, _port, _teid) = short_cut_tunnel(&fast_path, 0x7301).await;
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let segment: libc::c_int = 100;
    // SAFETY: an int and its length.
    let status = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&application),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            (&raw const segment).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let payload: Vec<u8> = (0..1050u32).map(|octet| (octet % 251) as u8).collect();
    if !segments_sent(application.send_to(&payload, server).await) {
        return;
    }
    let mut datagram = [0; 2048];
    for (index, expected) in payload.chunks(100).enumerate() {
        let length = timeout(SECOND, peer.recv(&mut datagram))
            .await
            .unwrap_or_else(|_| panic!("G-PDU {index} did not come"))
            .unwrap();
        let g_pdu = &datagram[..length];
        assert_eq!(g_pdu[..2], [0x34, 0xff]);
        assert_eq!(
            usize::from(u16::from_be_bytes([g_pdu[2], g_pdu[3]])),
            length - 8
        );
        assert_eq!(g_pdu[4..8], 0x7301u32.to_be_bytes());
        let inner = &g_pdu[16..];
        assert_eq!(
            usize::from(u16::from_be_bytes([inner[2], inner[3]])),
            inner.len()
        );
        assert_eq!(
            internet_checksum(&inner[..20]),
            0,
            "the IPv4 checksum of {index}"
        );
        let udp = &inner[20..];
        assert_eq!(usize::from(u16::from_be_bytes([udp[4], udp[5]])), udp.len());
        assert_eq!(&udp[8..], expected, "the datagram of G-PDU {index}");
        let pseudo = [
            &inner[12..20],
            &[0, 17],
            &(udp.len() as u16).to_be_bytes(),
            udp,
        ]
        .concat();
        assert_eq!(internet_checksum(&pseudo), 0, "the UDP checksum of {index}");
    }
    assert_eq!(fast_path.stats().unwrap().uplink_packets, 11);
}

/// A change of a TUN's filters is whole: while two lists take turns, each
/// G-PDU goes as one of them says, never by a mix of the two.
#[tokio::test]
#[ignore = "needs root"]
async fn a_packet_goes_by_the_former_filters_or_the_new_ones_never_by_both() {
    isolate();
    let fast_path = Arc::new(FastPath::load().unwrap());
    let (gnb, peer, port, _) = short_cut_tunnel(&fast_path, 0x6101).await;
    let local = gnb.local_addr().unwrap();
    let remote = |teid| RemoteTunnel {
        address: peer.local_addr().unwrap(),
        teid,
    };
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
    let tun = port.index();
    fast_path.shortcut(tun, &lists[1]).unwrap();
    let swapping = {
        let fast_path = fast_path.clone();
        std::thread::spawn(move || {
            for turn in 0..2000 {
                fast_path.shortcut(tun, &lists[turn % 2]).unwrap();
            }
        })
    };
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let mut seen = std::collections::BTreeMap::new();
    let mut datagram = vec![0; 2048];
    let mut take = |length: usize, datagram: &[u8]| {
        assert!(
            length >= 16 && datagram[0] & 0x04 != 0,
            "a G-PDU without a container"
        );
        let teid = u32::from_be_bytes(datagram[4..8].try_into().unwrap());
        *seen.entry((teid, datagram[14] & 0x3f)).or_insert(0u64) += 1;
    };
    while !swapping.is_finished() {
        for _ in 0..32 {
            application.send_to(&[5; 64], server).await.unwrap();
        }
        while let Ok(Ok(length)) = timeout(Duration::ZERO, peer.recv(&mut datagram)).await {
            take(length, &datagram);
        }
    }
    swapping.join().unwrap();
    while let Ok(Ok(length)) = timeout(Duration::from_millis(100), peer.recv(&mut datagram)).await {
        take(length, &datagram);
    }
    let kinds: Vec<(u32, u8)> = seen.keys().copied().collect();
    assert_eq!(kinds, [(0x6101, 1), (0x6102, 3)], "{seen:?}");
    assert_eq!(fast_path.stats().unwrap().uplink_drops, 0);
}

/// The programs carry the QoS flows and the dedicated bearers of a session, also
/// over tunnels to two UPFs: each uplink packet arrives at the UPF of its
/// tunnel, with its TEID and its QFI, and the downlink of both tunnels reaches
/// the TUN. Nobody reads the TUN here, so what the programs leave is lost.
#[tokio::test]
#[ignore = "needs root"]
async fn the_flows_and_the_bearers_of_a_session_go_to_two_upfs() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let gnb = bind("127.0.0.1:2152").await;
    let local = gnb.local_addr().unwrap();
    let mut upfs = Vec::new();
    let mut tunnels = Vec::new();
    for (session, address) in [(5, UPF), (6, UPF_2)] {
        let upf = UdpSocket::bind(address).await.unwrap();
        let remote = RemoteTunnel::new(upf.local_addr().unwrap(), 0x6200 + u32::from(session));
        let teid = gnb.install(1, session, remote, None, Payload::Ip).unwrap();
        tunnels.push(Tunnel::new(teid, remote));
        upfs.push(upf);
    }
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    let port = TunPort::create(TunConfig::new("oxu1", routing)).unwrap();
    add_tun(&fast_path, port.index());
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let mut buffer = vec![0; 2048];

    // The QFIs of three flows of 5G, then two bearers of 4G, which have none.
    for (turn, qfis) in (0u64..).zip([[Some(9), Some(6), Some(5)], [None; 3]]) {
        // Port 9 and port 5061 go to the first UPF, port 5060 to the second.
        let to = |index, qfi| Target::Tunnel { index, qfi };
        let udp = |port| {
            PacketFilter::new(Direction::Uplink)
                .protocol(17)
                .remote_ports(port, port)
        };
        let uplink = FilterList::new()
            .with(udp(5061), to(0, qfis[1]))
            .with(udp(5060), to(1, qfis[2]))
            .otherwise(to(0, qfis[0]));
        fast_path
            .shortcut(port.index(), &Shortcut::new(local, tunnels.clone(), uplink))
            .unwrap();
        decap_on("lo", 1);

        for (to_port, index, qfi) in [(9, 0, qfis[0]), (5061, 0, qfis[1]), (5060, 1, qfis[2])] {
            application.send_to(b"uplink", (N6, to_port)).await.unwrap();
            let (size, from) = timeout(SECOND, upfs[index].recv_from(&mut buffer))
                .await
                .expect("no uplink")
                .unwrap();
            let packet = Packet::decode(&buffer[..size]).unwrap();
            assert_eq!(from, local);
            assert_eq!(
                (packet.teid, packet.qfi()),
                (tunnels[index].remote.teid, qfi),
                "port {to_port}"
            );
            let (_, destination, payload) = ip::parse_udp(&packet.payload).unwrap();
            assert_eq!((destination.port(), payload), (to_port, &b"uplink"[..]));
        }
        for (index, upf) in upfs.iter().enumerate() {
            let source = SocketAddrV4::new(N6, 9);
            let payload = [index as u8; 32];
            let datagram = ip::udp(source, SocketAddrV4::new(UE, 4000), &payload).unwrap();
            let teid = tunnels[index].local_teid;
            let g_pdu = match qfis[0] {
                Some(qfi) => Packet::downlink(teid, qfi, datagram),
                None => Packet::g_pdu(teid, datagram),
            };
            upf.send_to(&g_pdu.encode().unwrap(), local).await.unwrap();
            let size = timeout(SECOND, application.recv(&mut buffer))
                .await
                .expect("no downlink")
                .unwrap();
            assert_eq!(buffer[..size], payload);
        }
        let stats = fast_path.stats().unwrap();
        assert_eq!(
            (stats.uplink_packets, stats.downlink_packets),
            (3 * (turn + 1), 2 * (turn + 1))
        );
    }
}

/// The programs carry the tunnels of two endpoints in one TUN: each uplink
/// packet leaves from the address of its tunnel, and a flow moves between them.
/// Without the programs, the data path does the same.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tun_with_the_tunnels_of_two_base_stations_is_carried_in_the_kernel() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let data_path = Arc::new(DataPath::new().unwrap());
    let stations = base_stations::BaseStations::new(&data_path).await;
    let tun = stations.tun.index();
    add_tun(&fast_path, tun);
    let set = {
        let (fast_path, data_path) = (fast_path.clone(), data_path.clone());
        move |shortcut: &Shortcut| {
            data_path.shortcut(tun, shortcut).unwrap();
            fast_path.shortcut(tun, shortcut).unwrap();
        }
    };
    set(&stations.shortcut(0, 5));
    fast_path.downlink_attached(tun).await.unwrap();
    let few = stations.a_flow_moves(&set).await;
    let many = stations.a_flow_moves_under_traffic(set).await;
    let stats = fast_path.stats().unwrap();
    let carried = (stats.uplink_packets, stats.downlink_packets);
    assert_eq!(carried, (few.0 + many.0, few.1 + many.1), "{stats:?}");
    assert_eq!((stats.uplink_drops, stats.uplink_discards), (0, 0));

    fast_path.end_shortcut(tun);
    stations
        .a_flow_moves(|shortcut| data_path.shortcut(tun, shortcut).unwrap())
        .await;
    assert_eq!(fast_path.stats().unwrap().uplink_packets, carried.0);
}

/// The remote TEID of the G-PDU that the test UPF observed of `payload`,
/// sent from `application` to `to`, once its echo came back to
/// `application`.
async fn sent_in(
    application: &UdpSocket,
    to: SocketAddrV4,
    payload: &[u8],
    observed: &mut tokio::sync::mpsc::Receiver<oxirush_gtp_u::upf_sim::UplinkPacket>,
) -> u32 {
    application.send_to(payload, to).await.unwrap();
    let uplink = timeout(SECOND, observed.recv())
        .await
        .expect("nothing reached the UPF")
        .unwrap();
    let mut datagram = vec![0; 65535];
    let size = timeout(SECOND, application.recv(&mut datagram))
        .await
        .expect("the echo did not reach the TUN")
        .unwrap();
    assert_eq!(&datagram[..size], payload);
    uplink.packet.teid
}

/// What the programs leave to the reader of the TUN that the endpoint
/// attached goes in the tunnel that the endpoint's short-cut classes it to,
/// as the programs would send it: before the fast path short-cuts the TUN,
/// a packet with more than four extension headers, one that the programs
/// cannot make longer, one that no longer fits N3, and the packets of a TUN
/// whose short-cut is past the programs' limits. The downlink of the
/// short-cut's second tunnel, which the test UPF answers in, reaches the
/// TUN through the endpoint where `decap` leaves it: before `decap` is
/// attached, and an Echo Reply.
#[tokio::test]
#[ignore = "needs root"]
async fn what_the_programs_leave_to_the_endpoint_s_tun_goes_by_its_short_cut() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let gnb = bind("127.0.0.1:2152").await;
    let (upf, mut observed) = UpfSimulator::bind(UPF.parse().unwrap()).await.unwrap();
    let remotes = [0x5001, 0x5002].map(|teid| RemoteTunnel::new(UPF.parse().unwrap(), teid));
    let first = gnb.install(1, 5, remotes[0], None, Payload::Ip).unwrap();
    let second = gnb.install(1, 6, remotes[1], None, Payload::Ip).unwrap();
    for remote in remotes {
        let session = Session::s1_u(
            remote.teid,
            RemoteTunnel::new(gnb.local_addr().unwrap(), second),
        );
        upf.set_session(session).unwrap();
    }
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4v6(UE, Ipv6::Address(UE6)),
        table: 29100,
        priority: 15100,
    };
    let config = TunConfig::new("oxu1", routing).with_mtu(20000);
    let tun = gnb.attach_tun(1, 5, config).unwrap();
    add_tun(&fast_path, tun);
    let local = gnb.local_addr().unwrap();
    let tunnels = vec![
        Tunnel::new(first, remotes[0]),
        Tunnel::new(second, remotes[1]),
    ];
    // UDP to port 5060 in the second tunnel, the rest in the first, after
    // `filler` filters that match nothing here.
    let shortcut = |filler: u16| {
        let mut uplink = FilterList::new();
        for port in 0..filler {
            let tcp = PacketFilter::new(Direction::Uplink).protocol(6);
            uplink.push(tcp.remote_ports(port, port), Target::Discard);
        }
        let sip = PacketFilter::new(Direction::Uplink)
            .protocol(17)
            .remote_ports(5060, 5060);
        uplink.push(
            sip,
            Target::Tunnel {
                index: 1,
                qfi: None,
            },
        );
        let uplink = uplink.otherwise(Target::Tunnel {
            index: 0,
            qfi: None,
        });
        Shortcut::new(local, tunnels.clone(), uplink)
    };
    gnb.shortcut(1, 5, &shortcut(0)).unwrap();
    let (sip, data) = (SocketAddrV4::new(N6, 5060), SocketAddrV4::new(N6, 9));
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();

    // Before the fast path has the short-cut.
    assert_eq!(
        sent_in(&application, sip, b"INVITE", &mut observed).await,
        0x5002
    );
    assert_eq!(
        sent_in(&application, data, b"data", &mut observed).await,
        0x5001
    );
    fast_path.shortcut(tun, &shortcut(0)).unwrap();
    decap_on("lo", 1);
    assert_eq!(
        sent_in(&application, sip, b"INVITE", &mut observed).await,
        0x5002
    );
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_packets, stats.downlink_packets), (1, 1));
    ping(&["-I", &UE.to_string(), &N6.to_string()]).await;
    while observed.try_recv().is_ok() {}
    let carried = fast_path.stats().unwrap().uplink_packets;

    // Five Destination Options headers before a UDP datagram to port 5060.
    let from = SocketAddrV6::new(UE6, 4000, 0, 0);
    let to = SocketAddrV6::new(*SERVER6.ip(), 5060, 0, 0);
    let mut headers = [[60, 0, 1, 4, 0, 0, 0, 0]; 5].concat();
    headers[32] = 17;
    let udp = &udp6(from, to, b"INVITE")[40..];
    send_out_of(
        c"oxu1",
        &ipv6(UE6, *SERVER6.ip(), 60, &[&headers, udp].concat()),
    );
    let uplink = timeout(SECOND, observed.recv()).await.unwrap().unwrap();
    assert_eq!(uplink.packet.teid, 0x5002);
    // Packets that the programs cannot make longer.
    for (length, fill) in [(16040, 1), (17000, 2)] {
        let payload = vec![fill; length - 28];
        assert_eq!(
            sent_in(&application, sip, &payload, &mut observed).await,
            0x5002
        );
    }
    // A packet that no longer fits N3.
    ip(&["link", "set", "lo", "mtu", "1500"]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        sent_in(&application, sip, &[8; 1472], &mut observed).await,
        0x5002
    );
    assert_eq!(fast_path.stats().unwrap().uplink_oversized, 1);
    ip(&["link", "set", "lo", "mtu", "65536"]);
    // A short-cut past the programs' limits: the TUN goes back to its
    // reader whole.
    gnb.shortcut(1, 5, &shortcut(32)).unwrap();
    let error = fast_path.shortcut(tun, &shortcut(32)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert_eq!(
        sent_in(&application, sip, b"INVITE", &mut observed).await,
        0x5002
    );
    assert_eq!(
        sent_in(&application, data, b"data", &mut observed).await,
        0x5001
    );
    let stats = fast_path.stats().unwrap();
    assert_eq!((stats.uplink_packets, stats.uplink_drops), (carried, 0));
}

/// A TUN of one tunnel needs a short-cut of the fast path alone. The endpoint
/// carries what the programs leave: Echo Replies of `ping`, G-PDUs in
/// fragments, router messages and End Markers. Uplink packets have the TEID and
/// the QFI of the tunnel, also after an `install` with another peer.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tun_of_one_tunnel_needs_no_short_cut_of_the_endpoint() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let local = gnb.local_addr().unwrap();
    let (kept, mut uplinks) = tokio::sync::mpsc::unbounded_channel();
    // Each peer answers pings and Router Solicitations.
    let mut peers = Vec::new();
    for address in ["127.0.0.8:2152", UPF_2] {
        let peer = Arc::new(UdpSocket::bind(address).await.unwrap());
        peers.push(peer.clone());
        let kept = kept.clone();
        tokio::spawn(async move {
            let mut datagram = vec![0; 65535];
            let mut reassembly = ip::Reassembly::default();
            loop {
                let (size, from) = peer.recv_from(&mut datagram).await.unwrap();
                let packet = Packet::decode(&datagram[..size]).unwrap().into_owned();
                let whole = reassembly.push(&packet.payload, std::time::Instant::now());
                if let Some(answer) = whole.and_then(|packet| answer(&packet)) {
                    // Fragments of an ICMP message, which the programs leave.
                    let answers = match answer.len() {
                        ..=1500 => vec![answer],
                        _ => fragments4(&answer, 1480).to_vec(),
                    };
                    for answer in answers {
                        let downlink = Packet::downlink(DOWNLINK, 9, answer).encode().unwrap();
                        peer.send_to(&downlink, from).await.unwrap();
                    }
                }
                let _ = kept.send((peer.local_addr().unwrap(), packet));
            }
        });
    }
    let remote = |peer: usize, teid| RemoteTunnel::new(peers[peer].local_addr().unwrap(), teid);
    let first = remote(0, 0x7001);
    gnb.install_with_teid(1, 5, DOWNLINK, first, Some(9), Payload::Ip)
        .unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4v6(UE, Ipv6::InterfaceIdentifier(2)),
        table: 29100,
        priority: 15100,
    };
    let config = TunConfig::new("oxu1", routing).with_mtu(1500);
    let tun = gnb.attach_tun(1, 5, config).unwrap();
    add_tun(&fast_path, tun);
    fast_path
        .shortcut(tun, &Shortcut::one(local, DOWNLINK, first, Some(9)))
        .unwrap();
    decap_on("lo", 1);

    let mut addresses = gnb.ipv6_addresses(1, 5).unwrap();
    timeout(2 * SECOND, addresses.wait_for(|known| !known.is_empty()))
        .await
        .expect("no Router Advertisement")
        .unwrap();
    let (ue, n6) = (UE.to_string(), N6.to_string());
    let (ue6, n6_6) = (UE6.to_string(), SERVER6.ip().to_string());
    let expect = |uplinks: &mut tokio::sync::mpsc::UnboundedReceiver<(SocketAddr, _)>,
                  remote: RemoteTunnel,
                  qfi: u8| {
        let mut count = 0;
        while let Ok((peer, packet)) = uplinks.try_recv() {
            let packet: oxirush_gtp_u::OwnedPacket = packet;
            assert_eq!(
                (peer, packet.teid, packet.qfi()),
                (remote.address, remote.teid, Some(qfi))
            );
            assert!(packet.pdu_session_container().is_some());
            count += 1;
        }
        assert!(count > 0, "no uplink");
    };
    ping(&["-I", &ue, &n6]).await;
    ping(&["-6", "-I", &ue6, &n6_6]).await;
    expect(&mut uplinks, first, 9);

    // Packets that the programs leave in both directions: they no longer fit
    // N3, so Linux also sends the G-PDUs in fragments.
    ip(&["link", "set", "lo", "mtu", "1400"]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let oversized = fast_path.stats().unwrap().uplink_oversized;
    ping(&["-s", "1400", "-I", &ue, &n6]).await;
    assert_eq!(fast_path.stats().unwrap().uplink_oversized, oversized + 1);
    expect(&mut uplinks, first, 9);
    // The packets of the UE in fragments: a `ping` that is longer than the TUN.
    ping(&["-s", "3000", "-I", &ue, &n6]).await;
    expect(&mut uplinks, first, 9);
    ip(&["link", "set", "lo", "mtu", "65536"]);
    // The fragments of a UDP datagram.
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let long = [7; 2400];
    let datagram = ip::udp(SocketAddrV4::new(N6, 9), SocketAddrV4::new(UE, 4000), &long);
    for fragment in fragments4(&datagram.unwrap(), 1200) {
        let downlink = Packet::downlink(DOWNLINK, 9, fragment).encode().unwrap();
        peers[0].send_to(&downlink, local).await.unwrap();
    }
    let mut buffer = vec![0; 4096];
    let size = timeout(SECOND, application.recv(&mut buffer))
        .await
        .expect("the fragments did not reach the UE")
        .unwrap();
    assert_eq!(&buffer[..size], &long[..]);

    // Only an End Marker reaches the receiver.
    let marker = Packet::end_marker(DOWNLINK).encode().unwrap();
    peers[0].send_to(&marker, local).await.unwrap();
    let marker = timeout(SECOND, received.recv()).await.unwrap().unwrap();
    assert_eq!(marker.packet.message_type, MessageType::END_MARKER);
    assert_eq!((marker.ran_id, marker.session_id), (1, 5));
    assert!(received.try_recv().is_err());

    // Another peer and another QFI: the endpoint has them from `install`, the
    // programs from the new short-cut.
    let second = remote(1, 0x7002);
    gnb.install(1, 5, second, Some(5), Payload::Ip).unwrap();
    fast_path
        .shortcut(tun, &Shortcut::one(local, DOWNLINK, second, Some(5)))
        .unwrap();
    while uplinks.try_recv().is_ok() {}
    ping(&["-I", &ue, &n6]).await;
    expect(&mut uplinks, second, 5);
    ip(&["link", "set", "lo", "mtu", "1400"]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = fast_path.stats().unwrap().uplink_oversized;
    ping(&["-s", "1400", "-I", &ue, &n6]).await;
    expect(&mut uplinks, second, 5);
    assert_eq!(fast_path.stats().unwrap().uplink_oversized, before + 1);
}

/// The local TEID of the tunnel of
/// `a_tun_of_one_tunnel_needs_no_short_cut_of_the_endpoint`.
const DOWNLINK: u32 = 0x2001;
const UPF_2: &str = "127.0.0.9:2152";

/// What a UPF and its data network answer to an Echo Request or a Router
/// Solicitation.
fn answer(packet: &[u8]) -> Option<Vec<u8>> {
    if let Some(reply) = icmp::reply_to(packet) {
        return Some(reply);
    }
    let solicitation = Icmpv6::decode(packet).ok()?;
    if !matches!(solicitation.message, Icmpv6Message::RouterSolicitation(_)) {
        return None;
    }
    let mut advertisement = RouterAdvertisement::default();
    advertisement.router_lifetime = 1800;
    let prefix = Ipv6Addr::from(u128::from(UE6) >> 64 << 64);
    (advertisement.prefixes).push(PrefixInformation::new(prefix, 64));
    let router = "fe80::1".parse().unwrap();
    Icmpv6::new(router, icmp::ALL_NODES, advertisement)
        .encode()
        .ok()
}

/// A packet that left the TUN for the stage while the TUN's short-cut ended
/// goes to the threads that carry the endpoint's TUN, which send it as the
/// short-cut does: here every packet in the second tunnel, of QoS flow 5.
/// No packet is lost, however often the tunnel goes on and off the fast
/// path.
#[tokio::test]
#[ignore = "needs root"]
async fn a_packet_whose_short_cut_ends_on_its_way_goes_by_the_endpoint_s_short_cut() {
    isolate();
    let fast_path = Arc::new(FastPath::load().unwrap());
    let gnb = bind("127.0.0.1:2152").await;
    let peer = std::net::UdpSocket::bind("127.0.0.9:2152").unwrap();
    peer.set_nonblocking(true).unwrap();
    let remotes = [0x5101, 0x5102].map(|teid| RemoteTunnel::new(peer.local_addr().unwrap(), teid));
    let first = gnb.install(1, 5, remotes[0], Some(9), Payload::Ip).unwrap();
    let second = gnb.install(1, 6, remotes[1], Some(9), Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(UE),
        table: 29100,
        priority: 15100,
    };
    let tun = gnb
        .attach_tun(1, 5, TunConfig::new("oxu1", routing))
        .unwrap();
    add_tun(&fast_path, tun);
    let tunnels = vec![
        Tunnel::new(first, remotes[0]),
        Tunnel::new(second, remotes[1]),
    ];
    let uplink = FilterList::new().otherwise(Target::Tunnel {
        index: 1,
        qfi: Some(5),
    });
    let list = Shortcut::new(gnb.local_addr().unwrap(), tunnels, uplink);
    gnb.shortcut(1, 5, &list).unwrap();
    fast_path.shortcut(tun, &list).unwrap();
    let toggling = {
        let fast_path = fast_path.clone();
        std::thread::spawn(move || {
            for _ in 0..2000 {
                fast_path.end_shortcut(tun);
                fast_path.shortcut(tun, &list).unwrap();
            }
        })
    };
    let server = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
    let application = UdpSocket::bind((UE, 4000)).await.unwrap();
    let (mut sent, mut tunnels) = (0u64, std::collections::BTreeMap::new());
    let mut datagram = vec![0; 2048];
    let mut read = |tunnels: &mut std::collections::BTreeMap<_, u64>| {
        while let Ok(size) = peer.recv(&mut datagram) {
            let packet = Packet::decode(&datagram[..size]).unwrap();
            *tunnels.entry((packet.teid, packet.qfi())).or_default() += 1;
        }
    };
    while !toggling.is_finished() {
        for _ in 0..32 {
            application.send_to(&[5; 64], server).await.unwrap();
            sent += 1;
        }
        // Each burst arrives whole: more at once would fill the TUN's queue.
        let deadline = std::time::Instant::now() + SECOND;
        while tunnels.values().sum::<u64>() < sent && std::time::Instant::now() < deadline {
            read(&mut tunnels);
        }
        assert_eq!(tunnels.values().sum::<u64>(), sent, "{tunnels:?}");
    }
    toggling.join().unwrap();
    assert_eq!(fast_path.stats().unwrap().uplink_drops, 0);
    assert_eq!(
        tunnels.into_iter().collect::<Vec<_>>(),
        [((0x5102, Some(5)), sent)]
    );
}

/// What the programs leave to the reader of the TAP that the endpoint
/// attached goes by the endpoint's short-cut: frames shorter than 34
/// octets, the segments of a datagram of UDP GSO, and a frame with a tag
/// beside it and another in it.
#[tokio::test]
#[ignore = "needs root"]
async fn what_the_programs_leave_to_the_endpoint_s_tap_goes_by_its_short_cut() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let gnb = bind("127.0.0.1:2152").await;
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let remotes = [0x5201, 0x5202].map(|teid| RemoteTunnel::new(peer.local_addr().unwrap(), teid));
    let first = gnb
        .install(1, 1, remotes[0], Some(9), Payload::Ethernet)
        .unwrap();
    let second = gnb
        .install(1, 2, remotes[1], Some(9), Payload::Ethernet)
        .unwrap();
    let routing = Routing::UeEthernet { vrf: None };
    let tap = gnb
        .attach_tun(1, 1, TunConfig::new("oxt1", routing))
        .unwrap();
    add_tun(&fast_path, tap);
    let tunnels = vec![
        Tunnel::new(first, remotes[0]),
        Tunnel::new(second, remotes[1]),
    ];
    // The VLAN 100 and UDP to port 5060 in the second tunnel, the rest in
    // the first.
    let to_second = Target::Tunnel {
        index: 1,
        qfi: Some(5),
    };
    let sip = PacketFilter::new(Direction::Uplink)
        .protocol(17)
        .remote_ports(5060, 5060);
    let uplink = FilterList::new()
        .with(
            PacketFilter::new(Direction::Uplink).c_tag_vid(100),
            to_second,
        )
        .with(sip, to_second)
        .otherwise(Target::Tunnel {
            index: 0,
            qfi: Some(9),
        });
    let list = Shortcut::new(gnb.local_addr().unwrap(), tunnels, uplink);
    gnb.shortcut(1, 1, &list).unwrap();
    fast_path.shortcut(tap, &list).unwrap();
    // The tunnel and the frame of the next G-PDU at the peer whose frame
    // `wanted` takes.
    let next = async |wanted: &dyn Fn(&[u8]) -> bool| {
        let mut datagram = vec![0; 65535];
        timeout(SECOND, async {
            loop {
                let size = peer.recv(&mut datagram).await.unwrap();
                let packet = Packet::decode(&datagram[..size]).unwrap();
                if wanted(&packet.payload) {
                    return ((packet.teid, packet.qfi()), packet.payload.to_vec());
                }
            }
        })
        .await
        .expect("no such G-PDU reached the peer")
    };

    // Frames of 20 octets, with the tag of the VLAN 100 and without.
    let (tap_mac, peer_mac) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 1]);
    let short = |tags: &[u8]| {
        let mut frame = [peer_mac, tap_mac].concat();
        frame.extend_from_slice(tags);
        frame.extend_from_slice(&[0x88, 0xb6]);
        frame.resize(20, 0x5a);
        frame
    };
    for (frame, tunnel) in [
        (short(&[0x81, 0x00, 0x00, 100]), (0x5202, Some(5))),
        (short(&[]), (0x5201, Some(9))),
    ] {
        inject_as(c"oxt1", 0, &frame);
        assert_eq!(next(&|got| got == frame).await, (tunnel, frame));
    }
    assert_eq!(fast_path.stats().unwrap().uplink_packets, 0);

    // UDP GSO to port 5060, whose segments the TAP's reader takes.
    ip(&["addr", "add", "192.168.77.2/24", "dev", "oxt1"]);
    let lladdr = "02:00:00:00:00:01";
    ip(&[
        "neigh",
        "add",
        "192.168.77.1",
        "lladdr",
        lladdr,
        "dev",
        "oxt1",
    ]);
    let socket = std::net::UdpSocket::bind("192.168.77.2:0").unwrap();
    let segment: libc::c_int = 1000;
    // SAFETY: the option's value outlives the call, which reads its size.
    let status = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&socket),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            (&raw const segment).cast(),
            size_of_val(&segment) as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    if segments_sent(socket.send_to(&[7; 8000], "192.168.77.1:5060")) {
        let udp = |frame: &[u8]| frame.len() > 14 && frame[12..14] == [0x08, 0x00];
        for _ in 0..8 {
            let (tunnel, frame) = next(&udp).await;
            assert_eq!(tunnel, (0x5202, Some(5)));
            let (_, server, payload) = ip::parse_udp(&frame[14..]).unwrap();
            assert_eq!((server.port(), payload), (5060, &[7; 1000][..]));
        }
    }
    assert_eq!(fast_path.stats().unwrap().uplink_packets, 0);

    // A tag beside the frame, as the VLAN 100 holds it, and one in it, of
    // the VLAN 200 over the VLAN 100.
    for (lower, name, id) in [("oxt1", "oxt1.100", "100"), ("oxt1.100", "oxt1.200", "200")] {
        ip(&[
            "link", "add", "link", lower, "name", name, "type", "vlan", "id", id,
        ]);
        std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1").unwrap();
        ip(&["link", "set", name, "up"]);
    }
    ip(&["addr", "add", "192.168.79.2/24", "dev", "oxt1.200"]);
    ip(&[
        "neigh",
        "add",
        "192.168.79.1",
        "lladdr",
        lladdr,
        "dev",
        "oxt1.200",
    ]);
    let socket = std::net::UdpSocket::bind("192.168.79.2:0").unwrap();
    socket.send_to(b"tagged", "192.168.79.1:9").unwrap();
    let tagged = |frame: &[u8]| frame.len() > 18 && frame[12..14] == [0x81, 0x00];
    let (tunnel, frame) = next(&tagged).await;
    assert_eq!(tunnel, (0x5202, Some(5)));
    assert_eq!(
        frame[12..20],
        [0x81, 0x00, 0x00, 100, 0x81, 0x00, 0x00, 200]
    );
}

/// A UE's UDP datagrams over IPv4 and IPv6, alone and as one message of
/// UDP_SEGMENT, leave on N3 whole, each with its checksum complete: from a
/// TUN of the program and from one of `attach_tun`, which has Linux leave
/// the checksum and the cuts to its reader. Every Linux takes UDP_SEGMENT for
/// the TUN of `attach_tun`.
#[tokio::test]
#[ignore = "needs root"]
async fn a_ues_udp_datagrams_leave_with_their_checksums_complete() {
    isolate();
    let config = |name: &str| {
        let routing = Routing::UePolicy {
            addresses: Addresses::ipv4v6(UE, Ipv6::Address(UE6)),
            table: 29100,
            priority: 15100,
        };
        TunConfig::new(name, routing)
    };
    {
        let fast_path = FastPath::load().unwrap();
        let (_gnb, peer, _port, _teid) =
            short_cut_tunnel_with(&fast_path, 0x7302, |_| config("oxu1")).await;
        udp_leaves_with_its_checksums(&fast_path, &peer, segments_sent).await;
    }
    isolate();
    let fast_path = FastPath::load().unwrap();
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse().unwrap())
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.9:2152").await.unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x7302);
    gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let index = gnb.attach_tun(1, 1, config("oxu2")).unwrap();
    add_tun(&fast_path, index);
    shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), index).unwrap();
    udp_leaves_with_its_checksums(&fast_path, &peer, |sent| sent.unwrap() > 0).await;
}

// `sent` says whether a message of UDP_SEGMENT left, or fails.
async fn udp_leaves_with_its_checksums(
    fast_path: &FastPath,
    peer: &UdpSocket,
    sent: impl Fn(io::Result<usize>) -> bool,
) {
    let mut packets = 0;
    let mut datagram = [0; 65536];
    for (from, server) in [
        (
            SocketAddr::from((UE, 0)),
            SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 9)),
        ),
        (
            SocketAddr::from((UE6, 0)),
            "[2001:db8:113::9]:9".parse().unwrap(),
        ),
    ] {
        for (segment, length) in [
            (0, 1),
            (0, 64),
            (0, 777),
            (0, 1400),
            (0, 1401),
            (100, 1050),
            (1400, 14000),
            (1399, 13991),
        ] {
            let application = UdpSocket::bind(from).await.unwrap();
            let segment: libc::c_int = segment;
            // SAFETY: an int and its length.
            let status = unsafe {
                libc::setsockopt(
                    std::os::fd::AsRawFd::as_raw_fd(&application),
                    libc::SOL_UDP,
                    libc::UDP_SEGMENT,
                    (&raw const segment).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(status, 0, "{}", io::Error::last_os_error());
            let payload: Vec<u8> = (0..length as u32)
                .map(|octet| (octet.wrapping_mul(2654435761) >> 24) as u8)
                .collect();
            let result = application.send_to(&payload, server).await;
            let size = if segment == 0 {
                assert_eq!(result.unwrap(), length);
                length
            } else if sent(result) {
                segment as usize
            } else {
                continue;
            };
            for (index, expected) in payload.chunks(size).enumerate() {
                let what = format!("{server}, {length} octets by {segment}, G-PDU {index}");
                let received = timeout(SECOND, peer.recv(&mut datagram))
                    .await
                    .unwrap_or_else(|_| panic!("{what} did not come"))
                    .unwrap();
                packets += 1;
                let inner = &datagram[16..received];
                let (addresses, udp) = if from.is_ipv4() {
                    assert_eq!(internet_checksum(&inner[..20]), 0, "{what}: IPv4 checksum");
                    (&inner[12..20], &inner[20..])
                } else {
                    (&inner[8..40], &inner[40..])
                };
                assert_eq!(
                    usize::from(u16::from_be_bytes([udp[4], udp[5]])),
                    udp.len(),
                    "{what}"
                );
                assert_ne!(udp[6..8], [0, 0], "{what}: no checksum");
                assert_eq!(&udp[8..], expected, "{what}");
                let pseudo = [addresses, &[0, 17], &(udp.len() as u16).to_be_bytes(), udp].concat();
                assert_eq!(internet_checksum(&pseudo), 0, "{what}: UDP checksum");
            }
        }
    }
    let stats = fast_path.stats().unwrap();
    assert_eq!(stats.uplink_packets, packets);
}

/// The programs carry the packets of a session's own IP version alone.
#[tokio::test]
#[ignore = "needs root"]
async fn a_tun_on_the_fast_path_carries_the_ip_version_of_its_session_alone() {
    isolate();
    let fast_path = FastPath::load().unwrap();
    let gnb = bind("127.0.0.1:2152").await;
    let mut carried = 0;
    versions::each_session_has_its_own_alone(&gnb, |tun, remote| {
        let Some(remote) = remote else {
            let stats = fast_path.stats().unwrap();
            carried += 1;
            assert_eq!(stats.downlink_packets, carried);
            assert!(stats.uplink_packets >= carried);
            return fast_path.remove_tun(tun);
        };
        add_tun(&fast_path, tun);
        shortcut(&fast_path, &gnb, (1, 1), remote, Some(9), tun).unwrap();
    })
    .await;
}
