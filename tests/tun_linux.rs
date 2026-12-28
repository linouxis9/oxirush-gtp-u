//! TUN tests. They need `CAP_NET_ADMIN`, and each moves its thread to a new
//! network namespace first, so they leave the host's networking alone. As
//! root: `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo test
//! --features tun --test tun_linux -- --ignored`; without root, where users
//! may make user namespaces, `"unshare --user --map-root-user --net --"` is
//! the runner.

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::process::Stdio;
use std::time::Duration;

use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, TunPort, Vrf};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, ExtensionHeader, Packet, Payload, RemoteTunnel, ip};
use tokio::net::UdpSocket;
use tokio::process::Command;
use tokio::time::timeout;

mod outer_ecn;

/// The ICMP Echo messages of the tests, which Linux answers.
mod icmp {
    use std::net::Ipv4Addr;

    pub const REQUEST: u8 = 8;
    pub const REPLY: u8 = 0;

    /// The Internet checksum (RFC 1071) of `bytes`.
    fn checksum(bytes: &[u8]) -> u16 {
        let words = bytes
            .chunks(2)
            .map(|pair| [pair[0], *pair.get(1).unwrap_or(&0)]);
        let mut sum: u32 = words.map(|word| u32::from(u16::from_be_bytes(word))).sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// An ICMP Echo Request or Reply, in an IPv4 packet without options.
    pub fn echo(
        (source, destination): (Ipv4Addr, Ipv4Addr),
        kind: u8,
        identifier: u16,
        sequence: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let length = (28 + payload.len()) as u16;
        let mut bytes = vec![0x45, 0];
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0x40, 0, 64, 1, 0, 0]);
        bytes.extend_from_slice(&source.octets());
        bytes.extend_from_slice(&destination.octets());
        let sum = checksum(&bytes);
        bytes[10..12].copy_from_slice(&sum.to_be_bytes());
        bytes.extend_from_slice(&[kind, 0, 0, 0]);
        bytes.extend_from_slice(&identifier.to_be_bytes());
        bytes.extend_from_slice(&sequence.to_be_bytes());
        bytes.extend_from_slice(payload);
        let sum = checksum(&bytes[20..]);
        bytes[22..24].copy_from_slice(&sum.to_be_bytes());
        bytes
    }

    /// What the tests read of an ICMP Echo.
    pub struct Echo<'a> {
        pub source: Ipv4Addr,
        pub destination: Ipv4Addr,
        pub kind: u8,
        pub identifier: u16,
        pub sequence: u16,
        pub payload: &'a [u8],
    }

    impl Echo<'_> {
        /// The reply to this request.
        pub fn reply(&self) -> Vec<u8> {
            let addresses = (self.destination, self.source);
            echo(
                addresses,
                REPLY,
                self.identifier,
                self.sequence,
                self.payload,
            )
        }
    }

    /// An ICMP Echo Request or Reply in an IPv4 packet without options.
    pub fn parse(bytes: &[u8]) -> Option<Echo<'_>> {
        let total = usize::from(u16::from_be_bytes([*bytes.get(2)?, *bytes.get(3)?]));
        let packet = bytes.get(..total).filter(|packet| packet.len() >= 28)?;
        if packet[0] != 0x45 || packet[9] != 1 || ![REQUEST, REPLY].contains(&packet[20]) {
            return None;
        }
        let address = |at: usize| Ipv4Addr::from(<[u8; 4]>::try_from(&packet[at..at + 4]).unwrap());
        Some(Echo {
            source: address(12),
            destination: address(16),
            kind: packet[20],
            identifier: u16::from_be_bytes([packet[24], packet[25]]),
            sequence: u16::from_be_bytes([packet[26], packet[27]]),
            payload: &packet[28..],
        })
    }
}

/// Move this thread, and the processes it starts, to a new network
/// namespace with loopback up.
fn isolate() {
    // SAFETY: unshare only changes this thread's namespaces.
    let status = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(
        status,
        0,
        "a new network namespace needs CAP_NET_ADMIN: {}",
        io::Error::last_os_error()
    );
    ip(&["link", "set", "lo", "up"]);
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

/// Whether this namespace has interface `name`. (/sys/class/net shows the
/// namespace that mounted it.)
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

fn rules() -> String {
    let output = std::process::Command::new("ip")
        .args(["-4", "rule", "show"])
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap()
}

fn loopback_udp_inode(port: u16) -> String {
    let local = format!("{:08X}:{port:04X}", u32::from_ne_bytes([127, 0, 0, 1]));
    fs::read_to_string("/proc/thread-self/net/udp")
        .unwrap()
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.get(1) == Some(&local.as_str())).then(|| fields[9].to_owned())
        })
        .expect("the bound loopback UDP socket is listed in its network namespace")
}

fn process_has_socket(inode: &str) -> bool {
    let socket = format!("socket:[{inode}]");
    fs::read_dir("/proc/self/fd").unwrap().any(|entry| {
        entry
            .ok()
            .and_then(|entry| fs::read_link(entry.path()).ok())
            .is_some_and(|target| target.to_str() == Some(socket.as_str()))
    })
}

/// A TUN of a tunnel has the MTU of the tunnel's path less the headers that
/// the endpoint writes: IP, UDP and GTP-U, with the PDU Session Container
/// where the tunnel has a QFI. A path through loopback counts as 1,500.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tun_of_a_tunnel_has_the_mtu_of_its_path_less_the_headers() {
    isolate();
    ip(&[
        "link", "add", "oxn3", "type", "veth", "peer", "name", "oxn3p",
    ]);
    ip(&["link", "set", "oxn3", "mtu", "1400", "up"]);
    ip(&["link", "set", "oxn3p", "up"]);
    ip(&["addr", "add", "10.33.0.1/24", "dev", "oxn3"]);
    ip(&["addr", "add", "fd33::1/64", "dev", "oxn3", "nodad"]);
    // A route with an MTU of its own.
    ip(&[
        "route",
        "add",
        "10.33.1.0/24",
        "via",
        "10.33.0.2",
        "mtu",
        "1300",
    ]);
    let (endpoint, _) = Endpoint::bind("10.33.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let upf = |address: &str| RemoteTunnel::new(address.parse().unwrap(), 1);
    let tunnels = [
        ("10.33.0.2:2152", Some(9), 1400 - 20 - 8 - 16),
        ("10.33.0.2:2152", None, 1400 - 20 - 8 - 8),
        ("10.33.1.2:2152", Some(9), 1300 - 20 - 8 - 16),
        // A UPF on this host: on N3's own address and on loopback.
        ("10.33.0.1:2153", Some(9), 1500 - 20 - 8 - 16),
        ("127.0.0.8:2152", None, 1500 - 20 - 8 - 8),
    ];
    for (session, (address, qfi, mtu)) in (1..).zip(tunnels) {
        endpoint
            .install(1, session, upf(address), qfi, Payload::Ip)
            .unwrap();
        assert_eq!(endpoint.tun_mtu(1, session).unwrap(), mtu, "{address}");
    }
    let error = endpoint.tun_mtu(2, 1).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    // The path is the endpoint's, also for a caller in another namespace.
    std::thread::scope(|scope| {
        let asked = scope.spawn(|| {
            isolate();
            endpoint.tun_mtu(1, 1)
        });
        assert_eq!(asked.join().unwrap().unwrap(), 1400 - 20 - 8 - 16);
    });

    let (endpoint, _) = Endpoint::bind("[fd33::1]:0".parse().unwrap())
        .await
        .unwrap();
    let tunnels = [
        ("[fd33::2]:2152", Some(9), 1400 - 40 - 8 - 16),
        ("[fd33::2]:2152", None, 1400 - 40 - 8 - 8),
        ("[::1]:2152", Some(9), 1500 - 40 - 8 - 16),
    ];
    for (session, (address, qfi, mtu)) in (1..).zip(tunnels) {
        endpoint
            .install(1, session, upf(address), qfi, Payload::Ip)
            .unwrap();
        assert_eq!(endpoint.tun_mtu(1, session).unwrap(), mtu, "{address}");
    }
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn replacing_an_attached_session_closes_its_old_tun() {
    isolate();
    let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let peer = "127.0.0.1:2152".parse().unwrap();
    upf.set_session(Session::new(1, RemoteTunnel::new(peer, 2), 9))
        .unwrap();
    upf.attach_tun(
        1,
        TunConfig::new(
            "oxreplace",
            Routing::Upf {
                ue_address: Ipv4Addr::new(198, 19, 0, 10),
            },
        ),
    )
    .unwrap();
    assert!(exists("oxreplace"));
    // A handover retains the session's N6 attachment.
    upf.switch_downlink(1, RemoteTunnel::new(peer, 3))
        .await
        .unwrap();
    assert!(exists("oxreplace"));
    // Reprovisioning the TEID must not carry the old UE's N6 into it.
    upf.set_session(Session::new(1, RemoteTunnel::new(peer, 4), 9))
        .unwrap();
    assert!(
        gone("oxreplace"),
        "replacement session inherited the old TUN"
    );
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn shutting_down_the_upf_closes_attachments_and_rejects_new_ones() {
    isolate();
    let (upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let other = upf.clone();
    let address = upf.local_addr().unwrap();
    let socket_inode = loopback_udp_inode(address.port());
    upf.set_session(Session::new(1, RemoteTunnel::new(address, 2), 9))
        .unwrap();
    let config = TunConfig::new(
        "oxshutdown",
        Routing::Upf {
            ue_address: Ipv4Addr::new(198, 19, 0, 11),
        },
    );
    upf.attach_tun(1, config.clone()).unwrap();
    assert!(exists("oxshutdown"));
    other.shutdown().await.unwrap();
    assert!(!other.is_running());
    assert!(gone("oxshutdown"));
    assert_eq!(
        other.attach_tun(1, config).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert!(observed.recv().await.is_none());
    drop(upf);
    drop(other);
    // Joined shutdown must release every socket descriptor in this process.
    assert!(
        !process_has_socket(&socket_inode),
        "UPF retained UDP socket inode {socket_inode} after joined shutdown"
    );
    // Parallel tests spawn ip/ping. Their pre-exec children temporarily
    // inherit our CLOEXEC descriptor, retaining its binding until exec.
    // Wait for that external ownership without concealing a parent leak.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match tokio::net::UdpSocket::bind(address).await {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(error) => panic!("rebind after shutdown: {error}"),
            }
        }
    })
    .await
    .expect("external child retained the closed UDP socket beyond its exec window");
}

/// Reply to the ICMP Echo Request that `ping` sends through `port`, the
/// first packet to come through it (the TUN sends no IPv6).
async fn answer_ping(port: &TunPort, source: Ipv4Addr, destination: Ipv4Addr) {
    let mut buffer = vec![0u8; 65535];
    let size = tokio::time::timeout(Duration::from_secs(3), port.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let echo = icmp::parse(&buffer[..size]).unwrap();
    assert_eq!(echo.kind, icmp::REQUEST);
    assert_eq!((echo.source, echo.destination), (source, destination));
    port.send(&echo.reply()).await.unwrap();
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
        "ping: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn ue_policy_routes_the_ue_s_traffic_through_the_tun() {
    isolate();
    let address = Ipv4Addr::new(198, 19, 0, 2);
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(address),
        table: 29001,
        priority: 15001,
    };
    let port = TunPort::create(TunConfig::new("oxp0", routing)).unwrap();
    assert!(
        rules().contains("15001:\tfrom 198.19.0.2 lookup 29001"),
        "{}",
        rules()
    );
    let destination = Ipv4Addr::new(203, 0, 113, 1);
    tokio::join!(
        ping(&["-I", "198.19.0.2", "203.0.113.1"]),
        answer_ping(&port, address, destination)
    );
    port.close().unwrap();
    assert!(gone("oxp0"));
    assert!(!rules().contains("15001:"), "{}", rules());
    port.close().unwrap(); // again: nothing to do
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn clones_share_the_tun_which_goes_with_the_last_one() {
    isolate();
    let address = Ipv4Addr::new(198, 19, 0, 8);
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(address),
        table: 29005,
        priority: 15005,
    };
    let port = TunPort::create(TunConfig::new("oxk0", routing)).unwrap();
    let clone = port.clone();
    assert_eq!((clone.name(), clone.index()), (port.name(), port.index()));
    assert_eq!(format!("{clone:?}"), "TunPort { name: \"oxk0\" }");
    drop(port);
    assert!(
        exists("oxk0"),
        "the TUN went with a clone that was not the last"
    );
    assert!(rules().contains("15005:"), "{}", rules());
    let destination = Ipv4Addr::new(203, 0, 113, 3);
    tokio::join!(
        ping(&["-I", "198.19.0.8", "203.0.113.3"]),
        answer_ping(&clone, address, destination)
    );
    drop(clone);
    assert!(gone("oxk0"));
    assert!(!rules().contains("15005:"), "{}", rules());
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and the vrf module"]
async fn ue_vrf_routes_the_vrf_s_traffic_through_the_tun() {
    isolate();
    let address = Ipv4Addr::new(198, 19, 0, 3);
    let routing = Routing::UeVrf {
        vrf: Vrf::create("oxr0", 29002).unwrap(),
        addresses: Addresses::ipv4(address),
        metric: 1,
    };
    let port = TunPort::create(TunConfig::new("oxv0", routing)).unwrap();
    let destination = Ipv4Addr::new(203, 0, 113, 2);
    tokio::join!(
        ping(&["-I", "oxr0", "203.0.113.2"]),
        answer_ping(&port, address, destination)
    );
    drop(port);
    assert!(gone("oxv0"));
    assert!(gone("oxr0"));
}

/// The root qdisc of device `name`, as `tc` shows it.
fn root_qdisc(name: &str) -> String {
    let output = std::process::Command::new("tc")
        .args(["qdisc", "show", "dev", name, "root"])
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and the vrf module"]
async fn every_tun_has_no_queue() {
    isolate();
    let addresses = |host| Addresses::ipv4(Ipv4Addr::new(198, 19, 0, host));
    let routings = [
        Routing::UePolicy {
            addresses: addresses(4),
            table: 29003,
            priority: 15003,
        },
        Routing::UeVrf {
            vrf: Vrf::create("oxr1", 29004).unwrap(),
            addresses: addresses(5),
            metric: 1,
        },
        Routing::Upf {
            ue_address: Ipv4Addr::new(198, 19, 0, 6),
        },
        Routing::UeEthernet { vrf: None },
    ];
    for (routing, name) in routings.into_iter().zip(["oxq0", "oxq1", "oxq2", "oxq3"]) {
        let port = TunPort::create(TunConfig::new(name, routing)).unwrap();
        // A TUN never stops its queue, so a qdisc would hold no packet: the
        // TUN comes up without the host's default one.
        let qdisc = root_qdisc(name);
        let words: Vec<&str> = qdisc.split_whitespace().collect();
        assert_eq!((words[1], words[3]), ("noqueue", "root"), "{name}: {qdisc}");
        drop(port);
    }
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn rejects_names_in_use_and_cleans_up_a_failed_setup() {
    isolate();
    let error = TunPort::create(TunConfig::new(
        "lo",
        Routing::Upf {
            ue_address: Ipv4Addr::new(198, 18, 0, 9),
        },
    ))
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    let policy = |address| Routing::UePolicy {
        addresses: Addresses::ipv4(address),
        table: 29003,
        priority: 15003,
    };
    let first =
        TunPort::create(TunConfig::new("oxa0", policy(Ipv4Addr::new(198, 19, 0, 4)))).unwrap();
    let error =
        TunPort::create(TunConfig::new("oxa0", policy(Ipv4Addr::new(198, 19, 0, 5)))).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    // The table already has a default route: the second TUN is removed.
    let error =
        TunPort::create(TunConfig::new("oxb0", policy(Ipv4Addr::new(198, 19, 0, 5)))).unwrap_err();
    assert!(error.to_string().contains("table 29003"), "{error}");
    assert!(gone("oxb0"));
    assert!(exists("oxa0"));
    drop(first);
    assert!(gone("oxa0"));
    for (name, routing) in [
        ("", policy(Ipv4Addr::LOCALHOST)),
        ("name-longer-than-15", policy(Ipv4Addr::LOCALHOST)),
        ("bad name", policy(Ipv4Addr::LOCALHOST)),
        (
            "oxc0",
            Routing::UePolicy {
                addresses: Addresses::ipv4(Ipv4Addr::LOCALHOST),
                table: 254,
                priority: 1,
            },
        ),
        (
            "oxc0",
            Routing::UePolicy {
                addresses: Addresses::ipv4(Ipv4Addr::LOCALHOST),
                table: 1,
                priority: 32766,
            },
        ),
    ] {
        let error = TunPort::create(TunConfig::new(name, routing)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}: {error}");
    }
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn upf_tun_routes_the_kernel_s_reply_back_to_n3() {
    isolate();
    // The N6 destination is local; Linux routes its reply via the TUN.
    ip(&["addr", "add", "198.18.0.1/32", "dev", "lo"]);
    let (upf, mut upf_rx) = UpfSimulator::bind("127.0.0.8:0".parse().unwrap())
        .await
        .unwrap();
    let (gnb, mut gnb_rx) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel {
        address: upf.local_addr().unwrap(),
        teid: 0x1001,
    };
    let downlink_teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    upf.set_session(Session::new(
        remote.teid,
        RemoteTunnel::new(gnb.local_addr().unwrap(), downlink_teid),
        9,
    ))
    .unwrap();
    let ue_address = Ipv4Addr::new(198, 18, 0, 2);
    upf.attach_tun(
        remote.teid,
        TunConfig::new("oxn0", Routing::Upf { ue_address }),
    )
    .unwrap();
    let error = upf
        .attach_tun(
            remote.teid,
            TunConfig::new("oxn1", Routing::Upf { ue_address }),
        )
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert!(gone("oxn1"));
    let addresses = (ue_address, Ipv4Addr::new(198, 18, 0, 1));
    let request = icmp::echo(addresses, icmp::REQUEST, 0x1234, 1, b"upf-tun");
    gnb.send(1, 1, request).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(3), upf_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.uplink_teid, remote.teid);
    let downlink = loop {
        let packet = tokio::time::timeout(Duration::from_secs(3), gnb_rx.recv())
            .await
            .unwrap()
            .unwrap();
        if icmp::parse(&packet.packet.payload).is_some_and(|echo| echo.kind == icmp::REPLY) {
            break packet;
        }
    };
    let echo = icmp::parse(&downlink.packet.payload).unwrap();
    assert_eq!(echo.payload, b"upf-tun");
    // A suspended session still takes its uplink, and Linux's reply is
    // dropped and counted, until the session has a path again.
    upf.suspend_downlink(remote.teid).unwrap();
    let request = icmp::echo(addresses, icmp::REQUEST, 0x1234, 2, b"suspended");
    gnb.send(1, 1, request).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(3), upf_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.uplink_teid, remote.teid);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while upf.suspended_downlink_drops(remote.teid) == Some(0) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "Linux's reply was not dropped"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(upf.suspended_downlink_drops(remote.teid), Some(1));
    assert!(exists("oxn0"));
    upf.switch_downlink(
        remote.teid,
        RemoteTunnel::new(gnb.local_addr().unwrap(), downlink_teid),
    )
    .await
    .unwrap();
    let request = icmp::echo(addresses, icmp::REQUEST, 0x1234, 3, b"resumed");
    gnb.send(1, 1, request).await.unwrap();
    let downlink = loop {
        let packet = tokio::time::timeout(Duration::from_secs(3), gnb_rx.recv())
            .await
            .unwrap()
            .unwrap();
        if icmp::parse(&packet.packet.payload).is_some_and(|echo| echo.kind == icmp::REPLY) {
            break packet;
        }
    };
    assert_eq!(
        icmp::parse(&downlink.packet.payload).unwrap().payload,
        b"resumed"
    );
    upf.remove_session(remote.teid);
    assert!(gone("oxn0"));
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn upf_routes_32_tun_sessions_without_crossing_teids() {
    use std::collections::HashSet;

    isolate();
    ip(&["addr", "add", "198.18.64.254/32", "dev", "lo"]);
    let (upf, _observed) = UpfSimulator::bind("127.0.0.8:0".parse().unwrap())
        .await
        .unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    for i in 1..=32u8 {
        let uplink_teid = 0x5000 + u32::from(i);
        let remote = RemoteTunnel {
            address: upf.local_addr().unwrap(),
            teid: uplink_teid,
        };
        let downlink_teid = gnb
            .install(u32::from(i), 1, remote, Some(9), Payload::Ip)
            .unwrap();
        upf.set_session(Session::new(
            uplink_teid,
            RemoteTunnel::new(gnb.local_addr().unwrap(), downlink_teid),
            9,
        ))
        .unwrap();
        let ue_address = Ipv4Addr::new(198, 18, 64, i);
        upf.attach_tun(
            uplink_teid,
            TunConfig::new(format!("oxn{i}"), Routing::Upf { ue_address }),
        )
        .unwrap();
    }
    for i in 1..=32u8 {
        let addresses = (
            Ipv4Addr::new(198, 18, 64, i),
            Ipv4Addr::new(198, 18, 64, 254),
        );
        let request = icmp::echo(addresses, icmp::REQUEST, 0x5000 + u16::from(i), 1, &[i]);
        gnb.send(u32::from(i), 1, request).await.unwrap();
    }
    let mut replied = HashSet::new();
    while replied.len() < 32 {
        let packet = tokio::time::timeout(Duration::from_secs(5), received.recv())
            .await
            .unwrap()
            .unwrap();
        let echo = icmp::parse(&packet.packet.payload).unwrap();
        let i = echo.destination.octets()[3];
        assert_eq!(packet.ran_id, u32::from(i));
        assert_eq!(echo.identifier, 0x5000 + u16::from(i));
        assert_eq!(echo.payload, &[i]);
        assert!(replied.insert(i), "duplicate reply for session {i}");
    }
    // Dropping the last handle closes every TUN.
    drop(upf);
    for i in 1..=32u8 {
        assert!(gone(&format!("oxn{i}")));
    }
}

/// The TUN `name` of the UE at 198.19.1.`host`, for an endpoint's tunnel.
fn ue_tun(name: &str, host: u8) -> TunConfig {
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(Ipv4Addr::new(198, 19, 1, host)),
        table: 29100 + u32::from(host),
        priority: 15100 + u32::from(host),
    };
    TunConfig::new(name, routing)
}

/// Of `attach_tun`, if the program gives none.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tun_gets_the_mtu_of_its_tunnel() {
    isolate();
    ip(&[
        "link", "add", "oxn3", "type", "veth", "peer", "name", "oxn3p",
    ]);
    ip(&["link", "set", "oxn3", "mtu", "1400", "up"]);
    ip(&["addr", "add", "10.33.0.1/24", "dev", "oxn3"]);
    for (network, mtu) in [("10.33.1.0/24", "1300"), ("10.33.2.0/24", "1280")] {
        ip(&["route", "add", network, "via", "10.33.0.2", "mtu", mtu]);
    }
    let link_mtu = |name: &str| {
        let link = ip_output(&["link", "show", name]);
        let mtu = link.split(" mtu ").nth(1).unwrap();
        mtu.split(' ').next().unwrap().parse::<u32>().unwrap()
    };
    let (gnb, _received) = Endpoint::bind("10.33.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let upf = |address: &str| RemoteTunnel::new(address.parse().unwrap(), 1);
    let ipv6 = |name: &str, host: u8| {
        let routing = Routing::UePolicy {
            addresses: Addresses::ipv6(Ipv6::InterfaceIdentifier(1)),
            table: 29100 + u32::from(host),
            priority: 15100 + u32::from(host),
        };
        TunConfig::new(name, routing)
    };
    for (session, peer, config, mtu) in [
        (1, "10.33.0.2:2152", ue_tun("oxe1", 1), 1400 - 44),
        (2, "10.33.1.2:2152", ue_tun("oxe2", 2), 1300 - 44),
        // IPv6 needs 1,280.
        (3, "10.33.1.2:2152", ipv6("oxe3", 3), 1280),
        // No route to the peer: the default of Linux.
        (4, "10.44.0.2:2152", ue_tun("oxe4", 4), 1500),
        (5, "10.33.0.2:2152", ue_tun("oxe5", 5).with_mtu(1500), 1500),
    ] {
        gnb.install(1, session, upf(peer), Some(9), Payload::Ip)
            .unwrap();
        let name = config.name.clone();
        gnb.attach_tun(1, session, config).unwrap();
        assert_eq!(link_mtu(&name), mtu, "{name}");
    }
    let tap = TunConfig::new("oxe6", Routing::UeEthernet { vrf: None });
    gnb.install(1, 6, upf("10.33.0.2:2152"), Some(9), Payload::Ethernet)
        .unwrap();
    gnb.attach_tun(1, 6, tap).unwrap();
    assert_eq!(link_mtu("oxe6"), 1400 - 44 - 14);

    // The TUN keeps its MTU when the tunnel gets another peer.
    gnb.install(1, 1, upf("10.33.2.2:2152"), Some(9), Payload::Ip)
        .unwrap();
    assert_eq!(gnb.tun_mtu(1, 1).unwrap(), 1280 - 44);
    assert_eq!(link_mtu("oxe1"), 1400 - 44);
}

/// The TUN `name` of the test UPF, for the UE at 198.19.1.`host`.
fn upf_tun(name: &str, host: u8) -> TunConfig {
    let ue_address = Ipv4Addr::new(198, 19, 1, host);
    TunConfig::new(name, Routing::Upf { ue_address })
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn an_endpoint_carries_a_tunnel_s_tun_and_closes_it_with_the_tunnel() {
    isolate();
    let (upf, _observed) = UpfSimulator::bind("127.0.0.8:0".parse().unwrap())
        .await
        .unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel::new(upf.local_addr().unwrap(), 0x1001);

    // A TUN is a tunnel's: without the tunnel none is made.
    let error = gnb.attach_tun(1, 1, ue_tun("oxe1", 1)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(gone("oxe1"));
    let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    upf.set_session(Session::new(
        remote.teid,
        RemoteTunnel::new(gnb.local_addr().unwrap(), teid),
        9,
    ))
    .unwrap();
    gnb.attach_tun(1, 1, ue_tun("oxe1", 1)).unwrap();
    // And a tunnel has one TUN.
    let error = gnb.attach_tun(1, 1, ue_tun("oxe2", 2)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert!(exists("oxe1") && gone("oxe2"));

    // Both ways: the test UPF's echo service answers the ping.
    ping(&["-I", "198.19.1.1", "203.0.113.1"]).await;
    // The reply went to Linux and not to the receiver, whose first message
    // is a G-PDU without a T-PDU, which has only its headers to give: a
    // frame of the NR user plane protocol. The next is the tunnel's End
    // Marker.
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut frame = Packet::g_pdu(teid, vec![]);
    frame
        .extension_headers
        .push(ExtensionHeader::NrRanContainer(
            vec![1, 2, 3, 4, 5, 6].into(),
        ));
    for packet in [&frame, &Packet::end_marker(teid)] {
        peer.send_to(&packet.encode().unwrap(), gnb.local_addr().unwrap())
            .await
            .unwrap();
        let message = tokio::time::timeout(Duration::from_secs(3), received.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&message.packet, packet);
    }

    // The tunnel keeps its TUN when it is installed again, here with
    // another QFI, and its removal closes the TUN.
    assert_eq!(
        gnb.install(1, 1, remote, Some(5), Payload::Ip).unwrap(),
        teid
    );
    ping(&["-I", "198.19.1.1", "203.0.113.1"]).await;
    gnb.remove(1, 1);
    assert!(gone("oxe1"));
    assert!(!rules().contains("15101:"), "{}", rules());
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn an_endpoint_s_tuns_close_with_a_ue_s_tunnels_shutdown_and_the_last_clone() {
    isolate();
    let remote = RemoteTunnel::new("127.0.0.8:2152".parse().unwrap(), 0x1001);
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    for (ran_id, session_id, name, host) in
        [(1, 1, "oxe1", 1), (1, 2, "oxe2", 2), (2, 1, "oxe3", 3)]
    {
        gnb.install(ran_id, session_id, remote, Some(9), Payload::Ip)
            .unwrap();
        gnb.attach_tun(ran_id, session_id, ue_tun(name, host))
            .unwrap();
    }
    gnb.remove_ue(1);
    assert!(gone("oxe1") && gone("oxe2") && exists("oxe3"));
    // Shutting a clone down closes the rest, and no TUN is made afterwards.
    gnb.clone().shutdown().await.unwrap();
    assert!(gone("oxe3"));
    let error = gnb.attach_tun(2, 1, ue_tun("oxe3", 3)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(gone("oxe3"));

    let (gnb, _received) = Endpoint::bind("127.0.0.2:0".parse().unwrap())
        .await
        .unwrap();
    gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    gnb.attach_tun(1, 1, ue_tun("oxe4", 4)).unwrap();
    let clone = gnb.clone();
    drop(gnb);
    assert!(exists("oxe4"));
    drop(clone);
    assert!(gone("oxe4"));
    assert!(!rules().contains("15104:"), "{}", rules());
}

/// `UpfSimulator::attach_tun` may be called in another runtime than `bind`.
#[test]
#[ignore = "needs CAP_NET_ADMIN"]
fn the_test_upf_carries_its_tun_after_the_end_of_the_caller_s_runtime() {
    isolate();
    ip(&["addr", "add", "203.0.113.1/32", "dev", "lo"]);
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let (own, caller) = (runtime(), runtime());
    let (gnb, upf, _observed) = own.block_on(async {
        let gnb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bound = UpfSimulator::bind("127.0.0.8:0".parse().unwrap()).await;
        let (upf, observed) = bound.unwrap();
        (gnb, upf, observed)
    });
    let session = Session::new(
        0x1001,
        RemoteTunnel::new(gnb.local_addr().unwrap(), 0x2001),
        9,
    );
    upf.set_session(session).unwrap();
    caller
        .block_on(async { upf.attach_tun(0x1001, upf_tun("oxu1", 1)) })
        .unwrap();
    drop(caller);
    let server = std::net::UdpSocket::bind("203.0.113.1:0").unwrap();
    server.send_to(b"downlink", "198.19.1.1:9").unwrap();
    let mut buffer = [0; 2048];
    let received =
        own.block_on(async { timeout(Duration::from_secs(3), gnb.recv(&mut buffer)).await });
    let length = received.expect("the G-PDU of the packet").unwrap();
    let packet = Packet::decode(&buffer[..length]).unwrap();
    assert_eq!(packet.teid, 0x2001);
    assert!(packet.payload.ends_with(b"downlink"));
    // Also outside a runtime
    upf.set_session(session).unwrap();
    upf.attach_tun(0x1001, upf_tun("oxu2", 1)).unwrap();
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn linux_sends_nothing_unasked_through_a_tun() {
    isolate();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(Ipv4Addr::new(198, 19, 0, 6)),
        table: 29004,
        priority: 15004,
    };
    let port = TunPort::create(TunConfig::new("oxq0", routing)).unwrap();
    // Linux would send IPv6 router solicitations within a few seconds.
    let mut buffer = vec![0u8; 65535];
    let read = tokio::time::timeout(Duration::from_secs(4), port.recv(&mut buffer)).await;
    assert!(
        read.is_err(),
        "unexpected packet: {read:?} {:02x?}",
        &buffer[..64]
    );
}

/// On a host that forwards IPv6, a new device joins the all-routers group
/// and Linux reports it with MLD when the device comes up: a TUN of an
/// IPv4 session has no IPv6, and so sends no report either.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn linux_sends_nothing_unasked_through_a_tun_on_a_host_that_forwards() {
    isolate();
    fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(Ipv4Addr::new(198, 19, 0, 7)),
        table: 29005,
        priority: 15005,
    };
    let port = TunPort::create(TunConfig::new("oxq1", routing)).unwrap();
    let mut buffer = vec![0u8; 65535];
    let read = tokio::time::timeout(Duration::from_secs(3), port.recv(&mut buffer)).await;
    assert!(
        read.is_err(),
        "unexpected packet: {read:?} {:02x?}",
        &buffer[..64]
    );
}

/// What `ip ARGS` prints.
fn ip_output(args: &[&str]) -> String {
    let output = std::process::Command::new("ip")
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "ip {}", args.join(" "));
    String::from_utf8(output.stdout).unwrap()
}

/// The Ethernet address of device `name`.
fn mac_of(name: &str) -> [u8; 6] {
    let link = ip_output(&["-o", "link", "show", name]);
    let words: Vec<&str> = link.split_whitespace().collect();
    let at = words.iter().position(|word| *word == "link/ether").unwrap();
    let octets: Vec<u8> = (words[at + 1].split(':'))
        .map(|octet| u8::from_str_radix(octet, 16).unwrap())
        .collect();
    octets.try_into().unwrap()
}

/// An ARP request or reply (RFC 826) of IPv4 over Ethernet, in a frame from
/// `sender` to `destination`.
fn arp(
    operation: u16,
    destination: [u8; 6],
    (sender, sender_ip): ([u8; 6], Ipv4Addr),
    (target, target_ip): ([u8; 6], Ipv4Addr),
) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&destination);
    frame.extend_from_slice(&sender);
    frame.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0, 6, 4]);
    frame.extend_from_slice(&operation.to_be_bytes());
    frame.extend_from_slice(&sender);
    frame.extend_from_slice(&sender_ip.octets());
    frame.extend_from_slice(&target);
    frame.extend_from_slice(&target_ip.octets());
    frame
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tap_of_an_ethernet_session_exchanges_its_frames_with_linux() {
    isolate();
    let port = TunPort::create(TunConfig::new("oxt0", Routing::UeEthernet { vrf: None })).unwrap();
    // A link of Ethernet, without an address of IPv4 or IPv6.
    let tap = mac_of("oxt0");
    assert_eq!(ip_output(&["-o", "addr", "show", "dev", "oxt0"]), "");
    // An address that a user gives the TAP is the user's, and Linux answers
    // ARP for it in a frame of the TAP.
    ip(&["addr", "add", "198.19.1.1/24", "dev", "oxt0"]);
    let (peer, peer_ip) = ([0x02, 0, 0, 0, 0, 1], Ipv4Addr::new(198, 19, 1, 2));
    let address = Ipv4Addr::new(198, 19, 1, 1);
    let request = arp(1, [0xff; 6], (peer, peer_ip), ([0; 6], address));
    port.send(&request).await.unwrap();
    let mut frame = vec![0u8; 65535];
    let expected = arp(2, peer, (tap, address), (peer, peer_ip));
    let reply = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let length = port.recv(&mut frame).await.unwrap();
            // Linux pads a frame to the least of Ethernet, 60 octets.
            if frame[12..14] == [0x08, 0x06] && frame[..length].starts_with(&expected) {
                return length;
            }
        }
    })
    .await;
    assert!(reply.is_ok(), "no ARP reply of {address}");
    drop(port);
    assert!(gone("oxt0"));
}

/// A TAP has IPv6 for what a user gives it, but no link-local address of
/// Linux's own: Linux sends no duplicate address detection, Router
/// Solicitation or MLD report through it, even on a host that forwards.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn linux_sends_nothing_unasked_through_a_tap_on_a_host_that_forwards() {
    isolate();
    fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").unwrap();
    fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    let port = TunPort::create(TunConfig::new("oxt1", Routing::UeEthernet { vrf: None })).unwrap();
    let mut buffer = vec![0u8; 65535];
    let read = tokio::time::timeout(Duration::from_secs(4), port.recv(&mut buffer)).await;
    assert!(
        read.is_err(),
        "unexpected frame: {read:?} {:02x?}",
        &buffer[..64]
    );
    let settings = "/proc/sys/net/ipv6/conf/oxt1/disable_ipv6";
    assert_eq!(fs::read_to_string(settings).unwrap().trim(), "0");
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and the vrf module"]
async fn a_tap_joins_the_ue_s_vrf_without_a_route() {
    isolate();
    let vrf = Vrf::create("oxr3", 29010).unwrap();
    let routing = Routing::UeEthernet { vrf: Some(vrf) };
    let port = TunPort::create(TunConfig::new("oxt2", routing)).unwrap();
    let link = ip_output(&["-o", "link", "show", "oxt2"]);
    assert!(link.contains("master oxr3"), "{link}");
    // Linux gives a device with IPv6 a route of the multicast prefix in its
    // master's table, and no other.
    for family in ["-4", "-6"] {
        let routes = ip_output(&[family, "route", "show", "table", "29010"]);
        let tap: Vec<&str> = (routes.lines())
            .filter(|route| route.contains("oxt2") && !route.starts_with("multicast ff00::/8 "))
            .collect();
        assert!(tap.is_empty(), "{routes}");
    }
    // The VRF goes with the last of its devices.
    drop(port);
    assert!(gone("oxt2"));
    assert!(gone("oxr3"));
}

/// A frame has no ECN field (RFC 6040 is for IP in IP): a downlink G-PDU
/// marked Congestion Experienced gives the tunnel's TAP its frame as it
/// came, and the uplink G-PDUs of the TAP's frames are Not-ECT, whatever the
/// first octets of a destination address, which no IP header begins. The
/// tunnel keeps its payload of frames while it has the TAP.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tap_s_frames_cross_the_tunnel_without_an_ecn_field() {
    isolate();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x1001);
    let teid = gnb.install(1, 1, remote, None, Payload::Ethernet).unwrap();
    let routing = Routing::UeEthernet { vrf: None };
    gnb.attach_tun(1, 1, TunConfig::new("oxt4", routing))
        .unwrap();
    // A tunnel with a TAP carries frames until it goes.
    let error = gnb.install(1, 1, remote, None, Payload::Ip).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    ip(&["addr", "add", "198.19.3.1/24", "dev", "oxt4"]);
    let ue = tokio::net::UdpSocket::bind("198.19.3.1:5000")
        .await
        .unwrap();
    let server = "198.19.3.2:4000".parse().unwrap();
    outer_ecn::option(&peer, libc::IP_TOS, 0b11);
    outer_ecn::option(&peer, libc::IP_RECVTOS, 1);
    let mac = |octets: [u8; 6]| octets.map(|octet| format!("{octet:02x}")).join(":");
    // The TAP's address reads as the start of an IPv4 header of Not-ECT, of
    // ECT(1) and of IPv6 of Not-ECT; the server's, where the uplink goes,
    // as one of Congestion Experienced.
    let addresses = [
        ([0x46, 0, 0, 0, 0, 1], [0x46, 0x03, 0, 0, 0, 2]),
        ([0x46, 0x01, 0, 0, 0, 1], [0x46, 0x03, 0, 0, 0, 2]),
        ([0x66, 0, 0, 0, 0, 1], [0x66, 0x30, 0, 0, 0, 2]),
    ];
    for (tap, neighbour) in addresses {
        ip(&["link", "set", "dev", "oxt4", "address", &mac(tap)]);
        let packet = oxirush_gtp_u::ip::udp(server, "198.19.3.1:5000".parse().unwrap(), b"down");
        let frame = [&tap[..], &neighbour, &[0x08, 0x00], &packet.unwrap()].concat();
        let downlink = Packet::g_pdu(teid, frame).encode().unwrap();
        peer.send_to(&downlink, gnb.local_addr().unwrap())
            .await
            .unwrap();
        let mut buffer = [0u8; 64];
        let (size, _) = tokio::time::timeout(Duration::from_secs(3), ue.recv_from(&mut buffer))
            .await
            .unwrap_or_else(|_| panic!("no frame to {tap:02x?} in the TAP"))
            .unwrap();
        assert_eq!(&buffer[..size], b"down");

        let neighbour = mac(neighbour);
        let arguments = [
            "198.19.3.2",
            "lladdr",
            &neighbour,
            "dev",
            "oxt4",
            "nud",
            "permanent",
        ];
        ip(&[&["neigh", "replace"][..], &arguments].concat());
        ue.send_to(b"up", server).await.unwrap();
        let (datagram, ecn) =
            tokio::time::timeout(Duration::from_secs(3), outer_ecn::receive(&peer))
                .await
                .expect("no uplink G-PDU");
        let frame = Packet::decode(&datagram).unwrap().payload;
        assert_eq!(&frame[frame.len() - 2..], b"up");
        assert_eq!(ecn, 0, "the uplink to {neighbour}");
    }
    assert_eq!(gnb.stats().ce_on_not_ect, 0);
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn close_wakes_a_reader() {
    isolate();
    let routing = Routing::Upf {
        ue_address: Ipv4Addr::new(198, 18, 0, 7),
    };
    let port = TunPort::create(TunConfig::new("oxw0", routing)).unwrap();
    let reader = port.clone();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        reader.recv(&mut buffer).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    port.close().unwrap();
    let read = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("the reader still waits after close")
        .unwrap();
    assert!(read.is_err());
    assert!(port.send(&[0x45; 20]).await.is_err());
    assert!(gone("oxw0"));
}

/// The T-PDU of a G-PDU that a capture has still goes to its TUN, on an
/// endpoint and on the test peer, and the capture says when the TUN refused it:
/// Linux refuses a write to a TUN whose link is down.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_captured_g_pdu_goes_to_its_tun() {
    use oxirush_gtp_u::capture::{Disposition, Reason};
    isolate();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wait = Duration::from_secs(3);
    let addresses = (Ipv4Addr::new(203, 0, 113, 1), Ipv4Addr::new(198, 19, 0, 7));
    let request = icmp::echo(addresses, icmp::REQUEST, 0x1234, 1, b"captured");

    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x1001);
    let teid = gnb.install(1, 1, remote, None, Payload::Ip).unwrap();
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(addresses.1),
        table: 29011,
        priority: 15011,
    };
    gnb.attach_tun(1, 1, TunConfig::new("oxt0", routing))
        .unwrap();
    let mut capture = gnb.capture();
    gnb.capture_tunnel(1, 1, true).unwrap();
    let g_pdu = Packet::g_pdu(teid, request.clone()).encode().unwrap();
    for (link, disposition) in [
        ("up", Disposition::Tunnel),
        ("down", Disposition::Discarded(Reason::TunWrite)),
    ] {
        ip(&["link", "set", "oxt0", link]);
        let to = gnb.local_addr().unwrap();
        peer.send_to(&g_pdu, to).await.unwrap();
        let captured = tokio::time::timeout(wait, capture.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (captured.octets, captured.disposition),
            (g_pdu.clone(), disposition)
        );
    }
    assert!(received.try_recv().is_err());

    let (upf, mut observed) = UpfSimulator::bind("127.0.0.8:0".parse().unwrap())
        .await
        .unwrap();
    upf.set_session(Session::new(
        0x2001,
        RemoteTunnel::new(peer.local_addr().unwrap(), 0x3001),
        9,
    ))
    .unwrap();
    let ue_address = addresses.0;
    upf.attach_tun(0x2001, TunConfig::new("oxt1", Routing::Upf { ue_address }))
        .unwrap();
    let mut capture = upf.capture();
    upf.capture_session(0x2001, true).unwrap();
    let g_pdu = Packet::uplink(0x2001, 9, request).encode().unwrap();
    for (link, disposition) in [
        ("up", Disposition::Tunnel),
        ("down", Disposition::Discarded(Reason::TunWrite)),
    ] {
        ip(&["link", "set", "oxt1", link]);
        let to = upf.local_addr().unwrap();
        peer.send_to(&g_pdu, to).await.unwrap();
        let captured = tokio::time::timeout(wait, capture.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (captured.octets, captured.disposition),
            (g_pdu.clone(), disposition)
        );
        assert_eq!(
            captured.tunnel.map(|session| session.uplink_teid),
            Some(0x2001)
        );
    }
    assert!(observed.try_recv().is_err());
}

const SECOND: Duration = Duration::from_secs(3);

/// The SIP server of the short-cut tests, whose UDP goes in a tunnel of its
/// own, and a server of the rest.
const SIP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 5060);
const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 9);

/// A short-cut of `tunnels` from `local`: the UDP to port 5060 in the
/// second tunnel, of QoS flow 5, the rest of UDP in the first, of QoS flow
/// 9, and what matches neither discarded, as in 5GS.
fn sip_shortcut(local: SocketAddr, tunnels: Vec<Tunnel>) -> Shortcut {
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
        .with(
            PacketFilter::new(Direction::Uplink).protocol(17),
            Target::Tunnel {
                index: 0,
                qfi: Some(9),
            },
        );
    Shortcut::new(local, tunnels, uplink)
}

/// The remote TEID, the QFI and the payload of the next G-PDU that `peer`
/// receives.
async fn uplink_at(peer: &UdpSocket) -> (u32, Option<u8>, Vec<u8>) {
    let mut datagram = vec![0; 65535];
    let size = timeout(SECOND, peer.recv(&mut datagram))
        .await
        .expect("no G-PDU reached the peer")
        .unwrap();
    let packet = Packet::decode(&datagram[..size]).unwrap();
    (packet.teid, packet.qfi(), packet.payload.to_vec())
}

/// Whether `peer` receives nothing for 200 ms.
async fn nothing_at(peer: &UdpSocket) -> bool {
    let mut datagram = vec![0; 65535];
    timeout(Duration::from_millis(200), peer.recv(&mut datagram))
        .await
        .is_err()
}

/// Send a downlink G-PDU of `packet` from `peer` to local TEID `teid` of
/// `gnb`.
async fn downlink(peer: &UdpSocket, gnb: &Endpoint, teid: u32, packet: Vec<u8>) {
    let g_pdu = Packet::downlink(teid, 9, packet).encode().unwrap();
    peer.send_to(&g_pdu, gnb.local_addr().unwrap())
        .await
        .unwrap();
}

/// The TUN's reader sends each packet in the tunnel that the TUN's
/// short-cut classes it to, with its QFI, discards and counts what the
/// short-cut discards, and the downlink of each of its tunnels reaches the
/// TUN: the dedicated bearer or the second tunnel of a UE, which has no TUN
/// of its own.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn an_endpoint_s_tun_carries_the_tunnels_of_its_short_cut_by_its_filters() {
    isolate();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let remotes = [0x6001, 0x6002].map(|teid| RemoteTunnel::new(peer.local_addr().unwrap(), teid));
    let first = gnb.install(1, 5, remotes[0], Some(9), Payload::Ip).unwrap();
    let second = gnb.install(1, 6, remotes[1], Some(9), Payload::Ip).unwrap();
    gnb.attach_tun(1, 5, ue_tun("oxe1", 1)).unwrap();
    let tunnels = vec![
        Tunnel::new(first, remotes[0]),
        Tunnel::new(second, remotes[1]),
    ];
    let local = gnb.local_addr().unwrap();
    gnb.shortcut(1, 5, &sip_shortcut(local, tunnels)).unwrap();
    let ue = SocketAddrV4::new(Ipv4Addr::new(198, 19, 1, 1), 4000);
    let application = UdpSocket::bind(ue).await.unwrap();

    application.send_to(b"INVITE", SIP).await.unwrap();
    let (teid, qfi, packet) = uplink_at(&peer).await;
    assert_eq!((teid, qfi), (0x6002, Some(5)));
    assert_eq!(ip::parse_udp(&packet).unwrap(), (ue, SIP, &b"INVITE"[..]));
    application.send_to(b"data", SERVER).await.unwrap();
    let (teid, qfi, _) = uplink_at(&peer).await;
    assert_eq!((teid, qfi), (0x6001, Some(9)));
    // An Echo Request matches no filter.
    let echo = Command::new("ping")
        .args([
            "-n",
            "-c",
            "1",
            "-W",
            "1",
            "-I",
            "198.19.1.1",
            "203.0.113.1",
        ])
        .stdout(Stdio::null())
        .status()
        .await
        .unwrap();
    assert!(!echo.success());
    assert!(nothing_at(&peer).await);
    assert_eq!(gnb.stats().tun_uplink_discards, 1);

    // The downlink of both tunnels.
    for (teid, payload) in [(second, b"180 Ringing"), (first, b"data reply!")] {
        let reply = ip::udp(SIP, ue, payload).unwrap();
        downlink(&peer, &gnb, teid, reply).await;
        let mut datagram = vec![0; 2048];
        let size = timeout(SECOND, application.recv(&mut datagram))
            .await
            .expect("the downlink did not reach the TUN")
            .unwrap();
        assert_eq!(&datagram[..size], payload);
    }
    assert!(received.try_recv().is_err(), "a G-PDU reached the receiver");
}

/// A short-cut given before its TUN classes the TUN's first packets: the
/// Router Solicitations, the MLD reports and the duplicate address
/// detection of the link-local address that Linux sends from the TUN's
/// start go where the short-cut sends ICMPv6, and nothing goes in the TUN's
/// own tunnel. Until the TUN comes, the downlink of the short-cut's tunnels
/// goes to the receiver.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_short_cut_given_before_its_tun_classes_the_tun_s_first_packets() {
    isolate();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let remotes = [0x6001, 0x6002].map(|teid| RemoteTunnel::new(peer.local_addr().unwrap(), teid));
    let first = gnb.install(1, 5, remotes[0], Some(9), Payload::Ip).unwrap();
    let second = gnb.install(1, 6, remotes[1], Some(9), Payload::Ip).unwrap();
    let tunnels = vec![
        Tunnel::new(first, remotes[0]),
        Tunnel::new(second, remotes[1]),
    ];
    // ICMPv6 in the second tunnel, of QoS flow 5, and the rest discarded.
    let icmpv6 = PacketFilter::new(Direction::Uplink).protocol(58);
    let uplink = FilterList::new().with(
        icmpv6,
        Target::Tunnel {
            index: 1,
            qfi: Some(5),
        },
    );
    let local = gnb.local_addr().unwrap();
    gnb.shortcut(1, 5, &Shortcut::new(local, tunnels, uplink))
        .unwrap();
    downlink(&peer, &gnb, second, vec![0x60, 0, 0, 0]).await;
    let came = timeout(SECOND, received.recv()).await.unwrap().unwrap();
    assert_eq!(came.packet.teid, second);

    let routing = Routing::UePolicy {
        addresses: Addresses::ipv6(Ipv6::InterfaceIdentifier(0x1111_2222_3333_4444)),
        table: 29150,
        priority: 15150,
    };
    gnb.attach_tun(1, 5, TunConfig::new("oxe1", routing))
        .unwrap();
    // A Router Solicitation comes within a second, after a delay of up to
    // one.
    let mut solicited = false;
    while !solicited {
        let (teid, qfi, packet) = uplink_at(&peer).await;
        assert_eq!((teid, qfi), (0x6002, Some(5)));
        solicited = packet.get(40) == Some(&133);
    }
}

/// A short-cut that the endpoint cannot carry is refused, and the TUN keeps
/// the one that it had.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_short_cut_that_the_endpoint_cannot_carry_is_refused() {
    isolate();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let gnb = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
        .0;
    let remotes =
        [0x6001, 0x6002, 0x6003].map(|teid| RemoteTunnel::new(peer.local_addr().unwrap(), teid));
    let first = gnb.install(1, 5, remotes[0], Some(9), Payload::Ip).unwrap();
    let second = gnb.install(1, 6, remotes[1], Some(9), Payload::Ip).unwrap();
    let frames = gnb
        .install(1, 7, remotes[2], Some(9), Payload::Ethernet)
        .unwrap();
    let local = gnb.local_addr().unwrap();
    let both = vec![
        Tunnel::new(first, remotes[0]),
        Tunnel::new(second, remotes[1]),
    ];
    let kind = |result: io::Result<()>| result.unwrap_err().kind();

    // No tunnel.
    let shortcut = sip_shortcut(local, both.clone());
    assert_eq!(kind(gnb.shortcut(9, 9, &shortcut)), io::ErrorKind::NotFound);
    gnb.attach_tun(1, 5, ue_tun("oxe1", 1)).unwrap();
    gnb.shortcut(1, 5, &shortcut).unwrap();

    // A local TEID of no tunnel, another address of the shortcut or of a
    // tunnel, a target of no tunnel, and a tunnel of frames.
    let refused = [
        (
            sip_shortcut(local, vec![both[0], Tunnel::new(0xdead, remotes[1])]),
            io::ErrorKind::NotFound,
        ),
        (
            sip_shortcut("127.0.0.2:2152".parse().unwrap(), both.clone()),
            io::ErrorKind::InvalidInput,
        ),
        (
            sip_shortcut(
                local,
                vec![both[0], both[1].local("127.0.0.2:2152".parse().unwrap())],
            ),
            io::ErrorKind::InvalidInput,
        ),
        (
            sip_shortcut(local, vec![both[0]]),
            io::ErrorKind::InvalidInput,
        ),
        (
            sip_shortcut(local, vec![both[0], Tunnel::new(frames, remotes[2])]),
            io::ErrorKind::InvalidInput,
        ),
    ];
    for (shortcut, expected) in refused {
        assert_eq!(
            kind(gnb.shortcut(1, 5, &shortcut)),
            expected,
            "{shortcut:?}"
        );
    }
    // A tunnel that a TUN of IP carries keeps its payload.
    let error = gnb
        .install(1, 6, remotes[1], Some(9), Payload::Ethernet)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    let application = UdpSocket::bind("198.19.1.1:4000").await.unwrap();
    application.send_to(b"INVITE", SIP).await.unwrap();
    assert_eq!(uplink_at(&peer).await.0, 0x6002);
}

/// One TUN takes the downlink of a tunnel: a TUN given a tunnel of another's
/// short-cut leaves that one its short-cut without the tunnel, whose
/// packets it discards. The claim stays while the tunnel is installed again
/// with its TEID, and goes with the short-cut, with the tunnel, and with the
/// TUN.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tunnel_s_downlink_goes_to_the_tun_of_its_last_short_cut() {
    isolate();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let remotes =
        [0x6001, 0x6002, 0x6003].map(|teid| RemoteTunnel::new(peer.local_addr().unwrap(), teid));
    let a = gnb.install(1, 5, remotes[0], Some(9), Payload::Ip).unwrap();
    let shared = gnb.install(1, 6, remotes[1], Some(9), Payload::Ip).unwrap();
    let b = gnb.install(2, 5, remotes[2], Some(9), Payload::Ip).unwrap();
    gnb.attach_tun(1, 5, ue_tun("oxe1", 1)).unwrap();
    gnb.attach_tun(2, 5, ue_tun("oxe2", 2)).unwrap();
    let ue = SocketAddrV4::new(Ipv4Addr::new(198, 19, 1, 1), 4000);
    let application = UdpSocket::bind(ue).await.unwrap();
    let local = gnb.local_addr().unwrap();
    let of = |own: u32, remote: RemoteTunnel| {
        sip_shortcut(
            local,
            vec![Tunnel::new(own, remote), Tunnel::new(shared, remotes[1])],
        )
    };
    // Which TUN, if any, the downlink of the shared tunnel goes into, by
    // what the TUNs received: Linux delivers the packet to the UE's socket
    // whichever TUN it came in by.
    let reaches = async |tun: Option<&str>| {
        let before = ["oxe1", "oxe2"].map(received_by);
        let reply = ip::udp(SIP, ue, b"180 Ringing").unwrap();
        downlink(&peer, &gnb, shared, reply).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let after = ["oxe1", "oxe2"].map(received_by);
        let into: Vec<_> = (["oxe1", "oxe2"]
            .into_iter()
            .zip(before.into_iter().zip(after)))
        .filter(|(_, (before, after))| after > before)
        .map(|(name, _)| name)
        .collect();
        assert_eq!(into, Vec::from_iter(tun));
    };

    gnb.shortcut(1, 5, &of(a, remotes[0])).unwrap();
    reaches(Some("oxe1")).await;
    gnb.shortcut(2, 5, &of(b, remotes[2])).unwrap();
    reaches(Some("oxe2")).await;
    // The first TUN keeps its short-cut without the shared tunnel: its SIP
    // is discarded, and the rest of its UDP goes as before.
    application.send_to(b"INVITE", SIP).await.unwrap();
    assert!(nothing_at(&peer).await);
    assert_eq!(gnb.stats().tun_uplink_discards, 1);
    application.send_to(b"data", SERVER).await.unwrap();
    let (teid, qfi, _) = uplink_at(&peer).await;
    assert_eq!((teid, qfi), (0x6001, Some(9)));
    // Installed again with its TEID, here with another QFI.
    assert_eq!(
        gnb.install(1, 6, remotes[1], Some(5), Payload::Ip).unwrap(),
        shared
    );
    reaches(Some("oxe2")).await;
    // `Shortcut::one` of the TUN's own tunnel gives back the shared one,
    // which has no TUN: its downlink goes to the receiver.
    gnb.shortcut(2, 5, &Shortcut::one(local, b, remotes[2], Some(9)))
        .unwrap();
    while received.try_recv().is_ok() {}
    reaches(None).await;
    assert_eq!(received.try_recv().unwrap().packet.teid, shared);
    // Gone with the TUN.
    gnb.shortcut(2, 5, &of(b, remotes[2])).unwrap();
    reaches(Some("oxe2")).await;
    gnb.remove(2, 5);
    reaches(None).await;
    // Gone with the tunnel.
    gnb.shortcut(1, 5, &of(a, remotes[0])).unwrap();
    reaches(Some("oxe1")).await;
    for ran in [1, 3] {
        if ran == 1 {
            gnb.remove(1, 6);
        } else {
            gnb.install_with_teid(ran, 6, shared, remotes[1], Some(5), Payload::Ip)
                .unwrap();
            gnb.shortcut(1, 5, &of(a, remotes[0])).unwrap();
            application.send_to(b"INVITE", SIP).await.unwrap();
            assert_eq!(uplink_at(&peer).await.0, 0x6002);
            gnb.remove_ue(ran);
        }
        let before = gnb.stats().tun_uplink_discards;
        application.send_to(b"INVITE", SIP).await.unwrap();
        assert!(nothing_at(&peer).await);
        assert_eq!(gnb.stats().tun_uplink_discards, before + 1);
        application.send_to(b"data", SERVER).await.unwrap();
        let (teid, qfi, _) = uplink_at(&peer).await;
        assert_eq!((teid, qfi), (0x6001, Some(9)));
    }
    reaches(None).await;
}

/// A TAP's reader classes its frames by the components of Ethernet of its
/// short-cut, whatever their length, and the downlink of each tunnel of the
/// short-cut reaches the TAP.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn an_endpoint_s_tap_carries_the_tunnels_of_its_short_cut_by_its_filters() {
    isolate();
    let peer = UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let remotes = [0x7001, 0x7002].map(|teid| RemoteTunnel::new(peer.local_addr().unwrap(), teid));
    let first = gnb
        .install(1, 1, remotes[0], Some(9), Payload::Ethernet)
        .unwrap();
    let second = gnb
        .install(1, 2, remotes[1], Some(9), Payload::Ethernet)
        .unwrap();
    let routing = Routing::UeEthernet { vrf: None };
    gnb.attach_tun(1, 1, TunConfig::new("oxt5", routing))
        .unwrap();
    let tunnels = vec![
        Tunnel::new(first, remotes[0]),
        Tunnel::new(second, remotes[1]),
    ];
    let uplink = FilterList::new()
        .with(
            PacketFilter::new(Direction::Uplink).c_tag_vid(100),
            Target::Tunnel {
                index: 1,
                qfi: Some(5),
            },
        )
        .with(
            PacketFilter::new(Direction::Uplink).ethertype(0x88b5),
            Target::Discard,
        )
        .otherwise(Target::Tunnel {
            index: 0,
            qfi: Some(9),
        });
    gnb.shortcut(
        1,
        1,
        &Shortcut::new(gnb.local_addr().unwrap(), tunnels, uplink),
    )
    .unwrap();
    let tap = mac_of("oxt5");
    let peer_mac = [0x02, 0, 0, 0, 0, 1];
    let frame = |tags: &[u8], ethertype: u16, length: usize| {
        let mut frame = [peer_mac, tap].concat();
        frame.extend_from_slice(tags);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.resize(length, 0x5a);
        frame
    };
    // Frames as Linux sends them out of the TAP, which its reader takes:
    // of the least length of Ethernet and of 20 octets, which the fast path
    // leaves to the reader.
    let tagged = frame(&[0x81, 0x00, 0x00, 100], 0x0800, 60);
    let short = frame(&[], 0x88b6, 20);
    for (frame, teid, qfi) in [(&tagged, 0x7002, Some(5)), (&short, 0x7001, Some(9))] {
        inject_on("oxt5", frame);
        let (sent, got, payload) = uplink_at(&peer).await;
        assert_eq!((sent, got), (teid, qfi), "{frame:02x?}");
        assert_eq!(&payload, frame);
    }
    inject_on("oxt5", &frame(&[], 0x88b5, 20));
    assert!(nothing_at(&peer).await);
    assert_eq!(gnb.stats().tun_uplink_discards, 1);

    // The downlink of the second tunnel: an ARP request for an address of
    // the TAP, which Linux answers through the TAP.
    ip(&["addr", "add", "198.19.1.1/24", "dev", "oxt5"]);
    let peer_ip = Ipv4Addr::new(198, 19, 1, 2);
    let address = Ipv4Addr::new(198, 19, 1, 1);
    let request = arp(1, [0xff; 6], (peer_mac, peer_ip), ([0; 6], address));
    let g_pdu = Packet::downlink(second, 9, request).encode().unwrap();
    peer.send_to(&g_pdu, gnb.local_addr().unwrap())
        .await
        .unwrap();
    let expected = arp(2, peer_mac, (tap, address), (peer_mac, peer_ip));
    let answered = timeout(SECOND, async {
        loop {
            let (teid, _, frame) = uplink_at(&peer).await;
            if frame.starts_with(&expected) {
                return teid;
            }
        }
    });
    assert_eq!(answered.await.expect("no ARP reply"), 0x7001);
    assert!(received.try_recv().is_err(), "a G-PDU reached the receiver");
}

/// The packets that device `name` received, or 0 where it is gone: `/sys`
/// shows the devices of the namespace that mounted it, not this thread's.
fn received_by(name: &str) -> u64 {
    let output = std::process::Command::new("ip")
        .args(["-j", "-s", "link", "show", name])
        .stderr(Stdio::null())
        .output()
        .unwrap();
    let json = String::from_utf8(output.stdout).unwrap();
    let Some(at) = json.find("\"rx\":{") else {
        return 0;
    };
    let rest = &json[at..];
    let at = rest.find("\"packets\":").unwrap() + "\"packets\":".len();
    let digits = rest[at..].split(|c: char| !c.is_ascii_digit()).next();
    digits.unwrap().parse().unwrap()
}

/// Send `frame` out of interface `name`, as Linux sends a frame of its own.
fn inject_on(name: &str, frame: &[u8]) {
    let name = CString::new(name).unwrap();
    // SAFETY: a new descriptor, closed below.
    let socket = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0) };
    assert!(socket >= 0, "packet socket: {}", io::Error::last_os_error());
    // SAFETY: plain data, for which all zeros is valid.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    // SAFETY: a C string.
    address.sll_ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) } as i32;
    address.sll_halen = 6;
    // SAFETY: the frame and the address outlive the call.
    let sent = unsafe {
        libc::sendto(
            socket,
            frame.as_ptr().cast(),
            frame.len(),
            0,
            (&raw const address).cast(),
            size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    let error = io::Error::last_os_error();
    // SAFETY: the descriptor is this function's.
    unsafe { libc::close(socket) };
    assert_eq!(sent, frame.len() as isize, "send a frame: {error}");
}
