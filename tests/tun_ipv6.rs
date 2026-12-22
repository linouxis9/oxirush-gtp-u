//! The IPv6 of UE sessions' TUNs, and their VRFs, as Linux treats them. They
//! need `CAP_NET_ADMIN` and the vrf module. Each moves its thread to a new
//! network namespace whose defaults are a server's hardening profile with
//! IPv6 forwarding on, so that what they check does not depend on the
//! host's defaults. As root: `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo
//! cargo test --features tun --test tun_ipv6 -- --ignored`.

#![cfg(target_os = "linux")]

use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use oxirush_gtp_u::data_path::DataPath;
use oxirush_gtp_u::icmp::{
    self, Icmpv6, Icmpv6Message, PrefixInformation, RouteInformation, RouterAdvertisement,
};
use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, TunPort, Vrf};
use oxirush_gtp_u::{Endpoint, MessageType, Packet, Payload, RemoteTunnel};
use tokio::sync::watch;

/// The interface identifier of the sessions.
const IID: u64 = 0x1111_2222_3333_4444;

/// The address of the interface identifier in `prefix`, or the link-local
/// address with `fe80::`.
fn of(prefix: &str) -> Ipv6Addr {
    let prefix: Ipv6Addr = prefix.parse().unwrap();
    Ipv6Addr::from(u128::from(prefix) | u128::from(IID))
}

/// The defaults that a new device copies: a server's hardening profile, with
/// IPv6 off, and each of them the opposite of what a session's TUN needs.
const PROFILE: [(&str, &str); 13] = [
    ("router_solicitations", "0"),
    ("max_addresses", "1"),
    ("autoconf", "0"),
    ("accept_ra_pinfo", "0"),
    ("accept_ra_mtu", "0"),
    ("accept_ra_min_lft", "100000"),
    ("ra_honor_pio_pflag", "1"),
    ("use_tempaddr", "2"),
    ("accept_ra", "0"),
    ("accept_ra_defrtr", "1"),
    ("accept_ra_rt_info_max_plen", "64"),
    ("router_solicitation_interval", "60"),
    ("disable_ipv6", "1"),
];

/// Write IPv6 setting `key` of device `device`, in this thread's network
/// namespace; a setting that this kernel lacks is left.
fn setting(device: &str, key: &str, value: &str) {
    match fs::write(format!("/proc/sys/net/ipv6/conf/{device}/{key}"), value) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        result => result.unwrap(),
    }
}

fn read_setting(device: &str, key: &str) -> Option<String> {
    fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{device}/{key}"))
        .ok()
        .map(|value| value.trim().to_owned())
}

/// Move this thread, and the processes it starts, to a new network
/// namespace with loopback up, the profile as its defaults and IPv6
/// forwarding on.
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
    for (key, value) in PROFILE {
        setting("default", key, value);
    }
    // A router's forwarding, which `all` gives every device and `default`.
    setting("all", "forwarding", "1");
    setting("default", "forwarding", "1");
}

fn ip(args: &[&str]) -> String {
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
    String::from_utf8(output.stdout).unwrap()
}

/// The link MTU of device `name`, as `ip` says it: `/sys` shows the
/// namespace of the process.
fn link_mtu(name: &str) -> String {
    let link = ip(&["-o", "link", "show", "dev", name]);
    let mut words = link.split_whitespace();
    words.find(|word| *word == "mtu");
    words.next().unwrap_or_default().to_owned()
}

fn exists(name: &str) -> bool {
    std::process::Command::new("ip")
        .args(["link", "show", "dev", name])
        .output()
        .unwrap()
        .status
        .success()
}

/// Whether device `name` is gone, once the devices that this process
/// dropped are removed.
fn gone(name: &str) -> bool {
    let left = oxirush_gtp_u::tun::wait_removed(std::time::Duration::from_secs(30));
    assert_eq!(left, 0, "{left} devices still to remove after 30 s");
    !exists(name)
}

/// A Router Advertisement from `fe80::1` to all nodes, with a router
/// lifetime: a Prefix Information option for `prefix`/64, the MTU option of
/// 1,400, and a Route Information option for `route`/48 if there is one.
fn router_advertisement(prefix: &str, route: Option<&str>) -> Vec<u8> {
    let mut advertisement = RouterAdvertisement::default();
    advertisement.cur_hop_limit = 64;
    advertisement.router_lifetime = 1800;
    advertisement.mtu = Some(1400);
    (advertisement.prefixes).push(PrefixInformation::new(prefix.parse().unwrap(), 64));
    if let Some(route) = route {
        (advertisement.routes).push(RouteInformation::new(route.parse().unwrap(), 48));
    }
    let router = "fe80::1".parse().unwrap();
    let message = Icmpv6::new(router, icmp::ALL_NODES, advertisement);
    message.encode().unwrap()
}

/// `packet`, a Router Advertisement, with the P flag of RFC 9762 in its
/// Prefix Information option, which the crate's type has no member for.
/// The checksum is updated as RFC 1624 has it.
fn with_p_flag(mut packet: Vec<u8>) -> Vec<u8> {
    let mut option = 40 + 16;
    while packet[option] != 3 {
        option += 8 * usize::from(packet[option + 1]);
    }
    let word =
        |packet: &[u8]| u32::from(u16::from_be_bytes([packet[option + 2], packet[option + 3]]));
    let before = word(&packet);
    packet[option + 3] |= 0x10;
    let checksum = u32::from(!u16::from_be_bytes([packet[42], packet[43]]));
    let mut sum = checksum + (!before & 0xffff) + word(&packet);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[42..44].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}

/// Whether `packet` is a Router Solicitation.
fn is_router_solicitation(packet: &[u8]) -> bool {
    Icmpv6::decode(packet)
        .is_ok_and(|message| matches!(message.message, Icmpv6Message::RouterSolicitation(_)))
}

/// The ICMPv6 type of an IPv6 packet, behind a hop-by-hop header where it
/// has one, as an MLD report has.
fn icmpv6_type(packet: &[u8]) -> Option<u8> {
    if packet.len() < 41 || packet[0] >> 4 != 6 {
        return None;
    }
    let (mut next, mut at) = (packet[6], 40);
    if next == 0 {
        next = *packet.get(at)?;
        at += 8 * (usize::from(*packet.get(at + 1)?) + 1);
    }
    (next == 58).then(|| packet.get(at).copied()).flatten()
}

/// MLD queries, reports and done messages, of both versions.
fn is_mld(packet: &[u8]) -> bool {
    matches!(icmpv6_type(packet), Some(130..=132 | 143))
}

fn ipv6_source(packet: &[u8]) -> Ipv6Addr {
    Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap())
}

/// Whether `packet` is a UDP datagram of IP version `version`.
fn is_udp(packet: &[u8], version: u8) -> bool {
    match version {
        4 => packet.len() > 20 && packet[0] >> 4 == 4 && packet[9] == 17,
        _ => packet.len() > 40 && packet[0] >> 4 == 6 && packet[6] == 17,
    }
}

/// What Linux writes into `port` within `wait`.
async fn drain(port: &TunPort, wait: Duration) -> Vec<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut packets = Vec::new();
    let mut buffer = vec![0; 65535];
    while let Ok(read) = tokio::time::timeout_at(deadline, port.recv(&mut buffer)).await {
        packets.push(buffer[..read.unwrap()].to_vec());
    }
    packets
}

/// What Linux writes into `port` up to the first packet that `wanted` takes,
/// within `wait`.
async fn until(port: &TunPort, wait: Duration, wanted: impl Fn(&[u8]) -> bool) -> Vec<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut packets = Vec::new();
    let mut buffer = vec![0; 65535];
    while let Ok(read) = tokio::time::timeout_at(deadline, port.recv(&mut buffer)).await {
        let packet = buffer[..read.unwrap()].to_vec();
        let done = wanted(&packet);
        packets.push(packet);
        if done {
            break;
        }
    }
    packets
}

/// Wait until the TUN has `addresses`, in any order. Linux takes about two
/// seconds to check an address (DAD), and longer on a busy host.
async fn wait_for(receiver: &mut watch::Receiver<Vec<Ipv6Addr>>, addresses: &[Ipv6Addr]) {
    let mut wanted = addresses.to_vec();
    wanted.sort();
    let same = |have: &Vec<Ipv6Addr>| {
        let mut have = have.clone();
        have.sort();
        have == wanted
    };
    let waited = tokio::time::timeout(Duration::from_secs(30), receiver.wait_for(same))
        .await
        .map(|have| have.map(|_| ()));
    assert!(
        matches!(waited, Ok(Ok(()))),
        "the TUN has {:?}, not {addresses:?}",
        *receiver.borrow()
    );
}

/// A UDP socket bound to device `device` that sends one datagram to `to`.
fn send_bound(device: &str, to: SocketAddr) -> io::Result<()> {
    let socket = UdpSocket::bind(if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    // SAFETY: the name and its length are those of a live string.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            device.as_ptr().cast(),
            device.len() as libc::socklen_t,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    socket.send_to(b"x", to).map(|_| ())
}

/// A UDP socket bound to `from` that sends one datagram to `to`.
fn send_from(from: IpAddr, to: SocketAddr) -> io::Result<()> {
    UdpSocket::bind(SocketAddr::new(from, 0))?
        .send_to(b"x", to)
        .map(|_| ())
}

/// Whether a UDP datagram of IP version `version` reaches `port`.
async fn reaches(port: &TunPort, version: u8) -> bool {
    let wanted = |packet: &[u8]| is_udp(packet, version);
    let seen = until(port, Duration::from_millis(1500), wanted).await;
    seen.last().is_some_and(|packet| wanted(packet))
}

fn policy(addresses: Addresses, table: u32) -> Routing {
    Routing::UePolicy {
        addresses,
        table,
        priority: table,
    }
}

fn in_vrf(vrf: &Vrf, addresses: Addresses, metric: u32) -> Routing {
    Routing::UeVrf {
        vrf: vrf.clone(),
        addresses,
        metric,
    }
}

/// A TUN of the host, which a route of the host can go to: it is up while
/// the test holds the returned descriptor, which it reads.
fn host_tun(name: &str) -> OwnedFd {
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    // SAFETY: the path is NUL-terminated.
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
    assert!(fd >= 0, "open /dev/net/tun: {}", io::Error::last_os_error());
    // SAFETY: a descriptor that this function opened and nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // struct ifreq: the name, then the flags.
    let mut request = [0u8; 40];
    request[..name.len()].copy_from_slice(name.as_bytes());
    let flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    request[16..18].copy_from_slice(&flags.to_ne_bytes());
    // SAFETY: TUNSETIFF reads and writes a struct ifreq, which `request` holds.
    let status = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, request.as_mut_ptr()) };
    assert_eq!(status, 0, "TUNSETIFF: {}", io::Error::last_os_error());
    fd
}

/// Whether Linux wrote a UDP datagram into the host's TUN within a second.
fn host_tun_got_udp(fd: &OwnedFd) -> bool {
    let started = Instant::now();
    let mut buffer = [0u8; 2048];
    while started.elapsed() < Duration::from_secs(1) {
        // SAFETY: the buffer is writable for its length.
        let read = unsafe { libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
        if read > 0 && (is_udp(&buffer[..read as usize], 4) || is_udp(&buffer[..read as usize], 6))
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// The settings of the TUN of a session with IPv6, as the crate writes them.
const SETTINGS: [(&str, &str); 17] = [
    ("disable_ipv6", "0"),
    ("addr_gen_mode", "1"),
    ("forwarding", "0"),
    ("accept_ra", "2"),
    ("router_solicitations", "-1"),
    ("router_solicitation_interval", "4"),
    ("router_solicitation_max_interval", "3600"),
    ("router_solicitation_delay", "1"),
    ("autoconf", "1"),
    ("accept_ra_pinfo", "1"),
    ("max_addresses", "16"),
    ("accept_ra_min_lft", "0"),
    ("ra_honor_pio_pflag", "0"),
    ("use_tempaddr", "0"),
    ("accept_ra_mtu", "1"),
    ("accept_ra_defrtr", "0"),
    ("accept_ra_rt_info_max_plen", "0"),
];

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn the_tun_of_an_ipv6_session_has_its_settings_whatever_the_host_s_defaults() {
    isolate();
    let addresses = Addresses::ipv6(Ipv6::InterfaceIdentifier(IID));
    let _port = TunPort::create(TunConfig::new("oxs1", policy(addresses, 100))).unwrap();
    for (key, value) in SETTINGS {
        if let Some(written) = read_setting("oxs1", key) {
            assert_eq!(written, value, "{key}");
        }
    }
    // Back to the device's own, which `default` gave it.
    assert_eq!(
        read_setting("oxs1", "force_mld_version"),
        read_setting("default", "force_mld_version")
    );
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and the vrf module"]
async fn a_tun_in_a_vrf_solicits_a_router_once_it_has_its_link_local_and_takes_each_prefix_once() {
    isolate();
    let vrf = Vrf::create("208930000000001", 100).unwrap();
    let addresses = Addresses::ipv6(Ipv6::InterfaceIdentifier(IID));
    let name = "oxu0000000101";
    let port = TunPort::create(TunConfig::new(name, in_vrf(&vrf, addresses, 10))).unwrap();
    drop(vrf);
    let mut ipv6_addresses = port.ipv6_addresses();
    assert!(ipv6_addresses.borrow_and_update().is_empty());

    // Up, without a link-local address: nothing, not even an MLD report,
    // although the host forwards.
    let early = drain(&port, Duration::from_secs(2)).await;
    assert!(early.is_empty(), "{early:02x?}");

    // With it: Router Solicitations from it, although the host's default
    // is none, and no MLD report.
    port.add_link_local().unwrap();
    let seen = until(&port, Duration::from_secs(6), is_router_solicitation).await;
    let solicitation = seen.last().expect("a Router Solicitation");
    assert!(is_router_solicitation(solicitation));
    assert_eq!(ipv6_source(solicitation), of("fe80::"));
    assert!(!seen.iter().any(|packet| is_mld(packet)), "{seen:02x?}");

    // The address of the prefix, and only it; the MTU, and no route.
    port.send(&router_advertisement(
        "2001:db8:46::",
        Some("2001:db8:77::"),
    ))
    .await
    .unwrap();
    wait_for(&mut ipv6_addresses, &[of("2001:db8:46::")]).await;
    assert_eq!(read_setting(name, "mtu").as_deref(), Some("1400"));
    let routes = ip(&["-6", "route", "show", "table", "100"]);
    assert!(!routes.contains("proto ra"), "{routes}");
    assert!(!routes.contains("2001:db8:77:"), "{routes}");
    let defaults: Vec<_> = routes
        .lines()
        .filter(|route| route.starts_with("default dev"))
        .collect();
    assert!(
        defaults.len() == 1 && defaults[0].starts_with(&format!("default dev {name} metric 10 ")),
        "{routes}"
    );

    // A Router Advertisement that refreshes the prefix tells nothing new.
    ipv6_addresses.borrow_and_update();
    port.send(&router_advertisement("2001:db8:46::", None))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!ipv6_addresses.has_changed().unwrap());

    // A prefix with the P flag gives its address too.
    port.send(&with_p_flag(router_advertisement("2001:db8:47::", None)))
        .await
        .unwrap();
    wait_for(
        &mut ipv6_addresses,
        &[of("2001:db8:46::"), of("2001:db8:47::")],
    )
    .await;

    // The TUN was the VRF's last holder.
    drop(port);
    assert!(gone(name) && gone("208930000000001"));
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tun_has_the_mtu_that_it_is_given() {
    isolate();
    let addresses = Addresses::ipv4v6([10, 45, 0, 2].into(), Ipv6::Address(of("2001:db8:64:1::")));
    let name = "oxu0000000501";
    let config = TunConfig::new(name, policy(addresses, 105)).with_mtu(1400);
    let port = TunPort::create(config).unwrap();
    let mtu = link_mtu(name);
    assert_eq!(mtu, "1400");
    // IPv6 takes the link's.
    assert_eq!(read_setting(name, "mtu").as_deref(), Some("1400"));
    drop(port);
    // Without one, Linux's.
    let port = TunPort::create(TunConfig::new(name, policy(addresses, 105))).unwrap();
    let mtu = link_mtu(name);
    assert_eq!(mtu, "1500");
    drop(port);
    // Below IPv6's least, Linux would turn IPv6 off on the TUN: refused.
    let config = TunConfig::new(name, policy(addresses, 105)).with_mtu(1279);
    let error = TunPort::create(config).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    assert!(gone(name));
    let addresses = Addresses::ipv4([10, 45, 0, 2].into());
    let config = TunConfig::new(name, policy(addresses, 105)).with_mtu(576);
    let port = TunPort::create(config).unwrap();
    let mtu = link_mtu(name);
    assert_eq!(mtu, "576");
    drop(port);
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_written_ipv6_address_needs_no_router() {
    isolate();
    let written = of("2001:db8:64:1::");
    let addresses = Addresses::ipv6(Ipv6::Address(written));
    let name = "oxu0000000401";
    let port = TunPort::create(TunConfig::new(name, policy(addresses, 101))).unwrap();
    let mut ipv6_addresses = port.ipv6_addresses();
    wait_for(&mut ipv6_addresses, &[written]).await;
    // No link-local address, and so nothing that Linux sends by itself.
    port.add_link_local().unwrap();
    let seen = drain(&port, Duration::from_secs(3)).await;
    assert!(seen.is_empty(), "{seen:02x?}");
    // What is sent from the address goes through the TUN.
    let rules = ip(&["-6", "rule", "show"]);
    assert!(
        rules.contains(&format!("101:\tfrom {written} lookup 101")),
        "{rules}"
    );
    send_from(written.into(), "[2001:db8:98::1]:9".parse().unwrap()).unwrap();
    let seen = until(&port, Duration::from_secs(2), |packet| is_udp(packet, 6)).await;
    let datagram = seen.last().expect("the datagram");
    assert!(is_udp(datagram, 6) && ipv6_source(datagram) == written);
}

/// The threads carry its packets already, and leave this one to `recv`.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tun_of_a_data_path_solicits_a_router_without_another_call() {
    isolate();
    let data_path = DataPath::new().unwrap();
    let addresses = Addresses::ipv6(Ipv6::InterfaceIdentifier(IID));
    let config = TunConfig::new("oxu0000000501", policy(addresses, 501));
    let tun = data_path.create_tun(config).unwrap();
    let seen = until(&tun, Duration::from_secs(6), is_router_solicitation).await;
    let solicitation = seen.last().expect("a Router Solicitation");
    assert_eq!(ipv6_source(solicitation), of("fe80::"));
    // A program that calls it as for `TunPort::create` gets no error.
    tun.add_link_local().unwrap();
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn policy_rules_follow_the_prefixes_that_linux_gives_the_tun() {
    isolate();
    let addresses = Addresses::ipv6(Ipv6::InterfaceIdentifier(IID));
    let name = "oxu0000000201";
    let port = TunPort::create(TunConfig::new(name, policy(addresses, 201))).unwrap();
    let mut ipv6_addresses = port.ipv6_addresses();
    port.add_link_local().unwrap();
    until(&port, Duration::from_secs(6), is_router_solicitation).await;
    port.send(&router_advertisement("2001:db8:50::", None))
        .await
        .unwrap();
    wait_for(&mut ipv6_addresses, &[of("2001:db8:50::")]).await;
    let rules = ip(&["-6", "rule", "show"]);
    assert!(
        rules.contains("201:\tfrom 2001:db8:50::/64 lookup 201"),
        "{rules}"
    );
    let source = of("2001:db8:50::").to_string();
    let route = ip(&["-6", "route", "get", "2001:db8:99::1", "from", &source]);
    assert!(route.contains(&format!("dev {name}")), "{route}");
    send_from(
        of("2001:db8:50::").into(),
        "[2001:db8:99::1]:9".parse().unwrap(),
    )
    .unwrap();
    assert!(reaches(&port, 6).await);

    // A second prefix has its rule; an address that goes takes its rule.
    port.send(&router_advertisement("2001:db8:51::", None))
        .await
        .unwrap();
    wait_for(
        &mut ipv6_addresses,
        &[of("2001:db8:50::"), of("2001:db8:51::")],
    )
    .await;
    assert!(ip(&["-6", "rule", "show"]).contains("from 2001:db8:51::/64 lookup 201"));
    let second = format!("{}/64", of("2001:db8:51::"));
    ip(&["-6", "addr", "del", &second, "dev", name]);
    wait_for(&mut ipv6_addresses, &[of("2001:db8:50::")]).await;
    let rules = ip(&["-6", "rule", "show"]);
    assert!(!rules.contains("2001:db8:51::/64"), "{rules}");

    drop(port);
    let rules = ip(&["-6", "rule", "show"]);
    assert!(!rules.contains("lookup 201"), "{rules}");
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and the vrf module"]
async fn a_vrf_refuses_a_family_that_none_of_its_ue_s_sessions_has() {
    isolate();
    // The host's default routes, of both families, through a device of the
    // host.
    let host = host_tun("oxhost");
    setting("oxhost", "disable_ipv6", "0");
    ip(&["link", "set", "oxhost", "up"]);
    ip(&["addr", "add", "192.0.2.254/24", "dev", "oxhost"]);
    ip(&[
        "-6",
        "addr",
        "add",
        "2001:db8:ffff::1/64",
        "dev",
        "oxhost",
        "nodad",
    ]);
    ip(&["route", "add", "default", "dev", "oxhost"]);
    ip(&[
        "-6", "route", "add", "default", "dev", "oxhost", "metric", "100",
    ]);

    // A UE with an IPv6 session alone.
    let ipv6_only = Vrf::create("208930000000001", 100).unwrap();
    let addresses = Addresses::ipv6(Ipv6::Address(of("2001:db8:49::")));
    let routing = in_vrf(&ipv6_only, addresses, 10);
    let port = TunPort::create(TunConfig::new("oxu0000000101", routing)).unwrap();
    let route = std::process::Command::new("ip")
        .args(["route", "get", "198.18.5.2", "vrf", "208930000000001"])
        .output()
        .unwrap();
    assert!(!route.status.success(), "{route:?}");
    let error = send_bound("208930000000001", "198.18.5.2:9".parse().unwrap()).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EHOSTUNREACH));
    send_bound("208930000000001", "[2001:db8:99::1]:9".parse().unwrap()).unwrap();
    assert!(reaches(&port, 6).await);

    // A UE with an IPv4 session alone.
    let ipv4_only = Vrf::create("208930000000003", 102).unwrap();
    let addresses = Addresses::ipv4(Ipv4Addr::new(10, 45, 0, 2));
    let routing = in_vrf(&ipv4_only, addresses, 10);
    let port = TunPort::create(TunConfig::new("oxu0000000301", routing)).unwrap();
    let route = std::process::Command::new("ip")
        .args([
            "-6",
            "route",
            "get",
            "2001:db8:99::1",
            "vrf",
            "208930000000003",
        ])
        .output()
        .unwrap();
    assert!(!route.status.success(), "{route:?}");
    // Refused, as unreachable or without a source address.
    let error = send_bound("208930000000003", "[2001:db8:99::1]:9".parse().unwrap()).unwrap_err();
    assert!(
        matches!(
            error.raw_os_error(),
            Some(libc::EHOSTUNREACH | libc::EADDRNOTAVAIL)
        ),
        "{error}"
    );
    send_bound("208930000000003", "198.18.5.2:9".parse().unwrap()).unwrap();
    assert!(reaches(&port, 4).await);
    // Nothing of either UE left by the host's routes.
    assert!(!host_tun_got_udp(&host));
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and the vrf module"]
async fn a_ue_s_sessions_share_its_vrf_which_goes_with_the_last() {
    isolate();
    // A name of 16 octets is refused before anything is made; an IMSI of 15
    // or 14 digits is not.
    let error = Vrf::create("2089300000000012", 100).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(gone("2089300000000012"));
    drop(Vrf::create("20893000000001", 101).unwrap());
    assert!(gone("20893000000001"));

    let vrf = Vrf::create("208930000000001", 100).unwrap();
    let details = ip(&["-d", "link", "show", "208930000000001"]);
    assert!(details.contains("alias oxirush-gtp-u UE "), "{details}");
    for family in ["-4", "-6"] {
        let routes = ip(&[family, "route", "show", "table", "100"]);
        assert!(
            routes.contains("unreachable default") && routes.contains("metric 4278198272"),
            "{routes}"
        );
    }

    // The session with the lowest metric is the VRF's default of each
    // family; a socket bound to a TUN takes that TUN.
    let first = Addresses::ipv4v6(
        Ipv4Addr::new(10, 45, 0, 2),
        Ipv6::Address(of("2001:db8:46::")),
    );
    let second = Addresses::ipv4v6(
        Ipv4Addr::new(10, 46, 0, 2),
        Ipv6::Address("2001:db8:48::5".parse().unwrap()),
    );
    let a = TunPort::create(TunConfig::new("oxu0000000101", in_vrf(&vrf, first, 10))).unwrap();
    let b = TunPort::create(TunConfig::new("oxu0000000105", in_vrf(&vrf, second, 20))).unwrap();
    for (to, version) in [("192.0.2.1:9", 4), ("[2001:db8:99::1]:9", 6)] {
        let to = to.parse().unwrap();
        send_bound("208930000000001", to).unwrap();
        assert!(reaches(&a, version).await, "IPv{version} bound to the VRF");
        send_bound("oxu0000000105", to).unwrap();
        assert!(reaches(&b, version).await, "IPv{version} bound to the TUN");
    }

    drop(vrf);
    drop(a);
    assert!(exists("208930000000001"));
    drop(b);
    assert!(gone("208930000000001"));
}

/// A socket bound to the VRF and to `from` that sends one datagram to `to`.
fn send_bound_from(device: &str, from: IpAddr, to: SocketAddr) -> io::Result<()> {
    let socket = bound_socket(device, from)?;
    socket.send_to(b"x", to).map(|_| ())
}

/// A UDP socket bound to device `device`, then to `from`.
fn bound_socket(device: &str, from: IpAddr) -> io::Result<UdpSocket> {
    let domain = if from.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    // SAFETY: a new descriptor, owned from here on.
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is new and nothing else owns it.
    let socket = unsafe { UdpSocket::from_raw_fd(fd) };
    // SAFETY: the name and its length are those of a live string.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            device.as_ptr().cast(),
            device.len() as libc::socklen_t,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    let address = SocketAddr::new(from, 0);
    let (storage, length) = match address {
        SocketAddr::V4(address) => {
            // SAFETY: plain data, for which all zeros is valid.
            let mut raw: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            raw.sin_family = libc::AF_INET as libc::sa_family_t;
            raw.sin_addr.s_addr = u32::from_ne_bytes(address.ip().octets());
            // SAFETY: plain data, for which all zeros is valid.
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            // SAFETY: the storage holds every socket address.
            unsafe { std::ptr::write((&raw mut storage).cast(), raw) };
            (storage, size_of::<libc::sockaddr_in>())
        }
        SocketAddr::V6(address) => {
            // SAFETY: plain data, for which all zeros is valid.
            let mut raw: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            raw.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            raw.sin6_addr.s6_addr = address.ip().octets();
            // SAFETY: plain data, for which all zeros is valid.
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            // SAFETY: the storage holds every socket address.
            unsafe { std::ptr::write((&raw mut storage).cast(), raw) };
            (storage, size_of::<libc::sockaddr_in6>())
        }
    };
    // SAFETY: a socket address of its length.
    let status = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&raw const storage).cast(),
            length as libc::socklen_t,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

/// The routes by source of IPv6 of `table`.
fn routes_by_source(table: u32) -> Vec<String> {
    let routes = ip(&["-6", "route", "show", "table", &table.to_string()]);
    routes
        .lines()
        .filter(|line| line.contains(" from "))
        .map(|line| line.trim().to_owned())
        .collect()
}

/// A datagram from a session's IPv6 address, from a socket bound to the
/// UE's VRF, leaves by that session's TUN, whichever session is the VRF's
/// default: in another session's tunnel, a UPF drops it, or takes it for a
/// spoofed one. Each session has the IPv6 address that Linux makes from the
/// prefix of its own Router Advertisement, and an IPv4 address. The session
/// of the higher metric comes first, and has no route by source until the
/// VRF has a second session of IPv6: its prefix gets its route then. A
/// socket bound to a TUN leaves by that TUN, whatever address it sends
/// from, as a probe of a UPF's check of the source needs. The IPv4 downlink
/// of the second session reaches it where the host filters reverse paths
/// strictly: the TUN's own filter is loose. A prefix that a session takes
/// later gets its route, and a prefix whose address goes loses it. Each
/// route goes with its TUN.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and the vrf module"]
async fn a_datagram_from_a_session_s_ipv6_address_leaves_by_that_session_s_tun() {
    isolate();
    for scope in ["all", "default"] {
        fs::write(format!("/proc/sys/net/ipv4/conf/{scope}/rp_filter"), "1").unwrap();
    }
    let vrf = Vrf::create("208930000000001", 100).unwrap();
    let session = |ipv4| Addresses::ipv4v6(ipv4, Ipv6::InterfaceIdentifier(IID));
    let first = session(Ipv4Addr::new(10, 45, 0, 2));
    let second = session(Ipv4Addr::new(10, 46, 0, 2));
    let b = TunPort::create(TunConfig::new("oxu0000000105", in_vrf(&vrf, second, 20))).unwrap();
    let mut addresses = b.ipv6_addresses();
    b.add_link_local().unwrap();
    until(&b, Duration::from_secs(6), is_router_solicitation).await;
    b.send(&router_advertisement("2001:db8:48::", None))
        .await
        .unwrap();
    wait_for(&mut addresses, &[of("2001:db8:48::")]).await;
    assert_eq!(routes_by_source(100), Vec::<String>::new());
    let a = TunPort::create(TunConfig::new("oxu0000000101", in_vrf(&vrf, first, 10))).unwrap();
    assert_eq!(
        routes_by_source(100),
        ["default from 2001:db8:48::/64 dev oxu0000000105 metric 20 pref medium"]
    );
    let mut addresses = a.ipv6_addresses();
    a.add_link_local().unwrap();
    until(&a, Duration::from_secs(6), is_router_solicitation).await;
    a.send(&router_advertisement("2001:db8:46::", None))
        .await
        .unwrap();
    wait_for(&mut addresses, &[of("2001:db8:46::")]).await;
    drain(&a, Duration::from_millis(200)).await;
    drain(&b, Duration::from_millis(200)).await;
    let ue = "208930000000001";
    let mut seen = Vec::new();
    for (device, from, to, version) in [
        (
            ue,
            IpAddr::from(of("2001:db8:46::")),
            "[2001:db8:99::1]:9",
            6,
        ),
        (
            ue,
            IpAddr::from(of("2001:db8:48::")),
            "[2001:db8:99::1]:9",
            6,
        ),
        (
            "oxu0000000101",
            IpAddr::from(Ipv4Addr::new(10, 46, 0, 2)),
            "192.0.2.1:9",
            4,
        ),
        (
            "oxu0000000101",
            IpAddr::from(of("2001:db8:48::")),
            "[2001:db8:99::1]:9",
            6,
        ),
    ] {
        send_bound_from(device, from, to.parse().unwrap()).unwrap();
        let (by_a, by_b) = tokio::join!(reaches(&a, version), reaches(&b, version));
        seen.push(format!("{device} from {from}: first {by_a}, second {by_b}"));
    }
    assert_eq!(
        seen,
        [
            format!(
                "{ue} from {}: first true, second false",
                of("2001:db8:46::")
            ),
            format!(
                "{ue} from {}: first false, second true",
                of("2001:db8:48::")
            ),
            "oxu0000000101 from 10.46.0.2: first true, second false".to_owned(),
            format!(
                "oxu0000000101 from {}: first true, second false",
                of("2001:db8:48::")
            ),
        ]
    );
    let rp_filter = fs::read_to_string("/proc/sys/net/ipv4/conf/oxu0000000105/rp_filter");
    assert_eq!(rp_filter.unwrap().trim(), "2");
    let socket = bound_socket(ue, IpAddr::from(Ipv4Addr::new(10, 46, 0, 2))).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let SocketAddr::V4(to) = socket.local_addr().unwrap() else {
        panic!("an IPv4 socket");
    };
    let from = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9);
    let downlink = oxirush_gtp_u::ip::udp(from, to, b"downlink").unwrap();
    b.send(&downlink).await.unwrap();
    let mut payload = [0; 16];
    let length = socket
        .recv(&mut payload)
        .expect("the downlink of the second session reaches it");
    assert_eq!(&payload[..length], b"downlink");

    // The second session's prefix changes: the new prefix gets its route by
    // source, which takes what is sent from it, and the old one loses its
    // route with its address.
    let mut addresses = b.ipv6_addresses();
    b.send(&router_advertisement("2001:db8:49::", None))
        .await
        .unwrap();
    wait_for(&mut addresses, &[of("2001:db8:48::"), of("2001:db8:49::")]).await;
    assert_eq!(
        routes_by_source(100),
        [
            "default from 2001:db8:46::/64 dev oxu0000000101 metric 10 pref medium",
            "default from 2001:db8:48::/64 dev oxu0000000105 metric 20 pref medium",
            "default from 2001:db8:49::/64 dev oxu0000000105 metric 20 pref medium",
        ]
    );
    let old = format!("{}/64", of("2001:db8:48::"));
    ip(&["-6", "addr", "del", &old, "dev", "oxu0000000105"]);
    wait_for(&mut addresses, &[of("2001:db8:49::")]).await;
    assert_eq!(
        routes_by_source(100),
        [
            "default from 2001:db8:46::/64 dev oxu0000000101 metric 10 pref medium",
            "default from 2001:db8:49::/64 dev oxu0000000105 metric 20 pref medium",
        ]
    );
    drain(&a, Duration::from_millis(200)).await;
    drain(&b, Duration::from_millis(200)).await;
    let new = IpAddr::from(of("2001:db8:49::"));
    send_bound_from(ue, new, "[2001:db8:99::1]:9".parse().unwrap()).unwrap();
    let (by_a, by_b) = tokio::join!(reaches(&a, 6), reaches(&b, 6));
    assert_eq!((by_a, by_b), (false, true), "from {new}");

    b.close().unwrap();
    assert_eq!(oxirush_gtp_u::tun::wait_removed(Duration::from_secs(30)), 0);
    assert_eq!(
        routes_by_source(100),
        ["default from 2001:db8:46::/64 dev oxu0000000101 metric 10 pref medium"]
    );
    a.close().unwrap();
    assert_eq!(oxirush_gtp_u::tun::wait_removed(Duration::from_secs(30)), 0);
    assert_eq!(routes_by_source(100), Vec::<String>::new());
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN and the vrf module"]
async fn a_vrf_that_an_ended_process_left_is_removed_first() {
    isolate();
    let ended = "oxirush-gtp-u UE 0123456789abcdef process 1";
    let own = Vrf::create("208930000000005", 104).unwrap();
    let alias = |name: &str| {
        let details = ip(&["link", "show", name]);
        let alias = details.split_once("alias ").unwrap().1;
        alias.trim_end().to_owned()
    };
    let running = alias(own.name());
    assert_ne!(running, ended);
    for (name, table, alias) in [
        ("208930000000001", "100", Some(ended)),
        ("208930000000002", "101", None),
        ("208930000000003", "102", Some(running.as_str())),
    ] {
        ip(&["link", "add", name, "type", "vrf", "table", table]);
        if let Some(alias) = alias {
            ip(&["link", "set", name, "alias", alias]);
        }
    }
    // A VRF of an ended process that a TUN of another one is in.
    ip(&[
        "link",
        "add",
        "208930000000004",
        "type",
        "vrf",
        "table",
        "103",
    ]);
    ip(&["link", "set", "208930000000004", "alias", ended]);
    let _tun = host_tun("oxu0000000401");
    ip(&["link", "set", "oxu0000000401", "master", "208930000000004"]);
    let vrf = Vrf::create("208930000000001", 100).unwrap();
    // One name for all VRFs of a process.
    assert_eq!(alias("208930000000001"), running);
    // Another program's device, the VRF of a process that runs, and one
    // that a TUN is in.
    for (name, table) in [
        ("208930000000002", 101),
        ("208930000000003", 102),
        ("208930000000004", 103),
    ] {
        let error = Vrf::create(name, table).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert!(exists(name));
    }
    drop(vrf);
    assert!(gone("208930000000001"));
}

/// Process 1 of a PID namespace of its own, as in a container. It creates VRF
/// `ue-vrf` and has it until it is killed.
struct Container {
    process: std::process::Child,
    /// `made`, or the error.
    said: String,
}

impl Container {
    fn start() -> Self {
        let mut process = std::process::Command::new("unshare")
            .args(["--pid", "--fork", "--kill-child", "--"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "a_vrf_is_left_when_its_process_ends",
            ])
            .env("IN_A_CONTAINER", "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let output = io::BufReader::new(process.stdout.as_mut().unwrap());
        let said = (output.lines().map(Result::unwrap))
            .find_map(|line| Some(line.split_once("process 1 says: ")?.1.to_owned()))
            .expect("the process ended first");
        Self { process, said }
    }

    fn kill(mut self) {
        self.process.kill().unwrap();
        self.process.wait().unwrap();
    }
}

/// Two containers on one network can both have a process 1, and a container
/// that starts again has the same one. Only the end of a process leaves its VRF.
#[test]
#[ignore = "needs CAP_NET_ADMIN and the vrf module"]
fn a_vrf_is_left_when_its_process_ends() {
    if std::env::var_os("IN_A_CONTAINER").is_some() {
        let vrf = Vrf::create("ue-vrf", 100);
        let said = match &vrf {
            Ok(_) => "made".to_owned(),
            Err(error) => error.to_string(),
        };
        // The test harness only keeps what `println!` writes.
        let process = std::process::id();
        writeln!(io::stdout(), "process {process} says: {said}").unwrap();
        let _ = io::stdin().read(&mut [0]);
        return;
    }
    isolate();
    let index = || {
        ip(&["-o", "link", "show", "ue-vrf"])
            .split_once(':')
            .unwrap()
            .0
            .to_owned()
    };
    let first = Container::start();
    assert_eq!(first.said, "made");
    let made = index();
    let second = Container::start();
    assert_eq!(
        second.said,
        "cannot add VRF ue-vrf: a running process has a VRF with this name (process 1, on this \
         host or in a container)"
    );
    second.kill();
    assert_eq!(index(), made);

    // `kill` returns before the end of process 1.
    first.kill();
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let again = Container::start();
        let made = again.said == "made";
        assert!(made || Instant::now() < end, "{}", again.said);
        again.kill();
        if made {
            break;
        }
    }
    assert!(exists("ue-vrf"));
}

/// The routes of `table`, of both families, one a line.
fn routes(table: &str) -> Vec<String> {
    let mut routes = Vec::new();
    for family in ["-4", "-6"] {
        let shown = ip(&[family, "route", "show", "table", table]);
        routes.extend(shown.lines().map(str::to_owned));
    }
    routes
}

/// A VRF's table is its own: its unreachable routes go with it, and
/// another VRF of this crate on the same table is refused. A table that
/// still has the routes of a VRF that a process left, with or without the
/// VRF, is taken over.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_vrf_s_table_is_its_own_and_goes_with_it() {
    isolate();
    let vrf = Vrf::create("208930000000001", 110).unwrap();
    assert_eq!(routes("110").len(), 2, "{:?}", routes("110"));
    let error = Vrf::create("208930000000002", 110).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
    assert!(error.to_string().contains("208930000000001"), "{error}");
    assert!(gone("208930000000002"));
    assert_eq!(routes("110").len(), 2, "{:?}", routes("110"));
    drop(vrf);
    assert!(gone("208930000000001"));
    assert_eq!(routes("110"), Vec::<String>::new());

    // The routes of a process that ended between the removal of its VRF
    // and that of the routes, and the next run's VRF on that table.
    let metric = "4278198272";
    for family in ["-4", "-6"] {
        ip(&[
            family,
            "route",
            "add",
            "unreachable",
            "default",
            "table",
            "110",
            "metric",
            metric,
        ]);
    }
    let vrf = Vrf::create("208930000000001", 110).unwrap();
    assert_eq!(routes("110").len(), 2, "{:?}", routes("110"));
    drop(vrf);

    // A VRF that an ended process left, with the routes of its table.
    let ended = "oxirush-gtp-u UE 0123456789abcdef process 1";
    ip(&[
        "link",
        "add",
        "208930000000003",
        "type",
        "vrf",
        "table",
        "111",
    ]);
    ip(&["link", "set", "208930000000003", "alias", ended]);
    for family in ["-4", "-6"] {
        ip(&[
            family,
            "route",
            "add",
            "unreachable",
            "default",
            "table",
            "111",
            "metric",
            metric,
        ]);
    }
    let vrf = Vrf::create("208930000000003", 112).unwrap();
    assert_eq!(routes("111"), Vec::<String>::new());
    assert_eq!(routes("112").len(), 2, "{:?}", routes("112"));
    drop(vrf);
    assert!(gone("208930000000003"));
    assert_eq!(routes("112"), Vec::<String>::new());
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn an_altname_names_the_tun_for_a_human() {
    isolate();
    let addresses = Addresses::ipv4(Ipv4Addr::new(10, 45, 0, 2));
    let config = TunConfig::new("oxu0000000105", policy(addresses, 105));
    let _port = TunPort::create(config.clone().with_altname("ims.5.208930000000001")).unwrap();
    let link = ip(&["link", "show", "ims.5.208930000000001"]);
    assert!(link.contains("oxu0000000105"), "{link}");
    // Refused before anything is made.
    for altname in ["", "ims/5", "ims:5", "ims 5", "..", &"x".repeat(128)] {
        let config = TunConfig::new("oxu0000000106", policy(addresses, 106)).with_altname(altname);
        let error = TunPort::create(config).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{altname:?}");
        assert!(gone("oxu0000000106"));
    }
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_tun_takes_another_altname() {
    isolate();
    let addresses = Addresses::ipv4(Ipv4Addr::new(10, 45, 0, 2));
    let config = TunConfig::new("oxu0000000107", policy(addresses, 107));
    let port = TunPort::create(config.with_altname("internet.1.208930000000001")).unwrap();
    let altnames = || {
        let link = ip(&["link", "show", "oxu0000000107"]);
        let names: Vec<String> = (link.split_whitespace())
            .collect::<Vec<_>>()
            .windows(2)
            .filter(|pair| pair[0] == "altname")
            .map(|pair| pair[1].to_owned())
            .collect();
        names
    };
    port.set_altname(Some("internet.5.208930000000001"))
        .unwrap();
    assert_eq!(altnames(), ["internet.5.208930000000001"]);
    // Back to the first, and a name that Linux does not take changes nothing.
    port.set_altname(Some("internet.1.208930000000001"))
        .unwrap();
    let error = port.set_altname(Some("internet/1")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(altnames(), ["internet.1.208930000000001"]);
    port.set_altname(None).unwrap();
    assert!(altnames().is_empty());
    port.set_altname(Some("ims.1.208930000000001")).unwrap();
    assert_eq!(altnames(), ["ims.1.208930000000001"]);
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn an_endpoint_solicits_a_router_in_the_tunnel_of_an_ipv6_session() {
    isolate();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x1001);
    gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
    let addresses = Addresses::ipv6(Ipv6::InterfaceIdentifier(IID));
    let config = TunConfig::new("oxu0000000101", policy(addresses, 101));
    gnb.attach_tun(1, 1, config).unwrap();
    // The first comes within router_solicitation_delay, a second.
    let mut datagram = vec![0; 2048];
    let length = tokio::time::timeout(Duration::from_secs(3), peer.recv(&mut datagram))
        .await
        .expect("a Router Solicitation in the tunnel")
        .unwrap();
    let packet = Packet::decode(&datagram[..length]).unwrap();
    assert_eq!(
        (packet.message_type, packet.teid, packet.qfi()),
        (MessageType::G_PDU, 0x1001, Some(9))
    );
    assert!(is_router_solicitation(&packet.payload));
    assert_eq!(ipv6_source(&packet.payload), of("fe80::"));
}
