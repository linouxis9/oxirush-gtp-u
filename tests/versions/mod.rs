//! The check that the TUN of a session of one IP version carries the packets
//! of that version alone, both ways, on a host and in a container.

#![allow(dead_code)]

use std::io;
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use oxirush_gtp_u::capture::{Disposition, Reason};
use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig};
use oxirush_gtp_u::{Endpoint, Packet, Payload, RemoteTunnel, ip};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::downlink::{N6, SERVER6, UE, UE6, udp6};
use crate::packet_socket::{capture, captured, inject_as, until};

const SECOND: Duration = Duration::from_secs(1);

/// Mount /proc/sys read-only for this thread, as a container has it.
pub fn read_only_settings() {
    // SAFETY: unshare only changes this thread's namespaces, and each mount
    // gets C strings.
    unsafe {
        assert_eq!(libc::unshare(libc::CLONE_NEWNS), 0);
        let settings = c"/proc/sys".as_ptr();
        let mount = |from, to, flags| {
            let status = libc::mount(from, to, std::ptr::null(), flags, std::ptr::null());
            assert_eq!(status, 0, "{}", io::Error::last_os_error());
        };
        mount(
            std::ptr::null(),
            c"/".as_ptr(),
            libc::MS_REC | libc::MS_PRIVATE,
        );
        mount(settings, settings, libc::MS_BIND | libc::MS_REC);
        mount(
            settings,
            settings,
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
        );
    }
}

/// IPv6 and IPv4 on a host, then IPv4 with a read-only /proc/sys, where Linux
/// keeps IPv6 on for the TUN.
pub fn before_and_in_a_container() -> impl Iterator<Item = u8> {
    [6, 4, 0].into_iter().map(|version| match version {
        0 => {
            read_only_settings();
            4
        }
        version => version,
    })
}

/// The TUN `name` of a session of IP version `version` alone.
pub fn tun(name: &str, version: u8) -> TunConfig {
    let addresses = match version {
        4 => Addresses::ipv4(UE),
        _ => Addresses::ipv6(Ipv6::Address(UE6)),
    };
    let routing = Routing::UePolicy {
        addresses,
        table: 29100,
        priority: 15100,
    };
    TunConfig::new(name, routing)
}

/// A UDP datagram of the UE, of IP version `version`.
pub fn up(version: u8) -> Vec<u8> {
    match version {
        4 => ip::udp(SocketAddrV4::new(UE, 9), SocketAddrV4::new(N6, 9), b"up").unwrap(),
        _ => udp6(SocketAddrV6::new(UE6, 9, 0, 0), SERVER6, b"up"),
    }
}

/// A UDP datagram for the UE, of IP version `version`.
pub fn down(version: u8) -> Vec<u8> {
    match version {
        4 => ip::udp(SocketAddrV4::new(N6, 9), SocketAddrV4::new(UE, 9), b"down").unwrap(),
        _ => udp6(SERVER6, SocketAddrV6::new(UE6, 9, 0, 0), b"down"),
    }
}

/// The packets of [`down`] that `tun` got: Linux answers them.
pub fn downs(tun: &std::os::fd::OwnedFd) -> Vec<Vec<u8>> {
    let mut packets = captured(tun);
    packets.retain(|packet| [down(4), down(6)].contains(packet));
    packets
}

/// The protocol of `packet`, for a packet socket.
pub fn protocol(packet: &[u8]) -> libc::c_int {
    match packet[0] >> 4 {
        4 => libc::ETH_P_IP,
        _ => libc::ETH_P_IPV6,
    }
}

/// Join a multicast group of each IP version on interface `index`: Linux
/// reports them out of it, twice within about a second.
fn join_groups(index: u32) -> [std::net::UdpSocket; 2] {
    let ipv4 = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let group = libc::ip_mreqn {
        imr_multiaddr: libc::in_addr {
            s_addr: u32::from_ne_bytes([224, 0, 0, 251]),
        },
        imr_address: libc::in_addr { s_addr: 0 },
        imr_ifindex: index as i32,
    };
    // SAFETY: the group and its length.
    let status = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&ipv4),
            libc::IPPROTO_IP,
            libc::IP_ADD_MEMBERSHIP,
            (&raw const group).cast(),
            size_of::<libc::ip_mreqn>() as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    let ipv6 = std::net::UdpSocket::bind("[::]:0").unwrap();
    // Refused on a host, where the TUN of an IPv4 session has no IPv6.
    let _ = ipv6.join_multicast_v6(&"ff02::fb".parse().unwrap(), index);
    [ipv4, ipv6]
}

/// Check each TUN that `gnb` attaches to a session of one IP version, on a
/// host and in a container. A packet of the other version goes neither into
/// the tunnel nor to Linux, whether Linux sent it by itself or a program did.
/// `change` gets each TUN with its tunnel's remote end, and again without one
/// before the TUN goes.
pub async fn each_session_has_its_own_alone(
    gnb: &Endpoint,
    mut change: impl FnMut(u32, Option<RemoteTunnel>),
) {
    // Linux then sends an MLD report for each new device with IPv6.
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").unwrap();
    let local: SocketAddr = gnb.local_addr().unwrap();
    let port = match local.port() {
        oxirush_gtp_u::PORT => oxirush_gtp_u::PORT,
        _ => 0,
    };
    let mut datagrams = gnb.capture();
    let mut drops = 0;
    for version in before_and_in_a_container() {
        // An address of its own: a TUN that goes still reports the groups
        // that it leaves.
        let address = SocketAddr::from(([127, 0, 1, drops as u8 + 1], port));
        let peer = UdpSocket::bind(address).await.unwrap();
        let remote = RemoteTunnel::new(peer.local_addr().unwrap(), 0x7000 + u32::from(version));
        let teid = gnb.install(1, 1, remote, Some(9), Payload::Ip).unwrap();
        gnb.capture_tunnel(1, 1, true).unwrap();
        let index = gnb.attach_tun(1, 1, tun("oxu1", version)).unwrap();
        change(index, Some(remote));
        let _groups = join_groups(index);
        let other = version ^ 2;
        inject_as(c"oxu1", protocol(&up(other)), &up(other));
        tokio::time::sleep(SECOND + SECOND / 2).await;
        inject_as(c"oxu1", protocol(&up(version)), &up(version));
        // Linux's reports of the session's own version go into the tunnel.
        let mut datagram = vec![0; 65535];
        loop {
            let received = timeout(3 * SECOND, peer.recv(&mut datagram)).await;
            let size = received.expect("no G-PDU").unwrap();
            let g_pdu = Packet::decode(&datagram[..size]).unwrap();
            let payload = &g_pdu.payload[..];
            assert_eq!(payload[0] >> 4, version, "into the tunnel: {payload:02x?}");
            if payload == up(version) {
                break;
            }
        }
        let seen = capture("oxu1");
        drops += 1;
        let mut packets = Vec::new();
        for (count, version) in [other, version].into_iter().enumerate() {
            let g_pdu = Packet::downlink(teid, 9, down(version)).encode().unwrap();
            peer.send_to(&g_pdu, local).await.unwrap();
            until(|| {
                packets.extend(downs(&seen));
                packets.len() == count && gnb.stats().other_family_drops == drops
            })
            .await;
        }
        assert_eq!(packets, [down(version)], "to Linux, IPv{version}");
        assert_eq!(gnb.stats().other_family_drops, drops);
        let copy = timeout(SECOND, datagrams.recv()).await.unwrap().unwrap();
        let dropped = Disposition::Discarded(Reason::OtherFamily);
        assert_eq!(copy.disposition, dropped);
        while datagrams.try_recv().is_ok() {}
        change(index, None);
        gnb.remove(1, 1);
    }
}
