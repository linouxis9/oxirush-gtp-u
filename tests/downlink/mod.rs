//! The G-PDUs that the eBPF programs and the userspace data path leave to
//! the endpoint, and those that they carry: the tests of both run them.

#![allow(dead_code)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use oxirush_gtp_u::{
    DownlinkPduSessionInformation, ExtensionHeader, OwnedPacket, Packet, PduSessionContainer, ip,
};

/// An N6 address of the namespace: Linux answers for it.
pub const N6: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
pub const UE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
pub const UE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x18, 0, 0, 0, 0, 2);

/// A one-word container cannot hold any of the announced fields.
pub async fn reject_short_containers(
    gnb: &oxirush_gtp_u::Endpoint,
    peer: &tokio::net::UdpSocket,
    teid: u32,
) {
    use oxirush_gtp_u::capture::{Disposition, Reason};
    use std::time::Duration;

    let mut capture = gnb.capture();
    let before = gnb.stats().malformed_datagrams;
    let inner = ip::udp(SocketAddrV4::new(N6, 9), SocketAddrV4::new(UE, 9), b"x").unwrap();
    let mut datagram = Packet::downlink(teid, 9, inner).encode().unwrap();
    // DL time stamp, DL paging policy, UL sequence number and UL New IE Flags.
    let cases = [[0x08, 9], [0, 0x89], [0x11, 9], [0x10, 0x49]];
    for fields in cases {
        datagram[13..15].copy_from_slice(&fields);
        assert!(Packet::decode(&datagram).is_err());
        peer.send_to(&datagram, gnb.local_addr().unwrap())
            .await
            .unwrap();
        let copy = tokio::time::timeout(Duration::from_secs(3), capture.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(copy.octets, datagram);
        assert_eq!(
            copy.disposition,
            Disposition::Discarded(Reason::Undecodable)
        );
        assert!(copy.packet().is_err());
    }
    assert_eq!(gnb.stats().malformed_datagrams - before, cases.len() as u64);
}

/// The Echo Replies and the fragments of ICMP messages of the tunnel of local
/// TEID `teid`, with what each is: left to the endpoint, but for a TUN with
/// `echo_replies`.
pub fn echo_replies(teid: u32) -> Vec<(&'static str, OwnedPacket)> {
    // What `decap` reads of an ICMP Echo Reply: protocol 1, and type 0 where
    // the source port of a UDP datagram is.
    let udp = ip::udp(SocketAddrV4::new(N6, 0), SocketAddrV4::new(UE, 0), b"ping");
    let mut echo_reply = udp.unwrap();
    echo_reply[9] = 1;
    let echo_reply = checksummed(echo_reply);
    // An ICMP message in two fragments, the second of which begins with 7
    // where the first has the type.
    let udp = ip::udp(SocketAddrV4::new(N6, 0), SocketAddrV4::new(UE, 0), &[7; 24]);
    let mut long = udp.unwrap();
    long[9] = 1;
    let icmp = fragments4(&checksummed(long), 16);
    let n6 = *SERVER6.ip();
    let echo = |more: usize| ipv6(n6, UE6, 58, &[&[129][..], &vec![0; 7 + more]].concat());
    let echo_fragments = fragments(&echo(8), 8, 1);
    vec![
        ("an Echo Reply", Packet::downlink(teid, 9, echo_reply)),
        (
            "the first fragment of an ICMP message",
            Packet::downlink(teid, 9, icmp[0].clone()),
        ),
        (
            "the last fragment of an ICMP message",
            Packet::downlink(teid, 9, icmp[1].clone()),
        ),
        ("an ICMPv6 Echo Reply", Packet::downlink(teid, 9, echo(0))),
        (
            "the first fragment of an ICMPv6 Echo Reply",
            Packet::downlink(teid, 9, echo_fragments[0].clone()),
        ),
        (
            "the last fragment of an ICMPv6 Echo Reply",
            Packet::downlink(teid, 9, echo_fragments[1].clone()),
        ),
    ]
}

/// What the fast path leaves to the endpoint, with what each is, of a
/// short-cut tunnel of local TEID `teid` and of another, `other`.
pub fn left(teid: u32, other: u32) -> Vec<(&'static str, OwnedPacket)> {
    let inner = ip::udp(SocketAddrV4::new(N6, 9), SocketAddrV4::new(UE, 9), b"x").unwrap();
    // In IPv6: the Router Solicitation and the Router Advertisement; a packet
    // with an extension header, which may hide one of them or an Echo Reply; and
    // a fragment of a packet that begins with an extension header.
    let n6 = *SERVER6.ip();
    let icmpv6 = |kind: u8| ipv6(n6, UE6, 58, &[kind, 0, 0, 0, 0, 0, 0, 0]);
    let behind = |next: u8| ipv6(n6, UE6, next, &[58, 0, 0, 0, 0, 0, 0, 0, 129, 0, 0, 0]);
    // A Destination Options header, with a PadN option, before an Echo Reply.
    let options = ipv6(
        n6,
        UE6,
        60,
        &[58, 0, 1, 4, 0, 0, 0, 0, 129, 0, 0, 0, 0, 0, 0, 0],
    );
    vec![
        ("another tunnel", Packet::downlink(other, 9, inner.clone())),
        (
            "a Router Solicitation",
            Packet::downlink(teid, 9, icmpv6(133)),
        ),
        (
            "a Router Advertisement",
            Packet::downlink(teid, 9, icmpv6(134)),
        ),
        (
            "a Hop-by-Hop Options header",
            Packet::downlink(teid, 9, behind(0)),
        ),
        ("a Routing header", Packet::downlink(teid, 9, behind(43))),
        (
            "a fragment that begins with a Destination Options header",
            Packet::downlink(teid, 9, fragments(&options, 8, 2)[0].clone()),
        ),
        (
            "a Destination Options header",
            Packet::downlink(teid, 9, behind(60)),
        ),
        ("an End Marker", Packet::end_marker(other)),
        ("a PDU Session Container of more than one word", {
            let mut information = DownlinkPduSessionInformation::new(9);
            information.ppi = Some(1);
            Packet::g_pdu(teid, inner.clone())
                .with_pdu_session_container(PduSessionContainer::Downlink(information))
        }),
        ("a PDU Session Container before another extension header", {
            let mut packet = Packet::downlink(teid, 9, inner.clone());
            packet
                .extension_headers
                .push(ExtensionHeader::UdpPort(2152));
            packet
        }),
        ("an extension header that is not a PDU Session Container", {
            let mut packet = Packet::g_pdu(teid, inner.clone());
            packet
                .extension_headers
                .push(ExtensionHeader::UdpPort(2152));
            packet
        }),
        (
            "an IPv4 header cut short",
            Packet::downlink(teid, 9, inner[..12].to_vec()),
        ),
        (
            "an IPv6 header cut short",
            Packet::downlink(teid, 9, ipv6(n6, UE6, 17, &[0; 8])[..30].to_vec()),
        ),
    ]
}

/// What the fast path carries of the short-cut tunnel of local TEID
/// `teid`: with a sequence number, as without, and in IPv6, an ICMPv6 Echo
/// Request too, and the fragments of a UDP datagram, in IPv4 and in IPv6.
pub fn carried(teid: u32) -> Vec<OwnedPacket> {
    let inner = ip::udp(SocketAddrV4::new(N6, 9), SocketAddrV4::new(UE, 9), b"x").unwrap();
    let mut sequenced = Packet::downlink(teid, 9, inner.clone());
    sequenced.sequence = Some(7);
    let n6 = *SERVER6.ip();
    let icmpv6 = |kind: u8| ipv6(n6, UE6, 58, &[kind, 0, 0, 0, 0, 0, 0, 0]);
    let source = SocketAddrV6::new(n6, 9, 0, 0);
    let inner6 = udp6(source, SocketAddrV6::new(UE6, 9, 0, 0), b"x");
    let [first, last] = fragments(
        &udp6(source, SocketAddrV6::new(UE6, 9, 0, 0), &[6; 24]),
        16,
        3,
    );
    let udp = ip::udp(SocketAddrV4::new(N6, 9), SocketAddrV4::new(UE, 9), &[6; 24]);
    let [first4, last4] = fragments4(&udp.unwrap(), 16);
    vec![
        sequenced,
        Packet::g_pdu(teid, inner),
        Packet::g_pdu(teid, inner6),
        Packet::g_pdu(teid, icmpv6(128)),
        Packet::g_pdu(teid, first),
        Packet::g_pdu(teid, last),
        Packet::g_pdu(teid, first4),
        Packet::g_pdu(teid, last4),
    ]
}

/// G-PDUs of the short-cut tunnel of local TEID `teid` to send marked
/// Congestion Experienced, with whether the fast path carries each: one
/// around a packet that is ECN-capable, whose mark goes down to it (RFC
/// 6040 §4.2), and one around a packet that is not, which it leaves to the
/// endpoint, which drops it (`ce_on_not_ect`); in IPv4 and in IPv6.
pub fn congested(teid: u32) -> Vec<(&'static str, bool, OwnedPacket)> {
    let inner = |ecn: u8| {
        let mut packet = ip::udp(SocketAddrV4::new(N6, 9), SocketAddrV4::new(UE, 9), b"x").unwrap();
        packet[1] = ecn;
        checksummed(packet)
    };
    let source = SocketAddrV6::new(*SERVER6.ip(), 9, 0, 0);
    let inner6 = |ecn: u8| {
        let mut packet = udp6(source, SocketAddrV6::new(UE6, 9, 0, 0), b"x");
        packet[1] |= ecn << 4;
        packet
    };
    vec![
        (
            "ECT(0) in IPv4",
            true,
            Packet::downlink(teid, 9, inner(0b10)),
        ),
        (
            "Not-ECT in IPv4",
            false,
            Packet::downlink(teid, 9, inner(0)),
        ),
        (
            "ECT(1) in IPv6",
            true,
            Packet::downlink(teid, 9, inner6(0b01)),
        ),
        (
            "Not-ECT in IPv6",
            false,
            Packet::downlink(teid, 9, inner6(0)),
        ),
    ]
}

/// Mark what `socket` sends Congestion Experienced, or nothing.
pub fn mark_ce(socket: &impl std::os::fd::AsRawFd, ce: bool) {
    let tos: libc::c_int = if ce { 0b11 } else { 0 };
    // SAFETY: an int and its length.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_TOS,
            (&raw const tos).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "IP_TOS: {}", std::io::Error::last_os_error());
}

/// IPv6 packet `packet` as two fragments with identification `id`
/// (RFC 8200 §4.5): the first `first` octets of its payload, a multiple of
/// 8, and the rest.
pub fn fragments(packet: &[u8], first: usize, id: u32) -> [Vec<u8>; 2] {
    let (header, payload) = packet.split_at(40);
    let address = |at: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&header[at..at + 16]).unwrap());
    let fragment = |offset: usize, more: bool, part: &[u8]| {
        let mut fragment = vec![header[6], 0];
        fragment.extend_from_slice(&(offset as u16 | u16::from(more)).to_be_bytes());
        fragment.extend_from_slice(&id.to_be_bytes());
        fragment.extend_from_slice(part);
        ipv6(address(8), address(24), 44, &fragment)
    };
    [
        fragment(0, true, &payload[..first]),
        fragment(first, false, &payload[first..]),
    ]
}

/// The two fragments of the IPv4 `packet`, the first with `first` octets of
/// its payload.
pub fn fragments4(packet: &[u8], first: usize) -> [Vec<u8>; 2] {
    let (header, payload) = packet.split_at(20);
    let fragment = |offset: usize, more: bool, part: &[u8]| {
        let mut fragment = [header, part].concat();
        fragment[2..4].copy_from_slice(&((20 + part.len()) as u16).to_be_bytes());
        let field = (offset / 8) as u16 | if more { 0x2000 } else { 0 };
        fragment[6..8].copy_from_slice(&field.to_be_bytes());
        checksummed(fragment)
    };
    [
        fragment(0, true, &payload[..first]),
        fragment(first, false, &payload[first..]),
    ]
}

/// The checksum of the IPv4 header at the start of `packet`, set.
pub fn checksummed(mut packet: Vec<u8>) -> Vec<u8> {
    packet[10..12].fill(0);
    let sum = packet[..20]
        .chunks(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet
}

/// A server of the data network, in IPv6.
pub const SERVER6: SocketAddrV6 =
    SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0x113, 0, 0, 0, 0, 9), 9, 0, 0);

/// An IPv6 packet from `source` to `destination` with `next` header and
/// `payload`, and a hop limit of 64.
pub fn ipv6(source: Ipv6Addr, destination: Ipv6Addr, next: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    packet.extend_from_slice(&[next, 64]);
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());
    packet.extend_from_slice(payload);
    packet
}

/// A UDP datagram in IPv6, with its checksum, as Linux sends it but for the
/// flow label.
pub fn udp6(source: SocketAddrV6, destination: SocketAddrV6, payload: &[u8]) -> Vec<u8> {
    let length = (8 + payload.len()) as u16;
    let mut udp = Vec::new();
    udp.extend_from_slice(&source.port().to_be_bytes());
    udp.extend_from_slice(&destination.port().to_be_bytes());
    udp.extend_from_slice(&length.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    // RFC 8200 §8.1: over the pseudo-header of the two addresses, the
    // length and the next header.
    let mut words = Vec::new();
    words.extend_from_slice(&source.ip().octets());
    words.extend_from_slice(&destination.ip().octets());
    words.extend_from_slice(&u32::from(length).to_be_bytes());
    words.extend_from_slice(&[0, 0, 0, 17]);
    words.extend_from_slice(&udp);
    if words.len() % 2 == 1 {
        words.push(0);
    }
    let sum = words
        .chunks(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
    let sum = if sum == 0 { 0xffff } else { sum };
    udp[6..8].copy_from_slice(&sum.to_be_bytes());
    ipv6(*source.ip(), *destination.ip(), 17, &udp)
}

/// Move this thread to network namespace `namespace`.
pub fn enter(namespace: &std::fs::File) {
    // SAFETY: setns only changes this thread's namespace.
    let status = unsafe {
        libc::setns(
            std::os::fd::AsRawFd::as_raw_fd(namespace),
            libc::CLONE_NEWNET,
        )
    };
    assert_eq!(status, 0, "setns: {}", std::io::Error::last_os_error());
}

/// A network namespace for a UPF, behind a veth of MTU `mtu` from this
/// thread's: 10.98.0.1 here (`oxn3a`), 10.98.0.2 there (`oxn3b`).
///
/// Both ends know each other's Ethernet address from the start. Otherwise, the
/// first datagrams wait for an ARP reply, and Linux lets a datagram that is
/// sent as the reply arrives overtake them.
pub fn n3_veth(mtu: &str) -> std::fs::File {
    const HERE: &str = "02:00:00:00:00:01";
    const THERE: &str = "02:00:00:00:00:02";
    let ip = |args: &[&str]| {
        let output = std::process::Command::new("ip")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "ip {args:?}: {output:?}");
    };
    // SAFETY: gettid has no preconditions.
    let here = unsafe { libc::gettid() }.to_string();
    let mtu = mtu.to_owned();
    let namespace = std::thread::spawn(move || {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let end = ["oxn3b", "address", THERE, "mtu", &mtu, "type", "veth"];
        let peer = [
            "peer", "name", "oxn3a", "address", HERE, "mtu", &mtu, "netns", &here,
        ];
        ip(&[&["link", "add"], &end[..], &peer[..]].concat());
        ip(&["addr", "add", "10.98.0.2/24", "dev", "oxn3b"]);
        ip(&["link", "set", "oxn3b", "up"]);
        ip(&["neigh", "add", "10.98.0.1", "lladdr", HERE, "dev", "oxn3b"]);
        std::fs::File::open("/proc/thread-self/ns/net").unwrap()
    })
    .join()
    .unwrap();
    ip(&["addr", "add", "10.98.0.1/24", "dev", "oxn3a"]);
    ip(&["link", "set", "oxn3a", "up"]);
    ip(&["neigh", "add", "10.98.0.2", "lladdr", THERE, "dev", "oxn3a"]);
    namespace
}
