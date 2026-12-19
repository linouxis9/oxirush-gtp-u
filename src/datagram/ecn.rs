//! The ECN field of the packets that a tunnel carries, as RFC 6040 has a
//! tunnel endpoint carry it in its normal mode: the endpoint that
//! encapsulates copies the inner packet's field into the outer header
//! (§4.1), and the endpoint that decapsulates passes Congestion Experienced
//! down to an inner packet that is ECN-capable and drops one that is not,
//! and passes ECT(1) down to an ECT(0) packet (§4.2). The ECN field is the
//! last two bits of the IPv4 TOS octet and of the IPv6 traffic class
//! (RFC 3168 §5).

use crate::{MessageType, Packet};

/// Congestion Experienced.
pub(crate) const CE: u8 = 0b11;
/// ECT(1).
pub(crate) const ECT_1: u8 = 0b01;
/// ECT(0).
const ECT_0: u8 = 0b10;

/// The ECN field of an inner packet of field `inner` that leaves a tunnel
/// in an outer header of field `outer` (RFC 6040 §4.2, Figure 4), or
/// `None` where the endpoint drops it: a Not-ECT packet under CE.
fn decapsulated(outer: u8, inner: u8) -> Option<u8> {
    match (outer, inner) {
        (CE, 0) => None,
        (CE, _) => Some(CE),
        (ECT_1, ECT_0) => Some(ECT_1),
        _ => Some(inner),
    }
}

/// The ECN field of IP packet `packet`, or 0 (Not-ECT) for a packet that
/// is neither IPv4 nor IPv6.
pub(crate) fn of(packet: &[u8]) -> u8 {
    match (packet.first().map(|first| first >> 4), packet.get(1)) {
        (Some(4), Some(second)) => second & 0b11,
        (Some(6), Some(second)) => second >> 4 & 0b11,
        _ => 0,
    }
}

/// Apply RFC 6040 §4.2 to the G-PDU of `datagram`, whose outer ECN field is
/// `outer`: under Congestion Experienced an inner packet that is ECT(0) or
/// ECT(1) takes the mark, and under ECT(1) an ECT(0) packet becomes ECT(1),
/// IPv4 with its header checksum brought up to date (RFC 1624). Whether the
/// inner packet is IP and not ECN-capable under CE, which the endpoint
/// drops. A G-PDU of a tunnel whose local TEID `ip` says carries no IP
/// packets is left as it is: a frame or an unstructured payload has no ECN
/// field.
pub(crate) fn decapsulate(datagram: &mut [u8], outer: u8, ip: impl Fn(u32) -> bool) -> bool {
    // No other outer field changes an inner packet.
    if outer != CE && outer != ECT_1 {
        return false;
    }
    let Ok(packet) = Packet::decode(datagram) else {
        return false;
    };
    if packet.message_type != MessageType::G_PDU || !ip(packet.teid) {
        return false;
    }
    let inner = &*packet.payload;
    let (start, end) = (
        inner.as_ptr() as usize - datagram.as_ptr() as usize,
        inner.len(),
    );
    let ipv4 = inner.first().is_some_and(|first| first >> 4 == 4) && inner.len() >= 20;
    let ipv6 = inner.first().is_some_and(|first| first >> 4 == 6) && inner.len() >= 40;
    if !ipv4 && !ipv6 {
        return false;
    }
    let field = of(inner);
    // The message borrows the datagram, which changes below.
    drop(packet);
    let Some(left) = decapsulated(outer, field) else {
        return true;
    };
    if left == field {
        return false;
    }
    let inner = &mut datagram[start..start + end];
    if ipv6 {
        inner[1] = inner[1] & !(0b11 << 4) | left << 4;
        return false;
    }
    let old = u16::from_be_bytes([inner[0], inner[1]]);
    inner[1] = inner[1] & !0b11 | left;
    let new = u16::from_be_bytes([inner[0], inner[1]]);
    // HC' = ~(~HC + ~m + m'), RFC 1624 eqn. 3.
    let checksum = u16::from_be_bytes([inner[10], inner[11]]);
    let mut sum = u32::from(!checksum) + u32::from(!old) + u32::from(new);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    inner[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    false
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{Control, address, ecn, receive, receive_ecn, send};

/// The socket's side: the outer ECN field of what it receives, and of what
/// it sends, by ancillary data.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;

    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    /// Have `socket` give the TOS octet, or the traffic class, of each
    /// datagram that it receives.
    pub(crate) fn receive_ecn(socket: &impl AsRawFd, ipv6: bool) -> io::Result<()> {
        let mut options = vec![(libc::IPPROTO_IP, libc::IP_RECVTOS)];
        if ipv6 {
            options.push((libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS));
        }
        for (level, name) in options {
            let on: libc::c_int = 1;
            // SAFETY: an int and its length.
            let status = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    level,
                    name,
                    (&raw const on).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if status != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Room for one control message of an int, aligned as a header.
    pub(crate) type Control = [u64; 4];

    /// Receive a datagram into `buffer`: its length, its source and its
    /// outer ECN field.
    pub(crate) async fn receive(
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, u8)> {
        socket
            .async_io(Interest::READABLE, || {
                // SAFETY: plain data, for which all zeros is valid.
                let (mut name, mut control, mut message): (
                    libc::sockaddr_storage,
                    Control,
                    libc::msghdr,
                ) = unsafe { zeroed() };
                let mut part = libc::iovec {
                    iov_base: buffer.as_mut_ptr().cast(),
                    iov_len: buffer.len(),
                };
                message.msg_name = (&raw mut name).cast();
                message.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                message.msg_iov = &raw mut part;
                message.msg_iovlen = 1;
                message.msg_control = control.as_mut_ptr().cast();
                message.msg_controllen = size_of::<Control>();
                // SAFETY: the message points to buffers that outlive the call.
                let size = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, 0) };
                if size < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok((size as usize, address(&name)?, ecn(&message)))
            })
            .await
    }

    /// The ECN field that the control messages of `message` give.
    pub(crate) fn ecn(message: &libc::msghdr) -> u8 {
        let mut ecn = 0;
        // SAFETY: the control messages that recvmsg wrote, within their
        // buffer, read as the macros walk them.
        unsafe {
            let mut header = libc::CMSG_FIRSTHDR(message);
            while !header.is_null() {
                let data = libc::CMSG_DATA(header);
                match ((*header).cmsg_level, (*header).cmsg_type) {
                    // One octet.
                    (libc::IPPROTO_IP, libc::IP_TOS) => ecn = *data & 0b11,
                    // An int.
                    (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                        ecn = (data.cast::<libc::c_int>().read_unaligned() & 0b11) as u8;
                    }
                    _ => {}
                }
                header = libc::CMSG_NXTHDR(message, header);
            }
        }
        ecn
    }

    pub(crate) fn address(name: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
        match libc::c_int::from(name.ss_family) {
            libc::AF_INET => {
                // SAFETY: an address of that family.
                let name = unsafe {
                    &*(name as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>()
                };
                let ip = u32::from_be(name.sin_addr.s_addr).into();
                Ok(SocketAddrV4::new(ip, u16::from_be(name.sin_port)).into())
            }
            libc::AF_INET6 => {
                // SAFETY: an address of that family.
                let name = unsafe {
                    &*(name as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
                };
                let ip = name.sin6_addr.s6_addr.into();
                let port = u16::from_be(name.sin6_port);
                Ok(SocketAddrV6::new(ip, port, name.sin6_flowinfo, name.sin6_scope_id).into())
            }
            family => Err(io::Error::other(format!(
                "a datagram from address family {family}"
            ))),
        }
    }

    /// Send `datagram` to `to` with outer ECN field `ecn`: the TOS octet of
    /// IPv4, also from a socket of IPv6 to an IPv4-mapped address, or the
    /// traffic class of IPv6.
    pub(crate) async fn send(
        socket: &UdpSocket,
        datagram: &[u8],
        to: SocketAddr,
        ecn: u8,
    ) -> io::Result<()> {
        // SAFETY: plain data, for which all zeros is valid.
        let mut name: libc::sockaddr_storage = unsafe { zeroed() };
        let (length, level, kind) = match to {
            SocketAddr::V4(to) => {
                // SAFETY: room for an address of that family.
                let name = unsafe { &mut *(&raw mut name).cast::<libc::sockaddr_in>() };
                name.sin_family = libc::AF_INET as libc::sa_family_t;
                name.sin_port = to.port().to_be();
                name.sin_addr.s_addr = u32::from(*to.ip()).to_be();
                (
                    size_of::<libc::sockaddr_in>(),
                    libc::IPPROTO_IP,
                    libc::IP_TOS,
                )
            }
            SocketAddr::V6(to) => {
                // SAFETY: room for an address of that family.
                let name = unsafe { &mut *(&raw mut name).cast::<libc::sockaddr_in6>() };
                name.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                name.sin6_port = to.port().to_be();
                name.sin6_addr.s6_addr = to.ip().octets();
                name.sin6_flowinfo = to.flowinfo();
                name.sin6_scope_id = to.scope_id();
                let (level, kind) = match to.ip().to_ipv4_mapped() {
                    Some(_) => (libc::IPPROTO_IP, libc::IP_TOS),
                    None => (libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
                };
                (size_of::<libc::sockaddr_in6>(), level, kind)
            }
        };
        let value = libc::c_int::from(ecn);
        socket
            .async_io(Interest::WRITABLE, || {
                // SAFETY: plain data, for which all zeros is valid.
                let (mut control, mut message): (Control, libc::msghdr) = unsafe { zeroed() };
                let mut part = libc::iovec {
                    iov_base: datagram.as_ptr().cast_mut().cast(),
                    iov_len: datagram.len(),
                };
                message.msg_name = (&raw mut name).cast();
                message.msg_namelen = length as libc::socklen_t;
                message.msg_iov = &raw mut part;
                message.msg_iovlen = 1;
                message.msg_control = control.as_mut_ptr().cast();
                // SAFETY: the room of one control message of an int, which
                // the control buffer has, filled as the macros lay it out.
                unsafe {
                    let space = libc::CMSG_SPACE(size_of::<libc::c_int>() as u32);
                    message.msg_controllen = space as usize;
                    let header = libc::CMSG_FIRSTHDR(&raw const message);
                    (*header).cmsg_level = level;
                    (*header).cmsg_type = kind;
                    (*header).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as usize;
                    libc::CMSG_DATA(header)
                        .cast::<libc::c_int>()
                        .write_unaligned(value);
                }
                // SAFETY: the message points to buffers that outlive the call.
                let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const message, 0) };
                if sent < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip;
    use std::net::{Ipv6Addr, SocketAddrV4};

    fn g_pdu(inner: Vec<u8>) -> Vec<u8> {
        Packet::g_pdu(0x1001, inner).encode().unwrap()
    }

    fn ipv4(ecn: u8) -> Vec<u8> {
        let from = SocketAddrV4::new([203, 0, 113, 9].into(), 9);
        let to = SocketAddrV4::new([198, 18, 0, 2].into(), 4000);
        let mut packet = ip::udp(from, to, b"data").unwrap();
        packet[1] = 0xb8 | ecn;
        // The header checksum of that TOS octet.
        packet[10..12].fill(0);
        let sum = (packet[..20].chunks(2))
            .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
            .sum::<u32>();
        let sum = (sum & 0xffff) + (sum >> 16);
        let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    fn ipv6(ecn: u8) -> Vec<u8> {
        let mut packet = vec![0x60, 0x0b | ecn << 4, 0x80, 0, 0, 0, 59, 64];
        packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet
    }

    /// RFC 6040 §4.2, Figure 4: the ECN field of the inner packet that
    /// leaves a tunnel, by the outer field and its own, or its drop, in
    /// IPv4, whose checksum still adds up, and in IPv6, whose traffic class
    /// keeps its other bits.
    #[test]
    fn the_inner_ecn_field_leaves_the_tunnel_as_rfc_6040_has_it() {
        // By outer field, then inner field: the inner field that leaves,
        // or `None` for a drop.
        let figure_4: [[Option<u8>; 4]; 4] = [
            [Some(0), Some(0b01), Some(0b10), Some(CE)],
            [Some(0), Some(0b01), Some(0b01), Some(CE)],
            [Some(0), Some(0b01), Some(0b10), Some(CE)],
            [None, Some(CE), Some(CE), Some(CE)],
        ];
        for (outer, row) in (0..).zip(figure_4) {
            for (inner, expected) in (0..).zip(row) {
                for packet in [ipv4, ipv6] {
                    let mut datagram = g_pdu(packet(inner));
                    let dropped = decapsulate(&mut datagram, outer, |_| true);
                    let what = format!("outer {outer:02b}, inner {inner:02b}");
                    assert_eq!(dropped, expected.is_none(), "{what}");
                    if let Some(ecn) = expected {
                        let left = Packet::decode(&datagram).unwrap().payload;
                        assert_eq!(left, packet(ecn), "{what}");
                    }
                }
            }
        }
    }

    #[test]
    fn congestion_goes_down_to_an_ecn_capable_packet_and_drops_another() {
        // ECT(1) and ECT(0) take the mark, with a checksum that adds up.
        for ecn in [0b01, 0b10] {
            let mut datagram = g_pdu(ipv4(ecn));
            assert!(!decapsulate(&mut datagram, CE, |_| true));
            let inner = Packet::decode(&datagram).unwrap().payload;
            assert_eq!(inner, ipv4(CE));
        }
        let mut marked = g_pdu(ipv4(CE));
        assert!(!decapsulate(&mut marked, CE, |_| true));
        assert_eq!(Packet::decode(&marked).unwrap().payload, ipv4(CE));
        assert!(decapsulate(&mut g_pdu(ipv4(0)), CE, |_| true));

        let mut datagram = g_pdu(ipv6(0b10));
        assert!(!decapsulate(&mut datagram, CE, |_| true));
        assert_eq!(Packet::decode(&datagram).unwrap().payload, ipv6(CE));
        assert!(decapsulate(&mut g_pdu(ipv6(0)), CE, |_| true));

        // Not an IP packet, and not a G-PDU: neither marked nor dropped.
        let mut other = g_pdu(vec![0x12; 30]);
        let before = other.clone();
        assert!(!decapsulate(&mut other, CE, |_| true));
        assert_eq!(other, before);
        let mut echo = Packet::echo_request(1).encode().unwrap();
        assert!(!decapsulate(&mut echo, CE, |_| true));
    }

    /// A G-PDU of a tunnel that carries no IP packets is left as it is,
    /// though its payload reads as an IPv4 or an IPv6 header, ECN-capable or
    /// not.
    #[test]
    fn congestion_leaves_a_payload_that_is_not_ip_as_it_is() {
        for ecn in [0, 0b01, 0b10] {
            let ipv6 = [&[0x60, ecn << 4][..], &[0; 38]].concat();
            for payload in [ipv4(ecn), ipv6] {
                let mut datagram = g_pdu(payload);
                let before = datagram.clone();
                for outer in [CE, 0b01] {
                    assert!(!decapsulate(&mut datagram, outer, |_| false));
                }
                assert_eq!(datagram, before);
            }
        }
    }

    /// Each socket reads the outer ECN field of what it receives, and sends
    /// the ECN field that it is given, over IPv4 and over IPv6.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_socket_sends_and_receives_the_outer_ecn_field() {
        use crate::datagram::{DatagramSocket, Outcome, Taken};
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let socket = DatagramSocket::bind(address.parse().unwrap())
                .await
                .unwrap();
            let peer = tokio::net::UdpSocket::bind(address).await.unwrap();
            receive_ecn(&peer, address.starts_with('[')).unwrap();
            let mut buffer = [0; 256];
            // A G-PDU has its packet's field; another message has 0.
            for inner in 0..4 {
                let to = peer.local_addr().unwrap();
                socket
                    .send(&Packet::g_pdu(1, ipv4(inner)), to)
                    .await
                    .unwrap();
                assert_eq!(
                    receive(&peer, &mut buffer).await.unwrap().2,
                    inner,
                    "{address}"
                );
            }
            let to = peer.local_addr().unwrap();
            socket.send(&Packet::echo_request(1), to).await.unwrap();
            assert_eq!(receive(&peer, &mut buffer).await.unwrap().2, 0);
            // A G-PDU marked CE: its ECT(0) packet takes the mark, its Not-ECT
            // packet is for the role to drop. A tap has the datagram as it
            // was received.
            let at = socket.local_addr().unwrap();
            for (inner, not_ect, payload) in [(0b10, false, ipv4(CE)), (0, true, ipv4(0))] {
                for tapping in [false, true] {
                    let sent = g_pdu(ipv4(inner));
                    send(&peer, &sent, at, CE).await.unwrap();
                    let Taken { whole, outcome } = socket
                        .receive(&mut buffer, tapping, |_| true)
                        .await
                        .unwrap();
                    let Outcome::Role {
                        packet,
                        congested_not_ect,
                    } = outcome
                    else {
                        panic!("a G-PDU for the role");
                    };
                    assert_eq!(
                        (&packet.payload[..], congested_not_ect),
                        (&payload[..], not_ect)
                    );
                    assert_eq!(whole.received.is_some(), tapping);
                    if tapping {
                        assert_eq!(whole.octets(), sent);
                    }
                }
            }
        }
    }

    #[test]
    fn the_ecn_field_is_read_from_ipv4_and_ipv6() {
        assert_eq!(of(&ipv4(0b10)), 0b10);
        assert_eq!(of(&[0x60, 0x30, 0, 0]), CE);
        assert_eq!(of(&[0x12, 0x03]), 0);
        assert_eq!(of(&[]), 0);
    }
}
