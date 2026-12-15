//! The sockets of one address that share its datagrams (`SO_REUSEPORT`):
//! an endpoint's own, and those of the threads of a
//! [`DataPath`](crate::data_path::DataPath), with the program that picks
//! the socket of each datagram.

use std::io;
use std::mem::size_of;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// Bind a socket that others of this process may join (`SO_REUSEPORT`) to
/// `address`, which no socket may hold: the socket binds without
/// `SO_REUSEPORT`, so that an address that a socket holds is refused as
/// before, whatever that socket is, and takes `SO_REUSEPORT` once bound.
/// The first [`member`] that binds its address puts the two in a group.
pub(crate) fn bind_shared(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(address)?;
    set_int(&socket, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// A socket of `address` with `SO_REUSEPORT`, which joins the sockets of
/// that address that have it, non-blocking.
pub(crate) fn member(address: SocketAddr) -> io::Result<OwnedFd> {
    let family = match address {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    // SAFETY: a call that makes a descriptor, which is checked.
    let fd = unsafe {
        libc::socket(
            family,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor, which nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    set_int(&socket, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    let (name, length) = socket_address(address);
    // SAFETY: an address and its length.
    if unsafe { libc::bind(socket.as_raw_fd(), (&raw const name).cast(), length) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

pub(crate) fn set_int(
    socket: &impl AsRawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: an int and its length.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `address` as Linux takes it.
pub(crate) fn socket_address(address: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: plain data, for which all zeros is valid.
    let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let length = match address {
        SocketAddr::V4(address) => {
            // SAFETY: room for an address of that family.
            let name = unsafe { &mut *(&raw mut name).cast::<libc::sockaddr_in>() };
            name.sin_family = libc::AF_INET as libc::sa_family_t;
            name.sin_port = address.port().to_be();
            name.sin_addr.s_addr = u32::from(*address.ip()).to_be();
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(address) => {
            // SAFETY: room for an address of that family.
            let name = unsafe { &mut *(&raw mut name).cast::<libc::sockaddr_in6>() };
            name.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            name.sin6_port = address.port().to_be();
            name.sin6_addr.s6_addr = address.ip().octets();
            name.sin6_flowinfo = address.flowinfo();
            name.sin6_scope_id = address.scope_id();
            size_of::<libc::sockaddr_in6>()
        }
    };
    (name, length as libc::socklen_t)
}

/// The program that picks, among the sockets of an address, that of each
/// datagram (`SO_ATTACH_REUSEPORT_CBPF`): the first socket, the endpoint's,
/// for a message that is neither a G-PDU nor an End Marker, and for those
/// socket 1 + their TEID modulo `threads`, so that a tunnel's G-PDUs and its
/// End Marker keep to one socket, in their order. Linux runs it on the UDP payload; a datagram too short for the
/// octets that it reads goes to the first socket.
pub(crate) fn by_teid(threads: u32) -> Vec<libc::sock_filter> {
    let op = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    vec![
        // The message type: a G-PDU or an End Marker.
        op(libc::BPF_LD | libc::BPF_B | libc::BPF_ABS, 0, 0, 1),
        op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 2, 0, 0xff),
        op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, 0, 0xfe),
        op(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
        // The TEID.
        op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 4),
        op(libc::BPF_ALU | libc::BPF_MOD | libc::BPF_K, 0, 0, threads),
        op(libc::BPF_ALU | libc::BPF_ADD | libc::BPF_K, 0, 0, 1),
        op(libc::BPF_RET | libc::BPF_A, 0, 0, 0),
    ]
}

/// The program that sends every datagram to the first socket.
pub(crate) fn to_first() -> Vec<libc::sock_filter> {
    vec![libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: 0,
    }]
}

/// Have `program` pick the socket of each datagram of the sockets that
/// `socket` shares its address with.
pub(crate) fn attach(socket: &impl AsRawFd, program: &[libc::sock_filter]) -> io::Result<()> {
    let program = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };
    // SAFETY: the program and its length, which the call copies.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_REUSEPORT_CBPF,
            (&raw const program).cast(),
            size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Packet;
    use std::time::Duration;

    fn receive(socket: &OwnedFd) -> Option<Vec<u8>> {
        let socket = UdpSocket::from(socket.try_clone().unwrap());
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buffer = [0; 2048];
        let size = socket.recv(&mut buffer).ok()?;
        socket.set_nonblocking(true).unwrap();
        Some(buffer[..size].to_vec())
    }

    /// An address that a socket holds is refused, and the sockets that join
    /// it get the G-PDUs and the End Marker of a TEID each by the TEID, in
    /// their order, and the first socket every other message.
    #[test]
    fn the_sockets_of_an_address_get_the_g_pdus_of_their_teids() {
        let first = bind_shared("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = first.local_addr().unwrap();
        let refused = UdpSocket::bind(address).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(
            bind_shared(address).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        let first = OwnedFd::from(first);
        let members: Vec<OwnedFd> = (0..3).map(|_| member(address).unwrap()).collect();
        attach(&first, &by_teid(3)).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        for teid in [7u32, 8, 9, 10] {
            for index in 0..3u8 {
                let g_pdu = Packet::g_pdu(teid, vec![index; 20]).encode().unwrap();
                peer.send_to(&g_pdu, address).unwrap();
            }
            let end_marker = Packet::end_marker(teid).encode().unwrap();
            peer.send_to(&end_marker, address).unwrap();
        }
        peer.send_to(&Packet::echo_request(1).encode().unwrap(), address)
            .unwrap();
        peer.send_to(&[0x30, 0xff], address).unwrap();
        for teid in [7u32, 8, 9, 10] {
            let socket = &members[(teid % 3) as usize];
            for index in 0..3u8 {
                let g_pdu = Packet::decode(&receive(socket).unwrap()).unwrap();
                assert_eq!((g_pdu.teid, g_pdu.payload), (teid, vec![index; 20]));
            }
            // The End Marker after the G-PDUs of its tunnel, on their socket.
            let end_marker = Packet::decode(&receive(socket).unwrap()).unwrap();
            assert_eq!(
                (end_marker.message_type, end_marker.teid),
                (crate::MessageType::END_MARKER, teid)
            );
        }
        assert!(members.iter().all(|socket| receive(socket).is_none()));
        let echo = Packet::decode(&receive(&first).unwrap()).unwrap();
        assert_eq!(echo.message_type, crate::MessageType::ECHO_REQUEST);
        assert_eq!(receive(&first).unwrap(), [0x30, 0xff]);
        // Every datagram to the first socket.
        attach(&first, &to_first()).unwrap();
        peer.send_to(&Packet::g_pdu(8, vec![1]).encode().unwrap(), address)
            .unwrap();
        assert!(receive(&first).is_some());
    }
}
