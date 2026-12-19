//! The sockets of one address that share its datagrams (`SO_REUSEPORT`):
//! an endpoint's own, and those of the threads of a
//! [`DataPath`](crate::data_path::DataPath), with the program that picks
//! the socket of each datagram.

use std::io;
use std::mem::size_of;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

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
/// for a message other than a G-PDU, an End Marker or a Tunnel Status, and
/// for those socket 1 + their TEID modulo `threads`, so that the messages
/// of a tunnel keep to one socket, in their order. Linux runs it on the UDP
/// payload; a datagram too short for the octets that it reads goes to the
/// first socket.
pub(crate) fn by_teid(threads: u32) -> Vec<libc::sock_filter> {
    let op = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    vec![
        // The message type: a G-PDU, an End Marker or a Tunnel Status.
        op(libc::BPF_LD | libc::BPF_B | libc::BPF_ABS, 0, 0, 1),
        op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 3, 0, 0xff),
        op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 2, 0, 0xfe),
        op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, 0, 0xfd),
        op(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
        // The TEID.
        op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 4),
        op(libc::BPF_ALU | libc::BPF_MOD | libc::BPF_K, 0, 0, threads),
        op(libc::BPF_ALU | libc::BPF_ADD | libc::BPF_K, 0, 0, 1),
        op(libc::BPF_RET | libc::BPF_A, 0, 0, 0),
    ]
}

/// The most tunnels that are not of IP that [`by_flow`] keeps by TEID one
/// by one; with more, it keeps every tunnel by TEID, as [`by_teid`].
pub(crate) const NOT_IP: usize = 200;

/// The program that picks, among the sockets of an address, that of each
/// datagram (`SO_ATTACH_REUSEPORT_CBPF`), as [`by_teid`] does, but for the
/// G-PDU of a tunnel of IP, which goes by its packet's flow to socket 1 +
/// a hash of the flow modulo `threads`: a TCP segment by its addresses
/// and ports, and any other packet, a fragment of a TCP segment included,
/// by its addresses alone, so that the datagrams of a UDP flow keep to one
/// socket whether Linux cut them or not. A G-PDU stays with its TEID where
/// it carries a sequence number (the S flag), where its header is not of
/// 8 octets, of 12, or of 12 and one extension header of 4, where its
/// packet is not IPv4 without options or IPv6 with the length of what
/// follows the header, and where its tunnel is one of `not_ip` (Ethernet,
/// Unstructured).
pub(crate) fn by_flow(threads: u32, not_ip: &[u32]) -> Vec<libc::sock_filter> {
    if not_ip.len() > NOT_IP {
        return by_teid(threads);
    }
    use Op::*;
    let mut ops = vec![
        // The message type: a G-PDU, an End Marker or a Tunnel Status.
        Load(libc::BPF_B, 1),
        Jeq(0xff, ("g-pdu", 0), ("next", 0)),
        Jeq(0xfe, ("other", 0), ("next", 0)),
        Jeq(0xfd, ("other", 0), ("next", 0)),
        Ret(0),
        Label(("other", 0)),
        Ja(("teid", 0)),
        Label(("g-pdu", 0)),
        Load(libc::BPF_W, 4),
    ];
    for teid in not_ip {
        ops.push(Jeq(*teid, ("by teid", 0), ("next", 0)));
    }
    ops.extend([
        // The flags: S, then E or PN.
        Load(libc::BPF_B, 0),
        Jset(0x02, ("by teid", 0), ("next", 0)),
        Jset(0x05, ("next", 0), ("at 8", 0)),
        Jset(0x04, ("next", 0), ("at 12", 0)),
        // The next extension header type, then one header of 4 octets.
        Load(libc::BPF_B, 11),
        Jeq(0, ("at 12", 0), ("next", 0)),
        Load(libc::BPF_B, 12),
        Jeq(1, ("next", 0), ("by teid", 0)),
        Load(libc::BPF_B, 15),
        Jeq(0, ("at 16", 0), ("by teid", 0)),
        Label(("by teid", 0)),
        Ja(("teid", 0)),
        Label(("at 8", 0)),
        Ja(("", 8)),
        Label(("at 12", 0)),
        Ja(("", 12)),
        Label(("at 16", 0)),
        Ja(("", 16)),
    ]);
    for at in [8, 12, 16] {
        ops.extend(packet(at));
    }
    ops.extend([
        Label(("hash", 0)),
        Alu(libc::BPF_MUL, 0x9e37_79b1),
        Alu(libc::BPF_RSH, 16),
        Alu(libc::BPF_MOD, threads),
        Alu(libc::BPF_ADD, 1),
        RetA,
        Label(("teid", 0)),
        Load(libc::BPF_W, 4),
        Alu(libc::BPF_MOD, threads),
        Alu(libc::BPF_ADD, 1),
        RetA,
    ]);
    assemble(&ops)
}

/// The instructions that hash the packet at `at` of a G-PDU, or go to
/// `teid` where it is not plain IP.
fn packet(at: u32) -> Vec<Op> {
    use Op::*;
    let label = |name: &'static str| (name, at);
    let mut ops = vec![
        Label(label("")),
        Load(libc::BPF_B, at),
        Jeq(0x45, label("ipv4"), ("next", 0)),
        Alu(libc::BPF_AND, 0xf0),
        Jeq(0x60, label("ipv6"), label("not ip")),
        // IPv4: its total length is what follows the header.
        Label(label("ipv4")),
        Length,
        Alu(libc::BPF_SUB, at),
        Tax,
        Load(libc::BPF_H, at + 2),
        JeqX(label("whole"), label("not ip")),
        Label(label("whole")),
        // A fragment, or other than TCP: by its addresses.
        Load(libc::BPF_H, at + 6),
        Jset(0x3fff, label("addresses"), ("next", 0)),
        Load(libc::BPF_B, at + 9),
        Jeq(6, ("next", 0), label("addresses")),
        Load(libc::BPF_W, at + 20),
        Ja(label("mix")),
        Label(label("addresses")),
        Immediate(0),
        Label(label("mix")),
        Tax,
        Load(libc::BPF_W, at + 12),
        XorX,
        Tax,
        Load(libc::BPF_W, at + 16),
        XorX,
        Ja(("hash", 0)),
        // IPv6: its payload length is what follows the fixed header.
        Label(label("ipv6")),
        Length,
        Alu(libc::BPF_SUB, at + 40),
        Tax,
        Load(libc::BPF_H, at + 4),
        JeqX(label("whole6"), label("not ip")),
        Label(label("whole6")),
        // An extension header, a fragment's included, or other than TCP:
        // by its addresses.
        Load(libc::BPF_B, at + 6),
        Jeq(6, ("next", 0), label("addresses6")),
        Load(libc::BPF_W, at + 40),
        Ja(label("mix6")),
        Label(label("addresses6")),
        Immediate(0),
        Label(label("mix6")),
    ];
    for word in 0..8 {
        ops.extend([Tax, Load(libc::BPF_W, at + 8 + 4 * word), XorX]);
    }
    ops.extend([Ja(("hash", 0)), Label(label("not ip")), Ja(("teid", 0))]);
    ops
}

/// A label of a program: a name, and the offset of the packet whose
/// instructions it is of (0 for the others).
type L = (&'static str, u32);

/// An instruction of a program, whose jumps name labels: `next` is the
/// next instruction.
#[derive(Clone, Copy)]
enum Op {
    Label(L),
    /// A of the octet (`BPF_B`), half word or word at the offset.
    Load(u32, u32),
    /// A of the datagram's length.
    Length,
    Immediate(u32),
    Tax,
    XorX,
    Alu(u32, u32),
    Jeq(u32, L, L),
    JeqX(L, L),
    Jset(u32, L, L),
    Ja(L),
    Ret(u32),
    RetA,
}

/// The program of `ops`, its labels resolved.
fn assemble(ops: &[Op]) -> Vec<libc::sock_filter> {
    let mut at = std::collections::HashMap::new();
    let mut count = 0;
    for op in ops {
        match op {
            Op::Label(label) => assert!(at.insert(*label, count).is_none(), "{label:?} twice"),
            _ => count += 1,
        }
    }
    let mut program = Vec::with_capacity(count);
    let op = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    for instruction in ops {
        let here = program.len();
        let offset = |label: L| -> usize {
            if label == ("next", 0) {
                return 0;
            }
            let target = at[&label];
            assert!(target > here, "{label:?} is not ahead");
            target - here - 1
        };
        let short = |label: L| -> u8 {
            u8::try_from(offset(label)).unwrap_or_else(|_| panic!("{label:?} too far"))
        };
        let jump = libc::BPF_JMP | libc::BPF_K;
        program.push(match *instruction {
            Op::Label(_) => continue,
            Op::Load(size, k) => op(libc::BPF_LD | size | libc::BPF_ABS, 0, 0, k),
            Op::Length => op(libc::BPF_LD | libc::BPF_W | libc::BPF_LEN, 0, 0, 0),
            Op::Immediate(k) => op(libc::BPF_LD | libc::BPF_IMM, 0, 0, k),
            Op::Tax => op(libc::BPF_MISC | libc::BPF_TAX, 0, 0, 0),
            Op::XorX => op(libc::BPF_ALU | libc::BPF_XOR | libc::BPF_X, 0, 0, 0),
            Op::Alu(code, k) => op(libc::BPF_ALU | code | libc::BPF_K, 0, 0, k),
            Op::Jeq(k, yes, no) => op(jump | libc::BPF_JEQ, short(yes), short(no), k),
            Op::JeqX(yes, no) => op(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_X,
                short(yes),
                short(no),
                0,
            ),
            Op::Jset(k, yes, no) => op(jump | libc::BPF_JSET, short(yes), short(no), k),
            Op::Ja(label) => op(libc::BPF_JMP | libc::BPF_JA, 0, 0, offset(label) as u32),
            Op::Ret(k) => op(libc::BPF_RET | libc::BPF_K, 0, 0, k),
            Op::RetA => op(libc::BPF_RET | libc::BPF_A, 0, 0, 0),
        });
    }
    program
}

/// The program of an endpoint's group of sockets while the threads of a
/// data path share it, which the endpoint writes again when its tunnels
/// that are not of IP change.
#[cfg(all(target_os = "linux", feature = "tun"))]
#[derive(Default)]
pub(crate) struct Steering {
    /// The threads, while they share the group.
    threads: std::sync::Mutex<Option<u32>>,
}

#[cfg(all(target_os = "linux", feature = "tun"))]
impl Steering {
    /// Have `threads` threads share the datagrams of the group of `socket`
    /// by the flows of the tunnels of IP: `not_ip` gives the others.
    pub(crate) fn start(
        &self,
        socket: &impl AsRawFd,
        threads: u32,
        not_ip: impl FnOnce() -> Vec<u32>,
    ) -> io::Result<()> {
        let mut on = crate::path::lock(&self.threads);
        attach(socket, &by_flow(threads, &not_ip()))?;
        *on = Some(threads);
        Ok(())
    }

    /// Write the program again for the tunnels that are not of IP, while
    /// threads share the group.
    pub(crate) fn update(
        &self,
        socket: &impl AsRawFd,
        not_ip: impl FnOnce() -> Vec<u32>,
    ) -> io::Result<()> {
        match *crate::path::lock(&self.threads) {
            Some(threads) => attach(socket, &by_flow(threads, &not_ip())),
            None => Ok(()),
        }
    }

    /// Give every datagram to the first socket, the endpoint's.
    pub(crate) fn stop(&self, socket: &impl AsRawFd) -> io::Result<()> {
        let mut on = crate::path::lock(&self.threads);
        *on = None;
        attach(socket, &to_first())
    }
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
    use std::net::UdpSocket;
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

    /// A Tunnel Status of tunnel `teid`, without an IE.
    fn tunnel_status(teid: u32) -> Vec<u8> {
        [&[0x30, 0xfd, 0, 0][..], &teid.to_be_bytes()].concat()
    }

    /// A socket without SO_REUSEPORT is refused, and the sockets that join
    /// it get the G-PDUs, the End Marker and the Tunnel Status of a TEID
    /// each by the TEID, in their order, and the first socket every other
    /// message.
    #[test]
    fn the_sockets_of_an_address_get_the_g_pdus_of_their_teids() {
        // A socket that takes SO_REUSEPORT once bound, as an endpoint's.
        let first = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = first.local_addr().unwrap();
        set_int(&first, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1).unwrap();
        first.set_nonblocking(true).unwrap();
        let refused = UdpSocket::bind(address).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::AddrInUse);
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
            peer.send_to(&tunnel_status(teid), address).unwrap();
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
            assert_eq!(receive(socket).unwrap(), tunnel_status(teid));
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

    /// A group of the first socket and `threads` members with `program`,
    /// and where each of `datagrams` went: 0 for the first socket, and
    /// 1 + its index for a member.
    fn steer(threads: u32, program: &[libc::sock_filter], datagrams: &[Vec<u8>]) -> Vec<usize> {
        let first = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = first.local_addr().unwrap();
        set_int(&first, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1).unwrap();
        first.set_nonblocking(true).unwrap();
        let first = OwnedFd::from(first);
        let members: Vec<OwnedFd> = (0..threads).map(|_| member(address).unwrap()).collect();
        attach(&first, program).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sockets: Vec<UdpSocket> = std::iter::once(&first)
            .chain(&members)
            .map(|socket| UdpSocket::from(socket.try_clone().unwrap()))
            .collect();
        let mut went = Vec::new();
        for datagram in datagrams {
            peer.send_to(datagram, address).unwrap();
            let mut buffer = [0; 2048];
            let mut found = None;
            for _ in 0..200 {
                found = sockets.iter().position(|socket| {
                    socket
                        .recv(&mut buffer)
                        .is_ok_and(|size| buffer[..size] == datagram[..])
                });
                if found.is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            went.push(found.expect("a socket gets the datagram"));
        }
        went
    }

    const TCP: u8 = 6;
    const UDP: u8 = 17;

    /// An IPv4 packet of `protocol` from 10.45.0.`host` with ports `ports`,
    /// and its fragment field.
    fn ipv4(protocol: u8, host: u8, ports: (u16, u16), fragment: u16) -> Vec<u8> {
        let mut transport = [ports.0.to_be_bytes(), ports.1.to_be_bytes()].concat();
        transport.resize(40, 0);
        let source = std::net::Ipv4Addr::new(10, 45, 0, host);
        let destination = std::net::Ipv4Addr::new(198, 18, 0, 1);
        let mut packet = crate::ip::header(source, destination, protocol, 60);
        packet[6..8].copy_from_slice(&fragment.to_be_bytes());
        packet.extend_from_slice(&transport);
        packet
    }

    /// An IPv6 packet of next header `next` from 2001:db8::`host` with
    /// ports `ports`.
    fn ipv6(next: u8, host: u16, ports: (u16, u16)) -> Vec<u8> {
        let mut packet = vec![0x60, 0, 0, 0, 0, 40, next, 64];
        packet.extend_from_slice(
            &std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host).octets(),
        );
        packet
            .extend_from_slice(&std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1).octets());
        let mut transport = [ports.0.to_be_bytes(), ports.1.to_be_bytes()].concat();
        transport.resize(40, 0);
        packet.extend_from_slice(&transport);
        packet
    }

    /// The G-PDUs of `teid` around `packet`: of a header of 8 octets, of 12
    /// (an N-PDU number), and of 16 (a PDU Session Container).
    fn shapes(teid: u32, packet: &[u8]) -> [Vec<u8>; 3] {
        let short = Packet::g_pdu(teid, packet.to_vec()).encode().unwrap();
        let mut numbered = [
            &[0x31, 0xff][..],
            &((packet.len() + 4) as u16).to_be_bytes(),
        ]
        .concat();
        numbered.extend_from_slice(&teid.to_be_bytes());
        numbered.extend_from_slice(&[0, 0, 9, 0]);
        numbered.extend_from_slice(packet);
        let container = Packet::uplink(teid, 9, packet.to_vec()).encode().unwrap();
        [short, numbered, container]
    }

    /// The datagrams of a flow keep to one member, in any header: those of
    /// a TCP connection by its addresses and ports, and the others, the
    /// fragments of a TCP segment included, by their addresses alone; the
    /// flows of one tunnel go to several members.
    #[test]
    fn a_g_pdu_of_ip_goes_by_its_packets_flow() {
        let program = by_flow(4, &[0x0100_0007, 3]);
        let flows: Vec<Vec<Vec<u8>>> = (0..32u16)
            .flat_map(|port| {
                [
                    shapes(7, &ipv4(TCP, 1, (1000 + port, 80), 0)).to_vec(),
                    shapes(7, &ipv6(TCP, 1, (1000 + port, 80))).to_vec(),
                ]
            })
            .collect();
        let went = steer(4, &program, &flows.concat());
        let mut used = std::collections::BTreeSet::new();
        for (flow, sockets) in went.chunks(3).enumerate() {
            assert!(sockets[0] >= 1, "flow {flow}: {sockets:?}");
            assert!(
                sockets.iter().all(|socket| *socket == sockets[0]),
                "flow {flow}: {sockets:?}"
            );
            used.insert(sockets[0]);
        }
        assert!(used.len() >= 3, "{used:?}");
        // One member for every packet of an address pair but TCP's whole
        // segments, whatever its ports.
        for host in 1..9 {
            let mut packets = Vec::new();
            for port in 0..8u16 {
                packets.push(ipv4(UDP, host, (1000 + port, 53), 0));
                // A fragment: MF set, then an offset.
                packets.push(ipv4(UDP, host, (1000 + port, 53), 0x2000));
                packets.push(ipv4(UDP, host, (0, 0), 0x0010));
                packets.push(ipv4(TCP, host, (1000 + port, 80), 0x2000));
                packets.push(ipv4(1, host, (0x0800, 0), 0));
                packets.push(ipv6(UDP, host.into(), (1000 + port, 53)));
                packets.push(ipv6(44, host.into(), (1000 + port, 53)));
                packets.push(ipv6(58, host.into(), (0x8000, 0)));
            }
            let datagrams: Vec<Vec<u8>> = packets
                .iter()
                .flat_map(|packet| shapes(7, packet))
                .collect();
            let went = steer(4, &program, &datagrams);
            // IPv4's and IPv6's each keep to one member.
            let (v4, v6): (Vec<_>, Vec<_>) = went
                .iter()
                .enumerate()
                .partition(|(index, _)| index % 24 < 15);
            for family in [v4, v6] {
                let first = *family[0].1;
                assert!(first >= 1, "{went:?}");
                assert!(
                    family.iter().all(|(_, socket)| **socket == first),
                    "{went:?}"
                );
            }
        }
    }

    /// A G-PDU stays with its TEID where its tunnel is not of IP, where it
    /// has a sequence number, where its header is of another shape, and
    /// where its packet is not plain IP; so do the End Marker and the
    /// Tunnel Status, and every other message goes to the first socket.
    #[test]
    fn what_is_not_a_g_pdu_of_plain_ip_keeps_to_its_teid() {
        let tcp = ipv4(TCP, 1, (1000, 80), 0);
        let mut datagrams = Vec::new();
        for teid in [7u32, 8, 9, 10] {
            // The tunnel of Ethernet.
            datagrams.extend(shapes(0x0100_0000 + teid, &tcp));
            let mut sequence = Packet::g_pdu(teid, tcp.clone());
            sequence.sequence = Some(1);
            datagrams.push(sequence.encode().unwrap());
            // Two extension headers.
            let mut two = [&[0x34, 0xff][..], &((tcp.len() + 12) as u16).to_be_bytes()].concat();
            two.extend_from_slice(&teid.to_be_bytes());
            two.extend_from_slice(&[0, 0, 0, 0x85, 1, 0x10, 9, 0x85, 1, 0x10, 9, 0]);
            two.extend_from_slice(&tcp);
            datagrams.push(two);
            let mut options = tcp.clone();
            options[0] = 0x46;
            datagrams.push(Packet::g_pdu(teid, options).encode().unwrap());
            let mut longer = tcp.clone();
            longer.push(0);
            datagrams.push(Packet::g_pdu(teid, longer).encode().unwrap());
            // An Ethernet frame, which looks like nothing that the program reads.
            datagrams.push(Packet::g_pdu(teid, vec![0x02; 60]).encode().unwrap());
            datagrams.push(Packet::end_marker(teid).encode().unwrap());
            datagrams.push(tunnel_status(teid));
        }
        let not_ip: Vec<u32> = [7u32, 8, 9, 10]
            .iter()
            .map(|teid| 0x0100_0000 + teid)
            .collect();
        let went = steer(3, &by_flow(3, &not_ip), &datagrams);
        for (index, socket) in went.iter().enumerate() {
            let mut teid = [7u32, 8, 9, 10][index / 10];
            if index % 10 < 3 {
                teid += 0x0100_0000;
            }
            assert_eq!(*socket as u32, 1 + teid % 3, "datagram {index}");
        }
        let others = [Packet::echo_request(1).encode().unwrap(), vec![0x30, 0xff]];
        assert_eq!(steer(3, &by_flow(3, &not_ip), &others), [0, 0]);
    }

    /// Past `NOT_IP` tunnels that are not of IP, every tunnel keeps to its
    /// TEID; up to it, Linux takes the program.
    #[test]
    fn many_tunnels_not_of_ip_keep_every_tunnel_to_its_teid() {
        let not_ip: Vec<u32> = (1..=NOT_IP as u32 + 1).collect();
        let words = |program: Vec<libc::sock_filter>| -> Vec<(u16, u8, u8, u32)> {
            (program.iter())
                .map(|op| (op.code, op.jt, op.jf, op.k))
                .collect()
        };
        assert_eq!(words(by_flow(3, &not_ip)), words(by_teid(3)));
        let tcp = ipv4(TCP, 1, (1000, 80), 0);
        let datagrams: Vec<Vec<u8>> = (0..12u32)
            .map(|teid| Packet::g_pdu(0x1000 + teid, tcp.clone()).encode().unwrap())
            .collect();
        let went = steer(3, &by_flow(3, &not_ip[..NOT_IP]), &datagrams);
        assert!(went.iter().all(|socket| *socket >= 1));
    }
}
