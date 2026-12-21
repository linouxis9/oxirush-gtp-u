//! The sockets of one address that share its datagrams (`SO_REUSEPORT`):
//! an endpoint's own, and those of the threads of a
//! [`DataPath`](crate::data_path::DataPath), with the program that picks
//! the socket of each datagram.

use std::io;
use std::mem::size_of;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::Payload;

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

/// The network namespace of `socket`. It needs `CAP_NET_ADMIN` there.
fn namespace(socket: &impl AsRawFd) -> io::Result<std::fs::File> {
    // SAFETY: a call without an argument, whose descriptor is checked.
    let fd = unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGSKNS as _) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor, which nothing else owns.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Run `make` in the network namespace of `socket`: on this thread where it
/// is in that namespace, else on a thread that enters it, for which the
/// process needs `CAP_SYS_ADMIN`.
pub(crate) fn beside<T: Send>(
    socket: &(impl AsRawFd + Sync),
    make: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: a call that makes a descriptor, which is checked.
    let here = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if here < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor, which nothing else owns.
    let here = unsafe { OwnedFd::from_raw_fd(here) };
    // Without CAP_NET_ADMIN, the thread's namespace is not known. Such a
    // process makes no TUN, in this namespace or another.
    let Ok(here) = namespace(&here) else {
        return make();
    };
    let home = namespace(socket).map_err(|error| {
        let what = format!("find the network namespace of the endpoint: {error}");
        io::Error::new(error.kind(), what)
    })?;
    let id = |namespace: &std::fs::File| {
        (namespace.metadata()).map(|metadata| (metadata.dev(), metadata.ino()))
    };
    if id(&here)? == id(&home)? {
        return make();
    }
    let entered = move || {
        // SAFETY: a descriptor of a network namespace, for this thread
        // alone.
        if unsafe { libc::setns(home.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "enter the network namespace that the endpoint was bound in: {error} (it \
                     needs CAP_SYS_ADMIN, or the first attach_tun in that namespace)"
                ),
            ));
        }
        make()
    };
    std::thread::scope(|scope| scope.spawn(entered).join()).unwrap_or_else(|_| {
        Err(io::Error::other(
            "the thread that enters a namespace failed",
        ))
    })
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
/// G-PDU of a tunnel of IP or of Ethernet, which goes by its packet's flow
/// to socket 1 + a hash of the flow modulo `threads`: a TCP segment or a
/// UDP datagram by its addresses and ports, and any other packet, a
/// fragment included, by its addresses alone, as Linux picks the queue of
/// a TUN or a TAP that a packet goes out of. A UDP flow whose datagrams are
/// fragments in part, or in IPv6 have an extension header in part, may then
/// go to two sockets, as it goes to two queues of a TUN. The hash folds the
/// high half of its key into the low one before it multiplies, so that the
/// modulo reads every bit of the addresses and ports. The packet of a frame
/// follows its Ethernet header, or its header and one VLAN tag, and the
/// frame must hold its packet's addresses and ports. A G-PDU stays with its
/// TEID where it carries a sequence number (the S flag), where its header
/// is not of 8 octets, of 12, or of 12 and one extension header of 4, where
/// its packet is not IPv4 without options or IPv6 with the length of what
/// follows the header (or less in a frame, which may be padded), where its
/// frame carries no such packet, and where its tunnel is Unstructured.
/// `not_ip` gives the tunnels of Ethernet and the Unstructured ones.
pub(crate) fn by_flow(threads: u32, not_ip: &[(u32, Payload)]) -> Vec<libc::sock_filter> {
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
    for (teid, payload) in not_ip {
        let to = match payload {
            Payload::Ethernet => ("ethernet", 0),
            _ => ("by teid", 0),
        };
        ops.push(Jeq(*teid, to, ("next", 0)));
    }
    ops.extend([
        Ja(("packet flags", 0)),
        Label(("ethernet", 0)),
        Ja(("frame flags", 0)),
    ]);
    ops.extend(flags(0));
    ops.extend(flags(FRAME));
    for at in [8, 12, 16] {
        ops.extend(frame(at));
    }
    for at in [8, 12, 16, 22, 26, 30, 34] {
        ops.extend(packet(at));
    }
    ops.extend([
        // A ^= A >> 16, so that the high half counts in every bit that the
        // modulo keeps: the far end's ports, which Linux's connect()
        // draws even, and the high bits of the addresses.
        Label(("hash", 0)),
        Tax,
        Alu(libc::BPF_RSH, 16),
        XorX,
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

/// The base of the labels of the flags of a G-PDU of Ethernet.
const FRAME: u32 = 1;

/// The instructions that read the flags of a G-PDU, S, then E or PN, and go
/// to its packet (`base` 0) or its frame (`base` [`FRAME`]) behind a
/// header of 8 octets, of 12, or of 12 and one extension header of 4, or to
/// `teid`.
fn flags(base: u32) -> Vec<Op> {
    use Op::*;
    let (name, to) = match base {
        0 => ("packet flags", ""),
        _ => ("frame flags", "frame"),
    };
    vec![
        Label((name, 0)),
        Load(libc::BPF_B, 0),
        Jset(0x02, ("by teid", base), ("next", 0)),
        Jset(0x05, ("next", 0), ("at 8", base)),
        Jset(0x04, ("next", 0), ("at 12", base)),
        // The next extension header type, then one header of 4 octets.
        Load(libc::BPF_B, 11),
        Jeq(0, ("at 12", base), ("next", 0)),
        Load(libc::BPF_B, 12),
        Jeq(1, ("next", 0), ("by teid", base)),
        Load(libc::BPF_B, 15),
        Jeq(0, ("at 16", base), ("by teid", base)),
        Label(("by teid", base)),
        Ja(("teid", 0)),
        Label(("at 8", base)),
        Ja((to, 8)),
        Label(("at 12", base)),
        Ja((to, 12)),
        Label(("at 16", base)),
        Ja((to, 16)),
    ]
}

/// The instructions that go to the packet of the frame at `at` of a G-PDU,
/// behind its Ethernet header or its header and one VLAN tag, or to `teid`
/// where its EtherType is not IPv4's or IPv6's, or where the datagram ends
/// before what [`packet`] reads of an IPv4 or an IPv6 packet: a frame may
/// claim an IP length shorter than itself, and a read past the datagram
/// would give it to the first socket.
fn frame(at: u32) -> Vec<Op> {
    use Op::*;
    let label = |name: &'static str| (name, at);
    // The packet at `packet` of the IP version of `version`, where the
    // datagram is long enough for its ports.
    let ip = |version: &'static str, packet: u32, ports: u32| {
        [
            Label(label(version)),
            Length,
            Jge(packet + ports + 4, ("next", 0), label("other frame")),
            Ja(("", packet)),
        ]
    };
    let mut ops = vec![
        Label(label("frame")),
        Load(libc::BPF_H, at + 12),
        Jeq(0x8100, ("next", 0), label("untagged")),
        Load(libc::BPF_H, at + 16),
        Jeq(0x0800, label("tagged 4"), ("next", 0)),
        Jeq(0x86dd, label("tagged 6"), label("other frame")),
        Label(label("untagged")),
        Jeq(0x0800, label("untagged 4"), ("next", 0)),
        Jeq(0x86dd, label("untagged 6"), label("other frame")),
    ];
    ops.extend(ip("tagged 4", at + 18, 20));
    ops.extend(ip("tagged 6", at + 18, 40));
    ops.extend(ip("untagged 4", at + 14, 20));
    ops.extend(ip("untagged 6", at + 14, 40));
    ops.extend([Label(label("other frame")), Ja(("teid", 0))]);
    ops
}

/// The instructions that hash the packet at `at` of a G-PDU, or go to
/// `teid` where it is not plain IP. The packet of a frame, past offset 16,
/// may be followed by the frame's padding.
fn packet(at: u32) -> Vec<Op> {
    use Op::*;
    let label = |name: &'static str| (name, at);
    // Whether the length of what follows the header, in A, is that of the
    // rest of the datagram, in X; or no more, in a frame.
    let whole = |yes: &'static str| match at {
        0..=16 => JeqX(label(yes), label("not ip")),
        _ => JgtX(label("not ip"), label(yes)),
    };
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
        whole("whole"),
        Label(label("whole")),
        // A fragment, or other than TCP and UDP: by its addresses.
        Load(libc::BPF_H, at + 6),
        Jset(0x3fff, label("addresses"), ("next", 0)),
        Load(libc::BPF_B, at + 9),
        Jeq(6, label("ports"), ("next", 0)),
        Jeq(17, ("next", 0), label("addresses")),
        Label(label("ports")),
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
        whole("whole6"),
        Label(label("whole6")),
        // An extension header, a fragment's included, or other than TCP
        // and UDP: by its addresses.
        Load(libc::BPF_B, at + 6),
        Jeq(6, label("ports6"), ("next", 0)),
        Jeq(17, ("next", 0), label("addresses6")),
        Label(label("ports6")),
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
    /// To the first label where A is the immediate or more.
    Jge(u32, L, L),
    JeqX(L, L),
    JgtX(L, L),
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
            Op::Jge(k, yes, no) => op(jump | libc::BPF_JGE, short(yes), short(no), k),
            Op::JeqX(yes, no) => op(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_X,
                short(yes),
                short(no),
                0,
            ),
            Op::JgtX(yes, no) => op(
                libc::BPF_JMP | libc::BPF_JGT | libc::BPF_X,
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
    /// by the flows of the tunnels of IP and of Ethernet: `not_ip` gives
    /// the tunnels of Ethernet and the Unstructured ones.
    pub(crate) fn start(
        &self,
        socket: &impl AsRawFd,
        threads: u32,
        not_ip: impl FnOnce() -> Vec<(u32, Payload)>,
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
        not_ip: impl FnOnce() -> Vec<(u32, Payload)>,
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
                let g_pdu = Packet::decode(&receive(socket).unwrap())
                    .unwrap()
                    .into_owned();
                assert_eq!((g_pdu.teid, &g_pdu.payload[..]), (teid, &[index; 20][..]));
            }
            // The End Marker after the G-PDUs of its tunnel, on their socket.
            let end_marker = Packet::decode(&receive(socket).unwrap())
                .unwrap()
                .into_owned();
            assert_eq!(
                (end_marker.message_type, end_marker.teid),
                (crate::MessageType::END_MARKER, teid)
            );
            assert_eq!(receive(socket).unwrap(), tunnel_status(teid));
        }
        assert!(members.iter().all(|socket| receive(socket).is_none()));
        let echo = Packet::decode(&receive(&first).unwrap())
            .unwrap()
            .into_owned();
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
        let source = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host);
        ipv6_from(source, next, ports)
    }

    /// An IPv6 packet of next header `next` from `source` with ports
    /// `ports`.
    fn ipv6_from(source: std::net::Ipv6Addr, next: u8, ports: (u16, u16)) -> Vec<u8> {
        let mut packet = vec![0x60, 0, 0, 0, 0, 40, next, 64];
        packet.extend_from_slice(&source.octets());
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
    /// a TCP connection or a UDP flow by its addresses and ports, and the
    /// others, fragments included, by their addresses alone; the flows of
    /// one tunnel go to several members.
    #[test]
    fn a_g_pdu_of_ip_goes_by_its_packets_flow() {
        let program = by_flow(
            4,
            &[(0x0100_0007, Payload::Ethernet), (3, Payload::Unstructured)],
        );
        for protocol in [TCP, UDP] {
            let flows: Vec<Vec<Vec<u8>>> = (0..32u16)
                .flat_map(|port| {
                    [
                        shapes(7, &ipv4(protocol, 1, (1000 + port, 80), 0)).to_vec(),
                        shapes(7, &ipv6(protocol, 1, (1000 + port, 80))).to_vec(),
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
            assert!(used.len() >= 3, "{protocol}: {used:?}");
        }
        // One member for every fragment and every packet other than TCP and
        // UDP of an address pair, whatever its ports.
        for host in 1..9 {
            let mut packets = Vec::new();
            for port in 0..8u16 {
                // A fragment: MF set, then an offset.
                packets.push(ipv4(UDP, host, (1000 + port, 53), 0x2000));
                packets.push(ipv4(UDP, host, (0, 0), 0x0010));
                packets.push(ipv4(TCP, host, (1000 + port, 80), 0x2000));
                packets.push(ipv4(1, host, (0x0800, 0), 0));
                packets.push(ipv4(132, host, (1000 + port, 38412), 0));
                packets.push(ipv6(44, host.into(), (1000 + port, 53)));
                packets.push(ipv6(58, host.into(), (0x8000, 0)));
                packets.push(ipv6(132, host.into(), (1000 + port, 38412)));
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

    /// Every fragment of one UDP datagram goes to one member, the first
    /// with its ports and the others without; two flows of one address pair
    /// can go to two members, so that a reorder is possible between a
    /// datagram that came in fragments and one that came whole.
    #[test]
    fn the_fragments_of_a_datagram_keep_to_one_member() {
        let program = by_flow(4, &[]);
        for host in 1..9 {
            let pieces = [
                // MF set; then an offset, with MF; then the last.
                ipv4(UDP, host, (5000, 53), 0x2000),
                ipv4(UDP, host, (0x5a5a, 0x5a5a), 0x2000 | 185),
                ipv4(UDP, host, (0xa5a5, 0xa5a5), 370),
            ];
            let went: Vec<usize> = pieces
                .iter()
                .flat_map(|piece| steer(4, &program, &shapes(7, piece)))
                .collect();
            assert!(went.iter().all(|socket| *socket == went[0]), "{went:?}");
        }
        let flows: Vec<usize> = (0..16u16)
            .flat_map(|port| {
                steer(
                    4,
                    &program,
                    &[Packet::g_pdu(7, ipv4(UDP, 1, (5000 + port, 53), 0))
                        .encode()
                        .unwrap()],
                )
            })
            .collect();
        assert!(flows.iter().any(|socket| *socket != flows[0]), "{flows:?}");
    }

    /// A G-PDU stays with its TEID where its tunnel is Unstructured, where
    /// it has a sequence number, where its header is of another shape, and
    /// where its packet is not plain IP; so do the End Marker and the
    /// Tunnel Status, and every other message goes to the first socket.
    #[test]
    fn what_is_not_a_g_pdu_of_plain_ip_keeps_to_its_teid() {
        let tcp = ipv4(TCP, 1, (1000, 80), 0);
        let mut datagrams = Vec::new();
        for teid in [7u32, 8, 9, 10] {
            // The Unstructured tunnel.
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
        let not_ip: Vec<(u32, Payload)> = [7u32, 8, 9, 10]
            .iter()
            .map(|teid| (0x0100_0000 + teid, Payload::Unstructured))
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

    /// The frame of `packet`, with a VLAN tag or without, padded to 60
    /// octets.
    fn frame(packet: &[u8], tagged: bool) -> Vec<u8> {
        let mut frame = [[0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]].concat();
        if tagged {
            frame.extend_from_slice(&[0x81, 0, 0, 100]);
        }
        let ethertype: u16 = match packet[0] >> 4 {
            4 => 0x0800,
            _ => 0x86dd,
        };
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(packet);
        frame.resize(frame.len().max(60), 0);
        frame
    }

    /// The frames of a tunnel of Ethernet go by the flow of their packet,
    /// with a VLAN tag or without, padded or not; a frame of another
    /// EtherType, or whose packet is longer than the frame, keeps to the
    /// TEID.
    #[test]
    fn a_g_pdu_of_ethernet_goes_by_its_packets_flow() {
        let ethernet = 0x0100_0007;
        let program = by_flow(
            4,
            &[(3, Payload::Unstructured), (ethernet, Payload::Ethernet)],
        );
        for tagged in [false, true] {
            let mut used = std::collections::BTreeSet::new();
            for port in 0..32u16 {
                // A segment, and a TCP header alone, which the frame pads.
                let mut short = ipv4(TCP, 1, (1000 + port, 80), 0);
                short.truncate(40);
                short[2..4].copy_from_slice(&40u16.to_be_bytes());
                let packets = [
                    ipv4(TCP, 1, (1000 + port, 80), 0),
                    short,
                    ipv6(UDP, 1, (1000 + port, 53)),
                ];
                for packet in packets {
                    let went = steer(4, &program, &shapes(ethernet, &frame(&packet, tagged)));
                    let flow = steer(4, &program, &shapes(7, &packet));
                    assert!(went.iter().all(|socket| *socket == went[0]), "{went:?}");
                    assert!(went[0] >= 1, "{went:?}");
                    // The flow of its packet, as in a tunnel of IP.
                    assert_eq!(went[0], flow[0], "port {port}");
                    used.insert(went[0]);
                }
            }
            assert!(used.len() >= 3, "{used:?}");
        }
        // ARP, a frame of two tags, and a packet longer than its frame.
        let mut arp = frame(&ipv4(TCP, 1, (1000, 80), 0), false);
        arp[12..14].copy_from_slice(&[0x08, 0x06]);
        let mut two = frame(&ipv4(TCP, 1, (1000, 80), 0), true);
        two.splice(16..16, [0x81, 0, 0, 200]);
        let mut longer = frame(&ipv4(TCP, 1, (1000, 80), 0), false);
        longer[16..18].copy_from_slice(&200u16.to_be_bytes());
        for other in [arp, two, longer] {
            let went = steer(4, &program, &shapes(ethernet, &other));
            assert_eq!(went, [1 + ethernet as usize % 4; 3]);
        }
    }

    /// A frame that ends before the addresses and the ports of its IPv4 or
    /// IPv6 packet keeps to its TEID, whatever IP length it claims.
    #[test]
    fn a_frame_cut_inside_its_packet_keeps_to_its_teid() {
        let ethernet = 0x0100_0007;
        let program = by_flow(4, &[(ethernet, Payload::Ethernet)]);
        let header = [[0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]].concat();
        // An IPv6 frame cut at 40 octets.
        let mut cut = [&header[..], &[0x86, 0xdd], &ipv6(UDP, 1, (1000, 53))].concat();
        cut.truncate(40);
        // An IPv6 header alone, of a payload of none and next header TCP.
        let mut alone = ipv6(TCP, 1, (1000, 80));
        alone.truncate(40);
        alone[4..6].fill(0);
        let alone = [&header[..], &[0x86, 0xdd], &alone].concat();
        // An IPv4 header alone, of a total length of 20 and protocol UDP.
        let mut short = ipv4(UDP, 1, (1000, 53), 0);
        short.truncate(20);
        short[2..4].copy_from_slice(&20u16.to_be_bytes());
        let short = [&header[..], &[0x08, 0x00], &short].concat();
        // The same, behind a VLAN tag.
        let tag = |frame: &[u8]| {
            let mut tagged = frame.to_vec();
            tagged.splice(12..12, [0x81, 0, 0, 100]);
            tagged
        };
        for frame in [
            cut.clone(),
            alone.clone(),
            short.clone(),
            tag(&cut),
            tag(&alone),
            tag(&short),
        ] {
            let went = steer(4, &program, &shapes(ethernet, &frame));
            assert_eq!(went, [1 + ethernet as usize % 4; 3], "{frame:02x?}");
        }
    }

    /// How many of `threads` members the flows of `packets` use, and the
    /// most that one member takes.
    fn spread(threads: u32, packets: &[Vec<u8>]) -> (usize, usize) {
        let datagrams: Vec<Vec<u8>> = (packets.iter())
            .map(|packet| Packet::g_pdu(7, packet.clone()).encode().unwrap())
            .collect();
        let mut counts = std::collections::BTreeMap::new();
        for socket in steer(threads, &by_flow(threads, &[]), &datagrams) {
            *counts.entry(socket).or_insert(0) += 1;
        }
        assert!(!counts.contains_key(&0), "{counts:?}");
        (counts.len(), counts.values().copied().max().unwrap())
    }

    /// The hash reads every bit of the addresses and ports: the downlink of
    /// connections to a UE that serves, whose far ends Linux's connect()
    /// gives even ports, and UEs whose addresses differ in high bits alone,
    /// use every member.
    #[test]
    fn the_flows_of_even_ports_and_of_high_address_bits_use_every_member() {
        for threads in [4, 6, 8] {
            let flows: Vec<Vec<u8>> = (0..32u16)
                .map(|index| ipv4(TCP, 1, (40000 + 2 * index, 8080), 0))
                .collect();
            let (used, most) = spread(threads, &flows);
            assert_eq!(used, threads as usize, "{threads} threads");
            assert!(most <= 2 * 32 / threads as usize + 1, "{threads}: {most}");
        }
        let ues: Vec<Vec<u8>> = (0..1000u16)
            .map(|index| {
                let source = std::net::Ipv6Addr::new(0x2001, 0xdb8, index * 8, 0, 0, 0, 0, 1);
                ipv6_from(source, UDP, (5000, 53))
            })
            .collect();
        let (used, most) = spread(8, &ues);
        assert_eq!(used, 8);
        assert!(most <= 2 * 1000 / 8, "{most}");
    }

    /// Past `NOT_IP` tunnels that are not of IP, every tunnel keeps to its
    /// TEID; up to it, Linux takes the program.
    #[test]
    fn many_tunnels_not_of_ip_keep_every_tunnel_to_its_teid() {
        let not_ip: Vec<(u32, Payload)> = (1..=NOT_IP as u32 + 1)
            .map(|teid| (teid, Payload::Ethernet))
            .collect();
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
