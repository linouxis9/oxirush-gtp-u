// Reads several datagrams with one system call (`recvmmsg`) on Linux, and one
// at a time elsewhere.

use std::io;
use std::net::SocketAddr;

use tokio::net::UdpSocket;

pub(crate) const DATAGRAMS: usize = 32;
// The largest UDP datagram.
const ROOM: usize = 65536;
// Room for a burst of a few thousand G-PDUs. Linux gives about 200 KiB by
// default.
#[cfg(target_os = "linux")]
pub(crate) const RECEIVE_BUFFER: usize = 8 << 20;

// The datagrams of the last read, with their source and outer ECN field.
pub(crate) struct Batch {
    // `DATAGRAMS` parts of `ROOM` octets. Linux only maps the pages that are
    // written.
    buffer: Box<[u8]>,
    received: Vec<(usize, SocketAddr, u8)>,
}

impl Batch {
    pub(crate) fn new() -> Self {
        Self {
            buffer: vec![0; DATAGRAMS * ROOM].into_boxed_slice(),
            received: Vec::with_capacity(DATAGRAMS),
        }
    }

    // In the order of their arrival.
    pub(crate) fn datagrams(&mut self) -> impl Iterator<Item = (&mut [u8], SocketAddr, u8)> {
        (self.buffer.chunks_mut(ROOM))
            .zip(&self.received)
            .map(|(room, &(size, from, ecn))| (&mut room[..size], from, ecn))
    }

    // Reads without waiting. [`WouldBlock`](io::ErrorKind::WouldBlock) if there
    // is nothing.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn read_now(&mut self, fd: std::os::fd::RawFd) -> io::Result<usize> {
        self.received.clear();
        linux::read_now(fd, &mut self.buffer, &mut self.received)?;
        Ok(self.received.len())
    }

    // As `read`, without waiting.
    pub(crate) fn try_read(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        self.received.clear();
        #[cfg(target_os = "linux")]
        linux::read_now(
            std::os::fd::AsRawFd::as_raw_fd(socket),
            &mut self.buffer,
            &mut self.received,
        )?;
        #[cfg(not(target_os = "linux"))]
        portable::read_now(socket, &mut self.buffer, &mut self.received)?;
        Ok(self.received.len())
    }

    // Waits for at least one datagram.
    pub(crate) async fn read(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        self.received.clear();
        #[cfg(target_os = "linux")]
        linux::read(socket, &mut self.buffer, &mut self.received).await?;
        #[cfg(not(target_os = "linux"))]
        {
            let (size, from) = socket.recv_from(&mut self.buffer[..ROOM]).await?;
            self.received.push((size, from, 0));
        }
        Ok(self.received.len())
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{receive_buffer, waiting};

// The most datagrams that wait in a socket.
#[cfg(not(target_os = "linux"))]
pub(crate) fn waiting(_: &UdpSocket) -> usize {
    32768
}

// For the systems without `recvmmsg`. The tests run it on Linux too.
#[cfg(any(not(target_os = "linux"), test))]
mod portable {
    use super::ROOM;
    use std::io;
    use std::net::SocketAddr;
    use tokio::net::UdpSocket;

    // Reads without waiting. [`WouldBlock`](io::ErrorKind::WouldBlock) if there
    // is nothing.
    //
    // tokio's `try_recv_from` is no such read: until the runtime polls its
    // driver, it fails with `WouldBlock` although datagrams wait. This reads a
    // duplicate of the socket instead. tokio does not see these reads, so its
    // next read of the empty socket waits for a datagram as before.
    pub(super) fn read_now(
        socket: &UdpSocket,
        buffer: &mut [u8],
        received: &mut Vec<(usize, SocketAddr, u8)>,
    ) -> io::Result<()> {
        #[cfg(unix)]
        let duplicate = std::os::fd::AsFd::as_fd(socket).try_clone_to_owned()?;
        #[cfg(windows)]
        let duplicate = std::os::windows::io::AsSocket::as_socket(socket).try_clone_to_owned()?;
        let socket = std::net::UdpSocket::from(duplicate);
        // Windows does not document that a duplicate has the mode of its socket.
        socket.set_nonblocking(true)?;
        for room in buffer.chunks_mut(ROOM) {
            match socket.recv_from(room) {
                Ok((size, from)) => received.push((size, from, 0)),
                Err(error) if received.is_empty() => return Err(error),
                // The socket is empty, or the next read finds the error again.
                // Windows reports the ICMP error of an earlier datagram once,
                // and the endpoint skips it.
                Err(_) => break,
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux {
    use super::{DATAGRAMS, ROOM};
    use crate::datagram::ecn::{Control, address, ecn};
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::SocketAddr;
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    // Asks for `RECEIVE_BUFFER` octets. Without `CAP_NET_ADMIN`, Linux limits
    // it to `net.core.rmem_max`. Returns the size that Linux reports, which is
    // twice the size asked for.
    pub(crate) fn receive_buffer(socket: &impl AsRawFd) -> io::Result<usize> {
        let fd = socket.as_raw_fd();
        let size = super::RECEIVE_BUFFER as libc::c_int;
        let set = |name| {
            // SAFETY: an int and its length.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    name,
                    (&raw const size).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            }
        };
        if set(libc::SO_RCVBUFFORCE) != 0 && set(libc::SO_RCVBUF) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut got: libc::c_int = 0;
        let mut length = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: an int and its length, which the call writes.
        let status = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw mut got).cast(),
                &raw mut length,
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(got as usize)
    }

    // The most datagrams that can wait in the socket now, by the memory that
    // Linux accounts for them.
    pub(crate) fn waiting(socket: &impl AsRawFd) -> usize {
        // Linux accounts more than this for an empty datagram.
        const SMALLEST: usize = 512;
        // The first is `SK_MEMINFO_RMEM_ALLOC`.
        let mut memory = [0u32; 9];
        let mut length = size_of::<[u32; 9]>() as libc::socklen_t;
        // SAFETY: an array and its length, which the call writes.
        let status = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MEMINFO,
                memory.as_mut_ptr().cast(),
                &raw mut length,
            )
        };
        let octets = match status {
            0 => memory[0] as usize,
            _ => 2 * super::RECEIVE_BUFFER,
        };
        octets.div_ceil(SMALLEST)
    }

    pub(super) async fn read(
        socket: &UdpSocket,
        buffer: &mut [u8],
        received: &mut Vec<(usize, SocketAddr, u8)>,
    ) -> io::Result<()> {
        once_readable(socket, || {
            read_now(socket.as_raw_fd(), buffer, received)?;
            Ok(received.len())
        })
        .await
    }

    // Calls `read` once the socket is readable.
    //
    // A read of fewer than `DATAGRAMS` has emptied the socket. Returning
    // `WouldBlock` to tokio then saves a read that finds nothing. tokio only
    // clears the readiness from before the call, so a datagram that arrives
    // meanwhile still wakes it.
    //
    // This relies on a socket without errors of its own: not connected, and
    // without `IP_RECVERR`. Otherwise, `recvmmsg` could stop early at an error,
    // and this would wait although datagrams are left.
    pub(super) async fn once_readable(
        socket: &UdpSocket,
        mut read: impl FnMut() -> io::Result<usize>,
    ) -> io::Result<()> {
        // As tokio's own reads do, so that a flood does not starve other tasks.
        tokio::task::consume_budget().await;
        let mut count = 0;
        loop {
            socket.readable().await?;
            let done = socket.try_io(Interest::READABLE, || {
                count = read()?;
                if count < DATAGRAMS {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Ok(())
            });
            match done {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if count > 0 {
                        return Ok(());
                    }
                }
                done => return done,
            }
        }
    }

    // Reads without waiting. [`WouldBlock`](io::ErrorKind::WouldBlock) if there
    // is nothing.
    pub(super) fn read_now(
        fd: std::os::fd::RawFd,
        buffer: &mut [u8],
        received: &mut Vec<(usize, SocketAddr, u8)>,
    ) -> io::Result<()> {
        // SAFETY: plain data, for which all zeros is valid.
        let mut names: [libc::sockaddr_storage; DATAGRAMS] = unsafe { zeroed() };
        let mut controls: [Control; DATAGRAMS] = [[0; 4]; DATAGRAMS];
        // SAFETY: as above.
        let mut messages: [libc::mmsghdr; DATAGRAMS] = unsafe { zeroed() };
        // SAFETY: as above.
        let mut parts: [libc::iovec; DATAGRAMS] = unsafe { zeroed() };
        for (index, room) in buffer.chunks_mut(ROOM).enumerate() {
            parts[index] = libc::iovec {
                iov_base: room.as_mut_ptr().cast(),
                iov_len: room.len(),
            };
            let header = &mut messages[index].msg_hdr;
            header.msg_name = (&raw mut names[index]).cast();
            header.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            header.msg_iov = &raw mut parts[index];
            header.msg_iovlen = 1;
            header.msg_control = controls[index].as_mut_ptr().cast();
            header.msg_controllen = size_of::<Control>() as _;
        }
        // SAFETY: the messages point to buffers that outlive the call.
        let count = unsafe {
            libc::recvmmsg(
                fd,
                messages.as_mut_ptr(),
                DATAGRAMS as libc::c_uint,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        for (index, message) in messages.iter().enumerate().take(count as usize) {
            let from = address(&names[index])?;
            received.push((message.msg_len as usize, from, ecn(&message.msg_hdr)));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Limited by `net.core.rmem_max` without `CAP_NET_ADMIN`.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_socket_gets_a_large_receive_buffer() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let default = linux::receive_buffer(&UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let got = receive_buffer(&socket).unwrap();
        let most: usize = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // Linux doubles what it is given.
        assert!(
            got >= 2 * RECEIVE_BUFFER.min(most),
            "{got}, rmem_max {most}"
        );
        assert!(got >= default.unwrap());
    }

    // Also an empty datagram.
    #[tokio::test]
    async fn a_read_takes_the_datagrams_that_wait_in_their_order() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = socket.local_addr().unwrap();
        // macOS limits a datagram on loopback to 9,216 octets
        // (net.inet.udp.maxdgram).
        let sizes: &[usize] = if cfg!(target_os = "linux") {
            &[1, 1400, 0, 9000, 65507, 3]
        } else {
            &[1, 1400, 0, 9000, 3]
        };
        for (index, size) in sizes.iter().enumerate() {
            peer.send_to(&vec![index as u8; *size], to).await.unwrap();
        }
        let mut batch = Batch::new();
        let mut got = Vec::new();
        while got.len() < sizes.len() {
            let count = batch.read(&socket).await.unwrap();
            assert!(count >= 1);
            for (datagram, from, ecn) in batch.datagrams() {
                assert_eq!((from, ecn), (peer.local_addr().unwrap(), 0));
                got.push(datagram.to_vec());
            }
        }
        for (index, (datagram, size)) in got.iter().zip(sizes).enumerate() {
            assert_eq!(datagram, &vec![index as u8; *size]);
        }
        #[cfg(target_os = "linux")]
        {
            // All that waits comes in one read.
            for index in 0..DATAGRAMS + 3 {
                peer.send_to(&[index as u8], to).await.unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let readable = || socket.try_io(tokio::io::Interest::READABLE, || Ok(()));
            assert_eq!(batch.read(&socket).await.unwrap(), DATAGRAMS);
            assert!(readable().is_ok(), "the socket has more");
            let first: Vec<u8> = batch
                .datagrams()
                .map(|(datagram, _, _)| datagram[0])
                .collect();
            assert_eq!(first, (0..DATAGRAMS as u8).collect::<Vec<_>>());
            assert_eq!(batch.read(&socket).await.unwrap(), 3);
            // The next read waits, without a system call that finds nothing.
            assert!(readable().is_err(), "the read emptied the socket");
        }
    }

    // tokio only learns of the datagrams when its runtime polls the driver.
    // Afterwards, a read that waits must still get the next datagram.
    #[tokio::test]
    async fn a_read_without_waiting_does_not_depend_on_the_runtime() {
        use std::time::Duration;
        type Read = fn(&mut Batch, &UdpSocket) -> io::Result<usize>;
        let portable: Read = |batch, socket| {
            batch.received.clear();
            portable::read_now(socket, &mut batch.buffer, &mut batch.received)?;
            Ok(batch.received.len())
        };
        // macOS and Windows may deliver a datagram on loopback after the send.
        let arrival = Duration::from_millis(100);
        for (read, polled) in [
            (Batch::try_read as Read, false),
            (Batch::try_read, true),
            (portable, false),
            (portable, true),
        ] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let (from, to) = (peer.local_addr().unwrap(), socket.local_addr().unwrap());
            let mut batch = Batch::new();
            let nothing = |batch: &mut Batch| {
                let error = read(batch, &socket).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            };
            nothing(&mut batch);
            for index in 0..DATAGRAMS + 3 {
                peer.send_to(&[index as u8], to).unwrap();
            }
            match polled {
                true => tokio::time::sleep(arrival).await,
                // Blocks the runtime
                false => std::thread::sleep(arrival),
            }
            let mut index = 0;
            for count in [DATAGRAMS, 3] {
                assert_eq!(read(&mut batch, &socket).unwrap(), count);
                for (datagram, source, ecn) in batch.datagrams() {
                    assert_eq!((&*datagram, source, ecn), (&[index][..], from, 0));
                    index += 1;
                }
            }
            nothing(&mut batch);
            let later = async {
                tokio::time::sleep(arrival).await;
                peer.send_to(b"next", to).unwrap();
            };
            let next = tokio::time::timeout(Duration::from_secs(5), batch.read(&socket));
            let (next, ()) = tokio::join!(next, later);
            assert_eq!(next.expect("the datagram is read").unwrap(), 1);
            assert_eq!(batch.datagrams().next().unwrap().0, b"next");
        }
    }

    // The datagram comes before tokio learns that the socket is empty.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_datagram_that_comes_as_a_read_ends_is_read_next() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let to = socket.local_addr().unwrap();
        let mut datagram = [0; 1];
        peer.send_to(&[1], to).unwrap();
        let read = linux::once_readable(&socket, || {
            let (size, _) = socket.try_recv_from(&mut datagram)?;
            peer.send_to(&[2], to).unwrap();
            // The runtime's other thread learns that the socket is readable.
            std::thread::sleep(std::time::Duration::from_millis(100));
            Ok(size)
        });
        read.await.unwrap();
        assert_eq!(datagram, [1]);
        let mut batch = Batch::new();
        let next = tokio::time::timeout(std::time::Duration::from_secs(5), batch.read(&socket));
        assert_eq!(next.await.expect("the datagram is read").unwrap(), 1);
        assert_eq!(batch.datagrams().next().unwrap().0, [2]);
    }
}
