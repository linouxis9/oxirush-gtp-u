//! The datagrams that one read of a socket takes: `recvmmsg` on Linux, so
//! that a burst costs a system call for many datagrams, and one datagram a
//! read elsewhere.

use std::io;
use std::net::SocketAddr;

use tokio::net::UdpSocket;

/// Datagrams one read takes at most.
pub(crate) const DATAGRAMS: usize = 32;
/// The room of each: the largest UDP datagram.
const ROOM: usize = 65536;
/// The receive buffer that a socket asks Linux for: a burst of a few
/// thousand G-PDUs, which Linux's default of about 200 KiB drops.
pub(crate) const RECEIVE_BUFFER: usize = 8 << 20;

/// The datagrams of the last read: each with its source and its outer ECN
/// field.
pub(crate) struct Batch {
    /// `DATAGRAMS` rooms of `ROOM` octets. Linux maps a page of it only once
    /// a datagram is written there.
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

    /// The datagrams of the last read, in the order that they came.
    pub(crate) fn datagrams(&mut self) -> impl Iterator<Item = (&mut [u8], SocketAddr, u8)> {
        (self.buffer.chunks_mut(ROOM))
            .zip(&self.received)
            .map(|(room, &(size, from, ecn))| (&mut room[..size], from, ecn))
    }

    /// Read what socket `fd` has now, without waiting:
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) for nothing.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn read_now(&mut self, fd: std::os::fd::RawFd) -> io::Result<usize> {
        self.received.clear();
        linux::read_now(fd, &mut self.buffer, &mut self.received)?;
        Ok(self.received.len())
    }

    /// Read what the socket has, at least one datagram.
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
pub(crate) use linux::receive_buffer;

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

    /// Give `socket` a receive buffer of `RECEIVE_BUFFER` octets: past
    /// `net.core.rmem_max` where the process may (`CAP_NET_ADMIN`), else up
    /// to it. Returns the size that Linux gave, which it doubles for its own
    /// accounting.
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

    /// `recvmmsg` into the rooms of `buffer`, once the socket is readable.
    pub(super) async fn read(
        socket: &UdpSocket,
        buffer: &mut [u8],
        received: &mut Vec<(usize, SocketAddr, u8)>,
    ) -> io::Result<()> {
        socket
            .async_io(Interest::READABLE, || {
                read_now(socket.as_raw_fd(), buffer, received)
            })
            .await
    }

    /// `recvmmsg` into the rooms of `buffer` what descriptor `fd` has now:
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) for nothing.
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
            header.msg_controllen = size_of::<Control>();
        }
        // SAFETY: the messages point to buffers that outlive the call.
        let count = unsafe {
            libc::recvmmsg(
                fd,
                messages.as_mut_ptr(),
                DATAGRAMS as libc::c_uint,
                libc::MSG_DONTWAIT,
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

    /// A socket gets the receive buffer that it asks for, or as much of it
    /// as `net.core.rmem_max` allows a process without `CAP_NET_ADMIN`.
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

    /// One read takes every datagram that waits, up to `DATAGRAMS`, an empty
    /// one too, each whole with its source, in the order that they came.
    #[tokio::test]
    async fn a_read_takes_the_datagrams_that_wait_in_their_order() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = socket.local_addr().unwrap();
        // macOS takes a datagram of 9,216 octets at most on the loopback
        // interface (net.inet.udp.maxdgram); Linux takes the largest, which
        // a G-PDU may be.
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
            assert_eq!(batch.read(&socket).await.unwrap(), DATAGRAMS);
            let first: Vec<u8> = batch
                .datagrams()
                .map(|(datagram, _, _)| datagram[0])
                .collect();
            assert_eq!(first, (0..DATAGRAMS as u8).collect::<Vec<_>>());
            assert_eq!(batch.read(&socket).await.unwrap(), 3);
        }
    }
}
