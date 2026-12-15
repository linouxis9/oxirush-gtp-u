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

    /// `recvmmsg` into the rooms of `buffer`, once the socket is readable.
    pub(super) async fn read(
        socket: &UdpSocket,
        buffer: &mut [u8],
        received: &mut Vec<(usize, SocketAddr, u8)>,
    ) -> io::Result<()> {
        socket
            .async_io(Interest::READABLE, || {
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
                        socket.as_raw_fd(),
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
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One read takes every datagram that waits, up to `DATAGRAMS`, each
    /// whole with its source, in the order that they came.
    #[tokio::test]
    async fn a_read_takes_the_datagrams_that_wait_in_their_order() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = socket.local_addr().unwrap();
        let sizes = [1, 1400, 9000, 65507, 3];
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
            assert_eq!(datagram, &vec![index as u8; size]);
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
