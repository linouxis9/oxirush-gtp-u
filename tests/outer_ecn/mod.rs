//! The outer ECN field of the G-PDUs that a test's socket sends and
//! receives.

#![allow(dead_code)]

use std::io;
use std::os::fd::AsRawFd;

use tokio::io::Interest;
use tokio::net::UdpSocket;

/// Set IPv4 option `name` of `socket` to `value`: `IP_TOS` marks what it
/// sends, `IP_RECVTOS` has it read the TOS octet of what it receives.
pub fn option(socket: &UdpSocket, name: libc::c_int, value: libc::c_int) {
    // SAFETY: an int and its length.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            name,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
}

/// An IPv4 packet of ECN field `ecn`, with its header checksum.
pub fn ipv4(ecn: u8) -> Vec<u8> {
    let mut packet = vec![0x45, 0xb8 | ecn, 0, 20, 0, 0, 0, 0, 64, 59, 0, 0];
    packet.extend_from_slice(&[203, 0, 113, 9, 198, 18, 0, 2]);
    let sum = (packet.chunks(2))
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet
}

/// The next datagram of `socket`, which has `IP_RECVTOS`, with the ECN
/// field of its TOS octet.
pub async fn receive(socket: &UdpSocket) -> (Vec<u8>, u8) {
    let mut buffer = vec![0u8; 65535];
    loop {
        socket.readable().await.unwrap();
        let read = socket.try_io(Interest::READABLE, || {
            let mut control = [0u64; 8];
            let mut part = libc::iovec {
                iov_base: buffer.as_mut_ptr().cast(),
                iov_len: buffer.len(),
            };
            // SAFETY: plain data, for which all zeros is valid.
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            message.msg_iov = &raw mut part;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = size_of_val(&control);
            // SAFETY: the message points to buffers that outlive the call.
            let size = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, 0) };
            if size < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the control message that recvmsg wrote: one octet.
            let tos = unsafe { *libc::CMSG_DATA(libc::CMSG_FIRSTHDR(&raw const message)) };
            Ok((size as usize, tos))
        });
        match read {
            Ok((size, tos)) => return (buffer[..size].to_vec(), tos & 0b11),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => panic!("{error}"),
        }
    }
}
