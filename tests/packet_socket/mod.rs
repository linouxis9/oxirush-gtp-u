//! Packet sockets that keep the frames of an interface and send frames out
//! of one.

#![allow(dead_code)]

use std::ffi::{CStr, CString};
use std::io;

/// Wait until `done`, for ten seconds at most: the assertion that follows then
/// says what is wrong. A busy machine makes a fixed time too short.
pub async fn until(mut done: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if done() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// A packet socket that keeps what interface `name` sends and receives.
pub fn capture(name: &str) -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd;
    let all = (libc::ETH_P_ALL as u16).to_be();
    // It takes nothing before `bind`, which gives it its protocol: it would
    // keep the packets of other interfaces.
    // SAFETY: a new descriptor, owned from here on.
    let socket = unsafe {
        let socket = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0);
        assert!(socket >= 0, "packet socket: {}", io::Error::last_os_error());
        std::os::fd::OwnedFd::from_raw_fd(socket)
    };
    let raw = std::os::fd::AsRawFd::as_raw_fd(&socket);
    let size: libc::c_int = 64 << 20;
    // SAFETY: an int and its length.
    let status = unsafe {
        libc::setsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            (&raw const size).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    // SAFETY: plain data, for which all zeros is valid.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    address.sll_protocol = all;
    let name = CString::new(name).unwrap();
    // SAFETY: a C string.
    address.sll_ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) } as i32;
    // SAFETY: the address outlives the call.
    let status = unsafe {
        libc::bind(
            raw,
            (&raw const address).cast(),
            size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    socket
}

/// The frames that `capture` kept, in their order.
pub fn captured(capture: &std::os::fd::OwnedFd) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let mut frame = vec![0; 1 << 16];
    loop {
        // SAFETY: the buffer outlives the call.
        let size = unsafe {
            libc::recv(
                std::os::fd::AsRawFd::as_raw_fd(capture),
                frame.as_mut_ptr().cast(),
                frame.len(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            )
        };
        if size < 0 {
            return frames;
        }
        assert!(size as usize <= frame.len(), "a frame of {size} octets");
        frames.push(frame[..size as usize].to_vec());
    }
}

/// Send `frame` of `protocol` out of interface `name`.
pub fn inject_as(name: &CStr, protocol: libc::c_int, frame: &[u8]) {
    // SAFETY: a new descriptor, closed below.
    let socket = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0) };
    assert!(socket >= 0, "packet socket: {}", io::Error::last_os_error());
    // SAFETY: plain data, for which all zeros is valid.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    address.sll_protocol = (protocol as u16).to_be();
    // SAFETY: a C string.
    address.sll_ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) } as i32;
    address.sll_halen = 6;
    // SAFETY: the frame and the address outlive the call.
    let sent = unsafe {
        libc::sendto(
            socket,
            frame.as_ptr().cast(),
            frame.len(),
            0,
            (&raw const address).cast(),
            size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    let error = io::Error::last_os_error();
    // SAFETY: the descriptor is this function's.
    unsafe { libc::close(socket) };
    assert_eq!(sent, frame.len() as isize, "send a frame: {error}");
}
