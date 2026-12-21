//! Turns the checksum offload of a TUN off while the programs carry its uplink.
//!
//! `uplink` takes a packet before the driver of the TUN does. With the offload,
//! a UDP datagram has no checksum yet, and Linux reads it once more in the stage
//! to add it. Without the offload, Linux adds the checksum while it copies the
//! datagram from the application, which is faster.
//!
//! Userspace needs the offload: without it, Linux splits large sends of TCP and
//! UDP before it gives them to a TUN.

use std::collections::HashMap;
use std::io;
use std::os::fd::AsRawFd;

use super::{ETHTOOL_STXCSUM, ethtool, name_of};

const ETHTOOL_GTXCSUM: u32 = 0x16;

// Whether an application can send with `UDP_SEGMENT` through a device without
// the offload. Linux before 6.11 returns an error.
//
// `near` is such a device: the near end of the stage, while the far end is down,
// so that the packet goes nowhere.
pub(super) fn segments_without_offload(near: &str) -> bool {
    let send = || {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let option = |level, name, value: *const libc::c_void, length: usize| {
            let length = length as libc::socklen_t;
            // SAFETY: `value` points to `length` octets.
            match unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, value, length) } {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            }
        };
        let segment: libc::c_int = 8;
        option(
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            near.as_ptr().cast(),
            near.len(),
        )?;
        option(
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            (&raw const segment).cast(),
            size_of_val(&segment),
        )?;
        // An address for documentation, and the port of the discard service.
        socket.send_to(&[0; 16], "192.0.2.1:9")
    };
    send().is_ok()
}

// The TUNs whose offload is off, with their names. When this is dropped, all
// offloads are on again.
#[derive(Default)]
pub(super) struct Offloads(HashMap<u32, String>);

impl Offloads {
    // `carried` says whether the programs carry the uplink of this TUN now.
    pub(super) fn follow(&mut self, tun: u32, carried: bool) {
        if !carried {
            if let Some(name) = self.0.remove(&tun) {
                turn_on(tun, &name);
            }
        } else if !self.0.contains_key(&tun)
            && let Ok(name) = name_of(tun)
            // It stays off if the user turned it off.
            && is_on(&name).unwrap_or(false)
            && set(&name, false).is_ok()
        {
            self.0.insert(tun, name);
        }
    }
}

impl Drop for Offloads {
    fn drop(&mut self) {
        for (tun, name) in self.0.drain() {
            turn_on(tun, &name);
        }
    }
}

fn turn_on(tun: u32, name: &str) {
    // Another device can have the index or the name by now.
    if name_of(tun).is_ok_and(|now| now == name)
        && let Err(error) = set(name, true)
    {
        tracing::warn!("TUN {name} is slower in userspace: {error}");
    }
}

fn is_on(name: &str) -> io::Result<bool> {
    let mut value = [ETHTOOL_GTXCSUM, 0];
    ethtool(name, &mut value, "read the checksum offload")?;
    Ok(value[1] != 0)
}

// Linux turns the segmentation offloads of a TUN off and on with this one.
fn set(name: &str, on: bool) -> io::Result<()> {
    let mut value = [ETHTOOL_STXCSUM, u32::from(on)];
    ethtool(name, &mut value, "set the checksum offload")
}
