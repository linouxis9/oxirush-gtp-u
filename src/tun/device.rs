//! The descriptors of a TUN or TAP, and its packet I/O.

use super::error::context;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use tokio::io::{Interest, unix::AsyncFd};

pub(crate) struct TunDevice {
    io: AsyncFd<File>,
    // All queues but the first.
    queues: Vec<Arc<OwnedFd>>,
    // `None` without a `virtio_net_hdr`, else whether the TUN takes joined UDP
    // datagrams.
    offloads: Option<bool>,
    tap: bool,
}

// The size of a `virtio_net_hdr`.
const VNET: usize = 10;

fn open(path: &str) -> io::Result<File> {
    (OpenOptions::new().read(true).write(true).open(path))
        .map_err(|error| io::Error::new(error.kind(), format!("cannot open {path}: {error}")))
}

// Opens the device, or another queue of it. `flags` holds `IFF_TUN` or
// `IFF_TAP`.
fn open_queue(name: &str, flags: libc::c_int) -> io::Result<File> {
    let file = open("/dev/net/tun")?;
    // SAFETY: ifreq is plain data, for which all zeros is valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // The name is at most 15 bytes, so the last byte stays NUL.
    for (target, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *target = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_NO_PI | flags) as libc::c_short;
    // SAFETY: TUNSETIFF reads and writes the ifreq, which outlives the
    // call, on a valid /dev/net/tun descriptor.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
        let error = io::Error::last_os_error();
        return Err(match error.raw_os_error() {
            Some(libc::EBUSY) => io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("network interface {name} already exists"),
            ),
            _ if flags & libc::IFF_TAP != 0 => context(error, format_args!("create TAP {name}")),
            _ => context(error, format_args!("create TUN {name}")),
        });
    }
    set_nonblocking(&file)?;
    Ok(file)
}

impl TunDevice {
    // With several queues, Linux gives each flow to one of them. With
    // `offloads`, each packet starts with a `virtio_net_hdr`, and Linux joins
    // TCP segments, and UDP datagrams from Linux 6.2 on, up to 64 KiB.
    pub(crate) fn create(name: &str, queues: usize, offloads: bool, tap: bool) -> io::Result<Self> {
        let flags = if tap { libc::IFF_TAP } else { libc::IFF_TUN };
        let flags = flags | if queues > 1 { libc::IFF_MULTI_QUEUE } else { 0 };
        let flags = flags | if offloads { libc::IFF_VNET_HDR } else { 0 };
        // IFF_TUN_EXCL: fail instead of attaching to an existing device.
        let file = open_queue(name, libc::IFF_TUN_EXCL | flags)?;
        let queues = (1..queues)
            .map(|_| open_queue(name, flags).map(|queue| Arc::new(OwnedFd::from(queue))))
            .collect::<io::Result<_>>()?;
        // Tokio 1.53.3 deprecates `AsyncFd::new` for a value that could close its
        // descriptor while registered. A `File` does not. Older versions of Tokio
        // have no `AsyncFd::register`.
        let offloads = match offloads {
            true => Some(set_offloads(&file)?),
            false => None,
        };
        #[allow(deprecated)]
        let io = AsyncFd::new(file)?;
        Ok(Self {
            io,
            queues,
            offloads,
            tap,
        })
    }

    pub(super) fn offloads(&self) -> Option<bool> {
        self.offloads
    }

    pub(super) fn tap(&self) -> bool {
        self.tap
    }

    pub(super) fn fd(&self) -> BorrowedFd<'_> {
        self.io.get_ref().as_fd()
    }

    // All queues but the first, which is `fd`.
    pub(super) fn queues(&self) -> &[Arc<OwnedFd>] {
        &self.queues
    }

    pub(super) async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            // Error readiness wakes a reader when `close` removes the TUN.
            let mut ready = self.io.ready(Interest::READABLE | Interest::ERROR).await?;
            match ready.try_io(|inner| inner.get_ref().read(buffer)) {
                Ok(Ok(0)) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    pub(super) async fn send(&self, packet: &[u8]) -> io::Result<()> {
        let header = [0; VNET];
        let header: &[u8] = if self.offloads.is_some() {
            &header
        } else {
            &[]
        };
        let parts = [io::IoSlice::new(header), io::IoSlice::new(packet)];
        let length = header.len() + packet.len();
        loop {
            let mut ready = self.io.ready(Interest::WRITABLE | Interest::ERROR).await?;
            match ready.try_io(|inner| inner.get_ref().write_vectored(&parts)) {
                Ok(Ok(written)) if written == length => return Ok(()),
                Ok(Ok(_)) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(Err(error)) => return Err(error),
                Err(_would_block) => continue,
            }
        }
    }
}

// Returns whether Linux also joins UDP datagrams, which needs Linux 6.2.
fn set_offloads(file: &File) -> io::Result<bool> {
    let tcp = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6 | libc::TUN_F_TSO_ECN;
    let set = |flags: libc::c_uint| {
        // SAFETY: TUNSETOFFLOAD takes its flags as the argument.
        unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                libc::TUNSETOFFLOAD,
                flags as libc::c_ulong,
            )
        }
    };
    if set(tcp | libc::TUN_F_USO4 | libc::TUN_F_USO6) == 0 {
        return Ok(true);
    }
    if set(tcp) == 0 {
        return Ok(false);
    }
    Err(io::Error::last_os_error())
}

fn set_nonblocking(file: &File) -> io::Result<()> {
    // SAFETY: F_GETFL and F_SETFL only act on this valid descriptor.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_of_the_tun_file_has_its_path() {
        let error = open("/dev/net/oxirush").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            error.to_string(),
            "cannot open /dev/net/oxirush: No such file or directory (os error 2)"
        );
    }

    // A blocking read would hold the thread of the runtime. Needs root.
    #[tokio::test]
    #[ignore = "needs CAP_NET_ADMIN"]
    async fn the_descriptor_of_a_tun_does_not_block() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "a network namespace of its own: {}",
            io::Error::last_os_error()
        );
        let tun = TunDevice::create("oxnonblocking", 1, false, false).unwrap();
        // SAFETY: F_GETFL only reads the flags of this valid descriptor.
        let flags = unsafe { libc::fcntl(tun.io.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0, "{}", io::Error::last_os_error());
        assert_ne!(flags & libc::O_NONBLOCK, 0);
    }
}
