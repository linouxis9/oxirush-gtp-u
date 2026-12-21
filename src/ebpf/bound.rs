//! [`BoundSockets`]: a cgroup whose processes have their sockets bound to
//! one device, or spread over several.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use aya::maps::Array;
use aya::programs::{CgroupAttachMode, CgroupSock, CgroupSockAddr};
use aya::{Ebpf, EbpfLoader};

/// The programs of the cgroup, built from `src/ebpf/sockets.rs`.
static OBJECT: &[u8] = aya::include_bytes_aligned!("sockets.o");

/// A cgroup in which each socket that a process makes is bound to one
/// device, as `SO_BINDTODEVICE` binds it: the TUN of a tunnel, or the VRF
/// of a UE's TUNs. A program that runs in it, and each of its children,
/// sends through that device and receives what comes to it there, as under
/// `ip vrf exec`, without a change of its own.
///
/// The cgroup is made under the caller's own, in its version 2 hierarchy,
/// and goes with the value, its program first. A process still in it then
/// keeps it, and the sockets that it makes after are bound to no device.
///
/// ```no_run
/// use std::process::Command;
/// use oxirush_gtp_u::ebpf::BoundSockets;
///
/// # fn main() -> std::io::Result<()> {
/// // The index of the VRF of a UE's TUNs.
/// let vrf = 7;
/// let bound = BoundSockets::new(vrf)?;
/// let mut ping = Command::new("ping");
/// ping.args(["-c", "1", "192.0.2.1"]);
/// let status = bound.enter(&mut ping).status()?;
/// # Ok(())
/// # }
/// ```
///
/// [`spread`](Self::spread) gives the sockets of a program several devices,
/// in turn: each socket that connects, over TCP or UDP, is bound to the
/// next device. A socket that the program bound to another device stays
/// there, and a socket to port 53, DNS, stays on the first device and takes
/// no turn. So the first connection that a program makes, as the control
/// connection of `iperf3`, goes through the first device, and the next
/// ones through the others:
///
/// ```no_run
/// use std::process::Command;
/// use oxirush_gtp_u::ebpf::BoundSockets;
///
/// # fn main() -> std::io::Result<()> {
/// // The indexes of the VRFs of five UEs' TUNs.
/// let vrfs = [7, 9, 11, 13, 15];
/// let bound = BoundSockets::spread(&vrfs)?;
/// let mut iperf3 = Command::new("iperf3");
/// // The control connection through the first, a stream through each other.
/// iperf3.args(["-c", "198.18.0.1", "-P", "4"]);
/// let status = bound.enter(&mut iperf3).status()?;
/// # Ok(())
/// # }
/// ```
///
/// It needs `CAP_BPF` and `CAP_NET_ADMIN`, and the right to make a cgroup
/// under the caller's own, which root has; `spread` needs Linux 5.12.
pub struct BoundSockets {
    cgroup: PathBuf,
    procs: File,
    /// The program, attached to the cgroup.
    ebpf: Option<Ebpf>,
}

impl BoundSockets {
    /// Make a cgroup whose processes have their sockets bound to the device
    /// of index `device`.
    pub fn new(device: u32) -> io::Result<Self> {
        Self::make(&[device])
    }

    /// Make a cgroup whose processes have their sockets spread over the
    /// devices of indexes `devices`, in turn, from the first.
    ///
    /// # Errors
    ///
    /// [`InvalidInput`](io::ErrorKind::InvalidInput) for no device.
    pub fn spread(devices: &[u32]) -> io::Result<Self> {
        if devices.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing device: expected at least one",
            ));
        }
        Self::make(devices)
    }

    fn make(devices: &[u32]) -> io::Result<Self> {
        static MADE: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "oxirush-gtp-u-{}-{}",
            std::process::id(),
            MADE.fetch_add(1, Ordering::Relaxed)
        );
        let cgroup = own_cgroup()?.join(name);
        std::fs::create_dir(&cgroup)
            .map_err(|error| context(error, format_args!("create cgroup {}", cgroup.display())))?;
        let procs = File::options()
            .write(true)
            .open(cgroup.join("cgroup.procs"));
        let procs = match procs {
            Ok(procs) => procs,
            Err(error) => {
                let _ = std::fs::remove_dir(&cgroup);
                return Err(context(error, format_args!("open {}", cgroup.display())));
            }
        };
        let mut bound = Self {
            cgroup,
            procs,
            ebpf: None,
        };
        let count = u32::try_from(devices.len()).map_err(io::Error::other)?;
        let mut ebpf = EbpfLoader::new()
            .override_global("DEVICE", &devices[0], true)
            .override_global("COUNT", &count, true)
            .map_max_entries("DEVICES", count)
            .load(OBJECT)
            .map_err(load)?;
        let mut table: Array<_, u32> = ebpf
            .map_mut("DEVICES")
            .ok_or_else(|| io::Error::other("no eBPF map DEVICES"))?
            .try_into()
            .map_err(load)?;
        for (index, device) in (0..).zip(devices) {
            table.set(index, device, 0).map_err(load)?;
        }
        let directory = File::open(&bound.cgroup)?;
        let attached = |error: &dyn std::fmt::Display| {
            let cgroup = bound.cgroup.display();
            io::Error::other(format!(
                "cannot attach the socket programs to {cgroup}: {error}"
            ))
        };
        let program: &mut CgroupSock = ebpf
            .program_mut("bind_socket")
            .ok_or_else(|| io::Error::other("no eBPF program bind_socket"))?
            .try_into()
            .map_err(load)?;
        program.load().map_err(load)?;
        program
            .attach(&directory, CgroupAttachMode::Single)
            .map_err(|error| attached(&error))?;
        if count > 1 {
            for name in ["spread_connect4", "spread_connect6"] {
                let program: &mut CgroupSockAddr = ebpf
                    .program_mut(name)
                    .ok_or_else(|| io::Error::other(format!("no eBPF program {name}")))?
                    .try_into()
                    .map_err(load)?;
                program.load().map_err(load)?;
                program
                    .attach(&directory, CgroupAttachMode::Single)
                    .map_err(|error| attached(&error))?;
            }
        }
        bound.ebpf = Some(ebpf);
        Ok(bound)
    }

    /// The cgroup's directory: a process whose ID is written to its
    /// `cgroup.procs` joins it.
    pub fn cgroup(&self) -> &Path {
        &self.cgroup
    }

    /// Have the process of `command` join the cgroup before it runs its
    /// program. The command must be spawned while `self` is kept.
    pub fn enter<'c>(&self, command: &'c mut Command) -> &'c mut Command {
        let procs = self.procs.as_raw_fd();
        // SAFETY: the closure allocates nothing, and write(2) is safe to
        // call between a fork and an exec.
        unsafe {
            command.pre_exec(move || {
                // `0` is the process that writes it.
                match libc::write(procs, b"0".as_ptr().cast(), 1) {
                    1 => Ok(()),
                    _ => Err(io::Error::last_os_error()),
                }
            })
        }
    }
}

impl Drop for BoundSockets {
    fn drop(&mut self) {
        drop(self.ebpf.take());
        if let Err(error) = std::fs::remove_dir(&self.cgroup) {
            tracing::warn!("cannot remove cgroup {}: {error}", self.cgroup.display());
        }
    }
}

/// The directory of the caller's cgroup in the version 2 hierarchy.
fn own_cgroup() -> io::Result<PathBuf> {
    let not_found = |what: &str| io::Error::new(io::ErrorKind::NotFound, what.to_owned());
    let cgroups = std::fs::read_to_string("/proc/self/cgroup")?;
    let own = (cgroups.lines())
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| not_found("the process is not in a cgroup of version 2"))?;
    let mounts = std::fs::read_to_string("/proc/self/mountinfo")?;
    mounts
        .lines()
        .find_map(|line| {
            // ID, parent, device, root, mount point, options, then the
            // optional fields up to `-`, the type and the source.
            let (fields, after) = line.split_once(" - ")?;
            (after.split(' ').next() == Some("cgroup2")).then_some(())?;
            let fields: Vec<&str> = fields.split(' ').collect();
            let (root, point) = (fields.get(3)?, fields.get(4)?);
            let own = own.strip_prefix(root.trim_end_matches('/'))?;
            Some(Path::new(point).join(own.trim_start_matches('/')))
        })
        .ok_or_else(|| {
            not_found("the cgroup of the process is not in a mounted cgroup2 file system")
        })
}

fn load(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("cannot load the socket programs: {error}"))
}

fn context(error: io::Error, what: std::fmt::Arguments<'_>) -> io::Error {
    io::Error::new(error.kind(), format!("cannot {what}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_object_holds_what_the_loader_names() {
        // An ELF object for the eBPF machine (247), little-endian.
        assert_eq!(&OBJECT[..4], b"\x7fELF");
        assert_eq!(OBJECT[5], 1);
        assert_eq!(u16::from_le_bytes([OBJECT[18], OBJECT[19]]), 247);
        for name in [
            "bind_socket",
            "spread_connect4",
            "spread_connect6",
            "DEVICE",
            "COUNT",
            "DEVICES",
            "TURN",
        ] {
            let symbol = format!("\0{name}\0");
            assert!(
                OBJECT
                    .windows(symbol.len())
                    .any(|window| window == symbol.as_bytes()),
                "no {name} in the object"
            );
        }
    }
}
