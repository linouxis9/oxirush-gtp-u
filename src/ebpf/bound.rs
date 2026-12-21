// [`BoundSockets`].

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

use super::{CAP_BPF, CAP_NET_ADMIN, Rights, loading};

// Built from `src/ebpf/sockets.rs`.
static OBJECT: &[u8] = aya::include_bytes_aligned!("sockets.o");

/// Binds every socket of a program to a TUN or a VRF.
///
/// The program and its children then send and receive through this device only,
/// without a change of their code. It works like `ip vrf exec`.
///
/// `BoundSockets` creates a cgroup under the cgroup of your process, and binds
/// each socket that is created in it. It needs `CAP_BPF`, `CAP_NET_ADMIN`,
/// cgroup version 2, and the right to create that cgroup. Root has them.
///
/// Keep the value while the program runs. Dropping it removes the cgroup. If a
/// process is still in the cgroup, the cgroup stays, and the new sockets of
/// this process are no longer bound.
///
/// # Examples
///
/// ```no_run
/// use std::process::Command;
/// use oxirush_gtp_u::ebpf::BoundSockets;
/// use oxirush_gtp_u::tun::Vrf;
///
/// # fn main() -> std::io::Result<()> {
/// let vrf = Vrf::create("ue-vrf", 100)?;
/// let bound = BoundSockets::new(vrf.index())?;
///
/// let mut ping = Command::new("ping");
/// ping.args(["-c", "1", "192.0.2.1"]);
/// let status = bound.enter(&mut ping).status()?;
/// # Ok(())
/// # }
/// ```
pub struct BoundSockets {
    cgroup: PathBuf,
    procs: File,
    // Attached to the cgroup.
    ebpf: Option<Ebpf>,
}

impl BoundSockets {
    /// Creates a cgroup that binds its sockets to one device, by interface
    /// index.
    ///
    /// [`Vrf::index`](crate::tun::Vrf::index) and
    /// [`TunPort::index`](crate::tun::TunPort::index) return the index.
    /// [`Endpoint::attach_tun`](crate::Endpoint::attach_tun) returns it too.
    ///
    /// # Errors
    ///
    /// - [`NotFound`](io::ErrorKind::NotFound): the process is in no cgroup of
    ///   version 2.
    /// - [`PermissionDenied`](io::ErrorKind::PermissionDenied): `CAP_BPF` or
    ///   `CAP_NET_ADMIN` is missing, or the process may not create a cgroup.
    /// - Any other error of Linux.
    pub fn new(device: u32) -> io::Result<Self> {
        Self::make(&[device])
    }

    /// Creates a cgroup that spreads its connections over several devices.
    ///
    /// Each socket that connects, over TCP or UDP, is bound to the next device
    /// in turn: the first connection uses the first device, the second
    /// connection the second device, and so on. Two kinds of sockets take no
    /// turn:
    ///
    /// - A socket that connects to port 53 (DNS) stays on the first device.
    /// - A socket that the program itself bound to another device stays there.
    ///
    /// It needs Linux 5.12.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidInput`](io::ErrorKind::InvalidInput) if `devices` is
    /// empty, and the errors of [`new`](Self::new).
    ///
    /// # Examples
    ///
    /// `iperf3` opens a control connection first, and then one connection per
    /// stream:
    ///
    /// ```no_run
    /// use std::process::Command;
    /// use oxirush_gtp_u::ebpf::BoundSockets;
    ///
    /// # fn main() -> std::io::Result<()> {
    /// // Interface indexes of the VRFs of five UEs
    /// let vrfs = [7, 9, 11, 13, 15];
    /// let bound = BoundSockets::spread(&vrfs)?;
    ///
    /// let mut iperf3 = Command::new("iperf3");
    /// iperf3.args(["-c", "198.18.0.1", "-P", "4"]);
    /// let status = bound.enter(&mut iperf3).status()?;
    /// # Ok(())
    /// # }
    /// ```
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
        RIGHTS.check("load the socket programs")?;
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
        let attached = |error: aya::programs::ProgramError| {
            let cgroup = bound.cgroup.display();
            let what = format!("attach the socket programs to {cgroup}");
            loading(&what, &error, &RIGHTS)
        };
        let program: &mut CgroupSock = ebpf
            .program_mut("bind_socket")
            .ok_or_else(|| io::Error::other("no eBPF program bind_socket"))?
            .try_into()
            .map_err(load)?;
        program.load().map_err(load)?;
        program
            .attach(&directory, CgroupAttachMode::Single)
            .map_err(attached)?;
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
                    .map_err(attached)?;
            }
        }
        bound.ebpf = Some(ebpf);
        Ok(bound)
    }

    /// Returns the directory of the cgroup.
    ///
    /// To add a running process, write its ID to `cgroup.procs` in this
    /// directory. The sockets that it already has stay as they are.
    pub fn cgroup(&self) -> &Path {
        &self.cgroup
    }

    /// Makes `command` start in the cgroup.
    ///
    /// Spawn the command before you drop `self`.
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

// The directory of this process's cgroup of version 2.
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
            // ID, parent, device, root, mount point, options, optional fields up to
            // `-`, type and source.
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

const RIGHTS: Rights = Rights {
    capabilities: &[CAP_BPF, CAP_NET_ADMIN],
    needed: "CAP_BPF and CAP_NET_ADMIN are needed in the initial user namespace",
};

fn load(error: impl std::error::Error) -> io::Error {
    loading("load the socket programs", &error, &RIGHTS)
}

fn context(error: io::Error, what: std::fmt::Arguments<'_>) -> io::Error {
    io::Error::new(error.kind(), format!("cannot {what}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_for_want_of_a_right_says_which_rights() {
        // As root, no right is missing.
        let error = RIGHTS.refused("load the socket programs");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "cannot load the socket programs: CAP_BPF and CAP_NET_ADMIN are needed \
             in the initial user namespace"
        );
    }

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
