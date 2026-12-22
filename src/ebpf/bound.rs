// [`BoundSockets`].

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use aya::maps::{Array, CgroupArray, MapData};
use aya::programs::{CgroupSock, CgroupSockAddr, ProgramFd, SchedClassifier};
use aya::{Ebpf, EbpfLoader};

use super::{
    BPF_LINK_CREATE, BPF_TCX_EGRESS, CAP_BPF, CAP_NET_ADMIN, Rights, bpf, has_frames, loading,
    name_of,
};
use crate::netlink::Netlink;
use crate::tun::{TAG, is_random_name, random_name, readable};

// Built from `src/ebpf/sockets.rs`.
static OBJECT: &[u8] = aya::include_bytes_aligned!("sockets.o");

/// Binds every socket of a program to a TUN or a VRF.
///
/// The program and its children then send and receive through this device only,
/// without a change of their code. It works like `ip vrf exec`. The program
/// cannot reach this host, such as its DNS server at 127.0.0.53.
///
/// `BoundSockets` creates a cgroup under the cgroup of your process, and binds
/// each socket that is created in it. It needs `CAP_BPF`, `CAP_NET_ADMIN`,
/// cgroup version 2, and the right to create that cgroup. Root has them.
///
/// Dropping the value removes the cgroup. If a process is still in the cgroup,
/// the cgroup stays, and the new sockets of this process are bound as before.
/// The same holds if your process is killed. A later `BoundSockets` under the
/// same cgroup removes it, when it is empty.
///
/// A process of a `BoundSockets` cannot create another one: a socket has one
/// device.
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
    // Locked. The lock ends with this process, however it ends.
    directory: File,
    procs: File,
    tag: Option<Tag>,
}

/// Counters of a [`BoundSockets::tagged`], from [`BoundSockets::stats`].
///
/// Linux can join several packets. Each of them counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BoundSocketsStats {
    /// Packets that got the tag. The reader of the TUN gets fewer if it is too
    /// slow.
    pub tagged: u64,
    /// Packets that were dropped because Linux had no room for the tag. This
    /// can happen to a packet of more than about 16,000 octets.
    pub dropped: u64,
}

// The program that tags the packets of the cgroup.
struct Tag {
    // The program leaves the TUN when all copies of this are closed.
    link: OwnedFd,
    counts: Array<MapData, u64>,
}

// The names of the cgroups: this and a random name. A process ID would not do,
// because the process of a container can have the same one each time.
const PREFIX: &str = "oxirush-gtp-u-";

// Whether a `BoundSockets` created the cgroup `name`.
fn is_ours(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix(PREFIX))
        .is_some_and(is_random_name)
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
    /// - [`ResourceBusy`](io::ErrorKind::ResourceBusy): the process is in the
    ///   cgroup of a `BoundSockets`.
    /// - Any other error of Linux.
    pub fn new(device: u32) -> io::Result<Self> {
        Self::make(&[device], None)
    }

    /// Creates a cgroup that binds its sockets to a TUN, and marks the packets
    /// that they send.
    ///
    /// [`TunPort::recv`](crate::tun::TunPort::recv) returns such a packet with
    /// the four octets of `tag` before its IP header. So the program that reads
    /// the TUN can tell the packets of this cgroup from those of others, and
    /// handle them in another way. The fast paths leave these packets to
    /// `recv`.
    ///
    /// The first octet of `tag` must be less than 16. No IP packet begins with
    /// such an octet. The others are yours.
    ///
    /// `tun` is the interface index of a TUN of
    /// [`TunPort::create`](crate::tun::TunPort::create) or
    /// [`DataPath::create_tun`](crate::data_path::DataPath::create_tun), which can
    /// also be on a [`FastPath`](crate::ebpf::FastPath). It cannot be a TUN of
    /// [`Endpoint::attach_tun`](crate::Endpoint::attach_tun), which has no reader,
    /// a TAP or a VRF.
    ///
    /// This call cannot see how another process made a TUN. Then make sure
    /// yourself that it is not one of `attach_tun`.
    ///
    /// These packets have no tag:
    ///
    /// - Packets that Linux sends itself, such as ICMP errors, and the last
    ///   acknowledgments of a closed TCP connection.
    /// - Packets of a process that you added to the cgroup by its ID, after the
    ///   value is dropped.
    /// - Packets of a process that closed the descriptors that it inherited,
    ///   after the value is dropped.
    ///
    /// It needs Linux 6.6.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidInput`](io::ErrorKind::InvalidInput) if the first octet
    /// of `tag` is 16 or more, if `tun` is a TAP or a VRF, or if this process
    /// made the TUN with `attach_tun`. Otherwise, returns the errors of
    /// [`new`](Self::new).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::process::Command;
    /// use oxirush_gtp_u::ebpf::BoundSockets;
    /// use oxirush_gtp_u::tun::TunPort;
    ///
    /// # async fn run(tun: TunPort) -> std::io::Result<()> {
    /// const TAG: [u8; 4] = [0, 0, 0, 7];
    /// let bound = BoundSockets::tagged(tun.index(), TAG)?;
    /// let mut ping = Command::new("ping");
    /// ping.args(["-c", "1", "192.0.2.1"]);
    /// let mut ping = bound.enter(&mut ping).spawn()?;
    ///
    /// let mut buffer = vec![0; 65535];
    /// let length = tun.recv(&mut buffer).await?;
    /// match buffer[..length].strip_prefix(&TAG) {
    ///     Some(packet) => println!("{} octets from ping", packet.len()),
    ///     None => println!("{length} octets from another program"),
    /// }
    /// # ping.wait()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn tagged(tun: u32, tag: [u8; TAG]) -> io::Result<Self> {
        let invalid = |what| Err(io::Error::new(io::ErrorKind::InvalidInput, what));
        if tag[0] >= 16 {
            return invalid(format!(
                "invalid first octet of the tag: {}, expected 0 to 15",
                tag[0]
            ));
        }
        let name = name_of(tun)?;
        if has_frames(&name)? {
            return invalid(format!("invalid device for a tag: {name} is not a TUN"));
        }
        if !readable(Netlink::new()?.namespace()?, tun) {
            return invalid(format!(
                "invalid TUN for a tag: {name} is of `attach_tun`, so no `TunPort` reads it"
            ));
        }
        Self::make(&[tun], Some(tag))
    }

    /// Returns the counters of the packets that [`tagged`](Self::tagged) marks.
    ///
    /// They stay 0 for a value of [`new`](Self::new) or
    /// [`spread`](Self::spread).
    pub fn stats(&self) -> BoundSocketsStats {
        let count = |at| {
            let tag = self.tag.as_ref();
            tag.and_then(|tag| tag.counts.get(&at, 0).ok()).unwrap_or(0)
        };
        BoundSocketsStats {
            tagged: count(0),
            dropped: count(1),
        }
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
        Self::make(devices, None)
    }

    fn make(devices: &[u32], tag: Option<[u8; TAG]>) -> io::Result<Self> {
        RIGHTS.check("load the socket programs")?;
        let own = own_cgroup()?;
        if let Some(outer) = own.iter().find(|name| is_ours(name)) {
            let outer = outer.display();
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                format!("cannot bind sockets: cgroup {outer} of this process binds them already"),
            ));
        }
        remove_former(&own);
        let (cgroup, directory) = create(&own)?;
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
            directory,
            procs,
            tag: None,
        };
        let count = u32::try_from(devices.len()).map_err(io::Error::other)?;
        let mut ebpf = EbpfLoader::new()
            .override_global("DEVICE", &devices[0], true)
            .override_global("COUNT", &count, true)
            .override_global("TAG", &tag.unwrap_or_default(), true)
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
        // The programs stay for as long as the cgroup.
        let attach = |program: &ProgramFd, kind: u32| {
            const BPF_PROG_ATTACH: libc::c_long = 8;
            let cgroup = bound.directory.as_raw_fd();
            let program = program.as_fd().as_raw_fd();
            // Without a flag, no cgroup below can replace the program.
            bpf(BPF_PROG_ATTACH, &[cgroup as u32, program as u32, kind, 0]).map_err(|error| {
                let cgroup = bound.cgroup.display();
                let what = format!("attach the socket programs to {cgroup}");
                loading(&what, &error, &RIGHTS)
            })
        };
        let program: &mut CgroupSock = ebpf
            .program_mut("bind_socket")
            .ok_or_else(|| io::Error::other("no eBPF program bind_socket"))?
            .try_into()
            .map_err(load)?;
        program.load().map_err(load)?;
        const BPF_CGROUP_INET_SOCK_CREATE: u32 = 2;
        attach(program.fd().map_err(load)?, BPF_CGROUP_INET_SOCK_CREATE)?;
        if count > 1 {
            // BPF_CGROUP_INET4_CONNECT and BPF_CGROUP_INET6_CONNECT.
            for (name, kind) in [("spread_connect4", 10), ("spread_connect6", 11)] {
                let program: &mut CgroupSockAddr = ebpf
                    .program_mut(name)
                    .ok_or_else(|| io::Error::other(format!("no eBPF program {name}")))?
                    .try_into()
                    .map_err(load)?;
                program.load().map_err(load)?;
                attach(program.fd().map_err(load)?, kind)?;
            }
        }
        if tag.is_some() {
            bound.tag = Some(Tag::attach(&mut ebpf, &bound.directory, devices[0])?);
        }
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
    /// Spawn the command before you drop `self`. `Command::status` and
    /// `Command::output` block: in async code, call them with
    /// `tokio::task::spawn_blocking`.
    pub fn enter<'c>(&self, command: &'c mut Command) -> &'c mut Command {
        let procs = self.procs.as_raw_fd();
        let link = self.tag.as_ref().map(|tag| tag.link.as_raw_fd());
        // SAFETY: the closure allocates nothing, and write(2) and fcntl(2) are
        // safe to call between a fork and an exec.
        unsafe {
            command.pre_exec(move || {
                // The program inherits the link: its packets have the tag also
                // after `self`.
                if let Some(link) = link
                    && libc::fcntl(link, libc::F_SETFD, 0) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                // `0` is the process that writes it.
                match libc::write(procs, b"0".as_ptr().cast(), 1) {
                    1 => Ok(()),
                    _ => Err(io::Error::last_os_error()),
                }
            })
        }
    }
}

impl Tag {
    fn attach(ebpf: &mut Ebpf, cgroup: &File, tun: u32) -> io::Result<Self> {
        let map = |name: &str| io::Error::other(format!("no eBPF map {name}"));
        let mut cgroups: CgroupArray<_> = ebpf
            .map_mut("CGROUP")
            .ok_or_else(|| map("CGROUP"))?
            .try_into()
            .map_err(load)?;
        cgroups.set(0, cgroup.as_raw_fd(), 0).map_err(load)?;
        let counts = ebpf
            .take_map("TAGGED")
            .ok_or_else(|| map("TAGGED"))?
            .try_into()
            .map_err(load)?;
        let program: &mut SchedClassifier = ebpf
            .program_mut("tag")
            .ok_or_else(|| io::Error::other("no eBPF program tag"))?
            .try_into()
            .map_err(load)?;
        program.load().map_err(load)?;
        let program = program.fd().map_err(load)?.as_fd().as_raw_fd() as u32;
        // Before all programs of the TUN.
        const BPF_F_BEFORE: u32 = 1 << 3;
        let link = bpf(
            BPF_LINK_CREATE,
            &[program, tun, BPF_TCX_EGRESS, BPF_F_BEFORE],
        )
        .map_err(|error| loading(&format!("attach tag to TUN {tun}"), &error, &RIGHTS))?;
        // SAFETY: a descriptor that the system call just opened.
        let link = unsafe { OwnedFd::from_raw_fd(link) };
        Ok(Self { link, counts })
    }
}

impl Drop for BoundSockets {
    fn drop(&mut self) {
        match std::fs::remove_dir(&self.cgroup) {
            // A process is in it.
            Err(error) if error.kind() == io::ErrorKind::ResourceBusy => {}
            Err(error) => {
                tracing::warn!("cannot remove cgroup {}: {error}", self.cgroup.display());
            }
            Ok(()) => {}
        }
    }
}

// Creates a cgroup in `parent` and locks it.
fn create(parent: &Path) -> io::Result<(PathBuf, File)> {
    loop {
        let cgroup = parent.join(format!("{PREFIX}{}", random_name()));
        let created = std::fs::create_dir(&cgroup)
            .and_then(|()| File::open(&cgroup))
            .and_then(|directory| Ok((lock(&directory)?, directory)));
        match created {
            // Before the lock, `remove_former` of another process can remove it.
            Ok((true, directory)) if cgroup.exists() => return Ok((cgroup, directory)),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound && parent.exists() => {}
            Err(error) => {
                let _ = std::fs::remove_dir(&cgroup);
                return Err(context(
                    error,
                    format_args!("create cgroup {}", cgroup.display()),
                ));
            }
        }
    }
}

// `false` if another process, or another `File` of this one, has the lock.
fn lock(directory: &File) -> io::Result<bool> {
    // SAFETY: a system call on an open descriptor.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    match io::Error::last_os_error() {
        error if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        error => Err(error),
    }
}

// Removes the empty cgroups in `parent` whose `BoundSockets` could not: a
// process was in them, or its own process was killed.
fn remove_former(parent: &Path) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries
        .flatten()
        .filter(|entry| is_ours(&entry.file_name()))
    {
        let free = File::open(entry.path())
            .and_then(|directory| Ok((lock(&directory)?, directory)))
            .ok()
            .filter(|(free, _)| *free);
        // The lock is kept until the cgroup is removed. This fails while a
        // process is in it.
        if let Some((_, _locked)) = free {
            let _ = std::fs::remove_dir(entry.path());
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
    fn a_cgroup_of_another_program_is_not_ours() {
        let is_ours = |name: &str| is_ours(OsStr::new(name));
        assert!(is_ours(&format!("{PREFIX}{}", random_name())));
        for other in [
            "user.slice",
            "oxirush-gtp-u-",
            "oxirush-gtp-u-0123456789abcde",
            "oxirush-gtp-u-0123456789abcdeg",
        ] {
            assert!(!is_ours(other), "{other}");
        }
    }

    #[test]
    fn a_tag_cannot_begin_as_an_ip_packet() {
        for first in [16, 0x45, 0x60] {
            let refused = BoundSockets::tagged(1, [first, 0, 0, 1]).err().unwrap();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
        }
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
            "tag",
            "TAG",
            "CGROUP",
            "TAGGED",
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
