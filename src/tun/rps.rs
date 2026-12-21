//! Receive packet steering (RPS): Linux spreads the packets that a device
//! receives over several CPUs, by flow.
//!
//! The fast path turns it on for its TUNs and for one end of its veth pair.
//! Without it, the CPU that sends a packet to such a device also does the work
//! that follows. There are two ways to turn it on:
//!
//! - [`spread`] writes `rps_cpus` of one device. Only root may write it.
//! - [`spread_from_the_start`] writes `net.core.rps_default_mask`, which new
//!   devices start with. It needs `CAP_NET_ADMIN` and works in the network
//!   namespace of the caller. Every Linux with TCX has it.

use std::io;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::watcher::{Namespace, namespace};
use crate::path::lock;

const DEFAULT_MASK: &str = "/proc/sys/net/core/rps_default_mask";

// The longest wait for another process that creates a device. It holds the lock
// for some milliseconds.
const PATIENCE: Duration = Duration::from_secs(1);

// Each [`FromTheStart`], with its network namespace.
static NAMESPACES: Mutex<Vec<(u64, Namespace)>> = Mutex::new(Vec::new());

// While it exists, [`make_tun`] creates TUNs with RPS in the network namespace
// of its thread. The number is the one in `NAMESPACES`.
pub(crate) struct FromTheStart(u64);

impl FromTheStart {
    pub(crate) fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        lock(&NAMESPACES).push((number, namespace()?));
        Ok(Self(number))
    }

    // In the network namespace of this thread.
    fn lives() -> bool {
        let namespaces = lock(&NAMESPACES);
        !namespaces.is_empty()
            && namespace().is_ok_and(|own| namespaces.iter().any(|(_, other)| *other == own))
    }

    // In the network namespace of this thread.
    fn end() {
        if let Ok(own) = namespace() {
            lock(&NAMESPACES).retain(|(_, other)| *other != own);
        }
    }
}

impl Drop for FromTheStart {
    fn drop(&mut self) {
        lock(&NAMESPACES).retain(|(number, _)| *number != self.0);
    }
}

// Creates a TUN, with RPS if a `FastPath` needs that.
// [`FastPath::add_tun`](crate::ebpf::FastPath::add_tun) would be too late for
// the default mask.
//
// After a failure, this and all later TUNs are created without RPS. So another
// process that keeps the lock costs one wait, not one per TUN.
pub(super) fn make_tun<T>(make: impl FnOnce() -> T) -> T {
    if !FromTheStart::lives() {
        return make();
    }
    let (spread, made) = spread_from_the_start(make);
    if let Err(error) = spread {
        FromTheStart::end();
        tracing::warn!("new TUNs do not spread the downlink over the CPUs: {error}");
    }
    made
}

// Whether `/sys` shows the network namespace of the device. After `unshare
// --net` alone, it shows the former one.
pub(crate) fn in_sysfs(name: &str, index: u32) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .is_ok_and(|shown| shown.trim().parse() == Ok(index))
}

// Spreads what a device receives over the CPUs that this thread may use.
//
// It fails if `/sys` shows another network namespace, or if the process may not
// write the file.
pub(crate) fn spread(name: &str, index: u32) -> io::Result<()> {
    if !in_sysfs(name, index) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "/sys shows another network namespace",
        ));
    }
    let file = format!("/sys/class/net/{name}/queues/rx-0/rps_cpus");
    std::fs::write(file, allowed_cpus()?)
}

// Runs `make` while new devices start with RPS on the CPUs that this thread may
// use. Also returns whether that worked.
//
// A device that another program creates in the meantime gets RPS too, which
// does no harm.
pub(crate) fn spread_from_the_start<T>(make: impl FnOnce() -> T) -> (io::Result<()>, T) {
    match DefaultMask::set() {
        Ok(_until_made) => (Ok(()), make()),
        Err(error) => {
            let what = format!("net.core.rps_default_mask: {error}");
            (Err(io::Error::new(error.kind(), what)), make())
        }
    }
}

// Restores the former mask when it is dropped. If the process is killed first,
// the mask stays.
struct DefaultMask {
    // Without the lock, another thread or process could save this mask as the
    // former one.
    _lock: UnixDatagram,
    before: String,
}

impl DefaultMask {
    fn set() -> io::Result<Self> {
        let cpus = allowed_cpus()?;
        let lock = lock_mask()?;
        // Before the write, so that the former mask also comes back after an error.
        let mask = Self {
            before: std::fs::read_to_string(DEFAULT_MASK)?,
            _lock: lock,
        };
        std::fs::write(DEFAULT_MASK, cpus)?;
        Ok(mask)
    }
}

impl Drop for DefaultMask {
    fn drop(&mut self) {
        if let Err(error) = std::fs::write(DEFAULT_MASK, &self.before) {
            let before = self.before.trim();
            tracing::warn!("cannot set net.core.rps_default_mask back to {before}: {error}");
        }
    }
}

// Binds a socket to an abstract name, which only one socket of a network
// namespace can have. The mask belongs to the namespace too, whatever `/proc`
// shows. Linux frees the name when the process ends.
fn lock_mask() -> io::Result<UnixDatagram> {
    let name = SocketAddr::from_abstract_name("oxirush-gtp-u net.core.rps_default_mask")?;
    let start = Instant::now();
    loop {
        match UnixDatagram::bind_addr(&name) {
            Err(error)
                if error.kind() == io::ErrorKind::AddrInUse && start.elapsed() <= PATIENCE =>
            {
                std::thread::sleep(Duration::from_micros(100));
            }
            result => return result,
        }
    }
}

// In the format of Linux for a set of CPUs.
fn allowed_cpus() -> io::Result<String> {
    // SAFETY: the set is plain data, which sched_getaffinity fills.
    let cpus = unsafe {
        let mut cpus: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut cpus) != 0 {
            return Err(io::Error::last_os_error());
        }
        cpus
    };
    // SAFETY: CPU_ISSET reads the set within its size.
    Ok(bitmap(|cpu| unsafe { libc::CPU_ISSET(cpu, &cpus) }))
}

// Hexadecimal groups of 32 bits, the highest first.
fn bitmap(has: impl Fn(usize) -> bool) -> String {
    let mut groups: Vec<u32> = (0..libc::CPU_SETSIZE as usize / 32)
        .map(|group| {
            (0..32).fold(0, |mask, bit| {
                mask | u32::from(has(group * 32 + bit)) << bit
            })
        })
        .collect();
    while groups.len() > 1 && groups.last() == Some(&0) {
        groups.pop();
    }
    let groups: Vec<String> = groups
        .iter()
        .rev()
        .map(|group| format!("{group:08x}"))
        .collect();
    groups.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fast_path_that_goes_leaves_the_next_its_spread() {
        let first = FromTheStart::new().unwrap();
        // `make_tun` does this if another process holds the lock.
        FromTheStart::end();
        let _next = FromTheStart::new().unwrap();
        assert!(FromTheStart::lives());
        drop(first);
        assert!(FromTheStart::lives());
    }

    #[test]
    fn the_bitmap_has_groups_of_32_bits_with_the_highest_first() {
        assert_eq!(bitmap(|cpu| [0, 1, 3].contains(&cpu)), "0000000b");
        let above = bitmap(|cpu| [0, 1, 3, 33].contains(&cpu));
        assert_eq!(above, "00000002,0000000b");
        assert_eq!(bitmap(|_| false), "00000000");
    }

    // Moves this thread to a new network namespace and a new mount namespace.
    // The threads that it starts are there too.
    fn isolate() {
        // SAFETY: this thread's namespaces alone.
        let status = unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
    }

    // Also if several threads create devices at once, and if one panics.
    #[test]
    #[ignore = "needs root"]
    fn the_default_mask_comes_back() {
        crate::bounded(|| {
            isolate();
            std::fs::write(DEFAULT_MASK, "1").unwrap();
            let before = std::fs::read_to_string(DEFAULT_MASK).unwrap();
            let mask = || std::fs::read_to_string(DEFAULT_MASK).unwrap();
            let threads: Vec<_> = (0..4)
                .map(|_| {
                    let before = before.clone();
                    std::thread::spawn(move || {
                        for _ in 0..50 {
                            let (set, during) = spread_from_the_start(mask);
                            set.unwrap();
                            assert_ne!(during, before);
                        }
                    })
                })
                .collect();
            for thread in threads {
                thread.join().unwrap();
            }
            assert_eq!(mask(), before);
            let panics = std::panic::catch_unwind(|| spread_from_the_start(|| panic!("a device")));
            assert!(panics.is_err());
            assert_eq!(mask(), before);
        });
    }

    // Another process keeps the lock. The first TUN waits for [`PATIENCE`], and
    // the next one does not.
    #[test]
    #[ignore = "needs root"]
    fn a_lock_that_stays_costs_one_wait() {
        crate::bounded(|| {
            isolate();
            let _fast_path = FromTheStart::new().unwrap();
            let mask = || std::fs::read_to_string(DEFAULT_MASK).unwrap();
            let before = mask();
            assert_ne!(make_tun(mask), before);
            let _held = lock_mask().unwrap();
            let start = Instant::now();
            assert_eq!(make_tun(mask), before);
            assert!((PATIENCE..2 * PATIENCE).contains(&start.elapsed()));
            assert!(!FromTheStart::lives());
            let start = Instant::now();
            assert_eq!(make_tun(mask), before);
            assert!(start.elapsed() < PATIENCE);
        });
    }

    // Also if each process has its own `/proc`, as two containers of a pod do.
    #[test]
    #[ignore = "needs root"]
    fn the_lock_is_that_of_the_network_namespace() {
        crate::bounded(|| {
            isolate();
            let mount = |source: &std::ffi::CStr, target: &std::ffi::CStr, kind, flags| {
                // SAFETY: the C strings outlive the call.
                let status = unsafe {
                    libc::mount(
                        source.as_ptr(),
                        target.as_ptr(),
                        kind,
                        flags,
                        std::ptr::null(),
                    )
                };
                assert_eq!(status, 0, "{}", io::Error::last_os_error());
            };
            mount(
                c"/",
                c"/",
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
            );
            let _held = lock_mask().unwrap();
            let refused = std::thread::spawn(move || {
                // SAFETY: this thread's mounts alone.
                assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNS) }, 0);
                mount(c"proc", c"/proc", c"proc".as_ptr(), 0);
                spread_from_the_start(|| ()).0
            });
            let refused = refused.join().unwrap().unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::AddrInUse);
        });
    }

    // As in a container whose `/proc/sys` is read-only.
    #[test]
    #[ignore = "needs root"]
    fn a_device_is_made_where_the_default_mask_is_refused() {
        crate::bounded(|| {
            isolate();
            let mount = |source: Option<&std::ffi::CStr>, target: &std::ffi::CStr, flags| {
                let source = source.map_or(std::ptr::null(), std::ffi::CStr::as_ptr);
                let none = std::ptr::null();
                // SAFETY: the C strings outlive the call.
                let status =
                    unsafe { libc::mount(source, target.as_ptr(), none, flags, none.cast()) };
                assert_eq!(status, 0, "{}", io::Error::last_os_error());
            };
            mount(None, c"/", libc::MS_REC | libc::MS_PRIVATE);
            mount(Some(c"/proc/sys"), c"/proc/sys", libc::MS_BIND);
            let read_only = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY;
            mount(None, c"/proc/sys", read_only);
            let (refused, made) = spread_from_the_start(|| "a device");
            assert_eq!(
                refused.unwrap_err().kind(),
                io::ErrorKind::ReadOnlyFilesystem
            );
            assert_eq!(made, "a device");
        });
    }
}
