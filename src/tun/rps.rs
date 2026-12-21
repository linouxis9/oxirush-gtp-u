//! Receive packet steering (RPS): Linux spreads what a device receives over
//! several CPUs, by the flows of the packets.
//!
//! A fast path has it on the far end of its stage and on its TUNs: otherwise
//! the CPU that transmits to the device, an application's or the N3
//! interface's, also does the encapsulation or the reception of the UE's
//! packets. There are two ways to turn it on:
//!
//! - [`spread`] writes a device's `rps_cpus`. It touches that device alone,
//!   but Linux gives the file to root.
//! - [`spread_from_the_start`] writes `net.core.rps_default_mask`, the CPUs
//!   that the queues of a new device begin with. `CAP_NET_ADMIN` is enough
//!   for it, and it is that of the caller's network namespace, whatever
//!   `/sys` shows. Linux has it in each version that has TCX.

use std::io;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::watcher::{Namespace, namespace};
use crate::path::lock;

const DEFAULT_MASK: &str = "/proc/sys/net/core/rps_default_mask";

/// How long to wait for another process that makes a device: it holds the
/// lock for a few milliseconds.
const PATIENCE: Duration = Duration::from_secs(1);

/// The number of each [`FromTheStart`], and its network namespace.
static NAMESPACES: Mutex<Vec<(u64, Namespace)>> = Mutex::new(Vec::new());

/// While one lives, [`make_tun`] makes TUNs that spread what they receive,
/// in the network namespace of the thread that made it.
pub(crate) struct FromTheStart(u64);

impl FromTheStart {
    pub(crate) fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        lock(&NAMESPACES).push((number, namespace()?));
        Ok(Self(number))
    }

    /// Whether one lives in this thread's network namespace.
    fn lives() -> bool {
        let namespaces = lock(&NAMESPACES);
        !namespaces.is_empty()
            && namespace().is_ok_and(|own| namespaces.iter().any(|(_, other)| *other == own))
    }

    /// End those of this thread's network namespace.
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

/// Make a TUN with `make`. `FastPath::add_tun` comes after the TUN is made:
/// where it could not spread what the TUN receives, the TUN does so from the
/// start.
///
/// Where that fails, the TUN is made without the spread, and so are those
/// after it: a process that never leaves the lock costs one wait, not one
/// for each TUN.
pub(super) fn make_tun<T>(make: impl FnOnce() -> T) -> T {
    if !FromTheStart::lives() {
        return make();
    }
    let (spread, made) = spread_from_the_start(make);
    if let Err(error) = spread {
        FromTheStart::end();
        tracing::warn!("the TUNs from now on do not spread the downlink over the CPUs: {error}");
    }
    made
}

/// Whether `/sys` shows the network namespace of device `name`, whose index
/// there is `index`. It shows the former one after `unshare --net` alone.
pub(crate) fn in_sysfs(name: &str, index: u32) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .is_ok_and(|shown| shown.trim().parse() == Ok(index))
}

/// Spread what device `name`, of index `index`, receives over the CPUs that
/// this thread may use.
///
/// It fails where `/sys` shows another network namespace, and where the
/// caller may not write the file.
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

/// Make devices with `make` whose queues spread what they receive over the
/// CPUs that this thread may use, and say whether they do.
///
/// A device that another program makes in the namespace meanwhile spreads
/// what it receives too, which does it no harm.
pub(crate) fn spread_from_the_start<T>(make: impl FnOnce() -> T) -> (io::Result<()>, T) {
    match DefaultMask::set() {
        Ok(_until_made) => (Ok(()), make()),
        Err(error) => {
            let what = format!("net.core.rps_default_mask: {error}");
            (Err(io::Error::new(error.kind(), what)), make())
        }
    }
}

/// The default mask, set until it is dropped. A process that is killed
/// meanwhile leaves it set.
struct DefaultMask {
    /// So that another thread or process does not take the mask of this one
    /// for the one to put back.
    _lock: UnixDatagram,
    before: String,
}

impl DefaultMask {
    fn set() -> io::Result<Self> {
        let cpus = allowed_cpus()?;
        let lock = lock_mask()?;
        // From here on the former mask comes back, also where Linux refuses
        // the new one.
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
            tracing::warn!("net.core.rps_default_mask is not {before} again: {error}");
        }
    }
}

/// The lock of the mask: a socket of an abstract name, which one socket of a
/// network namespace has at a time. The mask is that of the namespace too,
/// whichever `/proc` a process sees, and Linux frees the name with the
/// process.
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

/// The CPUs that this thread may use, as Linux reads a set of CPUs.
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

/// A set of CPUs in hexadecimal groups of 32 bits, the highest first.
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

    /// Of two fast paths the first goes: the TUNs of the second still spread
    /// what they receive.
    #[test]
    fn a_fast_path_that_goes_leaves_the_next_its_spread() {
        let first = FromTheStart::new().unwrap();
        // What `make_tun` does where another process holds the lock.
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

    /// Move this thread, and the threads that it starts, to a network
    /// namespace and a mount namespace of their own.
    fn isolate() {
        // SAFETY: this thread's namespaces alone.
        let status = unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
    }

    /// The mask that was there comes back after each device: also where
    /// several make theirs at once, and where one panics.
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

    /// A lock that another process keeps costs one wait of [`PATIENCE`]: the
    /// TUN is made without the spread, and the next one does not wait.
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

    /// Processes of one network namespace exclude each other also where each
    /// has a `/proc` of its own, as two containers of a pod do.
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

    /// Where Linux refuses the default mask, as in a container whose
    /// `/proc/sys` is read-only, the device is made all the same.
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
