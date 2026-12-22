//! Mounts of a test's own thread, for a `/proc` as a container or another kernel has
//! it.

use std::ffi::CStr;
use std::io;

// The thread gets a network and a mount namespace. No mount of it reaches another
// namespace.
pub(super) fn isolate() {
    // SAFETY: this thread's namespaces alone.
    let status = unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    mount(None, c"/", None, libc::MS_REC | libc::MS_PRIVATE);
}

pub(super) fn mount(
    source: Option<&CStr>,
    target: &CStr,
    kind: Option<&CStr>,
    flags: libc::c_ulong,
) {
    let pointer = |text: Option<&CStr>| text.map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: the C strings outlive the call.
    let status = unsafe {
        libc::mount(
            pointer(source),
            target.as_ptr(),
            pointer(kind),
            flags,
            std::ptr::null(),
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
}

// As in most containers.
pub(super) fn make_proc_sys_read_only() {
    mount(Some(c"/proc/sys"), c"/proc/sys", None, libc::MS_BIND);
    let read_only = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY;
    mount(None, c"/proc/sys", None, read_only);
}

// As with a kernel that has no IPv6. Linux still takes IPv6 addresses.
pub(super) fn hide_ipv6_settings() {
    mount(None, c"/proc/sys/net/ipv6", Some(c"tmpfs"), 0);
}
