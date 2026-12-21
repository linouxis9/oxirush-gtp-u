//! Runs a function with only some capabilities, to check what the documentation
//! says about them. `tests/ebpf_linux.rs` has a copy.

use std::io;

pub(crate) const CAP_NET_ADMIN: u32 = 12;
pub(crate) const CAP_BPF: u32 = 39;

// Runs `f` as another user than root, with only the capabilities `rights`. The
// threads that it starts have the same.
pub(crate) fn with_rights<T>(rights: &[u32], f: impl FnOnce() -> T) -> T {
    // Version 3 of the header and this thread, then the effective, the
    // permitted and the inheritable set, each with the lower half first
    // (capset(2)).
    let header = [0x2008_0522_u32, 0];
    let mut sets = [0_u32; 6];
    let call = |number, sets: &mut [u32; 6]| {
        // SAFETY: the header and the sets have the layout of version 3.
        let status = unsafe { libc::syscall(number, header.as_ptr(), sets.as_mut_ptr()) };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
    };
    // The files that `f` opens are asked for by this user.
    let user = |id| {
        // SAFETY: the user of this thread's file accesses alone. The call
        // gives the user that it was.
        unsafe { libc::setfsuid(id) as libc::uid_t }
    };
    call(libc::SYS_capget, &mut sets);
    let mut all = sets;
    let former = user(1000);
    let rights = rights.iter().fold(0_u64, |set, right| set | 1 << right);
    (sets[0], sets[3]) = (rights as u32, (rights >> 32) as u32);
    call(libc::SYS_capset, &mut sets);
    let result = f();
    call(libc::SYS_capset, &mut all);
    user(former);
    result
}
