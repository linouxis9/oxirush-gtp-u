//! The program of [`BoundSockets`](crate::ebpf::BoundSockets): it binds each
//! socket that a process of its cgroup makes to the device `DEVICE`, as
//! `SO_BINDTODEVICE` binds it.
//!
//! This file is no module of `oxirush-gtp-u`: the crate in `ebpf/` builds it
//! for the eBPF target, and `ebpf/build.sh` rebuilds the object the loader
//! embeds, `sockets.o`.
#![no_std]
#![no_main]

use aya_ebpf::Global;
use aya_ebpf::macros::cgroup_sock;
use aya_ebpf::programs::SockContext;

/// The index of the device, which the loader gives.
#[unsafe(no_mangle)]
static DEVICE: Global<u32> = Global::new(0);

/// Bind the socket to `DEVICE`, and let the process have it.
#[cgroup_sock(sock_create)]
pub fn bind_socket(ctx: SockContext) -> i32 {
    // SAFETY: the socket being made, whose device a program of this attach
    // type may write.
    unsafe { (*ctx.sock).bound_dev_if = DEVICE.load() };
    1
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
