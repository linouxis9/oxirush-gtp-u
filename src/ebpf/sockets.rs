//! The eBPF programs of [`BoundSockets`](crate::ebpf::BoundSockets).
//!
//! The crate in `ebpf/` builds this file for the eBPF target. `ebpf/build.sh`
//! rebuilds `sockets.o`, which the loader embeds.
#![no_std]
#![no_main]
// An atomic add: core's atomic types have none on this target.
#![feature(core_intrinsics)]
#![allow(internal_features)]

use core::ffi::c_void;
use core::intrinsics::{AtomicOrdering, atomic_xadd};

use aya_ebpf::Global;
use aya_ebpf::bindings::{SO_BINDTOIFINDEX, SOL_SOCKET};
use aya_ebpf::helpers::bpf_setsockopt;
use aya_ebpf::macros::{cgroup_sock, cgroup_sock_addr, map};
use aya_ebpf::maps::Array;
use aya_ebpf::programs::{SockAddrContext, SockContext};

// The interface index of the first device. Set by the loader.
#[unsafe(no_mangle)]
static DEVICE: Global<u32> = Global::new(0);

// The number of devices. Set by the loader.
#[unsafe(no_mangle)]
static COUNT: Global<u32> = Global::new(0);

// The interface indexes, `DEVICE` first. The loader sizes and fills it.
#[map]
static DEVICES: Array<u32> = Array::with_max_entries(1, 0);

// Counts the sockets that took a turn.
#[map]
static TURN: Array<u64> = Array::with_max_entries(1, 0);

const DNS: u16 = 53;

// Binds each new socket to `DEVICE`.
#[cgroup_sock(sock_create)]
pub fn bind_socket(ctx: SockContext) -> i32 {
    // SAFETY: the socket being made, whose device a program of this attach
    // type may write.
    unsafe { (*ctx.sock).bound_dev_if = DEVICE.load() };
    1
}

#[cgroup_sock_addr(connect4)]
pub fn spread_connect4(ctx: SockAddrContext) -> i32 {
    spread(&ctx)
}

#[cgroup_sock_addr(connect6)]
pub fn spread_connect6(ctx: SockAddrContext) -> i32 {
    spread(&ctx)
}

// Binds the connecting socket to the next device. Leaves DNS sockets, and
// sockets that the process bound to another device.
#[inline(always)]
fn spread(ctx: &SockAddrContext) -> i32 {
    let count = COUNT.load();
    let address = ctx.sock_addr;
    // SAFETY: the context's address, and its socket, which a program of this
    // attach type may read.
    let (port, bound) = unsafe {
        let socket = (*address).__bindgen_anon_1.sk;
        (u16::from_be((*address).user_port as u16), (*socket).bound_dev_if)
    };
    if count < 2 || port == DNS || bound != DEVICE.load() {
        return 1;
    }
    let Some(turn) = TURN.get_ptr_mut(0) else {
        return 1;
    };
    // SAFETY: the map's value, which the CPUs share, added to at once. LLVM
    // gives a relaxed add no fetch of the former value.
    let turn = unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(turn, 1) };
    let Some(&device) = DEVICES.get((turn % u64::from(count)) as u32) else {
        return 1;
    };
    let mut device = device as i32;
    // SAFETY: a helper on the context's socket, with an int and its length.
    unsafe {
        bpf_setsockopt(
            address.cast(),
            SOL_SOCKET as i32,
            SO_BINDTOIFINDEX as i32,
            (&raw mut device).cast::<c_void>(),
            size_of::<i32>() as i32,
        )
    };
    1
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
