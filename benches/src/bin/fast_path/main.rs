//! The benchmark of the fast path: G-PDUs between the TUNs of a gNB and a
//! peer behind a veth, carried by the eBPF programs or by userspace, as
//! `benches/README.md` describes. It needs root and Linux 6.6, and moves to
//! network and mount namespaces of its own, which go with it.
//!
//! ```sh
//! cargo build --release --bin fast_path
//! sudo target/release/fast_path --backend ebpf --tuns 1000 > ebpf-1000.jsonl
//! ```
//!
//! It prints one line of JSON a case: the setup, the programs, each
//! direction and size, and the round trips.

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn main() {
    linux::main();
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn main() {
    eprintln!("the benchmark of the fast path runs on Linux, on x86-64 or AArch64");
    std::process::exit(2);
}
