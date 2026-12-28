//! Measures the packets per second that the fast path, userspace and go-gtp
//! carry between the TUNs of a gNB and its peer, or through a UPF.
//!
//! ```sh
//! cargo build --release --bin fast_path
//! sudo target/release/fast_path --backend ebpf --tuns 1000 > ebpf-1000.jsonl
//! ```
//!
//! It needs root and Linux 6.6, and prints one line of JSON per result.
//! `linux.rs` describes the method, the options and the output.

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
