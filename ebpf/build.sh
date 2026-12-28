#!/bin/sh
# Rebuild the eBPF objects embedded in oxirush-gtp-u: src/ebpf/gtpu.o from
# src/ebpf/programs.rs, src/ebpf/sockets.o from src/ebpf/sockets.rs, and
# src/ebpf/forward.o from src/ebpf/forward.rs.
#
# Needs rustup, bpf-linker in the PATH, and the nightly toolchain that
# rust-toolchain.toml pins, with rust-src: `rustup toolchain install` in this
# directory installs it.
#
# The build runs in build/, where programs.toml is the Cargo.toml and
# config.toml the .cargo/config.toml of a crate of its own.
set -eu
cd "$(dirname "$0")"
mkdir -p build/.cargo
cp programs.toml build/Cargo.toml
cp programs.lock build/Cargo.lock
cp config.toml build/.cargo/config.toml
cp rust-toolchain.toml build/rust-toolchain.toml
for program in gtpu sockets forward; do
    # Version 3 of the eBPF instructions (Linux 5.12) has the atomic add of
    # `sockets`, and 32-bit operations, which make `gtpu` shorter.
    (cd build && cargo rustc --release --locked --bin "$program" -- -C target-cpu=v3)
    cp "${CARGO_TARGET_DIR:-build/target}/bpfel-unknown-none/release/$program" "../src/ebpf/$program.o"
done
