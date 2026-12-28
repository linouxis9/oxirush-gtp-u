# Contributing

Send a pull request with a test for each change. Sign off your commits with
`git commit -s`: this says that you agree to the
[Developer Certificate of Origin](https://developercertificate.org/).

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Tests

```sh
cargo test --all-features
```

The tests of the TUNs and of the fast path are ignored by default, because they
create network devices. Each of them uses its own network namespace:

```sh
# TUNs, without root
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="unshare --user --map-root-user --net --" \
  cargo test --features tun --test tun_linux --test tun_cleanup --test tun_ipv6 \
  -- --ignored

# Data path and fast path, as root, on Linux 6.11 or later
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo \
  cargo test --features ebpf --lib --test attach_tun_linux \
  --test attach_tun_process_linux --test data_path_linux --test forwarding_linux --test ebpf_linux \
  --test signals_linux -- --ignored
```

If your distribution does not allow user namespaces, as Ubuntu does not, use
`sudo unshare --net` for the first one.

This test compares the encoder with Wireshark. It needs tshark 4.4 or later:

```sh
cargo test --test wireshark -- --ignored
```

## eBPF programs

The compiled programs are committed. After a change of a source, run
`ebpf/build.sh` and commit the new objects too. It needs `bpf-linker`, and the
nightly toolchain of `ebpf/rust-toolchain.toml` with `rust-src`. CI builds the
objects again and compares.

| Object in `src/ebpf` | Its source | What it does |
|---|---|---|
| `gtpu.o` | `programs.rs` | The shortcuts of `FastPath` |
| `forward.o` | `forward.rs` | The sessions of `DataPath::forward` |
| `sockets.o` | `sockets.rs` | `BoundSockets` |

## Fuzzing

The fuzz targets use [cargo-fuzz](https://crates.io/crates/cargo-fuzz):

```sh
cargo +nightly fuzz run decode -- -max_total_time=60
```

| Target | What it fuzzes |
|---|---|
| `decode` | The decoder |
| `tree` | The trees of GTP-U messages |
| `icmpv6` | ICMPv6 messages and their trees |
| `filters` | The packet filters |
| `answers` | The answers of an endpoint |
| `frames` | The answers of the test UPF in an Ethernet session |
| `split`, `coalescer`, `read` | How a `DataPath` splits and merges packets |
| `carried_downlink` | The downlink of a `DataPath` |

CI runs each target for a minute on every push, and for an hour or more on most days.

## Benchmarks

See [benches/README.md](benches/README.md).
