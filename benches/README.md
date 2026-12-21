# Benchmarks

These programs measure the codec, an endpoint and the fast path. They are not
part of the published crate.

| What | Command, in `benches/` |
|---|---|
| [Codec and endpoint](#codec-and-endpoint) | `cargo bench --bench packets` |
| [Comparison with go-gtp](#comparison-with-go-gtp) | `./compare.sh` |
| [Packets per second through TUNs](#packets-per-second) | `sudo target/release/fast_path --backend ebpf` |

## The machine

All figures are from a KVM guest of an Intel Xeon E5-2680 v4 (Broadwell,
2.4 GHz), bound to one NUMA node. It ran Linux 7.0, Rust 1.100.0 and Go 1.27.4,
with the code of 0.4.0, on 2026-12-19. The machine was almost idle before each
run.

## Codec and endpoint

Each time is the median of five runs. Most runs of a row are within 12 % of each
other. The round trip varies most, by up to 41 %.

| | 64 octets of payload | 1,400 octets |
|---|---|---|
| Build and encode into a buffer that is used again | 34 ns | 59 ns |
| Build and encode into a new buffer | 57 ns | 147 ns |
| Write the header in front of the payload, where it lies | 16 ns | 16 ns |
| Decode: no extension header | 14 ns | 14 ns |
| The same, with the PDU Session Container | 61 ns | 61 ns |
| The same, with three extension headers | 87 ns | 87 ns |
| Decode, then copy the message out of the datagram (`into_owned`): no extension header | 45 ns | 127 ns |
| The same, with the PDU Session Container | 97 ns | 175 ns |
| The same, with three extension headers | 122 ns | 221 ns |
| From an endpoint to the test peer and its echo back, over the loopback interface | 21.1 µs | 23.2 µs |

- **Build and encode** creates an uplink G-PDU with its PDU Session Container.
- **Decode** neither copies nor allocates. Without an extension header is usual
  on S1-U, and with the container on N3.
- `into_owned` copies the payload and the extension headers.

To run some of the benchmarks only, give a part of their name:

```sh
cargo bench --bench packets -- decode
```

To see where the time goes, profile one of them for ten seconds:

```sh
cargo bench --bench packets -- --profile-time 10 endpoint/round-trip/1400
go tool pprof -top target/criterion/endpoint/round-trip/1400/profile/profile.pb
```

`PROFILE=flamegraph` in the environment writes `flamegraph.svg` instead.

## Comparison with go-gtp

[go-gtp](https://github.com/wmnsk/go-gtp) v0.8.12 is a GTP library for Go. Both
programs handle the same G-PDUs of 1,400 octets, in turn, on one CPU.

Times are medians of ten rounds. Cycles, instructions and allocations are per
operation. "About the same" means that the medians are within 10 %, or that the
ranges overlap.

| Operation | | ns | Lowest and highest | Cycles | Instructions | Allocations | Octets allocated | Peak memory | go-gtp against this crate |
|---|---|---|---|---|---|---|---|---|---|
| Encode, no extension header | oxirush-gtp-u | 47.2 | 46.4 to 52.1 | 136 | 322 | 0 | 0 | 3.4 MiB | |
| | go-gtp | 45.2 | 42.7 to 46.2 | 130 | 338 | 0 | 0 | 5.5 MiB | about the same |
| The same, the payload landing on a cache line | oxirush-gtp-u | 36.4 | 35.8 to 37.5 | 103 | 324 | 0 | 0 | 3.4 MiB | |
| | go-gtp | 34.6 | 34.3 to 35.1 | 99 | 338 | 0 | 0 | 5.6 MiB | about the same |
| Encode, PDU Session Container | oxirush-gtp-u | 53.4 | 51.3 to 56.2 | 148 | 352 | 0 | 0 | 3.4 MiB | |
| | go-gtp | 60.3 | 59.7 to 62.4 | 172 | 526 | 0 | 0 | 5.5 MiB | 1.13× slower |
| The same, the payload landing on a cache line | oxirush-gtp-u | 42.8 | 40.4 to 56.1 | 116 | 354 | 0 | 0 | 3.3 MiB | |
| | go-gtp | 51.4 | 51.3 to 53.4 | 148 | 525 | 0 | 0 | 5.6 MiB | about the same |
| The header in place, in front of the payload | oxirush-gtp-u | 12.1 | 11.9 to 12.5 | 34 | 135 | 0 | 0 | 3.4 MiB | no counterpart in go-gtp |
| Decode, no extension header | oxirush-gtp-u | 3.2 | 3.1 to 3.3 | 9 | 40 | 0 | 0 | 3.3 MiB | |
| | go-gtp | 8.6 | 8.5 to 9.0 | 24 | 88 | 0 | 0 | 5.5 MiB | 2.7× slower |
| Decode, PDU Session Container | oxirush-gtp-u | 51.9 | 50.3 to 79.4 | 144 | 337 | 0 | 0 | 3.4 MiB | |
| | go-gtp | 103.0 | 100.6 to 114.5 | 302 | 842 | 2 | 56 | 10.0 MiB | 2.0× slower |
| The same, then read the QFI | oxirush-gtp-u | 57.7 | 56.6 to 85.4 | 158 | 418 | 0 | 0 | 3.4 MiB | no counterpart in go-gtp |
| Endpoint to endpoint and back, no extension header, loopback | oxirush-gtp-u | 23,708 | 22,287 to 24,782 | 67,240 | 59,149 | 4 | 5,826 | 7.2 MiB | |
| | go-gtp | 39,398 | 38,154 to 40,086 | 112,164 | 92,254 | 82 | 8,736 | 10.1 MiB | 1.66× slower |

- **On a cache line**: the payload is copied to the start of a cache line, which
  is faster.
- **Decode, no extension header** depends on the compiler: 3.2 ns here, but
  8.7 ns in a build that inlines less.

To run it, give the CPU to use. It needs Go, and `perf` for the cycles:

```sh
PERF="sudo -n perf" ./compare.sh 3
```

[`src/bin/compare.rs`](src/bin/compare.rs) describes each row.
[`results/round-trip-0.4.0.md`](results/round-trip-0.4.0.md) explains why the
round trip is slower than in 0.3.

## Packets per second

This benchmark connects a gNB and its peer with a veth pair, on one machine. Each
UE has a TUN in its own VRF. Programs of the UEs send and receive UDP datagrams.

A rate is the highest at which at most 0.1 % of the packets is lost, in millions
of packets per second. Each figure is the median of three rounds, with the lowest
and the highest. With a *, the sending programs were the limit: the path carries
at least this rate.

With a TUN for each UE:

| 1 tunnel | eBPF | `DataPath` | `Endpoint` | go-gtp |
|---|---|---|---|---|
| Uplink, 64 octets | 1.83 (1.80 to 2.00)* | 0.70 (0.60 to 0.94) | 0.15 (0.09 to 0.17) | 0.07 (0.07 to 0.08) |
| Uplink, 512 octets | 1.79 (1.71 to 1.96)* | 0.59 (0.54 to 0.63) | 0.16 (0.09 to 0.17) | 0.06 (0.06 to 0.07) |
| Uplink, 1,400 octets | 1.61 (1.48 to 1.66)* | 0.67 (0.53 to 0.72) | 0.12 (0.12 to 0.15) | 0.06 (0.05 to 0.06) |
| Downlink, 64 octets | 1.09 (0.63 to 1.28) | 0.37 (0.28 to 0.38) | 0.18 (0.16 to 0.20) | 0.14 (0.13 to 0.14) |
| Downlink, 512 octets | 1.07 (1.05 to 1.37) | 0.31 (0.29 to 0.34) | 0.17 (0.16 to 0.18) | 0.13 (0.13 to 0.13) |
| Downlink, 1,400 octets | 1.14 (0.71 to 1.31) | 0.29 (0.28 to 0.29) | 0.16 (0.15 to 0.16) | 0.00 (0.00 to 0.00) |
| Round trip of 64 octets, median (µs) | 55 (50 to 74) | 87 (82 to 88) | 89 (85 to 94) | 117 (108 to 133) |
| Round trip of 512 octets, median (µs) | 60 (55 to 68) | 87 (86 to 88) | 97 (86 to 98) | 118 (106 to 128) |
| Round trip of 1,400 octets, median (µs) | 52 (47 to 74) | 84 (83 to 87) | 92 (83 to 95) | 124 (119 to 126) |
| Setup of the tunnels (s) | 0.021 (0.017 to 0.024) | 0.003 (0.003 to 0.003) | 0.002 (0.002 to 0.002) | 0.007 (0.007 to 0.027) |

| 1,000 tunnels | eBPF | `DataPath` | `Endpoint` | go-gtp |
|---|---|---|---|---|
| Uplink, 64 octets | 2.22 (1.46 to 2.26)* | 1.55 (1.52 to 1.63) | 0.84 (0.84 to 0.88) | 0.09 (0.08 to 0.09) |
| Uplink, 512 octets | 2.11 (2.06 to 2.21)* | 1.42 (1.31 to 1.49) | 0.81 (0.80 to 0.85) | 0.09 (0.09 to 0.09) |
| Uplink, 1,400 octets | 1.90 (1.83 to 2.03)* | 1.31 (1.23 to 1.37) | 0.80 (0.79 to 0.82) | 0.08 (0.08 to 0.09) |
| Downlink, 64 octets | 0.74 (0.57 to 1.03) | 0.49 (0.44 to 0.85) | 0.13 (0.10 to 0.13) | 0.09 (0.08 to 0.11) |
| Downlink, 512 octets | 0.74 (0.70 to 1.05) | 0.42 (0.41 to 0.81) | 0.11 (0.11 to 0.12) | 0.11 (0.08 to 0.11) |
| Downlink, 1,400 octets | 0.63 (0.57 to 1.10) | 0.47 (0.43 to 0.49) | 0.11 (0.11 to 0.12) | 0.07 (0.06 to 0.09) |
| Round trip of 64 octets, median (µs) | 56 (53 to 60) | 81 (80 to 84) | 85 (83 to 96) | 114 (111 to 124) |
| Round trip of 512 octets, median (µs) | 57 (57 to 65) | 112 (80 to 116) | 89 (84 to 97) | 111 (111 to 120) |
| Round trip of 1,400 octets, median (µs) | 58 (57 to 61) | 99 (84 to 120) | 92 (85 to 95) | 115 (113 to 126) |
| Setup of the tunnels (s) | 7.8 (7.7 to 8.2) | 2.1 (2.1 to 2.3) | 1.2 (1.2 to 1.2) | 1.3 (1.3 to 1.4) |

With a TAP for each UE, for Ethernet sessions:

| 1 tunnel | eBPF | `DataPath` | `Endpoint` |
|---|---|---|---|
| Uplink, 64 octets | 1.67 (1.66 to 1.67)* | 0.86 (0.71 to 0.89) | 0.16 (0.12 to 0.17) |
| Uplink, 512 octets | 1.52 (1.43 to 1.72)* | 0.75 (0.67 to 0.78) | 0.13 (0.12 to 0.16) |
| Uplink, 1,400 octets | 1.25 (1.22 to 1.27)* | 0.84 (0.65 to 0.85) | 0.15 (0.13 to 0.16) |
| Downlink, 64 octets | 1.19 (1.12 to 1.31) | 0.21 (0.20 to 0.22) | 0.19 (0.16 to 0.19) |
| Downlink, 512 octets | 1.12 (1.00 to 1.47) | 0.21 (0.20 to 0.22) | 0.17 (0.16 to 0.18) |
| Downlink, 1,400 octets | 1.05 (0.92 to 1.46) | 0.19 (0.17 to 0.19) | 0.17 (0.13 to 0.17) |
| Setup of the tunnels (s) | 0.032 (0.028 to 0.033) | 0.007 (0.006 to 0.007) | 0.005 (0.005 to 0.005) |

| 1,000 tunnels | eBPF | `DataPath` | `Endpoint` |
|---|---|---|---|
| Uplink, 64 octets | 1.91 (1.88 to 2.15)* | 1.60 (1.44 to 1.67) | 0.86 (0.81 to 0.86) |
| Uplink, 512 octets | 1.71 (1.65 to 1.73)* | 1.54 (1.46 to 1.57) | 0.84 (0.80 to 0.84) |
| Uplink, 1,400 octets | 1.33 (1.33 to 1.36)* | 1.39 (1.37 to 1.46) | 0.82 (0.78 to 0.86) |
| Downlink, 64 octets | 0.94 (0.82 to 0.94) | 0.47 (0.42 to 0.49) | 0.05 (0.04 to 0.11) |
| Downlink, 512 octets | 0.70 (0.59 to 0.81) | 0.41 (0.41 to 0.70) | 0.13 (0.09 to 0.14) |
| Downlink, 1,400 octets | 0.70 (0.50 to 0.72) | 0.45 (0.41 to 0.74) | 0.11 (0.11 to 0.13) |
| Setup of the tunnels (s) | 9.4 (9.1 to 9.4) | 2.5 (2.4 to 2.9) | 1.8 (1.8 to 1.8) |


To read the tables:

- The uplink runs on the four CPUs of the sending programs.
- The downlink comes from one peer, so one CPU receives it. The fast path does not
  spread it here, because XDP on a veth breaks the checksums of packets from the
  same host. See [below](#one-peer-over-virtio_net) for a network card.
- go-gtp lost more than 0.1 % of the downlink of 1,400 octets with one TUN, at
  every rate.
- go-gtp sends no PDU Session Container, so its G-PDUs are 8 octets shorter. Its
  socket has the receive buffer of an endpoint, 8 MiB.

### Run it

It needs root, Linux 6.6 and the `ip` tool. It works in network namespaces of its
own, which it removes at the end.

```sh
cargo build --release --bin fast_path
sudo target/release/fast_path --backend ebpf --tuns 1000 > ebpf-1000.jsonl
```

For go-gtp, build its side first:

```sh
(cd compare && CGO_ENABLED=0 go build -buildvcs=false -o ../target/relay ./relay)
sudo target/release/fast_path --backend go-gtp --relay target/relay > go-gtp-1.jsonl
```

The most useful options:

| Option | Effect |
|---|---|
| `--backend` | `ebpf`, `data-path`, `userspace`, `go-gtp`, or `direct` for the limit of the senders without a tunnel |
| `--tuns N` | The number of UEs |
| `--tap --rtt-samples 0` | A TAP for each UE instead of a TUN |
| `--sizes 64,1400` | The sizes of the packets |
| `--directions uplink` | Only one direction |
| `--tcp --mtu 1400` | One TCP stream instead of UDP. `--streams N` for more |
| `--family 6` | IPv6 packets of the UEs |
| `--app-cpus`, `--path-cpus`, `--n3-cpus`, `--far-gen-cpus`, `--far-cpu` | The CPUs of each role. The tables use `--far-gen-cpus 13-17 --far-cpu 1` |

The other options, the method and the output are described in
[`src/bin/fast_path/linux.rs`](src/bin/fast_path/linux.rs).

### One peer over virtio_net

All G-PDUs of a peer arrive on one CPU. When this CPU is too slow, the XDP
program `steer` spreads them over two. There are no figures for this version
yet.

To measure it, with a network card of each host and SSH access to the other:

```sh
sudo numactl --cpunodebind=0 --membind=0 target/release/fast_path \
  --backend ebpf --tuns 1000 --directions downlink --sizes 64,1400 \
  --n3 ens19 --far root@HOST --far-n3 ens19 --n3-net 10.33.0 \
  --far-gen-cpus 1,2 --far-cpu 3 --trial 10 --trial-warmup 6 --iterations 6 \
  --search-high 900000 --cpu-rate 150000 --cpu-rate-warmup 8
```

It copies itself to the other host and takes both network cards while it runs.
`--no-steer` measures without `steer`.

### Device scale

`--setup-only` creates the TUNs, their VRFs and their tunnels, and removes them.
It prints the time of each:

```sh
sudo target/release/fast_path --backend ebpf --tuns 10000 --setup-only
```
