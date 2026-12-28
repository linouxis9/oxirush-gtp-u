# Benchmarks

These programs measure the codec, an endpoint and the fast path. They are not
part of the published crate.

| What | Command, in `benches/` |
|---|---|
| [Codec and endpoint](#codec-and-endpoint) | `cargo bench --bench packets` |
| [Comparison with go-gtp](#comparison-with-go-gtp) | `./compare.sh` |
| Packets per second through TUNs | [See below](#packets-per-second) |

## The machine

All figures are from a KVM guest of an Intel Xeon E5-2680 v4 (Broadwell, 2.4 GHz),
bound to one NUMA node. It ran Linux 7.0, Rust 1.100.0 and Go 1.27.5. No other
program ran beside it.

## Codec and endpoint

```sh
cargo bench --bench packets
```

It measures these operations, for payloads of 64 and 1,400 octets:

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

Times are medians of five rounds of commit a699b17, on 2026-12-21. The last two
rows were measured again on 2026-12-22, when a send began to keep its buffer.
Cycles, instructions and allocations are per operation. "About the same" means that the
medians are within 10 %, or that the ranges overlap.

| Operation | | ns | Lowest and highest | Cycles | Instructions | Allocations | Octets allocated | Peak memory | go-gtp against this crate |
|---|---|---|---|---|---|---|---|---|---|
| Encode, no extension header | oxirush-gtp-u | 39.6 | 38.4 to 43.5 | 110 | 270 | 0 | 0 | 3.3 MiB | |
| | go-gtp | 44.0 | 42.7 to 45.9 | 128 | 338 | 0 | 0 | 5.5 MiB | about the same |
| The same, the payload landing on a cache line | oxirush-gtp-u | 30.9 | 30.7 to 32.7 | 88 | 272 | 0 | 0 | 3.5 MiB | |
| | go-gtp | 34.4 | 34.4 to 34.6 | 99 | 338 | 0 | 0 | 5.5 MiB | 1.11× slower |
| Encode, PDU Session Container | oxirush-gtp-u | 39.7 | 38.1 to 40.5 | 107 | 272 | 0 | 0 | 3.3 MiB | |
| | go-gtp | 60.0 | 59.7 to 60.5 | 172 | 526 | 0 | 0 | 5.6 MiB | 1.51× slower |
| The same, the payload landing on a cache line | oxirush-gtp-u | 30.8 | 30.7 to 30.9 | 94 | 274 | 0 | 0 | 3.4 MiB | |
| | go-gtp | 51.8 | 51.6 to 53.8 | 148 | 525 | 0 | 0 | 5.5 MiB | 1.68× slower |
| The header in place, in front of the payload | oxirush-gtp-u | 2.1 | 2.1 to 2.2 | 6 | 14 | 0 | 0 | 3.4 MiB | go-gtp has none |
| Decode, no extension header | oxirush-gtp-u | 3.2 | 3.2 to 3.5 | 9 | 40 | 0 | 0 | 3.4 MiB | |
| | go-gtp | 8.5 | 8.5 to 8.9 | 24 | 88 | 0 | 0 | 5.5 MiB | 2.7× slower |
| Decode, PDU Session Container | oxirush-gtp-u | 11.5 | 11.5 to 12.4 | 33 | 93 | 0 | 0 | 3.4 MiB | |
| | go-gtp | 101.3 | 99.9 to 106.8 | 296 | 841 | 2 | 56 | 10.0 MiB | 8.8× slower |
| The same, then read the QFI | oxirush-gtp-u | 16.5 | 16.4 to 16.7 | 47 | 151 | 0 | 0 | 3.4 MiB | go-gtp has none |
| Endpoint to endpoint and back, no extension header, loopback | oxirush-gtp-u | 20,584 | 19,838 to 22,500 | 62,605 | 52,438 | 2 | 3,010 | 3.9 MiB | |
| | go-gtp | 39,939 | 39,293 to 42,784 | 111,339 | 92,558 | 82 | 8,736 | 10.3 MiB | 1.94× slower |

- **On a cache line**: the payload is copied to the start of a cache line, which
  is faster.

To run it, give the CPU to use. It needs Go, and `perf` for the cycles:

```sh
PERF="sudo -n perf" ./compare.sh 3
```

[`src/bin/compare.rs`](src/bin/compare.rs) describes each row.

## Packets per second

This benchmark connects a gNB and its peer with a veth pair, on one machine. Each
UE has a TUN in its own VRF. Programs of the UEs send and receive UDP datagrams.

Each UDP rate is the median of three selected one-second trials at commit 0713110,
in millions of packets per second. Parentheses give the range. An asterisk marks
a sender limit. The search kept the highest requested rate with at most 0.1%
forwarding loss. Actual offers can differ at the same target.

Uplink counts packets sent by the gNB interface. The far end discards them.
Downlink counts datagrams that reached the UE sockets, including those dropped
there. To measure application delivery, count what the receiving program reads.

Each round also repeated the selected target for three seconds to measure CPU time.
Loss exceeded 0.1% in 73 of 108 repeats across all sizes. That includes 13 of 36
with eBPF, 26 with userspace and 34 with go-gtp.

Userspace is `Endpoint::attach_tun`. With a TUN for each UE:

| 1 tunnel | eBPF | Userspace | go-gtp |
|---|---|---|---|
| Uplink, 64 octets | 1.89 (1.76 to 1.89)* | 0.81 (0.61 to 0.93) | 0.06 (0.06 to 0.07) |
| Uplink, 512 octets | 1.80 (1.73 to 1.85)* | 0.82 (0.75 to 0.86) | 0.06 (0.06 to 0.07) |
| Uplink, 1,400 octets | 1.70 (1.68 to 1.72)* | 0.71 (0.63 to 0.79) | 0.06 (0.06 to 0.06) |
| Downlink, 64 octets | 1.44 (1.22 to 1.69) | 0.59 (0.46 to 0.68) | 0.15 (0.15 to 0.16) |
| Downlink, 512 octets | 1.56 (1.32 to 1.74) | 0.68 (0.52 to 0.73) | 0.14 (0.14 to 0.15) |
| Downlink, 1,400 octets | 1.86 (1.47 to 1.90) | 0.70 (0.37 to 0.71) | 0.14 (0.13 to 0.14) |
| Round trip of 64 octets, median (µs) | 48 (46 to 51) | 94 (82 to 96) | 114 (114 to 122) |
| Round trip of 512 octets, median (µs) | 49 (43 to 53) | 80 (73 to 120) | 122 (120 to 122) |
| Round trip of 1,400 octets, median (µs) | 54 (50 to 57) | 77 (76 to 115) | 127 (111 to 134) |
| Setup of the tunnels (s) | 0.026 (0.025 to 0.031) | 0.011 (0.010 to 0.012) | 0.009 (0.009 to 0.012) |

| 1,000 tunnels | eBPF | Userspace | go-gtp |
|---|---|---|---|
| Uplink, 64 octets | 2.35 (2.28 to 2.42)* | 1.50 (1.50 to 1.50) | 0.08 (0.08 to 0.08) |
| Uplink, 512 octets | 2.22 (2.10 to 2.24)* | 1.43 (1.36 to 1.46) | 0.09 (0.08 to 0.09) |
| Uplink, 1,400 octets | 1.98 (1.97 to 2.05)* | 1.31 (1.27 to 1.35) | 0.08 (0.08 to 0.08) |
| Downlink, 64 octets | 0.70 (0.69 to 0.83) | 0.64 (0.43 to 0.82) | 0.21 (0.19 to 0.22) |
| Downlink, 512 octets | 0.77 (0.67 to 0.88) | 0.44 (0.40 to 0.55) | 0.21 (0.17 to 0.21) |
| Downlink, 1,400 octets | 1.00 (0.82 to 1.05) | 0.48 (0.39 to 0.79) | 0.19 (0.16 to 0.19) |
| Round trip of 64 octets, median (µs) | 54 (47 to 63) | 82 (79 to 85) | 111 (103 to 113) |
| Round trip of 512 octets, median (µs) | 52 (48 to 61) | 86 (76 to 112) | 113 (112 to 122) |
| Round trip of 1,400 octets, median (µs) | 59 (54 to 60) | 81 (81 to 84) | 117 (108 to 118) |
| Setup of the tunnels (s) | 9.3 (8.3 to 9.5) | 1.6 (1.6 to 1.7) | 1.3 (1.2 to 1.3) |

### UDP trials with 1,400-octet packets

Rates are medians in packets per second. The last column shows each repeat's
loss in percent. The three-second measurements recorded the forwarded rate and
loss but omitted the actual offer.

| Backend | TUNs | Direction | Offered, 1 s | Forwarded, 1 s | Forwarded, 3 s | Loss, 3 s (%) |
|---|---:|---|---:|---:|---:|---|
| eBPF | 1 | Up | 1,699,118 | 1,699,118 | 1,689,397 | 0, 0.2387, 0.0026 |
| eBPF | 1 | Down | 1,859,364 | 1,858,372 | 1,827,781 | 0.8852, 1.6734, 0.5817 |
| eBPF | 1,000 | Up | 1,982,418 | 1,982,418 | 1,969,551 | 0, 0.0549, 0 |
| eBPF | 1,000 | Down | 995,122 | 995,122 | 976,562 | 2.1709, 0.0001, 0.3743 |
| Userspace | 1 | Up | 708,000 | 708,000 | 707,010 | 0.1783, 0.3538, 0.1677 |
| Userspace | 1 | Down | 695,734 | 695,660 | 678,168 | 2.5880, 0.3392, 0 |
| Userspace | 1,000 | Up | 1,306,036 | 1,306,036 | 1,269,727 | 5.4855, 1.8662, 2.8082 |
| Userspace | 1,000 | Down | 479,898 | 479,898 | 481,085 | 0, 0.2023, 1.1165 |
| go-gtp | 1 | Up | 63,278 | 63,278 | 62,902 | 0.1298, 0.6338, 0.2859 |
| go-gtp | 1 | Down | 139,534 | 139,534 | 115,451 | 18.2729, 13.6043, 15.7546 |
| go-gtp | 1,000 | Up | 83,063 | 83,063 | 76,230 | 7.8874, 7.5999, 10.5064 |
| go-gtp | 1,000 | Down | 189,595 | 189,595 | 161,845 | 0.6610, 3.8214, 15.7457 |

### TCP throughput

One TCP stream through one TUN with an MTU of 1,400, in Gbit/s:

| | eBPF | Userspace | go-gtp |
|---|---|---|---|
| Uplink | 8.6 (8.2 to 8.6) | 1.5 (1.4 to 1.9) | 0.84 (0.80 to 0.88) |
| Downlink | 8.3 (7.7 to 8.4) | 5.4 (4.8 to 6.6) | 0.96 (0.94 to 0.96) |

To read the tables:

- With eBPF, the uplink runs on the four CPUs of the sending programs. The threads
  of the other two run on six more CPUs.
- The downlink comes from one peer, so one CPU receives it. See
  [below](#one-peer-over-virtio_net) for a network card.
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
| `--backend` | `ebpf`, `userspace`, `go-gtp`, or `direct` for the limit of the senders without a tunnel |
| `--forward n6`, `--forward n9` | [A UPF](#a-upf) instead of a gNB |
| `--tuns N` | The number of UEs |
| `--tap --rtt-samples 0` | A TAP for each UE instead of a TUN |
| `--sizes 64,1400` | The sizes of the packets |
| `--directions uplink` | Only one direction |
| `--tcp --mtu 1400` | One TCP stream instead of UDP. `--streams N` for more |
| `--family 6` | IPv6 packets of the UEs |
| `--app-cpus`, `--path-cpus`, `--n3-cpus`, `--far-gen-cpus`, `--far-cpu` | The CPUs of each role. The tables use `--far-gen-cpus 13-17 --far-cpu 1` |

The other options, the method and the output are described in
[`src/bin/fast_path/linux.rs`](src/bin/fast_path/linux.rs).

### A UPF

`--forward` measures the sessions of a UPF (`DataPath::forward`) between N3 and N6, or
between two tunnels. No results are published yet.

```sh
for way in n6 n9; do
  for backend in ebpf userspace; do
    for sessions in 1 1000; do
      sudo target/release/fast_path --forward $way --backend $backend \
        --tuns $sessions --rtt-samples 0 --far-gen-cpus 13-17 --far-cpu 1 \
        > upf-$way-$backend-$sessions.jsonl
    done
  done
done
```

Each file has both directions, with packets of 64, 512 and 1,400 octets. For N9,
measure `--no-checksum` with `ebpf` too: the programs then change the header in place.

### One peer over virtio_net

All G-PDUs of a peer arrive on one CPU. With eBPF, this CPU only removes the GTP-U
header, and Linux then spreads the packets over the CPUs by their flows.

To measure it, with a network card of each host and SSH access to the other:

```sh
sudo numactl --cpunodebind=0 --membind=0 target/release/fast_path \
  --backend ebpf --tuns 1000 --directions downlink --sizes 64,1400 \
  --n3 ens19 --far root@HOST --far-n3 ens19 --n3-net 10.33.0 \
  --far-gen-cpus 1,2 --far-cpu 3 --trial 10 --iterations 6 \
  --search-high 900000 --cpu-rate 150000
```

It copies itself to the other host and takes both network cards while it runs.
`--cpu-rate` measures the CPU time per packet at each rate that you give, such as
`100000,150000`.

### Device scale

`--setup-only` creates the TUNs, their VRFs and their tunnels, and removes them.
It prints the time of each:

```sh
sudo target/release/fast_path --backend ebpf --tuns 10000 --setup-only
```
