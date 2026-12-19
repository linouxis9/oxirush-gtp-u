# Benchmarks of oxirush-gtp-u

A package of its own, which the published crate does not have. It times a
G-PDU through the codec and through an endpoint with
[criterion](https://crates.io/crates/criterion), and profiles them with
[pprof](https://crates.io/crates/pprof).

```sh
cargo bench --bench packets                 # every benchmark
cargo bench --bench packets -- decode       # those whose name has it

# Ten seconds of one benchmark under the profiler, then where the time went
cargo bench --bench packets -- --profile-time 10 endpoint/round-trip/1400
go tool pprof -top target/criterion/endpoint/round-trip/1400/profile/profile.pb
```

The profile is one that Go's `pprof` reads. With `PROFILE=flamegraph` in
the environment it is `flamegraph.svg`, in the same directory.

`compare.sh` prints the table that compares the crate with go-gtp:
`src/bin/compare.rs` and `compare/main.go` run the same operations on the
same G-PDUs, and `go build` fetches the version of go-gtp that
`compare/go.mod` pins.

```sh
PERF="sudo -n perf" benches/compare.sh 3    # on core 3
```

## Figures

On core 2 of an Intel Xeon E5-2680 v4 (Broadwell, 2.4 GHz; a KVM guest bound
to NUMA node 0; Linux 7.0), with Rust 1.100.0 and glibc 2.43, at 04de366 on
2026-11-15, the median of ten runs, each the median of criterion's samples.
The ten runs of a row were within 11 % of each other, but for the round trip
(up to 33 %) and for the copied decodes and the encodes of 1,400 octets (15
to 28 %). The G-PDU that is encoded is an uplink one with its
PDU Session Container, built in the timed call; those that are decoded have
no extension header, as on S1-U, that container, as on N3, or three
extension headers, of which one is kept as octets:

| | 64 octets of payload | 1,400 octets |
|---|---|---|
| Build and encode into a buffer that is used again | 82 ns | 101 ns |
| Build and encode into a new buffer | 111 ns | 211 ns |
| Decode, the payload left in the datagram: no extension header | 14 ns | 14 ns |
| The same, with the PDU Session Container | 61 ns | 61 ns |
| The same, with three extension headers | 119 ns | 118 ns |
| Decode, the payload copied: no extension header | 26 ns | 90 ns |
| The same, with the PDU Session Container | 73 ns | 136 ns |
| The same, with three extension headers | 130 ns | 219 ns |
| From an endpoint to the test peer and its echo back, over the loopback interface | 18.5 µs | 19.8 µs |

Four fifths of the round trip are its four system calls, and the codec is
under 2% of it. A message whose payload stays in the datagram allocates the list of its
extension headers when it has any, and the octets of a header that is kept
as received.

An endpoint finds the tunnel that an Error Indication names, and the tunnels
of a UE that `remove_ran` removes, by walking through its tunnels: the
benchmarks `tunnels/unmatched-error-indication` and
`tunnels/install-remove-ran` time them with 1,000 and 100,000 tunnels.

## Against go-gtp

[go-gtp](https://github.com/wmnsk/go-gtp) v0.8.12 on the same G-PDUs of
1,400 octets, built before they are timed, each program on core 3 of the
machine above (Go 1.27.4), at 04de366. Each side ran once a round, in turns,
ten rounds (ten runs of `compare.sh` with `ROUNDS=1`): a time is the median
of the ten, beside the lowest and the highest. Cycles and instructions are
per operation, the median of those of `perf stat`, user and kernel. Peak
memory is that of the whole program. The last column says how much slower
or faster go-gtp is than this crate: "about the same" when the medians are
within 10 %, which two builds of the same code can differ by, or the ten
times overlap; they overlap for none here.

| Operation | | ns | Lowest and highest | Cycles | Instructions | Allocations | Octets allocated | Peak memory | go-gtp against this crate |
|---|---|---|---|---|---|---|---|---|---|
| Encode, no extension header | oxirush-gtp-u | 47.3 | 46.4 to 50.6 | 136 | 297 | 0 | 0 | 2.7 MiB | |
| | go-gtp | 35.8 | 35.7 to 35.9 | 103 | 338 | 0 | 0 | 5.6 MiB | 1.3× faster |
| Encode, PDU Session Container | oxirush-gtp-u | 69.1 | 68.6 to 70.1 | 204 | 688 | 0 | 0 | 2.7 MiB | |
| | go-gtp | 58.3 | 57.9 to 58.5 | 168 | 526 | 0 | 0 | 5.6 MiB | 1.2× faster |
| Decode, no extension header | oxirush-gtp-u | 18.1 | 17.7 to 19.0 | 50 | 106 | 0 | 0 | 2.7 MiB | |
| | go-gtp | 8.2 | 8.2 to 8.5 | 23 | 88 | 0 | 0 | 5.5 MiB | 2.2× faster |
| Decode, PDU Session Container | oxirush-gtp-u | 76.2 | 75.6 to 89.1 | 218 | 535 | 1 | 416 | 2.7 MiB | |
| | go-gtp | 103.5 | 100.1 to 106.4 | 299 | 846 | 2 | 56 | 10.1 MiB | 1.4× slower |
| Endpoint to endpoint and back, no extension header, loopback | oxirush-gtp-u | 18,038 | 16,990 to 22,994 | 50,858 | 46,690 | 4 | 5,623 | 2.9 MiB | |
| | go-gtp | 38,141 | 37,478 to 48,417 | 110,172 | 91,379 | 82 | 8,736 | 10.2 MiB | 2.1× slower |

`benches/compare.sh 3` runs every row on core 3, and fetches go-gtp at the
version that it pins; perf may need `PERF="sudo -n perf"`.

## The fast path

`src/bin/fast_path/` measures G-PDUs between the TUNs of a gNB and a peer
on N3, carried by the eBPF programs of the feature `ebpf` (`--backend
ebpf`), by an endpoint's tasks in userspace (`userspace`) or by the threads
of a `DataPath` (`data-path`). It needs root,
Linux 6.6 and the `ip` tool (`bpftool` too, for the programs' translated
instructions), and moves to network and mount namespaces of its own, which
go with it.

```sh
cargo build --release --bin fast_path
sudo target/release/fast_path --backend ebpf --tuns 1000 --dump DIR > ebpf-1000.jsonl
```

The backend `go-gtp` carries the same tunnels in userspace with go-gtp's
`UPlaneConn`, in the program `compare/relay`, which makes the TUNs and
reads them, a goroutine each, and hands what the connection receives to
them from as many goroutines as the path has CPUs. The benchmark gives each
of its TUNs a VRF, the UE's address and a default route, as the endpoint's
have. go-gtp sends a G-PDU without a PDU Session Container, 8 octets
shorter than the endpoint's.

```sh
(cd compare && CGO_ENABLED=0 go build -buildvcs=false -o ../target/relay ./relay)
sudo target/release/fast_path --backend go-gtp --relay target/relay --tuns 1000 > go-gtp-1000.jsonl
```

Two namespaces are joined by a veth with one queue each way, as a network
card's queue, and RPS spreads what each end receives over the CPUs of its
side (below). On the near one, `n3`, an endpoint
at 10.200.0.1 has one tunnel and one TUN for each UE, each TUN in a VRF of
its own, and the fast path with the backend `ebpf`. A UE's programs are UDP
sockets bound to its TUN, over IPv4 or, with `--family 6`, over IPv6 (the
TUN then has an IPv6 address alone); N3 is IPv4 either way. On the far one, `n3peer`, Linux drops the
G-PDUs of the uplink as soon as it receives them, since their MAC address
is not its own, on the far CPUs that it spreads them over by their flows;
a generator sends those of the downlink to every tunnel in turn, as one
UPF or, with `--upfs N`, as N UPFs at addresses of their own; and a
reflector sends back, in its tunnel, each packet of one more UE.

The datagrams of each way are spread over 32 inner flows, or one a TUN.
`--flows N` gives their number: with `--flows 1`, every generator sends
the same inner 5-tuple, and one socket of the UE receives it.
`--udp-segment N` has each message of the uplink carry N datagrams by
UDP_SEGMENT, which Linux splits before the endpoint or `encap` sees them.
`--filters N` gives each TUN on the fast path or the data path N filters
of the uplink that its packets fail at their last component, the traffic
class, before the target of the rest: what the classes cost `encap` or the
data path's threads, which run none with `--filters 0`, the default.

`--tcp` measures one TCP stream through the first TUN instead of the
datagrams, each way of `--directions`. A UE's program connects to a server
of the far side and sends, or receives what the server sends. The server
is behind a UPF at 10.200.0.4, which is this crate's fast path in the far
namespace, so that the far side carries the stream in the kernel too; what
the fast path leaves, the UPF carries in userspace, as a UPF's slow path.
The TUNs keep Linux's MTU, 1,500, unless `--mtu` gives another: a full
segment of 1,500 octets does not fit in a G-PDU on a veth of 1,500, and
goes through userspace on both sides, in G-PDUs that Linux fragments.

`--streams N` has `--tcp` measure N streams through the one tunnel of the
first TUN, with one host: each from its own port of the UE, so that a data
path that spreads a tunnel's downlink by flow can give them to several
threads. The senders and receivers of the streams take the CPUs of the
UE's programs (`--app-cpus`) and of the far side (`--far-gen-cpus` and
`--far-cpu`) in turn, one stream on each first. The case gives the total
goodput and that of each stream (`stream_gbps`), and `far_cpus_busy`
says whether the far side, rather than the path, was the bound.

The TCP rows of the crate's README run `--tcp --streams 4 --mtu 1400
--rtt-samples 0`: with a TUN of 1,400 octets, a full segment fits in a
G-PDU on the veth of 1,500, so the far UPF carries the streams in the
kernel and the near side is the bound.

The near side's delivery is counted where the far side cannot lose it: the
uplink as the packets that `n3` transmitted, the downlink as the datagrams
that reached the UE's sockets, read or dropped there. The backend `direct`
sends the same datagrams over the veth without a tunnel, from the same
threads: what it carries is what the generators and the far side can
carry, which must be more than the tunnels carry.

Each case is one line of JSON:

- `setup`: the time to make the TUNs and their tunnels, and to put them on
  the fast path (`seconds`), the time until the last TUN's `uplink` was on
  (`uplinks_seconds`: `add_tun` returns before), and what the host's slab
  memory grew by meanwhile, per TUN (`slab_kb_per_tun`, from
  `/proc/meminfo`);
- `teardown`: the time from the drop of the tunnels and the TUNs to the end
  of the removal of the TUNs and their VRFs (`tun::retired`);
- `program`: each program's verified instructions, its translated and
  compiled sizes in octets, and its helper calls and map lookups;
- `rate`: for each direction and size, the highest rate that loses at most
  0.1 % (`no_drop_pps`, `no_drop_bps` of the inner packets), found by
  bisection under what the generators reach as fast as they can, with the
  CPU time per packet of each side at that rate and the counters of IP and
  UDP, of both families, that say where the packets went. `generator_bound` says that the
  generators could not reach a loss: the rate is then theirs. Each of its
  `trials` says the rate asked, the rates offered and delivered, the loss,
  what the CPUs' backlogs dropped, and how many times a CPU ran out of its
  time or budget for the network cards (`squeezed`, the `time_squeeze` of
  `/proc/net/softnet_stat`);
- `round_trip`: the round trips through the reflector at a low rate, their
  median, 99th and 99.9th percentiles and the highest. The UE's program and
  the reflector poll their sockets without sleeping: the time is the
  path's, and not that of a thread that wakes;
- `tcp`: for each direction, the TCP stream's goodput over `--cpu-trial`
  seconds after one of start, the segments that `n3` carried each way, the
  sender's MSS and retransmissions, and the busy share of each CPU.

The threads and the devices' receive work are bound to CPUs by role:

- `--app-cpus`: the UEs' programs, which send the uplink, and whose
  sending runs the program `uplink`; and the sinks of the downlink. The
  TCP stream's UE end is on the first;
- `--path-cpus`: the endpoint's threads, which carry what is not short-cut;
- `--n3-cpus`: what `n3` receives and the program `decap`, spread over
  them by RPS, which hashes the outer header of a G-PDU: one UPF's G-PDUs
  stay on one CPU; with `direct`, the path CPUs instead. Behind `decap`,
  what Linux does with the packet that the TUN receives, up to the UE's
  socket, is spread over the path CPUs;
- `--far-gen-cpus`: the generators of the downlink; with `--far-cpu`, what
  `n3peer` receives, and what the far side's fast path receives for the TCP
  stream. The stream's server end is on `--far-cpu`;
- `--reflect-cpu`: the reflector of the round trips.

The busy time of each side and of each CPU is read from `/proc/stat`,
without the generators' time in user mode, and each trial counts what the
CPUs' backlogs dropped (`/proc/net/softnet_stat`). The defaults are CPUs 2
to 17, one NUMA node of the machine below.

The search and the CPU time take these options:

- `--trial S` and `--iterations N`: the seconds of each trial of the
  search, and the number of its bisections;
- `--trial-warmup S`: with two hosts, each trial first runs its rate for S
  seconds unmeasured, so that a fast path that changes what it does by the
  load (`steer`) is measured in its steady state;
- `--search-high PPS`: the upper bound of the bisection, where it is above
  the default, 1.5 times what the trial at the generators' full speed
  delivered: a path that delivers less under overload than below its limit
  has its limit above that;
- `--cpu-rate PPS`: after the search, one trial of `--cpu-trial` seconds at
  that rate, the same for every variant, gives the CPU time per packet
  there (`cpu_at_rate`); `--cpu-rate-warmup S` runs the rate S seconds
  before it;
- `--hold-rate PPS` and `--hold-seconds S` (60 by default): after the
  search, the rate is held for S seconds, and the line says the loss and
  what the steering of the downlink did meanwhile (`hold`: its turns, and
  the seconds steered);
- `--no-steer`: the backend `ebpf` loads the fast path without `steer`
  (`Options::steer_downlink` off).

### Two hosts

With `--n3 DEVICE --far HOST --far-n3 DEVICE`, N3 is a network card of each
of two hosts, as a UPF's link: the benchmark takes the near host's device
into its namespace, with address 1 of N3's network, and gives it back up
when it ends. It copies its own binary to `/root/oxirush-bench/` of the far
host and starts it there over ssh (`--far root@HOST`, a key and no
password; `--known-hosts FILE` gives the far host's key). The far side
takes its device, with address 4, and is either:

- with `--tcp`, the UPF and the server of one TCP stream through one TUN,
  in one direction: the uplink's goodput is what the server acknowledged,
  the octets that the UE's program sent less those that its socket still
  holds, and the far side says what it received or sent (`far`);
- or, for the datagrams of one UPF, the UPF's port, which takes the
  uplink's G-PDUs unread, and the generators of the downlink, on
  `--far-gen-cpus` of the far host, which this side asks for each trial's
  rate. The uplink is counted as the packets that the near side's device
  transmitted, as with one host. The downlink's `rate` line says the share
  of the far host's busiest CPU in the kernel at the rate found
  (`far_busiest_cpu`), and `far_bound` where it is over 90 % or the
  generators offered under 95 % of the rate asked: the far host then bounds
  the rate, and the line gives no verdict on the path.

`--n3-net A.B.C` gives N3's network, 10.200.0 by default. Where N3 is a
virtio_net device, the receive interrupts of the near side go to
`--n3-cpus`, and those of the far side to CPUs that its generators and
server do not use. The near side's CPU time is that of every CPU that the
process started on, wherever Linux ran the work: start it with `numactl
--cpunodebind=N --membind=N` for one NUMA node. With `--dump DIR`, the
near side also writes `ethtool -k` of its device before the fast path is
loaded, after, and at the end (`ethtool-k-WHEN.txt`): an XDP program in
driver mode turns some offloads of the card off.

```sh
sudo numactl --cpunodebind=0 --membind=0 target/release/fast_path --backend ebpf --tuns 1000 \
  --n3 ens19 --far root@HOST --far-n3 ens19 --n3-net 10.33.0 --far-gen-cpus 1,2 --far-cpu 3 \
  --directions downlink --sizes 64,1400 --trial 10 --trial-warmup 6 --iterations 6 \
  --search-high 900000 --cpu-rate 150000 --cpu-rate-warmup 8 > steer-1000.jsonl
```

### Device scale

`--setup-only` makes the TUNs, their VRFs and their tunnels, puts them on
the fast path with `ebpf`, and removes them, with no traffic in between:
its lines are `setup`, `program` and `teardown`.

```sh
sudo target/release/fast_path --backend ebpf --tuns 10000 --setup-only > scale-10000.jsonl
```

### Figures of the fast path

On a KVM guest of two Intel Xeon E5-2680 v4 (Broadwell, 2.4 GHz, 28 vCPUs a
NUMA node), on the defaults' CPUs and node 0's memory, with Linux 7.0 and
Rust 1.100.0, on 2026-12-06: the medians of ten runs of each backend with 1
and 1,000 TUNs, with the programs and the endpoint of a0a7f62, of IPv4
packets. A rate is the highest at which no more than 0.1 % is lost, in
packets a second:

| | eBPF, 1 TUN | eBPF, 1,000 TUNs | userspace, 1 TUN | userspace, 1,000 TUNs |
|---|---|---|---|---|
| Uplink, 64 octets | 1.91 M | 2.16 M | 0.15 M | 0.85 M |
| Uplink, 512 octets | 1.82 M | 2.05 M | 0.15 M | 0.82 M |
| Uplink, 1,400 octets | 1.65 M | 1.91 M | 0.14 M | 0.79 M |
| Downlink, 64 octets | 1.33 M | 1.04 M | 0.13 M | 0.09 M |
| Downlink, 512 octets | 1.30 M | 0.81 M | 0.14 M | 0.10 M |
| Downlink, 1,400 octets | 1.21 M | 0.74 M | 0.10 M | 0.08 M |
| Round trip of 64 octets, median | 55 µs | 62 µs | 84 µs | 81 µs |
| Setup of the tunnels and TUNs | 0.03 s | 10.3 s | 0.002 s | 1.2 s |

The uplink runs in the UEs' programs, on the four application CPUs, from
their sockets through `uplink` and `encap` to `n3`: in most trials they
could send no faster, and its rates are what four CPUs carry. The downlink
of one UPF is received by one CPU, as one queue of a network card has it:
`decap` and the redirect to the TUN run there, and the rest on the path
CPUs. With 1,000 TUNs that CPU also walks longer chains: Linux finds the TUN
of a redirect by its index in a hash table of the namespace's devices, which
has a VRF for each TUN as well, and the program finds the tunnel in a map of
1,000. The uplink's redirects find the stage and N3 in the same table, on
chains that the TUNs and VRFs keep off. The userspace backend carries each
packet through the endpoint's tasks.
