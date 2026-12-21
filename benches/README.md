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
to NUMA node 0; Linux 7.0), with Rust 1.100.0 and glibc 2.43, with the code
of 0.4.0 on 2026-12-19: the median of five runs, each the median of
criterion's samples. The five runs of a row were within 12 % of each
other, but for the round trip (up to 41 %), the copied decodes without an
extension header (21 %) and with three at 1,400 octets (14 %), and the
encode of 1,400 octets into a buffer that is used again (17 %). Before each
run, the rest of the machine was less than 0.3 CPU busy. The G-PDU that is
encoded is an uplink one with its PDU Session Container, built in the
timed call; those that are decoded have no extension header, as on S1-U,
that container, as on N3, or three extension headers, of which one is of a
type that the crate keeps as octets:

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

A decoded message allocates nothing: its payload and its extension headers
are octets of the datagram. `into_owned` copies the payload, and the
octets of the extension headers where it has any, each into an allocation
of its own. The codec is under 2 % of the round trip.

An endpoint finds the tunnel that an Error Indication names, and the tunnels
of a UE that `remove_ran` removes, by walking through its tunnels: the
benchmarks `tunnels/unmatched-error-indication` and
`tunnels/install-remove-ran` time them with 1,000 and 100,000 tunnels.

## Against go-gtp

[go-gtp](https://github.com/wmnsk/go-gtp) v0.8.12 on the same G-PDUs of
1,400 octets, each program on core 3 of the machine above (Rust 1.100.0,
Go 1.27.4), with the code of 0.4.0, on 2026-12-19. `src/bin/compare.rs`
says what each case does. A round runs every case once on each side, and a
time is the median of ten rounds, beside the lowest and the highest;
before each round, the rest of the machine was less than one CPU busy.
Cycles and instructions are per operation, the median of those of `perf
stat`, user and kernel. Peak memory is that of the whole program. The last
column says how much slower or faster go-gtp is than this crate: "about
the same" when the medians are within 10 %, which two builds of the same
code can differ by, or the ten times overlap.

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

The decode without an extension header changes with whether the compiler
inlines the drop of the message into the loop of the case, which changes
with the code around it: 3.2 ns here, 8.7 ns in a build where it does not.
Before 0.4.0, a decode's time was that of the whole `Result` passed to
`black_box`, which go-gtp's side does not do: the two sides now read the
TEID and the length of the payload alone.

`benches/compare.sh 3` runs every row on core 3, and fetches go-gtp at the
version that it pins; perf may need `PERF="sudo -n perf"`.

### Why `Octets` borrows or owns a `Vec`

A payload and the octets of the extension headers are an `Octets`, which
borrows the datagram or owns a `Vec<u8>`, as a `Cow<[u8]>` does. A form
that keeps up to 22 owned octets in the message itself, of the same 24
octets, saves an allocation where a decoded message is made owned
(`into_owned`), and its third case costs every read of the octets a
branch. Ten rounds of `compare.sh` on core 3 of the machine above, on
2026-12-19 with Rust 1.100.0, each form once a round, in turns:

| Operation | `Vec` (ns) | Inline (ns) | Inline against `Vec` |
|---|---|---|---|
| Decode, no extension header | 3.5 | 11.9 | 3.4× slower |
| Decode, PDU Session Container | 47.6 | 61.0 | 1.28× slower |
| Decode, then read the QFI | 56.1 | 64.2 | about the same |
| Decode, PDU Session Container, then `into_owned` | 160.1, 2 allocations | 151.1, 1 allocation | about the same |
| Encode, PDU Session Container | 81.5 | 84.1 | about the same |
| Endpoint to endpoint and back, loopback | 22,933 | 22,996 | about the same |

The decode without an extension header depends on whether the compiler
inlines the drop of the message into the loop, which changes with the
code around it: its 3.4× is the most that the form costs, not what it
costs everywhere. The decode with a PDU Session Container, the one of N3,
is 1.28× slower inline on every G-PDU, and what the form saves, one
allocation of a few octets, is paid only by a message that is kept. The
crate keeps the `Vec`.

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
`UPlaneConn`, in the program `compare/relay`, which makes the TUNs, or the
TAPs with `--tap`, and reads them, a goroutine each, and hands what the
connection receives to them from as many goroutines as the path has CPUs.
The benchmark gives each of them a VRF, the UE's address and a default
route, as the endpoint's have. go-gtp sends a G-PDU without a PDU Session
Container, 8 octets shorter than the endpoint's. It reads a datagram into
1,500 octets and drops a longer G-PDU: `--tcp` needs `--mtu 1400` with it.
Its socket gets the receive buffer that an endpoint asks for, 8 MiB: Linux's
default holds fewer G-PDUs of 1,400 octets than the generators send at once.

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

With `--tcp --streams 4 --mtu 1400 --rtt-samples 0`, a full segment fits
in a G-PDU on the veth of 1,500, so the far UPF carries the streams in the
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
CPUs' backlogs dropped (`/proc/net/softnet_stat`). That busy time is the
user, system and softirq time that Linux counts at the tick, which it stops
on an idle CPU: a CPU that wakes for a softirq and idles again between
packets counts less than it works, so the CPU per packet of a path whose
CPUs idle is too low. The defaults are CPUs 2
to 17, one NUMA node of the machine below.

The search and the CPU time take these options:

- `--trial S` and `--iterations N`: the seconds of each trial of the
  search, and the number of its bisections. A trial starts once the path has
  delivered what the one before left in its queues;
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

### Figures of `steer`

The downlink of one UPF over two KVM guests of one host, linked by
virtio_net, Linux 7.0: UDP, 3 rounds, medians and their ranges. Each trial
held its rate for 6 s, then was measured for 10 s. The CPU is that of the
guest's NUMA node, per packet delivered, against no `steer`. It is the
user, system and softirq time of `/proc/stat`, which Linux counts at the
tick and stops counting on an idle CPU: a softirq that wakes an idle CPU
goes partly uncounted, so a CPU that idles between packets, as the second
CPU of `steer` does at low load, counted less than it worked, and the CPU
ratios are not exact:

| UEs, packet | Without `steer` | With `steer` | CPU, each at its no-drop rate | CPU at 150 kpps |
|-------------|-----------------|--------------|-------------------------------|-----------------|
| 1, 64 B     | 257 (230-271) kpps | 521 (479-604) kpps, 2.0x | 2.3x | 1.1x |
| 1, 1400 B   | 265 (226-281) kpps | 511 (424-517) kpps, 1.9x | 1.8x | 2.7x |
| 1000, 64 B  | 177 (176-200) kpps | 463 (444-464) kpps, 2.6x | 2.4x | 3.7x |
| 1000, 1400 B | 180 (179-181) kpps | 422 (378-467) kpps, 2.3x | 1.9x | 2.5x |

At 150 kpps, below the limit of one CPU, a downlink that was steered under
a heavier load stays steered where 150 kpps is more than 0.85 of what one
CPU carried, as with 1,000 UEs here; with 1 UE at 64 B it is not. Two
minutes at 160 kpps with 1,000 UEs, 0.9 of one CPU's limit, lost nothing:
`steer` steered throughout one of them, and in the other it stopped and
began again once, when the load dropped to 160 kpps.

The figures come from the command above, with `--tuns 1` or `--tuns 1000`,
and with `--no-steer` and without `--search-high` for the column without
`steer`; the two minutes with `--sizes 64 --hold-rate 160000
--hold-seconds 60`.

Other ways to spread the downlink of one UPF were tried with prototypes
that this crate does not ship, against `decap` on the CPU of N3's queue,
and gave `steer` its form:

- RPS on N3 with a flow dissector that reads the inner packet carried less
  than XDP steering over virtio_net, with 1 or 1,000 UEs.
- XDP steering over every CPU cost more CPU per packet than over two where
  one CPU keeps up, by the tick's count of `/proc/stat`, which misses part
  of the softirqs of idle CPUs: `steer` spreads over two CPUs, and only
  while one does not keep up.
- On a veth, whose XDP runs in generic mode, XDP steering carried a
  fraction of what `decap` carries alone: `steer` is never attached to a
  veth.
- Behind XDP steering, the TUNs without RPS carried less: the TUNs keep
  their RPS.

### Device scale

`--setup-only` makes the TUNs, their VRFs and their tunnels, puts them on
the fast path with `ebpf`, and removes them, with no traffic in between:
its lines are `setup`, `program` and `teardown`.

```sh
sudo target/release/fast_path --backend ebpf --tuns 10000 --setup-only > scale-10000.jsonl
```

### Figures of the fast path

On a KVM guest of two Intel Xeon E5-2680 v4 (Broadwell, 2.4 GHz, 28 vCPUs a
NUMA node), on node 0's CPUs and memory, with Linux 7.0 and Rust 1.100.0,
with the code of 0.4.0 on 2026-12-19, through one host's veth: the median
of three rounds of IPv4 packets, beside the lowest and the highest. A round
ran each backend with 1 TUN and with 1,000, in turns, in the reverse order
every other round; before each run, the machine's other NUMA node was less
than 0.3 CPU busy. The CPUs are the defaults, but for the generators of the
downlink, on CPUs 13 to 17, and what `n3peer` receives, on CPU 1
(`--far-gen-cpus 13-17 --far-cpu 1`). go-gtp is v0.8.12 with Go 1.27.4. A
rate is the highest at which no more than 0.1 % is lost, in millions of
packets a second; a * marks one at which the UEs' programs could send no
faster (`generator_bound`), which the path carries at least:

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

The uplink runs in the UEs' programs, on the four application CPUs, from
their sockets through `uplink` and `encap` to `n3`: with the backend `ebpf`,
its rates are what those four CPUs send and carry together. The downlink of
one UPF is received by one CPU, as one queue of a network card has it:
`decap` and the redirect to the TUN run there, and the rest on the path
CPUs. A veth runs no `steer`, which spreads that downlink over two CPUs on
virtio_net or a network card: the eBPF downlink here is that of one CPU
without it. With 1,000 TUNs that CPU also walks longer chains: Linux finds
the TUN of a redirect by its index in a hash table of the namespace's
devices, which has a VRF for each TUN as well, and the program finds the
tunnel in a map of 1,000. The uplink's redirects find the stage and N3 in
the same table, on chains that the TUNs and VRFs keep off. `Endpoint`
carries each packet through the endpoint's tasks, and `DataPath` through the
threads of a data path. go-gtp's relay lost more than 0.1 % of the downlink
of 1,400 octets with one TUN at every rate that the search tried: its rate
is 0.

With a TAP instead of each TUN (`--tap`), for the frames of Ethernet
sessions, in rounds of their own of the same kind, without go-gtp and
without the round trips:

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
