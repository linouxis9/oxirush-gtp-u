# Tune a host for the fast path

The fast path runs on Linux as the host has it set up. This page says
what the crate sets by itself and what a user may set for more packets a
second or a lower latency. Each item says what it does, the command, how
to keep it across reboots, and when it helps. An item is general Linux
guidance, with its source, unless it gives a figure of
[`benches/README.md`](benches/README.md). N3 stands for the interface of
the route to the peer, and `ue*` and `vrf-ue*` for the names that a caller
gives the TUNs and their VRFs.

## What the crate sets by itself

- `FastPath::load` creates the stage, a veth pair named `oxs…`. Neither end
  has an IPv6 address or ARP, and the ends have the addresses
  `02:01:00:00:00:01` and `…:02`. The near end has no checksum offload, so
  that a packet sent through it has its checksums completed. GRO is on at
  the near end and off at the far end, and TSO off at the far end, with a
  receive queue for each CPU at the near end and a transmit queue for each
  CPU at the far end: the near end merges the tunnels' TCP segments, and
  the far end merges nothing of the UEs'. RPS spreads what the far end
  receives over the CPUs that the process may use.
- The first `shortcut` through an N3 interface attaches `decap` to it,
  unless the interface merges UDP datagrams (`rx-gro-list`), which a
  warning then names.
- `FastPath::add_tun` spreads what the TUN receives (RPS) over the same CPUs.
- A TUN has the MTU of its `TunConfig`; `Endpoint::tun_mtu` gives the one
  that fits one G-PDU on N3. A TUN with IPv6 gets the settings of
  `/proc/sys/net/ipv6/conf/TUN/` that make it a host that takes Router
  Advertisements and no default route from them, whatever the host's
  defaults; a TUN without IPv6 gets `disable_ipv6`. A TUN of a session of
  IPv4 gets the loose `rp_filter` (2).

It sets nothing else: no sysctl of the host, no interrupt affinity, no RSS
table, no XPS, no qdisc, no netfilter rule and no feature of N3. What it
sets goes with the stage and the TUNs.

The CPUs that the process may use are the ones that RPS spreads over: start
it with `taskset -c LIST`, or in a cpuset, to choose them.

## N3's network card

**Queues.** `ethtool -L N3 combined N` gives the card N queues, each with its
interrupt, and RSS spreads flows over them. The G-PDUs of one UPF to one gNB
address are one flow (UDP port 2152 to 2152) and land on one queue,
whatever the number of queues; several UPFs or gNB addresses spread.
Persistent: `CombinedChannels=N` in a `.link` file (systemd.link(5)).
Source: the kernel's [scaling](https://docs.kernel.org/networking/scaling.html), RSS.

**Interrupt affinity.** Each queue's interrupt on its own CPU of the card's
NUMA node, and irqbalance kept from moving them:

```sh
grep N3 /proc/interrupts                        # the queues' interrupts
echo 4 > /proc/irq/IRQ/smp_affinity_list        # one CPU for each
systemctl disable --now irqbalance              # or ban them: irqbalance(1)
```

No file keeps an affinity: a oneshot unit after the network is up writes
them at boot. Helps when the interrupt CPUs also run applications or move.
Source: scaling, "RSS IRQ Configuration".

**RSS hash and indirection table.** `ethtool -N N3 rx-flow-hash udp4 sdfn`
(and `udp6`) hashes UDP on its addresses and ports: many cards hash UDP on
the addresses alone by default, so a UPF that varies its source port still
lands on one queue. `ethtool -X N3 equal N` spreads the table evenly over
the first N queues. A `.link` file holds neither: a oneshot unit runs them.
Source: ethtool(8).

**Flow steering to queues of their own.** On a card with ntuple filters and
RSS contexts, GTP-U can have queues of its own, whose interrupts sit on the
chosen CPUs, away from management traffic:

```sh
ethtool -K N3 ntuple on
ethtool -X N3 start 4 equal 4 context new       # says the context's number, 1 here
ethtool -N N3 flow-type udp4 dst-port 2152 context 1
ethtool -N N3 flow-type udp6 dst-port 2152 context 1
```

virtio_net has no ntuple filters. Accelerated RFS (`ntuple on` with
`CONFIG_RFS_ACCEL`) steers a socket's flows to the queue of the CPU that
reads it: no socket reads the G-PDUs of the fast path, and the userspace
backend has one.
Source: ethtool(8); scaling, "Accelerated RFS"; T. Chevallier, "Network
performance in the Linux kernel", FOSDEM 2021.

**Rings and coalescing.** `ethtool -G N3 rx 4096` lengthens the receive
ring, which absorbs bursts (the card's drops are in `ethtool -S N3`), at the
cost of cache. `ethtool -C N3 adaptive-rx on`, or `rx-usecs N`, trades
interrupts for latency. Persistent: `RxBufferSize=`,
`UseAdaptiveRxCoalesce=` and `RxCoalesceSec=` in a `.link` file. Source:
ethtool(8).

**Offloads.**

- GRO (`gro`, on by default) merges TCP segments; the stage merges the
  tunnels' TCP again after `decap`.
- `rx-gro-list` stays off, as by default: with it, Linux merges the G-PDUs
  of one UPF before `decap`, which leaves a merged packet to userspace.
  `rx-udp-gro-forwarding` merges only datagrams that no socket takes, not
  the endpoint's. Source: Linux's `udp_gro_receive`
  (net/ipv4/udp_offload.c).
- `tx-udp_tnl-segmentation` is not used: the stage segments a UE's TCP
  before `encap`.

**Checksums in a capture.** With transmit checksum offload, a capture on the
sending host shows a packet before the card completes its checksum:
tcpdump says "bad udp cksum" or "bad tcp cksum" for packets that are right
on the wire. For a capture that is evidence, turn the offload off for that
run (`ethtool -K N3 tx off`, which costs CPU), or capture on the peer.
Source: Linux's [checksum offloads](https://docs.kernel.org/networking/checksum-offloads.html).

**MTU and jumbo frames.** `ip link set N3 mtu 9000`, with every hop of N3
carrying it. Persistent: `MTUBytes=9000` in a `.link` file. The TUN's MTU
fits one G-PDU on N3 with `Endpoint::tun_mtu`: 1,456 on an N3 of 1,500 and
8,956 on one of 9,000. A longer packet goes through userspace, whose socket
fragments the G-PDU.

## NAPI

**Threaded NAPI.** `echo 1 > /sys/class/net/N3/threaded` moves N3's receive
processing from softirq context to kernel threads (`napi/N3-ID`), which
the scheduler sees and which `taskset -p` pins: pin each to the CPU of its
queue's interrupt. Per queue: netdev netlink, `napi-set` with
`"threaded": 1`. Persistent: a oneshot unit. Helps when softirq work
starves applications on the same CPU, or the reverse. Source: the
kernel's [NAPI](https://docs.kernel.org/networking/napi.html), "Threaded NAPI".

**Software interrupt coalescing.** `gro_flush_timeout` (ns) and
`napi_defer_hard_irqs` under `/sys/class/net/N3/` keep NAPI polling, with a
timer, for that many empty polls before it unmasks the card's interrupt
again: fewer interrupts at high rates. Per queue: `napi-set` with
`gro-flush-timeout` and `defer-hard-irqs`. Source: NAPI, "Software IRQ
coalescing".

**Busy polling.** `napi-set` with `"threaded": "busy-poll"` has a kernel
thread poll one queue without end: the lowest latency and the most packets
a second on that queue, for a whole CPU at 100 %. For the userspace backend,
`net.core.busy_read` (or `SO_BUSY_POLL` on a socket) and
`net.core.busy_poll` have a socket's reads poll the device's queue; they
cost CPU and are off by default. Source: NAPI, "Threaded NAPI busy
polling" and "Busy polling"; the kernel's
[net sysctls](https://docs.kernel.org/admin-guide/sysctl/net.html).

## virtio and the hypervisor

**Queues.** The VM's vNIC needs several queues on the host's side: on
Proxmox, `queues=N` on N3's net device (`qm set VMID --net1
virtio,bridge=vmbr1,queues=8`). The guest's virtio_net uses as many as it
has CPUs, up to N: `ethtool -l N3` shows them. Source: Linux's virtio_net
(`virtnet_probe`); Proxmox VE Administration Guide, "Network Device".

**vhost-net.** The host's kernel carries the vNIC's packets (QEMU's
`vhost=on`) instead of a QEMU thread. Proxmox uses it when the host has
`/dev/vhost-net`. Source: QEMU's documentation.

**No firewall on N3's vNIC.** Proxmox puts a vNIC with `firewall=1` behind a
bridge of its own, a veth pair and iptables rules: `firewall=0` on N3's net
device removes them from the path. Source: Proxmox VE Administration Guide,
"Proxmox VE Firewall".

**vCPU pinning and NUMA.** The VM's vCPUs on host CPUs of the NIC's NUMA
node (Proxmox `affinity` and `numa: 1`), and the host's vhost threads
(`vhost-PID`) beside them. Source: Proxmox VE Administration Guide, "CPU".

**The bridge's MTU.** The host's bridge and NIC carry N3's MTU; Proxmox
`mtu=` on the net device, which `mtu=1` takes from the bridge. Source:
Proxmox VE Administration Guide, "Network Device".

## CPU

**Governor.** `cpupower frequency-set -g performance` keeps the CPUs at
their highest frequency; in a VM the host's governor is the one that counts.
Persistent: a oneshot unit, or the distribution's tuned profile. Source:
the kernel's [CPU performance scaling](https://docs.kernel.org/admin-guide/pm/cpufreq.html).

**C-states.** A deep idle state saves power and costs wake-up latency; each
state's is in `/sys/devices/system/cpu/cpu0/cpuidle/state*/latency`, in µs.
`cpupower idle-set -D 10` turns off the states slower than 10 µs; the boot
parameter `intel_idle.max_cstate=1` (or `processor.max_cstate=1`) keeps them
off. Helps latency and the first packets of a burst. Source: the kernel's
[CPU idle time management](https://docs.kernel.org/admin-guide/pm/cpuidle.html)
and kernel-parameters.

**SMT.** The two threads of a core share it: keep N3's interrupt CPUs and
the steering CPUs on cores of their own, or turn SMT off
(`echo off > /sys/devices/system/cpu/smt/control`, or the boot parameter
`nosmt`). Source: kernel-parameters; sysfs-devices-system-cpu.

**Isolation.** `isolcpus=` at boot, or a cpuset, keeps applications off N3's
interrupt and steering CPUs, at the cost of those CPUs for everything else;
the process then runs, with `taskset`, on the CPUs that should carry the
path. Source: kernel-parameters; the kernel's
[cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html), "Cpuset".

## sysctls

One file keeps them, `/etc/sysctl.d/90-gtp-u.conf`, which `sysctl --system`
applies. The values are examples: start from the defaults and raise a value
when its counter grows. The `net.core` values below are the host's, set in
its first network namespace; those of `net.ipv4` are each namespace's own.

```ini
net.core.netdev_budget = 600
net.core.netdev_budget_usecs = 8000
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.rmem_default = 4194304
net.core.wmem_default = 4194304
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 16384 33554432
```

- `netdev_max_backlog` (1,000 by default) bounds each CPU's input queue:
  RPS, the TUNs and the stage put the fast path's packets there, and the
  second column of `/proc/net/softnet_stat` counts what it drops. Keep the
  default unless a measurement shows a gain. On the KVM guest of
  [the figures of the fast path](benches/README.md#figures-of-the-fast-path), one
  flow of the downlink through one TUN carried, without loss, 717 and 863
  kpps of 64 octets with 1,000, and 439 and 708 kpps with 16,384; of 1,400
  octets, 704 and 635 kpps against 390 and 589 (two runs). The drops of
  the CPU that the TUN's RPS feeds remained with the longer queue.
- `netdev_budget` and `netdev_budget_usecs` bound one NAPI cycle; raise them
  when the third column (`time_squeeze`) grows.
- `rmem_default` is the receive buffer of the endpoint's socket, which sets
  none of its own: the userspace backend drops at a full buffer, which
  `nstat -az UdpRcvbufErrors` counts. `rmem_max` and `wmem_max` cap what a
  socket asks for.
- `net.ipv4.udp_mem` (pages) bounds what every UDP socket of the host holds
  together; its default comes from the memory at boot.
- `tcp_rmem` and `tcp_wmem` cap the buffers of a UE's TCP through its TUN:
  their third value at least the bandwidth-delay product (10 Gb/s over
  10 ms is 12.5 MB).
- `net.ipv4.tcp_congestion_control` (`cubic` by default, or `bbr`) and
  `net.core.default_qdisc`: the fast path takes a UE's packets at the TUN's
  egress hook, which runs before the TUN's qdisc, so no qdisc of the TUN
  sees them; `bbr` paces its packets by itself where the qdisc is not
  `fq`.
- RFS: `net.core.rps_sock_flow_entries = 32768` and, for each TUN,
  `/sys/class/net/TUN/queues/rx-0/rps_flow_cnt` steer a flow to the CPU
  where its application reads. The first is the host's; the crate sets
  neither.
- `rp_filter`: the crate makes it loose (2) on the TUN of each session of
  IPv4, and Linux filters by the greater of the TUN's and `all`'s: a strict
  filter (1), which drops a packet whose source the interface it came in on
  does not route back to, would drop the downlink of a UE's session that is
  not its VRF's default, whose source the VRF routes back by the default.

Sources: [net sysctls](https://docs.kernel.org/admin-guide/sysctl/net.html),
[IP sysctls](https://docs.kernel.org/networking/ip-sysctl.html), scaling
("RFS"), and Linux's `__dev_queue_xmit` for the order of the egress hook.

## VRFs

A TUN in a VRF has its packets seen by netfilter and tc on the VRF device as
well as on the TUN. A program run with `ip vrf exec VRF` has its sockets
bound to the VRF, so the defaults suit it: `tcp_l3mdev_accept` and
`udp_l3mdev_accept` at 0, `raw_l3mdev_accept` at 1. Set the first two to 1
only for a service outside every VRF that answers the UEs. Source: the
kernel's [VRF](https://docs.kernel.org/networking/vrf.html).

## NetworkManager and udev

This is general guidance from the documentation below, which these
measurements did not test. Each TUN, each VRF and the stage is a new
network device, and a run of thousands of tunnels makes thousands of them in
seconds. NetworkManager
takes every new device that it does not know as one of its own, unless it
is told otherwise, and systemd-udevd runs its rules and `.link` files for
each. Keep NetworkManager off them:

```ini
# /etc/NetworkManager/conf.d/90-gtp-u.conf
[keyfile]
unmanaged-devices=interface-name:ue*;interface-name:vrf-ue*;interface-name:oxs*
```

and reload it (`nmcli general reload`). udev applies the host's `.link`
files to each device as well: a file that matches every device, as one
that sets an offload or a name policy, also changes the TUNs and the stage.
Match such a file to N3 alone (`[Match] OriginalName=N3`). `udevadm monitor`
shows udev's work while the devices come up. Source: NetworkManager.conf(5),
`unmanaged-devices`; systemd.link(5).

## Thousands of UEs

How long UEs take to come and to go, each a TUN in its own VRF with one
tunnel, on the KVM guest of [the figures of the fast path](benches/README.md#figures-of-the-fast-path)
(56 vCPUs, Linux 7.0): 3 rounds of the benchmark's `--setup-only`, medians
and their ranges. The setup ends when the last TUN's `uplink` is on, and
the time in `add_tun` and `shortcut` is part of it. The memory is what the
host's slab grew by, per UE. The removal one device at a time is that of
0.3.1, measured the same way:

| UEs, path | Setup | In `add_tun` and `shortcut` | Slab a UE | Removal in batches | One device at a time |
|-----------|-------|-----------------------------|-----------|--------------------|----------------------|
| 1,000, fast path | 8.0 s (7.8-8.5) | 0.11 s | 127 KiB | 19.8 s (19.7-21.4) | 39.2 s (31.6-41.6) |
| 5,000, fast path | 46 s (45-48) | 0.56 s | 169 KiB | 119 s (119-125) | 266 s (264-291) |
| 10,000, fast path | 105 s (102-107) | 1.2 s | 182 KiB | 316 s (316-317) | not measured |
| 10,000, userspace | 33 s (33-37) | none | 174 KiB | 264 s (256-269) | not measured |
| 1,000, fast path, `rcu_expedited` | 1.4 s (1.3-1.4) | 0.10 s | 134 KiB | 2.0 s (2.0-2.2) | 21.5 s (20.2-27.1) |

```sh
sudo target/release/fast_path --backend ebpf --tuns 1000 --setup-only
sudo target/release/fast_path --backend userspace --tuns 10000 --setup-only
```

with `--tuns` 1000, 5000 or 10000, and the last row with `echo 1 >
/sys/kernel/rcu_expedited` for the run.
`add_tun` returns at once, and a thread of the fast path attaches the TUNs'
`uplink` meanwhile. Linux waits for RCU readers each time that it attaches
`uplink` to a TUN or detaches it, and twice when it removes a VRF, and it
holds its lock of the network configuration (RTNL) meanwhile, which the
next TUN and VRF wait for: those waits make most of both times, one UE
after another, however many threads make the UEs. Expedited RCU
(`rcupdate.rcu_expedited=1` on the kernel command line, or `echo 1 >
/sys/kernel/rcu_expedited`) shortens each wait, at the cost of an interrupt
of every CPU at each wait on the host. The rest grows with the devices of
the host: a UE took 8.0 ms to set up with 1,000 UEs and 10.5 ms with
10,000, and its slab memory grows as well.

A TUN that closes and a VRF whose last clone goes are removed in the
background, by a thread that removes them in batches: each batch is one
deletion of a device group, which Linux makes in one pass. `tun::retired`
waits for them, which a process calls before it ends, or it leaves its
VRFs. A TUN of policy mode, with no VRF, goes fastest.

## Neighbours

A TUN has no neighbours: it carries IP packets without link-layer
addresses. N3 has one neighbour for each UPF or router on its link. The
host keeps at most `gc_thresh3` neighbours of a family (1,024 by default)
and reclaims them from `gc_thresh2` (512) on: a lab whose N3 reaches more
peers, or a host whose other interfaces have many, raises the three
together.

```ini
net.ipv4.neigh.default.gc_thresh1 = 4096
net.ipv4.neigh.default.gc_thresh2 = 8192
net.ipv4.neigh.default.gc_thresh3 = 16384
net.ipv6.neigh.default.gc_thresh1 = 4096
net.ipv6.neigh.default.gc_thresh2 = 8192
net.ipv6.neigh.default.gc_thresh3 = 16384
```

"neighbour table overflow" in the kernel's log says that the table is
full. Source: the kernel's [IP sysctls](https://docs.kernel.org/networking/ip-sysctl.html),
`neigh/default/gc_thresh3`.

## Netfilter

Where conntrack is loaded (by a firewall or a container runtime), it tracks
every packet of the TUNs and every G-PDU that goes through userspace. The
raw table exempts them; `ue*` stands for the TUNs' names and `vrf-ue*` for
their VRFs':

```sh
nft -f - <<'EOF'
table inet gtp_u_notrack {
    chain prerouting {
        type filter hook prerouting priority raw;
        udp dport 2152 notrack
        iifname "ue*" notrack
        iifname "vrf-ue*" notrack
    }
    chain output {
        type filter hook output priority raw;
        udp sport 2152 notrack
        oifname "ue*" notrack
        oifname "vrf-ue*" notrack
    }
}
EOF
```

Persistent: in `/etc/nftables.conf`. Every rule on the path costs each
packet: keep N3's and the TUNs' chains empty. Source: nft(8), `notrack`.

## Kernel

- Linux 6.6 for everything the fast path does: TCX, which it attaches its
  programs with, is of 6.6.
- The BPF JIT: `net.core.bpf_jit_enable = 1`. Many distribution kernels
  have it always on (`CONFIG_BPF_JIT_ALWAYS_ON`); the interpreter is slower.
  Source: net sysctls, `bpf_jit_enable`.

## Measure with iperf3

A program sends through a UE's TUN from inside the UE's VRF, or from the
UE's address with policy routing:

```sh
ip vrf exec VRF iperf3 -c SERVER -P 8          # uplink, 8 TCP streams
ip vrf exec VRF iperf3 -c SERVER -P 8 -R       # downlink
iperf3 -c SERVER -B UE_ADDRESS -P 8            # policy routing, no VRF
```

The server runs where the UPF delivers the UE's packets, on its data
network. iperf3 3.16 and later runs each stream in a thread of its own;
an older iperf3 runs every stream on one CPU.

What `-P` spreads on the fast path:

- Uplink: each stream's thread sends through the TUN and runs `uplink` on
  its own CPU; the stage spreads the streams' `encap` over the process's
  CPUs by RPS.
- Downlink: the G-PDUs of one UPF arrive on one queue of N3, so they are
  decapsulated on that queue's CPU for every stream; after it, the TUN
  spreads the streams by RPS. Without `steer`, one CPU bounds the downlink
  of one UPF, whatever `-P`. Where N3's driver runs XDP, `steer`
  decapsulates there, so that Linux merges each stream's segments (GRO),
  and spreads the G-PDUs over two CPUs while that CPU cannot keep up
  ([`steer`](benches/README.md#figures-of-steer)).

`ebpf::BoundSockets::spread` runs iperf3 through several UEs at once: its
control connection goes through the first UE's VRF, and each stream
through the next ([Run a program through a tunnel](README.md#run-a-program-through-a-tunnel)).
