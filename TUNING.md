# Tune a host

The defaults of Linux are enough to run this crate. This page lists the
settings that give more packets per second or a lower latency. Most help the
eBPF fast path and userspace alike.

In the commands, `eth0` is the network interface toward the peer. The TUNs are
`ue*`, and their VRFs `vrf-ue*`. Run the commands as root.

The settings are general advice for Linux, from the linked documentation. Those
that were measured with this crate link to the
[benchmarks](benches/README.md). Measure before and after each change.

## Start here

The crate logs its warnings with
[`tracing`](README.md#if-something-does-not-work).

Before you measure a TUN, wait for `FastPath::attached(tun)`, and after its
shortcut is installed for `FastPath::downlink_attached(tun)`. Both must succeed.
While a program is pending, or after Linux refused it, that direction stays in
userspace. See [how to install a shortcut and wait for its
programs](README.md#apply-one-policy-during-and-after-attachment).

Read `FastPath::stats()?` before and after the trial. A failed read leaves the
measurement incomplete. Count packets again at the receiver to detect losses
after redirect.

| What you see | What to do |
| --- | --- |
| One CPU is busy with all the downlink | Several peers: [queues](#network-card). One peer: [its limit](#one-peer-one-cpu) |
| `nstat -az UdpRcvbufErrors` grows | [Raise `rmem_max`](#sysctls), or give the process `CAP_NET_ADMIN` |
| `ethtool -S eth0` shows drops | [A longer receive ring](#network-card) |
| The third column of `/proc/net/softnet_stat` grows | [Raise `netdev_budget`](#sysctls) |
| Thousands of TUNs take long to set up | [NetworkManager and RCU](#thousands-of-tuns) |
| The fast path carries packets, but conntrack is busy | [No connection tracking](#netfilter) |
| A peer in a container on this host stops sending, and `rx-gro-list` is on for its veth | An error of Linux before 6.6.121, 6.12.66 and 6.18.6. Update it, or `ethtool -K veth0 rx-gro-list off` |

## What the crate sets

The crate changes only the devices that it creates, except in the last point:

- Each TUN of `Endpoint::attach_tun` gets an MTU whose packets fit in one G-PDU.
  For 5G over an IPv4 network interface of 1,500 octets, this is 1,456. If you
  give the TUN a larger one, a longer packet takes the slower way through
  userspace. For a TUN of `DataPath::create_tun`, take the MTU of
  `Endpoint::tun_mtu`.
- The TUN of a UPF (`Routing::Network`) gets an MTU of 1,436, for network interfaces
  of 1,500 octets towards the base stations. Set a larger one for jumbo frames.
- Each TUN gets its own IPv6 settings. The TUN of a UE session with IPv4 also
  gets a loose `rp_filter`.
- The packets of the TUNs on the fast path are spread over the CPUs that the
  process may use. To choose them, start the process with `taskset -c LIST`. If
  Linux does not allow the spreading, `FastPath::load` logs a warning.
- If the process cannot write `rps_cpus`, `FastPath::load` and each new TUN after
  it change `net.core.rps_default_mask` of the network namespace for a moment. A
  device that another program creates in this moment gets the same setting. If
  the process is killed in this moment, the setting stays.

The fast path also attaches its programs to `eth0`. Everything else is up to
you.

## Network card

| Setting | Effect | Command |
| --- | --- | --- |
| Queues | Spreads the peers over several CPUs | `ethtool -L eth0 combined 8` |
| UDP hash with ports | Spreads a peer that uses several source ports | `ethtool -N eth0 rx-flow-hash udp4 sdfn` (and `udp6`) |
| RSS table | Uses the first 8 queues evenly | `ethtool -X eth0 equal 8` |
| Longer receive ring | Loses fewer packets in a burst, but uses more cache | `ethtool -G eth0 rx 4096` |
| Interrupt coalescing | Fewer interrupts, but more latency | `ethtool -C eth0 adaptive-rx on` |
| Jumbo frames | Fewer, longer packets. Every hop must support them | `ip link set eth0 mtu 9000` |

Give each queue its own CPU, on the NUMA node of the card. Stop `irqbalance`
first, or it moves the interrupts again:

```sh
systemctl disable --now irqbalance
grep eth0 /proc/interrupts                     # the number of each interrupt
echo 4 > /proc/irq/IRQ/smp_affinity_list       # one CPU for each
```

Sources: [ethtool(8)](https://man7.org/linux/man-pages/man8/ethtool.8.html),
[scaling](https://docs.kernel.org/networking/scaling.html).

### One peer, one CPU

All G-PDUs between two addresses are one flow for the card: UDP port 2152 to
2152. They arrive on one queue, however many there are.

On the fast path, the CPU of this queue only removes the GTP-U header. Linux then
spreads the packets over the CPUs that the process may use, by the flows inside
the tunnels. One flow of one UE stays on one CPU.

When the CPU of the queue is busy all the time, it is the limit for this peer.
The [benchmarks](benches/README.md#one-peer-over-virtio_net) have a command to
measure it.

### Queues for GTP-U only

A card with ntuple filters and RSS contexts can keep GTP-U apart from other
traffic. virtio_net cannot. This gives GTP-U the queues 4 to 7:

```sh
ethtool -K eth0 ntuple on
ethtool -X eth0 start 4 equal 4 context new    # prints the context, here 1
ethtool -N eth0 flow-type udp4 dst-port 2152 context 1
ethtool -N eth0 flow-type udp6 dst-port 2152 context 1
```

### Checksums in a capture

tcpdump on the sending host can report "bad udp cksum" for correct packets: it
sees them before the card writes the checksum. Capture on the peer instead, or
turn the offload off with `ethtool -K eth0 tx off`, which costs CPU time. Source:
[checksum offloads](https://docs.kernel.org/networking/checksum-offloads.html).

A capture on the sending host can also show several G-PDUs in one frame, longer
than the MTU. The threads of `attach_tun` and `DataPath` send them with
`UDP_SEGMENT`, and Linux or the card splits them after the capture.

## Receive processing (NAPI)

| Setting | Effect | Command |
| --- | --- | --- |
| Threaded NAPI | Receives in kernel threads (`napi/eth0-*`), which you can pin with `taskset -p` | `echo 1 > /sys/class/net/eth0/threaded` |
| Deferred interrupts | Fewer interrupts at a high rate | `echo 2 > /sys/class/net/eth0/napi_defer_hard_irqs` and `echo 20000 > /sys/class/net/eth0/gro_flush_timeout` |
| Busy polling | The lowest latency for userspace, but more CPU time | `sysctl net.core.busy_read=50 net.core.busy_poll=50` |

Source: [NAPI](https://docs.kernel.org/networking/napi.html).

## CPU

| Setting | Effect | Command |
| --- | --- | --- |
| Governor | Keeps the highest frequency. In a virtual machine, set it on the host | `cpupower frequency-set -g performance` |
| Idle states | Turns off the states that take more than 10 µs to wake up | `cpupower idle-set -D 10` |
| SMT | Keeps two busy threads off one core | `echo off > /sys/devices/system/cpu/smt/control` |
| Isolation | Keeps other programs off the CPUs of the interrupts | `isolcpus=LIST` on the kernel command line |

Ubuntu and other distributions set new kernel memory to zero
(`init_on_alloc=1`), which takes time for each packet. This is a protection: a
bug in the kernel cannot show old memory, for example the packets of a UE.
`init_on_alloc=0` on the kernel command line turns it off.

Sources: [frequency](https://docs.kernel.org/admin-guide/pm/cpufreq.html),
[idle states](https://docs.kernel.org/admin-guide/pm/cpuidle.html),
[kernel parameters](https://docs.kernel.org/admin-guide/kernel-parameters.html).

## Virtual machines

- **Queues:** give the network device several queues on the host, for example
  `queues=8` in Proxmox. `ethtool -l eth0` shows them in the guest.
- **vhost-net:** check that the host uses it (`vhost=on` in QEMU). Proxmox does
  if `/dev/vhost-net` exists.
- **Firewall:** in Proxmox, `firewall=0` on the network device removes a bridge
  and its rules from the path.
- **CPUs:** pin the virtual CPUs and the host's `vhost-*` threads to the NUMA
  node of the card.
- **MTU:** the host's bridge and card need at least the MTU of the guest.

Source: [Proxmox VE Administration Guide](https://pve.proxmox.com/pve-docs/pve-admin-guide.html).

## sysctls

Start from the defaults, and raise a value when its counter grows. Set the
`net.core` values on the host: a container cannot change them. Each network
namespace has its own `net.ipv4` values.

These are examples, for `/etc/sysctl.d/90-gtp-u.conf`:

```ini
net.core.rmem_max = 33554432
net.core.netdev_budget = 600
net.core.netdev_budget_usecs = 8000
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 16384 33554432
```

| Setting | Effect |
| --- | --- |
| `rmem_max` | Limits the receive buffer of an endpoint, which asks for 8 MiB and logs a warning if it gets less. With `CAP_NET_ADMIN`, there is no limit |
| `netdev_budget`, `netdev_budget_usecs` | How much Linux receives before it lets other work run |
| `netdev_max_backlog` | The input queue of each CPU. Keep the default: a longer queue lost more packets in a test |
| `tcp_rmem`, `tcp_wmem` | The TCP buffers of the UE. The third value should be at least bandwidth × delay, or 12.5 MB for 10 Gbit/s and 10 ms |
| `rp_filter` | Drops packets whose source has another route. The TUNs of UEs need nothing: the crate sets 2 on each, and Linux uses the greater of this and `all` |
| `rps_sock_flow_entries` | Moves a flow to the CPU of the program that reads it, with `rps_flow_cnt` of each TUN |

Sources: [net sysctls](https://docs.kernel.org/admin-guide/sysctl/net.html),
[IP sysctls](https://docs.kernel.org/networking/ip-sysctl.html).

## Thousands of TUNs

Each TUN of `attach_tun` uses one file descriptor per thread, up to eight, and
so does each endpoint with a TUN. If all of them would take more than a quarter
of the limit of open files, a new TUN uses a single thread.

With eight threads and the usual limit of 1,024, this starts after about 30
TUNs. For 1,000 TUNs, set `ulimit -n 65536`.

Creating a TUN on the fast path, and removing a VRF, waits for the kernel (RCU).
The waits add up, one TUN after another. Expedited RCU shortens them, but
interrupts every CPU at each wait:

```sh
echo 1 > /sys/kernel/rcu_expedited
```

The [benchmarks](benches/README.md#device-scale) measure the setup and the
removal. TUNs without a VRF are removed faster.

Call `tun::wait_removed` before exiting. It counts queued and active removals.
Check the log for failures. A VRF or its routes can survive a failed removal
even after the count reaches zero.

### NetworkManager and udev

NetworkManager tries to manage each new device. Exclude the devices of the
crate, then run `nmcli general reload`:

```ini
# /etc/NetworkManager/conf.d/90-gtp-u.conf
[keyfile]
unmanaged-devices=interface-name:ue*;interface-name:vrf-ue*;interface-name:oxs*
```

A `.link` file of systemd that matches every device also changes the TUNs. Add
`OriginalName=eth0` to its `[Match]` section. Sources:
[NetworkManager.conf(5)](https://networkmanager.dev/docs/api/latest/NetworkManager.conf.html),
[systemd.link(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.link.html).

### Neighbours

A TUN has no neighbours. If `eth0` has more than about 500 peers on its link,
raise the limits of the neighbour table. The kernel logs "neighbour table
overflow" when it is full:

```ini
net.ipv4.neigh.default.gc_thresh1 = 4096
net.ipv4.neigh.default.gc_thresh2 = 8192
net.ipv4.neigh.default.gc_thresh3 = 16384
```

For IPv6 peers, set the same values under `net.ipv6`.

## Netfilter

A firewall or a container runtime can load conntrack, which then tracks every
packet of the TUNs. This excludes them, and the G-PDUs that go through
userspace:

```sh
nft -f - <<'RULES'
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
RULES
```

Put the table into `/etc/nftables.conf` to keep it. Every other rule on the path
costs time for each packet too.

## BPF JIT

The fast path needs the JIT compiler to be fast. It is on in most
distributions. Check that `sysctl net.core.bpf_jit_enable` prints 1.

## Keep the settings

| Settings | Where |
| --- | --- |
| sysctls | A file in `/etc/sysctl.d`, applied by `sysctl --system` |
| Queues, ring, coalescing, MTU | A systemd `.link` file: `CombinedChannels=`, `RxBufferSize=`, `UseAdaptiveRxCoalesce=`, `MTUBytes=` |
| Everything else | A oneshot unit of systemd that runs after the network is up |

## Measure with iperf3

Run iperf3 in the VRF of the UE, or from the address of the UE:

```sh
ip vrf exec VRF iperf3 -c SERVER -P 8          # uplink, 8 TCP streams
ip vrf exec VRF iperf3 -c SERVER -P 8 -R       # downlink
iperf3 -c SERVER -B UE_ADDRESS -P 8            # without a VRF
```

The server runs in the data network, behind the UPF. Use iperf3 3.16 or later:
older versions run all streams on one CPU.

With several streams, the uplink uses several CPUs. The downlink of one peer
first goes [through one CPU](#one-peer-one-cpu).

To spread the streams over several UEs, use
[`BoundSockets::spread`](https://docs.rs/oxirush-gtp-u/latest/oxirush_gtp_u/ebpf/struct.BoundSockets.html#method.spread).
