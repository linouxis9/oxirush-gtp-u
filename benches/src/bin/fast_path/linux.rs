//! The benchmark on Linux.
//!
//! # Method
//!
//! Two network namespaces are joined by a veth pair, `n3` and `n3peer`:
//!
//! - The near side (`n3`, 10.200.0.1) is the gNB: an endpoint with one tunnel
//!   and one TUN per UE. Each TUN has a VRF of its own. The programs of a UE
//!   are UDP sockets bound to its TUN.
//! - The far side (`n3peer`) is the peer. It drops the uplink on arrival, sends
//!   the downlink to every tunnel in turn (from 10.200.0.3), and sends the
//!   packets of one more UE back for the round trips.
//!
//! The path is counted on the near side only: the uplink as the packets that
//! `n3` sent, the downlink as the datagrams that reached the sockets of the
//! UEs, read or dropped there.
//!
//! The backend `direct` sends the same datagrams without a tunnel. This is what
//! the generators and the far side can carry, and it must be more than the
//! tunnels carry.
//!
//! A search finds the highest rate that loses at most 0.1 %. It starts from
//! what the generators send as fast as they can.
//!
//! `--tcp` measures TCP streams instead. The server is behind this crate's fast
//! path on the far side (10.200.0.4). A segment for an MTU of 1,500 does not
//! fit a G-PDU on a veth of 1,500: use `--mtu 1400` to stay on the fast path.
//!
//! # A UPF
//!
//! With `--forward`, the near side is a UPF (`DataPath::forward`) with a session for
//! each UE, and each packet counts for one of its counters:
//!
//! - `n6`: between N3 and one TUN. The server is a program on the near side. The
//!   uplink is counted at its sockets, and the downlink at `n3`.
//! - `n9`: between two tunnels, both over `n3`. The far side sends to both, and `n3`
//!   counts what goes on. The two directions run the same code.
//!
//! The backend `ebpf` is `DataPath::use_fast_path`, and `userspace` its threads. They
//! send several G-PDUs with one call. Linux cuts them in front of `n3`, and this time
//! belongs to the near side.
//!
//! # Options
//!
//! What to measure:
//!
//! | Option | Effect |
//! |---|---|
//! | `--backend B` | `ebpf`, `userspace` (the threads of `Endpoint::attach_tun`), `go-gtp` or `direct` |
//! | `--forward n6`, `--forward n9` | A UPF instead of a gNB, with `ebpf` or `userspace`. It needs `--rtt-samples 0` |
//! | `--tuns N`, `--upfs N`, `--flows N` | The number of UEs, of peers, and of inner flows (32 by default) |
//! | `--tap` | A TAP per UE, for IPv4. It needs `--rtt-samples 0` |
//! | `--family 6` | IPv6 packets of the UEs. The outer packets stay IPv4 |
//! | `--sizes L`, `--directions L` | The packet sizes and directions |
//! | `--mtu N` | The MTU of the TUNs. Linux chooses 1,500 |
//! | `--filters N` | With `ebpf` and `userspace`: N uplink filters per TUN that no packet matches, to measure their cost |
//! | `--no-checksum` | The far side sends its G-PDUs without a UDP checksum, as the fast path does. Only these get their new header in place on N9 |
//! | `--udp-segment N` | N datagrams per system call of the UE (`UDP_SEGMENT`) |
//! | `--tcp`, `--streams N` | N TCP streams through the first TUN |
//! | `--setup-only` | Only the setup and the removal of the TUNs |
//! | `--relay PATH` | The program of `compare/relay`, for `go-gtp` |
//!
//! How to search:
//!
//! | Option | Effect |
//! |---|---|
//! | `--trial S`, `--iterations N` | The seconds of a trial, and the steps of the search |
//! | `--loss F` | The share of packets that may be lost |
//! | `--search-high PPS` | A higher start of the search, for a path that carries less under overload |
//! | `--cpu-rate PPS,PPS`, `--cpu-trial S` | One more trial at each rate, to compare the CPU time of the backends |
//! | `--rtt-samples N`, `--rtt-rate PPS` | The round trips. 0 samples for none |
//!
//! The CPUs of each role. The defaults are CPUs 2 to 17:
//!
//! | Option | Role |
//! |---|---|
//! | `--app-cpus` | The programs of the UEs, which also run `uplink` |
//! | `--path-cpus` | The threads of the endpoint, and what a TUN receives |
//! | `--n3-cpus` | What `n3` receives, and `decap`. All packets of one peer are on one CPU |
//! | `--far-gen-cpus` | The generators of the downlink |
//! | `--far-cpu` | What `n3peer` receives, and the TCP server |
//! | `--reflect-cpu` | Sends the packets of the round trips back |
//!
//! `--dump DIR` writes the instructions of the eBPF programs, with `bpftool`,
//! and the offloads of the network card.
//!
//! # Two hosts
//!
//! With `--n3 DEVICE --far root@HOST --far-n3 DEVICE`, the two sides run on two
//! hosts, over a network card of each. The benchmark copies itself to
//! `/root/oxirush-bench/` on the far host, starts it there over SSH, and takes
//! both cards into its namespaces until it ends. `--known-hosts FILE` has the
//! key of the far host, and `--n3-net A.B.C` chooses the network.
//!
//! It measures one direction: one TCP stream, or the datagrams of one peer. All
//! CPUs that the process may use count for the near side, so start it with
//! `numactl`. If the far host was the limit, the result has `far_bound`, and
//! says nothing about the path.
//!
//! # Output
//!
//! One line of JSON per result:
//!
//! - `setup`: `seconds` to create the TUNs, `uplinks_seconds` until the last
//!   program was attached, and `slab_kb_per_tun`, the kernel's memory. For a UPF,
//!   `sessions_seconds` is the time of the sessions alone.
//! - `teardown`: the time to remove the TUNs and their VRFs.
//! - `program`: the size of each eBPF program, and its helper calls.
//! - `rate`: `no_drop_pps` and `no_drop_bps` for a direction and a size, the
//!   CPU time per packet, also at the rates of `--cpu-rate` (`cpu_at_rates`),
//!   and each trial. With `generator_bound`, the generators were the limit.
//! - `round_trip`: the median, the 99th and 99.9th percentiles and the maximum.
//!   Both ends poll, so that no wake-up of a thread is measured.
//! - `tcp`: the goodput, the retransmissions and the busy share of each CPU.
//!
//! The CPU time comes from `/proc/stat`, without the time of the generators in
//! user mode. Linux does not count all the time of a CPU that is often idle, so
//! it is too low there.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};

use aya::programs::{SchedClassifier, TcAttachType, loaded_programs};
use oxirush_gtp_u::data_path::DataPath;
use oxirush_gtp_u::ebpf::FastPath;
use oxirush_gtp_u::filter::{Direction as Way, FilterList, PacketFilter};
use oxirush_gtp_u::forwarding::{Action, Forwarding};
use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, TunPort, Vrf};
use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

/// The network of N3, a /24: 10.200.0.0 unless `--n3-net` gives another.
static N3_NET: std::sync::OnceLock<[u8; 3]> = std::sync::OnceLock::new();

/// Host `host` of N3's network.
fn n3_host(host: u8) -> Ipv4Addr {
    let [a, b, c] = *N3_NET.get_or_init(|| [10, 200, 0]);
    Ipv4Addr::new(a, b, c, host)
}

/// The near end of N3, the gNB's address.
fn gnb_address() -> Ipv4Addr {
    n3_host(1)
}

/// The address of the uplink's G-PDUs on one host, which the far side
/// drops.
fn sink() -> Ipv4Addr {
    n3_host(2)
}

/// The far end of N3: the downlink's generator and the reflector.
fn peer() -> Ipv4Addr {
    n3_host(3)
}

/// The UPF on the far side: that of the TCP stream's tunnel, and with two
/// hosts that of every tunnel.
fn stream_upf() -> Ipv4Addr {
    n3_host(4)
}

/// The server's port of the TCP stream.
const STREAM_PORT: u16 = 5201;

/// The address of UPF `index` of the downlink: the first is the peer.
fn upf(index: usize) -> Ipv4Addr {
    match index {
        0 => peer(),
        _ => n3_host(16 + index as u8),
    }
}
/// Where the UEs send: a host of the data network.
const SERVER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// The same host in IPv6.
const SERVER6: Ipv6Addr = Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 1);
const SERVER_PORT: u16 = 9000;
const PORT: u16 = 2152;
const QFI: u8 = 9;
/// Datagrams a system call.
const BATCH: usize = 32;
/// The flows of each way when there is one UE, unless `--flows` gives
/// their number: those over which Linux spreads the work.
const FLOWS: usize = 32;

fn ue(index: usize) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 60, 0, 1)) + index as u32)
}

fn ue6(index: usize) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(Ipv6Addr::new(0x2001, 2, 0, 1, 0, 0, 0, 1)) + index as u128)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Backend {
    Ebpf,
    Userspace,
    /// go-gtp's UPlaneConn, in the program that `--relay` names.
    GoGtp,
    Direct,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Direction {
    Uplink,
    Downlink,
}

/// Where a UPF sends the packets of its N3 tunnels, and where it gets those for them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Forward {
    N6,
    N9,
}

struct Args {
    backend: Backend,
    /// The near side is a UPF, not a gNB. It has a session for each UE.
    forward: Option<Forward>,
    /// The far side sends its G-PDUs without a UDP checksum.
    no_checksum: bool,
    tuns: usize,
    /// The UEs' packets are IPv6, not IPv4. N3 is IPv4 either way.
    ipv6: bool,
    /// The inner flows of each way.
    flows: usize,
    /// TCP streams instead of the datagrams.
    tcp: bool,
    /// Each UE has a TAP, whose frames the tunnels carry.
    tap: bool,
    /// The uplink filters of each TUN on the fast path that its packets
    /// fail at their last component, before the target of the rest: what
    /// the classes cost `encap`.
    filters: usize,
    /// The TCP streams through the first TUN, with one host.
    streams: usize,
    /// The uplink's datagrams that a UE's program sends in one message,
    /// by UDP_SEGMENT.
    udp_segment: usize,
    /// Measure the setup and the teardown of the TUNs alone (device scale).
    setup_only: bool,
    /// The TUNs' MTU; `None` keeps Linux's.
    mtu: Option<u32>,
    sizes: Vec<usize>,
    directions: Vec<Direction>,
    trial: f64,
    cpu_trial: f64,
    /// A rate at which a trial also measures the CPU time, the same for
    /// every variant.
    cpu_rate: Vec<f64>,
    /// The least upper bound of the search.
    search_high: f64,
    loss: f64,
    iterations: usize,
    rtt_samples: usize,
    rtt_rate: u64,
    dump: Option<String>,
    /// The UE's programs: the generators of the uplink, the sinks of the
    /// downlink, the round trips.
    app_cpus: Vec<usize>,
    /// The path: the runtime of the endpoint, and what the fast path
    /// spreads its devices' work over.
    path_cpus: Vec<usize>,
    /// What `n3` receives, as a network card's queue would have it, spread
    /// by RPS over these CPUs.
    n3_cpus: Vec<usize>,
    /// The UPFs that send the downlink, each from its own address.
    upfs: usize,
    /// go-gtp's relay (benches/compare/relay), for the backend `go-gtp`.
    relay: Option<String>,
    far_gen_cpus: Vec<usize>,
    far_cpu: usize,
    reflect_cpu: usize,
    /// Two hosts: N3 is this device of the host, which the near namespace
    /// takes, and the far side runs on `far` over ssh.
    n3: Option<String>,
    /// The far host of two hosts, as ssh names it.
    far: Option<String>,
    /// N3's device on the far host.
    far_n3: Option<String>,
    /// The known hosts of ssh, with the far host's key.
    known_hosts: Option<String>,
    /// This process is the far side of two hosts: the gNB's TEIDs of the
    /// tunnels, the first that of the stream's.
    far_side: Option<Vec<u32>>,
}

impl Args {
    /// The address of UE `index`, in the family of the UEs' packets.
    fn ue(&self, index: usize) -> IpAddr {
        if self.ipv6 {
            ue6(index).into()
        } else {
            ue(index).into()
        }
    }

    fn server(&self) -> IpAddr {
        if self.ipv6 {
            SERVER6.into()
        } else {
            SERVER.into()
        }
    }

    /// The unspecified address of the family.
    fn any(&self) -> IpAddr {
        if self.ipv6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        }
    }

    /// The octets of IP and UDP header in a UE's packet.
    fn headers(&self) -> usize {
        if self.ipv6 { 48 } else { 28 }
    }

    fn forward_json(&self) -> &'static str {
        match self.forward {
            None => "null",
            Some(Forward::N6) => "\"n6\"",
            Some(Forward::N9) => "\"n9\"",
        }
    }

    fn family(&self) -> u8 {
        if self.ipv6 { 6 } else { 4 }
    }

    /// The near side's N3 device.
    fn n3_name(&self) -> &str {
        self.n3.as_deref().unwrap_or("n3")
    }

    /// The far side's N3 device.
    fn far_n3_name(&self) -> &str {
        self.far_n3.as_deref().unwrap_or("n3peer")
    }
}

fn cpus(text: &str) -> Vec<usize> {
    text.split(',')
        .flat_map(|part| match part.split_once('-') {
            Some((low, high)) => (low.parse().unwrap()..=high.parse().unwrap()).collect(),
            None => vec![part.parse().unwrap()],
        })
        .collect()
}

fn parse() -> Args {
    let mut args = Args {
        backend: Backend::Ebpf,
        forward: None,
        no_checksum: false,
        tuns: 1,
        ipv6: false,
        flows: FLOWS,
        tcp: false,
        tap: false,
        filters: 0,
        streams: 1,
        udp_segment: 1,
        setup_only: false,
        mtu: None,
        sizes: vec![64, 512, 1400],
        directions: vec![Direction::Uplink, Direction::Downlink],
        trial: 1.0,
        cpu_trial: 3.0,
        cpu_rate: Vec::new(),
        search_high: 0.0,
        loss: 0.001,
        iterations: 8,
        rtt_samples: 5000,
        rtt_rate: 1000,
        dump: None,
        app_cpus: cpus("2-5"),
        path_cpus: cpus("6-11"),
        n3_cpus: vec![12],
        upfs: 1,
        relay: None,
        far_gen_cpus: cpus("13-15"),
        far_cpu: 16,
        reflect_cpu: 17,
        n3: None,
        far: None,
        far_n3: None,
        known_hosts: None,
        far_side: None,
    };
    let mut words = std::env::args().skip(1);
    while let Some(word) = words.next() {
        let mut value = || {
            words
                .next()
                .unwrap_or_else(|| usage(&format!("{word} needs a value")))
        };
        match word.as_str() {
            "--backend" => {
                args.backend = match value().as_str() {
                    "ebpf" => Backend::Ebpf,
                    "userspace" => Backend::Userspace,
                    "go-gtp" => Backend::GoGtp,
                    "direct" => Backend::Direct,
                    other => usage(&format!("no backend {other}")),
                }
            }
            "--forward" => {
                args.forward = Some(match value().as_str() {
                    "n6" => Forward::N6,
                    "n9" => Forward::N9,
                    other => usage(&format!("no way {other} to forward packets")),
                })
            }
            "--no-checksum" => args.no_checksum = true,
            "--tuns" => args.tuns = value().parse().unwrap(),
            "--family" => {
                args.ipv6 = match value().as_str() {
                    "4" => false,
                    "6" => true,
                    other => usage(&format!("no family {other}")),
                }
            }
            "--flows" => args.flows = value().parse().unwrap(),
            "--tcp" => args.tcp = true,
            "--tap" => args.tap = true,
            "--filters" => args.filters = value().parse().unwrap(),
            "--streams" => args.streams = value().parse().unwrap(),
            "--udp-segment" => args.udp_segment = value().parse().unwrap(),
            "--setup-only" => args.setup_only = true,
            "--mtu" => args.mtu = Some(value().parse().unwrap()),
            "--sizes" => args.sizes = cpus(&value()),
            "--directions" => {
                args.directions = value()
                    .split(',')
                    .map(|direction| match direction {
                        "uplink" => Direction::Uplink,
                        "downlink" => Direction::Downlink,
                        other => usage(&format!("no direction {other}")),
                    })
                    .collect()
            }
            "--trial" => args.trial = value().parse().unwrap(),
            "--cpu-trial" => args.cpu_trial = value().parse().unwrap(),
            "--cpu-rate" => {
                args.cpu_rate = (value().split(','))
                    .map(|rate| rate.parse().unwrap())
                    .collect();
            }
            "--search-high" => args.search_high = value().parse().unwrap(),
            "--loss" => args.loss = value().parse().unwrap(),
            "--iterations" => args.iterations = value().parse().unwrap(),
            "--rtt-samples" => args.rtt_samples = value().parse().unwrap(),
            "--rtt-rate" => args.rtt_rate = value().parse().unwrap(),
            "--dump" => args.dump = Some(value()),
            "--app-cpus" => args.app_cpus = cpus(&value()),
            "--path-cpus" => args.path_cpus = cpus(&value()),
            "--n3-cpus" => args.n3_cpus = cpus(&value()),
            "--upfs" => args.upfs = value().parse().unwrap(),
            "--relay" => args.relay = Some(value()),
            "--far-gen-cpus" => args.far_gen_cpus = cpus(&value()),
            "--far-cpu" => args.far_cpu = value().parse().unwrap(),
            "--reflect-cpu" => args.reflect_cpu = value().parse().unwrap(),
            "--n3" => args.n3 = Some(value()),
            "--far" => args.far = Some(value()),
            "--far-n3" => args.far_n3 = Some(value()),
            "--known-hosts" => args.known_hosts = Some(value()),
            "--far-side" => {
                args.far_side = Some(
                    value()
                        .split(',')
                        .map(|teid| teid.parse().unwrap())
                        .collect(),
                )
            }
            "--n3-net" => {
                let net: Vec<u8> = value()
                    .split('.')
                    .map(|part| part.parse().unwrap())
                    .collect();
                let net: [u8; 3] = net.try_into().unwrap_or_else(|_| usage("--n3-net A.B.C"));
                N3_NET.set(net).unwrap();
            }
            other => usage(&format!("unknown argument {other}")),
        }
    }
    if args.udp_segment == 0
        || args.udp_segment > 1 && (args.tcp || args.backend == Backend::Direct)
    {
        usage("--udp-segment needs one datagram at least, and the datagrams of a UE");
    }
    if args.flows == 0 {
        usage("--flows needs one flow at least");
    }
    if args.filters > 0 && !matches!(args.backend, Backend::Ebpf | Backend::Userspace) {
        usage("--filters needs the backend ebpf or userspace");
    }
    // The far side gets the arguments that it needs, not --rtt-samples.
    if args.tap
        && args.far_side.is_none()
        && (args.tcp || args.ipv6 || args.rtt_samples > 0 || args.backend == Backend::Direct)
    {
        usage("--tap carries IPv4 datagrams through a tunnel, with --rtt-samples 0");
    }
    if args.forward.is_some()
        && (args.tcp
            || args.tap
            || args.n3.is_some()
            || args.filters > 0
            || args.rtt_samples > 0
            || !matches!(args.backend, Backend::Ebpf | Backend::Userspace))
    {
        usage(
            "--forward carries datagrams on one host with the backend ebpf or userspace, \
             with --rtt-samples 0",
        );
    }
    if args.streams == 0 || args.streams > 1 && !args.tcp {
        usage("--streams needs one stream at least, and --tcp");
    }
    if args.tcp && args.backend == Backend::Direct {
        usage("--tcp needs a tunnel: the backend ebpf, userspace or go-gtp");
    }
    if args.backend == Backend::GoGtp && (args.relay.is_none() || args.ipv6) {
        usage("the backend go-gtp needs --relay, and carries IPv4");
    }
    let two_hosts = args.n3.is_some() || args.far.is_some();
    if two_hosts
        && (args.n3.is_none()
            || args.far.is_none()
            || args.far_n3.is_none()
            || args.directions.len() != 1
            || args.backend == Backend::Direct
            || if args.tcp {
                args.tuns != 1 || args.streams != 1
            } else {
                args.upfs != 1
            })
    {
        usage(
            "two hosts need --n3, --far and --far-n3, and measure one direction: one TCP \
             stream through one TUN, or the datagrams of one UPF",
        );
    }
    args
}

fn usage(error: &str) -> ! {
    eprintln!(
        "fast_path: {error}\n\
         usage: fast_path --backend ebpf|userspace|go-gtp|direct [--tuns N] [--family 4|6]\n\
         \x20 [--forward n6|n9] [--no-checksum]\n\
         \x20 [--sizes 64,512,1400] [--flows N] [--upfs N] [--tcp [--streams N]] [--mtu N] [--relay PATH]\n\
         \x20 [--directions uplink,downlink] [--trial S] [--cpu-trial S] [--loss F] [--iterations N]\n\
         \x20 [--rtt-samples N] [--rtt-rate PPS] [--dump DIR] [--app-cpus L] [--path-cpus L]\n\
         \x20 [--n3-cpus L] [--far-gen-cpus L] [--far-cpu C] [--reflect-cpu C]\n\
         \x20 [--n3-net A.B.C] [--n3 DEVICE --far HOST --far-n3 DEVICE [--known-hosts FILE]]\n\
         \x20 [--search-high PPS] [--cpu-rate PPS,PPS]\n\
         \x20 [--setup-only] [--udp-segment N]\n\
         \x20 [--filters N] [--tap]"
    );
    std::process::exit(2);
}

/// The CPUs that the process may run on when it starts (`numactl`), before
/// it pins its threads: the near host's, with two hosts.
static STARTED_ON: std::sync::OnceLock<Vec<usize>> = std::sync::OnceLock::new();

/// The CPUs that this thread may run on.
fn allowed_cpus() -> Vec<usize> {
    // SAFETY: the set is plain data, which sched_getaffinity fills, and
    // CPU_ISSET reads within its size.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return Vec::new();
        }
        (0..libc::CPU_SETSIZE as usize)
            .filter(|&cpu| libc::CPU_ISSET(cpu, &set))
            .collect()
    }
}

pub fn main() {
    STARTED_ON.get_or_init(allowed_cpus);
    let args = parse();
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        usage("needs root: it makes network namespaces, TUNs and eBPF programs");
    }
    let started = SystemTime::now();
    // Three descriptors per TUN: the device, its netlink socket and the link of
    // its program.
    let files = libc::rlimit {
        rlim_cur: 1 << 20,
        rlim_max: 1 << 20,
    };
    // SAFETY: a plain value, which the call reads.
    let status = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &files) };
    assert_eq!(status, 0, "setrlimit: {}", io::Error::last_os_error());
    // A thread that stays in the host's namespaces, to move the network card
    // and reach the far host.
    let host = (args.n3.is_some() || args.far_side.is_some()).then(|| Far::spawn(false));
    isolate();
    if let Some(host) = host {
        match &args.far_side {
            Some(teids) => far_side(&args, host, teids),
            None => two_hosts(&args, host, started),
        }
        return;
    }
    pin(&args.path_cpus);
    let far = Far::spawn(true);
    let topology = Topology::create(&far, &args);
    let runtime = runtime(&args);
    let gnb = runtime.block_on(Gnb::create(&args));
    if args.backend == Backend::Ebpf {
        programs(started, args.dump.as_deref());
    }
    if args.setup_only {
    } else if args.tcp {
        let upf = StreamUpf::create(&args, &far, gnb.teids[0]);
        for &direction in &args.directions {
            println!("{}", stream(&args, &gnb, &far, direction));
        }
        far.run(move || drop(upf));
    } else {
        let sink = Sink::start(&args);
        for &direction in &args.directions {
            for &size in &args.sizes {
                let transmitted = || topology.transmitted();
                let received = || sink.delivered();
                let case = match (args.forward, direction) {
                    (None, Direction::Uplink) | (Some(Forward::N6), Direction::Downlink) => {
                        near_sends(&args, &gnb, Some(far.net()), transmitted, size)
                    }
                    (None, Direction::Downlink) | (Some(Forward::N6), Direction::Uplink) => {
                        far_sends(&args, &gnb, &far, direction, received, size)
                    }
                    (Some(Forward::N9), _) => {
                        far_sends(&args, &gnb, &far, direction, transmitted, size)
                    }
                };
                println!("{case}");
            }
        }
        if args.backend != Backend::Direct && args.rtt_samples > 0 {
            for &size in &args.sizes {
                println!("{}", round_trips(&args, &gnb, &far, size));
            }
        }
        sink.stop();
    }
    // The time that the TUNs, their VRFs and the tunnels take to go.
    let at = Instant::now();
    drop(gnb);
    let left = oxirush_gtp_u::tun::wait_removed(Duration::from_secs(3600));
    assert_eq!(left, 0, "{left} devices left after an hour");
    println!(
        "{{\"case\":\"teardown\",\"backend\":\"{:?}\",\"tuns\":{},\"seconds\":{:.3}}}",
        args.backend,
        args.tuns,
        at.elapsed().as_secs_f64()
    );
    drop(runtime);
}

/// What TUN `index` carries on the fast path: its tunnel, after
/// `args.filters` uplink filters that its packets fail at their last
/// component, the traffic class.
fn shortcut(
    args: &Args,
    index: usize,
    local: SocketAddrV4,
    teid: u32,
    remote: RemoteTunnel,
) -> Shortcut {
    let mut uplink = FilterList::new();
    for _ in 0..args.filters {
        let filter = PacketFilter::new(Way::Uplink);
        let filter = match args.ue(index) {
            IpAddr::V4(ue) => filter
                .local_ipv4(ue, Ipv4Addr::BROADCAST)
                .remote_ipv4(Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(ue) => filter
                .local_ipv6(ue, 128)
                .remote_ipv6(Ipv6Addr::UNSPECIFIED, 0),
        };
        let filter = filter
            .protocol(if args.tcp { 6 } else { 17 })
            .local_ports(0, u16::MAX)
            .remote_ports(0, u16::MAX)
            .traffic_class(0xfc, 0xfc);
        uplink.push(filter, Target::Discard);
    }
    let uplink = uplink.otherwise(Target::Tunnel {
        index: 0,
        qfi: Some(QFI),
    });
    Shortcut::new(local.into(), vec![Tunnel::new(teid, remote)], uplink)
}

/// The kernel's slab memory, in KiB (`Slab` of /proc/meminfo).
fn slab_kb() -> u64 {
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    (meminfo.lines())
        .find_map(|line| line.strip_prefix("Slab:"))
        .and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or(0)
}

/// The endpoint's runtime, on the path's CPUs.
fn runtime(args: &Args) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.path_cpus.len().min(4))
        .on_thread_start({
            let cpus = args.path_cpus.clone();
            move || pin(&cpus)
        })
        .enable_all()
        .build()
        .unwrap()
}

/// The near side of two hosts: N3 is a device of this host, and the far
/// side runs on the far host, to which this binary is copied.
fn two_hosts(args: &Args, host: Far, started: SystemTime) {
    pin(&args.path_cpus);
    // N3's receive interrupts on N3's CPUs, which the near side's CPU time
    // counts: `decap` runs there.
    let name = args.n3_name().to_owned();
    let irqs = host.run(move || receive_irqs(&name));
    let pinned = IrqPins::new(&irqs, &args.n3_cpus, "near");
    let n3 = Device::take(host, args.n3_name(), gnb_address(), None);
    let runtime = runtime(args);
    let gnb = runtime.block_on(Gnb::create(args));
    if args.backend == Backend::Ebpf {
        programs(started, args.dump.as_deref());
    }
    // The programs on N3 are attached on a thread of their own.
    std::thread::sleep(Duration::from_millis(500));
    let mut far = FarHost::start(&n3.host, args, &gnb.teids[..args.tuns]);
    if args.tcp {
        println!("{}", remote_stream(args, &gnb, &mut far));
    } else if args.directions[0] == Direction::Uplink {
        // As with one host. The UPF on the far side takes the packets.
        let sent = format!("/sys/class/net/{}/statistics/tx_packets", args.n3_name());
        for &size in &args.sizes {
            println!("{}", near_sends(args, &gnb, None, || counter(&sent), size));
        }
    } else {
        // The UEs' sockets of the downlink listen in every VRF, as with one
        // host.
        write("/proc/sys/net/ipv4/udp_l3mdev_accept", "1");
        let sink = Sink::start(args);
        for &size in &args.sizes {
            println!("{}", remote_downlink(args, &gnb, &far, &sink, size));
        }
        sink.stop();
    }
    println!("{}", far.stop());
    drop(gnb);
    drop(runtime);
    drop(n3);
    drop(pinned);
}

/// The far side of two hosts, which the near side starts: N3's device of
/// this host, and either the stream's UPF and its server, or the generators
/// of the downlink's G-PDUs. It ends when its input does, and says how many
/// octets the server received or sent.
fn far_side(args: &Args, host: Far, teids: &[u32]) {
    let far = Far::spawn(true);
    // Away from the generators and the server, so that the far side is not the
    // limit.
    let name = args.far_n3_name().to_owned();
    let irqs = host.run(move || receive_irqs(&name));
    let mut taken: Vec<usize> = args.far_gen_cpus.clone();
    taken.push(args.far_cpu);
    let free: Vec<usize> = (0..std::thread::available_parallelism().map_or(1, |n| n.get()))
        .filter(|cpu| !taken.contains(cpu))
        .collect();
    let pinned = IrqPins::new(&irqs, &free, "far");
    let n3 = Device::take(host, args.far_n3_name(), stream_upf(), Some(&far));
    if args.tcp {
        far_stream(args, &far, teids[0]);
    } else {
        far_generators(args, &far, teids);
    }
    drop(n3);
    drop(pinned);
}

/// The receive interrupts of virtio_net device `name`: those of its input
/// queues, as /proc/interrupts names them. None for another device.
fn receive_irqs(name: &str) -> Vec<u32> {
    let device = std::fs::read_link(format!("/sys/class/net/{name}/device")).ok();
    let Some(virtio) = device.and_then(|device| Some(device.file_name()?.to_str()?.to_owned()))
    else {
        return Vec::new();
    };
    let prefix = format!("{virtio}-input.");
    let interrupts = std::fs::read_to_string("/proc/interrupts").unwrap_or_default();
    (interrupts.lines())
        .filter(|line| {
            line.split_whitespace()
                .last()
                .is_some_and(|last| last.starts_with(&prefix))
        })
        .filter_map(|line| line.split(':').next()?.trim().parse().ok())
        .collect()
}

/// Interrupts spread over CPUs, given back their former CPUs when it
/// goes.
struct IrqPins {
    former: Vec<(u32, String)>,
}

impl IrqPins {
    fn new(irqs: &[u32], free: &[usize], side: &str) -> Self {
        let mut former = Vec::new();
        for (at, &irq) in irqs.iter().enumerate() {
            let path = format!("/proc/irq/{irq}/smp_affinity_list");
            let Ok(was) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(cpu) = free.get(at % free.len().max(1))
                && std::fs::write(&path, cpu.to_string()).is_ok()
            {
                former.push((irq, was.trim().to_owned()));
            }
        }
        eprintln!("{side} side: N3's receive interrupts {irqs:?} on CPUs {free:?}");
        Self { former }
    }
}

impl Drop for IrqPins {
    fn drop(&mut self) {
        for (irq, was) in &self.former {
            let _ = std::fs::write(format!("/proc/irq/{irq}/smp_affinity_list"), was);
        }
    }
}

/// The far side of a stream: its UPF and its server, which receives the
/// stream uplink and sends it downlink.
fn far_stream(args: &Args, far: &Far, teid: u32) {
    let upf = StreamUpf::create(args, far, teid);
    let listener = listen(far, SocketAddr::new(args.server(), STREAM_PORT));
    println!("ready");
    let accepted = accept(&listener);
    let (done, counted) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
    );
    let fd = accepted.as_raw_fd();
    let working = if args.directions[0] == Direction::Uplink {
        receive(fd, args.far_cpu, done.clone(), counted.clone())
    } else {
        option(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, &TIMEOUT);
        let (done, counted, cpu) = (done.clone(), counted.clone(), args.far_cpu);
        std::thread::spawn(move || {
            pin(&[cpu]);
            send_stream(fd, &done, &counted);
        })
    };
    // The near side sends a line at the start and at the end of its
    // measurement, then closes the input.
    let mut marks = Vec::new();
    for _ in io::stdin().lines().map_while(Result::ok) {
        marks.push((Instant::now(), counted.load(Ordering::Relaxed), cpu_times()));
    }
    done.store(true, Ordering::Relaxed);
    let _ = working.join();
    let measured = match &marks[..] {
        [before, after, ..] => {
            let seconds = (after.0 - before.0).as_secs_f64();
            let (busy, cpus) = busy_cpus(&before.2, &after.2, seconds);
            let busiest = busiest_cpu(&before.2, &after.2, seconds);
            format!(
                ",\"seconds\":{seconds:.3},\"gbps\":{:.3},\"cpus_busy\":{busy:.3},\"busiest_cpu\":{busiest:.3},\"far_bound\":{},\"cpus\":{cpus}",
                (after.1 - before.1) as f64 * 8.0 / seconds / 1e9,
                busiest > FAR_BOUND
            )
        }
        _ => String::new(),
    };
    let what = match args.directions[0] {
        Direction::Uplink => "received",
        Direction::Downlink => "sent",
    };
    println!(
        "{{\"case\":\"far\",\"{what}\":{}{measured}}}",
        counted.load(Ordering::Relaxed)
    );
    drop(accepted);
    far.run(move || drop(upf));
}

// The far side of one peer. For each line `gen SIZE RATE SECONDS`, it sends
// G-PDUs to every tunnel (`max`: as fast as it can) and prints `generated
// OFFERED`. Its sockets hold the port of the UPF, where the uplink stays
// unread.
fn far_generators(args: &Args, far: &Far, teids: &[u32]) {
    use std::io::Write;
    let threads = args.far_gen_cpus.len();
    let sockets: Vec<OwnedFd> = far.run(move || {
        (0..threads)
            .map(|_| shared_socket(SocketAddrV4::new(stream_upf(), PORT), None))
            .collect()
    });
    println!("ready");
    for line in io::stdin().lines().map_while(Result::ok) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let ["gen", size, rate, seconds] = words[..] else {
            continue;
        };
        let (size, seconds): (usize, f64) = (size.parse().unwrap(), seconds.parse().unwrap());
        let rate: Option<f64> = rate.parse().ok();
        let flows = args.flows.max(args.tuns);
        let datagrams: Vec<Vec<u8>> = (0..flows.max(BATCH))
            .map(|index| {
                let flow = index % flows;
                let server = SocketAddr::new(args.server(), 20000 + (flow % 64) as u16);
                let tunnel = flow % args.tuns;
                let ue = SocketAddr::new(args.ue(tunnel), SERVER_PORT);
                g_pdu(
                    Direction::Downlink,
                    teids[tunnel],
                    &downlink_inner(args, tunnel, server, ue, size),
                )
            })
            .collect();
        let stop = Arc::new(AtomicBool::new(false));
        // The generators poll, so only the time in the kernel shows whether this
        // host is the limit.
        let (before, at) = (kernel_times(), Instant::now());
        let generators: Vec<_> = (0..threads)
            .map(|thread| {
                let mut rotated = datagrams.clone();
                rotated.rotate_left(thread * datagrams.len() / threads);
                generate(
                    vec![sockets[thread].as_raw_fd()],
                    Messages::to(rotated, Some(SocketAddrV4::new(gnb_address(), PORT))),
                    rate.map(|rate| rate / threads as f64),
                    stop.clone(),
                    vec![args.far_gen_cpus[thread]],
                )
            })
            .collect();
        std::thread::sleep(Duration::from_secs_f64(seconds));
        stop.store(true, Ordering::Relaxed);
        let offered: u64 = (generators.into_iter())
            .map(|generator| generator.join().unwrap().offered)
            .sum();
        let busiest = busiest_cpu(&before, &kernel_times(), at.elapsed().as_secs_f64());
        println!("generated {offered} {busiest:.3}");
        io::stdout().flush().unwrap();
    }
    println!("{{\"case\":\"far\"}}");
}

/// Where the far host keeps this binary.
const FAR_BINARY: &str = "/root/oxirush-bench/fast_path";

// A network card in a namespace of this process. Dropping it moves the card
// back and sets it up again, which Linux would not do at the end of the
// namespace.
struct Device {
    host: Far,
    name: String,
    namespace: String,
}

impl Device {
    /// Take device `name` of the host into the namespace of `into`, or of
    /// this thread, with `address`.
    fn take(host: Far, name: &str, address: Ipv4Addr, into: Option<&Far>) -> Self {
        let namespace = into.map_or_else(
            // SAFETY: gettid has no preconditions.
            || {
                format!("/proc/{}/task/{}/ns/net", std::process::id(), unsafe {
                    libc::gettid()
                })
            },
            Far::namespace,
        );
        let (device, to) = (name.to_owned(), namespace.clone());
        host.run(move || ip(&["link", "set", &device, "netns", &to]));
        let device = name.to_owned();
        let set_up = move || {
            write(
                &format!("/proc/sys/net/ipv6/conf/{device}/disable_ipv6"),
                "1",
            );
            ip(&["addr", "add", &format!("{address}/24"), "dev", &device]);
            ip(&["link", "set", &device, "up"]);
        };
        match into {
            Some(far) => far.run(set_up),
            None => set_up(),
        }
        Self {
            host,
            name: name.to_owned(),
            namespace,
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let (name, namespace, home) = (
            self.name.clone(),
            self.namespace.clone(),
            self.host.namespace(),
        );
        self.host.run(move || {
            let back = std::process::Command::new("nsenter")
                .arg(format!("--net={namespace}"))
                .args(["ip", "link", "set", &name, "netns", &home])
                .status();
            match back {
                Ok(status) if status.success() => ip(&["link", "set", &name, "up"]),
                _ => eprintln!("{name} goes back to the host down, at the end of the benchmark"),
            }
        });
    }
}

// This program on the far host, started over SSH with the gNB's TEIDs. It
// prints `ready`, reads `mark` and `gen` lines, and ends with its input.
struct FarHost {
    child: std::process::Child,
    io: Arc<Mutex<FarIo>>,
}

/// What the near side writes to the far side, and reads of it.
struct FarIo {
    input: std::process::ChildStdin,
    output: io::BufReader<std::process::ChildStdout>,
}

impl FarHost {
    fn start(host: &Far, args: &Args, teids: &[u32]) -> Self {
        use std::io::BufRead;
        let far = args.far.clone().unwrap();
        let mut ssh = vec!["-o".to_owned(), "BatchMode=yes".to_owned()];
        if let Some(known) = &args.known_hosts {
            ssh.extend(["-o".to_owned(), format!("UserKnownHostsFile={known}")]);
        }
        let list = |cpus: &[usize]| {
            let cpus: Vec<String> = cpus.iter().map(usize::to_string).collect();
            cpus.join(",")
        };
        let [a, b, c, _] = gnb_address().octets();
        let teids: Vec<String> = teids.iter().map(u32::to_string).collect();
        let direction = match args.directions[0] {
            Direction::Uplink => "uplink",
            Direction::Downlink => "downlink",
        };
        let mut command = vec![
            FAR_BINARY.to_owned(),
            format!(
                "--far-side {} --far-n3 {}",
                teids.join(","),
                args.far_n3_name()
            ),
            format!("--n3-net {a}.{b}.{c} --family {}", args.family()),
            format!(
                "--directions {direction} --tuns {} --flows {}",
                args.tuns, args.flows
            ),
            format!(
                "--far-gen-cpus {} --far-cpu {}",
                list(&args.far_gen_cpus),
                args.far_cpu
            ),
        ];
        if let Some(mtu) = args.mtu {
            command.push(format!("--mtu {mtu}"));
        }
        if args.tcp {
            command.push("--tcp".to_owned());
        }
        if args.tap {
            command.push("--tap".to_owned());
        }
        let mut child = host.run(move || {
            let binary = std::fs::read_link("/proc/self/exe").unwrap();
            let directory = FAR_BINARY.rsplit_once('/').unwrap().0;
            let status = std::process::Command::new("ssh")
                .args(&ssh)
                .arg(&far)
                .arg(format!("mkdir -p {directory}"))
                .status()
                .unwrap();
            assert!(status.success(), "ssh {far}");
            let status = std::process::Command::new("scp")
                .arg("-q")
                .args(&ssh)
                .arg(&binary)
                .arg(format!("{far}:{FAR_BINARY}"))
                .status()
                .unwrap();
            assert!(status.success(), "scp to {far}");
            std::process::Command::new("ssh")
                .args(&ssh)
                .arg(&far)
                .arg(command.join(" "))
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        });
        let mut output = io::BufReader::new(child.stdout.take().unwrap());
        let mut ready = String::new();
        output.read_line(&mut ready).unwrap();
        assert_eq!(ready.trim(), "ready", "the far side did not start");
        let input = child.stdin.take().unwrap();
        Self {
            child,
            io: Arc::new(Mutex::new(FarIo { input, output })),
        }
    }

    /// Mark the start or the end of the measurement on the far side.
    fn mark(&mut self) {
        use std::io::Write;
        let mut io = self.io.lock().unwrap();
        io.input.write_all(b"mark\n").unwrap();
        io.input.flush().unwrap();
    }

    // Runs the generators of the far host. Returns the packets that they
    // offered, and the busy share in the kernel of the busiest CPU there.
    fn generate(io: &Mutex<FarIo>, size: usize, rate: Option<f64>, seconds: f64) -> (u64, f64) {
        use std::io::{BufRead, Write};
        let mut io = io.lock().unwrap();
        // A packet a second at least: the generators pace by the rate.
        let rate = rate.map_or("max".to_owned(), |rate| format!("{:.0}", rate.max(1.0)));
        writeln!(io.input, "gen {size} {rate} {seconds}").unwrap();
        io.input.flush().unwrap();
        let mut line = String::new();
        io.output.read_line(&mut line).unwrap();
        let said: Vec<&str> = line.split_whitespace().collect();
        let ["generated", offered, busiest] = said[..] else {
            panic!("the far side said {line:?}");
        };
        (offered.parse().unwrap(), busiest.parse().unwrap())
    }

    /// End the far side: what it says of the stream.
    fn stop(self) -> String {
        let Self { mut child, io } = self;
        let FarIo { input, mut output } = Arc::into_inner(io).unwrap().into_inner().unwrap();
        drop(input);
        let mut said = String::new();
        io::Read::read_to_string(&mut output, &mut said).unwrap();
        let _ = child.wait();
        said.trim().to_owned()
    }
}

/// Move this thread to new network and mount namespaces, with loopback up
/// and a `/sys` that shows the network namespace.
fn isolate() {
    // SAFETY: unshare only changes this thread's namespaces.
    let status = unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) };
    assert_eq!(status, 0, "unshare: {}", io::Error::last_os_error());
    mount(None, c"/", None, libc::MS_REC | libc::MS_PRIVATE);
    mount(Some(c"sysfs"), c"/sys", Some(c"sysfs"), 0);
    ip(&["link", "set", "lo", "up"]);
}

fn mount(
    source: Option<&std::ffi::CStr>,
    target: &std::ffi::CStr,
    kind: Option<&std::ffi::CStr>,
    flags: libc::c_ulong,
) {
    let pointer =
        |name: Option<&std::ffi::CStr>| name.map_or(std::ptr::null(), |name| name.as_ptr());
    // SAFETY: the C strings outlive the call.
    let status = unsafe {
        libc::mount(
            pointer(source),
            target.as_ptr(),
            pointer(kind),
            flags,
            std::ptr::null(),
        )
    };
    assert_eq!(
        status,
        0,
        "mount {target:?}: {}",
        io::Error::last_os_error()
    );
}

/// Bind this thread to `cpus`.
fn pin(cpus: &[usize]) {
    // SAFETY: the set is plain data, written by CPU_SET within its size.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        for &cpu in cpus {
            libc::CPU_SET(cpu, &mut set);
        }
        let status = libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set);
        assert_eq!(status, 0, "pin to {cpus:?}: {}", io::Error::last_os_error());
    }
}

/// `ip -batch`, a command a line.
fn ip_batch(commands: &str) {
    use std::io::Write;
    let mut child = std::process::Command::new("ip")
        .args(["-batch", "-"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(commands.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "ip -batch: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn ip(args: &[&str]) {
    let output = std::process::Command::new("ip")
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ip {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write(path: &str, value: &str) {
    std::fs::write(path, value).unwrap_or_else(|error| panic!("write {path}: {error}"));
}

/// The RPS bitmap of `cpus`, as sysfs takes it.
fn rps(cpus: &[usize]) -> String {
    let mut groups = vec![0u32; cpus.iter().max().unwrap() / 32 + 1];
    for cpu in cpus {
        groups[cpu / 32] |= 1 << (cpu % 32);
    }
    groups
        .iter()
        .rev()
        .map(|group| format!("{group:08x}"))
        .collect::<Vec<_>>()
        .join(",")
}

type Job = Box<dyn FnOnce() + Send>;

/// A thread in the far namespaces, which runs what it is given there.
struct Far {
    jobs: mpsc::Sender<Job>,
    thread: i32,
}

impl Far {
    /// The thread, in namespaces of its own where `isolated`, else in this
    /// thread's.
    fn spawn(isolated: bool) -> Self {
        let (jobs, received) = mpsc::channel::<Job>();
        let (thread, id) = mpsc::channel();
        std::thread::spawn(move || {
            if isolated {
                isolate();
            }
            // SAFETY: gettid has no preconditions.
            thread.send(unsafe { libc::gettid() }).unwrap();
            for job in received {
                job();
            }
        });
        Self {
            jobs,
            thread: id.recv().unwrap(),
        }
    }

    /// The network namespace of the thread, as a file.
    fn namespace(&self) -> String {
        format!("/proc/{}/task/{}/ns/net", std::process::id(), self.thread)
    }

    /// The `net` directory of the far namespace in procfs.
    fn net(&self) -> String {
        format!("/proc/{}/task/{}/net", std::process::id(), self.thread)
    }

    fn run<T: Send + 'static>(&self, job: impl FnOnce() -> T + Send + 'static) -> T {
        let (done, result) = mpsc::channel();
        self.jobs
            .send(Box::new(move || {
                let _ = done.send(job());
            }))
            .unwrap();
        result.recv().unwrap()
    }
}

struct Topology;

impl Topology {
    fn create(far: &Far, args: &Args) -> Self {
        // One queue each way, as one queue of a network card. A veth has one per
        // CPU by default, and a packet would stay on the CPU of its sender.
        let one = ["numtxqueues", "1", "numrxqueues", "1"];
        ip(&[
            &["link", "add", "n3"][..],
            &one,
            &["type", "veth", "peer", "name", "n3peer"],
            &one,
        ]
        .concat());
        let namespace = format!("/proc/{}/task/{}/ns/net", std::process::id(), far.thread);
        ip(&["link", "set", "n3peer", "netns", &namespace]);
        let gnb_mac = std::fs::read_to_string("/sys/class/net/n3/address").unwrap();
        // The uplink is spread over all CPUs of the far side, by flow. A program
        // that reads a TCP stream has its CPU alone: on the same one, the far side
        // was the limit, in one run of ten.
        let mut far_cpus = args.far_gen_cpus.clone();
        far_cpus.push(args.far_cpu);
        if args.tcp && far_cpus.len() > args.streams {
            far_cpus.drain(..args.streams);
        }
        let upfs = args.upfs;
        let tcp = args.tcp;
        let peer_mac = far.run(move || {
            write("/proc/sys/net/ipv6/conf/n3peer/disable_ipv6", "1");
            let mut addresses: Vec<Ipv4Addr> = (0..upfs).map(upf).collect();
            if tcp {
                addresses.push(stream_upf());
            }
            for address in addresses {
                ip(&["addr", "add", &format!("{address}/24"), "dev", "n3peer"]);
            }
            ip(&["link", "set", "n3peer", "up"]);
            ip(&[
                "neigh",
                "replace",
                &gnb_address().to_string(),
                "lladdr",
                gnb_mac.trim(),
                "dev",
                "n3peer",
                "nud",
                "permanent",
            ]);
            write(
                "/sys/class/net/n3peer/queues/rx-0/rps_cpus",
                &rps(&far_cpus),
            );
            std::fs::read_to_string("/sys/class/net/n3peer/address").unwrap()
        });
        write("/proc/sys/net/ipv6/conf/n3/disable_ipv6", "1");
        ip(&["addr", "add", &format!("{}/24", gnb_address()), "dev", "n3"]);
        ip(&["link", "set", "n3", "up"]);
        if args.forward.is_some() {
            // The threads send several G-PDUs together (`UDP_SEGMENT`). Linux cuts them
            // in front of `n3`, as for a network card without this offload. Otherwise,
            // `n3` would count them as one packet.
            ip(&["link", "set", "n3", "gso_max_segs", "1"]);
        }
        // A destination address that is not that of `n3peer`: Linux then drops the
        // uplink at once, which costs the far side least.
        let mut neighbours = vec![(sink(), "02:00:00:00:00:02"), (peer(), peer_mac.trim())];
        if args.tcp {
            neighbours.push((stream_upf(), peer_mac.trim()));
        }
        for (address, mac) in neighbours {
            ip(&[
                "neigh",
                "replace",
                &address.to_string(),
                "lladdr",
                mac,
                "dev",
                "n3",
                "nud",
                "permanent",
            ]);
        }
        // One CPU, as one queue of a network card. Without a tunnel, the CPUs of
        // the path instead, as for the packets of the TUNs.
        let cpus = if args.backend == Backend::Direct {
            &args.path_cpus[..]
        } else {
            &args.n3_cpus[..]
        };
        write("/sys/class/net/n3/queues/rx-0/rps_cpus", &rps(cpus));
        // The UEs' sockets of the downlink listen in every VRF.
        write("/proc/sys/net/ipv4/udp_l3mdev_accept", "1");
        Self
    }

    /// The packets that `n3` transmitted.
    fn transmitted(&self) -> u64 {
        counter("/sys/class/net/n3/statistics/tx_packets")
    }
}

fn counter(path: &str) -> u64 {
    std::fs::read_to_string(path)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// The near side: the endpoint of a gNB, its tunnels and TUNs, and the fast path; or
/// go-gtp's relay and the VRFs of its TUNs; or a UPF.
struct Gnb {
    endpoint: Option<Endpoint>,
    /// The data path of a UPF, and its network device.
    data_path: Option<DataPath>,
    _n6: Option<TunPort>,
    fast_path: Option<FastPath>,
    relay: Option<(std::process::Child, Vec<Vrf>)>,
    /// The local TEID of each tunnel; the last is the round trips'. Those of a UPF are
    /// for the uplink, then for the downlink over N9.
    teids: Vec<u32>,
    names: Vec<String>,
}

impl Gnb {
    async fn create(args: &Args) -> Self {
        if args.backend == Backend::Direct {
            return Self {
                endpoint: None,
                data_path: None,
                _n6: None,
                fast_path: None,
                relay: None,
                teids: Vec::new(),
                names: Vec::new(),
            };
        }
        if args.backend == Backend::GoGtp {
            return Self::relay(args);
        }
        if let Some(forward) = args.forward {
            return Self::upf(args, forward).await;
        }
        let local = SocketAddrV4::new(gnb_address(), PORT);
        let (endpoint, _received) = Endpoint::bind(SocketAddr::V4(local)).await.unwrap();
        // Its receiver is dropped: the endpoint then drops what it would
        // have given it.
        let fast_path = (args.backend == Backend::Ebpf).then(|| FastPath::load().unwrap());
        let (mut teids, mut names) = (Vec::new(), Vec::new());
        let (mut tun_setup, mut fast_setup) = (Duration::ZERO, Duration::ZERO);
        // The addresses and routes of the TAPs, given after the loop.
        let mut taps = String::new();
        let slab = slab_kb();
        let start = Instant::now();
        for index in 0..=args.tuns {
            let peer = if index == args.tuns {
                peer()
            } else if args.n3.is_some() || args.tcp && index == 0 {
                stream_upf()
            } else {
                sink()
            };
            let remote = RemoteTunnel::new(
                SocketAddr::V4(SocketAddrV4::new(peer, PORT)),
                0x4000_0000 + index as u32,
            );
            let ran = index as u32;
            let payload = if args.tap {
                Payload::Ethernet
            } else {
                Payload::Ip
            };
            let teid = endpoint
                .install(ran, 1, remote, Some(QFI), payload)
                .unwrap();
            let name = format!("oxb{index:08x}");
            let at = Instant::now();
            // The UE's VRF, which its TUN or TAP holds.
            let vrf = Vrf::create(format!("oxbv{index:08x}"), 20000 + index as u32).unwrap();
            let routing = if args.tap {
                taps.push_str(&tap_commands(args, index, &name));
                Routing::UeEthernet { vrf: Some(vrf) }
            } else {
                Routing::UeVrf {
                    vrf,
                    addresses: match args.ue(index) {
                        IpAddr::V4(address) => Addresses::ipv4(address),
                        IpAddr::V6(address) => Addresses::ipv6(Ipv6::Address(address)),
                    },
                    metric: 1,
                }
            };
            let config = TunConfig::new(name.clone(), routing).with_mtu(args.mtu.unwrap_or(1500));
            let tun = endpoint.attach_tun(ran, 1, config).unwrap();
            // The TUN's threads class what the programs leave to them, or
            // every packet without them, as they would.
            let list = shortcut(args, index, local, teid, remote);
            endpoint.shortcut(ran, 1, &list).unwrap();
            tun_setup += at.elapsed();
            if let Some(fast_path) = &fast_path {
                let at = Instant::now();
                fast_path
                    .add_tun(tun)
                    .unwrap_or_else(|error| panic!("add TUN {index} ({tun}): {error}"));
                fast_path
                    .shortcut(tun, &list)
                    .unwrap_or_else(|error| panic!("short-cut TUN {index} ({tun}): {error}"));
                fast_setup += at.elapsed();
            }
            teids.push(teid);
            names.push(name);
        }
        if args.tap {
            let at = Instant::now();
            ip_batch(&taps);
            tun_setup += at.elapsed();
        }
        let setup = start.elapsed();
        // `add_tun` returns before the TUN's `uplink` is on: the setup of
        // the fast path ends when the last one is.
        let uplinks = fast_path.as_ref().map(|fast_path| {
            while fast_path
                .stats()
                .expect("read attachment counts")
                .uplinks_waiting
                > 0
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            start.elapsed()
        });
        if fast_path.is_some() {
            // `decap` is attached on a thread of its own.
            let until = Instant::now() + Duration::from_secs(5);
            while SchedClassifier::query_tcx(args.n3_name(), TcAttachType::Ingress)
                .map_or(0, |(_, programs)| programs.len())
                == 0
            {
                assert!(Instant::now() < until, "n3 did not get decap");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        // The kernel's memory of the TUNs, their VRFs and the tunnels.
        let slab = slab_kb().saturating_sub(slab);
        println!(
            "{{\"case\":\"setup\",\"backend\":\"{:?}\",\"tuns\":{},\"family\":{},\"seconds\":{:.3},\"tun_seconds\":{:.3},\"fast_path_seconds\":{:.3},\"uplinks_seconds\":{:.3},\"slab_kb_per_tun\":{:.1}}}",
            args.backend,
            args.tuns,
            args.family(),
            setup.as_secs_f64(),
            tun_setup.as_secs_f64(),
            fast_setup.as_secs_f64(),
            uplinks.unwrap_or(setup).as_secs_f64(),
            slab as f64 / args.tuns.max(1) as f64
        );
        Self {
            endpoint: Some(endpoint),
            data_path: None,
            _n6: None,
            fast_path,
            relay: None,
            teids,
            names,
        }
    }

    /// A UPF with one session for each UE, between two tunnels, or between a tunnel and
    /// the server, whose address is on `lo`. The far side drops all G-PDUs.
    async fn upf(args: &Args, forward: Forward) -> Self {
        let local = SocketAddr::from((gnb_address(), PORT));
        let (endpoint, _received) = Endpoint::bind(local).await.unwrap();
        let start = Instant::now();
        let data_path = DataPath::new().unwrap();
        data_path.add_endpoint(&endpoint).unwrap();
        if args.backend == Backend::Ebpf {
            data_path.use_fast_path().unwrap();
        }
        let pools = vec![(ue(0).into(), 16), (ue6(0).into(), 64)];
        let config = TunConfig::new("oxbn6", Routing::Network { pools });
        let n6 = data_path
            .create_tun(config.with_mtu(args.mtu.unwrap_or(1500)))
            .unwrap();
        ip_batch(&format!(
            "link set lo up\naddress add {SERVER} dev lo\naddress add {SERVER6} dev lo\n"
        ));
        let before = start.elapsed();
        const UPLINK: u16 = 1;
        const DOWNLINK: u16 = 2;
        let mut teids = vec![0; 2 * args.tuns];
        for index in 0..args.tuns {
            let number = index as u32;
            let (up, down) = (0x2000_0000 + number, 0x3000_0000 + number);
            (teids[index], teids[args.tuns + index]) = (up, down);
            let to = |teid| {
                let peer = SocketAddr::from((sink(), PORT));
                Action::tunnel(local, RemoteTunnel::new(peer, teid))
            };
            let to_gnb = to(0x4000_0000 + number).counter(DOWNLINK);
            let session = match forward {
                Forward::N6 => {
                    let ue = args.ue(index);
                    let own = (ue, if ue.is_ipv4() { 32 } else { 128 });
                    Forwarding::new()
                        .from_tunnel(local, up, Action::network(&n6).counter(UPLINK))
                        .from_network(&n6, &[own], to_gnb.qfi(QFI))
                }
                Forward::N9 => Forwarding::new()
                    .from_tunnel(local, up, to(0x5000_0000 + number).counter(UPLINK))
                    .from_tunnel(local, down, to_gnb),
            };
            data_path.forward(index as u64, &session).unwrap();
        }
        let setup = start.elapsed();
        println!(
            "{{\"case\":\"setup\",\"backend\":\"{:?}\",\"forward\":{},\"tuns\":{},\"family\":{},\"seconds\":{:.3},\"sessions_seconds\":{:.3}}}",
            args.backend,
            args.forward_json(),
            args.tuns,
            args.family(),
            setup.as_secs_f64(),
            (setup - before).as_secs_f64(),
        );
        Self {
            endpoint: Some(endpoint),
            data_path: Some(data_path),
            _n6: Some(n6),
            fast_path: None,
            relay: None,
            teids,
            names: vec!["oxbn6".to_owned()],
        }
    }

    /// go-gtp's relay with the same tunnels, its TUNs or TAPs each in a VRF
    /// of its own, with the UE's address and its default route, as the
    /// endpoint's.
    fn relay(args: &Args) -> Self {
        use std::io::{BufRead, Write};
        let start = Instant::now();
        let (mut teids, mut names, mut lines) = (Vec::new(), Vec::new(), String::new());
        for index in 0..=args.tuns {
            let peer = if index == args.tuns {
                peer()
            } else if args.n3.is_some() || args.tcp && index == 0 {
                stream_upf()
            } else {
                sink()
            };
            let (teid, name) = (0x2000_0000 + index as u32, format!("oxb{index:08x}"));
            let remote = 0x4000_0000 + index as u32;
            writeln!(lines, "{name} {teid:x} {remote:x} {peer}:{PORT}").unwrap();
            teids.push(teid);
            names.push(name);
        }
        // It inherits this thread's namespace and CPUs, the path's.
        let mut child = std::process::Command::new(args.relay.as_deref().unwrap())
            .arg(format!("{}:{PORT}", gnb_address()))
            .arg(args.path_cpus.len().to_string())
            .arg(if args.tap { "tap" } else { "tun" })
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("start go-gtp's relay");
        let mut input = child.stdin.take().unwrap();
        input.write_all(lines.as_bytes()).unwrap();
        drop(input);
        let mut ready = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready.trim(), "ready", "go-gtp's relay did not start");
        let mut vrfs = Vec::new();
        let mut batch = String::new();
        for (index, name) in names.iter().enumerate() {
            let vrf = Vrf::create(format!("oxbv{index:08x}"), 20000 + index as u32).unwrap();
            write(&format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1");
            writeln!(batch, "link set {name} master {}", vrf.name()).unwrap();
            if let Some(mtu) = args.mtu {
                writeln!(batch, "link set {name} mtu {mtu}").unwrap();
            }
            writeln!(batch, "link set {name} up").unwrap();
            if args.tap {
                batch.push_str(&tap_commands(args, index, name));
            } else {
                writeln!(batch, "address add {}/32 dev {name}", ue(index)).unwrap();
                writeln!(
                    batch,
                    "route add default dev {name} table {} metric 1",
                    vrf.table()
                )
                .unwrap();
            }
            vrfs.push(vrf);
        }
        ip_batch(&batch);
        println!(
            "{{\"case\":\"setup\",\"backend\":\"{:?}\",\"tuns\":{},\"family\":{},\"seconds\":{:.3},\"tun_seconds\":{:.3},\"fast_path_seconds\":0.000}}",
            args.backend,
            args.tuns,
            args.family(),
            start.elapsed().as_secs_f64(),
            start.elapsed().as_secs_f64(),
        );
        Self {
            endpoint: None,
            data_path: None,
            _n6: None,
            fast_path: None,
            relay: Some((child, vrfs)),
            teids,
            names,
        }
    }
}

impl Drop for Gnb {
    fn drop(&mut self) {
        if let Some(fast_path) = &self.fast_path {
            match fast_path.stats() {
                Ok(stats) => eprintln!("fast path at the end: {stats:?}"),
                Err(error) => eprintln!("cannot read final fast path counters: {error}"),
            }
        }
        if let Some(data_path) = self.data_path.take() {
            eprintln!("data path at the end: {:?}", data_path.stats());
        }
        if let Some(endpoint) = &self.endpoint {
            eprintln!("endpoint at the end: {:?}", endpoint.stats());
        }
        drop(self.endpoint.take());
        if let Some((mut child, _)) = self.relay.take() {
            // Its TUNs go with it, then the VRFs.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The programs that each packet runs: those of a gNB, then those of a UPF.
const PROGRAMS: [&str; 6] = [
    "uplink",
    "encap",
    "decap",
    "from_tunnel",
    "from_network",
    "far_end",
];

/// Each program of the fast path that this process loaded: its verified
/// instructions, its sizes and its map accesses, which `--dump` writes out
/// with the program's translated instructions.
fn programs(started: SystemTime, dump: Option<&str>) {
    for program in loaded_programs().flatten() {
        let name = program.name_as_str().unwrap_or_default().to_owned();
        if !PROGRAMS.contains(&name.as_str()) || program.loaded_at().is_none_or(|at| at < started) {
            continue;
        }
        let xlated = std::process::Command::new("bpftool")
            .args(["prog", "dump", "xlated", "id", &program.id().to_string()])
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
            .unwrap_or_default();
        let calls = xlated.lines().filter(|line| line.contains("call ")).count();
        let lookups = xlated.matches("map_lookup_elem").count();
        let maps = xlated.matches("map[id:").count();
        if let Some(directory) = dump {
            let _ = std::fs::write(format!("{directory}/xlated-{name}.txt"), &xlated);
        }
        println!(
            "{{\"case\":\"program\",\"name\":\"{name}\",\"verified_insns\":{},\"xlated\":{},\"jited\":{},\"calls\":{calls},\"lookup_calls\":{lookups},\"map_references\":{maps}}}",
            program.verified_instruction_count().unwrap_or(0),
            program.size_translated().unwrap_or(0),
            program.size_jitted()
        );
    }
}

/// The socket domain of `address`.
fn domain(address: IpAddr) -> libc::c_int {
    if address.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    }
}

/// A UDP socket of `domain`, not blocking unless `blocking`.
fn socket(domain: libc::c_int, blocking: bool) -> OwnedFd {
    let mut kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC;
    if !blocking {
        kind |= libc::SOCK_NONBLOCK;
    }
    // SAFETY: a new descriptor, owned from here on.
    unsafe {
        let fd = libc::socket(domain, kind, 0);
        assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
        OwnedFd::from_raw_fd(fd)
    }
}

fn option<T>(fd: RawFd, level: libc::c_int, name: libc::c_int, value: &T) {
    // SAFETY: `value` outlives the call, with its size.
    let status = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (value as *const T).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    assert_eq!(
        status,
        0,
        "setsockopt {name}: {}",
        io::Error::last_os_error()
    );
}

fn address(address: SocketAddrV4) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: address.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(*address.ip()).to_be(),
        },
        sin_zero: [0; 8],
    }
}

/// The socket address of `address`, and its length.
fn socket_address(address: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: plain data, for which all zeros is valid.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let length = match address {
        SocketAddr::V4(address) => {
            // SAFETY: the storage has the size and alignment of every
            // socket address.
            unsafe {
                (&raw mut storage)
                    .cast::<libc::sockaddr_in>()
                    .write(self::address(address))
            };
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(address) => {
            let address = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: address.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: address.ip().octets(),
                },
                sin6_scope_id: 0,
            };
            // SAFETY: as above.
            unsafe {
                (&raw mut storage)
                    .cast::<libc::sockaddr_in6>()
                    .write(address)
            };
            size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, length as libc::socklen_t)
}

fn bind(fd: RawFd, to: impl Into<SocketAddr>) {
    let (to, length) = socket_address(to.into());
    // SAFETY: a socket address of its length.
    let status = unsafe { libc::bind(fd, (&raw const to).cast(), length) };
    assert_eq!(status, 0, "bind: {}", io::Error::last_os_error());
}

fn connect(fd: RawFd, to: impl Into<SocketAddr>) {
    let (to, length) = socket_address(to.into());
    // SAFETY: as above.
    let status = unsafe { libc::connect(fd, (&raw const to).cast(), length) };
    assert_eq!(status, 0, "connect: {}", io::Error::last_os_error());
}

fn bind_device(fd: RawFd, name: &str) {
    // SAFETY: the name and its length.
    let status = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.len() as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "bind to {name}: {}", io::Error::last_os_error());
}

const BUFFER: libc::c_int = 16 << 20;

/// A socket of a UE's program, bound to its TUN; others may share its
/// address.
fn ue_socket(tun: &str, from: SocketAddr, to: SocketAddr, blocking: bool) -> OwnedFd {
    let fd = socket(domain(from.ip()), blocking);
    option(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEPORT, &1);
    bind_device(fd.as_raw_fd(), tun);
    option(
        fd.as_raw_fd(),
        libc::SOL_SOCKET,
        libc::SO_SNDBUFFORCE,
        &BUFFER,
    );
    option(
        fd.as_raw_fd(),
        libc::SOL_SOCKET,
        libc::SO_RCVBUFFORCE,
        &BUFFER,
    );
    bind(fd.as_raw_fd(), from);
    connect(fd.as_raw_fd(), to);
    fd
}

/// Sockets that share an address, for the generators; connected to `to`,
/// if there is one.
fn shared_socket(from: SocketAddrV4, to: Option<SocketAddrV4>) -> OwnedFd {
    let fd = socket(libc::AF_INET, false);
    option(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEPORT, &1);
    option(
        fd.as_raw_fd(),
        libc::SOL_SOCKET,
        libc::SO_SNDBUFFORCE,
        &BUFFER,
    );
    bind(fd.as_raw_fd(), from);
    if let Some(to) = to {
        connect(fd.as_raw_fd(), to);
    }
    fd
}

/// The datagrams that a generator sends, each its own message.
struct Messages {
    /// The datagrams of each message.
    each: usize,
    _datagrams: Vec<Vec<u8>>,
    _vectors: Vec<libc::iovec>,
    _destination: Box<libc::sockaddr_in>,
    headers: Vec<libc::mmsghdr>,
}

// SAFETY: the headers point into the datagrams and vectors that this value
// owns, which nothing changes.
unsafe impl Send for Messages {}

impl Messages {
    /// For a connected socket.
    fn new(datagrams: Vec<Vec<u8>>) -> Self {
        Self::to(datagrams, None)
    }

    /// For a socket that is not connected: each to `destination`.
    fn to(datagrams: Vec<Vec<u8>>, destination: Option<SocketAddrV4>) -> Self {
        let mut datagrams = datagrams;
        let vectors: Vec<libc::iovec> = datagrams
            .iter_mut()
            .map(|datagram| libc::iovec {
                iov_base: datagram.as_mut_ptr().cast(),
                iov_len: datagram.len(),
            })
            .collect();
        let mut name = Box::new(address(
            destination.unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        ));
        let headers = vectors
            .iter()
            .map(|vector| {
                // SAFETY: msghdr is plain data, for which all zeros is valid.
                let mut header: libc::mmsghdr = unsafe { std::mem::zeroed() };
                header.msg_hdr.msg_iov = (vector as *const libc::iovec).cast_mut();
                header.msg_hdr.msg_iovlen = 1;
                if destination.is_some() {
                    header.msg_hdr.msg_name = (&raw mut *name).cast();
                    header.msg_hdr.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
                }
                header
            })
            .collect();
        Self {
            each: 1,
            _datagrams: datagrams,
            _vectors: vectors,
            _destination: name,
            headers,
        }
    }

    /// `count` copies of one datagram.
    fn repeated(datagram: &[u8], count: usize) -> Self {
        Self::new(vec![datagram.to_vec(); count])
    }

    /// Messages of `each` datagrams, which a socket of UDP_SEGMENT splits.
    fn each(mut self, each: usize) -> Self {
        self.each = each;
        self
    }
}

/// The longest that a generator sleeps between two looks at its stop.
const NAP: Duration = Duration::from_millis(10);

/// Send up to `BATCH` messages from `at`, and return how many went.
fn send(fd: RawFd, messages: &mut Messages, at: usize) -> usize {
    let count = (messages.headers.len() - at).min(BATCH);
    // SAFETY: `count` headers from `at`, each pointing to its datagram.
    let sent = unsafe {
        libc::sendmmsg(
            fd,
            messages.headers[at..].as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT,
        )
    };
    sent.max(0) as usize
}

/// What a generator's thread did.
struct Generated {
    /// The packets that it offered, sent or refused at once by a full
    /// socket.
    offered: u64,
    /// Its time in user mode, in nanoseconds: its loop and its waits, which
    /// are not the path's work.
    user: f64,
    /// The busy share of the busiest CPU of the far host, for generators
    /// there.
    far_busiest: Option<f64>,
}

/// The time in user mode of this thread, in nanoseconds.
fn user_time() -> f64 {
    // SAFETY: rusage is plain data, which getrusage fills.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_THREAD, &mut usage);
        usage
    };
    usage.ru_utime.tv_sec as f64 * 1e9 + usage.ru_utime.tv_usec as f64 * 1e3
}

// The thread of a generator. Sends in batches over its sockets in turn, at
// `rate` packets per second or as fast as it can, until `stop`.
fn generate(
    fds: Vec<RawFd>,
    mut messages: Messages,
    rate: Option<f64>,
    stop: Arc<AtomicBool>,
    cpus: Vec<usize>,
) -> std::thread::JoinHandle<Generated> {
    std::thread::spawn(move || {
        pin(&cpus);
        let user = user_time();
        let interval =
            rate.map(|rate| Duration::from_secs_f64((BATCH * messages.each) as f64 / rate));
        let mut next = Instant::now();
        let (mut offered, mut sent) = (0u64, 0u64);
        let (mut socket, mut at) = (0, 0);
        while !stop.load(Ordering::Relaxed) {
            if let Some(interval) = interval {
                let now = Instant::now();
                if now < next {
                    let gap = next - now;
                    // A short nap at most: the stop comes at the end of the
                    // trial, whatever the rate.
                    if gap > Duration::from_micros(200) {
                        std::thread::sleep((gap - Duration::from_micros(100)).min(NAP));
                    }
                    continue;
                }
                // A late start of the period does not make a burst.
                next = next.max(now - Duration::from_millis(1)) + interval;
            }
            let count = (messages.headers.len() - at).min(BATCH);
            sent += send(fds[socket], &mut messages, at) as u64;
            offered += (count * messages.each) as u64;
            at = (at + count) % messages.headers.len();
            socket = (socket + 1) % fds.len();
        }
        let _ = sent;
        Generated {
            offered,
            user: user_time() - user,
            far_busiest: None,
        }
    })
}

/// The busy and the stolen nanoseconds of each CPU, from `/proc/stat`. Only
/// their differences mean something.
///
/// Linux counts the idle time exactly, but the busy time by the tick, which
/// stops on an idle CPU. So the busy time is the rest of the clock.
fn cpu_times() -> HashMap<usize, (f64, f64)> {
    let clock = CLOCK.get_or_init(Instant::now).elapsed().as_nanos() as f64;
    stat_times(|[_, _, _, idle, iowait, _, _, steal]| clock - idle - iowait - steal)
}

static CLOCK: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// The nanoseconds of each CPU in the kernel, and the stolen ones: the
/// work of generators that wait in a loop between their sends.
fn kernel_times() -> HashMap<usize, (f64, f64)> {
    stat_times(|[_, _, system, _, _, irq, softirq, _]| system + irq + softirq)
}

// `busy` takes the user, nice, system, idle, iowait, irq, softirq and steal
// times of a CPU, in nanoseconds.
fn stat_times(busy: impl Fn([f64; 8]) -> f64) -> HashMap<usize, (f64, f64)> {
    // SAFETY: sysconf has no preconditions.
    let tick = 1e9 / unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    let stat = std::fs::read_to_string("/proc/stat").unwrap();
    let mut times = HashMap::new();
    for line in stat.lines() {
        let mut fields = line.split_whitespace();
        let Some(cpu) = fields
            .next()
            .and_then(|name| name.strip_prefix("cpu"))
            .and_then(|number| number.parse::<usize>().ok())
        else {
            continue;
        };
        let times_of_cpu: [f64; 8] =
            std::array::from_fn(|_| fields.next().unwrap().parse::<f64>().unwrap() * tick);
        times.insert(cpu, (busy(times_of_cpu), times_of_cpu[7]));
    }
    times
}

/// The packets that each CPU received from a device's queue or its
/// backlog, and those that its backlog dropped for want of room
/// (`netdev_max_backlog`), from `/proc/net/softnet_stat`.
fn softnet() -> HashMap<usize, (u64, u64, u64)> {
    std::fs::read_to_string("/proc/net/softnet_stat")
        .unwrap()
        .lines()
        .enumerate()
        .map(|(line, counters)| {
            let counters: Vec<u64> = counters
                .split_whitespace()
                .map(|counter| u64::from_str_radix(counter, 16).unwrap())
                .collect();
            // The 13th is the CPU, where there are as many.
            let cpu = counters.get(12).map_or(line, |&cpu| cpu as usize);
            (cpu, (counters[0], counters[1], counters[2]))
        })
        .collect()
}

#[derive(Clone, Default)]
struct Trial {
    /// The rate asked of the generators; `None`: as fast as they can.
    rate: Option<f64>,
    seconds: f64,
    /// The time over which the CPUs were read: the trial and the wait for
    /// what was in flight.
    window: f64,
    offered: u64,
    delivered: u64,
    // Busy nanoseconds of the CPUs of the near side (the programs of the UEs
    // and the path). The time of the generators in user mode is not included.
    near_busy: f64,
    far_busy: f64,
    steal: f64,
    /// The busy share of each CPU of both sides, which one of them limits,
    /// and the packets that it received and that its backlog dropped.
    cpus: Vec<(usize, f64, u64, u64)>,
    backlog_drops: u64,
    /// The times that a CPU ran out of its time or budget for the network
    /// cards (`time_squeeze`), on every CPU.
    squeezed: u64,
    /// What the programs carried, for the backend `ebpf`.
    fast_up: u64,
    fast_down: u64,
    /// The counters of `COUNTERS` on each side.
    near_counters: [u64; COUNTERS.len()],
    far_counters: [u64; COUNTERS.len()],
    /// The busy share of the far host's busiest CPU, for generators there.
    far_busiest: Option<f64>,
}

impl Trial {
    fn loss(&self) -> f64 {
        if self.offered == 0 {
            return 1.0;
        }
        self.offered.saturating_sub(self.delivered) as f64 / self.offered as f64
    }

    fn delivered_rate(&self) -> f64 {
        self.delivered as f64 / self.seconds
    }

    /// The busy share of each CPU, as a JSON object.
    fn cpus_json(&self) -> String {
        let cpus: Vec<String> = self
            .cpus
            .iter()
            .map(|(cpu, busy, _, _)| format!("\"{cpu}\":{busy:.3}"))
            .collect();
        format!("{{{}}}", cpus.join(","))
    }

    fn json(&self) -> String {
        format!(
            "{{\"rate\":{},\"offered_pps\":{:.0},\"delivered_pps\":{:.0},\"loss\":{:.6},\"backlog_drops\":{},\"squeezed\":{}}}",
            self.rate
                .map_or("null".to_owned(), |rate| format!("{rate:.0}")),
            self.offered as f64 / self.seconds,
            self.delivered_rate(),
            self.loss(),
            self.backlog_drops,
            self.squeezed
        )
    }
}

/// The counters of IP and UDP, of both families, that say where the
/// packets went.
const COUNTERS: [(&str, &str); 16] = [
    ("Ip", "InReceives"),
    ("Ip", "InDiscards"),
    ("Ip", "InAddrErrors"),
    ("Udp", "InDatagrams"),
    ("Udp", "NoPorts"),
    ("Udp", "InErrors"),
    ("Udp", "RcvbufErrors"),
    ("Udp", "InCsumErrors"),
    ("Ip6", "InReceives"),
    ("Ip6", "InDiscards"),
    ("Ip6", "InAddrErrors"),
    ("Udp6", "InDatagrams"),
    ("Udp6", "NoPorts"),
    ("Udp6", "InErrors"),
    ("Udp6", "RcvbufErrors"),
    ("Udp6", "InCsumErrors"),
];

/// The `COUNTERS` of a network namespace, from the `snmp` and `snmp6`
/// files of its `net` directory in procfs.
fn counters(net: &str) -> [u64; COUNTERS.len()] {
    let snmp = std::fs::read_to_string(format!("{net}/snmp")).unwrap();
    let snmp6 = std::fs::read_to_string(format!("{net}/snmp6")).unwrap();
    COUNTERS.map(|(group, name)| {
        if group.ends_with('6') {
            // One line a counter: its group and name, then its value.
            let key = format!("{group}{name}");
            let line = snmp6
                .lines()
                .find(|line| line.split_whitespace().next() == Some(&key));
            return line
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
        }
        let prefix = format!("{group}:");
        let mut lines = snmp.lines().filter(|line| line.starts_with(&prefix));
        let (names, values) = (lines.next().unwrap(), lines.next().unwrap());
        let at = names
            .split_whitespace()
            .position(|word| word == name)
            .unwrap();
        values.split_whitespace().nth(at).unwrap().parse().unwrap()
    })
}

fn counters_json(values: &[u64; COUNTERS.len()]) -> String {
    let members: Vec<String> = COUNTERS
        .iter()
        .zip(values)
        .map(|((group, name), value)| format!("\"{group}.{name}\":{value}"))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// The packets of its own that Linux may send while the path is counted.
const STRAY: u64 = 10;

// Waits until the queues are empty. Otherwise the next trial would count
// packets of the last one: 1,000 TUNs hold 500,000.
fn drained(delivered: impl Fn() -> u64) {
    let mut before = delivered();
    loop {
        std::thread::sleep(Duration::from_millis(200));
        let after = delivered();
        if after - before <= STRAY {
            return;
        }
        before = after;
    }
}

// Ends the run if more packets arrived than were offered: they belong to
// another trial, and the loss is unknown.
fn delivered_of(offered: u64, delivered: u64) -> u64 {
    assert!(
        delivered <= offered + STRAY,
        "a trial delivered {delivered} packets and offered {offered}: it counted those of another"
    );
    delivered
}

/// What a trial reads before and after.
struct Meter<'a> {
    args: &'a Args,
    gnb: &'a Gnb,
    direction: Direction,
    /// The generators run on the CPUs of the near side.
    near_sends: bool,
    /// The `net` directory of the far namespace in procfs, where it is on
    /// this host.
    far: Option<String>,
}

impl Meter<'_> {
    fn near_cpus(&self) -> Vec<usize> {
        // With two hosts, all CPUs that the process started on, wherever Linux ran
        // the work.
        if self.args.n3.is_some() {
            return STARTED_ON.get().cloned().unwrap_or_default();
        }
        let mut cpus = self.args.app_cpus.clone();
        cpus.extend(&self.args.path_cpus);
        cpus.extend(&self.args.n3_cpus);
        cpus.sort_unstable();
        cpus.dedup();
        cpus
    }

    fn far_cpus(&self) -> Vec<usize> {
        if self.far.is_none() {
            return Vec::new();
        }
        let mut cpus = self.args.far_gen_cpus.clone();
        cpus.push(self.args.far_cpu);
        cpus
    }

    /// Run `generators` for `seconds`, and measure what `delivered` counts.
    fn trial(
        &self,
        rate: Option<f64>,
        seconds: f64,
        start: impl FnOnce(Option<f64>, Arc<AtomicBool>) -> Vec<std::thread::JoinHandle<Generated>>,
        delivered: impl Fn() -> u64,
    ) -> Trial {
        let fast = || {
            if let Some(data_path) = &self.gnb.data_path {
                let packets = data_path.stats().forwarding.forwarded_by_programs;
                return match self.direction {
                    Direction::Uplink => (packets, 0),
                    Direction::Downlink => (0, packets),
                };
            }
            self.gnb.fast_path.as_ref().map_or((0, 0), |fast_path| {
                let stats = fast_path.stats().expect("read packet counters");
                (stats.uplink_packets, stats.downlink_packets)
            })
        };
        let (near, far) = (self.near_cpus(), self.far_cpus());
        let stop = Arc::new(AtomicBool::new(false));
        let snmp = || {
            let far = self.far.as_deref().map_or([0; COUNTERS.len()], counters);
            (counters("/proc/thread-self/net"), far)
        };
        drained(&delivered);
        let before = (delivered(), cpu_times(), softnet(), fast(), snmp());
        let at = Instant::now();
        let threads = start(rate, stop.clone());
        std::thread::sleep(Duration::from_secs_f64(seconds));
        stop.store(true, Ordering::Relaxed);
        let generated: Vec<Generated> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        let offered: u64 = generated.iter().map(|generated| generated.offered).sum();
        let user: f64 = generated.iter().map(|generated| generated.user).sum();
        let far_busiest = (generated.iter())
            .filter_map(|generated| generated.far_busiest)
            .reduce(f64::max);
        let elapsed = at.elapsed().as_secs_f64();
        // What is in flight arrives.
        std::thread::sleep(Duration::from_millis(200));
        let after = (delivered(), cpu_times(), softnet(), fast(), snmp());
        let window = at.elapsed().as_secs_f64();
        let delta = |after: [u64; COUNTERS.len()], before: [u64; COUNTERS.len()]| {
            std::array::from_fn(|index| after[index].wrapping_sub(before[index]))
        };
        let busy = |cpu: &usize| after.1[cpu].0 - before.1[cpu].0;
        let softnet = |cpu: &usize| {
            let (after, before) = (after.2.get(cpu), before.2.get(cpu));
            after.zip(before).map_or((0, 0), |(after, before)| {
                (
                    after.0.wrapping_sub(before.0),
                    after.1.wrapping_sub(before.1),
                )
            })
        };
        let steal = |cpu: &usize| after.1[cpu].1 - before.1[cpu].1;
        let mut cpus: Vec<usize> = near.iter().chain(&far).copied().collect();
        cpus.sort_unstable();
        cpus.dedup();
        Trial {
            rate,
            seconds: elapsed,
            window,
            offered,
            delivered: delivered_of(offered, after.0 - before.0),
            near_busy: near.iter().map(busy).sum::<f64>()
                - if self.near_sends { user } else { 0.0 },
            far_busy: far.iter().map(busy).sum::<f64>() - if self.near_sends { 0.0 } else { user },
            steal: cpus.iter().map(steal).sum(),
            cpus: cpus
                .iter()
                .map(|cpu| {
                    let (received, dropped) = softnet(cpu);
                    (*cpu, busy(cpu) / (window * 1e9), received, dropped)
                })
                .collect(),
            backlog_drops: after
                .2
                .iter()
                .map(|(cpu, after)| after.1.wrapping_sub(before.2.get(cpu).map_or(0, |b| b.1)))
                .sum(),
            squeezed: after
                .2
                .iter()
                .map(|(cpu, after)| after.2.wrapping_sub(before.2.get(cpu).map_or(0, |b| b.2)))
                .sum(),
            fast_up: after.3.0 - before.3.0,
            fast_down: after.3.1 - before.3.1,
            near_counters: delta(after.4.0, before.4.0),
            far_counters: delta(after.4.1, before.4.1),
            far_busiest,
        }
    }

    // Finds the highest rate that loses at most `loss`, then measures the CPU
    // time there.
    fn search(&self, size: usize, run: impl Fn(Option<f64>, f64) -> Trial) -> String {
        let args = self.args;
        let direction = self.direction;
        let top = run(None, args.trial);
        let mut trials = vec![top.clone()];
        let mut best = None;
        if top.loss() <= args.loss {
            best = Some(top.clone());
        } else {
            // A path that delivers less under overload than below it has a
            // higher bound of its own (`--search-high`).
            let high = (top.delivered_rate() * 1.5).max(args.search_high);
            let (mut low, mut high) = (top.delivered_rate() * 0.25, high);
            for _ in 0..args.iterations {
                let middle = (low + high) / 2.0;
                let trial = run(Some(middle), args.trial);
                trials.push(trial.clone());
                if trial.loss() <= args.loss {
                    low = middle;
                    best = Some(trial);
                } else {
                    high = middle;
                }
            }
        }
        let rate = best
            .as_ref()
            .map(|best| best.rate.unwrap_or(best.delivered_rate()));
        let measured = rate.map(|rate| run(Some(rate), args.cpu_trial));
        let mut line = format!(
            "{{\"case\":\"rate\",\"backend\":\"{:?}\",\"forward\":{},\"tuns\":{},\"family\":{},\"direction\":\"{direction:?}\",\"size\":{size},\"loss\":{}",
            args.backend,
            args.forward_json(),
            args.tuns,
            args.family(),
            args.loss
        );
        let pps = best.as_ref().map_or(0.0, |best| best.delivered_rate());
        let _ = write!(
            line,
            ",\"no_drop_pps\":{pps:.0},\"no_drop_bps\":{:.0},\"generator_bound\":{},\"max_offered_pps\":{:.0},\"max_delivered_pps\":{:.0}",
            pps * size as f64 * 8.0,
            top.loss() <= args.loss,
            top.offered as f64 / top.seconds,
            top.delivered_rate()
        );
        // Whether the far host was the limit: its busiest CPU was busy, or it
        // offered less than asked.
        let found = best.as_ref().unwrap_or(&top);
        if let Some(busiest) = found.far_busiest {
            let behind = found
                .rate
                .is_some_and(|rate| (found.offered as f64 / found.seconds) < 0.95 * rate);
            let _ = write!(
                line,
                ",\"far_busiest_cpu\":{busiest:.3},\"far_bound\":{}",
                busiest > FAR_BOUND || behind
            );
        }
        if let Some(measured) = measured {
            let per = |busy: f64| busy / measured.delivered.max(1) as f64;
            let _ = write!(
                line,
                ",\"cpu\":{{\"pps\":{:.0},\"loss\":{:.6},\"near_ns_per_packet\":{:.1},\"far_ns_per_packet\":{:.1},\"near_cpus_busy\":{:.3},\"far_cpus_busy\":{:.3},\"cpus\":{},\"received\":{{{}}},\"backlog_drops\":{{{}}},\"steal_ns\":{:.0},\"fast_path_uplink\":{},\"fast_path_downlink\":{},\"near\":{},\"far\":{}}}",
                measured.delivered_rate(),
                measured.loss(),
                per(measured.near_busy),
                per(measured.far_busy),
                measured.near_busy / (measured.window * 1e9),
                measured.far_busy / (measured.window * 1e9),
                measured.cpus_json(),
                measured
                    .cpus
                    .iter()
                    .filter(|(_, _, received, _)| *received > 0)
                    .map(|(cpu, _, received, _)| format!("\"{cpu}\":{received}"))
                    .collect::<Vec<_>>()
                    .join(","),
                measured
                    .cpus
                    .iter()
                    .filter(|(_, _, _, dropped)| *dropped > 0)
                    .map(|(cpu, _, _, dropped)| format!("\"{cpu}\":{dropped}"))
                    .collect::<Vec<_>>()
                    .join(","),
                measured.steal,
                measured.fast_up,
                measured.fast_down,
                counters_json(&measured.near_counters),
                counters_json(&measured.far_counters)
            );
        }
        let fixed: Vec<String> = (args.cpu_rate.iter())
            .map(|&rate| {
                let fixed = run(Some(rate), args.cpu_trial);
                let received: Vec<String> = (fixed.cpus.iter())
                    .filter(|(_, _, received, _)| *received > 0)
                    .map(|(cpu, _, received, _)| format!("\"{cpu}\":{received}"))
                    .collect();
                format!(
                    "{{\"rate\":{rate:.0},\"pps\":{:.0},\"loss\":{:.6},\"near_ns_per_packet\":{:.1},\"near_cpus_busy\":{:.3},\"far_busiest_cpu\":{:.3},\"cpus\":{},\"received\":{{{}}}}}",
                    fixed.delivered_rate(),
                    fixed.loss(),
                    fixed.near_busy / fixed.delivered.max(1) as f64,
                    fixed.near_busy / (fixed.window * 1e9),
                    fixed.far_busiest.unwrap_or(0.0),
                    fixed.cpus_json(),
                    received.join(",")
                )
            })
            .collect();
        if !fixed.is_empty() {
            let _ = write!(line, ",\"cpu_at_rates\":[{}]", fixed.join(","));
        }
        let trials: Vec<String> = trials.iter().map(Trial::json).collect();
        let _ = write!(line, ",\"trials\":[{}]}}", trials.join(","));
        line
    }
}

// The near side sends: the programs of the UEs, or the server on N6 of a UPF.
// `transmitted` counts the G-PDUs of `n3`. `far` is the `net` directory of the far
// namespace, if it is on this host.
fn near_sends(
    args: &Args,
    gnb: &Gnb,
    far: Option<String>,
    transmitted: impl Fn() -> u64,
    size: usize,
) -> String {
    let (sockets, datagram) = if args.backend == Backend::Direct {
        // The G-PDUs as the fast path sends them, from one gNB socket.
        let sockets: Vec<OwnedFd> = (0..args.app_cpus.len())
            .map(|_| {
                shared_socket(
                    SocketAddrV4::new(gnb_address(), PORT),
                    Some(SocketAddrV4::new(sink(), PORT)),
                )
            })
            .collect();
        (sockets, vec![0x5a; size + 16 - 28])
    } else {
        let per_tun = (args.flows / args.tuns).max(1);
        let mut flows = Vec::new();
        for index in 0..args.tuns {
            for flow in 0..per_tun {
                let port = 10000 + flow as u16;
                flows.push(match &gnb.names[..] {
                    // The network device of a UPF.
                    [n6] if args.forward.is_some() => {
                        let to = SocketAddr::new(args.ue(index), SERVER_PORT);
                        (n6, SocketAddr::new(args.server(), port), to)
                    }
                    names => {
                        let to = SocketAddr::new(args.server(), SERVER_PORT);
                        (&names[index], SocketAddr::new(args.ue(index), port), to)
                    }
                });
            }
        }
        // At least one socket per generator. Generators that share a flow have the
        // same addresses and ports.
        let payload = size - args.headers();
        let sockets = (0..flows.len().max(args.app_cpus.len()))
            .map(|index| {
                let (name, from, to) = flows[index % flows.len()];
                let fd = ue_socket(name, from, to, false);
                if args.udp_segment > 1 {
                    let segment = payload as libc::c_int;
                    option(fd.as_raw_fd(), libc::SOL_UDP, libc::UDP_SEGMENT, &segment);
                }
                fd
            })
            .collect();
        (sockets, vec![0x5a; payload * args.udp_segment])
    };
    let meter = Meter {
        args,
        gnb,
        direction: match args.forward {
            None => Direction::Uplink,
            Some(_) => Direction::Downlink,
        },
        near_sends: true,
        far,
    };
    let threads = args.app_cpus.len();
    let run = |rate: Option<f64>, seconds: f64| {
        meter.trial(
            rate,
            seconds,
            |rate, stop| {
                (0..threads)
                    .map(|thread| {
                        let fds: Vec<RawFd> = sockets
                            .iter()
                            .skip(thread)
                            .step_by(threads)
                            .map(AsRawFd::as_raw_fd)
                            .collect();
                        generate(
                            fds,
                            Messages::repeated(&datagram, BATCH).each(args.udp_segment),
                            rate.map(|rate| rate / threads as f64),
                            stop.clone(),
                            vec![args.app_cpus[thread]],
                        )
                    })
                    .collect()
            },
            &transmitted,
        )
    };
    meter.search(size, run)
}

/// The UE's programs of the downlink: sockets on the server's port in every
/// VRF, which count what they read and what found no room.
struct Sink {
    stop: Arc<AtomicBool>,
    received: Arc<AtomicU64>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Sink {
    fn start(args: &Args) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new(AtomicU64::new(0));
        let threads = args
            .app_cpus
            .iter()
            .map(|&cpu| {
                let fd = socket(domain(args.any()), true);
                option(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEPORT, &1);
                option(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUFFORCE,
                    &BUFFER,
                );
                let timeout = libc::timeval {
                    tv_sec: 0,
                    tv_usec: 100_000,
                };
                option(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    &timeout,
                );
                bind(fd.as_raw_fd(), SocketAddr::new(args.any(), SERVER_PORT));
                let (stop, received) = (stop.clone(), received.clone());
                std::thread::spawn(move || {
                    pin(&[cpu]);
                    let mut buffers = vec![[0u8; 2048]; BATCH];
                    let mut vectors: Vec<libc::iovec> = buffers
                        .iter_mut()
                        .map(|buffer| libc::iovec {
                            iov_base: buffer.as_mut_ptr().cast(),
                            iov_len: buffer.len(),
                        })
                        .collect();
                    let mut headers: Vec<libc::mmsghdr> = vectors
                        .iter_mut()
                        .map(|vector| {
                            // SAFETY: plain data, for which all zeros is valid.
                            let mut header: libc::mmsghdr = unsafe { std::mem::zeroed() };
                            header.msg_hdr.msg_iov = vector;
                            header.msg_hdr.msg_iovlen = 1;
                            header
                        })
                        .collect();
                    while !stop.load(Ordering::Relaxed) {
                        // SAFETY: the headers point to buffers of this thread.
                        let count = unsafe {
                            libc::recvmmsg(
                                fd.as_raw_fd(),
                                headers.as_mut_ptr(),
                                BATCH as libc::c_uint,
                                libc::MSG_WAITFORONE,
                                std::ptr::null_mut(),
                            )
                        };
                        if count > 0 {
                            received.fetch_add(count as u64, Ordering::Relaxed);
                        }
                    }
                    drop(buffers);
                })
            })
            .collect();
        Self {
            stop,
            received,
            threads,
        }
    }

    /// What the sockets read, and what they dropped for want of room.
    fn delivered(&self) -> u64 {
        self.received.load(Ordering::Relaxed) + udp_drops(SERVER_PORT)
    }

    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

/// The datagrams that the UDP sockets on `port` of this network namespace
/// dropped, of both families.
fn udp_drops(port: u16) -> u64 {
    let local = format!(":{port:04X}");
    ["udp", "udp6"]
        .iter()
        .map(|table| std::fs::read_to_string(format!("/proc/thread-self/net/{table}")).unwrap())
        .map(|table| {
            table
                .lines()
                .skip(1)
                .filter(|line| {
                    line.split_whitespace()
                        .nth(1)
                        .is_some_and(|address| address.ends_with(&local))
                })
                .filter_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
                .sum::<u64>()
        })
        .sum()
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// With a UDP checksum: a data path only merges packets that have one.
fn udp_packet(from: SocketAddr, to: SocketAddr, size: usize) -> Vec<u8> {
    let mut packet = vec![0u8; size];
    let udp = match (from.ip(), to.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&(size as u16).to_be_bytes());
            packet[6] = 0x40;
            packet[8] = 64;
            packet[9] = 17;
            packet[12..16].copy_from_slice(&source.octets());
            packet[16..20].copy_from_slice(&destination.octets());
            let sum = checksum(&packet[..20]);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
            20
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&((size - 40) as u16).to_be_bytes());
            packet[6] = 17;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&destination.octets());
            40
        }
        _ => panic!("{from} and {to} are of two families"),
    };
    packet[udp..udp + 2].copy_from_slice(&from.port().to_be_bytes());
    packet[udp + 2..udp + 4].copy_from_slice(&to.port().to_be_bytes());
    packet[udp + 4..udp + 6].copy_from_slice(&((size - udp) as u16).to_be_bytes());
    let addresses = if udp == 40 { 8..40 } else { 12..20 };
    let mut pseudo = packet[addresses].to_vec();
    pseudo.extend_from_slice(&((size - udp) as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(&packet[udp..]);
    let sum = match checksum(&pseudo) {
        0 => 0xffff,
        sum => sum,
    };
    packet[udp + 6..udp + 8].copy_from_slice(&sum.to_be_bytes());
    packet
}

/// The MAC address of the TAP of UE `index`, with `--tap`.
fn tap_mac(index: usize) -> [u8; 6] {
    let [a, b, c, d] = (index as u32).to_be_bytes();
    [0x02, 0x01, a, b, c, d]
}

/// The MAC address of the TAPs' gateway, the server, with `--tap`.
const GATEWAY_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0xfe];

/// What `ip -batch` gives the TAP `name` of UE `index`, with `--tap`: its
/// MAC address, the UE's address, and the server as its gateway, in the
/// table of the UE's VRF.
fn tap_commands(args: &Args, index: usize, name: &str) -> String {
    let mac = |octets: [u8; 6]| octets.map(|octet| format!("{octet:02x}")).join(":");
    let (ue, server, table) = (args.ue(index), args.server(), 20000 + index);
    format!(
        "link set dev {name} address {}\n\
         address add {ue}/32 dev {name}\n\
         neighbor replace {server} lladdr {} dev {name} nud permanent\n\
         route add default via {server} dev {name} onlink table {table}\n",
        mac(tap_mac(index)),
        mac(GATEWAY_MAC),
    )
}

/// The inner packet of a downlink G-PDU of UE `tunnel`'s tunnel: with
/// `--tap`, a frame from the gateway to the UE's TAP.
fn downlink_inner(
    args: &Args,
    tunnel: usize,
    server: SocketAddr,
    ue: SocketAddr,
    size: usize,
) -> Vec<u8> {
    let packet = udp_packet(server, ue, size);
    if !args.tap {
        return packet;
    }
    [&tap_mac(tunnel)[..], &GATEWAY_MAC, &[0x08, 0x00], &packet].concat()
}

/// A G-PDU of `teid` with its PDU Session Container, as a UPF or a gNB sends it on
/// N3.
fn g_pdu(direction: Direction, teid: u32, inner: &[u8]) -> Vec<u8> {
    let pdu_type = match direction {
        Direction::Downlink => 0x00,
        Direction::Uplink => 0x10,
    };
    let mut datagram = vec![0x34, 0xff];
    datagram.extend_from_slice(&((inner.len() + 8) as u16).to_be_bytes());
    datagram.extend_from_slice(&teid.to_be_bytes());
    datagram.extend_from_slice(&[0, 0, 0, 0x85, 1, pdu_type, QFI, 0]);
    datagram.extend_from_slice(inner);
    datagram
}

/// The far side sends G-PDUs, to each tunnel of the near side in turn. `delivered`
/// counts what comes out: the datagrams of the UEs' sockets or of the server on N6, or
/// the G-PDUs of `n3`.
fn far_sends(
    args: &Args,
    gnb: &Gnb,
    far: &Far,
    direction: Direction,
    delivered: impl Fn() -> u64,
    size: usize,
) -> String {
    let uplink = direction == Direction::Uplink;
    // The second half of the tunnels of a UPF, for N9.
    let first = if args.forward.is_some() && !uplink {
        args.tuns
    } else {
        0
    };
    let flows = args.flows.max(args.tuns);
    // A batch at least, whatever the flows.
    let datagrams: Vec<Vec<u8>> = (0..flows.max(BATCH))
        .map(|index| {
            let flow = index % flows;
            let port = 20000 + (flow % 64) as u16;
            if args.backend == Backend::Direct {
                vec![0x5a; size - 28]
            } else {
                let tunnel = flow % args.tuns;
                let (ue, server) = (args.ue(tunnel), args.server());
                let inner = if uplink {
                    let (from, to) = (SocketAddr::new(ue, port), (server, SERVER_PORT));
                    udp_packet(from, to.into(), size)
                } else {
                    let (from, to) = (SocketAddr::new(server, port), (ue, SERVER_PORT));
                    downlink_inner(args, tunnel, from, to.into(), size)
                };
                g_pdu(direction, gnb.teids[first + tunnel], &inner)
            }
        })
        .collect();
    let direct = args.backend == Backend::Direct;
    let threads = args.far_gen_cpus.len();
    // The direct datagrams spread over flows by their source port; the
    // G-PDUs over the UPFs, a socket each per thread.
    let ports = if direct { FLOWS } else { args.upfs };
    let upfs = args.upfs;
    let no_checksum = libc::c_int::from(args.no_checksum);
    let sockets: Vec<OwnedFd> = far.run(move || {
        (0..threads * ports)
            .map(|index| {
                if direct {
                    shared_socket(
                        SocketAddrV4::new(peer(), 20000 + index as u16),
                        Some(SocketAddrV4::new(gnb_address(), SERVER_PORT)),
                    )
                } else {
                    // Not connected. A connected socket gives its packets a hash of
                    // its own (`sk_txhash`), and RPS would use it. Without one,
                    // Linux hashes the outer header, as a network card does.
                    let fd = shared_socket(SocketAddrV4::new(upf(index % upfs), PORT), None);
                    let level = libc::SOL_SOCKET;
                    option(fd.as_raw_fd(), level, libc::SO_NO_CHECK, &no_checksum);
                    fd
                }
            })
            .collect()
    });
    let meter = Meter {
        args,
        gnb,
        direction,
        near_sends: false,
        far: Some(far.net()),
    };
    let run = |rate: Option<f64>, seconds: f64| {
        meter.trial(
            rate,
            seconds,
            |rate, stop| {
                (0..threads)
                    .map(|thread| {
                        let fds: Vec<RawFd> = sockets
                            .iter()
                            .skip(thread)
                            .step_by(threads)
                            .map(AsRawFd::as_raw_fd)
                            .collect();
                        // Each thread starts at its own place in the flows.
                        let mut rotated = datagrams.clone();
                        rotated.rotate_left(thread * datagrams.len() / threads);
                        generate(
                            fds,
                            Messages::to(
                                rotated,
                                (!direct).then_some(SocketAddrV4::new(gnb_address(), PORT)),
                            ),
                            rate.map(|rate| rate / threads as f64),
                            stop.clone(),
                            vec![args.far_gen_cpus[thread]],
                        )
                    })
                    .collect()
            },
            &delivered,
        )
    };
    meter.search(size, run)
}

/// The round trips at a low rate: a UE's program sends through the last
/// tunnel to the reflector, which sends each packet back in the tunnel.
fn round_trips(args: &Args, gnb: &Gnb, far: &Far, size: usize) -> String {
    let tunnel = args.tuns;
    let (uplink_teid, downlink_teid) = (0x4000_0000 + tunnel as u32, gnb.teids[tunnel]);
    let stop = Arc::new(AtomicBool::new(false));
    let reflector_cpu = args.reflect_cpu;
    // Both ends poll, so that no wake-up of a thread is measured.
    let reflector = far.run(move || {
        let fd = socket(libc::AF_INET, false);
        bind(fd.as_raw_fd(), SocketAddrV4::new(peer(), PORT));
        connect(fd.as_raw_fd(), SocketAddrV4::new(gnb_address(), PORT));
        fd
    });
    let reflecting = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            pin(&[reflector_cpu]);
            let mut buffer = [0u8; 2048];
            while !stop.load(Ordering::Relaxed) {
                // SAFETY: the buffer and its length.
                let length = unsafe {
                    libc::recv(
                        reflector.as_raw_fd(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        0,
                    )
                };
                if length < 12 || buffer[1] != 0xff {
                    continue;
                }
                let length = length as usize;
                let teid = u32::from_be_bytes([buffer[4], buffer[5], buffer[6], buffer[7]]);
                if teid != uplink_teid {
                    continue;
                }
                // The header, its optional fields and its extension headers.
                let mut at = if buffer[0] & 0x07 == 0 { 8 } else { 12 };
                if buffer[0] & 0x04 != 0 {
                    let mut next = buffer[11];
                    while next != 0 && at < length {
                        let size = usize::from(buffer[at]) * 4;
                        if size == 0 || at + size > length {
                            break;
                        }
                        next = buffer[at + size - 1];
                        at += size;
                    }
                }
                let inner = &mut buffer[at..length];
                // The addresses and ports swapped, which keeps the
                // checksums.
                let udp = match inner.first() {
                    Some(0x45) if inner.len() >= 28 => {
                        let (source, destination) = inner[12..20].split_at_mut(4);
                        source.swap_with_slice(destination);
                        20
                    }
                    Some(&first) if first >> 4 == 6 && inner.len() >= 48 => {
                        let (source, destination) = inner[8..40].split_at_mut(16);
                        source.swap_with_slice(destination);
                        40
                    }
                    _ => continue,
                };
                let (from, to) = inner[udp..udp + 4].split_at_mut(2);
                from.swap_with_slice(to);
                let reply = g_pdu(Direction::Downlink, downlink_teid, inner);
                // SAFETY: the reply and its length.
                unsafe { libc::send(reflector.as_raw_fd(), reply.as_ptr().cast(), reply.len(), 0) };
            }
        })
    };
    let socket = ue_socket(
        &gnb.names[tunnel],
        SocketAddr::new(args.ue(tunnel), 7000),
        SocketAddr::new(args.server(), SERVER_PORT),
        false,
    );
    pin(&args.app_cpus[..1]);
    let base = Instant::now();
    let interval = Duration::from_secs_f64(1.0 / args.rtt_rate as f64);
    let mut payload = vec![0u8; size - args.headers()];
    let mut buffer = vec![0u8; 2048];
    let mut times = Vec::with_capacity(args.rtt_samples);
    let mut next = Instant::now() + Duration::from_millis(100);
    let mut sent = 0;
    let end_wait = Duration::from_millis(500);
    let mut last = None;
    loop {
        let now = Instant::now();
        if sent < args.rtt_samples && now >= next {
            let stamp = (now - base).as_nanos() as u64;
            payload[..8].copy_from_slice(&stamp.to_ne_bytes());
            // SAFETY: the payload and its length.
            unsafe {
                libc::send(
                    socket.as_raw_fd(),
                    payload.as_ptr().cast(),
                    payload.len(),
                    0,
                )
            };
            sent += 1;
            next += interval;
            if sent == args.rtt_samples {
                last = Some(Instant::now());
            }
            continue;
        }
        if last.is_some_and(|last| now - last > end_wait) {
            break;
        }
        loop {
            // SAFETY: the buffer and its length.
            let length = unsafe {
                libc::recv(
                    socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if length < 8 {
                break;
            }
            let stamp = u64::from_ne_bytes(buffer[..8].try_into().unwrap());
            times.push((base.elapsed().as_nanos() as u64).saturating_sub(stamp));
        }
    }
    pin(&args.path_cpus);
    stop.store(true, Ordering::Relaxed);
    let _ = reflecting.join();
    times.sort_unstable();
    let quantile = |q: f64| -> f64 {
        if times.is_empty() {
            return 0.0;
        }
        times[((times.len() - 1) as f64 * q).round() as usize] as f64 / 1000.0
    };
    format!(
        "{{\"case\":\"round_trip\",\"backend\":\"{:?}\",\"tuns\":{},\"family\":{},\"size\":{size},\"rate\":{},\"sent\":{sent},\"received\":{},\"p50_us\":{:.1},\"p99_us\":{:.1},\"p999_us\":{:.1},\"max_us\":{:.1}}}",
        args.backend,
        args.tuns,
        args.family(),
        args.rtt_rate,
        times.len(),
        quantile(0.5),
        quantile(0.99),
        quantile(0.999),
        quantile(1.0)
    )
}

// The UPF of the TCP streams: a TUN and the fast path in the far namespace. Its
// threads carry what the fast path leaves, as a real UPF's slow path does:
// G-PDUs that came in fragments, and packets too long for one G-PDU.
struct StreamUpf {
    _fast_path: FastPath,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl StreamUpf {
    fn create(args: &Args, far: &Far, downlink_teid: u32) -> Self {
        let (ue, server, mtu) = (args.ue(0), args.server(), args.mtu);
        let n3 = args.far_n3_name().to_owned();
        // The fast path spreads what its TUN receives over these CPUs, which
        // the server's own CPU is not one of.
        let cpus = args.far_gen_cpus.clone();
        let slow = [
            args.far_gen_cpus[0],
            args.far_gen_cpus[1 % args.far_gen_cpus.len()],
        ];
        far.run(move || {
            // The fast path spreads what its devices receive over the CPUs
            // of the thread that loads it: those of the far side.
            pin(&cpus);
            let name = "oxfar0";
            let tun = open_tun(name);
            if let Some(mtu) = mtu {
                ip(&["link", "set", name, "mtu", &mtu.to_string()]);
            }
            ip(&["link", "set", name, "up"]);
            ip(&["route", "add", &ue.to_string(), "dev", name]);
            ip(&["addr", "add", &server.to_string(), "dev", "lo"]);
            // SAFETY: a name that ends with a zero.
            let index = unsafe { libc::if_nametoindex(c"oxfar0".as_ptr()) };
            assert_ne!(index, 0, "{name}: {}", io::Error::last_os_error());
            let fast_path = FastPath::load().unwrap();
            fast_path.add_tun(index).unwrap();
            let remote = RemoteTunnel::new(
                SocketAddr::V4(SocketAddrV4::new(gnb_address(), PORT)),
                downlink_teid,
            );
            let local = SocketAddrV4::new(stream_upf(), PORT).into();
            fast_path
                .shortcut(index, &Shortcut::one(local, 0x4000_0000, remote, Some(QFI)))
                .unwrap();
            let until = Instant::now() + Duration::from_secs(5);
            while SchedClassifier::query_tcx(&n3, TcAttachType::Ingress)
                .map_or(0, |(_, programs)| programs.len())
                == 0
            {
                assert!(Instant::now() < until, "{n3} did not get decap");
                std::thread::sleep(Duration::from_millis(10));
            }
            let socket = socket(libc::AF_INET, true);
            option(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                &BUFFER,
            );
            let timeout = libc::timeval {
                tv_sec: 0,
                tv_usec: 100_000,
            };
            option(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout,
            );
            bind(socket.as_raw_fd(), SocketAddrV4::new(stream_upf(), PORT));
            connect(socket.as_raw_fd(), SocketAddrV4::new(gnb_address(), PORT));
            let (socket, tun) = (Arc::new(socket), Arc::new(tun));
            let stop = Arc::new(AtomicBool::new(false));
            let uplink = {
                let (socket, tun, stop) = (socket.clone(), tun.clone(), stop.clone());
                std::thread::spawn(move || {
                    pin(&slow[..1]);
                    let mut buffer = vec![0u8; 1 << 16];
                    while !stop.load(Ordering::Relaxed) {
                        // SAFETY: the buffer and its length.
                        let length = unsafe {
                            libc::recv(
                                socket.as_raw_fd(),
                                buffer.as_mut_ptr().cast(),
                                buffer.len(),
                                0,
                            )
                        };
                        if let Some(inner) = g_pdu_inner(&buffer[..length.max(0) as usize]) {
                            // SAFETY: the packet and its length.
                            unsafe {
                                libc::write(tun.as_raw_fd(), inner.as_ptr().cast(), inner.len())
                            };
                        }
                    }
                })
            };
            let downlink = {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    pin(&slow[1..]);
                    let mut buffer = vec![0u8; 1 << 16];
                    while !stop.load(Ordering::Relaxed) {
                        let mut ready = libc::pollfd {
                            fd: tun.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        // SAFETY: one descriptor of this process.
                        if unsafe { libc::poll(&mut ready, 1, 100) } != 1 {
                            continue;
                        }
                        // SAFETY: the buffer and its length.
                        let length = unsafe {
                            libc::read(tun.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len())
                        };
                        if length > 0 {
                            let packet = g_pdu(
                                Direction::Downlink,
                                downlink_teid,
                                &buffer[..length as usize],
                            );
                            // SAFETY: the packet and its length.
                            unsafe {
                                libc::send(
                                    socket.as_raw_fd(),
                                    packet.as_ptr().cast(),
                                    packet.len(),
                                    0,
                                )
                            };
                        }
                    }
                })
            };
            Self {
                _fast_path: fast_path,
                stop,
                threads: vec![uplink, downlink],
            }
        })
    }
}

impl Drop for StreamUpf {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// The inner packet of a G-PDU of the TCP stream's tunnel, behind its
/// optional fields and extension headers.
fn g_pdu_inner(datagram: &[u8]) -> Option<&[u8]> {
    if datagram.len() < 12 || datagram[1] != 0xff || datagram[4..8] != 0x4000_0000u32.to_be_bytes()
    {
        return None;
    }
    let mut at = if datagram[0] & 0x07 == 0 { 8 } else { 12 };
    if datagram[0] & 0x04 != 0 {
        let mut next = datagram[11];
        while next != 0 {
            let size = usize::from(*datagram.get(at)?) * 4;
            if size == 0 || at + size > datagram.len() {
                return None;
            }
            next = datagram[at + size - 1];
            at += size;
        }
    }
    datagram.get(at..)
}

/// A TUN named `name`, open.
fn open_tun(name: &str) -> OwnedFd {
    // SAFETY: a new descriptor, owned from here on, and a request that the
    // call reads.
    unsafe {
        let fd = libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        assert!(fd >= 0, "/dev/net/tun: {}", io::Error::last_os_error());
        let fd = OwnedFd::from_raw_fd(fd);
        let mut request: libc::ifreq = std::mem::zeroed();
        for (to, from) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *to = from as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        let status = libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &request);
        assert_eq!(
            status,
            0,
            "TUNSETIFF {name}: {}",
            io::Error::last_os_error()
        );
        fd
    }
}

/// A TCP socket of `domain`.
fn tcp_socket(domain: libc::c_int) -> OwnedFd {
    // SAFETY: a new descriptor, owned from here on.
    unsafe {
        let fd = libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
        OwnedFd::from_raw_fd(fd)
    }
}

/// How long a socket of the stream waits to send or receive, so that its
/// thread sees that it is done.
const TIMEOUT: libc::timeval = libc::timeval {
    tv_sec: 0,
    tv_usec: 100_000,
};

/// A TCP socket of the far side that listens at `server`.
fn listen(far: &Far, server: SocketAddr) -> OwnedFd {
    far.run(move || {
        let fd = tcp_socket(domain(server.ip()));
        option(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, &1);
        bind(fd.as_raw_fd(), server);
        // SAFETY: a socket of this process.
        assert_eq!(unsafe { libc::listen(fd.as_raw_fd(), 64) }, 0);
        fd
    })
}

/// The first connection that `listener` takes.
fn accept(listener: &OwnedFd) -> OwnedFd {
    // SAFETY: a listening socket of this process; the address is not read.
    unsafe {
        let fd = libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        );
        assert!(fd >= 0, "accept: {}", io::Error::last_os_error());
        OwnedFd::from_raw_fd(fd)
    }
}

/// The UE's TCP socket through the first TUN, connected to `server`.
fn ue_client(args: &Args, gnb: &Gnb, server: SocketAddr) -> OwnedFd {
    let client = tcp_socket(domain(server.ip()));
    bind_device(client.as_raw_fd(), &gnb.names[0]);
    bind(client.as_raw_fd(), SocketAddr::new(args.ue(0), 0));
    connect(client.as_raw_fd(), server);
    client
}

/// A thread on CPU `cpu` that counts into `received` what socket `fd`
/// receives, until `done`.
fn receive(
    fd: RawFd,
    cpu: usize,
    done: Arc<AtomicBool>,
    received: Arc<AtomicU64>,
) -> std::thread::JoinHandle<()> {
    option(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &TIMEOUT);
    std::thread::spawn(move || {
        pin(&[cpu]);
        let mut buffer = vec![0u8; 1 << 18];
        while !done.load(Ordering::Relaxed) {
            // SAFETY: the buffer and its length.
            let length = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
            if length > 0 {
                received.fetch_add(length as u64, Ordering::Relaxed);
            }
        }
    })
}

/// Send on socket `fd` as fast as it takes, until `stop`, adding what it
/// took to `offered`.
fn send_stream(fd: RawFd, stop: &AtomicBool, offered: &AtomicU64) {
    let buffer = vec![0x5a_u8; 1 << 17];
    while !stop.load(Ordering::Relaxed) {
        // SAFETY: the buffer and its length.
        let sent =
            unsafe { libc::send(fd, buffer.as_ptr().cast(), buffer.len(), libc::MSG_NOSIGNAL) };
        offered.fetch_add(sent.max(0) as u64, Ordering::Relaxed);
    }
}

/// What TCP says of socket `fd`.
fn tcp_info(fd: RawFd) -> libc::tcp_info {
    // SAFETY: tcp_info is plain data, which the call fills.
    unsafe {
        let mut info: libc::tcp_info = std::mem::zeroed();
        let mut length = size_of::<libc::tcp_info>() as libc::socklen_t;
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &mut length,
        );
        info
    }
}

// One TCP stream to the server of the far host, measured on this side only. The
// goodput of the uplink is what the server acknowledged. It starts after one
// second and lasts `--cpu-trial` seconds.
fn remote_stream(args: &Args, gnb: &Gnb, far: &mut FarHost) -> String {
    let client = ue_client(args, gnb, SocketAddr::new(args.server(), STREAM_PORT));
    let fd = client.as_raw_fd();
    option(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, &TIMEOUT);
    let (stop, offered) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
    );
    let direction = args.directions[0];
    let sending = if direction == Direction::Uplink {
        let (stop, offered, cpu) = (stop.clone(), offered.clone(), args.app_cpus[0]);
        std::thread::spawn(move || {
            pin(&[cpu]);
            send_stream(fd, &stop, &offered);
        })
    } else {
        receive(fd, args.app_cpus[0], stop.clone(), offered.clone())
    };
    let n3 = args.n3_name();
    let snapshot = || {
        let mut queued: libc::c_int = 0;
        if direction == Direction::Uplink {
            // SAFETY: an int, which the call fills.
            unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &mut queued) };
        }
        let acked = offered
            .load(Ordering::Relaxed)
            .saturating_sub(queued as u64);
        let fast = gnb.fast_path.as_ref().map_or(0, |fast| {
            let stats = fast.stats().expect("read packet counters");
            match direction {
                Direction::Uplink => stats.uplink_packets,
                Direction::Downlink => stats.downlink_packets,
            }
        });
        let (data, acks) = match direction {
            Direction::Uplink => ("tx_packets", "rx_packets"),
            Direction::Downlink => ("rx_packets", "tx_packets"),
        };
        (
            Instant::now(),
            acked,
            tcp_info(fd).tcpi_total_retrans,
            cpu_times(),
            counter(&format!("/sys/class/net/{n3}/statistics/{data}")),
            counter(&format!("/sys/class/net/{n3}/statistics/{acks}")),
            fast,
        )
    };
    std::thread::sleep(Duration::from_secs(1));
    far.mark();
    let before = snapshot();
    std::thread::sleep(Duration::from_secs_f64(args.cpu_trial));
    far.mark();
    let after = snapshot();
    stop.store(true, Ordering::Relaxed);
    let _ = sending.join();
    let seconds = (after.0 - before.0).as_secs_f64();
    let per_second = |count: u64| count as f64 / seconds;
    // The CPUs that the process started on, as `Meter::near_cpus` counts
    // them with two hosts: not those of other programs of the host.
    let near = |times: &HashMap<usize, (f64, f64)>| -> HashMap<usize, (f64, f64)> {
        let started_on = STARTED_ON.get().map_or(&[][..], Vec::as_slice);
        (times.iter())
            .filter(|(cpu, _)| started_on.contains(cpu))
            .map(|(&cpu, &time)| (cpu, time))
            .collect()
    };
    let (busy, cpus) = busy_cpus(&near(&before.3), &near(&after.3), seconds);
    format!(
        "{{\"case\":\"tcp\",\"hosts\":2,\"backend\":\"{:?}\",\"family\":{},\"direction\":\"{direction:?}\",\"mtu\":{},\"seconds\":{seconds:.3},\"gbps\":{:.3},\"data_pps\":{:.0},\"ack_pps\":{:.0},\"mss\":{},\"retransmits\":{},\"near_cpus_busy\":{busy:.3},\"cpus\":{},\"fast_path_packets\":{}}}",
        args.backend,
        args.family(),
        args.mtu.unwrap_or(1500),
        per_second(after.1 - before.1) * 8.0 / 1e9,
        per_second(after.4 - before.4),
        per_second(after.5 - before.5),
        match direction {
            Direction::Uplink => tcp_info(fd).tcpi_snd_mss,
            Direction::Downlink => tcp_info(fd).tcpi_rcv_mss,
        },
        after.2 - before.2,
        cpus,
        after.6 - before.6
    )
}

// As `far_sends`, with the generators on the far host.
fn remote_downlink(args: &Args, gnb: &Gnb, far: &FarHost, sink: &Sink, size: usize) -> String {
    let meter = Meter {
        args,
        gnb,
        direction: Direction::Downlink,
        near_sends: false,
        far: None,
    };
    let run = |rate: Option<f64>, seconds: f64| {
        meter.trial(
            rate,
            seconds,
            |rate, _| {
                let io = far.io.clone();
                vec![std::thread::spawn(move || {
                    let (offered, busiest) = FarHost::generate(&io, size, rate, seconds);
                    Generated {
                        offered,
                        user: 0.0,
                        far_busiest: Some(busiest),
                    }
                })]
            },
            || sink.delivered(),
        )
    };
    meter.search(size, run)
}

// If the busiest CPU of the far side is busier than this, the far side was the
// limit.
const FAR_BOUND: f64 = 0.9;

/// The share of the busiest CPU between `before` and `after`.
fn busiest_cpu(
    before: &HashMap<usize, (f64, f64)>,
    after: &HashMap<usize, (f64, f64)>,
    seconds: f64,
) -> f64 {
    (after.iter())
        .map(|(&cpu, &(busy, _))| {
            let was = before.get(&cpu).map_or(busy, |&(busy, _)| busy);
            (busy - was) / (seconds * 1e9)
        })
        .fold(0.0, f64::max)
}

// The busy share of each CPU that worked at least 1 %, as JSON, and their sum.
fn busy_cpus(
    before: &HashMap<usize, (f64, f64)>,
    after: &HashMap<usize, (f64, f64)>,
    seconds: f64,
) -> (f64, String) {
    let mut cpus: Vec<(usize, f64)> = (after.iter())
        .map(|(&cpu, &(busy, _))| {
            let was = before.get(&cpu).map_or(busy, |&(busy, _)| busy);
            (cpu, (busy - was) / (seconds * 1e9))
        })
        .filter(|&(_, busy)| busy >= 0.01)
        .collect();
    cpus.sort_by_key(|&(cpu, _)| cpu);
    let busy = cpus.iter().map(|(_, busy)| busy).sum();
    let cpus: Vec<String> = (cpus.iter())
        .map(|(cpu, busy)| format!("\"{cpu}\":{busy:.3}"))
        .collect();
    (busy, format!("{{{}}}", cpus.join(",")))
}

// TCP streams through the first TUN. `direction` is the direction of their
// data. It starts after one second and lasts `--cpu-trial` seconds.
fn stream(args: &Args, gnb: &Gnb, far: &Far, direction: Direction) -> String {
    let server = SocketAddr::new(args.server(), STREAM_PORT);
    let listener = listen(far, server);
    let mut far_cpus = args.far_gen_cpus.clone();
    far_cpus.push(args.far_cpu);
    let pairs: Vec<(OwnedFd, OwnedFd, usize, usize)> = (0..args.streams)
        .map(|index| {
            let client = ue_client(args, gnb, server);
            let accepted = accept(&listener);
            let (app, far) = (
                args.app_cpus[index % args.app_cpus.len()],
                far_cpus[index % far_cpus.len()],
            );
            match direction {
                Direction::Uplink => (client, accepted, app, far),
                Direction::Downlink => (accepted, client, far, app),
            }
        })
        .collect();
    let done = Arc::new(AtomicBool::new(false));
    let received: Vec<Arc<AtomicU64>> = (0..args.streams)
        .map(|_| Arc::new(AtomicU64::new(0)))
        .collect();
    let reading: Vec<_> = (pairs.iter().zip(&received))
        .map(|((sender, receiver, _, cpu), received)| {
            option(
                sender.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                &TIMEOUT,
            );
            receive(receiver.as_raw_fd(), *cpu, done.clone(), received.clone())
        })
        .collect();
    let meter = Meter {
        args,
        gnb,
        direction,
        near_sends: direction == Direction::Uplink,
        far: Some(far.net()),
    };
    let senders: Vec<(RawFd, usize)> = (pairs.iter())
        .map(|(sender, _, cpu, _)| (sender.as_raw_fd(), *cpu))
        .collect();
    let each = || -> Vec<u64> {
        (received.iter())
            .map(|count| count.load(Ordering::Relaxed))
            .collect()
    };
    let run = |seconds: f64| {
        meter.trial(
            None,
            seconds,
            |_, stop| {
                (senders.iter())
                    .map(|&(sending, cpu)| {
                        let stop = stop.clone();
                        std::thread::spawn(move || {
                            pin(&[cpu]);
                            let user = user_time();
                            let offered = AtomicU64::new(0);
                            send_stream(sending, &stop, &offered);
                            Generated {
                                offered: offered.into_inner(),
                                user: user_time() - user,
                                far_busiest: None,
                            }
                        })
                    })
                    .collect()
            },
            || each().iter().sum(),
        )
    };
    run(1.0);
    let n3 = || {
        (
            counter("/sys/class/net/n3/statistics/tx_packets"),
            counter("/sys/class/net/n3/statistics/rx_packets"),
        )
    };
    let (before, streams_before) = (n3(), each());
    let trial = run(args.cpu_trial);
    let (after, streams_after) = (n3(), each());
    let infos: Vec<libc::tcp_info> = (senders.iter()).map(|&(fd, _)| tcp_info(fd)).collect();
    done.store(true, Ordering::Relaxed);
    for thread in reading {
        let _ = thread.join();
    }
    let (sent, received) = (after.0 - before.0, after.1 - before.1);
    let (data, acks) = match direction {
        Direction::Uplink => (sent, received),
        Direction::Downlink => (received, sent),
    };
    let per_second = |count: u64| count as f64 / trial.seconds;
    let each_gbps: Vec<String> = (streams_after.iter().zip(&streams_before))
        .map(|(after, before)| format!("{:.3}", per_second(after - before) * 8.0 / 1e9))
        .collect();
    format!(
        "{{\"case\":\"tcp\",\"backend\":\"{:?}\",\"family\":{},\"direction\":\"{direction:?}\",\"mtu\":{},\"streams\":{},\"seconds\":{:.3},\"gbps\":{:.3},\"stream_gbps\":[{}],\"data_pps\":{:.0},\"ack_pps\":{:.0},\"mss\":{},\"retransmits\":{},\"near_cpus_busy\":{:.3},\"far_cpus_busy\":{:.3},\"cpus\":{},\"received\":{{{}}},\"fast_path_uplink\":{},\"fast_path_downlink\":{}}}",
        args.backend,
        args.family(),
        args.mtu.unwrap_or(1500),
        args.streams,
        trial.seconds,
        per_second(trial.delivered) * 8.0 / 1e9,
        each_gbps.join(","),
        per_second(data),
        per_second(acks),
        infos[0].tcpi_snd_mss,
        (infos.iter())
            .map(|info| info.tcpi_total_retrans)
            .sum::<u32>(),
        trial.near_busy / (trial.window * 1e9),
        trial.far_busy / (trial.window * 1e9),
        trial.cpus_json(),
        trial
            .cpus
            .iter()
            .filter(|(_, _, received, _)| *received > 0)
            .map(|(cpu, _, received, _)| format!("\"{cpu}\":{received}"))
            .collect::<Vec<_>>()
            .join(","),
        trial.fast_up,
        trial.fast_down
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_udp_packet_has_its_checksum() {
        for (from, to) in [
            ("203.0.113.1:9000", "198.18.0.2:7000"),
            ("[2001:db8::1]:9000", "[2001:db8:18::2]:7000"),
        ] {
            let (from, to): (SocketAddr, SocketAddr) = (from.parse().unwrap(), to.parse().unwrap());
            for size in [64, 1400] {
                let packet = udp_packet(from, to, size);
                let (addresses, udp) = if from.is_ipv4() {
                    (12..20, 20)
                } else {
                    (8..40, 40)
                };
                assert_ne!(packet[udp + 6..udp + 8], [0, 0]);
                let mut pseudo = packet[addresses].to_vec();
                pseudo.extend_from_slice(&((size - udp) as u32).to_be_bytes());
                pseudo.extend_from_slice(&[0, 0, 0, 17]);
                pseudo.extend_from_slice(&packet[udp..]);
                assert_eq!(checksum(&pseudo), 0, "{from} {size}");
            }
        }
    }

    #[test]
    fn a_trial_starts_once_the_path_is_empty() {
        // 1,000 packets come between two looks at the count, 3 times.
        let looks = std::cell::Cell::new(0);
        let delivered = || {
            looks.set(looks.get() + 1);
            1000 * 3.min(looks.get())
        };
        drained(delivered);
        assert_eq!(delivered(), 3000);
        assert_eq!(looks.get(), 5);
    }

    #[test]
    fn a_trial_delivers_what_it_offered_at_most() {
        assert_eq!(delivered_of(1000, 900), 900);
        assert_eq!(delivered_of(1000, 1000), 1000);
        // A packet of Linux's own
        assert_eq!(delivered_of(1000, 1001), 1001);
    }

    #[test]
    #[should_panic(expected = "it counted those of another")]
    fn a_trial_that_delivers_more_than_it_offered_ends_the_run() {
        delivered_of(97_888, 108_364);
    }
}
