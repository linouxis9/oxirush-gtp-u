//! The benchmark on Linux: two network namespaces joined by a veth, the
//! gNB's tunnels and TUNs in one ("near"), the peer of N3 in the other
//! ("far").
//!
//! - Near: an endpoint at 10.200.0.1:2152 on the veth `n3`, with one tunnel
//!   and one TUN a UE, each TUN in a VRF of its own, and the fast path when
//!   the backend is `ebpf`. A UE's programs are UDP sockets bound to its
//!   TUN, over IPv4 or, with `--family 6`, over IPv6. One more tunnel, toward the reflector, carries the round trips.
//! - Far: the veth `n3peer` at 10.200.0.3. The G-PDUs of the uplink go to
//!   10.200.0.2, whose MAC address on the near side is no device's: Linux
//!   drops each one as soon as it has received it, as a packet for another
//!   host, on the far CPUs that it spreads them over. The downlink's
//!   generator sends from 10.200.0.3, and, with `--upfs N`, as N UPFs, from
//!   10.200.0.17 on as well. The reflector of the round trips answers at
//!   10.200.0.3.
//!
//! What the near side delivers is counted where the far side cannot lose
//! it: the uplink as the packets that `n3` transmitted, the downlink as the
//! datagrams that reached the UE's sockets, read or dropped there for want
//! of room. The backend `direct` sends the same datagrams over the veth
//! without a tunnel: it measures the generators and the far side, which
//! must carry more than the tunnels do.
//!
//! The datagrams of each way are spread over 32 flows, or one a TUN, and
//! `--flows N` gives their number: with `--flows 1`, every generator sends
//! the same inner 5-tuple, and one socket of the UE receives it.
//!
//! `--tcp` measures one TCP stream through the first TUN instead, each way
//! of `--directions`: a UE's program connects to a server behind a UPF of
//! the far side at 10.200.0.4, which is this crate's fast path in that
//! namespace, so that the far side carries the stream in the kernel too,
//! and a slow path in userspace for what the fast path leaves.
//!
//! The CPUs are given by role, so that the generators, the far side and the
//! path each have their own; their busy time comes from `/proc/stat`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime};

use aya::programs::{SchedClassifier, TcAttachType, loaded_programs};
use oxirush_gtp_u::ebpf::FastPath;
use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, Vrf};
use oxirush_gtp_u::{Endpoint, RemoteTunnel};

/// The near end of N3, the gNB's address.
const GNB: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
/// The address of the uplink's G-PDUs, which the far side drops.
const SINK: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);
/// The far end of N3: the downlink's generator and the reflector.
const PEER: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 3);
/// The UPF of the TCP stream's tunnel, on the far side.
const STREAM_UPF: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 4);
/// The server's port of the TCP stream.
const STREAM_PORT: u16 = 5201;

/// The address of UPF `index` of the downlink: the first is the peer.
fn upf(index: usize) -> Ipv4Addr {
    match index {
        0 => PEER,
        _ => Ipv4Addr::new(10, 200, 0, 16 + index as u8),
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

struct Args {
    backend: Backend,
    tuns: usize,
    /// The UEs' packets are IPv6, not IPv4. N3 is IPv4 either way.
    ipv6: bool,
    /// The inner flows of each way.
    flows: usize,
    /// One TCP stream instead of the datagrams.
    tcp: bool,
    /// The TUNs' MTU; `None` keeps Linux's.
    mtu: Option<u32>,
    sizes: Vec<usize>,
    directions: Vec<Direction>,
    trial: f64,
    cpu_trial: f64,
    loss: f64,
    iterations: usize,
    rtt_samples: usize,
    rtt_rate: u64,
    dump: Option<String>,
    /// The UE's programs: the generators of the uplink, the sinks of the
    /// downlink, the round trips.
    app_cpus: Vec<usize>,
    /// The path: the runtime of the endpoint, and what the fast path
    /// steers its devices' work to.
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

    fn family(&self) -> u8 {
        if self.ipv6 { 6 } else { 4 }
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
        tuns: 1,
        ipv6: false,
        flows: FLOWS,
        tcp: false,
        mtu: None,
        sizes: vec![64, 512, 1400],
        directions: vec![Direction::Uplink, Direction::Downlink],
        trial: 1.0,
        cpu_trial: 3.0,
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
            other => usage(&format!("unknown argument {other}")),
        }
    }
    if args.flows == 0 {
        usage("--flows needs one flow at least");
    }
    if args.tcp && args.backend == Backend::Direct {
        usage("--tcp needs a tunnel: the backend ebpf, userspace or go-gtp");
    }
    if args.backend == Backend::GoGtp && (args.relay.is_none() || args.ipv6) {
        usage("the backend go-gtp needs --relay, and carries IPv4");
    }
    args
}

fn usage(error: &str) -> ! {
    eprintln!(
        "fast_path: {error}\n\
         usage: fast_path --backend ebpf|userspace|go-gtp|direct [--tuns N] [--family 4|6]\n\
         \x20 [--sizes 64,512,1400] [--flows N] [--upfs N] [--tcp] [--mtu N] [--relay PATH]\n\
         \x20 [--directions uplink,downlink] [--trial S] [--cpu-trial S] [--loss F] [--iterations N]\n\
         \x20 [--rtt-samples N] [--rtt-rate PPS] [--dump DIR] [--app-cpus L] [--path-cpus L]\n\
         \x20 [--n3-cpus L] [--far-gen-cpus L] [--far-cpu C] [--reflect-cpu C]"
    );
    std::process::exit(2);
}

pub fn main() {
    let args = parse();
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        usage("needs root: it makes network namespaces, TUNs and eBPF programs");
    }
    let started = SystemTime::now();
    // A TUN on the fast path holds three descriptors: the device, its
    // netlink socket and its program's link.
    let files = libc::rlimit {
        rlim_cur: 1 << 20,
        rlim_max: 1 << 20,
    };
    // SAFETY: a plain value, which the call reads.
    let status = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &files) };
    assert_eq!(status, 0, "setrlimit: {}", io::Error::last_os_error());
    isolate();
    pin(&args.path_cpus);
    let far = Far::spawn();
    let topology = Topology::create(&far, &args);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.path_cpus.len().min(4))
        .on_thread_start({
            let cpus = args.path_cpus.clone();
            move || pin(&cpus)
        })
        .enable_all()
        .build()
        .unwrap();
    let gnb = runtime.block_on(Gnb::create(&args));
    if args.backend == Backend::Ebpf {
        programs(started, args.dump.as_deref());
    }
    if args.tcp {
        let upf = StreamUpf::create(&args, &far, gnb.teids[0]);
        for &direction in &args.directions {
            println!("{}", stream(&args, &gnb, &far, direction));
        }
        far.run(move || drop(upf));
    } else {
        let sink = Sink::start(&args);
        for &direction in &args.directions {
            for &size in &args.sizes {
                let case = match direction {
                    Direction::Uplink => uplink(&args, &gnb, &far, &topology, size),
                    Direction::Downlink => downlink(&args, &gnb, &far, &sink, size),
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
    drop(gnb);
    drop(runtime);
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
    fn spawn() -> Self {
        let (jobs, received) = mpsc::channel::<Job>();
        let (thread, id) = mpsc::channel();
        std::thread::spawn(move || {
            isolate();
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
        // One queue each way, as a network card's queue: a veth has as many
        // as the host has CPUs, and a packet sent through queue N reaches
        // queue N of the peer, whose CPU is the sender's own without RPS.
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
        // What `n3peer` receives goes to the CPUs of the far side: the
        // uplink's G-PDUs to all, by their flows, as a network card's queues
        // would have them.
        let mut far_cpus = args.far_gen_cpus.clone();
        far_cpus.push(args.far_cpu);
        let upfs = args.upfs;
        let tcp = args.tcp;
        let peer_mac = far.run(move || {
            write("/proc/sys/net/ipv6/conf/n3peer/disable_ipv6", "1");
            let mut addresses: Vec<Ipv4Addr> = (0..upfs).map(upf).collect();
            if tcp {
                addresses.push(STREAM_UPF);
            }
            for address in addresses {
                ip(&["addr", "add", &format!("{address}/24"), "dev", "n3peer"]);
            }
            ip(&["link", "set", "n3peer", "up"]);
            ip(&[
                "neigh",
                "replace",
                "10.200.0.1",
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
        ip(&["addr", "add", "10.200.0.1/24", "dev", "n3"]);
        ip(&["link", "set", "n3", "up"]);
        // The uplink's G-PDUs reach `n3peer` for a MAC address that is not
        // its own: Linux drops them at the start of IPv4, the least that it
        // costs the far side.
        let mut neighbours = vec![(SINK, "02:00:00:00:00:02"), (PEER, peer_mac.trim())];
        if args.tcp {
            neighbours.push((STREAM_UPF, peer_mac.trim()));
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
        // As a network card's queue: one CPU. Without a tunnel, the UE's
        // sockets have the datagrams that the generator sends over the veth,
        // spread over the CPUs of the path as the fast path spreads those of
        // the TUNs.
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

/// The gNB's side: the endpoint, its tunnels and TUNs, and the fast path; or
/// go-gtp's relay and the VRFs of its TUNs.
struct Gnb {
    endpoint: Option<Endpoint>,
    fast_path: Option<FastPath>,
    relay: Option<(std::process::Child, Vec<Vrf>)>,
    /// The local TEID of each tunnel; the last is the round trips'.
    teids: Vec<u32>,
    names: Vec<String>,
}

impl Gnb {
    async fn create(args: &Args) -> Self {
        if args.backend == Backend::Direct {
            return Self {
                endpoint: None,
                fast_path: None,
                relay: None,
                teids: Vec::new(),
                names: Vec::new(),
            };
        }
        if args.backend == Backend::GoGtp {
            return Self::relay(args);
        }
        let local = SocketAddrV4::new(GNB, PORT);
        let (endpoint, _received) = Endpoint::bind(SocketAddr::V4(local)).await.unwrap();
        // Its receiver is dropped: the endpoint then drops what it would
        // have given it.
        let fast_path = (args.backend == Backend::Ebpf).then(|| FastPath::load().unwrap());
        let (mut teids, mut names) = (Vec::new(), Vec::new());
        let (mut tun_setup, mut fast_setup) = (Duration::ZERO, Duration::ZERO);
        let start = Instant::now();
        for index in 0..=args.tuns {
            let peer = if index == args.tuns {
                PEER
            } else if args.tcp && index == 0 {
                STREAM_UPF
            } else {
                SINK
            };
            let remote = RemoteTunnel::new(
                SocketAddr::V4(SocketAddrV4::new(peer, PORT)),
                0x4000_0000 + index as u32,
            );
            let ran = index as u32;
            let teid = endpoint.install(ran, 1, remote, Some(QFI)).unwrap();
            let name = format!("oxb{index:08x}");
            let at = Instant::now();
            // The UE's VRF, which its TUN holds.
            let routing = Routing::UeVrf {
                vrf: Vrf::create(format!("oxbv{index:08x}"), 20000 + index as u32).unwrap(),
                addresses: match args.ue(index) {
                    IpAddr::V4(address) => Addresses::ipv4(address),
                    IpAddr::V6(address) => Addresses::ipv6(Ipv6::Address(address)),
                },
                metric: 1,
            };
            let mut config = TunConfig::new(name.clone(), routing);
            if let Some(mtu) = args.mtu {
                config = config.with_mtu(mtu);
            }
            let tun = endpoint.attach_tun(ran, 1, config).unwrap();
            tun_setup += at.elapsed();
            if let Some(fast_path) = &fast_path {
                let at = Instant::now();
                fast_path
                    .add_tun(tun)
                    .unwrap_or_else(|error| panic!("add TUN {index} ({tun}): {error}"));
                fast_path
                    .shortcut(tun, local, teid, remote, Some(QFI))
                    .unwrap_or_else(|error| panic!("short-cut TUN {index} ({tun}): {error}"));
                fast_setup += at.elapsed();
            }
            teids.push(teid);
            names.push(name);
        }
        let setup = start.elapsed();
        if fast_path.is_some() {
            // `decap` is attached on a thread of its own.
            let until = Instant::now() + Duration::from_secs(5);
            while SchedClassifier::query_tcx("n3", TcAttachType::Ingress)
                .map_or(0, |(_, programs)| programs.len())
                == 0
            {
                assert!(Instant::now() < until, "n3 did not get decap");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        println!(
            "{{\"case\":\"setup\",\"backend\":\"{:?}\",\"tuns\":{},\"family\":{},\"seconds\":{:.3},\"tun_seconds\":{:.3},\"fast_path_seconds\":{:.3}}}",
            args.backend,
            args.tuns,
            args.family(),
            setup.as_secs_f64(),
            tun_setup.as_secs_f64(),
            fast_setup.as_secs_f64()
        );
        Self {
            endpoint: Some(endpoint),
            fast_path,
            relay: None,
            teids,
            names,
        }
    }

    /// go-gtp's relay with the same tunnels, its TUNs each in a VRF of its
    /// own, with the UE's address and its default route, as the endpoint's.
    fn relay(args: &Args) -> Self {
        use std::io::{BufRead, Write};
        let start = Instant::now();
        let (mut teids, mut names, mut lines) = (Vec::new(), Vec::new(), String::new());
        for index in 0..=args.tuns {
            let peer = if index == args.tuns {
                PEER
            } else if args.tcp && index == 0 {
                STREAM_UPF
            } else {
                SINK
            };
            let (teid, name) = (0x2000_0000 + index as u32, format!("oxb{index:08x}"));
            let remote = 0x4000_0000 + index as u32;
            writeln!(lines, "{name} {teid:x} {remote:x} {peer}:{PORT}").unwrap();
            teids.push(teid);
            names.push(name);
        }
        // It inherits this thread's namespace and CPUs, the path's.
        let mut child = std::process::Command::new(args.relay.as_deref().unwrap())
            .arg(format!("{GNB}:{PORT}"))
            .arg(args.path_cpus.len().to_string())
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
            writeln!(batch, "address add {}/32 dev {name}", ue(index)).unwrap();
            if let Some(mtu) = args.mtu {
                writeln!(batch, "link set {name} mtu {mtu}").unwrap();
            }
            writeln!(batch, "link set {name} up").unwrap();
            writeln!(
                batch,
                "route add default dev {name} table {} metric 1",
                vrf.table()
            )
            .unwrap();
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
            let stats = fast_path.stats();
            eprintln!("fast path at the end: {stats:?}");
        }
        drop(self.endpoint.take());
        if let Some((mut child, _)) = self.relay.take() {
            // Its TUNs go with it, then the VRFs.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Each program of the fast path that this process loaded: its verified
/// instructions, its sizes and its map accesses, which `--dump` writes out
/// with the program's translated instructions.
fn programs(started: SystemTime, dump: Option<&str>) {
    for program in loaded_programs().flatten() {
        let name = program.name_as_str().unwrap_or_default().to_owned();
        if !["uplink", "encap", "decap"].contains(&name.as_str())
            || program.loaded_at().is_none_or(|at| at < started)
        {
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
}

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

/// A generator's thread: send in batches over its sockets in turn, at
/// `rate` packets a second or as fast as it can, until `stop`.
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
        let interval = rate.map(|rate| Duration::from_secs_f64(BATCH as f64 / rate));
        let mut next = Instant::now();
        let (mut offered, mut sent) = (0u64, 0u64);
        let (mut socket, mut at) = (0, 0);
        while !stop.load(Ordering::Relaxed) {
            if let Some(interval) = interval {
                let now = Instant::now();
                if now < next {
                    let gap = next - now;
                    if gap > Duration::from_micros(200) {
                        std::thread::sleep(gap - Duration::from_micros(100));
                    }
                    continue;
                }
                // A late start of the period does not make a burst.
                next = next.max(now - Duration::from_millis(1)) + interval;
            }
            let count = (messages.headers.len() - at).min(BATCH);
            sent += send(fds[socket], &mut messages, at) as u64;
            offered += count as u64;
            at = (at + count) % messages.headers.len();
            socket = (socket + 1) % fds.len();
        }
        let _ = sent;
        Generated {
            offered,
            user: user_time() - user,
        }
    })
}

/// The busy and the stolen nanoseconds of each CPU, from `/proc/stat`.
fn cpu_times() -> HashMap<usize, (f64, f64)> {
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
        let values: Vec<u64> = fields.map(|value| value.parse().unwrap()).collect();
        // user nice system idle iowait irq softirq steal
        let busy = values[0] + values[1] + values[2] + values[5] + values[6];
        times.insert(cpu, (busy as f64 * tick, values[7] as f64 * tick));
    }
    times
}

/// The packets that each CPU received from a device's queue or its
/// backlog, and those that its backlog dropped for want of room
/// (`netdev_max_backlog`), from `/proc/net/softnet_stat`.
fn softnet() -> HashMap<usize, (u64, u64)> {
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
            (cpu, (counters[0], counters[1]))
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
    /// Busy nanoseconds of the CPUs of the near side (the UE's programs
    /// and the path) and of the far side, without the time in user mode of
    /// the generators, and the stolen ones of both.
    near_busy: f64,
    far_busy: f64,
    steal: f64,
    /// The busy share of each CPU of both sides, which one of them limits,
    /// and the packets that it received and that its backlog dropped.
    cpus: Vec<(usize, f64, u64, u64)>,
    backlog_drops: u64,
    /// What the programs carried, for the backend `ebpf`.
    fast_up: u64,
    fast_down: u64,
    /// The counters of `COUNTERS` on each side.
    near_counters: [u64; COUNTERS.len()],
    far_counters: [u64; COUNTERS.len()],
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
            "{{\"rate\":{},\"offered_pps\":{:.0},\"delivered_pps\":{:.0},\"loss\":{:.6},\"backlog_drops\":{}}}",
            self.rate
                .map_or("null".to_owned(), |rate| format!("{rate:.0}")),
            self.offered as f64 / self.seconds,
            self.delivered_rate(),
            self.loss(),
            self.backlog_drops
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

/// What a trial reads before and after.
struct Meter<'a> {
    args: &'a Args,
    gnb: &'a Gnb,
    /// The `net` directory of the far namespace in procfs.
    far: String,
}

impl Meter<'_> {
    fn near_cpus(&self) -> Vec<usize> {
        let mut cpus = self.args.app_cpus.clone();
        cpus.extend(&self.args.path_cpus);
        cpus.extend(&self.args.n3_cpus);
        cpus.sort_unstable();
        cpus.dedup();
        cpus
    }

    fn far_cpus(&self) -> Vec<usize> {
        let mut cpus = self.args.far_gen_cpus.clone();
        cpus.push(self.args.far_cpu);
        cpus
    }

    /// Run `generators` for `seconds`, and measure what `delivered` counts.
    fn trial(
        &self,
        direction: Direction,
        rate: Option<f64>,
        seconds: f64,
        start: impl FnOnce(Option<f64>, Arc<AtomicBool>) -> Vec<std::thread::JoinHandle<Generated>>,
        delivered: impl Fn() -> u64,
    ) -> Trial {
        let fast = || {
            self.gnb.fast_path.as_ref().map_or((0, 0), |fast_path| {
                let stats = fast_path.stats();
                (stats.uplink_packets, stats.downlink_packets)
            })
        };
        let (near, far) = (self.near_cpus(), self.far_cpus());
        let stop = Arc::new(AtomicBool::new(false));
        let snmp = || (counters("/proc/thread-self/net"), counters(&self.far));
        let before = (delivered(), cpu_times(), softnet(), fast(), snmp());
        let at = Instant::now();
        let threads = start(rate, stop.clone());
        std::thread::sleep(Duration::from_secs_f64(seconds));
        stop.store(true, Ordering::Relaxed);
        let generated: Vec<Generated> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        let offered = generated.iter().map(|generated| generated.offered).sum();
        let user: f64 = generated.iter().map(|generated| generated.user).sum();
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
            delivered: after.0 - before.0,
            near_busy: near.iter().map(busy).sum::<f64>()
                - if direction == Direction::Uplink {
                    user
                } else {
                    0.0
                },
            far_busy: far.iter().map(busy).sum::<f64>()
                - if direction == Direction::Downlink {
                    user
                } else {
                    0.0
                },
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
            fast_up: after.3.0 - before.3.0,
            fast_down: after.3.1 - before.3.1,
            near_counters: delta(after.4.0, before.4.0),
            far_counters: delta(after.4.1, before.4.1),
        }
    }

    /// The highest rate that loses at most `loss` of what is offered, by a
    /// bisection under the rate that the generators reach as fast as they
    /// can; then the CPU time at that rate.
    fn search(
        &self,
        direction: Direction,
        size: usize,
        run: impl Fn(Option<f64>, f64) -> Trial,
    ) -> String {
        let args = self.args;
        let top = run(None, args.trial);
        let mut trials = vec![top.clone()];
        let mut best = None;
        if top.loss() <= args.loss {
            best = Some(top.clone());
        } else {
            let (mut low, mut high) = (top.delivered_rate() * 0.25, top.delivered_rate() * 1.5);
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
            "{{\"case\":\"rate\",\"backend\":\"{:?}\",\"tuns\":{},\"family\":{},\"direction\":\"{direction:?}\",\"size\":{size},\"loss\":{}",
            args.backend,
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
        let trials: Vec<String> = trials.iter().map(Trial::json).collect();
        let _ = write!(line, ",\"trials\":[{}]}}", trials.join(","));
        line
    }
}

/// The uplink: the UE's programs send UDP datagrams through their TUNs.
fn uplink(args: &Args, gnb: &Gnb, far: &Far, topology: &Topology, size: usize) -> String {
    let (sockets, datagram) = if args.backend == Backend::Direct {
        // The G-PDUs as the fast path sends them, from one gNB socket.
        let sockets: Vec<OwnedFd> = (0..args.app_cpus.len())
            .map(|_| {
                shared_socket(
                    SocketAddrV4::new(GNB, PORT),
                    Some(SocketAddrV4::new(SINK, PORT)),
                )
            })
            .collect();
        (sockets, vec![0x5a; size + 16 - 28])
    } else {
        let per_tun = (args.flows / args.tuns).max(1);
        let mut flows = Vec::new();
        for (index, name) in gnb.names.iter().take(args.tuns).enumerate() {
            for flow in 0..per_tun {
                let from = SocketAddr::new(args.ue(index), 10000 + flow as u16);
                flows.push((name, from));
            }
        }
        // A socket a flow, and one a generator at least: generators that
        // share a flow have sockets of the same 5-tuple.
        let to = SocketAddr::new(args.server(), SERVER_PORT);
        let sockets = (0..flows.len().max(args.app_cpus.len()))
            .map(|index| {
                let (name, from) = flows[index % flows.len()];
                ue_socket(name, from, to, false)
            })
            .collect();
        (sockets, vec![0x5a; size - args.headers()])
    };
    let meter = Meter {
        args,
        gnb,
        far: far.net(),
    };
    let threads = args.app_cpus.len();
    let run = |rate: Option<f64>, seconds: f64| {
        meter.trial(
            Direction::Uplink,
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
                            Messages::repeated(&datagram, BATCH),
                            rate.map(|rate| rate / threads as f64),
                            stop.clone(),
                            vec![args.app_cpus[thread]],
                        )
                    })
                    .collect()
            },
            || topology.transmitted(),
        )
    };
    meter.search(Direction::Uplink, size, run)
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

/// A UDP packet of `size` octets: in IPv4 without UDP checksum, in IPv6
/// with the checksum that it requires (RFC 8200 §8.1).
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
    if udp == 40 {
        let mut pseudo = packet[8..40].to_vec();
        pseudo.extend_from_slice(&((size - 40) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&packet[40..]);
        let sum = match checksum(&pseudo) {
            0 => 0xffff,
            sum => sum,
        };
        packet[46..48].copy_from_slice(&sum.to_be_bytes());
    }
    packet
}

/// A downlink G-PDU of `teid` with its PDU Session Container, as a UPF
/// sends it on N3.
fn g_pdu(teid: u32, inner: &[u8]) -> Vec<u8> {
    let mut datagram = vec![0x34, 0xff];
    datagram.extend_from_slice(&((inner.len() + 8) as u16).to_be_bytes());
    datagram.extend_from_slice(&teid.to_be_bytes());
    datagram.extend_from_slice(&[0, 0, 0, 0x85, 1, 0x00, QFI, 0]);
    datagram.extend_from_slice(inner);
    datagram
}

/// The downlink: the far side sends G-PDUs to the gNB, to each tunnel in
/// turn, whose packets go to the UE's sockets.
fn downlink(args: &Args, gnb: &Gnb, far: &Far, sink: &Sink, size: usize) -> String {
    let flows = args.flows.max(args.tuns);
    // A batch at least, whatever the flows.
    let datagrams: Vec<Vec<u8>> = (0..flows.max(BATCH))
        .map(|index| {
            let flow = index % flows;
            let server = SocketAddr::new(args.server(), 20000 + (flow % 64) as u16);
            if args.backend == Backend::Direct {
                vec![0x5a; size - 28]
            } else {
                let tunnel = flow % args.tuns;
                let ue = SocketAddr::new(args.ue(tunnel), SERVER_PORT);
                let inner = udp_packet(server, ue, size);
                g_pdu(gnb.teids[tunnel], &inner)
            }
        })
        .collect();
    let direct = args.backend == Backend::Direct;
    let threads = args.far_gen_cpus.len();
    // The direct datagrams spread over flows by their source port; the
    // G-PDUs over the UPFs, a socket each per thread.
    let ports = if direct { FLOWS } else { args.upfs };
    let upfs = args.upfs;
    let sockets: Vec<OwnedFd> = far.run(move || {
        (0..threads * ports)
            .map(|index| {
                if direct {
                    shared_socket(
                        SocketAddrV4::new(PEER, 20000 + index as u16),
                        Some(SocketAddrV4::new(GNB, SERVER_PORT)),
                    )
                } else {
                    // Not connected: a connected socket gives its packets a
                    // hash of its own (`sk_txhash`), which RPS takes on the
                    // near side. Without one, Linux hashes the outer header,
                    // as a network card does: the same for every G-PDU of
                    // one UPF.
                    shared_socket(SocketAddrV4::new(upf(index % upfs), PORT), None)
                }
            })
            .collect()
    });
    let meter = Meter {
        args,
        gnb,
        far: far.net(),
    };
    let run = |rate: Option<f64>, seconds: f64| {
        meter.trial(
            Direction::Downlink,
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
                                (!direct).then_some(SocketAddrV4::new(GNB, PORT)),
                            ),
                            rate.map(|rate| rate / threads as f64),
                            stop.clone(),
                            vec![args.far_gen_cpus[thread]],
                        )
                    })
                    .collect()
            },
            || sink.delivered(),
        )
    };
    meter.search(Direction::Downlink, size, run)
}

/// The round trips at a low rate: a UE's program sends through the last
/// tunnel to the reflector, which sends each packet back in the tunnel.
fn round_trips(args: &Args, gnb: &Gnb, far: &Far, size: usize) -> String {
    let tunnel = args.tuns;
    let (uplink_teid, downlink_teid) = (0x4000_0000 + tunnel as u32, gnb.teids[tunnel]);
    let stop = Arc::new(AtomicBool::new(false));
    let reflector_cpu = args.reflect_cpu;
    // Both ends poll their sockets without sleeping, so that the round trip
    // is the path's and not the time a sleeping thread takes to wake.
    let reflector = far.run(move || {
        let fd = socket(libc::AF_INET, false);
        bind(fd.as_raw_fd(), SocketAddrV4::new(PEER, PORT));
        connect(fd.as_raw_fd(), SocketAddrV4::new(GNB, PORT));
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
                // checksums. An IPv4 packet goes without UDP checksum, as
                // the downlink's do.
                let udp = match inner.first() {
                    Some(0x45) if inner.len() >= 28 => {
                        let (source, destination) = inner[12..20].split_at_mut(4);
                        source.swap_with_slice(destination);
                        inner[26..28].copy_from_slice(&[0, 0]);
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
                let reply = g_pdu(downlink_teid, inner);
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

/// The UPF of the TCP stream on the far side: a TUN to which the UE is
/// routed, the server's address, and the fast path of that namespace
/// between the TUN and `n3peer`. What the fast path leaves, as a UPF's
/// slow path: a socket that takes the G-PDUs that came in fragments into
/// the TUN, and a reader of the TUN that sends what is too long for N3 as
/// G-PDUs that Linux fragments.
struct StreamUpf {
    _fast_path: FastPath,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl StreamUpf {
    fn create(args: &Args, far: &Far, downlink_teid: u32) -> Self {
        let (ue, server, mtu) = (args.ue(0), args.server(), args.mtu);
        let mut cpus = args.far_gen_cpus.clone();
        cpus.push(args.far_cpu);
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
            let remote =
                RemoteTunnel::new(SocketAddr::V4(SocketAddrV4::new(GNB, PORT)), downlink_teid);
            fast_path
                .shortcut(
                    index,
                    SocketAddrV4::new(STREAM_UPF, PORT),
                    0x4000_0000,
                    remote,
                    Some(QFI),
                )
                .unwrap();
            let until = Instant::now() + Duration::from_secs(5);
            while SchedClassifier::query_tcx("n3peer", TcAttachType::Ingress)
                .map_or(0, |(_, programs)| programs.len())
                == 0
            {
                assert!(Instant::now() < until, "n3peer did not get decap");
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
            bind(socket.as_raw_fd(), SocketAddrV4::new(STREAM_UPF, PORT));
            connect(socket.as_raw_fd(), SocketAddrV4::new(GNB, PORT));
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
                            let packet = g_pdu(downlink_teid, &buffer[..length as usize]);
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

/// One TCP stream through the first TUN, `direction` the way of its data:
/// the UE's program connects to the server and sends, or receives what the
/// server sends. After a second of start, it runs `--cpu-trial` seconds and
/// gives the goodput, the segments that `n3` carried each way, the sender's
/// retransmissions and the CPUs.
fn stream(args: &Args, gnb: &Gnb, far: &Far, direction: Direction) -> String {
    let server = SocketAddr::new(args.server(), STREAM_PORT);
    let listener = far.run(move || {
        let fd = tcp_socket(domain(server.ip()));
        option(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, &1);
        bind(fd.as_raw_fd(), server);
        // SAFETY: a socket of this process.
        assert_eq!(unsafe { libc::listen(fd.as_raw_fd(), 1) }, 0);
        fd
    });
    let client = tcp_socket(domain(server.ip()));
    bind_device(client.as_raw_fd(), &gnb.names[0]);
    bind(client.as_raw_fd(), SocketAddr::new(args.ue(0), 0));
    connect(client.as_raw_fd(), server);
    // SAFETY: a listening socket of this process; the address is not read.
    let accepted = unsafe {
        let fd = libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        );
        assert!(fd >= 0, "accept: {}", io::Error::last_os_error());
        OwnedFd::from_raw_fd(fd)
    };
    let (sender, receiver, sender_cpu, receiver_cpu) = match direction {
        Direction::Uplink => (client, accepted, args.app_cpus[0], args.far_cpu),
        Direction::Downlink => (accepted, client, args.far_cpu, args.app_cpus[0]),
    };
    let timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 100_000,
    };
    option(
        sender.as_raw_fd(),
        libc::SOL_SOCKET,
        libc::SO_SNDTIMEO,
        &timeout,
    );
    option(
        receiver.as_raw_fd(),
        libc::SOL_SOCKET,
        libc::SO_RCVTIMEO,
        &timeout,
    );
    let (done, received) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
    );
    let reading = {
        let (done, received, fd) = (done.clone(), received.clone(), receiver.as_raw_fd());
        std::thread::spawn(move || {
            pin(&[receiver_cpu]);
            let mut buffer = vec![0u8; 1 << 18];
            while !done.load(Ordering::Relaxed) {
                // SAFETY: the buffer and its length.
                let length = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
                if length > 0 {
                    received.fetch_add(length as u64, Ordering::Relaxed);
                }
            }
        })
    };
    let meter = Meter {
        args,
        gnb,
        far: far.net(),
    };
    let sending = sender.as_raw_fd();
    let run = |seconds: f64| {
        meter.trial(
            direction,
            None,
            seconds,
            |_, stop| {
                vec![std::thread::spawn(move || {
                    pin(&[sender_cpu]);
                    let user = user_time();
                    let buffer = vec![0x5a_u8; 1 << 17];
                    let mut offered = 0;
                    while !stop.load(Ordering::Relaxed) {
                        // SAFETY: the buffer and its length.
                        let sent = unsafe {
                            libc::send(
                                sending,
                                buffer.as_ptr().cast(),
                                buffer.len(),
                                libc::MSG_NOSIGNAL,
                            )
                        };
                        offered += sent.max(0) as u64;
                    }
                    Generated {
                        offered,
                        user: user_time() - user,
                    }
                })]
            },
            || received.load(Ordering::Relaxed),
        )
    };
    run(1.0);
    let n3 = || {
        (
            counter("/sys/class/net/n3/statistics/tx_packets"),
            counter("/sys/class/net/n3/statistics/rx_packets"),
        )
    };
    let before = n3();
    let trial = run(args.cpu_trial);
    let after = n3();
    // SAFETY: tcp_info is plain data, which the call fills.
    let info = unsafe {
        let mut info: libc::tcp_info = std::mem::zeroed();
        let mut length = size_of::<libc::tcp_info>() as libc::socklen_t;
        libc::getsockopt(
            sending,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &mut length,
        );
        info
    };
    done.store(true, Ordering::Relaxed);
    let _ = reading.join();
    let (sent, received) = (after.0 - before.0, after.1 - before.1);
    let (data, acks) = match direction {
        Direction::Uplink => (sent, received),
        Direction::Downlink => (received, sent),
    };
    let per_second = |count: u64| count as f64 / trial.seconds;
    format!(
        "{{\"case\":\"tcp\",\"backend\":\"{:?}\",\"family\":{},\"direction\":\"{direction:?}\",\"mtu\":{},\"seconds\":{:.3},\"gbps\":{:.3},\"data_pps\":{:.0},\"ack_pps\":{:.0},\"mss\":{},\"retransmits\":{},\"near_cpus_busy\":{:.3},\"far_cpus_busy\":{:.3},\"cpus\":{},\"received\":{{{}}},\"fast_path_uplink\":{},\"fast_path_downlink\":{}}}",
        args.backend,
        args.family(),
        args.mtu.unwrap_or(1500),
        trial.seconds,
        per_second(trial.delivered) * 8.0 / 1e9,
        per_second(data),
        per_second(acks),
        info.tcpi_snd_mss,
        info.tcpi_total_retrans,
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
