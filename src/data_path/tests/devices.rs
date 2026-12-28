// The shared cases of sessions, with network devices of Linux. The peers are in
// another network namespace.

use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use super::*;
use crate::Endpoint;
use crate::filter::FilterList;
use crate::forwarding::cases::{Arrives, Case, Leaves, N6, TAP, Why, cases, n3, n9, s5};
use crate::forwarding::{Action, Forwarding, Origin, Way};
use crate::tun::{Routing, TunConfig, TunPort};

const HERE: &str = "addr add 192.0.2.1/32 dev oxca
    addr add 192.0.2.2/32 dev oxca
    addr add 2001:db8:ffff::1/128 dev lo nodad
    link set oxca up
    route add 198.51.100.0/24 dev oxca";
const THERE: &str = "addr add 198.51.100.9/24 dev oxcb
    addr add 198.51.100.10/24 dev oxcb
    link set oxcb up
    route add 192.0.2.0/24 dev oxcb";

fn option(socket: &impl AsRawFd, level: i32, name: i32, value: i32) {
    let length = size_of::<i32>() as libc::socklen_t;
    let value = (&raw const value).cast();
    // SAFETY: an int and its length.
    let status = unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, value, length) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
}

// A packet socket of one device.
struct Packets(OwnedFd);

impl Packets {
    fn of(device: u32) -> Self {
        // SAFETY: a new descriptor, and an address of plain data that outlives the call.
        unsafe {
            let socket = libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            );
            assert!(socket >= 0, "{}", io::Error::last_os_error());
            let socket = OwnedFd::from_raw_fd(socket);
            let address = Self::address(device, libc::ETH_P_ALL as u16);
            let length = size_of_val(&address) as libc::socklen_t;
            let status = libc::bind(socket.as_raw_fd(), (&raw const address).cast(), length);
            assert_eq!(status, 0, "{}", io::Error::last_os_error());
            Self(socket)
        }
    }

    fn address(device: u32, protocol: u16) -> libc::sockaddr_ll {
        // SAFETY: plain data, for which all zeros is valid.
        let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        address.sll_family = libc::AF_PACKET as u16;
        address.sll_protocol = protocol.to_be();
        address.sll_ifindex = device as i32;
        address
    }

    // As if Linux had routed the packet to the device.
    fn send(&self, device: u32, frames: bool, packet: &[u8]) {
        let protocol = match packet {
            _ if frames => u16::from_be_bytes([packet[12], packet[13]]),
            [first, ..] if first >> 4 == 6 => 0x86dd,
            _ => 0x0800,
        };
        let address = Self::address(device, protocol);
        // SAFETY: the packet and the address outlive the call.
        let sent = unsafe {
            libc::sendto(
                self.0.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                0,
                (&raw const address).cast(),
                size_of_val(&address) as libc::socklen_t,
            )
        };
        assert_eq!(
            sent,
            packet.len() as isize,
            "{}",
            io::Error::last_os_error()
        );
    }

    // The next packet that Linux received from the device.
    fn receive(&self) -> Option<Vec<u8>> {
        loop {
            let mut packet = vec![0; 2048];
            let mut from = Self::address(0, 0);
            let mut length = size_of_val(&from) as libc::socklen_t;
            // SAFETY: the buffer and the address outlive the call.
            let size = unsafe {
                libc::recvfrom(
                    self.0.as_raw_fd(),
                    packet.as_mut_ptr().cast(),
                    packet.len(),
                    0,
                    (&raw mut from).cast(),
                    &raw mut length,
                )
            };
            packet.truncate(usize::try_from(size).ok()?);
            if from.sll_pkttype != libc::PACKET_OUTGOING {
                return Some(packet);
            }
        }
    }
}

// The next datagram of a socket with `IP_RECVTOS`, its TOS octet and its source.
fn datagram(socket: &UdpSocket) -> Option<(Vec<u8>, u8, SocketAddr)> {
    let mut octets = vec![0; 2048];
    let mut control = [0u64; 8];
    let mut part = libc::iovec {
        iov_base: octets.as_mut_ptr().cast(),
        iov_len: octets.len(),
    };
    // SAFETY: plain data, for which all zeros is valid.
    let (mut message, mut from): (libc::msghdr, libc::sockaddr_in) =
        unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    message.msg_name = (&raw mut from).cast();
    message.msg_namelen = size_of_val(&from) as libc::socklen_t;
    message.msg_iov = &raw mut part;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control) as _;
    // SAFETY: the message points to buffers that outlive the call. Linux wrote one
    // control message, of one octet.
    let (size, class) = unsafe {
        let size = libc::recvmsg(socket.as_raw_fd(), &raw mut message, libc::MSG_DONTWAIT);
        if size < 0 {
            return None;
        }
        let first = libc::CMSG_FIRSTHDR(&raw const message);
        (size as usize, *libc::CMSG_DATA(first))
    };
    octets.truncate(size);
    let address = Ipv4Addr::from(u32::from_be(from.sin_addr.s_addr));
    Some((octets, class, (address, u16::from_be(from.sin_port)).into()))
}

struct Devices {
    data_path: DataPath,
    _endpoints: [Endpoint; 3],
    events: channel::Receiver<Event>,
    // The TUN and the TAP, and what Linux receives from them.
    devices: [(TunPort, Packets); 2],
    peers: [UdpSocket; 2],
}

impl Devices {
    async fn new(by_programs: bool) -> Self {
        namespace("link set lo up");
        // SAFETY: gettid has no preconditions.
        let here = unsafe { libc::gettid() };
        let peers = std::thread::spawn(move || {
            namespace(&format!(
                "link add oxcb type veth peer name oxca netns {here}\n{THERE}"
            ));
            // Linux then reads the UDP checksums, as with a network card without
            // offloads.
            let status = std::process::Command::new("ethtool")
                .args(["-K", "oxcb", "rx", "off"])
                .status();
            assert!(status.unwrap().success());
            ["198.51.100.9:2152", "198.51.100.10:2152"].map(|address| {
                let socket = UdpSocket::bind(address).unwrap();
                option(&socket, libc::IPPROTO_IP, libc::IP_RECVTOS, 1);
                socket
            })
        });
        let peers = peers.join().unwrap();
        run_ip(HERE);
        let data_path = DataPath::new().unwrap();
        if by_programs {
            #[cfg(fast_path)]
            data_path.use_fast_path().unwrap();
        }
        let endpoint = async |local| Endpoint::bind(local).await.unwrap().0;
        let endpoints = [
            endpoint(n3()).await,
            endpoint(n9()).await,
            endpoint(s5()).await,
        ];
        for endpoint in &endpoints {
            data_path.add_endpoint(endpoint).unwrap();
        }
        let device = |name, routing| {
            let port = data_path.create_tun(TunConfig::new(name, routing)).unwrap();
            let packets = Packets::of(port.index());
            (port, packets)
        };
        let pools = vec![
            ([10, 45, 0, 0].into(), 16),
            ("2001:db8::".parse().unwrap(), 32),
        ];
        let tun = device("oxcn6", Routing::Network { pools });
        // Linux then sends nothing of its own into the TAP.
        std::fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1").unwrap();
        let tap = device("oxctap", Routing::UeEthernet { vrf: None });
        let devices = [tun, tap];
        Self {
            events: data_path.events(),
            data_path,
            _endpoints: endpoints,
            devices,
            peers,
        }
    }

    // The place of a device of the cases.
    fn place(device: u32) -> usize {
        [N6, TAP].iter().position(|known| *known == device).unwrap()
    }

    // The rules with the devices of this test.
    fn renamed(&self, forwarding: &Forwarding) -> Forwarding {
        let index = |device| self.devices[Self::place(device)].0.index();
        let renamed = |mut action: Action| {
            if let Way::Network { device } = &mut action.way {
                *device = index(*device);
            }
            action
        };
        let mut forwarding = forwarding.clone();
        for (origin, rules) in &mut forwarding.sources {
            if let Origin::Network { device, .. } = origin {
                *device = index(*device);
            }
            let mut list = FilterList::new();
            for (filter, action) in rules.entries() {
                list = list.with(*filter, renamed(*action));
            }
            if let Some(action) = rules.unmatched() {
                list = list.otherwise(renamed(*action));
            }
            *rules = list;
        }
        forwarding
    }

    // The packets that the programs took.
    fn by_programs(&self) -> u64 {
        use super::super::fast_path::{DISCARDED, FORWARDED, LOST, UNKNOWN_ADDRESS, WRONG_ADDRESS};
        let programs = self.data_path.core.programs.get();
        let counters = [FORWARDED, DISCARDED, WRONG_ADDRESS, UNKNOWN_ADDRESS, LOST];
        programs.map_or(0, |programs| {
            counters
                .iter()
                .map(|counter| programs.count(*counter))
                .sum()
        })
    }

    // Everything that has left since the last call.
    fn left(&mut self, before: &ForwardingStats) -> Vec<Leaves> {
        let mut leaves = Vec::new();
        for peer in &self.peers {
            while let Some((datagram, class, from)) = datagram(peer) {
                leaves.push(match datagram[1] {
                    // Supported Extension Headers Notification (TS 29.281 §7.2.3).
                    31 => Leaves::Endpoint,
                    _ => Leaves::Tunnel {
                        from,
                        to: peer.local_addr().unwrap(),
                        class,
                        datagram,
                    },
                });
            }
        }
        for (device, (_, packets)) in [N6, TAP].into_iter().zip(&self.devices) {
            while let Some(packet) = packets.receive() {
                leaves.push(Leaves::Network(device, packet));
            }
        }
        while let Ok(event) = self.events.try_recv() {
            let Event::Packet(packet) = event else {
                panic!("{event:?}");
            };
            leaves.push(Leaves::Program(packet.counter(), packet.payload().to_vec()));
        }
        let now = self.data_path.stats().forwarding;
        for (count, why) in [
            (now.discarded - before.discarded, Why::Discarded),
            (now.wrong_address - before.wrong_address, Why::WrongAddress),
            (
                now.unknown_address - before.unknown_address,
                Why::UnknownAddress,
            ),
            (now.congested - before.congested, Why::Congested),
            (now.invalid - before.invalid, Why::Invalid),
        ] {
            leaves.extend((0..count).map(|_| Leaves::Dropped(why)));
        }
        assert_eq!(now.lost, 0, "{now:?}");
        leaves
    }

    // Whether the programs took a packet of the case. Every way must have the same
    // result.
    fn carry(&mut self, case: &Case) -> bool {
        self.data_path
            .forward(7, &self.renamed(&case.forwarding))
            .unwrap();
        let (before, taken) = (self.data_path.stats().forwarding, self.by_programs());
        match &case.arrives {
            Arrives::Tunnel(datagram, ecn) => {
                let peer = &self.peers[0];
                option(peer, libc::IPPROTO_IP, libc::IP_TOS, (*ecn).into());
                peer.send_to(datagram, n3()).unwrap();
            }
            Arrives::Network(device, packet) => {
                let (port, packets) = &self.devices[Self::place(*device)];
                packets.send(port.index(), *device == TAP, packet);
            }
        }
        let start = Instant::now();
        let mut leaves = self.left(&before);
        while leaves.len() < case.leaves.len() && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_micros(200));
            // The drops of this case are counted from its start.
            leaves.retain(|leaves| !matches!(leaves, Leaves::Dropped(_)));
            leaves.extend(self.left(&before));
        }
        assert_eq!(leaves, case.leaves, "{}: {:02x?}", case.name, case.arrives);
        self.by_programs() > taken
    }
}

// Carries each case, and returns the names of those that the threads carried.
fn left_to_the_threads(by_programs: bool, checksum: bool) -> Vec<&'static str> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut devices = Devices::new(by_programs).await;
        for peer in &devices.peers {
            option(
                peer,
                libc::SOL_SOCKET,
                libc::SO_NO_CHECK,
                i32::from(!checksum),
            );
        }
        let mut left = Vec::new();
        for case in cases() {
            if !devices.carry(&case) {
                left.push(case.name);
            }
        }
        // Nothing left later, or twice.
        devices.data_path.settled().await;
        let stats = devices.data_path.stats().forwarding;
        assert_eq!(devices.left(&stats), []);
        left
    })
}

#[test]
#[ignore = "needs CAP_NET_ADMIN"]
fn the_threads_carry_the_shared_cases() {
    crate::bounded(|| assert_eq!(left_to_the_threads(false, true).len(), cases().len()));
}

// What the programs leave to the threads, for each reason.
#[cfg(fast_path)]
const LEFT: &[&str] = &[
    // Userspace checks and counts them.
    "no IP packet",
    "a cut IPv4 header",
    "a cut IPv4 header from N6",
    "an empty G-PDU has nothing for N6",
    "a G-PDU longer than its datagram",
    "a congested G-PDU of a packet without ECN",
    // Shorter than an IPv4 header.
    "a relay passes any payload on",
    "a relay passes an empty G-PDU on",
    // Other GTP-U headers than those that most G-PDUs have.
    "an unknown extension header for the ends of the tunnel",
    "an unknown extension header that a relay has to understand",
    "a relay keeps the other fields of a long container",
    "a relay changes the QFI in both containers",
    "a relay removes the extension headers of type 01 alone",
    "a relay passes an End Marker on",
    "an End Marker goes to each tunnel of the rules",
    "an End Marker goes to the tunnel of its QoS flow",
    "an End Marker of a QoS flow without a filter",
    "an End Marker without a tunnel to go to",
    // For the program.
    "a session that ends at the program",
    "a classifier gives the packets of a filter to the program",
];

// The programs do not rewrite this header in a datagram with a UDP checksum.
#[cfg(fast_path)]
const LEFT_WITH_A_CHECKSUM: &str = "a relay keeps the sequence number";

#[cfg(fast_path)]
#[test]
#[ignore = "needs CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON"]
fn the_programs_carry_the_shared_cases() {
    use std::collections::BTreeSet;

    crate::bounded(|| {
        let left = |checksum| BTreeSet::from_iter(left_to_the_threads(true, checksum));
        let mut expected = BTreeSet::from_iter(LEFT.iter().copied());
        // The programs do not read filters and Ethernet frames yet.
        for case in cases() {
            let later = (case.forwarding.sources.iter()).any(|(origin, rules)| {
                !rules.entries().is_empty() || matches!(origin, Origin::Network { device: TAP, .. })
            });
            if later {
                expected.insert(case.name);
            }
        }
        assert_eq!(left(false), expected);
        expected.insert(LEFT_WITH_A_CHECKSUM);
        assert_eq!(left(true), expected);
    });
}
