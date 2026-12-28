// Random packets for the sessions of the shared cases, and for two with many filters. The
// cases say what is right. This test says whether the threads and the programs do the same
// with everything else.

use super::*;
use crate::filter::{Direction, PacketFilter};
use crate::forwarding::Usage;
use crate::forwarding::cases::{TEID, n9, plain};
use crate::ip::checksum;

// Two ports, where a packet of ESP has its SPI.
const SPI: u32 = 5000 << 16 | 5060;

struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % limit
    }

    fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }

    // A source and a destination of `hosts`, among which the first one, the UE, is often.
    fn addresses(&mut self, hosts: &str) -> Vec<u8> {
        let hosts: Vec<&str> = hosts.split(' ').collect();
        let mut address = || {
            let host = hosts[self.below(2) * self.below(hosts.len())];
            match host.parse().unwrap() {
                IpAddr::V4(address) => address.octets().to_vec(),
                IpAddr::V6(address) => address.octets().to_vec(),
            }
        };
        [address(), address()].concat()
    }

    // A segment of `protocol`. All its checksums are right: the programs do not read that of
    // the packet, and towards an IPv6 address a wrong one makes a wrong one of the G-PDU.
    fn segment(&mut self, protocol: u8, addresses: &[u8]) -> Vec<u8> {
        let ports = [53u16, 4000, 5000, 5060, 2152];
        let mut segment = [self.one(&ports), self.one(&ports)]
            .map(u16::to_be_bytes)
            .concat();
        let data = self.below(40);
        let at = match protocol {
            6 => {
                segment.extend([0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0]);
                16
            }
            17 => {
                segment.extend((8 + data as u16).to_be_bytes());
                segment.extend([0, 0]);
                6
            }
            1 | 58 => {
                let kind = self.one(&[0, 3, 8, 128, 129, 133, 134, 135]);
                segment = vec![kind, 0, 0, 0, 0, 1, 0, 1];
                2
            }
            _ => 0,
        };
        segment.extend((0..data).map(|octet| octet as u8));
        if at != 0 && !(protocol == 17 && self.below(8) == 0) {
            let length = (segment.len() as u32).to_be_bytes();
            let pseudo = [addresses, &length, &[0, 0, 0, protocol]].concat();
            let sum = match protocol {
                1 => checksum(&[&segment]),
                _ => checksum(&[&pseudo, &segment]),
            };
            // For UDP, 0 says that there is none.
            let sum = if sum == 0 { 0xffff } else { sum };
            segment[at..at + 2].copy_from_slice(&sum.to_be_bytes());
        }
        segment
    }

    fn ipv4(&mut self) -> Vec<u8> {
        let hosts = "10.45.0.2 10.45.0.3 10.99.0.200 203.0.113.1 203.0.113.200 192.0.2.1";
        let addresses = self.addresses(hosts);
        let protocol = self.one(&[6, 6, 17, 17, 1, 47, 50, 51, 132]);
        let segment = self.segment(protocol, &addresses);
        let options = if self.below(8) == 0 { self.below(4) } else { 0 };
        let mut packet = vec![0x45 + options as u8, self.one(&[0, 0, 1, 2, 3, 0xb8])];
        packet.extend((20 + 4 * options as u16 + segment.len() as u16).to_be_bytes());
        let fragments = [0, 0, 0, 0, 0x4000, 0x2000, 0x0003, 0x2003u16];
        let fragment = self.one(&fragments);
        packet.extend([0, 1]);
        packet.extend(fragment.to_be_bytes());
        packet.extend([64, protocol, 0, 0]);
        packet.extend(addresses);
        packet.extend(vec![1; 4 * options]);
        let sum = checksum(&[&packet]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend(segment);
        packet
    }

    fn ipv6(&mut self) -> Vec<u8> {
        let hosts = "2001:db8:45:2::7 2001:db8:45:3::1 2001:db8:99:5::1 2001:db8:1::1 \
                     2001:db8:ffff::1";
        let addresses = self.addresses(hosts);
        let mut next = self.one(&[6, 6, 17, 17, 50, 51, 58, 59, 132]);
        let mut segment = self.segment(next, &addresses);
        let headers = if self.below(4) == 0 { self.below(7) } else { 0 };
        for _ in 0..headers {
            let kind = self.one(&[0, 43, 44, 60, 135]);
            let header = match kind {
                44 => vec![next, 0, 0, self.one(&[0, 1, 8]), 0, 0, 0, 1],
                _ if self.below(3) == 0 => [&[next, 1, 1, 12][..], &[0; 12]].concat(),
                _ => vec![next, 0, 1, 4, 0, 0, 0, 0],
            };
            segment.splice(..0, header);
            next = kind;
        }
        let mut packet = vec![0x60, self.one(&[0, 0, 0x10, 0x20, 0x30]) | 1, 2, 3];
        packet.extend((segment.len() as u16).to_be_bytes());
        packet.extend([next, 64]);
        packet.extend(addresses);
        packet.extend(segment);
        packet
    }

    fn frame(&mut self) -> Vec<u8> {
        let mut frame = Vec::new();
        for _ in 0..2 {
            frame.extend([0x46, 3, 0, 0, 0, self.below(3) as u8]);
        }
        let tags = if self.below(3) == 0 { self.below(6) } else { 0 };
        for _ in 0..tags {
            frame.extend(self.one(&[[0x81, 0], [0x88, 0xa8], [0x91, 0]]));
            frame.extend([self.one(&[0, 0x20, 0xe0]), self.one(&[5, 6])]);
        }
        let (ethertype, payload) = match self.below(6) {
            0 => ([0x08, 0x06], vec![1; 28 + self.below(30)]),
            1 => ([0x88, 0xb5], vec![0x11; 8 + self.below(80)]),
            2 | 3 => ([0x86, 0xdd], self.ipv6()),
            _ => ([0x08, 0x00], self.ipv4()),
        };
        frame.extend(ethertype);
        frame.extend(payload);
        frame
    }

    // The packet, or a wrong version, header length or length in the IP header at `ip`, or
    // its first octets alone.
    fn damaged(&mut self, mut packet: Vec<u8>, ip: usize) -> Vec<u8> {
        match self.below(12) {
            0 => {
                let at = ip + self.one(&[0, 2, 3, 4, 5]);
                packet[at] = self.one(&[0, 1, 0x44, 0x4f, 0x65, 0xff]);
            }
            1 => packet.truncate(ip.max(1) + self.below(60)),
            _ => {}
        }
        packet
    }

    // Fields without a flag are zeros: the programs leave them as they arrived.
    fn g_pdu(&mut self, packet: &[u8]) -> Vec<u8> {
        let qfi = self.one(&[5, 6, 9, 0x49]);
        let (flags, fields): (u8, &[u8]) = match self.below(10) {
            0 | 1 => return plain(TEID, packet),
            2 => (0x32, &[0x12, 0x34, 0, 0]),
            3 => (0x31, &[0, 0, 7, 0]),
            4 => (0x36, &[1, 2, 0, 0x85, 1, 0x10, qfi, 0]),
            5 => (0x34, &[0, 0, 0, 0x85, 1, self.below(256) as u8, qfi, 0]),
            6 => (0x34, &[0, 0, 0, 0]),
            7 => (0x34, &[0, 0, 0, 0x85, 1, 0, qfi, 0]),
            _ => (0x34, &[0, 0, 0, 0x85, 1, 0x10, qfi, 0]),
        };
        let mut datagram = plain(TEID, &[fields, packet].concat());
        datagram[0] = flags;
        datagram
    }

    // What arrives for the session.
    fn arrives(&mut self, forwarding: &Forwarding) -> Arrives {
        let frames = forwarding.has_frames();
        let packet = match self.below(2) {
            _ if frames => self.frame(),
            0 => self.ipv4(),
            _ => self.ipv6(),
        };
        let packet = self.damaged(packet, if frames { 14 } else { 0 });
        let source = self.below(forwarding.sources.len());
        match forwarding.sources[source].0 {
            Origin::Tunnel { .. } => {
                Arrives::Tunnel(self.g_pdu(&packet), self.one(&[0, 0, 1, 2, 3]))
            }
            Origin::Network { device, .. } => Arrives::Network(device, packet),
        }
    }
}

// Two sessions with a filter of every kind.
fn with_many_filters() -> [Forwarding; 2] {
    let any = || PacketFilter::new(Direction::Bidirectional);
    let to = |local, teid| Action::tunnel(local, RemoteTunnel::new(gnb().address, teid));
    let (up, down) = (to(n9(), 0x3001), to(n3(), 0x2001));
    let from_tunnel = FilterList::new()
        .with(any().protocol(6).remote_ports(5000, 5060), up.qfi(1))
        .with(any().local_ports(53, 53), up.qfi(2))
        .with(any().traffic_class(0xb8, 0xfc), up.qfi(3))
        .with(any().security_parameter_index(SPI), up.qfi(4))
        .with(any().flow_label(0x10203), up.qfi(5).dscp(7))
        .with(any().protocol(58), up.without_container())
        .with(any().qfis([5, 9]).protocol(17), Action::discard())
        .otherwise(up.counter(1));
    let from_network = FilterList::new()
        .with(any().protocol(6), down.qfi(1))
        .with(any().remote_ports(53, 53), down.qfi(2).rqi())
        .with(any().protocol(58), Action::discard())
        .otherwise(down.counter(2));
    let addresses: [(IpAddr, u8); 3] = [
        ([10, 45, 0, 2].into(), 32),
        ("2001:db8:45:2::".parse().unwrap(), 64),
        ("2001:db8:99::".parse().unwrap(), 48),
    ];
    let of_frames = |way: Action| {
        FilterList::new()
            .with(any().c_tag_vid(5), way.qfi(1))
            .with(any().s_tag_vid(5), way.qfi(2))
            .with(any().ethertype(0x0806), way.qfi(3))
            .with(any().source_mac([0x46, 3, 0, 0, 0, 1]), way.qfi(4))
            .with(any().protocol(17).ethertype(0x86dd), way.qfi(5))
            .with(any().local_ports(53, 53), Action::discard())
            .otherwise(way.counter(1))
    };
    let packets = Forwarding::new().from_tunnel(n3(), TEID, from_tunnel);
    let frames = Forwarding::new().from_tunnel(n3(), TEID, of_frames(up));
    [
        packets.with_device(N6, &addresses, from_network),
        frames.with_device(TAP, &[], of_frames(down)),
    ]
}

// What becomes of the random packets of each session, and what it used.
type Outcomes = Vec<(Vec<(Arrives, Vec<Leaves>)>, Usage)>;

fn outcomes(by_programs: bool, ipv6: [bool; 2], seed: u64) -> Outcomes {
    let mut sessions: Vec<Forwarding> = cases().into_iter().map(|case| case.forwarding).collect();
    sessions.dedup();
    sessions.extend(with_many_filters());
    let mut random = Random(seed);
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let mut devices = Devices::new(by_programs, ipv6).await;
        let mut outcomes = Vec::new();
        for session in &sessions {
            let renamed = devices.renamed(session);
            devices.data_path.forward(7, &renamed).unwrap();
            let mut packets = Vec::new();
            // More for the sessions of both directions.
            for _ in 0..if session.sources.len() > 1 { 160 } else { 30 } {
                let arrives = random.arrives(session);
                let before = devices.data_path.stats().forwarding;
                // For IPv4: over IPv6, Linux sends the checksum always.
                let (level, no_check) = (libc::SOL_SOCKET, libc::SO_NO_CHECK);
                option(&devices.peers[0], level, no_check, random.below(2) as i32);
                devices.arrive(&arrives);
                let start = Instant::now();
                let mut leaves = devices.left(&before);
                while leaves.is_empty() && start.elapsed() < Duration::from_millis(50) {
                    std::thread::sleep(Duration::from_micros(100));
                    leaves = devices.left(&before);
                }
                packets.push((arrives, leaves));
            }
            let usage = devices.data_path.end_forward(7).await.unwrap();
            outcomes.push((packets, usage));
        }
        outcomes
    })
}

// To repeat a failure, set `SEED` in its environment to the number that it prints.
#[test]
#[ignore = "needs CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON"]
fn the_threads_and_the_programs_do_the_same_with_random_packets() {
    let seed = match std::env::var("SEED") {
        Ok(seed) => seed.parse().unwrap(),
        Err(_) => std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos() as u64,
    };
    println!("SEED={seed}");
    for ipv6 in VERSIONS {
        let [threads, programs] = [false, true]
            .map(|by_programs| std::thread::spawn(move || outcomes(by_programs, ipv6, seed)));
        let (threads, programs) = (threads.join().unwrap(), programs.join().unwrap());
        for (session, (by_threads, by_programs)) in threads.iter().zip(&programs).enumerate() {
            for ((arrives, threads), (_, programs)) in by_threads.0.iter().zip(&by_programs.0) {
                assert_eq!(
                    threads, programs,
                    "session {session}, {ipv6:?}, SEED={seed}: {arrives:02x?}"
                );
            }
            assert_eq!(
                by_threads.1, by_programs.1,
                "session {session}, SEED={seed}"
            );
        }
    }
}
