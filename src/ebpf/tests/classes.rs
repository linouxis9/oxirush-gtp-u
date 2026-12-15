//! The targets that `encap` gives the uplink packets, run on packets of
//! their own (`BPF_PROG_TEST_RUN`), against [`Shortcut::target`].

use std::net::{Ipv6Addr, SocketAddr};

use super::*;
use crate::filter::{Direction, FilterList, PacketFilter};
use crate::shortcut::{Target as To, Tunnel};

/// What `encap` did with a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Done {
    /// A G-PDU to the tunnel of remote TEID `teid`, of QoS flow `qfi`.
    Sent {
        teid: u32,
        qfi: Option<u8>,
    },
    /// Handed to the TUN's reader, as it was.
    Reader,
    Discarded,
}

const TC_ACT_SHOT: u32 = 2;
const TC_ACT_REDIRECT: u32 = 7;

/// The remote TEIDs of the tunnels of the short-cuts here.
const TEIDS: [u32; 3] = [0x100, 0x200, 0x300];

/// Run program `fd` on `frame`, with the mark `mark`: its verdict, the
/// frame that it left, and the mark.
fn run(fd: i32, frame: &[u8], mark: u32) -> (u32, Vec<u8>, u32) {
    // The fields of `test` in union bpf_attr, up to `batch_size`.
    #[repr(C, align(8))]
    struct TestRun {
        prog_fd: u32,
        retval: u32,
        data_size_in: u32,
        data_size_out: u32,
        data_in: u64,
        data_out: u64,
        repeat: u32,
        duration: u32,
        ctx_size_in: u32,
        ctx_size_out: u32,
        ctx_in: u64,
        ctx_out: u64,
        flags: u32,
        cpu: u32,
        batch_size: u32,
        padding: u32,
    }
    const BPF_PROG_TEST_RUN: libc::c_long = 10;
    // `struct __sk_buff` up to `mark`, the one field that is given.
    let context = [0u32, 0, mark];
    let mut context_out = [0u32; 64];
    let mut out = vec![0; frame.len() + 256];
    let mut attr = TestRun {
        prog_fd: fd as u32,
        retval: 0,
        data_size_in: frame.len() as u32,
        data_size_out: out.len() as u32,
        data_in: frame.as_ptr() as u64,
        data_out: out.as_mut_ptr() as u64,
        repeat: 1,
        duration: 0,
        ctx_size_in: size_of_val(&context) as u32,
        ctx_size_out: size_of_val(&context_out) as u32,
        ctx_in: context.as_ptr() as u64,
        ctx_out: context_out.as_mut_ptr() as u64,
        flags: 0,
        cpu: 0,
        batch_size: 0,
        padding: 0,
    };
    // SAFETY: the system call reads `attr` and the buffers that it points
    // to, and writes into `out` and `context_out` no more than their sizes.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_TEST_RUN,
            &raw mut attr,
            size_of::<TestRun>(),
        )
    };
    assert_eq!(result, 0, "test run: {}", io::Error::last_os_error());
    out.truncate(attr.data_size_out as usize);
    (attr.retval, out, context_out[2])
}

/// What `encap` does with IP packet `packet` of TUN `tun`.
fn encap(fast_path: &FastPath, tun: u32, packet: &[u8]) -> Done {
    let fd = {
        let mut ebpf = lock(&fast_path.inner.programs);
        let encap = program(&mut ebpf, "encap").unwrap();
        encap.fd().unwrap().as_fd().as_raw_fd()
    };
    let ethertype: u16 = if packet[0] >> 4 == 6 { 0x86dd } else { 0x0800 };
    let mut frame = vec![0; 12];
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(packet);
    match run(fd, &frame, tun) {
        (TC_ACT_SHOT, ..) => Done::Discarded,
        (TC_ACT_REDIRECT, out, u32::MAX) => {
            assert_eq!(out, frame, "a frame to the reader was changed");
            Done::Reader
        }
        (TC_ACT_REDIRECT, out, _) => {
            // Ethernet, IPv4 and UDP, then the GTP-U header: its flags,
            // its TEID, and with the E flag the container's QFI.
            let gtp = 14 + 20 + 8;
            let teid = u32::from_be_bytes(out[gtp + 4..gtp + 8].try_into().unwrap());
            let qfi = (out[gtp] & 0x04 != 0).then(|| out[gtp + 14] & 0x3f);
            Done::Sent { teid, qfi }
        }
        (verdict, ..) => panic!("encap returned {verdict}"),
    }
}

/// What `encap` is to do with `packet` by `shortcut`: as userspace classes
/// it.
fn expected(shortcut: &Shortcut, packet: &[u8]) -> Done {
    match shortcut.target(packet) {
        To::Tunnel { index, qfi } => Done::Sent {
            teid: TEIDS[index],
            qfi,
        },
        To::Discard => Done::Discarded,
    }
}

/// A fast path in a namespace of this thread's, with a TUN on it.
fn fast_path() -> (FastPath, crate::tun::TunPort, tokio::runtime::Runtime) {
    isolate();
    Netlink::new().unwrap().set_up(1).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let port = {
        let _runtime = runtime.enter();
        let routing = crate::tun::Routing::Upf {
            ue_address: Ipv4Addr::new(10, 45, 0, 2),
        };
        crate::tun::TunPort::create(crate::tun::TunConfig::new("oxc1", routing)).unwrap()
    };
    let fast_path = FastPath::load().unwrap();
    fast_path.add_tun(port.index()).unwrap();
    (fast_path, port, runtime)
}

/// A short-cut of the three tunnels of [`TEIDS`], whose uplink goes by
/// `uplink`.
fn shortcut(uplink: FilterList<To>) -> Shortcut {
    let local: SocketAddr = "127.0.0.1:2152".parse().unwrap();
    let tunnels = (1..).zip(TEIDS).map(|(local_teid, teid)| {
        Tunnel::new(
            local_teid,
            RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), teid),
        )
    });
    Shortcut::new(local, tunnels.collect(), uplink)
}

/// An IPv4 packet from `source` to `destination` of protocol `protocol`,
/// with `transport` after its header.
fn ipv4(
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    tos: u8,
    fragment: u16,
    transport: &[u8],
) -> Vec<u8> {
    let length = (20 + transport.len()) as u16;
    let mut packet = vec![0x45, tos];
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&fragment.to_be_bytes());
    packet.extend_from_slice(&[64, protocol, 0, 0]);
    packet.extend_from_slice(&source);
    packet.extend_from_slice(&destination);
    packet.extend_from_slice(transport);
    packet
}

/// An IPv6 packet, whose extension headers `extensions` (each a type and
/// its eight octets) come before `transport`, of protocol `protocol`.
fn ipv6(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    traffic_class: u8,
    flow_label: u32,
    extensions: &[(u8, [u8; 8])],
    protocol: u8,
    transport: &[u8],
) -> Vec<u8> {
    let mut next = protocol;
    let mut chain = Vec::new();
    for (kind, header) in extensions.iter().rev() {
        let mut header = *header;
        header[0] = next;
        chain.splice(0..0, header);
        next = *kind;
    }
    let length = (chain.len() + transport.len()) as u16;
    let first = 0x6000_0000 | u32::from(traffic_class) << 20 | flow_label;
    let mut packet = first.to_be_bytes().to_vec();
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&[next, 64]);
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());
    packet.extend_from_slice(&chain);
    packet.extend_from_slice(transport);
    packet
}

/// The first octets of a transport header of protocol `protocol`: the
/// ports, or the SPI.
fn transport(protocol: u8, ports: [u16; 2], spi: u32) -> Vec<u8> {
    match protocol {
        50 => [spi.to_be_bytes(), [0, 0, 0, 1]].concat(),
        51 => [[59, 1, 0, 0], spi.to_be_bytes(), [0, 0, 0, 1]].concat(),
        6 | 17 | 132 => [
            &ports[0].to_be_bytes()[..],
            &ports[1].to_be_bytes(),
            &[0; 4],
        ]
        .concat(),
        _ => vec![8, 0, 0, 0, 0, 0, 0, 0],
    }
}

/// Each component classes, in the order of the filters, and a packet that
/// none matches goes as the list says, or is discarded and counted; a
/// filter of the downlink alone is never evaluated; a packet whose headers
/// `encap` does not read far enough goes to the TUN's reader.
#[test]
#[ignore = "needs root"]
fn encap_classes_each_packet_by_the_first_filter_that_it_matches() {
    crate::bounded(|| {
        let (fast_path, port, _runtime) = fast_path();
        let tun = port.index();
        let sip = PacketFilter::new(Direction::Uplink)
            .protocol(17)
            .remote_ports(5060, 5061);
        let uplink = FilterList::new()
            // A filter of the downlink alone, which would take everything.
            .with(PacketFilter::new(Direction::Downlink), To::Discard)
            .with(
                sip,
                To::Tunnel {
                    index: 1,
                    qfi: Some(5),
                },
            )
            .with(
                PacketFilter::new(Direction::Bidirectional).traffic_class(0xb8, 0xfc),
                To::Tunnel {
                    index: 2,
                    qfi: Some(1),
                },
            )
            .with(
                PacketFilter::new(Direction::Uplink)
                    .remote_ipv6("2001:db8:ff::".parse().unwrap(), 48)
                    .flow_label(0x12345),
                To::Tunnel {
                    index: 2,
                    qfi: None,
                },
            )
            .with(
                PacketFilter::new(Direction::Uplink).security_parameter_index(0x200),
                To::Discard,
            )
            .otherwise(To::Tunnel {
                index: 0,
                qfi: Some(9),
            });
        fast_path.shortcut(tun, &shortcut(uplink)).unwrap();
        let (ue, server) = ([10, 45, 0, 2], [192, 0, 2, 1]);
        let udp = |port, tos| ipv4(ue, server, 17, tos, 0, &transport(17, [40000, port], 0));
        let sent = |teid, qfi| Done::Sent { teid, qfi };
        assert_eq!(encap(&fast_path, tun, &udp(5060, 0)), sent(0x200, Some(5)));
        assert_eq!(
            encap(&fast_path, tun, &udp(5061, 0xb8)),
            sent(0x200, Some(5))
        );
        assert_eq!(
            encap(&fast_path, tun, &udp(5062, 0xb8)),
            sent(0x300, Some(1))
        );
        assert_eq!(
            encap(&fast_path, tun, &udp(5062, 0xbb)),
            sent(0x300, Some(1))
        );
        assert_eq!(encap(&fast_path, tun, &udp(53, 0)), sent(0x100, Some(9)));
        // A fragment after the first has no ports.
        let fragment = ipv4(ue, server, 17, 0, 100, &transport(17, [40000, 5060], 0));
        assert_eq!(encap(&fast_path, tun, &fragment), sent(0x100, Some(9)));
        let (ue6, server6) = (
            "2001:db8:1::2".parse().unwrap(),
            "2001:db8:ff:1::1".parse().unwrap(),
        );
        let labelled = |label, extensions: &[(u8, [u8; 8])]| {
            ipv6(
                ue6,
                server6,
                0,
                label,
                extensions,
                6,
                &transport(6, [40000, 443], 0),
            )
        };
        assert_eq!(
            encap(&fast_path, tun, &labelled(0x12345, &[])),
            sent(0x300, None)
        );
        assert_eq!(
            encap(&fast_path, tun, &labelled(0x12346, &[])),
            sent(0x100, Some(9))
        );
        // The ports of UDP after a hop-by-hop and a destination options
        // header.
        let options = [(0, [0; 8]), (60, [0; 8])];
        let sip6 = ipv6(
            ue6,
            server6,
            0,
            0,
            &options,
            17,
            &transport(17, [40000, 5060], 0),
        );
        assert_eq!(encap(&fast_path, tun, &sip6), sent(0x200, Some(5)));
        let esp = ipv4(ue, server, 50, 0, 0, &transport(50, [0, 0], 0x200));
        assert_eq!(encap(&fast_path, tun, &esp), Done::Discarded);
        assert_eq!(fast_path.stats().uplink_discards, 1);
        let ah = ipv4(ue, server, 51, 0, 0, &transport(51, [0, 0], 0x200));
        assert_eq!(encap(&fast_path, tun, &ah), Done::Discarded);

        // Headers that `encap` does not read: five extension headers, and
        // UDP without its ports.
        let five = [
            (0, [0; 8]),
            (60, [0; 8]),
            (60, [0; 8]),
            (60, [0; 8]),
            (60, [0; 8]),
        ];
        let deep = ipv6(
            ue6,
            server6,
            0,
            0,
            &five,
            17,
            &transport(17, [40000, 5060], 0),
        );
        assert_eq!(encap(&fast_path, tun, &deep), Done::Reader);
        let truncated = ipv4(ue, server, 17, 0, 0, &[0x9c, 0x40]);
        assert_eq!(encap(&fast_path, tun, &truncated), Done::Reader);

        // Without a target of its own, a packet that matches none is
        // discarded.
        let uplink = FilterList::new().with(
            PacketFilter::new(Direction::Uplink).protocol(17),
            To::Tunnel {
                index: 1,
                qfi: None,
            },
        );
        fast_path.shortcut(tun, &shortcut(uplink)).unwrap();
        assert_eq!(encap(&fast_path, tun, &udp(53, 0)), sent(0x200, None));
        assert_eq!(encap(&fast_path, tun, &esp), Done::Discarded);
        assert_eq!(fast_path.stats().uplink_discards, 3);
        // Another TUN's mark finds no state of its own.
        assert_eq!(encap(&fast_path, tun + 1, &udp(53, 0)), Done::Reader);
    });
}

/// A generator of numbers, the same for each run.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }

    fn pick<T: Copy>(&mut self, values: &[T]) -> T {
        values[self.below(values.len())]
    }
}

const LOCAL4: [[u8; 4]; 2] = [[10, 45, 0, 2], [10, 45, 0, 3]];
const REMOTE4: [[u8; 4]; 3] = [[192, 0, 2, 1], [192, 0, 2, 129], [198, 51, 100, 7]];
const LOCAL6: [&str; 2] = ["2001:db8:1::2", "2001:db8:1::3"];
const REMOTE6: [&str; 3] = ["2001:db8:ff::1", "2001:db8:ff:8000::1", "2001:db8:fe::5"];
const PROTOCOLS: [u8; 7] = [6, 17, 50, 51, 1, 58, 132];
const PORTS: [u16; 5] = [80, 443, 5060, 5061, 40000];
const CLASSES: [u8; 4] = [0x00, 0xb8, 0x2c, 0xb9];
const LABELS: [u32; 3] = [0, 1, 0x12345];
const SPIS: [u32; 2] = [0x100, 0x200];

fn filter(numbers: &mut Numbers) -> PacketFilter {
    let directions = [
        Direction::PreRelease7,
        Direction::Downlink,
        Direction::Uplink,
        Direction::Bidirectional,
    ];
    let mut filter = PacketFilter::new(numbers.pick(&directions));
    for _ in 0..numbers.below(4) {
        let port = |numbers: &mut Numbers| {
            let low = numbers.pick(&PORTS);
            (
                low,
                if numbers.below(2) == 0 {
                    low
                } else {
                    low + 100
                },
            )
        };
        filter = match numbers.below(11) {
            0 => filter.local_ipv4(
                numbers.pick(&LOCAL4).into(),
                numbers.pick(&[[255; 4], [255, 255, 255, 0]]).into(),
            ),
            1 => filter.remote_ipv4(
                numbers.pick(&REMOTE4).into(),
                numbers
                    .pick(&[[255; 4], [255, 255, 255, 128], [255, 255, 255, 0]])
                    .into(),
            ),
            2 => filter.local_ipv6(
                numbers.pick(&LOCAL6).parse().unwrap(),
                numbers.pick(&[128, 64]),
            ),
            3 => filter.remote_ipv6(
                numbers.pick(&REMOTE6).parse().unwrap(),
                numbers.pick(&[128, 48, 33]),
            ),
            4 => filter.protocol(numbers.pick(&PROTOCOLS)),
            5 => {
                let (low, high) = port(numbers);
                filter.local_ports(low, high)
            }
            6 => {
                let (low, high) = port(numbers);
                filter.remote_ports(low, high)
            }
            7 => filter.security_parameter_index(numbers.pick(&SPIS)),
            8 => filter.traffic_class(numbers.pick(&CLASSES), numbers.pick(&[0xfc, 0xff, 0x03])),
            9 => filter.flow_label(numbers.pick(&LABELS)),
            _ => filter.remote_ipv6_mask(
                numbers.pick(&REMOTE6).parse().unwrap(),
                "ffff:ffff:ff00::".parse().unwrap(),
            ),
        };
    }
    filter
}

fn target(numbers: &mut Numbers) -> To {
    if numbers.below(10) == 0 {
        return To::Discard;
    }
    let qfi = (numbers.below(3) != 0).then(|| numbers.below(9) as u8 + 1);
    To::Tunnel {
        index: numbers.below(TEIDS.len()),
        qfi,
    }
}

fn packet(numbers: &mut Numbers) -> Vec<u8> {
    let protocol = numbers.pick(&PROTOCOLS);
    let ports = [numbers.pick(&PORTS), numbers.pick(&PORTS)];
    let transport = transport(protocol, ports, numbers.pick(&SPIS));
    let class = numbers.pick(&CLASSES);
    if numbers.below(2) == 0 {
        let fragment = if numbers.below(10) == 0 { 100 } else { 0 };
        return ipv4(
            numbers.pick(&LOCAL4),
            numbers.pick(&REMOTE4),
            protocol,
            class,
            fragment,
            &transport,
        );
    }
    let mut extensions = Vec::new();
    for _ in 0..numbers.pick(&[0, 0, 1, 2, 4]) {
        extensions.push(match numbers.below(4) {
            0 => (0, [0; 8]),
            1 => (60, [0; 8]),
            // The first fragment, and one after it.
            2 => (44, [0, 0, 0, 1, 0, 0, 0, 7]),
            _ => (44, [0, 0, 0, 0x81, 0, 0, 0, 7]),
        });
    }
    ipv6(
        numbers.pick(&LOCAL6).parse().unwrap(),
        numbers.pick(&REMOTE6).parse().unwrap(),
        class,
        numbers.pick(&LABELS),
        &extensions,
        protocol,
        &transport,
    )
}

/// On lists and packets of every component, both families and every
/// direction, `encap` gives each packet the target that userspace gives
/// it, up to 32 filters of the uplink.
#[test]
#[ignore = "needs root"]
fn encap_classes_as_userspace_does() {
    crate::bounded(|| {
        let (fast_path, port, _runtime) = fast_path();
        let tun = port.index();
        let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
        for list in 0..80 {
            let mut uplink = FilterList::new();
            let filters = if list == 0 { 40 } else { numbers.below(13) };
            for _ in 0..filters {
                let mut filter = filter(&mut numbers);
                // The longest list: 32 filters of the uplink.
                if list == 0 {
                    let uplink_ones = uplink.entries().iter();
                    let counted = uplink_ones
                        .filter(|(f, _): &&(PacketFilter, To)| f.direction().is_uplink())
                        .count();
                    if counted == FILTERS && filter.direction().is_uplink() {
                        filter = PacketFilter::new(Direction::Downlink);
                    }
                }
                uplink.push(filter, target(&mut numbers));
            }
            if numbers.below(10) < 7 {
                uplink = uplink.otherwise(target(&mut numbers));
            }
            let shortcut = shortcut(uplink);
            fast_path.shortcut(tun, &shortcut).unwrap();
            for _ in 0..60 {
                let packet = packet(&mut numbers);
                assert_eq!(
                    encap(&fast_path, tun, &packet),
                    expected(&shortcut, &packet),
                    "list {list}: {:?}, packet {packet:02x?}",
                    shortcut.uplink
                );
            }
        }
    });
}

/// More than 11 tunnels, or more than 32 filters of the uplink, are left
/// to userspace; filters of the downlink alone do not count.
#[test]
#[ignore = "needs root"]
fn a_short_cut_beyond_the_programs_limits_is_unsupported() {
    crate::bounded(|| {
        let (fast_path, port, _runtime) = fast_path();
        let tun = port.index();
        let local: SocketAddr = "127.0.0.1:2152".parse().unwrap();
        let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 1);
        let otherwise = FilterList::new().otherwise(To::Tunnel {
            index: 0,
            qfi: None,
        });
        let tunnels = |count| (1..=count).map(|teid| Tunnel::new(teid, remote)).collect();
        let error = fast_path
            .shortcut(tun, &Shortcut::new(local, tunnels(12), otherwise.clone()))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        fast_path
            .shortcut(tun, &Shortcut::new(local, tunnels(11), otherwise))
            .unwrap();
        let filters = |direction, count| {
            let mut list = FilterList::new();
            for port in 0..count {
                list.push(
                    PacketFilter::new(direction).remote_ports(port, port),
                    To::Discard,
                );
            }
            list
        };
        let mut uplink = filters(Direction::Uplink, 32);
        for (filter, target) in filters(Direction::Downlink, 8).entries() {
            uplink.push(*filter, *target);
        }
        fast_path
            .shortcut(tun, &Shortcut::new(local, tunnels(1), uplink.clone()))
            .unwrap();
        uplink.push(PacketFilter::new(Direction::Bidirectional), To::Discard);
        let error = fast_path
            .shortcut(tun, &Shortcut::new(local, tunnels(1), uplink))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        // The TUN that it was for went back to userspace.
        assert!(
            !lock(&lock(&fast_path.inner.state).shortcuts)
                .tuns
                .contains_key(&tun)
        );
    });
}
