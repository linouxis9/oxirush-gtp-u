//! A corpus of uplink filters and packets, the same for each run, on which
//! each backend classes as [`Shortcut::target`] does, and one of frames, on
//! which the eBPF programs class as [`Shortcut::target_frame`] does.

use std::net::{Ipv6Addr, SocketAddr};

use crate::RemoteTunnel;
use crate::filter::{Direction, FilterList, PacketFilter};
use crate::shortcut::{Shortcut, Target as To, Tunnel};

/// The remote TEIDs of the tunnels of the short-cuts here.
pub(crate) const TEIDS: [u32; 3] = [0x100, 0x200, 0x300];

/// A short-cut of the three tunnels of [`TEIDS`], whose uplink goes by
/// `uplink`.
pub(crate) fn shortcut(uplink: FilterList<To>) -> Shortcut {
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
pub(crate) fn ipv4(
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
pub(crate) fn ipv6(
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
pub(crate) fn transport(protocol: u8, ports: [u16; 2], spi: u32) -> Vec<u8> {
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
        filter = match numbers.below(12) {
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
            // A component of a frame, which no IP packet has
            10 => filter.c_tag_vid(7),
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

/// The corpus: 80 short-cuts of the three tunnels of [`TEIDS`], each with
/// 60 packets. The first short-cut has 40 filters, `most` of the uplink at
/// most.
pub(crate) fn corpus(most: usize) -> Vec<(Shortcut, Vec<Vec<u8>>)> {
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    let mut lists = Vec::new();
    for list in 0..80 {
        let mut uplink = FilterList::new();
        let filters = if list == 0 { 40 } else { numbers.below(13) };
        for _ in 0..filters {
            let mut filter = filter(&mut numbers);
            if list == 0 {
                let uplink_ones = uplink.entries().iter();
                let counted = uplink_ones
                    .filter(|(f, _): &&(PacketFilter, To)| f.direction().is_uplink())
                    .count();
                if counted == most && filter.direction().is_uplink() {
                    filter = PacketFilter::new(Direction::Downlink);
                }
            }
            uplink.push(filter, target(&mut numbers));
        }
        if numbers.below(10) < 7 {
            uplink = uplink.otherwise(target(&mut numbers));
        }
        let packets = (0..60).map(|_| packet(&mut numbers)).collect();
        lists.push((shortcut(uplink), packets));
    }
    lists
}

/// The MAC addresses of the frames here. The last reads as the first
/// octets of an IPv4 header of Congestion Experienced, which a frame does
/// not have.
#[cfg(feature = "ebpf")]
pub(crate) const MACS: [[u8; 6]; 4] = [
    [2, 0, 0, 0, 0, 1],
    [2, 0, 0, 0, 0, 0xfe],
    [0xff; 6],
    [0x46, 3, 0, 0, 0, 2],
];
#[cfg(feature = "ebpf")]
const VIDS: [u16; 3] = [7, 100, 4095];

/// A filter of [`filter`] with up to two Ethernet components besides.
#[cfg(feature = "ebpf")]
fn frame_filter(numbers: &mut Numbers) -> PacketFilter {
    let mut filter = filter(numbers);
    for _ in 0..numbers.below(3) {
        filter = match numbers.below(7) {
            0 => filter.destination_mac(numbers.pick(&MACS)),
            1 => filter.source_macs([2, 0, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0x7f]),
            2 => filter.c_tag_vid(numbers.pick(&VIDS)),
            3 => filter.s_tag_vid(numbers.pick(&VIDS)),
            4 => filter.c_tag_pcp_dei(Some(numbers.pick(&[0, 2, 7])), None),
            5 => filter.s_tag_pcp_dei(None, Some(true)),
            _ => filter.ethertype(numbers.pick(&[0x0800, 0x86dd, 0x0806])),
        };
    }
    filter
}

/// A frame of every form: with up to five tags of either kind, of an IP
/// packet whose EtherType says its family or another, of ARP or of LLDP.
#[cfg(feature = "ebpf")]
fn frame(numbers: &mut Numbers) -> Vec<u8> {
    let mut frame = [numbers.pick(&MACS), numbers.pick(&MACS)].concat();
    for _ in 0..numbers.pick(&[0, 0, 1, 1, 2, 5]) {
        let tpid: u16 = numbers.pick(&[0x8100, 0x88a8]);
        let control = u16::from(numbers.pick(&[0u8, 5, 0xf])) << 12 | numbers.pick(&VIDS);
        frame.extend(tpid.to_be_bytes());
        frame.extend(control.to_be_bytes());
    }
    let packet = packet(numbers);
    let (ipv4, ipv6) = (0x0800u16, 0x86ddu16);
    let (ethertype, payload) = match numbers.below(6) {
        0 => (0x0806, vec![0; 28]),
        1 => (0x88cc, vec![0; 32]),
        2 if packet[0] >> 4 == 4 => (ipv6, packet),
        2 => (ipv4, packet),
        _ if packet[0] >> 4 == 4 => (ipv4, packet),
        _ => (ipv6, packet),
    };
    frame.extend(ethertype.to_be_bytes());
    frame.extend(payload);
    frame
}

/// The corpus of frames: 80 short-cuts of the three tunnels of [`TEIDS`],
/// with filters of every component of IP and of Ethernet, each with 60
/// frames of every form.
#[cfg(feature = "ebpf")]
pub(crate) fn frame_corpus() -> Vec<(Shortcut, Vec<Vec<u8>>)> {
    let mut numbers = Numbers(0x2545_f491_4f6c_dd1d);
    let mut lists = Vec::new();
    for _ in 0..80 {
        let mut uplink = FilterList::new();
        for _ in 0..numbers.below(13) {
            uplink.push(frame_filter(&mut numbers), target(&mut numbers));
        }
        if numbers.below(10) < 7 {
            uplink = uplink.otherwise(target(&mut numbers));
        }
        let shortcut = shortcut(uplink);
        let frames = (0..60).map(|_| frame(&mut numbers)).collect();
        lists.push((shortcut, frames));
    }
    lists
}
