//! A corpus of uplink filters and packets, the same for each run, on which
//! each backend classes as [`Shortcut::target`] does, and one of frames, on
//! which the eBPF programs class as [`Shortcut::target_frame`] does. Each
//! has the edges where two readers of the headers could part: IPv4
//! options, IPv6 extension headers of every type and of several lengths,
//! more of them than the programs read, transport headers cut short, the
//! protocols whose ports are read, frames of up to five tags and frames
//! cut short. The programs leave to the TUN's reader what
//! [`read_by_the_programs`] and [`frame_read_by_the_programs`] say they do
//! not read.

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
#[cfg(feature = "ebpf")]
pub(crate) fn ipv4(
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    tos: u8,
    fragment: u16,
    transport: &[u8],
) -> Vec<u8> {
    ipv4_with_options(source, destination, protocol, tos, fragment, &[], transport)
}

/// [`ipv4`] with `options`, of a length that is a multiple of four, in
/// its header.
fn ipv4_with_options(
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    tos: u8,
    fragment: u16,
    options: &[u8],
    transport: &[u8],
) -> Vec<u8> {
    let length = (20 + options.len() + transport.len()) as u16;
    let mut packet = vec![0x45 + (options.len() / 4) as u8, tos];
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&fragment.to_be_bytes());
    packet.extend_from_slice(&[64, protocol, 0, 0]);
    packet.extend_from_slice(&source);
    packet.extend_from_slice(&destination);
    packet.extend_from_slice(options);
    packet.extend_from_slice(transport);
    packet
}

/// An IPv6 packet, whose extension headers `extensions` (each a type and
/// its eight octets) come before `transport`, of protocol `protocol`.
#[cfg(feature = "ebpf")]
pub(crate) fn ipv6(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    traffic_class: u8,
    flow_label: u32,
    extensions: &[(u8, [u8; 8])],
    protocol: u8,
    transport: &[u8],
) -> Vec<u8> {
    let extensions: Vec<(u8, Vec<u8>)> = (extensions.iter())
        .map(|(kind, header)| (*kind, header.to_vec()))
        .collect();
    ipv6_with(
        source,
        destination,
        traffic_class,
        flow_label,
        &extensions,
        protocol,
        transport,
    )
}

/// [`ipv6`] with extension headers of any length, each with its length
/// field written.
fn ipv6_with(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    traffic_class: u8,
    flow_label: u32,
    extensions: &[(u8, Vec<u8>)],
    protocol: u8,
    transport: &[u8],
) -> Vec<u8> {
    let mut next = protocol;
    let mut chain = Vec::new();
    for (kind, header) in extensions.iter().rev() {
        let mut header = header.clone();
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
        6 | 17 | 33 | 132 | 136 => [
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
const PROTOCOLS: [u8; 9] = [6, 17, 50, 51, 1, 58, 132, 33, 136];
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
    let mut transport = transport(protocol, ports, numbers.pick(&SPIS));
    // A transport header cut short, without its ports or its SPI.
    if numbers.below(12) == 0 {
        transport.truncate(numbers.below(transport.len()));
    }
    let class = numbers.pick(&CLASSES);
    if numbers.below(2) == 0 {
        let fragment = if numbers.below(10) == 0 { 100 } else { 0 };
        // Options: No Operation, Router Alert (RFC 2113), and as many as
        // the header holds.
        let options: &[u8] = match numbers.below(8) {
            0 => &[1, 1, 1, 0],
            1 => &[148, 4, 0, 0],
            2 => &[1; 40],
            _ => &[],
        };
        return ipv4_with_options(
            numbers.pick(&LOCAL4),
            numbers.pick(&REMOTE4),
            protocol,
            class,
            fragment,
            options,
            &transport,
        );
    }
    // Up to six extension headers, the most that the programs read being
    // four: of every type that RFC 8200 and its registry give one, of 8, 16
    // or 24 octets but a fragment header.
    let mut extensions = Vec::new();
    for _ in 0..numbers.pick(&[0, 0, 1, 2, 4, 5, 6]) {
        extensions.push(match numbers.below(5) {
            // The first fragment, and one after it.
            0 => (44, vec![0, 0, 0, 1, 0, 0, 0, 7]),
            1 => (44, vec![0, 0, 0, 0x81, 0, 0, 0, 7]),
            _ => {
                let kind = numbers.pick(&[0, 43, 60, 135, 139, 140, 253, 254]);
                let length = numbers.pick(&[0u8, 0, 1, 2]);
                let mut header = vec![0; 8 * (usize::from(length) + 1)];
                header[1] = length;
                (kind, header)
            }
        });
    }
    ipv6_with(
        numbers.pick(&LOCAL6).parse().unwrap(),
        numbers.pick(&REMOTE6).parse().unwrap(),
        class,
        numbers.pick(&LABELS),
        &extensions,
        protocol,
        &transport,
    )
}

/// Whether the eBPF programs read the headers of IP packet `packet` that
/// the filters compare, where the packet is linear: its IP header, at most
/// four extension headers of IPv6, and the ports or the SPI of its
/// transport header where its protocol has them. They leave a packet whose
/// headers they do not read to the TUN's reader.
#[cfg(feature = "ebpf")]
pub(crate) fn read_by_the_programs(packet: &[u8]) -> bool {
    let transport = |protocol: u8, header: &[u8]| match protocol {
        6 | 17 | 33 | 132 | 136 | 50 => header.len() >= 4,
        51 => header.len() >= 8,
        _ => true,
    };
    let Some(first) = packet.first() else {
        return false;
    };
    if first >> 4 == 4 {
        let header = usize::from(first & 0x0f) * 4;
        if packet.len() < 20 || header < 20 || packet.len() < header {
            return false;
        }
        let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
        return fragment != 0 || transport(packet[9], &packet[header..]);
    }
    if packet.len() < 40 || first >> 4 != 6 {
        return false;
    }
    let (mut next, mut at) = (packet[6], 40);
    for walked in 0..=4 {
        match next {
            0 | 43 | 60 | 135 | 139 | 140 | 253 | 254 if walked < 4 => {
                let Some(&[following, length]) = packet.get(at..at + 2) else {
                    return false;
                };
                (next, at) = (following, at + (usize::from(length) + 1) * 8);
            }
            44 if walked < 4 => {
                let Some(fragment) = packet.get(at..at + 8) else {
                    return false;
                };
                (next, at) = (fragment[0], at + 8);
                if u16::from_be_bytes([fragment[2], fragment[3]]) >> 3 != 0 {
                    return true;
                }
            }
            0 | 43 | 44 | 60 | 135 | 139 | 140 | 253 | 254 => return false,
            _ => return transport(next, packet.get(at..).unwrap_or_default()),
        }
    }
    false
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
/// packet whose EtherType says its family or another, of ARP or of LLDP;
/// and cut short, below the 34 octets of an Ethernet header and an IPv4
/// header but no shorter than the Ethernet header, as Linux sends a frame.
#[cfg(feature = "ebpf")]
fn frame(numbers: &mut Numbers) -> Vec<u8> {
    let mut frame = [numbers.pick(&MACS), numbers.pick(&MACS)].concat();
    for _ in 0..numbers.pick(&[0, 0, 1, 1, 2, 3, 4, 5]) {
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
    if numbers.below(10) == 0 {
        frame.truncate(14 + numbers.below(20));
    }
    frame
}

/// Whether the eBPF programs read the headers of frame `frame` that the
/// filters compare, where the frame is linear: its header, its tags up to
/// the [`TAGS`](crate::filter::matcher::TAGS) that they read, its EtherType
/// where it has one there, and the headers of the IP packet of an
/// EtherType of IP, as [`read_by_the_programs`] says. They leave a frame
/// shorter than 34 octets to the TAP's reader before they read it.
#[cfg(feature = "ebpf")]
pub(crate) fn frame_read_by_the_programs(frame: &[u8]) -> bool {
    use crate::filter::matcher::TAGS;
    if frame.len() < 34 {
        return false;
    }
    let mut at = 12;
    for walked in 0..=TAGS {
        let Some(&[high, low]) = frame.get(at..at + 2) else {
            return false;
        };
        match u16::from_be_bytes([high, low]) {
            0x8100 | 0x88a8 if walked == TAGS => return true,
            0x8100 | 0x88a8 if frame.len() < at + 4 => return false,
            0x8100 | 0x88a8 => at += 4,
            0x0800 | 0x86dd => return read_by_the_programs(&frame[at + 2..]),
            _ => return true,
        }
    }
    false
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
