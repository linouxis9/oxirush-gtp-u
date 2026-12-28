// Packets of sessions, and what has to become of each. Every backend must do the
// same with them.

use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV4};

use super::{Action, Forwarding};
use crate::filter::{Direction, FilterList, PacketFilter};
use crate::{RemoteTunnel, ip};

// The interface indexes of a TUN and of a TAP.
pub(crate) const N6: u32 = 60;
pub(crate) const TAP: u32 = 70;
// The TEID on which the packets of the cases arrive.
pub(crate) const TEID: u32 = 0x11;

pub(crate) fn n3() -> SocketAddr {
    "192.0.2.1:2152".parse().unwrap()
}

pub(crate) fn n9() -> SocketAddr {
    "192.0.2.2:2152".parse().unwrap()
}

// Of an endpoint without sessions.
pub(crate) fn s5() -> SocketAddr {
    "[2001:db8:ffff::1]:2152".parse().unwrap()
}

pub(crate) fn gnb() -> RemoteTunnel {
    RemoteTunnel::new("198.51.100.9:2152".parse().unwrap(), 0x2001)
}

fn anchor() -> RemoteTunnel {
    RemoteTunnel::new("198.51.100.10:2152".parse().unwrap(), 0x3001)
}

fn to_n6() -> Action {
    Action::network_of(N6)
}

fn to_tap() -> Action {
    Action::network_of(TAP)
}

pub(crate) struct Case {
    pub(crate) name: &'static str,
    pub(crate) forwarding: Forwarding,
    pub(crate) arrives: Arrives,
    pub(crate) leaves: Vec<Leaves>,
}

#[derive(Clone, Debug)]
pub(crate) enum Arrives {
    // The datagram for `TEID` at `n3()`, and its outer ECN field.
    Tunnel(Vec<u8>, u8),
    // From the device with this index.
    Network(u32, Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Leaves {
    Tunnel {
        from: SocketAddr,
        to: SocketAddr,
        // The outer Traffic Class.
        class: u8,
        datagram: Vec<u8>,
    },
    Network(u32, Vec<u8>),
    // With the counter of the action, and the packet.
    Program(Option<u16>, Vec<u8>),
    // The task of the endpoint answers it.
    Endpoint,
    Dropped(Why),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    Discarded,
    WrongAddress,
    UnknownAddress,
    Congested,
    Invalid,
}

// A G-PDU. `rest` has the optional fields and the extension headers.
fn message(kind: u8, flags: u8, teid: u32, rest: &[u8], packet: &[u8]) -> Vec<u8> {
    let length = (rest.len() + packet.len()) as u16;
    let mut message = vec![flags, kind];
    message.extend(length.to_be_bytes());
    message.extend(teid.to_be_bytes());
    message.extend(rest);
    message.extend(packet);
    message
}

pub(crate) fn plain(teid: u32, packet: &[u8]) -> Vec<u8> {
    message(0xff, 0x30, teid, &[], packet)
}

// A G-PDU with a PDU Session Container of one word.
pub(crate) fn with_container(teid: u32, kind: u8, octet: u8, packet: &[u8]) -> Vec<u8> {
    let rest = [0, 0, 0, 0x85, 1, kind << 4, octet, 0];
    message(0xff, 0x34, teid, &rest, packet)
}

const UE: [u8; 4] = [10, 45, 0, 2];
const SERVER: [u8; 4] = [203, 0, 113, 1];
// In the network of the classifier's filter.
const EDGE: [u8; 4] = [203, 0, 113, 200];

fn udp(from: [u8; 4], to: [u8; 4]) -> Vec<u8> {
    udp_ports(from, to, (4000, 5000))
}

fn udp_ports(from: [u8; 4], to: [u8; 4], ports: (u16, u16)) -> Vec<u8> {
    let from = SocketAddrV4::new(from.into(), ports.0);
    let to = SocketAddrV4::new(to.into(), ports.1);
    ip::udp(from, to, b"payload").unwrap()
}

fn udp6(from: &str, to: &str) -> Vec<u8> {
    let (from, to): (Ipv6Addr, Ipv6Addr) = (from.parse().unwrap(), to.parse().unwrap());
    let mut packet = vec![0x60, 0, 0, 0, 0, 15, 17, 64];
    packet.extend(from.octets());
    packet.extend(to.octets());
    packet.extend([0x0f, 0xa0, 0x13, 0x88, 0, 15, 0, 0]);
    packet.extend(b"payload");
    // Of the pseudo header without the padding, and of the datagram.
    let words = packet[8..].chunks(2);
    let sum: u32 = words
        .map(|word| u32::from(word[0]) << 8 | u32::from(*word.get(1).unwrap_or(&0)))
        .sum::<u32>()
        + 15
        + 17;
    let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
    packet[46..48].copy_from_slice(&sum.to_be_bytes());
    packet
}

// The packet with this ECN field, and the IPv4 header checksum for it.
fn with_ecn(mut packet: Vec<u8>, ecn: u8) -> Vec<u8> {
    packet[1] |= ecn;
    packet[10..12].fill(0);
    let sum: u32 = (packet[..20].chunks(2))
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum();
    let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet
}

fn sent(from: SocketAddr, to: RemoteTunnel, class: u8, datagram: Vec<u8>) -> Vec<Leaves> {
    vec![Leaves::Tunnel {
        from,
        to: to.address,
        class,
        datagram,
    }]
}

// The session of an anchor, with the UE's addresses and a network behind it.
fn anchor_session() -> Forwarding {
    let addresses: [(IpAddr, u8); 4] = [
        (UE.into(), 32),
        ("2001:db8:45:2::".parse().unwrap(), 64),
        ([10, 99, 0, 0].into(), 24),
        ("2001:db8:99::".parse().unwrap(), 48),
    ];
    Forwarding::new()
        .from_tunnel(n3(), TEID, to_n6().counter(1))
        .with_device(
            N6,
            &addresses,
            Action::tunnel(n3(), gnb()).qfi(9).counter(2).into(),
        )
}

fn relay(action: Action) -> Forwarding {
    relay_by(action.into())
}

fn relay_by(rules: FilterList<Action>) -> Forwarding {
    Forwarding::new().from_tunnel(n3(), TEID, rules)
}

// An uplink classifier: the packets for 203.0.113.128/25 go to N6, those of UDP
// port 5060 to the program, and TCP is discarded.
fn classifier() -> Forwarding {
    let edge = PacketFilter::new(Direction::Bidirectional)
        .remote_ipv4([203, 0, 113, 128].into(), [255, 255, 255, 128].into());
    let sip = PacketFilter::new(Direction::Uplink)
        .protocol(17)
        .remote_ports(5060, 5060);
    let tcp = PacketFilter::new(Direction::Uplink).protocol(6);
    let from_edge = PacketFilter::new(Direction::Bidirectional).remote_ports(53, 53);
    let never = PacketFilter::new(Direction::Uplink);
    let down = Action::tunnel(n3(), gnb());
    Forwarding::new()
        .from_tunnel(
            n3(),
            TEID,
            FilterList::from(Action::tunnel(n9(), anchor()))
                .with(edge, to_n6())
                .with(sip, Action::program().counter(4))
                .with(tcp, Action::discard()),
        )
        .with_device(
            N6,
            &[(UE.into(), 32)],
            FilterList::new()
                .with(never, Action::discard())
                .with(from_edge, down.qfi(5))
                .otherwise(down.qfi(9)),
        )
}

// 5G to 4G: a bearer for each QoS flow, and the downlink filters of a tunnel that
// comes from an anchor.
fn bearers() -> Forwarding {
    let bearer = |teid| Action::tunnel(n9(), RemoteTunnel::new(gnb().address, teid));
    let flow = |qfi| PacketFilter::new(Direction::Downlink).qfis([qfi]);
    let server = PacketFilter::new(Direction::Downlink)
        .remote_ipv4(SERVER.into(), [255; 4].into())
        .local_ports(5000, 5000);
    Forwarding::new().from_tunnel(
        n3(),
        TEID,
        FilterList::new()
            // No G-PDU has this QFI.
            .with(flow(64 + 9), Action::discard())
            .with(flow(5), bearer(0x51).without_container())
            .with(flow(6), bearer(0x61).without_container())
            .with(server, bearer(0x71).without_container()),
    )
}

pub(crate) fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let mut case = |name, forwarding, arrives, leaves| {
        cases.push(Case {
            name,
            forwarding,
            arrives,
            leaves,
        });
    };
    let up = udp(UE, SERVER);
    let down = udp(SERVER, UE);
    let tunnel = |datagram| Arrives::Tunnel(datagram, 0);
    let network = |packet: &[u8]| Arrives::Network(N6, packet.to_vec());
    let to_network = |packet: &[u8]| vec![Leaves::Network(N6, packet.to_vec())];
    let dropped = |why| vec![Leaves::Dropped(why)];

    // The uplink of an anchor.
    let uplink = |packet: &[u8]| tunnel(with_container(TEID, 1, 9, packet));
    case(
        "an uplink packet goes to N6",
        anchor_session(),
        uplink(&up),
        to_network(&up),
    );
    case(
        "a G-PDU of 4G goes to N6",
        anchor_session(),
        tunnel(plain(TEID, &up)),
        to_network(&up),
    );
    let sequence = message(0xff, 0x32, TEID, &[0, 7, 0, 0], &up);
    case(
        "a G-PDU with a sequence number goes to N6",
        anchor_session(),
        tunnel(sequence),
        to_network(&up),
    );
    for (name, source, leaves) in [
        (
            "an interface identifier is the UE's choice",
            "2001:db8:45:2:a::1",
            true,
        ),
        (
            "an IPv6 source of another session",
            "2001:db8:45:3::1",
            false,
        ),
        ("a network behind the UE, IPv6", "2001:db8:99:5::1", true),
    ] {
        let packet = udp6(source, "2001:db8:1::1");
        let leaves = match leaves {
            true => to_network(&packet),
            false => dropped(Why::WrongAddress),
        };
        case(name, anchor_session(), uplink(&packet), leaves);
    }
    let behind = udp([10, 99, 0, 200], SERVER);
    case(
        "a network behind the UE",
        anchor_session(),
        uplink(&behind),
        to_network(&behind),
    );
    for (name, packet) in [
        ("the source of another session", udp([10, 45, 0, 3], SERVER)),
        ("no IP packet", vec![0; 40]),
        ("a cut IPv4 header", up[..19].to_vec()),
    ] {
        case(
            name,
            anchor_session(),
            uplink(&packet),
            dropped(Why::WrongAddress),
        );
    }
    // The endpoint would take it for a G-PDU of any session.
    for (name, packet) in [
        ("a packet for the endpoint of N3", udp(UE, [192, 0, 2, 1])),
        ("a packet for the endpoint of N9", udp(UE, [192, 0, 2, 2])),
        (
            "a packet for an endpoint of IPv6",
            udp6("2001:db8:45:2::1", "2001:db8:ffff::1"),
        ),
    ] {
        case(
            name,
            anchor_session(),
            uplink(&packet),
            dropped(Why::WrongAddress),
        );
    }
    case(
        "an empty G-PDU has nothing for N6",
        anchor_session(),
        tunnel(plain(TEID, &[])),
        dropped(Why::Invalid),
    );
    let mut short = plain(TEID, &up);
    short[3] += 1;
    case(
        "a G-PDU longer than its datagram",
        anchor_session(),
        tunnel(short),
        dropped(Why::Invalid),
    );
    let ect = with_ecn(up.clone(), 0b10);
    case(
        "a congested G-PDU marks its packet",
        anchor_session(),
        Arrives::Tunnel(plain(TEID, &ect), 0b11),
        to_network(&with_ecn(up.clone(), 0b11)),
    );
    case(
        "a congested G-PDU of a packet without ECN",
        anchor_session(),
        Arrives::Tunnel(plain(TEID, &up), 0b11),
        dropped(Why::Congested),
    );
    // Type 0b10_000000: the ends have to understand it, a relay does not.
    let of_the_ends = [0, 0, 0, 0x80, 1, 1, 2, 0];
    case(
        "an unknown extension header for the ends of the tunnel",
        anchor_session(),
        tunnel(message(0xff, 0x34, TEID, &of_the_ends, &up)),
        vec![Leaves::Endpoint],
    );

    // The downlink of an anchor.
    let to_gnb = |octet, packet: &[u8]| with_container(gnb().teid, 0, octet, packet);
    case(
        "a downlink packet gets its QFI",
        anchor_session(),
        network(&down),
        sent(n3(), gnb(), 0, to_gnb(9, &down)),
    );
    for (name, address) in [
        ("the prefix of the UE", "2001:db8:45:2::7"),
        ("a network behind the UE, downlink, IPv6", "2001:db8:99::1"),
    ] {
        let packet = udp6("2001:db8:1::1", address);
        let leaves = sent(n3(), gnb(), 0, to_gnb(9, &packet));
        case(name, anchor_session(), network(&packet), leaves);
    }
    let marked = with_ecn(down.clone(), 0b10);
    case(
        "the outer header has the ECN field of the packet",
        anchor_session(),
        network(&marked),
        sent(n3(), gnb(), 0b10, to_gnb(9, &marked)),
    );
    for (name, packet) in [
        ("an address without a session", udp(SERVER, [10, 45, 0, 9])),
        ("a cut IPv4 header from N6", down[..19].to_vec()),
    ] {
        case(
            name,
            anchor_session(),
            network(&packet),
            dropped(Why::UnknownAddress),
        );
    }
    let downlink =
        |action: Action| Forwarding::new().with_device(N6, &[(UE.into(), 32)], action.into());
    let gnb_way = Action::tunnel(n3(), gnb());
    case(
        "reflective QoS and a DSCP",
        downlink(gnb_way.qfi(9).rqi().dscp(46)),
        network(&down),
        sent(n3(), gnb(), 46 << 2, to_gnb(0x49, &down)),
    );
    case(
        "the downlink of 4G",
        downlink(gnb_way),
        network(&down),
        sent(n3(), gnb(), 0, plain(gnb().teid, &down)),
    );
    case(
        "a session that ends at the program",
        downlink(Action::program().counter(3)),
        network(&down),
        vec![Leaves::Program(Some(3), down.clone())],
    );
    case(
        "a session that discards its downlink",
        downlink(Action::discard()),
        network(&down),
        dropped(Why::Discarded),
    );

    // Tunnel to tunnel.
    let way = Action::tunnel(n9(), anchor());
    let teid = anchor().teid;
    let relayed = |datagram| sent(n9(), anchor(), 0, datagram);
    case(
        "a relay keeps an uplink container",
        relay(way),
        uplink(&up),
        relayed(with_container(teid, 1, 9, &up)),
    );
    case(
        "a relay keeps a downlink container with its RQI",
        relay(way),
        tunnel(with_container(TEID, 0, 0x49, &down)),
        relayed(with_container(teid, 0, 0x49, &down)),
    );
    case(
        "a relay of 4G",
        relay(way),
        tunnel(plain(TEID, &up)),
        relayed(plain(teid, &up)),
    );
    case(
        "a relay copies the outer ECN field, and leaves the packet as it is",
        relay(way.dscp(10)),
        Arrives::Tunnel(plain(TEID, &up), 0b11),
        sent(n9(), anchor(), 10 << 2 | 0b11, plain(teid, &up)),
    );
    case(
        "a relay changes the QFI of an uplink container, which has no RQI",
        relay(way.qfi(63).rqi()),
        uplink(&up),
        relayed(with_container(teid, 1, 63, &up)),
    );
    case(
        "a relay changes the QFI and sets the RQI of a downlink container",
        relay(way.qfi(5).rqi()),
        tunnel(with_container(TEID, 0, 9, &down)),
        relayed(with_container(teid, 0, 0x45, &down)),
    );
    case(
        "a relay changes the QFI and keeps the RQI",
        relay(way.qfi(5)),
        tunnel(with_container(TEID, 0, 0x49, &down)),
        relayed(with_container(teid, 0, 0x45, &down)),
    );
    case(
        "data forwarding from 4G to 5G adds a downlink container",
        relay(way.qfi(5)),
        tunnel(plain(TEID, &up)),
        relayed(with_container(teid, 0, 5, &up)),
    );
    case(
        "a relay removes the container",
        relay(way.without_container()),
        uplink(&up),
        relayed(plain(teid, &up)),
    );
    case(
        "a relay passes any payload on",
        relay(way),
        tunnel(plain(TEID, &[1, 2, 3])),
        relayed(plain(teid, &[1, 2, 3])),
    );
    case(
        "a relay passes an empty G-PDU on",
        relay(way),
        tunnel(plain(TEID, &[])),
        relayed(plain(teid, &[])),
    );
    let numbered = |teid, packet: &[u8]| message(0xff, 0x32, teid, &[0x12, 0x34, 0, 0], packet);
    case(
        "a relay keeps the sequence number",
        relay(way),
        tunnel(numbered(TEID, &up)),
        relayed(numbered(teid, &up)),
    );
    // With a DL Sending Time Stamp (QMP set).
    let stamped = |teid, octet| {
        let rest = [
            0x12, 0x34, 0, 0x85, 3, 0x08, octet, 1, 2, 3, 4, 5, 6, 7, 8, 0,
        ];
        message(0xff, 0x36, teid, &rest, &down)
    };
    case(
        "a relay keeps the other fields of a long container",
        relay(way.qfi(5)),
        tunnel(stamped(TEID, 9)),
        relayed(stamped(teid, 5)),
    );
    // A PDU Session Container and a PDU Set Information Container.
    let of_a_set = |teid, qfi: u8| {
        let rest = [
            0,
            0,
            0,
            0x85,
            1,
            0,
            qfi,
            0x04,
            2,
            0x08,
            qfi << 2 | 1,
            7,
            3,
            4,
            0,
            0,
        ];
        message(0xff, 0x34, teid, &rest, &down)
    };
    case(
        "a relay changes the QFI in both containers",
        relay(way.qfi(5)),
        tunnel(of_a_set(TEID, 9)),
        relayed(of_a_set(teid, 5)),
    );
    // Types 0b00, 0b01 and 0b10, then a container.
    let of_all = [
        0, 0, 0, 0x01, 1, 1, 1, 0x41, 1, 2, 2, 0x81, 1, 3, 3, 0x85, 1, 0x10, 9, 0,
    ];
    let without_local = [0, 0, 0, 0x01, 1, 1, 1, 0x81, 1, 3, 3, 0x85, 1, 0x10, 9, 0];
    case(
        "a relay removes the extension headers of type 01 alone",
        relay(way),
        tunnel(message(0xff, 0x34, TEID, &of_all, &up)),
        relayed(message(0xff, 0x34, teid, &without_local, &up)),
    );
    let of_every_node = [0, 0, 0, 0xc1, 1, 1, 2, 0];
    case(
        "an unknown extension header that a relay has to understand",
        relay(way),
        tunnel(message(0xff, 0x34, TEID, &of_every_node, &up)),
        vec![Leaves::Endpoint],
    );
    let marker = |teid, octet| message(0xfe, 0x34, teid, &[0, 0, 0, 0x85, 1, 0, octet, 0], &[]);
    case(
        "a relay passes an End Marker on",
        relay(way.qfi(5)),
        tunnel(marker(TEID, 9)),
        relayed(marker(teid, 5)),
    );

    // Rules.
    let edge = udp(UE, EDGE);
    case(
        "a classifier sends the packets of a filter to N6",
        classifier(),
        uplink(&edge),
        to_network(&edge),
    );
    case(
        "a classifier sends the others to the anchor",
        classifier(),
        uplink(&up),
        relayed(with_container(teid, 1, 9, &up)),
    );
    let invite = udp_ports(UE, SERVER, (5060, 5060));
    case(
        "a classifier gives the packets of a filter to the program",
        classifier(),
        uplink(&invite),
        vec![Leaves::Program(Some(4), invite.clone())],
    );
    let mut segment = up.clone();
    segment[9] = 6;
    let segment = with_ecn(segment, 0);
    case(
        "a classifier discards the packets of a filter",
        classifier(),
        uplink(&segment),
        dropped(Why::Discarded),
    );
    case(
        "the remote end of a downlink packet is its source",
        classifier(),
        network(&udp_ports(EDGE, UE, (53, 4000))),
        sent(n3(), gnb(), 0, to_gnb(5, &udp_ports(EDGE, UE, (53, 4000)))),
    );
    case(
        "an uplink filter matches no downlink packet",
        classifier(),
        network(&udp_ports(EDGE, UE, (54, 53))),
        sent(n3(), gnb(), 0, to_gnb(9, &udp_ports(EDGE, UE, (54, 53)))),
    );
    for (name, octet, packet, bearer) in [
        ("the first QoS flow", 5, &down, Some(0x51)),
        ("the second QoS flow", 6, &down, Some(0x61)),
        ("a downlink filter in a tunnel", 9, &down, Some(0x71)),
        (
            "a downlink filter does not match the way back",
            9,
            &up,
            None,
        ),
    ] {
        let leaves = match bearer {
            Some(teid) => {
                let to = RemoteTunnel::new(gnb().address, teid);
                sent(n9(), to, 0, plain(teid, packet))
            }
            None => dropped(Why::Discarded),
        };
        let arrives = tunnel(with_container(TEID, 0, octet, packet));
        case(name, bearers(), arrives, leaves);
    }
    case(
        "a filter for QoS flows matches no G-PDU without a QFI",
        bearers(),
        tunnel(plain(TEID, &up)),
        dropped(Why::Discarded),
    );
    let bearer = |teid| Leaves::Tunnel {
        from: n9(),
        to: gnb().address,
        class: 0,
        datagram: message(0xfe, 0x30, teid, &[], &[]),
    };
    let end = tunnel(message(0xfe, 0x30, TEID, &[], &[]));
    case(
        "an End Marker goes to each tunnel of the rules",
        bearers(),
        end.clone(),
        vec![bearer(0x51), bearer(0x61), bearer(0x71)],
    );
    for (name, qfi, teid) in [
        ("an End Marker goes to the tunnel of its QoS flow", 6, 0x61),
        ("an End Marker of a QoS flow without a filter", 9, 0x71),
    ] {
        case(
            name,
            bearers(),
            tunnel(marker(TEID, qfi)),
            vec![bearer(teid)],
        );
    }
    case(
        "an End Marker without a tunnel to go to",
        anchor_session(),
        end.clone(),
        dropped(Why::Discarded),
    );

    // The programs have room for 31.
    for (name, count) in [
        ("the last of 31 filters", 31),
        ("the last of 40 filters", 40),
    ] {
        let filters = (0..count).map(|index| {
            let port = 5001 + index - count;
            let filter = PacketFilter::new(Direction::Bidirectional).remote_ports(port, port);
            (filter, way.qfi(index as u8))
        });
        let rules = filters.fold(FilterList::from(way), |rules, (filter, action)| {
            rules.with(filter, action)
        });
        let leaves = relayed(with_container(teid, 1, count as u8 - 1, &up));
        case(name, relay_by(rules), uplink(&up), leaves);
    }

    // Ethernet.
    let ethernet = Forwarding::new()
        .from_tunnel(n3(), TEID, to_tap())
        .with_device(TAP, &[], gnb_way.qfi(9).into());
    // Of ARP. Such an address could be the start of an IPv4 packet with a congestion
    // mark.
    let frame = |to: u8, from: u8| {
        let mut frame = vec![0x46, 3, 0, 0, 0, to, 0x46, 3, 0, 0, 0, from, 0x08, 0x06];
        frame.resize(60, 0);
        frame
    };
    case(
        "a frame goes to the TAP of its session",
        ethernet.clone(),
        uplink(&frame(1, 2)),
        vec![Leaves::Network(TAP, frame(1, 2))],
    );
    let short = frame(1, 2)[..42].to_vec();
    case(
        "a frame of ARP without padding",
        ethernet.clone(),
        uplink(&short),
        vec![Leaves::Network(TAP, short.clone())],
    );
    case(
        "a congested G-PDU of a frame",
        ethernet.clone(),
        Arrives::Tunnel(plain(TEID, &frame(1, 2)), 0b11),
        vec![Leaves::Network(TAP, frame(1, 2))],
    );
    case(
        "a frame of the TAP",
        ethernet,
        Arrives::Network(TAP, frame(2, 1)),
        sent(n3(), gnb(), 0, to_gnb(9, &frame(2, 1))),
    );
    let printer =
        PacketFilter::new(Direction::Bidirectional).destination_mac([0x46, 3, 0, 0, 0, 1]);
    // An Ethernet frame with an IPv4 packet.
    let frame = |to, from| {
        let mut frame = frame(to, from);
        frame.truncate(12);
        frame.extend([0x08, 0x00]);
        frame.extend(udp(UE, SERVER));
        frame
    };
    // Without a TAP.
    let to_printer = FilterList::from(way.qfi(9)).with(printer, way.qfi(5));
    let between = Forwarding::new()
        .ethernet()
        .from_tunnel(n3(), TEID, to_printer);
    for (name, frame, qfi) in [
        (
            "a classifier reads the addresses of a frame",
            frame(1, 2),
            5,
        ),
        ("a classifier of frames sends the others on", frame(2, 1), 9),
    ] {
        let leaves = relayed(with_container(teid, 1, qfi, &frame));
        case(name, between.clone(), uplink(&frame), leaves);
    }
    let by_address = Forwarding::new().with_device(
        TAP,
        &[],
        FilterList::from(gnb_way.qfi(9)).with(printer, gnb_way.qfi(5)),
    );
    case(
        "the destination address of a bidirectional filter is the remote one",
        by_address.clone(),
        Arrives::Network(TAP, frame(2, 1)),
        sent(n3(), gnb(), 0, to_gnb(5, &frame(2, 1))),
    );
    case(
        "the destination address of a bidirectional filter is not the UE's",
        by_address,
        Arrives::Network(TAP, frame(1, 2)),
        sent(n3(), gnb(), 0, to_gnb(9, &frame(1, 2))),
    );
    let to_program = Forwarding::new().with_device(
        TAP,
        &[],
        FilterList::from(gnb_way.qfi(9)).with(printer, Action::program()),
    );
    case(
        "a classifier gives the frames of a filter to the program",
        to_program,
        Arrives::Network(TAP, frame(2, 1)),
        vec![Leaves::Program(None, frame(2, 1))],
    );
    let one_way = PacketFilter::new(Direction::Downlink).destination_mac([0x46, 3, 0, 0, 0, 1]);
    let to_address = Forwarding::new().with_device(
        TAP,
        &[],
        FilterList::from(gnb_way.qfi(9)).with(one_way, gnb_way.qfi(5)),
    );
    for (name, frame, octet) in [
        (
            "a downlink filter reads the addresses as in the frame",
            frame(1, 2),
            5,
        ),
        ("a downlink filter for another frame", frame(2, 1), 9),
    ] {
        let leaves = sent(n3(), gnb(), 0, to_gnb(octet, &frame));
        case(
            name,
            to_address.clone(),
            Arrives::Network(TAP, frame),
            leaves,
        );
    }
    cases
}
