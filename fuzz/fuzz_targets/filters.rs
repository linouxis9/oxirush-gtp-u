//! Whatever the filters and the packet, `FilterList::uplink` and
//! `uplink_frame` do not panic, and a list without an Ethernet component
//! classes an IP packet in an untagged frame of its EtherType as it
//! classes the packet alone.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};

/// A filter read from `data` at `at`, of the components of IP and, where
/// `ethernet`, of Ethernet; `None` where `data` ends first.
fn filter(data: &[u8], at: &mut usize, ethernet: bool) -> Option<PacketFilter> {
    let mut take = |n: usize| -> Option<&[u8]> {
        let slice = data.get(*at..*at + n)?;
        *at += n;
        Some(slice)
    };
    let head = take(2)?;
    let mut filter = PacketFilter::new(Direction::from_bits(head[0]));
    for _ in 0..(head[1] % 5) {
        let kind = take(1)?[0] % if ethernet { 19 } else { 12 };
        let v = take(16)?;
        let a4 = [v[0], v[1], v[2], v[3]];
        let m4 = [v[4], v[5], v[6], v[7]];
        let a6: [u8; 16] = v.try_into().ok()?;
        let p = u16::from_be_bytes([v[0], v[1]]);
        let q = u16::from_be_bytes([v[2], v[3]]);
        let mac = [v[0], v[1], v[2], v[3], v[4], v[5]];
        let mac2 = [v[6], v[7], v[8], v[9], v[10], v[11]];
        let pcp = (v[0] & 1 == 0).then_some(v[1]);
        let dei = (v[2] & 1 == 0).then_some(v[3] & 1 == 1);
        filter = match kind {
            0 => filter.local_ipv4(a4.into(), m4.into()),
            1 => filter.remote_ipv4(a4.into(), m4.into()),
            2 => filter.local_ipv6(a6.into(), v[0]),
            3 => filter.remote_ipv6(a6.into(), v[1]),
            4 => filter.remote_ipv6_mask(a6.into(), a6.into()),
            5 => filter.protocol(v[0]),
            6 => filter.local_ports(p.min(q), p.max(q)),
            7 => filter.remote_ports(p.min(q), p.max(q)),
            8 => filter.security_parameter_index(u32::from_be_bytes(a4)),
            9 => filter.traffic_class(v[0], v[1]),
            10 => filter.flow_label(u32::from_be_bytes(a4)),
            11 => filter,
            12 => filter.destination_macs(mac, mac2),
            13 => filter.source_macs(mac, mac2),
            14 => filter.c_tag_vid(p),
            15 => filter.s_tag_vid(p),
            16 => filter.c_tag_pcp_dei(pcp, dei),
            17 => filter.s_tag_pcp_dei(pcp, dei),
            _ => filter.ethertype(p),
        };
    }
    Some(filter)
}

fuzz_target!(|data: &[u8]| {
    // The number of filters, whether they have Ethernet components, and
    // whether the list has a target of a packet that matches none.
    let Some((&count, rest)) = data.split_first() else {
        return;
    };
    let ethernet = count & 0x80 != 0;
    let mut at = 0;
    let mut list = FilterList::new();
    for target in 0..(count & 7) {
        let Some(filter) = filter(rest, &mut at, ethernet) else {
            return;
        };
        list.push(filter, target);
    }
    if count & 0x40 != 0 {
        list = list.otherwise(99);
    }
    let packet = &rest[at.min(rest.len())..];
    let as_packet = list.uplink(packet).copied();
    let _ = list.uplink_frame(packet);
    if !ethernet {
        let ipv6 = packet.first().is_some_and(|octet| octet >> 4 == 6);
        let ethertype: u16 = if ipv6 { 0x86dd } else { 0x0800 };
        let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(packet);
        let as_frame = list.uplink_frame(&frame).copied();
        assert_eq!(as_frame, as_packet, "{list:?} {packet:02x?}");
    }
});
