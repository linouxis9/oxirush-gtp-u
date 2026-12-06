//! What an ICMPv6 message encodes to decodes to the same message, and so
//! does what decodes; a tree gives the message back.

use std::net::Ipv6Addr;

use oxirush_gtp_u::icmp::{
    EchoMessage, Icmpv6, Icmpv6Message, NdOption, NeighborAdvertisement, NeighborSolicitation,
    Preference, PrefixInformation, RouteInformation, RouterAdvertisement, RouterSolicitation,
};
use oxirush_gtp_u::ip;
use proptest::collection::vec;
use proptest::option::of;
use proptest::prelude::*;

fn address() -> impl Strategy<Value = Ipv6Addr> {
    any::<[u8; 16]>().prop_map(Ipv6Addr::from)
}

/// The content of an option: a multiple of 8 octets less 2.
fn content() -> impl Strategy<Value = Vec<u8>> {
    (1usize..4).prop_flat_map(|units| vec(any::<u8>(), units * 8 - 2))
}

/// Options of the types that no message has a member for.
fn others() -> impl Strategy<Value = Vec<NdOption>> {
    let kind = prop_oneof![Just(4u8), 6u8..24, 25u8..=255];
    vec(
        (kind, content()).prop_map(|(kind, content)| NdOption::new(kind, &content)),
        0..3,
    )
}

fn preference() -> impl Strategy<Value = Preference> {
    prop_oneof![
        Just(Preference::High),
        Just(Preference::Medium),
        Just(Preference::Low),
        Just(Preference::Reserved),
    ]
}

fn prefix() -> impl Strategy<Value = PrefixInformation> {
    (
        address(),
        any::<u8>(),
        any::<(bool, bool, bool, bool)>(),
        (0..16u8, any::<u32>()),
        any::<(u32, u32)>(),
    )
        .prop_map(
            |(prefix, length, (on_link, autonomous, router, pd), reserved, (valid, preferred))| {
                let mut information = PrefixInformation::new(prefix, length);
                (information.on_link, information.autonomous) = (on_link, autonomous);
                (information.router_address, information.dhcpv6_pd_preferred) = (router, pd);
                (information.reserved1, information.reserved2) = reserved;
                (information.valid_lifetime, information.preferred_lifetime) = (valid, preferred);
                information
            },
        )
}

fn route() -> impl Strategy<Value = RouteInformation> {
    (address(), any::<u8>(), preference(), any::<u32>()).prop_map(
        |(prefix, length, preference, lifetime)| {
            let mut route = RouteInformation::new(prefix, length);
            (route.preference, route.route_lifetime) = (preference, lifetime);
            route
        },
    )
}

fn advertisement() -> impl Strategy<Value = Icmpv6Message> {
    (
        (
            any::<u8>(),
            any::<(bool, bool)>(),
            preference(),
            any::<u16>(),
        ),
        any::<(u32, u32)>(),
        (of(content()), of(any::<u32>())),
        (vec(prefix(), 0..3), vec(route(), 0..3), others()),
    )
        .prop_map(
            |((hops, (managed, other), preference, lifetime), timers, options, lists)| {
                let mut advertisement = RouterAdvertisement::default();
                advertisement.cur_hop_limit = hops;
                (advertisement.managed, advertisement.other_configuration) = (managed, other);
                (advertisement.preference, advertisement.router_lifetime) = (preference, lifetime);
                (advertisement.reachable_time, advertisement.retrans_timer) = timers;
                (advertisement.source_link_layer_address, advertisement.mtu) = options;
                let (prefixes, routes, others) = lists;
                (advertisement.prefixes, advertisement.routes) = (prefixes, routes);
                advertisement.other_options = others;
                advertisement.into()
            },
        )
}

fn message() -> impl Strategy<Value = Icmpv6Message> {
    let echo = (any::<u16>(), any::<u16>(), vec(any::<u8>(), 0..64))
        .prop_map(|(identifier, sequence, data)| EchoMessage::new(identifier, sequence, &data));
    let neighbor = || (address(), of(content()), others());
    prop_oneof![
        echo.clone().prop_map(Icmpv6Message::EchoRequest),
        echo.prop_map(Icmpv6Message::EchoReply),
        (of(content()), others()).prop_map(|(link_layer, others)| {
            let mut solicitation = RouterSolicitation::default();
            solicitation.source_link_layer_address = link_layer;
            solicitation.other_options = others;
            solicitation.into()
        }),
        advertisement(),
        neighbor().prop_map(|(target, link_layer, others)| {
            let mut solicitation = NeighborSolicitation::new(target);
            solicitation.source_link_layer_address = link_layer;
            solicitation.other_options = others;
            solicitation.into()
        }),
        (neighbor(), any::<(bool, bool, bool)>()).prop_map(
            |((target, link_layer, others), flags)| {
                let mut advertisement = NeighborAdvertisement::new(target);
                (advertisement.router, advertisement.solicited) = (flags.0, flags.1);
                advertisement.override_flag = flags.2;
                advertisement.target_link_layer_address = link_layer;
                advertisement.other_options = others;
                advertisement.into()
            }
        ),
        (any::<u8>(), any::<u8>(), vec(any::<u8>(), 0..32))
            .prop_filter("a type and a code of no variant", |(kind, code, _)| {
                *code != 0 || !matches!(kind, 128 | 129 | 133..=136)
            })
            .prop_map(|(kind, code, body)| Icmpv6Message::Other { kind, code, body }),
    ]
}

fn icmpv6() -> impl Strategy<Value = Icmpv6> {
    (
        address(),
        address(),
        message(),
        any::<(u8, u8)>(),
        0u32..1 << 20,
    )
        .prop_map(
            |(source, destination, message, (hop_limit, traffic_class), flow_label)| {
                let mut icmpv6 = Icmpv6::new(source, destination, message);
                (icmpv6.hop_limit, icmpv6.traffic_class) = (hop_limit, traffic_class);
                icmpv6.flow_label = flow_label;
                icmpv6
            },
        )
}

/// An IPv6 packet of an ICMPv6 message of a type of a variant, whose
/// checksum is valid and whose body is anything: options that are cut, of
/// no length or of any type.
fn plausible_packet() -> impl Strategy<Value = Vec<u8>> {
    let kind = prop_oneof![Just(128u8), Just(129), 133u8..=136];
    (kind, vec(any::<u8>(), 0..96), vec(0u8..4, 0..8)).prop_map(|(kind, body, lengths)| {
        let mut icmp = vec![kind, 0, 0, 0];
        icmp.extend_from_slice(&body);
        // Small option lengths where options start, so that some fit
        let start = match kind {
            133 => 8,
            134 => 16,
            135 | 136 => 24,
            _ => icmp.len(),
        };
        for (at, length) in (start..icmp.len()).step_by(8).skip(1).zip(lengths) {
            icmp[at - 7] = length;
        }
        let (source, destination) = ([0xfe; 16], [0xff; 16]);
        let mut pseudo = Vec::with_capacity(40);
        pseudo.extend_from_slice(&source);
        pseudo.extend_from_slice(&destination);
        pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
        let sum = ip::checksum(&[&pseudo, &icmp]);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        let mut packet = vec![0x60, 0, 0, 0];
        packet.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
        packet.extend_from_slice(&[58, 255]);
        packet.extend_from_slice(&source);
        packet.extend_from_slice(&destination);
        packet.extend_from_slice(&icmp);
        packet
    })
}

/// What decodes encodes to a packet that decodes to the same message, and,
/// with the feature `tree`, comes back from its tree.
fn round_trips(bytes: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(message) = Icmpv6::decode(bytes) {
        let encoded = message.encode().expect("a decoded message encodes");
        prop_assert!(encoded.len() <= bytes.len());
        prop_assert_eq!(Icmpv6::decode(&encoded), Ok(message.clone()));
        #[cfg(feature = "tree")]
        {
            use oxirush_gtp_u::tree::{self, Tree};
            prop_assert_eq!(tree::from_value::<Icmpv6>(&message.to_tree()), Ok(message));
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn decode_inverts_encode(message in icmpv6()) {
        let bytes = message.encode().unwrap();
        prop_assert_eq!(Icmpv6::decode(&bytes), Ok(message.clone()));
        prop_assert_eq!(message.validate().is_ok(), Icmpv6::decode(&bytes).unwrap().validate().is_ok());
    }

    #[cfg(feature = "tree")]
    #[test]
    fn a_message_comes_back_from_its_tree(message in icmpv6()) {
        use oxirush_gtp_u::tree::{self, Tree};
        let written = message.to_tree();
        prop_assert_eq!(tree::from_value::<Icmpv6>(&written), Ok(message));
        // And from its text, as a file writes it.
        let text = written.to_string();
        let parsed: tree::Value = text.parse().unwrap();
        prop_assert_eq!(tree::from_value::<Icmpv6>(&parsed).map(|message| message.to_tree()), Ok(written));
    }

    #[test]
    fn what_decodes_comes_back(bytes in plausible_packet()) {
        round_trips(&bytes)?;
    }

    #[test]
    fn any_octets_decode_without_a_panic(bytes in vec(any::<u8>(), 0..128)) {
        round_trips(&bytes)?;
        let _ = oxirush_gtp_u::icmp::parse_echo(&bytes);
    }
}
