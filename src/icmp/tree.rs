//! The tree of an ICMPv6 message: its fields and its options by the names
//! of RFC 8200, RFC 4443, RFC 4861 and RFC 4191.

use std::net::Ipv6Addr;

use oxirush_utils::tree::{self, ErrorKind, Members, Read, Reading, Refused, Tree, Value};

use super::v6::typed_name;
use super::{
    EchoMessage, Icmpv6, Icmpv6Message, NdOption, NeighborAdvertisement, NeighborSolicitation,
    Preference, PrefixInformation, RouteInformation, RouterAdvertisement, RouterSolicitation,
};

/// The names of the messages that have a variant, in the order of [`Kind`].
const MESSAGES: &[&str] = &[
    "Echo Request",
    "Echo Reply",
    "Router Solicitation",
    "Router Advertisement",
    "Neighbor Solicitation",
    "Neighbor Advertisement",
];

/// The members of every message: its name and the fields of its IPv6
/// header.
macro_rules! members {
    ($($name:literal),*) => {
        &[
            "message",
            "Traffic Class",
            "Flow Label",
            "Hop Limit",
            "Source Address",
            "Destination Address",
            $($name),*
        ]
    };
}
const ECHO: &[&str] = members!("Identifier", "Sequence Number", "Data");
const ROUTER_SOLICITATION: &[&str] = members!("Source Link-Layer Address", "Other Options");
const ROUTER_ADVERTISEMENT: &[&str] = members!(
    "Cur Hop Limit",
    "M",
    "O",
    "Prf",
    "Router Lifetime",
    "Reachable Time",
    "Retrans Timer",
    "Source Link-Layer Address",
    "MTU",
    "Prefix Information",
    "Route Information",
    "Other Options"
);
const NEIGHBOR_SOLICITATION: &[&str] = members!(
    "Target Address",
    "Source Link-Layer Address",
    "Other Options"
);
const NEIGHBOR_ADVERTISEMENT: &[&str] = members!(
    "R",
    "S",
    "O",
    "Target Address",
    "Target Link-Layer Address",
    "Other Options"
);
const OTHER: &[&str] = members!("Code", "octets");
const COMMON: &[&str] = members!();
const PREFIX_INFORMATION: &[&str] = &[
    "Prefix Length",
    "L",
    "A",
    "R",
    "P",
    "Reserved1",
    "Valid Lifetime",
    "Preferred Lifetime",
    "Reserved2",
    "Prefix",
];
const ROUTE_INFORMATION: &[&str] = &["Prefix Length", "Prf", "Route Lifetime", "Prefix"];
const OPTION: &[&str] = &["type", "octets"];
const PREFERENCES: &[&str] = &["High", "Medium", "Low", "Reserved"];

/// The message that the member `message` names.
#[derive(Clone, Copy)]
enum Kind {
    EchoRequest,
    EchoReply,
    RouterSolicitation,
    RouterAdvertisement,
    NeighborSolicitation,
    NeighborAdvertisement,
    /// A message of no variant, by its type.
    Other(u8),
}

/// `{"message": NAME, "Source Address": ..., "Destination Address": ...,
/// FIELD: ..., OPTION: ...}`: the name of the message, or the number of a
/// type that has no variant; the fields of the IPv6 header, the Traffic
/// Class, the Flow Label and the Hop Limit where they are not what
/// [`Icmpv6::new`] writes; then the fields of the message and its options.
///
/// A field of the message is always written, an option where the message
/// has it: the Source or Target Link-Layer Address and the MTU as their
/// values, the Prefix Information and the Route Information options as a
/// list, and the others as `Other Options`, a list of `{"type": N,
/// "octets": HEX}`. A message of no variant has its `Code` where it is not
/// 0, and the octets after its checksum as `octets`.
///
/// Read from a tree, the addresses, the prefixes and their lengths are
/// required; another member that is left out is zero, false, `Medium` or
/// empty.
#[cfg_attr(docsrs, doc(cfg(feature = "tree")))]
impl Tree for Icmpv6 {
    const NAME: &'static str = "ICMPv6 message";

    fn to_tree(&self) -> Value {
        let mut members = Members::new();
        members.put(
            "message",
            match self.message.name() {
                Some(name) => tree::text(name),
                None => tree::unsigned(self.message.kind().into()),
            },
        );
        if self.traffic_class != 0 {
            members.put("Traffic Class", tree::unsigned(self.traffic_class.into()));
        }
        if self.flow_label != 0 {
            members.put("Flow Label", tree::unsigned(self.flow_label.into()));
        }
        if self.hop_limit != self.message.default_hop_limit() {
            members.put("Hop Limit", tree::unsigned(self.hop_limit.into()));
        }
        members.put("Source Address", address(self.source));
        members.put("Destination Address", address(self.destination));
        match &self.message {
            Icmpv6Message::EchoRequest(echo) | Icmpv6Message::EchoReply(echo) => {
                members.put("Identifier", tree::unsigned(echo.identifier.into()));
                members.put("Sequence Number", tree::unsigned(echo.sequence.into()));
                members.put("Data", tree::octets(&echo.payload));
            }
            Icmpv6Message::RouterSolicitation(solicitation) => {
                let link_layer = solicitation.source_link_layer_address.as_deref();
                members.put_optional("Source Link-Layer Address", link_layer.map(tree::octets));
                others(&mut members, &solicitation.other_options);
            }
            Icmpv6Message::RouterAdvertisement(advertisement) => {
                advertisement_tree(&mut members, advertisement)
            }
            Icmpv6Message::NeighborSolicitation(solicitation) => {
                members.put("Target Address", address(solicitation.target));
                let link_layer = solicitation.source_link_layer_address.as_deref();
                members.put_optional("Source Link-Layer Address", link_layer.map(tree::octets));
                others(&mut members, &solicitation.other_options);
            }
            Icmpv6Message::NeighborAdvertisement(advertisement) => {
                members.put("R", Value::Bool(advertisement.router));
                members.put("S", Value::Bool(advertisement.solicited));
                members.put("O", Value::Bool(advertisement.override_flag));
                members.put("Target Address", address(advertisement.target));
                let link_layer = advertisement.target_link_layer_address.as_deref();
                members.put_optional("Target Link-Layer Address", link_layer.map(tree::octets));
                others(&mut members, &advertisement.other_options);
            }
            Icmpv6Message::Other { code, body, .. } => {
                if *code != 0 {
                    members.put("Code", tree::unsigned((*code).into()));
                }
                members.put("octets", tree::octets(body));
            }
        }
        members.finish()
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        // The message first, which says the members that the tree may have.
        let written = (value.as_object()).and_then(|object| tree::member(object, "message"));
        let kind = match written {
            Some((_, written)) => reading.within("message", written, read_kind)?,
            None => {
                let read = reading.members(value, COMMON)?;
                reading.member(&read, "message", read_kind)?
            }
        };
        let names = match kind {
            Kind::EchoRequest | Kind::EchoReply => ECHO,
            Kind::RouterSolicitation => ROUTER_SOLICITATION,
            Kind::RouterAdvertisement => ROUTER_ADVERTISEMENT,
            Kind::NeighborSolicitation => NEIGHBOR_SOLICITATION,
            Kind::NeighborAdvertisement => NEIGHBOR_ADVERTISEMENT,
            Kind::Other(_) => OTHER,
        };
        let read = reading.members(value, names)?;
        let message = match kind {
            Kind::EchoRequest => Icmpv6Message::EchoRequest(read_echo(&read, reading)?),
            Kind::EchoReply => Icmpv6Message::EchoReply(read_echo(&read, reading)?),
            Kind::RouterSolicitation => Icmpv6Message::RouterSolicitation(RouterSolicitation {
                source_link_layer_address: reading.optional(
                    &read,
                    "Source Link-Layer Address",
                    octets,
                )?,
                other_options: read_others(&read, reading)?,
            }),
            Kind::RouterAdvertisement => {
                Icmpv6Message::RouterAdvertisement(read_advertisement(&read, reading)?)
            }
            Kind::NeighborSolicitation => {
                let target = reading.member(&read, "Target Address", read_address)?;
                let mut solicitation = NeighborSolicitation::new(target);
                solicitation.source_link_layer_address =
                    reading.optional(&read, "Source Link-Layer Address", octets)?;
                solicitation.other_options = read_others(&read, reading)?;
                Icmpv6Message::NeighborSolicitation(solicitation)
            }
            Kind::NeighborAdvertisement => {
                let target = reading.member(&read, "Target Address", read_address)?;
                let mut advertisement = NeighborAdvertisement::new(target);
                advertisement.router = flag(&read, reading, "R")?;
                advertisement.solicited = flag(&read, reading, "S")?;
                advertisement.override_flag = flag(&read, reading, "O")?;
                advertisement.target_link_layer_address =
                    reading.optional(&read, "Target Link-Layer Address", octets)?;
                advertisement.other_options = read_others(&read, reading)?;
                Icmpv6Message::NeighborAdvertisement(advertisement)
            }
            Kind::Other(kind) => {
                let code = number(&read, reading, "Code", 255)? as u8;
                if let Some(name) = typed_name(kind, code) {
                    let why =
                        format!("type {kind} of code {code} is the {name}, which goes by its name");
                    return Err(reading.refuse(ErrorKind::Value, why));
                }
                let body = reading.optional(&read, "octets", octets)?;
                Icmpv6Message::Other {
                    kind,
                    code,
                    body: body.unwrap_or_default(),
                }
            }
        };
        let source = reading.member(&read, "Source Address", read_address)?;
        let destination = reading.member(&read, "Destination Address", read_address)?;
        let mut icmpv6 = Icmpv6::new(source, destination, message);
        icmpv6.traffic_class = number(&read, reading, "Traffic Class", 255)? as u8;
        icmpv6.flow_label = number(&read, reading, "Flow Label", 0xf_ffff)? as u32;
        if let Some(hop_limit) = reading.optional(&read, "Hop Limit", |value, reading| {
            reading.unsigned(value, 0, 255)
        })? {
            icmpv6.hop_limit = hop_limit as u8;
        }
        Ok(icmpv6)
    }
}

/// The members of a Router Advertisement.
fn advertisement_tree(members: &mut Members, advertisement: &RouterAdvertisement) {
    let number = |value: u32| tree::unsigned(value.into());
    members.put("Cur Hop Limit", number(advertisement.cur_hop_limit.into()));
    members.put("M", Value::Bool(advertisement.managed));
    members.put("O", Value::Bool(advertisement.other_configuration));
    if advertisement.preference != Preference::Medium {
        members.put("Prf", preference(advertisement.preference));
    }
    members.put(
        "Router Lifetime",
        number(advertisement.router_lifetime.into()),
    );
    members.put("Reachable Time", number(advertisement.reachable_time));
    members.put("Retrans Timer", number(advertisement.retrans_timer));
    let link_layer = advertisement.source_link_layer_address.as_deref();
    members.put_optional("Source Link-Layer Address", link_layer.map(tree::octets));
    members.put_optional("MTU", advertisement.mtu.map(number));
    if !advertisement.prefixes.is_empty() {
        let prefixes = advertisement.prefixes.iter().map(|prefix| {
            let mut members = Members::new();
            members.put("Prefix Length", number(prefix.prefix_length.into()));
            members.put("L", Value::Bool(prefix.on_link));
            members.put("A", Value::Bool(prefix.autonomous));
            // The flags of the later RFCs and the Reserved fields, where
            // they are set.
            if prefix.router_address {
                members.put("R", Value::Bool(true));
            }
            if prefix.dhcpv6_pd_preferred {
                members.put("P", Value::Bool(true));
            }
            if prefix.reserved1 != 0 {
                members.put("Reserved1", number(prefix.reserved1.into()));
            }
            members.put("Valid Lifetime", number(prefix.valid_lifetime));
            members.put("Preferred Lifetime", number(prefix.preferred_lifetime));
            if prefix.reserved2 != 0 {
                members.put("Reserved2", number(prefix.reserved2));
            }
            members.put("Prefix", address(prefix.prefix));
            members.finish()
        });
        members.put("Prefix Information", Value::Array(prefixes.collect()));
    }
    if !advertisement.routes.is_empty() {
        let routes = advertisement.routes.iter().map(|route| {
            let mut members = Members::new();
            members.put("Prefix Length", number(route.prefix_length.into()));
            if route.preference != Preference::Medium {
                members.put("Prf", preference(route.preference));
            }
            members.put("Route Lifetime", number(route.route_lifetime));
            members.put("Prefix", address(route.prefix));
            members.finish()
        });
        members.put("Route Information", Value::Array(routes.collect()));
    }
    others(members, &advertisement.other_options);
}

/// The Router Advertisement of the members `read`.
fn read_advertisement(
    read: &Read<'_>,
    reading: &mut Reading,
) -> Result<RouterAdvertisement, Refused> {
    let mut advertisement = RouterAdvertisement {
        cur_hop_limit: number(read, reading, "Cur Hop Limit", 255)? as u8,
        managed: flag(read, reading, "M")?,
        other_configuration: flag(read, reading, "O")?,
        preference: (reading.optional(read, "Prf", read_preference)?).unwrap_or_default(),
        router_lifetime: number(read, reading, "Router Lifetime", 0xffff)? as u16,
        reachable_time: number(read, reading, "Reachable Time", u32::MAX.into())? as u32,
        retrans_timer: number(read, reading, "Retrans Timer", u32::MAX.into())? as u32,
        ..RouterAdvertisement::default()
    };
    advertisement.source_link_layer_address =
        reading.optional(read, "Source Link-Layer Address", octets)?;
    advertisement.mtu = reading.optional(read, "MTU", |value, reading| {
        Ok(reading.unsigned(value, 0, u32::MAX.into())? as u32)
    })?;
    advertisement.prefixes = (reading.optional(read, "Prefix Information", |value, reading| {
        reading.list(value, read_prefix)
    })?)
    .unwrap_or_default();
    advertisement.routes = (reading.optional(read, "Route Information", |value, reading| {
        reading.list(value, read_route)
    })?)
    .unwrap_or_default();
    advertisement.other_options = read_others(read, reading)?;
    Ok(advertisement)
}

fn read_prefix(value: &Value, reading: &mut Reading) -> Result<PrefixInformation, Refused> {
    let read = reading.members(value, PREFIX_INFORMATION)?;
    let prefix = reading.member(&read, "Prefix", read_address)?;
    let length = reading.member(&read, "Prefix Length", |value, reading| {
        reading.unsigned(value, 0, 255)
    })?;
    let mut information = PrefixInformation::new(prefix, length as u8);
    information.on_link = flag(&read, reading, "L")?;
    information.autonomous = flag(&read, reading, "A")?;
    information.router_address = flag(&read, reading, "R")?;
    information.dhcpv6_pd_preferred = flag(&read, reading, "P")?;
    information.reserved1 = number(&read, reading, "Reserved1", 0x0f)? as u8;
    information.valid_lifetime = number(&read, reading, "Valid Lifetime", u32::MAX.into())? as u32;
    information.preferred_lifetime =
        number(&read, reading, "Preferred Lifetime", u32::MAX.into())? as u32;
    information.reserved2 = number(&read, reading, "Reserved2", u32::MAX.into())? as u32;
    Ok(information)
}

fn read_route(value: &Value, reading: &mut Reading) -> Result<RouteInformation, Refused> {
    let read = reading.members(value, ROUTE_INFORMATION)?;
    let prefix = reading.member(&read, "Prefix", read_address)?;
    let length = reading.member(&read, "Prefix Length", |value, reading| {
        reading.unsigned(value, 0, 255)
    })?;
    let mut route = RouteInformation::new(prefix, length as u8);
    route.preference = (reading.optional(&read, "Prf", read_preference)?).unwrap_or_default();
    route.route_lifetime = number(&read, reading, "Route Lifetime", u32::MAX.into())? as u32;
    Ok(route)
}

fn read_echo(read: &Read<'_>, reading: &mut Reading) -> Result<EchoMessage, Refused> {
    Ok(EchoMessage {
        identifier: number(read, reading, "Identifier", 0xffff)? as u16,
        sequence: number(read, reading, "Sequence Number", 0xffff)? as u16,
        payload: (reading.optional(read, "Data", octets)?).unwrap_or_default(),
    })
}

/// The members `Other Options` of a message, where it has some.
fn others(members: &mut Members, options: &[NdOption]) {
    if options.is_empty() {
        return;
    }
    let options = options.iter().map(|option| {
        let mut members = Members::new();
        members.put("type", tree::unsigned(option.kind.into()));
        members.put("octets", tree::octets(&option.content));
        members.finish()
    });
    members.put("Other Options", Value::Array(options.collect()));
}

fn read_others(read: &Read<'_>, reading: &mut Reading) -> Result<Vec<NdOption>, Refused> {
    let options = reading.optional(read, "Other Options", |value, reading| {
        reading.list(value, |value, reading| {
            let read = reading.members(value, OPTION)?;
            let kind = reading.member(&read, "type", |value, reading| {
                reading.unsigned(value, 0, 255)
            })?;
            let content = (reading.optional(&read, "octets", octets)?).unwrap_or_default();
            Ok(NdOption::new(kind as u8, &content))
        })
    })?;
    Ok(options.unwrap_or_default())
}

fn read_kind(value: &Value, reading: &mut Reading) -> Result<Kind, Refused> {
    if value.is_number() {
        return Ok(Kind::Other(reading.unsigned(value, 0, 255)? as u8));
    }
    Ok(match reading.named(value, MESSAGES)? {
        0 => Kind::EchoRequest,
        1 => Kind::EchoReply,
        2 => Kind::RouterSolicitation,
        3 => Kind::RouterAdvertisement,
        4 => Kind::NeighborSolicitation,
        _ => Kind::NeighborAdvertisement,
    })
}

fn address(address: Ipv6Addr) -> Value {
    tree::text(address.to_string())
}

fn read_address(value: &Value, reading: &mut Reading) -> Result<Ipv6Addr, Refused> {
    let text = reading.text(value)?;
    text.parse()
        .map_err(|_| reading.mismatch("an IPv6 address", value))
}

fn preference(preference: Preference) -> Value {
    tree::text(match preference {
        Preference::High => PREFERENCES[0],
        Preference::Medium => PREFERENCES[1],
        Preference::Low => PREFERENCES[2],
        Preference::Reserved => PREFERENCES[3],
    })
}

fn read_preference(value: &Value, reading: &mut Reading) -> Result<Preference, Refused> {
    Ok(match reading.named(value, PREFERENCES)? {
        0 => Preference::High,
        1 => Preference::Medium,
        2 => Preference::Low,
        _ => Preference::Reserved,
    })
}

fn octets(value: &Value, reading: &mut Reading) -> Result<Vec<u8>, Refused> {
    reading.octets(value)
}

/// The flag `name`, false where it is left out.
fn flag(read: &Read<'_>, reading: &mut Reading, name: &'static str) -> Result<bool, Refused> {
    let flag = reading.optional(read, name, |value, reading| reading.boolean(value))?;
    Ok(flag.unwrap_or(false))
}

/// The number `name`, from 0 to `most`, and 0 where it is left out.
fn number(
    read: &Read<'_>,
    reading: &mut Reading,
    name: &'static str,
    most: u64,
) -> Result<u64, Refused> {
    let number = reading.optional(read, name, |value, reading| {
        reading.unsigned(value, 0, most)
    })?;
    Ok(number.unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(value: &Value) -> Result<Icmpv6, String> {
        tree::from_value(value).map_err(|error| error.to_string())
    }

    #[test]
    fn an_advertisement_has_the_names_of_rfc_4861() {
        crate::bounded(|| {
            let mut advertisement = RouterAdvertisement {
                cur_hop_limit: 64,
                router_lifetime: 1800,
                mtu: Some(1400),
                ..RouterAdvertisement::default()
            };
            let prefix = "2001:db8:64:1::".parse().unwrap();
            advertisement
                .prefixes
                .push(PrefixInformation::new(prefix, 64));
            let mut route = RouteInformation::new("2001:db8:46::".parse().unwrap(), 48);
            route.preference = Preference::High;
            advertisement.routes.push(route);
            advertisement.other_options.push(NdOption::new(25, &[0; 6]));
            let router = "fe80::1".parse().unwrap();
            let ue = "fe80::1111:2222:3333:4444".parse().unwrap();
            let message = Icmpv6::new(router, ue, advertisement);
            let written = oxirush_utils::tree!({
                "message": "Router Advertisement",
                "Source Address": "fe80::1",
                "Destination Address": "fe80::1111:2222:3333:4444",
                "Cur Hop Limit": 64,
                "M": false,
                "O": false,
                "Router Lifetime": 1800,
                "Reachable Time": 0,
                "Retrans Timer": 0,
                "MTU": 1400,
                "Prefix Information": [{
                    "Prefix Length": 64,
                    "L": true,
                    "A": true,
                    "Valid Lifetime": 2592000,
                    "Preferred Lifetime": 604800,
                    "Prefix": "2001:db8:64:1::",
                }],
                "Route Information": [{
                    "Prefix Length": 48,
                    "Prf": "High",
                    "Route Lifetime": 4294967295u32,
                    "Prefix": "2001:db8:46::",
                }],
                "Other Options": [{"type": 25, "octets": "000000000000"}],
            });
            assert_eq!(message.to_tree(), written);
            assert_eq!(read(&written), Ok(message));
        });
    }

    #[test]
    fn a_prefix_information_keeps_its_flags_and_reserved_fields_in_its_tree() {
        crate::bounded(|| {
            let mut advertisement = RouterAdvertisement::default();
            let mut information = PrefixInformation::new("2001:db8:64:1::".parse().unwrap(), 64);
            (information.router_address, information.dhcpv6_pd_preferred) = (true, true);
            (information.reserved1, information.reserved2) = (0x0f, 0xdead_beef);
            advertisement.prefixes.push(information);
            let message = Icmpv6::new(
                "fe80::1".parse().unwrap(),
                "ff02::1".parse().unwrap(),
                advertisement,
            );
            let written = oxirush_utils::tree!({
                "message": "Router Advertisement",
                "Source Address": "fe80::1",
                "Destination Address": "ff02::1",
                "Cur Hop Limit": 0,
                "M": false,
                "O": false,
                "Router Lifetime": 0,
                "Reachable Time": 0,
                "Retrans Timer": 0,
                "Prefix Information": [{
                    "Prefix Length": 64,
                    "L": true,
                    "A": true,
                    "R": true,
                    "P": true,
                    "Reserved1": 15,
                    "Valid Lifetime": 2592000,
                    "Preferred Lifetime": 604800,
                    "Reserved2": 3735928559u32,
                    "Prefix": "2001:db8:64:1::",
                }],
            });
            assert_eq!(message.to_tree(), written);
            assert_eq!(read(&written), Ok(message));
        });
    }

    #[test]
    fn every_message_comes_back_from_its_tree() {
        crate::bounded(|| {
            let (ue, router) = ("fe80::2".parse().unwrap(), "fe80::1".parse().unwrap());
            let solicitation = RouterSolicitation {
                source_link_layer_address: Some(vec![2, 0, 0, 0, 0, 2]),
                ..RouterSolicitation::default()
            };
            let mut neighbor = NeighborSolicitation::new(router);
            neighbor.other_options.push(NdOption::new(14, &[1; 6]));
            let mut advertisement = NeighborAdvertisement::new(router);
            (advertisement.router, advertisement.solicited) = (true, true);
            advertisement.target_link_layer_address = Some(vec![2, 0, 0, 0, 0, 1]);
            for message in [
                Icmpv6Message::RouterSolicitation(solicitation),
                Icmpv6Message::NeighborSolicitation(neighbor),
                Icmpv6Message::NeighborAdvertisement(advertisement),
                Icmpv6Message::EchoRequest(EchoMessage::new(1, 2, b"ping")),
                Icmpv6Message::EchoReply(EchoMessage::new(1, 2, b"")),
                Icmpv6Message::Other {
                    kind: 1,
                    code: 4,
                    body: vec![0; 4],
                },
            ] {
                let mut written = Icmpv6::new(ue, router, message);
                assert_eq!(read(&written.to_tree()), Ok(written.clone()));
                (written.hop_limit, written.traffic_class) = (1, 0xb8);
                written.flow_label = 0xf_ffff;
                assert_eq!(read(&written.to_tree()), Ok(written));
            }
        });
    }

    #[test]
    fn a_tree_leaves_out_what_is_zero() {
        crate::bounded(|| {
            let echo = oxirush_utils::tree!({
                "message": "echo request",
                "source address": "2001:db8::2",
                "destination_address": "2001:db8::1",
            });
            let echo = read(&echo).unwrap();
            assert_eq!(echo.hop_limit, 64);
            assert_eq!(
                echo.message,
                Icmpv6Message::EchoRequest(EchoMessage::default())
            );
            let advertisement = oxirush_utils::tree!({
                "message": "Router Advertisement",
                "Source Address": "fe80::1",
                "Destination Address": "ff02::1",
                "Prefix Information": [{"Prefix": "2001:db8::", "Prefix Length": 64, "A": true}],
            });
            let Icmpv6Message::RouterAdvertisement(advertisement) =
                read(&advertisement).unwrap().message
            else {
                panic!("a Router Advertisement");
            };
            let prefix = &advertisement.prefixes[0];
            assert!(prefix.autonomous && !prefix.on_link);
            assert_eq!(
                (prefix.valid_lifetime, advertisement.router_lifetime),
                (0, 0)
            );
        });
    }

    #[test]
    fn a_tree_that_is_no_message_is_refused_with_why() {
        crate::bounded(|| {
            let refused = |value| read(&value).unwrap_err();
            assert_eq!(
                refused(oxirush_utils::tree!({"Source Address": "fe80::1"})),
                "this is not a value of ICMPv6 message: the member is missing, at message"
            );
            assert!(
                refused(oxirush_utils::tree!({"message": "Router Advert"}))
                    .contains("\"Router Advert\" is none of its names: Echo Request, Echo Reply")
            );
            let unknown = refused(oxirush_utils::tree!({
                "message": "Router Solicitation",
                "Source Address": "fe80::1",
                "Destination Address": "ff02::2",
                "Prefix Information": [],
            }));
            assert!(
                unknown.contains("\"Prefix Information\" is not a member that its type has"),
                "{unknown}"
            );
            assert_eq!(
                refused(oxirush_utils::tree!({
                    "message": 134,
                    "Source Address": "fe80::1",
                    "Destination Address": "ff02::1",
                })),
                "this is not a value of ICMPv6 message: type 134 of code 0 is the Router \
                 Advertisement, which goes by its name"
            );
            assert!(
                refused(oxirush_utils::tree!({
                    "message": "Neighbor Solicitation",
                    "Source Address": "fe80::1",
                    "Destination Address": "ff02::1",
                    "Target Address": "10.45.0.2",
                }))
                .ends_with(
                    "an IPv6 address is expected, and \"10.45.0.2\" is written, at Target Address"
                )
            );
            assert!(
                refused(oxirush_utils::tree!({
                    "message": "Router Advertisement",
                    "Source Address": "fe80::1",
                    "Destination Address": "ff02::1",
                    "Prefix Information": [{"Prefix Length": 64}],
                }))
                .ends_with("the member is missing, at Prefix Information/0/Prefix")
            );
            assert!(
                refused(oxirush_utils::tree!({
                    "message": "Echo Reply",
                    "Source Address": "fe80::1",
                    "Destination Address": "ff02::1",
                    "Flow Label": 1048576,
                }))
                .contains("a number from 0 to 1048575 is expected")
            );
        });
    }
}
