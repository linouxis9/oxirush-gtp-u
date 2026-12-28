//! Packet filters that pick the QoS flow or the bearer of an uplink packet.
//!
//! A UE compares each uplink packet with its filters, in order of precedence.
//! The first filter that matches gives the QoS flow or the bearer. A
//! [`FilterList`] holds the filters in that order, each with its target.
//!
//! If no filter matches, a 5G UE discards the packet. A 4G UE sends it on the
//! bearer without an uplink filter: set this bearer with
//! [`FilterList::otherwise`].
//!
//! # Examples
//!
//! ```
//! use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
//! use oxirush_gtp_u::ip;
//!
//! // UDP to port 5060 goes to QoS flow 5, and everything else to QoS flow 9
//! let sip = PacketFilter::new(Direction::Bidirectional)
//!     .protocol(17)
//!     .remote_ports(5060, 5060);
//! let all = PacketFilter::new(Direction::Bidirectional);
//! let rules = FilterList::new().with(sip, 5).with(all, 9);
//!
//! let ue = "10.45.0.2:5060".parse()?;
//! let invite = ip::udp(ue, "192.0.2.1:5060".parse()?, b"INVITE")?;
//! assert_eq!(rules.uplink(&invite), Some(&5));
//! let query = ip::udp(ue, "192.0.2.53:53".parse()?, b"query")?;
//! assert_eq!(rules.uplink(&query), Some(&9));
//!
//! // Without the last filter, the UE discards the packet
//! let rules = FilterList::new().with(sip, 5);
//! assert_eq!(rules.uplink(&query), None);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Limits
//!
//! The (S)RTP multiplexed media component of TS 24.501 (type 0x91) is not
//! supported.
//!
//! The IP length limits which bytes can supply a port or SPI. A zero IPv6
//! Payload Length means an empty payload. The filters do not parse jumbograms.
//!
//! # Specifications
//!
//! TS 24.501 §6.2.5.1.3 and §9.11.4.13 for 5G, TS 23.401 §4.7.2.1 and TS 24.008
//! §10.5.6.12 for 4G.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use matcher::{
    C_TAG, C_TAG_PCP_DEI, C_TAG_VID, DESTINATION_MAC, ETHERTYPE, EthernetFilter, EthernetKey,
    FLOW_LABEL, Filter, HAS_ETHERTYPE, HAS_SPI, IPV4, IPV6, Key, LOCAL_ADDRESS, LOCAL_PORTS,
    NOT_IP, PORTS, PROTOCOL, REMOTE_ADDRESS, REMOTE_PORTS, S_TAG, S_TAG_PCP_DEI, S_TAG_VID,
    SOURCE_MAC, SPI, TRAFFIC_CLASS, words,
};

use crate::ethernet::{self, Frame};

pub(crate) mod matcher;

/// The direction of a packet filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Direction {
    /// A 4G filter from before Release 7. It never matches an uplink packet.
    PreRelease7 = 0,
    /// Downlink only. It never matches an uplink packet.
    Downlink = 1,
    /// Uplink only.
    Uplink = 2,
    /// Uplink and downlink.
    Bidirectional = 3,
}

impl Direction {
    /// Returns the direction with this value of two bits (TS 24.008
    /// §10.5.6.12).
    ///
    /// The other bits of `bits` are ignored.
    pub fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::PreRelease7,
            1 => Self::Downlink,
            2 => Self::Uplink,
            _ => Self::Bidirectional,
        }
    }

    /// Returns whether the filter applies to uplink packets.
    pub fn is_uplink(self) -> bool {
        matches!(self, Self::Uplink | Self::Bidirectional)
    }
}

/// A packet filter of a QoS rule or a TFT.
///
/// Each method adds one component, and a packet must match all of them. A
/// filter without components matches every packet. Calling a method again
/// replaces its component.
///
/// "Local" is the UE, and "remote" is its peer. For an uplink packet, local is
/// the source.
///
/// Some components never match some packets:
///
/// - An IPv4 address never matches an IPv6 packet, and the other way around. A
///   filter with components of both IPv4 and IPv6 matches no packet.
/// - Ports never match a fragment after the first one.
/// - Ethernet components never match an IP packet of a TUN.
/// - IP components never match an Ethernet frame that carries no IP packet.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketFilter {
    ip: Filter,
    ethernet: EthernetFilter,
    // A bit for each QoS flow. `None` without this component.
    qfis: Option<u64>,
}

impl PacketFilter {
    /// Creates a filter without components.
    pub fn new(direction: Direction) -> Self {
        let ip = Filter {
            local_address: [0; 16],
            local_mask: [0; 16],
            remote_address: [0; 16],
            remote_mask: [0; 16],
            flow_label: 0,
            spi: 0,
            local_ports: [0; 2],
            remote_ports: [0; 2],
            components: 0,
            direction: direction as u8,
            families: IPV4 | IPV6 | NOT_IP,
            protocol: 0,
            traffic_class: 0,
            traffic_class_mask: 0,
            padding: 0,
        };
        Self {
            ip,
            ethernet: EthernetFilter::default(),
            qfis: None,
        }
    }

    /// Returns the direction.
    pub fn direction(&self) -> Direction {
        Direction::from_bits(self.ip.direction)
    }

    /// Returns `true` if the filter has no components, so it matches every
    /// packet.
    pub fn matches_all(&self) -> bool {
        self.ip.components == 0 && self.ethernet.components == 0 && self.qfis.is_none()
    }

    // For the eBPF programs. A filter with an Ethernet component gives one that
    // matches no IP packet.
    #[cfg_attr(not(fast_path), allow(dead_code))]
    pub(crate) fn ip_filter(&self) -> Filter {
        let mut filter = self.ip;
        if self.ethernet.components != 0 {
            filter.families = 0;
        }
        filter
    }

    // For the eBPF programs: the IP and the Ethernet components.
    #[cfg_attr(not(fast_path), allow(dead_code))]
    pub(crate) fn frame_filter(&self) -> (Filter, EthernetFilter) {
        (self.ip, self.ethernet)
    }

    /// Matches the IPv4 address of the UE, under `mask`.
    pub fn local_ipv4(mut self, address: Ipv4Addr, mask: Ipv4Addr) -> Self {
        (self.ip.local_address, self.ip.local_mask) = ipv4(address, mask);
        self.with_family(LOCAL_ADDRESS, IPV4)
    }

    /// Matches the IPv4 address of the peer, under `mask`.
    pub fn remote_ipv4(mut self, address: Ipv4Addr, mask: Ipv4Addr) -> Self {
        (self.ip.remote_address, self.ip.remote_mask) = ipv4(address, mask);
        self.with_family(REMOTE_ADDRESS, IPV4)
    }

    /// Matches the first `prefix_length` bits of the IPv6 address of the UE.
    ///
    /// A length above 128 counts as 128.
    pub fn local_ipv6(mut self, address: Ipv6Addr, prefix_length: u8) -> Self {
        (self.ip.local_address, self.ip.local_mask) = ipv6(address, prefix_length);
        self.with_family(LOCAL_ADDRESS, IPV6)
    }

    /// Matches the first `prefix_length` bits of the IPv6 address of the peer.
    ///
    /// A length above 128 counts as 128.
    pub fn remote_ipv6(mut self, address: Ipv6Addr, prefix_length: u8) -> Self {
        (self.ip.remote_address, self.ip.remote_mask) = ipv6(address, prefix_length);
        self.with_family(REMOTE_ADDRESS, IPV6)
    }

    /// Matches the IPv6 address of the peer, under `mask`.
    pub fn remote_ipv6_mask(mut self, address: Ipv6Addr, mask: Ipv6Addr) -> Self {
        self.ip.remote_mask = mask.octets();
        self.ip.remote_address = masked(&address.octets(), &self.ip.remote_mask);
        self.with_family(REMOTE_ADDRESS, IPV6)
    }

    /// Matches the protocol of an IPv4 packet, or the last Next Header of an
    /// IPv6 packet.
    ///
    /// For example, 6 is TCP and 17 is UDP. In IPv6, the extension headers of
    /// RFC 8200 are skipped, except AH and ESP.
    pub fn protocol(mut self, protocol: u8) -> Self {
        self.ip.protocol = protocol;
        self.with(PROTOCOL)
    }

    /// Matches the port of the UE, from `low` to `high` inclusive.
    ///
    /// It reads the ports of TCP, UDP, UDP-Lite, SCTP and DCCP.
    pub fn local_ports(mut self, low: u16, high: u16) -> Self {
        self.ip.local_ports = [low, high];
        self.with(LOCAL_PORTS)
    }

    /// Matches the port of the peer, from `low` to `high` inclusive.
    ///
    /// It reads the ports of TCP, UDP, UDP-Lite, SCTP and DCCP.
    pub fn remote_ports(mut self, low: u16, high: u16) -> Self {
        self.ip.remote_ports = [low, high];
        self.with(REMOTE_PORTS)
    }

    /// Matches the security parameter index of an ESP or AH header.
    pub fn security_parameter_index(mut self, spi: u32) -> Self {
        self.ip.spi = spi;
        self.with(SPI)
    }

    /// Matches the IPv4 Type of Service or the IPv6 Traffic Class, under
    /// `mask`.
    pub fn traffic_class(mut self, value: u8, mask: u8) -> Self {
        (self.ip.traffic_class, self.ip.traffic_class_mask) = (value & mask, mask);
        self.with(TRAFFIC_CLASS)
    }

    /// Matches the IPv6 Flow Label. Only the low 20 bits of `label` count.
    pub fn flow_label(mut self, label: u32) -> Self {
        self.ip.flow_label = label & 0xf_ffff;
        self.with_family(FLOW_LABEL, IPV6)
    }

    /// Matches the destination MAC address. In a bidirectional filter, this is the
    /// address of the remote end (TS 24.501 §9.11.4.13).
    pub fn destination_mac(self, address: [u8; 6]) -> Self {
        self.destination_macs(address, address)
    }

    /// Matches the destination MAC address, from `low` to `high` inclusive.
    pub fn destination_macs(mut self, low: [u8; 6], high: [u8; 6]) -> Self {
        self.ethernet.destination = [number(low), number(high)];
        self.with_ethernet(DESTINATION_MAC)
    }

    /// Matches the source MAC address. In a bidirectional filter, this is the
    /// address of the local end.
    pub fn source_mac(self, address: [u8; 6]) -> Self {
        self.source_macs(address, address)
    }

    /// Matches the source MAC address, from `low` to `high` inclusive.
    pub fn source_macs(mut self, low: [u8; 6], high: [u8; 6]) -> Self {
        self.ethernet.source = [number(low), number(high)];
        self.with_ethernet(SOURCE_MAC)
    }

    /// Matches the VLAN ID of the outermost C-TAG. Only the low 12 bits of
    /// `vid` count.
    pub fn c_tag_vid(mut self, vid: u16) -> Self {
        self.ethernet.c_tag_vid = vid & 0x0fff;
        self.with_ethernet(C_TAG_VID)
    }

    /// Matches the VLAN ID of the outermost S-TAG. Only the low 12 bits of
    /// `vid` count.
    pub fn s_tag_vid(mut self, vid: u16) -> Self {
        self.ethernet.s_tag_vid = vid & 0x0fff;
        self.with_ethernet(S_TAG_VID)
    }

    /// Matches the priority (PCP) and the drop eligible indicator (DEI) of the
    /// outermost C-TAG.
    ///
    /// `None` matches any value. Only the low 3 bits of `pcp` count.
    pub fn c_tag_pcp_dei(mut self, pcp: Option<u8>, dei: Option<bool>) -> Self {
        (
            self.ethernet.c_tag_pcp_dei,
            self.ethernet.c_tag_pcp_dei_mask,
        ) = pcp_dei(pcp, dei);
        self.with_ethernet(C_TAG_PCP_DEI)
    }

    /// Matches the priority (PCP) and the drop eligible indicator (DEI) of the
    /// outermost S-TAG.
    ///
    /// `None` matches any value. Only the low 3 bits of `pcp` count.
    pub fn s_tag_pcp_dei(mut self, pcp: Option<u8>, dei: Option<bool>) -> Self {
        (
            self.ethernet.s_tag_pcp_dei,
            self.ethernet.s_tag_pcp_dei_mask,
        ) = pcp_dei(pcp, dei);
        self.with_ethernet(S_TAG_PCP_DEI)
    }

    /// Matches the EtherType of a frame, after at most four VLAN tags.
    pub fn ethertype(mut self, ethertype: u16) -> Self {
        self.ethernet.ethertype = ethertype;
        self.with_ethernet(ETHERTYPE)
    }

    /// Matches a G-PDU of one of these QoS flows. A QFI is 0 to 63: a larger one
    /// matches no G-PDU.
    ///
    /// This component is for the packets of a tunnel in a
    /// [`Forwarding`](crate::forwarding::Forwarding). No other packet matches it.
    pub fn qfis(mut self, qfis: impl IntoIterator<Item = u8>) -> Self {
        let bits = (qfis.into_iter()).filter_map(|qfi| 1u64.checked_shl(qfi.into()));
        self.qfis = Some(bits.fold(0, |all, bit| all | bit));
        self
    }

    // Adds an IP component, which a frame without an IP packet cannot match.
    fn with(mut self, component: u16) -> Self {
        self.ip.components |= component;
        self.ip.families &= IPV4 | IPV6;
        self
    }

    fn with_family(mut self, component: u16, family: u8) -> Self {
        self.ip.families &= family;
        self.with(component)
    }

    fn with_ethernet(mut self, component: u8) -> Self {
        self.ethernet.components |= component;
        self
    }

    fn has(&self, component: u16) -> bool {
        self.ip.components & component != 0
    }

    fn has_ethernet(&self, component: u8) -> bool {
        self.ethernet.components & component != 0
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn reads_frames(&self) -> bool {
        self.ethernet.components != 0
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn has_qfis(&self) -> bool {
        self.qfis.is_some()
    }

    // A bit for each QoS flow that matches, or 0 for any packet.
    #[cfg_attr(not(fast_path), allow(dead_code))]
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn qfi_bits(&self) -> u64 {
        self.qfis.unwrap_or(0)
    }

    // Whether no packet can match.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn matches_nothing(&self) -> bool {
        self.qfis == Some(0)
    }

    // Whether a packet of this QoS flow can match, and whether each of them does.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn of_flow(&self, qfi: u8) -> (bool, bool) {
        let named = self.qfis.is_none_or(|qfis| qfis >> (qfi & 0x3f) & 1 != 0);
        let alone = self.ip.components == 0 && self.ethernet.components == 0;
        (named, named && alone)
    }

    // The filter for packets towards the UE, of which the other methods read the
    // source as the local end.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn exchanged(&self) -> Self {
        // Exchanges two bits of a set.
        let swap = |set: u16, one: u16, other: u16| match (set & one != 0, set & other != 0) {
            (has, has_other) if has != has_other => set ^ (one | other),
            _ => set,
        };
        let mut filter = *self;
        let (ip, ethernet) = (&mut filter.ip, &mut filter.ethernet);
        std::mem::swap(&mut ip.local_address, &mut ip.remote_address);
        std::mem::swap(&mut ip.local_mask, &mut ip.remote_mask);
        std::mem::swap(&mut ip.local_ports, &mut ip.remote_ports);
        ip.components = swap(ip.components, LOCAL_ADDRESS, REMOTE_ADDRESS);
        ip.components = swap(ip.components, LOCAL_PORTS, REMOTE_PORTS);
        // The MAC addresses are those of the frame, except in a bidirectional
        // filter (TS 24.501 §9.11.4.13).
        if self.direction() == Direction::Bidirectional {
            std::mem::swap(&mut ethernet.source, &mut ethernet.destination);
            let macs = (SOURCE_MAC.into(), DESTINATION_MAC.into());
            ethernet.components = swap(ethernet.components.into(), macs.0, macs.1) as u8;
        }
        filter
    }

    // Ignores the direction. Without a key, only a filter without components
    // matches.
    fn matches(&self, key: Option<&Key>, frame: Option<&EthernetKey>) -> bool {
        match (key, frame) {
            (Some(key), Some(frame)) => self.ip.matches(key) && self.ethernet.matches(frame),
            (Some(key), None) => self.ip.matches(key) && self.ethernet.components == 0,
            (None, _) => self.matches_all(),
        }
    }
}

fn number(address: [u8; 6]) -> u64 {
    let [a, b, c, d, e, f] = address;
    u64::from_be_bytes([0, 0, a, b, c, d, e, f])
}

// The value and the mask of PCP and DEI.
fn pcp_dei(pcp: Option<u8>, dei: Option<bool>) -> (u8, u8) {
    let pcp = pcp.map_or((0, 0), |pcp| ((pcp & 0x07) << 1, 0x0e));
    let dei = dei.map_or((0, 0), |dei| (u8::from(dei), 0x01));
    (pcp.0 | dei.0, pcp.1 | dei.1)
}

impl fmt::Debug for PacketFilter {
    // Prints only the components that are set.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("PacketFilter");
        debug.field("direction", &self.direction());
        let address = |address: &[u8; 16], mask: &[u8; 16]| match self.ip.families {
            IPV4 => format!(
                "{}/{}",
                Ipv4Addr::from(<[u8; 4]>::try_from(&address[..4]).unwrap_or_default()),
                Ipv4Addr::from(<[u8; 4]>::try_from(&mask[..4]).unwrap_or_default())
            ),
            _ => {
                let ones = u128::from_be_bytes(*mask).leading_ones();
                match u128::from_be_bytes(*mask).count_ones() == ones {
                    true => format!("{}/{ones}", Ipv6Addr::from(*address)),
                    false => format!("{}/{}", Ipv6Addr::from(*address), Ipv6Addr::from(*mask)),
                }
            }
        };
        if self.has(LOCAL_ADDRESS) {
            debug.field(
                "local_address",
                &address(&self.ip.local_address, &self.ip.local_mask),
            );
        }
        if self.has(REMOTE_ADDRESS) {
            debug.field(
                "remote_address",
                &address(&self.ip.remote_address, &self.ip.remote_mask),
            );
        }
        if self.has(PROTOCOL) {
            debug.field("protocol", &self.ip.protocol);
        }
        if self.has(LOCAL_PORTS) {
            debug.field(
                "local_ports",
                &(self.ip.local_ports[0]..=self.ip.local_ports[1]),
            );
        }
        if self.has(REMOTE_PORTS) {
            debug.field(
                "remote_ports",
                &(self.ip.remote_ports[0]..=self.ip.remote_ports[1]),
            );
        }
        if self.has(SPI) {
            debug.field("spi", &format_args!("{:#010x}", self.ip.spi));
        }
        if self.has(TRAFFIC_CLASS) {
            let class = (self.ip.traffic_class, self.ip.traffic_class_mask);
            debug.field(
                "traffic_class",
                &format_args!("{:#04x}/{:#04x}", class.0, class.1),
            );
        }
        if self.has(FLOW_LABEL) {
            debug.field("flow_label", &format_args!("{:#07x}", self.ip.flow_label));
        }
        let ethernet = &self.ethernet;
        let macs = |[low, high]: [u64; 2]| match low == high {
            true => format!("{}", Mac(low)),
            false => format!("{}..={}", Mac(low), Mac(high)),
        };
        if self.has_ethernet(DESTINATION_MAC) {
            debug.field(
                "destination_mac",
                &format_args!("{}", macs(ethernet.destination)),
            );
        }
        if self.has_ethernet(SOURCE_MAC) {
            debug.field("source_mac", &format_args!("{}", macs(ethernet.source)));
        }
        if self.has_ethernet(C_TAG_VID) {
            debug.field("c_tag_vid", &ethernet.c_tag_vid);
        }
        if self.has_ethernet(S_TAG_VID) {
            debug.field("s_tag_vid", &ethernet.s_tag_vid);
        }
        let pcp_dei = |value: u8, mask: u8| format!("{value:#x}/{mask:#x}");
        if self.has_ethernet(C_TAG_PCP_DEI) {
            let (value, mask) = (ethernet.c_tag_pcp_dei, ethernet.c_tag_pcp_dei_mask);
            debug.field("c_tag_pcp_dei", &format_args!("{}", pcp_dei(value, mask)));
        }
        if self.has_ethernet(S_TAG_PCP_DEI) {
            let (value, mask) = (ethernet.s_tag_pcp_dei, ethernet.s_tag_pcp_dei_mask);
            debug.field("s_tag_pcp_dei", &format_args!("{}", pcp_dei(value, mask)));
        }
        if self.has_ethernet(ETHERTYPE) {
            debug.field("ethertype", &format_args!("{:#06x}", ethernet.ethertype));
        }
        if let Some(qfis) = self.qfis {
            let qfis: Vec<u8> = (0..64).filter(|qfi| qfis >> qfi & 1 != 0).collect();
            debug.field("qfis", &qfis);
        }
        debug.finish()
    }
}

struct Mac(u64);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let octets = &self.0.to_be_bytes()[2..];
        for (at, octet) in octets.iter().enumerate() {
            let separator = if at == 0 { "" } else { ":" };
            write!(f, "{separator}{octet:02x}")?;
        }
        Ok(())
    }
}

// The first 4 of 16 octets, with the address masked.
fn ipv4(address: Ipv4Addr, mask: Ipv4Addr) -> ([u8; 16], [u8; 16]) {
    let (mut wide_address, mut wide_mask) = ([0; 16], [0; 16]);
    wide_mask[..4].copy_from_slice(&mask.octets());
    wide_address[..4].copy_from_slice(&address.octets());
    (masked(&wide_address, &wide_mask), wide_mask)
}

// With the address masked.
fn ipv6(address: Ipv6Addr, prefix_length: u8) -> ([u8; 16], [u8; 16]) {
    let length = u32::from(prefix_length.min(128));
    let mask = u128::MAX
        .checked_shl(128 - length)
        .unwrap_or(0)
        .to_be_bytes();
    (masked(&address.octets(), &mask), mask)
}

fn masked(address: &[u8; 16], mask: &[u8; 16]) -> [u8; 16] {
    std::array::from_fn(|index| address[index] & mask[index])
}

/// The packet filters of a session in order of precedence, each with its
/// target.
///
/// The target is any type that names a QoS flow or a bearer, for example a QFI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterList<T> {
    entries: Vec<(PacketFilter, T)>,
    otherwise: Option<T>,
}

impl<T> Default for FilterList<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            otherwise: None,
        }
    }
}

/// A list without filters, whose target gets every packet.
impl<T> From<T> for FilterList<T> {
    fn from(target: T) -> Self {
        Self::new().otherwise(target)
    }
}

impl<T> FilterList<T> {
    /// Creates an empty list, which discards every packet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `filter` at the end of the list, and returns the list.
    pub fn with(mut self, filter: PacketFilter, target: T) -> Self {
        self.push(filter, target);
        self
    }

    /// Adds `filter` at the end of the list.
    pub fn push(&mut self, filter: PacketFilter, target: T) {
        self.entries.push((filter, target));
    }

    /// Sets the target of a packet that no filter matches, and returns the
    /// list.
    ///
    /// Use it for the 4G bearer without an uplink filter.
    pub fn otherwise(mut self, target: T) -> Self {
        self.otherwise = Some(target);
        self
    }

    /// Returns the filters and their targets, in order.
    pub fn entries(&self) -> &[(PacketFilter, T)] {
        &self.entries
    }

    /// Returns the target of a packet that no filter matches, if there is one.
    pub fn unmatched(&self) -> Option<&T> {
        self.otherwise.as_ref()
    }

    /// Returns the target of an uplink IP packet, or `None` if the UE discards
    /// it.
    ///
    /// A packet with an unreadable IP header matches only a filter without
    /// components.
    pub fn uplink(&self, packet: &[u8]) -> Option<&T> {
        // Most tunnels have no filter: their packets need no key.
        if self.entries.is_empty() {
            return self.unmatched();
        }
        self.first(key(packet).as_ref(), None)
    }

    /// Returns the target of an uplink Ethernet frame, or `None` if the UE
    /// discards it.
    ///
    /// IP components read the IP packet in the frame, after at most four VLAN
    /// tags. A frame shorter than an Ethernet header matches only a filter
    /// without components.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
    ///
    /// // VLAN 100 goes to QoS flow 5, and everything else to QoS flow 9
    /// let vlan = PacketFilter::new(Direction::Bidirectional).c_tag_vid(100);
    /// let rules = FilterList::new().with(vlan, 5).otherwise(9);
    /// let mut frame = [0; 46];
    /// frame[..6].fill(0xff); // broadcast
    /// frame[12..18].copy_from_slice(&[0x81, 0x00, 0x00, 100, 0x08, 0x06]); // a C-TAG, then ARP
    /// assert_eq!(rules.uplink_frame(&frame), Some(&5));
    /// frame[15] = 101;
    /// assert_eq!(rules.uplink_frame(&frame), Some(&9));
    /// ```
    pub fn uplink_frame(&self, frame: &[u8]) -> Option<&T> {
        if self.entries.is_empty() {
            return self.unmatched();
        }
        match frame_keys(frame) {
            Some((ip, ethernet)) => self.first(Some(&ip), Some(&ethernet)),
            None => self.first(None, None),
        }
    }

    fn first(&self, key: Option<&Key>, frame: Option<&EthernetKey>) -> Option<&T> {
        self.entries
            .iter()
            .find(|(filter, _)| {
                filter.direction().is_uplink()
                    && filter.matches(key, frame)
                    && filter.qfis.is_none()
            })
            .map(|(_, target)| target)
            .or(self.otherwise.as_ref())
    }
}

// What the filters read of a packet of a session: the IP packet or the Ethernet
// frame, and the QFI of its G-PDU.
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) struct Read {
    ip: Option<Key>,
    ethernet: Option<EthernetKey>,
    qfi: Option<u8>,
}

#[cfg(all(target_os = "linux", feature = "tun"))]
impl Read {
    pub(crate) fn new(packet: &[u8], frames: bool, qfi: Option<u8>) -> Self {
        let (ip, ethernet) = match frames {
            true => frame_keys(packet).map_or((None, None), |(ip, frame)| (Some(ip), Some(frame))),
            false => (key(packet), None),
        };
        Self { ip, ethernet, qfi }
    }

    // Ignores the direction of the filter.
    pub(crate) fn matches(&self, filter: &PacketFilter) -> bool {
        let qfi = self.qfi.map_or(0, |qfi| 1 << (qfi & 0x3f));
        filter.qfis.is_none_or(|qfis| qfis & qfi != 0)
            && (filter.ip.components == 0 && filter.ethernet.components == 0
                || self.ip.is_some() && filter.matches(self.ip.as_ref(), self.ethernet.as_ref()))
    }
}

// The IP key has the family `NOT_IP` if the frame carries no readable IP
// packet. `None` for a frame shorter than its header.
fn frame_keys(frame: &[u8]) -> Option<(Key, EthernetKey)> {
    let frame = Frame::parse(frame)?;
    let mut ethernet = EthernetKey {
        destination: number(frame.destination),
        source: number(frame.source),
        c_tag_vid: 0,
        s_tag_vid: 0,
        ethertype: 0,
        c_tag_pcp_dei: 0,
        s_tag_pcp_dei: 0,
        read: 0,
        padding: [0; 7],
    };
    for (kind, control) in frame.tags() {
        let tag = if kind == ethernet::C_TAG {
            C_TAG
        } else {
            S_TAG
        };
        // The outermost tag of each kind.
        if ethernet.read & tag == 0 {
            ethernet.read |= tag;
            let (vid, pcp_dei) = (control & 0x0fff, (control >> 12) as u8);
            match tag {
                C_TAG => (ethernet.c_tag_vid, ethernet.c_tag_pcp_dei) = (vid, pcp_dei),
                _ => (ethernet.s_tag_vid, ethernet.s_tag_pcp_dei) = (vid, pcp_dei),
            }
        }
    }
    if let Some(ethertype) = frame.ethertype {
        ethernet.ethertype = ethertype;
        ethernet.read |= HAS_ETHERTYPE;
    }
    let ip = match frame.ethertype {
        Some(ethernet::ETHERTYPE_IPV4) => key(frame.payload).filter(|key| key.family == IPV4),
        Some(ethernet::ETHERTYPE_IPV6) => key(frame.payload).filter(|key| key.family == IPV6),
        _ => None,
    };
    let ip = ip.unwrap_or(Key {
        source: [0; 2],
        destination: [0; 2],
        flow_label: 0,
        spi: 0,
        ports: [0; 2],
        family: NOT_IP,
        protocol: 0,
        traffic_class: 0,
        read: 0,
    });
    Some((ip, ethernet))
}

// `None` if the IP header is unreadable.
fn key(packet: &[u8]) -> Option<Key> {
    match packet.first()? >> 4 {
        4 => ipv4_key(packet),
        6 => ipv6_key(packet),
        _ => None,
    }
}

fn ipv4_key(packet: &[u8]) -> Option<Key> {
    let header_length = usize::from(packet.first()? & 0x0f) * 4;
    let length = usize::from(u16::from_be_bytes(packet.get(2..4)?.try_into().ok()?));
    let packet = &packet[..packet.len().min(length)];
    if header_length < 20 || packet.len() < header_length {
        return None;
    }
    let address = |at: usize| {
        let mut octets = [0; 16];
        octets[..4].copy_from_slice(&packet[at..at + 4]);
        words(&octets)
    };
    let protocol = packet[9];
    let mut key = Key {
        source: address(12),
        destination: address(16),
        flow_label: 0,
        spi: 0,
        ports: [0; 2],
        family: IPV4,
        protocol,
        traffic_class: packet[1],
        read: 0,
    };
    // A fragment after the first has no transport header.
    if u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff == 0 {
        transport(&mut key, &packet[header_length..]);
    }
    Some(key)
}

fn ipv6_key(packet: &[u8]) -> Option<Key> {
    let header = packet.first_chunk::<40>()?;
    let end = 40 + usize::from(u16::from_be_bytes([header[4], header[5]]));
    let packet = &packet[..packet.len().min(end)];
    let (mut next, mut at) = (header[6], 40);
    // The extension headers of RFC 8200 §4. `transport` reads AH and ESP.
    let mut transport_header = true;
    loop {
        let rest = packet.get(at..).unwrap_or_default();
        match next {
            0 | 43 | 60 | 135 | 139 | 140 | 253 | 254 => {
                let Some([following, length]) = rest.first_chunk::<2>() else {
                    transport_header = false;
                    break;
                };
                (next, at) = (*following, at + (usize::from(*length) + 1) * 8);
            }
            44 => {
                let Some(fragment) = rest.first_chunk::<8>() else {
                    transport_header = false;
                    break;
                };
                next = fragment[0];
                at += 8;
                // A fragment after the first has no transport header.
                if u16::from_be_bytes([fragment[2], fragment[3]]) >> 3 != 0 {
                    transport_header = false;
                    break;
                }
            }
            _ => break,
        }
    }
    let mut key = Key {
        source: words(header[8..24].try_into().ok()?),
        destination: words(header[24..40].try_into().ok()?),
        flow_label: u32::from_be_bytes([0, header[1] & 0x0f, header[2], header[3]]),
        spi: 0,
        ports: [0; 2],
        family: IPV6,
        protocol: next,
        traffic_class: (header[0] << 4) | (header[1] >> 4),
        read: 0,
    };
    if let (true, Some(rest)) = (transport_header, packet.get(at..)) {
        transport(&mut key, rest);
    }
    Some(key)
}

// Reads the ports or the SPI, if the header is long enough.
fn transport(key: &mut Key, header: &[u8]) {
    let word = |at: usize| {
        header
            .get(at..at + 4)
            .map(|word| [word[0], word[1], word[2], word[3]])
    };
    match key.protocol {
        // TCP, DCCP, UDP, SCTP and UDP-Lite begin with the two ports.
        6 | 17 | 33 | 132 | 136 => {
            if let Some([a, b, c, d]) = word(0) {
                key.ports = [u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])];
                key.read |= PORTS;
            }
        }
        // ESP begins with the SPI (RFC 4303 §2), AH has it after a word
        // (RFC 4302 §2).
        50 | 51 => {
            if let Some(spi) = word(if key.protocol == 50 { 0 } else { 4 }) {
                key.spi = u32::from_be_bytes(spi);
                key.read |= HAS_SPI;
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV4;

    use super::*;
    use crate::ip;

    const UE: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 2);
    const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const UE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x64, 1, 0, 0, 0, 2);
    const SERVER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

    fn both() -> PacketFilter {
        PacketFilter::new(Direction::Bidirectional)
    }

    fn udp(source_port: u16, destination_port: u16) -> Vec<u8> {
        let source = SocketAddrV4::new(UE, source_port);
        ip::udp(source, SocketAddrV4::new(SERVER, destination_port), b"data").unwrap()
    }

    fn ipv6(class: u8, label: u32, extensions: &[(u8, Vec<u8>)], protocol: u8) -> Vec<u8> {
        let mut packet = vec![0x60 | (class >> 4), (class << 4) | (label >> 16) as u8];
        packet.extend_from_slice(&(label as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        let first = extensions.first().map_or(protocol, |(kind, _)| *kind);
        packet.extend_from_slice(&[first, 64]);
        packet.extend_from_slice(&UE6.octets());
        packet.extend_from_slice(&SERVER6.octets());
        for (index, (_, octets)) in extensions.iter().enumerate() {
            let next = extensions
                .get(index + 1)
                .map_or(protocol, |(kind, _)| *kind);
            let mut octets = octets.clone();
            octets[0] = next;
            packet.extend_from_slice(&octets);
        }
        // The ports 4000 and 53, or an SPI of 0x1234.
        packet.extend_from_slice(&[0x0f, 0xa0, 0, 53, 0, 0, 0x12, 0x34]);
        let length = (packet.len() - 40) as u16;
        packet[4..6].copy_from_slice(&length.to_be_bytes());
        packet
    }

    fn classes(filter: PacketFilter, packet: &[u8]) -> bool {
        FilterList::new().with(filter, ()).uplink(packet).is_some()
    }

    #[test]
    fn a_filter_matches_where_every_component_does() {
        let packet = udp(4000, 53);
        let cases = [
            (both(), true),
            (both().local_ipv4(UE, Ipv4Addr::new(255, 255, 0, 0)), true),
            (
                both().local_ipv4(Ipv4Addr::new(10, 46, 0, 2), Ipv4Addr::BROADCAST),
                false,
            ),
            (
                both().remote_ipv4(Ipv4Addr::new(192, 0, 2, 9), Ipv4Addr::new(255, 255, 255, 0)),
                true,
            ),
            (both().remote_ipv4(UE, Ipv4Addr::BROADCAST), false),
            (both().protocol(17), true),
            (both().protocol(6), false),
            (both().local_ports(4000, 4000), true),
            (both().local_ports(3000, 3999), false),
            (both().remote_ports(1, 1024), true),
            (both().remote_ports(54, 65535), false),
            (
                both()
                    .protocol(17)
                    .remote_ports(53, 53)
                    .local_ports(4000, 4001),
                true,
            ),
            (
                both()
                    .protocol(17)
                    .remote_ports(53, 53)
                    .local_ports(4001, 4001),
                false,
            ),
            (both().traffic_class(0, 0xfc), true),
            (both().traffic_class(0xb8, 0xfc), false),
            (both().security_parameter_index(0x1234), false),
            (both().flow_label(0), false),
            (both().remote_ipv6(SERVER6, 64), false),
        ];
        for (filter, matched) in cases {
            assert_eq!(classes(filter, &packet), matched, "{filter:?}");
        }
    }

    #[test]
    fn an_ipv6_packet_is_read_past_its_extension_headers() {
        // The first 32 bits and the last 16
        const MASK: Ipv6Addr = Ipv6Addr::new(0xffff, 0xffff, 0, 0, 0, 0, 0, 0xffff);
        let options = (60, vec![0, 0, 1, 4, 0, 0, 0, 0]);
        let hop_by_hop = (0, vec![0, 0, 1, 4, 0, 0, 0, 0]);
        let packet = ipv6(0xb8, 0x12345, &[hop_by_hop, options.clone()], 17);
        let cases = [
            (both().remote_ipv6(SERVER6, 128), true),
            (
                both().remote_ipv6(Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 0), 32),
                true,
            ),
            (
                both().remote_ipv6(Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0), 32),
                false,
            ),
            (
                both().remote_ipv6_mask(Ipv6Addr::new(0x2001, 0xdb8, 7, 0, 0, 0, 0, 1), MASK),
                true,
            ),
            (
                both().remote_ipv6_mask(Ipv6Addr::new(0x2001, 0xdb8, 7, 0, 0, 0, 0, 2), MASK),
                false,
            ),
            (both().local_ipv6(UE6, 64), true),
            (both().local_ipv6(SERVER6, 64), false),
            (both().local_ipv4(UE, Ipv4Addr::BROADCAST), false),
            (
                both()
                    .protocol(17)
                    .local_ports(4000, 4000)
                    .remote_ports(53, 53),
                true,
            ),
            (both().protocol(60), false),
            (both().traffic_class(0xb8, 0xff), true),
            (both().flow_label(0x12345), true),
            (both().flow_label(0x12346), false),
        ];
        for (filter, matched) in cases {
            assert_eq!(classes(filter, &packet), matched, "{filter:?}");
        }
        // ESP and AH have their SPI
        let esp = ipv6(0, 0, &[options], 50);
        assert!(classes(both().security_parameter_index(0x0fa0_0035), &esp));
        assert!(classes(both().protocol(50), &esp));
        let ah = ipv6(0, 0, &[], 51);
        assert!(classes(both().security_parameter_index(0x1234), &ah));
    }

    #[test]
    fn a_packet_without_its_ports_matches_no_port_component() {
        // The second fragment of a datagram, in IPv4 and in IPv6
        let mut fragment = udp(4000, 53);
        fragment[6..8].copy_from_slice(&0x0001_u16.to_be_bytes());
        let later = (44, vec![0, 0, 0, 8, 0, 0, 0, 1]);
        let first = (44, vec![0, 0, 0, 1, 0, 0, 0, 1]);
        // A chain of extension headers that ends before the transport header
        let mut cut = ipv6(0, 0, &[(60, vec![0, 3, 0, 0, 0, 0, 0, 0])], 17);
        cut.truncate(48);
        for packet in [fragment, ipv6(0, 0, &[later], 17), cut] {
            assert!(!classes(both().remote_ports(53, 53), &packet));
            assert!(!classes(both().local_ports(0, 65535), &packet));
            // A filter without a port is compared as for any packet
            assert!(classes(both().protocol(17), &packet));
        }
        assert!(classes(
            both().remote_ports(53, 53),
            &ipv6(0, 0, &[first], 17)
        ));
    }

    #[test]
    fn components_of_both_families_match_no_packet() {
        let filter = both()
            .local_ipv4(UE, Ipv4Addr::UNSPECIFIED)
            .remote_ipv6(SERVER6, 0);
        assert!(!classes(filter, &udp(1, 2)));
        assert!(!classes(filter, &ipv6(0, 0, &[], 17)));
        assert!(classes(
            both().remote_ipv6(SERVER6, 0),
            &ipv6(0, 0, &[], 17)
        ));
    }

    #[test]
    fn a_packet_that_cannot_be_read_matches_only_a_filter_without_component() {
        for packet in [&[][..], &[0x45, 0, 0], &[0x60; 39], &[0x20; 60]] {
            assert!(classes(both(), packet));
            assert!(!classes(both().traffic_class(0, 0), packet));
        }
    }

    #[test]
    fn the_first_uplink_filter_that_matches_gives_the_target() {
        let packet = udp(4000, 53);
        let list = FilterList::new()
            .with(PacketFilter::new(Direction::Downlink), 1)
            .with(PacketFilter::new(Direction::PreRelease7), 2)
            .with(both().protocol(6), 3)
            .with(PacketFilter::new(Direction::Uplink).protocol(17), 4)
            .with(both(), 5);
        assert_eq!(list.uplink(&packet), Some(&4));
        // No filter matches: the bearer without an uplink filter, or none
        let list = FilterList::new().with(both().protocol(6), 3);
        assert_eq!(list.uplink(&packet), None);
        assert_eq!(list.clone().otherwise(7).uplink(&packet), Some(&7));
        assert_eq!(list.otherwise(7).unmatched(), Some(&7));
    }

    // An empty list does not read the packet. The result is that of a full walk.
    #[test]
    fn a_list_without_a_filter_gives_what_its_walk_gives() {
        let packet = ip::udp(
            SocketAddrV4::new(UE, 9),
            SocketAddrV4::new(SERVER, 53),
            b"query",
        );
        let packet = packet.unwrap();
        let mut frame = vec![0x02; 12];
        frame.extend_from_slice(&[0x08, 0x00]);
        frame.extend_from_slice(&packet);
        for list in [FilterList::new(), FilterList::new().otherwise(7)] {
            for octets in [&packet[..], &packet[..9], &frame, &frame[..9], &[0xff], &[]] {
                assert_eq!(list.uplink(octets), list.first(key(octets).as_ref(), None));
                let walked = match frame_keys(octets) {
                    Some((ip, ethernet)) => list.first(Some(&ip), Some(&ethernet)),
                    None => list.first(None, None),
                };
                assert_eq!(list.uplink_frame(octets), walked);
            }
        }
    }

    #[test]
    fn a_filter_keeps_its_address_masked() {
        let filter = both().remote_ipv4(
            Ipv4Addr::new(192, 0, 2, 77),
            Ipv4Addr::new(255, 255, 255, 0),
        );
        assert_eq!(
            format!("{filter:?}"),
            "PacketFilter { direction: Bidirectional, remote_address: \"192.0.2.0/255.255.255.0\" }"
        );
        let filter = both().local_ipv6(UE6, 200).flow_label(0xfff_ffff);
        assert_eq!(
            format!("{filter:?}"),
            "PacketFilter { direction: Bidirectional, local_address: \"2001:db8:64:1::2/128\", \
             flow_label: 0xfffff }"
        );
        let mask = Ipv6Addr::new(0xffff, 0, 0, 0, 0, 0, 0, 0xffff);
        let filter = both().remote_ipv6_mask(SERVER6, mask);
        assert_eq!(
            format!("{filter:?}"),
            "PacketFilter { direction: Bidirectional, remote_address: \"2001::1/ffff::ffff\" }"
        );
        let low = [2, 0, 0, 0, 0, 0];
        let filter = both()
            .destination_macs(low, [2, 0, 0, 0, 0, 0x0f])
            .source_mac(UE_MAC)
            .c_tag_vid(200)
            .s_tag_pcp_dei(Some(5), None)
            .ethertype(0x86dd);
        assert_eq!(
            format!("{filter:?}"),
            "PacketFilter { direction: Bidirectional, \
             destination_mac: 02:00:00:00:00:00..=02:00:00:00:00:0f, \
             source_mac: 02:00:00:00:00:01, c_tag_vid: 200, s_tag_pcp_dei: 0xa/0xe, \
             ethertype: 0x86dd }"
        );
        // The fields of the structures that a map holds, without padding
        assert_eq!(size_of::<Filter>(), 16 * 4 + 4 * 4 + 2 + 6);
        assert_eq!(size_of::<Key>(), 16 * 2 + 4 * 3 + 4);
        assert_eq!(size_of::<EthernetFilter>(), 8 * 4 + 2 * 3 + 5 + 5);
        assert_eq!(size_of::<EthernetKey>(), 8 * 2 + 2 * 3 + 3 + 7);
    }

    const UE_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];

    fn frame(tags: &[(u16, u16)], ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = [PEER_MAC, UE_MAC].concat();
        for (kind, control) in tags {
            frame.extend_from_slice(&kind.to_be_bytes());
            frame.extend_from_slice(&control.to_be_bytes());
        }
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn tci(pcp: u16, dei: u16, vid: u16) -> u16 {
        (pcp << 13) | (dei << 12) | vid
    }

    fn classes_frame(filter: PacketFilter, frame: &[u8]) -> bool {
        FilterList::new()
            .with(filter, ())
            .uplink_frame(frame)
            .is_some()
    }

    #[test]
    fn ethernet_padding_supplies_neither_ports_nor_spi() {
        let ports = both().local_ports(1, 65535).remote_ports(1, 65535);
        let spi = both().security_parameter_index(0x1234);
        let tags = [(0x8100, tci(5, 0, 7))];
        for port in [5060, 53] {
            let mut packet = udp(4000, port);
            assert!(classes_frame(ports, &frame(&tags, 0x0800, &packet)));
            packet[2..4].copy_from_slice(&20u16.to_be_bytes());
            assert!(!classes_frame(ports, &frame(&tags, 0x0800, &packet)));
            assert!(!classes(ports, &packet));
            let mut packet = ipv6(0, 0, &[], 17);
            packet[42..44].copy_from_slice(&port.to_be_bytes());
            assert!(classes_frame(ports, &frame(&tags, 0x86dd, &packet)));
            packet[4..6].copy_from_slice(&0u16.to_be_bytes());
            assert!(!classes_frame(ports, &frame(&tags, 0x86dd, &packet)));
        }
        let mut packet = ipv6(0, 0, &[(60, vec![0; 8])], 51);
        assert!(classes_frame(spi, &frame(&tags, 0x86dd, &packet)));
        packet[4..6].copy_from_slice(&12u16.to_be_bytes());
        assert!(!classes_frame(spi, &frame(&tags, 0x86dd, &packet)));
        // Even the next protocol is in padding.
        packet[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert!(!classes(both().protocol(51), &packet));
    }

    #[test]
    fn a_frame_matches_where_every_ethernet_component_does() {
        // An S-TAG, then two C-TAGs, of which the outermost counts
        let tags = [
            (0x88a8, tci(5, 0, 100)),
            (0x8100, tci(3, 1, 200)),
            (0x8100, tci(0, 0, 300)),
        ];
        let frame = frame(&tags, 0x0800, &udp(4000, 53));
        let other = [2, 0, 0, 0, 0, 9];
        let cases = [
            (both(), true),
            (both().destination_mac(PEER_MAC), true),
            (both().destination_mac(UE_MAC), false),
            (both().destination_macs(UE_MAC, other), true),
            (both().destination_macs(other, [2, 0, 0, 0, 0, 0x0f]), false),
            (both().source_mac(UE_MAC), true),
            (both().source_macs(PEER_MAC, other), false),
            (both().s_tag_vid(100), true),
            (both().s_tag_vid(200), false),
            (both().c_tag_vid(200), true),
            (both().c_tag_vid(300), false),
            (both().c_tag_pcp_dei(Some(3), Some(true)), true),
            (both().c_tag_pcp_dei(Some(3), Some(false)), false),
            (both().c_tag_pcp_dei(Some(3), None), true),
            (both().c_tag_pcp_dei(None, Some(true)), true),
            (both().c_tag_pcp_dei(Some(2), None), false),
            (both().s_tag_pcp_dei(Some(5), Some(false)), true),
            (both().s_tag_pcp_dei(None, Some(true)), false),
            (both().ethertype(0x0800), true),
            (both().ethertype(0x8100), false),
            // The components of IP read the packet after the tags
            (both().protocol(17).remote_ports(53, 53), true),
            (
                both().local_ipv4(UE, Ipv4Addr::BROADCAST).c_tag_vid(200),
                true,
            ),
            (both().remote_ipv4(UE, Ipv4Addr::BROADCAST), false),
            (both().remote_ipv6(SERVER6, 64), false),
        ];
        for (filter, matched) in cases {
            assert_eq!(classes_frame(filter, &frame), matched, "{filter:?}");
        }
    }

    #[test]
    fn a_frame_without_an_ip_packet_matches_no_component_of_ip() {
        let arp = frame(&[(0x8100, tci(0, 0, 7))], 0x0806, &[0; 28]);
        let cases = [
            (both(), true),
            (both().ethertype(0x0806).c_tag_vid(7), true),
            (both().destination_mac(PEER_MAC), true),
            (both().protocol(17), false),
            (both().traffic_class(0, 0), false),
            (both().remote_ports(0, 65535), false),
            (both().ethertype(0x0806).protocol(17), false),
        ];
        for (filter, matched) in cases {
            assert_eq!(classes_frame(filter, &arp), matched, "{filter:?}");
        }
        // An IPv6 EtherType of an IPv4 packet carries no IPv6 packet
        let frame = frame(&[], 0x86dd, &udp(4000, 53));
        assert!(!classes_frame(both().protocol(17), &frame));
        assert!(classes_frame(both().ethertype(0x86dd), &frame));
        assert!(classes(both().protocol(17), &ipv6(0, 0, &[], 17)));
    }

    #[test]
    fn an_ip_packet_matches_no_ethernet_component() {
        let packet = udp(4000, 53);
        assert!(classes(both(), &packet));
        assert!(classes(both().protocol(17), &packet));
        assert!(!classes(
            both().protocol(17).destination_mac(PEER_MAC),
            &packet
        ));
        assert!(!classes(both().ethertype(0x0800), &packet));
        // As the eBPF programs compare the filter with an IP packet
        let ip = both().protocol(17).c_tag_vid(1).ip_filter();
        assert_eq!(ip.families, 0);
        assert_eq!(both().protocol(17).ip_filter().families, IPV4 | IPV6);
    }

    #[test]
    fn a_frame_past_four_tags_has_no_ethertype_and_a_short_one_matches_match_all_alone() {
        let tags = [(0x8100, tci(1, 0, 11)); 5];
        let frame = frame(&tags, 0x0800, &udp(4000, 53));
        assert!(classes_frame(both().c_tag_vid(11), &frame));
        assert!(!classes_frame(both().ethertype(0x0800), &frame));
        assert!(!classes_frame(both().ethertype(0x8100), &frame));
        assert!(!classes_frame(both().protocol(17), &frame));
        let four = self::frame(&tags[..4], 0x0800, &udp(4000, 53));
        assert!(classes_frame(both().ethertype(0x0800).protocol(17), &four));
        // Shorter than an Ethernet header, or a tag cut short
        let short = &four[..13];
        assert!(classes_frame(both(), short));
        assert!(!classes_frame(both().destination_mac(PEER_MAC), short));
        let cut = &four[..15];
        assert!(classes_frame(both().destination_mac(PEER_MAC), cut));
        assert!(!classes_frame(both().c_tag_vid(11), cut));
    }
}
