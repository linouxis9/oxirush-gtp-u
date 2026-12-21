//! Packet filters, and the classification of a UE's uplink packets by them.
//!
//! In 5GS a UE sends an uplink packet of a PDU session with the QFI of the
//! first QoS rule, in increasing order of precedence, that has a packet
//! filter for the uplink that the packet matches, and discards a packet
//! that no rule takes (TS 24.501 §6.2.5.1.3, TS 23.501 §5.7.1.5). In EPS it
//! sends the packet on the bearer of the first uplink filter of the PDN
//! connection's TFTs that it matches, in increasing order of evaluation
//! precedence, else on the bearer that has no uplink filter, and discards
//! it where every bearer has one (TS 23.401 §4.7.2.1).
//!
//! A [`FilterList`] holds the filters in the order of that walk, each with
//! its target, a QFI or a bearer, and the target of a packet that matches
//! none, if it has one. [`FilterList::uplink`] classes a packet, and
//! [`FilterList::uplink_frame`] a frame of an Ethernet session. A
//! [`PacketFilter`] has the components of TS 24.501 §9.11.4.13 and TS 24.008
//! §10.5.6.12 that read an IP packet, but the (S)RTP multiplexed media
//! identification information (type 0x91 of TS 24.501), and those of
//! TS 24.501 that read an Ethernet frame; a filter has each component at
//! most once, and matches a packet that every component that it has
//! matches.
//!
//! ```
//! use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
//! use oxirush_gtp_u::ip;
//!
//! // QoS flow 5 takes the UE's UDP to port 5060, and the default rule,
//! // whose filter matches all, takes the rest with QFI 9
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
//! // Without the default rule's filter, the UE discards the query
//! let rules = FilterList::new().with(sip, 5);
//! assert_eq!(rules.uplink(&query), None);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use matcher::{
    C_TAG, C_TAG_PCP_DEI, C_TAG_VID, DESTINATION_MAC, ETHERTYPE, EthernetFilter, EthernetKey,
    FLOW_LABEL, Filter, HAS_ETHERTYPE, HAS_SPI, IPV4, IPV6, Key, LOCAL_ADDRESS, LOCAL_PORTS,
    NOT_IP, PORTS, PROTOCOL, REMOTE_ADDRESS, REMOTE_PORTS, S_TAG, S_TAG_PCP_DEI, S_TAG_VID,
    SOURCE_MAC, SPI, TRAFFIC_CLASS,
};

use crate::ethernet::{self, Frame};

pub(crate) mod matcher;

/// The direction of a packet filter: bits 6 and 5 of its first octet
/// (TS 24.008 §10.5.6.12, TS 24.501 §9.11.4.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Direction {
    /// 00: a "pre Rel-7 TFT filter" in EPS, reserved in 5GS. It is not
    /// evaluated for the uplink.
    PreRelease7 = 0,
    /// 01: downlink only, never evaluated for the uplink.
    Downlink = 1,
    /// 10: uplink only.
    Uplink = 2,
    /// 11: both directions.
    Bidirectional = 3,
}

impl Direction {
    /// The direction of the two bits `bits`, as bits 2 and 1 of the value.
    pub fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::PreRelease7,
            1 => Self::Downlink,
            2 => Self::Uplink,
            _ => Self::Bidirectional,
        }
    }

    /// Whether a filter of this direction is evaluated for the uplink.
    pub fn is_uplink(self) -> bool {
        matches!(self, Self::Uplink | Self::Bidirectional)
    }
}

/// A packet filter of a QoS rule or of a TFT, as its components read an IP
/// packet or an Ethernet frame. The local address and ports are the UE's,
/// the remote ones its peer's: an uplink packet's source and destination.
/// A frame's destination MAC address is the remote end's, and its source
/// the UE's.
///
/// A filter without a component matches every packet: it is the filter
/// whose one component is "match-all". An address component of IPv4, or
/// of IPv6, restricts the filter to that family, and so does a flow label
/// to IPv6: a filter with components of both families matches no packet.
/// A component of IP matches no frame that carries no IP packet, and an
/// Ethernet component no IP packet of a TUN. A port component matches no
/// packet whose ports cannot be read, such as a fragment after the first,
/// and the security parameter index none whose ESP or AH header cannot be.
/// The structure has a fixed size, with a bit for each component that it
/// has, and the eBPF fast path compares a packet with it as
/// [`FilterList::uplink`] does.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketFilter {
    ip: Filter,
    ethernet: EthernetFilter,
}

impl PacketFilter {
    /// A filter of direction `direction` without a component, which matches
    /// all packets.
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
        }
    }

    /// The filter's direction.
    pub fn direction(&self) -> Direction {
        Direction::from_bits(self.ip.direction)
    }

    /// Whether the filter has no component, and so matches all packets.
    pub fn matches_all(&self) -> bool {
        self.ip.components == 0 && self.ethernet.components == 0
    }

    /// The filter as the eBPF programs compare an IP packet with it: one
    /// with an Ethernet component matches none.
    #[cfg_attr(not(fast_path), allow(dead_code))]
    pub(crate) fn ip_filter(&self) -> Filter {
        let mut filter = self.ip;
        if self.ethernet.components != 0 {
            filter.families = 0;
        }
        filter
    }

    /// The filter as the eBPF programs compare a TAP's frame with it: its
    /// components of IP, which read the frame's IP packet, and those of
    /// Ethernet.
    #[cfg_attr(not(fast_path), allow(dead_code))]
    pub(crate) fn frame_filter(&self) -> (Filter, EthernetFilter) {
        (self.ip, self.ethernet)
    }

    /// With the component "IPv4 local address": the UE's address, under
    /// `mask`.
    pub fn local_ipv4(mut self, address: Ipv4Addr, mask: Ipv4Addr) -> Self {
        (self.ip.local_address, self.ip.local_mask) = ipv4(address, mask);
        self.with_family(LOCAL_ADDRESS, IPV4)
    }

    /// With the component "IPv4 remote address": the peer's address, under
    /// `mask`.
    pub fn remote_ipv4(mut self, address: Ipv4Addr, mask: Ipv4Addr) -> Self {
        (self.ip.remote_address, self.ip.remote_mask) = ipv4(address, mask);
        self.with_family(REMOTE_ADDRESS, IPV4)
    }

    /// With the component "IPv6 local address/prefix length": the UE's
    /// address, of which the first `prefix_length` bits are compared, at
    /// most 128.
    pub fn local_ipv6(mut self, address: Ipv6Addr, prefix_length: u8) -> Self {
        (self.ip.local_address, self.ip.local_mask) = ipv6(address, prefix_length);
        self.with_family(LOCAL_ADDRESS, IPV6)
    }

    /// With the component "IPv6 remote address/prefix length": the peer's
    /// address, of which the first `prefix_length` bits are compared, at
    /// most 128.
    pub fn remote_ipv6(mut self, address: Ipv6Addr, prefix_length: u8) -> Self {
        (self.ip.remote_address, self.ip.remote_mask) = ipv6(address, prefix_length);
        self.with_family(REMOTE_ADDRESS, IPV6)
    }

    /// With the component "IPv6 remote address": the peer's address, under
    /// `mask`.
    pub fn remote_ipv6_mask(mut self, address: Ipv6Addr, mask: Ipv6Addr) -> Self {
        self.ip.remote_mask = mask.octets();
        self.ip.remote_address = masked(&address.octets(), &self.ip.remote_mask);
        self.with_family(REMOTE_ADDRESS, IPV6)
    }

    /// With the component "protocol identifier/next header": the protocol
    /// of an IPv4 packet; of an IPv6 packet, the Next Header after its
    /// extension headers of RFC 8200 §4 but AH and ESP, whose SPI the
    /// component "security parameter index" reads, or the last that can be
    /// read where the packet ends among them.
    pub fn protocol(mut self, protocol: u8) -> Self {
        self.ip.protocol = protocol;
        self.with(PROTOCOL)
    }

    /// With the component "local port range", from `low` to `high`, both
    /// included; "single local port" where they are equal. It reads the
    /// source port of TCP, UDP, UDP-Lite, SCTP and DCCP.
    pub fn local_ports(mut self, low: u16, high: u16) -> Self {
        self.ip.local_ports = [low, high];
        self.with(LOCAL_PORTS)
    }

    /// With the component "remote port range", from `low` to `high`, both
    /// included; "single remote port" where they are equal. It reads the
    /// destination port of TCP, UDP, UDP-Lite, SCTP and DCCP.
    pub fn remote_ports(mut self, low: u16, high: u16) -> Self {
        self.ip.remote_ports = [low, high];
        self.with(REMOTE_PORTS)
    }

    /// With the component "security parameter index": the SPI of an ESP
    /// or an AH header.
    pub fn security_parameter_index(mut self, spi: u32) -> Self {
        self.ip.spi = spi;
        self.with(SPI)
    }

    /// With the component "type of service/traffic class": the bits of
    /// `mask` of the IPv4 Type of Service or the IPv6 Traffic Class are
    /// those of `value`.
    pub fn traffic_class(mut self, value: u8, mask: u8) -> Self {
        (self.ip.traffic_class, self.ip.traffic_class_mask) = (value & mask, mask);
        self.with(TRAFFIC_CLASS)
    }

    /// With the component "flow label": the 20 bits of the IPv6 Flow Label
    /// of `label`.
    pub fn flow_label(mut self, label: u32) -> Self {
        self.ip.flow_label = label & 0xf_ffff;
        self.with_family(FLOW_LABEL, IPV6)
    }

    /// With the component "destination MAC address": the remote end's.
    pub fn destination_mac(self, address: [u8; 6]) -> Self {
        self.destination_macs(address, address)
    }

    /// With the component "destination MAC address range", from `low` to
    /// `high`, both included.
    pub fn destination_macs(mut self, low: [u8; 6], high: [u8; 6]) -> Self {
        self.ethernet.destination = [number(low), number(high)];
        self.with_ethernet(DESTINATION_MAC)
    }

    /// With the component "source MAC address": the UE's.
    pub fn source_mac(self, address: [u8; 6]) -> Self {
        self.source_macs(address, address)
    }

    /// With the component "source MAC address range", from `low` to
    /// `high`, both included.
    pub fn source_macs(mut self, low: [u8; 6], high: [u8; 6]) -> Self {
        self.ethernet.source = [number(low), number(high)];
        self.with_ethernet(SOURCE_MAC)
    }

    /// With the component "802.1Q C-TAG VID": the 12 bits of `vid`, which
    /// the outermost C-TAG of a frame has.
    pub fn c_tag_vid(mut self, vid: u16) -> Self {
        self.ethernet.c_tag_vid = vid & 0x0fff;
        self.with_ethernet(C_TAG_VID)
    }

    /// With the component "802.1Q S-TAG VID": the 12 bits of `vid`, which
    /// the outermost S-TAG of a frame has.
    pub fn s_tag_vid(mut self, vid: u16) -> Self {
        self.ethernet.s_tag_vid = vid & 0x0fff;
        self.with_ethernet(S_TAG_VID)
    }

    /// With the component "802.1Q C-TAG PCP/DEI" of the outermost C-TAG of
    /// a frame: the 3 bits of `pcp` and `dei` where both are given, and
    /// "extended 802.1Q C-TAG PCP/DEI" where one is not.
    pub fn c_tag_pcp_dei(mut self, pcp: Option<u8>, dei: Option<bool>) -> Self {
        (
            self.ethernet.c_tag_pcp_dei,
            self.ethernet.c_tag_pcp_dei_mask,
        ) = pcp_dei(pcp, dei);
        self.with_ethernet(C_TAG_PCP_DEI)
    }

    /// With the component "802.1Q S-TAG PCP/DEI" of the outermost S-TAG of
    /// a frame: the 3 bits of `pcp` and `dei` where both are given, and
    /// "extended 802.1Q S-TAG PCP/DEI" where one is not.
    pub fn s_tag_pcp_dei(mut self, pcp: Option<u8>, dei: Option<bool>) -> Self {
        (
            self.ethernet.s_tag_pcp_dei,
            self.ethernet.s_tag_pcp_dei_mask,
        ) = pcp_dei(pcp, dei);
        self.with_ethernet(S_TAG_PCP_DEI)
    }

    /// With the component "Ethertype": the EtherType of a frame after its
    /// 802.1Q tags, four at most.
    pub fn ethertype(mut self, ethertype: u16) -> Self {
        self.ethernet.ethertype = ethertype;
        self.with_ethernet(ETHERTYPE)
    }

    /// With component `component` of IP, which a frame without an IP
    /// packet does not have.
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

    /// Whether the uplink packet of key `key`, or the frame of keys
    /// `frame` and `key`, matches the filter, whatever its direction. A
    /// packet or a frame without a key, whose header cannot be read,
    /// matches only a filter without a component.
    fn matches(&self, key: Option<&Key>, frame: Option<&EthernetKey>) -> bool {
        match (key, frame) {
            (Some(key), Some(frame)) => self.ip.matches(key) && self.ethernet.matches(frame),
            (Some(key), None) => self.ip.matches(key) && self.ethernet.components == 0,
            (None, _) => self.matches_all(),
        }
    }
}

/// A MAC address as the number of its 48 bits.
fn number(address: [u8; 6]) -> u64 {
    let [a, b, c, d, e, f] = address;
    u64::from_be_bytes([0, 0, a, b, c, d, e, f])
}

/// The value and the mask of the four bits of a tag's PCP and DEI.
fn pcp_dei(pcp: Option<u8>, dei: Option<bool>) -> (u8, u8) {
    let pcp = pcp.map_or((0, 0), |pcp| ((pcp & 0x07) << 1, 0x0e));
    let dei = dei.map_or((0, 0), |dei| (u8::from(dei), 0x01));
    (pcp.0 | dei.0, pcp.1 | dei.1)
}

impl fmt::Debug for PacketFilter {
    /// The direction and the components that the filter has.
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
        debug.finish()
    }
}

/// A MAC address of 48 bits, as `Debug` prints it.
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

/// An IPv4 address and its mask as the 16 octets of a filter, the address
/// masked.
fn ipv4(address: Ipv4Addr, mask: Ipv4Addr) -> ([u8; 16], [u8; 16]) {
    let (mut wide_address, mut wide_mask) = ([0; 16], [0; 16]);
    wide_mask[..4].copy_from_slice(&mask.octets());
    wide_address[..4].copy_from_slice(&address.octets());
    (masked(&wide_address, &wide_mask), wide_mask)
}

/// An IPv6 address and the mask of its prefix length, the address masked.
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

/// The packet filters of a session's QoS rules or TFTs in the order in
/// which a UE evaluates them, each with its target, and the target of a
/// packet that matches none of them, if any.
///
/// The filters are in increasing order of the precedence of their QoS rule
/// in 5GS, and of their evaluation precedence in EPS. A 5GS list has no
/// target for an unmatched packet, which the UE discards. An EPS list has
/// the bearer without an uplink filter, where there is one.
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

impl<T> FilterList<T> {
    /// A list without a filter, which discards every packet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The list with `filter` at its end, of target `target`.
    pub fn with(mut self, filter: PacketFilter, target: T) -> Self {
        self.push(filter, target);
        self
    }

    /// Put `filter`, of target `target`, at the end of the list.
    pub fn push(&mut self, filter: PacketFilter, target: T) {
        self.entries.push((filter, target));
    }

    /// The list with `target` for a packet that matches none of its
    /// filters: the EPS bearer that has no uplink filter.
    pub fn otherwise(mut self, target: T) -> Self {
        self.otherwise = Some(target);
        self
    }

    /// The filters with their targets, in the order of the walk.
    pub fn entries(&self) -> &[(PacketFilter, T)] {
        &self.entries
    }

    /// The target of a packet that matches no filter; `None` where the UE
    /// discards it.
    pub fn unmatched(&self) -> Option<&T> {
        self.otherwise.as_ref()
    }

    /// The target of the uplink IP packet `packet`: that of the first
    /// filter for the uplink, of direction uplink or both, that it matches,
    /// else the target of an unmatched packet. `None` where the UE discards
    /// the packet. A packet whose IP header cannot be read matches only a
    /// filter without a component, and an IP packet no filter with an
    /// Ethernet component.
    pub fn uplink(&self, packet: &[u8]) -> Option<&T> {
        // Most tunnels have no filter: their packets need no key.
        if self.entries.is_empty() {
            return self.unmatched();
        }
        self.first(key(packet).as_ref(), None)
    }

    /// The target of the uplink frame `frame` of an Ethernet session, as
    /// [`uplink`](Self::uplink) gives a packet's. The components of IP read
    /// the IPv4 or IPv6 packet that the frame carries after its 802.1Q
    /// tags, four at most. A frame shorter than an Ethernet header matches
    /// only a filter without a component.
    ///
    /// ```
    /// use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
    ///
    /// // 5G: QFI 5 takes what the UE sends on VLAN 100, QFI 9 the rest
    /// let vlan = PacketFilter::new(Direction::Bidirectional).c_tag_vid(100);
    /// let rules = FilterList::new().with(vlan, 5).otherwise(9);
    /// let mut frame = [0; 46];
    /// frame[..6].fill(0xff); // to all
    /// frame[12..18].copy_from_slice(&[0x81, 0x00, 0x00, 100, 0x08, 0x06]); // C-TAG, then ARP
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
            .find(|(filter, _)| filter.direction().is_uplink() && filter.matches(key, frame))
            .map(|(_, target)| target)
            .or(self.otherwise.as_ref())
    }
}

/// The keys of the frame `frame`: of the IP packet that it carries, of
/// family [`NOT_IP`] where it carries none that can be read, and of its
/// Ethernet header. `None` where the frame is shorter than its header.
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
        source: [0; 16],
        destination: [0; 16],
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

/// The key of the IP packet `packet`, which its filters compare; `None`
/// where its IP header cannot be read.
fn key(packet: &[u8]) -> Option<Key> {
    match packet.first()? >> 4 {
        4 => ipv4_key(packet),
        6 => ipv6_key(packet),
        _ => None,
    }
}

fn ipv4_key(packet: &[u8]) -> Option<Key> {
    let header_length = usize::from(packet.first()? & 0x0f) * 4;
    if header_length < 20 || packet.len() < header_length {
        return None;
    }
    let (mut source, mut destination) = ([0; 16], [0; 16]);
    source[..4].copy_from_slice(&packet[12..16]);
    destination[..4].copy_from_slice(&packet[16..20]);
    let protocol = packet[9];
    let mut key = Key {
        source,
        destination,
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
    let (mut next, mut at) = (header[6], 40);
    // The extension headers (RFC 8200 §4) before the transport header,
    // but AH and ESP, which `transport` reads.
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
        source: header[8..24].try_into().ok()?,
        destination: header[24..40].try_into().ok()?,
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

/// Read into `key` the ports, or the SPI, of the transport header `header`
/// of the key's protocol, where it is long enough to have them.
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

    /// An IPv6 packet of the UE to the server: `extensions` (Next Header,
    /// octets) after the fixed header, then a header of protocol `protocol`.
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

    /// A list without a filter does not read the packet, and gives what the
    /// walk over its filters gives.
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

    /// A frame of the UE to its peer, with `tags` (TPID, TCI) before the
    /// EtherType `ethertype` and `payload`.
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

    /// The TCI of PCP `pcp`, DEI `dei` and VID `vid`.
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
