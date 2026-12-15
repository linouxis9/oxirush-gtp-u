// What `filter` and the eBPF programs (`ebpf/programs.rs`, which includes
// this file) share: a packet filter as a map holds it, the key that the
// headers of a packet give, and the comparison of the two. It uses no
// library, as the programs have none.

// The bit of each component in `Filter::components`.
pub const LOCAL_ADDRESS: u16 = 1 << 0;
pub const REMOTE_ADDRESS: u16 = 1 << 1;
pub const PROTOCOL: u16 = 1 << 2;
pub const LOCAL_PORTS: u16 = 1 << 3;
pub const REMOTE_PORTS: u16 = 1 << 4;
pub const SPI: u16 = 1 << 5;
pub const TRAFFIC_CLASS: u16 = 1 << 6;
pub const FLOW_LABEL: u16 = 1 << 7;

// The family of a packet in `Key::family`, and the families that a filter
// can match in `Filter::families`: a frame that carries no IP packet that
// can be read is of none of IP. A filter with a component of IP matches no
// such frame.
pub const IPV4: u8 = 1;
pub const IPV6: u8 = 2;
pub const NOT_IP: u8 = 4;

// What a key read of its packet, in `Key::read`.
/// The source and destination ports.
pub const PORTS: u8 = 1;
/// The SPI of an ESP or AH header.
pub const HAS_SPI: u8 = 2;

/// A packet filter: each component that it has, with its bit in
/// `components`. An address takes 16 octets, an IPv4 address the first 4,
/// and is stored masked. The ports and the SPI are in host order.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C, align(8))]
pub struct Filter {
    pub local_address: [u8; 16],
    pub local_mask: [u8; 16],
    pub remote_address: [u8; 16],
    pub remote_mask: [u8; 16],
    pub flow_label: u32,
    pub spi: u32,
    pub local_ports: [u16; 2],
    pub remote_ports: [u16; 2],
    pub components: u16,
    /// The two bits of the direction field.
    pub direction: u8,
    pub families: u8,
    pub protocol: u8,
    pub traffic_class: u8,
    pub traffic_class_mask: u8,
    pub padding: u8,
}

/// What the components of a filter read of a packet: the IPv4 protocol, or
/// the IPv6 Next Header where the walk of the extension headers ended; the
/// ports and the SPI where `read` has their bit. An address takes 16
/// octets, an IPv4 address the first 4. The ports, the SPI and the flow
/// label are in host order.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct Key {
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub flow_label: u32,
    pub spi: u32,
    /// The source port, then the destination port.
    pub ports: [u16; 2],
    pub family: u8,
    pub protocol: u8,
    pub traffic_class: u8,
    pub read: u8,
}

impl Filter {
    /// Whether the uplink packet of key `key` matches the filter, whatever
    /// its direction.
    #[inline(always)]
    pub fn matches(&self, key: &Key) -> bool {
        let has = |component: u16| self.components & component != 0;
        let in_range = |[low, high]: [u16; 2], port: u16| low <= port && port <= high;
        self.families & key.family != 0
            && (!has(LOCAL_ADDRESS)
                || masked_equal(&key.source, &self.local_mask, &self.local_address))
            && (!has(REMOTE_ADDRESS)
                || masked_equal(&key.destination, &self.remote_mask, &self.remote_address))
            && (!has(PROTOCOL) || key.protocol == self.protocol)
            && (!has(LOCAL_PORTS)
                || key.read & PORTS != 0 && in_range(self.local_ports, key.ports[0]))
            && (!has(REMOTE_PORTS)
                || key.read & PORTS != 0 && in_range(self.remote_ports, key.ports[1]))
            && (!has(SPI) || key.read & HAS_SPI != 0 && key.spi == self.spi)
            && (!has(TRAFFIC_CLASS)
                || key.traffic_class & self.traffic_class_mask == self.traffic_class)
            && (!has(FLOW_LABEL) || key.flow_label == self.flow_label)
    }
}

// The bit of each Ethernet component in `EthernetFilter::components`.
pub const DESTINATION_MAC: u8 = 1 << 0;
pub const SOURCE_MAC: u8 = 1 << 1;
pub const C_TAG_VID: u8 = 1 << 2;
pub const S_TAG_VID: u8 = 1 << 3;
pub const C_TAG_PCP_DEI: u8 = 1 << 4;
pub const S_TAG_PCP_DEI: u8 = 1 << 5;
pub const ETHERTYPE: u8 = 1 << 6;

// What a key read of its frame, in `EthernetKey::read`.
/// An 802.1Q C-TAG (TPID 0x8100), the outermost.
pub const C_TAG: u8 = 1;
/// An 802.1Q S-TAG (TPID 0x88a8), the outermost.
pub const S_TAG: u8 = 2;
/// The EtherType after the tags.
pub const HAS_ETHERTYPE: u8 = 4;

/// The 802.1Q tags that a key of a frame reads at most before its
/// EtherType.
pub const TAGS: usize = 4;

/// The Ethernet components of a packet filter, each with its bit in
/// `components`. A MAC address is the number of its 48 bits; a single
/// address is the range of itself. The PCP and the DEI of a tag are the
/// four bits of the TCI after its VID, under their mask. The default has
/// no component.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(C, align(8))]
pub struct EthernetFilter {
    /// The lowest and the highest destination MAC address.
    pub destination: [u64; 2],
    /// The lowest and the highest source MAC address.
    pub source: [u64; 2],
    pub c_tag_vid: u16,
    pub s_tag_vid: u16,
    pub ethertype: u16,
    pub components: u8,
    pub c_tag_pcp_dei: u8,
    pub c_tag_pcp_dei_mask: u8,
    pub s_tag_pcp_dei: u8,
    pub s_tag_pcp_dei_mask: u8,
    pub padding: [u8; 5],
}

/// What the Ethernet components of a filter read of a frame: its MAC
/// addresses, as numbers; the VID, PCP and DEI of its outermost C-TAG and
/// S-TAG and its EtherType after the tags, where `read` has their bit.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct EthernetKey {
    pub destination: u64,
    pub source: u64,
    pub c_tag_vid: u16,
    pub s_tag_vid: u16,
    pub ethertype: u16,
    pub c_tag_pcp_dei: u8,
    pub s_tag_pcp_dei: u8,
    pub read: u8,
    pub padding: [u8; 7],
}

impl EthernetFilter {
    /// Whether the uplink frame of key `key` matches the Ethernet
    /// components of the filter, whatever its direction: the destination
    /// is the remote end's, the source the UE's.
    #[inline(always)]
    pub fn matches(&self, key: &EthernetKey) -> bool {
        let has = |component: u8| self.components & component != 0;
        let read = |what: u8| key.read & what != 0;
        // By reference: a copy of each range would take the stack of the
        // programs, which walk the filters unrolled.
        let in_range = |range: &[u64; 2], address: u64| range[0] <= address && address <= range[1];
        (!has(DESTINATION_MAC) || in_range(&self.destination, key.destination))
            && (!has(SOURCE_MAC) || in_range(&self.source, key.source))
            && (!has(C_TAG_VID) || read(C_TAG) && key.c_tag_vid == self.c_tag_vid)
            && (!has(S_TAG_VID) || read(S_TAG) && key.s_tag_vid == self.s_tag_vid)
            && (!has(C_TAG_PCP_DEI)
                || read(C_TAG) && key.c_tag_pcp_dei & self.c_tag_pcp_dei_mask == self.c_tag_pcp_dei)
            && (!has(S_TAG_PCP_DEI)
                || read(S_TAG) && key.s_tag_pcp_dei & self.s_tag_pcp_dei_mask == self.s_tag_pcp_dei)
            && (!has(ETHERTYPE) || read(HAS_ETHERTYPE) && key.ethertype == self.ethertype)
    }
}

/// Whether `address` under `mask` is `value`, compared in two words.
#[inline(always)]
fn masked_equal(address: &[u8; 16], mask: &[u8; 16], value: &[u8; 16]) -> bool {
    let half = |octets: &[u8; 16], at: usize| {
        u64::from_ne_bytes([
            octets[at],
            octets[at + 1],
            octets[at + 2],
            octets[at + 3],
            octets[at + 4],
            octets[at + 5],
            octets[at + 6],
            octets[at + 7],
        ])
    };
    half(address, 0) & half(mask, 0) == half(value, 0)
        && half(address, 8) & half(mask, 8) == half(value, 8)
}
