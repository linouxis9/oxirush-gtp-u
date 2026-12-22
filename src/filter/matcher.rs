// Shared by `filter` and the eBPF programs (`ebpf/programs.rs` includes this
// file), so it uses no library. A filter as a map holds it, the key of a
// packet, and how they compare.

// The bit of each component in `Filter::components`.
pub const LOCAL_ADDRESS: u16 = 1 << 0;
pub const REMOTE_ADDRESS: u16 = 1 << 1;
pub const PROTOCOL: u16 = 1 << 2;
pub const LOCAL_PORTS: u16 = 1 << 3;
pub const REMOTE_PORTS: u16 = 1 << 4;
pub const SPI: u16 = 1 << 5;
pub const TRAFFIC_CLASS: u16 = 1 << 6;
pub const FLOW_LABEL: u16 = 1 << 7;

// The values of `Key::family`, and the bits of `Filter::families`.
pub const IPV4: u8 = 1;
pub const IPV6: u8 = 2;
pub const NOT_IP: u8 = 4;

// Bits of `Key::read`.
pub const PORTS: u8 = 1;
pub const HAS_SPI: u8 = 2;

// `components` has a bit for each component that is set. Addresses are masked,
// and an IPv4 address takes the first 4 octets. Ports and SPI are in host
// order.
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
    pub direction: u8,
    pub families: u8,
    pub protocol: u8,
    pub traffic_class: u8,
    pub traffic_class_mask: u8,
    pub padding: u8,
}

// The fields of a packet that a filter reads. Each address is in the two words
// of [`words`]. `read` says whether the ports or the SPI were read. `protocol`
// is the last Next Header in IPv6. Ports, SPI and flow label are in host order.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct Key {
    pub source: [u64; 2],
    pub destination: [u64; 2],
    pub flow_label: u32,
    pub spi: u32,
    // Source, then destination.
    pub ports: [u16; 2],
    pub family: u8,
    pub protocol: u8,
    pub traffic_class: u8,
    pub read: u8,
}

impl Filter {
    // Ignores the direction.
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

// Bits of `EthernetKey::read`. C-TAG is TPID 0x8100, S-TAG 0x88a8.
pub const C_TAG: u8 = 1;
pub const S_TAG: u8 = 2;
pub const HAS_ETHERTYPE: u8 = 4;

// The most 802.1Q tags read before the EtherType.
pub const TAGS: usize = 4;

// `components` has a bit for each component that is set. A MAC address is its
// 48 bits as a number. A TCI is compared under its mask, without the VID.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(C, align(8))]
pub struct EthernetFilter {
    // Lowest and highest.
    pub destination: [u64; 2],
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

// `read` says which tags and whether the EtherType were read. Only the
// outermost tag of each kind counts.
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
    // Ignores the direction. The destination is the remote end, the source the
    // UE.
    #[inline(always)]
    pub fn matches(&self, key: &EthernetKey) -> bool {
        let has = |component: u8| self.components & component != 0;
        let read = |what: u8| key.read & what != 0;
        // By reference: copies would exceed the stack of the programs, which unroll
        // the walk over the filters.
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

#[inline(always)]
fn masked_equal(address: &[u64; 2], mask: &[u8; 16], value: &[u8; 16]) -> bool {
    let (mask, value) = (words(mask), words(value));
    address[0] & mask[0] == value[0] && address[1] & mask[1] == value[1]
}

// The octets in the order of memory, as two words.
#[inline(always)]
pub fn words(octets: &[u8; 16]) -> [u64; 2] {
    let word = |at: usize| {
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
    [word(0), word(8)]
}
