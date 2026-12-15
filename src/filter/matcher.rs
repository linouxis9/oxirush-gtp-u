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
// can match in `Filter::families`.
pub const IPV4: u8 = 1;
pub const IPV6: u8 = 2;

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
