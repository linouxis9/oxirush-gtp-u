// The same key and packet check are used by the threads and by the
// eBPF program. Table zero means no source assignment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(C)]
pub(crate) struct Source {
    pub table: u32,
    pub address: [u8; 4],
}

impl Source {
    // Look up another TUN only for an IPv4 packet with another source.
    // The full datagram need not be linear at the eBPF hook.
    #[inline(always)]
    pub(crate) fn other(self, ip: &[u8; 20], available: u32) -> Option<Self> {
        let header = u32::from(ip[0] & 15) * 4;
        let length = u32::from(u16::from_be_bytes([ip[2], ip[3]]));
        if ip[0] >> 4 != 4 || header < 20 || length < header || length > available {
            return None;
        }
        let address = [ip[12], ip[13], ip[14], ip[15]];
        if address == self.address || address == [0; 4] {
            return None;
        }
        Some(Self {
            table: self.table,
            address,
        })
    }
}
