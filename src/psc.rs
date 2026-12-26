// The codec and both forwarding paths share this check (TS 38.415 §5.5.2).
pub(crate) const DOWNLINK: u8 = 0;
pub(crate) const UPLINK: u8 = 1;

// A one-word PDU Session Container has room for only two content octets.
// Leave other PDU types to the full decoder.
#[inline(always)]
pub(crate) fn short(flags: u8, octet: u8) -> bool {
    match flags >> 4 {
        DOWNLINK => flags & 0x0e == 0 && octet & 0x80 == 0,
        UPLINK => flags & 0x0f == 0 && octet & 0xc0 == 0,
        _ => false,
    }
}
