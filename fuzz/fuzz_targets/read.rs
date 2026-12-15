//! Whatever the octets, the reading of a packet that the threads may join
//! with others of its flow does not panic, and finds a TCP segment or,
//! where asked, a UDP datagram, with sound checksums, whose payload is not
//! empty, after an IP header of 20 or 40 octets.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxirush_gtp_u::data_path::fuzzing::read;

/// The ones' complement sum of RFC 1071 over `octets`, on `sum`.
fn sum(mut sum: u32, octets: &[u8]) -> u16 {
    for pair in octets.chunks(2) {
        sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fuzz_target!(|bytes: &[u8]| {
    let Some((first, packet)) = bytes.split_first() else {
        return;
    };
    let udp = first & 1 == 1;
    let Some((protocol, start, headers)) = read(packet, udp) else {
        return;
    };
    assert!(protocol == 6 || udp && protocol == 17);
    assert_eq!(start, if packet[0] >> 4 == 4 { 20 } else { 40 });
    assert!(start < headers && headers < packet.len());
    // The pseudo-header's sum, then the upper-layer packet's.
    let length = (packet.len() - start) as u32;
    let addresses = if start == 20 {
        assert_eq!(sum(0, &packet[..20]), 0xffff);
        &packet[12..20]
    } else {
        &packet[8..40]
    };
    let pseudo = u32::from(sum(u32::from(protocol) + length, addresses));
    assert_eq!(sum(pseudo, &packet[start..]), 0xffff);
});
