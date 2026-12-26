//! Whatever the datagram, the threads carry it only as a G-PDU whose length
//! is the datagram's, with its own TEID, whose inner IP packet, or frame
//! into a TAP, starts after its header, its optional fields and at most one
//! PDU Session Container.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxirush_gtp_u::Packet;
use oxirush_gtp_u::data_path::fuzzing::carried_downlink;

fuzz_target!(|bytes: &[u8]| {
    let Some((first, datagram)) = bytes.split_first() else {
        return;
    };
    let frames = first & 0b100 != 0;
    let echo_replies = first & 0b1000 != 0;
    let Some((teid, start)) = carried_downlink(datagram, first & 0b11, frames, echo_replies) else {
        return;
    };
    assert_eq!(datagram[0] >> 4, 3);
    assert_eq!(datagram[1], 0xff);
    assert_eq!(
        usize::from(u16::from_be_bytes([datagram[2], datagram[3]])) + 8,
        datagram.len()
    );
    assert_eq!(teid.to_be_bytes(), datagram[4..8]);
    assert!([8, 12, 16].contains(&start));
    let packet = Packet::decode(datagram).unwrap();
    assert_eq!(packet.teid, teid);
    assert_eq!(packet.payload, &datagram[start..]);
    if frames {
        assert!(datagram.len() >= start + 34);
    } else {
        assert!(matches!(
            datagram.get(start).map(|first| first >> 4),
            Some(4 | 6)
        ));
    }
});
