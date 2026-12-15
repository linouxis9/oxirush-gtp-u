//! A packet that a TUN with offloads gives, whatever its `virtio_net_hdr`,
//! is cut without a panic into packets that fill what is written, each
//! after its room: every one but the last of the length of the first, and
//! each a whole IP packet of its own length where the packet was cut.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxirush_gtp_u::data_path::fuzzing::split;

fuzz_target!(|bytes: &[u8]| {
    let Some((head, packet)) = bytes.split_first_chunk::<11>() else {
        return;
    };
    let vnet: &[u8; 10] = head[..10].try_into().unwrap();
    let before = usize::from(head[10] % 64);
    let (out, lengths) = split(vnet, packet, before);
    assert!(!lengths.is_empty());
    assert_eq!(
        out.len(),
        lengths.iter().map(|length| length + before).sum::<usize>()
    );
    if lengths.len() == 1 {
        // A packet that stands for one keeps its length.
        assert_eq!(lengths[0], packet.len());
        return;
    }
    let (last, others) = lengths.split_last().unwrap();
    assert!(others.iter().all(|length| *length == lengths[0]));
    assert!(*last <= lengths[0]);
    let mut at = 0;
    for length in &lengths {
        let segment = &out[at + before..at + before + length];
        let written = match segment[0] >> 4 {
            4 => usize::from(u16::from_be_bytes([segment[2], segment[3]])),
            6 => usize::from(u16::from_be_bytes([segment[4], segment[5]])) + 40,
            version => panic!("a cut packet of IP version {version}"),
        };
        assert_eq!(written, *length);
        at += before + length;
    }
});
