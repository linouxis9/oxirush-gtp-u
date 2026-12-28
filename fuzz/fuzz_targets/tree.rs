//! What decodes as a GTP-U message comes back from its tree, whatever its
//! information elements and its extension headers.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxirush_gtp_u::Packet;

fuzz_target!(|bytes: &[u8]| {
    let Ok(packet) = Packet::decode(bytes) else {
        return;
    };
    let written = packet.to_tree();
    assert_eq!(Packet::from_tree(&written).as_ref(), Ok(&packet));
});
