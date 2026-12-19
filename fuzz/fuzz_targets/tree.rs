//! What decodes as a GTP-U message comes back from its tree, whatever its
//! information elements and its extension headers.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxirush_gtp_u::tree::{self, Tree};
use oxirush_gtp_u::{OwnedPacket, Packet};

fuzz_target!(|bytes: &[u8]| {
    let Ok(packet) = Packet::decode(bytes) else {
        return;
    };
    let written = packet.to_tree();
    assert_eq!(
        tree::from_value::<OwnedPacket>(&written).as_ref(),
        Ok(&packet)
    );
});
