//! Decoding an ICMPv6 message never panics, and what decodes encodes back to
//! the same message, which its tree gives back too; checking it as a host
//! takes it never panics either.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxirush_gtp_u::icmp::{self, Icmpv6};
use oxirush_gtp_u::tree::{self, Tree};

fuzz_target!(|bytes: &[u8]| {
    let _ = icmp::parse_echo(bytes);
    let Ok(message) = Icmpv6::decode(bytes) else {
        return;
    };
    let _ = message.validate();
    let encoded = message.encode().expect("a decoded message encodes");
    assert!(encoded.len() <= bytes.len());
    assert_eq!(Icmpv6::decode(&encoded).as_ref(), Ok(&message));
    let written = message.to_tree();
    assert_eq!(tree::from_value::<Icmpv6>(&written).as_ref(), Ok(&message));
});
