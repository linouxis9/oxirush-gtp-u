//! Fragments of any header length, offset and length never stop the reassembly,
//! and each packet that comes out is whole: its length field and its header
//! checksum are right, and it is no fragment.
#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use oxirush_gtp_u::ip::{self, Reassembly};

// The octets that describe one fragment.
const RECORD: usize = 8;

fuzz_target!(|bytes: &[u8]| {
    let start = Instant::now();
    let mut reassembly = Reassembly::new();
    // As it came from the network
    reassembly.push(bytes, start);
    let mut now = start;
    let mut end = 0;
    for record in bytes.chunks_exact(RECORD) {
        let packet = fragment(record.try_into().unwrap(), &mut end);
        now += Duration::from_secs(u64::from(record[7] >> 4));
        if let Some(whole) = reassembly.push(&packet, now) {
            check(&whole);
        }
    }
    assert!(reassembly.dropped() <= (bytes.len() / RECORD + 1) as u64);
});

// `end` is where the data of the fragment before ended.
fn fragment(record: [u8; RECORD], end: &mut usize) -> Vec<u8> {
    let [
        kind,
        class,
        offset,
        offset_low,
        length,
        length_low,
        identification,
        how,
    ] = record;
    let ipv4 = kind & 0x20 == 0;
    let more = kind & 0x10 != 0;
    let header_len = if ipv4 {
        20 + usize::from(kind % 11) * 4
    } else {
        8
    };
    // Most fragments start where the one before ended, because fragments at any
    // place never make a packet.
    let offset = match how & 1 {
        0 if *end <= 0xfff8 => *end & !7,
        _ => usize::from(u16::from_be_bytes([offset, offset_low])) & !7,
    };
    let mut length = usize::from(u16::from_be_bytes([length, length_low]));
    // And most end within the longest packet, some at its last octet.
    if how & 2 == 0 {
        length = length.min(65_535 - header_len.min(65_535 - offset) - offset);
    }
    length = length.min(65_535 - header_len);
    if more {
        length &= !7;
    }
    *end = offset + length;
    let units = (offset / 8) as u16;
    if ipv4 {
        let mut packet = vec![0; header_len + length];
        packet[0] = 0x40 | (header_len / 4) as u8;
        packet[1] = class;
        let total = packet.len() as u16;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[5] = identification % 4;
        let field = units | if more { 0x2000 } else { 0 };
        packet[6..8].copy_from_slice(&field.to_be_bytes());
        let sum = ip::checksum(&[&packet[..header_len]]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet
    } else {
        let mut packet = vec![0; 40 + header_len + length];
        packet[0] = 0x60 | class >> 4;
        packet[1] = class << 4;
        let payload = (header_len + length) as u16;
        packet[4..6].copy_from_slice(&payload.to_be_bytes());
        packet[6] = 44;
        packet[40] = 17;
        let field = units << 3 | u16::from(more);
        packet[42..44].copy_from_slice(&field.to_be_bytes());
        packet[47] = identification % 4;
        packet
    }
}

fn check(packet: &[u8]) {
    assert_eq!(ip::fragment_protocol(packet), None);
    let written = match packet[0] >> 4 {
        4 => {
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            assert_eq!(ip::checksum(&[&packet[..header_len]]), 0);
            usize::from(u16::from_be_bytes([packet[2], packet[3]]))
        }
        _ => usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40,
    };
    assert_eq!(written, packet.len());
}
