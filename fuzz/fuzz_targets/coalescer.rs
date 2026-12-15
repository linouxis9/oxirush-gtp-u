//! Whatever the packets, the threads write each to its TUN's queue once,
//! alone or joined with others of its flow, after a `virtio_net_hdr`: the
//! writes of a queue stand for as many packets and as many octets as came
//! for it, and a joined packet cuts back into as many packets, each one
//! that the threads could have joined, with sound checksums.
//!
//! The input is a flag octet, then packets: a queue, a mode, a length of
//! two octets, and the packet. A mode with its lowest bit makes the IP
//! lengths and the checksums sound, so that packets join; with its next
//! bit, a TCP segment follows the last one of its queue in sequence.
#![no_main]

use std::collections::HashMap;

use libfuzzer_sys::fuzz_target;
use oxirush_gtp_u::data_path::fuzzing::{coalesce, read, split};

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

/// Where the upper-layer header of `packet` starts and its protocol, for
/// an IPv4 header of 20 octets or an IPv6 one.
fn upper(packet: &[u8]) -> Option<(usize, u8)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 && packet[0] & 0x0f == 5 => Some((20, packet[9])),
        6 if packet.len() >= 40 => Some((40, packet[6])),
        _ => None,
    }
}

/// Make the lengths and the checksums of `packet` sound.
fn repair(packet: &mut [u8]) {
    let Some((start, protocol)) = upper(packet) else {
        return;
    };
    let length = packet.len();
    if start == 20 {
        packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        packet[10..12].fill(0);
        let checksum = !sum(0, &packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    } else {
        packet[4..6].copy_from_slice(&((length - 40) as u16).to_be_bytes());
    }
    let field = match protocol {
        6 if length >= start + 20 => start + 16,
        17 if length >= start + 8 => {
            let udp = (length - start) as u16;
            packet[start + 4..start + 6].copy_from_slice(&udp.to_be_bytes());
            start + 6
        }
        _ => return,
    };
    packet[field..field + 2].fill(0);
    let addresses = if start == 20 {
        &packet[12..20]
    } else {
        &packet[8..40]
    };
    let pseudo = sum(u32::from(protocol) + (length - start) as u32, addresses);
    let mut checksum = !sum(u32::from(pseudo), &packet[start..]);
    if protocol == 17 && checksum == 0 {
        checksum = 0xffff;
    }
    packet[field..field + 2].copy_from_slice(&checksum.to_be_bytes());
}

fuzz_target!(|bytes: &[u8]| {
    let Some((flags, mut rest)) = bytes.split_first() else {
        return;
    };
    let udp = flags & 1 == 1;
    let mut packets: Vec<(i32, Vec<u8>)> = Vec::new();
    // The sequence number that follows the last TCP segment of each queue.
    let mut next: HashMap<i32, u32> = HashMap::new();
    while let Some((head, after)) = rest.split_first_chunk::<4>() {
        let length = usize::from(u16::from_be_bytes([head[2], head[3]])).min(after.len());
        let (queue, mode) = (i32::from(head[0] % 4), head[1]);
        let mut packet = after[..length].to_vec();
        rest = &after[length..];
        if let Some((start, 6)) = upper(&packet)
            && packet.len() >= start + 20
        {
            let offset = usize::from(packet[start + 12] >> 4) * 4;
            if mode & 2 != 0
                && let Some(sequence) = next.get(&queue)
            {
                packet[start + 4..start + 8].copy_from_slice(&sequence.to_be_bytes());
            }
            let sequence = u32::from_be_bytes(packet[start + 4..start + 8].try_into().unwrap());
            let payload = packet.len().saturating_sub(start + offset) as u32;
            next.insert(queue, sequence.wrapping_add(payload));
        }
        if mode & 1 != 0 {
            repair(&mut packet);
        }
        packets.push((queue, packet));
    }
    let given: Vec<(i32, &[u8])> = (packets.iter())
        .map(|(queue, packet)| (*queue, packet.as_slice()))
        .collect();
    let written = coalesce(&given, udp);
    let (mut came, mut went) = (HashMap::new(), HashMap::new());
    for (queue, packet) in &given {
        let (count, octets) = came.entry(*queue).or_insert((0u64, 0usize));
        *count += 1;
        *octets += packet.len();
    }
    for (queue, bytes, count) in &written {
        assert!(bytes.len() >= 10 && *count >= 1);
        let (vnet, packet) = bytes.split_at(10);
        let (written, octets) = went.entry(*queue).or_insert((0u64, 0usize));
        *written += count;
        if *count == 1 {
            *octets += packet.len();
            continue;
        }
        let (out, lengths) = split(vnet.try_into().unwrap(), packet, 0);
        assert_eq!(
            lengths.len() as u64,
            *count,
            "a joined packet cuts into its packets"
        );
        *octets += out.len();
        let mut at = 0;
        for length in lengths {
            let segment = &out[at..at + length];
            assert!(
                read(segment, udp).is_some(),
                "a cut packet is one that joins"
            );
            at += length;
        }
    }
    assert_eq!(came, went);
});
