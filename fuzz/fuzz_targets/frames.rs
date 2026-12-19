//! Whatever frame a UE sends on an Ethernet session, the test peer answers it with a
//! frame to the UE, with the 802.1Q tags and the EtherType of the frame, or not at all:
//! - an ARP request of IPv4 over Ethernet (RFC 826) gets a reply from
//!   `ETHERNET_ADDRESS`, to the sender that it names, which gives that address for the
//!   address asked for; a probe or an announcement of the sender's own address
//!   (RFC 5227 §2.1, §2.3) gets none;
//! - a Neighbor Solicitation gets a Neighbor Advertisement of valid checksum from
//!   `ETHERNET_ADDRESS`, to the frame's source, from the target asked for to the
//!   solicitation's source, which gives that address for the target; one of duplicate
//!   address detection, from the unspecified address, gets none, and so does one that
//!   a host does not take (`Icmpv6::validate`);
//! - neither answer gets an answer;
//! - the echo service's reply to an IPv4 or IPv6 packet goes back to the frame's source,
//!   from its destination or from `ETHERNET_ADDRESS` where that is a group address: a
//!   UDP datagram with its addresses and ports swapped and its payload, or the Echo
//!   Reply to an Echo Request.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxirush_gtp_u::fuzzing::{echo_frame, neighbors};
use oxirush_gtp_u::icmp::{self, EchoKind, Icmpv6, Icmpv6Message};
use oxirush_gtp_u::ip;
use oxirush_gtp_u::upf_sim::ETHERNET_ADDRESS;

/// Where the payload of `frame` begins, after its addresses, its tags and its
/// EtherType: where a frame that is answered has it.
fn header(frame: &[u8]) -> usize {
    let mut at = 12;
    while matches!(frame.get(at..at + 2), Some([0x81, 0] | [0x88, 0xa8])) {
        at += 4;
    }
    at + 2
}

/// What holds of the answer `answer` to `frame`, which goes to `to`.
fn addressed(frame: &[u8], answer: &[u8], to: &[u8]) -> usize {
    let at = header(frame);
    assert_eq!(&answer[..6], to, "an answer goes to the UE");
    assert_eq!(
        answer[12..at],
        frame[12..at],
        "an answer has the frame's tags and EtherType"
    );
    assert_eq!(header(answer), at);
    at
}

/// What holds of the test peer's answer to `frame`, which asks for a MAC address.
fn neighbor(frame: &[u8], answer: Option<Vec<u8>>) {
    let at = header(frame);
    let ethertype = u16::from_be_bytes([frame[at - 2], frame[at - 1]]);
    if ethertype == 0x0806 {
        let request = &frame[at..at + 28];
        let (sender, target) = (&request[8..18], &request[24..28]);
        let Some(answer) = answer else {
            assert!(
                sender[6..] == [0; 4] || sender[6..] == *target,
                "an ARP request is answered"
            );
            return;
        };
        addressed(frame, &answer, &sender[..6]);
        assert_eq!(answer[6..12], ETHERNET_ADDRESS);
        let reply = &answer[at..];
        assert_eq!(reply.len(), 28);
        assert_eq!(reply[..8], [0, 1, 0x08, 0, 6, 4, 0, 2]);
        assert_eq!(reply[8..14], ETHERNET_ADDRESS);
        assert_eq!(&reply[14..18], target);
        assert_eq!(&reply[18..28], sender);
    } else {
        let request = Icmpv6::decode(&frame[at..]).expect("a solicitation decodes");
        let Icmpv6Message::NeighborSolicitation(solicitation) = &request.message else {
            panic!("the test peer answers a Neighbor Solicitation alone");
        };
        let Some(answer) = answer else {
            assert!(request.validate().is_err() || request.source.is_unspecified());
            return;
        };
        assert!(request.validate().is_ok() && !request.source.is_unspecified());
        addressed(frame, &answer, &frame[6..12]);
        assert_eq!(answer[6..12], ETHERNET_ADDRESS);
        let message = Icmpv6::decode(&answer[at..]).expect("an advertisement decodes");
        assert_eq!(message.validate(), Ok(()), "an advertisement is valid");
        assert_eq!(
            (message.source, message.destination),
            (solicitation.target, request.source)
        );
        let Icmpv6Message::NeighborAdvertisement(advertisement) = &message.message else {
            panic!("a Neighbor Solicitation is answered with a Neighbor Advertisement");
        };
        assert_eq!(advertisement.target, solicitation.target);
        assert!(advertisement.solicited && advertisement.override_flag && !advertisement.router);
        let address = advertisement.target_link_layer_address.as_deref();
        assert_eq!(address.map(|a| &a[..6]), Some(&ETHERNET_ADDRESS[..]));
    }
}

/// What holds of the echo service's reply `reply` to `frame`.
fn echoed(frame: &[u8], reply: &[u8]) {
    let from = match frame[0] & 1 {
        0 => &frame[..6],
        _ => &ETHERNET_ADDRESS[..],
    };
    let at = addressed(frame, reply, &frame[6..12]);
    assert_eq!(&reply[6..12], from);
    let (packet, answer) = (&frame[at..], &reply[at..]);
    if let Ok((source, destination, payload)) = ip::parse_udp(packet) {
        assert_eq!(ip::parse_udp(answer), Ok((destination, source, payload)));
        return;
    }
    let request = icmp::parse_echo(packet).expect("the echo service answers an Echo Request");
    let echo = icmp::parse_echo(answer).expect("an Echo Reply reads back");
    assert_eq!(request.kind, EchoKind::Request);
    assert_eq!(echo.kind, EchoKind::Reply);
    assert_eq!(
        (echo.source, echo.destination),
        (request.destination, request.source)
    );
    assert_eq!(
        (echo.identifier, echo.sequence),
        (request.identifier, request.sequence)
    );
    assert_eq!(echo.payload, request.payload);
}

fuzz_target!(|frame: &[u8]| {
    if let Some(answer) = neighbors(frame) {
        if let Some(answer) = &answer {
            assert_eq!(neighbors(answer), None, "an answer gets no answer");
            assert_eq!(echo_frame(answer), None, "an answer gets no answer");
        }
        neighbor(frame, answer);
    }
    if let Some(reply) = echo_frame(frame) {
        echoed(frame, &reply);
    }
});
