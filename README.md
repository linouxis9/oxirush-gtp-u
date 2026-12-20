# oxirush-gtp-u

[![Crates.io](https://img.shields.io/crates/v/oxirush-gtp-u.svg)](https://crates.io/crates/oxirush-gtp-u)
[![Documentation](https://docs.rs/oxirush-gtp-u/badge.svg)](https://docs.rs/oxirush-gtp-u)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

GTP-U tunnels the user traffic of 5G and 4G networks. This crate has a
GTP-U codec, a tunnel endpoint for gNBs and eNBs, a user-plane test peer,
Linux TUN devices and an eBPF fast path, in Rust (3GPP TS 29.281).

```rust
use oxirush_gtp_u::{OwnedPacket, Packet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An uplink G-PDU of QoS flow 9, as a gNB sends it on N3: the header,
    // the PDU Session Container, then the IP packet
    let uplink = Packet::uplink(0x1234_5678, 9, b"an IP packet");
    let datagram = uplink.encode()?;
    assert_eq!(
        datagram[..16],
        [
            0x34, 0xff, 0x00, 0x14, 0x12, 0x34, 0x56, 0x78, // the header, TEID 0x12345678
            0x00, 0x00, 0x00, 0x85, // sequence number, N-PDU number, next: the container
            0x01, 0x10, 0x09, 0x00, // PDU Session Container: uplink, QFI 9, no next header
        ],
    );

    // Decode it: the payload and the extension headers stay in the datagram
    let decoded = Packet::decode(&datagram)?;
    assert_eq!((decoded.teid, decoded.qfi()), (0x1234_5678, Some(9)));
    assert_eq!(decoded.payload, b"an IP packet");

    // Or write the header alone, in front of an IP packet where it lies:
    // the packet is not copied
    const ROOM: usize = 16;
    let mut buffer = [0; 2048];
    buffer[ROOM..ROOM + 12].copy_from_slice(b"an IP packet"); // as a read from a TUN puts it
    let tunnel = Packet::uplink(0x1234_5678, 9, &[]);
    let header = tunnel.encode_header(12, &mut buffer[..ROOM])?;
    assert_eq!(buffer[ROOM - header..ROOM + 12], datagram);

    // A message kept after its datagram is gone, or sent to another task
    let kept: OwnedPacket = decoded.into_owned();
    std::thread::spawn(move || assert_eq!(kept.qfi(), Some(9))).join().unwrap();
    Ok(())
}
```

## Installation

```toml
[dependencies]
oxirush-gtp-u = "0.3"
tokio = { version = "1", features = ["macros", "rt", "net"] } # for the endpoint
# The codec alone, without a dependency:
# oxirush-gtp-u = { version = "0.3", default-features = false }
```

| Feature | Adds | Needs |
|---------|------|-------|
| none | The codec, the IPv4 helpers, and the ICMP and ICMPv6 messages | Nothing |
| `tree` | The trees of a GTP-U message and of an ICMPv6 message, JSON with the names of the specifications | oxirush-utils |
| `endpoint` (default) | `Endpoint` and the test peer, `upf_sim` | A Tokio runtime |
| `tun` | TUN devices for the tunnels (`attach_tun`) | Linux, `CAP_NET_ADMIN`; turns on `endpoint` |
| `ebpf` | The eBPF fast path, prebuilt | Linux 6.6, `CAP_BPF` and `CAP_NET_ADMIN`; turns on `tun` |

The minimum supported Rust version is 1.88.

## Carry a PDU session to a test peer

`Endpoint` is the N3 socket of a gNB, or the S1-U socket of an eNB, for
labs and test tools. You give each tunnel the TEIDs (Tunnel Endpoint
Identifiers), the addresses and the QoS flow that NGAP, S1AP or PFCP would
negotiate, and the `Payload` of its session: IP packets, Ethernet frames
or unstructured octets.

`UpfSimulator`, in `upf_sim`, is the other end: a user-plane test peer, a
GTP-U socket whose sessions you set yourself, without PFCP. It echoes what
the UE sends, or forwards it to a TUN, so that you can test the gNB or eNB
side of a tunnel, or a GTP-U tool, without a core network.

```rust
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel, ip};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (peer, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;

    // What the control plane would negotiate: the peer receives the
    // session's uplink on TEID 0x1001, the gNB its downlink on the TEID it
    // assigns to RAN UE 1, PDU session 5 of IP, whose QoS flow is 9
    let upf = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
    peer.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // Uplink: an IP packet of the UE, which the peer's echo service reflects
    let ue = "10.45.0.2:4000".parse()?;
    let server = "192.0.2.1:7".parse()?;
    gnb.send(1, 5, ip::udp(ue, server, b"hello")?).await?;
    let uplink = observed.recv().await.expect("the peer is running");
    assert_eq!((uplink.uplink_teid, uplink.packet.qfi()), (0x1001, Some(9)));

    // Downlink: the reply, with the tunnel it arrived on
    let downlink = received.recv().await.expect("the endpoint is running");
    let (from, to, payload) = ip::parse_udp(&downlink.packet.payload)?;
    assert_eq!((downlink.ran_id, downlink.session_id, downlink.packet.qfi()), (1, 5, Some(9)));
    assert_eq!((from, to, payload), (server, ue, b"hello".as_slice()));
    Ok(())
}
```

The TEIDs, the addresses and the QoS flow of a tunnel come from the
control plane: in 5G, the PDU SESSION RESOURCE SETUP of NGAP, which
[oxirush-ngap](https://github.com/linouxis9/oxirush-ngap) decodes.

A session carries IPv4 and IPv6. `without_ipv4` and `without_ipv6` take a
family away: the peer drops a packet of an IP version that the session
does not have, and counts it in `other_family_drops`. With
`Session::with_ipv6(prefix)` the peer is the gateway of the session's
link. It answers the UE's Router Solicitation with a Router Advertisement
of the /64, as TS 29.061 §11.2.1.3.2 has a gateway write it, and a
Neighbor Solicitation of its address `upf_sim::ROUTER_ADDRESS` with a
Neighbor Advertisement.

`Session::ethernet` makes an Ethernet PDU session, whose T-PDUs are
frames. The peer answers the UE's ARP requests and Neighbor Solicitations
for any address from `upf_sim::ETHERNET_ADDRESS`, but those by which the
UE checks its own address. Its echo service answers in a frame, with the
MAC addresses swapped and the frame's VLAN tags. A frame has no ECN field:
the G-PDUs of the session's frames are Not-ECT, and a Congestion
Experienced mark on its uplink goes no further.

## Carry an E-RAB on S1-U

On S1-U the tunnel has no QoS flow, and its G-PDUs no PDU Session
Container: the endpoint is an eNB's, and `Session::s1_u` gives the test
peer the E-RAB, as an SGW would have it.

```rust
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel, ip};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (peer, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    let (enb, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;

    // E-RAB 5 of eNB UE 1, as S1AP would set it up: no QoS flow
    let sgw = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    let teid = enb.install(1, 5, sgw, None, Payload::Ip)?;
    peer.set_session(Session::s1_u(0x1001, teid, enb.local_addr()?))?;

    let (ue, server) = ("10.45.0.2:4000".parse()?, "192.0.2.1:7".parse()?);
    enb.send(1, 5, ip::udp(ue, server, b"hello")?).await?;
    let uplink = observed.recv().await.expect("the peer is running");
    assert_eq!((uplink.uplink_teid, uplink.packet.extension_headers.len()), (0x1001, 0));

    // The echo comes back without an extension header either
    let downlink = received.recv().await.expect("the endpoint is running");
    assert_eq!((downlink.ran_id, downlink.session_id), (1, 5));
    assert_eq!((downlink.packet.qfi(), downlink.packet.extension_headers.len()), (None, 0));
    Ok(())
}
```

## Ping through a tunnel

`icmp` writes and reads the ICMP and ICMPv6 Echo messages of a ping. The
echo service of the test peer answers an Echo Request for any destination,
in IPv4 and in IPv6.

```rust
use oxirush_gtp_u::icmp::{self, EchoKind};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (peer, _observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    let upf = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
    peer.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // The UE pings 192.0.2.1, and reads the reply that comes back down
    let (ue, server) = ("10.45.0.2".parse()?, "192.0.2.1".parse()?);
    gnb.send(1, 5, icmp::echo_request(ue, server, 0x4f58, 1, b"ping")?).await?;
    let downlink = received.recv().await.expect("the endpoint is running");
    let echo = icmp::parse_echo(&downlink.packet.payload)?;
    assert_eq!((echo.kind, echo.source, echo.destination), (EchoKind::Reply, server, ue));
    assert_eq!((echo.identifier, echo.sequence, echo.payload), (0x4f58, 1, b"ping".as_slice()));
    Ok(())
}
```

`icmp::reply_to` writes the reply to a request, for a program that
answers the UE itself.

## Solicit a router in IPv6

`icmp::Icmpv6` writes and reads the ICMPv6 messages of a UE that sets up
the IPv6 address of a session: the Router Solicitation and Advertisement,
the Neighbor Solicitation and Advertisement (RFC 4861), and the Echo
Request and Reply (RFC 4443), with their options. `validate` checks a
message as a host takes it. With the `tree` feature, a message converts to
a tree that prints as JSON and uses the names of the RFCs, and back.

```rust
use oxirush_gtp_u::icmp::{self, Icmpv6, Icmpv6Message, PrefixInformation};
use oxirush_gtp_u::icmp::{RouterAdvertisement, RouterSolicitation};
use oxirush_gtp_u::tree;
use oxirush_gtp_u::tree::Tree;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The UE solicits a router from the link-local address of the
    // interface identifier that the network gave it
    let ue = "fe80::1111:2222:3333:4444".parse()?;
    let solicitation = Icmpv6::new(ue, icmp::ALL_ROUTERS, RouterSolicitation::default());
    assert_eq!(solicitation.encode()?.len(), 40 + 8);

    // The router advertises the /64 of the session, with SLAAC
    let mut advertisement = RouterAdvertisement::default();
    advertisement.router_lifetime = 1800;
    let prefix = PrefixInformation::new("2001:db8:64:1::".parse()?, 64);
    advertisement.prefixes.push(prefix);
    let packet = Icmpv6::new("fe80::1".parse()?, ue, advertisement).encode()?;

    // The UE reads it, checks it, and takes the prefix
    let read = Icmpv6::decode(&packet)?;
    read.validate()?;
    let Icmpv6Message::RouterAdvertisement(advertisement) = &read.message else {
        return Err("a Router Advertisement".into());
    };
    assert!(advertisement.prefixes[0].autonomous);
    assert_eq!(read.to_tree(), tree!({
        "message": "Router Advertisement",
        "Source Address": "fe80::1",
        "Destination Address": "fe80::1111:2222:3333:4444",
        "Cur Hop Limit": 0,
        "M": false,
        "O": false,
        "Router Lifetime": 1800,
        "Reachable Time": 0,
        "Retrans Timer": 0,
        "Prefix Information": [{
            "Prefix Length": 64,
            "L": true,
            "A": true,
            "Valid Lifetime": 2592000,
            "Preferred Lifetime": 604800,
            "Prefix": "2001:db8:64:1::"
        }]
    }));
    // A tree written by hand: names match without case or punctuation
    let written = tree!({
        "message": "neighbor solicitation",
        "source address": "fe80::1111:2222:3333:4444",
        "destination address": "fe80::1",
        "target address": "fe80::1"
    });
    let solicitation = tree::from_value::<Icmpv6>(&written)?;
    assert_eq!(solicitation.encode()?.len(), 40 + 24);
    Ok(())
}
```

A tree has the Traffic Class, the Flow Label and the Hop Limit of the
IPv6 header where they are not what `Icmpv6::new` writes. Options of no
member are in `Other Options` as their type and octets.

## Class a UE's uplink packets

A UE sends each uplink packet of a session with the QFI of the first QoS
rule whose packet filter it matches, in 5G, or on the bearer of the first
TFT filter that it matches, in 4G; it discards a packet that no filter
takes (TS 24.501 §6.2.5.1.3, TS 23.401 §4.7.2.1). `filter` has the packet
filters and the walk.

```rust
use std::net::Ipv4Addr;

use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::ip;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 4G: the dedicated bearer 6 takes the UE's TCP to 192.0.2.0/24; the
    // default bearer 5 has no uplink filter and takes the rest
    let video = PacketFilter::new(Direction::Uplink)
        .protocol(6)
        .remote_ipv4(Ipv4Addr::new(192, 0, 2, 0), Ipv4Addr::new(255, 255, 255, 0));
    let tfts = FilterList::new().with(video, 6).otherwise(5);

    let ue = "10.45.0.2:4000".parse()?;
    let datagram = ip::udp(ue, "192.0.2.1:53".parse()?, b"query")?;
    assert_eq!(tfts.uplink(&datagram), Some(&5));
    let mut segment = datagram.clone();
    segment[9] = 6;
    assert_eq!(tfts.uplink(&segment), Some(&6));
    Ok(())
}
```

A filter has the components of an IP packet: the addresses with their
masks, the protocol or next header, the port ranges, the SPI, the type of
service or traffic class and the flow label; it has no (S)RTP multiplexed
media identification information ([Limits](#limits)). A port component matches no
packet whose ports cannot be read, such as a fragment after the first.
The fast path classes the uplink by the same filters
([below](#carry-the-tunnel-in-the-kernel)).

An Ethernet session's filters have the components of a frame too: the MAC
addresses or their ranges, the VID, PCP and DEI of the outermost C-TAG and
S-TAG, and the EtherType. `uplink_frame` classes a frame, whose IP packet
the components of IP read after its tags:

```rust
use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};

// 5G: QFI 5 takes what the UE sends on VLAN 100, QFI 9 the rest
let vlan = PacketFilter::new(Direction::Bidirectional).c_tag_vid(100);
let rules = FilterList::new()
    .with(vlan, 5)
    .with(PacketFilter::new(Direction::Bidirectional), 9);
let tagged = [
    &[0xff; 6][..],                // to all
    &[0x02, 0, 0, 0, 0, 1],        // from the UE
    &[0x81, 0x00, 0x00, 100],      // C-TAG, VID 100
    &[0x08, 0x06],                 // ARP
    &[0; 28],
]
.concat();
assert_eq!(rules.uplink_frame(&tagged), Some(&5));
```

## Answer Echo and Error Indication, and supervise a path

```rust
use oxirush_gtp_u::upf_sim::UpfSimulator;
use oxirush_gtp_u::{Endpoint, Packet, PathEvent, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An Error Indication goes to port 2152 of the sender of the G-PDU
    let (gnb, mut received) = Endpoint::bind("127.0.0.9:2152".parse()?).await?;
    let (peer, _observed) = UpfSimulator::bind("127.0.0.10:2152".parse()?).await?;

    // An endpoint answers an Echo Request by itself
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let request = Packet::echo_request(7).encode()?;
    client.send_to(&request, gnb.local_addr()?).await?;
    let mut buffer = [0; 64];
    let (length, _) = client.recv_from(&mut buffer).await?;
    let response = Packet::decode(&buffer[..length])?;
    assert_eq!(response.message_type.to_string(), "Echo Response");
    assert_eq!(response.sequence, Some(7));
    assert_eq!(format!("{:?}", response.information_elements()?), "[Recovery(0)]");

    // The gNB asks whether its path to the peer is alive, then supervises it:
    // `path_state` and `path_events` say when it goes down, and up again
    let mut events = gnb.path_events();
    gnb.echo(peer.local_addr()?).await?;
    if let Ok(PathEvent::EchoResponse { packet, .. }) = events.recv().await {
        assert_eq!(format!("{:?}", packet.information_elements()?), "[Recovery(0)]");
    }
    gnb.supervise(peer.local_addr()?)?;
    let state = gnb.path_state(peer.local_addr()?).expect("supervised");
    assert_eq!((state.up, state.unanswered), (true, 0));

    // The test peer has no session with TEID 0x1001. It answers the G-PDU
    // with an Error Indication, which the receiver gets with its tunnel
    let upf = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
    gnb.send(1, 5, b"an IP packet".as_slice()).await?;
    let indication = received.recv().await.expect("the endpoint is running");
    assert_eq!(indication.packet.message_type.to_string(), "Error Indication");
    assert_eq!((indication.ran_id, indication.session_id), (1, 5));
    assert_eq!(
        format!("{:?}", indication.packet.information_elements()?),
        "[TeidDataI(0x00001001), GtpUPeerAddress(127.0.0.10)]",
    );
    Ok(())
}
```

An endpoint, too, answers a G-PDU on a TEID it does not have with an Error
Indication.

Anyone who reaches the socket can send such G-PDUs and Echo Requests, from
any address, so the replies are limited. A socket sends at most 1,000 Error
Indications, Supported Extension Headers Notifications and Echo Responses a
second, after a burst of 1,000. `stats()` counts the replies that were not
sent, the G-PDUs on unknown TEIDs and the Error Indications that name no
tunnel.

## See every datagram that a socket receives

```rust
use oxirush_gtp_u::tap::{Disposition, Reason, Reply};
use oxirush_gtp_u::{Endpoint, Packet, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    let upf = RemoteTunnel::new("127.0.0.1:2152".parse()?, 0x1001);
    let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;

    // The tap has every datagram that is no G-PDU, and the G-PDUs of the
    // tunnels that it asks for
    let mut tap = gnb.tap();
    gnb.tap_tunnel(1, 5, true)?;
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let g_pdu = Packet::g_pdu(teid, b"an IP packet".as_slice()).encode()?;
    peer.send_to(&g_pdu, gnb.local_addr()?).await?;
    peer.send_to(&Packet::echo_request(3).encode()?, gnb.local_addr()?).await?;
    peer.send_to(&[0x30, 0xff], gnb.local_addr()?).await?;

    // The G-PDU as it came, with its tunnel
    let tapped = tap.recv().await.expect("the tap is open");
    let tunnel = tapped.tunnel.expect("the tunnel of the TEID");
    assert_eq!((tunnel.ran_id, tunnel.session_id), (1, 5));
    assert_eq!((tapped.octets, tapped.disposition), (g_pdu, Disposition::Tunnel));

    // The Echo Request, with the Echo Response that the endpoint sent
    let tapped = tap.recv().await.expect("the tap is open");
    assert_eq!(tapped.disposition, Disposition::Path);
    assert!(matches!(tapped.reply, Some(Reply::Sent { .. })));

    // And octets that are no message
    let tapped = tap.recv().await.expect("the tap is open");
    assert_eq!(tapped.disposition, Disposition::Discarded(Reason::Undecodable));
    Ok(())
}
```

One datagram goes to one receiver: what the tap has, the receiver of
`bind` does not. The socket does its part first. A T-PDU goes to its TUN,
and the tap says what the TUN did with it. A G-PDU on a TEID of no tunnel
is in the tap when the socket answered it with an Error Indication, and is
counted past the limit of replies.

A tap holds 1,024 datagrams. A G-PDU leaves the last 256 of them to the
signalling. `tap_stats` counts the drops by class, and `tap_tunnel_drops`
those of a tunnel. A second call to `tap` ends the first. The test peer has
the same tap, which names its sessions (`UpfSimulator::tap` and
`tap_session`). The G-PDUs of a tunnel that the fast path or the data path
carries never reach the socket, so the tap does not have them.

## Receive into one buffer, and keep some messages

A decoded message borrows the datagram, so one buffer serves every read.
`into_owned` copies the messages to keep into an `OwnedPacket`, which has
no lifetime: a program stores it, or sends it to another task.

```rust
use std::net::UdpSocket;

use oxirush_gtp_u::{OwnedPacket, Packet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let gnb = UdpSocket::bind("127.0.0.1:0")?;
    for (qfi, payload) in [(5, b"one"), (9, b"two"), (5, b"six")] {
        let uplink = Packet::uplink(0x1001, qfi, payload).encode()?;
        gnb.send_to(&uplink, socket.local_addr()?)?;
    }

    // One buffer for every datagram; the G-PDUs of QoS flow 5 are kept
    let mut buffer = [0; 65536];
    let mut kept: Vec<OwnedPacket> = Vec::new();
    for _ in 0..3 {
        let (length, _) = socket.recv_from(&mut buffer)?;
        let packet = Packet::decode(&buffer[..length])?;
        if packet.qfi() == Some(5) {
            kept.push(packet.into_owned());
        }
    }
    assert_eq!(kept.len(), 2);
    assert_eq!(kept[1].payload, b"six");

    // An owned message goes to another thread, or a channel or a task
    let reader = std::thread::spawn(move || kept.len());
    assert_eq!(reader.join().unwrap(), 2);
    Ok(())
}
```

The constructors take a payload that is borrowed or owned alike: `&[u8]`,
`&[u8; N]`, `Vec<u8>`, `[u8; N]` or a `Cow<[u8]>`, held as `Octets`, which
reads as a slice and compares with one.

## Read and write extension headers

```rust
use oxirush_gtp_u::{ExtensionHeader, ExtensionHeaderType, Packet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The container of an uplink G-PDU, then a header of a type that the
    // crate keeps as octets
    let mut packet = Packet::uplink(0x1234_5678, 9, b"an IP packet");
    packet.extension_headers.push(ExtensionHeader::Other {
        kind: ExtensionHeaderType(0x21),
        content: vec![7, 0].into(),
    });

    // A decoded message has them in their order, read from the datagram
    let datagram = packet.encode()?;
    let decoded = Packet::decode(&datagram)?;
    let headers: Vec<_> = (decoded.extension_headers.iter())
        .map(|header| (header.kind().to_string(), header.comprehension_required()))
        .collect();
    assert_eq!(headers, [("PDU Session Container".into(), true), ("0x21".into(), false)]);
    assert_eq!(
        format!("{:?}", decoded.extension_headers.get(1).unwrap()),
        "Other { kind: ExtensionHeaderType(0x21), content: 2 octets 0700 }",
    );

    // Sent on with another TEID and QoS flow
    let mut forwarded = decoded;
    forwarded.teid = 0x9abc_def0;
    forwarded.set_qfi(5);
    assert_eq!(
        forwarded.encode()?[4..16],
        [0x9a, 0xbc, 0xde, 0xf0, 0x00, 0x00, 0x00, 0x85, 0x01, 0x10, 0x05, 0x21],
    );
    Ok(())
}
```

Every extension header of TS 29.281 V19.2.0 has a variant, and a header of
another type is kept as its octets, in `Other`. The decoder checks the
headers of a message and leaves them in the datagram: `iter` and `get` read
each from its octets, and `to_mut` makes them a list to change. An endpoint rejects a message
whose unknown header is marked comprehension-required, and answers with a
Supported Extension Headers Notification. `examples/handover.rs` writes the
headers of a handover.

## Write a message as a tree

With the `tree` feature, a message converts to a tree that prints as JSON,
with the names of TS 29.281 and TS 38.415, and back. A program that reads
messages from a file, or prints them for a person, writes them so.

```rust
use oxirush_gtp_u::Packet;
use oxirush_gtp_u::tree;
use oxirush_gtp_u::tree::Tree;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An uplink G-PDU: its header, its extension headers, its T-PDU
    let uplink = Packet::uplink(0x1001, 9, vec![0x45, 0, 0, 0x14]);
    assert_eq!(uplink.to_tree(), tree!({
        "message": "G-PDU",
        "header": {
            "TEID": 4097,
            "Extension Headers": [
                {"PDU Session Container": {"PDU Type": 1, "QoS Flow Identifier": 9}}
            ]
        },
        "t-pdu": "45000014"
    }));

    // A signalling message has its information elements, by name
    let written = tree!({
        "message": "error indication",
        "header": {"TEID": 0, "Sequence Number": 0},
        "ies": {
            "Tunnel Endpoint Identifier Data I": 4097,
            "GTP-U Peer Address": "10.0.0.1"
        }
    });
    let indication = tree::from_value::<Packet>(&written)?;
    assert_eq!(indication, Packet::error_indication(0x1001, "10.0.0.1".parse()?));
    Ok(())
}
```

The E, S and PN flags and the Length are the encoder's. An extension header
of a type that has no variant is `{"type": N, "octets": HEX}`, and an
information element that the crate keeps as received is `{"octets": HEX}`,
under its name or its number. Information elements that do not decode, or
that are out of the order of their types, are `{"octets": HEX}` whole, so
every message comes back from its tree.

## Give a tunnel a TUN

With the `tun` feature, on Linux, what a socket bound to the UE's address
sends goes into the tunnel.

```rust,no_run
#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::net::Ipv4Addr;

    use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
    use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
    use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

    let (peer, _observed) = UpfSimulator::bind("127.0.0.8:2152".parse()?).await?;
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse()?).await?;
    let upf = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
    peer.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // The tunnel gets a TUN with the UE's address, and a rule that routes
    // what is sent from that address into it. The endpoint carries the
    // TUN's packets both ways, and closes the TUN with the tunnel.
    let ue = Ipv4Addr::new(10, 45, 0, 2);
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(ue),
        table: 100,
        priority: 100,
    };
    gnb.attach_tun(1, 5, TunConfig::new("ue0", routing))?;

    // A socket bound to the UE's address now goes through the tunnel. The
    // test peer's echo service answers for any destination.
    let socket = tokio::net::UdpSocket::bind((ue, 0)).await?;
    socket.send_to(b"hello", "192.0.2.1:7").await?;
    let mut reply = [0; 16];
    let (length, from) = socket.recv_from(&mut reply).await?;
    assert_eq!((from, &reply[..length]), ("192.0.2.1:7".parse()?, &b"hello"[..]));
    Ok(())
}
```

It creates an interface and a routing rule, which needs `CAP_NET_ADMIN`. A
user namespace with its own network namespace gives it that without root,
and keeps both off the host:

```sh
cargo build --features tun --example tun
unshare --user --map-root-user --net sh -c 'ip link set lo up && target/debug/examples/tun'
```

Where users may not create user namespaces, as on Ubuntu, use `sudo
unshare --net` instead of `unshare --user --map-root-user --net`.

A UE's sessions can share a VRF, named by its IMSI, and have IPv6. An
IPv6 session gives the interface identifier that the network sent: once
the tunnel carries the TUN, Linux solicits a router in it, and makes the
address from the prefix of the answer.

```rust,no_run
#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, Vrf};
    use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

    let (gnb, _received) = Endpoint::bind("192.0.2.1:2152".parse()?).await?;
    let upf = RemoteTunnel::new("192.0.2.2:2152".parse()?, 0x1001);
    gnb.install(1, 5, upf, Some(9), Payload::Ip)?;

    // The UE's VRF refuses a family that none of its sessions has, rather
    // than leave by the host's routes. A program bound to it sends from the
    // sessions of the lowest metric, and what it sends from another
    // session's IPv6 address leaves by that session's TUN.
    let vrf = Vrf::create("208930000000001", 1001)?;
    let addresses = Addresses::ipv4v6(
        "10.45.0.2".parse()?,
        Ipv6::InterfaceIdentifier(0x1111_2222_3333_4444),
    );
    let routing = Routing::UeVrf { vrf: vrf.clone(), addresses, metric: 1 };
    // With the link MTU that the network gives the session.
    let config = TunConfig::new("ue0", routing)
        .with_altname("internet.5.208930000000001")
        .with_mtu(1400);
    gnb.attach_tun(1, 5, config)?;
    Ok(())
}
```

A program that reads the TUN itself makes it with `TunPort::create`, calls
`add_link_local` once it carries what the TUN gives, and learns the
addresses from `ipv6_addresses`.

An Ethernet session, whose tunnel is installed with `Payload::Ethernet`,
gets a TAP, whose frames the endpoint carries in the tunnel as they are.
It has no address, route or rule, and Linux sends nothing through it by
itself: an address or a bridge that a user gives it decides what goes into
the session. A frame has no ECN field: the G-PDUs of a tunnel of frames
are Not-ECT, and a Congestion Experienced mark on one goes no further. The fast path carries a TAP as it
carries a TUN ([below](#carry-the-tunnel-in-the-kernel)), and so does the
data path, whose `create_tun` makes it.

```rust,no_run
# #[cfg(target_os = "linux")]
# fn attach(gnb: &oxirush_gtp_u::Endpoint, vrf: oxirush_gtp_u::tun::Vrf) -> std::io::Result<()> {
use oxirush_gtp_u::tun::{Routing, TunConfig};

// In the UE's VRF, with the Ethernet frame payload MTU of the session
let config = TunConfig::new("ue1", Routing::UeEthernet { vrf: Some(vrf) }).with_mtu(1500);
gnb.attach_tun(1, 6, config)?;
// Then, for instance: ip addr add 192.168.1.2/24 dev ue1
# Ok(())
# }
```

A TUN that closes and a VRF whose last clone goes are removed in the
background, by a thread of the process that removes them in batches: each
batch is one deletion of a device group, which Linux makes in one pass.
`tun::retired` waits for them, which a process does before it ends, or it
leaves its VRFs. Linux still waits for RCU readers twice for each VRF that
it removes, and once for each TUN on the fast path: 1,000 UEs on the fast
path, each with a TUN in its own VRF, took 20 s to go on a KVM guest of 56
vCPUs with Linux 7.0, against 39 s one device at a time, as 0.3.1 removes
them ([Thousands of UEs](#thousands-of-ues), with the figures' ranges and
command). On a host that runs thousands of UEs in VRFs,
`rcupdate.rcu_expedited=1` on the kernel command line, or `echo 1 >
/sys/kernel/rcu_expedited`, shortens those waits, at the cost of an
interrupt of every CPU at each wait for RCU readers on the host: the same
1,000 UEs then took 2.0 s to go, against 22 s one device at a time, and
1.4 s to be set up, against 8.0 s. This crate sets nothing of the
host. A TUN of policy mode, with no VRF, goes fastest.

## Carry the tunnel in the kernel

With the `ebpf` feature, on Linux 6.6, eBPF programs carry the IPv4 and
IPv6 packets of a tunnel between its TUN and the network, in G-PDUs over
IPv4. The fast path is an object of its own,
which you give what you gave the endpoint: the TUN, and the tunnel's TEIDs,
addresses and QoS flow. What the programs leave to userspace goes through
the endpoint: give it the same short-cut, and the TUN's reader sends what
it gets as the programs would have.

```rust,no_run
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::net::{Ipv4Addr, SocketAddr};

    use oxirush_gtp_u::ebpf::FastPath;
    use oxirush_gtp_u::shortcut::Shortcut;
    use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
    use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
    use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

    let local: SocketAddr = "127.0.0.1:2152".parse()?;
    let (peer, _observed) = UpfSimulator::bind("127.0.0.8:2152".parse()?).await?;
    let (gnb, _received) = Endpoint::bind(local).await?;
    let fast_path = FastPath::load()?;

    let remote = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    let teid = gnb.install(1, 5, remote, Some(9), Payload::Ip)?;
    peer.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // As in the `tun` example, then the TUN goes on the fast path and the
    // tunnel through it: the kernel carries the tunnel's packets.
    let ue = Ipv4Addr::new(10, 45, 0, 2);
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(ue),
        table: 100,
        priority: 100,
    };
    let shortcut = Shortcut::one(local, teid, remote, Some(9));
    // The endpoint's reader classes the TUN's packets from the first.
    gnb.shortcut(1, 5, &shortcut)?;
    let tun = gnb.attach_tun(1, 5, TunConfig::new("ue0", routing))?;
    fast_path.add_tun(tun)?;
    fast_path.shortcut(tun, &shortcut)?;
    // `add_tun` returns before the TUN has its program, and the endpoint
    // carries the TUN's packets until then.
    while fast_path.stats().uplinks_waiting > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }

    let socket = tokio::net::UdpSocket::bind((ue, 0)).await?;
    for _ in 0..5 {
        socket.send_to(b"hello", "192.0.2.1:7").await?;
        socket.recv_from(&mut [0; 16]).await?;
    }
    // What the programs carried: the Echo Replies of the echo service are
    // left to userspace, and so is the downlink of the first round trips
    // while `decap` is being attached to N3.
    println!("{:?}", fast_path.stats());
    Ok(())
}
```

`shortcut` again after an `install` that changes the tunnel, on both,
and `end_shortcut` and `remove_tun` before the tunnel and its TUN go. The
endpoint's short-cut goes with the tunnel. `Shortcut::one` of the TUN's
own tunnel gives the TUN that tunnel alone again, with the remote end and
the QFI that it names until the next short-cut.

A UE with dedicated bearers, or with QoS rules of their own filters, has
several tunnels or QoS flows behind one TUN. `Shortcut::new` gives the
fast path the tunnels whose downlink goes into the TUN and the
`FilterList` of the uplink, whose targets are a tunnel with its QFI, or a
discard. `encap` classes each uplink packet as `FilterList::uplink` does,
which a test checks on thousands of packets and lists, and counts what it
discards in `FastPathStats::uplink_discards`:

```rust
use oxirush_gtp_u::RemoteTunnel;
use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 5G: QFI 5 takes the UE's UDP to the SIP ports, QFI 9 the rest; one
    // tunnel carries both
    let (gnb, upf) = ("10.33.0.2:2152".parse()?, "10.33.0.4:2152".parse()?);
    let tunnels = vec![Tunnel::new(0x0101, RemoteTunnel::new(upf, 0x1001))];
    let sip = PacketFilter::new(Direction::Bidirectional)
        .protocol(17)
        .remote_ports(5060, 5061);
    let uplink = FilterList::new()
        .with(sip, Target::Tunnel { index: 0, qfi: Some(5) })
        .otherwise(Target::Tunnel { index: 0, qfi: Some(9) });
    let shortcut = Shortcut::new(gnb, tunnels, uplink);

    let ue = "10.45.0.2:5060".parse()?;
    let invite = oxirush_gtp_u::ip::udp(ue, "192.0.2.1:5060".parse()?, b"INVITE")?;
    assert_eq!(shortcut.target(&invite), Target::Tunnel { index: 0, qfi: Some(5) });
    // Then, with the UE's TUN on the fast path and the endpoint's reader:
    // fast_path.shortcut(tun, &shortcut)? and gnb.shortcut(1, 5, &shortcut)?,
    // or on the data path: data_path.shortcut(tun, &shortcut)?
    Ok(())
}
```

Each `shortcut` replaces what the TUN carried at once: a packet goes as the
former one says or as the new one does, never by a mix of the two. The
programs carry 11 tunnels and 32 filters of the uplink at most; `shortcut`
returns `Unsupported` past them, and the TUN's reader carries the TUN. A
packet whose headers `encap` does not read goes to the TUN's reader too:
one with more than four IPv6 extension headers, or headers past the first
94 octets of the frame. So do a packet that does not fit N3 or that a
helper cannot make longer, every packet before the TUN's program is on,
and one on its way when its short-cut ends. The endpoint's reader classes
them all with the list that `Endpoint::shortcut` gave it, and counts what
it discards in `ReceiveStats::tun_uplink_discards`; the downlink of each
tunnel of that short-cut that `decap` leaves to the endpoint goes into the
TUN.

A TAP of an Ethernet session goes on the fast path as a TUN does, with
`add_tun` and `shortcut`, and its G-PDUs carry its frames whole. A VLAN
tag that Linux holds beside a frame, as a VLAN device on the TAP sends
it, goes into the frame. `encap` classes a frame by the components of IP
and of Ethernet as `FilterList::uplink_frame` does, which a test checks on
thousands of frames and lists; the endpoint's reader of the TAP classes
what it leaves with `Shortcut::target_frame`. A frame shorter than 34 octets goes to the TAP's
reader, and comes up through the endpoint, and so do the segments of a
datagram of UDP GSO: through a TAP, which has no checksum offload, Linux
loses their checksum when a program makes room in front of them. The
programs give a frame no ECN field either.

Loading the programs needs root. The program is `examples/fast_path.rs`:

```sh
cargo build --features ebpf --example fast_path
sudo unshare --net sh -c 'ip link set lo up && target/debug/examples/fast_path'
```

The G-PDUs of one UPF share their addresses and ports, so N3 takes them on
one queue, and the CPU of that queue decapsulates all of them: without
help, one CPU bounds the downlink of one UPF. Where N3's driver runs XDP in
driver mode (virtio_net or a network card, never a veth, a bond or
loopback), `load` attaches the program `steer` to it. `steer` decapsulates
there the G-PDUs of the short-cut tunnels to N3's own Ethernet address, by
the rules of `decap`, and names their TUN in their metadata, which `decap`
reads: Linux then merges the TCP segments of a flow (GRO) before the TUN,
as it merges those that a network card receives, and the UE's TCP stack takes
one large segment where it took many. A driver that gives XDP no room for
metadata (ENA, gve, netvsc, vmxnet3) keeps the G-PDU whole, for `decap`,
and so does a TAP's tunnel. On the CPU that received it, a G-PDU loses its
headers there only where no checksum of its inner packet can go unchecked:
a driver gives the packet the card's verdict on the G-PDU's UDP checksum,
which Linux would take for the inner one. A TCP segment or a UDP datagram
whose own checksum holds where the G-PDU's does, which the headers alone
say, qualifies, and so does an IPv4 UDP datagram without a checksum; a
UDP datagram qualifies only with the UDP length of its IP payload, over
which Linux would check it. A G-PDU without a UDP checksum around a TCP
segment keeps its headers, for `decap`. The documentation of the module
`ebpf` states two drivers' verdicts that fall outside this: ice on E830,
after which Linux checks the inner checksum itself, but for about one
wrong checksum in 65,535, and the drivers that mark a tunnel's inner
checksum checked too (`csum_level` 1).

While the CPU that receives N3 cannot keep up, `steer` also hands each
G-PDU to one of two CPUs by the flow that it carries, where Linux makes
its sk_buff. A thread of the loader turns that on from the second second
in a row in which that CPU runs out of its time or budget for the card (`time_squeeze` of `/proc/net/softnet_stat`), as it
does near its limit, or spends 80 % of the second in interrupts and
softirqs, as it does far past it. It turns it off from the fifth second in
a row in which the downlink is under 0.85 of the highest rate that one CPU
carried before. Below that load `steer` steers nothing, since steering
would cost two to four times the CPU per packet there.
`FastPathStats::steered_seconds` and `steering_turns` say what it did, and
`FastPath::load_with` with `Options::steer_downlink` off attaches no
`steer`.

The downlink of one UPF over two KVM guests of one host, linked by
virtio_net, Linux 7.0: UDP, 3 rounds, medians and their ranges. Each trial
held its rate for 6 s, then was measured for 10 s. The CPU is that of the
guest's NUMA node, per packet delivered, against no `steer`. It is the
user, system and softirq time of `/proc/stat`, which Linux counts at the
tick and stops counting on an idle CPU: a softirq that wakes an idle CPU
goes partly uncounted, so a CPU that idles between packets, as the second
CPU of `steer` does at low load, counted less than it worked, and the CPU
ratios are not exact:

| UEs, packet | Without `steer` | With `steer` | CPU, each at its no-drop rate | CPU at 150 kpps |
|-------------|-----------------|--------------|-------------------------------|-----------------|
| 1, 64 B     | 257 (230-271) kpps | 521 (479-604) kpps, 2.0x | 2.3x | 1.1x |
| 1, 1400 B   | 265 (226-281) kpps | 511 (424-517) kpps, 1.9x | 1.8x | 2.7x |
| 1000, 64 B  | 177 (176-200) kpps | 463 (444-464) kpps, 2.6x | 2.4x | 3.7x |
| 1000, 1400 B | 180 (179-181) kpps | 422 (378-467) kpps, 2.3x | 1.9x | 2.5x |

At 150 kpps, below the limit of one CPU, a downlink that was steered under
a heavier load stays steered where 150 kpps is more than 0.85 of what one
CPU carried, as with 1,000 UEs here; with 1 UE at 64 B it is not. Two
minutes at 160 kpps with 1,000 UEs, 0.9 of one CPU's limit, lost nothing:
`steer` steered throughout one of them, and in the other it stopped and
began again once, when the load dropped to 160 kpps.

The figures come from the benchmark's two hosts
([`benches/README.md`](benches/README.md#two-hosts)), run on the near
guest with `--tuns 1` or `--tuns 1000`, and with `--no-steer` and without
`--search-high` for the column without `steer`:

```sh
sudo numactl --cpunodebind=0 --membind=0 target/release/fast_path --backend ebpf --tuns 1000 \
  --n3 ens19 --far root@HOST --far-n3 ens19 --far-gen-cpus 1,2 --far-cpu 3 \
  --directions downlink --sizes 64,1400 --trial 10 --trial-warmup 6 --iterations 6 \
  --search-high 900000 --cpu-rate 150000 --cpu-rate-warmup 8
```

and the two minutes with `--sizes 64 --hold-rate 160000 --hold-seconds 60`.

## Run a program through a tunnel

`ebpf::BoundSockets` makes a cgroup in which each socket of a process is
bound to one device, a TUN or the VRF of a UE's TUNs, as `ip vrf exec`
binds them. A program that knows nothing of the tunnel, and its children,
then send through it:

```rust,no_run
use std::process::Command;
use oxirush_gtp_u::ebpf::BoundSockets;

fn main() -> std::io::Result<()> {
    let vrf = 7; // the index of the VRF
    let bound = BoundSockets::new(vrf)?;
    let mut curl = Command::new("curl");
    curl.arg("http://192.0.2.1/");
    let status = bound.enter(&mut curl).status()?;
    println!("{status}");
    Ok(())
}
```

The cgroup and its program go when `bound` does.

`BoundSockets::spread` gives the sockets of a program several devices: each
socket that connects is bound to the next one, in turn from the first. A
socket to the DNS port stays on the first and takes no turn. So the
control connection of `iperf3` goes through the first UE's VRF, and its
streams through the others:

```rust,no_run
use std::process::Command;
use oxirush_gtp_u::ebpf::BoundSockets;

fn main() -> std::io::Result<()> {
    let vrfs = [7, 9, 11, 13, 15]; // the indexes of five UEs' VRFs
    let bound = BoundSockets::spread(&vrfs)?;
    let mut iperf3 = Command::new("iperf3");
    iperf3.args(["-c", "198.18.0.1", "-P", "4"]);
    let status = bound.enter(&mut iperf3).status()?;
    println!("{status}");
    Ok(())
}
```

## Limits

- It has no control plane: no NGAP, S1AP or PFCP.
- The endpoint and the test peer are for labs and test tools, not for
  untrusted peers. GTP-U has no authentication: whoever reaches a socket can
  send on its tunnels.
- The test peer is not a UPF or an SGW: it has no PFCP, no QoS, no
  charging and no routing beyond its echo service and its TUNs.
- It has no GTP' and no versions 0 and 2 of GTP.
- A decoded message borrows its datagram. One that outlives the datagram
  is copied by `into_owned`: its payload, and the octets of its extension
  headers where it has any, each in an allocation of its own.
- `filter` reads no "(S)RTP multiplexed media identification information"
  component, and evaluates no filter of the direction "pre Rel-7 TFT
  filter" for the uplink.
- A TAP of the data path has no offloads: Linux cuts what it sends into
  frames before the threads read them, and the threads write each frame of
  the downlink alone. The fast path merges no TCP of a TAP's downlink
  (GRO): the frames of two TAPs may share their header, by which GRO
  merges.
- The UDP helpers of `ip` and the test peer's TUN are IPv4 only; a UE's TUN
  has IPv4, IPv6 or both. The fast path carries both in its G-PDUs, whose
  own IP is IPv4. `icmp` has ICMPv6, of the echo
  and of Neighbor Discovery alone: no error message of RFC 4443 §3, no
  Redirect and no SEND options. The codec and the endpoint carry any
  payload.
- Off Linux, `tun` and `ebpf` add nothing; `ebpf` also adds nothing on 32-bit
  x86 and on big-endian targets.
- The endpoint copies each message that it hands to the program
  (`ReceivedPacket`, `PathEvent`) out of its receive buffer: the program
  holds the message for as long as it likes, and the buffer takes the next
  32 datagrams meanwhile. A G-PDU of a tunnel with a TUN, and every message
  that the endpoint answers itself, is not copied.
- A downlink that rises past what one CPU receives loses packets for about
  2 to 3 seconds before `steer` begins to steer. Each turn of the steering
  may reorder a few packets of a flow, and attaching XDP changes what some
  drivers do: virtio_net turns off the offloads that its host gives it on
  receive, which `ethtool -k` does not show.
- `DataPath::add_endpoint` gives the endpoint's socket `SO_REUSEPORT` and
  binds its address again, a socket for each thread. Another process of
  the same user can then bind that address and port, take a share of its
  datagrams, and replace the program that picks their socket. An endpoint
  without a data path has no `SO_REUSEPORT`.
- A TUN of a data path takes a descriptor for each of its threads, eight
  at most: a process that makes many raises its limit of open files.
- A data path spreads the downlink of a tunnel of IP or of Ethernet over its
  threads by flow, a UDP datagram by its addresses and ports and a fragment
  by its addresses, as Linux spreads the uplink over a TUN's queues: a UDP
  flow can be reordered between a datagram that came in fragments and one
  that came whole, and in IPv6 between a datagram with an extension header
  and one without. A tunnel of Ethernet keeps the order of the frames of
  each packet's flow, not one order across all its frames: an IPv4 or IPv6
  frame goes by its packet's flow, and any other frame by its TEID. It
  keeps the downlink of an Unstructured tunnel to one
  thread by its TEID. `Endpoint::install` writes the program of the
  endpoint's sockets again when the tunnels that do not carry IP change;
  with more than 200 of them, every tunnel of the endpoint keeps to one
  thread. An End Marker waits for the other threads to carry what they read
  before it, 100 ms at most: past that, it goes with a warning and can
  overtake G-PDUs of its tunnel.
- When a thread of a data path ends by a fault, or the data path goes,
  the endpoint's socket takes every datagram again. The datagrams that
  waited for a thread are then lost, and an End Marker can overtake
  G-PDUs of its tunnel that a thread had not handed to the endpoint. A
  thread that ends counts in `DataPathStats::threads_ended`, and a data
  path goes after its TUNs, so no short-cut tunnel is left then.
- Linux waits for RCU readers twice for each VRF that it removes
  (`vrf_dev_uninit`, drivers/net/vrf.c), even when it removes many at
  once: about 25 ms a VRF, unless the host expedites RCU.

## Performance

| Operation, a G-PDU of 1,400 octets | This crate | go-gtp v0.8.12 |
|---|---|---|
| Write the header in front of the payload, where it lies | 12.1 ns | no counterpart |
| Encode, with a PDU Session Container | 53.4 ns | 1.13× slower |
| Decode, with a PDU Session Container | 51.9 ns | 2.0× slower |
| The same, then read the QFI | 57.7 ns | no counterpart |
| Decode, no extension header | 3.2 ns, 8.7 ns where the compiler does not inline the drop | 2.7× slower, or about the same |
| From an endpoint to another and back, over the loopback interface | 23.7 µs | 1.66× slower |

Medians of ten rounds in turns on one core of an Intel Xeon E5-2680 v4 (a
KVM guest, Linux 7.0, Rust 1.100.0, Go 1.27.4), with the code of 0.4.0 on
2026-12-19. The go-gtp cell says how much slower or faster go-gtp is than
this crate: "about the same" when the medians are within 10 % or the ten
times overlap. With the code of 0.3.0 the round trip took 18.0 µs: the
endpoint now asks Linux for the ECN field of each datagram, and prepares 32
message headers for each read, of which one datagram each way uses one.

| Packets of 64 octets, millions a second | eBPF | `DataPath` | `Endpoint` | go-gtp |
|---|---|---|---|---|
| Uplink, 1 TUN | 1.83* | 0.70 | 0.15 | 0.07 |
| Downlink, 1 TUN | 1.09 | 0.37 | 0.18 | 0.14 |
| Uplink, 1,000 TUNs | 2.22* | 1.55 | 0.84 | 0.09 |
| Downlink, 1,000 TUNs | 0.74 | 0.49 | 0.13 | 0.09 |
| Uplink, 1 TAP | 1.67* | 0.86 | 0.16 | no TAP |
| Downlink, 1 TAP | 1.19 | 0.21 | 0.19 | no TAP |
| Uplink, 1,000 TAPs | 1.91* | 1.60 | 0.86 | no TAP |
| Downlink, 1,000 TAPs | 0.94 | 0.47 | 0.05 | no TAP |

The highest rate that loses no more than 0.1 %, between the TUNs or TAPs
of a gNB and a UPF on the same machine, joined by a veth, the median of
three rounds in turns, with the code of 0.4.0 on 2026-12-19. eBPF is the
fast path of the feature `ebpf`; `DataPath` carries the packets in its
threads, `Endpoint` in its tasks, and go-gtp in its `UPlaneConn`, which has
no TAP. A * marks a rate at which the UEs' programs could send no faster:
the path carries at least that. The uplink runs on four CPUs. The downlink
of one UPF is received by one CPU, as on one queue of a network card, and a
veth runs no `steer`: these eBPF rows are the downlink of one CPU. Over
virtio_net, `steer` spreads it over two CPUs while one does not keep up
([Carry the tunnel in the kernel](#carry-the-tunnel-in-the-kernel)).
[`benches/README.md`](benches/README.md) has every figure, the method and
the commands.

## Tune a host for the fast path

The fast path runs on Linux as the host has it set up. This section says
what the crate sets by itself and what a user may set for more packets a
second or a lower latency. Each item says what it does, the command, how
to keep it across reboots, and when it helps. An item is general Linux
guidance, with its source, unless it gives a figure of
[`benches/README.md`](benches/README.md). N3 stands for the interface of
the route to the peer, and `ue*` and `vrf-ue*` for the names that a caller
gives the TUNs and their VRFs.

### What the crate sets by itself

- `FastPath::load` creates the stage, a veth pair named `oxs…`. Neither end
  has an IPv6 address or ARP, and the ends have the addresses
  `02:01:00:00:00:01` and `…:02`. The near end has no checksum offload, so
  that a packet sent through it has its checksums completed. GRO is on at
  the near end and off at the far end, and TSO off at the far end, with a
  receive queue for each CPU at the near end and a transmit queue for each
  CPU at the far end: the near end merges the tunnels' TCP segments, and
  the far end merges nothing of the UEs'. RPS spreads what the far end
  receives over the CPUs that the process may use.
- The first `shortcut` through an N3 interface attaches `decap` to it,
  unless the interface merges UDP datagrams (`rx-gro-list`), which a
  warning then names.
- `FastPath::add_tun` spreads what the TUN receives (RPS) over the same CPUs.
- A TUN has the MTU of its `TunConfig`; `Endpoint::tun_mtu` gives the one
  that fits one G-PDU on N3. A TUN with IPv6 gets the settings of
  `/proc/sys/net/ipv6/conf/TUN/` that make it a host that takes Router
  Advertisements and no default route from them, whatever the host's
  defaults; a TUN without IPv6 gets `disable_ipv6`. A TUN of a session of
  IPv4 gets the loose `rp_filter` (2).

It sets nothing else: no sysctl of the host, no interrupt affinity, no RSS
table, no XPS, no qdisc, no netfilter rule and no feature of N3. What it
sets goes with the stage and the TUNs.

The CPUs that the process may use are the ones that RPS spreads over: start
it with `taskset -c LIST`, or in a cpuset, to choose them.

### N3's network card

**Queues.** `ethtool -L N3 combined N` gives the card N queues, each with its
interrupt, and RSS spreads flows over them. The G-PDUs of one UPF to one gNB
address are one flow (UDP port 2152 to 2152) and land on one queue,
whatever the number of queues; several UPFs or gNB addresses spread.
Persistent: `CombinedChannels=N` in a `.link` file (systemd.link(5)).
Source: the kernel's [scaling](https://docs.kernel.org/networking/scaling.html), RSS.

**Interrupt affinity.** Each queue's interrupt on its own CPU of the card's
NUMA node, and irqbalance kept from moving them:

```sh
grep N3 /proc/interrupts                        # the queues' interrupts
echo 4 > /proc/irq/IRQ/smp_affinity_list        # one CPU for each
systemctl disable --now irqbalance              # or ban them: irqbalance(1)
```

No file keeps an affinity: a oneshot unit after the network is up writes
them at boot. Helps when the interrupt CPUs also run applications or move.
Source: scaling, "RSS IRQ Configuration".

**RSS hash and indirection table.** `ethtool -N N3 rx-flow-hash udp4 sdfn`
(and `udp6`) hashes UDP on its addresses and ports: many cards hash UDP on
the addresses alone by default, so a UPF that varies its source port still
lands on one queue. `ethtool -X N3 equal N` spreads the table evenly over
the first N queues. A `.link` file holds neither: a oneshot unit runs them.
Source: ethtool(8).

**Flow steering to queues of their own.** On a card with ntuple filters and
RSS contexts, GTP-U can have queues of its own, whose interrupts sit on the
chosen CPUs, away from management traffic:

```sh
ethtool -K N3 ntuple on
ethtool -X N3 start 4 equal 4 context new       # says the context's number, 1 here
ethtool -N N3 flow-type udp4 dst-port 2152 context 1
ethtool -N N3 flow-type udp6 dst-port 2152 context 1
```

virtio_net has no ntuple filters. Accelerated RFS (`ntuple on` with
`CONFIG_RFS_ACCEL`) steers a socket's flows to the queue of the CPU that
reads it: no socket reads the G-PDUs of the fast path, and the userspace
backend has one.
Source: ethtool(8); scaling, "Accelerated RFS"; T. Chevallier, "Network
performance in the Linux kernel", FOSDEM 2021.

**Rings and coalescing.** `ethtool -G N3 rx 4096` lengthens the receive
ring, which absorbs bursts (the card's drops are in `ethtool -S N3`), at the
cost of cache. `ethtool -C N3 adaptive-rx on`, or `rx-usecs N`, trades
interrupts for latency. Persistent: `RxBufferSize=`,
`UseAdaptiveRxCoalesce=` and `RxCoalesceSec=` in a `.link` file. Source:
ethtool(8).

**Offloads.**

- GRO (`gro`, on by default) merges TCP segments; the stage merges the
  tunnels' TCP again after `decap`.
- `rx-gro-list` stays off, as by default: with it, Linux merges the G-PDUs
  of one UPF before `decap`, which leaves a merged packet to userspace.
  `rx-udp-gro-forwarding` merges only datagrams that no socket takes, not
  the endpoint's. Source: Linux's `udp_gro_receive`
  (net/ipv4/udp_offload.c).
- `tx-udp_tnl-segmentation` is not used: the stage segments a UE's TCP
  before `encap`.

**Checksums in a capture.** With transmit checksum offload, a capture on the
sending host shows a packet before the card completes its checksum:
tcpdump says "bad udp cksum" or "bad tcp cksum" for packets that are right
on the wire. For a capture that is evidence, turn the offload off for that
run (`ethtool -K N3 tx off`, which costs CPU), or capture on the peer.
Source: Linux's [checksum offloads](https://docs.kernel.org/networking/checksum-offloads.html).

**MTU and jumbo frames.** `ip link set N3 mtu 9000`, with every hop of N3
carrying it. Persistent: `MTUBytes=9000` in a `.link` file. The TUN's MTU
fits one G-PDU on N3 with `Endpoint::tun_mtu`: 1,456 on an N3 of 1,500 and
8,956 on one of 9,000. A longer packet goes through userspace, whose socket
fragments the G-PDU.

### NAPI

**Threaded NAPI.** `echo 1 > /sys/class/net/N3/threaded` moves N3's receive
processing from softirq context to kernel threads (`napi/N3-ID`), which
the scheduler sees and which `taskset -p` pins: pin each to the CPU of its
queue's interrupt. Per queue: netdev netlink, `napi-set` with
`"threaded": 1`. Persistent: a oneshot unit. Helps when softirq work
starves applications on the same CPU, or the reverse. Source: the
kernel's [NAPI](https://docs.kernel.org/networking/napi.html), "Threaded NAPI".

**Software interrupt coalescing.** `gro_flush_timeout` (ns) and
`napi_defer_hard_irqs` under `/sys/class/net/N3/` keep NAPI polling, with a
timer, for that many empty polls before it unmasks the card's interrupt
again: fewer interrupts at high rates. Per queue: `napi-set` with
`gro-flush-timeout` and `defer-hard-irqs`. Source: NAPI, "Software IRQ
coalescing".

**Busy polling.** `napi-set` with `"threaded": "busy-poll"` has a kernel
thread poll one queue without end: the lowest latency and the most packets
a second on that queue, for a whole CPU at 100 %. For the userspace backend,
`net.core.busy_read` (or `SO_BUSY_POLL` on a socket) and
`net.core.busy_poll` have a socket's reads poll the device's queue; they
cost CPU and are off by default. Source: NAPI, "Threaded NAPI busy
polling" and "Busy polling"; the kernel's
[net sysctls](https://docs.kernel.org/admin-guide/sysctl/net.html).

### virtio and the hypervisor

**Queues.** The VM's vNIC needs several queues on the host's side: on
Proxmox, `queues=N` on N3's net device (`qm set VMID --net1
virtio,bridge=vmbr1,queues=8`). The guest's virtio_net uses as many as it
has CPUs, up to N: `ethtool -l N3` shows them. Source: Linux's virtio_net
(`virtnet_probe`); Proxmox VE Administration Guide, "Network Device".

**vhost-net.** The host's kernel carries the vNIC's packets (QEMU's
`vhost=on`) instead of a QEMU thread. Proxmox uses it when the host has
`/dev/vhost-net`. Source: QEMU's documentation.

**No firewall on N3's vNIC.** Proxmox puts a vNIC with `firewall=1` behind a
bridge of its own, a veth pair and iptables rules: `firewall=0` on N3's net
device removes them from the path. Source: Proxmox VE Administration Guide,
"Proxmox VE Firewall".

**vCPU pinning and NUMA.** The VM's vCPUs on host CPUs of the NIC's NUMA
node (Proxmox `affinity` and `numa: 1`), and the host's vhost threads
(`vhost-PID`) beside them. Source: Proxmox VE Administration Guide, "CPU".

**The bridge's MTU.** The host's bridge and NIC carry N3's MTU; Proxmox
`mtu=` on the net device, which `mtu=1` takes from the bridge. Source:
Proxmox VE Administration Guide, "Network Device".

### CPU

**Governor.** `cpupower frequency-set -g performance` keeps the CPUs at
their highest frequency; in a VM the host's governor is the one that counts.
Persistent: a oneshot unit, or the distribution's tuned profile. Source:
the kernel's [CPU performance scaling](https://docs.kernel.org/admin-guide/pm/cpufreq.html).

**C-states.** A deep idle state saves power and costs wake-up latency; each
state's is in `/sys/devices/system/cpu/cpu0/cpuidle/state*/latency`, in µs.
`cpupower idle-set -D 10` turns off the states slower than 10 µs; the boot
parameter `intel_idle.max_cstate=1` (or `processor.max_cstate=1`) keeps them
off. Helps latency and the first packets of a burst. Source: the kernel's
[CPU idle time management](https://docs.kernel.org/admin-guide/pm/cpuidle.html)
and kernel-parameters.

**SMT.** The two threads of a core share it: keep N3's interrupt CPUs and
the steering CPUs on cores of their own, or turn SMT off
(`echo off > /sys/devices/system/cpu/smt/control`, or the boot parameter
`nosmt`). Source: kernel-parameters; sysfs-devices-system-cpu.

**Isolation.** `isolcpus=` at boot, or a cpuset, keeps applications off N3's
interrupt and steering CPUs, at the cost of those CPUs for everything else;
the process then runs, with `taskset`, on the CPUs that should carry the
path. Source: kernel-parameters; the kernel's
[cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html), "Cpuset".

### sysctls

One file keeps them, `/etc/sysctl.d/90-gtp-u.conf`, which `sysctl --system`
applies. The values are examples: start from the defaults and raise a value
when its counter grows. The `net.core` values below are the host's, set in
its first network namespace; those of `net.ipv4` are each namespace's own.

```ini
net.core.netdev_budget = 600
net.core.netdev_budget_usecs = 8000
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.rmem_default = 4194304
net.core.wmem_default = 4194304
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 16384 33554432
```

- `netdev_max_backlog` (1,000 by default) bounds each CPU's input queue:
  RPS, the TUNs and the stage put the fast path's packets there, and the
  second column of `/proc/net/softnet_stat` counts what it drops. Keep the
  default unless a measurement shows a gain. On the KVM guest of
  [`benches/README.md`](benches/README.md#figures-of-the-fast-path), one
  flow of the downlink through one TUN carried, without loss, 717 and 863
  kpps of 64 octets with 1,000, and 439 and 708 kpps with 16,384; of 1,400
  octets, 704 and 635 kpps against 390 and 589 (two runs). The drops of
  the CPU that the TUN's RPS feeds remained with the longer queue.
- `netdev_budget` and `netdev_budget_usecs` bound one NAPI cycle; raise them
  when the third column (`time_squeeze`) grows.
- `rmem_default` is the receive buffer of the endpoint's socket, which sets
  none of its own: the userspace backend drops at a full buffer, which
  `nstat -az UdpRcvbufErrors` counts. `rmem_max` and `wmem_max` cap what a
  socket asks for.
- `net.ipv4.udp_mem` (pages) bounds what every UDP socket of the host holds
  together; its default comes from the memory at boot.
- `tcp_rmem` and `tcp_wmem` cap the buffers of a UE's TCP through its TUN:
  their third value at least the bandwidth-delay product (10 Gb/s over
  10 ms is 12.5 MB).
- `net.ipv4.tcp_congestion_control` (`cubic` by default, or `bbr`) and
  `net.core.default_qdisc`: the fast path takes a UE's packets at the TUN's
  egress hook, which runs before the TUN's qdisc, so no qdisc of the TUN
  sees them; `bbr` paces its packets by itself where the qdisc is not
  `fq`.
- RFS: `net.core.rps_sock_flow_entries = 32768` and, for each TUN,
  `/sys/class/net/TUN/queues/rx-0/rps_flow_cnt` steer a flow to the CPU
  where its application reads. The first is the host's; the crate sets
  neither.
- `rp_filter`: the crate makes it loose (2) on the TUN of each session of
  IPv4, and Linux filters by the greater of the TUN's and `all`'s: a strict
  filter (1), which drops a packet whose source the interface it came in on
  does not route back to, would drop the downlink of a UE's session that is
  not its VRF's default, whose source the VRF routes back by the default.

Sources: [net sysctls](https://docs.kernel.org/admin-guide/sysctl/net.html),
[IP sysctls](https://docs.kernel.org/networking/ip-sysctl.html), scaling
("RFS"), and Linux's `__dev_queue_xmit` for the order of the egress hook.

### VRFs

A TUN in a VRF has its packets seen by netfilter and tc on the VRF device as
well as on the TUN. A program run with `ip vrf exec VRF` has its sockets
bound to the VRF, so the defaults suit it: `tcp_l3mdev_accept` and
`udp_l3mdev_accept` at 0, `raw_l3mdev_accept` at 1. Set the first two to 1
only for a service outside every VRF that answers the UEs. Source: the
kernel's [VRF](https://docs.kernel.org/networking/vrf.html).

### NetworkManager and udev

This is general guidance from the documentation below, which these
measurements did not test. Each TUN, each VRF and the stage is a new
network device, and a run of thousands of tunnels makes thousands of them in
seconds. NetworkManager
takes every new device that it does not know as one of its own, unless it
is told otherwise, and systemd-udevd runs its rules and `.link` files for
each. Keep NetworkManager off them:

```ini
# /etc/NetworkManager/conf.d/90-gtp-u.conf
[keyfile]
unmanaged-devices=interface-name:ue*;interface-name:vrf-ue*;interface-name:oxs*
```

and reload it (`nmcli general reload`). udev applies the host's `.link`
files to each device as well: a file that matches every device, as one
that sets an offload or a name policy, also changes the TUNs and the stage.
Match such a file to N3 alone (`[Match] OriginalName=N3`). `udevadm monitor`
shows udev's work while the devices come up. Source: NetworkManager.conf(5),
`unmanaged-devices`; systemd.link(5).

### Thousands of UEs

How long UEs take to come and to go, each a TUN in its own VRF with one
tunnel, on the KVM guest of [`benches/README.md`](benches/README.md#figures-of-the-fast-path)
(56 vCPUs, Linux 7.0): 3 rounds of the benchmark's `--setup-only`, medians
and their ranges. The setup ends when the last TUN's `uplink` is on, and
the time in `add_tun` and `shortcut` is part of it. The memory is what the
host's slab grew by, per UE. The removal one device at a time is that of
0.3.1, measured the same way:

| UEs, path | Setup | In `add_tun` and `shortcut` | Slab a UE | Removal in batches | One device at a time |
|-----------|-------|-----------------------------|-----------|--------------------|----------------------|
| 1,000, fast path | 8.0 s (7.8-8.5) | 0.11 s | 127 KiB | 19.8 s (19.7-21.4) | 39.2 s (31.6-41.6) |
| 5,000, fast path | 46 s (45-48) | 0.56 s | 169 KiB | 119 s (119-125) | 266 s (264-291) |
| 10,000, fast path | 105 s (102-107) | 1.2 s | 182 KiB | 316 s (316-317) | not measured |
| 10,000, userspace | 33 s (33-37) | none | 174 KiB | 264 s (256-269) | not measured |
| 1,000, fast path, `rcu_expedited` | 1.4 s (1.3-1.4) | 0.10 s | 134 KiB | 2.0 s (2.0-2.2) | 21.5 s (20.2-27.1) |

```sh
sudo target/release/fast_path --backend ebpf --tuns 1000 --setup-only
sudo target/release/fast_path --backend userspace --tuns 10000 --setup-only
```

with `--tuns` 1000, 5000 or 10000, and the last row with `echo 1 >
/sys/kernel/rcu_expedited` for the run.
`add_tun` returns at once, and a thread of the fast path attaches the TUNs'
`uplink` meanwhile. Linux waits for RCU readers each time that it attaches
`uplink` to a TUN or detaches it, and twice when it removes a VRF, and it
holds its lock of the network configuration (RTNL) meanwhile, which the
next TUN and VRF wait for: those waits make most of both times, one UE
after another, however many threads make the UEs. Expedited RCU shortens
each wait, at the cost of an interrupt of every CPU at each wait on the
host ([Give a tunnel a TUN](#give-a-tunnel-a-tun)). The rest grows with the
devices of the host: a UE took 8.0 ms to set up with 1,000 UEs and 10.5 ms
with 10,000, and its slab memory grows as well.

### Neighbours

A TUN has no neighbours: it carries IP packets without link-layer
addresses. N3 has one neighbour for each UPF or router on its link. The
host keeps at most `gc_thresh3` neighbours of a family (1,024 by default)
and reclaims them from `gc_thresh2` (512) on: a lab whose N3 reaches more
peers, or a host whose other interfaces have many, raises the three
together.

```ini
net.ipv4.neigh.default.gc_thresh1 = 4096
net.ipv4.neigh.default.gc_thresh2 = 8192
net.ipv4.neigh.default.gc_thresh3 = 16384
net.ipv6.neigh.default.gc_thresh1 = 4096
net.ipv6.neigh.default.gc_thresh2 = 8192
net.ipv6.neigh.default.gc_thresh3 = 16384
```

"neighbour table overflow" in the kernel's log says that the table is
full. Source: the kernel's [IP sysctls](https://docs.kernel.org/networking/ip-sysctl.html),
`neigh/default/gc_thresh3`.

### Netfilter

Where conntrack is loaded (by a firewall or a container runtime), it tracks
every packet of the TUNs and every G-PDU that goes through userspace. The
raw table exempts them; `ue*` stands for the TUNs' names and `vrf-ue*` for
their VRFs':

```sh
nft -f - <<'EOF'
table inet gtp_u_notrack {
    chain prerouting {
        type filter hook prerouting priority raw;
        udp dport 2152 notrack
        iifname "ue*" notrack
        iifname "vrf-ue*" notrack
    }
    chain output {
        type filter hook output priority raw;
        udp sport 2152 notrack
        oifname "ue*" notrack
        oifname "vrf-ue*" notrack
    }
}
EOF
```

Persistent: in `/etc/nftables.conf`. Every rule on the path costs each
packet: keep N3's and the TUNs' chains empty. Source: nft(8), `notrack`.

### Kernel

- Linux 6.6 for everything the fast path does: TCX, which it attaches its
  programs with, is of 6.6.
- The BPF JIT: `net.core.bpf_jit_enable = 1`. Many distribution kernels
  have it always on (`CONFIG_BPF_JIT_ALWAYS_ON`); the interpreter is slower.
  Source: net sysctls, `bpf_jit_enable`.

### Measure with iperf3

A program sends through a UE's TUN from inside the UE's VRF, or from the
UE's address with policy routing:

```sh
ip vrf exec VRF iperf3 -c SERVER -P 8          # uplink, 8 TCP streams
ip vrf exec VRF iperf3 -c SERVER -P 8 -R       # downlink
iperf3 -c SERVER -B UE_ADDRESS -P 8            # policy routing, no VRF
```

The server runs where the UPF delivers the UE's packets, on its data
network. iperf3 3.16 and later runs each stream in a thread of its own;
an older iperf3 runs every stream on one CPU.

What `-P` spreads on the fast path:

- Uplink: each stream's thread sends through the TUN and runs `uplink` on
  its own CPU; the stage spreads the streams' `encap` over the process's
  CPUs by RPS.
- Downlink: the G-PDUs of one UPF arrive on one queue of N3, so they are
  decapsulated on that queue's CPU for every stream; after it, the TUN
  spreads the streams by RPS. Without `steer`, one CPU bounds the downlink
  of one UPF, whatever `-P`. Where N3's driver runs XDP, `steer`
  decapsulates there, so that Linux merges each stream's segments (GRO),
  and spreads the G-PDUs over two CPUs while that CPU cannot keep up
  ([Carry the tunnel in the kernel](#carry-the-tunnel-in-the-kernel)).

`ebpf::BoundSockets::spread` runs iperf3 through several UEs at once: its
control connection goes through the first UE's VRF, and each stream
through the next ([Run a program through a tunnel](#run-a-program-through-a-tunnel)).

Other ways to spread the downlink of one UPF were tried with prototypes
that this crate does not ship, against `decap` on the CPU of N3's queue,
and gave `steer` its form:

- RPS on N3 with a flow dissector that reads the inner packet carried less
  than XDP steering over virtio_net, with 1 or 1,000 UEs.
- XDP steering over every CPU cost more CPU per packet than over two where
  one CPU keeps up, by the tick's count of `/proc/stat`, which misses part
  of the softirqs of idle CPUs: `steer` spreads over two CPUs, and only
  while one does not keep up.
- On a veth, whose XDP runs in generic mode, XDP steering carried a
  fraction of what `decap` carries alone: `steer` is never attached to a
  veth.
- Behind XDP steering, the TUNs without RPS carried less: the TUNs keep
  their RPS.

## Tests and fuzzing

```sh
cargo test --all-features
```

Each example of this page checks what it gives with `assert_eq!`, and runs
as a documentation test. Property tests and fuzz targets check that
decoding a GTP-U or an ICMPv6 message never panics and that what decodes
encodes back to the same value, and that a GTP-U message and an ICMPv6
message come back from their trees; another holds what a node answers, and the test peer's Echo
Reply, to TS 29.281, RFC 792 and RFC 4443. Wireshark's dissectors read what
the encoders write. The TUN and the fast path have tests of their own,
which need a network namespace or root, and CI rebuilds the eBPF object from
its source and compares.
[The documentation](https://docs.rs/oxirush-gtp-u) has the terms, what the
codec covers, and the reference of the endpoint, the test peer, the TUN
routings and the fast path.

[CONTRIBUTING.md](CONTRIBUTING.md) has how to run the privileged tests, the
Wireshark test and the fuzz targets, and how to contribute.
[SECURITY.md](SECURITY.md) says how to report a vulnerability.

## The OxiRush family

- [oxirush-utils](https://github.com/linouxis9/oxirush-utils): the 3GPP identities, the JSON tree with its paths, and the fields and tables that the codecs are laid out on.
- [oxirush-aper](https://github.com/linouxis9/oxirush-aper): aligned PER, the runtime of the NGAP and S1AP codecs.
- [oxirush-nas](https://github.com/linouxis9/oxirush-nas): the NAS messages of 5GS and EPS.
- [oxirush-security](https://github.com/linouxis9/oxirush-security): NAS security, AKA and the derivation of keys.
- [oxirush-ngap](https://github.com/linouxis9/oxirush-ngap): NGAP, between a gNB and an AMF.
- [oxirush-s1ap](https://github.com/linouxis9/oxirush-s1ap): S1AP, between an eNB and an MME.
- [oxirush-gtp-u](https://github.com/linouxis9/oxirush-gtp-u): GTP-U tunnels, with a user-plane test peer.
- [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp): PFCP, between the control plane and the user plane.
- [oxirush-sctp](https://github.com/linouxis9/oxirush-sctp): SCTP sockets, which carry NGAP and S1AP.

## License

Copyright 2025-2026 Valentin D'Emmanuele. Licensed under the Apache License,
Version 2.0: see [LICENSE](LICENSE).
