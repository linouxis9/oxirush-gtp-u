# oxirush-gtp-u

[![Crates.io](https://img.shields.io/crates/v/oxirush-gtp-u.svg)](https://crates.io/crates/oxirush-gtp-u)
[![Documentation](https://docs.rs/oxirush-gtp-u/badge.svg)](https://docs.rs/oxirush-gtp-u)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

GTP-U, the tunnels of the user traffic of 5G and 4G networks, in Rust (3GPP TS 29.281):
a codec, a tunnel endpoint for gNBs and eNBs, a user-plane test peer, TUN devices and an
eBPF fast path.

```rust
use oxirush_gtp_u::{OwnedPacket, Packet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An uplink G-PDU of QoS flow 9, as a gNB sends it on N3
    let datagram = Packet::uplink(0x1234_5678, 9, b"an IP packet").encode()?;
    assert_eq!(
        datagram[..16],
        [
            0x34, 0xff, 0x00, 0x14, 0x12, 0x34, 0x56, 0x78, // the header, TEID 0x12345678
            0x00, 0x00, 0x00, 0x85, // sequence number, N-PDU number, next: the container
            0x01, 0x10, 0x09, 0x00, // PDU Session Container: uplink, QFI 9
        ],
    );

    // The decoded message borrows the datagram, so one buffer serves every read;
    // `into_owned` copies one to keep, for another task or thread
    let decoded = Packet::decode(&datagram)?;
    assert_eq!((decoded.teid, decoded.qfi()), (0x1234_5678, Some(9)));
    let kept: OwnedPacket = decoded.into_owned();
    assert_eq!(kept.payload, b"an IP packet");

    // Or the header alone, written in front of a packet where a read from a TUN left it
    let mut buffer = [0; 2048];
    buffer[16..28].copy_from_slice(b"an IP packet");
    let header = Packet::uplink(0x1234_5678, 9, &[]).encode_header(12, &mut buffer[..16])?;
    assert_eq!(buffer[16 - header..28], datagram);
    Ok(())
}
```

## Installation

```toml
[dependencies]
oxirush-gtp-u = "0.3"
tokio = { version = "1", features = ["macros", "rt", "net"] } # for the endpoint
```

| Feature | Adds | Needs |
|---------|------|-------|
| none | The codec, the IPv4 helpers, and the ICMP and ICMPv6 messages | Nothing |
| `tree` | GTP-U and ICMPv6 messages as JSON trees, with the names of the specifications | oxirush-utils |
| `endpoint` (default) | `Endpoint` and the test peer, `upf_sim` | A Tokio runtime |
| `tun` | TUN and TAP devices for the tunnels | Linux, `CAP_NET_ADMIN`; turns on `endpoint` |
| `ebpf` | The eBPF fast path, prebuilt | Linux 6.6, `CAP_BPF` and `CAP_NET_ADMIN`; turns on `tun` |

The minimum supported Rust version is 1.88.

## Carry a PDU session to a test peer

`Endpoint` is the N3 socket of a gNB or the S1-U socket of an eNB, and `UpfSimulator` a
test peer whose sessions you set without PFCP, with the TEIDs that NGAP
([oxirush-ngap](https://github.com/linouxis9/oxirush-ngap)), S1AP or PFCP would give.

```rust
use oxirush_gtp_u::icmp::{self, EchoKind};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (peer, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;

    // PDU session 5 of RAN UE 1, QoS flow 9: the peer takes its uplink on TEID 0x1001,
    // the gNB its downlink on the TEID that `install` assigns
    let upf = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
    peer.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // The UE pings 192.0.2.1 through the tunnel
    let (ue, server) = ("10.45.0.2".parse()?, "192.0.2.1".parse()?);
    gnb.send(1, 5, icmp::echo_request(ue, server, 0x4f58, 1, b"ping")?).await?;
    let uplink = observed.recv().await.expect("the peer is running");
    assert_eq!((uplink.uplink_teid, uplink.packet.qfi()), (0x1001, Some(9)));

    // The reply comes back down the same tunnel
    let downlink = received.recv().await.expect("the endpoint is running");
    assert_eq!((downlink.ran_id, downlink.session_id, downlink.packet.qfi()), (1, 5, Some(9)));
    let echo = icmp::parse_echo(&downlink.packet.payload)?;
    assert_eq!((echo.kind, echo.source, echo.destination), (EchoKind::Reply, server, ue));
    Ok(())
}
```

On S1-U a tunnel has no QoS flow (`None`, `Session::s1_u`), and `Session::with_ipv6` and
`Session::ethernet` make IPv6 and Ethernet sessions.

## Solicit a router in IPv6

`icmp::Icmpv6` writes and reads the Neighbor Discovery messages of a UE's IPv6 setup
(RFC 4861) and the ICMPv6 echo (RFC 4443).

```rust
use oxirush_gtp_u::icmp::{Icmpv6, Icmpv6Message, PrefixInformation, RouterAdvertisement};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The router advertises the /64 of the session to the UE's link-local address
    let mut advertisement = RouterAdvertisement::default();
    advertisement.router_lifetime = 1800;
    advertisement.prefixes.push(PrefixInformation::new("2001:db8:64:1::".parse()?, 64));
    let ue = "fe80::1111:2222:3333:4444".parse()?;
    let packet = Icmpv6::new("fe80::1".parse()?, ue, advertisement).encode()?;

    // The UE checks it as a host does, and takes the prefix for SLAAC
    let read = Icmpv6::decode(&packet)?;
    read.validate()?;
    let Icmpv6Message::RouterAdvertisement(advertisement) = &read.message else {
        return Err("a Router Advertisement".into());
    };
    assert!(advertisement.prefixes[0].autonomous);
    Ok(())
}
```

## Class a UE's uplink packets

A UE sends an uplink packet with the QFI of the first QoS rule that matches it, in 5G, or
on the bearer of the first matching TFT filter, in 4G (TS 24.501 §6.2.5.1.3,
TS 23.401 §4.7.2.1).

```rust
use std::net::Ipv4Addr;

use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::ip;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 4G: bearer 6 takes the UE's TCP to 192.0.2.0/24, the default bearer 5 the rest
    let video = PacketFilter::new(Direction::Uplink)
        .protocol(6)
        .remote_ipv4(Ipv4Addr::new(192, 0, 2, 0), Ipv4Addr::new(255, 255, 255, 0));
    let tfts = FilterList::new().with(video, 6).otherwise(5);

    let datagram = ip::udp("10.45.0.2:4000".parse()?, "192.0.2.1:53".parse()?, b"query")?;
    assert_eq!(tfts.uplink(&datagram), Some(&5));
    let mut segment = datagram.clone();
    segment[9] = 6; // TCP
    assert_eq!(tfts.uplink(&segment), Some(&6));
    Ok(())
}
```

`uplink_frame` classes an Ethernet session's frames by their MAC addresses, VLAN tags and
EtherType too, and the fast path classes by the same filters.

## Supervise a path, and answer Echo and Error Indication

```rust
use oxirush_gtp_u::upf_sim::UpfSimulator;
use oxirush_gtp_u::{Endpoint, PathEvent, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An Error Indication goes to port 2152 of the sender of the G-PDU
    let (gnb, mut received) = Endpoint::bind("127.0.0.9:2152".parse()?).await?;
    let (peer, _observed) = UpfSimulator::bind("127.0.0.10:2152".parse()?).await?;

    // The gNB checks its path to the peer with an Echo Request, then supervises it
    let mut events = gnb.path_events();
    gnb.echo(peer.local_addr()?).await?;
    assert!(matches!(events.recv().await, Ok(PathEvent::EchoResponse { .. })));
    gnb.supervise(peer.local_addr()?)?;
    assert!(gnb.path_state(peer.local_addr()?).expect("supervised").up);

    // The peer has no session of TEID 0x1001, and answers with an Error Indication
    let upf = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
    gnb.send(1, 5, b"an IP packet".as_slice()).await?;
    let indication = received.recv().await.expect("the endpoint is running");
    assert_eq!(indication.packet.message_type.to_string(), "Error Indication");
    assert_eq!((indication.ran_id, indication.session_id), (1, 5));
    Ok(())
}
```

An endpoint answers an Echo Request, and a G-PDU on a TEID that it does not have, by
itself: 1,000 replies a second at most, after a burst of 1,000.

## See every datagram that a socket receives

```rust
use oxirush_gtp_u::tap::{Disposition, Reason};
use oxirush_gtp_u::{Endpoint, Packet, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    let upf = RemoteTunnel::new("127.0.0.1:2152".parse()?, 0x1001);
    let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;

    // The tap has every datagram that is no G-PDU, and the G-PDUs of the tunnels it names
    let mut tap = gnb.tap();
    gnb.tap_tunnel(1, 5, true)?;
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let g_pdu = Packet::g_pdu(teid, b"an IP packet".as_slice()).encode()?;
    peer.send_to(&g_pdu, gnb.local_addr()?).await?;
    peer.send_to(&[0x30, 0xff], gnb.local_addr()?).await?;

    let tapped = tap.recv().await.expect("the tap is open");
    assert_eq!((tapped.octets, tapped.disposition), (g_pdu, Disposition::Tunnel));
    let tapped = tap.recv().await.expect("the tap is open");
    assert_eq!(tapped.disposition, Disposition::Discarded(Reason::Undecodable));
    Ok(())
}
```

What the tap has, the receiver of `bind` does not. `UpfSimulator::tap` names the test
peer's sessions.

## Read and change extension headers

```rust
use oxirush_gtp_u::{ExtensionHeader, ExtensionHeaderType, Packet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The container of an uplink G-PDU, then a header of a type that is kept as octets
    let mut packet = Packet::uplink(0x1234_5678, 9, b"an IP packet");
    let kind = ExtensionHeaderType(0x21);
    packet.extension_headers.push(ExtensionHeader::Other { kind, content: vec![7, 0].into() });

    // Decoded, they are read in their order from the datagram
    let datagram = packet.encode()?;
    let mut forwarded = Packet::decode(&datagram)?;
    let kinds: Vec<_> = forwarded.extension_headers.iter().map(|h| h.kind().to_string()).collect();
    assert_eq!(kinds, ["PDU Session Container", "0x21"]);

    // Forwarded into another tunnel
    forwarded.teid = 0x9abc_def0;
    forwarded.set_qfi(5);
    assert_eq!(
        forwarded.encode()?[4..16],
        [0x9a, 0xbc, 0xde, 0xf0, 0x00, 0x00, 0x00, 0x85, 0x01, 0x10, 0x05, 0x21],
    );
    Ok(())
}
```

Every extension header of TS 29.281 V19.2.0 has a variant. `examples/handover.rs` writes
the headers of a handover.

## Write a message as a tree

With the `tree` feature, a GTP-U or ICMPv6 message converts to a JSON tree with the
names of the specifications, and back.

```rust
use oxirush_gtp_u::Packet;
use oxirush_gtp_u::tree;
use oxirush_gtp_u::tree::Tree;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Names match without case or punctuation
    let written = tree!({
        "message": "error indication",
        "header": {"TEID": 0, "Sequence Number": 0},
        "ies": {"Tunnel Endpoint Identifier Data I": 4097, "GTP-U Peer Address": "10.0.0.1"}
    });
    let indication = tree::from_value::<Packet>(&written)?;
    assert_eq!(indication, Packet::error_indication(0x1001, "10.0.0.1".parse()?));

    assert_eq!(Packet::uplink(0x1001, 9, vec![0x45, 0, 0, 0x14]).to_tree(), tree!({
        "message": "G-PDU",
        "header": {
            "TEID": 4097,
            "Extension Headers": [
                {"PDU Session Container": {"PDU Type": 1, "QoS Flow Identifier": 9}}
            ]
        },
        "t-pdu": "45000014"
    }));
    Ok(())
}
```

## Give a tunnel a TUN, and carry it in the kernel

With the `tun` feature a tunnel gets a TUN, whose packets the endpoint carries, or the
threads of a `DataPath`. With `ebpf`, the programs of a `FastPath` carry them in the
kernel, and leave the endpoint what they cannot carry.

```rust,no_run
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use oxirush_gtp_u::ebpf::FastPath;
    use oxirush_gtp_u::shortcut::Shortcut;
    use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
    use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
    use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

    let local = "127.0.0.1:2152".parse()?;
    let (peer, _observed) = UpfSimulator::bind("127.0.0.8:2152".parse()?).await?;
    let (gnb, _received) = Endpoint::bind(local).await?;
    let remote = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    let teid = gnb.install(1, 5, remote, Some(9), Payload::Ip)?;
    peer.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // A TUN with the UE's address, and a rule that routes what is sent from it into the TUN
    let ue = std::net::Ipv4Addr::new(10, 45, 0, 2);
    let routing = Routing::UePolicy { addresses: Addresses::ipv4(ue), table: 100, priority: 100 };
    let shortcut = Shortcut::one(local, teid, remote, Some(9));
    gnb.shortcut(1, 5, &shortcut)?; // only for the fast path, before the TUN
    let tun = gnb.attach_tun(1, 5, TunConfig::new("ue0", routing))?;

    // The fast path: without the `ebpf` feature, leave these three lines out
    let fast_path = FastPath::load()?;
    fast_path.add_tun(tun)?;
    fast_path.shortcut(tun, &shortcut)?;

    // The peer's echo service answers through the tunnel
    let socket = tokio::net::UdpSocket::bind((ue, 0)).await?;
    socket.send_to(b"hello", "192.0.2.1:7").await?;
    let mut reply = [0; 16];
    let (length, _) = socket.recv_from(&mut reply).await?;
    assert_eq!(&reply[..length], b"hello");
    Ok(())
}
```

```sh
cargo build --features ebpf --examples
sudo unshare --net sh -c 'ip link set lo up && target/debug/examples/fast_path'
# A TUN without the fast path needs no root:
unshare --user --map-root-user --net sh -c 'ip link set lo up && target/debug/examples/tun'
```

`Routing::UeVrf`, `Ipv6::InterfaceIdentifier`, `Payload::Ethernet` and `Shortcut::new`
give a UE's sessions a VRF, IPv6, a TAP and dedicated bearers. The
[`ebpf` module](https://docs.rs/oxirush-gtp-u/latest/oxirush_gtp_u/ebpf/) says what each
program carries, and [TUNING.md](TUNING.md) how to tune a host.

## Run a program through a tunnel

`ebpf::BoundSockets` binds each socket of a program, and of its children, to a TUN or to
a UE's VRF. `BoundSockets::spread` binds each connection to the next device in turn, so
that the streams of `iperf3 -P` go through several UEs.

```rust,no_run
use std::process::Command;

use oxirush_gtp_u::ebpf::BoundSockets;

fn main() -> std::io::Result<()> {
    let bound = BoundSockets::new(7)?; // the index of the UE's VRF
    let status = bound.enter(Command::new("curl").arg("http://192.0.2.1/")).status()?;
    println!("{status}");
    Ok(())
}
```

## Limits

- It has no control plane: no NGAP, S1AP or PFCP.
- GTP-U has no authentication: the endpoint and the test peer are for labs and tests.
- The test peer is not a UPF or an SGW: no PFCP, QoS or charging.
- It has no GTP', and no versions 0 and 2 of GTP.
- `filter` has no (S)RTP multiplexed media component, and `icmp` no ICMPv6 error message.
- The UDP helpers of `ip` and the test peer's TUN are IPv4 only, and so is N3 on the fast
  path.
- Off Linux, `tun` and `ebpf` add nothing, nor does `ebpf` on 32-bit x86 or big-endian.
- On the fast path, a downlink that outgrows one CPU loses packets for 2 to 3 s, until the
  program `steer` spreads it over two.
- A data path can reorder a UDP flow whose datagrams come both whole and in fragments.
- A data path gives the endpoint's socket `SO_REUSEPORT`, which another process of the
  same user can then join.
- A TAP has no offloads on the data path, and no GRO on the fast path.
- Linux takes about 25 ms to remove each VRF, unless the host expedites RCU.

## Performance

| Operation, a G-PDU of 1,400 octets | This crate | go-gtp v0.8.12 |
|---|---|---|
| Encode, with a PDU Session Container | 53.4 ns, no allocation | 1.13× slower, no allocation |
| Decode, with a PDU Session Container | 51.9 ns, no allocation | 2.0× slower, 2 allocations |
| Write the header in front of the payload | 12.1 ns, no allocation | no counterpart |
| From an endpoint to another and back, over loopback | 23.7 µs, 4 allocations | 1.66× slower, 82 allocations |

| Packets of 64 octets, millions a second | eBPF | `DataPath` | `Endpoint` | go-gtp |
|---|---|---|---|---|
| Uplink, 1 TUN | 1.83* | 0.70 | 0.15 | 0.07 |
| Downlink, 1 TUN | 1.09 | 0.37 | 0.18 | 0.14 |
| Uplink, 1,000 TUNs | 2.22* | 1.55 | 0.84 | 0.09 |
| Downlink, 1,000 TUNs | 0.74 | 0.49 | 0.13 | 0.09 |

Medians of ten rounds (the first table) and three (the second), in turns, on a KVM guest
of an Intel Xeon E5-2680 v4 (Linux 7.0, Rust 1.100.0, Go 1.27.4), with the code of
0.4.0. The second table is the highest rate that loses at most 0.1 %, between a gNB's
TUNs and a UPF joined by a veth; a * marks a rate that the UEs' programs could not
exceed. A veth runs no `steer`: between two hosts, over virtio_net, the eBPF downlink is
1.9 to 2.6 times as high with it as without. [`benches/README.md`](benches/README.md)
has the method, the TAP rows, the round trips and `steer`. In `benches/`:

```sh
PERF="sudo -n perf" ./compare.sh 3      # the first table, on core 3
cargo build --release --bin fast_path
sudo target/release/fast_path --backend ebpf --tuns 1000   # or userspace, data-path
```

## Tests and fuzzing

```sh
cargo test --all-features
```

The examples of this page run as documentation tests, but for the two that need root,
which compile. Property tests and fuzz targets check that a GTP-U or ICMPv6 message
decodes without a panic, and encodes back to the same value and from its tree.
Wireshark's dissectors read what the encoders write. The TUN and the fast path have tests
that need a network namespace or root, and CI rebuilds the eBPF object and compares.
[CONTRIBUTING.md](CONTRIBUTING.md) says how to run them all, and
[SECURITY.md](SECURITY.md) how to report a vulnerability.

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
