# oxirush-gtp-u

[![Crates.io](https://img.shields.io/crates/v/oxirush-gtp-u.svg)](https://crates.io/crates/oxirush-gtp-u)
[![Documentation](https://docs.rs/oxirush-gtp-u/badge.svg)](https://docs.rs/oxirush-gtp-u)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

GTP-U for 5G and 4G networks (3GPP TS 29.281). Encode and decode messages, open the
tunnels of a base station, and carry their packets through Linux TUN devices, in
userspace or in the kernel.

```rust
use oxirush_gtp_u::{OwnedPacket, Packet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An uplink G-PDU of QoS flow 9, as a gNB sends it to a UPF
    let datagram = Packet::uplink(0x1234_5678, 9, b"an IP packet").encode()?;
    assert_eq!(
        datagram[..16],
        [
            0x34, 0xff, 0x00, 0x14, 0x12, 0x34, 0x56, 0x78, // the header, TEID 0x12345678
            0x00, 0x00, 0x00, 0x85, // sequence number, N-PDU number, next: the container
            0x01, 0x10, 0x09, 0x00, // PDU Session Container: uplink, QFI 9
        ],
    );

    // A decoded message borrows the datagram; `into_owned` copies it
    let decoded = Packet::decode(&datagram)?;
    assert_eq!((decoded.teid, decoded.qfi()), (0x1234_5678, Some(9)));
    let kept: OwnedPacket = decoded.into_owned();
    assert_eq!(kept.payload, b"an IP packet");

    // Write only the header, in front of a packet that is already in a buffer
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
| none | The codec, packet filters, and IP and ICMP helpers | Nothing |
| `endpoint` (default) | Tunnels over UDP, and a user-plane test peer | A Tokio runtime |
| `tree` | Messages as JSON trees | oxirush-utils |
| `tun` | TUN and TAP devices, and a multi-threaded data path | Linux, `CAP_NET_ADMIN` |
| `ebpf` | The eBPF fast path, prebuilt | Linux 6.6, `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN` |

`ebpf` turns on `tun`, and `tun` turns on `endpoint`. The minimum supported Rust version
is 1.88.

## Send packets through a tunnel

`Endpoint` is the GTP-U socket of a gNB or an eNB. `UpfSimulator` is a peer to test
against: you add its sessions with a method call.

```rust
use oxirush_gtp_u::icmp::{self, EchoKind};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (peer, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;

    // PDU session 5 of UE 1, QoS flow 9. The peer receives on TEID 0x1001, and the
    // gNB on the TEID that `install` returns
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

A 4G tunnel has no QoS flow: pass `None` to `install`, and use `Session::s1_u`.

## Set up IPv6

`icmp::Icmpv6` reads and writes the messages by which a UE gets its IPv6 prefix, and
ICMPv6 Echo.

```rust
use oxirush_gtp_u::icmp::{Icmpv6, Icmpv6Message, PrefixInformation, RouterAdvertisement};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The router advertises the prefix of the session to the UE
    let mut advertisement = RouterAdvertisement::default();
    advertisement.router_lifetime = 1800;
    advertisement.prefixes.push(PrefixInformation::new("2001:db8:64:1::".parse()?, 64));
    let ue = "fe80::1111:2222:3333:4444".parse()?;
    let packet = Icmpv6::new("fe80::1".parse()?, ue, advertisement).encode()?;

    // The UE validates the message, and builds its address from the prefix
    let read = Icmpv6::decode(&packet)?;
    read.validate()?;
    let Icmpv6Message::RouterAdvertisement(advertisement) = &read.message else {
        return Err("a Router Advertisement".into());
    };
    assert!(advertisement.prefixes[0].autonomous);
    Ok(())
}
```

## Pick the QoS flow or bearer of a packet

A UE sends each uplink packet on the QoS flow (5G) or the bearer (4G) of the first filter
that matches it.

```rust
use std::net::Ipv4Addr;

use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::ip;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Bearer 6 takes TCP to 192.0.2.0/24, and the default bearer 5 takes the rest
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

`FilterList::uplink_frame` does the same for Ethernet frames.

## Watch the path to a peer

An endpoint answers Echo Requests, and sends an Error Indication for a G-PDU of an unknown
tunnel. It sends at most 1,000 of these replies per second, after a burst of 1,000.

```rust
use oxirush_gtp_u::upf_sim::UpfSimulator;
use oxirush_gtp_u::{Endpoint, PathEvent, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A peer sends its Error Indications to port 2152
    let (gnb, mut received) = Endpoint::bind("127.0.0.9:2152".parse()?).await?;
    let (peer, _observed) = UpfSimulator::bind("127.0.0.10:2152".parse()?).await?;

    // Send one Echo Request, then keep watching the path
    let mut events = gnb.path_events();
    gnb.echo(peer.local_addr()?).await?;
    assert!(matches!(events.recv().await, Ok(PathEvent::EchoResponse { .. })));
    gnb.supervise(peer.local_addr()?)?;
    assert!(gnb.path_state(peer.local_addr()?).expect("supervised").up);

    // The peer has no session with TEID 0x1001, so it returns an Error Indication
    let upf = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
    gnb.send(1, 5, b"an IP packet".as_slice()).await?;
    let indication = received.recv().await.expect("the endpoint is running");
    assert_eq!(indication.packet.message_type.to_string(), "Error Indication");
    assert_eq!((indication.ran_id, indication.session_id), (1, 5));
    Ok(())
}
```

## Capture received datagrams

A tap receives every datagram except G-PDUs. Add the G-PDUs of a tunnel with
`tap_tunnel`. The receiver of `bind` no longer gets what the tap gets.

```rust
use oxirush_gtp_u::tap::{Disposition, Reason};
use oxirush_gtp_u::{Endpoint, Packet, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    let upf = RemoteTunnel::new("127.0.0.1:2152".parse()?, 0x1001);
    let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;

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

## Read and change extension headers

```rust
use oxirush_gtp_u::{ExtensionHeader, ExtensionHeaderType, Packet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A PDU Session Container, then a header of a type that the crate does not know
    let mut packet = Packet::uplink(0x1234_5678, 9, b"an IP packet");
    let kind = ExtensionHeaderType(0x21);
    packet.extension_headers.push(ExtensionHeader::Other { kind, content: vec![7, 0].into() });

    // Read the headers in order
    let datagram = packet.encode()?;
    let mut forwarded = Packet::decode(&datagram)?;
    let kinds: Vec<_> = forwarded.extension_headers.iter().map(|h| h.kind().to_string()).collect();
    assert_eq!(kinds, ["PDU Session Container", "0x21"]);

    // Forward the packet into another tunnel
    forwarded.teid = 0x9abc_def0;
    forwarded.set_qfi(5);
    assert_eq!(
        forwarded.encode()?[4..16],
        [0x9a, 0xbc, 0xde, 0xf0, 0x00, 0x00, 0x00, 0x85, 0x01, 0x10, 0x05, 0x21],
    );
    Ok(())
}
```

[`examples/handover.rs`](examples/handover.rs) writes the extension headers of a handover.

## Convert a message to JSON

With the `tree` feature, messages convert to JSON and back. Fields have the names of the
specifications.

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

## Connect a tunnel to a TUN device

With the `tun` feature, Linux programs send and receive through a tunnel. The endpoint
carries the packets of the TUN. For more speed, a `DataPath` carries them on several
threads, and a `FastPath` (feature `ebpf`) carries them in the kernel.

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

    // A TUN with the UE's address: Linux routes into it what the UE's address sends
    let ue = std::net::Ipv4Addr::new(10, 45, 0, 2);
    let routing = Routing::UePolicy { addresses: Addresses::ipv4(ue), table: 100, priority: 100 };
    let shortcut = Shortcut::one(local, teid, remote, Some(9));
    gnb.shortcut(1, 5, &shortcut)?; // only for the fast path, before the TUN
    let tun = gnb.attach_tun(1, 5, TunConfig::new("ue0", routing))?;

    // Carry the tunnel in the kernel. These three lines are optional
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
# Without the fast path, in a user namespace: no root needed
unshare --user --map-root-user --net sh -c 'ip link set lo up && target/debug/examples/tun'
```

Other setups:

- `Routing::UeVrf` puts the sessions of a UE in a VRF.
- `Ipv6::InterfaceIdentifier` gives a TUN an IPv6 address from a Router Advertisement.
- `Payload::Ethernet` and `Routing::UeEthernet` carry Ethernet frames through a TAP.
- `Shortcut::new` spreads a TUN's packets over several QoS flows or bearers.

[TUNING.md](TUNING.md) lists the host settings that raise throughput.

## Run a program through a tunnel

`ebpf::BoundSockets` makes every socket of a program use one TUN or VRF. With
`BoundSockets::spread`, each new connection uses the next device, so `iperf3 -P` can load
several UEs.

```rust,no_run
use std::process::Command;

use oxirush_gtp_u::ebpf::BoundSockets;

fn main() -> std::io::Result<()> {
    let bound = BoundSockets::new(7)?; // the interface index of the UE's VRF
    let status = bound.enter(Command::new("curl").arg("http://192.0.2.1/")).status()?;
    println!("{status}");
    Ok(())
}
```

## Limits

- It has no control plane: no NGAP, S1AP or PFCP.
- GTP-U has no authentication. Use the endpoint and the test peer in labs and tests only.
- The test peer has no QoS and no charging.
- GTP′ and versions 0 and 2 of GTP are not supported.
- The UDP helpers of `ip`, the TUN of the test peer and the fast path's network side are
  IPv4 only.
- On other systems than Linux, `tun` and `ebpf` compile but add nothing. The same is true
  of `ebpf` on 32-bit x86 and on big-endian machines.
- When the downlink becomes too much for one CPU, the fast path drops packets for 2 to 3
  seconds before it uses a second one.
- A `DataPath` can reorder a UDP flow that mixes whole and fragmented datagrams.
- A `DataPath` sets `SO_REUSEPORT` on the endpoint's socket. Another process of the same
  user can then bind the same address.
- A TAP is slower than a TUN, because it has no segmentation offload.

## Performance

Packets of 64 octets, in millions a second, compared with
[go-gtp](https://github.com/wmnsk/go-gtp) v0.8.12:

| TUNs | eBPF | Userspace | go-gtp |
|---|---|---|---|
| Uplink, 1 TUN | 1.83* | 0.70 | 0.07 |
| Downlink, 1 TUN | 1.09 | 0.37 | 0.14 |
| Uplink, 1,000 TUNs | 2.22* | 1.55 | 0.09 |
| Downlink, 1,000 TUNs | 0.74 | 0.49 | 0.09 |

Each figure is the highest rate that loses at most 0.1 % of the packets. A * marks a rate
that the sending programs limited.

The codec, for a G-PDU of 1,400 octets:

| Operation | This crate | go-gtp |
|---|---|---|
| Encode, with a PDU Session Container | 53.4 ns, no allocation | 1.13× slower, no allocation |
| Decode, with a PDU Session Container | 51.9 ns, no allocation | 2.0× slower, 2 allocations |
| Write the header in front of the payload | 12.1 ns, no allocation | no counterpart |

Medians on a KVM guest of an Intel Xeon E5-2680 v4, with Linux 7.0, Rust 1.100.0 and
Go 1.27.4. [`benches/README.md`](benches/README.md) has more results and the commands.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) says how to run the tests, and
[SECURITY.md](SECURITY.md) how to report a vulnerability.

## The OxiRush family

- [oxirush-utils](https://github.com/linouxis9/oxirush-utils): 3GPP identities and JSON trees.
- [oxirush-aper](https://github.com/linouxis9/oxirush-aper): the aligned PER codec of NGAP and S1AP.
- [oxirush-nas](https://github.com/linouxis9/oxirush-nas): the NAS messages of 5G and 4G.
- [oxirush-security](https://github.com/linouxis9/oxirush-security): NAS security, AKA and key derivation.
- [oxirush-ngap](https://github.com/linouxis9/oxirush-ngap): NGAP, between a gNB and an AMF.
- [oxirush-s1ap](https://github.com/linouxis9/oxirush-s1ap): S1AP, between an eNB and an MME.
- [oxirush-gtp-u](https://github.com/linouxis9/oxirush-gtp-u): GTP-U tunnels and a test UPF.
- [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp): PFCP, between an SMF and a UPF.
- [oxirush-sctp](https://github.com/linouxis9/oxirush-sctp): SCTP sockets for NGAP and S1AP.

## License

Copyright 2025-2026 Valentin D'Emmanuele. Licensed under the Apache License,
Version 2.0: see [LICENSE](LICENSE).
