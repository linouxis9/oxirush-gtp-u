# oxirush-gtp-u

[![Crates.io](https://img.shields.io/crates/v/oxirush-gtp-u.svg)](https://crates.io/crates/oxirush-gtp-u)
[![Documentation](https://docs.rs/oxirush-gtp-u/badge.svg)](https://docs.rs/oxirush-gtp-u)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

GTP-U for 5G and 4G networks (3GPP TS 29.281). Encode and decode messages, open the
tunnels of a base station, and carry their packets through Linux TUN devices, on threads
or in the kernel.

```rust
use oxirush_gtp_u::{OwnedPacket, Packet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `Packet` is a GTP-U message. Its payload is a user's packet
    let datagram = Packet::uplink(0x1234_5678, 9, b"an IP packet").encode()?;

    // A decoded message borrows the datagram
    let message = Packet::decode(&datagram)?;
    assert_eq!((message.teid, message.qfi()), (0x1234_5678, Some(9)));
    assert_eq!(message.payload, b"an IP packet");

    // Copy it to keep it
    let kept: OwnedPacket = message.into_owned();
    assert_eq!(kept.qfi(), Some(9));
    Ok(())
}
```

GTP-U carries the packets of users over UDP, between a base station and the core network:

- The **UE** is the user's device. **Uplink** goes from the UE to the network,
  **downlink** the other way.
- The base station is a **gNB** in 5G, an **eNB** in 4G. Its peer in the 5G core is the
  **UPF**.
- A **G-PDU** is the message that carries a user's packet. Its **TEID** numbers the tunnel
  at the receiver.
- A 5G session has QoS flows, numbered by a **QFI**. A 4G connection has bearers.

## Installation

```toml
[dependencies]
oxirush-gtp-u = { version = "0.4", features = ["tun"] }
tokio = { version = "1", features = ["macros", "rt", "net"] }
```

| Feature | Adds | Needs |
|---------|------|-------|
| `endpoint` (default) | Tunnels over UDP, and a test UPF | A Tokio runtime |
| `tun` | TUN and TAP devices | Linux, `CAP_NET_ADMIN` |
| `ebpf` | The eBPF fast path, prebuilt | Linux 6.6 or later, `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN` |
| `tree` | Messages as JSON trees | Nothing |

`ebpf` turns on `tun`, and `tun` turns on `endpoint`. With `default-features = false`, you
get the codec, the packet filters, and the IP and ICMP helpers, without Tokio. The minimum
Rust version is 1.88.

## Send packets through a tunnel

`Endpoint` is the GTP-U socket of a gNB or an eNB. `UpfSimulator` is a UPF for tests. It
answers pings and sends back IPv4 UDP datagrams. `observed` receives a copy of each uplink
packet.

```rust
use oxirush_gtp_u::icmp::{self, EchoKind};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (test_upf, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;

    // UE 1 (`ran_id`) and session 5 (`session_id`) are numbers that you choose. The UPF
    // receives on TEID 0x1001, and the gNB on the TEID that `install` returns
    let upf = RemoteTunnel::new(test_upf.local_addr()?, 0x1001);
    let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
    test_upf.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // The UE pings 192.0.2.1 through the tunnel
    let (ue, server) = ("10.45.0.2".parse()?, "192.0.2.1".parse()?);
    gnb.send(1, 5, icmp::echo_request(ue, server, 0x4f58, 1, b"ping")?).await?;
    let uplink = observed.recv().await.expect("the test UPF is running");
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

`bind` also returns a receiver of messages, such as Error Indications. If you do not need
them, drop it.

## Connect a tunnel to a TUN device

With a TUN, Linux programs send and receive through a tunnel.

```rust,no_run
use std::net::Ipv4Addr;

use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (test_upf, _observed) = UpfSimulator::bind("127.0.0.8:2152".parse()?).await?;
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse()?).await?;
    let upf = RemoteTunnel::new(test_upf.local_addr()?, 0x1001);
    let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
    test_upf.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // Linux sends the packets from the UE's address into the TUN
    let ue = Ipv4Addr::new(10, 45, 0, 2);
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(ue),
        table: 100, // a routing table for this session alone
        priority: 100,
    };
    // With this MTU, each packet fits in one G-PDU
    let config = TunConfig::new("ue0", routing).with_mtu(gnb.tun_mtu(1, 5)?);
    gnb.attach_tun(1, 5, config)?;

    // The test UPF echoes the datagram
    let socket = tokio::net::UdpSocket::bind((ue, 0)).await?;
    socket.send_to(b"hello", "192.0.2.1:7").await?;
    let mut reply = [0; 16];
    let (length, _) = socket.recv_from(&mut reply).await?;
    assert_eq!(&reply[..length], b"hello");
    Ok(())
}
```

To run this program, [`examples/tun.rs`](examples/tun.rs), without root:

```sh
cargo build --features tun --example tun
unshare --user --map-root-user --net sh -c 'ip link set lo up && target/debug/examples/tun'
```

If your distribution refuses this, use `sudo unshare --net`.

There are three ways to carry the packets of a TUN:

| Use | When | Needs |
|-----|------|-------|
| `Endpoint::attach_tun` | Start here. Threads of your process carry the packets | `tun` |
| `ebpf::FastPath` | You need the highest rate. The kernel carries the packets | `ebpf`, and IPv4 toward the peer |
| `data_path::DataPath` | Your program must see ping replies and IPv6 router messages | `tun` |

A `Shortcut` tells a `FastPath` or a `DataPath` which tunnel each packet of a TUN takes. To
carry the TUN above in the kernel:

```rust,no_run
use oxirush_gtp_u::ebpf::FastPath;
use oxirush_gtp_u::shortcut::Shortcut;
use oxirush_gtp_u::tun::TunConfig;
use oxirush_gtp_u::{Endpoint, RemoteTunnel};

/// Attaches a TUN to session 5 of UE 1. Dropping the `FastPath` ends the fast path
fn attach(
    gnb: &Endpoint,
    teid: u32,
    upf: RemoteTunnel,
    config: TunConfig,
) -> std::io::Result<FastPath> {
    let fast_path = FastPath::load()?;
    let tun = gnb.attach_tun(1, 5, config)?;
    fast_path.add_tun(tun)?;
    // The endpoint still carries what the eBPF programs leave, such as ping replies
    fast_path.shortcut(tun, &Shortcut::one(gnb.local_addr()?, teid, upf, Some(9)))?;
    Ok(fast_path)
}
```

[`examples/fast_path.rs`](examples/fast_path.rs) is the whole program. The
[`tun`](https://docs.rs/oxirush-gtp-u/latest/oxirush_gtp_u/tun/) module describes VRFs, IPv6
and Ethernet sessions. [TUNING.md](TUNING.md) lists host settings for a higher packet rate.

## Run a program through a tunnel

Give the program the address of the UE:

```sh
ping -I 10.45.0.2 192.0.2.1
curl --interface 10.45.0.2 http://192.0.2.1/
iperf3 -B 10.45.0.2 -c 192.0.2.1
```

For a program without such an option, use `BoundSockets`, with the feature `ebpf`. It makes
every socket of the program use one TUN, or one VRF (a Linux device with its own routing
table).

```rust,no_run
use std::process::{Command, ExitStatus};

use oxirush_gtp_u::ebpf::BoundSockets;

/// `tun` is the interface index that `attach_tun` returns
fn curl(tun: u32) -> std::io::Result<ExitStatus> {
    let bound = BoundSockets::new(tun)?;
    bound.enter(Command::new("curl").arg("http://192.0.2.1/")).status()
}
```

With `BoundSockets::spread`, each new connection uses the next device, so `iperf3 -P` can
load several UEs.

## Pick the QoS flow or bearer of a packet

A UE sends each uplink packet on the QoS flow or bearer of the first filter that
matches it.

```rust
use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::ip;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Bearer 7 takes UDP (protocol 17) to port 5060, and bearer 5 takes the rest
    let sip = PacketFilter::new(Direction::Uplink).protocol(17).remote_ports(5060, 5060);
    let filters = FilterList::new().with(sip, 7).otherwise(5);

    let ue = "10.45.0.2:4000".parse()?;
    let call = ip::udp(ue, "192.0.2.1:5060".parse()?, b"INVITE")?;
    let query = ip::udp(ue, "192.0.2.1:53".parse()?, b"query")?;
    assert_eq!(filters.uplink(&call), Some(&7));
    assert_eq!(filters.uplink(&query), Some(&5));
    Ok(())
}
```

## Watch the path to a peer

`supervise` sends Echo Requests regularly. `path_events` reports when the path goes down or
comes back.

```rust,no_run
use oxirush_gtp_u::{Endpoint, PathEvent};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (gnb, _received) = Endpoint::bind("192.0.2.1:2152".parse()?).await?;

    let mut events = gnb.path_events();
    gnb.supervise("192.0.2.2:2152".parse()?)?;
    while let Ok(event) = events.recv().await {
        match event {
            PathEvent::Down { peer } => println!("{peer} does not answer"),
            PathEvent::Up { peer } => println!("{peer} answers again"),
            _ => {}
        }
    }
    Ok(())
}
```

`echo` sends one Echo Request, and returns the round-trip time.

## Capture received datagrams

A tap gets the received datagrams instead of the receiver of `bind`, as they came, also
invalid ones. `tap_tunnel` adds the G-PDUs of a tunnel, but not those that a `FastPath` or a
TUN of `DataPath::create_tun` carries.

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
    let g_pdu = Packet::g_pdu(teid, b"an IP packet").encode()?;
    peer.send_to(&g_pdu, gnb.local_addr()?).await?;
    // This datagram ends too early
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
    // A PDU Session Container, then a header of an unknown type
    let mut packet = Packet::uplink(0x1234_5678, 9, b"an IP packet");
    let kind = ExtensionHeaderType(0x21);
    packet.extension_headers.push(ExtensionHeader::Other { kind, content: vec![7, 0].into() });
    let datagram = packet.encode()?;

    // Read the headers, then forward the message into another tunnel
    let mut message = Packet::decode(&datagram)?;
    let kinds: Vec<_> = message.extension_headers.iter().map(|h| h.kind().to_string()).collect();
    assert_eq!(kinds, ["PDU Session Container", "0x21"]);
    message.teid = 0x9abc_def0;
    message.set_qfi(5);
    assert_ne!(message.encode()?, datagram);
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
    let message = Packet::error_indication(0x1001, "10.0.0.1".parse()?);
    println!("{}", message.to_tree());

    // Names match without case or punctuation
    let written = tree!({"message": "echo request", "header": {"teid": 0, "sequence number": 7}});
    assert_eq!(tree::from_value::<Packet>(&written)?, Packet::echo_request(7));
    Ok(())
}
```

It prints:

```json
{"message":"Error Indication","header":{"TEID":0,"Sequence Number":0},"ies":{"Tunnel Endpoint Identifier Data I":4097,"GTP-U Peer Address":"10.0.0.1"}}
```

## If something does not work

The crate logs with [`tracing`](https://docs.rs/tracing). To see its warnings, install a
subscriber, such as `tracing_subscriber::fmt::init()`. `Endpoint::stats` counts what
arrives.

| What you see | What it means |
|---|---|
| `received_datagrams` stays 0 | The peer sends to another address or port, or a firewall drops the datagrams |
| `unknown_teid_g_pdus` grows | The peer does not use the TEID that `install` returned |
| You receive an Error Indication | The peer does not know the TEID of your `RemoteTunnel` |
| `ping`: "Network is unreachable" | Use the address of the UE: `ping -I 10.45.0.2 192.0.2.1` |
| `attach_tun`: "File exists" | A killed process left its routing rule: `ip rule del priority 100` |
| `attach_tun`: "Too many open files" | A TUN uses up to eight file descriptors: raise `ulimit -n` |

## Limits

- It has no control plane (NGAP, S1AP, PFCP), and no GTP′, GTPv0 or GTPv2.
- GTP-U has no authentication. Anyone who reaches the port can send packets into a tunnel.
- The test UPF has no QoS or charging, and its TUN is IPv4 only.
- After 3 seconds without downlink, the uplink of a UDP flow can be reordered for a moment.
- The fast path needs IPv4 and port 2152 for the endpoint and its peers. UEs can use IPv6.
- `tun` and `ebpf` also build on other systems, but add nothing there. The same holds for
  `ebpf` on 32-bit x86 and big-endian machines.

## Performance

Each cell has millions of packets per second, Gbit/s, and the factor against
[go-gtp](https://github.com/wmnsk/go-gtp) v0.8.12. Userspace is `Endpoint::attach_tun`, and
eBPF is `FastPath`.

| Packets of 64 octets | eBPF | Userspace | go-gtp |
|---|---|---|---|
| Uplink, 1 TUN | … | … | … |
| Downlink, 1 TUN | … | … | … |
| Uplink, 1,000 TUNs | … | … | … |
| Downlink, 1,000 TUNs | … | … | … |
| Uplink, 1 TAP | … | … | … |
| Downlink, 1 TAP | … | … | … |
| Uplink, 1,000 TAPs | … | … | … |
| Downlink, 1,000 TAPs | … | … | … |

| Packets of 1,400 octets | eBPF | Userspace | go-gtp |
|---|---|---|---|
| Uplink, 1 TUN | … | … | … |
| Downlink, 1 TUN | … | … | … |
| Uplink, 1,000 TUNs | … | … | … |
| Downlink, 1,000 TUNs | … | … | … |
| Uplink, one TCP stream, 1 TUN | … | … | … |
| Downlink, one TCP stream, 1 TUN | … | … | … |

Each rate loses at most 0.1 % of the packets. With a *, the senders were the limit. Both
ends run on one machine.

| Codec, a G-PDU of 1,400 octets | This crate | go-gtp | Factor |
|---|---|---|---|
| Encode, with a PDU Session Container | … | … | … |
| Encode the header in front of the payload | … | none | |
| Decode, with a PDU Session Container | … | … | … |
| Round trip between two endpoints, over loopback | … | … | … |

Between two hosts, with all G-PDUs from one peer:

| Downlink, 1,400 octets | One flow | 32 flows of one UE | 1,000 UEs |
|---|---|---|---|
| eBPF | … | … | … |
| eBPF without `steer_downlink` | … | … | … |
| go-gtp | … | … | … |

`steer_downlink` helps when one peer sends more than one CPU can receive. It needs a network
driver with XDP.

Medians on a KVM guest (Intel Xeon E5-2680 v4), with Linux 7.0, Rust 1.100.0 and Go
1.27.5. [`benches/README.md`](benches/README.md) has more results and commands.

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
