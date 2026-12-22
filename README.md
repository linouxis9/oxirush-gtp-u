# oxirush-gtp-u

[![Crates.io](https://img.shields.io/crates/v/oxirush-gtp-u.svg)](https://crates.io/crates/oxirush-gtp-u)
[![Documentation](https://docs.rs/oxirush-gtp-u/badge.svg)](https://docs.rs/oxirush-gtp-u)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

GTP-U for 5G and 4G networks (3GPP TS 29.281). Encode and decode messages, open the
tunnels of a base station, and carry their packets through Linux TUN devices, on threads
or in the kernel.

| A TUN for each UE, packets of 1,400 octets | eBPF | Userspace | go-gtp |
|---|---|---|---|
| Uplink, 1 UE | at least 1.70 Mpps, 19.0 Gbit/s, 27× | 0.71 Mpps, 7.9 Gbit/s, 11× | 0.06 Mpps, 0.71 Gbit/s |
| Downlink, 1 UE | 1.86 Mpps, 20.8 Gbit/s, 13× | 0.70 Mpps, 7.8 Gbit/s, 5.0× | 0.14 Mpps, 1.6 Gbit/s |
| Uplink, 1,000 UEs | at least 1.98 Mpps, 22.2 Gbit/s, 24× | 1.31 Mpps, 14.6 Gbit/s, 16× | 0.08 Mpps, 0.93 Gbit/s |
| Downlink, 1,000 UEs | 1.00 Mpps, 11.1 Gbit/s, 5.2× | 0.48 Mpps, 5.4 Gbit/s, 2.5× | 0.19 Mpps, 2.1 Gbit/s |
| One TCP stream, uplink and downlink | 8.6 and 8.3 Gbit/s, 10× and 8.6× | 1.5 and 5.4 Gbit/s, 1.8× and 5.7× | 0.84 and 0.96 Gbit/s |

Packets per second with at most 0.1 % lost, and the factor against
[go-gtp](https://github.com/wmnsk/go-gtp) v0.8.12. The TCP row is the data rate of the
stream. "At least" means that the sending programs were the limit.

Medians of three rounds between two network namespaces of one KVM guest (Intel Xeon E5-2680
v4), commit 0713110, 2026-12-22. See [all results](benches/README.md#packets-per-second),
also for 64 and 512 octets.

The eBPF fast path carries all of these in the kernel, uplink and downlink:

- **5G QoS flows**: each uplink packet takes the QoS flow that the packet filters give it.
- **4G dedicated bearers**, beside the default bearer, each in its own tunnel.
- **Split PDU sessions**: the QoS flows of one session over several tunnels, to one UPF or
  to several.
- **NR-DC**: the tunnels of both base stations of a UE in one TUN, each from the address of
  its base station. A flow can move from one to the other.
- **Split bearers** of dual connectivity (EN-DC, NR-DC): toward the core, such a bearer is
  one tunnel like any other.
- **IPv4, IPv6 and Ethernet** sessions.

Without eBPF, threads of your process carry the same.

```rust
use oxirush_gtp_u::Packet;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `Packet` is a GTP-U message. Its payload is a user's packet
    let datagram = Packet::uplink(0x1234_5678, 9, b"an IP packet").encode()?;

    // A decoded message borrows the datagram
    let message = Packet::decode(&datagram)?;
    assert_eq!((message.teid, message.qfi()), (0x1234_5678, Some(9)));
    assert_eq!(message.payload, b"an IP packet");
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

Version 0.4 is not released yet. Until then, take it from Git:

```toml
[dependencies]
oxirush-gtp-u = { git = "https://github.com/linouxis9/oxirush-gtp-u", features = ["tun"] }
tokio = { version = "1", features = ["macros", "rt", "net"] }
```

| Feature | Adds | Needs |
|---------|------|-------|
| `endpoint` (default) | Tunnels over UDP, and a test UPF | A Tokio runtime |
| `tun` | TUN and TAP devices | Linux, `CAP_NET_ADMIN` |
| `ebpf` | The eBPF fast path, prebuilt | Linux 6.6 or later, `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN` |
| `tree` | Messages as JSON trees | Nothing |

With `default-features = false`, you get the codec, the packet filters, and the IP and ICMP
helpers, without Tokio. The minimum Rust version is 1.88.

## Send packets through a tunnel

`Endpoint` is the GTP-U socket of a gNB or an eNB. `UpfSimulator` is a UPF for tests, which
answers pings. `observed` receives a copy of each uplink packet.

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
    let config = TunConfig::new("ue0", routing);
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
| `ebpf::FastPath` | You need the highest rate. The kernel carries the packets | `ebpf` |
| `data_path::DataPath` | Your program must see ping replies and IPv6 router messages | `tun` |

A `Shortcut` tells an `Endpoint`, a `FastPath` or a `DataPath` which tunnel each packet of a
TUN takes. To carry the TUN above in the kernel:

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
    // The endpoint still carries the rest, such as ping replies
    fast_path.shortcut(tun, &Shortcut::one(gnb.local_addr()?, teid, upf, Some(9)))?;
    Ok(fast_path)
}
```

[`examples/fast_path.rs`](examples/fast_path.rs) is the whole program. The
[`tun`](https://docs.rs/oxirush-gtp-u/latest/oxirush_gtp_u/tun/) module describes VRFs, IPv6
and Ethernet sessions. [TUNING.md](TUNING.md) lists host settings for higher rates.

## Run a program through a tunnel

Give the program the address of the UE:

```sh
ping -I 10.45.0.2 192.0.2.1
curl --interface 10.45.0.2 http://192.0.2.1/
```

For a program without such an option, use `BoundSockets`, with the feature `ebpf`. Every
socket of the program then uses the TUN.

```rust,no_run
use std::process::{Command, ExitStatus};

use oxirush_gtp_u::ebpf::BoundSockets;

/// `tun` is the interface index that `attach_tun` returns. This blocks: in async code, call
/// it with `tokio::task::spawn_blocking`
fn curl(tun: u32) -> std::io::Result<ExitStatus> {
    let bound = BoundSockets::new(tun)?;
    bound.enter(Command::new("curl").arg("http://192.0.2.1/")).status()
}
```

## Carry QoS flows, bearers and split sessions

A `Shortcut` lists the tunnels of a TUN, and the filters that pick a tunnel and a QoS flow
for each uplink packet. The first filter that matches decides. The downlink of every tunnel
goes into the TUN.

```rust
use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
use oxirush_gtp_u::{RemoteTunnel, ip};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A split PDU session: one tunnel to each of two UPFs
    let gnb = "10.33.0.2:2152".parse()?;
    let tunnels = vec![
        Tunnel::new(0x0101, RemoteTunnel::new("10.33.0.8:2152".parse()?, 0x2001)),
        Tunnel::new(0x0102, RemoteTunnel::new("10.33.0.9:2152".parse()?, 0x2002)),
    ];

    // QoS flow 5 takes UDP (protocol 17) to port 5060, and QoS flow 9 takes the rest
    let sip = PacketFilter::new(Direction::Uplink).protocol(17).remote_ports(5060, 5060);
    let calls = Target::Tunnel { index: 1, qfi: Some(5) };
    let data = Target::Tunnel { index: 0, qfi: Some(9) };
    let shortcut = Shortcut::new(gnb, tunnels, FilterList::new().with(sip, calls).otherwise(data));

    let ue = "10.45.0.2:4000".parse()?;
    let call = ip::udp(ue, "192.0.2.1:5060".parse()?, b"INVITE")?;
    let query = ip::udp(ue, "192.0.2.1:53".parse()?, b"query")?;
    assert_eq!(shortcut.target(&call), calls);
    assert_eq!(shortcut.target(&query), data);
    Ok(())
}
```

| To carry | List | `qfi` of a target |
|---|---|---|
| Several QoS flows | One tunnel | The QoS flow |
| Dedicated bearers | One tunnel per bearer | `None` |
| A split PDU session | Each of its tunnels | The QoS flow |
| NR-DC | The tunnels of both base stations, with `Tunnel::local` for the second | The QoS flow |

Give the `Shortcut` to `FastPath::shortcut`, which carries up to 11 tunnels and 32 uplink
filters for each TUN in the kernel. Give it to `Endpoint::shortcut` too, for the packets
that stay in userspace. A new `Shortcut` replaces the old one at once, so no packet sees
half of a change.

In NR-DC, each base station is an `Endpoint` with its own address. Add both to a `DataPath`,
create the TUN with `DataPath::create_tun`, and give the `Shortcut` to `DataPath::shortcut`
in place of `Endpoint::shortcut`.

## Watch the path to a peer

`supervise` sends an Echo Request every 60 seconds. `path_events` reports when the path
goes down, about a minute after the first request without a response, or comes back.

```rust,no_run
use oxirush_gtp_u::{Endpoint, PathEvent};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse()?).await?;

    let mut events = gnb.path_events();
    gnb.supervise("127.0.0.8:2152".parse()?)?;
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

## Capture received datagrams

A capture gets the received datagrams as they came, also invalid ones, instead of the
receiver of `bind`. End Markers and Error Indications then come to the capture alone. It
gets the G-PDUs of a tunnel only after `capture_tunnel`.

```rust
use oxirush_gtp_u::capture::{Disposition, Reason};
use oxirush_gtp_u::{Endpoint, Packet, Payload, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    let upf = RemoteTunnel::new("127.0.0.1:2152".parse()?, 0x1001);
    let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;

    let mut capture = gnb.capture();
    gnb.capture_tunnel(1, 5, true)?;
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let g_pdu = Packet::g_pdu(teid, b"an IP packet").encode()?;
    peer.send_to(&g_pdu, gnb.local_addr()?).await?;
    // This datagram ends too early
    peer.send_to(&[0x30, 0xff], gnb.local_addr()?).await?;

    let captured = capture.recv().await.expect("the capture is open");
    assert_eq!((captured.octets, captured.disposition), (g_pdu, Disposition::Tunnel));
    let captured = capture.recv().await.expect("the capture is open");
    assert_eq!(captured.disposition, Disposition::Discarded(Reason::Undecodable));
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

With the `tree` feature, messages convert to JSON and back.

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
| `received_datagrams` stays 0, without a fast path | The peer sends to another address or port, or a firewall drops the datagrams |
| `unknown_teid_g_pdus` grows | The peer does not use the TEID that `install` returned |
| You receive an Error Indication | The peer does not know the TEID of your `RemoteTunnel` |
| `ping`: "Network is unreachable" | Use the address of the UE: `ping -I 10.45.0.2 192.0.2.1` |
| `attach_tun`: "File exists" | Another session uses the same `table` or address. If a killed process left its rule, the error says how to remove it |
| `attach_tun`: "Too many open files" | A TUN uses up to eight file descriptors: raise `ulimit -n` |

## Limits

- It has no control plane (NGAP, S1AP, PFCP), and no GTP′, GTPv0 or GTPv2.
- GTP-U has no authentication. Anyone who reaches the port can send packets into a tunnel.
- The fast path needs IPv4 and port 2152 for the endpoint and its peers. UEs can use IPv6.

## Performance

The rates through TUNs are at the top of this page. The codec, with a G-PDU of 1,400 octets,
against [go-gtp](https://github.com/wmnsk/go-gtp) v0.8.12:

| | This crate | go-gtp | Factor |
|---|---|---|---|
| Encode, with a PDU Session Container | 39.7 ns | 60.0 ns | 1.51× |
| Decode, with a PDU Session Container | 11.5 ns | 101.3 ns | 8.8× |
| Round trip between two endpoints, over loopback | 20.6 µs | 39.9 µs | 1.9× |

Medians of five rounds on a KVM guest (Intel Xeon E5-2680 v4), on 2026-12-21 and 22.
[`benches/README.md`](benches/README.md) has the versions, more results and the commands.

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
