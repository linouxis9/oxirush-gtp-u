# oxirush-gtp-u

[![Crates.io](https://img.shields.io/crates/v/oxirush-gtp-u.svg)](https://crates.io/crates/oxirush-gtp-u)
[![Documentation](https://docs.rs/oxirush-gtp-u/badge.svg)](https://docs.rs/oxirush-gtp-u)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Encode and decode GTP-U messages for 4G and 5G (3GPP TS 29.281). You can also open a
base station's tunnels over UDP and connect them to Linux TUN or TAP devices, or
forward the sessions of a UPF.

- The **UE** is the user's device. **Uplink** goes from the UE to the network.
  **Downlink** goes from the network to the UE.
- The base station is an **eNB** in 4G and a **gNB** in 5G. Its 5G peer is a **UPF**.
- A **G-PDU** carries a user packet. Its **TEID** identifies the tunnel at the receiver.
- A 4G connection has bearers. A 5G session has QoS flows, each with a **QFI**.

```rust
use oxirush_gtp_u::{OwnedPacket, Packet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let datagram = Packet::uplink(0x1234_5678, 9, b"an IP packet").encode()?;
    let mut message = Packet::decode(&datagram)?;
    assert_eq!((message.teid, message.qfi()), (0x1234_5678, Some(9)));
    assert_eq!(message.payload, b"an IP packet");

    // The message borrows the datagram. Copy it once to queue the edited message.
    assert_eq!(message.set_qfi(5), Some(9));
    let queued: OwnedPacket = message.into_owned();
    drop(datagram);
    assert_eq!(queued.qfi(), Some(5));
    Ok(())
}
```

## Forwarding rates at commit 0713110

| A TUN for each UE, packets of 1,400 octets | eBPF | Userspace | go-gtp |
|---|---|---|---|
| Uplink, 1 UE | at least 1.70 Mpps, 19.0 Gbit/s, 27× | 0.71 Mpps, 7.9 Gbit/s, 11× | 0.06 Mpps, 0.71 Gbit/s |
| Downlink, 1 UE | 1.86 Mpps, 20.8 Gbit/s, 13× | 0.70 Mpps, 7.8 Gbit/s, 5.0× | 0.14 Mpps, 1.6 Gbit/s |
| Uplink, 1,000 UEs | at least 1.98 Mpps, 22.2 Gbit/s, 24× | 1.31 Mpps, 14.6 Gbit/s, 16× | 0.08 Mpps, 0.93 Gbit/s |
| Downlink, 1,000 UEs | 1.00 Mpps, 11.1 Gbit/s, 5.2× | 0.48 Mpps, 5.4 Gbit/s, 2.5× | 0.19 Mpps, 2.1 Gbit/s |
| One TCP stream, uplink and downlink | 8.6 and 8.3 Gbit/s, 10× and 8.6× | 1.5 and 5.4 Gbit/s, 1.8× and 5.7× | 0.84 and 0.96 Gbit/s |

The UDP rows show selected one-second trials with at most 0.1% forwarding loss.
In 73 of 108 three-second repeats across all sizes and backends, loss exceeded 0.1%.
The TCP row measures a single stream. “At least” marks trials limited by the sender.

These are medians of three rounds between two network namespaces in one KVM guest
(Intel Xeon E5-2680 v4, Rust 1.100.0). Factors compare against
[go-gtp](https://github.com/wmnsk/go-gtp) v0.8.12.
[All results](benches/README.md#packets-per-second) include actual offers and the counting method.

## Supported sessions

The fast path can carry traffic in both directions for these sessions of a base station.

- Packet filters select a **5G QoS flow** for each uplink packet.
- The default and **dedicated 4G bearers** each have their own tunnel.
- A **split PDU session** can use multiple tunnels to one or more UPFs.
- With **NR-DC**, one TUN can carry tunnels from two base stations. A flow can
  move between them.
- A **split bearer** in EN-DC or NR-DC uses one tunnel toward the core.
- Sessions can carry **IPv4, IPv6 and Ethernet**.

Without eBPF, threads of your process carry the same.

## Installation

Version 0.4 is not on crates.io yet. Take it from Git:

```toml
[dependencies]
oxirush-gtp-u = { git = "https://github.com/linouxis9/oxirush-gtp-u", features = ["tun"] }
tokio = { version = "1", features = ["macros", "rt", "net", "sync", "time"] }
```

| Feature | Adds | Needs |
|---------|------|-------|
| `endpoint` (default) | Tunnels over UDP, and a test UPF | A Tokio runtime |
| `tun` | TUN and TAP devices | Linux, `CAP_NET_ADMIN` |
| `ebpf` | The eBPF fast path, prebuilt | Linux 6.6 or later, `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN` |
| `tree` | Messages as JSON trees | Nothing |

With `default-features = false`, you get the codec, the packet filters, and the IP and ICMP
helpers, without Tokio. The minimum Rust version is 1.88.

## Which function to use

| To | Use | Feature |
|---|---|---|
| Read a message while its buffer lives | `Packet::decode` | |
| Keep a message | `Packet::into_owned` | |
| Send and receive packets in your program | `Endpoint::send` and the receiver of `Endpoint::bind` | `endpoint` |
| Test without a real UPF | `upf_sim::UpfSimulator` | `endpoint` |
| Relay G-PDUs and End Markers in the test UPF | `upf_sim::Session::relay` | `endpoint` |
| Connect a tunnel to a TUN, ping replies included | `Endpoint::attach_tun` | `tun` |
| Replace the TUN of a tunnel | `Endpoint::detach_tun` | `tun` |
| Handle the router messages and ping replies of a TUN yourself | `data_path::DataPath` | `tun` |
| Forward sessions as a UPF or an SGW-U | `DataPath::forward` | `tun` |
| Let the kernel forward them | `DataPath::use_fast_path` | `ebpf` |
| Let the kernel carry the packets, with a userspace reader for the rest | `ebpf::FastPath` | `ebpf` |
| Carry several IPv4 sessions of one VRF | `set_ipv4_source` of `DataPath` and of `FastPath` | `tun`, `ebpf` |
| Convert a message to JSON | `Packet::to_tree`, `Packet::from_tree` | `tree` |

## Send packets through a tunnel

`Endpoint` is the GTP-U socket of a gNB or an eNB. `UpfSimulator` answers pings and
IPv4 UDP by default. Call `set_echo_service(false)` to send replies yourself.

The `observed` queue holds 256 uplink packets. If it fills, the test UPF can still
answer while dropping copies. Check `test_upf.stats().queue_full_drops` before
drawing conclusions from a missing observation.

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
    let to_gnb = RemoteTunnel::new(gnb.local_addr()?, teid);
    test_upf.set_session(Session::new(0x1001, to_gnb, 9))?;

    // The UE pings 192.0.2.1 through the tunnel
    let (ue, server) = ("10.45.0.2".parse()?, "192.0.2.1".parse()?);
    gnb.send(1, 5, icmp::echo_request(ue, server, 0x4f58, 1, b"ping")?).await?;
    let uplink = observed.recv().await.ok_or("the test UPF is closed")?;
    assert_eq!((uplink.uplink_teid, uplink.packet.qfi()), (0x1001, Some(9)));

    // The reply comes back down the same tunnel
    let downlink = received.recv().await.ok_or("the endpoint is closed")?;
    assert_eq!((downlink.ran_id, downlink.session_id, downlink.packet.qfi()), (1, 5, Some(9)));
    let echo = icmp::parse_echo(&downlink.packet.payload)?;
    assert_eq!((echo.kind, echo.source, echo.destination), (EchoKind::Reply, server, ue));
    assert_eq!(echo.payload, b"ping");
    assert_eq!(test_upf.stats().queue_full_drops, 0);

    gnb.drain().await;
    gnb.remove(1, 5);
    test_upf.remove_session(upf.teid);
    assert!(gnb.local_teid(1, 5).is_none());
    assert!(test_upf.session(upf.teid).is_none());
    Ok(())
}
```

The peer's TEID belongs in `RemoteTunnel`. The local TEID returned by `install`
identifies the tunnel for packets coming back.

| Interface | Uplink QFI in `install` | Test peer session |
|---|---|---|
| 4G S1-U | `None` | `Session::s1_u(peer_teid, RemoteTunnel::new(enb_address, local_teid))` |
| 5G N3 | `Some(9)` for flow 9 | `Session::new(peer_teid, RemoteTunnel::new(gnb_address, local_teid), 9)` |

## Connect a tunnel to a TUN device

With a TUN, Linux programs send and receive through a tunnel. `Endpoint::attach_tun`
starts up to eight worker threads. Each TUN and endpoint can use up to eight file
descriptors. The endpoint socket uses `SO_REUSEPORT`.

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
    let to_gnb = RemoteTunnel::new(gnb.local_addr()?, teid);
    test_upf.set_session(Session::new(0x1001, to_gnb, 9))?;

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

With `DataPath::create_tun`, your program must pass ping replies to the TUN.
Otherwise `ping` times out. Set `TunConfig::with_echo_replies()` to have the data
path carry those replies.

## Forward sessions as a UPF

A `Forwarding` has the rules of one session: where its packets come from, and what
happens to them. A 5G anchor forwards between the base station (N3) and the network (N6):

```rust,no_run
use std::net::{IpAddr, SocketAddr};

use oxirush_gtp_u::data_path::DataPath;
use oxirush_gtp_u::forwarding::{Action, Forwarding};
use oxirush_gtp_u::tun::{Routing, TunConfig};
use oxirush_gtp_u::{Endpoint, RemoteTunnel};

// Numbers that you choose
const SESSION: u64 = 7;
const AMBR: u16 = 1;
const UPLINK: u16 = 1;
const DOWNLINK: u16 = 2;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let n3: SocketAddr = "192.0.2.1:2152".parse()?;
    let (endpoint, _received) = Endpoint::bind(n3).await?;
    let data_path = DataPath::new()?;
    data_path.add_endpoint(&endpoint)?;

    // One TUN for all sessions. Linux routes the addresses of the UEs to it
    let pools = vec![("10.45.0.0".parse()?, 16)];
    let n6 = data_path.create_tun(TunConfig::new("n6", Routing::Network { pools }))?;

    let ue: IpAddr = "10.45.0.2".parse()?;
    let gnb = RemoteTunnel::new("192.0.2.9:2152".parse()?, 0x2001);
    let downlink = Action::tunnel(n3, gnb).qfi(9).limit(AMBR).counter(DOWNLINK);
    let anchor = Forwarding::new()
        .limit(AMBR, 100_000_000) // bit/s
        .from_tunnel(n3, 0x1001, Action::network(&n6).counter(UPLINK))
        .from_network(&n6, &[(ue, 32)], downlink);
    data_path.forward(SESSION, &anchor)?;

    let usage = data_path.usage(SESSION)?;
    println!("{} octets to the UE", usage.counter(DOWNLINK).octets);
    Ok(())
}
```

[`examples/upf.rs`](examples/upf.rs) runs this against a base station, without root.

An intermediate UPF has another UPF (N9) in the place of the network. `Action::tunnel`
keeps the QFI that arrives:

```rust
use std::net::SocketAddr;

use oxirush_gtp_u::RemoteTunnel;
use oxirush_gtp_u::forwarding::{Action, Forwarding};

fn relay(n3: SocketAddr, n9: SocketAddr, gnb: RemoteTunnel, anchor: RemoteTunnel) -> Forwarding {
    Forwarding::new()
        .from_tunnel(n3, 0x1002, Action::tunnel(n9, anchor))
        .from_tunnel(n9, 0x1003, Action::tunnel(n3, gnb))
}
```

An uplink classifier has filters too. Here, the packets for 198.51.100.0/24 go to a local
network:

```rust
use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::forwarding::Action;

// The rules for `from_tunnel` on N3
fn uplink(local: Action, anchor: Action) -> FilterList<Action> {
    let edge = PacketFilter::new(Direction::Bidirectional)
        .remote_ipv4([198, 51, 100, 0].into(), [255, 255, 255, 0].into());
    FilterList::from(anchor).with(edge, local)
}
```

The answers of the local network need rules as well. The documentation of the module
`forwarding` has the whole session.

| To | Use |
|---|---|
| Hold the packets of an idle UE | `Action::program`, `DataPath::events` and `DataPath::send` |
| Learn that a peer lost its tunnel | `Event::ErrorIndication` |
| Report usage | `Action::counter` and `DataPath::usage` |
| Limit a QoS flow and its session | `Forwarding::limit` and `Action::limit` |
| Move a UE to another base station | `DataPath::forward`, `DataPath::settled`, then an End Marker |
| Forward an Ethernet session | A TAP for each session, all in one Linux bridge |

Your program brings the control plane, such as PFCP. Threads carry the packets of these
sessions. With the feature `ebpf`, the kernel does. Say so before the first session:

```rust,no_run
use oxirush_gtp_u::data_path::DataPath;

fn data_path() -> std::io::Result<DataPath> {
    let data_path = DataPath::new()?;
    data_path.use_fast_path()?;
    Ok(data_path)
}
```

The programs in the kernel take and send G-PDUs before the firewall and the IPsec policies of
Linux. Filter N3 and N9 in front of the host, and do not use the programs where Linux protects
them with IPsec: the G-PDUs would leave in clear.

The documentation of `use_fast_path` lists what the threads still carry, and the memory that
the kernel takes.

## Apply one policy during and after attachment

Even a single tunnel may need two QFIs or a discard rule. Give the same
`Shortcut` to the endpoint and the fast path. Install it on the endpoint before
attaching the TUN so that the first packet follows the policy.

```rust,no_run
use oxirush_gtp_u::ebpf::FastPath;
use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
use oxirush_gtp_u::tun::TunConfig;
use oxirush_gtp_u::{Endpoint, RemoteTunnel};

// The caller has installed UE 1, session 5 and loaded the fast path.
fn attach(
    gnb: &Endpoint,
    fast: &FastPath,
    teid: u32,
    upf: RemoteTunnel,
    config: TunConfig,
) -> std::io::Result<u32> {
    let sip = PacketFilter::new(Direction::Uplink).protocol(17).remote_ports(5060, 5060);
    let flow = |qfi| Target::Tunnel { index: 0, qfi: Some(qfi) };
    let rules = FilterList::new().with(sip, flow(5)).otherwise(flow(9));
    let policy = Shortcut::new(gnb.local_addr()?, vec![Tunnel::new(teid, upf)], rules);
    policy.validate()?;
    gnb.shortcut(1, 5, &policy)?;
    let tun = gnb.attach_tun(1, 5, config)?;
    if let Err(error) = fast.add_tun(tun).and_then(|()| fast.shortcut(tun, &policy)) {
        eprintln!("TUN {tun} stays in userspace: {error}");
    }
    Ok(tun)
}
```

Attachment continues in the background. The endpoint handles packets while the
programs are pending and if an attachment fails. Packets that exceed the network
interface's MTU also use the endpoint.

`fast.attached(tun).await` waits for the uplink program, and
`fast.downlink_attached(tun).await` for those of the downlink. Both return the error
of a program that Linux refused. `fast.stats()?` reads the packet counters. They count
packets before the redirect, so check delivery at the receiver.

If the network interface to the peer disappears, each shortcut that used it ends,
with a warning in the log. The endpoint policy stays active. Install the shortcut
again after you replace the interface or change the route.

[`examples/fast_path.rs`](examples/fast_path.rs) checks both directions for one QoS flow. The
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

    shortcut.validate()?;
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

Each target's index is a position in the tunnel list. The fast path accepts up to
11 tunnels and 32 uplink filters per TUN.

In NR-DC, add both endpoints to one `DataPath`. Create the TUN with
`DataPath::create_tun` and give the policy to `DataPath::shortcut` and
`FastPath::shortcut`.

### Move a flow or remove a tunnel

After `install` changes the peer, replace the shortcut too. Otherwise the uplink
can keep going to the old peer. Refresh the policy after changes to QoS rules or
the route to the peer.

1. Pause affected senders when the old and new routes cannot coexist.
2. Call `FastPath::end_shortcut` before changing the endpoint. The userspace
   policy stays active.
3. Update the endpoint, then install the new shortcut in userspace.
4. Offer that same shortcut to `FastPath::shortcut`. Resume senders once the
   userspace policy is valid.

Each path replaces its own policy separately. Check each result.

| Call that fails | What remains |
|---|---|
| `Endpoint::shortcut` | The previous shortcut |
| `DataPath::shortcut` | No shortcut for that TUN. Read uplink packets with `TunPort::recv` |
| `FastPath::shortcut` | No kernel shortcut for that TUN. The userspace policy stays active |

Before removing a bearer, replace any shortcut that still targets it. Use
`Target::Discard` for traffic that must stop. To keep pending downlink packets,
call `Endpoint::drain().await` before removing their tunnel.

Before closing a TUN, call `FastPath::remove_tun` and, for a TUN created by
`DataPath`, `DataPath::remove_tun`. Removing a TUN from the fast path and dropping
the final fast path handle can block. In async code, use `spawn_blocking`.

Call `tun::wait_removed` before exit. A zero count means the worker finished.
Check the log for failures and inspect the links, rules and routes if cleanup matters.

## Watch the path to a peer

`supervise` sends an Echo Request every 60 seconds. `path_events` reports when the path
goes down, about a minute after the first request without a response, or comes back.

```rust,no_run
use oxirush_gtp_u::{Endpoint, PathEvent};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse()?).await?;

    use tokio::sync::broadcast::error::RecvError;

    let peer = "127.0.0.8:2152".parse()?;
    let mut events = gnb.path_events();
    gnb.supervise(peer)?;
    loop {
        match events.recv().await {
            Ok(PathEvent::Down { peer }) => println!("{peer} does not answer"),
            Ok(PathEvent::Up { peer }) => println!("{peer} answers again"),
            Ok(_) => {}
            Err(RecvError::Lagged(lost)) => {
                events = gnb.path_events();
                eprintln!("lost {lost} events, current state: {:?}", gnb.path_state(peer));
            }
            Err(RecvError::Closed) => break,
        }
    }
    Ok(())
}
```

## Capture received datagrams

A capture gets the received datagrams as they came, also invalid ones, instead of the
receiver of `bind`. End Markers and Error Indications then come to the capture alone. It
gets the G-PDUs of a tunnel only after `capture_tunnel`.

The endpoint cannot capture packets that bypass it. If you need the original
G-PDUs, keep that traffic on the endpoint and check `capture_stats()` for drops.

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

    let captured = capture.recv().await.ok_or("the capture is closed")?;
    assert_eq!((captured.octets, captured.disposition), (g_pdu, Disposition::Tunnel));
    let captured = capture.recv().await.ok_or("the capture is closed")?;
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

The feature `tree` converts messages to JSON and back. For this example alone, no
other feature is needed:

```toml
[dependencies]
oxirush-gtp-u = { git = "https://github.com/linouxis9/oxirush-gtp-u", default-features = false, features = ["tree"] }
```

```rust
use oxirush_gtp_u::{Packet, tree};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let message = Packet::error_indication(0x1001, "10.0.0.1".parse()?);
    println!("{}", message.to_tree());

    // Names match without case or punctuation
    let written = tree!({"message": "echo request", "header": {"teid": 0, "sequence number": 7}});
    assert_eq!(Packet::from_tree(&written)?, Packet::echo_request(7));
    Ok(())
}
```

The example prints this tree.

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
| You receive an Error Indication | The peer does not know the TEID of your `RemoteTunnel`. `Packet::indicated_tunnel` returns this TEID and the address |
| A test gets no Error Indication | It goes to port 2152, whatever the source port of the G-PDU was (TS 29.281 §4.4.2.4). Bind the endpoint to this port, or give the test UPF another one with `set_indication_and_notification_port` |
| `ping`: "Network is unreachable" | Use the address of the UE: `ping -I 10.45.0.2 192.0.2.1` |
| `attach_tun`: "File exists" | Another session uses the same `table` or address. If a killed process left its rule, the error says how to remove it |
| `attach_tun`: "Too many open files" | A TUN uses up to eight file descriptors: raise `ulimit -n` |

## Limits

- GTP-U has no authentication. Anyone who reaches the port can send packets into a tunnel:
  let only the peers reach it. The firewall of the host does this for the sockets. The fast
  path takes G-PDUs before that firewall, so filter them in front of the host.
- The fast path does not follow the IPsec policies of Linux: where they protect the tunnels,
  its G-PDUs would leave in clear. Do not use it there.
- It has no control plane (NGAP, S1AP, PFCP), and no GTP′, GTPv0 or GTPv2.
- The fast path needs port 2152 for the endpoint and its peers. `FastPath` also needs IPv4
  between them. UEs can use IPv6.
- The fast path sends a zero UDP checksum between IPv4 addresses, and does not check the
  UDP checksum of incoming G-PDUs. Use the ordinary UDP socket path for checksum tests.
- The crate has no setting to map QoS flows or bearers to the outer DSCP.

## Performance

See [forwarding rates](#forwarding-rates-at-commit-0713110) for TUNs. The codec, with a G-PDU of 1,400 octets,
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

## License

Copyright 2025-2026 Valentin D'Emmanuele. Licensed under the Apache License,
Version 2.0: see [LICENSE](LICENSE).

## Related crates

- [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp) handles PFCP, which sets up the tunnels of a UPF.
- [oxirush-gtpv2c](https://github.com/linouxis9/oxirush-gtpv2c) handles GTPv2-C, which sets up the tunnels of the 4G core.
- [oxirush-ngap](https://github.com/linouxis9/oxirush-ngap) and
  [oxirush-s1ap](https://github.com/linouxis9/oxirush-s1ap) carry the TEIDs between a base station and the core.
