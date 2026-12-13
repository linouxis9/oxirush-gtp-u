# oxirush-gtp-u

[![Crates.io](https://img.shields.io/crates/v/oxirush-gtp-u.svg)](https://crates.io/crates/oxirush-gtp-u)
[![Documentation](https://docs.rs/oxirush-gtp-u/badge.svg)](https://docs.rs/oxirush-gtp-u)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

GTP-U tunnels the user traffic of 5G and 4G networks. This crate has a
GTP-U codec, a tunnel endpoint for gNBs and eNBs, a user-plane test peer,
Linux TUN devices and an eBPF fast path, in Rust (3GPP TS 29.281).

```rust
use oxirush_gtp_u::{DownlinkPduSessionInformation, Packet, PduSessionContainer};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An uplink G-PDU of QoS flow 9, as a gNB sends it on N3: the header,
    // the PDU Session Container, then the IP packet
    let uplink = Packet::uplink(0x1234_5678, 9, b"an IP packet".as_slice());
    let bytes = uplink.encode()?;
    assert_eq!(
        bytes[..16],
        [
            0x34, 0xff, 0x00, 0x14, 0x12, 0x34, 0x56, 0x78, // the header, TEID 0x12345678
            0x00, 0x00, 0x00, 0x85, // sequence number, N-PDU number, next: the container
            0x01, 0x10, 0x09, 0x00, // PDU Session Container: uplink, QFI 9, no next header
        ],
    );

    // Decode it. The payload stays in the datagram
    let decoded = Packet::decode_borrowed(&bytes)?;
    assert_eq!((decoded.teid, decoded.qfi()), (0x1234_5678, Some(9)));
    assert_eq!(decoded.payload, b"an IP packet");

    // A downlink G-PDU whose container has more than a QFI
    let mut information = DownlinkPduSessionInformation::new(9);
    information.rqi = true;
    let downlink = Packet::g_pdu(0x9abc_def0, b"an IP packet".as_slice())
        .with_pdu_session_container(PduSessionContainer::Downlink(information));
    let decoded = Packet::decode(&downlink.encode()?)?;
    if let Some(PduSessionContainer::Downlink(information)) = decoded.pdu_session_container() {
        assert_eq!((information.qfi, information.rqi), (9, true));
    }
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
| `tree` | The tree of an ICMPv6 message, JSON with the names of the RFCs | oxirush-utils |
| `endpoint` (default) | `Endpoint` and the test peer, `upf_sim` | A Tokio runtime |
| `tun` | TUN devices for the tunnels (`attach_tun`) | Linux, `CAP_NET_ADMIN`; turns on `endpoint` |
| `ebpf` | The eBPF fast path, prebuilt | Linux 6.6, `CAP_BPF` and `CAP_NET_ADMIN`; turns on `tun` |

The minimum supported Rust version is 1.88.

## Carry a PDU session to a test peer

`Endpoint` is the N3 socket of a gNB, or the S1-U socket of an eNB, for
labs and test tools. You give each tunnel the TEIDs (Tunnel Endpoint
Identifiers), the addresses and the QoS flow that NGAP, S1AP or PFCP would
negotiate.

`UpfSimulator`, in `upf_sim`, is the other end: a user-plane test peer, a
GTP-U socket whose sessions you set yourself, without PFCP. It echoes what
the UE sends, or forwards it to a TUN, so that you can test the gNB or eNB
side of a tunnel, or a GTP-U tool, without a core network.

```rust
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, RemoteTunnel, ip};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (peer, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;

    // What the control plane would negotiate: the peer receives the
    // session's uplink on TEID 0x1001, the gNB its downlink on the TEID it
    // assigns to RAN UE 1, PDU session 5, whose QoS flow is 9
    let teid = gnb.install(1, 5, RemoteTunnel::new(peer.local_addr()?, 0x1001), Some(9))?;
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

## Carry an E-RAB on S1-U

On S1-U the tunnel has no QoS flow, and its G-PDUs no PDU Session
Container: the endpoint is an eNB's, and `Session::s1_u` gives the test
peer the E-RAB, as an SGW would have it.

```rust
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{Endpoint, RemoteTunnel, ip};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (peer, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    let (enb, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;

    // E-RAB 5 of eNB UE 1, as S1AP would set it up: no QoS flow
    let teid = enb.install(1, 5, RemoteTunnel::new(peer.local_addr()?, 0x1001), None)?;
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
use oxirush_gtp_u::{Endpoint, RemoteTunnel};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (peer, _observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    let teid = gnb.install(1, 5, RemoteTunnel::new(peer.local_addr()?, 0x1001), Some(9))?;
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

## Answer Echo and Error Indication, and supervise a path

```rust
use oxirush_gtp_u::upf_sim::UpfSimulator;
use oxirush_gtp_u::{Endpoint, Packet, PathEvent, RemoteTunnel};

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
    gnb.install(1, 5, RemoteTunnel::new(peer.local_addr()?, 0x1001), Some(9))?;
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

## Read and write extension headers

```rust
use oxirush_gtp_u::{ExtensionHeader, ExtensionHeaderType, Packet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The container of an uplink G-PDU, then a header of a type that the
    // crate keeps as octets
    let mut packet = Packet::uplink(0x1234_5678, 9, b"an IP packet".to_vec());
    packet.extension_headers.push(ExtensionHeader::Other {
        kind: ExtensionHeaderType(0x21),
        content: vec![7, 0],
    });

    // A decoded message has them in their order
    let decoded = Packet::decode(&packet.encode()?)?;
    let headers: Vec<_> = (decoded.extension_headers.iter())
        .map(|header| (header.kind().to_string(), header.comprehension_required()))
        .collect();
    assert_eq!(headers, [("PDU Session Container".into(), true), ("0x21".into(), false)]);
    assert_eq!(
        format!("{:?}", decoded.extension_headers[1]),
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
another type is kept as its octets, in `Other`. An endpoint rejects a message
whose unknown header is marked comprehension-required, and answers with a
Supported Extension Headers Notification. `examples/handover.rs` writes the
headers of a handover.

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
    use oxirush_gtp_u::{Endpoint, RemoteTunnel};

    let (peer, _observed) = UpfSimulator::bind("127.0.0.8:2152".parse()?).await?;
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse()?).await?;
    let teid = gnb.install(1, 5, RemoteTunnel::new(peer.local_addr()?, 0x1001), Some(9))?;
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
    use oxirush_gtp_u::{Endpoint, RemoteTunnel};

    let (gnb, _received) = Endpoint::bind("192.0.2.1:2152".parse()?).await?;
    gnb.install(1, 5, RemoteTunnel::new("192.0.2.2:2152".parse()?, 0x1001), Some(9))?;

    // The UE's VRF refuses a family that none of its sessions has, rather
    // than leave by the host's routes. A program bound to it uses the
    // sessions of the lowest metric.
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

A TUN that closes and a VRF whose last clone goes are removed in the
background, by a thread of the process that removes them in batches: each
batch is one deletion of a device group, which Linux makes in one pass.
`tun::retired` waits for them, which a process does before it ends, or it
leaves its VRFs. Linux still waits twice for RCU readers for each VRF that
it removes: 1,000 UEs, each with a TUN in its own VRF, took 27 s to go on a
host of 16 CPUs with Linux 7.0, against 60 s one device at a time. On a
host that runs thousands of UEs in VRFs, `rcupdate.rcu_expedited=1` on the
kernel command line, or `echo 1 > /sys/kernel/rcu_expedited`, shortens
those waits, at the cost of an interrupt of every CPU at each wait for RCU
readers on the host: the same 1,000 UEs then took 6 s, against 34 s. This
crate sets nothing of the host. A TUN of policy mode, with no VRF, goes
fastest.

## Carry the tunnel in the kernel

With the `ebpf` feature, on Linux 6.6, eBPF programs carry the IPv4 and
IPv6 packets of a tunnel between its TUN and the network, in G-PDUs over
IPv4. The fast path is an object of its own,
which you give what you gave the endpoint: the TUN, and the tunnel's TEIDs,
addresses and QoS flow.

```rust,no_run
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use oxirush_gtp_u::ebpf::FastPath;
    use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
    use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
    use oxirush_gtp_u::{Endpoint, RemoteTunnel};

    let local: SocketAddrV4 = "127.0.0.1:2152".parse()?;
    let (peer, _observed) = UpfSimulator::bind("127.0.0.8:2152".parse()?).await?;
    let (gnb, _received) = Endpoint::bind(local.into()).await?;
    let fast_path = FastPath::load()?;

    let remote = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    let teid = gnb.install(1, 5, remote, Some(9))?;
    peer.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // As in the `tun` example, then the TUN goes on the fast path and the
    // tunnel through it: the kernel carries the tunnel's packets.
    let ue = Ipv4Addr::new(10, 45, 0, 2);
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(ue),
        table: 100,
        priority: 100,
    };
    let tun = gnb.attach_tun(1, 5, TunConfig::new("ue0", routing))?;
    fast_path.add_tun(tun)?;
    fast_path.shortcut(tun, local, teid, remote, Some(9))?;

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

`shortcut` again after an `install` that changes the tunnel, and
`end_shortcut` and `remove_tun` before the tunnel and its TUN go.

Loading the programs needs root. The program is `examples/fast_path.rs`:

```sh
cargo build --features ebpf --example fast_path
sudo unshare --net sh -c 'ip link set lo up && target/debug/examples/fast_path'
```

The G-PDUs of one UPF share their addresses and ports, so N3 takes them on
one queue, and the CPU of that queue decapsulates all of them: without
help, one CPU bounds the downlink of one UPF. Where N3's driver runs XDP in
driver mode (virtio_net or a network card, never a veth or loopback),
`load` attaches the program `steer` to it. While the CPU that receives N3
cannot keep up, `steer` hands each G-PDU to one of two CPUs by the flow
that it carries, and `decap` runs there. A thread of the loader turns it on
from the second second in a row in which that CPU runs out of its time or
budget for the card (`time_squeeze` of `/proc/net/softnet_stat`), as it
does near its limit, or spends 80 % of the second in interrupts and
softirqs, as it does far past it. It turns it off from the fifth second in
a row in which the downlink is under 0.85 of the highest rate that one CPU
carried before. Below that load `steer` passes every frame, since steering
would cost two to four times the CPU per packet there.
`FastPathStats::steered_seconds` and `steering_turns` say what it did, and
`FastPath::load_with` with `Options::steer_downlink` off attaches no
`steer`.

The downlink of one UPF over two KVM guests of one host, linked by
virtio_net, Linux 7.0: UDP, 3 rounds, medians and their ranges. Each trial
held its rate for 6 s, then was measured for 10 s. The CPU is that of the
guest's NUMA node, per packet delivered, against no `steer`:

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
- The UDP helpers of `ip` and the test peer's TUN are IPv4 only; a UE's TUN
  has IPv4, IPv6 or both. The fast path carries both in its G-PDUs, whose
  own IP is IPv4. `icmp` has ICMPv6, of the echo
  and of Neighbor Discovery alone: no error message of RFC 4443 §3, no
  Redirect and no SEND options. The codec and the endpoint carry any
  payload.
- Off Linux, `tun` and `ebpf` add nothing; `ebpf` also adds nothing on 32-bit
  x86 and on big-endian targets.
- A downlink that rises past what one CPU receives loses packets for about
  2 to 3 seconds before `steer` begins to steer. Each turn of the steering
  may reorder a few packets of a flow, and attaching XDP changes what some
  drivers do: virtio_net turns off the offloads that its host gives it on
  receive, which `ethtool -k` does not show.
- Linux waits for RCU readers twice for each VRF that it removes
  (`vrf_dev_uninit`, drivers/net/vrf.c), even when it removes many at
  once: about 25 ms a VRF, unless the host expedites RCU.

## Performance

| Operation, a G-PDU of 1,400 octets | This crate | go-gtp v0.8.12 |
|---|---|---|
| Encode, with a PDU Session Container | 69.1 ns | 1.2× faster |
| Decode, with a PDU Session Container | 76.2 ns | 1.4× slower |
| Decode, no extension header | 18.1 ns | 2.2× faster |
| From an endpoint to another and back, over the loopback interface | 18.0 µs | 2.1× slower |

Medians of ten rounds in turns on one core of an Intel Xeon E5-2680 v4 (a
KVM guest, Linux 7.0, Rust 1.100.0, Go 1.27.4), at 04de366 on 2026-11-15.
The go-gtp cell says how much slower or faster go-gtp is than this crate:
"about the same" when the medians are within 10 % or the ten times overlap.
[`benches/README.md`](benches/README.md) has every figure, the method and
the commands.

## Tests and fuzzing

```sh
cargo test --all-features
```

Each example of this page checks what it gives with `assert_eq!`, and runs
as a documentation test. Property tests and fuzz targets check that
decoding a GTP-U or an ICMPv6 message never panics and that what decodes
encodes back to the same value, and that an ICMPv6 message comes back from
its tree; another holds what a node answers, and the test peer's Echo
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
