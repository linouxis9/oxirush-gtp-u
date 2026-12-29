# Changelog

## 0.4.0 - unreleased

### Breaking changes

| 0.3 | 0.4 |
|-----|-----|
| `Packet::decode_borrowed(&datagram)?` | `Packet::decode(&datagram)?` |
| `Packet::decode(&datagram)?`, kept after the datagram | `Packet::decode(&datagram)?.into_owned()` |
| `Packet` or `Packet<Vec<u8>>` in a struct, a channel or a task | `OwnedPacket` |
| `Packet<&[u8]>`, `&Packet<P>` | `Packet<'_>`, `&Packet<'_>` |
| `ExtensionHeader`, `PduSessionContainer`, `UplinkPduSessionInformation` or `UnknownNewIes` in a struct or a function | `OwnedExtensionHeader`, `OwnedPduSessionContainer`, `OwnedUplinkPduSessionInformation`, `OwnedUnknownNewIes`, or the same name with `<'_>` |
| `packet.payload` as a `Vec<u8>` | `packet.payload`, an `Octets`: a slice, `into_vec()`, `as_mut_slice()`, `push(octet)`, `extend_from_slice(octets)` |
| `content: vec![..]`, `PduSessionContainer::Other(vec![..])`, `UnknownNewIes { flags: vec![..], .. }` | `vec![..].into()` |
| `packet.extension_headers` as a `Vec<ExtensionHeader>` | `packet.extension_headers`, an `ExtensionHeaders`: `iter()`, `get(i)`, `to_mut()`, and `vec![..].into()` to set it. `OwnedExtensionHeaders` in a struct |
| `for header in &packet.extension_headers`, each a `&ExtensionHeader` | The same loop, each an `ExtensionHeader`. To keep one: `header.into_owned()`, not `header.clone()` |
| `packet.pdu_session_container()`, an `Option<&PduSessionContainer>` | An `Option<PduSessionContainer<'_>>` |
| `Some(Box::new(UnknownNewIes { .. }))` | `Some(UnknownNewIes { .. })` |
| `endpoint.install(ran_id, session_id, remote, qfi)` | `endpoint.install(ran_id, session_id, remote, qfi, Payload::Ip)`, or another `Payload` |
| `endpoint.install_with_teid(ran_id, session_id, teid, remote, qfi)` | `endpoint.install_with_teid(ran_id, session_id, teid, remote, qfi, Payload::Ip)` |
| `endpoint.attach_tun(..)`, carried by the Tokio task of the endpoint | The same call, carried by threads. Without threads: `TunPort::create`, `Endpoint::send` and the receiver of `Endpoint::bind` |
| `endpoint.remove_ran(ran_id)` | `endpoint.remove_ue(ran_id)` |
| `fast_path.follows_mtus()?` | `fast_path.check_mtus()?` |
| `fast_path.stats()` | `fast_path.stats()?` reports a failed counter read |
| `fast_path.shortcut(tun, local, teid, remote, qfi)` | `fast_path.shortcut(tun, &Shortcut::one(local.into(), teid, remote, qfi))` |
| `Routing::UePolicy { address, .. }` | `Routing::UePolicy { addresses: Addresses::ipv4(address), .. }` |
| `Routing::UeVrf { address, table, vrf_name }` | `Routing::UeVrf { vrf: Vrf::create(vrf_name, table)?, addresses: Addresses::ipv4(address), metric }`. The session with the lowest `metric` is the default |
| `icmp::echo_request(ue, server, ..)`, each an `Ipv4Addr` | `icmp::echo_request(ue.into(), server.into(), ..)`, each an `IpAddr` |
| `echo.source`, `echo.destination`, each an `Ipv4Addr` | Each an `IpAddr` |
| `Session::new(uplink_teid, downlink_teid, gnb_address, qfi)` of the test UPF, `Session::s1_u(uplink_teid, downlink_teid, enb_address)` | `Session::new(uplink_teid, RemoteTunnel::new(gnb_address, downlink_teid), qfi)`, `Session::s1_u(uplink_teid, RemoteTunnel::new(enb_address, downlink_teid))` |
| `session.downlink_teid`, `session.gnb_address` | `session.remote.teid`, `session.remote.address` |
| `test_upf.switch_downlink(uplink_teid, gnb_address, downlink_teid)` | `test_upf.switch_downlink(uplink_teid, RemoteTunnel::new(gnb_address, downlink_teid))` |

`Endpoint::attach_tun` starts up to eight threads per process. Each TUN, and each endpoint with a TUN, then uses up to eight file descriptors. The address of the endpoint gets `SO_REUSEPORT`.

After 3 seconds without downlink, the uplink of a UDP flow can be reordered for a moment. The [documentation](https://docs.rs/oxirush-gtp-u/latest/oxirush_gtp_u/struct.Endpoint.html#method.attach_tun) lists the other cases.

The features `endpoint` and `tun` need tokio 1.39. The fast path also needs `CAP_PERFMON`.

### Added

- `Packet::indicated_tunnel` returns the TEID and the address that an Error Indication names.
- `DataPath::set_ipv4_source` and `FastPath::set_ipv4_source` select the uplink session by source address within a shared VRF.
- A test UPF session can require one of several uplink QFIs, an exact IPv4 source or an IPv6 source prefix. Rejected packets have a capture reason and a drop counter.
- `Session::relay` forwards G-PDUs and End Markers between tunnels, preserving the sequence number and the extension headers intended for the next peer.
- `ReceiveStats::relay_drops` counts failed sends by a relay. `extension_header_drops` counts messages discarded for an unknown required extension header.
- `Session::with_fixed_qfi` selects the configured downlink flow for automatic and explicit replies.
- `UpfSimulator::update_downlink` preserves the installed session when the caller handles the End Marker.
- `UpfSimulator::send_reply` follows a handover on the current session and refuses stale replies after a local TEID is reused.

Codec:

- `Packet::decode` borrows the datagram, and neither copies nor allocates. `into_owned` returns an `OwnedPacket`.
- `Packet::encode_header` writes a header in front of a payload, without a copy of the payload. `Packet::header_len` returns its length.
- `MessageType::answers` returns the message types that a message answers.
- The feature `tree` converts a `Packet` or an `Icmpv6` to a tree that serializes, and back. A `Packet` has the methods `to_tree` and `from_tree`.
- `icmp::Icmpv6` encodes, decodes and validates ICMPv6 messages, with Router and Neighbor Discovery.
- The functions for ICMP Echo messages also take ICMPv6.
- `ip::Reassembly` reassembles IPv4 and IPv6 fragments.
- `filter` has the packet filters of QoS rules and TFTs. `FilterList::uplink` and `uplink_frame` classify a packet.

Endpoint:

- `Payload` is what a tunnel carries: `Ip`, `Ethernet` or `Unstructured`.
- `Endpoint::capture` and `UpfSimulator::capture` return the received datagrams as they came, for a log or a pcap file. A capture takes them from the receiver of `bind`: End Markers and Error Indications then come to the capture alone.
- `Endpoint::send_octets` and `UpfSimulator::send_octets` send a datagram of any content.
- `Shortcut::validate` checks the tunnel list and uplink targets before installation.
- `Endpoint::shortcut` sends the packets of one TUN to several tunnels, by the filters of a `Shortcut`.
- `ReceiveStats::tun_drops` counts the packets that were lost between a tunnel and its TUN.
- `Endpoint::tun_mtu` returns the MTU for a TUN, so that a packet fits one G-PDU.
- `Endpoint::detach_tun` closes a TUN or TAP while retaining the tunnel, capture settings and forwarding policy.
- `Endpoint::drain` waits until the endpoint has handled the datagrams that its socket holds. Call it before you remove a tunnel, so that its last packets arrive.
- `Endpoint::data_path_ended` waits until a thread or the socket of the endpoint fails, and returns the reason.

TUN:

- TUNs carry IPv6. With `Ipv6::InterfaceIdentifier`, Linux takes the address from the Router Advertisement of the network. With `Ipv6::Address`, you give it.
- `Endpoint::ipv6_addresses` and `TunPort::ipv6_addresses` report each IPv6 address of a TUN once you can send from it.
- A TUN carries only the IP versions of its session. The endpoint counts the downlink packets that it drops for this in `ReceiveStats::other_family_drops`.
- `Routing::UeEthernet` creates a TAP for an Ethernet session.
- `tun::Vrf` is a VRF that the TUNs of a UE share.
- `TunConfig::mtu` and `TunConfig::altname` set the MTU and an alternative name.
- With `TunConfig::echo_replies`, a `DataPath` and a `FastPath` carry the ping replies of a TUN. Otherwise, they leave them to your program.
- `tun::wait_removed` reports pending and in-progress removals. Check the log for failures.

UPF and SGW-U:

- `DataPath::forward` forwards the sessions of a UPF or an SGW-U: from tunnel to tunnel, and between tunnels and a network. The module `forwarding` has their rules, with packet filters, QFIs, DSCPs, limits and counters.
- `DataPath::events` returns the packets that a rule gives to your program, and the Error Indications of the peers. `DataPath::send` sends such a packet.
- `DataPath::use_fast_path` has eBPF programs forward these sessions, between IPv4 and IPv6 addresses. The threads carry what the programs leave.
- `Routing::Network` creates one TUN for the UEs of all sessions.

Fast path:

- `FastPathStats` includes pending and failed downlink interface counts.
- `data_path::DataPath` carries the packets of TUNs on threads, and leaves ping replies and router messages to your program.
- The eBPF fast path carries IPv6 and Ethernet sessions.
- The eBPF fast path carries several QoS flows, dedicated bearers and split PDU sessions: up to 11 tunnels and 32 uplink filters for each TUN.
- `shortcut::Tunnel::local` gives a tunnel the address of its endpoint. A TUN can carry the tunnels of both base stations of a UE in NR-DC.
- `ebpf::BoundSockets` makes another program send through a TUN or a VRF. `BoundSockets::tagged` also marks the packets of that program for `TunPort::recv`.

Test UPF:

- `upf_sim::echo_service` and `upf_sim::echo_frame` build replies without sending them.
- `Session::with_ipv6` gives a session an IPv6 prefix. The test UPF answers Router and Neighbor Solicitations.
- `Session::ethernet` creates an Ethernet session, with an answer to ARP.
- `Session::without_ipv4` and `without_ipv6` drop the packets of one IP version.
- `UpfSimulator::suspend_downlink` drops the downlink of a session until its next path.
- `UpfSimulator::set_indication_and_notification_port` sets the destination port of Error Indications.

### Changed

- A TUN of `Endpoint::attach_tun` gets the MTU of its tunnel, so that each packet fits in one G-PDU. On an IPv4 path of 1,500 octets, this is 1,456 for 5G. Before, it had 1,500: use `TunConfig::with_mtu(1500)` to keep that.
- The echo service of `UpfSimulator` answers in the QoS flow of the request. Before, each answer had the QoS flow of the session.
- `Endpoint::shutdown` and `UpfSimulator::shutdown` wait until no task or thread uses the UDP port, for 5 seconds at most. Drop the endpoint after it, and the port is free.
- `Endpoint::bind` and `UpfSimulator::bind` panic in a Tokio runtime without timers. Create it with `enable_all`.
- The socket of an endpoint asks for a receive buffer of 8 MiB. The default of Linux lost packets in bursts. If Linux gives less, a warning is logged.
- The socket reads up to 32 datagrams with one system call on Linux.
- An endpoint's round trip over loopback takes longer: it reads the congestion marks of each datagram, and up to 32 datagrams with one system call.
- `Packet::with_pdu_session_container` replaces the container that the packet has, and puts it before the other extension headers. Before, it added another one at the end.
- `Packet::encode` is faster for a G-PDU without extension headers, or with one PDU Session Container.
- `Endpoint::send` allocates nothing: a thread keeps the buffer of its last message, up to 16 KiB. Before, each send allocated its message.
- `ip::checksum` is faster. For 1,400 octets, it runs about a third of the instructions.
- `FastPath::add_tun` and `FastPath::shortcut` return before their programs are attached. `FastPath::attached` and `FastPath::downlink_attached` wait for them. If the program of the network interface cannot be attached, the downlink stays in userspace, with a warning, and the next shortcut tries again.
- The fast path merges the TCP segments of the downlink before the TUN (GRO).
- While the programs carry the uplink of a TUN, its checksum and segmentation offloads are off, as `ethtool -k` shows. Before Linux 6.11, they stay on.
- Closed TUNs and VRFs are removed in the background, in batches.
- A TUN has no qdisc, which saves about 68 KiB of memory for each.
- The uplink of the fast path stays as fast with thousands of TUNs.
- `InformationElementType::TEID_DATA_I` is displayed as "Tunnel Endpoint Identifier Data I".
- `Error::Truncated` counts `needed` and `available` from the start of the part. For an information element or a field of a PDU Session Container, they counted from the field in which the input ends.
- The texts of the errors have one form: what is wrong, what was expected and what was found.
- Without a capability, the error of `FastPath::load` names those that it needs.
- If a killed process left its routing rule, the error of the new TUN says how to remove it.

### Fixed

- The crate compiles for musl targets, such as `x86_64-unknown-linux-musl`.
- `DataPath` sends its datagrams in batches on musl too, whose `sendmmsg` makes one system call for each.
- Echo supervision distinguishes ports on the same address. An Echo Response without a valid Recovery IE reports invalid data.
- If Linux interrupts a list of the IPv6 addresses, a TUN keeps its addresses and the list is read again.
- The test UPF rejects local TEID zero.
- A stopped endpoint refuses new tunnels, tunnel updates, shortcuts and attempts to add it to a data path.
- After shutdown, `UpfSimulator::set_session` returns `BrokenPipe` and leaves the session table empty.
- Opening or closing a test UPF capture takes effect on the next datagram even when the receive task was already waiting.
- Removing a peer interface ends its shortcuts. A delayed attachment cannot replace one on a new interface with the same index.
- Both forwarding paths reject a short PDU Session Container whose flags announce missing fields.
- Removing a tunnel or replacing its local TEID retires its uplink targets in other sessions' shortcuts.
- Congestion marks (ECN) now pass through the tunnels, as RFC 6040 requires. `ReceiveStats::ce_on_not_ect` counts the packets that are dropped for this.
- The downlink of the fast path is spread over the CPUs, also without root and from every receive queue. Before, one CPU took all packets of a peer. If Linux does not allow the spreading, `FastPath::load` logs a warning.
- The fast path no longer drops these uplink packets: those sent while a shortcut ends, packets longer than about 16 KiB, and packets in a VXLAN or GRE tunnel of the UE.
- A caller that pings through the endpoint gets every fragment of a fragmented Echo Reply.
- The fast path no longer loses the first uplink packets after `FastPath::load`, nor uplink packets when the last `FastPath` is dropped.
- The fast path ignores frames for another host or for a VLAN.
- `FastPath::load` works after an earlier call that lacked the capabilities, or free file descriptors. Before, each later call in the same process failed too.
- A `FastPath::load` that fails leaves no thread and no file descriptor.
- `FastPath::add_tun` no longer fails with "File exists" right after a `remove_tun` of the same TUN, if the process starts another program at that moment.
- Signals to the process no longer stop the fast path from following changes of the MTU.
- `Endpoint::supervise` continues when the runtime that called it ends. It can also be called outside a runtime.
- The test UPF sends no G-PDU of the former path after the End Marker of `switch_downlink`.
- The test UPF carries its TUN after the runtime that called `UpfSimulator::attach_tun` ends. The call also works outside a runtime.
- An `Endpoint::echo` that waits for its response ends with `BrokenPipe` when the endpoint is shut down. Before, it waited until its timers expired.
- The errors of `TunPort` and `Vrf` no longer return the error of Linux from `source()`. Their text has it.
- The downlink of the fast path keeps its order when a peer on the same host sends several G-PDUs with one system call (`UDP_SEGMENT`). A UPF in a container can do so, and the endpoints of this crate do. Before, packets overtook each other, and TCP was much slower. The programs now also carry the downlink with `rx-gro-list` on.
- A TUN without IPv6 sends no MLD report on a host that forwards IPv6.
- `FastPath::end_shortcut` no longer waits while a program is attached.
- An Echo Response from the wrong address is ignored. It made `Endpoint::echo` fail with `BrokenPipe`.
- An Error Indication no longer slows down an endpoint with many tunnels.

## 0.3.0 - 2026-11-16

### Breaking changes

| 0.2 | 0.3 |
|-----|-----|
| `features = ["cli"]`, the `oxirush-upf-sim` program | `UpfSimulator::bind` in your own program |
| `session.qfi`, a `u8` | An `Option<u8>`: `Some(qfi)` on N3, `None` on S1-U |
| `ExtensionHeader::PduSetInformationContainer { information, legacy_type }` | `ExtensionHeader::PduSetInformationContainer { content, legacy_type }`, where `content` has the octets of the frame (TS 38.415 §6.5.2), with its padding |

`PduSetInformationContainer`, `DownlinkPduSetInformation` and their `Part`s are removed.

### Added

- `icmp::echo_request`, `parse_echo` and `reply_to` build and read the messages of a ping. They need no feature.
- `ip::header` and `ip::checksum` are public.
- `upf_sim::Session::s1_u` creates a session of 4G, without a PDU Session Container.

## 0.2.0 - 2026-11-07

### Breaking changes

| 0.1 | 0.2 |
|-----|-----|
| `ExtensionHeaders::from(vec)`, `vec.into()`, `ExtensionHeaders::new()` | `vec`, `Vec::new()` |
| `ExtensionHeaders::MAX` | `MAX_EXTENSION_HEADERS` |
| `endpoint.install(ran, session, remote, qfi)?` | `endpoint.install(ran, session, remote, Some(qfi))?` |
| `endpoint.install_s1u(ran, erab, remote)` | `endpoint.install(ran, erab, remote, None)?` |
| `endpoint.set_fast_path(fast_path)?` | Nothing: keep the `FastPath` |
| `endpoint.shortcut(ran, session, tun)?` | `fast_path.shortcut(tun, local, local_teid, remote, qfi)?` |
| `fast_path.has_shortcut(tun)` | Remember it in your program |
| `endpoint.attach_tun(ran, session, config)?` on an endpoint with a fast path | `let tun = endpoint.attach_tun(ran, session, config)?; fast_path.add_tun(tun)?; fast_path.shortcut(tun, ..)?` |
| `endpoint.supported_extension_headers(peer)` | `PathEvent::SupportedExtensionHeaders` from `path_events()` |
| `InformationElement::OtherTv { kind, value }` | `InformationElement::Other { kind, value }` |
| `ipv4_udp(..)`, `parse_ipv4_udp(..)`, `Expected` | `ip::udp(..)`, `ip::parse_udp(..)`, `ip::Expected` |
| `ipv4_icmp_echo_request(..)`, `parse_ipv4_icmp_echo(..)` | An ICMP builder of your own (`icmp` since 0.3) |
| `stats.suppressed_echo_responses` | `stats.suppressed_replies` |
| `upf.pending_end_marker(teid)` | The error of `switch_downlink` |
| `port.try_close()?` | `port.close()?` |
| `port.close()` | `let _ = port.close();` |
| `features = ["serde"]` | None |

### Changed

- `Endpoint::send_to` sends the message as it is, whatever the peer supports.
- A socket sends at most 1,000 replies per second to messages without a tunnel, after a burst of 1,000. `ReceiveStats::suppressed_replies` counts the others.
- Messages about what a peer sent are logged at the `debug` level.
- `UpfSimulator::switch_downlink` sends the End Marker once, and returns its error.
- `TunPort::close` tries each step once, and returns the first error.

## 0.1.0 - 2026-10-24

First release.

- `Packet` encodes and decodes every message of GTPv1-U (TS 29.281), with the PDU Session Container of TS 38.415.
- `Endpoint` is the user plane of a gNB or an eNB: it has the tunnels, answers Echo Requests and supervises paths.
- `upf_sim::UpfSimulator` is a UPF to test against.
- `tun` connects a tunnel to a TUN on Linux.
- `ebpf` carries the packets of a TUN in the kernel, on Linux 6.6 or later.
- Rust 1.88 or later. Without the default features, the crate has no dependency.
