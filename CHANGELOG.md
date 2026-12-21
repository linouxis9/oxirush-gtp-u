# Changelog

All notable changes to `oxirush-gtp-u` are recorded here.

## Unreleased

### Added

- `ReceiveStats::tun_drops` counts the packets lost between a tunnel and its
  TUN.
- `Packet::encode_header`: the header of a message written in front of its
  payload, where the payload lies, from a message built once for a tunnel:
  the payload is neither read nor copied. `Error::NoRoom` is a room in
  front of the payload shorter than the header. `Packet::header_len` gives
  the length of the header.
- `OwnedPacket`, `OwnedExtensionHeader`, `OwnedExtensionHeaders`,
  `OwnedPduSessionContainer`, `OwnedUplinkPduSessionInformation`,
  `OwnedUnknownNewIes` and `OwnedOctets`: the types of a message, of its
  headers and of their octets that borrow nothing, which a program keeps
  or sends to another task. `UnknownNewIes::into_owned` copies the new IEs
  of later releases.
- `Octets`: the payload of a message and the octets of an extension
  header, borrowed or owned, which read as a slice and compare with
  slices, arrays and vectors.
- `data_path::DataPath` (feature `tun`, Linux): threads that carry the
  tunnels that TUNs short-cut between their TUNs and N3 in userspace, both
  ways, without the program's tasks. It has the calls of `ebpf::FastPath`:
  `add_endpoint` has its threads read an endpoint's address beside it,
  each thread with a socket of its own that joins the endpoint's
  (`SO_REUSEPORT`), where a classic BPF program gives the G-PDUs of a
  tunnel of IP or of Ethernet to the threads by their packets' flows (a
  TCP segment or a UDP datagram by its addresses and ports, as Linux picks
  a TUN's queue for the uplink, any other packet and every fragment by its
  addresses; a frame's packet behind its Ethernet header or one VLAN tag;
  so a UDP flow can be reordered between its fragments and its whole
  datagrams, or in IPv6 between its datagrams with an extension header
  and those without, and a tunnel of Ethernet keeps the order of each
  packet's flow, not of all its frames),
  the G-PDUs of an Unstructured tunnel, the End Marker and the Tunnel
  Status to one thread by their TEID, in their order, and every other
  message to the endpoint; an End Marker, and a G-PDU of a tunnel that no
  TUN short-cuts, go from the threads to the endpoint through one queue,
  and an End Marker waits until every other thread has carried what it
  read before it, 100 ms at most, so that it comes after the G-PDUs that
  came before it; `create_tun` makes a TUN of a queue for each thread
  (`IFF_MULTI_QUEUE`), and returns once every thread has its queue;
  `shortcut`, `end_shortcut` and `remove_tun`. It
  leaves to the endpoint and to the TUN's reader what the eBPF programs
  leave, which a test checks on the same G-PDUs for both. A thread reads
  32 datagrams with one `recvmmsg` and sends 32 G-PDUs with one
  `sendmmsg`. Its TUNs have offloads (`IFF_VNET_HDR`, `TUNSETOFFLOAD`):
  Linux gives the threads the TCP segments and UDP datagrams of a flow
  joined, up to 64 KiB, which they cut into G-PDUs and send together
  (`UDP_SEGMENT`), or one by one where Linux refuses that (`EINVAL`,
  `EMSGSIZE`, and `EIO` on a route of IPsec); and the threads give Linux
  the TCP segments of a flow that come in one round of a thread's reads
  (128 datagrams at most) joined, as its GRO does, and the UDP datagrams of
  a flow from Linux 6.2 (`TUN_F_USO4`), of 64 flows at once.
  `DataPathStats::uplink_joined` and `downlink_joined` count them, and
  `TunPort::takes_joined_udp` says whether a TUN takes joined datagrams.
  Where Linux refuses a TUN of several queues or its offloads (`EINVAL`),
  `create_tun` makes it of one queue without offloads, which one thread
  reads, and the log says so once. A TUN takes a descriptor for each
  thread. `DataPathStats::threads_ended` counts a thread that ends before
  its data path, by a fault that the log names; the endpoints then get
  every datagram. `create_tun` makes a TAP of an Ethernet session too, of
  a queue for each thread without offloads: the threads carry its frames
  whole as the eBPF programs do, class them with `Shortcut::target_frame`,
  and send them in Not-ECT G-PDUs.
- With the feature `tree`, `Packet` has a tree (`tree::Tree`):
  `{"message": NAME, "header": {...}, "ies": {...}}`, or `"t-pdu"` for a
  G-PDU, with the names of TS 29.281 and TS 38.415. A message comes back
  from its tree, and the fuzz target `tree` checks it.
- The tap (module `tap`): `Endpoint::tap` and `UpfSimulator::tap` give
  each datagram that the socket receives as it came. Each has the tunnel
  that it names, what the socket did with it (`Disposition`, `Reason`) and
  the reply that it drew (`Reply`). The tap has every datagram that is no
  G-PDU. It has the G-PDUs of the tunnels that `Endpoint::tap_tunnel` and
  `UpfSimulator::tap_session` ask for, and the G-PDUs of no tunnel that the
  socket answered. The receiver of `bind` then has none of them. A tap
  holds 1,024 datagrams, of which a G-PDU leaves the last 256 to the
  others. `tap_stats`, `tap_tunnel_drops` and `tap_session_drops` count
  what it dropped. `LocalTunnel` names an endpoint's tunnel.
- `Endpoint::send_octets` and `UpfSimulator::send_octets`: a datagram
  from the socket as it is written, whether or not it is a message.
- `UpfSimulator::set_indication_and_notification_port`: the port that the
  test peer's Error Indications and Supported Extension Headers
  Notifications go to, 2152 by default, for RAN nodes that share an
  address.
- The test peer's IPv6: `Session::with_ipv6` gives a session the /64 of
  its IPv6, whose gateway the test peer is. It answers a Router
  Solicitation of such a session with a Router Advertisement of its
  prefix (TS 29.061 §11.2.1.3.2: M and O clear, A set
  and L clear, infinite lifetimes), and a Neighbor Solicitation of
  `upf_sim::ROUTER_ADDRESS`, its link-local address, with a Neighbor
  Advertisement (TS 23.501 §5.8.2.2.3). It sends no Router Advertisement
  that nothing asked for.
- A TUN carries only the IP versions of its session. The endpoint counts
  the downlink packets that it drops for this in
  `ReceiveStats::other_family_drops`.
- `Session::without_ipv4` and `without_ipv6`: the test peer drops the
  T-PDUs of an IP version that their session does not have, and counts
  them in `ReceiveStats::other_family_drops`. A session of `Session::new`
  or `Session::s1_u` carries both, as before.
- `Session::ethernet`, which sets the new field `Session::ethernet`: an
  Ethernet PDU session of the test peer, whose T-PDUs are frames. The peer
  answers the UE's ARP requests and Neighbor Solicitations for any address
  from `upf_sim::ETHERNET_ADDRESS`, but a probe or an announcement of the
  UE's own address and a solicitation of duplicate address detection, and
  its echo service answers in frames, with the MAC addresses swapped and
  the tags kept. A frame has no ECN field: the session's G-PDUs are
  Not-ECT, and a Congestion Experienced mark on its uplink goes no further.
  Such a session has no TUN: `attach_tun` refuses it.
- `filter`: the packet filters of a QoS rule or a TFT, with their
  components of IP and of Ethernet, and `FilterList::uplink`, which classes
  a UE's uplink packet by them to a QFI or a bearer, or discards it, as
  TS 24.501 §6.2.5.1.3 and TS 23.401 §4.7.2.1 have a UE do;
  `FilterList::uplink_frame` classes a frame of an Ethernet session: its
  MAC addresses, the outermost C-TAG and S-TAG, its EtherType and the IP
  packet that it carries after four tags at most.
- `shortcut::Shortcut` (feature `tun`, Linux): what a short-cut TUN
  carries, its tunnels and the `FilterList` of its uplink, whose targets
  are a tunnel with a QFI, or a discard. The fast path classes the uplink
  in `encap` as `FilterList::uplink` does, up to 11 tunnels and 32 filters
  of the uplink, and counts what it discards in
  `FastPathStats::uplink_discards`. `DataPath::shortcut` takes a
  `Shortcut` too: the data path classes the uplink with
  `Shortcut::target`, of any number of tunnels and filters, reads one
  short-cut for each burst of a TUN, and counts what it discards in
  `DataPathStats::uplink_discards`.
- `UpfSimulator::suspend_downlink` and `suspended_downlink_drops`: a
  session whose access resources are released keeps its uplink TEID and
  its TUN, and drops and counts its downlink until `switch_downlink` or
  `set_session` gives it a path again; `send_downlink` returns
  `NotConnected` meanwhile.
- `MessageType::answers`: the kinds of message that a kind answers. An
  Echo Response answers an Echo Request, an Error Indication a G-PDU, and a
  Supported Extension Headers Notification an Echo Request or a G-PDU.
- `ebpf::Options` and `FastPath::load_with`: `steer_downlink`, on by
  default, attaches the program `steer` (XDP in driver mode) to an N3
  interface whose driver runs it, never to a veth, a bond or loopback. It
  decapsulates there the G-PDUs of the short-cut tunnels to the
  interface's own Ethernet address, and names their TUN in their metadata
  for `decap`: Linux merges the TCP segments of a flow (GRO) before the
  TUN. A driver without room for metadata (ENA, gve, netvsc, vmxnet3), and
  a TAP's tunnel, keep the G-PDU whole, for `decap`. On the CPU that
  received it, a G-PDU loses its headers there only where no checksum of
  its inner packet can go unchecked behind the card's verdict on the
  G-PDU's UDP checksum: a TCP segment or a UDP datagram, of the UDP length
  of its IP payload, whose own checksum holds where the G-PDU's does, and
  an IPv4 UDP datagram without a checksum. Two drivers' verdicts fall
  outside this, which the module's documentation states: ice on E830 gives
  CHECKSUM_COMPLETE, and Linux then checks the inner checksum itself, but
  for about one wrong checksum in 65,535, and a driver that marks a
  tunnel's inner checksum checked as well (`csum_level` 1, mlx5 and bnxt)
  covers one checksum more, where the inner packet is itself a UDP tunnel
  with a checksum. The thread that follows the MTU of the N3 interfaces
  follows the Ethernet address of `steer`'s too. While the CPU that runs
  `decap` cannot keep up, `steer` hands each G-PDU of a short-cut
  tunnel to one of two CPUs by the flow that it carries: the downlink of
  one UPF is no longer bounded by the CPU of the queue that it arrives
  on. A thread of the loader turns that on
  from the second second in a row in which that CPU runs out of its time
  or budget for the card (`time_squeeze`) or is 80 % busy in interrupts and
  softirqs, and off from the fifth second in a row in which the downlink is
  under 0.85 of the highest rate that one CPU carried before.
  `FastPathStats::steered_seconds` and `steering_turns` count the seconds
  steered and the turns. Over virtio_net, one UPF's downlink to 1,000 UEs
  went from 177 to 463 kpps of 64 B and from 180 to 422 kpps of 1400 B.
- `ebpf::BoundSockets`: a cgroup in which each socket that a process makes
  is bound to one device, a TUN or the VRF of TUNs, by an eBPF program of
  its own (`src/ebpf/sockets.rs`, built into `src/ebpf/sockets.o`). A
  `Command` that `enter` gives joins it before it runs its program.
  `BoundSockets::spread` spreads the sockets that connect over several
  devices, in turn from the first; a socket to the DNS port stays on the
  first and takes no turn (Linux 5.12).
- `icmp::Icmpv6`: an ICMPv6 message in its IPv6 packet, which encodes,
  decodes and checks its checksum over the pseudo-header. It has a type for
  the Router Solicitation and Advertisement and the Neighbor Solicitation
  and Advertisement (RFC 4861 §4.1 to §4.4), with the Source and Target
  Link-Layer Address, Prefix Information and MTU options (§4.6) and the
  Route Information option (RFC 4191), and for the Echo Request and Reply
  (RFC 4443 §4). A Prefix Information option has the R and P flags too
  (RFC 6275 §7.2, RFC 9762), and keeps its Reserved fields: it reads back
  octet for octet. Any other message is kept as its type, code and octets,
  and any other option as its type and octets. `Icmpv6::validate` checks a
  message as RFC 4861 has a host take it, and refuses a message of Neighbor
  Discovery from a multicast address (RFC 4291 §2.7).
- The feature `tree`: an `Icmpv6` converts to a tree whose members are named
  as the RFCs name the fields, and back, on the engine of oxirush-utils,
  which `oxirush_gtp_u::tree` re-exports.
- `tun::retired`: wait until the devices of the TUNs and VRFs that the
  process dropped are removed, and say how many are left.
- `ReceiveStats::ce_on_not_ect`: the G-PDUs marked Congestion Experienced
  around an IP packet that is not ECN-capable, which an endpoint drops
  (RFC 6040 §4.2).
- `Error::AddressFamilies`; the `Part`s of an IPv6 packet, of an ICMPv6
  message and of an option; the `Expected` of IPv6, ICMPv6 and Neighbor
  Discovery.
- The fuzz target `icmpv6`, and Wireshark's ICMPv6 dissector in the
  Wireshark test.
- IPv6 for a UE's TUN. `tun::Addresses` is a session's IPv4 address, its
  IPv6 (`tun::Ipv6`: the interface identifier that the network gave, or an
  address) or both. A TUN with IPv6 gets, while it is down, the IPv6
  settings that decide what Linux sends through it by itself and how it
  takes a Router Advertisement, whatever the host's defaults are.
  `TunPort::add_link_local` gives it `fe80::IID`, after which Linux
  solicits a router; `Endpoint::attach_tun` calls it once the tunnel
  carries the TUN. `TunPort::ipv6_addresses` tells the global addresses
  that Linux gives the TUN, each once; in policy mode each has a rule by
  its prefix. One watcher of the addresses serves a network namespace.
- `tun::Vrf`, a UE's VRF, which the TUNs of its sessions share and the last
  of them removes. Its table has an unreachable default route of each
  family, so that a family that no session has is refused in the VRF. Its
  alias names the process that made it, and `Vrf::create` removes a VRF of
  that name that an ended process left, with no device in it. Its table is
  its own: `Vrf::create` refuses a table that another VRF has, and the
  table's two routes go with the VRF.
  Of several sessions, the one of the lowest metric is the VRF's default of
  each family. What a program sends from another session's IPv6 address
  still leaves by that session's TUN, by a default route from each of its
  prefixes, which needs a kernel with `CONFIG_IPV6_SUBTREES`: without it,
  the VRF's second session of IPv6 is an `Unsupported` error. What it sends
  from another session's IPv4 address leaves by the default session's TUN,
  unless its socket is bound to a TUN. The TUN of a session of IPv4 has the
  loose `rp_filter` (2), so that the downlink of every session arrives on a
  host that filters reverse paths strictly.
- `TunConfig::altname`, an alternative name of the TUN, and
  `TunPort::set_altname`, which gives the TUN another one, or none, after
  its creation.
- `TunConfig::mtu`, the TUN's link MTU, which Linux gives IPv6 too: that
  which the network gives the session. A TUN with IPv6 and an MTU below
  1,280 is refused, as Linux would turn IPv6 off on it.
- `Endpoint::tun_mtu`: the MTU to give a TUN of a tunnel, so that each of
  its packets fits one G-PDU that Linux does not fragment: the MTU of the
  path to the tunnel's remote end less the headers that the endpoint writes
  for it, and for a TAP less the header of a frame. A remote end on this
  host, reached through loopback, counts as a path of 1,500 octets.
- `ip::Reassembly`: the datagrams of a host made whole from their
  fragments, in IPv4 and in IPv6, in any order, as RFC 791 and RFC 8200
  have a host reassemble them, for what reads a whole datagram, as
  `icmp::parse_echo` does. It holds at most 64 datagrams, waits 30 s for
  the fragments of one in IPv4 and 60 s in IPv6, and counts the fragments
  that it drops for its bounds. `ip::fragment_protocol` tells the protocol
  of the datagram that a packet is a fragment of.
- `Endpoint::shortcut`: the `Shortcut` of the TUN or TAP of a tunnel, as
  `FastPath::shortcut` takes it. The TUN's reader sends each packet in the
  tunnel that `Shortcut::target` or `target_frame` classes it to, with its
  QFI, or discards it and counts it in the new
  `ReceiveStats::tun_uplink_discards`; the downlink of each tunnel of the
  short-cut goes into the TUN. What the fast path leaves to the TUN's
  reader thus goes where the programs would send it. It may be given
  before the TUN, whose first packets it then classes. A TUN whose
  short-cut had one of the tunnels keeps it without that tunnel, whose
  packets it discards, and the short-cut goes with the tunnel.
  `attach_tun` refuses a tunnel that the short-cut of another tunnel's TUN
  carries (`AlreadyExists`).
- `Payload`: what the G-PDUs of a tunnel carry, by the type of its PDU
  session or PDN connection: `Ip`, `Ethernet` or `Unstructured`.
  `Endpoint::install` and `install_with_teid` take it. Only IP packets
  have an ECN field: the G-PDUs of the other tunnels are Not-ECT, whether
  `send`, `send_to` or a TAP's reader sends them, and a Congestion
  Experienced mark on one leaves its payload as it came. `attach_tun` gives
  a tunnel of `Ip` a TUN and one of `Ethernet` a TAP, and refuses another
  device with `InvalidInput`; `install` refuses another payload for a
  tunnel that has a TUN or a TAP.
- `tun::Routing::UeEthernet`: a TAP for a UE's Ethernet session, whose
  frames `TunPort` and the endpoint carry as they are. It has no address,
  route or rule, and joins the UE's VRF if it is given one. It gets the
  IPv6 settings of a TUN with IPv6 but no link-local address, so that
  Linux sends nothing through it by itself. `DataPath::create_tun` refuses
  it with `Unsupported`.
- The fast path carries a TAP: `FastPath::add_tun` takes one, and its
  G-PDUs carry its frames whole, with the VLAN tag that Linux holds beside
  a frame put in it. `encap` classes a frame by the components of IP and of
  Ethernet as `FilterList::uplink_frame` does, and
  `Shortcut::target_frame` is the class of a frame that the programs leave
  to the TAP's reader.

### Changed

- The texts of the errors have one form: what is wrong, what was expected and
  what was found.
- `Endpoint::attach_tun` carries its TUNs with threads, up to eight per
  process, instead of the endpoint's task. The endpoint's address then has
  `SO_REUSEPORT`, and a TUN uses one file descriptor per thread. A UDP flow
  that mixes whole and fragmented datagrams can be reordered.
- `Endpoint::shutdown` returns once the threads closed their sockets.
- An endpoint warns, once for the process, where Linux gives its sockets a
  smaller receive buffer than they ask for.
- The Internet checksum is summed eight octets at a time: that of 1,400
  octets takes 480 instructions, not 3,300. The threads of a data path make
  or check one for most packets.
- `Endpoint::install` and `install_with_teid` take the tunnel's `Payload`
  last. A data path spreads the downlink of a tunnel of IP alone over its
  threads.
- `FastPath::shortcut` takes a TUN and a `Shortcut`, where it took the
  TUN, the endpoint's address, a TEID, a remote end and a QFI:
  `Shortcut::one` gives it what these gave. It replaces what the TUN
  carried at once, and a packet goes as the former short-cut says or as
  the new one does. The programs read a state of each TUN, which the
  loader never changes: a change is a new state, and the loader deletes
  the former one once no program reads it.
- A decoded message borrows the datagram, and decoding copies and allocates
  nothing: `Packet<'a>` holds its payload as `Octets<'a>` and its extension
  headers as `ExtensionHeaders<'a>`, which the decoder checks and leaves
  in the datagram, and which `iter` and `get` read from there.
  `Packet::into_owned` copies a message into an `OwnedPacket`. A decoded
  chain of extension headers is encoded as its octets; one that a program
  changes, through `ExtensionHeaders::to_mut` or `push`, is encoded header
  by header. The constructors take a borrowed or an owned payload alike
  (`&[u8]`, `&[u8; N]`, `Vec<u8>`, `[u8; N]`, `Cow<[u8]>`).
  `ExtensionHeader`, `PduSessionContainer`, `UplinkPduSessionInformation`
  and `UnknownNewIes` borrow their octets in the same way. The type
  parameter of the payload and `Packet::decode_borrowed` are gone.
- The extension headers of a G-PDU of N3 are most often one PDU Session
  Container without an optional field: the decoder now checks such a chain
  at once, and `Packet::qfi` reads the QFI of a container that comes first
  without walking the chain.
- The header of a message without an optional field, as most G-PDUs of S1-U
  have, or with one such container alone is written at once by
  `Packet::encode_header`, `encode_into` and `encode`, where it was measured
  and appended a field at a time.
- `Packet::pdu_session_container` returns the container, decoded from the
  datagram, where it returned a reference to it.
- `UplinkPduSessionInformation::unknown_new_ies` is an
  `Option<UnknownNewIes>`, without a `Box`.
- An endpoint reads the packets of a tunnel's TUN, or the frames of its
  TAP, behind room for the header of a G-PDU and writes the header there:
  the packet is no longer copied into a new buffer, which was allocated
  for each packet.
- `DataPath::add_endpoint` gives the endpoint's socket `SO_REUSEPORT`, so
  that the data path's threads can join it; an endpoint without a data
  path has none, and an address that a socket holds is still refused.
- An endpoint reads the datagrams that wait on its socket 32 at a time, with
  one `recvmmsg` on Linux, where it read one a system call. After a read of
  fewer it waits at once, without a system call that finds nothing. The
  features `endpoint` and `tun` need tokio 1.39.
- An endpoint's round trip is slower: from an endpoint to the test peer
  and back over loopback took 23.7 µs, where it took 18.0 µs with 0.3.0
  (the medians of the README's table). The endpoint asks Linux for the
  ECN field of each datagram that it receives (ancillary data), which
  costs about 4,100 more instructions a round trip, and its reads of up
  to 32 datagrams a call cost about 5,600 more: each read clears and
  prepares 32 message headers, of which a round trip of one datagram each
  way uses one. `benches/results/round-trip-0.4.0.md` has the runs and
  their method.
- An endpoint's socket, and the test peer's, ask Linux for a receive buffer
  of 8 MiB, past `net.core.rmem_max` with `CAP_NET_ADMIN`, else up to it:
  Linux's default of about 200 KiB dropped bursts of G-PDUs.
- `InformationElementType::TEID_DATA_I` is named "Tunnel Endpoint
  Identifier Data I", as TS 29.281 table 8.1-1 names it, where it was
  "TEID Data I"; so are the errors about it.
- A TUN comes up with the root qdisc noqueue, which the crate gives it while
  it is down, instead of the host's default qdisc (`net.core.default_qdisc`).
  A TUN never stops its queue, so a qdisc holds none of its packets, and
  fq_codel, the usual default, took about 68 KiB of memory for each TUN.
  The fast path takes the uplink before any qdisc, as before.
- `FastPath::add_tun` returns at once, and a thread of the fast path
  attaches the TUN's `uplink` program, one TUN after another: Linux waits
  for RCU readers in each attach while it holds RTNL, milliseconds each.
  Until a TUN has its program, its reader takes its uplink, while `decap`
  carries its downlink. `FastPathStats::uplinks_waiting` counts the TUNs
  that wait, `uplinks_removed_waiting` those that went before their program
  was on, and `uplink_attach_failures` those whose attach failed, whose
  uplink stays in userspace.
- `FastPath::shortcut` takes RTNL only for the first short-cut through an
  N3 interface, to read its MTU: the next ones read the MTU that the fast
  path keeps for the interface, and wait for no attach of `uplink`. They
  waited for the rest of the attach's grace period each.
- The TUNs and VRFs that the crate makes keep off the chains of Linux's
  table of devices by index that hold the stage's near end and the N3
  interfaces of the fast path. Linux looks those up by their index for every
  packet of the uplink, in a chain of the index's last octet, newest device
  first: they were last in chains that grew with the UEs. A TUN that Linux
  gives an index of such a chain goes, and the next one takes the next free
  index. A VRF is made once, at an index of its own off those chains, far
  above the indexes that Linux gives. With 10,000 UEs, each a TUN in its own
  VRF, those walks took most of the CPU time of an uplink packet.
- A TUN that closes and a VRF that goes are removed by a thread of the
  process, in batches: each batch puts its devices in a device group of the
  process and deletes the group, which Linux does in one pass. Most of the
  time that is left is the VRFs' own waits for RCU readers, which a host
  that expedites RCU shortens (`TUNING.md`). A TUN or a VRF made with the
  name, the alternative name or the table of one that waits comes after it.
  The minimum `libc` is 0.2.171, and Linux before 5.14 removes each device
  at once, as before.
- The fast path carries the IPv6 packets of a TUN both ways, in G-PDUs over
  IPv4, as it carries its IPv4 packets. `decap` leaves to userspace an
  ICMPv6 Echo Reply, a Router Solicitation, a Router Advertisement, an
  inner IPv6 packet with an extension header other than a Fragment header,
  and a fragment of an ICMPv6 message or of a packet that begins with an
  extension header. It carries the other fragments to the TUN, where Linux
  reassembles them, and hashes them on their addresses alone, as it hashes
  IPv4 fragments.
- The fast path merges the TCP segments that a tunnel brings down before
  its TUN, as Linux merges what a network card receives (GRO): `decap`
  sends them through the stage the other way, whose near end merges them
  and whose new program `deliver` sends them to their TUN. A UE's TCP stack
  takes one large segment where it took many. A segment with no payload, an
  ACK alone, goes to its TUN directly. Where Linux refuses GRO, TSO
  off or a queue for each CPU at the stage, `load` warns and the segments
  go to their TUN as before.
- `icmp::echo_request`, `icmp::parse_echo` and `icmp::reply_to` take and
  give ICMPv6 Echo messages in IPv6 packets too. `Echo::source` and
  `Echo::destination` are `IpAddr`, and `echo_request` takes two addresses
  of one type that converts to `IpAddr`. The echo service of the test peer
  answers an ICMPv6 Echo Request.
- `Error::UnexpectedPacket` displays "unexpected packet", not "unexpected
  IPv4 packet".
- `Routing::UePolicy` takes `addresses` instead of `address`, and its rules
  have the same priority for both families. `Routing::UeVrf` takes a `Vrf`,
  `addresses` and the `metric` of the session's default routes, instead of
  `address`, `table` and `vrf_name`.
- The README is shorter: TUNING.md has the guide to tuning a host for the
  fast path, and `benches/README.md` the figures of `steer`.

### Fixed

- An IPv4 session gets its TUN in a container with a read-only `/proc/sys`,
  the default of Podman and Docker. It failed with `ReadOnlyFilesystem`.
- The downlink of a fast path spreads over several CPUs whatever the
  receive queue of N3 that it comes on. Before, only what came on the first
  queue did.
- The documentation and the error of a fast path that Linux refuses name
  `CAP_PERFMON` too: without it, Linux does not load the programs.
- The downlink of a fast path spreads over several CPUs for a user other
  than root too, and in a namespace of `unshare --net` alone: it stayed on
  one CPU, and nothing said so. `FastPath::load` warns where Linux allows no
  way to spread it.
- `decap` leaves to userspace every fragment of an ICMP message in IPv4,
  as it leaves those of an ICMPv6 message, so that a caller that pings
  through the endpoint gets all the fragments of a reply. It carried a
  fragment after the first to the TUN alone when the octet where an ICMP
  type would be was not 0.
- A TUN without IPv6 sends no MLD report when it comes up on a host that
  forwards IPv6: its IPv6 is turned off while it is down. It sent two
  reports of the all-routers group into its tunnel.
- The fast path's downlink spreads over the CPUs that receive what a TUN
  receives (RPS) by the flows of the packets that the G-PDUs carry. `decap`
  kept the hash of the G-PDU's own flow, so that the whole downlink from
  one UPF went to one CPU.
- A packet that left a TUN for the fast path while its short-cut ended goes
  to the TUN's reader. `encap` dropped it, so that a handover could lose an
  uplink packet.
- `FastPath::load` returns once its veth pair sends. Linux could drop the
  first uplink packets before.
- A TUN loses no uplink packet when the last clone of its `FastPath` is
  dropped: its reader gets the packets from then on.
- A packet that Linux does not let the fast path make longer goes to the
  TUN's reader: one that is not segmented and is longer than about 16 KiB,
  and one that Linux marks as encapsulated, as some packets of a VXLAN or
  GRE tunnel that the UE runs over its session are. `uplink` and `encap`
  dropped it, though the helper that refused it had left it as it was.
- `decap` leaves to Linux a G-PDU in a frame for another host's address,
  which a promiscuous N3 interface receives and Linux drops, and in a frame
  of a VLAN, which Linux gives the VLAN's interface. It carried both, and
  the TUN dropped the second as a frame of a VLAN that it does not have.
- `deliver` takes from the stage only a frame whose destination address is
  all zeros, as `decap` writes it. It took any frame whose source address
  began with `02:00`, which a frame that the far end sends of its own has
  when Linux draws such an address for it (one in 16,384), and sent it to
  the device whose index the address spelled. The ends of the stage have
  fixed addresses, `02:01:00:00:00:01` and `…:02`, and no ARP.
- An N3 interface where Linux merges the UDP datagrams of a flow
  (`rx-gro-list`) gets no `decap`, and a warning names the command that
  turns the merges off. The G-PDUs of a peer share their addresses and
  ports: Linux merged them, `decap` left what it merged to userspace, and
  the downlink went through userspace with no word.
- The tunnels carry the ECN field of their packets as RFC 6040 has a tunnel
  carry it, on the fast path and in userspace alike: a G-PDU has its inner
  packet's ECN field (§4.1), and the Congestion Experienced mark of a G-PDU
  goes down to an inner packet that is ECT(0) or ECT(1), IPv4 or IPv6
  (§4.2), as ECT(1) goes down to one that is ECT(0). A marked G-PDU around
  an IP packet that is not ECN-capable is dropped and counted in
  `ReceiveStats::ce_on_not_ect`, and the endpoint logs it once for its
  tunnel: `decap` leaves it to the endpoint. The G-PDUs had the ECN field 0
  and lost the mark. The endpoint and the user-plane test peer read the
  outer ECN field by ancillary data on Linux, and the feature `endpoint`
  needs `libc` there.

### Migration from 0.3

| 0.3 | 0.4 |
|-----|-----|
| `Packet::decode_borrowed(&datagram)?` | `Packet::decode(&datagram)?` |
| `Packet::decode(&datagram)?`, kept after the datagram | `Packet::decode(&datagram)?.into_owned()` |
| `Packet` or `Packet<Vec<u8>>` in a struct, a channel or a task | `OwnedPacket` |
| `Packet<&[u8]>`, `&Packet<P>` | `Packet<'_>`, `&Packet<'_>` |
| `packet.payload` as a `Vec<u8>` | `packet.payload`, an `Octets`: a slice, `into_vec()`, `to_mut()` |
| `content: vec![..]`, `PduSessionContainer::Other(vec![..])`, `UnknownNewIes { flags: vec![..], .. }` | `vec![..].into()` |
| `packet.extension_headers = vec![..]` | `vec![..].into()` |
| `packet.extension_headers[i]` | `packet.extension_headers.get(i)`, and `to_mut()[i]` to change it |
| `for header in &packet.extension_headers`, each a `&ExtensionHeader` | the same loop, each an `ExtensionHeader` |
| `packet.pdu_session_container()`, an `Option<&PduSessionContainer>` | an `Option<PduSessionContainer<'_>>` |
| `Some(Box::new(UnknownNewIes { .. }))` | `Some(UnknownNewIes { .. })` |
| `endpoint.install(ran_id, session_id, remote, qfi)` | `endpoint.install(ran_id, session_id, remote, qfi, Payload::Ip)`, or the session's other `Payload` |
| `endpoint.install_with_teid(ran_id, session_id, teid, remote, qfi)` | `endpoint.install_with_teid(ran_id, session_id, teid, remote, qfi, Payload::Ip)` |
| `endpoint.attach_tun(..)`, without threads | a `TunPort`, `Endpoint::send` and the receiver of `Endpoint::bind` |
| `fast_path.shortcut(tun, local, teid, remote, qfi)` | `fast_path.shortcut(tun, &Shortcut::one(local.into(), teid, remote, qfi))` |

## 0.3.1 - 2026-12-05

### Changed

- `FastPath::shortcut` returns `Ok` when the N3 interface cannot get
  `decap`: the downlink through that interface stays in userspace, a
  warning says so, and the next short-cut through it tries again.

### Fixed

- `FastPath::shortcut` and `FastPath::end_shortcut` wait for no program being
  attached. `add_tun` no longer holds their lock while it attaches `uplink`,
  and the first short-cut through an N3 interface has `decap` attached on a
  thread of its own: until it is there, the downlink through that interface
  goes through userspace.
- An Echo Response from another address than its request's peer is
  discarded. It took the request with it, and `Endpoint::echo` ended with
  `BrokenPipe`.
- The endpoint finds the tunnel of an Error Indication by its far end, in an
  index of its own. It read every tunnel, in the receive task and with the
  tunnels locked, which installs and removals waited for.

## 0.3.0 - 2026-11-16

### Added

- `icmp`: `echo_request`, `parse_echo` and `reply_to`, the ICMP Echo messages
  of a ping in IPv4 packets, without a feature. `ip::header` and `ip::checksum`
  are public. `Expected::Icmp`, `Expected::Echo` and `Part::IcmpMessage` are
  what `parse_echo` refuses.

### Changed

- `upf_sim::Session::qfi` is an `Option<u8>`, and `Session::s1_u` makes the
  session of an E-RAB on S1-U, whose downlink G-PDUs carry no PDU Session
  Container. `Session::new` makes one of N3, of its QFI.
- The documentation and the description of the crate present
  `upf_sim::UpfSimulator` as a user-plane test peer, not as a UPF; the
  keyword `upf` gives way to `lte`.

### Removed

- `readme/`, the repository's package that compared the output of each
  README block with the text under it. The blocks check their results with
  `assert_eq!` and run as documentation tests.
- The `oxirush-upf-sim` program and its feature `cli`. A program of a few
  lines starts `upf_sim::UpfSimulator`.
- `PduSetInformationContainer` and `DownlinkPduSetInformation`, the fields of
  the frame of TS 38.415 §6.5.2, with `Part::PduSetSequenceNumber`,
  `Part::PduSetImportance` and `Part::PduSetSize`. The extension header keeps
  its variant and carries the frame as octets, as the RAN containers do.

### Migration from 0.2

| 0.2 | 0.3 |
|-----|-----|
| `features = ["cli"]`, the `oxirush-upf-sim` program | `UpfSimulator::bind` in a program of your own |
| `session.qfi` | `session.qfi`, now an `Option<u8>`: `Some(qfi)` on N3, `None` on S1-U |
| `ExtensionHeader::PduSetInformationContainer { information, legacy_type }` | `ExtensionHeader::PduSetInformationContainer { content, legacy_type }`, where `content` is the frame of TS 38.415 §6.5.2 as octets, padding included |

## 0.2.0 - 2026-11-07

### Changed

- `Packet::extension_headers` is a `Vec<ExtensionHeader>`. A decoded message
  with extension headers allocates their list.
- `Endpoint::install` takes the QFI as an `Option<u8>`: `None` for an E-RAB of
  S1-U, whose G-PDUs carry no PDU Session Container.
- `ebpf::FastPath` is driven by the program: `shortcut(tun, local, local_teid,
  remote, qfi)` carries a tunnel in the kernel, after `install` and again after
  an `install` that changes it, and `end_shortcut` before `remove`. The first
  short-cut through an N3 interface attaches its program, which blocks for
  milliseconds. `Endpoint::attach_tun` returns the TUN's interface index for
  it, and no longer short-cuts the tunnel by itself.
- `Endpoint::send_to` sends what it is given. A peer's Supported Extension
  Headers Notification is a `PathEvent`, and only `echo` and the supervised
  paths await Echo Responses.
- A socket sends 1,000 Error Indications, Supported Extension Headers
  Notifications and Echo Responses a second at most, after a burst of 1,000,
  in place of limits by address and by kind; `ReceiveStats::suppressed_replies`
  counts all three. What a peer causes is logged at the `debug` level, once a
  line.
- `InformationElement::Other` is any element kept as received: a TV element of
  a known length below type 128, a TLV element from 128 on.
- The IPv4 helpers are in the module `ip`: `ip::udp`, `ip::parse_udp` and
  `ip::Expected`.
- `upf_sim::UpfSimulator::switch_downlink` sends the End Marker once and
  returns its error; the session stays switched. Downlink sends and switches
  of a session are not ordered with each other. `shutdown` closes the TUNs as
  it can, and logs what it could not remove.
- `tun::TunPort::close` tries each resource once and returns the first
  failure.
- `tracing` is built without its default features.
- The keywords take `gtp` in the place of `3gpp`, and the description says 5GS
  and EPS (5G and 4G LTE).

### Removed

- `ExtensionHeaders` and `ExtensionHeadersIntoIter`; `ExtensionHeaders::MAX` is
  `MAX_EXTENSION_HEADERS`.
- `Endpoint::install_s1u`, `Endpoint::supported_extension_headers`,
  `Endpoint::forget_supported_extension_headers`, `Endpoint::set_fast_path`,
  `Endpoint::shortcut` and `FastPath::has_shortcut`.
- `InformationElement::OtherTv`.
- `ipv4_icmp_echo_request`, `ipv4_icmp_echo_reply`, `parse_ipv4_icmp_echo`,
  `EchoKind` and `IcmpEcho`. The echo service of the test UPF still answers
  ICMP Echo Requests.
- `ReceiveStats::suppressed_echo_responses`.
- `UpfSimulator::pending_end_marker`.
- `TunPort::try_close`.
- The feature `serde`.

### Migration from 0.1

| 0.1 | 0.2 |
|-----|-----|
| `ExtensionHeaders::from(vec)`, `vec.into()`, `ExtensionHeaders::new()` | `vec`, `Vec::new()` |
| `ExtensionHeaders::MAX` | `MAX_EXTENSION_HEADERS` |
| `endpoint.install(ran, session, remote, qfi)?` | `endpoint.install(ran, session, remote, Some(qfi))?` |
| `endpoint.install_s1u(ran, erab, remote)` | `endpoint.install(ran, erab, remote, None)?` |
| `endpoint.set_fast_path(fast_path)?` | nothing: keep the `FastPath` |
| `endpoint.shortcut(ran, session, tun)?` | `fast_path.shortcut(tun, local, local_teid, remote, qfi)?` |
| `fast_path.has_shortcut(tun)` | the program knows what it short-cut |
| `endpoint.attach_tun(ran, session, config)?` on an endpoint with a fast path | `let tun = endpoint.attach_tun(ran, session, config)?; fast_path.add_tun(tun)?; fast_path.shortcut(tun, ..)?` |
| `endpoint.supported_extension_headers(peer)` | `PathEvent::SupportedExtensionHeaders` from `path_events()` |
| `InformationElement::OtherTv { kind, value }` | `InformationElement::Other { kind, value }` |
| `ipv4_udp(..)`, `parse_ipv4_udp(..)`, `Expected` | `ip::udp(..)`, `ip::parse_udp(..)`, `ip::Expected` |
| `ipv4_icmp_echo_request(..)`, `parse_ipv4_icmp_echo(..)` | an ICMP builder of the program's own |
| `stats.suppressed_echo_responses` | `stats.suppressed_replies` |
| `upf.pending_end_marker(teid)` | the error of `switch_downlink` |
| `port.try_close()?` | `port.close()?` |
| `port.close()` | `let _ = port.close();` |
| `features = ["serde"]` | none |

## 0.1.0 - 2026-10-24

First release.

- A GTPv1-U codec (TS 29.281): every header field, the chain of extension
  headers with a variant for each type of V19.2.0 §5.2.2, the information
  elements, the PDU Session Container of TS 38.415 V19.1.0 §5.5.2 and the
  PDU Set Information Container of §6.5.2. Decoding never panics, and what
  it decodes encodes to a message that decodes to the same value. A
  message with one extension header at most, as a G-PDU on N3, is decoded
  and encoded without an allocation, and an endpoint sends it without one.
  An `Error` names the `Part` of the message and has the numbers that
  disagree.
- `MessageType`, `ExtensionHeaderType`, `InformationElementType` and
  `Cause`, with the names of the specification.
- `Endpoint`: the N3 socket of a gNB, or the S1-U socket of an eNB, and its
  tunnels, with the replies that TS 29.281 §7 asks of it, within limits
  for what a peer without a tunnel can make it send and log. It sends Echo
  Requests with T3-RESPONSE and N3-REQUESTS, supervises paths as TS 23.007
  §20.3.1 has it, and delivers its peers' path messages (`echo`,
  `supervise`, `path_events`).
- `upf_sim::UpfSimulator` and the `oxirush-upf-sim` program: a UPF to test
  against, without PFCP, with an echo service that a program which
  answers the UE itself turns off.
- `tun` (Linux): TUN devices and their routing, over rtnetlink, for the
  tunnels of an endpoint and the sessions of the test UPF.
- `ebpf` (Linux 6.6, little-endian): TCX programs that carry an
  endpoint's tunnels in the kernel. Their object is committed with its
  source; CI rebuilds it.
- Features `endpoint` (the default), `tun`, `ebpf`, `serde`, and `cli` for
  the program. Without the default features the crate has no dependency.
  Rust 1.88 or later.
