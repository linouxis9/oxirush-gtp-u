//! Applies the rules of the sessions to packets, for a thread of the data path.

use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use super::sessions::{Counter, Prefix, Rule, Source, To, Tunnel, may_send};
use super::{
    Counters, DATAGRAM, Message, SEGMENTS, SendBuffers, Waits, add, end_marker, g_pdu, offload,
    send,
};
use crate::Packet;
use crate::forwarding::{Event, HeldPacket, Volume};

// A queue of a device that packets go to.
#[derive(Clone, Copy)]
pub(super) struct Device {
    pub(super) queue: RawFd,
    // Whether each packet has a `virtio_net_hdr`.
    pub(super) vnet: bool,
    // Whether the TUN takes joined UDP datagrams.
    pub(super) uso: bool,
}

// Where the packets of a thread go, or those of `DataPath::send`.
pub(super) trait Ways {
    // The socket of an endpoint, by its number.
    fn socket(&self, endpoint: usize) -> Option<Arc<OwnedFd>>;
    // The device with a number.
    fn device(&self, tun: u32) -> Option<Device>;
    // Whether the program takes the event.
    fn tell(&self, event: Event) -> bool;
    // The addresses of the endpoints.
    fn hosts(&self) -> impl Iterator<Item = Prefix>;
}

#[derive(Default)]
pub(super) struct Forwarder {
    // G-PDUs for sockets, one after the other, and their sends.
    datagrams: Vec<u8>,
    messages: Vec<Message>,
    lengths: Vec<usize>,
    coalescer: offload::Coalescer,
    // The counter of the last packets, and what it does not have yet.
    counted: Option<(Arc<Counter>, Volume)>,
    // When the packets of this round pass the limits.
    now: Option<u64>,
    counts: Counts,
}

// See `ForwardingStats`.
#[derive(Default)]
struct Counts {
    forwarded: u64,
    held: u64,
    discarded: u64,
    limited: u64,
    wrong_address: u64,
    unknown_address: u64,
    congested: u64,
    invalid: u64,
    lost: u64,
}

impl Forwarder {
    // A G-PDU or an End Marker of a tunnel. `outer` is its ECN field. Returns
    // `false` if the endpoint has to answer it.
    pub(super) fn g_pdu(
        &mut self,
        source: &Source,
        datagram: &mut [u8],
        outer: u8,
        ways: &impl Ways,
    ) -> bool {
        if end_marker(datagram).is_some() {
            return self.end_marker(source, datagram, outer);
        }
        // Without a sequence number, and with one short container at most.
        let short = match g_pdu(datagram) {
            Some((_, 8)) => Some((8, None)),
            Some((_, 16)) if datagram[0] == 0x34 => Some((
                16,
                Some([datagram[12], datagram[13], datagram[14], datagram[15]]),
            )),
            _ => None,
        };
        let (start, qfi) = match short {
            Some((start, container)) => (start, container.map(|container| container[2] & 0x3f)),
            None => {
                let Ok(packet) = Packet::decode(datagram) else {
                    self.counts.invalid += 1;
                    return true;
                };
                (datagram.len() - packet.payload.len(), packet.qfi())
            }
        };
        let rule = source.rule(&datagram[start..], qfi);
        // The program can send its packet in a tunnel too.
        if short.is_none() && !understood(datagram, !matches!(rule.to, To::Network(..))) {
            return false;
        }
        let octets = datagram.len() - start;
        match &rule.to {
            To::Discard => {
                self.counts.discarded += 1;
                self.count(rule, octets);
            }
            To::Program => {
                if self.passes(rule, octets) {
                    let packet = source.held(rule, datagram, start, qfi, outer);
                    self.hold(packet, ways);
                }
            }
            To::Network(tun, addresses) => {
                // An empty G-PDU has nothing for Linux.
                if octets == 0 {
                    self.counts.invalid += 1;
                    return true;
                }
                if let Some(addresses) = addresses {
                    if !may_send(addresses, ways.hosts(), &datagram[start..]) {
                        self.counts.wrong_address += 1;
                        return true;
                    }
                    if !super::mark(datagram, outer) {
                        self.counts.congested += 1;
                        return true;
                    }
                }
                if self.admit(rule, octets) {
                    self.write(*tun, &datagram[start..], ways);
                }
            }
            To::Tunnel(tunnel) => {
                if !self.admit(rule, octets) {
                    return true;
                }
                match short {
                    Some((_, container)) => {
                        self.encapsulate(tunnel, container, &datagram[start..], outer);
                    }
                    None => self.relay(tunnel, datagram, outer),
                }
            }
        }
        true
    }

    // Sends an End Marker in the tunnels that it ends (TS 29.281 §7.3.2).
    fn end_marker(&mut self, source: &Source, datagram: &[u8], outer: u8) -> bool {
        if !understood(datagram, true) {
            return false;
        }
        let qfi = Packet::decode(datagram)
            .ok()
            .and_then(|marker| marker.qfi());
        let tunnels = source.tunnels(qfi);
        if tunnels.is_empty() {
            self.counts.discarded += 1;
        }
        for tunnel in tunnels {
            self.relay(tunnel, datagram, outer);
        }
        true
    }

    // A packet that Linux sent into a device. `source` is `None` for an address
    // without a session.
    pub(super) fn packet(
        &mut self,
        source: Option<&Source>,
        vnet: offload::Vnet,
        packet: &[u8],
        ways: &impl Ways,
    ) {
        // Linux joined packets of one flow: they have one rule.
        let start = self.datagrams.len();
        self.lengths.clear();
        let Some(source) = source else {
            offload::split(vnet, packet, 0, &mut self.datagrams, &mut self.lengths);
            self.datagrams.truncate(start);
            self.counts.unknown_address += self.lengths.len() as u64;
            return;
        };
        let rule = source.rule(packet, None);
        // A frame has no ECN field: its G-PDU is Not-ECT.
        let ecn = match source.frames {
            true => 0,
            false => crate::datagram::ecn_of(packet),
        };
        let room = match &rule.to {
            To::Tunnel(tunnel) => tunnel.header(None, 0).1,
            _ => 0,
        };
        offload::split(vnet, packet, room, &mut self.datagrams, &mut self.lengths);
        let lengths = std::mem::take(&mut self.lengths);
        let mut offset = start;
        for length in &lengths {
            let at = offset + room;
            let end = at + length;
            match &rule.to {
                To::Discard => {
                    self.counts.discarded += 1;
                    self.count(rule, *length);
                }
                To::Program => {
                    if self.passes(rule, *length) {
                        let packet = source.held(rule, &self.datagrams[at..end], 0, None, ecn);
                        self.hold(packet, ways);
                    }
                }
                To::Network(tun, addresses) => {
                    let packet = self.datagrams[at..end].to_vec();
                    let refused = |addresses: &Arc<[Prefix]>| {
                        let hosts = ways.hosts();
                        !may_send(addresses, hosts, &packet)
                    };
                    if addresses.as_ref().is_some_and(refused) {
                        self.counts.wrong_address += 1;
                    } else if self.admit(rule, *length) {
                        self.write(*tun, &packet, ways);
                    }
                }
                To::Tunnel(tunnel) => {
                    if self.admit(rule, *length) {
                        let (header, _) = tunnel.header(None, *length);
                        self.datagrams[offset..at].copy_from_slice(&header[..room]);
                        self.enqueue(tunnel, offset, end, ecn);
                    }
                }
            }
            offset = end;
        }
        self.lengths = lengths;
        if !matches!(rule.to, To::Tunnel(_)) {
            self.datagrams.truncate(start);
        }
    }

    // A packet that the program held, with the rule that it chose.
    pub(super) fn held(&mut self, rule: &Rule, packet: &HeldPacket, ways: &impl Ways) {
        let source = Source::new(packet.session, Vec::new(), rule.clone(), packet.frame);
        if packet.start == 0 {
            let vnet = offload::Vnet::read(&[0; offload::VNET]);
            self.packet(Some(&source), vnet, &packet.octets, ways);
        } else if !self.g_pdu(&source, &mut packet.octets.clone(), packet.ecn, ways) {
            // It has an extension header that the end of a tunnel has to understand.
            self.counts.invalid += 1;
        }
    }

    fn hold(&mut self, packet: HeldPacket, ways: &impl Ways) {
        match ways.tell(Event::Packet(packet)) {
            true => self.counts.held += 1,
            false => self.counts.lost += 1,
        }
    }

    // Appends the G-PDU of a packet for a tunnel.
    fn encapsulate(&mut self, tunnel: &Tunnel, container: Option<[u8; 4]>, packet: &[u8], ecn: u8) {
        let start = self.datagrams.len();
        let (header, size) = tunnel.header(container, packet.len());
        self.datagrams.extend_from_slice(&header[..size]);
        self.datagrams.extend_from_slice(packet);
        self.enqueue(tunnel, start, self.datagrams.len(), ecn);
    }

    // As `encapsulate`, for a message of any form.
    fn relay(&mut self, tunnel: &Tunnel, message: &[u8], ecn: u8) {
        let start = self.datagrams.len();
        let relayed = Packet::decode(message).and_then(|mut message| {
            tunnel.relay(&mut message);
            message.encode_into(&mut self.datagrams)
        });
        match relayed {
            Ok(()) => self.enqueue(tunnel, start, self.datagrams.len(), ecn),
            // Its container makes the longest one too long.
            Err(_) => {
                self.datagrams.truncate(start);
                self.counts.invalid += 1;
            }
        }
    }

    // Adds a send for the message in `datagrams`. Joins it to the one before, if
    // `UDP_SEGMENT` can send them together: all of one size, but for a shorter
    // last one.
    fn enqueue(&mut self, tunnel: &Tunnel, start: usize, end: usize, ecn: u8) {
        let length = end - start;
        let (endpoint, to, class) = (tunnel.endpoint, tunnel.to, tunnel.class | ecn);
        if let Some(last) = self.messages.last_mut() {
            let segment = match last.count {
                1 => last.length,
                _ => last.segment.into(),
            };
            if (last.endpoint, last.to, last.class) == (endpoint, to, class)
                && last.start + last.length == start
                && last.length == segment * last.count
                && length <= segment
                && last.length + length <= DATAGRAM
                && last.count < SEGMENTS
            {
                last.segment = segment as u16;
                last.length += length;
                last.count += 1;
                return;
            }
        }
        self.messages.push(Message {
            room: None,
            start,
            length,
            segment: 0,
            count: 1,
            class,
            endpoint,
            to,
        });
    }

    fn write(&mut self, tun: u32, packet: &[u8], ways: &impl Ways) {
        let Some(device) = ways.device(tun) else {
            self.counts.lost += 1;
            return;
        };
        let mut write = written(&mut self.counts);
        match device.vnet {
            true => (self.coalescer).push(device.queue, packet, device.uso, &mut write),
            false => write(device.queue, packet, 1),
        }
    }

    // Whether the limits of the rule let a packet pass.
    fn passes(&mut self, rule: &Rule, octets: usize) -> bool {
        let passes = rule.passes(octets, &mut self.now);
        self.counts.limited += u64::from(!passes);
        passes
    }

    // As `passes`, and counts the packet if it passes.
    fn admit(&mut self, rule: &Rule, octets: usize) -> bool {
        let passes = self.passes(rule, octets);
        if passes {
            self.count(rule, octets);
        }
        passes
    }

    fn count(&mut self, rule: &Rule, octets: usize) {
        let Some((_, counter)) = &rule.counter else {
            return;
        };
        let one = Volume {
            packets: 1,
            octets: octets as u64,
        };
        match &mut self.counted {
            Some((known, volume)) if Arc::ptr_eq(known, counter) => {
                volume.packets += one.packets;
                volume.octets += one.octets;
            }
            counted => {
                if let Some((known, volume)) = counted.replace((counter.clone(), one)) {
                    known.add(volume);
                }
            }
        }
    }

    // Sends what waits, and counts it. Returns the number of packets that were
    // lost.
    pub(super) fn finish(
        &mut self,
        ways: &impl Ways,
        buffers: &mut SendBuffers,
        waits: &mut Waits,
        counters: &Counters,
    ) -> u64 {
        self.coalescer.flush(&mut written(&mut self.counts));
        // One endpoint after the other. The packets of a tunnel keep their order.
        if !self.messages.is_sorted_by_key(|message| message.endpoint) {
            self.messages.sort_by_key(|message| message.endpoint);
        }
        for messages in (self.messages).chunk_by(|one, next| one.endpoint == next.endpoint) {
            let (sent, unsent) = match ways.socket(messages[0].endpoint) {
                Some(socket) => {
                    let socket = socket.as_raw_fd();
                    send(socket, &[], &self.datagrams, messages, buffers, waits)
                }
                None => (0, messages.iter().map(|message| message.count).sum()),
            };
            self.counts.forwarded += sent as u64;
            self.counts.lost += unsent as u64;
        }
        self.messages.clear();
        self.datagrams.clear();
        if let Some((counter, volume)) = self.counted.take() {
            counter.add(volume);
        }
        self.now = None;
        self.coalescer.joined = 0;
        let counts = std::mem::take(&mut self.counts);
        let c = &counters.forwarding;
        add(&c.forwarded, counts.forwarded);
        add(&c.held, counts.held);
        add(&c.discarded, counts.discarded);
        add(&c.limited, counts.limited);
        add(&c.wrong_address, counts.wrong_address);
        add(&c.unknown_address, counts.unknown_address);
        add(&c.congested, counts.congested);
        add(&c.invalid, counts.invalid);
        add(&c.lost, counts.lost);
        counts.lost
    }
}

// Writes `count` packets to a queue, joined or alone.
fn written(counts: &mut Counts) -> impl FnMut(RawFd, &[u8], u64) + '_ {
    |queue, packet, count| {
        // SAFETY: a packet to a TUN's queue.
        let written = unsafe { libc::write(queue, packet.as_ptr().cast(), packet.len()) };
        match written >= 0 {
            true => counts.forwarded += count,
            false => counts.lost += count,
        }
    }
}

// Whether the extension headers that a node has to understand are known. For a
// tunnel, this node is none of the two ends (TS 29.281 §5.2.1).
fn understood(message: &[u8], tunnel: bool) -> bool {
    Packet::decode(message).is_ok_and(|message| match tunnel {
        true => !crate::path::not_understood_by_a_relay(&message),
        false => !crate::path::not_understood(&message),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::SocketAddr;
    use std::os::unix::net::UnixDatagram;

    use super::*;
    use crate::data_path::io;
    use crate::data_path::sessions::{From, Names, Session, Sessions};
    use crate::forwarding::cases::{Arrives, Case, Leaves, N6, TAP, TEID, Why, cases, n3, n9, s5};
    use crate::forwarding::{Action, Forwarding};

    // Two endpoints, a TUN and a TAP. The number of a device is its index and 1.
    // Its packets go from the one socket to the other.
    struct Network {
        devices: [(UnixDatagram, UnixDatagram); 2],
        events: RefCell<Vec<Event>>,
    }

    impl Network {
        fn new() -> Self {
            let device = || {
                let (queue, linux) = UnixDatagram::pair().unwrap();
                linux.set_nonblocking(true).unwrap();
                (queue, linux)
            };
            Self {
                devices: [device(), device()],
                events: RefCell::default(),
            }
        }
    }

    impl Names for Network {
        fn endpoint(&self, local: SocketAddr) -> io::Result<(usize, bool)> {
            let known = [n3(), n9(), "127.0.0.1:2152".parse().unwrap()];
            let at = known.iter().position(|address| *address == local);
            Ok((at.ok_or(io::ErrorKind::NotFound)?, false))
        }

        fn device(&self, index: u32) -> io::Result<(u32, bool)> {
            match index {
                N6 => Ok((N6 + 1, false)),
                TAP => Ok((TAP + 1, true)),
                _ => Err(io::ErrorKind::NotFound.into()),
            }
        }
    }

    impl Ways for Network {
        fn socket(&self, _: usize) -> Option<Arc<OwnedFd>> {
            None
        }

        fn device(&self, tun: u32) -> Option<Device> {
            let (queue, _) = &self.devices[usize::from(tun == TAP + 1)];
            Some(Device {
                queue: queue.as_raw_fd(),
                vnet: false,
                uso: false,
            })
        }

        fn tell(&self, event: Event) -> bool {
            self.events.borrow_mut().push(event);
            true
        }

        fn hosts(&self) -> impl Iterator<Item = Prefix> {
            [n3(), n9(), s5()]
                .map(|address| Prefix::host(address.ip()))
                .into_iter()
        }
    }

    // What the forwarder does with a packet, and the session's counters.
    fn carried(network: &Network, case: &Case) -> (Vec<Leaves>, crate::forwarding::Usage) {
        let mut forwarder = Forwarder::default();
        let session = arrive(network, &mut forwarder, &case.forwarding, &case.arrives);
        let (session, endpoint) = session;
        let mut leaves = left(network, &mut forwarder);
        leaves.extend(endpoint.then_some(Leaves::Endpoint));
        (leaves, session.usage())
    }

    // Gives a packet to the forwarder. Returns whether the endpoint has to answer it.
    fn arrive(
        network: &Network,
        forwarder: &mut Forwarder,
        forwarding: &Forwarding,
        arrives: &Arrives,
    ) -> (Session, bool) {
        forwarding.validate().unwrap();
        let (session, sources) = Session::new(7, forwarding, None, network).unwrap();
        let mut sessions = Sessions::default();
        sessions.insert(&session, sources);
        let mut endpoint = false;
        match arrives {
            Arrives::Tunnel(datagram, ecn) => {
                let source = sessions.tunnel(0, TEID).unwrap();
                endpoint = !forwarder.g_pdu(source, &mut datagram.clone(), *ecn, network);
            }
            Arrives::Network(device, packet) => {
                let (tun, frames) = Names::device(network, *device).unwrap();
                let source = sessions
                    .network(tun)
                    .and_then(|n| n.source_of(packet, frames));
                let vnet = offload::Vnet::read(&[0; offload::VNET]);
                forwarder.packet(source.map(|source| &**source), vnet, packet, network);
            }
        }
        (session, endpoint)
    }

    fn left(network: &Network, forwarder: &mut Forwarder) -> Vec<Leaves> {
        let mut leaves = Vec::new();
        for message in &forwarder.messages {
            let octets = &forwarder.datagrams[message.start..][..message.length];
            let size = match message.count {
                1 => message.length,
                _ => message.segment.into(),
            };
            leaves.extend(octets.chunks(size).map(|datagram| Leaves::Tunnel {
                from: [n3(), n9()][message.endpoint],
                to: message.to,
                class: message.class,
                datagram: datagram.to_vec(),
            }));
        }
        let counts = &forwarder.counts;
        for (count, why) in [
            (counts.discarded, Why::Discarded),
            (counts.wrong_address, Why::WrongAddress),
            (counts.unknown_address, Why::UnknownAddress),
            (counts.congested, Why::Congested),
            (counts.invalid, Why::Invalid),
        ] {
            leaves.extend((0..count).map(|_| Leaves::Dropped(why)));
        }
        for (device, (_, linux)) in [N6, TAP].into_iter().zip(&network.devices) {
            let mut packet = [0; 2048];
            while let Ok(length) = linux.recv(&mut packet) {
                leaves.push(Leaves::Network(device, packet[..length].to_vec()));
            }
        }
        for event in network.events.take() {
            let Event::Packet(packet) = event else {
                panic!("{event:?}");
            };
            assert_eq!(packet.session(), 7);
            leaves.push(Leaves::Program(packet.counter(), packet.payload().to_vec()));
        }
        if let Some((counter, volume)) = forwarder.counted.take() {
            counter.add(volume);
        }
        leaves
    }

    #[test]
    fn each_packet_of_a_session_goes_where_its_rules_say() {
        let network = Network::new();
        for case in cases() {
            let (leaves, _) = carried(&network, &case);
            assert_eq!(leaves, case.leaves, "{}: {:02x?}", case.name, case.arrives);
        }
    }

    // The program can hold any packet, and then send it with the action that it
    // would have had.
    #[test]
    fn a_held_packet_leaves_as_the_others() {
        let network = Network::new();
        let mut sent = 0;
        for case in cases() {
            let marker =
                matches!(&case.arrives, Arrives::Tunnel(datagram, _) if datagram[1] == 0xfe);
            let leaves = match &case.leaves[..] {
                _ if marker => continue,
                [Leaves::Tunnel { .. } | Leaves::Network(..)] => case.leaves,
                // Too late for an answer.
                [Leaves::Endpoint] => vec![Leaves::Dropped(Why::Invalid)],
                _ => continue,
            };
            let mut hold = case.forwarding.clone();
            for (_, rules) in &mut hold.sources {
                *rules = Action::program().into();
            }
            let mut forwarder = Forwarder::default();
            arrive(&network, &mut forwarder, &hold, &case.arrives);
            let Some(Event::Packet(packet)) = network.events.borrow_mut().pop() else {
                // A relay has to understand it too.
                assert_eq!(leaves, [Leaves::Dropped(Why::Invalid)], "{}", case.name);
                continue;
            };
            let (_, sources) = Session::new(7, &case.forwarding, None, &network).unwrap();
            let from_tunnel = matches!(case.arrives, Arrives::Tunnel(..));
            let (_, source) = (sources.iter())
                .find(|(from, _)| matches!(from, From::Tunnel(..)) == from_tunnel)
                .unwrap();
            forwarder.held(
                source.rule(packet.payload(), packet.qfi()),
                &packet,
                &network,
            );
            assert_eq!(left(&network, &mut forwarder), leaves, "{}", case.name);
            sent += 1;
        }
        assert!(sent > 20, "{sent}");
    }

    // Datagrams with changed octets, cut or extended. Each has one outcome, and what
    // leaves in a tunnel is a valid message for it.
    #[test]
    fn any_datagram_has_one_outcome() {
        let network = Network::new();
        let mut numbers = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |most: usize| {
            numbers ^= numbers << 13;
            numbers ^= numbers >> 7;
            numbers ^= numbers << 17;
            (numbers % most as u64) as usize
        };
        let mut seen = std::collections::BTreeSet::new();
        for mut case in cases() {
            for _ in 0..500 {
                let arrives = case.arrives.clone();
                let (Arrives::Tunnel(octets, _) | Arrives::Network(_, octets), start) =
                    match &mut case.arrives {
                        // The type and the TEID led it here.
                        arrives @ Arrives::Tunnel(..) => (arrives, 8),
                        arrives => (arrives, 0),
                    };
                for _ in 0..below(4) {
                    let at = below(octets.len());
                    if !(4..start).contains(&at) && (at != 1 || start == 0) {
                        octets[at] = [0, 1, 0x34, 0x45, 0x85, 0xff, below(256) as u8][below(7)];
                    }
                }
                match below(6) {
                    0 => octets.truncate(start.max(below(octets.len() + 1))),
                    1 => octets.resize(octets.len() + below(40), 0),
                    _ => {}
                }
                let marker = start == 8 && octets[1] == 0xfe;
                let empty = octets.is_empty();
                let (leaves, _) = carried(&network, &case);
                if !marker && !empty {
                    assert_eq!(leaves.len(), 1, "{}: {:02x?}", case.name, case.arrives);
                }
                for left in leaves {
                    seen.insert(match &left {
                        Leaves::Tunnel { datagram, .. } => {
                            let message = Packet::decode(datagram).unwrap();
                            assert!(!crate::path::not_understood_by_a_relay(&message));
                            "tunnel"
                        }
                        Leaves::Network(..) => "network",
                        Leaves::Program(..) => "program",
                        Leaves::Endpoint => "endpoint",
                        Leaves::Dropped(Why::Invalid) => "invalid",
                        Leaves::Dropped(_) => "dropped",
                    });
                }
                case.arrives = arrives;
            }
        }
        assert_eq!(seen.len(), 6, "{seen:?}");
    }

    // The packets of one flow go to a peer in one send, each in a G-PDU of its
    // own. The last can be shorter.
    #[test]
    fn packets_that_linux_joined_leave_in_one_send() {
        use std::net::SocketAddrV4;

        let network = Network::new();
        let gnb = crate::RemoteTunnel::new("198.51.100.9:2152".parse().unwrap(), 0x2001);
        let forwarding =
            Forwarding::new().from_tunnel(n3(), TEID, Action::tunnel(n9(), gnb).qfi(9).counter(1));
        let (session, sources) = Session::new(7, &forwarding, None, &network).unwrap();
        let source = &sources[0].1;
        let mut forwarder = Forwarder::default();
        let (server, ue) = ("203.0.113.1:1", "10.0.0.1:2");
        let (server, ue): (SocketAddrV4, SocketAddrV4) =
            (server.parse().unwrap(), ue.parse().unwrap());
        let mut inner = 0;
        for length in [1000, 1000, 400, 1000, 1200] {
            let packet = crate::ip::udp(server, ue, &vec![7; length]).unwrap();
            inner += packet.len();
            let mut datagram = Packet::g_pdu(TEID, packet).encode().unwrap();
            assert!(forwarder.g_pdu(source, &mut datagram, 0, &network));
        }
        // The third is shorter, and the fifth is longer.
        let sends: Vec<_> = (forwarder.messages.iter())
            .map(|message| (message.count, usize::from(message.segment), message.length))
            .collect();
        assert_eq!(
            sends,
            [(3, 1044, 2 * 1044 + 444), (1, 0, 1044), (1, 0, 1244)]
        );

        let (counters, mut waits) = (Counters::default(), Waits::default());
        let lost = forwarder.finish(&network, &mut SendBuffers::default(), &mut waits, &counters);
        assert_eq!(lost, 5);
        let volume = session.usage().counter(1);
        assert_eq!((volume.packets, volume.octets), (5, inner as u64));
        assert!(forwarder.messages.is_empty() && forwarder.datagrams.is_empty());
    }
}
