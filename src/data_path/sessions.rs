//! The sessions of a [`Forwarding`], as the threads look them up and apply their
//! rules.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::numbers::Numbers;
use super::{HEADER, fast_path, io};
use crate::filter::{PacketFilter, Read};
use crate::forwarding::{
    Action, Container, Forwarding, HeldPacket, Origin, Usage, Volume, Way, invalid, oriented,
};
use crate::{ExtensionHeader, Packet, PduSessionContainer, RemoteTunnel};

// Where the packets of a source come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Ingress {
    // The number of an endpoint, and a TEID.
    Tunnel(usize, u32),
    // The number of a TUN, and a network behind it.
    Network(u32, Prefix),
}

// For the message of a conflict.
impl std::fmt::Display for Ingress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tunnel(_, teid) => write!(f, "TEID {teid:#010x}"),
            Self::Network(_, Prefix::FRAMES) => f.write_str("the TAP"),
            Self::Network(_, Prefix(kind, network)) => {
                let address = match kind >> 8 {
                    4 => IpAddr::V4((*network as u32).into()),
                    _ => IpAddr::V6((*network).into()),
                };
                write!(f, "{address}/{}", kind & 0xff)
            }
        }
    }
}

// The sources of all sessions.
#[derive(Default)]
pub(super) struct Sessions {
    tunnels: Numbers<(usize, u32), Arc<Source>>,
    // By the number of the TUN.
    networks: Numbers<u32, Network>,
    // The sessions that send to a peer's F-TEID, for Error Indications.
    remotes: HashMap<(IpAddr, u32), (u64, RemoteTunnel)>,
}

// The sources of the packets that Linux sends into one device.
#[derive(Default)]
pub(super) struct Network {
    sources: Numbers<Prefix, Arc<Source>>,
    // The first members of the prefixes above, and how many have each. The
    // longest comes first.
    kinds: Vec<(u32, usize)>,
}

// The version and the length of a network in one number, and its address. A TAP
// has the one `Prefix::FRAMES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Prefix(u32, u128);

impl Prefix {
    const FRAMES: Self = Self(0, 0);

    fn new(address: IpAddr, length: u8) -> Self {
        let (version, address, bits) = match address {
            IpAddr::V4(address) => (4, u128::from(address.to_bits()), 32),
            IpAddr::V6(address) => (6, address.to_bits(), 128),
        };
        Self(version << 8 | u32::from(length), 0).of(address, bits)
    }

    // One address alone.
    pub(super) fn host(address: IpAddr) -> Self {
        let address = address.to_canonical();
        Self::new(address, if address.is_ipv4() { 32 } else { 128 })
    }

    // The network of the same length that has `address`, which has `bits` bits.
    fn of(self, address: u128, bits: u32) -> Self {
        let host = bits - (self.0 & 0xff).min(bits);
        let network = address.checked_shr(host).unwrap_or(0);
        Self(self.0, network.checked_shl(host).unwrap_or(0))
    }
}

// The version of a packet, and its source or destination.
fn address_of(packet: &[u8], source: bool) -> Option<(u32, u128, u32)> {
    match packet.first()? >> 4 {
        4 => {
            let ip = packet.first_chunk::<20>()?;
            let at = if source { 12 } else { 16 };
            let address = [ip[at], ip[at + 1], ip[at + 2], ip[at + 3]];
            Some((4, u32::from_be_bytes(address).into(), 32))
        }
        6 => {
            let ip = packet.first_chunk::<40>()?;
            let address = if source { &ip[8..24] } else { &ip[24..40] };
            Some((6, u128::from_be_bytes(address.try_into().ok()?), 128))
        }
        _ => None,
    }
}

fn within((version, address, bits): (u32, u128, u32), prefix: Prefix) -> bool {
    prefix.0 >> 8 == version && prefix.of(address, bits) == prefix
}

impl Network {
    fn insert(&mut self, prefix: Prefix, source: Arc<Source>) {
        if self.sources.insert(prefix, source).is_some() {
            return;
        }
        match self.kinds.iter_mut().find(|(kind, _)| *kind == prefix.0) {
            Some((_, count)) => *count += 1,
            None => {
                self.kinds.push((prefix.0, 1));
                self.kinds.sort_by(|one, other| other.cmp(one));
            }
        }
    }

    fn remove(&mut self, prefix: Prefix) {
        if self.sources.remove(&prefix).is_none() {
            return;
        }
        if let Some((_, count)) = self.kinds.iter_mut().find(|(kind, _)| *kind == prefix.0) {
            *count -= 1;
        }
        self.kinds.retain(|(_, count)| *count > 0);
    }

    // The source of an IP packet, or of a frame.
    pub(super) fn source_of(&self, packet: &[u8], frames: bool) -> Option<&Arc<Source>> {
        if frames {
            return self.sources.get(&Prefix::FRAMES);
        }
        let (version, address, bits) = address_of(packet, false)?;
        (self.kinds.iter())
            .filter(|(kind, _)| kind >> 8 == version)
            .find_map(|(kind, _)| self.sources.get(&Prefix(*kind, 0).of(address, bits)))
    }
}

impl Sessions {
    // `false` in a program that only has TUNs of a base station.
    pub(super) fn has_tunnels(&self) -> bool {
        !self.tunnels.is_empty()
    }

    pub(super) fn tunnel(&self, endpoint: usize, teid: u32) -> Option<&Arc<Source>> {
        self.tunnels.get(&(endpoint, teid))
    }

    pub(super) fn network(&self, tun: u32) -> Option<&Network> {
        self.networks.get(&tun)
    }

    pub(super) fn sending_to(&self, peer: IpAddr, teid: u32) -> Option<(u64, RemoteTunnel)> {
        self.remotes.get(&(peer, teid)).copied()
    }

    // The session that has the source, if there is one.
    pub(super) fn owner(&self, from: &Ingress) -> Option<u64> {
        match from {
            Ingress::Tunnel(endpoint, teid) => self.tunnel(*endpoint, *teid),
            Ingress::Network(tun, prefix) => {
                (self.networks.get(tun)).and_then(|n| n.sources.get(prefix))
            }
        }
        .map(|source| source.session)
    }

    pub(super) fn insert(&mut self, session: &Session, sources: Sources) {
        for (from, source) in sources {
            match from {
                Ingress::Tunnel(endpoint, teid) => {
                    self.tunnels.insert((endpoint, teid), source);
                }
                Ingress::Network(tun, prefix) => {
                    self.networks.entry(tun).or_default().insert(prefix, source);
                }
            }
        }
        for remote in &session.remotes {
            let key = (remote.address.ip().to_canonical(), remote.teid);
            self.remotes.insert(key, (session.number, *remote));
        }
    }

    pub(super) fn remove(&mut self, session: &Session) {
        for from in &session.sources {
            // What a stopped endpoint or a removed TUN had can be another
            // session's now.
            if self.owner(from) != Some(session.number) {
                continue;
            }
            match from {
                Ingress::Tunnel(endpoint, teid) => {
                    self.tunnels.remove(&(*endpoint, *teid));
                }
                Ingress::Network(tun, prefix) => {
                    if let Some(network) = self.networks.get_mut(tun) {
                        network.remove(*prefix);
                        if network.sources.is_empty() {
                            self.networks.remove(tun);
                        }
                    }
                }
            }
        }
        for remote in &session.remotes {
            let key = (remote.address.ip().to_canonical(), remote.teid);
            if self
                .remotes
                .get(&key)
                .is_some_and(|(number, _)| *number == session.number)
            {
                self.remotes.remove(&key);
            }
        }
    }

    // Removes the sources of an endpoint that stops, and those that send with it:
    // another endpoint can take its number.
    pub(super) fn leave(&mut self, endpoint: usize) {
        self.tunnels
            .retain(|(of, _), source| *of != endpoint && !source.sends_with(endpoint));
        for network in self.networks.values_mut() {
            let gone: Vec<Prefix> = (network.sources.iter())
                .filter(|(_, source)| source.sends_with(endpoint))
                .map(|(prefix, _)| *prefix)
                .collect();
            for prefix in gone {
                network.remove(prefix);
            }
        }
    }

    pub(super) fn remove_tun(&mut self, tun: u32) {
        self.networks.remove(&tun);
    }
}

// The sources of one session.
type Sources = Vec<(Ingress, Arc<Source>)>;

// What the data path keeps of a session.
pub(super) struct Session {
    number: u64,
    sources: Vec<Ingress>,
    remotes: Vec<RemoteTunnel>,
    // All that the session has had.
    counters: BTreeMap<u16, Arc<Counter>>,
    limits: BTreeMap<u16, Arc<Limit>>,
    // Whether its tunnels carry Ethernet frames.
    frames: bool,
    // The devices of the session, with the UE's addresses behind each.
    addresses: Vec<(u32, Option<Arc<[Prefix]>>)>,
}

#[derive(Default)]
pub(super) struct Counter {
    packets: AtomicU64,
    octets: AtomicU64,
    // What the eBPF programs count.
    programs: Option<fast_path::Counter>,
}

impl Counter {
    pub(super) fn with(programs: Option<fast_path::Counter>) -> Self {
        Self {
            programs,
            ..Self::default()
        }
    }

    fn volume(&self) -> Volume {
        let programs = self.programs.as_ref().map(fast_path::Counter::volume);
        let programs = programs.unwrap_or_default();
        Volume {
            packets: self.packets.load(Ordering::Relaxed) + programs.packets,
            octets: self.octets.load(Ordering::Relaxed) + programs.octets,
        }
    }

    pub(super) fn add(&self, volume: Volume) {
        self.packets.fetch_add(volume.packets, Ordering::Relaxed);
        self.octets.fetch_add(volume.octets, Ordering::Relaxed);
    }
}

// A virtual schedule: `next` is when the packets so far have been sent at the
// rate of the limit. A packet passes while this is at most `burst` ahead. Times
// are of `CLOCK_MONOTONIC`, in nanoseconds.
#[derive(Default)]
pub(super) struct Limit {
    // The time of an octet, in parts of 1 / 65,536.
    octet: AtomicU64,
    burst: AtomicU64,
    next: AtomicU64,
}

impl Limit {
    fn set(&self, bits_per_second: u64, now: u64) {
        let octet = (8_000_000_000 << 16) / bits_per_second;
        self.octet.store(octet, Ordering::Relaxed);
        let least = (15_000 * u128::from(octet)) >> 16;
        let burst = least.max(100_000_000) as u64;
        self.burst.store(burst, Ordering::Relaxed);
        // What passed at a lower rate does not hold up the packets of this one.
        self.next.fetch_min(now + burst, Ordering::Relaxed);
    }

    fn time_of(&self, octets: usize) -> u64 {
        (octets as u64).wrapping_mul(self.octet.load(Ordering::Relaxed)) >> 16
    }

    fn passes(&self, octets: usize, now: u64) -> bool {
        let time = self.time_of(octets);
        let before = self.next.fetch_add(time, Ordering::Relaxed);
        if before > now + self.burst.load(Ordering::Relaxed) {
            self.next.fetch_sub(time, Ordering::Relaxed);
            return false;
        }
        if before < now {
            // Idle time earns nothing. Another thread that added in between keeps
            // what it added.
            let (seen, new) = (before + time, now + time);
            let _ = (self.next).compare_exchange(seen, new, Ordering::Relaxed, Ordering::Relaxed);
        }
        true
    }

    fn give_back(&self, octets: usize) {
        self.next.fetch_sub(self.time_of(octets), Ordering::Relaxed);
    }
}

// The packets of a session that come from one place.
#[derive(Debug)]
pub(super) struct Source {
    pub(super) session: u64,
    // Whether the filters read Ethernet frames.
    pub(super) frames: bool,
    // Each filter names the source of the packet as its local end.
    rules: Vec<(PacketFilter, Rule)>,
    otherwise: Rule,
}

impl Source {
    pub(super) fn new(
        session: u64,
        rules: Vec<(PacketFilter, Rule)>,
        otherwise: Rule,
        frames: bool,
    ) -> Self {
        Self {
            session,
            frames,
            rules,
            otherwise,
        }
    }

    pub(super) fn rule(&self, packet: &[u8], qfi: Option<u8>) -> &Rule {
        // Most sources have no filter.
        if self.rules.is_empty() {
            return &self.otherwise;
        }
        let read = Read::new(packet, self.frames, qfi);
        (self.rules.iter())
            .find(|(filter, _)| read.matches(filter))
            .map_or(&self.otherwise, |(_, rule)| rule)
    }

    // For the program: a G-PDU whose packet is at `start`, or a packet of a device.
    pub(super) fn held(
        &self,
        rule: &Rule,
        octets: &[u8],
        start: usize,
        qfi: Option<u8>,
        ecn: u8,
    ) -> HeldPacket {
        HeldPacket {
            session: self.session,
            counter: rule.counter.as_ref().map(|(number, _)| *number),
            octets: octets.to_vec(),
            start,
            frame: self.frames,
            qfi,
            ecn,
        }
    }

    fn actions(&self) -> impl Iterator<Item = &Rule> {
        (self.rules.iter().map(|(_, rule)| rule)).chain([&self.otherwise])
    }

    // The tunnels of an End Marker, each once: those that the G-PDUs of its QoS flow
    // can take (TS 29.244 §5.17.3), or all if it has no QFI.
    pub(super) fn tunnels(&self, qfi: Option<u8>) -> Vec<&Tunnel> {
        let mut rules = Vec::new();
        let mut all = false;
        for (filter, rule) in &self.rules {
            let some;
            (some, all) = qfi.map_or((true, false), |qfi| filter.of_flow(qfi));
            rules.extend(some.then_some(rule));
            if all {
                break;
            }
        }
        rules.extend((!all).then_some(&self.otherwise));
        let mut tunnels: Vec<&Tunnel> = Vec::new();
        for rule in rules {
            if let To::Tunnel(tunnel) = &rule.to
                && !(tunnels.iter())
                    .any(|known| (known.endpoint, known.remote) == (tunnel.endpoint, tunnel.remote))
            {
                tunnels.push(tunnel);
            }
        }
        tunnels
    }

    fn sends_with(&self, endpoint: usize) -> bool {
        self.actions()
            .any(|rule| matches!(&rule.to, To::Tunnel(tunnel) if tunnel.endpoint == endpoint))
    }
}

// An action, with what it refers to.
#[derive(Clone, Debug)]
pub(super) struct Rule {
    pub(super) to: To,
    pub(super) counter: Option<(u16, Arc<Counter>)>,
    limits: [Option<Arc<Limit>>; 2],
}

#[derive(Clone, Debug)]
pub(super) enum To {
    Discard,
    Program,
    // The number of a TUN, and the addresses that the packet may come from. `None`
    // for a TAP.
    Network(u32, Option<Arc<[Prefix]>>),
    Tunnel(Tunnel),
}

impl Rule {
    // Whether the limits let a packet pass.
    pub(super) fn passes(&self, octets: usize, now: &mut Option<u64>) -> bool {
        let [Some(first), second] = &self.limits else {
            return true;
        };
        let now = *now.get_or_insert_with(monotonic);
        if !first.passes(octets, now) {
            return false;
        }
        if second
            .as_ref()
            .is_none_or(|second| second.passes(octets, now))
        {
            return true;
        }
        first.give_back(octets);
        false
    }
}

fn monotonic() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a clock, and room for its time.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now) };
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

// Whether a UE with these addresses can send the packet to the network. Linux gives a
// packet for one of the `hosts` to an endpoint, where it would be in the tunnel of any
// session.
pub(super) fn may_send(
    addresses: &[Prefix],
    mut hosts: impl Iterator<Item = Prefix>,
    packet: &[u8],
) -> bool {
    let (Some(source), Some(to)) = (address_of(packet, true), address_of(packet, false)) else {
        return false;
    };
    let to = Prefix(to.0 << 8 | to.2, to.1);
    addresses.iter().any(|prefix| within(source, *prefix)) && hosts.all(|host| host != to)
}

// The way out through a tunnel.
#[derive(Clone, Debug)]
pub(super) struct Tunnel {
    // Whose socket sends.
    pub(super) endpoint: usize,
    pub(super) to: SocketAddr,
    remote: RemoteTunnel,
    container: Container,
    // The outer Traffic Class, without ECN.
    pub(super) class: u8,
}

const PSC: u8 = crate::extension::PDU_SESSION_CONTAINER;

impl Tunnel {
    // The header of a G-PDU for a packet of `length` octets. `arrived` is the
    // PDU Session Container of one word that it came with.
    pub(super) fn header(&self, arrived: Option<[u8; 4]>, length: usize) -> ([u8; HEADER], usize) {
        let container = match (self.container, arrived) {
            (Container::Remove, _) | (Container::Keep, None) => None,
            (Container::Keep, arrived) => arrived,
            (Container::Set { qfi, rqi }, Some([one, kind, octet, next])) => {
                // An uplink container has another field in the place of the RQI.
                let rqi = rqi && kind >> 4 == crate::psc::DOWNLINK;
                Some([one, kind, octet & 0xc0 | u8::from(rqi) << 6 | qfi, next])
            }
            (Container::Set { qfi, rqi }, None) => Some([1, 0, u8::from(rqi) << 6 | qfi, 0]),
        };
        let mut header = [0; HEADER];
        let size = if container.is_some() { 16 } else { 8 };
        header[0] = if container.is_some() { 0x34 } else { 0x30 };
        header[1] = 0xff;
        header[2..4].copy_from_slice(&((size - 8 + length) as u16).to_be_bytes());
        header[4..8].copy_from_slice(&self.remote.teid.to_be_bytes());
        if let Some(container) = container {
            header[11] = PSC;
            header[12..].copy_from_slice(&container);
        }
        (header, size)
    }

    // Changes a message of any form for this tunnel. Its other extension headers
    // and its sequence number stay (TS 29.281 §4.3.1 and §5.2.1).
    pub(super) fn relay(&self, message: &mut Packet<'_>) {
        message.teid = self.remote.teid;
        message.extension_headers.retain_for_relay();
        let container = match self.container {
            Container::Keep => return,
            Container::Remove => None,
            Container::Set { qfi, rqi } => Some((qfi, rqi)),
        };
        let headers = message.extension_headers.to_mut();
        let Some((new, reflective)) = container else {
            headers.retain(|header| !matches!(header, ExtensionHeader::PduSessionContainer(_)));
            return;
        };
        // Both containers have the same QFI (TS 29.281 §5.2.1, TS 38.415 §6.5.2.1).
        for header in headers.iter_mut() {
            if let ExtensionHeader::PduSetInformationContainer { content, .. } = header
                && let [0..0x10, octet, ..] = &mut content[..]
            {
                *octet = new << 2 | *octet & 0b11;
            }
        }
        let arrived = headers.iter_mut().find_map(|header| match header {
            ExtensionHeader::PduSessionContainer(container) => Some(container),
            _ => None,
        });
        match arrived {
            Some(PduSessionContainer::Downlink(information)) => {
                information.qfi = new;
                information.rqi |= reflective;
            }
            Some(PduSessionContainer::Uplink(information)) => information.qfi = new,
            other => {
                let mut information = crate::DownlinkPduSessionInformation::new(new);
                information.rqi = reflective;
                let information = PduSessionContainer::Downlink(information);
                match other {
                    Some(container) => *container = information,
                    // The first one (TS 29.281 §5.2.2.7).
                    None => headers.insert(0, ExtensionHeader::PduSessionContainer(information)),
                }
            }
        }
    }
}

// Looks up what a [`Forwarding`] names.
pub(super) trait Names {
    // The number of the endpoint at an address, and whether its socket is of IPv6.
    fn endpoint(&self, local: SocketAddr) -> io::Result<(usize, bool)>;
    // The number of a device, and whether it is a TAP.
    fn device(&self, index: u32) -> io::Result<(u32, bool)>;
    // For a number that the session has not had yet.
    fn counter(&self) -> Counter {
        Counter::default()
    }
}

impl Session {
    // The session after a change. `forwarding` is valid. The counters and limits
    // of `former` go on.
    pub(super) fn new(
        number: u64,
        forwarding: &Forwarding,
        former: Option<&Self>,
        names: &impl Names,
    ) -> io::Result<(Self, Sources)> {
        let mut session = Self {
            number,
            sources: Vec::new(),
            remotes: Vec::new(),
            counters: former
                .map(|former| former.counters.clone())
                .unwrap_or_default(),
            limits: BTreeMap::new(),
            frames: forwarding.ethernet,
            addresses: Vec::new(),
        };
        for (limit, _) in &forwarding.limits {
            let former = former.and_then(|former| former.limits.get(limit).cloned());
            session.limits.insert(*limit, former.unwrap_or_default());
        }
        let mut kinds = Vec::new();
        for (origin, _) in &forwarding.sources {
            let Origin::Network { device, addresses } = origin else {
                continue;
            };
            let (tun, frames) = names.device(*device)?;
            kinds.push(frames);
            if frames != addresses.is_empty() {
                return Err(invalid(match frames {
                    true => "invalid session: a TAP takes no addresses",
                    false => "invalid session: a TUN needs the addresses of the UE",
                }));
            }
            let addresses: Vec<Prefix> = (addresses.iter())
                .map(|(address, length)| Prefix::new(*address, *length))
                .collect();
            match session
                .addresses
                .iter_mut()
                .find(|(known, _)| *known == tun)
            {
                Some((_, Some(known))) => *known = known.iter().copied().chain(addresses).collect(),
                Some(_) => {}
                None => (session.addresses).push((tun, (!frames).then(|| addresses.into()))),
            }
        }
        session.frames |= kinds.contains(&true);
        let frames = session.frames;
        if frames && kinds.contains(&false) {
            return Err(invalid("invalid session: a TUN carries no Ethernet frames"));
        }
        let filters = (forwarding.sources.iter()).flat_map(|(_, rules)| rules.entries());
        if !frames
            && filters
                .map(|(filter, _)| filter)
                .any(PacketFilter::reads_frames)
        {
            return Err(invalid(
                "invalid session: a filter for Ethernet frames needs a TAP or `ethernet`",
            ));
        }
        let mut sources = Vec::new();
        for (origin, rules) in &forwarding.sources {
            let filters = oriented(origin, rules);
            let otherwise = rules.unmatched().copied().unwrap_or(Action::discard());
            let rules = (filters.into_iter())
                .map(|(filter, action)| Ok((filter, session.rule(&action, names)?)))
                .collect::<io::Result<_>>()?;
            let otherwise = session.rule(&otherwise, names)?;
            let source = Arc::new(Source::new(number, rules, otherwise, frames));
            match origin {
                Origin::Tunnel { local, teid } => {
                    let (endpoint, _) = names.endpoint(*local)?;
                    sources.push((Ingress::Tunnel(endpoint, *teid), source));
                }
                Origin::Network { device, addresses } => {
                    let (tun, frames) = names.device(*device)?;
                    let prefixes = (addresses.iter())
                        .map(|(address, length)| Prefix::new(*address, *length))
                        .chain(frames.then_some(Prefix::FRAMES));
                    let network =
                        prefixes.map(|prefix| (Ingress::Network(tun, prefix), source.clone()));
                    sources.extend(network);
                }
            }
        }
        let mut seen = HashSet::new();
        if !sources.iter().all(|(from, _)| seen.insert(*from)) {
            return Err(invalid(
                "invalid session: it has a tunnel or an address twice",
            ));
        }
        session.sources = sources.iter().map(|(from, _)| *from).collect();
        Ok((session, sources))
    }

    // Sets the rates of the limits. The former rules share them, so this waits
    // until the new ones are valid.
    pub(super) fn set_limits(&self, forwarding: &Forwarding) {
        for (number, rate) in &forwarding.limits {
            if let Some(limit) = self.limits.get(number) {
                limit.set(*rate, monotonic());
            }
        }
    }

    // An action of this session. A new counter starts at zero.
    fn rule(&mut self, action: &Action, names: &impl Names) -> io::Result<Rule> {
        action.validate()?;
        let to = match action.way {
            Way::Discard => To::Discard,
            Way::Program => To::Program,
            Way::Network { device } => {
                let (tun, _) = names.device(device)?;
                let known = self.addresses.iter().find(|(known, _)| *known == tun);
                let (_, addresses) = known.ok_or_else(|| {
                    invalid("invalid action: the session has no addresses behind the device")
                })?;
                To::Network(tun, addresses.clone())
            }
            Way::Tunnel {
                local,
                remote,
                container,
                dscp,
            } => {
                let (endpoint, ipv6) = names.endpoint(local)?;
                if !self.remotes.contains(&remote) {
                    self.remotes.push(remote);
                }
                To::Tunnel(Tunnel {
                    endpoint,
                    to: crate::path::destination(ipv6, remote.address),
                    remote,
                    container,
                    class: dscp << 2,
                })
            }
        };
        let mut limits = [None, None];
        for (limit, number) in limits.iter_mut().zip(action.limits) {
            if let Some(number) = number {
                let known = self.limits.get(&number).cloned();
                *limit = Some(known.ok_or_else(|| {
                    invalid(format!("invalid action: the session has no limit {number}"))
                })?);
            }
        }
        let counter = (action.counter).map(|number| {
            let counter = self.counters.entry(number);
            let counter = counter.or_insert_with(|| Arc::new(names.counter()));
            (number, counter.clone())
        });
        Ok(Rule {
            to,
            counter,
            limits,
        })
    }

    // For a packet that the program sends itself: this adds no source of Error
    // Indications.
    pub(super) fn rule_of_a_send(
        &mut self,
        action: &Action,
        names: &impl Names,
    ) -> io::Result<Rule> {
        let remotes = self.remotes.len();
        let rule = self.rule(action, names);
        self.remotes.truncate(remotes);
        rule
    }

    // The endpoint and the TEID of each tunnel that carries Ethernet frames.
    pub(super) fn frame_tunnels(&self) -> impl Iterator<Item = (usize, u32)> + '_ {
        (self.sources.iter()).filter_map(|from| match from {
            Ingress::Tunnel(endpoint, teid) if self.frames => Some((*endpoint, *teid)),
            _ => None,
        })
    }

    pub(super) fn usage(&self) -> Usage {
        let counters = self.counters.iter();
        Usage {
            counters: (counters.map(|(number, counter)| (*number, counter.volume()))).collect(),
        }
    }

    // The number of a counter among those of the eBPF programs.
    pub(super) fn counter_of_programs(&self, number: u16) -> Option<u32> {
        let counter = self.counters.get(&number)?;
        counter.programs.as_ref().map(fast_path::Counter::number)
    }
}

impl std::fmt::Debug for Counter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Counter")
    }
}

impl std::fmt::Debug for Limit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Limit")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::{Direction, FilterList};
    use crate::forwarding::cases::{N6, TAP, n3, n9};

    struct Known;

    impl Names for Known {
        fn endpoint(&self, local: SocketAddr) -> io::Result<(usize, bool)> {
            match local == n3() {
                true => Ok((3, false)),
                false => Err(io::ErrorKind::NotFound.into()),
            }
        }

        fn device(&self, index: u32) -> io::Result<(u32, bool)> {
            match index {
                N6 => Ok((1, false)),
                TAP => Ok((2, true)),
                _ => Err(io::ErrorKind::NotFound.into()),
            }
        }
    }

    fn network(device: u32, addresses: &[(&str, u8)]) -> (Origin, FilterList<Action>) {
        let addresses = (addresses.iter())
            .map(|(address, length)| (address.parse().unwrap(), *length))
            .collect();
        (
            Origin::Network { device, addresses },
            Action::discard().into(),
        )
    }

    fn made(forwarding: &Forwarding) -> io::Result<Session> {
        forwarding.validate()?;
        Session::new(1, forwarding, None, &Known).map(|(session, _)| session)
    }

    #[test]
    fn the_longest_prefix_wins() {
        let mut numbers = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |most: u64| {
            numbers ^= numbers << 13;
            numbers ^= numbers >> 7;
            numbers ^= numbers << 17;
            numbers % most
        };
        // Few addresses, so that the networks overlap.
        let mut address = move || -> IpAddr {
            let low = below(64) as u32;
            match below(2) {
                0 => IpAddr::V4((0x0a00_0000 | low << 26 | low).into()),
                _ => IpAddr::V6((0x2001 << 112 | u128::from(low) << 60 | u128::from(low)).into()),
            }
        };
        let source = |session| {
            let rule = Rule {
                to: To::Discard,
                counter: None,
                limits: [None, None],
            };
            Arc::new(Source::new(session, Vec::new(), rule, false))
        };
        let mut network = Network::default();
        let mut known: HashMap<Prefix, u64> = HashMap::new();
        for round in 0..600_u64 {
            let place = address();
            let most = if place.is_ipv4() { 32 } else { 128 };
            let prefix = Prefix::new(
                place,
                [0, 6, 31, 32, 64, 70, 128][round as usize % 7].min(most),
            );
            match round % 3 {
                0 => {
                    network.remove(prefix);
                    known.remove(&prefix);
                }
                _ => {
                    network.insert(prefix, source(round));
                    known.insert(prefix, round);
                }
            }
            let destination = address();
            let packet = match destination {
                IpAddr::V4(ip) => [&[0x45; 16][..], &ip.octets()].concat(),
                IpAddr::V6(ip) => [&[0x60; 24][..], &ip.octets()].concat(),
            };
            let read = address_of(&packet, false).unwrap();
            let expected = (known.iter())
                .filter(|(prefix, _)| within(read, **prefix))
                .max_by_key(|(prefix, _)| prefix.0)
                .map(|(_, session)| *session);
            let found = network
                .source_of(&packet, false)
                .map(|source| source.session);
            assert_eq!(found, expected, "round {round}: {destination}");
        }
        assert_eq!(network.sources.len(), known.len());
    }

    #[test]
    fn a_limit_passes_its_rate_and_its_burst() {
        let limit = Limit::default();
        // 100,000 octets a second: the burst is 15,000 octets.
        let second = 1_000_000_000;
        limit.set(800_000, 0);
        let mut at = 5 * second;
        let passes = |time: u64| (0..100).filter(|_| limit.passes(1_000, time)).count();
        // One more passes at the end of the burst.
        assert_eq!(passes(at), 16);
        assert_eq!(passes(at), 0);
        // Each 10 ms, one packet of 1,000 octets.
        at += second / 10;
        assert_eq!(passes(at), 10);
        // A long pause earns no more than the burst.
        at += 1000 * second;
        assert_eq!(passes(at), 16);

        // Above 1.2 Mbit/s, the burst is 100 ms: 1,250 packets here.
        let limit = Limit::default();
        limit.set(100_000_000, 0);
        let passed = (0..5_000).filter(|_| limit.passes(1_000, second)).count();
        assert_eq!(passed, 1_251);
        // A higher rate starts at once, whatever passed before.
        let limit = Limit::default();
        limit.set(8_000, 0);
        assert!(limit.passes(1_000_000, second) && !limit.passes(1, 2 * second));
        limit.set(100_000_000, 3 * second);
        let passed = (0..5_000)
            .filter(|_| limit.passes(1_000, 3 * second))
            .count();
        assert_eq!(passed, 1);
        assert!(limit.passes(1_000, 3 * second + second / 100));
        // What another limit refused does not count.
        let before = limit.next.load(Ordering::Relaxed);
        limit
            .next
            .fetch_add(limit.time_of(1_000), Ordering::Relaxed);
        limit.give_back(1_000);
        assert_eq!(limit.next.load(Ordering::Relaxed), before);
    }

    #[test]
    fn rules_that_contradict_themselves_are_refused() {
        let gnb = RemoteTunnel::new("198.51.100.9:2152".parse().unwrap(), 1);
        let way = Action::tunnel(n3(), gnb);
        let one = |action: Action| Forwarding::new().from_tunnel(n3(), 1, action);
        let of = |sources: Vec<_>| Forwarding {
            sources,
            ..Forwarding::new()
        };
        let mac = PacketFilter::new(Direction::Uplink).source_mac([2; 6]);
        let v4 = &[("10.0.0.1", 32)][..];
        let anywhere = "0.0.0.0:2152".parse().unwrap();
        let of_ipv6 = RemoteTunnel::new("[2001:db8::9]:2152".parse().unwrap(), 1);
        let invalid = [
            (Forwarding::new(), "at least one source"),
            (one(way.qfi(64)), "invalid QFI"),
            (Forwarding::new().from_tunnel(n3(), 0, way), "invalid TEID"),
            (
                Forwarding::new().from_tunnel(anywhere, 1, way),
                "invalid endpoint 0.0.0.0:2152",
            ),
            (one(Action::tunnel(anywhere, gnb)), "invalid endpoint"),
            (one(Action::tunnel(n3(), of_ipv6)), "cannot send to"),
            (one(way.dscp(64)), "invalid DSCP"),
            (one(way.rqi()), "expected a QFI before rqi"),
            (one(Action::discard().qfi(1)), "expected a tunnel"),
            (
                one(Action::program().without_container()),
                "expected a tunnel",
            ),
            (one(Action::program().dscp(1)), "expected a tunnel"),
            (one(Action::discard().limit(1)), "expected no limit"),
            (one(way.limit(1).limit(2).limit(3)), "at most two limits"),
            (one(way.limit(1)), "no limit 1"),
            (one(way).limit(1, 7), "at least 8 bit/s"),
            (one(way).limit(1, 8).limit(1, 9), "limit 1 twice"),
            (one(way).from_tunnel(n3(), 1, way), "twice"),
            (of(vec![network(N6, v4), network(N6, v4)]), "twice"),
            (of(vec![network(N6, &[("10.0.0.1", 33)])]), "at most 32"),
            (of(vec![network(N6, &[("::1", 129)])]), "at most 128"),
            (of(vec![network(N6, &[])]), "a TUN needs the addresses"),
            (of(vec![network(TAP, v4)]), "a TAP takes no addresses"),
            (
                of(vec![network(N6, v4), network(TAP, &[])]),
                "a TUN carries no Ethernet",
            ),
            (of(vec![network(N6, v4)]).ethernet(), "a TUN carries no"),
            (
                Forwarding::new().from_tunnel(n3(), 1, FilterList::new().with(mac, way)),
                "needs a TAP or `ethernet`",
            ),
        ];
        for (forwarding, what) in invalid {
            let error = made(&forwarding).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{what}");
            assert!(error.to_string().contains(what), "{what}: {error}");
        }
        for unknown in [
            Forwarding::new().from_tunnel(n9(), 1, way),
            one(Action::tunnel(n9(), gnb)),
            of(vec![network(5, v4)]),
        ] {
            let error = made(&unknown).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
        // An action for N6 needs the addresses behind it.
        let none = one(Action::network_of(N6));
        assert!(
            made(&none)
                .err()
                .unwrap()
                .to_string()
                .contains("no addresses")
        );
    }

    // The counters and the state of the limits go on after a change, and a refused
    // change alters neither.
    #[test]
    fn a_change_keeps_the_counters_and_the_limits() {
        let gnb = RemoteTunnel::new("198.51.100.9:2152".parse().unwrap(), 1);
        let way = Action::tunnel(n3(), gnb).limit(1).counter(5);
        let first = Forwarding::new().from_tunnel(n3(), 1, way).limit(1, 80_000);
        let (session, sources) = Session::new(1, &first, None, &Known).unwrap();
        session.set_limits(&first);
        let rule = &sources[0].1.otherwise;
        assert!(rule.passes(10_000, &mut Some(1 << 40)));
        let one = Volume {
            packets: 1,
            octets: 10_000,
        };
        rule.counter.as_ref().unwrap().1.add(one);

        let refused = Forwarding::new()
            .from_tunnel(n3(), 1, way.limit(2))
            .limit(1, 8);
        assert!(Session::new(1, &refused, Some(&session), &Known).is_err());
        let limit = &session.limits[&1];
        let (octet, next) = (
            limit.octet.load(Ordering::Relaxed),
            limit.next.load(Ordering::Relaxed),
        );
        assert_eq!(octet, (100_000 << 16));

        let second = Forwarding::new()
            .from_tunnel(n3(), 1, way.counter(6))
            .limit(1, 160_000);
        let (changed, _) = Session::new(1, &second, Some(&session), &Known).unwrap();
        changed.set_limits(&second);
        let limit = &changed.limits[&1];
        assert_eq!(limit.next.load(Ordering::Relaxed), next);
        assert_eq!(limit.octet.load(Ordering::Relaxed), octet / 2);
        assert_eq!(changed.usage().counter(5), one);
        assert_eq!(changed.usage().counter(6), Volume::default());
        assert_eq!(changed.usage().counters().count(), 2);
    }
}
