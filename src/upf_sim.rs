//! A test UPF, to test a gNB, an eNB or a GTP-U tool without a core network.
//!
//! [`UpfSimulator`] is the other end of your tunnels. You give it each session
//! with [`set_session`](UpfSimulator::set_session). It answers these uplink
//! packets itself. A [`Session::relay`] forwards G-PDUs and End Markers to
//! another tunnel instead.
//!
//! The optional uplink QFI and source filters on [`Session`] run before
//! delivery. A rejected packet counts in [`ReceiveStats::uplink_filter_drops`]
//! and appears in an enabled session capture with [`Reason::UplinkFilter`].
//!
//! | Uplink packet | Answer |
//! |---------------|--------|
//! | ICMP or ICMPv6 Echo Request | An Echo Reply |
//! | IPv4 UDP, to any port | The same data, sent back |
//! | Router Solicitation, if the session has a prefix | A Router Advertisement with the prefix |
//! | Neighbor Solicitation of [`ROUTER_ADDRESS`], if the session has a prefix | A Neighbor Advertisement |
//! | ARP or Neighbor Solicitation, in an Ethernet session | [`ETHERNET_ADDRESS`], for any address |
//!
//! In 5G, an answer to a ping or to UDP has the QoS flow of its request. The
//! rest of the downlink has the QoS flow of the session.
//!
//! With `attach_tun`, the uplink packets of a session go to a TUN. The test UPF
//! then answers only ARP, and Router and Neighbor Solicitations.
//!
//! It is not a real UPF: it has no PFCP, no QoS and no charging.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinHandle};
use tracing::{debug, warn};

use crate::capture::{Capture, CaptureStats, CapturedDatagram, Class, Disposition, Reason};
use crate::datagram::{DatagramSocket, Lent, Outcome, Taken};
use crate::ethernet::{self, Frame};
use crate::icmp::{Icmpv6, Icmpv6Message, NeighborAdvertisement};
use crate::icmp::{PrefixInformation, RouterAdvertisement};
use crate::path::{self, lock};
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::tun::{TunConfig, TunPort};
use crate::types::Teid;
use crate::{
    InformationElement, MessageType, OwnedPacket, Packet, ReceiveStats, RemoteTunnel, icmp, ip,
};

/// The link-local address of the test UPF, as the router of an IPv6 session.
///
/// Give the UE another interface identifier than 1.
pub const ROUTER_ADDRESS: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// The MAC address of the test UPF in an Ethernet session.
pub const ETHERNET_ADDRESS: [u8; 6] = [0x02, 0, 0, 0, 0, 0xfe];

/// In seconds. TS 29.061 §11.2.1.3.4 allows it: three times its
/// MaxRtrAdvInterval of 21,600 s.
const ROUTER_LIFETIME: u16 = 64_800;

/// A PDU session (5G), an E-RAB (4G) or one direction of a G-PDU relay.
///
/// # Examples
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use oxirush_gtp_u::RemoteTunnel;
/// use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
///
/// let (peer, _observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
///
/// // The uplink arrives on TEID 0x1001. The downlink goes to TEID 0x2002 of the gNB, in QoS flow 9
/// let gnb = RemoteTunnel::new("127.0.0.1:2152".parse()?, 0x2002);
/// let session = Session::new(0x1001, gnb, 9);
/// peer.set_session(session)?;
/// assert_eq!(
///     format!("{session:?}"),
///     "Session { uplink_teid: 0x00001001, \
///      remote: RemoteTunnel { address: 127.0.0.1:2152, teid: 0x00002002 }, \
///      qfi: Some(9), ipv4: true, ipv6: true, \
///      ipv6_prefix: None, ethernet: false }"
/// );
///
/// // A QFI has only six bits
/// assert!(peer.set_session(Session::new(0x1001, gnb, 64)).is_err());
///
/// // Advertise a /64 prefix to the UE
/// let ipv4v6 = session.with_ipv6("2001:db8:64:1::".parse()?);
/// peer.set_session(ipv4v6)?;
///
/// // Drop IPv6 packets
/// peer.set_session(session.without_ipv6())?;
///
/// // A 4G session has no QoS flow
/// let enb = RemoteTunnel::new("127.0.0.2:2152".parse()?, 0x2003);
/// assert_eq!(Session::s1_u(0x1002, enb).qfi, None);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct Session {
    /// The local TEID for uplink packets or packets to relay.
    ///
    /// It alone identifies the session, whatever address a G-PDU comes from.
    pub uplink_teid: u32,
    /// The tunnel of the gNB, the eNB or the next peer of a relay, for the
    /// downlink or the relayed packets.
    pub remote: RemoteTunnel,
    /// The QoS flow of the downlink, or `None` for 4G.
    ///
    /// Replies follow the QoS flow of the request unless you call
    /// [`with_fixed_qfi`](Self::with_fixed_qfi).
    pub qfi: Option<u8>,
    fixed_qfi: bool,
    relay: bool,
    uplink_qfis: Option<u64>,
    uplink_ipv4: Option<Ipv4Addr>,
    uplink_ipv6: Option<(Ipv6Addr, u8)>,
    /// Whether the session carries IPv4.
    pub ipv4: bool,
    /// Whether the session carries IPv6.
    pub ipv6: bool,
    /// The /64 prefix that the test UPF advertises to the UE, if any.
    pub ipv6_prefix: Option<Ipv6Addr>,
    /// Whether the session carries Ethernet frames instead of IP packets.
    pub ethernet: bool,
}

impl Session {
    /// Creates a 5G session that carries IPv4 and IPv6. `gnb` receives the downlink.
    ///
    /// [`set_session`](UpfSimulator::set_session) fails if `qfi` is above 63.
    pub fn new(uplink_teid: u32, gnb: RemoteTunnel, qfi: u8) -> Self {
        Self {
            qfi: Some(qfi),
            ..Self::s1_u(uplink_teid, gnb)
        }
    }

    /// Creates a 4G session that carries IPv4 and IPv6. `enb` receives the downlink.
    pub fn s1_u(uplink_teid: u32, enb: RemoteTunnel) -> Self {
        Self {
            uplink_teid,
            remote: enb,
            qfi: None,
            fixed_qfi: false,
            relay: false,
            uplink_qfis: None,
            uplink_ipv4: None,
            uplink_ipv6: None,
            ipv4: true,
            ipv6: true,
            ipv6_prefix: None,
            ethernet: false,
        }
    }

    /// Relays G-PDUs and End Markers received on `local_teid` to `peer`.
    ///
    /// Install one session for each direction. The test UPF forwards the
    /// payload, sequence number and N-PDU number. It preserves extension
    /// headers for the next peer and removes those marked for this hop
    /// (TS 29.281 §§4.3.1 and 5.2.1).
    ///
    /// The relay neither adds a QoS flow nor answers the inner packet. By
    /// default the payload can be opaque. If you select one IP family, the
    /// relay forwards only packets of that family.
    ///
    /// An End Marker goes on after the last G-PDU (TS 29.281 §7.3.2). It also
    /// appears in an open capture.
    ///
    /// A relay cannot have a configured QFI, a router prefix, Ethernet or
    /// a TUN. To move one direction, use
    /// [`UpfSimulator::update_downlink`] with `None` for the QFI. To pause it,
    /// use [`UpfSimulator::suspend_downlink`].
    /// [`ReceiveStats::relay_drops`](crate::ReceiveStats::relay_drops) counts
    /// failed sends.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use oxirush_gtp_u::RemoteTunnel;
    /// use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
    ///
    /// let (relay, _received) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    /// let left = "127.0.0.1:3001".parse()?;
    /// let right = "127.0.0.1:3002".parse()?;
    /// relay.set_session(Session::relay(10, RemoteTunnel::new(right, 20)))?;
    /// relay.set_session(Session::relay(30, RemoteTunnel::new(left, 40)))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn relay(local_teid: u32, peer: RemoteTunnel) -> Self {
        Self {
            relay: true,
            ..Self::s1_u(local_teid, peer)
        }
    }

    /// Whether this session forwards messages to another peer.
    pub fn is_relay(&self) -> bool {
        self.relay
    }

    fn check_relay(&self) -> io::Result<()> {
        if self.relay && (self.qfi.is_some() || self.ethernet || self.ipv6_prefix.is_some()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a relay cannot have a configured QFI, Ethernet or a router prefix",
            ));
        }
        Ok(())
    }

    /// Uses the configured downlink QFI for replies, even if a request
    /// used another QoS flow. Use this when a downlink QER supplies the QFI.
    /// A 4G session still sends plain G-PDUs.
    pub fn with_fixed_qfi(mut self) -> Self {
        self.fixed_qfi = true;
        self
    }

    /// Accepts only G-PDUs with one of these uplink QFIs.
    ///
    /// By default, the session accepts any QFI and packets without one.
    /// A configured set requires a QFI, even if it includes zero. An empty
    /// set accepts no packet. Another call replaces the set.
    ///
    /// This does not select the downlink QFI. To use the session's QFI
    /// for every reply, call [`with_fixed_qfi`](Self::with_fixed_qfi).
    ///
    /// # Errors
    ///
    /// Returns [`InvalidInput`](io::ErrorKind::InvalidInput) for a QFI above 63.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use oxirush_gtp_u::RemoteTunnel;
    /// use oxirush_gtp_u::upf_sim::Session;
    ///
    /// let peer = "192.0.2.1:2152".parse()?;
    /// let session = Session::new(1, RemoteTunnel::new(peer, 2), 9)
    ///     .with_fixed_qfi()
    ///     .with_uplink_qfis([5, 7])?
    ///     .with_uplink_ipv4("10.45.0.2".parse()?)
    ///     .with_uplink_ipv6("2001:db8:1::".parse()?, 64)?;
    /// assert_eq!(session.qfi, Some(9));
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_uplink_qfis(mut self, values: impl IntoIterator<Item = u8>) -> io::Result<Self> {
        let mut allowed = 0u64;
        for qfi in values {
            path::qfi(qfi)?;
            allowed |= 1u64 << qfi;
        }
        self.uplink_qfis = Some(allowed);
        Ok(self)
    }

    /// Requires this exact source on IPv4 uplink packets. Use
    /// [`without_ipv6`](Self::without_ipv6) to exclude IPv6 as well.
    pub fn with_uplink_ipv4(mut self, source: Ipv4Addr) -> Self {
        self.uplink_ipv4 = Some(source);
        self
    }

    /// Requires the first `length` bits of `prefix` on IPv6 uplink sources.
    /// This does not advertise a prefix. Use [`without_ipv4`](Self::without_ipv4)
    /// to exclude IPv4 as well.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidInput`](io::ErrorKind::InvalidInput) if `length` exceeds 128.
    pub fn with_uplink_ipv6(mut self, prefix: Ipv6Addr, length: u8) -> io::Result<Self> {
        if length > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("expected an IPv6 prefix length up to 128, found {length}"),
            ));
        }
        self.uplink_ipv6 = Some((prefix, length));
        Ok(self)
    }

    /// Adds IPv6 with a /64 prefix, which the test UPF advertises to the UE.
    ///
    /// [`set_session`](UpfSimulator::set_session) fails if the last 64 bits of
    /// `prefix` are not 0.
    pub fn with_ipv6(mut self, prefix: Ipv6Addr) -> Self {
        self.ipv6 = true;
        self.ipv6_prefix = Some(prefix);
        self
    }

    /// Removes IPv4: the test UPF drops the IPv4 packets of the session.
    pub fn without_ipv4(mut self) -> Self {
        self.ipv4 = false;
        self
    }

    /// Removes IPv6 and the prefix: the test UPF drops the IPv6 packets of the
    /// session.
    pub fn without_ipv6(mut self) -> Self {
        self.ipv6 = false;
        self.ipv6_prefix = None;
        self
    }

    /// Makes this an Ethernet session, which carries frames instead of IP
    /// packets.
    ///
    /// The test UPF answers pings and UDP inside the frames. An Ethernet
    /// session cannot have a TUN.
    pub fn ethernet(mut self) -> Self {
        self.ipv4 = false;
        self.ipv6 = false;
        self.ipv6_prefix = None;
        self.ethernet = true;
        self
    }

    // The session with the QoS flow of the uplink `packet`, if both have one.
    fn in_flow_of(mut self, packet: &Packet<'_>) -> Self {
        if !self.fixed_qfi {
            self.qfi = self.qfi.map(|qfi| packet.qfi().unwrap_or(qfi));
        }
        self
    }

    fn admits_uplink(&self, packet: &Packet<'_>) -> bool {
        if let Some(allowed) = self.uplink_qfis
            && !packet.qfi().is_some_and(|qfi| allowed & (1u64 << qfi) != 0)
        {
            return false;
        }
        if self.uplink_ipv4.is_none() && self.uplink_ipv6.is_none() {
            return true;
        }
        // Only the base IP header is needed, including on later fragments.
        let ip = packet.payload.as_slice();
        match ip.first().map(|first| first >> 4) {
            Some(4) => self.uplink_ipv4.is_none_or(|address| {
                let Some(header) = ip.first_chunk::<20>() else {
                    return false;
                };
                let ihl = usize::from(header[0] & 15) * 4;
                let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
                ihl >= 20
                    && length >= ihl
                    && length <= ip.len()
                    && header[12..16] == address.octets()
            }),
            Some(6) => self.uplink_ipv6.is_none_or(|(prefix, bits)| {
                let Some(header) = ip.first_chunk::<40>() else {
                    return false;
                };
                let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
                let source = u128::from_be_bytes(header[8..24].try_into().unwrap());
                40 + length <= ip.len()
                    && (source ^ u128::from(prefix)).leading_zeros() >= u32::from(bits)
            }),
            _ => false,
        }
    }

    fn carries(&self, packet: &[u8]) -> bool {
        // A relay can carry opaque T-PDUs. An explicit family restriction
        // still filters packets as it does on a terminating session.
        if self.ethernet || (self.relay && self.ipv4 && self.ipv6) {
            return true;
        }
        match packet.first().map(|first| first >> 4) {
            Some(4) => self.ipv4,
            Some(6) => self.ipv6,
            _ => false,
        }
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut session = f.debug_struct("Session");
        if self.relay {
            session.field("relay", &true);
        }
        if let Some(mask) = self.uplink_qfis {
            session.field("uplink_qfi_mask", &format_args!("{mask:#018x}"));
        }
        if let Some(address) = self.uplink_ipv4 {
            session.field("uplink_ipv4", &address);
        }
        if let Some((prefix, length)) = self.uplink_ipv6 {
            session.field("uplink_ipv6", &format_args!("{prefix}/{length}"));
        }
        session
            .field("uplink_teid", &Teid(self.uplink_teid))
            .field("remote", &self.remote)
            .field("qfi", &self.qfi)
            .field("ipv4", &self.ipv4)
            .field("ipv6", &self.ipv6)
            .field("ipv6_prefix", &self.ipv6_prefix)
            .field("ethernet", &self.ethernet)
            .finish()
    }
}

/// An uplink G-PDU that the test UPF received.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UplinkPacket {
    // A reply may be delayed past a handover or even TEID reuse.
    installation: u64,
    /// The uplink TEID of the session.
    pub uplink_teid: u32,
    /// The address of the sender.
    pub from: SocketAddr,
    /// The G-PDU. Its payload is the packet of the UE.
    pub packet: OwnedPacket,
}

impl fmt::Debug for UplinkPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UplinkPacket")
            .field("uplink_teid", &Teid(self.uplink_teid))
            .field("from", &self.from)
            .field("packet", &self.packet)
            .finish()
    }
}

/// A test UPF on one GTP-U socket.
///
/// The [module text](self) says what it answers. Like an
/// [`Endpoint`](crate::Endpoint), it also answers Echo Requests, and G-PDUs of
/// unknown tunnels.
///
/// Clones share the socket and the sessions. It stops when the last clone is
/// dropped, or at [`shutdown`](Self::shutdown). It must be used within a Tokio
/// runtime.
///
/// Two calls for one session at the same time have no fixed order. For example,
/// wait for [`send_downlink`](Self::send_downlink) before you call
/// [`switch_downlink`](Self::switch_downlink).
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::RemoteTunnel;
/// use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
/// use oxirush_gtp_u::{Packet, ip};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let (peer, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
/// // A gNB: here a plain socket
/// let gnb = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
/// peer.set_session(Session::new(0x1001, RemoteTunnel::new(gnb.local_addr()?, 0x2001), 9))?;
///
/// let (ue, server) = ("10.45.0.2:4000".parse()?, "192.0.2.1:7".parse()?);
/// let uplink = Packet::uplink(0x1001, 9, ip::udp(ue, server, b"hello")?);
/// gnb.send_to(&uplink.encode()?, peer.local_addr()?).await?;
/// assert_eq!(observed.recv().await.ok_or("the test UPF is closed")?.packet, uplink);
///
/// // The test UPF sends the UDP data back
/// let mut datagram = [0; 128];
/// let length = gnb.recv(&mut datagram).await?;
/// let downlink = Packet::decode(&datagram[..length])?;
/// assert_eq!((downlink.teid, downlink.qfi()), (0x2001, Some(9)));
/// assert_eq!(ip::parse_udp(&downlink.payload)?, (server, ue, b"hello".as_slice()));
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct UpfSimulator {
    shared: Arc<Shared>,
}

struct Shared {
    socket: Arc<DatagramSocket>,
    sessions: Arc<Sessions>,
    capture: Arc<Capture<Session>>,
    // The runtime of `bind`, where the tasks of the test UPF run.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    runtime: tokio::runtime::Handle,
    worker: AbortHandle,
    receiver: tokio::sync::Mutex<Option<JoinHandle<io::Result<()>>>>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.sessions.stop();
        self.worker.abort();
    }
}

// By uplink TEID.
#[derive(Default)]
struct Sessions {
    entries: Mutex<HashMap<u32, Entry>>,
    stopped: AtomicBool,
    no_echo: AtomicBool,
}

struct Entry {
    installation: u64,
    session: Session,
    // Downlink packets dropped so far, if the session is suspended.
    suspended: Option<u64>,
    // G-PDUs that found the capture full, if the session is captured.
    captured: Option<u64>,
    #[cfg(all(target_os = "linux", feature = "tun"))]
    tun: Option<TunAttachment>,
}

// Dropping it closes the TUN.
#[cfg(all(target_os = "linux", feature = "tun"))]
struct TunAttachment {
    port: TunPort,
    task: JoinHandle<()>,
}

#[cfg(all(target_os = "linux", feature = "tun"))]
impl Drop for TunAttachment {
    fn drop(&mut self) {
        self.task.abort();
        if let Err(error) = self.port.close() {
            tracing::warn!("{error}");
        }
    }
}

impl Sessions {
    // Closing a TUN is netlink I/O, so the TUNs are dropped after the lock.
    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        let _entries = std::mem::take(&mut *lock(&self.entries));
    }

    // An unknown session counts as IP.
    fn carries_ip(&self, uplink_teid: u32) -> bool {
        let entries = lock(&self.entries);
        (entries.get(&uplink_teid)).is_none_or(|entry| !entry.session.ethernet)
    }

    fn get(&self, uplink_teid: u32) -> io::Result<Session> {
        self.lookup(uplink_teid).map(|(session, _)| session)
    }

    fn lookup(&self, uplink_teid: u32) -> io::Result<(Session, u64)> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err(stopped());
        }
        lock(&self.entries)
            .get(&uplink_teid)
            .map(|entry| (entry.session, entry.installation))
            .ok_or_else(|| unknown_session(uplink_teid))
    }

    // Sends a packet to the UE in the QoS flow of its uplink, if any.
    async fn send(
        &self,
        socket: &DatagramSocket,
        uplink_teid: u32,
        drop: bool,
        uplink: Option<(u64, &Packet<'_>)>,
        packet: &[u8],
    ) -> io::Result<()> {
        self.send_gpdu(
            socket,
            uplink_teid,
            drop,
            uplink.map(|(id, _)| id),
            |session| {
                let session = match uplink {
                    Some((_, packet)) => session.in_flow_of(packet),
                    None => session,
                };
                match session.qfi {
                    Some(qfi) => Packet::downlink(session.remote.teid, qfi, packet),
                    None => Packet::g_pdu(session.remote.teid, packet),
                }
            },
        )
        .await
    }

    // Recheck the installation and the peer whenever the socket becomes
    // writable. The last send on the old path precedes its End Marker.
    async fn send_gpdu<'a>(
        &self,
        socket: &DatagramSocket,
        uplink_teid: u32,
        drop: bool,
        installation: Option<u64>,
        packet: impl Fn(Session) -> Packet<'a>,
    ) -> io::Result<()> {
        loop {
            {
                let mut entries = lock(&self.entries);
                let session = self.downlink(&mut entries, uplink_teid, drop, installation)?;
                let packet = packet(session);
                let sending = pin!(tokio::task::unconstrained(socket.send_in_tunnel(
                    &packet,
                    session.remote.address,
                    !session.ethernet,
                )));
                // Not ready if the socket has no room.
                if let Poll::Ready(sent) = sending.poll(&mut Context::from_waker(Waker::noop())) {
                    return sent;
                }
            }
            socket.writable().await?;
        }
    }

    // Fails with `NotConnected` for a suspended session, and counts the packet
    // if `drop` is set.
    fn downlink(
        &self,
        entries: &mut HashMap<u32, Entry>,
        uplink_teid: u32,
        drop: bool,
        installation: Option<u64>,
    ) -> io::Result<Session> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err(stopped());
        }
        let entry = entries
            .get_mut(&uplink_teid)
            .filter(|entry| installation.is_none_or(|id| id == entry.installation))
            .ok_or_else(|| unknown_session(uplink_teid))?;
        match &mut entry.suspended {
            None => Ok(entry.session),
            Some(drops) => {
                if drop {
                    *drops += 1;
                }
                Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    format!(
                        "the downlink of the session with uplink TEID {uplink_teid:#010x} is suspended"
                    ),
                ))
            }
        }
    }

    fn captured(&self, uplink_teid: u32) -> bool {
        lock(&self.entries)
            .get(&uplink_teid)
            .is_some_and(|entry| entry.captured.is_some())
    }

    fn capture_drop(&self, uplink_teid: u32) {
        if let Some(entry) = lock(&self.entries).get_mut(&uplink_teid)
            && let Some(drops) = &mut entry.captured
        {
            *drops += 1;
        }
    }

    // The session of a discarded message, by its TEID or by the peer that an
    // Error Indication names.
    fn named(&self, packet: &Packet<'_>) -> Option<Session> {
        match packet.message_type {
            MessageType::G_PDU | MessageType::END_MARKER | MessageType::TUNNEL_STATUS => {
                self.get(packet.teid).ok()
            }
            MessageType::ERROR_INDICATION => self.indicated(packet),
            _ => None,
        }
    }

    // By the TEID and the address of the gNB or eNB. A suspended session has
    // none.
    fn indicated(&self, packet: &Packet<'_>) -> Option<Session> {
        let (teid, peer) = packet.indicated_tunnel()?;
        let entries = lock(&self.entries);
        // Of several sessions to that end, the first by uplink TEID.
        (entries.values())
            .filter(|entry| {
                entry.suspended.is_none()
                    && entry.session.remote.teid == teid
                    && entry.session.remote.address.ip().to_canonical() == peer
            })
            .map(|entry| entry.session)
            .min_by_key(|session| session.uplink_teid)
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn tun(&self, uplink_teid: u32) -> Option<TunPort> {
        lock(&self.entries)
            .get(&uplink_teid)?
            .tun
            .as_ref()
            .map(|tun| tun.port.clone())
    }
}

fn unknown_session(uplink_teid: u32) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("no session with uplink TEID {uplink_teid:#010x}"),
    )
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the test UPF has stopped")
}

impl UpfSimulator {
    /// Opens the socket, and returns the test UPF and a receiver of uplink
    /// G-PDUs.
    ///
    /// If you do not need the G-PDUs, drop the receiver. When 256 G-PDUs wait, new
    /// ones do not reach the receiver, but the test UPF still answers them.
    ///
    /// # Errors
    ///
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): `address` is a wildcard
    ///   address, such as `0.0.0.0`.
    /// - The errors of binding a UDP socket.
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime, and in one without timers. Create it with
    /// `enable_all`.
    pub async fn bind(address: SocketAddr) -> io::Result<(Self, mpsc::Receiver<UplinkPacket>)> {
        let socket = Arc::new(DatagramSocket::bind(address).await?);
        let sessions = Arc::new(Sessions::default());
        let capture = Arc::new(Capture::new());
        let (tx, rx) = mpsc::channel(256);
        let task = tokio::spawn(receive(
            socket.lend(),
            sessions.clone(),
            capture.clone(),
            tx,
        ));
        let shared = Shared {
            socket,
            sessions,
            capture,
            #[cfg(all(target_os = "linux", feature = "tun"))]
            runtime: tokio::runtime::Handle::current(),
            worker: task.abort_handle(),
            receiver: tokio::sync::Mutex::new(Some(task)),
        };
        Ok((
            Self {
                shared: Arc::new(shared),
            },
            rx,
        ))
    }

    /// Returns the address of the socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared.socket.local_addr()
    }

    /// Sets the port that Error Indications and Supported Extension Headers
    /// Notifications go to.
    ///
    /// It is 2152 by default, as TS 29.281 requires. Use another port if
    /// several gNBs share one address.
    pub fn set_indication_and_notification_port(&self, port: u16) {
        self.shared.socket.set_indication_port(port);
    }

    /// Sends octets as they are, for example an invalid message.
    ///
    /// # Errors
    ///
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the test UPF is shut down.
    /// - The errors of sending the datagram.
    pub async fn send_octets(&self, octets: &[u8], to: SocketAddr) -> io::Result<()> {
        if !self.is_running() {
            return Err(stopped());
        }
        self.shared.socket.send_octets(octets, to).await
    }

    /// Returns `true` until the test UPF stops.
    pub fn is_running(&self) -> bool {
        !self.shared.sessions.stopped.load(Ordering::Relaxed) && !self.shared.worker.is_finished()
    }

    /// Returns the receive counters. Clones share them.
    pub fn stats(&self) -> ReceiveStats {
        self.shared.socket.stats()
    }

    /// Opens a capture, which gets received datagrams instead of the receiver
    /// of [`bind`](Self::bind).
    ///
    /// It works like [`Endpoint::capture`](crate::Endpoint::capture). Call
    /// [`capture_session`](Self::capture_session) to add the G-PDUs of a
    /// session.
    pub fn capture(&self) -> mpsc::Receiver<CapturedDatagram<Session>> {
        self.shared.capture.open()
    }

    /// Adds the G-PDUs of a session to the capture, or removes them.
    ///
    /// The choice stays when [`set_session`](Self::set_session) replaces the
    /// session, and ends when the session is removed.
    ///
    /// # Errors
    ///
    /// Returns [`NotFound`](io::ErrorKind::NotFound) if there is no such
    /// session.
    pub fn capture_session(&self, uplink_teid: u32, on: bool) -> io::Result<()> {
        let mut entries = lock(&self.shared.sessions.entries);
        let entry = entries
            .get_mut(&uplink_teid)
            .ok_or_else(|| unknown_session(uplink_teid))?;
        if on {
            entry.captured.get_or_insert(0);
        } else {
            entry.captured = None;
        }
        Ok(())
    }

    /// Returns the number of G-PDUs of a session that were dropped because the
    /// capture was full.
    ///
    /// Returns `None` if the session is not captured.
    pub fn capture_session_drops(&self, uplink_teid: u32) -> Option<u64> {
        lock(&self.shared.sessions.entries)
            .get(&uplink_teid)?
            .captured
    }

    /// Returns the counters of datagrams that the capture dropped.
    pub fn capture_stats(&self) -> CaptureStats {
        self.shared.capture.stats()
    }

    /// Stops the test UPF for all clones, and closes the TUNs.
    ///
    /// It waits for the tasks of the test UPF. Then drop every clone: the UDP
    /// port stays in use until the last one is gone. If you drop it without
    /// calling this, the port can stay in use for a moment.
    ///
    /// # Errors
    ///
    /// - The error that stopped the test UPF before this call, for example an
    ///   error of its socket.
    /// - [`TimedOut`](io::ErrorKind::TimedOut): a task did not stop within 5
    ///   seconds, because its Tokio runtime is blocked or no longer runs. The
    ///   port can still be in use.
    ///
    /// # Panics
    ///
    /// Panics in a Tokio runtime without timers. Create it with `enable_all` or
    /// `enable_time`.
    pub async fn shutdown(&self) -> io::Result<()> {
        self.shared.sessions.stop();
        self.shared.worker.abort();
        self.shared.socket.returned().await?;
        let mut receiver = self.shared.receiver.lock().await;
        let Some(task) = receiver.as_mut() else {
            return Ok(());
        };
        let result = match task.await {
            Ok(result) => result,
            Err(error) if error.is_cancelled() => Ok(()),
            Err(error) => Err(io::Error::other(error)),
        };
        // Afterwards, so that a dropped call leaves the error to the next one.
        receiver.take();
        result
    }

    /// Adds a session, or replaces the one with the same uplink TEID.
    ///
    /// Replacing a session closes its TUN, and ends a suspension of its
    /// downlink. For a handover, use [`switch_downlink`](Self::switch_downlink).
    ///
    /// # Errors
    ///
    /// Returns [`BrokenPipe`](io::ErrorKind::BrokenPipe) after shutdown.
    ///
    /// Returns [`InvalidInput`](io::ErrorKind::InvalidInput) and changes
    /// nothing in these cases:
    ///
    /// - The local (uplink) TEID is zero. The peer's downlink TEID may be zero.
    /// - The QFI is above 63.
    /// - The last 64 bits of the IPv6 prefix are not 0, or there is a prefix
    ///   without IPv6.
    /// - The session carries neither IPv4, IPv6 nor Ethernet, or both IP and
    ///   Ethernet.
    /// - A relay has a configured QFI, a router prefix or Ethernet.
    /// - An uplink source filter names a family the session does not carry.
    pub fn set_session(&self, session: Session) -> io::Result<()> {
        path::local_teid(session.uplink_teid)?;
        session.check_relay()?;
        if let Some(qfi) = session.qfi {
            path::qfi(qfi)?;
        }
        let invalid = |why: String| Err(io::Error::new(io::ErrorKind::InvalidInput, why));
        match session.ipv6_prefix {
            _ if session.uplink_ipv4.is_some() && !session.ipv4 => {
                return invalid("an IPv4 source filter requires an IPv4 session".into());
            }
            _ if session.uplink_ipv6.is_some() && !session.ipv6 => {
                return invalid("an IPv6 source filter requires an IPv6 session".into());
            }
            Some(prefix) if u128::from(prefix) as u64 != 0 => {
                return invalid(format!(
                    "invalid IPv6 prefix: expected a /64, found {prefix}"
                ));
            }
            Some(prefix) if !session.ipv6 => {
                return invalid(format!(
                    "invalid session: IPv6 prefix {prefix} without IPv6"
                ));
            }
            _ if session.ethernet && (session.ipv4 || session.ipv6) => {
                return invalid("invalid session: Ethernet together with IPv4 or IPv6".into());
            }
            _ if !session.ipv4 && !session.ipv6 && !session.ethernet => {
                return invalid("invalid session: expected IPv4, IPv6 or Ethernet".into());
            }
            _ => {}
        }
        let mut entries = lock(&self.shared.sessions.entries);
        if !self.is_running() {
            return Err(stopped());
        }
        let captured = (entries.get(&session.uplink_teid)).and_then(|entry| entry.captured);
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let entry = Entry {
            installation: NEXT.fetch_add(1, Ordering::Relaxed),
            session,
            suspended: None,
            captured,
            #[cfg(all(target_os = "linux", feature = "tun"))]
            tun: None,
        };
        // Dropped after the lock, because closing a TUN takes time.
        let _replaced = entries.insert(session.uplink_teid, entry);
        drop(entries);
        Ok(())
    }

    /// Returns the session with this uplink TEID, if there is one.
    pub fn session(&self, uplink_teid: u32) -> Option<Session> {
        self.shared.sessions.get(uplink_teid).ok()
    }

    // Change the installed route under the same lock as the final send.
    // Only an active old route can need an End Marker.
    fn change_downlink(
        &self,
        uplink_teid: u32,
        change: impl FnOnce(&mut Session),
    ) -> io::Result<Option<Session>> {
        if !self.is_running() {
            return Err(stopped());
        }
        let mut entries = lock(&self.shared.sessions.entries);
        let entry = entries
            .get_mut(&uplink_teid)
            .ok_or_else(|| unknown_session(uplink_teid))?;
        let old = entry.session;
        let mut next = old;
        change(&mut next);
        next.check_relay()?;
        entry.session = next;
        Ok(entry.suspended.take().is_none().then_some(old))
    }

    /// Updates the peer, downlink TEID and QoS flow of an existing session
    /// and resumes its downlink. `None` selects plain 4G G-PDUs.
    ///
    /// The session keeps its TUN, payload families and pending replies.
    /// The caller handles any End Marker. For a handover with the same
    /// QFI and an automatic marker, use [`switch_downlink`](Self::switch_downlink).
    ///
    /// # Errors
    ///
    /// Returns [`InvalidInput`](io::ErrorKind::InvalidInput) for a QFI above
    /// 63 or any QFI on a relay, [`NotFound`](io::ErrorKind::NotFound) for
    /// an unknown session or [`BrokenPipe`](io::ErrorKind::BrokenPipe)
    /// after shutdown.
    pub fn update_downlink(
        &self,
        uplink_teid: u32,
        remote: RemoteTunnel,
        qfi: Option<u8>,
    ) -> io::Result<()> {
        if let Some(qfi) = qfi {
            path::qfi(qfi)?;
        }
        self.change_downlink(uplink_teid, |session| {
            session.remote = remote;
            session.qfi = qfi;
        })?;
        Ok(())
    }

    /// Moves the downlink of a session to another gNB, as in a handover.
    ///
    /// It also sends an End Marker to the former gNB. It sends none if the gNB
    /// and the TEID do not change, or if the session was suspended.
    ///
    /// # Errors
    ///
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the test UPF is shut down.
    /// - [`NotFound`](io::ErrorKind::NotFound): there is no such session.
    /// - The errors of sending the End Marker. The downlink has moved in this
    ///   case.
    pub async fn switch_downlink(&self, uplink_teid: u32, gnb: RemoteTunnel) -> io::Result<()> {
        let Some(old) = self.change_downlink(uplink_teid, |session| session.remote = gnb)? else {
            return Ok(());
        };
        let old = old.remote;
        if old.teid == gnb.teid && path::canonical(old.address) == path::canonical(gnb.address) {
            return Ok(());
        }
        let marker = Packet::end_marker(old.teid);
        self.shared.socket.send(&marker, old.address).await
    }

    /// Returns whether the test UPF answers pings and UDP.
    pub fn echo_service(&self) -> bool {
        !self.shared.sessions.no_echo.load(Ordering::Relaxed)
    }

    /// Turns the answers to pings and UDP on or off. They are on by default.
    ///
    /// Turn them off if your program answers the UE itself with
    /// [`send_downlink`](Self::send_downlink). Use [`echo_service`] for an IP
    /// packet or [`echo_frame`] for an Ethernet frame to build a reply.
    /// ARP and Neighbor Discovery work independently of this setting.
    pub fn set_echo_service(&self, on: bool) {
        self.shared.sessions.no_echo.store(!on, Ordering::Relaxed);
    }

    /// Suspends the downlink of a session, as when the UE becomes idle.
    ///
    /// The uplink still works. Downlink packets are dropped, and
    /// [`suspended_downlink_drops`](Self::suspended_downlink_drops) counts
    /// them. [`switch_downlink`](Self::switch_downlink) resumes the downlink.
    ///
    /// # Errors
    ///
    /// Returns [`NotFound`](io::ErrorKind::NotFound) if there is no such
    /// session.
    pub fn suspend_downlink(&self, uplink_teid: u32) -> io::Result<()> {
        let mut entries = lock(&self.shared.sessions.entries);
        let entry = entries
            .get_mut(&uplink_teid)
            .ok_or_else(|| unknown_session(uplink_teid))?;
        entry.suspended.get_or_insert(0);
        Ok(())
    }

    /// Returns the number of downlink packets dropped since the session was
    /// suspended.
    ///
    /// Returns `None` if the session is not suspended.
    pub fn suspended_downlink_drops(&self, uplink_teid: u32) -> Option<u64> {
        lock(&self.shared.sessions.entries)
            .get(&uplink_teid)?
            .suspended
    }

    /// Removes a session, and closes its TUN.
    pub fn remove_session(&self, uplink_teid: u32) {
        // As in `set_session`, the TUN closes once the lock is released.
        let _removed = lock(&self.shared.sessions.entries).remove(&uplink_teid);
    }

    /// Connects a session to a new TUN.
    ///
    /// The uplink packets of the session go to Linux, and the packets that
    /// Linux routes to the TUN go to the UE. Use
    /// [`Routing::Upf`](crate::tun::Routing::Upf), which adds a route to the
    /// UE's IPv4 address.
    ///
    /// # Errors
    ///
    /// Nothing of the TUN stays after an error.
    ///
    /// - [`NotFound`](io::ErrorKind::NotFound): there is no such session.
    /// - [`AlreadyExists`](io::ErrorKind::AlreadyExists): the session has a
    ///   TUN.
    /// - [`Unsupported`](io::ErrorKind::Unsupported): this is an Ethernet
    ///   session or a relay.
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the test UPF is shut down.
    /// - The errors of [`TunPort::create`].
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub fn attach_tun(&self, uplink_teid: u32, config: TunConfig) -> io::Result<()> {
        if !self.is_running() {
            return Err(stopped());
        }
        let sessions = &self.shared.sessions;
        tun_slot(&mut lock(&sessions.entries), uplink_teid)?;
        // The caller's runtime may end before the test UPF.
        let _entered = self.shared.runtime.enter();
        let port = TunPort::create(config)?;
        let task = tokio::spawn(forward_tun_downlink(
            port.clone(),
            self.shared.socket.lend(),
            sessions.clone(),
            uplink_teid,
        ));
        let attachment = TunAttachment { port, task };
        // Checks again: the test UPF or the session can be gone by now. The
        // attachment closes after the lock.
        let mut entries = lock(&sessions.entries);
        if sessions.stopped.load(Ordering::Relaxed) {
            return Err(stopped());
        }
        *tun_slot(&mut entries, uplink_teid)? = Some(attachment);
        Ok(())
    }

    /// Replies to a received G-PDU on the session's current downlink.
    ///
    /// The reply follows [`switch_downlink`](Self::switch_downlink), using
    /// the uplink's QFI on a 5G session unless [`Session::with_fixed_qfi`]
    /// selects its configured flow. A new [`set_session`](Self::set_session)
    /// invalidates replies to the previous session with that TEID.
    ///
    /// # Errors
    ///
    /// Returns [`NotFound`](io::ErrorKind::NotFound) for a replaced or
    /// removed session. An attempt while suspended counts as a drop and
    /// returns [`NotConnected`](io::ErrorKind::NotConnected). Other errors
    /// are those of [`send_downlink`](Self::send_downlink).
    pub async fn send_reply(&self, uplink: &UplinkPacket, payload: &[u8]) -> io::Result<()> {
        self.shared
            .sessions
            .send(
                &self.shared.socket,
                uplink.uplink_teid,
                true,
                Some((uplink.installation, &uplink.packet)),
                payload,
            )
            .await
    }

    /// Sends a packet to the UE of a session.
    ///
    /// # Errors
    ///
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the test UPF is shut down.
    /// - [`NotFound`](io::ErrorKind::NotFound): there is no such session.
    /// - [`NotConnected`](io::ErrorKind::NotConnected): the session is
    ///   suspended.
    /// - The errors of sending the datagram.
    pub async fn send_downlink<P: AsRef<[u8]>>(
        &self,
        uplink_teid: u32,
        packet: P,
    ) -> io::Result<()> {
        let Shared {
            socket, sessions, ..
        } = &*self.shared;
        (sessions.send(socket, uplink_teid, false, None, packet.as_ref())).await
    }
}

// Fails if the session already has a TUN.
#[cfg(all(target_os = "linux", feature = "tun"))]
fn tun_slot(
    entries: &mut HashMap<u32, Entry>,
    uplink_teid: u32,
) -> io::Result<&mut Option<TunAttachment>> {
    let entry = entries
        .get_mut(&uplink_teid)
        .ok_or_else(|| unknown_session(uplink_teid))?;
    if entry.session.relay {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("no TUN for the relay with local TEID {uplink_teid:#010x}"),
        ));
    }
    if entry.session.ethernet {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("no TUN for the Ethernet session with uplink TEID {uplink_teid:#010x}"),
        ));
    }
    match entry.tun {
        Some(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("the session with uplink TEID {uplink_teid:#010x} already has a TUN"),
        )),
        None => Ok(&mut entry.tun),
    }
}

impl fmt::Debug for UpfSimulator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpfSimulator")
            .field("local_addr", &self.local_addr().ok())
            .field("sessions", &lock(&self.shared.sessions.entries).len())
            .finish()
    }
}

/// Builds the test UPF's reply to an IP packet without sending it.
///
/// Returns an IPv4 UDP reply with the same payload, an ICMP or ICMPv6 Echo
/// Reply to a ping, or `None` if the service has no reply.
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::{ip, upf_sim};
///
/// let ue = "10.45.0.2:4000".parse()?;
/// let server = "192.0.2.1:7".parse()?;
/// let packet = ip::udp(ue, server, b"hello")?;
/// let reply = upf_sim::echo_service(&packet).ok_or("no reply")?;
/// assert_eq!(ip::parse_udp(&reply)?, (server, ue, b"hello".as_slice()));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn echo_service(packet: &[u8]) -> Option<Vec<u8>> {
    if let Ok((source, destination, payload)) = ip::parse_udp(packet) {
        return ip::udp(destination, source, payload).ok();
    }
    icmp::reply_to(packet)
}

async fn receive(
    socket: Lent,
    sessions: Arc<Sessions>,
    capture: Arc<Capture<Session>>,
    tx: mpsc::Sender<UplinkPacket>,
) -> io::Result<()> {
    let mut buffer = vec![0; 65536];
    loop {
        let (datagram, from, outer) = match socket.receive(&mut buffer).await {
            Ok(received) => received,
            Err(error) => {
                sessions.stop();
                warn!("UPF simulator stopped receiving: {error}");
                return Err(error);
            }
        };
        let capturing = capture.is_open();
        let ip = |teid| sessions.carries_ip(teid);
        // Keep the installation that accepted an endpoint-only extension.
        let mut route = None;
        let relay = |teid| {
            let found = sessions.lookup(teid);
            let relay = found.as_ref().is_ok_and(|(session, _)| session.relay);
            route = Some(found);
            relay
        };
        let Taken { whole, outcome } = socket
            .take(datagram, from, outer, capturing, ip, relay)
            .await;
        let (packet, congested_not_ect) = match outcome {
            Outcome::Role {
                packet,
                congested_not_ect,
            } => (packet, congested_not_ect),
            Outcome::Socket {
                packet,
                disposition,
                reply,
            } => {
                if capturing {
                    let tunnel = packet.as_ref().and_then(|packet| sessions.named(packet));
                    let g_pdu =
                        packet.is_some_and(|packet| packet.message_type == MessageType::G_PDU);
                    capture.give_whole(g_pdu, &whole, tunnel, disposition, reply);
                }
                continue;
            }
        };
        let from = whole.from;
        let counters = socket.counters();
        // The capture has every message that is no G-PDU.
        let give = |tunnel, disposition| {
            if capturing {
                capture.give(Class::Other, || whole.captured(tunnel, disposition, None));
            }
        };
        let discarded = |reason| Disposition::Discarded(reason);
        if packet.message_type == MessageType::END_MARKER
            && let Ok((session, installation)) = sessions.lookup(packet.teid)
            && session.relay
        {
            let disposition = relay_on(&sessions, &socket, &packet, installation).await;
            give(Some(session), disposition);
            continue;
        }
        match packet.message_type {
            MessageType::G_PDU => {}
            MessageType::ERROR_INDICATION => {
                counters.ignored_messages.fetch_add(1, Ordering::Relaxed);
                debug!(
                    "UPF got an Error Indication from {from}: {:?}",
                    packet.information_elements()
                );
                match capturing.then(|| sessions.indicated(&packet)).flatten() {
                    Some(session) => give(Some(session), Disposition::Tunnel),
                    None => give(None, discarded(Reason::NamesNoTunnel)),
                }
                continue;
            }
            message_type => {
                counters.ignored_messages.fetch_add(1, Ordering::Relaxed);
                debug!("UPF ignored message type {message_type} from {from}");
                if capturing {
                    let (tunnel, disposition) = match message_type {
                        MessageType::END_MARKER | MessageType::TUNNEL_STATUS => {
                            match sessions.get(packet.teid) {
                                Ok(session) => (Some(session), Disposition::Tunnel),
                                Err(_) => (None, discarded(Reason::NoTunnel)),
                            }
                        }
                        MessageType::ECHO_RESPONSE => (None, discarded(Reason::NoRequest)),
                        MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION => {
                            let listed = packet.information_elements().is_ok_and(|elements| {
                                elements.iter().any(|element| {
                                    matches!(
                                        element,
                                        InformationElement::ExtensionHeaderTypeList(_)
                                    )
                                })
                            });
                            match listed {
                                true => (None, Disposition::Path),
                                false => (None, discarded(Reason::MissingIe)),
                            }
                        }
                        _ => (None, discarded(Reason::UnknownType)),
                    };
                    give(tunnel, disposition);
                }
                continue;
            }
        }
        let Ok((session, installation)) = route.unwrap_or_else(|| sessions.lookup(packet.teid))
        else {
            debug!(
                "UPF G-PDU for unknown TEID {:#010x} from {from}",
                packet.teid
            );
            let reply = socket.unknown_teid(packet.teid, from).await;
            if capturing {
                capture.give_whole(true, &whole, None, discarded(Reason::NoTunnel), reply);
            }
            continue;
        };
        let captured = capturing && sessions.captured(packet.teid);
        let give = |disposition| {
            let datagram = || whole.captured(Some(session), disposition, None);
            if !capture.give(Class::TunnelGPdu, datagram) {
                sessions.capture_drop(packet.teid);
            }
        };
        if congested_not_ect {
            socket.congested_not_ect();
            debug!(
                "UPF dropped a G-PDU of TEID {:#010x} from {from} marked Congestion Experienced \
                 around a packet that is not ECN-capable (RFC 6040 §4.2)",
                packet.teid
            );
            if captured {
                give(discarded(Reason::NotEcnCapable));
            }
            continue;
        }
        if !session.admits_uplink(&packet) {
            counters.uplink_filter_drops.fetch_add(1, Ordering::Relaxed);
            if captured {
                give(discarded(Reason::UplinkFilter));
            }
            continue;
        }
        let gateway = match &*packet.payload {
            // Such a G-PDU only carries extension headers.
            [] => None,
            payload if !session.carries(payload) => {
                counters.other_family_drops.fetch_add(1, Ordering::Relaxed);
                debug!(
                    "UPF dropped a T-PDU of uplink TEID {:#010x}, of an IP version that its \
                     session does not have",
                    packet.teid
                );
                Some(None)
            }
            payload if session.ethernet => neighbors(payload),
            payload => (session.ipv6_prefix).and_then(|prefix| neighbor_discovery(payload, prefix)),
        };
        let mut disposition = Disposition::Tunnel;
        if let Some(answer) = gateway {
            if !session.carries(&packet.payload) {
                disposition = discarded(Reason::OtherFamily);
            }
            if let Some(answer) = answer
                && let Err(error) = (sessions.send(&socket, packet.teid, true, None, &answer)).await
            {
                debug!(
                    "UPF answer on uplink TEID {:#010x} failed: {error}",
                    packet.teid
                );
            }
        } else if session.relay {
            disposition = relay_on(&sessions, &socket, &packet, installation).await;
        } else {
            let written = write_to_tun(&sessions, packet.teid, &packet.payload).await;
            if let Some(Err(_)) = written {
                disposition = discarded(Reason::TunWrite);
            } else if written.is_none()
                && !sessions.no_echo.load(Ordering::Relaxed)
                && let Some(reply) = match session.ethernet {
                    true => echo_frame(&packet.payload),
                    false => echo_service(&packet.payload),
                }
                && let Err(error) = (sessions.send(
                    &socket,
                    packet.teid,
                    true,
                    Some((installation, &packet)),
                    &reply,
                ))
                .await
            {
                debug!(
                    "UPF echo reply on uplink TEID {:#010x} failed: {error}",
                    packet.teid
                );
            }
        }
        if captured {
            give(disposition);
            continue;
        }
        socket.observe(&tx, || UplinkPacket {
            installation,
            uplink_teid: packet.teid,
            from,
            packet: packet.into_owned(),
        });
    }
}

// Sends a message of a relay to its peer.
async fn relay_on(
    sessions: &Sessions,
    socket: &DatagramSocket,
    packet: &Packet<'_>,
    installation: u64,
) -> Disposition {
    let sent = sessions
        .send_gpdu(socket, packet.teid, true, Some(installation), |peer| {
            let mut forwarded = packet.clone();
            forwarded.teid = peer.remote.teid;
            forwarded.extension_headers.retain_for_relay();
            forwarded
        })
        .await;
    let Err(error) = sent else {
        return Disposition::Tunnel;
    };
    (socket.counters().relay_drops).fetch_add(1, Ordering::Relaxed);
    debug!(
        "UPF relay on local TEID {:#010x} failed: {error}",
        packet.teid
    );
    Disposition::Discarded(Reason::RelaySend)
}

// The router of an IPv6 session. `None` for a packet that is not Neighbor
// Discovery, and `Some(None)` for a message without an answer. The
// advertisement follows TS 29.061 §11.2.1.3.2: M, O and L clear, A set,
// infinite lifetimes. Invalid messages (RFC 4861 §6.1, §7.1) and other
// addresses get no answer.
fn neighbor_discovery(packet: &[u8], prefix: Ipv6Addr) -> Option<Option<Vec<u8>>> {
    let request = Icmpv6::decode(packet).ok()?;
    if !request.message.is_neighbor_discovery() {
        return None;
    }
    if request.validate().is_err() {
        return Some(None);
    }
    let answer = match request.message {
        Icmpv6Message::RouterSolicitation(_) => {
            let mut information = PrefixInformation::new(prefix, 64);
            information.on_link = false;
            information.valid_lifetime = u32::MAX;
            information.preferred_lifetime = u32::MAX;
            let advertisement = RouterAdvertisement {
                router_lifetime: ROUTER_LIFETIME,
                prefixes: vec![information],
                ..RouterAdvertisement::default()
            };
            Icmpv6::new(ROUTER_ADDRESS, icmp::ALL_NODES, advertisement)
        }
        Icmpv6Message::NeighborSolicitation(solicitation)
            if solicitation.target == ROUTER_ADDRESS =>
        {
            let mut advertisement = NeighborAdvertisement::new(ROUTER_ADDRESS);
            advertisement.router = true;
            advertisement.override_flag = true;
            let destination = match request.source.is_unspecified() {
                true => icmp::ALL_NODES,
                false => {
                    advertisement.solicited = true;
                    request.source
                }
            };
            Icmpv6::new(ROUTER_ADDRESS, destination, advertisement)
        }
        _ => return Some(None),
    };
    Some(answer.encode().ok())
}

// Answers ARP and Neighbor Solicitations in an Ethernet session, for any
// address. `None` for another frame, and `Some(None)` for a message without an
// answer. Probes of the UE's own address (RFC 5227, RFC 4862 §5.4) get none, so
// that the UE does not see its address in use.
pub(crate) fn neighbors(frame: &[u8]) -> Option<Option<Vec<u8>>> {
    let frame = Frame::parse(frame)?;
    match frame.ethertype? {
        ethernet::ETHERTYPE_ARP => {
            let request = frame.payload.first_chunk::<28>()?;
            // Ethernet and IPv4, a request
            if request[..8] != [0, 1, 0x08, 0, 6, 4, 0, 1] {
                return None;
            }
            let (sender, target) = (&request[8..18], &request[24..28]);
            if sender[6..] == [0; 4] || sender[6..] == *target {
                return Some(None);
            }
            let mut reply = [0, 1, 0x08, 0, 6, 4, 0, 2].to_vec();
            reply.extend_from_slice(&ETHERNET_ADDRESS);
            reply.extend_from_slice(target);
            reply.extend_from_slice(sender);
            let to = sender[..6].try_into().ok()?;
            Some(Some(frame.answer(
                to,
                ETHERNET_ADDRESS,
                ethernet::ETHERTYPE_ARP,
                &reply,
            )))
        }
        ethernet::ETHERTYPE_IPV6 => {
            let request = Icmpv6::decode(frame.payload).ok()?;
            let Icmpv6Message::NeighborSolicitation(solicitation) = &request.message else {
                return None;
            };
            if request.validate().is_err() || request.source.is_unspecified() {
                return Some(None);
            }
            let mut advertisement = NeighborAdvertisement::new(solicitation.target);
            advertisement.solicited = true;
            advertisement.override_flag = true;
            advertisement.target_link_layer_address = Some(ETHERNET_ADDRESS.to_vec());
            let answer = Icmpv6::new(solicitation.target, request.source, advertisement);
            let answer = answer.encode().ok()?;
            let to = frame.source;
            Some(Some(frame.answer(
                to,
                ETHERNET_ADDRESS,
                ethernet::ETHERTYPE_IPV6,
                &answer,
            )))
        }
        _ => None,
    }
}

/// Builds the test UPF's reply to an Ethernet frame without sending it.
///
/// The reply carries the packet from [`echo_service`]. It keeps the VLAN tags
/// and swaps the MAC addresses. A reply to a group address uses
/// [`ETHERNET_ADDRESS`] as its source.
///
/// Returns `None` if the frame cannot be read or the service has no reply.
pub fn echo_frame(frame: &[u8]) -> Option<Vec<u8>> {
    let frame = Frame::parse(frame)?;
    let ethertype = frame.ethertype?;
    if ![ethernet::ETHERTYPE_IPV4, ethernet::ETHERTYPE_IPV6].contains(&ethertype) {
        return None;
    }
    let reply = echo_service(frame.payload)?;
    let from = match frame.destination[0] & 1 {
        0 => frame.destination,
        _ => ETHERNET_ADDRESS,
    };
    Some(frame.answer(frame.source, from, ethertype, &reply))
}

// `None` if the session has no TUN.
#[cfg_attr(
    not(all(target_os = "linux", feature = "tun")),
    allow(unused_variables)
)]
async fn write_to_tun(
    sessions: &Sessions,
    uplink_teid: u32,
    packet: &[u8],
) -> Option<io::Result<()>> {
    #[cfg(all(target_os = "linux", feature = "tun"))]
    if let Some(port) = sessions.tun(uplink_teid) {
        // A G-PDU without a T-PDU has nothing for Linux.
        if packet.is_empty() {
            return Some(Ok(()));
        }
        let written = port.send(packet).await.map(drop);
        if let Err(error) = &written {
            debug!("UPF TUN {} write failed: {error}", port.name());
        }
        return Some(written);
    }
    None
}

#[cfg(all(target_os = "linux", feature = "tun"))]
async fn forward_tun_downlink(
    port: TunPort,
    socket: Lent,
    sessions: Arc<Sessions>,
    uplink_teid: u32,
) {
    let mut buffer = vec![0; 65536];
    loop {
        let size = match port.recv(&mut buffer).await {
            Ok(size) => size,
            Err(error) => {
                warn!("UPF TUN {} read failed: {error}", port.name());
                return;
            }
        };
        let sent = (sessions.send(&socket, uplink_teid, true, None, &buffer[..size])).await;
        match sent.map_err(|error| (error.kind(), error)) {
            Ok(()) | Err((io::ErrorKind::NotConnected, _)) => {}
            Err((io::ErrorKind::NotFound | io::ErrorKind::BrokenPipe, _)) => return,
            Err((_, error)) => warn!("UPF TUN {} downlink failed: {error}", port.name()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_uplink_rule_distinguishes_empty_absent_and_zero_qfis() {
        let session = Session::new(
            1,
            RemoteTunnel::new("192.0.2.1:2152".parse().unwrap(), 2),
            9,
        );
        let plain = Packet::g_pdu(1, b"");
        let zero = Packet::uplink(1, 0, b"");
        let high = Packet::uplink(1, 63, b"");
        assert!(session.admits_uplink(&plain));
        assert!(session.admits_uplink(&zero));
        let none = session.with_uplink_qfis([]).unwrap();
        assert!(!none.admits_uplink(&plain));
        assert!(!none.admits_uplink(&zero));
        let set = none.with_uplink_qfis([0, 0, 63]).unwrap();
        assert!(!set.admits_uplink(&plain));
        assert!(set.admits_uplink(&zero));
        assert!(set.admits_uplink(&high));
        assert!(!set.with_uplink_qfis([5]).unwrap().admits_uplink(&high));
        assert_eq!(
            set.with_uplink_qfis([5, 64]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn an_uplink_prefix_uses_only_the_chosen_bits_and_needs_a_complete_packet() {
        let session = Session::s1_u(1, RemoteTunnel::new("192.0.2.1:2152".parse().unwrap(), 0));
        let addr = "2001:db8:1::1".parse::<Ipv6Addr>().unwrap();
        let mut bytes = [0; 40];
        bytes[0] = 0x60;
        bytes[6] = 59;
        bytes[8..24].copy_from_slice(&addr.octets());
        let exact = session.with_uplink_ipv6(addr, 128).unwrap();
        assert!(exact.admits_uplink(&Packet::g_pdu(1, &bytes[..])));
        bytes[23] ^= 1;
        assert!(!exact.admits_uplink(&Packet::g_pdu(1, &bytes[..])));
        let any = session.with_uplink_ipv6(Ipv6Addr::UNSPECIFIED, 0).unwrap();
        assert!(any.admits_uplink(&Packet::g_pdu(1, &bytes[..])));
        assert!(!any.admits_uplink(&Packet::g_pdu(1, &bytes[..39])));
        bytes[5] = 1;
        assert!(!any.admits_uplink(&Packet::g_pdu(1, &bytes[..])));
        assert_eq!(
            session.with_uplink_ipv6(addr, 129).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let ipv4 = exact.with_uplink_ipv4(Ipv4Addr::LOCALHOST);
        assert!(!ipv4.admits_uplink(&Packet::g_pdu(1, &[0x45][..])));
        assert!(!ipv4.admits_uplink(&Packet::g_pdu(1, b"")));
    }

    #[test]
    fn an_uplink_packet_prints_its_teid_its_sender_and_its_packet() {
        let packet = Packet::g_pdu(0x1234, b"ip".to_vec());
        let uplink = UplinkPacket {
            installation: 1,
            uplink_teid: 0x1234,
            from: "192.0.2.1:2152".parse().unwrap(),
            packet: packet.clone(),
        };
        assert_eq!(
            format!("{uplink:?}"),
            format!(
                "UplinkPacket {{ uplink_teid: 0x00001234, from: 192.0.2.1:2152, packet: {packet:?} }}"
            )
        );
    }

    #[cfg(all(target_os = "linux", feature = "tun"))]
    #[tokio::test]
    async fn a_relay_has_no_tun_slot() {
        let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let relay = Session::relay(1, RemoteTunnel::new("127.0.0.1:2152".parse().unwrap(), 2));
        upf.set_session(relay).unwrap();
        let mut entries = lock(&upf.shared.sessions.entries);
        let error = tun_slot(&mut entries, 1).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[tokio::test]
    async fn a_stopped_upf_rejects_sessions_on_every_clone() {
        let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let other = upf.clone();
        let session = Session::s1_u(1, RemoteTunnel::new("127.0.0.1:2152".parse().unwrap(), 2));
        upf.set_session(session).unwrap();
        upf.shutdown().await.unwrap();

        let error = other.set_session(session).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(lock(&upf.shared.sessions.entries).is_empty());
    }

    #[tokio::test]
    async fn a_stopped_upf_is_not_running_before_its_task_ends() {
        let (upf, _) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        assert!(upf.is_running());
        upf.shared.sessions.stop();
        assert!(!upf.shared.worker.is_finished());
        assert!(!upf.is_running());
    }
}
