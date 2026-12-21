//! A user-plane test peer: the other end of the tunnels of a gNB on N3, or
//! of an eNB on S1-U, for testing that side or a GTP-U tool without a core
//! network. It is not a UPF: the caller sets its sessions, and there is no
//! PFCP, QoS or charging.
//!
//! [`UpfSimulator`] is a GTP-U socket whose sessions are set with
//! [`set_session`](UpfSimulator::set_session): a PDU session of N3
//! ([`Session::new`]) or an E-RAB of S1-U ([`Session::s1_u`]), of IPv4,
//! IPv6 or both, or of Ethernet. Uplink packets go to an echo service, which
//! reflects IPv4 UDP and answers ICMP and ICMPv6 Echo Requests, or to the
//! TUN that `attach_tun` gives the session. The test peer is the gateway of
//! an IPv6 session: it answers its Router Solicitations and the Neighbor
//! Solicitations of its own address, from [`ROUTER_ADDRESS`]. On an
//! Ethernet session it answers ARP and Neighbor Solicitations for any
//! address from [`ETHERNET_ADDRESS`], and its echo service answers in
//! frames.
//! [`set_echo_service`](UpfSimulator::set_echo_service) turns the echo
//! service off, for a program that answers the UE itself.
//! [`send_downlink`](UpfSimulator::send_downlink) sends a packet to the UE.
//! The receiver of [`bind`](UpfSimulator::bind) observes the uplink G-PDUs.
//!
//! [`switch_downlink`](UpfSimulator::switch_downlink) moves a session's
//! downlink to another gNB address and TEID and sends an End Marker on the old
//! path. [`suspend_downlink`](UpfSimulator::suspend_downlink) stops a
//! session's downlink, as the release of its access resources does.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinHandle};
use tracing::{debug, warn};

use crate::datagram::{DatagramSocket, Outcome, Taken};
use crate::ethernet::{self, Frame};
use crate::icmp::{Icmpv6, Icmpv6Message, NeighborAdvertisement};
use crate::icmp::{PrefixInformation, RouterAdvertisement};
use crate::path::{self, lock};
use crate::tap::{Class, Disposition, Reason, Tap, TapStats, TappedDatagram};
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::tun::{TunConfig, TunPort};
use crate::types::Teid;
use crate::{InformationElement, MessageType, OwnedPacket, Packet, ReceiveStats, icmp, ip};

/// The link-local address from which the test peer answers, as the gateway
/// of an IPv6 session, the UE's Router and Neighbor Solicitations. A core
/// gives the UE's link-local address another interface identifier than 1,
/// as TS 29.061 §11.2.1.3.2 has it choose one that does not conflict with
/// the gateway's.
pub const ROUTER_ADDRESS: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// The MAC address from which the test peer answers on an Ethernet session,
/// as the remote end of each address that the UE asks for: a locally
/// administered unicast address.
pub const ETHERNET_ADDRESS: [u8; 6] = [0x02, 0, 0, 0, 0, 0xfe];

/// The Router Lifetime of the test peer's Router Advertisements: three
/// times the MaxRtrAdvInterval that TS 29.061 §11.2.1.3.4 gives, 21,600 s,
/// as RFC 4861 §6.2.1 sets it by default and RFC 8319 allows.
const ROUTER_LIFETIME: u16 = 64_800;

/// The tunnels of one PDU session on N3, or of one E-RAB on S1-U. `Debug`
/// prints the TEIDs in hexadecimal.
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> std::io::Result<()> {
/// use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
///
/// let (peer, _observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap()).await?;
///
/// // The peer receives the uplink on TEID 0x1001, and sends the downlink to the
/// // gNB at its N3 address on TEID 0x2002, in QoS flow 9
/// let gnb = "127.0.0.1:2152".parse().unwrap();
/// let session = Session::new(0x1001, 0x2002, gnb, 9);
/// peer.set_session(session)?;
/// assert_eq!(
///     format!("{session:?}"),
///     "Session { uplink_teid: 0x00001001, downlink_teid: 0x00002002, \
///      gnb_address: 127.0.0.1:2152, qfi: Some(9), ipv4: true, ipv6: true, \
///      ipv6_prefix: None, ethernet: false }"
/// );
///
/// // A QFI has six bits
/// assert!(peer.set_session(Session::new(0x1001, 0x2002, gnb, 64)).is_err());
///
/// // An IPv4v6 session whose gateway the peer is: it advertises the /64 to
/// // the UE
/// let ipv4v6 = session.with_ipv6("2001:db8:64:1::".parse().unwrap());
/// peer.set_session(ipv4v6)?;
///
/// // An IPv4 session: the peer drops its IPv6 packets
/// peer.set_session(session.without_ipv6())?;
///
/// // An E-RAB of an eNB, whose downlink has no QoS flow
/// let enb = "127.0.0.2:2152".parse().unwrap();
/// assert_eq!(Session::s1_u(0x1002, 0x2003, enb).qfi, None);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct Session {
    /// The TEID the test peer receives uplink G-PDUs on.
    pub uplink_teid: u32,
    /// The TEID the gNB receives downlink G-PDUs on.
    pub downlink_teid: u32,
    /// The RAN node's address: a gNB's on N3, an eNB's on S1-U.
    pub gnb_address: SocketAddr,
    /// The QoS flow of downlink G-PDUs, 0..=63, which their PDU Session
    /// Container carries (TS 38.415); none on S1-U, whose G-PDUs have no
    /// such container.
    pub qfi: Option<u8>,
    /// Whether the session carries IPv4: it does but where
    /// [`without_ipv4`](Self::without_ipv4) says otherwise.
    pub ipv4: bool,
    /// Whether the session carries IPv6: it does but where
    /// [`without_ipv6`](Self::without_ipv6) says otherwise.
    pub ipv6: bool,
    /// The /64 of the session's IPv6, whose gateway the test peer is: it
    /// advertises the prefix to the UE. None where the peer carries the
    /// session's IPv6 without being its gateway, or the session has none.
    pub ipv6_prefix: Option<Ipv6Addr>,
    /// Whether the session is an Ethernet PDU session, whose T-PDUs are
    /// Ethernet frames ([`ethernet`](Self::ethernet)).
    pub ethernet: bool,
}

impl Session {
    /// A PDU session on N3 with these tunnels, of QoS flow `qfi`, which
    /// carries IPv4 and IPv6. A QFI above 63 is refused where the session
    /// is given to the test peer, [`set_session`](UpfSimulator::set_session).
    pub fn new(uplink_teid: u32, downlink_teid: u32, gnb_address: SocketAddr, qfi: u8) -> Self {
        Self {
            uplink_teid,
            downlink_teid,
            gnb_address,
            qfi: Some(qfi),
            ipv4: true,
            ipv6: true,
            ipv6_prefix: None,
            ethernet: false,
        }
    }

    /// An E-RAB on S1-U with these tunnels, toward the eNB at
    /// `enb_address`, which carries IPv4 and IPv6: its downlink G-PDUs have
    /// no PDU Session Container.
    pub fn s1_u(uplink_teid: u32, downlink_teid: u32, enb_address: SocketAddr) -> Self {
        Self {
            uplink_teid,
            downlink_teid,
            gnb_address: enb_address,
            qfi: None,
            ipv4: true,
            ipv6: true,
            ipv6_prefix: None,
            ethernet: false,
        }
    }

    /// The session with IPv6, of the /64 `prefix`, whose gateway the test
    /// peer is: it answers the UE's Router Solicitation with a Router
    /// Advertisement of the prefix. A prefix whose last 64 bits are not 0
    /// is refused where the session is given to the test peer.
    pub fn with_ipv6(mut self, prefix: Ipv6Addr) -> Self {
        self.ipv6 = true;
        self.ipv6_prefix = Some(prefix);
        self
    }

    /// The session without IPv4, as an IPv6 PDU session or PDN connection
    /// is: its IPv4 packets are dropped. A session without either family
    /// is refused where it is given to the test peer.
    pub fn without_ipv4(mut self) -> Self {
        self.ipv4 = false;
        self
    }

    /// The session without IPv6, as an IPv4 PDU session or PDN connection
    /// is: its IPv6 packets are dropped, and it has no prefix.
    pub fn without_ipv6(mut self) -> Self {
        self.ipv6 = false;
        self.ipv6_prefix = None;
        self
    }

    /// The session as an Ethernet PDU session (TS 23.501 §5.6.10.2), of
    /// neither IPv4 nor IPv6: its T-PDUs are Ethernet frames. The test peer
    /// answers the UE's ARP requests and Neighbor Solicitations for any
    /// address from [`ETHERNET_ADDRESS`], but those of a UE that checks its
    /// own address (RFC 5227, RFC 4862 §5.4), and its echo service answers
    /// the UDP and the Echo Requests of a frame in a frame, with the MAC
    /// addresses swapped and the tags kept. It has no TUN.
    pub fn ethernet(mut self) -> Self {
        self.ipv4 = false;
        self.ipv6 = false;
        self.ipv6_prefix = None;
        self.ethernet = true;
        self
    }

    /// Whether the session carries the T-PDU `packet`: an IP packet by its
    /// version, and any frame of an Ethernet session.
    fn carries(&self, packet: &[u8]) -> bool {
        if self.ethernet {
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
        f.debug_struct("Session")
            .field("uplink_teid", &Teid(self.uplink_teid))
            .field("downlink_teid", &Teid(self.downlink_teid))
            .field("gnb_address", &self.gnb_address)
            .field("qfi", &self.qfi)
            .field("ipv4", &self.ipv4)
            .field("ipv6", &self.ipv6)
            .field("ipv6_prefix", &self.ipv6_prefix)
            .field("ethernet", &self.ethernet)
            .finish()
    }
}

/// An uplink G-PDU of a session, as the test peer received it.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UplinkPacket {
    /// The session's uplink TEID.
    pub uplink_teid: u32,
    /// The gNB address it came from, IPv4 rather than IPv4-mapped.
    pub from: SocketAddr,
    /// The G-PDU: its payload is the UE's IP packet.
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

/// A user-plane test peer on one GTP-U socket, for the PDU sessions of N3
/// and the E-RABs of S1-U.
///
/// A task answers Echo Requests, sends an Error Indication for a G-PDU on
/// an unknown uplink TEID, within the limit of replies of an
/// [`Endpoint`](crate::Endpoint), and passes a session's uplink T-PDUs on:
/// to its TUN if it has one, else the echo service, which reflects IPv4
/// UDP and ICMP and ICMPv6 Echo Request packets, unless
/// [`set_echo_service`](Self::set_echo_service) turned it off. The TEID
/// alone identifies a session, whatever address the gNB sends from. Clones
/// share the socket and sessions; the task stops and the TUNs close when the
/// last clone is dropped. Must be used within a Tokio runtime.
///
/// Downlink sends and path switches of a session are not ordered with each
/// other: a program that needs a send to come before or after an End Marker
/// waits for one call before it makes the other.
///
/// ```
/// use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
/// use oxirush_gtp_u::{Packet, ip};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> std::io::Result<()> {
/// let (peer, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap()).await?;
/// // The gNB under test: here a socket that sends and receives G-PDUs.
/// let gnb = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
/// peer.set_session(Session::new(0x1001, 0x2001, gnb.local_addr()?, 9))?;
///
/// let (ue, server) = ("10.45.0.2:4000".parse().unwrap(), "192.0.2.1:7".parse().unwrap());
/// let uplink = Packet::uplink(0x1001, 9, ip::udp(ue, server, b"hello")?);
/// gnb.send_to(&uplink.encode()?, peer.local_addr()?).await?;
/// assert_eq!(observed.recv().await.unwrap().packet, uplink);
///
/// // The echo service answers on the session's downlink tunnel.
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
    tap: Arc<Tap<Session>>,
    worker: AbortHandle,
    receiver: tokio::sync::Mutex<Option<JoinHandle<io::Result<()>>>>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.sessions.stop();
        self.worker.abort();
    }
}

/// The sessions by uplink TEID, with their TUNs.
#[derive(Default)]
struct Sessions {
    entries: Mutex<HashMap<u32, Entry>>,
    stopped: AtomicBool,
    /// Whether a session without a TUN has no echo service.
    no_echo: AtomicBool,
}

struct Entry {
    session: Session,
    /// The downlink packets dropped since the session was suspended, if it
    /// is.
    suspended: Option<u64>,
    /// The G-PDUs that found the tap full, where the tap has those of the
    /// session.
    tapped: Option<u64>,
    #[cfg(all(target_os = "linux", feature = "tun"))]
    tun: Option<TunAttachment>,
}

/// A session's TUN and the task that reads it. Dropping it closes the TUN.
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
    /// Stop, and close the TUNs: they go once the lock is released, as
    /// closing one is netlink I/O.
    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        let _entries = std::mem::take(&mut *lock(&self.entries));
    }

    /// Whether the session of `uplink_teid` carries IP packets: one of no
    /// session counts as one of IP packets.
    fn carries_ip(&self, uplink_teid: u32) -> bool {
        let entries = lock(&self.entries);
        (entries.get(&uplink_teid)).is_none_or(|entry| !entry.session.ethernet)
    }

    fn get(&self, uplink_teid: u32) -> io::Result<Session> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err(stopped());
        }
        lock(&self.entries)
            .get(&uplink_teid)
            .map(|entry| entry.session)
            .ok_or_else(|| unknown_session(uplink_teid))
    }

    /// The session of `uplink_teid`, which has a downlink path:
    /// [`NotConnected`](io::ErrorKind::NotConnected) for a suspended
    /// session, whose packet is counted where `drop` says so.
    fn downlink(&self, uplink_teid: u32, drop: bool) -> io::Result<Session> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err(stopped());
        }
        let mut entries = lock(&self.entries);
        let entry = entries
            .get_mut(&uplink_teid)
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

    /// Whether the tap has the G-PDUs of session `uplink_teid`.
    fn tapped(&self, uplink_teid: u32) -> bool {
        lock(&self.entries)
            .get(&uplink_teid)
            .is_some_and(|entry| entry.tapped.is_some())
    }

    /// Count a G-PDU of session `uplink_teid` that found the tap full.
    fn tap_drop(&self, uplink_teid: u32) {
        if let Some(entry) = lock(&self.entries).get_mut(&uplink_teid)
            && let Some(drops) = &mut entry.tapped
        {
            *drops += 1;
        }
    }

    /// The session that `packet`, which the socket discarded, names: that
    /// of its TEID, or the one whose downlink end an Error Indication names.
    fn named(&self, packet: &Packet<'_>) -> Option<Session> {
        match packet.message_type {
            MessageType::G_PDU | MessageType::END_MARKER | MessageType::TUNNEL_STATUS => {
                self.get(packet.teid).ok()
            }
            MessageType::ERROR_INDICATION => self.indicated(packet),
            _ => None,
        }
    }

    /// The session whose downlink end the Error Indication `packet` names:
    /// the RAN node's TEID and address. A suspended session has none.
    fn indicated(&self, packet: &Packet<'_>) -> Option<Session> {
        let elements = packet.information_elements().ok()?;
        let teid = elements.iter().find_map(|element| match element {
            InformationElement::TeidDataI(teid) => Some(*teid),
            _ => None,
        })?;
        let peer = elements.iter().find_map(|element| match element {
            InformationElement::GtpUPeerAddress(address) => Some(address.to_canonical()),
            _ => None,
        })?;
        let entries = lock(&self.entries);
        // Of several sessions to that end, the first by uplink TEID.
        (entries.values())
            .filter(|entry| {
                entry.suspended.is_none()
                    && entry.session.downlink_teid == teid
                    && entry.session.gnb_address.ip().to_canonical() == peer
            })
            .map(|entry| entry.session)
            .min_by_key(|session| session.uplink_teid)
    }

    /// The TUN of session `uplink_teid`, if it has one.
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
    /// Bind the N3 socket to `address`. The receiver observes the sessions'
    /// uplink G-PDUs; it is best effort and never delays forwarding. While
    /// a [`tap`](Self::tap) is open, it has those that the tap does not
    /// have.
    ///
    /// The address must be specific, so replies leave from the address
    /// the request reached (TS 29.281 §4.4.3). Wildcard addresses return
    /// [`InvalidInput`](io::ErrorKind::InvalidInput).
    pub async fn bind(address: SocketAddr) -> io::Result<(Self, mpsc::Receiver<UplinkPacket>)> {
        let socket = Arc::new(DatagramSocket::bind(address).await?);
        let sessions = Arc::new(Sessions::default());
        let tap = Arc::new(Tap::new());
        let (tx, rx) = mpsc::channel(256);
        let task = tokio::spawn(receive(socket.clone(), sessions.clone(), tap.clone(), tx));
        let shared = Shared {
            socket,
            sessions,
            tap,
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

    /// The socket's local address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared.socket.local_addr()
    }

    /// Send the Error Indications and the Supported Extension Headers
    /// Notifications to `port` of the peer that drew them. It is 2152 by
    /// default, as TS 29.281 §4.4.2.4 and §4.4.2.5 have it; another port
    /// departs from them, for RAN nodes that share an address. An Echo
    /// Response goes to the port of its request in any case (§4.4.2.2).
    pub fn set_indication_and_notification_port(&self, port: u16) {
        self.shared.socket.set_indication_port(port);
    }

    /// Send `octets` from the test peer's socket as they are, whether or
    /// not they are a message, without a session.
    ///
    /// # Errors
    ///
    /// [`BrokenPipe`](io::ErrorKind::BrokenPipe) once the test peer is shut
    /// down.
    pub async fn send_octets(&self, octets: &[u8], to: SocketAddr) -> io::Result<()> {
        if !self.is_running() {
            return Err(stopped());
        }
        self.shared.socket.send_octets(octets, to).await
    }

    /// Whether the receive task is running and shutdown has not been requested.
    pub fn is_running(&self) -> bool {
        !self.shared.sessions.stopped.load(Ordering::Relaxed) && !self.shared.worker.is_finished()
    }

    /// A snapshot of receive and observer queue counters shared by all clones.
    pub fn stats(&self) -> ReceiveStats {
        self.shared.socket.stats()
    }

    /// A receiver of the datagrams that the socket receives, as
    /// [`Endpoint::tap`](crate::Endpoint::tap) has them, with the session
    /// that each names as it was when the datagram came: a G-PDU, an End
    /// Marker or a Tunnel Status by its uplink TEID, an Error Indication by
    /// the session's downlink end, which a suspended session does not have.
    /// The tap has the G-PDUs of the sessions that
    /// [`tap_session`](Self::tap_session) asked for.
    pub fn tap(&self) -> mpsc::Receiver<TappedDatagram<Session>> {
        self.shared.tap.open()
    }

    /// Whether the tap has the G-PDUs of session `uplink_teid`. The session
    /// keeps it when [`set_session`](Self::set_session) gives its uplink
    /// TEID a session again, and loses it when it is removed.
    ///
    /// # Errors
    ///
    /// [`NotFound`](io::ErrorKind::NotFound) for no such session.
    pub fn tap_session(&self, uplink_teid: u32, on: bool) -> io::Result<()> {
        let mut entries = lock(&self.shared.sessions.entries);
        let entry = entries
            .get_mut(&uplink_teid)
            .ok_or_else(|| unknown_session(uplink_teid))?;
        if on {
            entry.tapped.get_or_insert(0);
        } else {
            entry.tapped = None;
        }
        Ok(())
    }

    /// The G-PDUs of session `uplink_teid` that found the tap full since
    /// [`tap_session`](Self::tap_session) asked for them; `None` for a
    /// session whose G-PDUs the tap does not have.
    pub fn tap_session_drops(&self, uplink_teid: u32) -> Option<u64> {
        lock(&self.shared.sessions.entries)
            .get(&uplink_teid)?
            .tapped
    }

    /// The datagrams that the taps of the socket dropped, by class.
    pub fn tap_stats(&self) -> TapStats {
        self.shared.tap.stats()
    }

    /// Stop the receive task for all clones, close the TUNs as best it can,
    /// logging what it could not remove, and wait for the task. The UDP
    /// socket stays bound until the last clone is dropped.
    pub async fn shutdown(&self) -> io::Result<()> {
        self.shared.sessions.stop();
        self.shared.worker.abort();
        let Some(task) = self.shared.receiver.lock().await.take() else {
            return Ok(());
        };
        match task.await {
            Ok(result) => result,
            Err(error) if error.is_cancelled() => Ok(()),
            Err(error) => Err(io::Error::other(error)),
        }
    }

    /// Provision a session, replacing one with the same uplink TEID and
    /// closing its TUN. Use [`switch_downlink`](Self::switch_downlink) for a
    /// handover that keeps the session's TUN.
    ///
    /// # Errors
    ///
    /// [`InvalidInput`](io::ErrorKind::InvalidInput) if `session.qfi` is
    /// above 63, as [`Endpoint::install`](crate::Endpoint::install)
    /// returns, if its IPv6 prefix is no /64 or it has a prefix without
    /// IPv6, or if it has neither IPv4 nor IPv6 and is no Ethernet session,
    /// or both and is one: the session that the uplink TEID had, if any,
    /// then stays as it was. The error for the QFI holds the codec's
    /// [`Error::OutOfRange`](crate::Error::OutOfRange), which is what
    /// encoding a G-PDU with it returns.
    pub fn set_session(&self, session: Session) -> io::Result<()> {
        if let Some(qfi) = session.qfi {
            path::qfi(qfi)?;
        }
        let invalid = |why: String| Err(io::Error::new(io::ErrorKind::InvalidInput, why));
        match session.ipv6_prefix {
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
        let tapped = (entries.get(&session.uplink_teid)).and_then(|entry| entry.tapped);
        let entry = Entry {
            session,
            suspended: None,
            tapped,
            #[cfg(all(target_os = "linux", feature = "tun"))]
            tun: None,
        };
        // The TUN of the session it replaces closes once the lock is released.
        let _replaced = entries.insert(session.uplink_teid, entry);
        drop(entries);
        Ok(())
    }

    /// The session of `uplink_teid`, with its current downlink path.
    pub fn session(&self, uplink_teid: u32) -> Option<Session> {
        self.shared.sessions.get(uplink_teid).ok()
    }

    /// Move a session's downlink to `downlink_teid` at `gnb_address`, as
    /// after a handover, and send an End Marker on the old path (TS 23.502
    /// §4.9.1.2.2). The session is switched before the marker is sent, and
    /// stays switched when the send fails, whose error is returned. Switching
    /// to the path that the session has sends nothing, and so does giving a
    /// suspended session a path again: it had no path in use.
    pub async fn switch_downlink(
        &self,
        uplink_teid: u32,
        gnb_address: SocketAddr,
        downlink_teid: u32,
    ) -> io::Result<()> {
        if !self.is_running() {
            return Err(stopped());
        }
        let old = {
            let mut entries = lock(&self.shared.sessions.entries);
            let entry = entries
                .get_mut(&uplink_teid)
                .ok_or_else(|| unknown_session(uplink_teid))?;
            let old = entry.session;
            entry.session.gnb_address = gnb_address;
            entry.session.downlink_teid = downlink_teid;
            if entry.suspended.take().is_some() {
                return Ok(());
            }
            old
        };
        let new = (path::canonical(gnb_address), downlink_teid);
        if (path::canonical(old.gnb_address), old.downlink_teid) == new {
            return Ok(());
        }
        let marker = Packet::end_marker(old.downlink_teid);
        self.shared.socket.send(&marker, old.gnb_address).await
    }

    /// Whether the echo service answers the uplink T-PDUs of the sessions
    /// that have no TUN: it does unless
    /// [`set_echo_service`](Self::set_echo_service) turned it off.
    pub fn echo_service(&self) -> bool {
        !self.shared.sessions.no_echo.load(Ordering::Relaxed)
    }

    /// Turn the echo service on or off. A program that answers the UE
    /// itself, with [`send_downlink`](Self::send_downlink) after reading
    /// the receiver of [`bind`](Self::bind), turns it off: otherwise the UE
    /// gets the echo of its packet too. The receiver still gets every
    /// uplink G-PDU.
    pub fn set_echo_service(&self, on: bool) {
        self.shared.sessions.no_echo.store(!on, Ordering::Relaxed);
    }

    /// Suspend the downlink of a session, as a UPF does when the access
    /// resources of a PDU session are released (TS 23.502 §4.2.6): the
    /// session keeps its uplink TEID and its TUN, and its uplink G-PDUs are
    /// taken as before. The test peer has no buffer: the replies of the
    /// echo service and what Linux routes to its TUN are dropped, and
    /// counted in
    /// [`suspended_downlink_drops`](Self::suspended_downlink_drops), and
    /// [`send_downlink`](Self::send_downlink) returns
    /// [`NotConnected`](io::ErrorKind::NotConnected).
    /// [`switch_downlink`](Self::switch_downlink) gives the session a path
    /// again; so does [`set_session`](Self::set_session), which closes its
    /// TUN. A session that is suspended already stays so.
    ///
    /// # Errors
    ///
    /// [`NotFound`](io::ErrorKind::NotFound) for no such session.
    pub fn suspend_downlink(&self, uplink_teid: u32) -> io::Result<()> {
        let mut entries = lock(&self.shared.sessions.entries);
        let entry = entries
            .get_mut(&uplink_teid)
            .ok_or_else(|| unknown_session(uplink_teid))?;
        entry.suspended.get_or_insert(0);
        Ok(())
    }

    /// The downlink packets of a suspended session that were dropped since
    /// it was suspended; `None` for a session that is not suspended.
    pub fn suspended_downlink_drops(&self, uplink_teid: u32) -> Option<u64> {
        lock(&self.shared.sessions.entries)
            .get(&uplink_teid)?
            .suspended
    }

    /// Remove a session and close its TUN.
    pub fn remove_session(&self, uplink_teid: u32) {
        // As in `set_session`, the TUN closes once the lock is released.
        let _removed = lock(&self.shared.sessions.entries).remove(&uplink_teid);
    }

    /// Give a session a Linux TUN as N6: its uplink T-PDUs go to Linux, and
    /// what Linux routes to the TUN comes back as downlink G-PDUs.
    ///
    /// # Errors
    ///
    /// [`NotFound`](io::ErrorKind::NotFound) for a session that does not
    /// exist, [`AlreadyExists`](io::ErrorKind::AlreadyExists) for one that
    /// has a TUN, [`BrokenPipe`](io::ErrorKind::BrokenPipe) once the test peer
    /// is shut down, and the errors of [`TunPort::create`]. On an error nothing
    /// of the TUN is left.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub fn attach_tun(&self, uplink_teid: u32, config: TunConfig) -> io::Result<()> {
        if !self.is_running() {
            return Err(stopped());
        }
        let sessions = &self.shared.sessions;
        tun_slot(&mut lock(&sessions.entries), uplink_teid)?;
        let port = TunPort::create(config)?;
        let task = tokio::spawn(forward_tun_downlink(
            port.clone(),
            self.shared.socket.clone(),
            sessions.clone(),
            uplink_teid,
        ));
        let attachment = TunAttachment { port, task };
        // Unless the UPF stopped, or the session went away or got a TUN
        // meanwhile: the attachment then closes once the lock is released.
        let mut entries = lock(&sessions.entries);
        if sessions.stopped.load(Ordering::Relaxed) {
            return Err(stopped());
        }
        *tun_slot(&mut entries, uplink_teid)? = Some(attachment);
        Ok(())
    }

    /// Send an owned or borrowed IP packet to a session's UE as a downlink G-PDU.
    ///
    /// # Errors
    ///
    /// [`NotFound`](io::ErrorKind::NotFound) for no such session, and
    /// [`NotConnected`](io::ErrorKind::NotConnected) for a suspended one
    /// ([`suspend_downlink`](Self::suspend_downlink)).
    pub async fn send_downlink<P: AsRef<[u8]>>(
        &self,
        uplink_teid: u32,
        packet: P,
    ) -> io::Result<()> {
        let session = self.shared.sessions.downlink(uplink_teid, false)?;
        send_downlink(&self.shared.socket, session, packet.as_ref()).await
    }
}

/// The TUN of session `uplink_teid`, which has none.
#[cfg(all(target_os = "linux", feature = "tun"))]
fn tun_slot(
    entries: &mut HashMap<u32, Entry>,
    uplink_teid: u32,
) -> io::Result<&mut Option<TunAttachment>> {
    let entry = entries
        .get_mut(&uplink_teid)
        .ok_or_else(|| unknown_session(uplink_teid))?;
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

/// Send `packet` on the downlink of `session`: the G-PDU of a frame is
/// Not-ECT.
async fn send_downlink(socket: &DatagramSocket, session: Session, packet: &[u8]) -> io::Result<()> {
    let downlink = match session.qfi {
        Some(qfi) => Packet::downlink(session.downlink_teid, qfi, packet),
        None => Packet::g_pdu(session.downlink_teid, packet),
    };
    (socket.send_in_tunnel(&downlink, session.gnb_address, !session.ethernet)).await
}

/// The echo service's reply to an uplink T-PDU, if it answers it.
fn echo_service(packet: &[u8]) -> Option<Vec<u8>> {
    if let Ok((source, destination, payload)) = ip::parse_udp(packet) {
        return ip::udp(destination, source, payload).ok();
    }
    icmp::reply_to(packet)
}

async fn receive(
    socket: Arc<DatagramSocket>,
    sessions: Arc<Sessions>,
    tap: Arc<Tap<Session>>,
    tx: mpsc::Sender<UplinkPacket>,
) -> io::Result<()> {
    let mut buffer = vec![0; 65536];
    loop {
        let tapping = tap.is_open();
        let ip = |teid| sessions.carries_ip(teid);
        let Taken { whole, outcome } = match socket.receive(&mut buffer, tapping, ip).await {
            Ok(taken) => taken,
            Err(error) => {
                sessions.stop();
                warn!("UPF simulator stopped receiving: {error}");
                return Err(error);
            }
        };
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
                if tapping {
                    let tunnel = packet.as_ref().and_then(|packet| sessions.named(packet));
                    let g_pdu =
                        packet.is_some_and(|packet| packet.message_type == MessageType::G_PDU);
                    tap.give_whole(g_pdu, &whole, tunnel, disposition, reply);
                }
                continue;
            }
        };
        let from = whole.from;
        let counters = socket.counters();
        // The tap has every message that is no G-PDU.
        let give = |tunnel, disposition| {
            if tapping {
                tap.give(Class::Other, || whole.tapped(tunnel, disposition, None));
            }
        };
        let discarded = |reason| Disposition::Discarded(reason);
        match packet.message_type {
            MessageType::G_PDU => {}
            MessageType::ERROR_INDICATION => {
                counters.ignored_messages.fetch_add(1, Ordering::Relaxed);
                debug!(
                    "UPF got an Error Indication from {from}: {:?}",
                    packet.information_elements()
                );
                match tapping.then(|| sessions.indicated(&packet)).flatten() {
                    Some(session) => give(Some(session), Disposition::Tunnel),
                    None => give(None, discarded(Reason::NamesNoTunnel)),
                }
                continue;
            }
            message_type => {
                counters.ignored_messages.fetch_add(1, Ordering::Relaxed);
                debug!("UPF ignored message type {message_type} from {from}");
                if tapping {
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
        let Ok(session) = sessions.get(packet.teid) else {
            debug!(
                "UPF G-PDU for unknown TEID {:#010x} from {from}",
                packet.teid
            );
            let reply = socket.unknown_teid(packet.teid, from).await;
            if tapping {
                tap.give_whole(true, &whole, None, discarded(Reason::NoTunnel), reply);
            }
            continue;
        };
        let tapped = tapping && sessions.tapped(packet.teid);
        let give = |disposition| {
            let datagram = || whole.tapped(Some(session), disposition, None);
            if !tap.give(Class::TunnelGPdu, datagram) {
                sessions.tap_drop(packet.teid);
            }
        };
        if congested_not_ect {
            socket.congested_not_ect();
            debug!(
                "UPF dropped a G-PDU of TEID {:#010x} from {from} marked Congestion Experienced \
                 around a packet that is not ECN-capable (RFC 6040 §4.2)",
                packet.teid
            );
            if tapped {
                give(discarded(Reason::NotEcnCapable));
            }
            continue;
        }
        let gateway = match &*packet.payload {
            // A G-PDU without a T-PDU has only its extension headers to give.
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
                && let Ok(session) = sessions.downlink(packet.teid, true)
                && let Err(error) = send_downlink(&socket, session, &answer).await
            {
                debug!(
                    "UPF answer on uplink TEID {:#010x} failed: {error}",
                    packet.teid
                );
            }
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
                && let Ok(session) = sessions.downlink(packet.teid, true)
                && let Err(error) = send_downlink(&socket, session, &reply).await
            {
                debug!(
                    "UPF echo reply on uplink TEID {:#010x} failed: {error}",
                    packet.teid
                );
            }
        }
        if tapped {
            give(disposition);
            continue;
        }
        socket.observe(&tx, || UplinkPacket {
            uplink_teid: packet.teid,
            from,
            packet: packet.into_owned(),
        });
    }
}

/// What the gateway of an IPv6 session does with an uplink T-PDU of
/// Neighbor Discovery, which goes to no N6: `None` for another packet, and
/// else its answer, if it has one. A Router Solicitation has the Router
/// Advertisement of the session's prefix, as TS 29.061 §11.2.1.3.2 has a
/// gateway write it: M and O clear, one prefix, A set and L clear, of
/// infinite lifetimes. A Neighbor Solicitation of [`ROUTER_ADDRESS`] has
/// its Neighbor Advertisement (TS 23.501 §5.8.2.2.3, TS 23.401 §5.3.1.2.2,
/// RFC 4861 §7.2.4). A message that RFC 4861 §6.1 and §7.1 have a router
/// discard has none, and so has a solicitation of another address: the
/// gateway has no other address on the link.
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

/// What the test peer does with an uplink frame of an Ethernet session
/// that asks for the MAC address of an IP address, which goes to no N6:
/// `None` for another frame, and else its answer, if it has one. An ARP
/// request of IPv4 over Ethernet (RFC 826) has its reply, and a Neighbor
/// Solicitation its Neighbor Advertisement (RFC 4861 §7.2.4), of
/// [`ETHERNET_ADDRESS`] for any address. A probe or an announcement of the
/// UE's own address (RFC 5227 §2.1, §2.3) and a solicitation of duplicate
/// address detection (RFC 4862 §5.4) have none, so that the UE never finds
/// its address in use, and nor has a message that RFC 4861 §7.1 has a node
/// discard, or one from a multicast address (RFC 4291 §2.7).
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

/// The echo service's reply to an uplink frame of an Ethernet session, in
/// a frame back to its source, from its destination, or from
/// [`ETHERNET_ADDRESS`] where that is a group address, with its tags.
pub(crate) fn echo_frame(frame: &[u8]) -> Option<Vec<u8>> {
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

/// Write an uplink T-PDU to its session's TUN: `None` if it has none, else
/// the result of the write.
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

/// Send what Linux routes to a session's TUN as downlink G-PDUs.
#[cfg(all(target_os = "linux", feature = "tun"))]
async fn forward_tun_downlink(
    port: TunPort,
    socket: Arc<DatagramSocket>,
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
        let sent = match sessions.downlink(uplink_teid, true) {
            Ok(session) => send_downlink(&socket, session, &buffer[..size]).await,
            Err(error) if error.kind() == io::ErrorKind::NotConnected => continue,
            Err(error) => Err(error),
        };
        if let Err(error) = sent {
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::BrokenPipe
            ) {
                return;
            }
            warn!("UPF TUN {} downlink failed: {error}", port.name());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An uplink packet prints its TEID in hexadecimal, where it came from and the packet.
    #[test]
    fn an_uplink_packet_prints_its_teid_its_sender_and_its_packet() {
        let packet = Packet::g_pdu(0x1234, b"ip".to_vec());
        let uplink = UplinkPacket {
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

    /// A UPF whose sessions stopped is not running, before its task ends too.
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
