use std::convert::Infallible;
use std::fmt;
use std::future::poll_fn;
use std::io;
#[cfg(all(target_os = "linux", feature = "tun"))]
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(all(target_os = "linux", feature = "tun"))]
use std::sync::{Mutex, Weak};
use std::task::Poll;
use std::time::Duration;

use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle};
#[cfg(all(target_os = "linux", feature = "tun"))]
use tracing::error;
use tracing::{debug, trace, warn};

use crate::ReceiveStats;
use crate::capture::{Capture, CaptureStats, CapturedDatagram, Class, Disposition, Reason};
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::data_path::Core;
use crate::datagram::{Batch, DatagramSocket, Lent, Outcome, Taken};
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::path::lock;
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::shortcut::Shortcut;
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::stats::Counters;
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::tun::{Routing, TunConfig};
use crate::types::Teid;
use crate::{MessageType, OwnedPacket, Packet};

mod paths;
use paths::Paths;
pub use paths::{PathEvent, PathState, PathTimers};
mod routes;
#[cfg(all(target_os = "linux", feature = "tun"))]
use routes::TunAttachment;
use routes::{RouteTable, SessionKey};

// The messages that wait for the receiver of [`Endpoint::bind`].
const QUEUE: usize = 256;

// The datagrams that wait for the endpoint's task, from the threads of a data
// path.
#[cfg(all(target_os = "linux", feature = "tun"))]
const LEFT: usize = 4096;

// A datagram that a thread leaves to the endpoint's task: the octets, the
// source and the outer ECN field.
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) enum Left {
    Datagram(Vec<u8>, SocketAddr, u8),
    // The datagrams before it are handled once the task drops this.
    Drained(Drained),
}

// A part of the work that `drain` waits for. Its owner drops it at the end.
pub(crate) type Drained = mpsc::Sender<Infallible>;

/// The peer's end of a tunnel: its address and TEID (an F-TEID).
///
/// # Examples
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
///
/// // The address and the TEID come from the core network, for example in NGAP
/// let upf = RemoteTunnel::new("192.0.2.8:2152".parse()?, 0x1001);
///
/// // The gNB sends the uplink there, and gets the downlink on its own TEID
/// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
/// let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
/// assert_eq!(gnb.local_teid(1, 5), Some(teid));
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct RemoteTunnel {
    /// The GTP-U address of the peer, usually with port 2152.
    pub address: SocketAddr,
    /// The TEID that the peer assigned.
    pub teid: u32,
}

impl RemoteTunnel {
    /// Creates the peer's end of a tunnel.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::RemoteTunnel;
    ///
    /// // The UPF's end, as the core network names it in NGAP
    /// let upf = RemoteTunnel::new("192.0.2.8:2152".parse()?, 0x1001);
    /// assert_eq!(format!("{upf:?}"), "RemoteTunnel { address: 192.0.2.8:2152, teid: 0x00001001 }");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new(address: SocketAddr, teid: u32) -> Self {
        Self { address, teid }
    }
}

impl fmt::Debug for RemoteTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteTunnel")
            .field("address", &self.address)
            .field("teid", &Teid(self.teid))
            .finish()
    }
}

/// The endpoint's own end of a tunnel.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct LocalTunnel {
    /// The number of the UE.
    pub ran_id: u32,
    /// The number of the PDU session or bearer.
    pub session_id: u8,
    /// The TEID that the endpoint receives on.
    pub teid: u32,
}

impl fmt::Debug for LocalTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalTunnel")
            .field("ran_id", &self.ran_id)
            .field("session_id", &self.session_id)
            .field("teid", &Teid(self.teid))
            .finish()
    }
}

/// What the G-PDUs of a tunnel carry.
///
/// It depends on the type of the PDU session or PDN connection.
///
/// # Examples
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
///
/// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
/// let upf = "127.0.0.1:2152".parse()?;
///
/// // Session 5 carries IP packets, and session 6 carries Ethernet frames
/// gnb.install(1, 5, RemoteTunnel::new(upf, 0x1001), Some(9), Payload::Ip)?;
/// gnb.install(1, 6, RemoteTunnel::new(upf, 0x1002), Some(9), Payload::Ethernet)?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Payload {
    /// IPv4 and IPv6 packets. A TUN can carry them.
    Ip,
    /// Ethernet frames. A TAP can carry them.
    Ethernet,
    /// Any other octets, for an unstructured or non-IP session. No device can
    /// carry them.
    Unstructured,
}

#[cfg(all(target_os = "linux", feature = "tun"))]
impl Payload {
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Ip => "IP packets",
            Self::Ethernet => "Ethernet frames",
            Self::Unstructured => "unstructured payload",
        }
    }
}

/// A message that arrived on a tunnel, from the receiver of [`Endpoint::bind`].
///
/// # Examples
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
///
/// // Two endpoints with a tunnel between them
/// let (gnb, _) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
/// let (peer, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
/// let gnb_end = RemoteTunnel::new(gnb.local_addr()?, 0x2001);
/// let peer_end = RemoteTunnel::new(peer.local_addr()?, 0x1001);
/// gnb.install_with_teid(1, 5, 0x2001, peer_end, Some(9), Payload::Ip)?;
/// peer.install_with_teid(1, 5, 0x1001, gnb_end, Some(9), Payload::Ip)?;
///
/// // The message says which tunnel it arrived on
/// gnb.send(1, 5, b"an IP packet").await?;
/// let message = received.recv().await.ok_or("the endpoint is closed")?;
/// assert_eq!((message.ran_id, message.session_id), (1, 5));
/// assert_eq!(message.packet.qfi(), Some(9));
/// assert_eq!(message.packet.payload, b"an IP packet");
/// assert_eq!(message.from, gnb.local_addr()?);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceivedPacket {
    /// The number of the UE.
    pub ran_id: u32,
    /// The number of the PDU session or bearer.
    pub session_id: u8,
    /// The message: a G-PDU, an End Marker, a Tunnel Status or an Error
    /// Indication.
    ///
    /// An Error Indication says that the peer no longer has the tunnel.
    pub packet: OwnedPacket,
    /// The address of the sender.
    ///
    /// It can differ from the address of the peer, because only the TEID
    /// identifies a tunnel.
    pub from: SocketAddr,
}

/// A GTP-U socket and its tunnels, for a gNB, an eNB or any other node.
///
/// You name a tunnel by two numbers that you choose: a UE and a PDU session
/// (5G) or bearer (4G). [`install`](Self::install) creates a tunnel,
/// [`send`](Self::send) sends a packet, and the receiver of
/// [`bind`](Self::bind) gets the messages that arrive.
///
/// Clones share the socket and the tunnels. The endpoint stops when the last
/// clone is dropped, or at [`shutdown`](Self::shutdown). It must be used within
/// a Tokio runtime.
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let (gnb, _) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
/// let (peer, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
/// // Each side chooses its own TEID, and sends to the TEID of the other side
/// let gnb_end = RemoteTunnel::new(gnb.local_addr()?, 0x2001);
/// let peer_end = RemoteTunnel::new(peer.local_addr()?, 0x1001);
/// gnb.install_with_teid(1, 5, 0x2001, peer_end, Some(9), Payload::Ip)?;
/// peer.install_with_teid(1, 5, 0x1001, gnb_end, Some(9), Payload::Ip)?;
///
/// gnb.send(1, 5, b"an IP packet").await?;
/// let packet = received.recv().await.ok_or("the endpoint is closed")?;
/// assert_eq!((packet.ran_id, packet.session_id), (1, 5));
/// assert_eq!(packet.packet.qfi(), Some(9));
/// # Ok(())
/// # }
/// ```
///
/// # Automatic replies
///
/// The endpoint sends these replies itself, even if nobody reads the receiver:
///
/// | Received | Reply |
/// |----------|-------|
/// | Echo Request | Echo Response |
/// | G-PDU of an unknown tunnel | Error Indication, to port 2152 |
/// | Unknown extension header that the receiver must understand | Supported Extension Headers Notification, to port 2152 |
///
/// It sends at most 1,000 replies per second, after a burst of 1,000.
/// [`suppressed_replies`](ReceiveStats::suppressed_replies) counts the replies
/// that it did not send.
///
/// # Security
///
/// GTP-U has no authentication. Anyone who can reach the socket can send
/// packets into a tunnel, and can use up the limit of replies.
///
/// # Congestion marks
///
/// On Linux, a tunnel of [`Payload::Ip`] copies the ECN field between a packet
/// and its G-PDU (RFC 6040). If the network marks a G-PDU but its packet does
/// not support ECN, the endpoint drops the packet and counts it in
/// [`ce_on_not_ect`](ReceiveStats::ce_on_not_ect).
#[derive(Clone)]
pub struct Endpoint {
    shared: Arc<Shared>,
}

struct Shared {
    socket: Arc<DatagramSocket>,
    // Asks the task of the socket to read what it holds.
    drains: mpsc::UnboundedSender<Drained>,
    // For the datagrams that the threads leave.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    left: mpsc::Sender<Left>,
    #[cfg(all(target_os = "linux", feature = "tun"))]
    left_worker: AbortHandle,
    // The program that spreads the datagrams over the threads.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    steering: Arc<crate::datagram::reuse::Steering>,
    // The data path that the endpoint uses.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    joined: Arc<Mutex<Option<Joined>>>,
    #[cfg(all(target_os = "linux", feature = "tun"))]
    sessions: Arc<Sessions>,
    ended: Arc<watch::Sender<Ended>>,
    // The runtime of `bind`, where the tasks of the endpoint run.
    runtime: tokio::runtime::Handle,
    routes: Arc<RouteTable>,
    paths: Arc<Paths>,
    capture: Arc<Capture<LocalTunnel>>,
    worker: AbortHandle,
    completion: tokio::sync::Mutex<Option<JoinHandle<io::Result<()>>>>,
    stopped: AtomicBool,
}

// The data path of the program, which can have sessions of `DataPath::forward` at this
// endpoint. Its own cell: `Shared::joined` stays locked while a TUN is created.
#[cfg(all(target_os = "linux", feature = "tun"))]
type Sessions = Mutex<Weak<Core>>;

impl Drop for Shared {
    fn drop(&mut self) {
        self.worker.abort();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        self.left_worker.abort();
        self.paths.end();
        // The threads hold the routes, which hold the TUNs.
        self.routes.close_tuns();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        leave(lock(&self.joined).take(), &self.socket);
    }
}

// Why the packets of an endpoint stopped, for `data_path_ended`.
#[derive(Default)]
struct Ended {
    // The endpoint stopped, for good.
    endpoint: Option<Result<(), (io::ErrorKind, String)>>,
    // A thread failed. The next data path of the endpoint clears it.
    thread: Option<String>,
}

impl Ended {
    // The first reason stays.
    fn end(&mut self, reason: Result<(), (io::ErrorKind, String)>) {
        self.endpoint.get_or_insert(reason);
    }
}

// The end of an endpoint's receive task. Tokio drops the task where it panics,
// or where its runtime ends.
struct End(Arc<watch::Sender<Ended>>);

impl End {
    fn set(&self, reason: Result<(), (io::ErrorKind, String)>) {
        self.0.send_modify(|ended| ended.end(reason));
    }
}

impl Drop for End {
    fn drop(&mut self) {
        let error = stopped();
        self.set(Err((error.kind(), error.to_string())));
    }
}

// The data path of an endpoint.
#[cfg(all(target_os = "linux", feature = "tun"))]
struct Joined {
    core: Weak<Core>,
    // The number of the endpoint there.
    endpoint: usize,
    // Whether the program created it. Otherwise, the endpoints of the process
    // share it.
    program: bool,
    // Keeps the threads alive once the endpoint had a TUN.
    held: Option<Arc<Core>>,
    // Closes the TUNs after a thread failed.
    watch: AbortHandle,
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the endpoint has stopped")
}

// Takes an endpoint off its data path.
#[cfg(all(target_os = "linux", feature = "tun"))]
fn leave(joined: Option<Joined>, socket: &DatagramSocket) {
    let Some(joined) = joined else {
        return;
    };
    if let Some(core) = joined.core.upgrade() {
        core.leave(joined.endpoint);
    }
    joined.watch.abort();
    if let Err(error) = socket.share(false) {
        debug!("cannot clear SO_REUSEPORT of an endpoint: {error}");
    }
}

// Updates the program that spreads the datagrams, if the non-IP tunnels changed.
// `socket` is one of the address.
#[cfg(all(target_os = "linux", feature = "tun"))]
fn steer_again(
    routes: &RouteTable,
    steering: &crate::datagram::reuse::Steering,
    socket: &impl std::os::fd::AsRawFd,
) {
    if !routes.not_ip_changed() {
        return;
    }
    if let Err(error) = steering.update(socket, || routes.not_ip()) {
        tracing::warn!("cannot update how the threads share the datagrams: {error}");
    }
}

// What the threads need of an endpoint.
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) struct Delivery {
    routes: Arc<RouteTable>,
    capture: Arc<Capture<LocalTunnel>>,
    counters: Arc<Counters>,
    steering: Arc<crate::datagram::reuse::Steering>,
}

#[cfg(all(target_os = "linux", feature = "tun"))]
impl Delivery {
    // Spreads the frames of a session's tunnels over the threads by their flows.
    // Each tunnel comes with whether it carries frames now.
    pub(crate) fn set_frames(
        &self,
        tunnels: impl IntoIterator<Item = (u32, bool)>,
        socket: &impl std::os::fd::AsRawFd,
    ) {
        for (teid, frames) in tunnels {
            self.routes.set_frames(teid, frames);
        }
        steer_again(&self.routes, &self.steering, socket);
    }

    // The program that spreads the datagrams over the threads.
    pub(crate) fn steering(&self) -> &crate::datagram::reuse::Steering {
        &self.steering
    }

    pub(crate) fn counters(&self) -> &Counters {
        &self.counters
    }

    // Whether the endpoint has a tunnel with this TEID.
    pub(crate) fn has_tunnel(&self, teid: u32) -> bool {
        self.routes.session(teid).is_some()
    }

    // Whether the capture gets the G-PDUs of a tunnel.
    pub(crate) fn captures(&self, teid: u32) -> bool {
        self.capture.is_open()
            && (self.routes.session(teid)).is_some_and(|key| self.routes.captured(key))
    }

    // Gives the capture a G-PDU, as it was received.
    pub(crate) fn give(
        &self,
        teid: u32,
        octets: Vec<u8>,
        from: SocketAddr,
        disposition: Disposition,
    ) {
        let Some(key) = self.routes.session(teid) else {
            return;
        };
        let datagram = || CapturedDatagram {
            octets,
            from: crate::path::canonical(from),
            tunnel: self.routes.local_tunnel(key),
            disposition,
            reply: None,
        };
        if !self.capture.give(Class::TunnelGPdu, datagram) {
            self.routes.capture_drop(key);
        }
    }

    // Counts a dropped G-PDU: it was marked as congested, but its packet does
    // not support ECN.
    pub(crate) fn congested_not_ect(&self, teid: u32, from: SocketAddr) {
        self.counters.ce_on_not_ect.fetch_add(1, Ordering::Relaxed);
        if let Some(key) = self.routes.session(teid) {
            say_congested_not_ect(&self.routes, key, crate::path::canonical(from));
        }
    }
}

// Logs the first of these drops of a tunnel.
fn say_congested_not_ect(routes: &RouteTable, key: SessionKey, from: SocketAddr) {
    if routes.first_congested_not_ect(key) {
        let (ran_id, session_id) = key;
        warn!(
            "dropped a G-PDU from {from} for RAN UE {ran_id} session {session_id}: it is marked \
             Congestion Experienced, but its packet does not support ECN (RFC 6040 §4.2); further \
             ones of the tunnel are only counted (ce_on_not_ect)"
        );
    }
}

impl Endpoint {
    /// Opens the socket, and returns the endpoint and a receiver of messages.
    ///
    /// The receiver gets the messages of all tunnels: G-PDUs, End Markers,
    /// Tunnel Status messages and Error Indications. The G-PDUs of a tunnel with
    /// a TUN go to the TUN instead.
    ///
    /// If you do not need the messages, drop the receiver. When 256 messages
    /// wait, new ones are dropped.
    ///
    /// Use port 2152 ([`PORT`](crate::PORT)): peers send their Error
    /// Indications to it. So each endpoint needs its own address. For a test,
    /// [`set_indication_and_notification_port`](crate::upf_sim::UpfSimulator::set_indication_and_notification_port)
    /// makes the test UPF use another port.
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
    ///
    /// # Examples
    ///
    /// ```
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use oxirush_gtp_u::Endpoint;
    ///
    /// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    /// assert!(gnb.is_running());
    ///
    /// // A wildcard address is refused
    /// let wildcard = Endpoint::bind("0.0.0.0:0".parse()?).await;
    /// let kind = wildcard.err().map(|error| error.kind());
    /// assert_eq!(kind, Some(std::io::ErrorKind::InvalidInput));
    /// # Ok(())
    /// # }
    /// ```
    pub async fn bind(address: SocketAddr) -> io::Result<(Self, mpsc::Receiver<ReceivedPacket>)> {
        let socket = Arc::new(DatagramSocket::bind(address).await?);
        let routes = Arc::new(RouteTable::default());
        let paths = Arc::new(Paths::new());
        let capture = Arc::new(Capture::new());
        let (tx, rx) = mpsc::channel(QUEUE);
        #[cfg(all(target_os = "linux", feature = "tun"))]
        let sessions = Arc::<Sessions>::default();
        let receiving = Receiving {
            socket: socket.lend(),
            routes: routes.clone(),
            paths: paths.clone(),
            capture: capture.clone(),
            tx,
            #[cfg(all(target_os = "linux", feature = "tun"))]
            sessions: sessions.clone(),
        };
        #[cfg(all(target_os = "linux", feature = "tun"))]
        let (left, left_rx) = mpsc::channel(LEFT);
        #[cfg(all(target_os = "linux", feature = "tun"))]
        let left_worker = tokio::spawn(take_left(receiving.clone(), left_rx)).abort_handle();
        let ended = Arc::new(watch::Sender::new(Ended::default()));
        let end = End(ended.clone());
        let (drains, asked) = mpsc::unbounded_channel();
        let completion = tokio::spawn(async move {
            let result = receive(receiving, asked).await;
            let error = (result.as_ref()).map_err(|error| (error.kind(), error.to_string()));
            end.set(error.copied());
            result
        });
        let worker = completion.abort_handle();
        let shared = Shared {
            socket,
            drains,
            #[cfg(all(target_os = "linux", feature = "tun"))]
            left,
            #[cfg(all(target_os = "linux", feature = "tun"))]
            left_worker,
            #[cfg(all(target_os = "linux", feature = "tun"))]
            steering: Default::default(),
            #[cfg(all(target_os = "linux", feature = "tun"))]
            joined: Default::default(),
            #[cfg(all(target_os = "linux", feature = "tun"))]
            sessions,
            ended,
            runtime: tokio::runtime::Handle::current(),
            routes,
            paths,
            capture,
            worker,
            completion: tokio::sync::Mutex::new(Some(completion)),
            stopped: AtomicBool::new(false),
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

    /// Creates or updates a tunnel, and returns its local TEID.
    ///
    /// - `ran_id` and `session_id` are numbers that you choose, for the UE and
    ///   for its PDU session or bearer.
    /// - `remote` is the peer's end.
    /// - `qfi` is the QoS flow of the uplink, or `None` for a 4G tunnel.
    /// - `payload` says what the tunnel carries.
    ///
    /// If the tunnel exists, this changes its other settings and keeps its
    /// TEID. If the tunnel is in a [shortcut](crate::shortcut), set the shortcut
    /// again. Until then, the uplink still goes to the former peer.
    ///
    /// # Errors
    ///
    /// Returns [`BrokenPipe`](io::ErrorKind::BrokenPipe) if the endpoint has stopped.
    ///
    /// Returns [`InvalidInput`](io::ErrorKind::InvalidInput) and changes
    /// nothing in these cases:
    ///
    /// - `qfi` is above 63.
    /// - The TUN, the TAP or the shortcut that has the tunnel cannot carry
    ///   `payload`.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
    ///
    /// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    /// let upf = "127.0.0.1:2152".parse()?;
    ///
    /// // UE 1, session 5: QoS flow 9 to TEID 0x1001 of the UPF
    /// let teid = gnb.install(1, 5, RemoteTunnel::new(upf, 0x1001), Some(9), Payload::Ip)?;
    ///
    /// // The UPF gives the tunnel another TEID. The local TEID stays
    /// let moved = RemoteTunnel::new(upf, 0x2002);
    /// assert_eq!(gnb.install(1, 5, moved, Some(9), Payload::Ip)?, teid);
    ///
    /// // A QFI has only six bits
    /// let refused = gnb.install(1, 5, moved, Some(64), Payload::Ip).unwrap_err();
    /// assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
    /// # Ok(())
    /// # }
    /// ```
    pub fn install(
        &self,
        ran_id: u32,
        session_id: u8,
        remote: RemoteTunnel,
        qfi: Option<u8>,
        payload: Payload,
    ) -> io::Result<u32> {
        self.check_running()?;
        if let Some(qfi) = qfi {
            crate::path::qfi(qfi)?;
        }
        let teid = (self.shared.routes).install((ran_id, session_id), remote, qfi, payload)?;
        self.steer_again();
        Ok(teid)
    }

    /// Creates or updates a tunnel with a local TEID that you choose.
    ///
    /// Everything else works as in [`install`](Self::install).
    ///
    /// # Errors
    ///
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the endpoint has stopped.
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): `local_teid` is 0, or
    ///   [`install`](Self::install) would return this error.
    /// - [`AlreadyExists`](io::ErrorKind::AlreadyExists): another tunnel has
    ///   this TEID.
    pub fn install_with_teid(
        &self,
        ran_id: u32,
        session_id: u8,
        local_teid: u32,
        remote: RemoteTunnel,
        qfi: Option<u8>,
        payload: Payload,
    ) -> io::Result<()> {
        self.check_running()?;
        let key = (ran_id, session_id);
        (self.shared.routes).install_with_teid(key, local_teid, remote, qfi, payload)?;
        self.steer_again();
        Ok(())
    }

    /// Sends a packet in a tunnel.
    ///
    /// # Errors
    ///
    /// - [`NotFound`](io::ErrorKind::NotFound): there is no such tunnel.
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the endpoint is shut down.
    /// - The errors of sending the datagram.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
    /// use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel, ip};
    ///
    /// let (peer, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    /// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    /// let upf = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    /// let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
    /// let to_gnb = RemoteTunnel::new(gnb.local_addr()?, teid);
    /// peer.set_session(Session::new(0x1001, to_gnb, 9))?;
    ///
    /// // Send an IP packet of UE 1 in session 5
    /// let (ue, server) = ("10.45.0.2:4000".parse()?, "192.0.2.1:7".parse()?);
    /// gnb.send(1, 5, ip::udp(ue, server, b"hello")?).await?;
    /// let uplink = observed.recv().await.ok_or("the test UPF is closed")?;
    /// assert_eq!((uplink.uplink_teid, uplink.packet.qfi()), (0x1001, Some(9)));
    ///
    /// // UE 2 has no tunnel
    /// let missing = gnb.send(2, 1, ip::udp(ue, server, b"hello")?).await.unwrap_err();
    /// assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn send<P: AsRef<[u8]>>(
        &self,
        ran_id: u32,
        session_id: u8,
        payload: P,
    ) -> io::Result<()> {
        let key = (ran_id, session_id);
        let route = self
            .shared
            .routes
            .route(key)
            .ok_or_else(|| routes::no_tunnel(key))?;
        self.check_running()?;
        let ip = route.payload == Payload::Ip;
        let uplink = route.uplink(payload.as_ref());
        (self.shared.socket)
            .send_in_tunnel(&uplink, route.remote.address, ip)
            .await
    }

    /// Sends any message to any address.
    ///
    /// To send an Echo Request and wait for the response, use
    /// [`echo`](Self::echo).
    ///
    /// # Errors
    ///
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the endpoint is shut down.
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): the message cannot be
    ///   encoded.
    /// - The errors of sending the datagram.
    pub async fn send_to(&self, packet: &Packet<'_>, to: SocketAddr) -> io::Result<()> {
        self.check_running()?;
        let far = RemoteTunnel::new(to, packet.teid);
        let payload = self.shared.routes.payload_to(&far);
        let ip = payload.is_none_or(|payload| payload == Payload::Ip);
        self.shared.socket.send_in_tunnel(packet, to, ip).await
    }

    /// Sends octets as they are, for example an invalid message.
    ///
    /// # Errors
    ///
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the endpoint is shut down.
    /// - The errors of sending the datagram.
    pub async fn send_octets(&self, octets: &[u8], to: SocketAddr) -> io::Result<()> {
        self.check_running()?;
        self.shared.socket.send_octets(octets, to).await
    }

    /// Returns the local TEID of a tunnel, if it exists.
    pub fn local_teid(&self, ran_id: u32, session_id: u8) -> Option<u32> {
        self.shared
            .routes
            .route((ran_id, session_id))
            .map(|route| route.local_teid)
    }

    /// Removes a tunnel, and closes its TUN if it has one.
    ///
    /// The endpoint then answers the G-PDUs of the tunnel with an Error
    /// Indication, also those that wait in its socket. To handle these first,
    /// call [`drain`](Self::drain) before.
    ///
    /// A rule of another TUN that selected this tunnel now discards matching
    /// packets. Replace that shortcut to redirect them. End any independent
    /// fast path shortcut before removing the tunnel.
    pub fn remove(&self, ran_id: u32, session_id: u8) {
        self.shared.routes.remove((ran_id, session_id));
        self.steer_again();
    }

    /// Removes all tunnels of a UE, and closes their TUNs.
    pub fn remove_ue(&self, ran_id: u32) {
        self.shared.routes.remove_ue(ran_id);
        self.steer_again();
    }

    /// Waits until the endpoint has handled the datagrams that its socket holds
    /// now.
    ///
    /// The packets are then in the TUNs, in the capture or in the receiver of
    /// [`bind`](Self::bind). Read the capture and the receiver meanwhile,
    /// because they drop what they have no room for.
    ///
    /// Datagrams that arrive during the wait can be handled too. But the wait
    /// ends even if they keep coming. If the endpoint has stopped, it ends at
    /// once.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::{Endpoint, Packet, Payload, RemoteTunnel};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let (gnb, mut received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    /// let upf = std::net::UdpSocket::bind("127.0.0.1:0")?;
    /// let remote = RemoteTunnel::new(upf.local_addr()?, 0x1001);
    /// let teid = gnb.install(1, 5, remote, Some(9), Payload::Ip)?;
    ///
    /// // The last packet of the tunnel arrives, and the UE leaves
    /// upf.send_to(&Packet::downlink(teid, 9, b"last").encode()?, gnb.local_addr()?)?;
    /// # std::thread::sleep(std::time::Duration::from_millis(100));
    /// gnb.drain().await;
    /// gnb.remove_ue(1);
    ///
    /// assert_eq!(&*received.recv().await.ok_or("the endpoint is closed")?.packet.payload, b"last");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn drain(&self) {
        let (drained, wait) = mpsc::channel(1);
        // A task or a thread that ended drops it.
        let _ = self.shared.drains.send(drained.clone());
        #[cfg(all(target_os = "linux", feature = "tun"))]
        if let Some(joined) = lock(&self.shared.joined).as_ref()
            && let Some(core) = joined.core.upgrade()
        {
            core.drain(joined.endpoint, &drained);
        }
        drop(drained);
        dropped(wait).await;
        // Then what the threads left to the endpoint's task.
        #[cfg(all(target_os = "linux", feature = "tun"))]
        {
            let (drained, wait) = mpsc::channel(1);
            let _ = self.shared.left.send(Left::Drained(drained)).await;
            dropped(wait).await;
        }
    }

    /// Creates a TUN for a tunnel, and carries its packets in both directions.
    ///
    /// Packets that Linux routes into the TUN go into the tunnel. Packets of
    /// the tunnel go to Linux, and no longer to the receiver of
    /// [`bind`](Self::bind). The receiver still gets the End Markers, Error
    /// Indications and Tunnel Status messages of the tunnel, and G-PDUs without
    /// a payload.
    ///
    /// Returns the interface index of the TUN. Give it to a
    /// [`FastPath`](crate::ebpf::FastPath) to carry the tunnel in the kernel.
    /// Call [`shortcut`](Self::shortcut) to add tunnels to the TUN.
    ///
    /// For a tunnel of [`Payload::Ethernet`], use [`Routing::UeEthernet`],
    /// which creates a TAP.
    ///
    /// The TUN closes when the tunnel is removed, or when the endpoint stops.
    /// If you install the tunnel again, with another peer or QFI, the TUN stays
    /// and uses them. A TUN with a shortcut keeps the former ones until you set
    /// the [`shortcut`](Self::shortcut) again.
    ///
    /// If `config` has no MTU, the TUN gets the one of
    /// [`tun_mtu`](Self::tun_mtu), so that each G-PDU goes without fragments. If
    /// Linux has no route to the peer, the MTU is 1,500. The TUN keeps its MTU
    /// when you install the tunnel again.
    ///
    /// IPv6 needs an MTU of at least 1,280. Where `tun_mtu` is less, Linux sends
    /// the longer G-PDUs in fragments.
    ///
    /// For a session with
    /// [`Ipv6::InterfaceIdentifier`](crate::tun::Ipv6::InterfaceIdentifier),
    /// Linux sends a Router Solicitation through the tunnel, and takes its
    /// address from the Router Advertisement.
    /// [`ipv6_addresses`](Self::ipv6_addresses) reports the address.
    ///
    /// # Threads
    ///
    /// One thread per available CPU, up to eight, carries the packets. The
    /// first TUN starts the threads, and all endpoints of the process share
    /// them. They run on the CPUs that the thread of this first call may use. If
    /// you added the endpoint to a [`DataPath`](crate::data_path::DataPath), it
    /// uses the threads of that `DataPath`.
    ///
    /// Packets are spread over the threads by flow. Packets of one flow stay in
    /// order, except in these cases:
    ///
    /// - Only some packets of the flow are fragmented, or have IPv4 options or an
    ///   IPv6 extension header.
    /// - Only some G-PDUs have a sequence number, two or more extension headers,
    ///   or one longer than 4 octets.
    /// - A UDP flow had no downlink for 3 seconds. Its uplink can be reordered
    ///   for a moment when the downlink starts again, because Linux can move
    ///   the flow to another queue of the TUN.
    /// - The flow moves to the [fast path](crate::ebpf), or back.
    ///
    /// A TUN uses one file descriptor per thread. An endpoint with a TUN also
    /// uses one socket per thread. If these would take more than a quarter of
    /// the limit of open files, a new TUN or endpoint uses a single one, and a
    /// single thread reads it.
    ///
    /// If an endpoint has more than 200 tunnels of [`Payload::Ethernet`] and
    /// [`Payload::Unstructured`], the downlink of one tunnel is no longer spread
    /// over the threads.
    ///
    /// The threads stay in the network namespace of the endpoint that started
    /// them.
    ///
    /// The endpoint's address gets `SO_REUSEPORT` with its first TUN. Another
    /// process of the same user can then bind the same address and receive a
    /// part of the datagrams.
    ///
    /// If a thread fails, the TUNs close, and
    /// [`data_path_ended`](Self::data_path_ended) returns the reason. Attach them
    /// again to go on. If you added the endpoint to a `DataPath`, first drop
    /// that `DataPath` and add the endpoint to a new one.
    ///
    /// To carry the packets yourself, without threads, create a
    /// [`TunPort`](crate::tun::TunPort) and use [`send`](Self::send) and the
    /// receiver.
    ///
    /// # Errors
    ///
    /// After an error, the tunnel has no TUN, and no interface is left.
    ///
    /// - [`NotFound`](io::ErrorKind::NotFound): there is no such tunnel.
    /// - [`AlreadyExists`](io::ErrorKind::AlreadyExists): the tunnel has a TUN,
    ///   or another TUN carries it because of a [`shortcut`](Self::shortcut).
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): the tunnel carries IP
    ///   packets and `config` is for a TAP, or the other way round.
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the endpoint is shut down.
    /// - [`PermissionDenied`](io::ErrorKind::PermissionDenied): the first TUN of
    ///   an endpoint needs `CAP_SYS_ADMIN` if the calling thread is in another
    ///   network namespace than the endpoint.
    /// - The errors of [`TunPort::create`](crate::tun::TunPort::create), for
    ///   example if a killed process left its routing rule.
    /// - Any other error of Linux, for the threads or their sockets.
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub fn attach_tun(&self, ran_id: u32, session_id: u8, config: TunConfig) -> io::Result<u32> {
        self.check_running()?;
        let mut joined = lock(&self.shared.joined);
        let first = !(joined.as_ref()).is_some_and(|joined| joined.core.strong_count() > 0);
        let attached = self.attach((ran_id, session_id), config, &mut joined);
        // Without a TUN, the endpoint uses no threads.
        if attached.is_err() && first {
            leave(joined.take(), &self.shared.socket);
        }
        attached
    }

    // Uses the data path of `joined`, or the one of the process.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn attach(
        &self,
        key: SessionKey,
        mut config: TunConfig,
        joined: &mut Option<Joined>,
    ) -> io::Result<u32> {
        let routes = &self.shared.routes;
        let frames = matches!(config.routing, Routing::UeEthernet { .. });
        let local = self.local_addr()?;
        let shortcut = routes.tun_slot(key, frames, local)?;
        if config.mtu.is_none() {
            match self.tun_mtu(key.0, key.1) {
                Ok(mtu) => config.mtu = Some(mtu.max(config.routing.least_mtu())),
                Err(error) => debug!("{} gets the default MTU of Linux: {error}", config.name),
            }
        }
        let known =
            (joined.as_ref()).and_then(|joined| Some((joined.core.upgrade()?, joined.endpoint)));
        let (core, endpoint) = match known {
            Some(known) => known,
            None => {
                let core = crate::data_path::process(self)?;
                let endpoint = joined.insert(self.joined(&core, false)?).endpoint;
                (core, endpoint)
            }
        };
        let (id, port) = core.attach(endpoint, config, &shortcut, self.delivery())?;
        let index = port.index();
        let threads = Arc::downgrade(&core);
        let tun = TunAttachment { port, threads, id };
        // Linux sends a Router Solicitation once the TUN has its link-local
        // address. On an error, dropping `tun` closes the TUN.
        tun.port.add_link_local()?;
        // The tunnel can be gone meanwhile, or have another TUN.
        routes.attach_tun(key, tun, frames, endpoint, local)?;
        if !self.is_running() {
            routes.close_tuns();
            return Err(stopped());
        }
        if let Some(joined) = joined {
            joined.held.get_or_insert(core);
        }
        Ok(index)
    }

    /// Closes the TUN or TAP of a tunnel, keeping the tunnel and its policy.
    ///
    /// The endpoint sends subsequent downlink packets to its receiver. A tunnel
    /// carried by the shortcut returns to its own device if it has one.
    /// [`attach_tun`](Self::attach_tun) uses the same policy on the next device.
    /// Its index is new, so give it to `FastPath::add_tun` and
    /// `FastPath::shortcut` again.
    ///
    /// If you use a separate fast path, call `FastPath::remove_tun` with the
    /// device index first. Stop senders and call [`drain`](Self::drain) before
    /// detaching if you need the last packets. A packet already assigned to
    /// the device can still reach it or be lost when it closes.
    ///
    /// This blocks for the routing changes. [`wait_removed`](crate::tun::wait_removed)
    /// waits for removal before you reuse a device name.
    ///
    /// # Errors
    ///
    /// - [`NotFound`](io::ErrorKind::NotFound) if the tunnel or its device is absent.
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe) if the endpoint is shut down.
    /// - The first error of [`TunPort::close`](crate::tun::TunPort::close).
    ///   The device stays detached.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub fn detach_tun(&self, ran_id: u32, session_id: u8) -> io::Result<()> {
        let _joined = lock(&self.shared.joined);
        self.check_running()?;
        self.shared.routes.detach_tun((ran_id, session_id))
    }

    /// Returns a receiver of the global IPv6 addresses of a TUN.
    ///
    /// It changes when Linux adds or removes an address, for example after a
    /// Router Advertisement. An address appears once packets from it go into
    /// the TUN.
    ///
    /// The receiver ends when the TUN closes: its methods that wait then return
    /// an error. It also ends if the crate can no longer follow the addresses;
    /// the log then has a warning. For a TUN without IPv6 and for a TAP, it stays
    /// empty and has ended already.
    ///
    /// # Errors
    ///
    /// [`NotFound`](io::ErrorKind::NotFound): there is no such tunnel, or
    /// [`attach_tun`](Self::attach_tun) gave it no TUN.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::net::Ipv6Addr;
    ///
    /// use oxirush_gtp_u::Endpoint;
    /// use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig};
    ///
    /// // Returns the address that the network gives to session 5 of UE 1
    /// async fn attach(gnb: &Endpoint) -> Result<Ipv6Addr, Box<dyn std::error::Error>> {
    ///     let routing = Routing::UePolicy {
    ///         addresses: Addresses::ipv6(Ipv6::InterfaceIdentifier(0x1111_2222_3333_4444)),
    ///         table: 100,
    ///         priority: 100,
    ///     };
    ///     gnb.attach_tun(1, 5, TunConfig::new("ue0", routing))?;
    ///
    ///     let mut addresses = gnb.ipv6_addresses(1, 5)?;
    ///     let known = addresses.wait_for(|addresses| !addresses.is_empty()).await?;
    ///     Ok(known[0])
    /// }
    /// ```
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub fn ipv6_addresses(
        &self,
        ran_id: u32,
        session_id: u8,
    ) -> io::Result<watch::Receiver<Vec<Ipv6Addr>>> {
        (self.shared.routes).ipv6_addresses((ran_id, session_id))
    }

    /// Returns the MTU that a TUN of this tunnel should have.
    ///
    /// It is the MTU of the path to the peer, without the GTP-U, UDP and IP
    /// headers. A packet of this size fits in one G-PDU without fragmentation.
    /// For a peer on the same host, the path counts as 1,500 octets.
    ///
    /// For a TAP, the Ethernet header of 14 octets is subtracted too. A VLAN
    /// device on the TAP needs 4 octets less.
    ///
    /// # Errors
    ///
    /// - [`NotFound`](io::ErrorKind::NotFound): there is no such tunnel.
    /// - [`PermissionDenied`](io::ErrorKind::PermissionDenied): the calling
    ///   thread is in another network namespace than the endpoint, and has no
    ///   `CAP_SYS_ADMIN`.
    /// - Another error: Linux has no route to the peer.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub fn tun_mtu(&self, ran_id: u32, session_id: u8) -> io::Result<u32> {
        let key = (ran_id, session_id);
        let route = (self.shared.routes.route(key)).ok_or_else(|| routes::no_tunnel(key))?;
        let local = SocketAddr::new(self.local_addr()?.ip(), 0);
        let remote = route.remote.address;
        let ip = if remote.is_ipv4() { 20 } else { 40 };
        let gtp = route
            .uplink(&[][..])
            .encoded_len()
            .map_err(io::Error::other)?;
        let frame = match route.payload {
            Payload::Ethernet => 14,
            Payload::Ip | Payload::Unstructured => 0,
        };
        let mtu = crate::datagram::reuse::beside(self.socket(), || {
            // Only an address of this host can be bound.
            match std::net::UdpSocket::bind((remote.ip(), 0)) {
                Ok(_) => Ok(1500),
                Err(_) => crate::tun::path_mtu(local, remote),
            }
        })?;
        Ok(mtu.saturating_sub(ip + 8 + gtp as u32 + frame))
    }

    /// Sets the tunnels that the TUN of a tunnel carries.
    ///
    /// Without a shortcut, a TUN carries its own tunnel. With one, each uplink
    /// packet goes to the tunnel that [`Shortcut::target`] picks, or
    /// [`Shortcut::target_frame`] for a TAP.
    /// [`tun_uplink_discards`](ReceiveStats::tun_uplink_discards) counts the
    /// packets that it discards. The downlink of all its tunnels goes to the
    /// TUN.
    ///
    /// You can call this before [`attach_tun`](Self::attach_tun). The shortcut
    /// then applies from the first packet of the TUN. Until the TUN exists, the
    /// downlink of its tunnels goes where it went before.
    ///
    /// Give the endpoint and the [`FastPath`](crate::ebpf::FastPath) the same
    /// shortcut, even for one tunnel. This keeps the same QFI and discard
    /// rules while attachment is pending and whenever userspace takes over.
    ///
    /// The call replaces the former shortcut in one step. If the shortcut of
    /// another TUN had one of the tunnels, that TUN loses the tunnel, and
    /// discards the packets for it.
    ///
    /// A shortcut has its own copy of the peer's address, the TEID and the QFI.
    /// After an [`install`](Self::install) that changes a tunnel, such as in a
    /// handover, set the shortcut again. Otherwise, the uplink still goes to the
    /// former peer. Do the same after a change of the QoS rules.
    ///
    /// Removing the TUN's own tunnel ends its shortcut. To end it earlier,
    /// set [`Shortcut::one`] with the TUN's own tunnel. Removing another
    /// tunnel or replacing its local TEID makes its rules discard matching
    /// packets until you install a new shortcut.
    ///
    /// # Errors
    ///
    /// After an error, the TUN keeps its former shortcut.
    ///
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the endpoint has stopped.
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): the shortcut has no
    ///   tunnel, a target without a tunnel, a QFI above 63, or an address other
    ///   than the endpoint's. Or one of its tunnels has another [`Payload`]
    ///   than the tunnel of the TUN. For tunnels of several endpoints, use
    ///   [`DataPath::create_tun`](crate::data_path::DataPath::create_tun).
    /// - [`NotFound`](io::ErrorKind::NotFound): the endpoint does not have the
    ///   tunnel, or one of the tunnels of the shortcut.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
    /// use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
    /// use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
    /// use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
    ///
    /// let local = "192.0.2.1:2152".parse()?;
    /// let (enb, _received) = Endpoint::bind(local).await?;
    /// // The default bearer 5, and a dedicated bearer 6 for the UE's UDP to
    /// // port 5060
    /// let sgw = "192.0.2.4:2152".parse()?;
    /// let default = enb.install(1, 5, RemoteTunnel::new(sgw, 0x2001), None, Payload::Ip)?;
    /// let dedicated = enb.install(1, 6, RemoteTunnel::new(sgw, 0x2002), None, Payload::Ip)?;
    /// let routing = Routing::UePolicy {
    ///     addresses: Addresses::ipv4("10.45.0.2".parse()?),
    ///     table: 100,
    ///     priority: 100,
    /// };
    /// let tunnels = vec![
    ///     Tunnel::new(default, RemoteTunnel::new(sgw, 0x2001)),
    ///     Tunnel::new(dedicated, RemoteTunnel::new(sgw, 0x2002)),
    /// ];
    /// let sip = PacketFilter::new(Direction::Uplink).protocol(17).remote_ports(5060, 5060);
    /// let uplink = FilterList::new()
    ///     .with(sip, Target::Tunnel { index: 1, qfi: None })
    ///     .otherwise(Target::Tunnel { index: 0, qfi: None });
    /// enb.shortcut(1, 5, &Shortcut::new(local, tunnels, uplink))?;
    /// enb.attach_tun(1, 5, TunConfig::new("ue0", routing))?;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub fn shortcut(&self, ran_id: u32, session_id: u8, shortcut: &Shortcut) -> io::Result<()> {
        self.check_running()?;
        shortcut.validate()?;
        let local = self.local_addr()?;
        let of_tunnels = (shortcut.tunnels.iter()).map(|tunnel| shortcut.local_of(tunnel));
        for found in std::iter::once(shortcut.local).chain(of_tunnels) {
            if found != local {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "invalid address in the shortcut: expected {local}, found {found} (for \
                         tunnels of several endpoints, use a TUN of `DataPath::create_tun`)"
                    ),
                ));
            }
        }
        (self.shared.routes).shortcut((ran_id, session_id), shortcut.clone())
    }

    /// Sends an Echo Request, waits for the response, and returns the
    /// round-trip time.
    ///
    /// It sends the request again until a response arrives.
    /// [`path_timers`](Self::path_timers) sets how often: by default 5 times,
    /// every 3 seconds.
    ///
    /// # Errors
    ///
    /// - [`TimedOut`](io::ErrorKind::TimedOut): no response arrived from this address and port.
    /// - [`InvalidData`](io::ErrorKind::InvalidData): the response lacks Recovery or has malformed information elements.
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the endpoint is shut down.
    /// - The errors of sending the request.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use oxirush_gtp_u::upf_sim::UpfSimulator;
    /// use oxirush_gtp_u::{Endpoint, PathEvent};
    ///
    /// let (peer, _observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    /// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    ///
    /// // The response is also an event of the path
    /// let mut events = gnb.path_events();
    /// let round_trip = gnb.echo(peer.local_addr()?).await?;
    /// let PathEvent::EchoResponse { from, .. } = events.recv().await? else {
    ///     return Err("expected an Echo Response".into());
    /// };
    /// assert_eq!(from, peer.local_addr()?);
    /// assert!(round_trip < std::time::Duration::from_secs(3));
    /// # Ok(())
    /// # }
    /// ```
    pub async fn echo(&self, peer: SocketAddr) -> io::Result<Duration> {
        self.check_running()?;
        paths::exchange(&self.shared.socket, &self.shared.paths, peer, true).await
    }

    /// Checks the path to a peer regularly.
    ///
    /// The endpoint sends an Echo Request at each interval of
    /// [`path_timers`](Self::path_timers). [`path_events`](Self::path_events)
    /// reports when the path goes down or comes back, and
    /// [`path_state`](Self::path_state) returns the current state. The tunnels
    /// to the peer do not change.
    ///
    /// With the default timers, a path is reported down about one minute after
    /// its first unanswered request. For a faster check, change the timers.
    ///
    /// This goes on until [`end_supervision`](Self::end_supervision), or until
    /// the endpoint stops. Another call for the same peer changes nothing.
    ///
    /// # Errors
    ///
    /// Returns [`BrokenPipe`](io::ErrorKind::BrokenPipe) if the endpoint is
    /// shut down.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use oxirush_gtp_u::Endpoint;
    /// use oxirush_gtp_u::upf_sim::UpfSimulator;
    ///
    /// let (peer, _observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
    /// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    ///
    /// gnb.supervise(peer.local_addr()?)?;
    /// let state = gnb.path_state(peer.local_addr()?).ok_or("no path")?;
    /// assert!(state.up);
    /// assert_eq!(state.unanswered, 0);
    ///
    /// // Other paths have no state
    /// assert!(gnb.path_state("127.0.0.1:9".parse()?).is_none());
    /// # Ok(())
    /// # }
    /// ```
    pub fn supervise(&self, peer: SocketAddr) -> io::Result<()> {
        self.check_running()?;
        let (socket, paths) = (self.shared.socket.lend(), self.shared.paths.clone());
        self.shared.paths.supervise(peer, || {
            // The caller's runtime may end before the endpoint.
            (self.shared.runtime)
                .spawn(paths::supervise(socket, paths, peer))
                .abort_handle()
        })
    }

    /// Stops checking the path to a peer.
    pub fn end_supervision(&self, peer: SocketAddr) {
        self.shared.paths.end_supervision(peer);
    }

    /// Returns the state of the path to a peer, or `None` if
    /// [`supervise`](Self::supervise) was not called for it.
    pub fn path_state(&self, peer: SocketAddr) -> Option<PathState> {
        self.shared.paths.path_state(peer)
    }

    /// Returns a receiver of path events.
    ///
    /// It gets the events that happen after this call: Echo Responses,
    /// Supported Extension Headers Notifications, and changes of the paths that
    /// [`supervise`](Self::supervise) checks. A receiver that falls 64 events
    /// behind loses the oldest ones.
    pub fn path_events(&self) -> broadcast::Receiver<PathEvent> {
        self.shared.paths.events()
    }

    /// Returns the timers of the Echo Requests.
    pub fn path_timers(&self) -> PathTimers {
        self.shared.paths.timers()
    }

    /// Sets the timers of the Echo Requests. They apply to the next request.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidInput`](io::ErrorKind::InvalidInput) if a timer or the
    /// number of requests is 0.
    pub fn set_path_timers(&self, timers: PathTimers) -> io::Result<()> {
        self.shared.paths.set_timers(timers)
    }

    /// Opens a capture, which gets received datagrams instead of the receiver
    /// of [`bind`](Self::bind).
    ///
    /// The [`capture`](crate::capture) module lists the datagrams that it gets.
    /// Call [`capture_tunnel`](Self::capture_tunnel) to add the G-PDUs of a
    /// tunnel.
    ///
    /// The endpoint works as usual: it still replies, and still writes packets
    /// to a TUN. The capture also gets the G-PDUs of a TUN of
    /// [`attach_tun`](Self::attach_tun), but not those that a
    /// [`FastPath`](crate::ebpf::FastPath) or a TUN of
    /// [`DataPath::create_tun`](crate::data_path::DataPath::create_tun)
    /// carries.
    ///
    /// A second call closes the first capture. Dropping the receiver closes the
    /// capture.
    pub fn capture(&self) -> mpsc::Receiver<CapturedDatagram<LocalTunnel>> {
        self.shared.capture.open()
    }

    /// Adds the G-PDUs of a tunnel to the capture, or removes them.
    ///
    /// The choice stays when the tunnel is installed again, and ends when the
    /// tunnel is removed.
    ///
    /// # Errors
    ///
    /// Returns [`NotFound`](io::ErrorKind::NotFound) if there is no such
    /// tunnel.
    pub fn capture_tunnel(&self, ran_id: u32, session_id: u8, on: bool) -> io::Result<()> {
        self.shared.routes.capture_tunnel((ran_id, session_id), on)
    }

    /// Returns the number of G-PDUs of a tunnel that were dropped because the
    /// capture was full.
    ///
    /// Returns `None` if the tunnel is not captured.
    pub fn capture_tunnel_drops(&self, ran_id: u32, session_id: u8) -> Option<u64> {
        self.shared
            .routes
            .capture_tunnel_drops((ran_id, session_id))
    }

    /// Returns the counters of datagrams that the capture dropped.
    pub fn capture_stats(&self) -> CaptureStats {
        self.shared.capture.stats()
    }

    /// Returns the receive counters. Clones share them.
    pub fn stats(&self) -> ReceiveStats {
        self.shared.socket.stats()
    }

    /// Returns `true` until the endpoint stops.
    pub fn is_running(&self) -> bool {
        !self.shared.stopped.load(Ordering::Relaxed) && !self.shared.worker.is_finished()
    }

    fn check_running(&self) -> io::Result<()> {
        if self.is_running() {
            Ok(())
        } else {
            Err(stopped())
        }
    }

    /// Waits until the endpoint no longer carries packets, and returns why.
    ///
    /// It returns `Ok` after [`shutdown`](Self::shutdown). It returns at once if
    /// the end came before the call.
    ///
    /// # Errors
    ///
    /// - A thread that carries TUNs failed. The TUNs of
    ///   [`attach_tun`](Self::attach_tun) are closed, and you can attach them
    ///   again. If you added the endpoint to a
    ///   [`DataPath`](crate::data_path::DataPath), wait for each of its
    ///   endpoints, drop it, and add the endpoints to a new one. The next call
    ///   then waits again.
    /// - The error of the endpoint's socket, or
    ///   [`BrokenPipe`](io::ErrorKind::BrokenPipe) if the Tokio runtime of
    ///   [`bind`](Self::bind) has ended. The endpoint has stopped.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxirush_gtp_u::Endpoint;
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
    /// tokio::select! {
    ///     ended = gnb.data_path_ended() => println!("no more packets: {ended:?}"),
    ///     // The work of your program
    ///     () = std::future::ready(()) => {}
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn data_path_ended(&self) -> io::Result<()> {
        let mut ended = self.shared.ended.subscribe();
        let ended = ended
            .wait_for(|ended| ended.endpoint.is_some() || ended.thread.is_some())
            .await
            .map_err(|_| stopped())?;
        match (&ended.endpoint, &ended.thread) {
            (Some(Err((kind, error))), _) => Err(io::Error::new(*kind, error.clone())),
            (None, Some(error)) => Err(io::Error::other(error.clone())),
            _ => Ok(()),
        }
    }

    /// Stops the endpoint for all clones, and closes the TUNs.
    ///
    /// It waits for the endpoint's tasks, and for the threads that carried the
    /// TUNs to close their sockets. After that, sending or installing a tunnel
    /// returns [`BrokenPipe`](io::ErrorKind::BrokenPipe). You can still inspect
    /// and remove existing tunnels. Calling this again is safe.
    ///
    /// Then drop every clone: the UDP port stays in use until the last one is
    /// gone. A new [`bind`](Self::bind) before that returns
    /// [`AddrInUse`](io::ErrorKind::AddrInUse). The port can stay in use for a
    /// moment longer:
    ///
    /// - If you drop the endpoint without calling this. It stops too.
    /// - While your process starts another program. The new process has copies of
    ///   all descriptors until it runs the program.
    ///
    /// # Errors
    ///
    /// - The error that stopped the endpoint before this call, for example an
    ///   error of its socket.
    /// - [`TimedOut`](io::ErrorKind::TimedOut): a task or a thread did not stop
    ///   within 5 seconds, for example because the Tokio runtime is blocked or
    ///   no longer runs. The port can still be in use.
    ///
    /// # Panics
    ///
    /// Panics in a Tokio runtime without timers. Create it with `enable_all` or
    /// `enable_time`.
    pub async fn shutdown(&self) -> io::Result<()> {
        self.shared.stopped.store(true, Ordering::Relaxed);
        // Before the task ends, which gives a reason too.
        (self.shared.ended).send_modify(|ended| ended.end(Ok(())));
        self.shared.worker.abort();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        self.shared.left_worker.abort();
        self.shared.paths.end();
        self.shared.routes.close_tuns();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        leave(lock(&self.shared.joined).take(), &self.shared.socket);
        self.shared.socket.returned().await?;
        let mut completion = self.shared.completion.lock().await;
        let result = match completion.as_mut() {
            Some(worker) => match worker.await {
                Ok(result) => result,
                Err(error) if error.is_cancelled() => Ok(()),
                Err(error) => Err(io::Error::other(error)),
            },
            None => Ok(()),
        };
        completion.take();
        result
    }

    // Uses the data path of the program.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn join(&self, core: &Arc<Core>) -> io::Result<()> {
        let mut joined = lock(&self.shared.joined);
        self.check_running()?;
        if (joined.as_ref()).is_some_and(|joined| joined.core.strong_count() > 0) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "another data path has the endpoint: add the endpoint before its first attach_tun",
            ));
        }
        *joined = Some(self.joined(core, true)?);
        *lock(&self.shared.sessions) = Arc::downgrade(core);
        Ok(())
    }

    // Joins `core` and watches its threads. The caller has the lock of `joined`.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn joined(&self, core: &Arc<Core>, program: bool) -> io::Result<Joined> {
        // It keeps the first failure until `watch_threads` runs.
        let (fault, faults) = mpsc::channel(1);
        let endpoint = core.join(self, &fault)?;
        self.shared.ended.send_modify(|ended| ended.thread = None);
        let watch = watch_threads(
            Arc::downgrade(core),
            faults,
            self.shared.routes.clone(),
            self.shared.joined.clone(),
            self.shared.socket.lend(),
            self.shared.ended.clone(),
        );
        Ok(Joined {
            core: Arc::downgrade(core),
            endpoint,
            program,
            held: None,
            // The caller's runtime may end before the endpoint.
            watch: self.shared.runtime.spawn(watch).abort_handle(),
        })
    }

    // Sets SO_REUSEPORT, so that the threads can bind the address, or clears
    // it.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn share(&self, shared: bool) -> io::Result<()> {
        self.shared.socket.share(shared)
    }

    // Spreads the datagrams over the sockets of the threads.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn steer(&self, threads: u32) -> io::Result<()> {
        let routes = &self.shared.routes;
        (self.shared.steering).start(&*self.shared.socket, threads, || routes.not_ip())
    }

    // Updates the program after a change of the non-IP tunnels.
    fn steer_again(&self) {
        #[cfg(all(target_os = "linux", feature = "tun"))]
        steer_again(
            &self.shared.routes,
            &self.shared.steering,
            &*self.shared.socket,
        );
    }

    // For the datagrams that the threads leave.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn left(&self) -> mpsc::Sender<Left> {
        self.shared.left.clone()
    }

    // Its network namespace is the one of the endpoint.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn socket(&self) -> &DatagramSocket {
        &self.shared.socket
    }

    // For the threads of a data path.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn delivery(&self) -> Arc<Delivery> {
        Arc::new(Delivery {
            routes: self.shared.routes.clone(),
            capture: self.shared.capture.clone(),
            counters: self.shared.socket.counters().clone(),
            steering: self.shared.steering.clone(),
        })
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("local_addr", &self.local_addr().ok())
            .field("tunnels", &self.shared.routes.len())
            .finish()
    }
}

// Shared by the two receive tasks of an endpoint.
#[derive(Clone)]
struct Receiving {
    socket: Lent,
    routes: Arc<RouteTable>,
    paths: Arc<Paths>,
    capture: Arc<Capture<LocalTunnel>>,
    tx: mpsc::Sender<ReceivedPacket>,
    #[cfg(all(target_os = "linux", feature = "tun"))]
    sessions: Arc<Sessions>,
}

impl Receiving {
    // Whether a session of the data path sends in the tunnel that an Error
    // Indication names. The session's events have it then.
    fn indicated(&self, packet: &Packet<'_>) -> bool {
        #[cfg(all(target_os = "linux", feature = "tun"))]
        {
            let core = lock(&self.sessions).upgrade();
            core.is_some_and(|core| core.indicated(packet))
        }
        #[cfg(not(all(target_os = "linux", feature = "tun")))]
        {
            let _ = packet;
            false
        }
    }
}

// Waits until every clone of a [`Drained`] is gone.
async fn dropped(mut wait: mpsc::Receiver<Infallible>) {
    if let Some(never) = wait.recv().await {
        match never {}
    }
}

async fn receive(
    receiving: Receiving,
    mut drains: mpsc::UnboundedReceiver<Drained>,
) -> io::Result<()> {
    let socket = &receiving.socket;
    let mut batch = Batch::new();
    loop {
        // `None` once the socket has datagrams.
        let drained = {
            let mut read = pin!(socket.read(&mut batch));
            poll_fn(|cx| match drains.poll_recv(cx) {
                Poll::Ready(Some(drained)) => Poll::Ready(Ok(Some(drained))),
                _ => read.as_mut().poll(cx).map(|read| read.map(|()| None)),
            })
            .await?
        };
        if drained.is_none() {
            handle(&receiving, &mut batch).await;
            continue;
        }
        let mut most = socket.waiting();
        while most > 0 && socket.read_waiting(&mut batch)? {
            most = most.saturating_sub(batch.datagrams().count());
            handle(&receiving, &mut batch).await;
        }
        drop(drained);
    }
}

async fn handle(receiving: &Receiving, batch: &mut Batch) {
    for (datagram, from, outer) in batch.datagrams() {
        take(receiving, datagram, from, outer).await;
    }
}

// Handles the datagrams that the threads leave.
#[cfg(all(target_os = "linux", feature = "tun"))]
async fn take_left(receiving: Receiving, mut left: mpsc::Receiver<Left>) {
    while let Some(left) = left.recv().await {
        match left {
            Left::Datagram(mut datagram, from, outer) => {
                take(&receiving, &mut datagram, from, outer).await;
            }
            Left::Drained(drained) => drop(drained),
        }
    }
}

// Handles a received datagram. A message of a tunnel goes to the capture or to
// the receiver.
async fn take(receiving: &Receiving, datagram: &mut [u8], from: SocketAddr, outer: u8) {
    let Receiving {
        socket,
        routes,
        paths,
        capture,
        tx,
        ..
    } = receiving;
    let capturing = capture.is_open();
    let ip = |teid| routes.carries_ip(teid);
    let Taken { whole, outcome } = socket
        .take(datagram, from, outer, capturing, ip, |_| false)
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
                let tunnel = packet.as_ref().and_then(|packet| named(routes, packet));
                let g_pdu = packet.is_some_and(|packet| packet.message_type == MessageType::G_PDU);
                capture.give_whole(g_pdu, &whole, tunnel, disposition, reply);
            }
            return;
        }
    };
    let from = whole.from;
    trace!(
        "N3 received {} TEID {:#010x} ({} bytes) from {from}",
        packet.message_type,
        packet.teid,
        packet.payload.len()
    );
    let counters = socket.counters();
    // What the socket does with a message of no tunnel.
    let none = |disposition, reply| {
        if capturing {
            let g_pdu = packet.message_type == MessageType::G_PDU;
            capture.give_whole(g_pdu, &whole, None, disposition, reply);
        }
    };
    let key = match packet.message_type {
        MessageType::G_PDU | MessageType::END_MARKER | MessageType::TUNNEL_STATUS => {
            let found = routes.session(packet.teid);
            match found {
                Some(key) => key,
                None if packet.message_type == MessageType::G_PDU => {
                    debug!(
                        "N3 G-PDU for unknown TEID {:#010x} from {from}",
                        packet.teid
                    );
                    let reply = socket.unknown_teid(packet.teid, from).await;
                    none(Disposition::Discarded(Reason::NoTunnel), reply);
                    return;
                }
                // TS 29.281 §7.3.2.1 and §7.3.3: ignored.
                None => {
                    counters.ignored_messages.fetch_add(1, Ordering::Relaxed);
                    debug!(
                        "N3 {} for unknown TEID {:#010x} from {from}",
                        packet.message_type, packet.teid
                    );
                    none(Disposition::Discarded(Reason::NoTunnel), None);
                    return;
                }
            }
        }
        MessageType::ERROR_INDICATION => match routes.error_indication_session(&packet) {
            Some(key) => key,
            None if receiving.indicated(&packet) => {
                none(Disposition::Tunnel, None);
                return;
            }
            None => {
                counters
                    .unmatched_error_indications
                    .fetch_add(1, Ordering::Relaxed);
                debug!("N3 Error Indication from {from} matches no tunnel");
                none(Disposition::Discarded(Reason::NamesNoTunnel), None);
                return;
            }
        },
        MessageType::ECHO_RESPONSE => {
            let disposition = match paths.echo_response(&packet, from) {
                Ok(()) => Disposition::Path,
                Err(reason) => {
                    let counter = if reason == Reason::NoRequest {
                        &counters.ignored_messages
                    } else {
                        &counters.invalid_echo_responses
                    };
                    counter.fetch_add(1, Ordering::Relaxed);
                    Disposition::Discarded(reason)
                }
            };
            none(disposition, None);
            return;
        }
        MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION
            if paths.notification(&packet, from) =>
        {
            none(Disposition::Path, None);
            return;
        }
        message_type => {
            counters.ignored_messages.fetch_add(1, Ordering::Relaxed);
            debug!("N3 ignored message type {message_type} from {from}");
            let reason = match message_type {
                MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION => Reason::MissingIe,
                _ => Reason::UnknownType,
            };
            none(Disposition::Discarded(reason), None);
            return;
        }
    };
    let g_pdu = packet.message_type == MessageType::G_PDU;
    // An open capture gets the messages of the tunnels, but the G-PDUs only of
    // captured ones.
    let captured = capturing && (!g_pdu || routes.captured(key));
    let tunnel = captured.then(|| routes.local_tunnel(key)).flatten();
    let give = |disposition| {
        let class = if g_pdu {
            Class::TunnelGPdu
        } else {
            Class::Other
        };
        if !capture.give(class, || whole.captured(tunnel, disposition, None)) && g_pdu {
            routes.capture_drop(key);
        }
    };
    if congested_not_ect {
        socket.congested_not_ect();
        say_congested_not_ect(routes, key, from);
        if captured {
            give(Disposition::Discarded(Reason::NotEcnCapable));
        }
        return;
    }
    if captured {
        give(Disposition::Tunnel);
        return;
    }
    let (ran_id, session_id) = key;
    socket.observe(tx, || ReceivedPacket {
        ran_id,
        session_id,
        packet: packet.into_owned(),
        from,
    });
}

// The tunnel of a message that the socket discarded: by its TEID, or for an
// Error Indication by the peer's TEID and address.
fn named(routes: &RouteTable, packet: &Packet<'_>) -> Option<LocalTunnel> {
    let key = match packet.message_type {
        MessageType::G_PDU | MessageType::END_MARKER | MessageType::TUNNEL_STATUS => {
            routes.session(packet.teid)
        }
        MessageType::ERROR_INDICATION => routes.error_indication_session(packet),
        _ => None,
    }?;
    routes.local_tunnel(key)
}

// Closes the TUNs of the endpoint after a thread failed. Otherwise, a part of
// their packets would be lost for good. The program hears of it afterwards, so
// that it can attach the TUNs again at once.
#[cfg(all(target_os = "linux", feature = "tun"))]
async fn watch_threads(
    core: Weak<Core>,
    mut faults: mpsc::Receiver<String>,
    routes: Arc<RouteTable>,
    joined: Arc<Mutex<Option<Joined>>>,
    socket: Lent,
    ended: Arc<watch::Sender<Ended>>,
) {
    let Some(reason) = faults.recv().await else {
        return;
    };
    // An `attach_tun` that runs has its TUN in `routes` when it frees the lock, so
    // this TUN closes too. The next one waits until the endpoint has left the
    // failed threads.
    let mut joined = lock(&joined);
    let Some(of) = (joined.as_mut()).filter(|joined| Weak::ptr_eq(&joined.core, &core)) else {
        // The endpoint has left these threads, and can have others already.
        return;
    };
    if of.held.is_some() {
        error!("closing the TUNs of an endpoint: {reason}");
    }
    routes.close_devices();
    if of.program {
        // The data path of the program keeps the threads. Once the program drops
        // it, the endpoint can join another one.
        of.held = None;
    } else {
        // The next TUN starts new threads.
        leave(joined.take(), &socket);
    }
    // Under the lock: the next data path clears it.
    ended.send_modify(|ended| ended.thread = Some(reason));
}

#[cfg(all(test, target_os = "linux", feature = "tun"))]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, BorrowedFd};

    // An eventfd in place of the socket gives the task an error.
    #[test]
    #[allow(unsafe_code)]
    fn an_endpoint_returns_the_error_of_its_socket() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = gnb.local_addr().unwrap();
            let fd = gnb.socket().as_raw_fd();
            // Tokio still hears of datagrams through the copy.
            // SAFETY: `gnb` keeps the descriptor open.
            let _copy = unsafe { BorrowedFd::borrow_raw(fd) }
                .try_clone_to_owned()
                .unwrap();
            // SAFETY: an eventfd, which replaces the descriptor of the socket. The
            // socket closes it.
            unsafe {
                let other = libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC);
                assert_eq!(libc::dup3(other, fd, libc::O_CLOEXEC), fd);
                libc::close(other);
            }
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            peer.send_to(b"x", address).unwrap();
            for _ in 0..2 {
                let error = gnb.data_path_ended().await.expect_err("the socket failed");
                assert!(error.to_string().contains("os error 88"), "{error}");
                assert!(!gnb.is_running());
            }
            assert!(gnb.shutdown().await.is_err());
            gnb.data_path_ended()
                .await
                .expect_err("the first end stays");
        });
    }
}
