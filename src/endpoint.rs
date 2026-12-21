use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(all(target_os = "linux", feature = "tun"))]
use std::sync::{Mutex, Weak};
use std::time::Duration;

#[cfg(all(target_os = "linux", feature = "tun"))]
use tokio::sync::Notify;
use tokio::sync::{broadcast, mpsc};
use tokio::task::{AbortHandle, JoinHandle};
#[cfg(all(target_os = "linux", feature = "tun"))]
use tracing::error;
use tracing::{debug, trace, warn};

use crate::ReceiveStats;
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::data_path::{Core, Released};
use crate::datagram::{Batch, DatagramSocket, Outcome, Taken};
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::path::lock;
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::shortcut::Shortcut;
#[cfg(all(target_os = "linux", feature = "tun"))]
use crate::stats::Counters;
use crate::tap::{Class, Disposition, Reason, Tap, TapStats, TappedDatagram};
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

/// Messages the receiver of [`Endpoint::bind`] can lag behind by before
/// newer ones are dropped.
const QUEUE: usize = 256;

/// The datagrams that the threads of a data path can hand the endpoint's
/// task before they drop more: those that they do not carry.
#[cfg(all(target_os = "linux", feature = "tun"))]
const LEFT: usize = 4096;

/// A datagram that another reader of the endpoint's address leaves to the
/// endpoint's task: its octets, its source and its outer ECN field.
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) type Left = (Vec<u8>, SocketAddr, u8);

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
    /// let upf = RemoteTunnel::new("192.0.2.8:2152".parse().unwrap(), 0x1001);
    /// assert_eq!(format!("{upf:?}"), "RemoteTunnel { address: 192.0.2.8:2152, teid: 0x00001001 }");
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
/// # async fn main() -> std::io::Result<()> {
/// use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
///
/// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap()).await?;
/// let upf = "127.0.0.1:2152".parse().unwrap();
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
/// let gnb_end = RemoteTunnel::new(gnb.local_addr()?, 0);
/// let peer_teid = peer.install(1, 5, gnb_end, Some(9), Payload::Ip)?;
/// gnb.install(1, 5, RemoteTunnel::new(peer.local_addr()?, peer_teid), Some(9), Payload::Ip)?;
///
/// // The message says which tunnel it arrived on
/// gnb.send(1, 5, b"an IP packet".as_slice()).await?;
/// let message = received.recv().await.expect("the endpoint is running");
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
/// # async fn main() -> std::io::Result<()> {
/// let (gnb, _) = Endpoint::bind("127.0.0.1:0".parse().unwrap()).await?;
/// let (peer, mut received) = Endpoint::bind("127.0.0.1:0".parse().unwrap()).await?;
/// // Each side sends to the TEID that the other side assigned
/// let gnb_end = RemoteTunnel::new(gnb.local_addr()?, 0);
/// let peer_teid = peer.install(1, 5, gnb_end, Some(9), Payload::Ip)?;
/// let peer_end = RemoteTunnel::new(peer.local_addr()?, peer_teid);
/// let gnb_teid = gnb.install(1, 5, peer_end, Some(9), Payload::Ip)?;
/// peer.install(1, 5, RemoteTunnel::new(gnb.local_addr()?, gnb_teid), Some(9), Payload::Ip)?;
///
/// gnb.send(1, 5, b"an IP packet".to_vec()).await?;
/// let packet = received.recv().await.unwrap();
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
    /// Where the threads of a data path send what they leave.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    left: mpsc::Sender<Left>,
    #[cfg(all(target_os = "linux", feature = "tun"))]
    left_worker: AbortHandle,
    /// The program of the endpoint's socket and of a data path's.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    steering: Arc<crate::datagram::reuse::Steering>,
    /// The data path whose threads read the endpoint's address.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    joined: Arc<Mutex<Option<Joined>>>,
    /// The runtime of `bind`, whose tasks the endpoint lives on.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    runtime: tokio::runtime::Handle,
    routes: Arc<RouteTable>,
    paths: Arc<Paths>,
    tap: Arc<Tap<LocalTunnel>>,
    worker: AbortHandle,
    completion: tokio::sync::Mutex<Option<JoinHandle<io::Result<()>>>>,
    stopped: AtomicBool,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.worker.abort();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        self.left_worker.abort();
        self.paths.end_supervisions();
        // The threads hold the routes, which hold the TUNs.
        self.routes.close_tuns();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        leave(&self.joined, &self.socket);
    }
}

/// A data path that reads an endpoint's address.
#[cfg(all(target_os = "linux", feature = "tun"))]
struct Joined {
    core: Weak<Core>,
    /// The endpoint's number there.
    endpoint: usize,
    /// Whether the program made the data path, or the endpoints of the
    /// process share it.
    program: bool,
    /// Keeps the threads once the endpoint had a TUN there.
    held: Option<Arc<Core>>,
    /// Told when a thread of `core` ends by a fault. It keeps a notice that
    /// nothing waits for, so each `Joined` has its own.
    fault: Arc<Notify>,
    /// Closes the TUNs after a thread ended.
    watch: Option<AbortHandle>,
}

/// Take the endpoint of `socket` off the data path that reads it.
#[cfg(all(target_os = "linux", feature = "tun"))]
fn leave(joined: &Mutex<Option<Joined>>, socket: &DatagramSocket) -> Option<Released> {
    let joined = lock(joined).take()?;
    let released = (joined.core.upgrade()).and_then(|core| core.leave(joined.endpoint));
    if let Some(watch) = joined.watch {
        watch.abort();
    }
    if let Err(error) = socket.share(false) {
        debug!("cannot clear SO_REUSEPORT of an endpoint: {error}");
    }
    released
}

/// What the threads of a data path need of an endpoint.
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) struct Delivery {
    routes: Arc<RouteTable>,
    tap: Arc<Tap<LocalTunnel>>,
    counters: Arc<Counters>,
}

#[cfg(all(target_os = "linux", feature = "tun"))]
impl Delivery {
    pub(crate) fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Whether the endpoint has a tunnel of `teid`.
    pub(crate) fn has_tunnel(&self, teid: u32) -> bool {
        self.routes.session(teid).is_some()
    }

    /// Whether an open tap has the G-PDUs of the tunnel of `teid`.
    pub(crate) fn taps(&self, teid: u32) -> bool {
        self.tap.is_open() && (self.routes.session(teid)).is_some_and(|key| self.routes.tapped(key))
    }

    /// Give the tap a G-PDU of the tunnel of `teid`, as it was received.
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
        let datagram = || TappedDatagram {
            octets,
            from: crate::path::canonical(from),
            tunnel: self.routes.local_tunnel(key),
            disposition,
            reply: None,
        };
        if !self.tap.give(Class::TunnelGPdu, datagram) {
            self.routes.tap_drop(key);
        }
    }

    /// Count a G-PDU of the tunnel of `teid` that was marked Congestion
    /// Experienced around a packet that is not ECN-capable.
    pub(crate) fn congested_not_ect(&self, teid: u32, from: SocketAddr) {
        self.counters.ce_on_not_ect.fetch_add(1, Ordering::Relaxed);
        if let Some(key) = self.routes.session(teid) {
            say_congested_not_ect(&self.routes, key, crate::path::canonical(from));
        }
    }
}

/// Log, once for tunnel `key`, that it drops G-PDUs marked Congestion
/// Experienced around packets that are not ECN-capable.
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
        let tap = Arc::new(Tap::new());
        let (tx, rx) = mpsc::channel(QUEUE);
        let receiving = Receiving {
            socket: socket.clone(),
            routes: routes.clone(),
            paths: paths.clone(),
            tap: tap.clone(),
            tx,
        };
        #[cfg(all(target_os = "linux", feature = "tun"))]
        let (left, left_rx) = mpsc::channel(LEFT);
        #[cfg(all(target_os = "linux", feature = "tun"))]
        let left_worker = tokio::spawn(take_left(receiving.clone(), left_rx)).abort_handle();
        let completion = tokio::spawn(receive(receiving));
        let worker = completion.abort_handle();
        let shared = Shared {
            socket,
            #[cfg(all(target_os = "linux", feature = "tun"))]
            left,
            #[cfg(all(target_os = "linux", feature = "tun"))]
            left_worker,
            #[cfg(all(target_os = "linux", feature = "tun"))]
            steering: Default::default(),
            #[cfg(all(target_os = "linux", feature = "tun"))]
            joined: Default::default(),
            #[cfg(all(target_os = "linux", feature = "tun"))]
            runtime: tokio::runtime::Handle::current(),
            routes,
            paths,
            tap,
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

    /// Let the threads of a data path join the endpoint's socket, or no
    /// longer for `false`.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn share(&self, shared: bool) -> io::Result<()> {
        self.shared.socket.share(shared)
    }

    /// Have the `threads` sockets that joined the endpoint's share its
    /// datagrams, by the flows of its tunnels of IP.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn steer(&self, threads: u32) -> io::Result<()> {
        let routes = &self.shared.routes;
        (self.shared.steering).start(&*self.shared.socket, threads, || routes.not_ip())
    }

    /// The program of the endpoint's socket, which the threads give the
    /// endpoint back.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn steering(&self) -> Arc<crate::datagram::reuse::Steering> {
        self.shared.steering.clone()
    }

    /// Write the program again where the tunnels that are not of IP
    /// changed.
    fn steer_again(&self) {
        #[cfg(all(target_os = "linux", feature = "tun"))]
        {
            let routes = &self.shared.routes;
            if !routes.not_ip_changed() {
                return;
            }
            let steering = &self.shared.steering;
            if let Err(error) = steering.update(&*self.shared.socket, || routes.not_ip()) {
                tracing::warn!("cannot update how the threads share the datagrams: {error}");
            }
        }
    }

    /// Where another reader of the endpoint's address sends the datagrams
    /// that it leaves to the endpoint's task.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn left(&self) -> mpsc::Sender<Left> {
        self.shared.left.clone()
    }

    /// The endpoint's socket, whose network namespace is the endpoint's.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn socket(&self) -> &DatagramSocket {
        &self.shared.socket
    }

    /// What the threads of a data path need of the endpoint.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn delivery(&self) -> Arc<Delivery> {
        Arc::new(Delivery {
            routes: self.shared.routes.clone(),
            tap: self.shared.tap.clone(),
            counters: self.shared.socket.counters().clone(),
        })
    }

    /// Have the threads of the program's data path `core` read the
    /// endpoint's address.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn join(&self, core: &Arc<Core>) -> io::Result<()> {
        let mut joined = lock(&self.shared.joined);
        if (joined.as_ref()).is_some_and(|joined| joined.core.strong_count() > 0) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "another data path has the endpoint: add the endpoint before its first attach_tun",
            ));
        }
        let fault = Arc::default();
        *joined = Some(Joined {
            core: Arc::downgrade(core),
            endpoint: core.join(self, &fault)?,
            program: true,
            held: None,
            fault,
            watch: None,
        });
        Ok(())
    }

    /// Receive counters, including overload drops. Clones share the counters.
    /// Returns the receive counters. Clones share them.
    pub fn stats(&self) -> ReceiveStats {
        self.shared.socket.stats()
    }

    /// Opens a tap, which gets received datagrams instead of the receiver of
    /// [`bind`](Self::bind).
    ///
    /// The [`tap`](crate::tap) module lists the datagrams that it gets. Call
    /// [`tap_tunnel`](Self::tap_tunnel) to add the G-PDUs of a tunnel.
    ///
    /// The endpoint works as usual: it still replies, and still writes packets
    /// to a TUN. A tap never gets G-PDUs that a fast path or a data path
    /// carries.
    ///
    /// A second call closes the first tap. Dropping the receiver closes the
    /// tap.
    /// The tap holds 1,024 datagrams, of which a G-PDU leaves the last 256
    /// to the others: what finds no place is dropped and counted in
    /// [`tap_stats`](Self::tap_stats). The socket does its part before:
    /// a dropped datagram was answered, and its T-PDU went to its TUN. A
    /// second call ends the first tap, and dropping the receiver ends it.
    /// The tap gets no G-PDU that a [`FastPath`](crate::ebpf::FastPath) or a
    /// program's own [`DataPath`](crate::data_path::DataPath) carries. It gets
    /// those of a TUN of [`attach_tun`](Self::attach_tun).
    pub fn tap(&self) -> mpsc::Receiver<TappedDatagram<LocalTunnel>> {
        self.shared.tap.open()
    }

    /// Adds the G-PDUs of a tunnel to the tap, or removes them.
    ///
    /// The choice stays when the tunnel is installed again, and ends when the
    /// tunnel is removed.
    ///
    /// # Errors
    ///
    /// Returns [`NotFound`](io::ErrorKind::NotFound) if there is no such
    /// tunnel.
    pub fn tap_tunnel(&self, ran_id: u32, session_id: u8, on: bool) -> io::Result<()> {
        self.shared.routes.tap_tunnel((ran_id, session_id), on)
    }

    /// Returns the number of G-PDUs of a tunnel that were dropped because the
    /// tap was full.
    ///
    /// Returns `None` if the tunnel is not tapped.
    pub fn tap_tunnel_drops(&self, ran_id: u32, session_id: u8) -> Option<u64> {
        self.shared.routes.tap_tunnel_drops((ran_id, session_id))
    }

    /// Returns the counters of datagrams that the tap dropped.
    pub fn tap_stats(&self) -> TapStats {
        self.shared.tap.stats()
    }

    /// Returns `true` until the endpoint stops.
    pub fn is_running(&self) -> bool {
        !self.shared.stopped.load(Ordering::Relaxed) && !self.shared.worker.is_finished()
    }

    /// Stops the endpoint for all clones, and closes the TUNs.
    ///
    /// After that, sending returns [`BrokenPipe`](io::ErrorKind::BrokenPipe).
    /// The UDP port stays in use until the last clone is dropped. Calling this
    /// again is safe.
    pub async fn shutdown(&self) -> io::Result<()> {
        self.shared.stopped.store(true, Ordering::Relaxed);
        self.shared.worker.abort();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        self.shared.left_worker.abort();
        self.shared.paths.end_supervisions();
        self.shared.routes.close_tuns();
        #[cfg(all(target_os = "linux", feature = "tun"))]
        let released = leave(&self.shared.joined, &self.shared.socket);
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
        // The threads' sockets too: the last drop then frees the address.
        #[cfg(all(target_os = "linux", feature = "tun"))]
        if let Some(mut released) = released {
            released.recv().await;
        }
        result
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
        if !self.is_running() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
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
        if !self.is_running() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.shared.socket.send_octets(octets, to).await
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
    /// - [`TimedOut`](io::ErrorKind::TimedOut): no response arrived.
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the endpoint is shut down.
    /// - The errors of sending the request.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> std::io::Result<()> {
    /// use oxirush_gtp_u::upf_sim::UpfSimulator;
    /// use oxirush_gtp_u::{Endpoint, PathEvent};
    ///
    /// let (peer, _observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap()).await?;
    /// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap()).await?;
    ///
    /// // The response is also an event of the path
    /// let mut events = gnb.path_events();
    /// let round_trip = gnb.echo(peer.local_addr()?).await?;
    /// let Ok(PathEvent::EchoResponse { from, .. }) = events.recv().await else { unreachable!() };
    /// assert_eq!(from, peer.local_addr()?);
    /// assert!(round_trip < std::time::Duration::from_secs(3));
    /// # Ok(())
    /// # }
    /// ```
    pub async fn echo(&self, peer: SocketAddr) -> io::Result<Duration> {
        if !self.is_running() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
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
    /// # Panics
    ///
    /// Panics outside a Tokio runtime.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> std::io::Result<()> {
    /// use oxirush_gtp_u::Endpoint;
    /// use oxirush_gtp_u::upf_sim::UpfSimulator;
    ///
    /// let (peer, _observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap()).await?;
    /// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap()).await?;
    ///
    /// gnb.supervise(peer.local_addr()?)?;
    /// let state = gnb.path_state(peer.local_addr()?).unwrap();
    /// assert!(state.up);
    /// assert_eq!(state.unanswered, 0);
    ///
    /// // Other paths have no state
    /// assert!(gnb.path_state("127.0.0.1:9".parse().unwrap()).is_none());
    /// # Ok(())
    /// # }
    /// ```
    pub fn supervise(&self, peer: SocketAddr) -> io::Result<()> {
        if !self.is_running() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let (socket, paths) = (self.shared.socket.clone(), self.shared.paths.clone());
        self.shared.paths.supervise(peer, || {
            tokio::spawn(paths::supervise(socket, paths, peer)).abort_handle()
        });
        Ok(())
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

    /// Returns a receiver of path events.
    ///
    /// It gets the events that happen after this call: Echo Responses,
    /// Supported Extension Headers Notifications, and changes of the paths that
    /// [`supervise`](Self::supervise) checks. A receiver that falls 64 events
    /// behind loses the oldest ones.
    pub fn path_events(&self) -> broadcast::Receiver<PathEvent> {
        self.shared.paths.events()
    }

    /// Creates or updates a tunnel with a local TEID that you choose.
    ///
    /// Everything else works as in [`install`](Self::install).
    ///
    /// # Errors
    ///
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
        let key = (ran_id, session_id);
        (self.shared.routes).install_with_teid(key, local_teid, remote, qfi, payload)?;
        self.steer_again();
        Ok(())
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
    /// TEID.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidInput`](io::ErrorKind::InvalidInput) and changes
    /// nothing in these cases:
    ///
    /// - `qfi` is above 63.
    /// - The TUN or TAP of the tunnel cannot carry `payload`.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> std::io::Result<()> {
    /// use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
    ///
    /// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap()).await?;
    /// let upf = "127.0.0.1:2152".parse().unwrap();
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
        if let Some(qfi) = qfi {
            crate::path::qfi(qfi)?;
        }
        let teid = (self.shared.routes).install((ran_id, session_id), remote, qfi, payload)?;
        self.steer_again();
        Ok(teid)
    }

    /// Gives a tunnel a Linux TUN and carries its packets in both directions.
    ///
    /// Packets that Linux routes into the TUN go into the tunnel. Packets of
    /// the tunnel go to Linux, and no longer to the receiver of
    /// [`bind`](Self::bind). The receiver still gets the tunnel's End Markers
    /// and Error Indications, and its G-PDUs without a payload.
    ///
    /// The method returns the interface index of the TUN. A
    /// [`FastPath`](crate::ebpf::FastPath) takes the index to carry the tunnel
    /// in the kernel. [`shortcut`](Self::shortcut) adds tunnels to the TUN.
    ///
    /// The TUN closes when the tunnel is removed, when the endpoint shuts
    /// down, and when the last clone of the endpoint is dropped. Installing
    /// the tunnel again changes its remote end or QFI and keeps the TUN.
    ///
    /// For an [`Ipv6::InterfaceIdentifier`](crate::tun::Ipv6::InterfaceIdentifier),
    /// Linux sends a Router Solicitation through the tunnel. It takes its
    /// address from the Router Advertisement
    /// ([`TunPort::ipv6_addresses`](crate::tun::TunPort::ipv6_addresses)).
    ///
    /// # Threads
    ///
    /// Threads carry the packets: one per available CPU, up to eight. The
    /// first TUN starts them, and all endpoints of the process share them. An
    /// endpoint in a [`DataPath`](crate::data_path::DataPath) uses the threads
    /// of that `DataPath`.
    ///
    /// Packets of one flow stay in order, with three exceptions:
    ///
    /// - A UDP flow that mixes whole and fragmented datagrams.
    /// - A flow where only some G-PDUs have a sequence number, or an extension
    ///   header longer than 4 octets.
    /// - The uplink of a UDP flow, for a moment, when a packet of its downlink
    ///   comes after 3 seconds without one: Linux can then move the flow to
    ///   another queue of the TUN.
    ///
    /// A TUN uses one file descriptor per thread. It uses a single one when
    /// the process is close to its limit of open files.
    ///
    /// The endpoint's address gets `SO_REUSEPORT` with its first TUN. Another
    /// process of the same user can then bind the address too.
    ///
    /// If a thread panics, the TUNs close and the log has an error. Attach the
    /// TUNs again to go on.
    ///
    /// To carry the packets without threads, create a [`TunPort`](crate::tun::TunPort) and use
    /// [`send`](Self::send) and the receiver.
    ///
    /// # Errors
    ///
    /// After an error the tunnel has no TUN, and no interface is left.
    ///
    /// - [`NotFound`](io::ErrorKind::NotFound): the endpoint has no such
    ///   tunnel.
    /// - [`AlreadyExists`](io::ErrorKind::AlreadyExists): the tunnel has a
    ///   TUN, another TUN carries the tunnel ([`shortcut`](Self::shortcut)),
    ///   or an interface has the name of the TUN.
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): the tunnel's
    ///   [`Payload`] does not fit the device. A TUN takes IP packets, and a
    ///   TAP ([`Routing::UeEthernet`]) takes Ethernet frames.
    /// - [`BrokenPipe`](io::ErrorKind::BrokenPipe): the endpoint is not
    ///   running.
    /// - [`PermissionDenied`](io::ErrorKind::PermissionDenied): the process
    ///   lacks `CAP_NET_ADMIN`. The first TUN also needs `CAP_SYS_ADMIN` if
    ///   the calling thread left the network namespace of the endpoint.
    /// - Any other error of [`TunPort::create`](crate::tun::TunPort::create), or of Linux when it refuses
    ///   the threads or their sockets.
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub fn attach_tun(&self, ran_id: u32, session_id: u8, config: TunConfig) -> io::Result<u32> {
        if !self.is_running() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let mut joined = lock(&self.shared.joined);
        let first = !(joined.as_ref()).is_some_and(|joined| joined.core.strong_count() > 0);
        let attached = self.attach((ran_id, session_id), config, &mut joined);
        drop(joined);
        // An endpoint without a TUN has no threads.
        if attached.is_err() && first {
            leave(&self.shared.joined, &self.shared.socket);
        }
        attached
    }

    /// [`attach_tun`](Self::attach_tun) on the data path of `joined`, or on
    /// that of the process where the endpoint has none.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    fn attach(
        &self,
        key: SessionKey,
        config: TunConfig,
        joined: &mut Option<Joined>,
    ) -> io::Result<u32> {
        let routes = &self.shared.routes;
        let frames = matches!(config.routing, Routing::UeEthernet { .. });
        let local = self.local_addr()?;
        let shortcut = routes.tun_slot(key, frames, local)?;
        let known =
            (joined.as_ref()).and_then(|joined| Some((joined.core.upgrade()?, joined.endpoint)));
        let (core, endpoint) = match known {
            Some(known) => known,
            None => {
                let core = crate::data_path::process(self)?;
                let fault = Arc::default();
                let endpoint = core.join(self, &fault)?;
                *joined = Some(Joined {
                    core: Arc::downgrade(&core),
                    endpoint,
                    program: false,
                    held: None,
                    fault,
                    watch: None,
                });
                (core, endpoint)
            }
        };
        let (id, port) = core.attach(endpoint, config, &shortcut, self.delivery())?;
        let index = port.index();
        let threads = Arc::downgrade(&core);
        let tun = TunAttachment { port, threads, id };
        // Linux solicits a router once the TUN has its link-local address.
        // On an error `tun` closes the TUN.
        tun.port.add_link_local()?;
        // Unless the tunnel went away or got a TUN meanwhile.
        routes.attach_tun(key, tun, frames, endpoint, local)?;
        if !self.is_running() {
            routes.close_tuns();
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if let Some(joined) = joined
            && joined.held.is_none()
        {
            joined.held = Some(core);
            let watch = watch_threads(
                joined.fault.clone(),
                routes.clone(),
                self.shared.joined.clone(),
                self.shared.socket.clone(),
            );
            // The caller's runtime may end before the endpoint.
            joined.watch = Some(self.shared.runtime.spawn(watch).abort_handle());
        }
        Ok(index)
    }

    /// Carry what [`Shortcut`] `shortcut` says through the TUN or TAP of the
    /// tunnel of RAN UE `ran_id`, session `session_id`
    /// ([`attach_tun`](Self::attach_tun)), as a backend that short-cuts the
    /// TUN carries it: the TUN's reader sends each packet in the tunnel of
    /// its [`Shortcut::target`], or [`Shortcut::target_frame`] for a TAP,
    /// with its QFI, or discards it and counts it in
    /// [`tun_uplink_discards`](crate::ReceiveStats::tun_uplink_discards);
    /// and the downlink of each of its tunnels goes into the TUN.
    ///
    /// Give the endpoint the short-cut that the TUN's backend has
    /// ([`FastPath::shortcut`](crate::ebpf::FastPath::shortcut)): what the
    /// backend leaves to the TUN's reader then goes where the backend would
    /// send it. For the eBPF programs that is:
    ///
    /// - every packet before the program is on the TUN, and of a TUN whose
    ///   short-cut they cannot carry;
    /// - a packet whose headers they do not read far enough, one that does
    ///   not fit N3, and one that a helper of Linux cannot make longer;
    /// - a packet on its way when the short-cut ends;
    /// - of a TAP, a frame shorter than 34 octets, a GSO frame that is not
    ///   TCP, and a frame with a VLAN tag both beside it and in it.
    ///
    /// It may be given before the TUN, and then classes the TUN's first
    /// packets: the Router Solicitations, MLD reports and duplicate address
    /// detection that Linux sends from the TUN's start, and what a program
    /// sends once the TUN routes. Until the TUN comes, the downlink of its
    /// tunnels goes where it went.
    ///
    /// It replaces the TUN's short-cut at once. A TUN whose short-cut had
    /// one of the tunnels keeps it without that tunnel: its reader discards
    /// what it would send in it, and counts it in
    /// [`tun_uplink_discards`](crate::ReceiveStats::tun_uplink_discards),
    /// until that TUN's next short-cut. The short-cut lasts as long as the
    /// tunnel: the endpoint has no `end_shortcut`, since the TUN's reader
    /// carries the TUN whether a backend short-cuts it or not, and
    /// [`Shortcut::one`] of the TUN's own tunnel gives the TUN that tunnel
    /// alone again, with the remote end and the QFI that it names. Unlike a
    /// TUN without a short-cut, whose reader follows each `install` of its
    /// tunnel, a TUN with one keeps them until its next short-cut: call it
    /// again after an [`install`](Self::install) that changes a remote end
    /// or a QFI, and at each change of the UE's QoS rules or TFTs.
    ///
    /// ```no_run
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> std::io::Result<()> {
    /// use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
    /// use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
    /// use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
    /// use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
    ///
    /// let local = "192.0.2.1:2152".parse().unwrap();
    /// let (enb, _received) = Endpoint::bind(local).await?;
    /// // The default bearer, E-RAB 5, and a dedicated bearer, E-RAB 6, for the
    /// // UE's UDP to port 5060
    /// let sgw = "192.0.2.4:2152".parse().unwrap();
    /// let default = enb.install(1, 5, RemoteTunnel::new(sgw, 0x2001), None, Payload::Ip)?;
    /// let dedicated = enb.install(1, 6, RemoteTunnel::new(sgw, 0x2002), None, Payload::Ip)?;
    /// let routing = Routing::UePolicy {
    ///     addresses: Addresses::ipv4("10.45.0.2".parse().unwrap()),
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
    ///
    /// # Errors
    ///
    /// On an error the TUN keeps the short-cut that it had.
    ///
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): `shortcut` has no
    ///   tunnel, a target of no tunnel, or a QFI above 63; its address is
    ///   not the endpoint's; or one of its tunnels carries another
    ///   [`Payload`] than the TUN's tunnel.
    /// - [`NotFound`](io::ErrorKind::NotFound): the endpoint has no such
    ///   tunnel, or no tunnel of the endpoint has one of the local TEIDs of
    ///   `shortcut`.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub fn shortcut(&self, ran_id: u32, session_id: u8, shortcut: &Shortcut) -> io::Result<()> {
        shortcut.check()?;
        let local = self.local_addr()?;
        if shortcut.local != local {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid address of the shortcut: expected {local}, found {}",
                    shortcut.local
                ),
            ));
        }
        (self.shared.routes).shortcut((ran_id, session_id), shortcut.clone())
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
        // Only an address of this host can be bound.
        let mtu = match std::net::UdpSocket::bind((remote.ip(), 0)) {
            Ok(_) => 1500,
            Err(_) => crate::tun::path_mtu(local, remote)?,
        };
        Ok(mtu.saturating_sub(ip + 8 + gtp as u32 + frame))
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
    /// Indication.
    pub fn remove(&self, ran_id: u32, session_id: u8) {
        self.shared.routes.remove((ran_id, session_id));
        self.steer_again();
    }

    /// Removes all tunnels of a UE, and closes their TUNs.
    pub fn remove_ran(&self, ran_id: u32) {
        self.shared.routes.remove_ran(ran_id);
        self.steer_again();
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
    /// # async fn main() -> std::io::Result<()> {
    /// use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
    /// use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel, ip};
    ///
    /// let (peer, mut observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap()).await?;
    /// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse().unwrap()).await?;
    /// let upf = RemoteTunnel::new(peer.local_addr()?, 0x1001);
    /// let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;
    /// peer.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;
    ///
    /// // Send an IP packet of UE 1 in session 5
    /// let (ue, server) = ("10.45.0.2:4000".parse().unwrap(), "192.0.2.1:7".parse().unwrap());
    /// gnb.send(1, 5, ip::udp(ue, server, b"hello")?).await?;
    /// let uplink = observed.recv().await.unwrap();
    /// assert_eq!((uplink.uplink_teid, uplink.packet.qfi()), (0x1001, Some(9)));
    ///
    /// // There is no tunnel for session 6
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
        if !self.is_running() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let ip = route.payload == Payload::Ip;
        let uplink = route.uplink(payload.as_ref());
        (self.shared.socket)
            .send_in_tunnel(&uplink, route.remote.address, ip)
            .await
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

/// What the receive tasks of an endpoint share.
#[derive(Clone)]
struct Receiving {
    socket: Arc<DatagramSocket>,
    routes: Arc<RouteTable>,
    paths: Arc<Paths>,
    tap: Arc<Tap<LocalTunnel>>,
    tx: mpsc::Sender<ReceivedPacket>,
}

async fn receive(receiving: Receiving) -> io::Result<()> {
    let mut batch = Batch::new();
    loop {
        receiving.socket.read(&mut batch).await?;
        for (datagram, from, outer) in batch.datagrams() {
            take(&receiving, datagram, from, outer).await;
        }
    }
}

/// Take the datagrams that another reader of the endpoint's address leaves
/// to it, as the socket's own.
#[cfg(all(target_os = "linux", feature = "tun"))]
async fn take_left(receiving: Receiving, mut left: mpsc::Receiver<Left>) {
    while let Some((mut datagram, from, outer)) = left.recv().await {
        take(&receiving, &mut datagram, from, outer).await;
    }
}

/// Take a datagram that the socket read: a tunnel's message goes to the
/// receiver, or to the tap while one is open.
async fn take(receiving: &Receiving, datagram: &mut [u8], from: SocketAddr, outer: u8) {
    let Receiving {
        socket,
        routes,
        paths,
        tap,
        tx,
    } = receiving;
    let tapping = tap.is_open();
    let ip = |teid| routes.carries_ip(teid);
    let Taken { whole, outcome } = socket.take(datagram, from, outer, tapping, ip).await;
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
                let tunnel = packet.as_ref().and_then(|packet| named(routes, packet));
                let g_pdu = packet.is_some_and(|packet| packet.message_type == MessageType::G_PDU);
                tap.give_whole(g_pdu, &whole, tunnel, disposition, reply);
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
        if tapping {
            let g_pdu = packet.message_type == MessageType::G_PDU;
            tap.give_whole(g_pdu, &whole, None, disposition, reply);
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
            None => {
                counters
                    .unmatched_error_indications
                    .fetch_add(1, Ordering::Relaxed);
                debug!("N3 Error Indication from {from} matches no tunnel");
                none(Disposition::Discarded(Reason::NamesNoTunnel), None);
                return;
            }
        },
        MessageType::ECHO_RESPONSE if paths.echo_response(&packet, from) => {
            none(Disposition::Path, None);
            return;
        }
        MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION
            if paths.notification(&packet, from) =>
        {
            none(Disposition::Path, None);
            return;
        }
        // An Echo Response that answers no request is a duplicate,
        // which TS 29.281 §11 discards.
        message_type => {
            counters.ignored_messages.fetch_add(1, Ordering::Relaxed);
            debug!("N3 ignored message type {message_type} from {from}");
            let reason = match message_type {
                MessageType::ECHO_RESPONSE => Reason::NoRequest,
                MessageType::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION => Reason::MissingIe,
                _ => Reason::UnknownType,
            };
            none(Disposition::Discarded(reason), None);
            return;
        }
    };
    let g_pdu = packet.message_type == MessageType::G_PDU;
    // While a tap is open, it has the tunnel's messages that are no G-PDU,
    // and its G-PDUs where they were asked for.
    let tapped = tapping && (!g_pdu || routes.tapped(key));
    let tunnel = tapped.then(|| routes.local_tunnel(key)).flatten();
    let give = |disposition| {
        let class = if g_pdu {
            Class::TunnelGPdu
        } else {
            Class::Other
        };
        if !tap.give(class, || whole.tapped(tunnel, disposition, None)) && g_pdu {
            routes.tap_drop(key);
        }
    };
    if congested_not_ect {
        socket.congested_not_ect();
        say_congested_not_ect(routes, key, from);
        if tapped {
            give(Disposition::Discarded(Reason::NotEcnCapable));
        }
        return;
    }
    if tapped {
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

/// The tunnel that a message which the socket discarded names: that of its
/// TEID, or the far end that an Error Indication names.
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

/// Close the endpoint's TUNs once a thread that carries them ended by a
/// fault: a part of their packets would be lost for good.
#[cfg(all(target_os = "linux", feature = "tun"))]
async fn watch_threads(
    fault: Arc<Notify>,
    routes: Arc<RouteTable>,
    joined: Arc<Mutex<Option<Joined>>>,
    socket: Arc<DatagramSocket>,
) {
    fault.notified().await;
    error!("closing the TUNs of an endpoint: a thread that carried them ended");
    routes.close_devices();
    // The next TUN goes to new threads, unless the program made these.
    let program = (lock(&joined).as_ref()).is_some_and(|joined| joined.program);
    if !program {
        leave(&joined, &socket);
    }
}
