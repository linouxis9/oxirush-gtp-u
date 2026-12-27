// The UDP socket of an endpoint and of the test UPF.

use std::cell::Cell;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::mpsc::{Sender, error::TrySendError};
use tokio::sync::watch;
use tracing::debug;

use crate::capture::{CapturedDatagram, Disposition, Reason, Reply};
use crate::path::{self, lock};
use crate::stats::Counters;
use crate::{MessageType, PORT, Packet, ReceiveStats};

mod batch;
mod ecn;
#[cfg(all(target_os = "linux", feature = "tun"))]
#[allow(unsafe_code)]
pub(crate) mod reuse;

pub(crate) use batch::Batch;
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) use batch::{DATAGRAMS, waiting};
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) use ecn::{CE, decapsulate, of as ecn_of};

thread_local! {
    // The buffer of the last send of this thread, so that a send allocates nothing.
    static BUFFER: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

// A longer buffer is not kept: one long message would hold the memory of each
// thread.
const KEPT: usize = 16 * 1024;

// A received datagram, and what the socket did with it.
pub(crate) struct Taken<'a> {
    pub(crate) whole: Whole<'a>,
    pub(crate) outcome: Outcome<'a>,
}

pub(crate) struct Whole<'a> {
    // After the ECN field of the inner packet was updated (RFC 6040 §4.2).
    pub(crate) datagram: &'a [u8],
    // The datagram before that update, if a capture is open and the update
    // could change it.
    pub(crate) received: Option<Vec<u8>>,
    // IPv4, not IPv4-mapped.
    pub(crate) from: SocketAddr,
}

impl Whole<'_> {
    // The datagram as received.
    pub(crate) fn octets(&self) -> Vec<u8> {
        (self.received.clone()).unwrap_or_else(|| self.datagram.to_vec())
    }

    pub(crate) fn captured<T>(
        &self,
        tunnel: Option<T>,
        disposition: Disposition,
        reply: Option<Reply>,
    ) -> CapturedDatagram<T> {
        CapturedDatagram {
            octets: self.octets(),
            from: self.from,
            tunnel,
            disposition,
            reply,
        }
    }
}

pub(crate) enum Outcome<'a> {
    // Nothing: the message is for the endpoint or the UPF.
    Role {
        packet: Packet<'a>,
        // A G-PDU with Congestion Experienced around an IP packet that is not
        // ECN-capable. It must be dropped once its tunnel is known (RFC 6040 §4.2).
        congested_not_ect: bool,
    },
    // The socket answered or discarded it.
    Socket {
        packet: Option<Packet<'a>>,
        disposition: Disposition,
        reply: Option<Reply>,
    },
}

// Asks for the outer ECN field of each datagram, and for a large receive
// buffer.
#[cfg(target_os = "linux")]
pub(crate) fn receive_options(socket: &impl std::os::fd::AsRawFd, ipv6: bool) -> io::Result<()> {
    ecn::receive_ecn(socket, ipv6)?;
    let size = batch::receive_buffer(socket)?;
    debug!("GTP-U socket: a receive buffer of {size} octets");
    // Linux gives twice what a socket asks for.
    if size < 2 * batch::RECEIVE_BUFFER {
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| {
            tracing::warn!(
                "a burst of G-PDUs can overflow the receive buffers: expected {} octets, found \
                 {}; raise net.core.rmem_max or add CAP_NET_ADMIN",
                batch::RECEIVE_BUFFER,
                size / 2
            );
        });
    }
    Ok(())
}

// The socket and what every GTP-U node does, without tunnels. A receive task
// can hold it without holding its own join handle.
pub(crate) struct DatagramSocket {
    socket: UdpSocket,
    ipv6: bool,
    counters: Arc<Counters>,
    replies: Replies,
    // Its receivers are the `Held` of the socket.
    held: watch::Sender<()>,
}

// Everything that keeps the address in use has one: see
// [`DatagramSocket::returned`].
pub(crate) type Held = watch::Receiver<()>;

// The socket, for a task of its owner.
#[derive(Clone)]
pub(crate) struct Lent {
    // Dropped before `_held`.
    socket: Arc<DatagramSocket>,
    _held: Held,
}

impl std::ops::Deref for Lent {
    type Target = DatagramSocket;

    fn deref(&self) -> &DatagramSocket {
        &self.socket
    }
}

// How long a stopped endpoint or test UPF waits for its tasks. They end at once,
// unless the runtime is blocked or no longer runs.
const RETURNED: Duration = Duration::from_secs(5);

// The most replies per second to messages without a tunnel (Error Indication,
// Supported Extension Headers Notification, Echo Response), after a burst of as
// many. GTP-U has no authentication: anybody who reaches the socket can cause
// them.
pub(crate) const REPLIES_PER_SECOND: u32 = 1000;

// The limit of the replies, and the destination port of Error Indications and
// Notifications.
struct Replies {
    bucket: Bucket,
    port: AtomicU16,
}

impl Replies {
    fn new() -> Self {
        Self {
            bucket: Bucket::new(),
            port: AtomicU16::new(PORT),
        }
    }
}

// A token bucket that gets one token per millisecond.
pub(crate) struct Bucket {
    bucket: Mutex<(u32, Instant)>,
}

impl Bucket {
    pub(crate) fn new() -> Self {
        Self {
            bucket: Mutex::new((REPLIES_PER_SECOND, Instant::now())),
        }
    }

    // Takes a token, if there is one.
    pub(crate) fn take(&self) -> bool {
        self.take_at(Instant::now())
    }

    fn take_at(&self, now: Instant) -> bool {
        let mut bucket = lock(&self.bucket);
        let (tokens, refilled) = &mut *bucket;
        let earned = now.saturating_duration_since(*refilled).as_millis();
        if earned >= u128::from(REPLIES_PER_SECOND) {
            (*tokens, *refilled) = (REPLIES_PER_SECOND, now);
        } else {
            // `earned` is below `REPLIES_PER_SECOND`, and fits.
            *tokens = (*tokens + earned as u32).min(REPLIES_PER_SECOND);
            *refilled += Duration::from_millis(earned as u64);
        }
        let Some(left) = tokens.checked_sub(1) else {
            return false;
        };
        *tokens = left;
        true
    }
}

#[cfg(all(target_os = "linux", feature = "tun"))]
impl std::os::fd::AsRawFd for DatagramSocket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.socket.as_raw_fd()
    }
}

impl DatagramSocket {
    pub(crate) async fn bind(address: SocketAddr) -> io::Result<Self> {
        if address.ip().to_canonical().is_unspecified() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid address: expected the address of one interface, found the unspecified address",
            ));
        }
        // Panics in a runtime without timers. The first timer would do it in a
        // task, where nobody sees it.
        drop(tokio::time::sleep(Duration::ZERO));
        let socket = UdpSocket::bind(address).await?;
        let ipv6 = socket.local_addr()?.is_ipv6();
        #[cfg(target_os = "linux")]
        receive_options(&socket, ipv6)?;
        Ok(Self {
            socket,
            ipv6,
            counters: Arc::default(),
            replies: Replies::new(),
            held: watch::Sender::new(()),
        })
    }

    pub(crate) fn lend(self: &Arc<Self>) -> Lent {
        Lent {
            socket: self.clone(),
            _held: self.held(),
        }
    }

    // For a socket of a thread that shares the address.
    pub(crate) fn held(&self) -> Held {
        self.held.subscribe()
    }

    // Waits until no task and no thread uses the address. When the caller then
    // drops the socket, the address is free.
    pub(crate) async fn returned(&self) -> io::Result<()> {
        let returned = self.held.closed();
        (tokio::time::timeout(RETURNED, returned).await).map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "a task or thread still runs after {RETURNED:?}. Its Tokio runtime may be \
                     blocked, or no longer run"
                ),
            )
        })
    }

    // Sets `SO_REUSEPORT`, so that the threads of a
    // [`DataPath`](crate::data_path::DataPath) can bind the same address.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(crate) fn share(&self, shared: bool) -> io::Result<()> {
        let value = libc::c_int::from(shared);
        reuse::set_int(&self.socket, libc::SOL_SOCKET, libc::SO_REUSEPORT, value)
    }

    pub(crate) fn counters(&self) -> &Arc<Counters> {
        &self.counters
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) fn stats(&self) -> ReceiveStats {
        self.counters.snapshot()
    }

    // Receives one datagram. Answers malformed messages and path management
    // here, and returns `None` for them. The payload borrows `buffer`.
    pub(crate) async fn receive<'a>(
        &self,
        buffer: &'a mut [u8],
        capturing: bool,
        ip: impl Fn(u32) -> bool,
        relay: impl FnOnce(u32) -> bool,
    ) -> io::Result<Taken<'a>> {
        let (size, from, outer) = loop {
            match self.receive_ecn(buffer).await {
                Ok(received) => break received,
                Err(error) if path::transient(&error) => continue,
                Err(error) => return Err(error),
            }
        };
        Ok((self.take(&mut buffer[..size], from, outer, capturing, ip, relay)).await)
    }

    // Reads the waiting datagrams, at least one. Pass each to
    // [`take`](Self::take).
    pub(crate) async fn read(&self, batch: &mut Batch) -> io::Result<()> {
        loop {
            match batch.read(&self.socket).await {
                Ok(_) => return Ok(()),
                Err(error) if path::transient(&error) => continue,
                Err(error) => return Err(error),
            }
        }
    }

    // Reads without waiting. Returns whether there were datagrams.
    pub(crate) fn read_waiting(&self, batch: &mut Batch) -> io::Result<bool> {
        loop {
            match batch.try_read(&self.socket) {
                Ok(_) => return Ok(true),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(error) if path::transient(&error) => continue,
                Err(error) => return Err(error),
            }
        }
    }

    // The most datagrams that can wait in the socket now.
    pub(crate) fn waiting(&self) -> usize {
        batch::waiting(&self.socket)
    }

    // Handles a datagram that was read. `capturing` keeps the datagram as
    // received for the capture. `ip` says whether a local TEID carries IP
    // packets, and is only asked if the ECN field of the inner packet might
    // change. An unknown extension can also need the TEID's relay role.
    pub(crate) async fn take<'a>(
        &self,
        datagram: &'a mut [u8],
        from: SocketAddr,
        outer: u8,
        capturing: bool,
        ip: impl Fn(u32) -> bool,
        relay: impl FnOnce(u32) -> bool,
    ) -> Taken<'a> {
        self.counters
            .received_datagrams
            .fetch_add(1, Ordering::Relaxed);
        // The fields under which the endpoint changes an inner packet.
        let changes = outer == ecn::CE || outer == ecn::ECT_1;
        let received = (capturing && changes).then(|| datagram.to_vec());
        let congested_not_ect = ecn::decapsulate(datagram, outer, ip);
        let datagram: &'a [u8] = datagram;
        let taken = |outcome| Taken {
            whole: Whole {
                datagram,
                received,
                from: path::canonical(from),
            },
            outcome,
        };
        let packet = match Packet::decode(datagram) {
            Ok(packet) => packet,
            Err(error) => {
                self.counters
                    .malformed_datagrams
                    .fetch_add(1, Ordering::Relaxed);
                debug!("GTP-U dropped a malformed message from {from}: {error}");
                let reply = path::answer_length_error(self, datagram, from).await;
                return taken(Outcome::Socket {
                    packet: None,
                    disposition: Disposition::Discarded(Reason::Undecodable),
                    reply,
                });
            }
        };
        if let Some((disposition, reply)) = path::answer(self, &packet, from, relay).await {
            if disposition == Disposition::Discarded(Reason::ExtensionHeader) {
                self.counters
                    .extension_header_drops
                    .fetch_add(1, Ordering::Relaxed);
            }
            self.counters.path_messages.fetch_add(1, Ordering::Relaxed);
            return taken(Outcome::Socket {
                packet: Some(packet),
                disposition,
                reply,
            });
        }
        taken(Outcome::Role {
            packet,
            congested_not_ect,
        })
    }

    // Returns the length, the source and the outer ECN field.
    async fn receive_ecn(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr, u8)> {
        #[cfg(target_os = "linux")]
        return ecn::receive(&self.socket, buffer).await;
        #[cfg(not(target_os = "linux"))]
        return (self.socket.recv_from(buffer).await).map(|(size, from)| (size, from, 0));
    }

    // A G-PDU copies the ECN field of its inner packet (RFC 6040 §4.1).
    pub(crate) async fn send(&self, packet: &Packet<'_>, to: SocketAddr) -> io::Result<()> {
        self.send_in_tunnel(packet, to, true).await
    }

    // As [`send`](Self::send), but Not-ECT if the tunnel does not carry IP.
    pub(crate) async fn send_in_tunnel(
        &self,
        packet: &Packet<'_>,
        to: SocketAddr,
        ip: bool,
    ) -> io::Result<()> {
        let ecn = match packet.message_type {
            MessageType::G_PDU if ip => ecn::of(&packet.payload),
            _ => 0,
        };
        // Taken: another send of this thread can run while this one waits.
        let mut bytes = BUFFER.take();
        (packet.encode_into(&mut bytes))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let sent = self.send_marked(&bytes, ecn, to).await;
        if bytes.capacity() <= KEPT {
            bytes.clear();
            BUFFER.set(bytes);
        }
        sent
    }

    // Sends with outer ECN field `ecn`, which only Linux can set.
    pub(crate) async fn send_marked(
        &self,
        datagram: &[u8],
        #[cfg_attr(not(target_os = "linux"), expect(unused_variables))] ecn: u8,
        to: SocketAddr,
    ) -> io::Result<()> {
        let to = self.destination(to);
        #[cfg(target_os = "linux")]
        if ecn != 0 {
            return ecn::send(&self.socket, datagram, to, ecn).await;
        }
        self.socket.send_to(datagram, to).await?;
        Ok(())
    }

    // Waits until the socket has room for a datagram.
    pub(crate) async fn writable(&self) -> io::Result<()> {
        self.socket.writable().await
    }

    pub(crate) async fn send_octets(&self, octets: &[u8], to: SocketAddr) -> io::Result<()> {
        self.socket.send_to(octets, self.destination(to)).await?;
        Ok(())
    }

    // Counts a G-PDU that was dropped for its ECN field.
    pub(crate) fn congested_not_ect(&self) {
        (self.counters.ce_on_not_ect).fetch_add(1, Ordering::Relaxed);
    }

    // The destination port of Error Indications and Notifications.
    pub(crate) fn indication_port(&self) -> u16 {
        self.replies.port.load(Ordering::Relaxed)
    }

    pub(crate) fn set_indication_port(&self, port: u16) {
        self.replies.port.store(port, Ordering::Relaxed);
    }

    pub(crate) fn destination(&self, address: SocketAddr) -> SocketAddr {
        path::destination(self.ipv6, address)
    }

    // Counts a G-PDU without a tunnel, and answers with an Error Indication
    // within the limit.
    pub(crate) async fn unknown_teid(&self, teid: u32, from: SocketAddr) -> Option<Reply> {
        self.counters
            .unknown_teid_g_pdus
            .fetch_add(1, Ordering::Relaxed);
        let port = self.indication_port();
        let (indication, to) =
            path::error_indication(&self.socket, teid, self.destination(from), port)?;
        Some(self.send_reply(&indication, to).await)
    }

    // Sends a reply within the limit, or counts it.
    pub(crate) async fn send_reply(&self, packet: &Packet<'_>, to: SocketAddr) -> Reply {
        if self.replies.bucket.take() {
            return path::send(&self.socket, packet, to).await;
        }
        self.counters
            .suppressed_replies
            .fetch_add(1, Ordering::Relaxed);
        Reply::Suppressed
    }

    // Reserves a place first, so that a dropped observation copies no payload.
    pub(crate) fn observe<T>(&self, tx: &Sender<T>, build: impl FnOnce() -> T) {
        match tx.try_reserve() {
            Ok(permit) => {
                permit.send(build());
            }
            Err(TrySendError::Full(_)) => {
                self.counters
                    .queue_full_drops
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Closed(_)) => {
                self.counters
                    .receiver_closed_drops
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[test]
    fn replies_go_out_after_a_burst_at_one_a_millisecond() {
        let replies = Bucket::new();
        let start = lock(&replies.bucket).1;
        let at = |ms| start + Duration::from_millis(ms);
        // The burst, and nothing more within the millisecond.
        assert_eq!((0..1500).filter(|_| replies.take_at(start)).count(), 1000);
        assert!(!replies.take_at(at(0)));
        // Fractions of a millisecond are kept.
        assert!(replies.take_at(at(1)));
        assert!(!replies.take_at(at(1)));
        assert!(replies.take_at(start + Duration::from_micros(2500)));
        assert!(!replies.take_at(start + Duration::from_micros(2900)));
        assert!(replies.take_at(at(3)));
        assert_eq!((0..10).filter(|_| replies.take_at(at(8))).count(), 5);
        // A second of nothing gives the burst back, and no more.
        assert_eq!(
            (0..1500).filter(|_| replies.take_at(at(5000))).count(),
            1000
        );
        assert_eq!((0..1500).filter(|_| replies.take_at(at(5999))).count(), 999);
    }

    #[tokio::test]
    async fn receive_borrows_the_datagram_payload() {
        let socket = DatagramSocket::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bytes = Packet::g_pdu(42, b"payload").encode().unwrap();
        peer.send_to(&bytes, socket.local_addr().unwrap())
            .await
            .unwrap();
        let mut buffer = [0; 64];
        let payload_start = buffer.as_ptr().wrapping_add(8);
        let taken = socket
            .receive(&mut buffer, false, |_| true, |_| false)
            .await
            .unwrap();
        let Outcome::Role { packet, .. } = taken.outcome else {
            panic!("a G-PDU for the role");
        };
        let from = taken.whole.from;
        assert_eq!(packet.payload, b"payload");
        assert_eq!(packet.payload.as_ptr(), payload_start);
        assert_eq!(from, peer.local_addr().unwrap());
    }

    // Also after a longer message, whose buffer a send can find.
    #[tokio::test]
    async fn the_octets_of_a_send_are_those_of_encode() {
        let echo = |tos| [&[0x45, tos, 0, 24], [7; 20].as_slice()].concat();
        // macOS sends no UDP datagram longer than 9,216 octets by default.
        let long = if cfg!(target_os = "macos") {
            9_000
        } else {
            40_000
        };
        let packets = [
            Packet::g_pdu(1, vec![1; long]),
            Packet::g_pdu(2, echo(0)),
            Packet::uplink(3, 9, echo(2)),
            Packet::downlink(4, 5, vec![0; 1400]),
            Packet::uplink(5, 9, vec![]),
            Packet::echo_request(6),
        ];
        for local in ["127.0.0.1:0", "[::1]:0"] {
            let bind = || DatagramSocket::bind(local.parse().unwrap());
            let (socket, peer) = (bind().await.unwrap(), bind().await.unwrap());
            let to = peer.local_addr().unwrap();
            let mut buffer = vec![0; 65_535];
            for _ in 0..2 {
                for packet in &packets {
                    socket.send(packet, to).await.unwrap();
                    let (size, _, ecn) = peer.receive_ecn(&mut buffer).await.unwrap();
                    assert_eq!(buffer[..size], packet.encode().unwrap());
                    let marked = cfg!(target_os = "linux") && packet.teid == 3;
                    assert_eq!(ecn, if marked { 2 } else { 0 });
                }
            }
        }
        assert!(BUFFER.take().capacity() <= KEPT);
    }

    // The runtime of this socket has ended, so nothing can wake it.
    #[test]
    fn a_receive_ends_on_an_error_of_the_socket() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let bound = runtime().block_on(DatagramSocket::bind("127.0.0.1:0".parse().unwrap()));
        let socket = bound.unwrap();
        // On its own thread, so that a receive that never ends fails the test.
        let (ended, end) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = [0; 64];
            let received =
                runtime().block_on(socket.receive(&mut buffer, false, |_| true, |_| false));
            let _ = ended.send(received.map(|_| ()));
        });
        let received = end.recv_timeout(std::time::Duration::from_secs(10));
        let error = received.expect("the receive ends").unwrap_err();
        assert!(!path::transient(&error), "{error}");
    }

    #[tokio::test]
    async fn dropped_observations_do_not_construct_owned_packets() {
        let socket = DatagramSocket::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (tx, rx) = mpsc::channel(1);
        socket.observe(&tx, || 1);
        let mut built = false;
        socket.observe(&tx, || {
            built = true;
            2
        });
        assert!(!built);
        drop(rx);
        socket.observe(&tx, || {
            built = true;
            3
        });
        assert!(!built);
        let stats = socket.stats();
        assert_eq!(stats.queue_full_drops, 1);
        assert_eq!(stats.receiver_closed_drops, 1);
    }
}
