//! UDP mechanics shared by the RAN endpoint and the simulator.

use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::mpsc::{Sender, error::TrySendError};
use tracing::debug;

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
pub(crate) use batch::DATAGRAMS;
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) use ecn::{CE, congested, of as ecn_of};

/// A datagram that a socket received and that its role takes.
pub(crate) struct Received<'a> {
    pub(crate) packet: Packet<&'a [u8]>,
    pub(crate) from: SocketAddr,
    /// A G-PDU marked Congestion Experienced around an IP packet that is not
    /// ECN-capable, which the role drops once it has found its tunnel
    /// (RFC 6040 §4.2).
    pub(crate) congested_not_ect: bool,
}

/// Have `socket` give the outer ECN field of each datagram, and a large
/// receive buffer.
#[cfg(target_os = "linux")]
pub(crate) fn receive_options(socket: &impl std::os::fd::AsRawFd, ipv6: bool) -> io::Result<()> {
    ecn::receive_ecn(socket, ipv6)?;
    let size = batch::receive_buffer(socket)?;
    debug!("GTP-U socket: a receive buffer of {size} octets");
    Ok(())
}

/// The socket and protocol processing, without a role's registry or task owner.
/// Receive tasks may retain this value without retaining their own join handle.
pub(crate) struct DatagramSocket {
    socket: UdpSocket,
    ipv6: bool,
    counters: Counters,
    replies: Replies,
}

/// The replies that a peer can cause without a tunnel (Error Indication,
/// Supported Extension Headers Notification, Echo Response) that a socket
/// sends in a second, after a burst of as many: GTP-U has no authentication,
/// and whoever reaches the socket can send what causes them, from any
/// address.
pub(crate) const REPLIES_PER_SECOND: u32 = 1000;

/// The replies of a socket, as a bucket of tokens that refills by one each
/// millisecond, and the port that its Error Indications and Notifications
/// go to.
struct Replies {
    bucket: Mutex<(u32, Instant)>,
    port: AtomicU16,
}

impl Replies {
    fn new() -> Self {
        Self {
            bucket: Mutex::new((REPLIES_PER_SECOND, Instant::now())),
            port: AtomicU16::new(PORT),
        }
    }

    /// Whether a reply goes out now, which then takes a token.
    fn take(&self) -> bool {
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

impl DatagramSocket {
    pub(crate) async fn bind(address: SocketAddr) -> io::Result<Self> {
        Self::bind_with(address, false).await
    }

    /// Bind as [`bind`](Self::bind) does, with `shared` a socket that the
    /// threads of a [`DataPath`](crate::data_path::DataPath) can join
    /// (`SO_REUSEPORT`), where the `tun` feature has one.
    pub(crate) async fn bind_with(address: SocketAddr, shared: bool) -> io::Result<Self> {
        if address.ip().to_canonical().is_unspecified() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "GTP-U requires a specific bind address",
            ));
        }
        #[cfg(all(target_os = "linux", feature = "tun"))]
        let socket = match shared {
            true => {
                let socket = reuse::bind_shared(address)?;
                socket.set_nonblocking(true)?;
                UdpSocket::from_std(socket)?
            }
            false => UdpSocket::bind(address).await?,
        };
        #[cfg(not(all(target_os = "linux", feature = "tun")))]
        let socket = {
            let _ = shared;
            UdpSocket::bind(address).await?
        };
        let ipv6 = socket.local_addr()?.is_ipv6();
        #[cfg(target_os = "linux")]
        receive_options(&socket, ipv6)?;
        Ok(Self {
            socket,
            ipv6,
            counters: Counters::default(),
            replies: Replies::new(),
        })
    }

    pub(crate) fn counters(&self) -> &Counters {
        &self.counters
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) fn stats(&self) -> ReceiveStats {
        self.counters.snapshot()
    }

    /// Receive one datagram. Malformed and path-management messages are handled
    /// here and return `None`; the role handles the remaining message types.
    /// The payload borrows the caller's buffer until it is forwarded or observed.
    ///
    /// The inner packet of a G-PDU that the network marked Congestion
    /// Experienced takes the mark where it is ECN-capable, as RFC 6040 §4.2
    /// has a tunnel endpoint do.
    pub(crate) async fn receive<'a>(
        &self,
        buffer: &'a mut [u8],
    ) -> io::Result<Option<Received<'a>>> {
        let (size, from, outer) = loop {
            match self.receive_ecn(buffer).await {
                Ok(received) => break received,
                Err(error) if path::transient(&error) => continue,
                Err(error) => return Err(error),
            }
        };
        Ok(self.take(&mut buffer[..size], from, outer).await)
    }

    /// Read into `batch` the datagrams that wait, at least one; each then
    /// goes through [`take`](Self::take).
    pub(crate) async fn read(&self, batch: &mut Batch) -> io::Result<()> {
        loop {
            match batch.read(&self.socket).await {
                Ok(_) => return Ok(()),
                Err(error) if path::transient(&error) => continue,
                Err(error) => return Err(error),
            }
        }
    }

    /// Take `datagram`, from `from` with outer ECN field `outer`: as
    /// [`receive`](Self::receive) does after its read.
    pub(crate) async fn take<'a>(
        &self,
        datagram: &'a mut [u8],
        from: SocketAddr,
        outer: u8,
    ) -> Option<Received<'a>> {
        self.counters
            .received_datagrams
            .fetch_add(1, Ordering::Relaxed);
        let congested_not_ect = outer == ecn::CE && ecn::congested(datagram);
        let datagram: &'a [u8] = datagram;
        let packet = match Packet::decode_borrowed(datagram) {
            Ok(packet) => packet,
            Err(error) => {
                self.counters
                    .malformed_datagrams
                    .fetch_add(1, Ordering::Relaxed);
                debug!("GTP-U dropped a malformed message from {from}: {error}");
                path::answer_length_error(self, datagram, from).await;
                return None;
            }
        };
        if path::answer(self, &packet, from).await {
            self.counters.path_messages.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(Received {
            packet,
            from: path::canonical(from),
            congested_not_ect,
        })
    }

    /// A datagram into `buffer`: its length, its source and its outer ECN
    /// field.
    async fn receive_ecn(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr, u8)> {
        #[cfg(target_os = "linux")]
        return ecn::receive(&self.socket, buffer).await;
        #[cfg(not(target_os = "linux"))]
        return (self.socket.recv_from(buffer).await).map(|(size, from)| (size, from, 0));
    }

    /// Encode `packet` and send it to `to`. A G-PDU's outer ECN field is
    /// its inner packet's, as RFC 6040 §4.1 has a tunnel endpoint copy it.
    pub(crate) async fn send<P: AsRef<[u8]>>(
        &self,
        packet: &Packet<P>,
        to: SocketAddr,
    ) -> io::Result<()> {
        let bytes = packet
            .encode()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let to = self.destination(to);
        let ecn = match packet.message_type {
            MessageType::G_PDU => ecn::of(packet.payload.as_ref()),
            _ => 0,
        };
        #[cfg(target_os = "linux")]
        if ecn != 0 {
            return ecn::send(&self.socket, &bytes, to, ecn).await;
        }
        self.socket.send_to(&bytes, to).await?;
        Ok(())
    }

    /// Send `octets` to `to` as they are.
    pub(crate) async fn send_octets(&self, octets: &[u8], to: SocketAddr) -> io::Result<()> {
        self.socket.send_to(octets, self.destination(to)).await?;
        Ok(())
    }

    /// Count a G-PDU that the role drops for RFC 6040 §4.2
    /// ([`Received::congested_not_ect`]).
    pub(crate) fn congested_not_ect(&self) {
        (self.counters.ce_on_not_ect).fetch_add(1, Ordering::Relaxed);
    }

    /// The port that the socket's Error Indications and Supported Extension
    /// Headers Notifications go to.
    pub(crate) fn indication_port(&self) -> u16 {
        self.replies.port.load(Ordering::Relaxed)
    }

    pub(crate) fn set_indication_port(&self, port: u16) {
        self.replies.port.store(port, Ordering::Relaxed);
    }

    pub(crate) fn destination(&self, address: SocketAddr) -> SocketAddr {
        path::destination(self.ipv6, address)
    }

    /// A G-PDU on `teid` from `from`, which has no tunnel here: count it,
    /// and answer it with an Error Indication within the limit of replies.
    pub(crate) async fn unknown_teid(&self, teid: u32, from: SocketAddr) {
        self.counters
            .unknown_teid_g_pdus
            .fetch_add(1, Ordering::Relaxed);
        let port = self.indication_port();
        if let Some((indication, to)) =
            path::error_indication(&self.socket, teid, self.destination(from), port)
        {
            self.send_reply(&indication, to).await;
        }
    }

    /// Send a reply that a peer causes without a tunnel, unless it is past
    /// the socket's [`REPLIES_PER_SECOND`], where it is counted.
    pub(crate) async fn send_reply(&self, packet: &Packet, to: SocketAddr) {
        if self.replies.take() {
            path::send(&self.socket, packet, to).await;
        } else {
            self.counters
                .suppressed_replies
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Reserve first so a dropped observation does not copy its borrowed payload.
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
        let replies = Replies::new();
        let start = lock(&replies.bucket).1;
        let at = |ms| start + Duration::from_millis(ms);
        // The burst, and nothing more within the millisecond.
        assert_eq!((0..1500).filter(|_| replies.take_at(start)).count(), 1000);
        assert!(!replies.take_at(at(0)));
        // A token each millisecond, and the part of one that is not a
        // whole millisecond is kept.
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
        let Received { packet, from, .. } = socket.receive(&mut buffer).await.unwrap().unwrap();
        assert_eq!(packet.payload, b"payload");
        assert_eq!(packet.payload.as_ptr(), payload_start);
        assert_eq!(from, peer.local_addr().unwrap());
    }

    /// An error of the socket ends the receive: here that of a socket whose
    /// runtime has ended, and which nothing can wake.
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
        // A receive that would not end must not hold up the test
        let (ended, end) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = [0; 64];
            let received = runtime().block_on(socket.receive(&mut buffer));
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
