//! UDP mechanics shared by the RAN endpoint and the simulator.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::mpsc::{Sender, error::TrySendError};
use tracing::debug;

use crate::path::{self, lock};
use crate::stats::Counters;
use crate::tap::{Disposition, Reason, Reply, TappedDatagram};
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
pub(crate) use ecn::{CE, decapsulate, of as ecn_of};

/// A datagram that a socket received, and what the socket did with it.
pub(crate) struct Taken<'a> {
    pub(crate) whole: Whole<'a>,
    pub(crate) outcome: Outcome<'a>,
}

/// A datagram that a socket received, whole.
pub(crate) struct Whole<'a> {
    /// The datagram, whose inner packet took the outer ECN field as RFC
    /// 6040 §4.2 has it: Congestion Experienced, and ECT(1) over ECT(0).
    pub(crate) datagram: &'a [u8],
    /// The datagram as it was received, where its outer ECN field may have
    /// changed it and a tap is open.
    pub(crate) received: Option<Vec<u8>>,
    /// Where it came from, IPv4 rather than IPv4-mapped.
    pub(crate) from: SocketAddr,
}

impl Whole<'_> {
    /// The datagram as it was received.
    pub(crate) fn octets(&self) -> Vec<u8> {
        (self.received.clone()).unwrap_or_else(|| self.datagram.to_vec())
    }

    /// The datagram for a tap.
    pub(crate) fn tapped<T>(
        &self,
        tunnel: Option<T>,
        disposition: Disposition,
        reply: Option<Reply>,
    ) -> TappedDatagram<T> {
        TappedDatagram {
            octets: self.octets(),
            from: self.from,
            tunnel,
            disposition,
            reply,
        }
    }
}

/// What the socket did with a datagram.
pub(crate) enum Outcome<'a> {
    /// Nothing: its role takes the message.
    Role {
        packet: Packet<'a>,
        /// A G-PDU marked Congestion Experienced around an IP packet that
        /// is not ECN-capable, which the role drops once it has found its
        /// tunnel (RFC 6040 §4.2).
        congested_not_ect: bool,
    },
    /// All: it answered or discarded the datagram, which is a message
    /// where it decodes.
    Socket {
        packet: Option<Packet<'a>>,
        disposition: Disposition,
        reply: Option<Reply>,
    },
}

/// Have `socket` give the outer ECN field of each datagram, and a large
/// receive buffer.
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
                "the GTP-U sockets have receive buffers of {} octets, not {}, which a burst of \
                 G-PDUs may overflow: allow more by CAP_NET_ADMIN or net.core.rmem_max",
                size / 2,
                batch::RECEIVE_BUFFER
            );
        });
    }
    Ok(())
}

/// The socket and protocol processing, without a role's registry or task owner.
/// Receive tasks may retain this value without retaining their own join handle.
pub(crate) struct DatagramSocket {
    socket: UdpSocket,
    ipv6: bool,
    counters: Arc<Counters>,
    replies: Replies,
}

/// The replies that a peer can cause without a tunnel (Error Indication,
/// Supported Extension Headers Notification, Echo Response) that a socket
/// sends in a second, after a burst of as many: GTP-U has no authentication,
/// and whoever reaches the socket can send what causes them, from any
/// address.
pub(crate) const REPLIES_PER_SECOND: u32 = 1000;

/// The replies of a socket, and the port that its Error Indications and
/// Notifications go to.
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

/// [`REPLIES_PER_SECOND`] as a bucket of tokens that refills by one each
/// millisecond.
pub(crate) struct Bucket {
    bucket: Mutex<(u32, Instant)>,
}

impl Bucket {
    pub(crate) fn new() -> Self {
        Self {
            bucket: Mutex::new((REPLIES_PER_SECOND, Instant::now())),
        }
    }

    /// Whether one more goes now, which then takes a token.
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
        let socket = UdpSocket::bind(address).await?;
        let ipv6 = socket.local_addr()?.is_ipv6();
        #[cfg(target_os = "linux")]
        receive_options(&socket, ipv6)?;
        Ok(Self {
            socket,
            ipv6,
            counters: Arc::default(),
            replies: Replies::new(),
        })
    }

    /// Let the threads of a [`DataPath`](crate::data_path::DataPath) join
    /// the socket (`SO_REUSEPORT`), or no longer for `false`: a socket of
    /// its address that has it joins once bound.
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

    /// Receive one datagram. Malformed and path-management messages are handled
    /// here and return `None`; the role handles the remaining message types.
    /// The payload borrows the caller's buffer until it is forwarded or observed.
    ///
    /// The inner packet of a G-PDU that the network marked Congestion
    /// Experienced takes the mark where it is ECN-capable, and an ECT(0)
    /// packet of a G-PDU of ECT(1) becomes ECT(1), as RFC 6040 §4.2 has a
    /// tunnel endpoint do.
    pub(crate) async fn receive<'a>(
        &self,
        buffer: &'a mut [u8],
        tapping: bool,
        ip: impl Fn(u32) -> bool,
    ) -> io::Result<Taken<'a>> {
        let (size, from, outer) = loop {
            match self.receive_ecn(buffer).await {
                Ok(received) => break received,
                Err(error) if path::transient(&error) => continue,
                Err(error) => return Err(error),
            }
        };
        Ok((self.take(&mut buffer[..size], from, outer, tapping, ip)).await)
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
    /// [`receive`](Self::receive) does after its read. Where `tapping`, the
    /// datagram as it was received is kept for the tap. `ip` says whether
    /// the tunnel of a local TEID carries IP packets, which alone have an
    /// ECN field: it is asked of a G-PDU marked Congestion Experienced or
    /// ECT(1) alone.
    pub(crate) async fn take<'a>(
        &self,
        datagram: &'a mut [u8],
        from: SocketAddr,
        outer: u8,
        tapping: bool,
        ip: impl Fn(u32) -> bool,
    ) -> Taken<'a> {
        self.counters
            .received_datagrams
            .fetch_add(1, Ordering::Relaxed);
        // The fields under which the endpoint changes an inner packet.
        let changes = outer == ecn::CE || outer == ecn::ECT_1;
        let received = (tapping && changes).then(|| datagram.to_vec());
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
        if let Some((disposition, reply)) = path::answer(self, &packet, from).await {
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
    pub(crate) async fn send(&self, packet: &Packet<'_>, to: SocketAddr) -> io::Result<()> {
        self.send_in_tunnel(packet, to, true).await
    }

    /// Send `packet` to `to` as [`send`](Self::send) does, of a tunnel that
    /// carries IP packets where `ip`: a G-PDU of another payload has no ECN
    /// field to copy, and is Not-ECT.
    pub(crate) async fn send_in_tunnel(
        &self,
        packet: &Packet<'_>,
        to: SocketAddr,
        ip: bool,
    ) -> io::Result<()> {
        let bytes = packet
            .encode()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let ecn = match packet.message_type {
            MessageType::G_PDU if ip => ecn::of(&packet.payload),
            _ => 0,
        };
        self.send_marked(&bytes, ecn, to).await
    }

    /// Send `datagram` to `to` with outer ECN field `ecn`.
    pub(crate) async fn send_marked(
        &self,
        datagram: &[u8],
        ecn: u8,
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

    /// Send `octets` to `to` as they are.
    pub(crate) async fn send_octets(&self, octets: &[u8], to: SocketAddr) -> io::Result<()> {
        self.socket.send_to(octets, self.destination(to)).await?;
        Ok(())
    }

    /// Count a G-PDU that the role drops for RFC 6040 §4.2
    /// ([`Outcome::Role`]).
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
    /// The reply, where one was due.
    pub(crate) async fn unknown_teid(&self, teid: u32, from: SocketAddr) -> Option<Reply> {
        self.counters
            .unknown_teid_g_pdus
            .fetch_add(1, Ordering::Relaxed);
        let port = self.indication_port();
        let (indication, to) =
            path::error_indication(&self.socket, teid, self.destination(from), port)?;
        Some(self.send_reply(&indication, to).await)
    }

    /// Send a reply that a peer causes without a tunnel, unless it is past
    /// the socket's [`REPLIES_PER_SECOND`], where it is counted.
    pub(crate) async fn send_reply(&self, packet: &Packet<'_>, to: SocketAddr) -> Reply {
        if self.replies.bucket.take() {
            return path::send(&self.socket, packet, to).await;
        }
        self.counters
            .suppressed_replies
            .fetch_add(1, Ordering::Relaxed);
        Reply::Suppressed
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
        let replies = Bucket::new();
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
        let taken = socket.receive(&mut buffer, false, |_| true).await.unwrap();
        let Outcome::Role { packet, .. } = taken.outcome else {
            panic!("a G-PDU for the role");
        };
        let from = taken.whole.from;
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
            let received = runtime().block_on(socket.receive(&mut buffer, false, |_| true));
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
