//! The tap of a socket: each datagram that it receives, as it received it,
//! with the tunnel that it names, what the socket did with it and the reply
//! that it drew.
//!
//! [`Endpoint::tap`](crate::Endpoint::tap) and
//! [`UpfSimulator::tap`](crate::upf_sim::UpfSimulator::tap) open one. A tap
//! has every datagram that is no G-PDU, the G-PDUs of the tunnels that were
//! asked for one by one, and the G-PDUs that the socket delivered to no
//! tunnel and answered. What the tap has is not given to the receiver of
//! `bind`: one datagram goes to one receiver.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::mpsc;

use crate::datagram::{Bucket, Whole};
use crate::path::lock;
use crate::{Error, Packet};

/// The datagrams that a tap holds before it drops more.
const PLACES: usize = 1024;

/// The places that a G-PDU leaves free: user data never takes the place of
/// a signalling message.
const KEPT: usize = 256;

/// A datagram that a socket received, with what the socket did with it.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TappedDatagram<T> {
    /// The datagram as the socket received it.
    pub octets: Vec<u8>,
    /// Where it came from, IPv4 rather than IPv4-mapped.
    pub from: SocketAddr,
    /// The tunnel that it names, as the socket had it when the datagram
    /// came, whatever became of the datagram.
    pub tunnel: Option<T>,
    /// What the socket did with it.
    pub disposition: Disposition,
    /// The reply that it drew; `None` where none was due.
    pub reply: Option<Reply>,
}

impl<T> TappedDatagram<T> {
    /// The message, decoded when asked for, or the codec's error.
    pub fn packet(&self) -> Result<Packet<&[u8]>, Error> {
        Packet::decode_borrowed(&self.octets)
    }
}

impl<T: fmt::Debug> fmt::Debug for TappedDatagram<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TappedDatagram")
            .field("octets", &crate::types::Octets(&self.octets))
            .field("from", &self.from)
            .field("tunnel", &self.tunnel)
            .field("disposition", &self.disposition)
            .field("reply", &self.reply)
            .finish()
    }
}

/// What a socket did with a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Disposition {
    /// The message of its tunnel. The T-PDU of a G-PDU went where the
    /// tunnel carries it.
    Tunnel,
    /// Path management, which the socket does itself: an Echo Request, an
    /// Echo Response to a request of the socket, a Supported Extension
    /// Headers Notification.
    Path,
    /// Discarded, for this reason.
    Discarded(Reason),
}

/// Why a socket discarded a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// The octets do not decode as a GTP-U message.
    Undecodable,
    /// No tunnel has the TEID of the message.
    NoTunnel,
    /// The Error Indication names the far end of no tunnel.
    NamesNoTunnel,
    /// The Echo Response answers no request of the socket.
    NoRequest,
    /// The message is of a type that the socket does not take.
    UnknownType,
    /// The message has an extension header that the socket must comprehend
    /// and does not (TS 29.281 §5.2.1).
    ExtensionHeader,
    /// The information elements of the message are not in the ascending
    /// order of their types (TS 29.281 §9.1, TS 29.060 §11.1.10).
    IesOutOfOrder,
    /// The message lacks an information element that it must have: a
    /// Supported Extension Headers Notification without its list.
    MissingIe,
    /// The TUN of the tunnel refused the T-PDU.
    TunWrite,
    /// The G-PDU was marked Congestion Experienced around an IP packet that
    /// is not ECN-capable, which a tunnel endpoint drops (RFC 6040 §4.2).
    NotEcnCapable,
    /// The T-PDU is of an IP version that the test peer's session does not
    /// have.
    OtherFamily,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Undecodable => "a datagram that does not decode",
            Self::NoTunnel => "a TEID of no tunnel",
            Self::NamesNoTunnel => "an Error Indication that names no tunnel",
            Self::NoRequest => "an Echo Response to no request",
            Self::UnknownType => "a message of a type that the socket does not take",
            Self::ExtensionHeader => "an unsupported comprehension-required extension header",
            Self::IesOutOfOrder => "information elements out of the order of their types",
            Self::MissingIe => "a missing information element",
            Self::TunWrite => "a T-PDU that the TUN refused",
            Self::NotEcnCapable => "Congestion Experienced around a packet that is not ECN-capable",
            Self::OtherFamily => "a T-PDU of an IP version that its session does not have",
        })
    }
}

/// The reply that a datagram drew.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reply {
    /// Sent: its octets, and where it went, IPv4 rather than IPv4-mapped.
    Sent {
        /// The reply as it was sent.
        octets: Vec<u8>,
        /// Where it went.
        to: SocketAddr,
    },
    /// Due, and past the socket's limit of replies.
    Suppressed,
    /// Due, and the socket refused the send.
    Failed,
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sent { octets, to } => f
                .debug_struct("Sent")
                .field("octets", &crate::types::Octets(octets))
                .field("to", to)
                .finish(),
            Self::Suppressed => f.write_str("Suppressed"),
            Self::Failed => f.write_str("Failed"),
        }
    }
}

/// The datagrams that a tap dropped, by class, since the socket was bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TapStats {
    /// G-PDUs of the tunnels that were asked for, which found the tap full
    /// or with only the places of the other datagrams free.
    pub tunnel_g_pdu_drops: u64,
    /// G-PDUs that the socket delivered to no tunnel and answered, which
    /// found the tap so.
    pub undelivered_g_pdu_drops: u64,
    /// The other datagrams, which found the tap full.
    pub other_drops: u64,
    /// G-PDUs that the socket delivered to no tunnel and did not answer,
    /// past the limit of replies, or on TEID 0 past 1,000 a second after a
    /// burst of 1,000: the tap does not have them.
    pub undelivered_g_pdus_left_out: u64,
}

/// What a datagram is to a tap: the class of its place and of its drops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// A G-PDU of a tunnel that was asked for.
    TunnelGPdu,
    /// A G-PDU that the socket delivered to no tunnel.
    UndeliveredGPdu,
    /// Any other datagram.
    Other,
}

/// The tap of a socket, open or not.
pub(crate) struct Tap<T> {
    /// Whether a tap is open: what a datagram reads where none is.
    open: AtomicBool,
    sender: Mutex<Option<mpsc::Sender<TappedDatagram<T>>>>,
    tunnel_g_pdu_drops: AtomicU64,
    undelivered_g_pdu_drops: AtomicU64,
    other_drops: AtomicU64,
    left_out: AtomicU64,
    /// The undelivered G-PDUs that draw no answer, those of TEID 0, which
    /// the tap has at the rate of the replies.
    unanswered: Bucket,
}

impl<T> Tap<T> {
    pub(crate) fn new() -> Self {
        Self {
            open: AtomicBool::new(false),
            sender: Mutex::new(None),
            tunnel_g_pdu_drops: AtomicU64::new(0),
            undelivered_g_pdu_drops: AtomicU64::new(0),
            other_drops: AtomicU64::new(0),
            left_out: AtomicU64::new(0),
            unanswered: Bucket::new(),
        }
    }

    /// Open a tap, which ends the one that was open.
    pub(crate) fn open(&self) -> mpsc::Receiver<TappedDatagram<T>> {
        let (sender, receiver) = mpsc::channel(PLACES);
        let mut open = lock(&self.sender);
        *open = Some(sender);
        self.open.store(true, Ordering::Relaxed);
        receiver
    }

    /// Whether a tap is open: one atomic read where none is. A tap whose
    /// receiver was dropped ends here, so the datagram goes as on a socket
    /// without one.
    pub(crate) fn is_open(&self) -> bool {
        if !self.open.load(Ordering::Relaxed) {
            return false;
        }
        let mut sender = lock(&self.sender);
        if sender.as_ref().is_some_and(|sender| !sender.is_closed()) {
            return true;
        }
        *sender = None;
        self.open.store(false, Ordering::Relaxed);
        false
    }

    /// Give the tap the datagram that `build` makes, of `class`; false
    /// where it found no place, which is counted in its class.
    pub(crate) fn give(&self, class: Class, build: impl FnOnce() -> TappedDatagram<T>) -> bool {
        let Some(sender) = lock(&self.sender).clone() else {
            return false;
        };
        let room = match class {
            Class::Other => 1,
            Class::TunnelGPdu | Class::UndeliveredGPdu => KEPT + 1,
        };
        if sender.capacity() >= room
            && let Ok(permit) = sender.try_reserve()
        {
            permit.send(build());
            return true;
        }
        let drops = match class {
            Class::TunnelGPdu => &self.tunnel_g_pdu_drops,
            Class::UndeliveredGPdu => &self.undelivered_g_pdu_drops,
            Class::Other => &self.other_drops,
        };
        drops.fetch_add(1, Ordering::Relaxed);
        false
    }

    /// Give the tap a G-PDU that the socket delivered to no tunnel, with
    /// the reply that it drew: where it was answered, or on TEID 0, which
    /// draws no answer, within the rate of the replies. The others are
    /// counted.
    pub(crate) fn give_undelivered(
        &self,
        reply: &Option<Reply>,
        build: impl FnOnce() -> TappedDatagram<T>,
    ) {
        let kept = match reply {
            Some(Reply::Sent { .. }) => true,
            Some(Reply::Suppressed | Reply::Failed) => false,
            None => self.unanswered.take(),
        };
        if kept {
            self.give(Class::UndeliveredGPdu, build);
        } else {
            self.left_out.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Give the tap a datagram that the socket delivered to no tunnel: a
    /// G-PDU as [`give_undelivered`](Self::give_undelivered) does, any
    /// other datagram.
    pub(crate) fn give_whole(
        &self,
        g_pdu: bool,
        whole: &Whole,
        tunnel: Option<T>,
        disposition: Disposition,
        reply: Option<Reply>,
    ) {
        match g_pdu {
            true => {
                let kept = reply.clone();
                self.give_undelivered(&kept, || whole.tapped(tunnel, disposition, reply));
            }
            false => {
                self.give(Class::Other, || whole.tapped(tunnel, disposition, reply));
            }
        }
    }

    pub(crate) fn stats(&self) -> TapStats {
        TapStats {
            tunnel_g_pdu_drops: self.tunnel_g_pdu_drops.load(Ordering::Relaxed),
            undelivered_g_pdu_drops: self.undelivered_g_pdu_drops.load(Ordering::Relaxed),
            other_drops: self.other_drops.load(Ordering::Relaxed),
            undelivered_g_pdus_left_out: self.left_out.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn datagram(octets: &[u8]) -> TappedDatagram<u32> {
        TappedDatagram {
            octets: octets.to_vec(),
            from: "192.0.2.1:2152".parse().unwrap(),
            tunnel: None,
            disposition: Disposition::Path,
            reply: None,
        }
    }

    /// A G-PDU never takes one of the last 256 places, and each drop is
    /// counted in its class.
    #[tokio::test]
    async fn a_g_pdu_leaves_the_last_places_to_the_other_datagrams() {
        let tap = Tap::new();
        assert!(!tap.is_open());
        let mut receiver = tap.open();
        assert!(tap.is_open());
        let given = (0..PLACES)
            .filter(|_| tap.give(Class::TunnelGPdu, || datagram(&[1])))
            .count();
        assert_eq!(given, PLACES - KEPT);
        assert!(!tap.give(Class::UndeliveredGPdu, || datagram(&[2])));
        let given = (0..PLACES)
            .filter(|_| tap.give(Class::Other, || datagram(&[3])))
            .count();
        assert_eq!(given, KEPT);
        let stats = tap.stats();
        assert_eq!(
            (
                stats.tunnel_g_pdu_drops,
                stats.undelivered_g_pdu_drops,
                stats.other_drops
            ),
            ((PLACES - (PLACES - KEPT)) as u64, 1, (PLACES - KEPT) as u64)
        );
        // A place taken off the queue is a place for a datagram of any class
        // but a G-PDU, until more than 256 are free.
        receiver.recv().await.unwrap();
        assert!(!tap.give(Class::TunnelGPdu, || datagram(&[4])));
        assert!(tap.give(Class::Other, || datagram(&[5])));
    }

    /// A second tap ends the first, and a tap whose receiver was dropped is
    /// closed at the next datagram.
    #[tokio::test]
    async fn a_second_tap_ends_the_first() {
        let tap = Tap::new();
        let mut first = tap.open();
        let mut second = tap.open();
        assert!(first.recv().await.is_none());
        assert!(tap.give(Class::Other, || datagram(&[1])));
        assert_eq!(second.recv().await.unwrap().octets, [1]);
        drop(second);
        assert!(!tap.is_open());
        assert!(!tap.is_open());
        let mut third = tap.open();
        assert!(tap.is_open());
        assert!(tap.give(Class::Other, || datagram(&[2])));
        assert_eq!(third.recv().await.unwrap().octets, [2]);
    }

    /// An undelivered G-PDU is in the tap when it was answered, or within
    /// the rate of the replies when it draws none, and is counted otherwise.
    #[tokio::test]
    async fn an_undelivered_g_pdu_is_in_the_tap_when_it_was_answered() {
        let tap = Tap::new();
        let _receiver = tap.open();
        let sent = Some(Reply::Sent {
            octets: vec![0x32],
            to: "192.0.2.1:2152".parse().unwrap(),
        });
        tap.give_undelivered(&sent, || datagram(&[1]));
        tap.give_undelivered(&Some(Reply::Suppressed), || datagram(&[2]));
        tap.give_undelivered(&Some(Reply::Failed), || datagram(&[3]));
        assert_eq!(tap.stats().undelivered_g_pdus_left_out, 2);
        // The burst, then no more than the rate
        for _ in 0..crate::datagram::REPLIES_PER_SECOND {
            tap.give_undelivered(&None, || datagram(&[4]));
        }
        assert_eq!(tap.stats().undelivered_g_pdus_left_out, 2);
        let more = (0..100_000)
            .position(|_| {
                tap.give_undelivered(&None, || datagram(&[4]));
                tap.stats().undelivered_g_pdus_left_out == 3
            })
            .expect("a G-PDU of TEID 0 left out past the rate");
        assert!(more < 1000, "{more} G-PDUs of TEID 0 more in the tap");
    }
}
