//! A tap, which gives you the datagrams that a socket receives.
//!
//! [`Endpoint::tap`](crate::Endpoint::tap) and
//! [`UpfSimulator::tap`](crate::upf_sim::UpfSimulator::tap) open one. Each
//! [`TappedDatagram`] holds the octets, the tunnel, what the socket did with
//! the datagram, and the reply.
//!
//! A tap gets these datagrams:
//!
//! - Every datagram except G-PDUs, also if it does not decode.
//! - The G-PDUs of the tunnels that you add with `tap_tunnel`.
//! - The G-PDUs that the socket refuses, for example those of unknown tunnels:
//!   at most 1,000 per second.
//!
//! A tapped datagram no longer goes to the receiver of `bind`.
//!
//! A tap is a queue of 1,024 datagrams, and drops new ones when it is full. The
//! last 256 places are not for G-PDUs, so user traffic cannot push out the
//! other messages. [`TapStats`] counts the drops.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::mpsc;

use crate::datagram::{Bucket, Whole};
use crate::path::lock;
use crate::{Error, Packet};

const PLACES: usize = 1024;

/// Places that G-PDUs cannot take.
const KEPT: usize = 256;

/// A received datagram, and what the socket did with it.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TappedDatagram<T> {
    /// The octets as received.
    pub octets: Vec<u8>,
    /// The address of the sender.
    pub from: SocketAddr,
    /// The tunnel that the datagram names, if the socket has it.
    pub tunnel: Option<T>,
    /// What the socket did with the datagram.
    pub disposition: Disposition,
    /// The reply, or `None` if the datagram needs none.
    pub reply: Option<Reply>,
}

impl<T> TappedDatagram<T> {
    /// Decodes the message.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Packet::decode`].
    pub fn packet(&self) -> Result<Packet<'_>, Error> {
        Packet::decode(&self.octets)
    }
}

impl<T: fmt::Debug> fmt::Debug for TappedDatagram<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TappedDatagram")
            .field("octets", &crate::Octets::borrowed(&self.octets))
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
    /// The datagram belongs to a tunnel. The packet of a G-PDU went to its
    /// usual destination.
    Tunnel,
    /// The socket handled the message itself, for example an Echo Request.
    Path,
    /// The socket discarded the datagram.
    Discarded(Reason),
}

/// The reason why a socket discarded a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// The datagram is not a valid GTP-U message.
    Undecodable,
    /// No tunnel has this TEID.
    NoTunnel,
    /// The Error Indication matches no tunnel.
    NamesNoTunnel,
    /// The Echo Response matches no request.
    NoRequest,
    /// The message has an unknown type.
    UnknownType,
    /// The message has an unknown extension header that the receiver must
    /// understand (TS 29.281 §5.2.1).
    ExtensionHeader,
    /// The information elements are not in ascending order of type (TS 29.281
    /// §9.1).
    IesOutOfOrder,
    /// A Supported Extension Headers Notification has no list.
    MissingIe,
    /// Writing the packet to the TUN failed.
    TunWrite,
    /// The network marked the G-PDU Congestion Experienced, but its packet does
    /// not support ECN (RFC 6040 §4.2).
    NotEcnCapable,
    /// The session does not carry this IP version.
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

/// The reply to a datagram.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reply {
    /// The reply was sent.
    Sent {
        /// The octets of the reply.
        octets: Vec<u8>,
        /// The address that the reply was sent to.
        to: SocketAddr,
    },
    /// The reply was not sent because of the limit of 1,000 per second.
    Suppressed,
    /// Sending the reply failed.
    Failed,
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sent { octets, to } => f
                .debug_struct("Sent")
                .field("octets", &crate::Octets::borrowed(octets))
                .field("to", to)
                .finish(),
            Self::Suppressed => f.write_str("Suppressed"),
            Self::Failed => f.write_str("Failed"),
        }
    }
}

/// Counters of the datagrams that a tap dropped, since the socket was bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TapStats {
    /// G-PDUs of tapped tunnels that were dropped because the tap was full.
    pub tunnel_g_pdu_drops: u64,
    /// Refused G-PDUs that were dropped because the tap was full.
    pub undelivered_g_pdu_drops: u64,
    /// Other messages that were dropped because the tap was full.
    pub other_drops: u64,
    /// Refused G-PDUs that the tap left out because of the limit of 1,000 per
    /// second.
    pub undelivered_g_pdus_left_out: u64,
}

// Decides which places a datagram can take and which counter counts its drop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    TunnelGPdu,
    UndeliveredGPdu,
    Other,
}

pub(crate) struct Tap<T> {
    // Checked for each datagram, so that a closed tap costs one atomic read.
    open: AtomicBool,
    sender: Mutex<Option<mpsc::Sender<TappedDatagram<T>>>>,
    tunnel_g_pdu_drops: AtomicU64,
    undelivered_g_pdu_drops: AtomicU64,
    other_drops: AtomicU64,
    left_out: AtomicU64,
    // Limits the G-PDUs of TEID 0, which get no reply, to the rate of the
    // replies.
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

    // Ends the tap that was open.
    pub(crate) fn open(&self) -> mpsc::Receiver<TappedDatagram<T>> {
        let (sender, receiver) = mpsc::channel(PLACES);
        let mut open = lock(&self.sender);
        *open = Some(sender);
        self.open.store(true, Ordering::Relaxed);
        receiver
    }

    // Also ends a tap whose receiver was dropped.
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

    // Returns `false` and counts the datagram if there is no place for it.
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

    // Takes a G-PDU that was answered, or one of TEID 0 within the limit.
    // Counts the others.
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

    // Takes any datagram of no tunnel.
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
        // Until more than 256 places are free.
        receiver.recv().await.unwrap();
        assert!(!tap.give(Class::TunnelGPdu, || datagram(&[4])));
        assert!(tap.give(Class::Other, || datagram(&[5])));
    }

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
