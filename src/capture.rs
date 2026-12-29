//! Captures the datagrams that a socket receives.
//!
//! [`Endpoint::capture`](crate::Endpoint::capture) and
//! [`UpfSimulator::capture`](crate::upf_sim::UpfSimulator::capture) open a
//! capture. Each [`CapturedDatagram`] holds the octets, the tunnel, what the
//! socket did with the datagram, and the reply.
//!
//! A capture gets these datagrams:
//!
//! - Every datagram except G-PDUs, also if it does not decode.
//! - The G-PDUs of the tunnels that you add with `capture_tunnel`.
//! - The G-PDUs that the socket refuses, for example those of unknown tunnels:
//!   at most 1,000 per second.
//!
//! A captured datagram no longer goes to the receiver of `bind`.
//!
//! A capture is a queue of 1,024 datagrams, and drops new ones when it is full.
//! The last 256 places are not for G-PDUs, so user traffic cannot push out the
//! other messages. [`CaptureStats`] counts the drops.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::mpsc;

use crate::datagram::{Bucket, Whole};
use crate::path::lock;
use crate::{Error, Packet};

const PLACES: usize = 1024;

// Places that G-PDUs cannot take.
const KEPT: usize = 256;

/// A received datagram, and what the socket did with it.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapturedDatagram<T> {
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

impl<T> CapturedDatagram<T> {
    /// Decodes the message.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Packet::decode`].
    pub fn packet(&self) -> Result<Packet<'_>, Error> {
        Packet::decode(&self.octets)
    }
}

impl<T: fmt::Debug> fmt::Debug for CapturedDatagram<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedDatagram")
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
    /// The datagram belongs to a tunnel. If the tunnel has a TUN, the packet of
    /// a G-PDU went there.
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
    /// A notification has no extension header list or an Echo Response has no Recovery.
    MissingIe,
    /// The G-PDU did not match the test UPF session's uplink QFI or IP source.
    UplinkFilter,
    /// A relay could not send the message, for example while suspended.
    RelaySend,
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
            Self::Undecodable => "invalid GTP-U message",
            Self::NoTunnel => "unknown TEID",
            Self::NamesNoTunnel => "Error Indication for an unknown tunnel",
            Self::NoRequest => "Echo Response without a request",
            Self::UnknownType => "unknown message type",
            Self::ExtensionHeader => "unsupported extension header",
            Self::IesOutOfOrder => "information elements out of order",
            Self::MissingIe => "missing information element",
            Self::UplinkFilter => "uplink QFI or IP source outside the session filter",
            Self::RelaySend => "cannot relay the message",
            Self::TunWrite => "cannot write the packet to the TUN",
            Self::NotEcnCapable => "Congestion Experienced on a packet that does not support ECN",
            Self::OtherFamily => "IP version that the session does not carry",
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

/// Counters of the datagrams that a capture dropped, since the socket was
/// bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CaptureStats {
    /// G-PDUs of captured tunnels that were dropped because the capture was
    /// full.
    pub tunnel_g_pdu_drops: u64,
    /// Refused G-PDUs that were dropped because the capture was full.
    pub refused_g_pdu_drops: u64,
    /// Other messages that were dropped because the capture was full.
    pub other_drops: u64,
    /// Refused G-PDUs that the capture left out: more than 1,000 per second, or
    /// their reply could not be sent.
    pub refused_g_pdus_left_out: u64,
}

// Decides which places a datagram can take and which counter counts its drop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    TunnelGPdu,
    RefusedGPdu,
    Other,
}

pub(crate) struct Capture<T> {
    // Checked for each datagram, so that a closed capture costs one atomic
    // read.
    open: AtomicBool,
    sender: Mutex<Option<mpsc::Sender<CapturedDatagram<T>>>>,
    tunnel_g_pdu_drops: AtomicU64,
    refused_g_pdu_drops: AtomicU64,
    other_drops: AtomicU64,
    left_out: AtomicU64,
    // Limits the G-PDUs of TEID 0, which get no reply, to the rate of the
    // replies.
    unanswered: Bucket,
}

impl<T> Capture<T> {
    pub(crate) fn new() -> Self {
        Self {
            open: AtomicBool::new(false),
            sender: Mutex::new(None),
            tunnel_g_pdu_drops: AtomicU64::new(0),
            refused_g_pdu_drops: AtomicU64::new(0),
            other_drops: AtomicU64::new(0),
            left_out: AtomicU64::new(0),
            unanswered: Bucket::new(),
        }
    }

    // Ends the capture that was open.
    pub(crate) fn open(&self) -> mpsc::Receiver<CapturedDatagram<T>> {
        let (sender, receiver) = mpsc::channel(PLACES);
        let mut open = lock(&self.sender);
        *open = Some(sender);
        self.open.store(true, Ordering::Relaxed);
        receiver
    }

    // Also ends a capture whose receiver was dropped.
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
    pub(crate) fn give(&self, class: Class, build: impl FnOnce() -> CapturedDatagram<T>) -> bool {
        let Some(sender) = lock(&self.sender).clone() else {
            return false;
        };
        let room = match class {
            Class::Other => 1,
            Class::TunnelGPdu | Class::RefusedGPdu => KEPT + 1,
        };
        if sender.capacity() >= room
            && let Ok(permit) = sender.try_reserve()
        {
            permit.send(build());
            return true;
        }
        let drops = match class {
            Class::TunnelGPdu => &self.tunnel_g_pdu_drops,
            Class::RefusedGPdu => &self.refused_g_pdu_drops,
            Class::Other => &self.other_drops,
        };
        drops.fetch_add(1, Ordering::Relaxed);
        false
    }

    // Takes a G-PDU that was answered, or one of TEID 0 within the limit.
    // Counts the others.
    pub(crate) fn give_refused(
        &self,
        reply: &Option<Reply>,
        build: impl FnOnce() -> CapturedDatagram<T>,
    ) {
        let kept = match reply {
            Some(Reply::Sent { .. }) => true,
            Some(Reply::Suppressed | Reply::Failed) => false,
            None => self.unanswered.take(),
        };
        if kept {
            self.give(Class::RefusedGPdu, build);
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
                self.give_refused(&kept, || whole.captured(tunnel, disposition, reply));
            }
            false => {
                self.give(Class::Other, || whole.captured(tunnel, disposition, reply));
            }
        }
    }

    pub(crate) fn stats(&self) -> CaptureStats {
        CaptureStats {
            tunnel_g_pdu_drops: self.tunnel_g_pdu_drops.load(Ordering::Relaxed),
            refused_g_pdu_drops: self.refused_g_pdu_drops.load(Ordering::Relaxed),
            other_drops: self.other_drops.load(Ordering::Relaxed),
            refused_g_pdus_left_out: self.left_out.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn datagram(octets: &[u8]) -> CapturedDatagram<u32> {
        CapturedDatagram {
            octets: octets.to_vec(),
            from: "192.0.2.1:2152".parse().unwrap(),
            tunnel: None,
            disposition: Disposition::Path,
            reply: None,
        }
    }

    #[tokio::test]
    async fn a_g_pdu_leaves_the_last_places_to_the_other_datagrams() {
        let capture = Capture::new();
        assert!(!capture.is_open());
        let mut receiver = capture.open();
        assert!(capture.is_open());
        let given = (0..PLACES)
            .filter(|_| capture.give(Class::TunnelGPdu, || datagram(&[1])))
            .count();
        assert_eq!(given, PLACES - KEPT);
        assert!(!capture.give(Class::RefusedGPdu, || datagram(&[2])));
        let given = (0..PLACES)
            .filter(|_| capture.give(Class::Other, || datagram(&[3])))
            .count();
        assert_eq!(given, KEPT);
        let stats = capture.stats();
        assert_eq!(
            (
                stats.tunnel_g_pdu_drops,
                stats.refused_g_pdu_drops,
                stats.other_drops
            ),
            ((PLACES - (PLACES - KEPT)) as u64, 1, (PLACES - KEPT) as u64)
        );
        // Until more than 256 places are free.
        receiver.recv().await.unwrap();
        assert!(!capture.give(Class::TunnelGPdu, || datagram(&[4])));
        assert!(capture.give(Class::Other, || datagram(&[5])));
    }

    #[tokio::test]
    async fn a_second_capture_ends_the_first() {
        let capture = Capture::new();
        let mut first = capture.open();
        let mut second = capture.open();
        assert!(first.recv().await.is_none());
        assert!(capture.give(Class::Other, || datagram(&[1])));
        assert_eq!(second.recv().await.unwrap().octets, [1]);
        drop(second);
        assert!(!capture.is_open());
        assert!(!capture.is_open());
        let mut third = capture.open();
        assert!(capture.is_open());
        assert!(capture.give(Class::Other, || datagram(&[2])));
        assert_eq!(third.recv().await.unwrap().octets, [2]);
    }

    #[tokio::test]
    async fn a_refused_g_pdu_is_in_the_capture_when_it_was_answered() {
        let capture = Capture::new();
        let _receiver = capture.open();
        let sent = Some(Reply::Sent {
            octets: vec![0x32],
            to: "192.0.2.1:2152".parse().unwrap(),
        });
        capture.give_refused(&sent, || datagram(&[1]));
        capture.give_refused(&Some(Reply::Suppressed), || datagram(&[2]));
        capture.give_refused(&Some(Reply::Failed), || datagram(&[3]));
        assert_eq!(capture.stats().refused_g_pdus_left_out, 2);
        // The burst, then no more than the rate
        for _ in 0..crate::datagram::REPLIES_PER_SECOND {
            capture.give_refused(&None, || datagram(&[4]));
        }
        assert_eq!(capture.stats().refused_g_pdus_left_out, 2);
        let more = (0..100_000)
            .position(|_| {
                capture.give_refused(&None, || datagram(&[4]));
                capture.stats().refused_g_pdus_left_out == 3
            })
            .expect("a G-PDU of TEID 0 left out past the rate");
        assert!(more < 1000, "{more} G-PDUs of TEID 0 more in the capture");
    }
}
