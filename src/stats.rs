use std::sync::atomic::{AtomicU64, Ordering};

/// Receive counters of an endpoint or a test UPF.
///
/// Each counter is read on its own, so two of them can be from slightly
/// different times.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceiveStats {
    /// UDP datagrams received, valid or not. Those that a
    /// [`FastPath`](crate::ebpf::FastPath) or a TUN of
    /// [`DataPath::create_tun`](crate::data_path::DataPath::create_tun) carried do
    /// not count.
    pub received_datagrams: u64,
    /// Datagrams that did not decode.
    pub malformed_datagrams: u64,
    /// Messages dropped for an unknown extension header that this node
    /// must understand (TS 29.281 §5.2.1).
    pub extension_header_drops: u64,
    /// G-PDUs and End Markers that the test UPF tried to relay but could not
    /// send, including those that arrived during suspension.
    pub relay_drops: u64,
    /// G-PDUs that failed the test UPF session's uplink QFI or IP source filter.
    pub uplink_filter_drops: u64,
    /// Matching Echo Responses with missing Recovery or malformed information elements.
    pub invalid_echo_responses: u64,
    /// Messages that the socket handled itself, such as Echo Requests.
    pub path_messages: u64,
    /// Messages dropped because the application's receiver was full.
    pub queue_full_drops: u64,
    /// Messages dropped because the application's receiver was closed.
    pub receiver_closed_drops: u64,
    /// G-PDUs of an unknown tunnel. Each gets an Error Indication, within the
    /// limit of 1,000 replies per second, except on TEID 0.
    pub unknown_teid_g_pdus: u64,
    /// Error Indications that match no tunnel.
    pub unmatched_error_indications: u64,
    /// Messages that were ignored, such as an End Marker of an unknown tunnel
    /// or a message of an unknown type.
    pub ignored_messages: u64,
    /// Replies that were not sent because of the limit of 1,000 per second.
    pub suppressed_replies: u64,
    /// G-PDUs that the network marked Congestion Experienced, and that were
    /// dropped because their packet does not support ECN (RFC 6040 §4.2).
    pub ce_on_not_ect: u64,
    /// Downlink packets of an endpoint's TUNs, and packets of the test UPF, that
    /// were dropped because their session does not carry their IP version.
    pub other_family_drops: u64,
    /// Packets that a TUN or a TAP sent and that its
    /// [shortcut](crate::Endpoint::shortcut) discards.
    pub tun_uplink_discards: u64,
    /// Packets lost between a tunnel and its TUN: Linux refused the write
    /// into the TUN, or the socket had no room for the G-PDU.
    pub tun_drops: u64,
}

#[derive(Default)]
pub(crate) struct Counters {
    pub(crate) received_datagrams: AtomicU64,
    pub(crate) malformed_datagrams: AtomicU64,
    pub(crate) extension_header_drops: AtomicU64,
    pub(crate) relay_drops: AtomicU64,
    pub(crate) uplink_filter_drops: AtomicU64,
    pub(crate) invalid_echo_responses: AtomicU64,
    pub(crate) path_messages: AtomicU64,
    pub(crate) queue_full_drops: AtomicU64,
    pub(crate) receiver_closed_drops: AtomicU64,
    pub(crate) unknown_teid_g_pdus: AtomicU64,
    pub(crate) unmatched_error_indications: AtomicU64,
    pub(crate) ignored_messages: AtomicU64,
    pub(crate) suppressed_replies: AtomicU64,
    pub(crate) ce_on_not_ect: AtomicU64,
    pub(crate) other_family_drops: AtomicU64,
    pub(crate) tun_uplink_discards: AtomicU64,
    pub(crate) tun_drops: AtomicU64,
}

impl Counters {
    pub(crate) fn snapshot(&self) -> ReceiveStats {
        ReceiveStats {
            received_datagrams: self.received_datagrams.load(Ordering::Relaxed),
            malformed_datagrams: self.malformed_datagrams.load(Ordering::Relaxed),
            extension_header_drops: self.extension_header_drops.load(Ordering::Relaxed),
            relay_drops: self.relay_drops.load(Ordering::Relaxed),
            uplink_filter_drops: self.uplink_filter_drops.load(Ordering::Relaxed),
            invalid_echo_responses: self.invalid_echo_responses.load(Ordering::Relaxed),
            path_messages: self.path_messages.load(Ordering::Relaxed),
            queue_full_drops: self.queue_full_drops.load(Ordering::Relaxed),
            receiver_closed_drops: self.receiver_closed_drops.load(Ordering::Relaxed),
            unknown_teid_g_pdus: self.unknown_teid_g_pdus.load(Ordering::Relaxed),
            unmatched_error_indications: self.unmatched_error_indications.load(Ordering::Relaxed),
            ignored_messages: self.ignored_messages.load(Ordering::Relaxed),
            suppressed_replies: self.suppressed_replies.load(Ordering::Relaxed),
            ce_on_not_ect: self.ce_on_not_ect.load(Ordering::Relaxed),
            other_family_drops: self.other_family_drops.load(Ordering::Relaxed),
            tun_uplink_discards: self.tun_uplink_discards.load(Ordering::Relaxed),
            tun_drops: self.tun_drops.load(Ordering::Relaxed),
        }
    }
}
