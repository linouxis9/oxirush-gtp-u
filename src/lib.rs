//! GTP-U, the protocol that carries user traffic in 5G and 4G networks (3GPP
//! TS 29.281).
//!
//! The crate has a codec, a Tokio endpoint for the tunnels of a base station,
//! and a UPF to test against. On Linux it adds TUN devices and an eBPF fast
//! path.
//!
//! It has no control plane: you set up each tunnel with a method call.
//!
//! ```rust
//! use oxirush_gtp_u::{OwnedPacket, Packet};
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // An uplink G-PDU of QoS flow 9, as a gNB sends it to a UPF
//!     let uplink = Packet::uplink(0x1234_5678, 9, b"an IP packet");
//!     let datagram = uplink.encode()?;
//!     assert_eq!(
//!         datagram[..16],
//!         [
//!             0x34, 0xff, 0x00, 0x14, 0x12, 0x34, 0x56, 0x78, // the header, TEID 0x12345678
//!             0x00, 0x00, 0x00, 0x85, // sequence number, N-PDU number, next: the container
//!             0x01, 0x10, 0x09, 0x00, // PDU Session Container: uplink, QFI 9
//!         ],
//!     );
//!
//!     // A decoded message borrows the datagram
//!     let decoded = Packet::decode(&datagram)?;
//!     assert_eq!((decoded.teid, decoded.qfi()), (0x1234_5678, Some(9)));
//!     assert_eq!(decoded.payload, b"an IP packet");
//!
//!     // Write only the header, in front of a packet that is already in a buffer
//!     const ROOM: usize = 16;
//!     let mut buffer = [0; 2048];
//!     buffer[ROOM..ROOM + 12].copy_from_slice(b"an IP packet");
//!     let tunnel = Packet::uplink(0x1234_5678, 9, &[]);
//!     let header = tunnel.encode_header(12, &mut buffer[..ROOM])?;
//!     assert_eq!(buffer[ROOM - header..ROOM + 12], datagram);
//!
//!     // Copy a message to keep it, or to send it to another thread
//!     let kept: OwnedPacket = decoded.into_owned();
//!     std::thread::spawn(move || assert_eq!(kept.qfi(), Some(9))).join().unwrap();
//!     Ok(())
//! }
//! ```
//!
//! # Where to start
//!
//! The [README](https://github.com/linouxis9/oxirush-gtp-u#readme) has a
//! program for most of these tasks.
//!
//! | Task | Items |
//! |------|-------|
//! | Encode and decode messages | [`Packet`], [`PduSessionContainer`] |
//! | Keep a message after its buffer is reused | [`Packet::into_owned`], [`OwnedPacket`], [`Octets`] |
//! | Read and write extension headers | [`ExtensionHeader`], [`ExtensionHeaders`] |
//! | Open tunnels and send packets | [`Endpoint`], [`RemoteTunnel`] |
//! | Test without a real UPF | [`upf_sim::UpfSimulator`], [`upf_sim::Session`] |
//! | Watch the path to a peer | [`Endpoint::echo`], [`Endpoint::supervise`], [`PathEvent`] |
//! | Capture received datagrams | [`Endpoint::tap`], [`tap::TappedDatagram`] |
//! | Pick the QoS flow or bearer of a packet | [`filter::FilterList`], [`filter::PacketFilter`] |
//! | Build UDP and ICMP packets | [`ip::udp`], [`icmp::echo_request`], [`icmp::Icmpv6`] |
//! | Connect a tunnel to a TUN device | [`Endpoint::attach_tun`], [`tun::TunConfig`] |
//! | Carry the packets of a TUN in the kernel | [`ebpf::FastPath`] |
//! | Handle ping replies and router messages of a TUN yourself | [`data_path::DataPath`] |
//!
// These links need every feature on Linux, as docs.rs has.
#![cfg_attr(
    not(all(target_os = "linux", feature = "ebpf", feature = "tree")),
    allow(rustdoc::broken_intra_doc_links)
)]
//! # Features
//!
//! | Feature | Adds | Needs |
//! |---------|------|-------|
//! | none | The codec, [`ip`], [`icmp`] and [`filter`] | Nothing, on any system |
//! | `tree` | Messages as JSON trees ([`tree`](mod@tree)) | oxirush-utils |
//! | `endpoint` (default) | [`Endpoint`], [`upf_sim`] and [`tap`] | A Tokio runtime |
//! | `tun` | [`tun`], [`data_path`] and [`shortcut`] | Linux, `CAP_NET_ADMIN` |
//! | `ebpf` | [`ebpf`] | Linux 6.6, `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_ADMIN` |
//!
//! Only `endpoint` is on by default. `ebpf` turns on `tun`, and `tun` turns on
//! `endpoint`. On other systems, `tun` and `ebpf` compile and add nothing. `ebpf`
//! also adds nothing on 32-bit x86 and on big-endian machines.
//!
//! # Terms
//!
//! | Term | Meaning |
//! |------|---------|
//! | UE | User Equipment: a phone or another device |
//! | gNB, eNB | The base station of 5G, and of 4G |
//! | UPF | User Plane Function: the 5G core node that carries user traffic |
//! | N3, S1-U | The interface between a gNB and a UPF, and between an eNB and the 4G core |
//! | N6 | The interface between a UPF and the network that the UEs reach |
//! | Uplink, downlink | From the UE to the network, and from the network to the UE |
//! | Tunnel | The path of one PDU session (5G) or one bearer (4G) between two nodes |
//! | TEID | Tunnel Endpoint Identifier: the number that names a tunnel at its receiver |
//! | G-PDU | The GTP-U message that carries one user packet |
//! | QFI | QoS Flow Identifier: the QoS flow of a packet in a 5G tunnel, 0 to 63 |
//! | TUN, TAP | A Linux network interface that a program reads and writes: IP packets for a TUN, Ethernet frames for a TAP |
//!
//! # The OxiRush family
//!
//! - [oxirush-utils](https://docs.rs/oxirush-utils): 3GPP identities and JSON trees.
//! - [oxirush-aper](https://docs.rs/oxirush-aper): the aligned PER codec of NGAP and S1AP.
//! - [oxirush-nas](https://docs.rs/oxirush-nas): the NAS messages of 5G and 4G.
//! - [oxirush-security](https://docs.rs/oxirush-security): NAS security, AKA and key derivation.
//! - [oxirush-ngap](https://docs.rs/oxirush-ngap): NGAP, between a gNB and an AMF.
//! - [oxirush-s1ap](https://docs.rs/oxirush-s1ap): S1AP, between an eNB and an MME.
//! - [oxirush-gtp-u](https://docs.rs/oxirush-gtp-u): GTP-U tunnels and a test UPF.
//! - [oxirush-pfcp](https://docs.rs/oxirush-pfcp): PFCP, between an SMF and a UPF.
//! - [oxirush-sctp](https://docs.rs/oxirush-sctp): SCTP sockets for NGAP and S1AP.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(unsafe_code)]
#![warn(missing_docs)]

mod error;
mod ethernet;
mod extension;
pub mod filter;
mod ie;
pub mod ip;
mod octets;
mod packet;
mod types;

#[cfg(all(target_os = "linux", feature = "tun"))]
#[allow(unsafe_code)]
pub mod data_path;
#[cfg(feature = "endpoint")]
mod datagram;
pub mod icmp;
#[cfg(all(target_os = "linux", feature = "tun"))]
pub mod shortcut;
// The `ebpf` feature on Linux, on a little-endian architecture of aya: see
// build.rs.
#[cfg(fast_path)]
#[cfg_attr(docsrs, doc(cfg(all(target_os = "linux", feature = "ebpf"))))]
#[allow(unsafe_code)]
pub mod ebpf;
#[cfg(feature = "endpoint")]
mod endpoint;
#[cfg(all(target_os = "linux", feature = "tun"))]
#[allow(unsafe_code)]
mod netlink;
#[cfg(feature = "endpoint")]
mod path;
#[cfg(feature = "endpoint")]
mod stats;
#[cfg(feature = "endpoint")]
pub mod tap;
#[cfg(all(target_os = "linux", feature = "tun"))]
#[allow(unsafe_code)]
pub mod tun;
#[cfg(feature = "endpoint")]
pub mod upf_sim;

#[cfg(feature = "endpoint")]
pub use endpoint::{
    Endpoint, LocalTunnel, PathEvent, PathState, PathTimers, Payload, ReceivedPacket, RemoteTunnel,
};
pub use error::{Error, Part};
pub use extension::{
    DownlinkPduSessionInformation, ExtensionHeader, ExtensionHeaders, ExtensionHeadersIter,
    OwnedExtensionHeader, OwnedExtensionHeaders, OwnedPduSessionContainer, OwnedUnknownNewIes,
    OwnedUplinkPduSessionInformation, PduSessionContainer, UnknownNewIes,
    UplinkPduSessionInformation, UplinkTimeStamps,
};
pub use ie::InformationElement;
pub use octets::{Octets, OwnedOctets};
pub use packet::{OwnedPacket, Packet};
#[cfg(feature = "endpoint")]
pub use stats::ReceiveStats;
pub use types::{Cause, ExtensionHeaderType, InformationElementType, MessageType};

/// JSON trees of messages, re-exported from oxirush-utils.
///
/// [`Packet`] and [`icmp::Icmpv6`] implement [`tree::Tree`]. The members of an
/// object keep the order in which they were written.
#[cfg(feature = "tree")]
#[cfg_attr(docsrs, doc(cfg(feature = "tree")))]
pub use oxirush_utils::tree;

/// The UDP port of GTP-U.
pub const PORT: u16 = 2152;

// Entry points for `cargo fuzz`, which builds the crate with `--cfg fuzzing`.
#[cfg(all(fuzzing, feature = "endpoint"))]
#[doc(hidden)]
pub mod fuzzing {
    use std::net::SocketAddr;

    use crate::{OwnedPacket, Packet};

    // The endpoint's reply with its destination, and whether the packet ends there.
    pub fn answer(
        packet: &Packet<'_>,
        from: SocketAddr,
    ) -> (Option<(OwnedPacket, SocketAddr)>, bool) {
        crate::path::reply(packet, from)
    }

    // The reply to an Echo Request whose length field is wrong.
    pub fn length_error_response(bytes: &[u8]) -> Option<OwnedPacket> {
        crate::path::length_error_response(bytes)
    }

    // The echo service's reply to an IPv4 packet.
    pub fn echo_reply(request: &[u8]) -> Option<Vec<u8>> {
        crate::icmp::reply_to(request)
    }

    // The test UPF's answer to an ARP request or a Neighbor Solicitation. `None` for
    // any other frame, `Some(None)` for a request that it ignores.
    pub fn neighbors(frame: &[u8]) -> Option<Option<Vec<u8>>> {
        crate::upf_sim::neighbors(frame)
    }

    // The echo service's reply to an Ethernet frame.
    pub fn echo_frame(frame: &[u8]) -> Option<Vec<u8>> {
        crate::upf_sim::echo_frame(frame)
    }
}

/// The maximum number of extension headers in a message.
///
/// Encoding or decoding a message with more returns
/// [`Error::TooManyExtensionHeaders`]. A valid message of TS 29.281 V19.2.0 has at
/// most eight.
pub const MAX_EXTENSION_HEADERS: usize = 16;

// Runs the examples of the README as doctests.
#[cfg(all(doctest, fast_path, feature = "tree"))]
#[doc = include_str!("../README.md")]
struct _Readme;

// Runs `test` on a thread, and exits the process if it takes more than 10 s. A panic
// would not stop a thread that loops forever.
#[cfg(test)]
fn bounded(test: impl FnOnce() + Send + 'static) {
    use std::io::Write;
    let name = std::thread::current().name().unwrap_or("a test").to_owned();
    let (done, finished) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        test();
        let _ = done.send(());
    });
    let bound = std::time::Duration::from_secs(10);
    if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = finished.recv_timeout(bound) {
        let _ = writeln!(std::io::stderr(), "{name} still runs after {bound:?}");
        std::process::exit(101);
    }
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}
