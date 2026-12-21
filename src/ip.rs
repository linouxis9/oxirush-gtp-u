//! Inner IPv4 packets, to exercise a tunnel without a TUN: UDP datagrams,
//! the header of any other protocol, and the Internet checksum. They are
//! IPv4 only; the codec and the endpoint carry any payload, IPv6 included.
//! [`icmp`](crate::icmp) has the ICMP Echo messages, and the ICMPv6 messages
//! of a ping and of Neighbor Discovery in IPv6 packets. [`Reassembly`]
//! makes whole the datagrams that come in fragments, IPv4 and IPv6, for
//! what reads a whole datagram, as [`icmp::parse_echo`](crate::icmp::parse_echo)
//! does.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::error::truncated;
use crate::{Error, Part};

mod reassembly;
pub use reassembly::{Reassembly, fragment_protocol};

const HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
const UDP: u8 = 17;

/// What a helper expected of a packet that is something else
/// ([`Error::UnexpectedPacket`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Expected {
    /// IP version 4.
    Ipv4,
    /// A packet that is no fragment.
    Unfragmented,
    /// Protocol 17, UDP.
    Udp,
    /// Protocol 1, ICMP.
    Icmp,
    /// An ICMP Echo Request or Echo Reply, of code 0, or the ICMPv6 one.
    Echo,
    /// IP version 6.
    Ipv6,
    /// Next Header 58, ICMPv6, right after the IPv6 header.
    Icmpv6,
    /// A Neighbor Discovery message whose Hop Limit is 255, so that it
    /// cannot come from beyond the link (RFC 4861 §6.1, §7.1).
    HopLimit255,
    /// A Router Advertisement from a link-local address (RFC 4861 §6.1.2).
    LinkLocalSource,
    /// A Neighbor Discovery message from no multicast address, which no
    /// packet comes from (RFC 4291 §2.7).
    UnicastSource,
    /// A Neighbor Solicitation or Advertisement whose Target Address is no
    /// multicast address (RFC 4861 §7.1).
    UnicastTarget,
    /// A Neighbor Advertisement to a multicast address whose Solicited flag
    /// is clear (RFC 4861 §7.1.2).
    UnsolicitedToMulticast,
    /// A Router or Neighbor Solicitation from the unspecified address
    /// without a Source Link-Layer Address option, and a Neighbor
    /// Solicitation from it to a solicited-node multicast address (RFC 4861
    /// §6.1.1, §7.1.1).
    UnspecifiedSource,
}

impl fmt::Display for Expected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Expected::Ipv4 => "not IPv4",
            Expected::Unfragmented => "fragmented",
            Expected::Udp => "not UDP",
            Expected::Icmp => "not ICMP",
            Expected::Echo => "not an ICMP Echo",
            Expected::Ipv6 => "not IPv6",
            Expected::Icmpv6 => "not ICMPv6",
            Expected::HopLimit255 => "a Neighbor Discovery message with a Hop Limit other than 255",
            Expected::LinkLocalSource => {
                "a Router Advertisement from an address that is not link-local"
            }
            Expected::UnicastSource => "a Neighbor Discovery message from a multicast address",
            Expected::UnicastTarget => "a multicast Target Address",
            Expected::UnsolicitedToMulticast => {
                "a solicited Neighbor Advertisement to a multicast address"
            }
            Expected::UnspecifiedSource => {
                "a solicitation from the unspecified address with a Source Link-Layer Address \
                 option, or not to a solicited-node address"
            }
        })
    }
}

/// Build an IPv4 UDP packet from `source` to `destination`.
///
/// ```
/// use oxirush_gtp_u::ip;
///
/// // A packet of a UE, and what a receiver reads of it
/// let (ue, server) = ("10.45.0.2:4000".parse().unwrap(), "192.0.2.1:7".parse().unwrap());
/// let packet = ip::udp(ue, server, b"hello")?;
/// assert_eq!(packet.len(), 20 + 8 + 5);
/// assert_eq!(ip::parse_udp(&packet)?, (ue, server, b"hello".as_slice()));
/// # Ok::<(), oxirush_gtp_u::Error>(())
/// ```
pub fn udp(
    source: SocketAddrV4,
    destination: SocketAddrV4,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let total_length = total_length(HEADER_LEN + UDP_HEADER_LEN + payload.len())?;
    let mut bytes = header(*source.ip(), *destination.ip(), UDP, total_length);
    let udp_length = total_length - HEADER_LEN as u16;
    bytes.extend_from_slice(&source.port().to_be_bytes());
    bytes.extend_from_slice(&destination.port().to_be_bytes());
    bytes.extend_from_slice(&udp_length.to_be_bytes());
    bytes.extend_from_slice(&[0, 0]); // checksum, set below
    bytes.extend_from_slice(payload);
    let checksum = match udp_checksum(*source.ip(), *destination.ip(), &bytes[HEADER_LEN..]) {
        0 => 0xffff, // 0 means "no checksum"
        checksum => checksum,
    };
    bytes[HEADER_LEN + 6..HEADER_LEN + 8].copy_from_slice(&checksum.to_be_bytes());
    Ok(bytes)
}

/// Parse an IPv4 UDP packet into its source, destination and payload. The
/// IPv4 header checksum, and the UDP checksum when not 0, must be valid.
///
/// ```
/// use oxirush_gtp_u::ip;
///
/// let (ue, server) = ("10.45.0.2:4000".parse().unwrap(), "192.0.2.1:7".parse().unwrap());
/// let mut packet = ip::udp(ue, server, b"hello")?;
/// assert_eq!(ip::parse_udp(&packet)?.2, b"hello");
///
/// // An octet changed in transit fails the UDP checksum
/// packet[30] ^= 1;
/// assert!(ip::parse_udp(&packet).is_err());
/// # Ok::<(), oxirush_gtp_u::Error>(())
/// ```
pub fn parse_udp(bytes: &[u8]) -> Result<(SocketAddrV4, SocketAddrV4, &[u8]), Error> {
    let packet = parse(bytes)?;
    if packet.protocol != UDP {
        return Err(Error::UnexpectedPacket(Expected::Udp));
    }
    let udp = packet.payload;
    let Some(udp_header) = udp.first_chunk::<UDP_HEADER_LEN>() else {
        return Err(truncated(Part::UdpHeader, UDP_HEADER_LEN, udp));
    };
    let udp_length = usize::from(u16::from_be_bytes([udp_header[4], udp_header[5]]));
    if udp_length < UDP_HEADER_LEN {
        return Err(Error::InvalidLength {
            what: Part::UdpDatagram,
            length: udp_length,
            expected: UDP_HEADER_LEN,
        });
    }
    if udp_length > udp.len() {
        return Err(truncated(Part::UdpDatagram, udp_length, udp));
    }
    let udp = &udp[..udp_length];
    if udp_header[6..8] != [0, 0] && udp_checksum(packet.source, packet.destination, udp) != 0 {
        // The checksum of the datagram without the one that it carries.
        let pseudo_header = pseudo_header(packet.source, packet.destination, udp.len());
        let computed = checksum(&[&pseudo_header, &udp[..6], &udp[8..]]);
        return Err(Error::InvalidChecksum {
            what: Part::UdpDatagram,
            received: u16::from_be_bytes([udp_header[6], udp_header[7]]),
            computed: if computed == 0 { 0xffff } else { computed },
        });
    }
    Ok((
        SocketAddrV4::new(
            packet.source,
            u16::from_be_bytes([udp_header[0], udp_header[1]]),
        ),
        SocketAddrV4::new(
            packet.destination,
            u16::from_be_bytes([udp_header[2], udp_header[3]]),
        ),
        &udp[UDP_HEADER_LEN..],
    ))
}

/// The fields of an IPv4 packet the helpers use.
pub(crate) struct Ipv4Packet<'a> {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub protocol: u8,
    /// The payload, without link padding after the total length.
    pub payload: &'a [u8],
}

/// Parse an unfragmented IPv4 packet with a valid header checksum.
pub(crate) fn parse(bytes: &[u8]) -> Result<Ipv4Packet<'_>, Error> {
    let Some(header) = bytes.first_chunk::<HEADER_LEN>() else {
        return Err(truncated(Part::Ipv4Header, HEADER_LEN, bytes));
    };
    if header[0] >> 4 != 4 {
        return Err(Error::UnexpectedPacket(Expected::Ipv4));
    }
    let header_len = usize::from(header[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header_len < HEADER_LEN {
        return Err(Error::InvalidLength {
            what: Part::Ipv4Header,
            length: header_len,
            expected: HEADER_LEN,
        });
    }
    if total < header_len {
        return Err(Error::InvalidLength {
            what: Part::Ipv4Packet,
            length: total,
            expected: header_len,
        });
    }
    if total > bytes.len() {
        return Err(truncated(Part::Ipv4Packet, total, bytes));
    }
    // More Fragments, or a fragment offset.
    if header[6] & 0x3f != 0 || header[7] != 0 {
        return Err(Error::UnexpectedPacket(Expected::Unfragmented));
    }
    if checksum(&[&bytes[..header_len]]) != 0 {
        return Err(Error::InvalidChecksum {
            what: Part::Ipv4Header,
            received: u16::from_be_bytes([header[10], header[11]]),
            computed: checksum(&[&bytes[..10], &bytes[12..header_len]]),
        });
    }
    Ok(Ipv4Packet {
        source: Ipv4Addr::from([header[12], header[13], header[14], header[15]]),
        destination: Ipv4Addr::from([header[16], header[17], header[18], header[19]]),
        protocol: header[9],
        payload: &bytes[header_len..total],
    })
}

/// An IPv4 header of 20 octets for a packet of `total_length` octets of
/// `protocol`: no options, a Type of Service and an Identification of zero,
/// Don't Fragment set, a TTL of 64, and its checksum. The payload goes after
/// it, in the room that the vector has for the whole packet.
///
/// ```
/// use oxirush_gtp_u::ip;
///
/// // The header of an SCTP packet of 120 octets, protocol 132
/// let (source, destination) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
/// let header = ip::header(source, destination, 132, 120);
/// assert_eq!(header[..10], [0x45, 0, 0, 120, 0, 0, 0x40, 0, 64, 132]);
/// assert_eq!(ip::checksum(&[&header]), 0);
/// ```
pub fn header(source: Ipv4Addr, destination: Ipv4Addr, protocol: u8, total_length: u16) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(usize::from(total_length));
    bytes.extend_from_slice(&[0x45, 0]);
    bytes.extend_from_slice(&total_length.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]);
    bytes.extend_from_slice(&source.octets());
    bytes.extend_from_slice(&destination.octets());
    let checksum = checksum(&[&bytes]);
    bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
    bytes
}

/// The Total Length of an IPv4 packet of `total` octets.
pub(crate) fn total_length(total: usize) -> Result<u16, Error> {
    u16::try_from(total).map_err(|_| Error::OutOfRange {
        what: Part::Ipv4Packet,
        value: total as u64,
        max: u64::from(u16::MAX),
    })
}

/// The pseudo header that the checksum of a UDP datagram of `length` octets
/// covers before it.
fn pseudo_header(source: Ipv4Addr, destination: Ipv4Addr, length: usize) -> [u8; 12] {
    let mut header = [0; 12];
    header[..4].copy_from_slice(&source.octets());
    header[4..8].copy_from_slice(&destination.octets());
    header[9] = UDP;
    // The segment length fits: the IPv4 total length is 16 bits.
    header[10..].copy_from_slice(&(length as u16).to_be_bytes());
    header
}

fn udp_checksum(source: Ipv4Addr, destination: Ipv4Addr, udp: &[u8]) -> u16 {
    checksum(&[&pseudo_header(source, destination, udp.len()), udp])
}

/// The Internet checksum (RFC 1071) of the concatenated `parts`, the last
/// octet of an odd length padded with a zero: 0 over octets that carry their
/// checksum. Only the last part may have an odd length.
///
/// ```
/// use oxirush_gtp_u::ip;
///
/// // RFC 1071 §3, in one part and in two
/// let octets = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
/// assert_eq!(ip::checksum(&[&octets]), 0x220d);
/// assert_eq!(ip::checksum(&[&octets[..2], &octets[2..]]), 0x220d);
/// ```
pub fn checksum(parts: &[&[u8]]) -> u16 {
    !(parts.iter()).fold(0, |total, part| {
        fold(u32::from(total) + u32::from(sum(part)))
    })
}

/// The ones' complement sum of `octets` as 16-bit words, the last octet of
/// an odd length padded with a zero: 0 where every octet is 0.
pub(crate) fn sum(octets: &[u8]) -> u16 {
    // The sum does not depend on the size of the words nor on their byte
    // order, but for the order of its own two octets (RFC 1071 §2): words
    // of 64 bits, whose carries go to the upper half of a total.
    let (words, rest) = octets.as_chunks::<8>();
    let mut total: u128 = 0;
    for word in words {
        total += u128::from(u64::from_ne_bytes(*word));
    }
    let (words, rest) = rest.as_chunks::<2>();
    for word in words {
        total += u128::from(u16::from_ne_bytes(*word));
    }
    if let [last] = rest {
        total += u128::from(u16::from_ne_bytes([*last, 0]));
    }
    // Each half added to the other with its carry, down to 16 bits.
    let (sum, carry) = (total as u64).overflowing_add((total >> 64) as u64);
    let sum = sum + u64::from(carry);
    let (sum, carry) = (sum as u32).overflowing_add((sum >> 32) as u32);
    u16::from_be(fold(sum + u32::from(carry)))
}

/// `sum` with its upper half added to the lower one, until it has 16 bits.
pub(crate) fn fold(sum: u32) -> u16 {
    let sum = (sum & 0xffff) + (sum >> 16);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_round_trip_with_checksums() {
        crate::bounded(|| {
            let source = SocketAddrV4::new(Ipv4Addr::new(10, 60, 0, 2), 1234);
            let destination = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40900);
            let packet = udp(source, destination, b"odd").unwrap();
            assert_eq!(
                parse_udp(&packet).unwrap(),
                (source, destination, b"odd".as_slice())
            );
            // The error has the checksum of the packet and the one that its
            // octets give: that of a packet made with them.
            let mut corrupt = packet.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            let made = udp(source, destination, b"ode").unwrap();
            assert_eq!(corrupt[28..], made[28..]);
            let field = |packet: &[u8]| u16::from_be_bytes([packet[26], packet[27]]);
            assert_ne!(field(&packet), field(&made));
            assert_eq!(
                parse_udp(&corrupt),
                Err(Error::InvalidChecksum {
                    what: Part::UdpDatagram,
                    received: field(&packet),
                    computed: field(&made)
                })
            );
            let mut header = packet.clone();
            header[8] = 63; // the TTL of a packet that crossed a router
            let received = u16::from_be_bytes([packet[10], packet[11]]);
            // One less in an octet of weight 256 is 256 more in the complement
            // of the sum, whose carry comes back at its low end.
            let more = u32::from(received) + 0x100;
            assert_eq!(
                parse_udp(&header),
                Err(Error::InvalidChecksum {
                    what: Part::Ipv4Header,
                    received,
                    computed: (more & 0xffff) as u16 + (more >> 16) as u16
                })
            );
            // A zero UDP checksum means none.
            let mut unchecked = packet;
            unchecked[26..28].copy_from_slice(&[0, 0]);
            *unchecked.last_mut().unwrap() ^= 1;
            assert!(parse_udp(&unchecked).is_ok());
        });
    }

    /// RFC 768: the checksum of a UDP datagram covers the pseudo header, the source
    /// and destination addresses, a zero, the protocol 17 and the UDP length, then
    /// the datagram; the sum here was done by hand.
    #[test]
    fn the_udp_checksum_covers_the_pseudo_header() {
        crate::bounded(|| {
            let source = SocketAddrV4::new(Ipv4Addr::new(10, 60, 0, 2), 1234);
            let destination = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40900);
            let packet = udp(source, destination, b"odd").unwrap();
            assert_eq!(packet[26..28], [0xbb, 0x9d]);
            // A sum whose carry, folded once, carries again: 0xffff + 0xffff + 1
            assert_eq!(checksum(&[&[0xff, 0xff, 0xff, 0xff, 0x00, 0x01]]), 0xfffe);
        });
    }

    /// The sum of each length up to 9000 octets, from each place of a word
    /// of 64 bits, is that of its 16-bit words one after the other: also of
    /// octets that are all 0 or all 0xff, whose sums are 0 and 0xffff.
    #[test]
    fn the_sum_is_that_of_the_words_of_two_octets() {
        crate::bounded(|| {
            const LONGEST: usize = 9000;
            let mut room = vec![0; LONGEST + 16];
            let start = room.as_ptr().align_offset(8);
            let places = (0..8).map(|place| (place, None));
            for (place, all) in places.chain([(0, Some(0)), (3, Some(0xff))]) {
                let octets = &mut room[start + place..][..LONGEST];
                let mut state = 1 + place as u32;
                for octet in octets.iter_mut() {
                    // xorshift32
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    *octet = all.unwrap_or(state as u8);
                }
                let mut total = 0_u64;
                for length in 0..=LONGEST {
                    let odd = length % 2 == 1;
                    // The words before, and the last octet of an odd length.
                    let last = if odd {
                        u64::from(octets[length - 1]) << 8
                    } else {
                        0
                    };
                    if !odd && length > 0 {
                        total +=
                            u64::from(u16::from_be_bytes([octets[length - 2], octets[length - 1]]));
                    }
                    let folded = |mut sum: u64| {
                        while sum > 0xffff {
                            sum = (sum & 0xffff) + (sum >> 16);
                        }
                        sum as u16
                    };
                    let octets = &octets[..length];
                    assert_eq!(
                        sum(octets),
                        folded(total + last),
                        "{length} octets at {place}"
                    );
                    // After another part, and cut into two at an even place.
                    let cut = length / 4 * 2;
                    assert_eq!(
                        checksum(&[&[0xfe, 0xdc], &octets[..cut], &octets[cut..]]),
                        !folded(0xfedc + total + last),
                        "{length} octets at {place}, cut at {cut}"
                    );
                }
            }
        });
    }

    #[test]
    fn known_checksum() {
        crate::bounded(|| {
            // Two words of 64 bits whose carry carries again.
            let mut octets = [0xff; 24];
            octets[16..].copy_from_slice(&1_u64.to_ne_bytes());
            assert_eq!(sum(&octets), u16::from_be(1));
            // RFC 1071 §3 example.
            let bytes = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
            assert_eq!(checksum(&[&bytes]), 0x220d);
            assert_eq!(
                checksum(&[&bytes[..2], &bytes[2..7]]),
                checksum(&[&bytes[..7]])
            );
        });
    }

    #[test]
    fn rejects_malformed_ipv4() {
        crate::bounded(|| {
            let source = SocketAddrV4::new(Ipv4Addr::new(10, 60, 0, 2), 1);
            let packet = udp(source, source, b"x").unwrap();
            for length in 0..packet.len() {
                // The input ends in the header, or before the end that the
                // header says.
                let error = match length {
                    ..20 => Error::Truncated {
                        what: Part::Ipv4Header,
                        needed: 20,
                        available: length,
                    },
                    _ => Error::Truncated {
                        what: Part::Ipv4Packet,
                        needed: 29,
                        available: length,
                    },
                };
                assert_eq!(parse_udp(&packet[..length]), Err(error));
            }
            // A packet whose total length ends inside the UDP header, and one
            // whose UDP length says more than the packet has, or less than a
            // header.
            let shorter = |total: u16, udp: u16| {
                let mut bytes = packet.clone();
                bytes[2..4].copy_from_slice(&total.to_be_bytes());
                bytes[24..26].copy_from_slice(&udp.to_be_bytes());
                bytes[10..12].copy_from_slice(&[0, 0]);
                let sum = checksum(&[&bytes[..20]]);
                bytes[10..12].copy_from_slice(&sum.to_be_bytes());
                parse_udp(&bytes).unwrap_err()
            };
            assert_eq!(
                shorter(27, 9),
                Error::Truncated {
                    what: Part::UdpHeader,
                    needed: 8,
                    available: 7
                }
            );
            assert_eq!(
                shorter(29, 10),
                Error::Truncated {
                    what: Part::UdpDatagram,
                    needed: 10,
                    available: 9
                }
            );
            assert_eq!(
                shorter(29, 7),
                Error::InvalidLength {
                    what: Part::UdpDatagram,
                    length: 7,
                    expected: 8
                }
            );
            assert_eq!(
                shorter(19, 9),
                Error::InvalidLength {
                    what: Part::Ipv4Packet,
                    length: 19,
                    expected: 20
                }
            );
            // A packet of its header alone has no room for the UDP header
            assert_eq!(
                shorter(20, 9),
                Error::Truncated {
                    what: Part::UdpHeader,
                    needed: 8,
                    available: 0
                }
            );
            // A datagram of its header alone has an empty payload
            let empty = udp(source, source, b"").unwrap();
            assert_eq!(parse_udp(&empty), Ok((source, source, &b""[..])));
            let mut options = packet.clone();
            options[0] = 0x44;
            assert_eq!(
                parse_udp(&options),
                Err(Error::InvalidLength {
                    what: Part::Ipv4Header,
                    length: 16,
                    expected: 20
                })
            );
            let mut version = packet.clone();
            version[0] = 0x65;
            assert_eq!(
                parse_udp(&version),
                Err(Error::UnexpectedPacket(Expected::Ipv4))
            );
            let mut fragment = packet.clone();
            fragment[6] |= 0x20; // More Fragments
            assert_eq!(
                parse_udp(&fragment),
                Err(Error::UnexpectedPacket(Expected::Unfragmented))
            );
            let mut icmp = packet;
            icmp[9] = 1;
            icmp[10..12].fill(0);
            let sum = checksum(&[&icmp[..20]]);
            icmp[10..12].copy_from_slice(&sum.to_be_bytes());
            assert_eq!(
                parse_udp(&icmp),
                Err(Error::UnexpectedPacket(Expected::Udp))
            );
            // More than the Total Length holds.
            assert_eq!(
                udp(source, source, &[0; 65508]),
                Err(Error::OutOfRange {
                    what: Part::Ipv4Packet,
                    value: 65536,
                    max: 65535
                })
            );
            assert!(udp(source, source, &[0; 65507]).is_ok());
        });
    }
}
