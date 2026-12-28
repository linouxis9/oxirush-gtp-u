use std::borrow::Cow;
use std::time::{Duration, Instant};

use super::{HEADER_LEN, checksum};

const IPV6_HEADER_LEN: usize = 40;
const FRAGMENT_HEADER_LEN: usize = 8;
/// Next Header 44.
const FRAGMENT: u8 = 44;
/// Also the longest payload of an IPv6 packet.
const LONGEST: usize = 65_535;
/// The codepoints of ECN (RFC 3168 §5).
const NOT_ECT: u8 = 0b00;
const CE: u8 = 0b11;
/// The defaults of Linux: `ipfrag_time` and `ip6frag_time`.
const IPV4_LIFETIME: Duration = Duration::from_secs(30);
const IPV6_LIFETIME: Duration = Duration::from_secs(60);

/// Returns the protocol of the datagram that `packet` is a fragment of.
///
/// Returns `None` if `packet` is not a fragment that [`Reassembly`] can use.
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::{icmp, ip};
///
/// let localhost = std::net::Ipv4Addr::LOCALHOST.into();
/// let request = icmp::echo_request(localhost, localhost, 1, 1, b"ping")?;
/// assert_eq!(ip::fragment_protocol(&request), None);
///
/// // Set More Fragments, and correct the header checksum
/// let mut first = request.clone();
/// first[6] = 0x20;
/// first[10..12].fill(0);
/// let sum = ip::checksum(&[&first[..20]]);
/// first[10..12].copy_from_slice(&sum.to_be_bytes());
/// assert_eq!(ip::fragment_protocol(&first), Some(1));
/// # Ok::<(), oxirush_gtp_u::Error>(())
/// ```
pub fn fragment_protocol(packet: &[u8]) -> Option<u8> {
    Fragment::of(packet).map(|fragment| fragment.protocol)
}

/// Joins the fragments of IPv4 and IPv6 packets.
///
/// Pass each received packet to [`push`](Self::push). It returns each complete
/// packet. Fragments can arrive in any order.
///
/// A packet is lost in these cases:
///
/// - It is not complete 30 seconds after its first fragment in IPv4, or 60
///   seconds in IPv6.
/// - Its fragments contradict each other: they overlap, or only some of them
///   support ECN.
/// - It would be longer than its length field allows.
/// - [`DATAGRAMS`](Self::DATAGRAMS) other packets are waiting when its first
///   fragment arrives.
///
/// [`dropped`](Self::dropped) counts the fragments of the last two cases.
///
/// If a fragment has the mark Congestion Experienced, the packet has it too
/// (RFC 3168 §5.3).
///
/// An IPv6 packet whose Fragment header follows another extension header is
/// returned unchanged.
///
/// # Examples
///
/// ```
/// use std::time::Instant;
///
/// use oxirush_gtp_u::{icmp, ip};
///
/// # let (ue, server) = ("10.45.0.2".parse()?, "192.0.2.1".parse()?);
/// # let mut reply = icmp::reply_to(&icmp::echo_request(ue, server, 1, 1, &[7; 2952])?).ok_or("no reply")?;
/// # reply[6] = 0; // clear Don't Fragment
/// # reply[10..12].fill(0);
/// # let sum = ip::checksum(&[&reply[..20]]);
/// # reply[10..12].copy_from_slice(&sum.to_be_bytes());
/// # // Sets the flags and the offset, in units of 8 octets
/// # let fragment = |field: u16, data: &[u8]| {
/// #     let length = 20 + data.len() as u16;
/// #     let mut header = reply[..20].to_vec();
/// #     header[2..4].copy_from_slice(&length.to_be_bytes());
/// #     header[6..8].copy_from_slice(&field.to_be_bytes());
/// #     header[10..12].fill(0);
/// #     let sum = ip::checksum(&[&header]);
/// #     header[10..12].copy_from_slice(&sum.to_be_bytes());
/// #     [header.as_slice(), data].concat()
/// # };
/// # // The second fragment starts at octet 1,480, which is 185 x 8
/// # let first = fragment(0x2000, &reply[20..1500]);
/// # let second = fragment(185, &reply[1500..]);
/// let mut reassembly = ip::Reassembly::new();
/// let now = Instant::now();
///
/// // The two fragments of an Echo Reply arrive in the wrong order
/// assert_eq!(reassembly.push(&second, now), None);
/// let packet = reassembly.push(&first, now).ok_or("a fragment is missing")?;
/// assert_eq!(icmp::parse_echo(&packet)?.payload.len(), 2952);
/// # assert_eq!(*packet, reply);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct Reassembly {
    datagrams: Vec<Datagram>,
    dropped: u64,
}

impl Reassembly {
    /// The maximum number of incomplete packets that a `Reassembly` holds.
    pub const DATAGRAMS: usize = 64;

    /// Creates an empty `Reassembly`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes a received packet, and returns a complete packet if there is one.
    ///
    /// `now` is the time at which the packet arrived. A packet that is not a
    /// fragment is returned unchanged. A fragment returns `None` until the
    /// packet is complete.
    pub fn push<'a>(&mut self, packet: &'a [u8], now: Instant) -> Option<Cow<'a, [u8]>> {
        self.datagrams.retain(|datagram| now < datagram.until);
        let Some(fragment) = Fragment::of(packet) else {
            return Some(Cow::Borrowed(packet));
        };
        if fragment.offset == 0 && !fragment.more {
            return fragment.whole().map(Cow::Owned);
        }
        let at = (self.datagrams.iter()).position(|datagram| datagram.key == fragment.key);
        let end = fragment.offset + fragment.data.len();
        if end > fragment.longest {
            if let Some(at) = at {
                self.datagrams.swap_remove(at);
            }
            self.dropped += 1;
            return None;
        }
        let at = match at {
            Some(at) => at,
            None if self.datagrams.len() >= Self::DATAGRAMS => {
                self.dropped += 1;
                return None;
            }
            None => {
                self.datagrams
                    .push(Datagram::new(fragment.key, now + fragment.lifetime));
                self.datagrams.len() - 1
            }
        };
        let datagram = &mut self.datagrams[at];
        match datagram.add(&fragment) {
            Added::Held => None,
            Added::Abandoned => {
                self.datagrams.swap_remove(at);
                None
            }
            Added::Whole => {
                let packet = self.datagrams.swap_remove(at).whole();
                self.dropped += u64::from(packet.is_none());
                packet.map(Cow::Owned)
            }
        }
    }

    /// Returns the number of fragments that were dropped because of a size
    /// limit.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

// Identifies the fragments of one datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    V4 {
        addresses: [u8; 8],
        protocol: u8,
        identification: u16,
    },
    V6 {
        addresses: [u8; 32],
        identification: u32,
    },
}

struct Fragment<'a> {
    key: Key,
    // In IPv6, the Next Header of the Fragment header.
    protocol: u8,
    // In octets.
    offset: usize,
    more: bool,
    // The codepoint of ECN.
    ecn: u8,
    // Without the IPv6 Fragment header.
    header: &'a [u8],
    data: &'a [u8],
    // The most data that the datagram can hold.
    longest: usize,
    lifetime: Duration,
}

impl<'a> Fragment<'a> {
    // `None` if this is not a valid fragment.
    fn of(packet: &'a [u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => Self::v4(packet),
            6 => Self::v6(packet),
            _ => None,
        }
    }

    fn v4(packet: &'a [u8]) -> Option<Self> {
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
        if header_len < HEADER_LEN || total < header_len || total > packet.len() {
            return None;
        }
        let header = &packet[..header_len];
        let more = header[6] & 0x20 != 0;
        let offset = usize::from(u16::from_be_bytes([header[6] & 0x1f, header[7]])) * 8;
        if !more && offset == 0 || checksum(&[header]) != 0 {
            return None;
        }
        Some(Self {
            key: Key::V4 {
                addresses: header[12..20].try_into().ok()?,
                protocol: header[9],
                identification: u16::from_be_bytes([header[4], header[5]]),
            },
            protocol: header[9],
            offset,
            more,
            ecn: header[1] & 0b11,
            header,
            data: &packet[header_len..total],
            longest: LONGEST - header_len,
            lifetime: IPV4_LIFETIME,
        })
    }

    fn v6(packet: &'a [u8]) -> Option<Self> {
        let start = IPV6_HEADER_LEN + FRAGMENT_HEADER_LEN;
        let first = packet.first_chunk::<{ IPV6_HEADER_LEN + FRAGMENT_HEADER_LEN }>()?;
        let length = usize::from(u16::from_be_bytes([first[4], first[5]]));
        if first[6] != FRAGMENT
            || length < FRAGMENT_HEADER_LEN
            || IPV6_HEADER_LEN + length > packet.len()
        {
            return None;
        }
        let fragment = &first[IPV6_HEADER_LEN..];
        let field = u16::from_be_bytes([fragment[2], fragment[3]]);
        Some(Self {
            key: Key::V6 {
                addresses: first[8..40].try_into().ok()?,
                identification: u32::from_be_bytes(fragment[4..8].try_into().ok()?),
            },
            protocol: fragment[0],
            offset: usize::from(field >> 3) * 8,
            more: field & 1 != 0,
            ecn: first[1] >> 4 & 0b11,
            header: &first[..IPV6_HEADER_LEN],
            data: &packet[start..IPV6_HEADER_LEN + length],
            longest: LONGEST,
            lifetime: IPV6_LIFETIME,
        })
    }

    // For a fragment with all the data of its datagram (RFC 6946).
    fn whole(&self) -> Option<Vec<u8>> {
        let mut datagram = Vec::with_capacity(self.header.len() + self.data.len());
        datagram.extend_from_slice(self.header);
        datagram.extend_from_slice(self.data);
        finish(datagram, self.header.len(), self.protocol)
    }
}

// Writes the final length, and removes the fragmentation from the header.
// Returns `None` if the length does not fit in its field: the header is the first
// fragment's, and can be longer than the header that a later fragment had.
fn finish(mut datagram: Vec<u8>, header_len: usize, protocol: u8) -> Option<Vec<u8>> {
    if datagram[0] >> 4 == 4 {
        let total = u16::try_from(datagram.len()).ok()?;
        datagram[2..4].copy_from_slice(&total.to_be_bytes());
        // Don't Fragment and the reserved flag stay.
        datagram[6] &= 0xc0;
        datagram[7] = 0;
        datagram[10..12].fill(0);
        let sum = checksum(&[&datagram[..header_len]]);
        datagram[10..12].copy_from_slice(&sum.to_be_bytes());
    } else {
        let length = u16::try_from(datagram.len() - header_len).ok()?;
        datagram[4..6].copy_from_slice(&length.to_be_bytes());
        datagram[6] = protocol;
    }
    Some(datagram)
}

enum Added {
    Held,
    Abandoned,
    Whole,
}

#[derive(Clone, Debug)]
struct Datagram {
    key: Key,
    until: Instant,
    // From the first fragment.
    header: Option<(Vec<u8>, u8)>,
    data: Vec<u8>,
    // Without overlaps.
    ranges: Vec<(usize, usize)>,
    // Known from the last fragment.
    length: Option<usize>,
    // One bit for each codepoint of ECN that a fragment had.
    ecn: u8,
}

impl Datagram {
    fn new(key: Key, until: Instant) -> Self {
        Self {
            key,
            until,
            header: None,
            data: Vec::new(),
            ranges: Vec::new(),
            length: None,
            ecn: 0,
        }
    }

    fn add(&mut self, fragment: &Fragment) -> Added {
        let (start, end) = (fragment.offset, fragment.offset + fragment.data.len());
        if self.ranges.contains(&(start, end)) {
            return Added::Held;
        }
        let overlaps = (self.ranges.iter()).any(|&(from, to)| start < to && from < end);
        let inconsistent = match self.length {
            // A second last fragment, or one after the last
            Some(length) => !fragment.more || end > length,
            // A last fragment before data that came
            None => !fragment.more && self.data.len() > end,
        };
        if overlaps || inconsistent || fragment.more && !fragment.data.len().is_multiple_of(8) {
            return Added::Abandoned;
        }
        // Linux drops the packet too if a Not-ECT fragment is among the others.
        self.ecn |= 1 << fragment.ecn;
        if self.ecn & 1 << NOT_ECT != 0 && self.ecn != 1 << NOT_ECT {
            return Added::Abandoned;
        }
        if !fragment.more {
            self.length = Some(end);
        }
        if start == 0 {
            self.header = Some((fragment.header.to_vec(), fragment.protocol));
        }
        if self.data.len() < end {
            self.data.resize(end, 0);
        }
        self.data[start..end].copy_from_slice(fragment.data);
        self.ranges.push((start, end));
        let came = self
            .ranges
            .iter()
            .map(|(from, to)| to - from)
            .sum::<usize>();
        match self.length {
            Some(length) if came == length && self.header.is_some() => Added::Whole,
            _ => Added::Held,
        }
    }

    fn whole(self) -> Option<Vec<u8>> {
        let (mut datagram, protocol) = self
            .header
            .expect("a whole datagram has its first fragment");
        if self.ecn & 1 << CE != 0 {
            match datagram[0] >> 4 {
                4 => datagram[1] |= CE,
                _ => datagram[1] |= CE << 4,
            }
        }
        let header_len = datagram.len();
        datagram.extend_from_slice(&self.data);
        finish(datagram, header_len, protocol)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::icmp;

    const UE: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 2);
    const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const UE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x64, 1, 0, 0, 0, 2);
    const SERVER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x46, 0, 0, 0, 0, 0x10);

    fn reply(length: usize, identification: u16) -> Vec<u8> {
        let request = icmp::echo_request(UE.into(), SERVER.into(), 1, 1, &vec![7; length]).unwrap();
        let mut reply = icmp::reply_to(&request).unwrap();
        reply[4..6].copy_from_slice(&identification.to_be_bytes());
        reply[6] = 0;
        reply[10..12].fill(0);
        let sum = checksum(&[&reply[..20]]);
        reply[10..12].copy_from_slice(&sum.to_be_bytes());
        reply
    }

    fn reply6(length: usize) -> Vec<u8> {
        let request =
            icmp::echo_request(UE6.into(), SERVER6.into(), 1, 1, &vec![7; length]).unwrap();
        icmp::reply_to(&request).unwrap()
    }

    fn fragments(packet: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
        let data = &packet[20..];
        let ends = cuts.iter().copied().chain([data.len()]);
        let starts = [0].into_iter().chain(cuts.iter().copied());
        (starts.zip(ends))
            .map(|(start, end)| {
                let length = u16::try_from(20 + end - start).unwrap();
                let mut header = packet[..20].to_vec();
                header[2..4].copy_from_slice(&length.to_be_bytes());
                let more = if end < data.len() { 0x2000 } else { 0 };
                let field = more | u16::try_from(start / 8).unwrap();
                header[6..8].copy_from_slice(&field.to_be_bytes());
                header[10..12].fill(0);
                let sum = checksum(&[&header]);
                header[10..12].copy_from_slice(&sum.to_be_bytes());
                [&header, &data[start..end]].concat()
            })
            .collect()
    }

    fn fragments6(packet: &[u8], cuts: &[usize], identification: u32) -> Vec<Vec<u8>> {
        let data = &packet[40..];
        let ends = cuts.iter().copied().chain([data.len()]);
        let starts = [0].into_iter().chain(cuts.iter().copied());
        (starts.zip(ends))
            .map(|(start, end)| {
                let mut header = packet[..40].to_vec();
                let length = u16::try_from(8 + end - start).unwrap();
                header[4..6].copy_from_slice(&length.to_be_bytes());
                header[6] = FRAGMENT;
                let more = u16::from(end < data.len());
                let field = u16::try_from(start).unwrap() | more;
                let mut fragment = vec![packet[6], 0];
                fragment.extend_from_slice(&field.to_be_bytes());
                fragment.extend_from_slice(&identification.to_be_bytes());
                [&header, &fragment, &data[start..end]].concat()
            })
            .collect()
    }

    fn copy_push(reassembly: &Reassembly, packet: &[u8], now: Instant) -> Option<Vec<u8>> {
        reassembly.clone().push(packet, now).map(Cow::into_owned)
    }

    fn push_all(reassembly: &mut Reassembly, packets: &[&Vec<u8>], now: Instant) -> Vec<Vec<u8>> {
        (packets.iter())
            .filter_map(|packet| reassembly.push(packet, now).map(Cow::into_owned))
            .collect()
    }

    #[test]
    fn fragments_in_any_order_make_their_datagram_again() {
        crate::bounded(|| {
            let now = Instant::now();
            let v4 = reply(2952, 0x1234);
            let v6 = reply6(2952);
            for (packet, parts) in [
                (&v4, fragments(&v4, &[1480])),
                (&v4, fragments(&v4, &[1000, 2000])),
                (&v6, fragments6(&v6, &[1448], 7)),
                (&v6, fragments6(&v6, &[1000, 2000], 7)),
            ] {
                let in_order: Vec<_> = parts.iter().collect();
                let reversed: Vec<_> = parts.iter().rev().collect();
                let mut middle = in_order.clone();
                middle.rotate_left(1);
                for order in [in_order, reversed, middle] {
                    let mut reassembly = Reassembly::new();
                    assert_eq!(push_all(&mut reassembly, &order, now), [packet.as_slice()]);
                    assert!(reassembly.datagrams.is_empty());
                }
            }
            let mut reassembly = Reassembly::new();
            let parts = fragments(&v4, &[1480]);
            let whole = push_all(&mut reassembly, &[&parts[0], &parts[1]], now);
            assert_eq!(icmp::parse_echo(&whole[0]).unwrap().payload.len(), 2952);
            assert_eq!(reassembly.dropped(), 0);
        });
    }

    #[test]
    fn the_fragments_of_two_datagrams_make_each() {
        crate::bounded(|| {
            let now = Instant::now();
            let (first, second) = (reply(2000, 1), reply(2000, 2));
            let a = fragments(&first, &[1480]);
            let b = fragments(&second, &[1480]);
            let mut reassembly = Reassembly::new();
            let whole = push_all(&mut reassembly, &[&a[1], &b[0], &a[0], &b[1]], now);
            assert_eq!(whole, [first, second]);
        });
    }

    // RFC 6946 covers the IPv6 fragment with all the data.
    #[test]
    fn a_whole_packet_and_an_atomic_fragment_are_whole_datagrams() {
        crate::bounded(|| {
            let now = Instant::now();
            let mut reassembly = Reassembly::new();
            let packet = reply(100, 1);
            assert_eq!(fragment_protocol(&packet), None);
            assert!(
                matches!(reassembly.push(&packet, now), Some(Cow::Borrowed(p)) if *p == packet)
            );
            let packet6 = reply6(100);
            let atomic = fragments6(&packet6, &[], 9).remove(0);
            assert_eq!(fragment_protocol(&atomic), Some(58));
            assert_eq!(
                reassembly.push(&atomic, now).as_deref(),
                Some(packet6.as_slice())
            );
            // Destination Options (60) before the Fragment header
            let mut behind = atomic.clone();
            behind[6] = 60;
            assert_eq!(fragment_protocol(&behind), None);
            assert!(matches!(
                reassembly.push(&behind, now),
                Some(Cow::Borrowed(_))
            ));
            assert_eq!(fragment_protocol(b""), None);
            assert!(reassembly.datagrams.is_empty());
        });
    }

    // None of them is counted.
    #[test]
    fn inconsistent_fragments_abandon_their_datagram() {
        crate::bounded(|| {
            let now = Instant::now();
            let packet = reply(2952, 1);
            let parts = fragments(&packet, &[1480]);
            let mut reassembly = Reassembly::new();
            let copy = [&parts[0], &parts[0], &parts[1]];
            assert_eq!(push_all(&mut reassembly, &copy, now), [packet.as_slice()]);
            let shifted = fragments(&packet, &[1472]);
            let longer = fragments(&packet, &[1488]);
            let unaligned = fragments(&packet, &[1476]);
            // Both have the same Identification: [1480, 2960) is not the last, and
            // [1000, 1200) is.
            let big = fragments(&reply(4000, 1), &[1480, 2960]);
            let small = fragments(&reply(1192, 1), &[1000]);
            for (first, then) in [
                (&parts[0], &shifted[1]),
                (&parts[1], &longer[0]),
                (&big[1], &small[1]),
                (&small[1], &parts[1]),
                (&small[1], &big[1]),
                (&parts[1], &unaligned[0]),
            ] {
                let mut reassembly = Reassembly::new();
                assert_eq!(reassembly.push(first, now), None, "held");
                assert_eq!(reassembly.push(then, now), None, "abandoned");
                assert!(reassembly.datagrams.is_empty());
                assert_eq!(reassembly.dropped(), 0);
            }
        });
    }

    #[test]
    fn a_datagram_waits_30_s_in_ipv4_and_60_s_in_ipv6() {
        crate::bounded(|| {
            let start = Instant::now();
            let packet = reply(2952, 1);
            let parts = fragments(&packet, &[1480]);
            let mut reassembly = Reassembly::new();
            reassembly.push(&parts[0], start);
            let late = start + Duration::from_secs(30);
            let early = late - Duration::from_millis(1);
            assert_eq!(
                copy_push(&reassembly, &parts[1], early).as_ref(),
                Some(&packet)
            );
            assert_eq!(reassembly.push(&parts[1], late), None);
            assert_eq!(reassembly.datagrams.len(), 1, "the second fragment waits");
            assert_eq!(reassembly.dropped(), 0);
            let packet6 = reply6(2952);
            let parts6 = fragments6(&packet6, &[1448], 3);
            let mut reassembly = Reassembly::new();
            reassembly.push(&parts6[1], start);
            let early = start + Duration::from_secs(60) - Duration::from_millis(1);
            assert_eq!(
                copy_push(&reassembly, &parts6[0], early).as_ref(),
                Some(&packet6)
            );
            assert_eq!(
                reassembly.push(&parts6[0], start + Duration::from_secs(60)),
                None
            );
        });
    }

    #[test]
    fn the_bounds_drop_and_count() {
        crate::bounded(|| {
            let now = Instant::now();
            let mut reassembly = Reassembly::new();
            let held: Vec<_> = (0..65)
                .map(|id| fragments(&reply(2000, id), &[1480]))
                .collect();
            for parts in &held[..64] {
                assert_eq!(reassembly.push(&parts[0], now), None);
            }
            assert_eq!(reassembly.push(&held[64][0], now), None);
            assert_eq!(reassembly.dropped(), 1);
            assert_eq!(reassembly.push(&held[64][1], now), None);
            assert_eq!(reassembly.dropped(), 2);
            assert!(reassembly.push(&held[3][1], now).is_some());
            assert_eq!(reassembly.datagrams.len(), 63);

            // 1,448 + 64,087 octets is the longest IPv6 payload.
            let mut reassembly = Reassembly::new();
            let first = fragments6(&reply6(2000), &[1448], 5).remove(0);
            let last = |length: usize| {
                let mut packet = first[..48].to_vec();
                packet[42..44].copy_from_slice(&1448_u16.to_be_bytes());
                let total = u16::try_from(8 + length).unwrap();
                packet[4..6].copy_from_slice(&total.to_be_bytes());
                [packet, vec![0; length]].concat()
            };
            reassembly.push(&first, now);
            let longest = reassembly.push(&last(65_535 - 1448), now).map(|d| d.len());
            assert_eq!(longest, Some(40 + 65_535));
            reassembly.push(&first, now);
            assert_eq!(reassembly.push(&last(65_535 - 1448 + 1), now), None);
            assert!(reassembly.datagrams.is_empty(), "dropped with its datagram");
            assert_eq!(reassembly.dropped(), 1);
        });
    }
    // One fragment: its header and the length of its data.
    fn sized(header_words: u8, ecn: u8, offset: usize, more: bool, length: usize) -> Vec<u8> {
        let header_len = usize::from(header_words) * 4;
        let mut packet = vec![0; header_len + length];
        packet[0] = 0x40 | header_words;
        packet[1] = ecn;
        let total = u16::try_from(packet.len()).unwrap();
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        let field = u16::try_from(offset / 8).unwrap() | if more { 0x2000 } else { 0 };
        packet[6..8].copy_from_slice(&field.to_be_bytes());
        packet[9] = 17;
        let sum = checksum(&[&packet[..header_len]]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    // The packet gets the header of the first fragment, which can be longer than
    // the header of the last.
    #[test]
    fn a_packet_that_is_too_long_with_its_first_header_is_dropped() {
        crate::bounded(|| {
            let now = Instant::now();
            for (end, whole) in [(65_475, Some(65_535)), (65_476, None), (65_515, None)] {
                let first = sized(15, 0, 0, true, 32_768);
                let last = sized(5, 0, 32_768, false, end - 32_768);
                for order in [[&first, &last], [&last, &first]] {
                    let mut reassembly = Reassembly::new();
                    assert_eq!(reassembly.push(order[0], now), None);
                    let packet = reassembly.push(order[1], now).map(Cow::into_owned);
                    assert_eq!(packet.as_ref().map(Vec::len), whole, "data to {end}");
                    assert_eq!(reassembly.dropped(), u64::from(whole.is_none()));
                    assert!(reassembly.datagrams.is_empty());
                    if let Some(packet) = packet {
                        assert_eq!(packet[2..4], [0xff, 0xff]);
                        assert_eq!(checksum(&[&packet[..60]]), 0);
                    }
                }
            }
        });
    }

    // As Linux does it: the table `ip_frag_ecn_table`.
    #[test]
    fn a_packet_keeps_the_congestion_that_a_fragment_reports() {
        crate::bounded(|| {
            let now = Instant::now();
            const ECT_1: u8 = 1;
            const ECT_0: u8 = 2;
            for (codepoints, whole) in [
                ([NOT_ECT, NOT_ECT, NOT_ECT], Some(NOT_ECT)),
                ([ECT_0, ECT_0, ECT_0], Some(ECT_0)),
                ([ECT_1, ECT_1, ECT_1], Some(ECT_1)),
                ([CE, CE, CE], Some(CE)),
                ([ECT_0, CE, ECT_0], Some(CE)),
                ([ECT_1, ECT_1, CE], Some(CE)),
                ([CE, ECT_0, ECT_0], Some(CE)),
                ([ECT_0, ECT_1, ECT_1], Some(ECT_0)),
                ([NOT_ECT, NOT_ECT, CE], None),
                ([CE, NOT_ECT, CE], None),
                ([ECT_0, NOT_ECT, ECT_0], None),
            ] {
                let mut v6 = fragments6(&reply6(2952), &[1000, 2000], 7);
                let mut v4 = Vec::new();
                for (index, codepoint) in codepoints.into_iter().enumerate() {
                    v4.push(sized(5, 0xb8 | codepoint, index * 1000, index < 2, 1000));
                    v6[index][1] |= codepoint << 4;
                }
                for (parts, version) in [(&v4, 4), (&v6, 6)] {
                    let mut reassembly = Reassembly::new();
                    let parts: Vec<_> = parts.iter().collect();
                    let packets = push_all(&mut reassembly, &parts, now);
                    let ecn = packets.first().map(|packet| match version {
                        4 => {
                            assert_eq!(packet[1] & 0xfc, 0xb8, "the DSCP");
                            assert_eq!(checksum(&[&packet[..20]]), 0);
                            packet[1] & 0b11
                        }
                        _ => packet[1] >> 4 & 0b11,
                    });
                    assert_eq!(ecn, whole, "IPv{version}, {codepoints:?}");
                    assert_eq!(reassembly.dropped(), 0);
                }
            }
        });
    }
}
