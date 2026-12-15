//! The header of an Ethernet frame (IEEE 802.3), with its 802.1Q tags, as
//! a TAP gives a frame: without a preamble or a frame check sequence.

use crate::filter::matcher::TAGS;

/// The TPID of an 802.1Q C-TAG.
pub(crate) const C_TAG: u16 = 0x8100;
/// The TPID of an 802.1Q S-TAG.
pub(crate) const S_TAG: u16 = 0x88a8;
pub(crate) const ETHERTYPE_IPV4: u16 = 0x0800;
#[cfg(feature = "endpoint")]
pub(crate) const ETHERTYPE_ARP: u16 = 0x0806;
pub(crate) const ETHERTYPE_IPV6: u16 = 0x86dd;

/// A frame, read up to its payload.
pub(crate) struct Frame<'a> {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    /// The 802.1Q tags before the EtherType, of 4 octets each: the TPID,
    /// then the TCI.
    pub tags: &'a [u8],
    /// The EtherType after the tags; `None` past [`TAGS`] tags, or where
    /// the frame ends among them.
    pub ethertype: Option<u16>,
    /// What follows the EtherType; empty where it was not read.
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    /// The frame `frame`; `None` where it is shorter than an Ethernet
    /// header.
    pub(crate) fn parse(frame: &'a [u8]) -> Option<Self> {
        let header = frame.first_chunk::<14>()?;
        let word = |at: usize| {
            frame
                .get(at..at + 2)
                .map(|word| u16::from_be_bytes([word[0], word[1]]))
        };
        let mut at = 12;
        let ethertype = loop {
            match word(at) {
                Some(C_TAG | S_TAG) if (at - 12) / 4 < TAGS && frame.len() >= at + 4 => at += 4,
                Some(C_TAG | S_TAG) | None => break None,
                Some(ethertype) => break Some(ethertype),
            }
        };
        Some(Self {
            destination: header[..6].try_into().ok()?,
            source: header[6..12].try_into().ok()?,
            tags: &frame[12..at],
            ethertype,
            payload: match ethertype {
                Some(_) => &frame[at + 2..],
                None => &[],
            },
        })
    }

    /// Each tag, as its TPID and its TCI.
    pub(crate) fn tags(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        let (tags, _) = self.tags.as_chunks::<4>();
        (tags.iter())
            .map(|[a, b, c, d]| (u16::from_be_bytes([*a, *b]), u16::from_be_bytes([*c, *d])))
    }

    /// A frame from `source` to `destination`, with the tags of this one,
    /// of EtherType `ethertype` and payload `payload`.
    #[cfg(feature = "endpoint")]
    pub(crate) fn answer(
        &self,
        destination: [u8; 6],
        source: [u8; 6],
        ethertype: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + self.tags.len() + payload.len());
        frame.extend_from_slice(&destination);
        frame.extend_from_slice(&source);
        frame.extend_from_slice(self.tags);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }
}
