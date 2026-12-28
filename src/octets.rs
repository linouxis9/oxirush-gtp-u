//! Octets that are borrowed from what was decoded, or owned.

use std::borrow::{Borrow, Cow};
use std::fmt;
use std::ops::{Deref, DerefMut};

/// Octets that are either borrowed or owned.
///
/// The payload of a decoded message borrows the datagram. A message that you
/// build can own its payload or borrow it. `Octets` dereferences to `[u8]`.
///
/// # Examples
///
/// ```
/// use oxirush_gtp_u::{Octets, OwnedOctets};
///
/// // Borrowed, and owned
/// let received = [0x45, 0x00, 0x1c];
/// let borrowed = Octets::from(&received[..]);
/// let owned = Octets::from(vec![0x45, 0x00, 0x1c]);
/// assert_eq!(borrowed, owned);
///
/// // Use it as a slice
/// assert_eq!(borrowed.len(), 3);
/// assert_eq!(borrowed[0], 0x45);
/// assert_eq!(borrowed, [0x45, 0x00, 0x1c]);
///
/// // Copy it to keep it. `Debug` prints the length and the octets
/// let kept: OwnedOctets = borrowed.into_owned();
/// assert_eq!(format!("{kept:?}"), "3 octets 45001c");
/// ```
#[derive(Clone, Default)]
pub struct Octets<'a>(Cow<'a, [u8]>);

/// [`Octets`] that borrow nothing.
pub type OwnedOctets = Octets<'static>;

impl<'a> Octets<'a> {
    /// An empty sequence of octets.
    pub const EMPTY: Self = Self(Cow::Borrowed(&[]));

    /// Borrows a slice.
    #[inline]
    pub const fn borrowed(octets: &'a [u8]) -> Self {
        Self(Cow::Borrowed(octets))
    }

    /// Takes ownership of a vector.
    #[inline]
    pub const fn owned(octets: Vec<u8>) -> OwnedOctets {
        Octets(Cow::Owned(octets))
    }

    /// Returns the octets as a slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Returns `true` if the octets are borrowed.
    #[inline]
    pub fn is_borrowed(&self) -> bool {
        matches!(self.0, Cow::Borrowed(_))
    }

    /// Returns the borrowed slice, or `None` if the octets are owned.
    ///
    /// The slice can outlive this value.
    #[inline]
    pub fn as_borrowed(&self) -> Option<&'a [u8]> {
        match self.0 {
            Cow::Borrowed(octets) => Some(octets),
            Cow::Owned(_) => None,
        }
    }

    /// Returns octets that borrow nothing, and copies them if needed.
    #[doc(alias("to_owned", "owned", "keep"))]
    #[inline]
    pub fn into_owned(self) -> OwnedOctets {
        Octets(Cow::Owned(self.0.into_owned()))
    }

    /// Returns the octets as a vector, and copies them if they are borrowed.
    pub fn into_vec(self) -> Vec<u8> {
        self.0.into_owned()
    }

    /// Returns the octets as a mutable slice. Borrowed octets are copied first.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.to_mut()
    }

    /// Appends an octet. Borrowed octets are copied first.
    pub fn push(&mut self, octet: u8) {
        self.0.to_mut().push(octet);
    }

    /// Appends a slice. An empty slice leaves borrowed octets borrowed.
    pub fn extend_from_slice(&mut self, more: &[u8]) {
        if !more.is_empty() {
            self.0.to_mut().extend_from_slice(more);
        }
    }

    /// Changes the length. New octets are set to `octet`.
    /// Borrowed octets stay borrowed unless the length increases.
    pub fn resize(&mut self, length: usize, octet: u8) {
        if length > self.len() {
            self.0.to_mut().resize(length, octet);
        }
        self.truncate(length);
    }

    /// Shortens the octets to `length`. Does nothing if they are shorter
    /// already. Borrowed octets stay borrowed.
    pub fn truncate(&mut self, length: usize) {
        match &mut self.0 {
            Cow::Borrowed(octets) => *octets = &octets[..length.min(octets.len())],
            Cow::Owned(octets) => octets.truncate(length),
        }
    }

    /// Removes all octets.
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    pub(crate) fn reborrow(&self) -> Octets<'_> {
        Octets::borrowed(&self.0)
    }
}

impl Deref for Octets<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// Borrowed octets are copied first.
impl DerefMut for Octets<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl Borrow<[u8]> for Octets<'_> {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

impl<'s> IntoIterator for &'s Octets<'_> {
    type Item = &'s u8;
    type IntoIter = std::slice::Iter<'s, u8>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Collects owned octets.
impl FromIterator<u8> for Octets<'_> {
    fn from_iter<I: IntoIterator<Item = u8>>(octets: I) -> Self {
        Octets::owned(octets.into_iter().collect())
    }
}

impl AsRef<[u8]> for Octets<'_> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<'a> From<&'a [u8]> for Octets<'a> {
    #[inline]
    fn from(octets: &'a [u8]) -> Self {
        Self(Cow::Borrowed(octets))
    }
}

impl<'a, const N: usize> From<&'a [u8; N]> for Octets<'a> {
    #[inline]
    fn from(octets: &'a [u8; N]) -> Self {
        Self(Cow::Borrowed(octets))
    }
}

impl<'a> From<&'a Vec<u8>> for Octets<'a> {
    #[inline]
    fn from(octets: &'a Vec<u8>) -> Self {
        Self(Cow::Borrowed(octets))
    }
}

impl From<Vec<u8>> for Octets<'_> {
    #[inline]
    fn from(octets: Vec<u8>) -> Self {
        Self(Cow::Owned(octets))
    }
}

impl From<Box<[u8]>> for Octets<'_> {
    fn from(octets: Box<[u8]>) -> Self {
        Octets::owned(octets.into_vec())
    }
}

impl<const N: usize> From<[u8; N]> for Octets<'_> {
    #[inline]
    fn from(octets: [u8; N]) -> Self {
        Self(Cow::Owned(octets.to_vec()))
    }
}

impl<'a> From<Cow<'a, [u8]>> for Octets<'a> {
    #[inline]
    fn from(octets: Cow<'a, [u8]>) -> Self {
        Self(octets)
    }
}

impl<'a> From<Octets<'a>> for Vec<u8> {
    #[inline]
    fn from(octets: Octets<'a>) -> Self {
        octets.into_vec()
    }
}

impl PartialEq for Octets<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Octets<'_> {}

impl PartialOrd for Octets<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Octets<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl std::hash::Hash for Octets<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl PartialEq<[u8]> for Octets<'_> {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[u8]> for Octets<'_> {
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_slice() == *other
    }
}

impl PartialEq<Vec<u8>> for Octets<'_> {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> PartialEq<[u8; N]> for Octets<'_> {
    fn eq(&self, other: &[u8; N]) -> bool {
        self.as_slice() == other
    }
}

impl<const N: usize> PartialEq<&[u8; N]> for Octets<'_> {
    fn eq(&self, other: &&[u8; N]) -> bool {
        self.as_slice() == *other
    }
}

impl PartialEq<Octets<'_>> for &[u8] {
    fn eq(&self, other: &Octets<'_>) -> bool {
        *self == other.as_slice()
    }
}

impl<const N: usize> PartialEq<Octets<'_>> for [u8; N] {
    fn eq(&self, other: &Octets<'_>) -> bool {
        self == other.as_slice()
    }
}

impl PartialEq<Octets<'_>> for [u8] {
    fn eq(&self, other: &Octets<'_>) -> bool {
        self == other.as_slice()
    }
}

impl PartialEq<Octets<'_>> for Vec<u8> {
    fn eq(&self, other: &Octets<'_>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

/// Prints the number of octets, then the octets in hexadecimal.
impl fmt::Debug for Octets<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.len() {
            1 => f.write_str("1 octet")?,
            length => write!(f, "{length} octets")?,
        }
        if !self.is_empty() {
            f.write_str(" ")?;
        }
        self.iter().try_for_each(|octet| write!(f, "{octet:02x}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octets_are_borrowed_or_owned_and_compare_by_what_they_hold() {
        let received = vec![1u8, 2, 3];
        let borrowed = Octets::from(&received);
        assert!(borrowed.is_borrowed());
        assert_eq!(borrowed.as_borrowed(), Some(&received[..]));
        let owned = Octets::from(vec![1u8, 2, 3]);
        assert!(!owned.is_borrowed());
        assert_eq!(owned.as_borrowed(), None);
        assert_eq!(borrowed, owned);
        assert_eq!(borrowed, [1, 2, 3]);
        assert_eq!(borrowed, &[1, 2, 3]);
        assert_eq!(borrowed, vec![1, 2, 3]);
        assert_eq!(borrowed, &[1u8, 2, 3][..]);
        assert_eq!(received, borrowed);
        let (less, more) = (Octets::from([1u8, 2]), Octets::from([1u8, 3]));
        assert!(less < more);
        assert_eq!(Octets::EMPTY.len(), 0);
        assert_eq!(Octets::default(), Octets::EMPTY);

        let kept: Octets<'static> = borrowed.clone().into_owned();
        assert!(!kept.is_borrowed());
        assert_eq!(kept.clone().into_vec(), [1, 2, 3]);
        assert_eq!(Vec::from(kept), [1, 2, 3]);

        let mut changed = borrowed;
        changed.extend_from_slice(&[]);
        changed.resize(2, 0);
        assert!(changed.is_borrowed());
        assert_eq!(changed, [1, 2]);
        changed.push(4);
        changed.as_mut_slice()[0] = 7;
        assert_eq!(received, [1, 2, 3]);
        changed.extend_from_slice(&[5]);
        changed.resize(6, 9);
        changed.resize(5, 0);
        assert_eq!(changed, [7, 2, 4, 5, 9]);
        assert_eq!(changed.iter().copied().collect::<Octets>(), changed);
        changed.clear();
        assert!(changed.is_empty());
    }

    #[test]
    fn debug_prints_the_length_and_the_octets() {
        assert_eq!(format!("{:?}", Octets::EMPTY), "0 octets");
        assert_eq!(format!("{:?}", Octets::from([7])), "1 octet 07");
        assert_eq!(
            format!("{:?}", Octets::from([0x45, 0, 0xff])),
            "3 octets 4500ff"
        );
    }
}
