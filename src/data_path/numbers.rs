//! Maps whose keys are numbers that this process gives out: an endpoint's
//! place, a local TEID, a TUN's number.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// A map by such numbers. Its hash is a multiplication, not the keyed hash
/// of the standard library, which costs more than the rest of a lookup.
///
/// Whoever chooses the keys of a map without a keyed hash can make them
/// collide. A peer chooses only what is looked up, not what is in the map,
/// and a lookup is no longer than the keys that are in the map make it.
pub(super) type Numbers<K, V> = HashMap<K, V, BuildHasherDefault<Folded>>;

/// The numbers written so far, each multiplied by an odd constant, with the
/// upper half of the product folded onto the lower one: the map reads both
/// the lowest and the highest bits.
#[derive(Default)]
pub(super) struct Folded(u64);

impl Hasher for Folded {
    fn write(&mut self, octets: &[u8]) {
        for octet in octets {
            self.write_u64(u64::from(*octet));
        }
    }

    fn write_u32(&mut self, number: u32) {
        self.write_u64(u64::from(number));
    }

    fn write_usize(&mut self, number: usize) {
        self.write_u64(number as u64);
    }

    fn write_u64(&mut self, number: u64) {
        // The golden ratio, whose multiples spread evenly.
        let product = u128::from(self.0 ^ number) * 0x9e37_79b9_7f4a_7c15;
        self.0 = product as u64 ^ (product >> 64) as u64;
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use std::hash::{BuildHasher, Hash};

    use super::*;

    /// The most of `keys` that share one of as many places as a map of them
    /// has, by the lowest bits of their hash, and the number of values of
    /// its highest seven, which a map compares before the keys.
    fn spread<K: Hash>(keys: impl Iterator<Item = K>) -> (usize, usize) {
        let hash = BuildHasherDefault::<Folded>::default();
        let hashes: Vec<u64> = keys.map(|key| hash.hash_one(key)).collect();
        let places = (hashes.len() * 8 / 7).next_power_of_two();
        let mut held = vec![0; places];
        let mut tags = std::collections::BTreeSet::new();
        for hash in &hashes {
            held[*hash as usize & (places - 1)] += 1;
            tags.insert(hash >> 57);
        }
        (held.into_iter().max().unwrap(), tags.len())
    }

    /// The numbers that this process gives out, in a row, at equal steps
    /// whose lowest bits are equal, or at random, spread over a map as those
    /// of a random hash do: few share a place.
    #[test]
    fn numbers_spread_over_a_map() {
        let mut random = 0x1234_5678u32;
        let random: Vec<u32> = (0..4096)
            .map(|_| {
                // xorshift
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                random
            })
            .collect();
        for endpoint in [0usize, 1, 7] {
            for step in [1u32, 2, 3, 256, 0x1000, 0x1_0000, 0x10_0000] {
                let (most, tags) = spread((0..4096).map(|n| (endpoint, n * step)));
                assert!(most <= 8, "{most} by steps of {step:#x}");
                assert!(tags > 100, "{tags} by steps of {step:#x}");
            }
            let (most, tags) = spread(random.iter().map(|teid| (endpoint, *teid)));
            assert!(most <= 8 && tags > 100, "{most}, {tags}");
        }
        let (most, tags) = spread(0u32..4096);
        assert!(most <= 8 && tags > 100, "{most}, {tags}");
    }

    /// A map by numbers does what one of the standard library's hash does,
    /// for the same calls in any order.
    #[test]
    fn a_map_by_numbers_holds_what_another_map_holds() {
        let mut ours: Numbers<(usize, u32), u32> = Numbers::default();
        let mut std: HashMap<(usize, u32), u32> = HashMap::new();
        let mut random = 0x9e37_79b9u32;
        for value in 0..50_000 {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            let key = (random as usize >> 30, random >> 8 & 0x3ff);
            match random & 3 {
                0 => assert_eq!(ours.remove(&key), std.remove(&key)),
                1 => assert_eq!(ours.insert(key, value), std.insert(key, value)),
                _ => assert_eq!(ours.get(&key), std.get(&key)),
            }
            assert_eq!(ours.len(), std.len());
        }
    }
}
