//! Hash maps with numbers as keys: the number of an endpoint or a TUN, a TEID, or
//! an address.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher, RandomState};

// A hash of two multiplications. The default hash costs more than the rest of a
// lookup.
//
// Another node can choose the TEIDs and the addresses, as an SMF does for a UPF.
// The random factor keeps it from choosing ones that share a place in the map,
// which would slow the lookups down.
pub(super) type Numbers<K, V> = HashMap<K, V, Factor>;

// A random odd number.
#[derive(Clone)]
pub(super) struct Factor(u64);

impl Default for Factor {
    fn default() -> Self {
        Self(RandomState::new().hash_one(0) | 1)
    }
}

impl BuildHasher for Factor {
    type Hasher = Folded;

    fn build_hasher(&self) -> Folded {
        Folded {
            numbers: 0,
            factor: self.0,
        }
    }
}

// The numbers of a key. Two numbers of 32 bits stay apart.
pub(super) struct Folded {
    numbers: u64,
    factor: u64,
}

// Multiplies, and folds the upper half onto the lower one, because a map reads
// the lowest and the highest bits of a hash.
fn folded(one: u64, other: u64) -> u64 {
    let product = u128::from(one) * u128::from(other);
    product as u64 ^ (product >> 64) as u64
}

// The golden ratio, whose multiples spread evenly.
const RATIO: u64 = 0x9e37_79b9_7f4a_7c15;

impl Hasher for Folded {
    fn write(&mut self, octets: &[u8]) {
        for octet in octets {
            self.numbers = folded(self.numbers ^ u64::from(*octet), RATIO);
        }
    }

    fn write_u32(&mut self, number: u32) {
        self.write_u64(u64::from(number));
    }

    fn write_usize(&mut self, number: usize) {
        self.write_u64(number as u64);
    }

    fn write_u64(&mut self, number: u64) {
        self.numbers = self.numbers.rotate_left(32) ^ number;
    }

    fn write_u128(&mut self, number: u128) {
        // The factor keeps the halves of many numbers from having one value here.
        let high = self.numbers ^ (number >> 64) as u64;
        self.numbers = folded(high, self.factor) ^ number as u64;
    }

    fn finish(&self) -> u64 {
        // The first multiplication breaks up consecutive numbers, which some random
        // factors spread badly.
        folded(folded(self.numbers, RATIO), self.factor)
    }
}

#[cfg(test)]
mod tests {
    use std::hash::Hash;

    use super::*;

    // Returns the most keys that share a place of the map, by the lowest bits
    // of the hash, and the number of different values of the highest seven
    // bits, which a map compares first.
    fn spread<K: Hash>(keys: impl Iterator<Item = K>) -> (usize, usize) {
        let hash = Factor::default();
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

    // Consecutive numbers, numbers at equal steps, and random numbers.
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
                assert!(most <= 32, "{most} by steps of {step:#x}");
                assert!(tags > 100, "{tags} by steps of {step:#x}");
            }
            let (most, tags) = spread(random.iter().map(|teid| (endpoint, *teid)));
            assert!(most <= 32 && tags > 100, "{most}, {tags}");
        }
        let (most, tags) = spread(0u32..4096);
        assert!(most <= 32 && tags > 100, "{most}, {tags}");
    }

    // Prefixes of IPv4 and IPv6 addresses, and numbers whose halves differ in the
    // same bits.
    #[test]
    fn addresses_spread_over_a_map() {
        for (version, step) in [
            (0x420u32, 1u128),
            (0x418, 256),
            (0x640, 1 << 64),
            (0x638, 1 << 72),
            (0x680, 1),
            (0x680, 1 << 64 | 1),
        ] {
            let network = if version > 0x600 {
                0x2001_0db8 << 96
            } else {
                10 << 24
            };
            let keys = (0..4096).map(|n| (version, network + n * step));
            let (most, tags) = spread(keys);
            assert!(
                most <= 32 && tags > 100,
                "{most}, {tags}: {version:#x}, {step:#x}"
            );
        }
    }

    // TEIDs that share a place in a map without a random factor.
    #[test]
    fn chosen_teids_spread_over_a_map() {
        let places = 4096;
        let chosen: Vec<u32> = (0..u32::MAX)
            .filter(|teid| folded(u64::from(*teid), RATIO) & (places - 1) == 0)
            .take(2000)
            .collect();
        for _ in 0..100 {
            let (most, tags) = spread(chosen.iter().map(|teid| (0usize, *teid)));
            assert!(most <= 32 && tags > 100, "{most}, {tags}");
        }
    }

    // For the same random calls.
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
