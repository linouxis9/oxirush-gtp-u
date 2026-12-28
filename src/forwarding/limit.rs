// How a limit decides which packets pass.

use std::sync::atomic::{AtomicU64, Ordering};

// A virtual schedule: `next` is when the packets so far have been sent at the
// rate of the limit. A packet passes while this is at most `burst` ahead. Times
// are of `CLOCK_MONOTONIC`, in nanoseconds.
#[derive(Default)]
#[repr(C)]
pub(crate) struct Schedule {
    // The time of an octet, in parts of 1 / 65,536.
    pub(crate) octet: AtomicU64,
    pub(crate) burst: AtomicU64,
    pub(crate) next: AtomicU64,
}

impl Schedule {
    pub(crate) fn set(&self, bits_per_second: u64, now: u64) {
        let octet = (8_000_000_000 << 16) / bits_per_second;
        self.octet.store(octet, Ordering::Relaxed);
        let least = (15_000 * u128::from(octet)) >> 16;
        let burst = least.max(100_000_000) as u64;
        self.burst.store(burst, Ordering::Relaxed);
        // What passed at a lower rate does not hold up the packets of this one.
        self.next.fetch_min(now + burst, Ordering::Relaxed);
    }

    pub(crate) fn time_of(&self, octets: usize) -> u64 {
        (octets as u64).wrapping_mul(self.octet.load(Ordering::Relaxed)) >> 16
    }

    pub(crate) fn passes(&self, octets: usize, now: u64) -> bool {
        let time = self.time_of(octets);
        let before = self.next.fetch_add(time, Ordering::Relaxed);
        if before > now + self.burst.load(Ordering::Relaxed) {
            self.next.fetch_sub(time, Ordering::Relaxed);
            return false;
        }
        if before < now {
            // Idle time earns nothing. Another thread that added in between keeps
            // what it added.
            let (seen, new) = (before + time, now + time);
            let _ = (self.next).compare_exchange(seen, new, Ordering::Relaxed, Ordering::Relaxed);
        }
        true
    }

    pub(crate) fn give_back(&self, octets: usize) {
        self.next.fetch_sub(self.time_of(octets), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_passes_its_rate_and_its_burst() {
        let schedule = Schedule::default();
        // 100,000 octets a second: the burst is 15,000 octets.
        let second = 1_000_000_000;
        schedule.set(800_000, 0);
        let mut at = 5 * second;
        let passes = |time: u64| (0..100).filter(|_| schedule.passes(1_000, time)).count();
        // One more passes at the end of the burst.
        assert_eq!(passes(at), 16);
        assert_eq!(passes(at), 0);
        // Each 10 ms, one packet of 1,000 octets.
        at += second / 10;
        assert_eq!(passes(at), 10);
        // A long pause earns no more than the burst.
        at += 1000 * second;
        assert_eq!(passes(at), 16);

        // Above 1.2 Mbit/s, the burst is 100 ms: 1,250 packets here.
        let schedule = Schedule::default();
        schedule.set(100_000_000, 0);
        let passed = (0..5_000)
            .filter(|_| schedule.passes(1_000, second))
            .count();
        assert_eq!(passed, 1_251);
        // A higher rate starts at once, whatever passed before.
        let schedule = Schedule::default();
        schedule.set(8_000, 0);
        assert!(schedule.passes(1_000_000, second) && !schedule.passes(1, 2 * second));
        schedule.set(100_000_000, 3 * second);
        let passed = (0..5_000)
            .filter(|_| schedule.passes(1_000, 3 * second))
            .count();
        assert_eq!(passed, 1);
        assert!(schedule.passes(1_000, 3 * second + second / 100));
        // What another limit refused does not count.
        let before = schedule.next.load(Ordering::Relaxed);
        schedule
            .next
            .fetch_add(schedule.time_of(1_000), Ordering::Relaxed);
        schedule.give_back(1_000);
        assert_eq!(schedule.next.load(Ordering::Relaxed), before);
    }
}
