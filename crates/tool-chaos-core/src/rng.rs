//! Deterministic, platform-independent PRNG (SplitMix64 + Xoshiro256++).
//!
//! Uses zero OS entropy so identical `u64` seeds produce bit-for-bit identical
//! fault schedules across operating systems and CPU architectures.

/// Deterministic Xoshiro256++ pseudo-random number generator seeded via SplitMix64.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeededRng {
    state: [u64; 4],
}

impl SeededRng {
    /// Creates a new deterministic generator from a 64-bit seed.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        let mut sm = seed;
        let s0 = splitmix64(&mut sm);
        let s1 = splitmix64(&mut sm);
        let s2 = splitmix64(&mut sm);
        let s3 = splitmix64(&mut sm);
        Self {
            state: [s0, s1, s2, s3],
        }
    }

    /// Derives an independent deterministic sub-seed for a child scenario or component.
    #[must_use]
    pub fn derive_seed(&mut self, domain_tag: u64) -> u64 {
        let mut mixed = self.next_u64() ^ domain_tag.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        splitmix64(&mut mixed)
    }

    /// Returns the next uniformly distributed `u64`.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.state[0]
            .wrapping_add(self.state[3])
            .rotate_left(23)
            .wrapping_add(self.state[0]);

        let t = self.state[1] << 17;
        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];
        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);

        result
    }

    /// Returns a uniform integer in `[0, upper)` using unbiased threshold-modulo rejection sampling.
    ///
    /// Returns `0` when `upper == 0`.
    pub fn gen_below_u64(&mut self, upper: u64) -> u64 {
        if upper <= 1 {
            return 0;
        }
        let threshold = upper.wrapping_neg() % upper;
        loop {
            let x = self.next_u64();
            if x >= threshold {
                return x % upper;
            }
        }
    }

    /// Returns a uniform integer in `[min, max]` inclusive.
    pub fn gen_range_inclusive_u64(&mut self, min: u64, max: u64) -> u64 {
        if min >= max {
            return min;
        }
        let span = max - min;
        if span == u64::MAX {
            return self.next_u64();
        }
        min + self.gen_below_u64(span + 1)
    }

    /// Returns a uniform `usize` in `[0, upper)`.
    pub fn gen_below_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        usize::try_from(self.gen_below_u64(upper as u64)).unwrap_or(0)
    }

    /// Returns `true` with probability `numerator / denominator`.
    pub fn gen_ratio(&mut self, numerator: u64, denominator: u64) -> bool {
        if denominator == 0 || numerator == 0 {
            return false;
        }
        if numerator >= denominator {
            return true;
        }
        self.gen_below_u64(denominator) < numerator
    }
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
