//! Deterministic virtual clock, RFC 8439 `ChaCha20` PRNG, locale/`TZDB` defaults, fuel watchdog, and keychain (`S12`, `S14`, `S31`).

use std::collections::BTreeMap;

use crate::blake3;

/// Fixed default guest timezone (`S31`).
pub const DEFAULT_TZ: &str = "UTC";
/// Fixed default guest locale (`S31`).
pub const DEFAULT_LOCALE: &str = "C.UTF-8";

/// Deterministic monotonic virtual clock (`S12`).
#[derive(Debug, Clone, Copy)]
pub struct VirtualClock {
    vnow_ns: u64,
    fixed: bool,
}

impl VirtualClock {
    #[must_use]
    pub const fn new(initial_ns: u64, fixed: bool) -> Self {
        Self {
            vnow_ns: initial_ns,
            fixed,
        }
    }

    #[must_use]
    pub const fn now_ns(&self) -> u64 {
        self.vnow_ns
    }

    pub fn advance(&mut self, delta_ns: u64) {
        if !self.fixed {
            self.vnow_ns = self.vnow_ns.saturating_add(delta_ns);
        }
    }
}

/// Deterministic `ChaCha20` PRNG seeded from `instance.toml` (`S12`).
#[derive(Debug, Clone)]
pub struct ChaCha20Rng {
    key: [u32; 8],
    counter: u32,
    buf: [u8; 64],
    pos: usize,
}

impl ChaCha20Rng {
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        let digest = blake3::hash(&seed.to_le_bytes());
        let mut key = [0u32; 8];
        for (i, word) in key.iter_mut().enumerate() {
            let off = i * 4;
            *word = u32::from_le_bytes([
                digest[off],
                digest[off + 1],
                digest[off + 2],
                digest[off + 3],
            ]);
        }
        Self {
            key,
            counter: 0,
            buf: [0u8; 64],
            pos: 64,
        }
    }

    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(7);
    }

    fn refill(&mut self) {
        let init = [
            0x6170_7865,
            0x3320_646e,
            0x7962_2d32,
            0x6b20_6574,
            self.key[0],
            self.key[1],
            self.key[2],
            self.key[3],
            self.key[4],
            self.key[5],
            self.key[6],
            self.key[7],
            self.counter,
            0,
            0,
            0,
        ];
        let mut w = init;
        for _ in 0..10 {
            Self::qr(&mut w, 0, 4, 8, 12);
            Self::qr(&mut w, 1, 5, 9, 13);
            Self::qr(&mut w, 2, 6, 10, 14);
            Self::qr(&mut w, 3, 7, 11, 15);
            Self::qr(&mut w, 0, 5, 10, 15);
            Self::qr(&mut w, 1, 6, 11, 12);
            Self::qr(&mut w, 2, 7, 8, 13);
            Self::qr(&mut w, 3, 4, 9, 14);
        }
        for i in 0..16 {
            let bytes = w[i].wrapping_add(init[i]).to_le_bytes();
            let off = i * 4;
            self.buf[off..off + 4].copy_from_slice(&bytes);
        }
        self.counter = self.counter.wrapping_add(1);
        self.pos = 0;
    }

    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest.iter_mut() {
            if self.pos >= 64 {
                self.refill();
            }
            *byte = self.buf[self.pos];
            self.pos += 1;
        }
    }

    #[must_use]
    pub fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
}

/// Instruction fuel watchdog preventing infinite loops (`S14`, exit code `30`).
#[derive(Debug, Clone, Copy)]
pub struct FuelWatchdog {
    remaining: u64,
}

impl FuelWatchdog {
    #[must_use]
    pub const fn new(budget: u64) -> Self {
        Self { remaining: budget }
    }

    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Consumes `cost` units; returns `false` when budget is exhausted (triggers exit `30`).
    pub fn consume(&mut self, cost: u64) -> bool {
        if cost > self.remaining {
            self.remaining = 0;
            false
        } else {
            self.remaining -= cost;
            true
        }
    }
}

/// Sandboxed per-instance virtual keychain (never claims hardware `StrongBox`, `S14`).
#[derive(Default)]
pub struct VirtualKeychain {
    entries: BTreeMap<String, Vec<u8>>,
}

impl VirtualKeychain {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, key: impl Into<String>, value: Vec<u8>) {
        self.entries.insert(key.into(), value);
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(Vec::as_slice)
    }

    pub fn remove(&mut self, key: &str) -> Option<Vec<u8>> {
        self.entries.remove(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_and_rng_are_deterministic() {
        let mut c = VirtualClock::new(1_000, true);
        c.advance(500);
        assert_eq!(c.now_ns(), 1_000);

        let mut r1 = ChaCha20Rng::from_seed(42);
        let mut r2 = ChaCha20Rng::from_seed(42);
        assert_eq!(r1.next_u64(), r2.next_u64());
        assert_eq!(r1.next_u64(), r2.next_u64());
    }

    #[test]
    fn watchdog_exhausts_cleanly() {
        let mut wd = FuelWatchdog::new(10);
        assert!(wd.consume(6));
        assert!(wd.consume(4));
        assert!(!wd.consume(1));
        assert_eq!(wd.remaining(), 0);
    }
}
