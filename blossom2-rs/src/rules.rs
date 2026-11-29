// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The operation rules of a B2 Blossom server (owner, 28/11/2026): the size of a file and
//! of all files, the proof of work against floods, the time a file is kept, and what the
//! server does when it gets full.

use std::time::Duration;

/// The rules of the server.
#[derive(Clone, Debug)]
pub struct Rules {
    /// Bytes of one file, at most.
    pub max_file: u64,
    /// Bytes of all the files, at most.
    pub max_total: u64,
    /// A file is deleted this long after it came, never earlier.
    pub keep: Duration,
    /// Proof of work (NIP-13 bits) of the authorisation of a file up to `pow_small_max`.
    pub pow_small: u8,
    /// Proof of work of a larger file.
    pub pow_large: u8,
    pub pow_small_max: u64,
    /// From this share of `max_total` (percent), the proof of work asked goes up by
    /// `pow_step` bits for each `step` percent.
    pub busy_from: u64,
    pub step: u64,
    pub pow_step: u8,
    /// From this share (percent), every new file is refused.
    pub full_from: u64,
}

impl Default for Rules {
    fn default() -> Self {
        Rules {
            max_file: 32 * 1024 * 1024,
            max_total: 50_000_000_000,
            keep: Duration::from_secs(14 * 24 * 3600),
            pow_small: 20,
            pow_large: 24,
            pow_small_max: 1024 * 1024,
            busy_from: 80,
            step: 5,
            pow_step: 2,
            full_from: 95,
        }
    }
}

/// What the server says to a new file.
#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    /// Taken, with this proof of work.
    Pow(u8),
    /// Refused: the reason (`X-Reason`, BUD-01).
    Refused(String),
}

impl Rules {
    /// What a file of `size` bytes gets while the files use `used` bytes.
    pub fn admit(&self, size: u64, used: u64) -> Admission {
        if size > self.max_file {
            return Admission::Refused(format!("too large: {} bytes at most", self.max_file));
        }
        let share = (used + size).saturating_mul(100) / self.max_total.max(1);
        if share >= self.full_from {
            return Admission::Refused("full".into());
        }
        let mut pow = if size <= self.pow_small_max {
            self.pow_small
        } else {
            self.pow_large
        };
        if share >= self.busy_from {
            let steps = (share - self.busy_from) / self.step.max(1) + 1;
            pow = pow.saturating_add(self.pow_step.saturating_mul(steps as u8));
        }
        Admission::Pow(pow)
    }
}

/// Leading zero bits of a Nostr event ID in hexadecimal (NIP-13).
pub fn leading_zero_bits(id_hex: &str) -> u8 {
    let mut bits = 0u8;
    for c in id_hex.chars() {
        let Some(v) = c.to_digit(16) else {
            return bits;
        };
        if v == 0 {
            bits = bits.saturating_add(4);
        } else {
            return bits + (v.leading_zeros() - 28) as u8;
        }
    }
    bits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proof_of_work_follows_the_size_then_the_saturation() {
        let r = Rules {
            max_total: 1000,
            max_file: 100,
            pow_small_max: 10,
            ..Rules::default()
        };
        assert_eq!(r.admit(5, 0), Admission::Pow(20));
        assert_eq!(r.admit(50, 0), Admission::Pow(24));
        assert!(matches!(r.admit(101, 0), Admission::Refused(_)));
        // 80 %: 2 more bits; 85 %: 4 more; 95 %: full.
        assert_eq!(r.admit(5, 795), Admission::Pow(22));
        assert_eq!(r.admit(5, 845), Admission::Pow(24));
        assert_eq!(r.admit(5, 945), Admission::Refused("full".into()));
    }

    #[test]
    fn zero_bits_are_counted_as_nip13_says() {
        assert_eq!(
            leading_zero_bits("000000000e9d97a1ab09fc381030b346cdd7a142ad57e6df0b46dc9bef6c7e2d"),
            36
        );
        assert_eq!(leading_zero_bits("1f"), 3);
        assert_eq!(leading_zero_bits("8f"), 0);
        assert_eq!(leading_zero_bits("00f"), 8);
    }
}
