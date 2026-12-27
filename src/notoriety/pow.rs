// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The calculation that a new identity pays once: Equi-X with an effort.
//!
//! This is the scheme of Tor's client puzzle (proposal 327, "v1"), with another
//! personalisation string. The client tries nonces. For each nonce it solves
//! Equi-X on `PERSONAL || seed || nonce || effort`. A solution is good when
//! `blake2b-32(challenge || solution) * effort` does not overflow 32 bits.
//! On average the client solves Equi-X `effort` times. The relay verifies one
//! solution: one Equi-X verification and one hash.

use blake2::digest::{Update, VariableOutput};
use blake2::Blake2bVar;

/// Personalisation string: a solution for another protocol is not valid here.
pub const PERSONAL: &[u8] = b"nostr notoriety v1\0";
/// Bytes of a nonce.
pub const NONCE_LEN: usize = 16;
/// Bytes of an Equi-X solution.
pub const SOLUTION_LEN: usize = equix::Solution::NUM_BYTES;

/// A solution found by the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proof {
    pub nonce: [u8; NONCE_LEN],
    pub solution: [u8; SOLUTION_LEN],
}

fn challenge(seed: &[u8; 32], nonce: &[u8; NONCE_LEN], effort: u32) -> Vec<u8> {
    let mut c = Vec::with_capacity(PERSONAL.len() + 32 + NONCE_LEN + 4);
    c.extend_from_slice(PERSONAL);
    c.extend_from_slice(seed);
    c.extend_from_slice(nonce);
    c.extend_from_slice(&effort.to_be_bytes());
    c
}

fn effort_ok(challenge: &[u8], solution: &[u8; SOLUTION_LEN], effort: u32) -> bool {
    let mut h = Blake2bVar::new(4).expect("4 is a valid blake2b length");
    h.update(challenge);
    h.update(solution);
    let mut out = [0u8; 4];
    h.finalize_variable(&mut out)
        .expect("output length is the one asked");
    u32::from_be_bytes(out).checked_mul(effort).is_some()
}

/// Search a proof. Starts at `start` and tries at most `tries` nonces.
/// Returns the proof and the number of nonces tried.
/// The work is about `effort` Equi-X solutions; run it outside of any event loop.
#[must_use]
pub fn solve(
    seed: &[u8; 32],
    effort: u32,
    start: [u8; NONCE_LEN],
    tries: u64,
) -> (Option<Proof>, u64) {
    let mut nonce = start;
    let mut mem = equix::SolverMemory::new();
    for n in 0..tries {
        let c = challenge(seed, &nonce, effort);
        if let Ok(eq) = equix::EquiX::new(&c) {
            for s in eq.solve_with_memory(&mut mem) {
                let bytes = s.to_bytes();
                if effort_ok(&c, &bytes, effort) {
                    return (
                        Some(Proof {
                            nonce,
                            solution: bytes,
                        }),
                        n + 1,
                    );
                }
            }
        }
        increment(&mut nonce);
    }
    (None, tries)
}

/// Verify a proof: one Equi-X verification and one hash.
#[must_use]
pub fn verify(seed: &[u8; 32], effort: u32, proof: &Proof) -> bool {
    let c = challenge(seed, &proof.nonce, effort);
    effort_ok(&c, &proof.solution, effort) && equix::verify_bytes(&c, &proof.solution).is_ok()
}

fn increment(nonce: &mut [u8; NONCE_LEN]) {
    for b in nonce.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proof_verifies_and_a_changed_one_does_not() {
        let seed = [7u8; 32];
        let (proof, _) = solve(&seed, 4, [0; NONCE_LEN], 10_000);
        let proof = proof.expect("effort 4 is found quickly");
        assert!(verify(&seed, 4, &proof));
        assert!(!verify(&[8u8; 32], 4, &proof), "other seed");
        let mut bad = proof;
        bad.nonce[0] ^= 1;
        assert!(!verify(&seed, 4, &bad), "other nonce");
    }

    /// Test vector of `docs/notoriety.md`: the client part checks the same one.
    #[test]
    fn test_vector() {
        let seed = crate::notoriety::token::seed_of("AQ-example-challenge");
        assert_eq!(
            hex::encode(seed),
            "0de2efe423ec58d036138df91eb447fd5c622e35b6464571823c6301ecf5992e"
        );
        let mut proof = Proof {
            nonce: [0; NONCE_LEN],
            solution: [0; SOLUTION_LEN],
        };
        hex::decode_to_slice("01000000000000000000000000000000", &mut proof.nonce).unwrap();
        hex::decode_to_slice("662a0ba9ed3b9be0a33b91d45c4e6dfb", &mut proof.solution).unwrap();
        assert!(verify(&seed, 8, &proof));
        assert_eq!(solve(&seed, 8, [0; NONCE_LEN], 10).0, Some(proof));
    }

    #[test]
    fn effort_one_accepts_any_solution() {
        let seed = [1u8; 32];
        let (proof, tries) = solve(&seed, 1, [0; NONCE_LEN], 100);
        assert!(proof.is_some());
        assert!(tries <= 3);
    }
}
