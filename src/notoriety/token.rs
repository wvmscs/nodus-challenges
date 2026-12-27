// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! Challenges and tokens: opaque to the client, sealed with a secret of the relay.
//!
//! A sealed value is `version (1) || nonce (24) || XChaCha20-Poly1305 ciphertext`,
//! written in base64url without padding. Only the relay that holds the secret can
//! read or make one. The client stores it and gives it back.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;

use crate::notoriety::Level;

const VERSION: u8 = 1;
const TAG_CHALLENGE: u8 = 1;
const TAG_TOKEN: u8 = 2;

/// Bytes of a token number.
pub const ID_LEN: usize = 16;

/// What a challenge holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// The key that the token will be valid for (x-only, 32 bytes).
    pub pubkey: [u8; 32],
    /// The relay refuses a solution after this time (Unix seconds).
    pub expires: u64,
}

/// What a token holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    /// Random number of the token. The spent list keeps it.
    pub id: [u8; ID_LEN],
    /// The only key that the token is valid for.
    pub pubkey: [u8; 32],
    pub level: Level,
    /// Time of issue (Unix seconds).
    pub issued: u64,
    /// Start of the hour in which key changes are counted.
    pub change_start: u64,
    /// Key changes in that hour.
    pub changes: u8,
}

/// The secret of the relay. It seals challenges and tokens.
#[derive(Clone)]
pub struct Sealer {
    aead: XChaCha20Poly1305,
}

impl Sealer {
    #[must_use]
    pub fn new(secret: &[u8; 32]) -> Self {
        Self {
            aead: XChaCha20Poly1305::new(secret.into()),
        }
    }

    fn seal(&self, plain: &[u8]) -> String {
        let mut nonce = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ct = self
            .aead
            .encrypt(XNonce::from_slice(&nonce), plain)
            .expect("XChaCha20-Poly1305 encryption does not fail");
        let mut out = Vec::with_capacity(1 + 24 + ct.len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        URL_SAFE_NO_PAD.encode(out)
    }

    fn open(&self, sealed: &str) -> Option<Vec<u8>> {
        if sealed.len() > 512 {
            return None;
        }
        let raw = URL_SAFE_NO_PAD.decode(sealed).ok()?;
        if raw.len() < 1 + 24 + 16 || raw[0] != VERSION {
            return None;
        }
        self.aead
            .decrypt(XNonce::from_slice(&raw[1..25]), &raw[25..])
            .ok()
    }

    #[must_use]
    pub fn seal_challenge(&self, c: &Challenge) -> String {
        let mut p = Vec::with_capacity(49);
        p.push(TAG_CHALLENGE);
        p.extend_from_slice(&c.pubkey);
        p.extend_from_slice(&c.expires.to_be_bytes());
        let mut r = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut r);
        p.extend_from_slice(&r);
        self.seal(&p)
    }

    #[must_use]
    pub fn open_challenge(&self, sealed: &str) -> Option<Challenge> {
        let p = self.open(sealed)?;
        if p.len() != 49 || p[0] != TAG_CHALLENGE {
            return None;
        }
        Some(Challenge {
            pubkey: p[1..33].try_into().ok()?,
            expires: u64::from_be_bytes(p[33..41].try_into().ok()?),
        })
    }

    #[must_use]
    pub fn seal_token(&self, t: &Token) -> String {
        let mut p = Vec::with_capacity(67);
        p.push(TAG_TOKEN);
        p.extend_from_slice(&t.id);
        p.extend_from_slice(&t.pubkey);
        p.push(t.level as u8);
        p.extend_from_slice(&t.issued.to_be_bytes());
        p.extend_from_slice(&t.change_start.to_be_bytes());
        p.push(t.changes);
        self.seal(&p)
    }

    #[must_use]
    pub fn open_token(&self, sealed: &str) -> Option<Token> {
        let p = self.open(sealed)?;
        if p.len() != 67 || p[0] != TAG_TOKEN {
            return None;
        }
        Some(Token {
            id: p[1..17].try_into().ok()?,
            pubkey: p[17..49].try_into().ok()?,
            level: Level::from_u8(p[49])?,
            issued: u64::from_be_bytes(p[50..58].try_into().ok()?),
            change_start: u64::from_be_bytes(p[58..66].try_into().ok()?),
            changes: p[66],
        })
    }
}

/// The seed of the calculation: SHA-256 of the sealed challenge as sent.
#[must_use]
pub fn seed_of(sealed_challenge: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(sealed_challenge.as_bytes()).into()
}

/// A new random token number.
#[must_use]
pub fn new_id() -> [u8; ID_LEN] {
    let mut id = [0u8; ID_LEN];
    rand::thread_rng().fill_bytes(&mut id);
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> Token {
        Token {
            id: [3; ID_LEN],
            pubkey: [9; 32],
            level: Level::Medium,
            issued: 1_000,
            change_start: 900,
            changes: 1,
        }
    }

    #[test]
    fn token_round_trip() {
        let s = Sealer::new(&[1; 32]);
        let sealed = s.seal_token(&token());
        assert_eq!(s.open_token(&sealed), Some(token()));
        assert!(sealed.len() < 160, "token is short: {}", sealed.len());
    }

    #[test]
    fn another_secret_cannot_open() {
        let sealed = Sealer::new(&[1; 32]).seal_token(&token());
        assert_eq!(Sealer::new(&[2; 32]).open_token(&sealed), None);
    }

    #[test]
    fn a_changed_byte_is_refused() {
        let s = Sealer::new(&[1; 32]);
        let mut raw = URL_SAFE_NO_PAD.decode(s.seal_token(&token())).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        assert_eq!(s.open_token(&URL_SAFE_NO_PAD.encode(raw)), None);
    }

    #[test]
    fn a_challenge_is_not_a_token() {
        let s = Sealer::new(&[1; 32]);
        let c = s.seal_challenge(&Challenge {
            pubkey: [9; 32],
            expires: 5,
        });
        assert_eq!(s.open_token(&c), None);
        assert_eq!(s.open_challenge(&c).map(|c| c.expires), Some(5));
    }
}
