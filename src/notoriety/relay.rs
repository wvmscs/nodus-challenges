// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The relay part, without input or output: the relay gives it the messages, the
//! keys of the events and the time; it gives back the replies and the verdicts.
//!
//! The relay keeps two lists in memory:
//! - the rate list: one row per key that presented a token, forgotten after
//!   `idle_forget` seconds without an event;
//! - the spent list: one token number per key change, forgotten when the token
//!   would have expired.
//!
//! The relay keeps no link between two keys.

use std::collections::HashMap;

use secp256k1::{schnorr, Message, Secp256k1, VerifyOnly, XOnlyPublicKey};

use crate::notoriety::pow::{self, Proof, NONCE_LEN, SOLUTION_LEN};
use crate::notoriety::token::{self, Challenge, Sealer, Token, ID_LEN};
use crate::notoriety::wire::{change_digest, ClientMsg, RelayMsg};
use crate::notoriety::Level;

/// Brake of one level: one event per `every` seconds, and `burst` at once.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rate {
    pub every: f64,
    pub burst: f64,
}

/// Rule to go up one level: `events` accepted, and at least `after` seconds at
/// the current level, without a gap longer than `idle_forget`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Promotion {
    pub events: u32,
    pub after: u64,
}

/// Settings of the relay part.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// Effort of the calculation (average number of Equi-X solutions).
    pub effort: u32,
    /// Seconds to send a solution after the challenge.
    pub challenge_ttl: u64,
    /// Seconds a token stays valid. A token is renewed when it is presented after
    /// half of its life.
    pub token_life: u64,
    /// Seconds without an event after which a row of the rate list is forgotten.
    pub idle_forget: u64,
    /// Key changes allowed per hour and per token.
    pub max_changes_per_hour: u8,
    /// Brakes of the levels low and medium. Level high has no brake.
    pub low: Rate,
    pub medium: Rate,
    /// Rules to go from low to medium, and from medium to high.
    pub to_medium: Promotion,
    pub to_high: Promotion,
    /// Most rows in the rate list, and most numbers in the spent list.
    pub max_rows: usize,
    pub max_spent: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            effort: 1000,
            challenge_ttl: 600,
            token_life: 30 * 86_400,
            idle_forget: 3_600,
            max_changes_per_hour: 2,
            low: Rate {
                every: 30.0,
                burst: 3.0,
            },
            medium: Rate {
                every: 10.0,
                burst: 5.0,
            },
            to_medium: Promotion {
                events: 10,
                after: 1_800,
            },
            to_high: Promotion {
                events: 50,
                after: 86_400,
            },
            max_rows: 1_000_000,
            max_spent: 1_000_000,
        }
    }
}

/// One row of the rate list.
#[derive(Clone, Copy, Debug)]
struct Row {
    level: Level,
    /// Tokens of the brake left, and the time they were counted.
    bucket: f64,
    counted: u64,
    /// Last event or presentation.
    last: u64,
    /// Events accepted at this level, and since when the key is at this level.
    progress: u32,
    since: u64,
    /// From the token: issue time, and the key changes of the hour.
    issued: u64,
    change_start: u64,
    changes: u8,
}

/// What the relay does with an event of a covered kind.
#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// Accept. `issued`: the key went up one level; send this message to the
    /// client on the connection of the event.
    Accept {
        level: Level,
        issued: Option<RelayMsg>,
    },
    /// No token for this key (never presented, or forgotten). The relay applies its
    /// policy for events without a token.
    NoToken,
    /// Refuse, with this OK message (`rate-limited: ...`).
    Refuse(String),
}

/// Counters for the stress tool and for the metrics of the relay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub rows: usize,
    pub spent: usize,
    /// Estimate of the memory of both lists, in bytes.
    pub bytes: usize,
}

/// The state of the relay part.
pub struct Relay {
    cfg: Config,
    sealer: Sealer,
    rows: HashMap<[u8; 32], Row>,
    spent: HashMap<[u8; ID_LEN], u64>,
    last_purge: u64,
    secp: Secp256k1<VerifyOnly>,
}

fn parse_key(hex_key: &str) -> Option<[u8; 32]> {
    let mut k = [0u8; 32];
    hex::decode_to_slice(hex_key, &mut k).ok()?;
    XOnlyPublicKey::from_slice(&k).ok()?;
    Some(k)
}

fn verify_sig(
    secp: &Secp256k1<VerifyOnly>,
    digest: &[u8; 32],
    sig_hex: &str,
    key: &[u8; 32],
) -> bool {
    let (Ok(sig), Ok(pk)) = (
        hex::decode(sig_hex)
            .ok()
            .and_then(|b| schnorr::Signature::from_slice(&b).ok())
            .ok_or(()),
        XOnlyPublicKey::from_slice(key),
    ) else {
        return false;
    };
    let Ok(msg) = Message::from_slice(digest) else {
        return false;
    };
    secp.verify_schnorr(&sig, &msg, &pk).is_ok()
}

impl Relay {
    /// `secret`: 32 bytes known only to the relay. Keep it across restarts, or the
    /// tokens already given become invalid.
    #[must_use]
    pub fn new(cfg: Config, secret: &[u8; 32]) -> Self {
        Self {
            cfg,
            sealer: Sealer::new(secret),
            rows: HashMap::new(),
            spent: HashMap::new(),
            last_purge: 0,
            secp: Secp256k1::verification_only(),
        }
    }

    /// New settings; the lists are kept.
    pub fn set_config(&mut self, cfg: Config) {
        self.cfg = cfg;
    }

    #[must_use]
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Answer a message of the client.
    pub fn handle(&mut self, msg: &ClientMsg, now: u64) -> RelayMsg {
        self.purge_now_and_then(now);
        match msg {
            ClientMsg::Challenge { pubkey } => self.challenge(pubkey, now),
            ClientMsg::Solve {
                challenge,
                nonce,
                solution,
            } => self.solve(challenge, nonce, solution, now),
            ClientMsg::Present { token } => self.present(token, now),
            ClientMsg::Change {
                token,
                new_pubkey,
                sig_old,
                sig_new,
            } => self.change(token, new_pubkey, sig_old, sig_new, now),
        }
    }

    fn refused(pubkey: &str, reason: &str) -> RelayMsg {
        RelayMsg::Refused {
            pubkey: pubkey.to_owned(),
            reason: reason.to_owned(),
        }
    }

    fn challenge(&self, pubkey: &str, now: u64) -> RelayMsg {
        let Some(k) = parse_key(pubkey) else {
            return Self::refused(pubkey, "invalid: bad public key");
        };
        RelayMsg::Challenge {
            pubkey: pubkey.to_owned(),
            challenge: self.sealer.seal_challenge(&Challenge {
                pubkey: k,
                expires: now + self.cfg.challenge_ttl,
            }),
            effort: self.cfg.effort,
        }
    }

    fn solve(&mut self, challenge: &str, nonce: &str, solution: &str, now: u64) -> RelayMsg {
        let Some(c) = self.sealer.open_challenge(challenge) else {
            return Self::refused("", "invalid: unknown challenge");
        };
        let pubkey = hex::encode(c.pubkey);
        if now > c.expires {
            return Self::refused(&pubkey, "invalid: challenge expired");
        }
        let mut proof = Proof {
            nonce: [0; NONCE_LEN],
            solution: [0; SOLUTION_LEN],
        };
        if hex::decode_to_slice(nonce, &mut proof.nonce).is_err()
            || hex::decode_to_slice(solution, &mut proof.solution).is_err()
            || !pow::verify(&token::seed_of(challenge), self.cfg.effort, &proof)
        {
            return Self::refused(&pubkey, "invalid: wrong solution");
        }
        let t = Token {
            id: token::new_id(),
            pubkey: c.pubkey,
            level: Level::Low,
            issued: now,
            change_start: now,
            changes: 0,
        };
        if let Err(r) = self.set_row(&t, now) {
            return Self::refused(&pubkey, r);
        }
        RelayMsg::Issued {
            pubkey,
            token: self.sealer.seal_token(&t),
            level: t.level,
        }
    }

    /// Open a token and check its life and the spent list.
    /// The error gives the key of the token when the relay could read it.
    fn valid_token(&self, sealed: &str, now: u64) -> Result<Token, (String, &'static str)> {
        let t = self
            .sealer
            .open_token(sealed)
            .ok_or((String::new(), "invalid: unknown token"))?;
        if now >= t.issued.saturating_add(self.cfg.token_life) {
            return Err((hex::encode(t.pubkey), "invalid: token expired"));
        }
        if self.spent.contains_key(&t.id) {
            return Err((hex::encode(t.pubkey), "invalid: token already exchanged"));
        }
        Ok(t)
    }

    /// Put or refresh the row of the token's key.
    fn set_row(&mut self, t: &Token, now: u64) -> Result<(), &'static str> {
        if !self.rows.contains_key(&t.pubkey) && self.rows.len() >= self.cfg.max_rows {
            self.purge(now);
            if self.rows.len() >= self.cfg.max_rows {
                return Err("rate-limited: relay full, try later");
            }
        }
        let burst = self.rate(t.level).map_or(0.0, |r| r.burst);
        let row = self.rows.entry(t.pubkey).or_insert(Row {
            level: t.level,
            bucket: burst,
            counted: now,
            last: now,
            progress: 0,
            since: now,
            issued: t.issued,
            change_start: t.change_start,
            changes: t.changes,
        });
        row.last = now;
        if t.level > row.level || t.issued > row.issued {
            if t.level > row.level {
                row.level = t.level;
                row.progress = 0;
                row.since = now;
            }
            row.issued = t.issued;
            row.change_start = t.change_start;
            row.changes = t.changes;
        }
        Ok(())
    }

    fn present(&mut self, sealed: &str, now: u64) -> RelayMsg {
        let t = match self.valid_token(sealed, now) {
            Ok(t) => t,
            Err((k, r)) => return Self::refused(&k, r),
        };
        let pubkey = hex::encode(t.pubkey);
        if let Err(r) = self.set_row(&t, now) {
            return Self::refused(&pubkey, r);
        }
        let level = self.rows[&t.pubkey].level;
        // Renewal after half of the life: same key, same level, new life.
        if now - t.issued >= self.cfg.token_life / 2 || level > t.level {
            return self.issue(t.pubkey, now);
        }
        RelayMsg::Accepted { pubkey, level }
    }

    /// A new token for the key of a row, at the level of the row.
    fn issue(&mut self, pubkey: [u8; 32], now: u64) -> RelayMsg {
        let row = self.rows.get_mut(&pubkey).expect("the row was just set");
        row.issued = now;
        let t = Token {
            id: token::new_id(),
            pubkey,
            level: row.level,
            issued: now,
            change_start: row.change_start,
            changes: row.changes,
        };
        RelayMsg::Issued {
            pubkey: hex::encode(pubkey),
            token: self.sealer.seal_token(&t),
            level: t.level,
        }
    }

    fn change(
        &mut self,
        sealed: &str,
        new_pubkey: &str,
        sig_old: &str,
        sig_new: &str,
        now: u64,
    ) -> RelayMsg {
        let Some(new_key) = parse_key(new_pubkey) else {
            return Self::refused(new_pubkey, "invalid: bad public key");
        };
        let mut t = match self.valid_token(sealed, now) {
            Ok(t) => t,
            Err((_, r)) => return Self::refused(new_pubkey, r),
        };
        let digest = change_digest(sealed, &new_key);
        if !verify_sig(&self.secp, &digest, sig_old, &t.pubkey)
            || !verify_sig(&self.secp, &digest, sig_new, &new_key)
        {
            return Self::refused(new_pubkey, "invalid: wrong signature");
        }
        if now.saturating_sub(t.change_start) >= 3_600 {
            t.change_start = now;
            t.changes = 0;
        }
        if t.changes >= self.cfg.max_changes_per_hour {
            return Self::refused(new_pubkey, "rate-limited: too many key changes this hour");
        }
        if self.spent.len() >= self.cfg.max_spent {
            self.purge(now);
            if self.spent.len() >= self.cfg.max_spent {
                return Self::refused(new_pubkey, "rate-limited: relay full, try later");
            }
        }
        self.spent
            .insert(t.id, t.issued.saturating_add(self.cfg.token_life));
        // The level and its progress follow the identity; the old key is forgotten.
        let old_row = self.rows.remove(&t.pubkey);
        let new = Token {
            id: token::new_id(),
            pubkey: new_key,
            level: t.level.max(old_row.map_or(t.level, |r| r.level)),
            issued: now,
            change_start: t.change_start,
            changes: t.changes + 1,
        };
        if let Err(r) = self.set_row(&new, now) {
            return Self::refused(new_pubkey, r);
        }
        if let (Some(old), Some(row)) = (old_row, self.rows.get_mut(&new_key)) {
            row.bucket = old.bucket;
            row.counted = old.counted;
            if old.level == new.level {
                row.progress = old.progress;
                row.since = old.since;
            }
        }
        RelayMsg::Issued {
            pubkey: new_pubkey.to_owned(),
            token: self.sealer.seal_token(&new),
            level: new.level,
        }
    }

    fn rate(&self, level: Level) -> Option<Rate> {
        match level {
            Level::None => Some(self.cfg.low),
            Level::Low => Some(self.cfg.low),
            Level::Medium => Some(self.cfg.medium),
            Level::High => None,
        }
    }

    fn promotion(&self, level: Level) -> Option<Promotion> {
        match level {
            Level::Low => Some(self.cfg.to_medium),
            Level::Medium => Some(self.cfg.to_high),
            Level::None | Level::High => None,
        }
    }

    /// Verdict on an event of a covered kind, signed by `pubkey` (32 bytes, x-only).
    /// The relay calls it after it checked the signature of the event.
    pub fn check_event(&mut self, pubkey: &[u8; 32], now: u64) -> Verdict {
        self.purge_now_and_then(now);
        let idle = self.cfg.idle_forget;
        let Some(row) = self.rows.get(pubkey).copied() else {
            return Verdict::NoToken;
        };
        if now.saturating_sub(row.last) >= idle {
            self.rows.remove(pubkey);
            return Verdict::NoToken;
        }
        let mut row = row;
        if let Some(rate) = self.rate(row.level) {
            let elapsed = now.saturating_sub(row.counted) as f64;
            row.bucket = (row.bucket + elapsed / rate.every).min(rate.burst);
            row.counted = now;
            if row.bucket < 1.0 {
                let wait = ((1.0 - row.bucket) * rate.every).ceil();
                self.rows.insert(*pubkey, row);
                return Verdict::Refuse(format!(
                    "rate-limited: notoriety {}, wait {wait} s",
                    row.level.name()
                ));
            }
            row.bucket -= 1.0;
        }
        row.last = now;
        row.progress = row.progress.saturating_add(1);
        let mut issued = None;
        if let Some(p) = self.promotion(row.level) {
            if row.progress >= p.events && now.saturating_sub(row.since) >= p.after {
                row.level = row.level.up();
                row.progress = 0;
                row.since = now;
                row.bucket = self.rate(row.level).map_or(0.0, |r| r.burst);
                self.rows.insert(*pubkey, row);
                issued = Some(self.issue(*pubkey, now));
                row = self.rows[pubkey];
            }
        }
        self.rows.insert(*pubkey, row);
        Verdict::Accept {
            level: row.level,
            issued,
        }
    }

    /// Level of a key for the readers' filter. `Level::None`: no row.
    #[must_use]
    pub fn level_of(&self, pubkey: &[u8; 32], now: u64) -> Level {
        self.rows
            .get(pubkey)
            .filter(|r| now.saturating_sub(r.last) < self.cfg.idle_forget)
            .map_or(Level::None, |r| r.level)
    }

    fn purge_now_and_then(&mut self, now: u64) {
        if now.saturating_sub(self.last_purge) >= 60 {
            self.purge(now);
        }
    }

    /// Forget idle rows and spent numbers past their token's life.
    pub fn purge(&mut self, now: u64) {
        let idle = self.cfg.idle_forget;
        self.rows.retain(|_, r| now.saturating_sub(r.last) < idle);
        self.spent.retain(|_, until| now < *until);
        self.last_purge = now;
    }

    /// Size of both lists.
    #[must_use]
    pub fn stats(&self) -> Stats {
        // A hash map entry: the key, the value, and about one control byte; the
        // table keeps up to 1/8 empty.
        let row = (32 + std::mem::size_of::<Row>() + 1) * 8 / 7;
        let spent = (ID_LEN + 8 + 1) * 8 / 7;
        Stats {
            rows: self.rows.len(),
            spent: self.spent.len(),
            bytes: self.rows.capacity() * row + self.spent.capacity() * spent,
        }
    }
}
