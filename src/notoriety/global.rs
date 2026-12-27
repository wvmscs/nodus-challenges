// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The relay part inside nostr-rs-relay: one state for the whole relay, its
//! settings, its secret, and the calls of the server.

use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::{info, warn};

use crate::config::Notoriety;
use crate::notoriety::relay::{Config, Promotion, Rate, Relay, Verdict};
use crate::notoriety::wire::ClientMsg;

struct State {
    relay: Relay,
    enabled: bool,
    kinds: Vec<u64>,
    refuse_without_token: bool,
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn config(n: &Notoriety) -> Config {
    Config {
        effort: n.effort.max(1),
        challenge_ttl: n.challenge_seconds,
        token_life: n.token_days.max(1) * 86_400,
        idle_forget: n.idle_forget_seconds.max(60),
        max_changes_per_hour: n.max_changes_per_hour,
        low: Rate {
            every: n.low_every_seconds.max(0.001),
            burst: n.low_burst.max(1.0),
        },
        medium: Rate {
            every: n.medium_every_seconds.max(0.001),
            burst: n.medium_burst.max(1.0),
        },
        to_medium: Promotion {
            events: n.medium_after_events,
            after: n.medium_after_seconds,
        },
        to_high: Promotion {
            events: n.high_after_events,
            after: n.high_after_seconds,
        },
        max_rows: n.max_rows.max(1_000),
        max_spent: n.max_spent.max(1_000),
    }
}

fn parse_secret(text: &str) -> Option<[u8; 32]> {
    let mut s = [0u8; 32];
    hex::decode_to_slice(text.trim(), &mut s).ok()?;
    Some(s)
}

/// The secret: `NOTORIETY_SECRET`, else the file, made at the first start.
fn secret(n: &Notoriety, data_dir: &str) -> [u8; 32] {
    if let Ok(v) = std::env::var("NOTORIETY_SECRET") {
        if let Some(s) = parse_secret(&v) {
            return s;
        }
        warn!("notoriety: NOTORIETY_SECRET is not 64 hex characters, not used");
    }
    let path = n
        .secret_file
        .clone()
        .unwrap_or_else(|| format!("{}/notoriety.key", data_dir.trim_end_matches('/')));
    if let Some(s) = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| parse_secret(&t))
    {
        return s;
    }
    let s: [u8; 32] = rand::random();
    let written = {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        o.open(&path)
            .and_then(|mut f| f.write_all(hex::encode(s).as_bytes()))
    };
    match written {
        Ok(()) => info!("notoriety: new secret in {}", path),
        Err(e) => warn!(
            "notoriety: secret not saved in {} ({}); tokens end at the next start",
            path, e
        ),
    }
    s
}

/// Start, or apply new settings (SIGHUP): the lists in memory are kept.
pub fn init(n: &Notoriety, data_dir: &str) {
    let cfg = config(n);
    let refuse = n.without_token == "refuse";
    if let Some(m) = STATE.get() {
        let mut s = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        s.relay.set_config(cfg);
        s.enabled = n.enabled;
        s.kinds.clone_from(&n.kinds);
        s.refuse_without_token = refuse;
        info!("notoriety: settings applied (enabled: {})", n.enabled);
        return;
    }
    let secret = secret(n, data_dir);
    info!("notoriety: enabled: {}", n.enabled);
    let _ = STATE.set(Mutex::new(State {
        relay: Relay::new(cfg, &secret),
        enabled: n.enabled,
        kinds: n.kinds.clone(),
        refuse_without_token: refuse,
    }));
}

fn with<T>(f: impl FnOnce(&mut State) -> T) -> Option<T> {
    let m = STATE.get()?;
    let mut s = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !s.enabled {
        return None;
    }
    Some(f(&mut s))
}

/// A client message `["TOKEN",...]`: the reply to send, or `None` when it is not
/// one (or notoriety is off).
#[must_use]
pub fn handle_text(text: &str) -> Option<String> {
    if !text.trim_start().starts_with("[\"TOKEN\"") {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let msg = ClientMsg::from_value(&v)?;
    with(|s| s.relay.handle(&msg, now()).to_json())
}

/// What the server does with an event, after its signature is checked.
#[derive(Debug, PartialEq, Eq)]
pub enum Check {
    /// Not a covered kind, or notoriety off: flood control as before.
    NotCovered,
    /// No token, and the relay accepts it: flood control as before.
    NoToken,
    /// Accepted with a token: flood control does not apply. `send`: a new token to
    /// send to the client first.
    Accept { send: Option<String> },
    /// Refused, with the message of the OK answer (`rate-limited:` or
    /// `token-required:` prefix included).
    Refuse(String),
}

/// Check an event of `pubkey` (hex) and `kind`.
#[must_use]
pub fn check_event(pubkey: &str, kind: u64) -> Check {
    with(|s| {
        if !s.kinds.contains(&kind) {
            return Check::NotCovered;
        }
        let mut k = [0u8; 32];
        if hex::decode_to_slice(pubkey, &mut k).is_err() {
            return Check::NotCovered;
        }
        match s.relay.check_event(&k, now()) {
            Verdict::Accept { issued, .. } => Check::Accept {
                send: issued.map(|m| m.to_json()),
            },
            Verdict::Refuse(m) => Check::Refuse(m),
            Verdict::NoToken if s.refuse_without_token => Check::Refuse(
                "token-required: present a notoriety token (TOKEN message)".to_owned(),
            ),
            Verdict::NoToken => Check::NoToken,
        }
    })
    .unwrap_or(Check::NotCovered)
}

/// Filter field `min_level`: true if the event passes. Only covered kinds are
/// filtered; the level is the author's level now.
#[must_use]
pub fn level_ok(pubkey: &str, kind: u64, min: u8) -> bool {
    with(|s| {
        if !s.kinds.contains(&kind) {
            return true;
        }
        let mut k = [0u8; 32];
        if hex::decode_to_slice(pubkey, &mut k).is_err() {
            return false;
        }
        s.relay.level_of(&k, now()) as u8 >= min
    })
    .unwrap_or(true)
}

/// Rows of the rate list, numbers of the spent list, estimated bytes (metrics).
#[must_use]
pub fn stats() -> (usize, usize, usize) {
    with(|s| {
        let st = s.relay.stats();
        (st.rows, st.spent, st.bytes)
    })
    .unwrap_or((0, 0, 0))
}
