// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The authorisation of a request (BUD-01, kind 24242), checked in full. blossom-rs
//! checks the kind, the `t` tag, the ID and the signature, and the expiration only when
//! there is one. This server also requires:
//! - an `expiration` tag, in the future;
//! - a `created_at` in the past (a clock difference of [`CLOCK_SKEW`] at most);
//! - for an upload or a deletion, an `x` tag equal to the blob's SHA-256.
//!
//! Kind 27235 (NIP-98), which blossom-rs also accepts, is refused.

use axum::http::HeaderMap;
use base64::Engine as _;
use blossom_rs::protocol::NostrEvent;

/// Seconds an authorisation may be ahead of the server's clock.
pub const CLOCK_SKEW: u64 = 60;

/// The authorisation event in `headers` (`Authorization: Nostr <base64>`).
pub fn event(headers: &HeaderMap) -> Result<NostrEvent, String> {
    let h = headers
        .get("authorization")
        .ok_or("authorization required")?
        .to_str()
        .map_err(|_| "authorization: not text")?;
    let b64 = h
        .strip_prefix("Nostr ")
        .ok_or("authorization: Nostr scheme required")?
        .trim();
    // BUD-01 says base64; clients send it with or without padding, and some in the URL
    // alphabet.
    let e = &base64::engine::general_purpose::STANDARD;
    let json = e
        .decode(b64)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(b64))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(b64))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64))
        .map_err(|_| "authorization: not base64")?;
    serde_json::from_slice(&json).map_err(|_| "authorization: not a Nostr event".into())
}

/// The values of the `x` tags.
pub fn hashes(ev: &NostrEvent) -> Vec<String> {
    ev.tags
        .iter()
        .filter(|t| t.len() >= 2 && t[0] == "x")
        .map(|t| t[1].to_ascii_lowercase())
        .collect()
}

/// Checks `ev` for `action` (`upload`, `delete`, `list`) at time `now`.
pub fn check(ev: &NostrEvent, action: &str, now: u64) -> Result<(), String> {
    if ev.kind != 24242 {
        return Err(format!(
            "authorization: kind 24242 required, not {}",
            ev.kind
        ));
    }
    let expiration = ev
        .tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "expiration")
        .and_then(|t| t[1].parse::<u64>().ok())
        .ok_or("authorization: expiration tag required")?;
    if expiration <= now {
        return Err("authorization: expired".into());
    }
    if ev.created_at > now + CLOCK_SKEW {
        return Err("authorization: created in the future".into());
    }
    blossom_rs::auth::verify_blossom_auth(ev, Some(action))
        .map_err(|e| format!("authorization: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use blossom_rs::auth::{build_blossom_auth, Signer};

    fn now() -> u64 {
        crate::register::now()
    }

    #[test]
    fn a_good_authorisation_passes() {
        let s = Signer::generate();
        let ev = build_blossom_auth(&s, "upload", Some(&"a".repeat(64)), None, "");
        assert_eq!(check(&ev, "upload", now()), Ok(()));
        assert_eq!(hashes(&ev), vec!["a".repeat(64)]);
    }

    #[test]
    fn a_wrong_action_an_expiry_or_a_change_is_refused() {
        let s = Signer::generate();
        let ev = build_blossom_auth(&s, "upload", None, None, "");
        assert!(check(&ev, "delete", now()).is_err());
        assert!(check(&ev, "upload", now() + 120).is_err());
        let mut changed = ev.clone();
        changed.content = "other".into();
        assert!(check(&changed, "upload", now()).is_err());
        let mut no_exp = ev;
        no_exp.tags.retain(|t| t[0] != "expiration");
        assert!(check(&no_exp, "upload", now()).is_err());
    }

    #[test]
    fn nip98_is_refused() {
        let s = Signer::generate();
        let mut ev = build_blossom_auth(&s, "upload", None, None, "");
        ev.kind = 27235;
        assert!(check(&ev, "upload", now()).unwrap_err().contains("24242"));
    }
}
