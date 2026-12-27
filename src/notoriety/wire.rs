// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! Messages between the client and the relay, in the JSON array form of NIP-01.
//!
//! Client to relay:
//! - `["TOKEN","CHALLENGE",<pubkey>]`
//! - `["TOKEN","SOLVE",<challenge>,<nonce>,<solution>]`
//! - `["TOKEN","PRESENT",<token>]`
//! - `["TOKEN","CHANGE",<token>,<new pubkey>,<signature by old key>,<signature by new key>]`
//!
//! Relay to client:
//! - `["TOKEN","CHALLENGE",<pubkey>,<challenge>,<effort>]`
//! - `["TOKEN","ISSUED",<pubkey>,<token>,<level>]`
//! - `["TOKEN","ACCEPTED",<pubkey>,<level>]`
//! - `["TOKEN","REFUSED",<pubkey>,<"prefix: message">]`
//!
//! Keys, nonces, solutions and signatures are lower-case hex. Challenges and
//! tokens are the sealed strings of the relay.

use serde_json::{json, Value};

use crate::notoriety::Level;

/// First element of every message of this protocol.
pub const VERB: &str = "TOKEN";

/// A message from the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientMsg {
    Challenge {
        pubkey: String,
    },
    Solve {
        challenge: String,
        nonce: String,
        solution: String,
    },
    Present {
        token: String,
    },
    Change {
        token: String,
        new_pubkey: String,
        sig_old: String,
        sig_new: String,
    },
}

/// A message from the relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayMsg {
    Challenge {
        pubkey: String,
        challenge: String,
        effort: u32,
    },
    Issued {
        pubkey: String,
        token: String,
        level: Level,
    },
    Accepted {
        pubkey: String,
        level: Level,
    },
    Refused {
        pubkey: String,
        reason: String,
    },
}

fn strs(v: &Value) -> Option<Vec<&str>> {
    let a = v.as_array()?;
    if a.len() > 6 {
        return None;
    }
    a.iter().map(Value::as_str).collect()
}

impl ClientMsg {
    #[must_use]
    pub fn to_json(&self) -> String {
        match self {
            Self::Challenge { pubkey } => json!([VERB, "CHALLENGE", pubkey]),
            Self::Solve {
                challenge,
                nonce,
                solution,
            } => json!([VERB, "SOLVE", challenge, nonce, solution]),
            Self::Present { token } => json!([VERB, "PRESENT", token]),
            Self::Change {
                token,
                new_pubkey,
                sig_old,
                sig_new,
            } => json!([VERB, "CHANGE", token, new_pubkey, sig_old, sig_new]),
        }
        .to_string()
    }

    /// Read a client message. `None`: not a message of this protocol, or malformed.
    #[must_use]
    pub fn from_value(v: &Value) -> Option<Self> {
        let a = strs(v)?;
        match a.as_slice() {
            [VERB, "CHALLENGE", p] => Some(Self::Challenge {
                pubkey: (*p).to_owned(),
            }),
            [VERB, "SOLVE", c, n, s] => Some(Self::Solve {
                challenge: (*c).to_owned(),
                nonce: (*n).to_owned(),
                solution: (*s).to_owned(),
            }),
            [VERB, "PRESENT", t] => Some(Self::Present {
                token: (*t).to_owned(),
            }),
            [VERB, "CHANGE", t, p, so, sn] => Some(Self::Change {
                token: (*t).to_owned(),
                new_pubkey: (*p).to_owned(),
                sig_old: (*so).to_owned(),
                sig_new: (*sn).to_owned(),
            }),
            _ => None,
        }
    }
}

impl RelayMsg {
    #[must_use]
    pub fn to_json(&self) -> String {
        match self {
            Self::Challenge {
                pubkey,
                challenge,
                effort,
            } => json!([VERB, "CHALLENGE", pubkey, challenge, effort]),
            Self::Issued {
                pubkey,
                token,
                level,
            } => json!([VERB, "ISSUED", pubkey, token, *level as u8]),
            Self::Accepted { pubkey, level } => json!([VERB, "ACCEPTED", pubkey, *level as u8]),
            Self::Refused { pubkey, reason } => json!([VERB, "REFUSED", pubkey, reason]),
        }
        .to_string()
    }

    /// Read a relay message. `None`: not a message of this protocol, or malformed.
    #[must_use]
    pub fn from_value(v: &Value) -> Option<Self> {
        let a = v.as_array()?;
        if a.first()?.as_str()? != VERB {
            return None;
        }
        let s = |i: usize| a.get(i).and_then(Value::as_str).map(str::to_owned);
        let n = |i: usize| a.get(i).and_then(Value::as_u64);
        match (a.get(1)?.as_str()?, a.len()) {
            ("CHALLENGE", 5) => Some(Self::Challenge {
                pubkey: s(2)?,
                challenge: s(3)?,
                effort: u32::try_from(n(4)?).ok()?,
            }),
            ("ISSUED", 5) => Some(Self::Issued {
                pubkey: s(2)?,
                token: s(3)?,
                level: Level::from_u8(u8::try_from(n(4)?).ok()?)?,
            }),
            ("ACCEPTED", 4) => Some(Self::Accepted {
                pubkey: s(2)?,
                level: Level::from_u8(u8::try_from(n(3)?).ok()?)?,
            }),
            ("REFUSED", 4) => Some(Self::Refused {
                pubkey: s(2)?,
                reason: s(3)?,
            }),
            _ => None,
        }
    }
}

/// What both keys sign for a key change: SHA-256 of
/// `"nostr notoriety change v1\0" || token || new pubkey (32 bytes)`.
#[must_use]
pub fn change_digest(token: &str, new_pubkey: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"nostr notoriety change v1\0");
    h.update(token.as_bytes());
    h.update(new_pubkey);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_messages_round_trip() {
        let msgs = [
            ClientMsg::Challenge {
                pubkey: "ab".into(),
            },
            ClientMsg::Solve {
                challenge: "c".into(),
                nonce: "00".into(),
                solution: "11".into(),
            },
            ClientMsg::Present { token: "t".into() },
            ClientMsg::Change {
                token: "t".into(),
                new_pubkey: "cd".into(),
                sig_old: "e".into(),
                sig_new: "f".into(),
            },
        ];
        for m in msgs {
            let v: Value = serde_json::from_str(&m.to_json()).unwrap();
            assert_eq!(ClientMsg::from_value(&v), Some(m));
        }
    }

    #[test]
    fn relay_messages_round_trip() {
        let msgs = [
            RelayMsg::Challenge {
                pubkey: "ab".into(),
                challenge: "c".into(),
                effort: 9,
            },
            RelayMsg::Issued {
                pubkey: "ab".into(),
                token: "t".into(),
                level: Level::High,
            },
            RelayMsg::Accepted {
                pubkey: "ab".into(),
                level: Level::Low,
            },
            RelayMsg::Refused {
                pubkey: "ab".into(),
                reason: "invalid: bad".into(),
            },
        ];
        for m in msgs {
            let v: Value = serde_json::from_str(&m.to_json()).unwrap();
            assert_eq!(RelayMsg::from_value(&v), Some(m));
        }
    }

    /// Test vector of `docs/notoriety.md`.
    #[test]
    fn change_digest_vector() {
        assert_eq!(
            hex::encode(change_digest("AQ-example-token", &[0x11; 32])),
            "3c85c0aad1bb63b2c81676cb4ef512a5f2ca7acd02bf85199cbd9be88aad648b"
        );
    }

    #[test]
    fn other_messages_are_not_read() {
        let v: Value = serde_json::from_str(r#"["EVENT",{}]"#).unwrap();
        assert_eq!(ClientMsg::from_value(&v), None);
        assert_eq!(RelayMsg::from_value(&v), None);
    }
}
