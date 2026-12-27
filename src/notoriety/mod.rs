// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! Notoriety tokens: the relay part of the reference algorithm.
//!
//! A new identity pays one calculation (Equi-X, about 10 seconds on a phone). The
//! relay gives it a token. The token holds the notoriety of the identity. The
//! notoriety sets how fast the identity may post. It goes up only by posting. The
//! identity keeps it when it changes its key. See `docs/notoriety.md`.
//!
//! - [`pow`]: the calculation (the relay verifies; `solve` serves the tests and
//!   the stress tool).
//! - [`token`]: challenges and tokens, sealed with a secret of the relay.
//! - [`wire`]: the messages between the client and the relay.
//! - [`relay`]: the relay part, without input or output.
//! - [`global`]: the relay part inside nostr-rs-relay.

pub mod global;
pub mod pow;
pub mod relay;
pub mod token;
pub mod wire;

/// Notoriety of an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Level {
    /// No token: the key never presented one, or the relay forgot it.
    None = 0,
    /// After the calculation. Brake: 1 event per 30 s, burst of 3.
    Low = 1,
    /// Brake: 1 event per 10 s, burst of 5.
    Medium = 2,
    /// No brake.
    High = 3,
}

impl Level {
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Low),
            2 => Some(Self::Medium),
            3 => Some(Self::High),
            _ => None,
        }
    }

    /// The next level up (`High` stays `High`).
    #[must_use]
    pub fn up(self) -> Self {
        match self {
            Self::None => Self::Low,
            Self::Low => Self::Medium,
            Self::Medium | Self::High => Self::High,
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}
