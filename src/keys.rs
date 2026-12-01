// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! Nostr keys for the administrator: the configuration accepts `npub`/`nsec` as well as
//! hex, `nostr-rs-relay key generate` makes a key pair, and the NIP-29 key of the relay
//! is created once and kept in the data folder when the environment does not give it.

use bech32::{FromBase32, ToBase32, Variant};
use secp256k1::{rand, KeyPair, Secp256k1, SecretKey, XOnlyPublicKey};
use std::io::Write as _;
use std::path::Path;

/// A key pair, in hex and in NIP-19 (`nsec`, `npub`).
pub struct Generated {
    pub secret_hex: String,
    pub public_hex: String,
    pub nsec: String,
    pub npub: String,
}

/// Makes a new key pair.
#[must_use]
pub fn generate() -> Generated {
    let secp = Secp256k1::new();
    let secret_key = SecretKey::new(&mut rand::thread_rng());
    let keypair = KeyPair::from_secret_key(&secp, secret_key);
    let secret: [u8; 32] = *secret_key.as_ref();
    let public = XOnlyPublicKey::from_keypair(&keypair).serialize();
    Generated {
        secret_hex: hex::encode(secret),
        public_hex: hex::encode(public),
        nsec: to_nip19("nsec", &secret),
        npub: to_nip19("npub", &public),
    }
}

fn to_nip19(hrp: &str, bytes: &[u8; 32]) -> String {
    // 32 bytes always encode: the error cannot happen.
    bech32::encode(hrp, bytes.to_base32(), Variant::Bech32).unwrap_or_default()
}

fn from_nip19(hrp: &str, text: &str) -> Result<String, String> {
    let (found, data, _) =
        bech32::decode(text).map_err(|_| format!("{text:?}: not a valid {hrp}"))?;
    if found != hrp {
        return Err(format!("{text:?}: a {found}, not a {hrp}"));
    }
    let bytes =
        Vec::<u8>::from_base32(&data).map_err(|_| format!("{text:?}: not a valid {hrp}"))?;
    if bytes.len() != 32 {
        return Err(format!("{text:?}: not a valid {hrp}"));
    }
    Ok(hex::encode(bytes))
}

fn hex64(text: &str, hrp: &str) -> Result<String, String> {
    if text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(text.to_ascii_lowercase())
    } else {
        Err(format!("{text:?}: not a {hrp} or 64 hex characters"))
    }
}

/// The `npub` of a public key in hex (64 characters, already checked).
#[must_use]
pub fn npub_of_hex(hex: &str) -> String {
    let mut bytes = [0u8; 32];
    match hex::decode_to_slice(hex, &mut bytes) {
        Ok(()) => to_nip19("npub", &bytes),
        Err(_) => String::new(),
    }
}

/// A public key written as `npub1…` or as 64 hex characters, in lower-case hex.
pub fn public_to_hex(text: &str) -> Result<String, String> {
    let t = text.trim();
    if t.starts_with("npub1") {
        from_nip19("npub", t)
    } else {
        hex64(t, "npub")
    }
}

/// A secret key written as `nsec1…` or as 64 hex characters, in lower-case hex.
pub fn secret_to_hex(text: &str) -> Result<String, String> {
    let t = text.trim();
    if t.starts_with("nsec1") {
        from_nip19("nsec", t)
    } else {
        hex64(t, "nsec")
    }
}

/// A prefix of a public key (filters): an `npub` gives the whole key in hex; hex stays.
pub fn prefix_to_hex(text: &str) -> Result<String, String> {
    let t = text.trim();
    if t.starts_with("npub1") {
        from_nip19("npub", t)
    } else {
        Ok(t.to_ascii_lowercase())
    }
}

/// The secret key kept in `path`; made and written there (mode 0600) when the file does not
/// exist yet. The file is in the data folder, so the key survives a restart and a new image.
pub fn load_or_create_secret(path: &Path) -> Result<(String, bool), String> {
    match std::fs::read_to_string(path) {
        Ok(text) => return secret_to_hex(&text).map(|s| (s, false)),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{}: {e}", path.display()));
        }
        Err(_) => {}
    }
    let key = generate();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    writeln!(file, "{}", key.secret_hex).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((key.secret_hex, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
    const NPUB: &str = "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6";

    #[test]
    fn a_public_key_is_read_as_npub_or_hex() {
        assert_eq!(public_to_hex(NPUB).unwrap(), HEX);
        assert_eq!(public_to_hex(&HEX.to_uppercase()).unwrap(), HEX);
        assert!(public_to_hex("abc").is_err());
        assert!(public_to_hex(&generate().nsec).is_err());
    }

    #[test]
    fn a_generated_pair_reads_back() {
        let k = generate();
        assert_eq!(public_to_hex(&k.npub).unwrap(), k.public_hex);
        assert_eq!(secret_to_hex(&k.nsec).unwrap(), k.secret_hex);
        let secp = Secp256k1::new();
        let pair = KeyPair::from_seckey_str(&secp, &k.secret_hex).unwrap();
        assert_eq!(
            XOnlyPublicKey::from_keypair(&pair).to_string(),
            k.public_hex
        );
    }

    #[test]
    fn the_kept_secret_is_made_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nip29.key");
        let (first, made) = load_or_create_secret(&path).unwrap();
        assert!(made);
        let (second, made) = load_or_create_secret(&path).unwrap();
        assert!(!made);
        assert_eq!(first, second);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
