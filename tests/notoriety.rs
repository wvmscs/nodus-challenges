// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! Notoriety tokens, relay part: the path of an identity and the variants of the
//! attack (document "Coût d'une nouvelle identité : le jeton de notoriété").

use nostr_rs_relay::notoriety::pow::{self, NONCE_LEN};
use nostr_rs_relay::notoriety::relay::{Config, Promotion, Relay, Verdict};
use nostr_rs_relay::notoriety::token::seed_of;
use nostr_rs_relay::notoriety::wire::{change_digest, ClientMsg, RelayMsg};
use nostr_rs_relay::notoriety::Level;
use secp256k1::{KeyPair, Message, Secp256k1, XOnlyPublicKey};

fn relay() -> Relay {
    let cfg = Config {
        effort: 2,
        to_medium: Promotion {
            events: 3,
            after: 100,
        },
        to_high: Promotion {
            events: 4,
            after: 200,
        },
        ..Config::default()
    };
    Relay::new(cfg, &[42; 32])
}

fn keypair() -> KeyPair {
    KeyPair::new(&Secp256k1::new(), &mut secp256k1::rand::thread_rng())
}

fn bytes_of(k: &KeyPair) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(k).serialize()
}

fn hex_of(k: &KeyPair) -> String {
    hex::encode(bytes_of(k))
}

fn solve(challenge: &str, effort: u32) -> ClientMsg {
    let start = rand::random::<[u8; NONCE_LEN]>();
    let (proof, _) = pow::solve(&seed_of(challenge), effort, start, 1_000);
    let proof = proof.expect("solved");
    ClientMsg::Solve {
        challenge: challenge.to_owned(),
        nonce: hex::encode(proof.nonce),
        solution: hex::encode(proof.solution),
    }
}

/// A new identity: challenge, calculation, token. Returns the token.
fn new_identity(r: &mut Relay, k: &KeyPair, now: u64) -> String {
    let RelayMsg::Challenge {
        challenge, effort, ..
    } = r.handle(&ClientMsg::Challenge { pubkey: hex_of(k) }, now)
    else {
        panic!("expected a challenge")
    };
    match r.handle(&solve(&challenge, effort), now) {
        RelayMsg::Issued {
            pubkey,
            token,
            level: Level::Low,
        } if pubkey == hex_of(k) => token,
        other => panic!("expected a token, got {other:?}"),
    }
}

fn change(token: &str, old: &KeyPair, new: &KeyPair) -> ClientMsg {
    let secp = Secp256k1::new();
    let msg = Message::from_slice(&change_digest(token, &bytes_of(new))).unwrap();
    ClientMsg::Change {
        token: token.to_owned(),
        new_pubkey: hex_of(new),
        sig_old: hex::encode(secp.sign_schnorr(&msg, old).as_ref()),
        sig_new: hex::encode(secp.sign_schnorr(&msg, new).as_ref()),
    }
}

fn issued_token(m: RelayMsg) -> String {
    match m {
        RelayMsg::Issued { token, .. } => token,
        other => panic!("expected a token, got {other:?}"),
    }
}

#[test]
fn path_of_an_identity() {
    let mut r = relay();
    let k = keypair();
    let mut now = 1_000;
    let token = new_identity(&mut r, &k, now);

    // Low: burst of 3, then 1 per 30 s.
    for _ in 0..3 {
        assert!(matches!(
            r.check_event(&bytes_of(&k), now),
            Verdict::Accept {
                level: Level::Low,
                ..
            }
        ));
    }
    assert!(matches!(
        r.check_event(&bytes_of(&k), now),
        Verdict::Refuse(m) if m.starts_with("rate-limited:")
    ));

    // After 100 s and 3 events: medium, with a new token.
    now += 120;
    let Verdict::Accept {
        level: Level::Medium,
        issued: Some(msg),
    } = r.check_event(&bytes_of(&k), now)
    else {
        panic!("expected the promotion to medium")
    };
    let medium = issued_token(msg);
    assert_ne!(medium, token);
    assert_eq!(r.level_of(&bytes_of(&k), now), Level::Medium);

    // One hour of silence: the row is forgotten, the token keeps the level.
    now += 3_600;
    assert_eq!(r.check_event(&bytes_of(&k), now), Verdict::NoToken);
    assert_eq!(r.level_of(&bytes_of(&k), now), Level::None);
    assert_eq!(
        r.handle(&ClientMsg::Present { token: medium }, now),
        RelayMsg::Accepted {
            pubkey: hex_of(&k),
            level: Level::Medium
        }
    );
    assert!(matches!(
        r.check_event(&bytes_of(&k), now),
        Verdict::Accept {
            level: Level::Medium,
            ..
        }
    ));
}

#[test]
fn a_token_is_renewed_after_half_of_its_life() {
    let mut r = relay();
    let k = keypair();
    let token = new_identity(&mut r, &k, 0);
    let half = r.config().token_life / 2;
    assert!(matches!(
        r.handle(
            &ClientMsg::Present {
                token: token.clone()
            },
            10
        ),
        RelayMsg::Accepted { .. }
    ));
    let renewed = issued_token(r.handle(&ClientMsg::Present { token }, half));
    let life = r.config().token_life;
    // Past the life of the first token, the renewed one still works.
    assert!(!matches!(
        r.handle(&ClientMsg::Present { token: renewed }, life + 10),
        RelayMsg::Refused { .. }
    ));
}

#[test]
fn key_change_keeps_the_level_and_spends_the_old_token() {
    let mut r = relay();
    let k1 = keypair();
    let now = 1_000;
    let t1 = new_identity(&mut r, &k1, now);

    let k2 = keypair();
    let t2 = issued_token(r.handle(&change(&t1, &k1, &k2), now));
    assert_eq!(
        r.level_of(&bytes_of(&k1), now),
        Level::None,
        "old key forgotten"
    );
    assert_eq!(r.level_of(&bytes_of(&k2), now), Level::Low);

    // Variant 4: the old token again.
    assert!(matches!(
        r.handle(&ClientMsg::Present { token: t1.clone() }, now),
        RelayMsg::Refused { reason, .. } if reason.contains("already exchanged")
    ));
    assert!(matches!(
        r.handle(&change(&t1, &k1, &keypair()), now),
        RelayMsg::Refused { reason, .. } if reason.contains("already exchanged")
    ));

    // Variant 5: a key change for each message: 2 per hour, then refused.
    let k3 = keypair();
    let t3 = issued_token(r.handle(&change(&t2, &k2, &k3), now + 10));
    let k4 = keypair();
    assert!(matches!(
        r.handle(&change(&t3, &k3, &k4), now + 20),
        RelayMsg::Refused { reason, .. } if reason.contains("too many key changes")
    ));
    // One hour later it is allowed again.
    assert!(matches!(
        r.handle(&change(&t3, &k3, &k4), now + 3_700),
        RelayMsg::Issued { .. }
    ));
    assert_eq!(r.stats().spent, 3);
}

#[test]
fn a_copied_token_does_not_cover_another_key() {
    // Variant 3: the robot presents the token of a human, then signs with its key.
    let mut r = relay();
    let h = keypair();
    let token = new_identity(&mut r, &h, 1_000);
    let robot = keypair();
    assert!(matches!(
        r.handle(&ClientMsg::Present { token }, 1_001),
        RelayMsg::Accepted { pubkey, .. } if pubkey == hex_of(&h)
    ));
    assert_eq!(r.check_event(&bytes_of(&robot), 1_001), Verdict::NoToken);
}

#[test]
fn a_key_change_needs_both_signatures() {
    let mut r = relay();
    let k1 = keypair();
    let token = new_identity(&mut r, &k1, 1_000);
    let k2 = keypair();
    let ClientMsg::Change {
        token,
        new_pubkey,
        sig_old,
        ..
    } = change(&token, &k1, &k2)
    else {
        unreachable!()
    };
    let forged = ClientMsg::Change {
        token,
        new_pubkey,
        sig_old: sig_old.clone(),
        sig_new: sig_old,
    };
    assert!(matches!(
        r.handle(&forged, 1_000),
        RelayMsg::Refused { reason, .. } if reason.contains("signature")
    ));
}

#[test]
fn wrong_or_late_solutions_are_refused() {
    // Variant 6: fake results cost the relay one verification each.
    let mut r = relay();
    let k = keypair();
    let RelayMsg::Challenge { challenge, .. } =
        r.handle(&ClientMsg::Challenge { pubkey: hex_of(&k) }, 1_000)
    else {
        panic!()
    };
    let fake = ClientMsg::Solve {
        challenge: challenge.clone(),
        nonce: "00".repeat(16),
        solution: "00".repeat(16),
    };
    assert!(matches!(r.handle(&fake, 1_000), RelayMsg::Refused { .. }));
    assert!(matches!(
        r.handle(&solve(&challenge, 2), 1_000 + 601),
        RelayMsg::Refused { reason, .. } if reason.contains("expired")
    ));
}

#[test]
fn robot_of_december_first_fills_one_hour_of_rows() {
    // Variant 1: a new identity for each message, 50 per minute. After one hour,
    // the list stops growing: here 75 minutes (the document gives 1, 3 and 5 hours).
    let mut r = relay();
    let mut now = 0;
    for _ in 0..75 {
        for _ in 0..50 {
            let k = keypair();
            new_identity(&mut r, &k, now);
            assert!(matches!(
                r.check_event(&bytes_of(&k), now),
                Verdict::Accept {
                    level: Level::Low,
                    ..
                }
            ));
        }
        now += 60;
    }
    r.purge(now);
    let s = r.stats();
    assert!(s.rows <= 3_000, "rows {}", s.rows);
    assert_eq!(s.spent, 0);
}
