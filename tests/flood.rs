// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later

//! Flood control against the robot of 2026-12-01: one new key per message,
//! 12 bits of proof of work, location channel `u0`. One test only in this file:
//! flood control keeps its state for the whole process.

use anyhow::{anyhow, Result};
use bitcoin_hashes::{sha256, Hash};
use futures::{SinkExt, StreamExt};
use secp256k1::{KeyPair, Message as SecpMessage, Secp256k1, XOnlyPublicKey};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
mod common;

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn zero_bits(d: &[u8]) -> u32 {
    let mut n = 0;
    for b in d {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

/// A kind 20000 event of `u0`, with a `nonce` tag of `target` bits mined.
fn sign(keys: &KeyPair, content: &str, nick: &str, target: u32) -> Value {
    let pk = XOnlyPublicKey::from_keypair(keys).to_string();
    let created_at = nostr_rs_relay::utils::unix_time();
    let mut nonce = 0u64;
    loop {
        let tags = json!([
            ["g", "u0"],
            ["n", nick],
            ["nonce", nonce.to_string(), target.to_string()]
        ]);
        let canonical = json!([0, pk, created_at, 20000, tags, content]).to_string();
        let digest = sha256::Hash::hash(canonical.as_bytes());
        if zero_bits(digest.as_ref()) >= target {
            let msg = SecpMessage::from_slice(digest.as_ref()).unwrap();
            let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&msg, keys);
            return json!({
                "id": format!("{digest:x}"), "pubkey": pk, "created_at": created_at,
                "kind": 20000, "tags": tags, "content": content, "sig": sig.to_string(),
            });
        }
        nonce += 1;
    }
}

fn key(i: u32) -> KeyPair {
    let mut sk = [0u8; 32];
    sk[28..].copy_from_slice(&(i + 1).to_be_bytes());
    KeyPair::from_seckey_slice(&Secp256k1::new(), &sk).unwrap()
}

async fn next_json(ws: &mut Ws, wait: Duration) -> Result<Value> {
    loop {
        let m = tokio::time::timeout(wait, ws.next())
            .await
            .map_err(|_| anyhow!("timeout"))?
            .ok_or_else(|| anyhow!("closed"))??;
        if let Message::Text(t) = m {
            return Ok(serde_json::from_str(&t)?);
        }
    }
}

async fn send_and_answer(ws: &mut Ws, ev: Value) -> Result<(bool, String)> {
    ws.send(Message::Text(json!(["EVENT", ev]).to_string()))
        .await?;
    loop {
        let v = next_json(ws, Duration::from_secs(5)).await?;
        if v[0] == "OK" {
            return Ok((
                v[2] == json!(true),
                v[3].as_str().unwrap_or_default().to_owned(),
            ));
        }
    }
}

async fn subscribe(port: u16, filter: Value) -> Result<Ws> {
    let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{port}")).await?;
    ws.send(Message::Text(json!(["REQ", "r", filter]).to_string()))
        .await?;
    loop {
        if next_json(&mut ws, Duration::from_secs(5)).await?[0] == "EOSE" {
            return Ok(ws);
        }
    }
}

/// Events received by a reader until it has been quiet for a moment.
async fn drain(ws: &mut Ws) -> Vec<Value> {
    let mut out = vec![];
    while let Ok(v) = next_json(ws, Duration::from_millis(500)).await {
        if v[0] == "EVENT" {
            out.push(v[2].clone());
        }
    }
    out
}

#[tokio::test]
async fn robot_of_december_first() -> Result<()> {
    let relay = common::start_relay_with(|s, _| {
        s.flood.key_memory_file = Some(String::new());
        // A human key counts as known after 1 second (instead of 10 minutes).
        s.flood.known_after_seconds = 1;
        s.flood.new_keys = 10;
    })?;
    common::wait_for_healthy_relay(&relay).await?;
    let port = relay.port;

    // A human posts first, then waits until the relay knows the key.
    let (mut human, _) = connect_async(format!("ws://127.0.0.1:{port}")).await?;
    let (ok, msg) = send_and_answer(&mut human, sign(&key(0), "bonjour", "red", 0)).await?;
    assert!(ok, "{msg}");
    tokio::time::sleep(Duration::from_millis(2100)).await;

    // Readers: one without flood fields, one with min_key_age.
    let mut plain = subscribe(port, json!({"kinds": [20000], "#g": ["u0"], "since": 0})).await?;
    let mut careful = subscribe(
        port,
        json!({"kinds": [20000], "#g": ["u0"], "min_key_age": 1}),
    )
    .await?;

    // The robot: 40 messages, one new key each, 12 bits.
    let (mut robot, _) = connect_async(format!("ws://127.0.0.1:{port}")).await?;
    let mut accepted = 0;
    let mut pow_refusals = 0;
    for i in 1..=40 {
        let (ok, msg) =
            send_and_answer(&mut robot, sign(&key(1000 + i), "hate", "Aubrey-Plaza", 12)).await?;
        if ok {
            accepted += 1;
        } else {
            assert!(
                msg.starts_with("pow: difficulty ") && msg.ends_with(" is less than 20"),
                "refusal: {msg}"
            );
            pow_refusals += 1;
        }
    }
    // The flood state starts at the 10th new key of the window (the human's key
    // was the first): the robot passes 8 times, then needs 20 bits.
    assert_eq!(accepted, 8, "accepted {accepted}");
    assert_eq!(pow_refusals, 32);

    // The human still writes during the flood.
    let (ok, msg) = send_and_answer(&mut human, sign(&key(0), "encore là", "red", 0)).await?;
    assert!(ok, "{msg}");

    let seen_plain = drain(&mut plain).await;
    let seen_careful = drain(&mut careful).await;
    // Kind 20000 is ephemeral (never stored): the plain reader gets the 8 robot
    // messages and the human's second one.
    assert_eq!(seen_plain.len(), 9, "plain: {}", seen_plain.len());
    // The careful reader gets only the human.
    assert_eq!(seen_careful.len(), 1, "careful: {seen_careful:?}");
    assert_eq!(seen_careful[0]["content"], "encore là");

    relay.shutdown_tx.send(()).ok();
    Ok(())
}
