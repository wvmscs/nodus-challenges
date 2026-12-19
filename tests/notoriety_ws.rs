// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later

//! Notoriety tokens through a running relay: TOKEN messages, events braked by
//! level, `token-required:` and the readers' filter `min_level`. One test only in
//! this file: notoriety keeps its state for the whole process.

use anyhow::{anyhow, Result};
use bitcoin_hashes::{sha256, Hash};
use futures::{SinkExt, StreamExt};
use nostr_rs_relay::notoriety::pow::{self, NONCE_LEN};
use nostr_rs_relay::notoriety::token::seed_of;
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

/// The NIP-11 document, by a plain HTTP request.
async fn nip11(port: u16) -> Result<Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
    s.write_all(
        b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept: application/nostr+json\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let mut out = String::new();
    s.read_to_string(&mut out).await?;
    let body = &out[out.find('{').ok_or_else(|| anyhow!("no body: {out}"))?..];
    let end = body.rfind('}').ok_or_else(|| anyhow!("no body"))?;
    Ok(serde_json::from_str(&body[..=end])?)
}

/// Send a TOKEN message and read the TOKEN answer.
async fn token(ws: &mut Ws, msg: Value) -> Result<Value> {
    ws.send(Message::Text(msg.to_string())).await?;
    loop {
        let v = next_json(ws, Duration::from_secs(5)).await?;
        if v[0] == "TOKEN" {
            return Ok(v);
        }
    }
}

/// Challenge, calculation, token: returns the ISSUED message.
async fn new_identity(ws: &mut Ws, k: &KeyPair) -> Result<Value> {
    let pk = XOnlyPublicKey::from_keypair(k).to_string();
    let c = token(ws, json!(["TOKEN", "CHALLENGE", pk])).await?;
    assert_eq!(c[1], "CHALLENGE", "{c}");
    let challenge = c[3].as_str().unwrap().to_owned();
    let effort = u32::try_from(c[4].as_u64().unwrap())?;
    let (proof, _) = pow::solve(&seed_of(&challenge), effort, [0; NONCE_LEN], 10_000);
    let proof = proof.expect("solved");
    token(
        ws,
        json!([
            "TOKEN",
            "SOLVE",
            challenge,
            hex::encode(proof.nonce),
            hex::encode(proof.solution)
        ]),
    )
    .await
}

#[tokio::test]
async fn tokens_through_the_relay() -> Result<()> {
    let relay = common::start_relay_with(|s, _| {
        s.flood.key_memory_file = Some(String::new());
        s.notoriety.effort = 2;
        s.notoriety.without_token = "refuse".to_owned();
        s.notoriety.secret_file = Some(String::from("/nonexistent/notoriety.key"));
    })?;
    common::wait_for_healthy_relay(&relay).await?;
    let port = relay.port;

    // NIP-11 announces the tokens.
    let info = nip11(port).await?;
    assert_eq!(info["limitation"]["notoriety"]["effort"], 2, "{info}");
    assert_eq!(info["limitation"]["notoriety"]["token_required"], true);

    let mut readers = subscribe(
        port,
        json!({"kinds": [20000], "#g": ["u0"], "min_level": 1}),
    )
    .await?;

    // Without a token: refused.
    let human = key(0);
    let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{port}")).await?;
    let (ok, msg) = send_and_answer(&mut ws, sign(&human, "bonjour", "red", 0)).await?;
    assert!(!ok && msg.starts_with("token-required:"), "{msg}");

    // With a token: accepted, low level, burst of 3 then braked.
    let issued = new_identity(&mut ws, &human).await?;
    assert_eq!(issued[1], "ISSUED", "{issued}");
    assert_eq!(issued[4], 1);
    for i in 0..3 {
        let (ok, msg) =
            send_and_answer(&mut ws, sign(&human, &format!("bonjour {i}"), "red", 0)).await?;
        assert!(ok, "{msg}");
    }
    let (ok, msg) = send_and_answer(&mut ws, sign(&human, "trop vite", "red", 0)).await?;
    assert!(
        !ok && msg.starts_with("rate-limited: notoriety low"),
        "{msg}"
    );

    // The token works on another connection too, presented privately.
    let tok = issued[3].as_str().unwrap().to_owned();
    let (mut ws2, _) = connect_async(format!("ws://127.0.0.1:{port}")).await?;
    let acc = token(&mut ws2, json!(["TOKEN", "PRESENT", tok])).await?;
    assert_eq!(acc[1], "ACCEPTED", "{acc}");

    // A robot that presents the human's token still cannot post with its key.
    let robot = key(1000);
    let (ok, msg) = send_and_answer(&mut ws2, sign(&robot, "hate", "Aubrey-Plaza", 12)).await?;
    assert!(!ok && msg.starts_with("token-required:"), "{msg}");

    // A malformed TOKEN message gets no answer and does not close the connection.
    ws2.send(Message::Text(r#"["TOKEN","NOPE"]"#.to_owned()))
        .await?;
    let acc = token(&mut ws2, json!(["TOKEN", "PRESENT", issued[3]])).await?;
    assert_eq!(acc[1], "ACCEPTED");

    // The reader with min_level 1 got the 3 messages of the human.
    let seen = drain(&mut readers).await;
    assert_eq!(seen.len(), 3, "{seen:?}");

    relay.shutdown_tx.send(()).ok();
    Ok(())
}
