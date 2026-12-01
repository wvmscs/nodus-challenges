// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later

//! Event admission under load: the relay answers every event at once, with
//! `OK true` or `OK false "rate-limited: ..."` (NIP-01). It never sleeps, and
//! ephemeral events do not count against the limit of stored events.

use anyhow::{anyhow, Result};
use bitcoin_hashes::{sha256, Hash};
use futures::{SinkExt, StreamExt};
use secp256k1::{KeyPair, Message as SecpMessage, Secp256k1, XOnlyPublicKey};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
mod common;

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn sign(keys: &KeyPair, kind: u64, content: &str) -> Value {
    let pk = XOnlyPublicKey::from_keypair(keys).to_string();
    let created_at = nostr_rs_relay::utils::unix_time();
    let tags = json!([]);
    let canonical = json!([0, pk, created_at, kind, tags, content]).to_string();
    let digest = sha256::Hash::hash(canonical.as_bytes());
    let msg = SecpMessage::from_slice(digest.as_ref()).unwrap();
    let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&msg, keys);
    json!({
        "id": format!("{digest:x}"), "pubkey": pk, "created_at": created_at,
        "kind": kind, "tags": tags, "content": content, "sig": sig.to_string(),
    })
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

async fn connect(port: u16) -> Result<Ws> {
    let (ws, _) = connect_async(format!("ws://127.0.0.1:{port}")).await?;
    Ok(ws)
}

/// Sends `count` events of `kind` without waiting, then collects their `OK`
/// answers: id -> (accepted, message).
async fn burst(
    ws: &mut Ws,
    kind: u64,
    count: usize,
    wait: Duration,
) -> Result<HashMap<String, (bool, String)>> {
    let keys = KeyPair::from_seckey_str(&Secp256k1::new(), &"05".repeat(32))?;
    for i in 0..count {
        let ev = sign(&keys, kind, &format!("event {i}"));
        ws.send(Message::Text(json!(["EVENT", ev]).to_string()))
            .await?;
    }
    let mut answers = HashMap::new();
    while answers.len() < count {
        let v = next_json(ws, wait).await?;
        if v[0] == "OK" {
            let id = v[1].as_str().unwrap_or_default().to_owned();
            let msg = v[3].as_str().unwrap_or_default().to_owned();
            answers.insert(id, (v[2] == json!(true), msg));
        }
    }
    Ok(answers)
}

fn stop(relay: common::Relay) {
    relay.shutdown_tx.send(()).ok();
}

#[tokio::test]
async fn write_limit_refuses_instead_of_sleeping() -> Result<()> {
    // 1 event per second, averaged over one minute: a burst of 60 passes.
    let relay = common::start_relay_with(|s, _| s.limits.messages_per_sec = Some(1))?;
    common::wait_for_healthy_relay(&relay).await?;
    let mut ws = connect(relay.port).await?;

    let start = Instant::now();
    let answers = burst(&mut ws, 1, 80, Duration::from_secs(5)).await?;
    let elapsed = start.elapsed();

    let accepted = answers.values().filter(|(ok, _)| *ok).count();
    let refused: Vec<_> = answers.values().filter(|(ok, _)| !*ok).collect();
    assert!((50..=61).contains(&accepted), "accepted: {accepted}");
    assert_eq!(accepted + refused.len(), 80);
    for (_, msg) in &refused {
        assert!(msg.starts_with("rate-limited:"), "refusal: {msg}");
    }
    // Before, the writer slept about one second for each event over the
    // limit: 20 events took about 20 seconds. The bound leaves room for a slow
    // test machine (debug build).
    assert!(elapsed < Duration::from_secs(10), "elapsed: {elapsed:?}");
    stop(relay);
    Ok(())
}

#[tokio::test]
async fn ephemeral_events_skip_write_limit() -> Result<()> {
    let relay = common::start_relay_with(|s, _| s.limits.messages_per_sec = Some(1))?;
    common::wait_for_healthy_relay(&relay).await?;
    let mut reader = connect(relay.port).await?;
    reader
        .send(Message::Text(
            json!(["REQ", "eph", {"kinds": [20420]}]).to_string(),
        ))
        .await?;
    // wait for EOSE: the subscription is in place
    loop {
        let v = next_json(&mut reader, Duration::from_secs(5)).await?;
        if v[0] == "EOSE" {
            break;
        }
    }
    let mut ws = connect(relay.port).await?;

    let start = Instant::now();
    let answers = burst(&mut ws, 20420, 150, Duration::from_secs(5)).await?;
    let elapsed = start.elapsed();
    let refused: Vec<_> = answers.values().filter(|(ok, _)| !*ok).collect();
    assert!(refused.is_empty(), "refused: {refused:?}");
    // Under the old limit (1 per second), 150 events took about 150 seconds.
    // The bound leaves room for a slow test machine (debug build).
    assert!(elapsed < Duration::from_secs(15), "elapsed: {elapsed:?}");

    // every ephemeral event reaches the subscriber
    let mut seen = 0;
    while seen < 150 {
        let v = next_json(&mut reader, Duration::from_secs(5)).await?;
        if v[0] == "EVENT" && v[1] == "eph" {
            seen += 1;
        }
    }
    stop(relay);
    Ok(())
}

#[tokio::test]
async fn slow_admission_server_does_not_block() -> Result<()> {
    // An admission server that accepts the connection and never answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0")?;
    let silent_port = silent.local_addr()?.port();
    std::thread::spawn(move || {
        let mut held = vec![];
        for s in silent.incoming().flatten() {
            held.push(s);
        }
    });
    let relay = common::start_relay_with(move |s, _| {
        s.grpc.event_admission_server = Some(format!("http://127.0.0.1:{silent_port}"));
        s.grpc.admission_timeout_ms = 300;
        s.limits.admission_concurrency = 1;
        s.limits.max_inflight_events_per_conn = 2;
    })?;
    common::wait_for_healthy_relay(&relay).await?;
    let mut ws = connect(relay.port).await?;

    let start = Instant::now();
    let answers = burst(&mut ws, 1, 6, Duration::from_secs(5)).await?;
    let elapsed = start.elapsed();

    // Two events wait for the admission server; the four others are refused
    // at once, because the connection has two events in flight.
    let accepted = answers.values().filter(|(ok, _)| *ok).count();
    let refused: Vec<_> = answers.values().filter(|(ok, _)| !*ok).collect();
    assert_eq!(accepted, 2, "answers: {answers:?}");
    for (_, msg) in &refused {
        assert!(
            msg.starts_with("rate-limited: too many events"),
            "refusal: {msg}"
        );
    }
    // The admission timeout (300 ms) applies to each of the two events, one
    // after the other (concurrency 1); the relay never hangs.
    assert!(
        elapsed >= Duration::from_millis(550),
        "elapsed: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(3), "elapsed: {elapsed:?}");
    stop(relay);
    Ok(())
}

#[tokio::test]
async fn subscription_limit_closes_instead_of_waiting() -> Result<()> {
    // 2 subscriptions per minute: the third and fourth REQ are refused.
    let relay = common::start_relay_with(|s, _| s.limits.subscriptions_per_min = Some(2))?;
    common::wait_for_healthy_relay(&relay).await?;
    let mut ws = connect(relay.port).await?;

    let start = Instant::now();
    for i in 0..4 {
        ws.send(Message::Text(
            json!(["REQ", format!("s{i}"), {"kinds": [1]}]).to_string(),
        ))
        .await?;
    }
    let (mut eose, mut closed) = (0, 0);
    while eose + closed < 4 {
        let v = next_json(&mut ws, Duration::from_secs(5)).await?;
        if v[0] == "EOSE" {
            eose += 1;
        } else if v[0] == "CLOSED" {
            let msg = v[2].as_str().unwrap_or_default();
            assert!(msg.starts_with("rate-limited:"), "closed: {v}");
            closed += 1;
        }
    }
    assert_eq!((eose, closed), (2, 2));
    // Before, the connection waited about 30 s for each REQ over the limit.
    assert!(start.elapsed() < Duration::from_secs(3));
    stop(relay);
    Ok(())
}
