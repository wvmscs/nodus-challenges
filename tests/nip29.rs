// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later

//! NIP-29 groups seen from clients: a private server is created, a member
//! joins with an invite code, an outsider can neither write nor read, and the
//! relay publishes the group state. One test only: the NIP-29 state is global
//! to the process.

use anyhow::{anyhow, Result};
use bitcoin_hashes::{sha256, Hash};
use futures::{SinkExt, StreamExt};
use nostr_rs_relay::event::Event;
use secp256k1::{KeyPair, Message as SecpMessage, Secp256k1, XOnlyPublicKey};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
mod common;

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Client {
    keys: KeyPair,
    pk: String,
    ws: Ws,
}

fn now() -> u64 {
    nostr_rs_relay::utils::unix_time()
}

fn sign(keys: &KeyPair, kind: u64, tags: Value, content: &str) -> Value {
    let pk = XOnlyPublicKey::from_keypair(keys).to_string();
    let created_at = now();
    let canonical = json!([0, pk, created_at, kind, tags, content]).to_string();
    let digest = sha256::Hash::hash(canonical.as_bytes());
    let msg = SecpMessage::from_slice(digest.as_ref()).unwrap();
    let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&msg, keys);
    json!({
        "id": format!("{digest:x}"), "pubkey": pk, "created_at": created_at,
        "kind": kind, "tags": tags, "content": content, "sig": sig.to_string(),
    })
}

async fn next_json(ws: &mut Ws) -> Result<Value> {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .map_err(|_| anyhow!("timeout"))?
            .ok_or_else(|| anyhow!("closed"))??;
        if let Message::Text(t) = m {
            return Ok(serde_json::from_str(&t)?);
        }
    }
}

impl Client {
    /// Connects and authenticates with NIP-42.
    async fn connect(port: u16, secret: &str) -> Result<Client> {
        let keys = KeyPair::from_seckey_str(&Secp256k1::new(), secret)?;
        let pk = XOnlyPublicKey::from_keypair(&keys).to_string();
        let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{port}")).await?;
        let auth = next_json(&mut ws).await?;
        let challenge = auth[1].as_str().ok_or_else(|| anyhow!("no challenge"))?;
        let ev = sign(
            &keys,
            22242,
            json!([
                ["relay", format!("ws://127.0.0.1:{port}")],
                ["challenge", challenge]
            ]),
            "",
        );
        ws.send(Message::Text(json!(["AUTH", ev]).to_string()))
            .await?;
        let ok = next_json(&mut ws).await?;
        assert_eq!(ok[2], json!(true), "auth refused: {ok}");
        Ok(Client { keys, pk, ws })
    }

    /// Publishes an event and returns the relay's `OK` answer.
    async fn publish(&mut self, kind: u64, tags: Value, content: &str) -> Result<(bool, String)> {
        let ev = sign(&self.keys, kind, tags, content);
        self.ws
            .send(Message::Text(json!(["EVENT", ev]).to_string()))
            .await?;
        loop {
            let v = next_json(&mut self.ws).await?;
            if v[0] == "OK" && v[1] == ev["id"] {
                return Ok((v[2] == json!(true), v[3].as_str().unwrap_or("").to_owned()));
            }
        }
    }

    /// Fetches stored events matching a filter.
    async fn query(&mut self, filter: Value) -> Result<Vec<Event>> {
        self.ws
            .send(Message::Text(json!(["REQ", "q", filter]).to_string()))
            .await?;
        let mut out = vec![];
        loop {
            let v = next_json(&mut self.ws).await?;
            if v[0] == "EOSE" {
                break;
            }
            if v[0] == "EVENT" {
                out.push(serde_json::from_value(v[2].clone())?);
            }
        }
        self.ws
            .send(Message::Text(json!(["CLOSE", "q"]).to_string()))
            .await?;
        Ok(out)
    }
}

#[tokio::test]
async fn private_server_lifecycle() -> Result<()> {
    std::env::set_var("NIP29_RELAY_SECRET", "07".repeat(32));
    let dir = std::env::temp_dir().join(format!("nip29-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let data_dir = dir.to_string_lossy().to_string();
    let settings = move |s: &mut nostr_rs_relay::config::Settings, port: u16| {
        s.database.in_memory = false;
        s.database.data_directory = data_dir.clone();
        s.nip29.enabled = true;
        s.authorization.nip42_auth = true;
        s.info.relay_url = Some(format!("ws://127.0.0.1:{port}"));
    };
    let relay = common::start_relay_with(settings.clone())?;
    common::wait_for_healthy_relay(&relay).await?;
    let port = relay.port;

    let mut alice = Client::connect(port, &"01".repeat(32)).await?;
    let mut bob = Client::connect(port, &"02".repeat(32)).await?;
    let mut eve = Client::connect(port, &"03".repeat(32)).await?;

    // Alice creates a private, closed server.
    let (ok, msg) = alice
        .publish(
            9007,
            json!([
                ["h", "srv1"],
                ["name", "Server"],
                ["private"],
                ["closed"],
                ["restricted"]
            ]),
            "",
        )
        .await?;
    assert!(ok, "create refused: {msg}");
    let (ok, _) = alice.publish(9, json!([["h", "srv1"]]), "hello").await?;
    assert!(ok);

    // Bob cannot join without a code, nor write.
    let (ok, msg) = bob.publish(9021, json!([["h", "srv1"]]), "").await?;
    assert!(!ok && msg.starts_with("restricted"), "{msg}");
    let (ok, _) = bob.publish(9, json!([["h", "srv1"]]), "spam").await?;
    assert!(!ok);

    // Alice creates an invite code; Bob joins with it.
    let (ok, _) = alice
        .publish(9009, json!([["h", "srv1"], ["code", "k3y"]]), "")
        .await?;
    assert!(ok);
    let (ok, msg) = bob
        .publish(9021, json!([["h", "srv1"], ["code", "k3y"]]), "")
        .await?;
    assert!(ok, "join refused: {msg}");
    let (ok, _) = bob.publish(9, json!([["h", "srv1"]]), "hi").await?;
    assert!(ok);

    // Members read the messages; Eve, not a member, reads none.
    let msgs = bob.query(json!({"kinds": [9], "#h": ["srv1"]})).await?;
    assert_eq!(msgs.len(), 2);
    let msgs = eve.query(json!({"kinds": [9], "#h": ["srv1"]})).await?;
    assert!(msgs.is_empty());

    // A connection that did not authenticate is told to (NIP-42), so that its
    // client signs in and asks again.
    let (mut anon, _) = connect_async(format!("ws://127.0.0.1:{port}")).await?;
    let _challenge = next_json(&mut anon).await?;
    anon.send(Message::Text(
        json!(["REQ", "a", {"#h": ["srv1"]}]).to_string(),
    ))
    .await?;
    let closed = next_json(&mut anon).await?;
    assert_eq!(closed[0], "CLOSED", "{closed}");
    assert!(closed[2]
        .as_str()
        .is_some_and(|m| m.starts_with("auth-required:")));

    // The relay publishes the members list, signed with its key, to members.
    let relay_pk = XOnlyPublicKey::from_keypair(&KeyPair::from_seckey_str(
        &Secp256k1::new(),
        &"07".repeat(32),
    )?)
    .to_string();
    let lists = alice
        .query(json!({"kinds": [39002], "#d": ["srv1"], "authors": [relay_pk]}))
        .await?;
    assert_eq!(lists.len(), 1);
    let members: Vec<String> = lists[0].tag_values_by_name("p");
    assert!(members.contains(&alice.pk) && members.contains(&bob.pk));
    let lists = eve.query(json!({"kinds": [39002], "#d": ["srv1"]})).await?;
    assert!(lists.is_empty());
    let meta = eve.query(json!({"kinds": [39000], "#d": ["srv1"]})).await?;
    assert_eq!(meta.len(), 1, "metadata of a non-hidden group is public");

    // Only the relay may sign group state.
    let (ok, _) = eve
        .publish(39002, json!([["d", "srv1"], ["p", eve.pk.clone()]]), "")
        .await?;
    assert!(!ok);

    // A moderator deletes Bob's message; Alice removes Bob.
    let target = bob
        .query(json!({"kinds": [9], "authors": [bob.pk.clone()]}))
        .await?;
    let (ok, _) = alice
        .publish(
            9005,
            json!([["h", "srv1"], ["e", target[0].id.clone()]]),
            "",
        )
        .await?;
    assert!(ok);
    let (ok, _) = alice
        .publish(9001, json!([["h", "srv1"], ["p", bob.pk.clone()]]), "")
        .await?;
    assert!(ok);
    let msgs = alice.query(json!({"kinds": [9], "#h": ["srv1"]})).await?;
    assert_eq!(msgs.len(), 1, "Bob's message is hidden");
    let msgs = bob.query(json!({"kinds": [9], "#h": ["srv1"]})).await?;
    assert!(msgs.is_empty(), "Bob no longer reads the group");

    // After a restart, the state is rebuilt from the stored events: Bob is
    // still out, Alice still reads.
    relay.shutdown_tx.send(()).ok();
    relay.handle.join().ok();
    let relay = common::start_relay_with(settings)?;
    common::wait_for_healthy_relay(&relay).await?;
    let mut alice = Client::connect(relay.port, &"01".repeat(32)).await?;
    let mut bob = Client::connect(relay.port, &"02".repeat(32)).await?;
    let (ok, _) = bob.publish(9, json!([["h", "srv1"]]), "back?").await?;
    assert!(!ok, "a removed member stays removed after a restart");
    let msgs = alice.query(json!({"kinds": [9], "#h": ["srv1"]})).await?;
    assert_eq!(msgs.len(), 1);
    let (ok, _) = alice
        .publish(9, json!([["h", "srv1"]]), "still here")
        .await?;
    assert!(ok);

    relay.shutdown_tx.send(()).ok();
    relay.handle.join().ok();
    std::fs::remove_dir_all(&dir).ok();
    Ok(())
}
