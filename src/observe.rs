// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later

//! Relay observation for B2 qualification campaigns.
//!
//! B2 campaigns observe their own traffic on our private test relay, to check
//! that it conforms to the protocol and that what a relay operator can see
//! does not reveal who talks to whom. This module therefore records everything
//! the relay itself learns, as one JSON object per line:
//!
//! - `connect` / `disconnect`: client connections (IP, origin, user agent);
//! - `req`: subscriptions and their filters (what a client listens for);
//! - `submit`: every event a client sends, with the connection's IP, user
//!   agent and NIP-42 authenticated key, before any admission decision;
//! - `broadcast`: every event the relay accepted and sent to subscribers.
//!
//! Every record carries `at_ms`, the relay's Unix time in milliseconds, for
//! timing analysis. Observation is read-only and best-effort: it never alters,
//! delays or drops relay traffic (records are skipped if the observer cannot
//! keep up). It is off by default and meant for a dedicated test relay, not a
//! public one.

use crate::config::Observation;
use crate::event::Event;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::OnceLock;
use tokio::io::AsyncWriteExt;
use tokio::sync::broadcast;
use tokio::sync::mpsc;
use tracing::{info, warn};

/// Capacity of the queue between connection handlers and the observer.
const QUEUE: usize = 16384;

/// Something the relay learnt from a client connection.
#[derive(Debug, Clone)]
pub enum Observed {
    /// A client connected.
    Connect {
        cid: String,
        ip: String,
        origin: Option<String>,
        user_agent: Option<String>,
    },
    /// A client sent an event (before admission checks).
    Submit {
        cid: String,
        ip: String,
        user_agent: Option<String>,
        /// NIP-42 authenticated key of the connection, hex, if any.
        auth_pubkey: Option<String>,
        event: Event,
    },
    /// A client opened a subscription.
    Req {
        cid: String,
        ip: String,
        sub_id: String,
        filters: Value,
    },
    /// A client disconnected.
    Disconnect {
        cid: String,
        ip: String,
        sent: usize,
        received: usize,
    },
}

/// Sender used by connection handlers; set only when observation is enabled.
static SINK: OnceLock<mpsc::Sender<Observed>> = OnceLock::new();

/// True when observation is running, so callers can skip building records.
#[must_use]
pub fn active() -> bool {
    SINK.get().is_some()
}

/// Hands a record to the observer, if observation is enabled. Never blocks:
/// if the queue is full the record is dropped.
pub fn emit(item: Observed) {
    if let Some(tx) = SINK.get() {
        if tx.try_send(item).is_err() {
            warn!("observation: queue full, record dropped");
        }
    }
}

/// Returns the value of the first `g` (geohash) tag of an event, if present.
fn geohash_of(event: &Event) -> Option<&str> {
    event
        .tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "g")
        .map(|t| t[1].as_str())
}

/// Decides whether an event matches the configured observation filters.
///
/// An empty or absent filter list means "match anything" for that dimension;
/// all configured dimensions must match (logical AND).
fn matches(cfg: &Observation, event: &Event) -> bool {
    if let Some(kinds) = &cfg.kinds {
        if !kinds.is_empty() && !kinds.contains(&event.kind) {
            return false;
        }
    }
    if let Some(authors) = &cfg.authors {
        if !authors.is_empty() && !authors.iter().any(|a| event.pubkey.starts_with(a)) {
            return false;
        }
    }
    if let Some(geohashes) = &cfg.geohashes {
        if !geohashes.is_empty() {
            match geohash_of(event) {
                Some(g) => {
                    if !geohashes.iter().any(|want| g.starts_with(want)) {
                        return false;
                    }
                }
                None => return false,
            }
        }
    }
    true
}

/// Current Unix time in milliseconds (0 if the clock is before the epoch).
fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// The event fields written in `submit` and `broadcast` records.
fn event_json(cfg: &Observation, event: &Event) -> Value {
    let mut v = json!({
        "id": event.id,
        "pubkey": event.pubkey,
        "kind": event.kind,
        "created_at": event.created_at,
        "content_len": event.content.len(),
        "tags": event.tags,
    });
    if let Some(g) = geohash_of(event) {
        v["geohash"] = json!(g);
    }
    if cfg.log_content {
        v["content"] = json!(event.content);
    }
    v
}

/// Builds the log record for an item from a connection, or `None` if the
/// item's event does not match the filters.
fn record_observed(cfg: &Observation, item: &Observed, at_ms: u128) -> Option<Value> {
    let v = match item {
        Observed::Connect {
            cid,
            ip,
            origin,
            user_agent,
        } => json!({
            "type": "connect", "at_ms": at_ms, "cid": cid, "ip": ip,
            "origin": origin, "user_agent": user_agent,
        }),
        Observed::Submit {
            cid,
            ip,
            user_agent,
            auth_pubkey,
            event,
        } => {
            if !matches(cfg, event) {
                return None;
            }
            json!({
                "type": "submit", "at_ms": at_ms, "cid": cid, "ip": ip,
                "user_agent": user_agent, "auth_pubkey": auth_pubkey,
                "event": event_json(cfg, event),
            })
        }
        Observed::Req {
            cid,
            ip,
            sub_id,
            filters,
        } => json!({
            "type": "req", "at_ms": at_ms, "cid": cid, "ip": ip,
            "sub_id": sub_id, "filters": filters,
        }),
        Observed::Disconnect {
            cid,
            ip,
            sent,
            received,
        } => json!({
            "type": "disconnect", "at_ms": at_ms, "cid": cid, "ip": ip,
            "sent": sent, "received": received,
        }),
    };
    Some(v)
}

/// Builds the log record for an accepted (broadcast) event, or `None` if it
/// does not match the filters.
fn record_broadcast(cfg: &Observation, event: &Event, at_ms: u128) -> Option<Value> {
    if !matches(cfg, event) {
        return None;
    }
    Some(json!({ "type": "broadcast", "at_ms": at_ms, "event": event_json(cfg, event) }))
}

/// Starts observation if enabled: installs the sink used by connection
/// handlers and spawns the writer task. Call once, at relay start-up.
pub fn start(
    cfg: &Observation,
    bcast_rx: broadcast::Receiver<Event>,
    shutdown: broadcast::Receiver<()>,
) {
    if !cfg.enabled {
        return;
    }
    let Some(path) = cfg.log_path.clone() else {
        warn!("observation enabled but no log_path set; observer not started");
        return;
    };
    let (tx, rx) = mpsc::channel(QUEUE);
    if SINK.set(tx).is_err() {
        warn!("observation: already started");
        return;
    }
    tokio::task::spawn(run_observer(cfg.clone(), path, rx, bcast_rx, shutdown));
    info!("observation task created");
}

/// Writer task: appends every record to the JSON Lines file until shutdown.
async fn run_observer(
    cfg: Observation,
    path: String,
    mut rx: mpsc::Receiver<Observed>,
    mut bcast_rx: broadcast::Receiver<Event>,
    mut shutdown: broadcast::Receiver<()>,
) {
    let mut file = match tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(Path::new(&path))
        .await
    {
        Ok(f) => f,
        Err(e) => {
            warn!("observation: cannot open log file {}: {:?}", path, e);
            return;
        }
    };
    info!("observation: logging to {}", path);
    loop {
        let record = tokio::select! {
            _ = shutdown.recv() => {
                info!("observation: shutting down");
                let _ = file.flush().await;
                return;
            }
            item = rx.recv() => match item {
                Some(item) => record_observed(&cfg, &item, now_ms()),
                None => return,
            },
            msg = bcast_rx.recv() => match msg {
                Ok(event) => record_broadcast(&cfg, &event, now_ms()),
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    // Best-effort: skip rather than slow the relay down.
                    warn!("observation: lagged, {} broadcast events not observed", n);
                    None
                }
                Err(broadcast::error::RecvError::Closed) => {
                    let _ = file.flush().await;
                    return;
                }
            },
        };
        if let Some(v) = record {
            let mut line = v.to_string();
            line.push('\n');
            if let Err(e) = file.write_all(line.as_bytes()).await {
                warn!("observation: write failed: {:?}", e);
            } else {
                let _ = file.flush().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event_with(kind: u64, pubkey: &str, tags: Vec<Vec<String>>, content: &str) -> Event {
        Event {
            id: "00ff".to_owned(),
            pubkey: pubkey.to_owned(),
            delegated_by: None,
            created_at: 1000,
            kind,
            tags,
            content: content.to_owned(),
            sig: "sig".to_owned(),
            tagidx: None,
        }
    }

    fn cfg(
        kinds: Option<Vec<u64>>,
        authors: Option<Vec<String>>,
        geohashes: Option<Vec<String>>,
    ) -> Observation {
        Observation {
            enabled: true,
            log_path: Some("/tmp/x.jsonl".to_owned()),
            log_content: true,
            kinds,
            authors,
            geohashes,
        }
    }

    #[test]
    fn geohash_tag_is_extracted() {
        let e = event_with(1, "ab", vec![vec!["g".into(), "ejb2b2".into()]], "hi");
        assert_eq!(geohash_of(&e), Some("ejb2b2"));
        let e2 = event_with(1, "ab", vec![vec!["t".into(), "x".into()]], "hi");
        assert_eq!(geohash_of(&e2), None);
    }

    #[test]
    fn empty_filters_match_anything() {
        let e = event_with(1, "ab", vec![], "hi");
        assert!(matches(&cfg(None, None, None), &e));
        assert!(matches(&cfg(Some(vec![]), Some(vec![]), Some(vec![])), &e));
    }

    #[test]
    fn kind_filter_selects() {
        let e = event_with(20420, "ab", vec![], "hi");
        assert!(matches(&cfg(Some(vec![20420]), None, None), &e));
        assert!(!matches(&cfg(Some(vec![1, 4]), None, None), &e));
    }

    #[test]
    fn author_filter_is_a_prefix() {
        let e = event_with(1, "deadbeefcafe", vec![], "hi");
        assert!(matches(&cfg(None, Some(vec!["dead".into()]), None), &e));
        assert!(!matches(&cfg(None, Some(vec!["beef".into()]), None), &e));
    }

    #[test]
    fn geohash_filter_is_a_prefix_and_requires_the_tag() {
        let e = event_with(1, "ab", vec![vec!["g".into(), "ejb2b2".into()]], "hi");
        assert!(matches(&cfg(None, None, Some(vec!["ej".into()])), &e));
        assert!(!matches(&cfg(None, None, Some(vec!["ek".into()])), &e));
        let no_tag = event_with(1, "ab", vec![], "hi");
        assert!(!matches(&cfg(None, None, Some(vec!["ej".into()])), &no_tag));
    }

    #[test]
    fn submit_record_carries_network_metadata() {
        let e = event_with(20420, "ab", vec![vec!["t".into(), "b2-v1".into()]], "AAEC");
        let item = Observed::Submit {
            cid: "c1".into(),
            ip: "10.0.0.7".into(),
            user_agent: Some("ua".into()),
            auth_pubkey: Some("ff".into()),
            event: e,
        };
        let v = record_observed(&cfg(None, None, None), &item, 42).unwrap();
        assert_eq!(v["type"], "submit");
        assert_eq!(v["at_ms"], 42);
        assert_eq!(v["ip"], "10.0.0.7");
        assert_eq!(v["auth_pubkey"], "ff");
        assert_eq!(v["event"]["kind"], 20420);
        assert_eq!(v["event"]["content"], "AAEC");
    }

    #[test]
    fn filters_apply_to_events_not_to_connections() {
        let only_b2 = cfg(Some(vec![20420]), None, None);
        let other = Observed::Submit {
            cid: "c1".into(),
            ip: "1.2.3.4".into(),
            user_agent: None,
            auth_pubkey: None,
            event: event_with(1, "ab", vec![], "x"),
        };
        assert!(record_observed(&only_b2, &other, 0).is_none());
        let conn = Observed::Connect {
            cid: "c1".into(),
            ip: "1.2.3.4".into(),
            origin: None,
            user_agent: None,
        };
        assert!(record_observed(&only_b2, &conn, 0).is_some());
    }

    #[test]
    fn content_is_omitted_when_disabled() {
        let e = event_with(1, "ab", vec![], "secret");
        let mut c = cfg(None, None, None);
        c.log_content = false;
        let v = record_broadcast(&c, &e, 0).unwrap();
        assert!(v["event"].get("content").is_none());
        assert_eq!(v["event"]["content_len"], 6);
    }
}
