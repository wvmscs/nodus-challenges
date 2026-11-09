// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later

//! Relay observation for B2 cross-test campaigns.
//!
//! Every event that is accepted by the relay is broadcast to its subscribers.
//! This module taps that broadcast and appends each matching event to a JSON
//! Lines file, together with the instant the relay saw it. It lets a B2
//! qualification campaign follow the traffic of the apps under test as it
//! transits the relay, without touching the relay's own behaviour.
//!
//! Observation is read-only: it never alters, delays or drops events, and it is
//! disabled by default. It is meant for a dedicated test relay, not a public
//! one.

use crate::config::Observation;
use crate::event::Event;
use std::path::Path;
use tokio::io::AsyncWriteExt;
use tokio::sync::broadcast::Receiver;
use tracing::{info, warn};

/// One observed event, as written to the log (one JSON object per line).
#[derive(serde::Serialize)]
struct Record<'a> {
    /// Unix time (seconds) at which the relay broadcast the event.
    received_at: u64,
    id: &'a str,
    pubkey: &'a str,
    kind: u64,
    /// The event's own `created_at`.
    created_at: u64,
    /// Value of the first `g` (geohash) tag, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    geohash: Option<&'a str>,
    /// Number of bytes in the event content.
    content_len: usize,
    tags: &'a [Vec<String>],
    /// The event content, omitted when `log_content` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<&'a str>,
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

/// Current Unix time in seconds (0 if the clock is before the epoch).
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Serialises one matching event to a single JSON line (without trailing
/// newline). Returns `None` only if serialisation fails, which should not
/// happen for a well-formed event.
fn record_line(cfg: &Observation, event: &Event) -> Option<String> {
    let record = Record {
        received_at: now_secs(),
        id: &event.id,
        pubkey: &event.pubkey,
        kind: event.kind,
        created_at: event.created_at,
        geohash: geohash_of(event),
        content_len: event.content.len(),
        tags: &event.tags,
        content: if cfg.log_content {
            Some(event.content.as_str())
        } else {
            None
        },
    };
    serde_json::to_string(&record).ok()
}

/// Observation task: subscribes to the relay broadcast and appends every
/// matching event to the configured JSON Lines file.
///
/// The task runs until a shutdown signal is received or the broadcast channel
/// is closed. It is spawned only when observation is enabled.
pub async fn run_observer(
    cfg: Observation,
    mut bcast_rx: Receiver<Event>,
    mut shutdown: Receiver<()>,
) {
    let Some(log_path) = cfg.log_path.clone() else {
        warn!("observation enabled but no log_path set; observer not started");
        return;
    };
    let mut file = match tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(Path::new(&log_path))
        .await
    {
        Ok(f) => f,
        Err(e) => {
            warn!("observation: cannot open log file {}: {:?}", log_path, e);
            return;
        }
    };
    info!("observation: logging matching events to {}", log_path);
    loop {
        tokio::select! {
            _ = shutdown.recv() => {
                info!("observation: shutting down");
                let _ = file.flush().await;
                return;
            }
            msg = bcast_rx.recv() => {
                match msg {
                    Ok(event) => {
                        if !matches(&cfg, &event) {
                            continue;
                        }
                        if let Some(mut line) = record_line(&cfg, &event) {
                            line.push('\n');
                            if let Err(e) = file.write_all(line.as_bytes()).await {
                                warn!("observation: write failed: {:?}", e);
                            } else {
                                let _ = file.flush().await;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        // Observation is best-effort: if it cannot keep up, it
                        // skips events rather than slowing the relay.
                        warn!("observation: lagged, {} events not observed", n);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        info!("observation: broadcast channel closed");
                        let _ = file.flush().await;
                        return;
                    }
                }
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
            created_at: 1000,
            kind,
            tags,
            content: content.to_owned(),
            sig: "sig".to_owned(),
            delegated_by: None,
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
        let e = event_with(20000, "ab", vec![], "hi");
        assert!(matches(&cfg(Some(vec![20000]), None, None), &e));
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
        assert!(matches(&cfg(None, None, Some(vec!["ejb2b2".into()])), &e));
        assert!(!matches(&cfg(None, None, Some(vec!["ek".into()])), &e));
        let no_tag = event_with(1, "ab", vec![], "hi");
        assert!(!matches(&cfg(None, None, Some(vec!["ej".into()])), &no_tag));
    }

    #[test]
    fn all_dimensions_must_match() {
        let e = event_with(1, "deadbeef", vec![vec!["g".into(), "ejb2b2".into()]], "hi");
        assert!(matches(
            &cfg(
                Some(vec![1]),
                Some(vec!["dead".into()]),
                Some(vec!["ej".into()])
            ),
            &e
        ));
        assert!(!matches(
            &cfg(
                Some(vec![2]),
                Some(vec!["dead".into()]),
                Some(vec!["ej".into()])
            ),
            &e
        ));
    }

    #[test]
    fn record_omits_content_when_disabled() {
        let e = event_with(1, "ab", vec![], "secret");
        let mut c = cfg(None, None, None);
        c.log_content = false;
        let line = record_line(&c, &e).unwrap();
        assert!(!line.contains("secret"));
        assert!(line.contains("\"content_len\":6"));
        c.log_content = true;
        let line = record_line(&c, &e).unwrap();
        assert!(line.contains("secret"));
    }
}
