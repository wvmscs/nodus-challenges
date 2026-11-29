// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The metrics of the server, in the OpenMetrics text format (`GET /metrics`, from the
//! machine itself only).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The counters since the start.
#[derive(Default)]
pub struct Counters {
    pub uploads: AtomicU64,
    pub uploaded_bytes: AtomicU64,
    pub downloads: AtomicU64,
    pub deletions: AtomicU64,
    refusals: Mutex<BTreeMap<String, u64>>,
}

/// The counters, shared.
pub type Metrics = Arc<Counters>;

impl Counters {
    pub fn add(c: &AtomicU64, n: u64) {
        c.fetch_add(n, Ordering::Relaxed);
    }

    /// A refusal, counted by its kind (the first word of the reason: `pow`, `full`…).
    pub fn refused(&self, reason: &str) {
        let kind: String = reason
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find(|w| !w.is_empty())
            .unwrap_or("other")
            .chars()
            .take(24)
            .collect();
        *self
            .refusals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(kind)
            .or_default() += 1;
    }

    /// The text of `/metrics`.
    pub fn render(
        &self,
        used: u64,
        max: u64,
        files: u64,
        blocked: u64,
        quarantined: u64,
    ) -> String {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let mut out = String::new();
        let mut one = |name: &str, kind: &str, help: &str, v: u64| {
            out.push_str(&format!(
                "# TYPE {name} {kind}\n# HELP {name} {help}\n{name}{} {v}\n",
                if kind == "counter" { "_total" } else { "" }
            ));
        };
        one(
            "blossom2_bytes_used",
            "gauge",
            "Bytes of all the blobs.",
            used,
        );
        one(
            "blossom2_bytes_max",
            "gauge",
            "Bytes of all the blobs, at most.",
            max,
        );
        one("blossom2_blobs", "gauge", "Blobs kept.", files);
        one(
            "blossom2_blocked_keys",
            "gauge",
            "Depositor keys on the black list.",
            blocked,
        );
        one(
            "blossom2_quarantined",
            "gauge",
            "Blobs in quarantine.",
            quarantined,
        );
        one(
            "blossom2_uploads",
            "counter",
            "Blobs taken.",
            g(&self.uploads),
        );
        one(
            "blossom2_uploaded_bytes",
            "counter",
            "Bytes taken.",
            g(&self.uploaded_bytes),
        );
        one(
            "blossom2_downloads",
            "counter",
            "Blobs served.",
            g(&self.downloads),
        );
        one(
            "blossom2_deletions",
            "counter",
            "Deletions by a depositor.",
            g(&self.deletions),
        );
        out.push_str("# TYPE blossom2_refusals counter\n# HELP blossom2_refusals Requests refused, by reason.\n");
        for (k, v) in self
            .refusals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            out.push_str(&format!("blossom2_refusals_total{{reason=\"{k}\"}} {v}\n"));
        }
        out.push_str("# EOF\n");
        out
    }
}
