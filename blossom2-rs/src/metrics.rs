// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The metrics of the server, in the OpenMetrics text format (`GET /metrics`, on the
//! endpoints of `BLOSSOM2_METRICS_LISTEN` only).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The upper bounds of the buckets of the request duration, in seconds.
const BOUNDS: [f64; 12] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 10.0, 60.0, 300.0,
];

/// The commit the program was built from (`SOURCE_COMMIT` when it was built).
fn commit() -> &'static str {
    option_env!("SOURCE_COMMIT")
        .filter(|c| !c.is_empty())
        .unwrap_or("unknown")
}

/// What the server checks of itself at each reading of the metrics.
pub struct Ready {
    /// The register answers.
    pub register: bool,
    /// The folder of the files takes a write.
    pub data: bool,
}

/// The counters since the start.
#[derive(Default)]
pub struct Counters {
    pub uploads: AtomicU64,
    pub uploaded_bytes: AtomicU64,
    /// Files served whole (200).
    pub downloads: AtomicU64,
    /// Parts of files served (206): a video player asks several parts for one reading.
    pub range_requests: AtomicU64,
    pub deletions: AtomicU64,
    refusals: Mutex<BTreeMap<String, u64>>,
    /// Requests in each bucket of [`BOUNDS`] (the last one: above every bound).
    durations: [AtomicU64; BOUNDS.len() + 1],
    /// The sum of the request durations, in microseconds.
    duration_us: AtomicU64,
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

    /// A request answered in `d`.
    pub fn request(&self, d: Duration) {
        let s = d.as_secs_f64();
        let i = BOUNDS.iter().position(|b| s <= *b).unwrap_or(BOUNDS.len());
        self.durations[i].fetch_add(1, Ordering::Relaxed);
        self.duration_us.fetch_add(
            u64::try_from(d.as_micros()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// The text of `/metrics`.
    pub fn render(
        &self,
        used: u64,
        max: u64,
        files: u64,
        blocked: u64,
        quarantined: u64,
        ready: &Ready,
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
            "Blobs served whole (a request without a byte range).",
            g(&self.downloads),
        );
        one(
            "blossom2_range_requests",
            "counter",
            "Parts of blobs served (a request with a byte range).",
            g(&self.range_requests),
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
        out.push_str(
            "# TYPE blossom2_request_seconds histogram\n# HELP blossom2_request_seconds Time to answer a request (an upload includes the time to receive the file).\n",
        );
        let mut total = 0;
        for (i, b) in BOUNDS.iter().enumerate() {
            total += g(&self.durations[i]);
            out.push_str(&format!(
                "blossom2_request_seconds_bucket{{le=\"{b}\"}} {total}\n"
            ));
        }
        total += g(&self.durations[BOUNDS.len()]);
        out.push_str(&format!(
            "blossom2_request_seconds_bucket{{le=\"+Inf\"}} {total}\nblossom2_request_seconds_sum {}\nblossom2_request_seconds_count {total}\n",
            g(&self.duration_us) as f64 / 1e6
        ));
        out.push_str("# TYPE blossom2_ready gauge\n# HELP blossom2_ready 1 when this part of the server works: the register answers, the folder of the files takes a write.\n");
        out.push_str(&format!(
            "blossom2_ready{{part=\"register\"}} {}\nblossom2_ready{{part=\"data\"}} {}\n",
            u8::from(ready.register),
            u8::from(ready.data)
        ));
        out.push_str(&format!(
            "# TYPE blossom2_build info\n# HELP blossom2_build Version and source commit of the program.\nblossom2_build_info{{version=\"{}\",commit=\"{}\"}} 1\n",
            env!("CARGO_PKG_VERSION"),
            commit()
        ));
        out.push_str("# EOF\n");
        out
    }
}
