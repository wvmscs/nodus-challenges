// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! blossom2-rs: the Blossom server of NodusRetis (B2). The protocol is blossom-rs's
//! (BUD-01, 02, 06); this program adds the operation rules of B2 ([`rules::Rules`]):
//! - a file of 32 MiB at most, 50 GB of files at most;
//! - a proof of work (NIP-13) on the upload authorisation: 20 bits up to 1 MiB, 24
//!   beyond, against floods (each B2 upload is signed by a new key, through Tor: a limit
//!   per key or per address means nothing);
//! - each file deleted 14 days after it came, never earlier;
//! - from 80 % of the total, 2 more bits of proof of work per 5 %; from 95 %, every new
//!   file refused (« full »): the B2 node then uses its next server.
//!
//! The files are encrypted by the B2 nodes; the server never sees their content.

mod rules;
mod store;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use clap::Parser;

use rules::{Admission, Rules};
use store::{Files, Records};

/// Settings, from the command line or the environment.
#[derive(Parser, Debug)]
#[command(version, about = "Blossom server of NodusRetis (B2)")]
struct Args {
    /// Address to listen on (behind the HTTPS front of the machine).
    #[arg(long, env = "BLOSSOM2_LISTEN", default_value = "127.0.0.1:8000")]
    listen: String,
    /// Public address of the server (https://…), in the addresses it gives.
    #[arg(long, env = "BLOSSOM2_PUBLIC_URL")]
    public_url: String,
    /// Folder of the files.
    #[arg(long, env = "BLOSSOM2_DATA", default_value = "./data")]
    data: String,
    /// One file, at most, in MiB.
    #[arg(long, env = "BLOSSOM2_MAX_FILE_MIB", default_value_t = 32)]
    max_file_mib: u64,
    /// All the files, at most, in GB.
    #[arg(long, env = "BLOSSOM2_MAX_TOTAL_GB", default_value_t = 50)]
    max_total_gb: u64,
    /// Days a file is kept.
    #[arg(long, env = "BLOSSOM2_KEEP_DAYS", default_value_t = 14)]
    keep_days: u64,
}

#[derive(Clone)]
struct Guard {
    rules: Arc<Rules>,
    files: Files,
}

/// A refusal with its reason in `X-Reason` (BUD-01).
fn refuse(status: StatusCode, reason: &str) -> Response {
    tracing::info!("refused: {reason}");
    (
        status,
        [("X-Reason", reason.to_string())],
        axum::Json(serde_json::json!({ "error": reason })),
    )
        .into_response()
}

/// The proof of work of the authorisation event in `headers`, if there is one.
fn auth_pow(headers: &HeaderMap) -> Option<u8> {
    let h = headers.get("authorization")?.to_str().ok()?;
    let b64 = h.strip_prefix("Nostr ")?;
    let json = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64))
        .ok()?;
    let ev: serde_json::Value = serde_json::from_slice(&json).ok()?;
    // blossom-rs checks after us that the ID is the event's and that it is signed.
    Some(rules::leading_zero_bits(ev.get("id")?.as_str()?))
}

fn header_u64(headers: &HeaderMap, name: &str) -> Option<u64> {
    headers.get(name)?.to_str().ok()?.trim().parse().ok()
}

/// The rules of B2, before blossom-rs.
async fn guard(State(g): State<Guard>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    // Not offered: the server fetches nothing for a client, lists nothing, and
    // transforms nothing (the files are encrypted).
    if matches!(path.as_str(), "/mirror" | "/media") || path.starts_with("/list/") {
        return refuse(StatusCode::NOT_FOUND, "not offered by this server");
    }
    let upload = path == "/upload";
    if upload && method == Method::HEAD {
        // BUD-06: « would you take this file? »
        let size = header_u64(req.headers(), "x-content-length").unwrap_or(0);
        return match g.rules.admit(size, g.files.used()) {
            Admission::Pow(bits) => {
                (StatusCode::OK, [("X-Reason", format!("pow: {bits} bits"))]).into_response()
            }
            Admission::Refused(why) if why == "full" => {
                refuse(StatusCode::INSUFFICIENT_STORAGE, &why)
            }
            Admission::Refused(why) => refuse(StatusCode::PAYLOAD_TOO_LARGE, &why),
        };
    }
    if upload && method == Method::PUT {
        let Some(size) = header_u64(req.headers(), "content-length") else {
            return refuse(StatusCode::LENGTH_REQUIRED, "Content-Length required");
        };
        match g.rules.admit(size, g.files.used()) {
            Admission::Refused(why) if why == "full" => {
                return refuse(StatusCode::INSUFFICIENT_STORAGE, &why)
            }
            Admission::Refused(why) => return refuse(StatusCode::PAYLOAD_TOO_LARGE, &why),
            Admission::Pow(bits) => {
                if auth_pow(req.headers()).is_none_or(|got| got < bits) {
                    return refuse(
                        StatusCode::UNAUTHORIZED,
                        &format!("pow: {bits} bits required"),
                    );
                }
            }
        }
    }
    next.run(req).await
}

fn app(rules: Rules, files: Files, records: Records, public_url: &str) -> axum::Router {
    let server = blossom_rs::BlobServer::builder(files.clone(), public_url)
        .database(records)
        .require_auth()
        .max_upload_size(rules.max_file)
        .body_limit(rules.max_file as usize + 1)
        .build();
    let g = Guard {
        rules: Arc::new(rules),
        files,
    };
    server
        .router()
        .layer(axum::middleware::from_fn_with_state(g, guard))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let a = Args::parse();
    let rules = Rules {
        max_file: a.max_file_mib * 1024 * 1024,
        max_total: a.max_total_gb * 1_000_000_000,
        keep: Duration::from_secs(a.keep_days * 24 * 3600),
        ..Rules::default()
    };
    let files = Files::open(&a.data)?;
    let records = Records::default();
    // The files kept long enough go, every hour.
    let (f, r, keep) = (files.clone(), records.clone(), rules.keep);
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(3600));
        loop {
            t.tick().await;
            let gone = f.expired(keep);
            if !gone.is_empty() {
                tracing::info!(
                    "{} file(s) kept {} days: deleted",
                    gone.len(),
                    keep.as_secs() / 86400
                );
            }
            r.forget(&gone);
        }
    });
    tracing::info!(
        "blossom2-rs on {} ({}): {} MiB per file, {} GB in all, kept {} days",
        a.listen,
        a.public_url,
        a.max_file_mib,
        a.max_total_gb,
        a.keep_days
    );
    let app = app(rules, files, records, a.public_url.trim_end_matches('/'));
    let listener = tokio::net::TcpListener::bind(&a.listen).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests;
