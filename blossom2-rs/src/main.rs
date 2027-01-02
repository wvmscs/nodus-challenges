// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! blossom2-rs: the Blossom server of NodusRetis (B2). The protocol is blossom-rs's
//! (BUD-01, 02, 06, 12); this program adds the rules of B2 in front of it:
//! - the authorisation is checked in full ([`auth`]); a depositor has a stable key;
//! - a proof of work (NIP-13) on the upload authorisation, against floods ([`rules`]);
//! - a file of 32 MiB at most, 50 GB of files at most, each file deleted 14 days after
//!   it came; from 80 % of the total, more proof of work; from 95 %, « full »;
//! - a durable register of the deposits (blob, key, time, IP address), a black list of
//!   keys and a quarantine ([`register`]);
//! - a depositor lists and deletes its own blobs (BUD-12), with its key only;
//! - metrics on their own endpoints, off unless the host chooses them (`/metrics`).
//!
//! The files are encrypted by the B2 nodes; the server never sees their content.
//! All the thresholds are settings (`BLOSSOM2_*`).

mod auth;
mod check;
mod listen;
mod media;
mod metrics;
mod register;
mod rules;
mod run_as;
mod serve;
mod store;

use std::io::{BufRead, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use clap::{Parser, Subcommand};
use sha2::Digest as _;

use metrics::{Counters, Metrics};
use register::Register;
use rules::{Admission, Rules};
use store::{Files, Records};

/// Settings, from the command line or the environment.
#[derive(Parser, Debug)]
#[command(version, about = "Blossom server of NodusRetis (B2)")]
struct Args {
    /// Where the server listens, as the administrator chooses (the syntax of b2-listen,
    /// several separated by commas): `[2001:db8::1]:8000`, `192.0.2.1:8000`,
    /// `host:8000`, `:8000` (every interface, IPv6 first), `iface:eth0:8000`,
    /// `unix:/run/blossom2.sock`. By default the loopback, IPv6 first: the HTTPS front
    /// of the machine reaches it. `blossom2-rs listen` changes it while the server runs.
    #[arg(
        long,
        env = "BLOSSOM2_LISTEN",
        default_value = "[::1]:8000, 127.0.0.1:8000"
    )]
    listen: String,
    /// Where the server gives its metrics (`GET /metrics`), same syntax as `--listen`.
    /// Empty: no metrics. Never on the endpoints of `--listen`.
    #[arg(long, env = "BLOSSOM2_METRICS_LISTEN", default_value = "")]
    metrics_listen: String,
    /// Public address of the server (https://…), in the addresses it gives.
    #[arg(long, env = "BLOSSOM2_PUBLIC_URL")]
    public_url: Option<String>,
    /// Folder of the files.
    #[arg(long, env = "BLOSSOM2_DATA", default_value = "./data")]
    data: String,
    /// The register (SQLite); default: `register.sqlite` in the folder of the files.
    #[arg(long, env = "BLOSSOM2_REGISTER")]
    register: Option<String>,
    /// Days the register keeps a deposit (the legal duration).
    #[arg(long, env = "BLOSSOM2_REGISTER_DAYS", default_value_t = 365)]
    register_days: u64,
    /// The HTTPS front: addresses whose `X-Forwarded-For` gives the IP address of the
    /// client, comma-separated; `*`: any address (the port is reachable only from the
    /// machine itself).
    #[arg(long, env = "BLOSSOM2_TRUSTED_PROXY", default_value = "")]
    trusted_proxy: String,
    /// One file, at most, in MiB.
    #[arg(long, env = "BLOSSOM2_MAX_FILE_MIB", default_value_t = 32)]
    max_file_mib: u64,
    /// All the files, at most, in GB.
    #[arg(long, env = "BLOSSOM2_MAX_TOTAL_GB", default_value_t = 50)]
    max_total_gb: u64,
    /// Days a file is kept.
    #[arg(long, env = "BLOSSOM2_KEEP_DAYS", default_value_t = 14)]
    keep_days: u64,
    /// Proof of work (bits) of a small file.
    #[arg(long, env = "BLOSSOM2_POW_SMALL", default_value_t = 20)]
    pow_small: u8,
    /// Proof of work (bits) of a larger file.
    #[arg(long, env = "BLOSSOM2_POW_LARGE", default_value_t = 24)]
    pow_large: u8,
    /// A small file, at most, in KiB.
    #[arg(long, env = "BLOSSOM2_POW_SMALL_MAX_KIB", default_value_t = 1024)]
    pow_small_max_kib: u64,
    /// From this share of the total (percent), more proof of work.
    #[arg(long, env = "BLOSSOM2_BUSY_FROM", default_value_t = 80)]
    busy_from: u64,
    /// More proof of work for each step of this many percent.
    #[arg(long, env = "BLOSSOM2_BUSY_STEP", default_value_t = 5)]
    busy_step: u64,
    /// Bits added for each step.
    #[arg(long, env = "BLOSSOM2_BUSY_POW_STEP", default_value_t = 2)]
    busy_pow_step: u8,
    /// From this share of the total (percent), every new file is refused.
    #[arg(long, env = "BLOSSOM2_FULL_FROM", default_value_t = 95)]
    full_from: u64,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

/// The commands of the host (`docker exec blossom2 blossom2-rs <command>`). Without a
/// command: the server.
#[derive(Subcommand, Debug)]
enum Cmd {
    /// Puts a blob in quarantine: no longer served, kept for an authority.
    Quarantine {
        sha256: String,
        #[arg(long, default_value = "")]
        reason: String,
        /// Who asks (logged).
        #[arg(long, default_value = "host")]
        by: String,
        /// No confirmation asked (an agent).
        #[arg(long)]
        yes: bool,
    },
    /// Blocks a depositor key: it deposits nothing more.
    Block {
        pubkey: String,
        #[arg(long, default_value = "")]
        reason: String,
        /// Who blocks (the host, its AI agent): logged.
        #[arg(long, default_value = "host")]
        by: String,
    },
    /// Takes a depositor key off the black list.
    Unblock {
        pubkey: String,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(long, default_value = "host")]
        by: String,
    },
    /// The black list.
    Blocked,
    /// The lines of the register about a blob or a key.
    Register { target: String },
    /// Checks that the server answers as it must (the image's HEALTHCHECK).
    Check,
    /// The metrics.
    Metrics,
    /// Where the server listens. With endpoints: the server listens there at once,
    /// without a restart (kept in the folder of the files, file `listen`); `default`:
    /// back to `BLOSSOM2_LISTEN`. Without: shows the setting.
    Listen { endpoints: Vec<String> },
}

/// What the requests share.
#[derive(Clone)]
struct Guard {
    rules: Arc<Rules>,
    files: Files,
    records: Records,
    register: Register,
    metrics: Metrics,
    public_url: String,
    /// `None`: any address; else the addresses of the HTTPS front.
    trusted: Option<Vec<IpAddr>>,
}

/// A refusal with its reason in `X-Reason` (BUD-01).
fn refuse(g: &Guard, status: StatusCode, reason: &str) -> Response {
    tracing::info!("refused ({status}): {reason}");
    g.metrics.refused(reason);
    (
        status,
        [("X-Reason", reason.to_string())],
        axum::Json(serde_json::json!({ "error": reason })),
    )
        .into_response()
}

fn header_u64(headers: &HeaderMap, name: &str) -> Option<u64> {
    headers.get(name)?.to_str().ok()?.trim().parse().ok()
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The IP address of the client: the one the HTTPS front gives in `X-Forwarded-For`
/// (the last one: the front adds it at the end) when the request comes from the front,
/// else the address of the connection.
fn client_ip(g: &Guard, peer: Option<IpAddr>, headers: &HeaderMap) -> String {
    let from_front = match (&g.trusted, peer) {
        (None, _) => true,
        (Some(list), Some(ip)) => list.contains(&ip),
        (Some(_), None) => false,
    };
    if from_front {
        if let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
        {
            return ip.to_string();
        }
    }
    peer.map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".into())
}

/// Every request: its duration goes to the metrics.
async fn guard(State(g): State<Guard>, req: Request, next: Next) -> Response {
    let start = std::time::Instant::now();
    let metrics = g.metrics.clone();
    let r = rules(g, req, next).await;
    metrics.request(start.elapsed());
    r
}

/// The rules of B2, before blossom-rs.
async fn rules(g: Guard, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    // Not offered: the server fetches nothing for a client, transforms nothing (the
    // files are encrypted), and its state is for the host (`/metrics`, on its own
    // endpoints).
    if matches!(path.as_str(), "/mirror" | "/media" | "/status" | "/metrics") {
        return refuse(&g, StatusCode::NOT_FOUND, "not offered by this server");
    }
    if let Some(key) = path.strip_prefix("/list/") {
        return if method == Method::GET {
            list(&g, key, req.headers())
        } else {
            refuse(&g, StatusCode::METHOD_NOT_ALLOWED, "GET only")
        };
    }
    if path == "/upload" && method == Method::HEAD {
        return preflight(&g, req.headers());
    }
    if path == "/upload" && method == Method::PUT {
        return upload(&g, peer, req, next).await;
    }
    let name = path.trim_start_matches('/');
    let sha = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if is_sha256(&sha) {
        if g.register.is_quarantined(&sha) {
            return refuse(&g, StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, "quarantined");
        }
        if method == Method::DELETE {
            return delete(&g, &sha, req.headers());
        }
        if method == Method::GET || method == Method::HEAD {
            return blob(&g, &sha, method == Method::GET, req).await;
        }
    }
    next.run(req).await
}

/// The type the server gives back for the blob `sha`: the type of its deposit, else the
/// type found in its first bytes; only the types of [`media::SERVED`].
fn kind(g: &Guard, sha: &str) -> &'static str {
    match g.register.mime(sha) {
        Some(t) => media::served(&t),
        None => media::served(media::sniff(&media::head(&g.files.path(sha)))),
    }
}

/// BUD-01 `GET` and `HEAD /<sha256>`: the file with its type, whole or a byte range.
/// `sha` is 64 hexadecimal characters and not in quarantine (checked before).
async fn blob(g: &Guard, sha: &str, get: bool, req: Request) -> Response {
    if g.files.size(sha).is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let r = media::serve(&g.files.path(sha), kind(g, sha), req).await;
    if get {
        match r.status() {
            StatusCode::OK => Counters::add(&g.metrics.downloads, 1),
            StatusCode::PARTIAL_CONTENT => Counters::add(&g.metrics.range_requests, 1),
            _ => {}
        }
    }
    r
}

/// What the server says to a file of `size` bytes, as a refusal or the bits asked.
fn admit(g: &Guard, size: u64) -> Result<u8, Box<Response>> {
    match g.rules.admit(size, g.files.used()) {
        Admission::Pow(bits) => Ok(bits),
        Admission::Refused(why) if why == "full" => {
            Err(Box::new(refuse(g, StatusCode::INSUFFICIENT_STORAGE, &why)))
        }
        Admission::Refused(why) => Err(Box::new(refuse(g, StatusCode::PAYLOAD_TOO_LARGE, &why))),
    }
}

/// BUD-06: « would you take this file? ». The authorisation is optional here; a blocked
/// key is told so at once. A yes carries `X-Keep-Days`: the days the server keeps a file
/// (`BLOSSOM2_KEEP_DAYS`).
fn preflight(g: &Guard, headers: &HeaderMap) -> Response {
    if let Ok(ev) = auth::event(headers) {
        if g.register.is_blocked(&ev.pubkey) {
            return refuse(g, StatusCode::FORBIDDEN, "blocked");
        }
    }
    let size = header_u64(headers, "x-content-length").unwrap_or(0);
    match admit(g, size) {
        Ok(bits) => (
            StatusCode::OK,
            [
                ("X-Reason", format!("pow: {bits} bits")),
                // How long the server keeps a file, so that the sender can say it.
                ("X-Keep-Days", (g.rules.keep.as_secs() / 86_400).to_string()),
            ],
        )
            .into_response(),
        Err(r) => *r,
    }
}

/// BUD-02 `PUT /upload`: authorisation, black list, proof of work, `x` tag equal to the
/// file's SHA-256, then blossom-rs keeps it and the register records the deposit.
async fn upload(g: &Guard, peer: Option<IpAddr>, req: Request, next: Next) -> Response {
    let Some(size) = header_u64(req.headers(), "content-length") else {
        return refuse(g, StatusCode::LENGTH_REQUIRED, "Content-Length required");
    };
    let bits = match admit(g, size) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let ev = match auth::event(req.headers()) {
        Ok(ev) => ev,
        Err(why) => return refuse(g, StatusCode::UNAUTHORIZED, &why),
    };
    if let Err(why) = auth::check(&ev, "upload", register::now()) {
        return refuse(g, StatusCode::UNAUTHORIZED, &why);
    }
    if g.register.is_blocked(&ev.pubkey) {
        return refuse(g, StatusCode::FORBIDDEN, "blocked");
    }
    if rules::leading_zero_bits(&ev.id) < bits {
        return refuse(
            g,
            StatusCode::UNAUTHORIZED,
            &format!("pow: {bits} bits required"),
        );
    }
    let ip = client_ip(g, peer, req.headers());
    let given = media::given(req.headers().get(axum::http::header::CONTENT_TYPE));
    let (parts, body) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, g.rules.max_file as usize).await else {
        return refuse(g, StatusCode::PAYLOAD_TOO_LARGE, "too large");
    };
    let sha = hex::encode(sha2::Sha256::digest(&bytes));
    if !auth::hashes(&ev).contains(&sha) {
        return refuse(
            g,
            StatusCode::UNAUTHORIZED,
            "authorization: no x tag with the file's SHA-256",
        );
    }
    if g.register.is_quarantined(&sha) {
        return refuse(g, StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, "quarantined");
    }
    let n = bytes.len() as u64;
    let bytes_head = bytes.slice(..bytes.len().min(16));
    let r = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    if r.status().is_success() {
        let mime = given.unwrap_or_else(|| media::sniff(&bytes_head).to_string());
        if let Err(e) = g.register.record_deposit(&sha, &ev.pubkey, &ip, &mime) {
            tracing::error!("register: {e}");
        }
        Counters::add(&g.metrics.uploads, 1);
        Counters::add(&g.metrics.uploaded_bytes, n);
        tracing::info!("deposit {sha} ({n} bytes) by {}", ev.pubkey);
    }
    r
}

/// BUD-12 `DELETE /<sha256>`, by its depositor only, with its key. The line of the
/// register stays. The file stays while another depositor holds it.
fn delete(g: &Guard, sha: &str, headers: &HeaderMap) -> Response {
    let ev = match auth::event(headers) {
        Ok(ev) => ev,
        Err(why) => return refuse(g, StatusCode::UNAUTHORIZED, &why),
    };
    if let Err(why) = auth::check(&ev, "delete", register::now()) {
        return refuse(g, StatusCode::UNAUTHORIZED, &why);
    }
    if !auth::hashes(&ev).iter().any(|h| h == sha) {
        return refuse(
            g,
            StatusCode::UNAUTHORIZED,
            "authorization: no x tag with this SHA-256",
        );
    }
    if !g.register.holds(sha, &ev.pubkey) {
        return refuse(g, StatusCode::FORBIDDEN, "not the depositor");
    }
    if let Err(e) = g.register.mark_deleted(sha, &ev.pubkey) {
        tracing::error!("register: {e}");
        return refuse(g, StatusCode::INTERNAL_SERVER_ERROR, "register unavailable");
    }
    if !g.register.others_hold(sha, &ev.pubkey) {
        g.files.remove(sha);
        g.records.forget(&[sha.to_string()]);
    }
    Counters::add(&g.metrics.deletions, 1);
    tracing::info!("deletion {sha} by {}", ev.pubkey);
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({ "deleted": sha })),
    )
        .into_response()
}

/// BUD-12 `GET /list/<pubkey>`: the blobs of a depositor, for that depositor only.
fn list(g: &Guard, key: &str, headers: &HeaderMap) -> Response {
    let ev = match auth::event(headers) {
        Ok(ev) => ev,
        Err(why) => return refuse(g, StatusCode::UNAUTHORIZED, &why),
    };
    if let Err(why) = auth::check(&ev, "list", register::now()) {
        return refuse(g, StatusCode::UNAUTHORIZED, &why);
    }
    if !ev.pubkey.eq_ignore_ascii_case(key) {
        return refuse(g, StatusCode::FORBIDDEN, "the depositor's own list only");
    }
    let blobs: Vec<serde_json::Value> = g
        .register
        .list(&ev.pubkey)
        .into_iter()
        .filter(|(sha, _)| !g.register.is_quarantined(sha))
        .filter_map(|(sha, at)| {
            let size = g.files.size(&sha)?;
            Some(serde_json::json!({
                "url": format!("{}/{sha}", g.public_url),
                "sha256": sha,
                "size": size,
                "type": kind(g, &sha),
                "uploaded": at,
            }))
        })
        .collect();
    axum::Json(blobs).into_response()
}

async fn metrics_text(State(g): State<Guard>) -> Response {
    let (blocked, quarantined) = g.register.counts();
    let ready = metrics::Ready {
        register: g.register.answers(),
        data: g.files.writable(),
    };
    let text = g.metrics.render(
        g.files.used(),
        g.rules.max_total,
        g.files.count(),
        blocked,
        quarantined,
        &ready,
    );
    (
        [(
            "Content-Type",
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
        )],
        text,
    )
        .into_response()
}

/// The server, and its metrics (`GET /metrics`) for their own endpoints.
fn apps(
    rules: Rules,
    files: Files,
    records: Records,
    register: Register,
    public_url: &str,
    trusted: Option<Vec<IpAddr>>,
) -> (axum::Router, axum::Router) {
    let server = blossom_rs::BlobServer::builder(files.clone(), public_url)
        .database(records.clone())
        .require_auth()
        .max_upload_size(rules.max_file)
        .body_limit(rules.max_file as usize + 1)
        .build();
    let g = Guard {
        rules: Arc::new(rules),
        files,
        records,
        register,
        metrics: Arc::new(Counters::default()),
        public_url: public_url.to_string(),
        trusted,
    };
    let metrics = axum::Router::new()
        .route("/metrics", axum::routing::get(metrics_text))
        .with_state(g.clone());
    (
        server
            .router()
            .layer(axum::middleware::from_fn_with_state(g, guard)),
        metrics,
    )
}

/// `*`: any address; else the list.
fn trusted(spec: &str) -> Result<Option<Vec<IpAddr>>, String> {
    if spec.trim() == "*" {
        return Ok(None);
    }
    spec.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse()
                .map_err(|_| format!("BLOSSOM2_TRUSTED_PROXY: {s}?"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn rules_of(a: &Args) -> Rules {
    Rules {
        max_file: a.max_file_mib * 1024 * 1024,
        max_total: a.max_total_gb * 1_000_000_000,
        keep: Duration::from_secs(a.keep_days * 24 * 3600),
        pow_small: a.pow_small,
        pow_large: a.pow_large,
        pow_small_max: a.pow_small_max_kib * 1024,
        busy_from: a.busy_from,
        step: a.busy_step,
        pow_step: a.busy_pow_step,
        full_from: a.full_from,
    }
}

fn register_path(a: &Args) -> PathBuf {
    a.register
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(&a.data).join("register.sqlite"))
}

/// The host types the hash again to confirm.
fn confirmed(sha256: &str) -> bool {
    print!(
        "Quarantine of {sha256}: the blob is no longer served. Type the hash again to confirm: "
    );
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    line.trim().eq_ignore_ascii_case(sha256)
}

/// The commands of the host; the server keeps running beside them.
fn command(a: &Args, cmd: &Cmd) -> Result<(), Box<dyn std::error::Error>> {
    let reg = Register::open(&register_path(a))?;
    match cmd {
        Cmd::Quarantine {
            sha256,
            reason,
            by,
            yes,
        } => {
            let sha = sha256.to_ascii_lowercase();
            if !is_sha256(&sha) {
                return Err("a SHA-256: 64 hexadecimal characters".into());
            }
            if !*yes && !confirmed(&sha) {
                return Err("not confirmed: nothing changed".into());
            }
            reg.quarantine(&sha, by, reason)?;
            let files = Files::open(&a.data)?;
            let moved = files.quarantine(&sha)?;
            println!(
                "{sha}: in quarantine{}",
                if moved {
                    ""
                } else {
                    " (the server does not keep this blob)"
                }
            );
        }
        Cmd::Block { pubkey, reason, by } => {
            reg.block(&pubkey.to_ascii_lowercase(), by, reason)?;
            println!("{pubkey}: blocked");
        }
        Cmd::Unblock { pubkey, reason, by } => {
            let was = reg.unblock(&pubkey.to_ascii_lowercase(), by, reason)?;
            println!(
                "{pubkey}: {}",
                if was { "unblocked" } else { "was not blocked" }
            );
        }
        Cmd::Blocked => {
            for (k, at, by, why) in reg.blocked() {
                println!("{k}\t{at}\t{by}\t{why}");
            }
        }
        Cmd::Register { target } => {
            for d in reg.about(&target.to_ascii_lowercase()) {
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    d.sha256,
                    d.pubkey,
                    d.at,
                    d.ip,
                    d.deleted_at.map(|t| t.to_string()).unwrap_or_default()
                );
            }
        }
        Cmd::Check => {
            if !check::run(&serve::listen_text(a), &a.metrics_listen) {
                std::process::exit(1);
            }
        }
        Cmd::Metrics => {
            if a.metrics_listen.trim().is_empty() {
                return Err("no metrics: BLOSSOM2_METRICS_LISTEN is not set".into());
            }
            print!("{}", check::get(&a.metrics_listen, "/metrics")?);
        }
        Cmd::Listen { endpoints } => serve::set_listen(a, endpoints)?,
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let a = Args::parse();
    // Started as root in a container: the folder of the files goes to the account of the
    // image, and the server (or the command) runs as that account.
    run_as::drop_root(std::path::Path::new(&a.data))?;
    if let Some(cmd) = &a.cmd {
        return command(&a, cmd);
    }
    let public_url = a
        .public_url
        .clone()
        .ok_or("give BLOSSOM2_PUBLIC_URL (https://…)")?;
    let public_url = public_url.trim_end_matches('/').to_string();
    let rules = rules_of(&a);
    let trusted = trusted(&a.trusted_proxy)?;
    let files = Files::open(&a.data)?;
    let records = Records::default();
    let register = Register::open(&register_path(&a))?;
    // Every hour: the files kept long enough go; the register forgets the deposits
    // older than the legal duration.
    let (f, r, reg, keep, days) = (
        files.clone(),
        records.clone(),
        register.clone(),
        rules.keep,
        a.register_days,
    );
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
            let old = reg.purge(days);
            if old > 0 {
                tracing::info!("register: {old} line(s) older than {days} days forgotten");
            }
        }
    });
    tracing::info!(
        "blossom2-rs {} on {} ({public_url}): {} MiB per file, {} GB in all, kept {} days, register {} days",
        env!("CARGO_PKG_VERSION"),
        serve::listen_text(&a),
        a.max_file_mib,
        a.max_total_gb,
        a.keep_days,
        a.register_days
    );
    let (app, metrics) = apps(rules, files, records, register, &public_url, trusted);
    serve::run(&a, app, metrics).await
}

#[cfg(test)]
mod tests;
