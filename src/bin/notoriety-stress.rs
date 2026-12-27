// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! Stress tool for notoriety tokens (docs/notoriety.md).
//!
//! - `bench`: on this machine, without a relay: time of the calculation for some
//!   efforts, time of a verification, time of the relay part per event.
//! - `run`: against a relay: a robot (a new identity for each message), humans
//!   (one identity each, a message now and then) and readers (with and without
//!   `min_level`). At the end it prints what each side saw, the relay's metrics
//!   and the memory of the relay process.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin_hashes::{sha256, Hash};
use clap::{Parser, Subcommand};
use futures::{SinkExt, StreamExt};
use nostr_rs_relay::notoriety::pow::{self, NONCE_LEN};
use nostr_rs_relay::notoriety::relay::{Config, Relay};
use nostr_rs_relay::notoriety::token::seed_of;
use nostr_rs_relay::notoriety::wire::{ClientMsg, RelayMsg};
use secp256k1::{KeyPair, Message as SecpMessage, Secp256k1, XOnlyPublicKey};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;
type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Parser)]
#[command(about = "Stress tool for notoriety tokens")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Measure on this machine, without a relay.
    Bench {
        /// Efforts to measure, separated by commas.
        #[arg(long, default_value = "10,100,1000")]
        efforts: String,
        /// Calculations for each effort.
        #[arg(long, default_value_t = 5)]
        samples: u32,
    },
    /// Stress a relay.
    Run {
        /// Address of the relay (ws://host:port).
        #[arg(long)]
        url: String,
        /// Metrics of the relay (http://host:port/metrics), read at the end.
        #[arg(long)]
        metrics: Option<String>,
        /// Process number of the relay on this machine: its memory is sampled.
        #[arg(long)]
        relay_pid: Option<u32>,
        /// Minutes of the test.
        #[arg(long, default_value_t = 5)]
        minutes: u64,
        /// New robot identities per minute (one message each). 0: no robot.
        #[arg(long, default_value_t = 50)]
        robot_per_min: u32,
        /// The robot asks a token for each identity (else it posts without one).
        #[arg(long, default_value_t = true)]
        robot_token: bool,
        /// Robot calculations at the same time.
        #[arg(long, default_value_t = 4)]
        robot_threads: usize,
        /// Humans, one identity and one connection each.
        #[arg(long, default_value_t = 20)]
        humans: u32,
        /// Seconds between two messages of a human (random from half to one and a half).
        #[arg(long, default_value_t = 60)]
        human_every: u64,
        /// Geohash channel of the messages.
        #[arg(long, default_value = "u0stress")]
        channel: String,
    },
}

/// A kind 20000 event of `channel`.
fn event(keys: &KeyPair, channel: &str, content: &str) -> Value {
    let pk = XOnlyPublicKey::from_keypair(keys).to_string();
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let tags = json!([["g", channel], ["n", "stress"]]);
    let canonical = json!([0, pk, created_at, 20000, tags, content]).to_string();
    let digest = sha256::Hash::hash(canonical.as_bytes());
    let msg = SecpMessage::from_slice(digest.as_ref()).expect("32 bytes");
    let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&msg, keys);
    json!({
        "id": format!("{digest:x}"), "pubkey": pk, "created_at": created_at,
        "kind": 20000, "tags": tags, "content": content, "sig": sig.to_string(),
    })
}

fn new_key() -> KeyPair {
    KeyPair::new(&Secp256k1::new(), &mut secp256k1::rand::thread_rng())
}

fn solve(challenge: &str, effort: u32) -> Option<ClientMsg> {
    let start: [u8; NONCE_LEN] = rand::random();
    let (proof, _) = pow::solve(&seed_of(challenge), effort, start, u64::from(effort) * 50);
    let p = proof?;
    Some(ClientMsg::Solve {
        challenge: challenge.to_owned(),
        nonce: hex::encode(p.nonce),
        solution: hex::encode(p.solution),
    })
}

async fn next_json(ws: &mut Ws, wait: Duration) -> Res<Value> {
    loop {
        let m = tokio::time::timeout(wait, ws.next())
            .await
            .map_err(|_| "timeout")?
            .ok_or("closed")??;
        if let Message::Text(t) = m {
            return Ok(serde_json::from_str(&t)?);
        }
    }
}

/// Send a message and read answers until `want` matches one.
async fn ask(ws: &mut Ws, text: String, want: impl Fn(&Value) -> bool) -> Res<Value> {
    ws.send(Message::Text(text)).await?;
    loop {
        let v = next_json(ws, Duration::from_secs(30)).await?;
        if want(&v) {
            return Ok(v);
        }
    }
}

/// OK answer of an event: (accepted, message).
async fn post(ws: &mut Ws, ev: Value) -> Res<(bool, String)> {
    let v = ask(ws, json!(["EVENT", ev]).to_string(), |v| v[0] == "OK").await?;
    Ok((
        v[2] == json!(true),
        v[3].as_str().unwrap_or_default().to_owned(),
    ))
}

/// Challenge and calculation for a key: the token message, and the seconds of the
/// calculation.
async fn get_token(ws: &mut Ws, k: &KeyPair) -> Res<(RelayMsg, f64)> {
    let pk = XOnlyPublicKey::from_keypair(k).to_string();
    let c = ask(ws, ClientMsg::Challenge { pubkey: pk }.to_json(), |v| {
        v[0] == "TOKEN"
    })
    .await?;
    let Some(RelayMsg::Challenge {
        challenge, effort, ..
    }) = RelayMsg::from_value(&c)
    else {
        return Err(format!("no challenge: {c}").into());
    };
    let t0 = Instant::now();
    let msg = tokio::task::spawn_blocking(move || solve(&challenge, effort))
        .await?
        .ok_or("calculation not found")?;
    let secs = t0.elapsed().as_secs_f64();
    let r = ask(ws, msg.to_json(), |v| v[0] == "TOKEN").await?;
    Ok((RelayMsg::from_value(&r).ok_or("bad answer")?, secs))
}

#[derive(Default)]
struct Counts {
    map: Mutex<HashMap<String, u64>>,
}

impl Counts {
    fn add(&self, what: &str) {
        *self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(what.to_owned())
            .or_default() += 1;
    }
    fn get(&self) -> Vec<(String, u64)> {
        let mut v: Vec<_> = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        v.sort();
        v
    }
}

/// The reason of a refusal, without the numbers: `rate-limited: notoriety low`.
fn reason(msg: &str) -> String {
    msg.split(',').next().unwrap_or(msg).trim().to_owned()
}

fn bench(efforts: &str, samples: u32) {
    for e in efforts
        .split(',')
        .filter_map(|s| s.trim().parse::<u32>().ok())
    {
        let mut times = vec![];
        for _ in 0..samples {
            let seed: [u8; 32] = rand::random();
            let t0 = Instant::now();
            let (p, _) = pow::solve(&seed, e, rand::random(), u64::from(e) * 50);
            times.push(t0.elapsed().as_secs_f64());
            let p = p.expect("found");
            let t1 = Instant::now();
            for _ in 0..100 {
                assert!(pow::verify(&seed, e, &p));
            }
            if times.len() == 1 {
                println!(
                    "effort {e}: verification {:.1} µs",
                    t1.elapsed().as_secs_f64() * 1e6 / 100.0
                );
            }
        }
        times.sort_by(f64::total_cmp);
        let mean = times.iter().sum::<f64>() / times.len() as f64;
        println!(
            "effort {e}: calculation mean {mean:.2} s, min {:.2} s, max {:.2} s ({samples} samples)",
            times[0],
            times[times.len() - 1]
        );
    }
    // Relay part: one event check, on a table of 1 000 rows with a token.
    let mut r = Relay::new(
        Config {
            effort: 1,
            ..Config::default()
        },
        &rand::random(),
    );
    let mut keys = vec![];
    for _ in 0..1_000u32 {
        let k: [u8; 32] = XOnlyPublicKey::from_keypair(&new_key()).serialize();
        let Some(RelayMsg::Challenge { challenge, .. }) = Some(r.handle(
            &ClientMsg::Challenge {
                pubkey: hex::encode(k),
            },
            0,
        )) else {
            continue;
        };
        if let Some(m) = solve(&challenge, 1) {
            let _ = r.handle(&m, 0);
            keys.push(k);
        }
    }
    let t0 = Instant::now();
    let mut n = 0u32;
    for round in 0..100u64 {
        for k in &keys {
            let _ = r.check_event(k, 1 + round);
            n += 1;
        }
    }
    println!(
        "relay part: check of an event {:.2} µs ({} keys with a token, {} rows)",
        t0.elapsed().as_secs_f64() * 1e6 / f64::from(n),
        keys.len(),
        r.stats().rows
    );
}

#[allow(clippy::too_many_arguments)]
async fn robot(
    url: String,
    channel: String,
    per_min: u32,
    with_token: bool,
    threads: usize,
    end: Instant,
    c: Arc<Counts>,
    solve_ms: Arc<AtomicU64>,
) {
    let gap = Duration::from_secs_f64(60.0 / f64::from(per_min.max(1)));
    let sem = Arc::new(tokio::sync::Semaphore::new(threads.max(1)));
    let mut tick = tokio::time::interval(gap);
    let mut n = 0u64;
    while Instant::now() < end {
        tick.tick().await;
        n += 1;
        let (url, channel, c, sem, solve_ms) = (
            url.clone(),
            channel.clone(),
            c.clone(),
            sem.clone(),
            solve_ms.clone(),
        );
        tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            let r: Res<()> = async {
                let (mut ws, _) = connect_async(&url).await?;
                let k = new_key();
                if with_token {
                    let (t, secs) = get_token(&mut ws, &k).await?;
                    solve_ms.fetch_add((secs * 1000.0) as u64, Ordering::Relaxed);
                    match t {
                        RelayMsg::Issued { .. } => c.add("robot: token"),
                        RelayMsg::Refused { reason: r, .. } => {
                            c.add(&format!("robot: token refused {}", reason(&r)))
                        }
                        _ => c.add("robot: token other"),
                    }
                }
                let (ok, msg) = post(&mut ws, event(&k, &channel, &format!("robot {n}"))).await?;
                if ok {
                    c.add("robot: accepted")
                } else {
                    c.add(&format!("robot: refused {}", reason(&msg)))
                }
                Ok(())
            }
            .await;
            if let Err(e) = r {
                c.add(&format!("robot: error {e}"));
            }
        });
    }
}

async fn human(url: String, channel: String, every: u64, end: Instant, c: Arc<Counts>, id: u32) {
    let r: Res<()> = async {
        let (mut ws, _) = connect_async(&url).await?;
        let k = new_key();
        let (t, _) = get_token(&mut ws, &k).await?;
        let RelayMsg::Issued { .. } = t else {
            return Err(format!("no token: {t:?}").into());
        };
        c.add("human: token");
        let mut i = 0u64;
        while Instant::now() < end {
            i += 1;
            let (ok, msg) = post(&mut ws, event(&k, &channel, &format!("human {id} {i}"))).await?;
            if ok {
                c.add("human: accepted")
            } else {
                c.add(&format!("human: refused {}", reason(&msg)))
            }
            let jitter: f64 = 0.5 + rand::random::<f64>();
            tokio::time::sleep(Duration::from_secs_f64(every as f64 * jitter)).await;
        }
        Ok(())
    }
    .await;
    if let Err(e) = r {
        c.add(&format!("human: error {e}"));
    }
}

async fn reader(url: String, channel: String, min_level: Option<u8>, end: Instant, c: Arc<Counts>) {
    let name = min_level.map_or("reader all".to_owned(), |l| format!("reader min_level {l}"));
    let r: Res<()> = async {
        let (mut ws, _) = connect_async(&url).await?;
        let mut f = json!({"kinds": [20000], "#g": [channel]});
        if let Some(l) = min_level {
            f["min_level"] = json!(l);
        }
        ws.send(Message::Text(json!(["REQ", "s", f]).to_string()))
            .await?;
        while Instant::now() < end {
            let Ok(v) = next_json(&mut ws, Duration::from_secs(5)).await else {
                continue;
            };
            if v[0] == "EVENT" {
                let who = v[2]["content"]
                    .as_str()
                    .unwrap_or("")
                    .split(' ')
                    .next()
                    .unwrap_or("")
                    .to_owned();
                c.add(&format!("{name}: {who}"));
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = r {
        c.add(&format!("{name}: error {e}"));
    }
}

fn rss_kib(pid: u32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines()
        .find(|l| l.starts_with("VmRSS:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

#[allow(clippy::too_many_arguments)]
async fn run(
    url: String,
    metrics: Option<String>,
    relay_pid: Option<u32>,
    minutes: u64,
    robot_per_min: u32,
    robot_token: bool,
    robot_threads: usize,
    humans: u32,
    human_every: u64,
    channel: String,
) {
    let end = Instant::now() + Duration::from_secs(minutes * 60);
    let c = Arc::new(Counts::default());
    let solve_ms = Arc::new(AtomicU64::new(0));
    let rss0 = relay_pid.and_then(rss_kib);
    let mut tasks = vec![];
    for l in [None, Some(1), Some(2)] {
        tasks.push(tokio::spawn(reader(
            url.clone(),
            channel.clone(),
            l,
            end + Duration::from_secs(10),
            c.clone(),
        )));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    for i in 0..humans {
        tasks.push(tokio::spawn(human(
            url.clone(),
            channel.clone(),
            human_every,
            end,
            c.clone(),
            i,
        )));
    }
    if robot_per_min > 0 {
        tasks.push(tokio::spawn(robot(
            url.clone(),
            channel.clone(),
            robot_per_min,
            robot_token,
            robot_threads,
            end,
            c.clone(),
            solve_ms.clone(),
        )));
    }
    let mut rss_max = rss0.unwrap_or(0);
    while Instant::now() < end + Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_secs(10)).await;
        if let Some(r) = relay_pid.and_then(rss_kib) {
            rss_max = rss_max.max(r);
        }
    }
    for t in tasks {
        t.abort();
    }
    println!("== counts after {minutes} min");
    let counts = c.get();
    for (k, v) in &counts {
        println!("{k}: {v}");
    }
    let robot_tokens = counts
        .iter()
        .find(|(k, _)| k == "robot: token")
        .map_or(0, |x| x.1);
    if robot_tokens > 0 {
        println!(
            "robot: mean calculation {:.2} s (on this machine)",
            solve_ms.load(Ordering::Relaxed) as f64 / 1000.0 / robot_tokens as f64
        );
    }
    if let (Some(a), Some(_)) = (rss0, relay_pid) {
        println!("relay memory: start {a} KiB, highest {rss_max} KiB");
    }
    if let Some(m) = metrics {
        match fetch_metrics(&m).await {
            Ok(text) => {
                println!("== relay metrics");
                for l in text.lines().filter(|l| {
                    l.starts_with("nostr_notoriety") || l.starts_with("nostr_flood_refused")
                }) {
                    println!("{l}");
                }
            }
            Err(e) => println!("metrics not read: {e}"),
        }
    }
}

async fn fetch_metrics(url: &str) -> Res<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rest = url.strip_prefix("http://").ok_or("http:// only")?;
    let (host, path) = rest
        .split_once('/')
        .map_or((rest, "metrics".to_owned()), |(h, p)| (h, p.to_owned()));
    let mut s = TcpStream::connect(host).await?;
    s.write_all(
        format!("GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let mut out = String::new();
    s.read_to_string(&mut out).await?;
    Ok(out)
}

#[tokio::main]
async fn main() {
    match Cli::parse().cmd {
        Cmd::Bench { efforts, samples } => bench(&efforts, samples),
        Cmd::Run {
            url,
            metrics,
            relay_pid,
            minutes,
            robot_per_min,
            robot_token,
            robot_threads,
            humans,
            human_every,
            channel,
        } => {
            run(
                url,
                metrics,
                relay_pid,
                minutes,
                robot_per_min,
                robot_token,
                robot_threads,
                humans,
                human_every,
                channel,
            )
            .await;
        }
    }
}
