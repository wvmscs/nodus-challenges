// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! Flood control for open channels (see `docs/flood-control.md`).
//!
//! A robot can create one key per message. Blocking a key or limiting a key does
//! not stop it; what it cannot fake is time. The relay remembers when it first
//! accepted each key (its *key age*) and uses it in three ways:
//!
//! - admission: per-kind proof of work (NIP-13), buckets per key, per address and
//!   per network, a *flood state* per channel (a `g` or `h` tag value) in which a
//!   new key must bring more proof of work and passes within a quota per minute,
//!   a cap of events per channel that refuses new keys first, optional
//!   near-duplicate texts and patterns chosen by the administrator;
//! - subscriptions: the filter fields `min_key_age` and `min_pow` let a reader ask
//!   the relay to send only events from keys it has known for some time, or with
//!   some proof of work, so that the relay stops the fan-out at the source;
//! - fairness: when a relay-wide limit is reached, known keys still pass.
//!
//! Every setting is in the `[flood]` section of the configuration and is read
//! again on SIGHUP. Key ages are kept in a file of the data folder, so that a
//! restart does not make every user new again.

use crate::config::Flood;
use crate::event::Event;
use regex::RegexSet;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

/// Why an event is refused, and the answer the client gets (NIP-01 prefixes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// `pow: difficulty <d> is less than <n>` (the form of the draft NIP and of
    /// the NIP-01 example). `have` is the difficulty of the event, `bits` is N.
    Pow { have: u32, bits: u32, flood: bool },
    /// `rate-limited: ...`
    RateLimited {
        reason: &'static str,
        msg: &'static str,
    },
    /// `blocked: ...`
    Blocked {
        reason: &'static str,
        msg: &'static str,
    },
}

impl Refusal {
    /// Label for the metric of refusals.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Refusal::Pow { flood: false, .. } => "pow",
            Refusal::Pow { flood: true, .. } => "new_key_pow",
            Refusal::RateLimited { reason, .. } | Refusal::Blocked { reason, .. } => reason,
        }
    }

    /// Text after the prefix of the `OK` answer.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Refusal::Pow { have, bits, .. } => format!("difficulty {have} is less than {bits}"),
            Refusal::RateLimited { msg, .. } | Refusal::Blocked { msg, .. } => (*msg).to_string(),
        }
    }
}

/// Token bucket: `rate` tokens per second, at most `burst`.
#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last: f64,
}

impl Bucket {
    fn new(burst: f64, now: f64) -> Self {
        Bucket {
            tokens: burst,
            last: now,
        }
    }

    fn take(&mut self, per_min: u32, burst: f64, now: f64) -> bool {
        if per_min == 0 {
            return true;
        }
        let rate = f64::from(per_min) / 60.0;
        self.tokens = (self.tokens + (now - self.last).max(0.0) * rate).min(burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn full(&self, per_min: u32, burst: f64, now: f64) -> bool {
        let rate = f64::from(per_min) / 60.0;
        self.tokens + (now - self.last).max(0.0) * rate >= burst
    }
}

/// What the relay knows of a key.
#[derive(Debug, Clone, Copy)]
struct KeyRec {
    first: u64,
    last: u64,
}

/// State of one channel.
#[derive(Debug)]
struct Channel {
    /// New keys seen in the window: (time, key).
    new_keys: VecDeque<(f64, [u8; 32])>,
    /// In flood state until this time.
    flood_until: f64,
    /// New keys accepted during the flood state, last minute.
    admitted_new: VecDeque<f64>,
    bucket: Bucket,
    /// Fingerprints of recent texts: (time, simhash, key).
    texts: VecDeque<(f64, u64, [u8; 32])>,
    last: f64,
}

/// The settings, resolved.
#[derive(Debug, Clone)]
struct Cfg {
    enabled: bool,
    min_pow: u32,
    pow_by_kind: HashMap<u64, u32>,
    known_after: f64,
    window: f64,
    new_keys: usize,
    new_key_pow: u32,
    flood_new_keys_per_min: usize,
    key_per_min: u32,
    key_burst: f64,
    ip_per_min: u32,
    net_per_min: u32,
    tor_exit_factor: u32,
    channel_per_min: u32,
    similar_count: usize,
    key_memory: u64,
    max_keys: usize,
    min_key_age_max: u64,
    max_channels: usize,
}

struct State {
    cfg: Cfg,
    tor: HashSet<IpAddr>,
    content: Option<RegexSet>,
    nicknames: Option<RegexSet>,
    keys: HashMap<[u8; 32], KeyRec>,
    key_buckets: HashMap<[u8; 32], Bucket>,
    ip_buckets: HashMap<IpAddr, Bucket>,
    net_buckets: HashMap<String, Bucket>,
    channels: HashMap<String, Channel>,
    file: Option<PathBuf>,
    dirty: bool,
    last_prune: f64,
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();

fn state() -> Option<MutexGuard<'static, State>> {
    STATE
        .get()
        .map(|m| m.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// True when flood control is on.
#[must_use]
pub fn active() -> bool {
    state().is_some_and(|s| s.cfg.enabled)
}

fn resolve(f: &Flood, min_pow: Option<usize>) -> Cfg {
    let mut pow_by_kind = HashMap::new();
    for (k, v) in &f.pow_by_kind {
        match k.trim().parse::<u64>() {
            Ok(kind) => {
                pow_by_kind.insert(kind, *v);
            }
            Err(_) => warn!("flood: pow_by_kind: {:?} is not a kind number", k),
        }
    }
    Cfg {
        enabled: f.enabled,
        min_pow: min_pow.and_then(|p| u32::try_from(p).ok()).unwrap_or(0),
        pow_by_kind,
        known_after: f.known_after_seconds as f64,
        window: f.window_seconds.max(1) as f64,
        new_keys: f.new_keys as usize,
        new_key_pow: f.new_key_pow,
        flood_new_keys_per_min: f.flood_new_keys_per_min as usize,
        key_per_min: f.key_per_min,
        key_burst: f64::from(f.key_burst.max(1)),
        ip_per_min: f.ip_per_min,
        net_per_min: f.net_per_min,
        tor_exit_factor: f.tor_exit_factor.max(1),
        channel_per_min: f.channel_per_min,
        similar_count: f.similar_count as usize,
        key_memory: f.key_memory_days.max(1) * 86_400,
        max_keys: f.max_keys.max(1000),
        min_key_age_max: f.min_key_age_max,
        max_channels: f.max_channels.max(1000),
    }
}

fn read_lines(path: &str) -> Vec<String> {
    match std::fs::read_to_string(path) {
        Ok(t) => t
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_owned)
            .collect(),
        Err(e) => {
            warn!("flood: cannot read {}: {}", path, e);
            Vec::new()
        }
    }
}

fn patterns(path: Option<&String>, what: &str) -> Option<RegexSet> {
    let path = path.filter(|p| !p.trim().is_empty())?;
    let lines = read_lines(path);
    if lines.is_empty() {
        return None;
    }
    // Case-insensitive: the administrator writes words, not cases.
    let lines: Vec<String> = lines.iter().map(|l| format!("(?i){l}")).collect();
    match RegexSet::new(&lines) {
        Ok(set) => {
            info!("flood: {} {} pattern(s) from {}", lines.len(), what, path);
            Some(set)
        }
        Err(e) => {
            warn!("flood: {} patterns of {} not used: {}", what, path, e);
            None
        }
    }
}

fn tor_list(path: Option<&String>) -> HashSet<IpAddr> {
    let Some(path) = path.filter(|p| !p.trim().is_empty()) else {
        return HashSet::new();
    };
    let set: HashSet<IpAddr> = read_lines(path)
        .iter()
        .filter_map(|l| l.split_whitespace().next()?.parse().ok())
        .collect();
    info!("flood: {} Tor exit address(es) from {}", set.len(), path);
    set
}

fn key_file(f: &Flood, data_dir: &str) -> Option<PathBuf> {
    match f.key_memory_file.as_deref().map(str::trim) {
        Some("") => None,
        Some(p) if Path::new(p).is_absolute() => Some(PathBuf::from(p)),
        Some(p) => Some(Path::new(data_dir).join(p)),
        None => Some(Path::new(data_dir).join("flood-keys.bin")),
    }
}

const MAGIC: &[u8; 8] = b"B2FLOOD1";

fn load_keys(path: &Path) -> HashMap<[u8; 32], KeyRec> {
    let mut keys = HashMap::new();
    let Ok(mut f) = std::fs::File::open(path) else {
        return keys;
    };
    let mut data = Vec::new();
    if f.read_to_end(&mut data).is_err() || data.len() < 8 || &data[..8] != MAGIC {
        warn!("flood: {} is not a key file, ignored", path.display());
        return keys;
    }
    for rec in data[8..].chunks_exact(48) {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&rec[..32]);
        let first = u64::from_le_bytes(rec[32..40].try_into().unwrap_or_default());
        let last = u64::from_le_bytes(rec[40..48].try_into().unwrap_or_default());
        keys.insert(pk, KeyRec { first, last });
    }
    info!(
        "flood: {} key age(s) read from {}",
        keys.len(),
        path.display()
    );
    keys
}

/// Starts flood control, or applies new settings (SIGHUP). Key ages are kept.
pub fn init(f: &Flood, min_pow: Option<usize>, data_dir: &str) {
    let cfg = resolve(f, min_pow);
    let tor = tor_list(f.tor_exit_list.as_ref());
    let content = patterns(f.content_patterns.as_ref(), "content");
    let nicknames = patterns(f.nickname_patterns.as_ref(), "nickname");
    let file = key_file(f, data_dir);
    if let Some(m) = STATE.get() {
        let mut s = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        s.cfg = cfg;
        s.tor = tor;
        s.content = content;
        s.nicknames = nicknames;
        s.file = file;
        info!("flood: settings applied (enabled: {})", s.cfg.enabled);
        return;
    }
    let keys = file.as_deref().map(load_keys).unwrap_or_default();
    info!("flood: enabled: {}", cfg.enabled);
    STATE
        .set(Mutex::new(State {
            cfg,
            tor,
            content,
            nicknames,
            keys,
            key_buckets: HashMap::new(),
            ip_buckets: HashMap::new(),
            net_buckets: HashMap::new(),
            channels: HashMap::new(),
            file,
            dirty: false,
            last_prune: now_secs(),
        }))
        .ok();
}

/// Writes the key ages to their file, if they changed. Called every few minutes
/// and at shutdown.
pub fn save() {
    let (path, data) = {
        let Some(mut s) = state() else { return };
        let Some(path) = s.file.clone() else { return };
        if !s.dirty {
            return;
        }
        s.dirty = false;
        let mut data = Vec::with_capacity(8 + s.keys.len() * 48);
        data.extend_from_slice(MAGIC);
        for (pk, r) in &s.keys {
            data.extend_from_slice(pk);
            data.extend_from_slice(&r.first.to_le_bytes());
            data.extend_from_slice(&r.last.to_le_bytes());
        }
        (path, data)
    };
    let tmp = path.with_extension("tmp");
    let res = std::fs::File::create(&tmp)
        .and_then(|mut f| f.write_all(&data).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = res {
        warn!("flood: cannot write {}: {}", path.display(), e);
    }
}

fn parse_key(hex_key: &str) -> Option<[u8; 32]> {
    let mut pk = [0u8; 32];
    hex::decode_to_slice(hex_key, &mut pk).ok()?;
    Some(pk)
}

/// Leading zero bits of an event id (hex).
#[must_use]
pub fn leading_zero_bits(id: &str) -> u32 {
    let mut n = 0;
    for c in id.chars() {
        let Some(v) = c.to_digit(16) else { return n };
        if v != 0 {
            return n + v.leading_zeros() - 28;
        }
        n += 4;
    }
    n
}

/// Proof of work of an event (NIP-13): its leading zero bits, but no more than the
/// target its `nonce` tag commits to, when there is one. A lucky id with a low
/// target does not count for more than the target.
#[must_use]
pub fn pow_of(event: &Event) -> u32 {
    let bits = leading_zero_bits(&event.id);
    let target = event
        .tags
        .iter()
        .find(|t| t.len() >= 3 && t[0] == "nonce")
        .and_then(|t| t[2].trim().parse::<u32>().ok());
    target.map_or(bits, |t| bits.min(t))
}

/// The channel of an event: its first `g` (location) or `h` (group) tag.
fn channel_of(event: &Event) -> Option<String> {
    event.tags.iter().find_map(|t| {
        if t.len() >= 2 && (t[0] == "g" || t[0] == "h") && !t[1].is_empty() {
            Some(format!("{}:{}", t[0], t[1]))
        } else {
            None
        }
    })
}

fn nickname_of(event: &Event) -> Option<&str> {
    event
        .tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "n")
        .map(|t| t[1].as_str())
}

/// Network of an address: /24 in IPv4, /48 in IPv6.
fn network_of(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

/// 64-bit SimHash of a text: lower case, letters only, trigrams.
fn simhash(text: &str) -> u64 {
    let norm: Vec<char> = text
        .chars()
        .flat_map(char::to_lowercase)
        .filter(|c| c.is_alphabetic() || c.is_whitespace())
        .collect();
    let norm: String = norm.into_iter().collect();
    let norm: Vec<char> = norm
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .collect();
    if norm.len() < 3 {
        return 0;
    }
    let mut acc = [0i32; 64];
    for w in norm.windows(3) {
        let s: String = w.iter().collect();
        let h = bitcoin_hashes::sha256::Hash::hash(s.as_bytes());
        let b: &[u8] = h.as_ref();
        let v = u64::from_le_bytes(b[..8].try_into().unwrap_or_default());
        for (i, a) in acc.iter_mut().enumerate() {
            if v >> i & 1 == 1 {
                *a += 1;
            } else {
                *a -= 1;
            }
        }
    }
    acc.iter()
        .enumerate()
        .fold(0u64, |h, (i, a)| if *a > 0 { h | 1 << i } else { h })
}

use bitcoin_hashes::Hash as _;

/// Two texts are nearly identical when their SimHash differ by at most this many
/// bits of 64 (unrelated texts differ by about 32).
const SIMILAR_BITS: u32 = 12;

impl State {
    fn age(&self, pk: &[u8; 32], now: f64) -> Option<f64> {
        self.keys.get(pk).map(|r| now - r.first as f64)
    }

    fn known(&self, pk: &[u8; 32], now: f64) -> bool {
        self.age(pk, now).is_some_and(|a| a >= self.cfg.known_after)
    }

    /// Forgets old keys, full buckets and quiet channels.
    fn prune(&mut self, now: f64) {
        if now - self.last_prune < 60.0 {
            return;
        }
        self.last_prune = now;
        let c = self.cfg.clone();
        let horizon = now as u64 - c.key_memory.min(now as u64);
        let before = self.keys.len();
        self.keys.retain(|_, r| r.last >= horizon);
        if self.keys.len() > c.max_keys {
            // Too many keys: forget the young ones first (a robot's keys), then the
            // ones not seen for the longest time.
            let young = now as u64 - (c.known_after as u64).min(now as u64);
            self.keys.retain(|_, r| r.first < young);
            if self.keys.len() > c.max_keys {
                let mut lasts: Vec<u64> = self.keys.values().map(|r| r.last).collect();
                lasts.sort_unstable();
                let cut = lasts[self.keys.len() - c.max_keys];
                self.keys.retain(|_, r| r.last > cut);
            }
        }
        if self.keys.len() != before {
            self.dirty = true;
        }
        let kb = c.key_burst;
        self.key_buckets
            .retain(|_, b| !b.full(c.key_per_min.max(1), kb, now));
        let ipb = ip_burst(c.ip_per_min);
        self.ip_buckets
            .retain(|_, b| !b.full(c.ip_per_min.max(1), ipb, now));
        let nb = ip_burst(c.net_per_min);
        self.net_buckets
            .retain(|_, b| !b.full(c.net_per_min.max(1), nb, now));
        let quiet = c.window.max(60.0) * 2.0;
        self.channels
            .retain(|_, ch| now - ch.last < quiet || now < ch.flood_until);
    }

    fn check(&mut self, event: &Event, ip: &str, now: f64) -> Result<(), Refusal> {
        self.prune(now);
        let c = self.cfg.clone();
        let Some(pk) = parse_key(&event.pubkey) else {
            return Ok(());
        };
        let known = self.known(&pk, now);
        let pow = pow_of(event);

        // R1: proof of work for this kind.
        let need = c.pow_by_kind.get(&event.kind).copied().unwrap_or(c.min_pow);
        if pow < need {
            return Err(Refusal::Pow {
                have: pow,
                bits: need,
                flood: false,
            });
        }

        // R7: patterns chosen by the administrator.
        if self
            .content
            .as_ref()
            .is_some_and(|r| r.is_match(&event.content))
        {
            return Err(Refusal::Blocked {
                reason: "pattern",
                msg: "content refused by this relay",
            });
        }
        if let (Some(r), Some(n)) = (self.nicknames.as_ref(), nickname_of(event)) {
            if r.is_match(n) {
                return Err(Refusal::Blocked {
                    reason: "pattern",
                    msg: "nickname refused by this relay",
                });
            }
        }

        // R4: per address and per network. Tor exits carry many users.
        if let Ok(addr) = ip.trim().parse::<IpAddr>() {
            let factor = if self.tor.contains(&addr) {
                c.tor_exit_factor
            } else {
                1
            };
            let per_ip = c.ip_per_min.saturating_mul(factor);
            let b = ip_burst(per_ip);
            if c.ip_per_min > 0
                && !self
                    .ip_buckets
                    .entry(addr)
                    .or_insert_with(|| Bucket::new(b, now))
                    .take(per_ip, b, now)
            {
                return Err(Refusal::RateLimited {
                    reason: "ip",
                    msg: "too many events from this address",
                });
            }
            let per_net = c.net_per_min.saturating_mul(factor);
            let b = ip_burst(per_net);
            if c.net_per_min > 0
                && !self
                    .net_buckets
                    .entry(network_of(addr))
                    .or_insert_with(|| Bucket::new(b, now))
                    .take(per_net, b, now)
            {
                return Err(Refusal::RateLimited {
                    reason: "net",
                    msg: "too many events from this network",
                });
            }
        }

        // R3: per key.
        if c.key_per_min > 0
            && !self
                .key_buckets
                .entry(pk)
                .or_insert_with(|| Bucket::new(c.key_burst, now))
                .take(c.key_per_min, c.key_burst, now)
        {
            return Err(Refusal::RateLimited {
                reason: "key",
                msg: "too many events from this key",
            });
        }

        // R2, R6, R8: the channel. When the table of channels is full of
        // flooded channels, a new channel is treated as flooded, untracked.
        let channel = match channel_of(event) {
            Some(name) if self.make_room_for(&name, now) => Some(name),
            Some(_) => {
                if !known && pow < c.new_key_pow {
                    return Err(Refusal::Pow {
                        have: pow,
                        bits: c.new_key_pow,
                        flood: true,
                    });
                }
                None
            }
            None => None,
        };
        if let Some(name) = channel {
            let ch = self
                .channels
                .entry(name.clone())
                .or_insert_with(|| Channel {
                    new_keys: VecDeque::new(),
                    flood_until: 0.0,
                    admitted_new: VecDeque::new(),
                    bucket: Bucket::new(f64::from(c.channel_per_min.max(1)), now),
                    texts: VecDeque::new(),
                    last: now,
                });
            ch.last = now;
            while ch.new_keys.front().is_some_and(|(t, _)| now - t > c.window) {
                ch.new_keys.pop_front();
            }
            while ch.admitted_new.front().is_some_and(|t| now - t > 60.0) {
                ch.admitted_new.pop_front();
            }
            while ch.texts.front().is_some_and(|(t, _, _)| now - t > c.window) {
                ch.texts.pop_front();
            }
            let was_flood = now < ch.flood_until;
            if !known && !ch.new_keys.iter().any(|(_, k)| *k == pk) {
                ch.new_keys.push_back((now, pk));
                // Bounded: only the count up to the threshold matters.
                if ch.new_keys.len() > (c.new_keys * 4).max(64) {
                    ch.new_keys.pop_front();
                }
                if c.new_keys > 0 && ch.new_keys.len() >= c.new_keys {
                    ch.flood_until = now + c.window;
                }
            }
            let flood = now < ch.flood_until;
            if flood && !was_flood {
                info!(
                    "flood: channel {} enters flood state ({} new keys in {} s)",
                    name,
                    ch.new_keys.len(),
                    c.window
                );
            }
            if flood && !known {
                if pow < c.new_key_pow {
                    return Err(Refusal::Pow {
                        have: pow,
                        bits: c.new_key_pow,
                        flood: true,
                    });
                }
                if ch.admitted_new.len() >= c.flood_new_keys_per_min {
                    return Err(Refusal::RateLimited {
                        reason: "new_keys",
                        msg: "too many new keys in this channel",
                    });
                }
            }
            // R8: cap of the channel; new keys are refused first.
            let cap = c.channel_per_min;
            if cap > 0 && !ch.bucket.take(cap, f64::from(cap), now) && !known {
                return Err(Refusal::RateLimited {
                    reason: "channel",
                    msg: "too many events in this channel",
                });
            }
            // R6: near-duplicate texts from different keys (off when 0).
            if c.similar_count > 0 && !known && event.content.chars().count() >= 12 {
                let h = simhash(&event.content);
                let mut others = HashSet::new();
                for (_, h2, k2) in &ch.texts {
                    if *k2 != pk && (h ^ h2).count_ones() <= SIMILAR_BITS {
                        others.insert(*k2);
                    }
                }
                ch.texts.push_back((now, h, pk));
                if ch.texts.len() > 500 {
                    ch.texts.pop_front();
                }
                if others.len() + 1 >= c.similar_count {
                    return Err(Refusal::Blocked {
                        reason: "similar",
                        msg: "repeated content in this channel",
                    });
                }
            }
            if flood && !known {
                ch.admitted_new.push_back(now);
            }
        }

        // Accepted: the key's age starts now if it is new.
        let t = now as u64;
        self.keys
            .entry(pk)
            .and_modify(|r| r.last = t)
            .or_insert(KeyRec { first: t, last: t });
        self.dirty = true;
        Ok(())
    }

    /// True when `name` is followed or can be: when the table is full, the
    /// quietest channels not in flood state are forgotten (a tenth of the table).
    fn make_room_for(&mut self, name: &str, now: f64) -> bool {
        let max = self.cfg.max_channels;
        if self.channels.len() < max || self.channels.contains_key(name) {
            return true;
        }
        let mut quiet: Vec<(f64, String)> = self
            .channels
            .iter()
            .filter(|(_, ch)| now >= ch.flood_until)
            .map(|(n, ch)| (ch.last, n.clone()))
            .collect();
        quiet.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
        let excess = self.channels.len() + 1 - max * 9 / 10;
        let forgotten = quiet.len().min(excess);
        for (_, n) in quiet.into_iter().take(excess) {
            self.channels.remove(&n);
        }
        if forgotten > 0 {
            warn!(
                "flood: {} channels followed (max_channels); {} quiet ones forgotten",
                max, forgotten
            );
        }
        self.channels.len() < max
    }

    fn flood_channels(&self, now: f64) -> usize {
        self.channels
            .values()
            .filter(|c| now < c.flood_until)
            .count()
    }
}

fn ip_burst(per_min: u32) -> f64 {
    // A burst of a quarter of a minute, at least 10.
    f64::from((per_min / 4).max(10))
}

/// Checks an event before it is admitted (from the connection, address `ip`).
pub fn check(event: &Event, ip: &str) -> Result<(), Refusal> {
    let Some(mut s) = state() else { return Ok(()) };
    if !s.cfg.enabled {
        return Ok(());
    }
    s.check(event, ip, now_secs())
}

/// True when the relay has known this key for at least `known_after_seconds`.
/// Relay-wide limits let these keys pass (fairness, R5).
#[must_use]
pub fn is_known(pubkey: &str) -> bool {
    let Some(s) = state() else { return false };
    if !s.cfg.enabled {
        return false;
    }
    parse_key(pubkey).is_some_and(|pk| s.known(&pk, now_secs()))
}

/// Filter field `min_key_age`: true if the author's key was at least `min_age`
/// seconds old at time `at`: now for live events, the time at which the relay
/// received the event for stored ones.
/// When flood control is off, the field is ignored (true).
#[must_use]
pub fn key_age_ok(pubkey: &str, min_age: u64, at: Option<u64>) -> bool {
    let Some(s) = state() else { return true };
    if !s.cfg.enabled {
        return true;
    }
    let min_age = min_age.min(s.cfg.min_key_age_max);
    let Some(pk) = parse_key(pubkey) else {
        return false;
    };
    let at = at.map_or_else(now_secs, |t| t as f64);
    s.keys
        .get(&pk)
        .is_some_and(|r| at - r.first as f64 >= min_age as f64)
}

/// Channels in flood state now (metric).
#[must_use]
pub fn flood_channel_count() -> usize {
    state().map_or(0, |s| s.flood_channels(now_secs()))
}

/// Keys whose age the relay keeps (metric).
#[must_use]
pub fn key_count() -> usize {
    state().map_or(0, |s| s.keys.len())
}

/// For NIP-11 (draft NIP, section 3): proof of work that the relay can ask from
/// a new key, largest `min_key_age` honoured.
#[must_use]
pub fn nip11_limits(f: &Flood, min_pow: Option<usize>) -> Option<(u32, u64)> {
    if !f.enabled {
        return None;
    }
    let c = resolve(f, min_pow);
    Some((c.new_key_pow, c.min_key_age_max))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Flood {
        Flood::default()
    }

    fn state_with(f: &Flood) -> State {
        State {
            cfg: resolve(f, None),
            tor: HashSet::new(),
            content: None,
            nicknames: None,
            keys: HashMap::new(),
            key_buckets: HashMap::new(),
            ip_buckets: HashMap::new(),
            net_buckets: HashMap::new(),
            channels: HashMap::new(),
            file: None,
            dirty: false,
            last_prune: 0.0,
        }
    }

    /// An event with the given key byte, id prefix zeros (in hex digits) and target.
    fn ev(key: u16, zeros: usize, target: Option<u32>, content: &str) -> Event {
        let mut tags = vec![
            vec!["g".to_owned(), "u0".to_owned()],
            vec!["n".to_owned(), "someone".to_owned()],
        ];
        if let Some(t) = target {
            tags.push(vec!["nonce".to_owned(), "1".to_owned(), t.to_string()]);
        }
        let id = format!("{}{}", "0".repeat(zeros), "f".repeat(64 - zeros));
        Event {
            id,
            pubkey: format!("{:064x}", key),
            delegated_by: None,
            created_at: 0,
            kind: 20000,
            tags,
            content: content.to_owned(),
            sig: String::new(),
            tagidx: None,
        }
    }

    fn ev_in(key: u16, zeros: usize, target: Option<u32>, cell: &str) -> Event {
        let mut e = ev(key, zeros, target, "hello");
        e.tags[0][1] = cell.to_owned();
        e
    }

    #[test]
    fn channels_are_bounded() {
        let mut f = cfg();
        f.max_channels = 1000;
        let mut s = state_with(&f);
        for i in 0..5000u16 {
            let _ = s.check(&ev_in(1, 0, None, &format!("c{i}")), "192.0.2.1", 1.0);
            assert!(s.channels.len() <= 1000);
        }
    }

    #[test]
    fn flooded_channel_is_not_forgotten() {
        let mut f = cfg();
        f.max_channels = 1000;
        let mut s = state_with(&f);
        for k in 0..20u16 {
            let _ = s.check(&ev_in(100 + k, 0, None, "u0"), "192.0.2.1", 10.0);
        }
        assert_eq!(s.flood_channels(11.0), 1);
        for i in 0..3000u16 {
            let _ = s.check(&ev_in(1, 0, None, &format!("c{i}")), "192.0.2.1", 12.0);
        }
        assert!(s.channels.contains_key("g:u0"));
        assert!(matches!(
            s.check(&ev_in(9000, 0, None, "u0"), "192.0.2.1", 13.0),
            Err(Refusal::Pow { flood: true, .. })
        ));
    }

    #[test]
    fn table_full_of_floods_treats_new_channel_as_flooded() {
        let mut f = cfg();
        f.max_channels = 1000;
        f.new_keys = 1;
        let mut s = state_with(&f);
        for i in 0..1000u16 {
            let _ = s.check(&ev_in(100 + i, 0, None, &format!("c{i}")), "192.0.2.1", 1.0);
        }
        assert_eq!(s.flood_channels(2.0), 1000);
        assert!(matches!(
            s.check(&ev_in(5000, 0, None, "new"), "192.0.2.1", 2.0),
            Err(Refusal::Pow { flood: true, .. })
        ));
        assert!(s
            .check(&ev_in(5001, 5, Some(20), "new"), "192.0.2.1", 2.0)
            .is_ok());
        assert_eq!(s.channels.len(), 1000);
    }

    #[test]
    fn new_keys_of_a_channel_are_bounded() {
        let mut s = state_with(&cfg());
        for k in 0..2000u16 {
            let _ = s.check(&ev_in(100 + k, 0, None, "u0"), "192.0.2.1", 10.0);
        }
        assert!(s.channels["g:u0"].new_keys.len() <= 80);
    }

    #[test]
    fn leading_bits() {
        assert_eq!(leading_zero_bits("ffff"), 0);
        assert_eq!(leading_zero_bits("0fff"), 4);
        assert_eq!(leading_zero_bits("007f"), 9);
        assert_eq!(leading_zero_bits("0001"), 15);
    }

    #[test]
    fn target_caps_lucky_id() {
        let e = ev(1, 5, Some(8), "x");
        assert_eq!(pow_of(&e), 8);
        let e = ev(1, 5, None, "x");
        assert_eq!(pow_of(&e), 20);
    }

    #[test]
    fn pow_by_kind_is_checked() {
        let mut f = cfg();
        f.pow_by_kind.insert("20000".into(), 8);
        let mut s = state_with(&f);
        assert_eq!(
            s.check(&ev(1, 1, None, "hi"), "192.0.2.1", 100.0),
            Err(Refusal::Pow {
                have: 4,
                bits: 8,
                flood: false
            })
        );
        assert!(s
            .check(&ev(1, 2, Some(8), "hi"), "192.0.2.1", 100.0)
            .is_ok());
    }

    /// The robot of 2026-12-01: one new key per message, 12 bits, 50 per minute,
    /// against three humans whose keys the relay already knows.
    #[test]
    fn robot_is_bounded_and_humans_pass() {
        let mut f = cfg();
        f.key_per_min = 30;
        f.ip_per_min = 120;
        f.net_per_min = 600;
        let mut s = state_with(&f);
        // Humans post once, long before.
        for k in 1..=3u16 {
            assert!(s.check(&ev(k, 0, None, "salut"), "192.0.2.10", 0.0).is_ok());
        }
        let start = 10_000.0;
        let mut accepted = 0;
        let mut humans_ok = 0;
        for i in 0..1000u16 {
            let now = start + f64::from(i) * 1.2; // 50 per minute
                                                  // Each robot message comes from another address (Tor) and key.
            let ip = format!("198.51.{}.{}", i / 250, i % 250 + 1);
            if s.check(&ev(1000 + i, 3, Some(12), "hate"), &ip, now)
                .is_ok()
            {
                accepted += 1;
            }
            if i % 50 == 0
                && s.check(&ev(1 + i % 3, 0, None, "bonjour"), "192.0.2.10", now)
                    .is_ok()
            {
                humans_ok += 1;
            }
        }
        // 20 minutes of robot: before the flood state, at most `new_keys` pass; in it,
        // none (12 bits < 20 required).
        assert!(accepted <= f.new_keys as usize, "accepted {accepted}");
        assert_eq!(humans_ok, 20);
        assert_eq!(s.flood_channels(start + 1000.0 * 1.2), 1);
    }

    #[test]
    fn robot_with_enough_pow_gets_a_quota() {
        let f = cfg();
        let mut s = state_with(&f);
        let start = 10_000.0;
        let mut accepted = 0;
        for i in 0..600u16 {
            let now = start + f64::from(i) * 1.2;
            let ip = format!("198.51.{}.{}", i / 250, i % 250 + 1);
            if s.check(&ev(1000 + i, 6, Some(24), "hate"), &ip, now)
                .is_ok()
            {
                accepted += 1;
            }
        }
        // 12 minutes: the first new keys, then 6 per minute at most.
        let bound = f.new_keys as usize + 13 * f.flood_new_keys_per_min as usize;
        assert!(accepted <= bound, "accepted {accepted} > {bound}");
        assert!(accepted > f.new_keys as usize);
    }

    #[test]
    fn flood_state_ends_after_a_calm_window() {
        let f = cfg();
        let mut s = state_with(&f);
        for i in 0..30u16 {
            let _ = s.check(
                &ev(1000 + i, 0, None, "x"),
                &format!("198.51.0.{}", i + 1),
                f64::from(i),
            );
        }
        assert_eq!(s.flood_channels(31.0), 1);
        let later = 31.0 + f.window_seconds as f64 + 1.0;
        assert_eq!(s.flood_channels(later), 0);
        // A newcomer passes again without proof of work.
        assert!(s
            .check(&ev(5000, 0, None, "x"), "192.0.2.99", later)
            .is_ok());
    }

    #[test]
    fn per_key_and_per_address_limits() {
        let mut f = cfg();
        f.key_per_min = 30;
        f.key_burst = 10;
        let mut s = state_with(&f);
        let mut ok = 0;
        for i in 0..20 {
            if s.check(&ev(7, 0, None, "x"), "192.0.2.7", 1.0 + f64::from(i) * 0.01)
                .is_ok()
            {
                ok += 1;
            }
        }
        assert_eq!(ok, 10);
        let mut f = cfg();
        f.ip_per_min = 40;
        f.key_per_min = 0;
        f.new_keys = 0;
        let mut s = state_with(&f);
        let mut ok = 0;
        for i in 0..20u16 {
            if s.check(&ev(100 + i, 0, None, "x"), "192.0.2.8", 1.0)
                .is_ok()
            {
                ok += 1;
            }
        }
        assert_eq!(ok, 10); // burst of max(40/4, 10)
    }

    #[test]
    fn tor_exits_get_a_larger_bucket() {
        let mut f = cfg();
        f.ip_per_min = 40;
        f.key_per_min = 0;
        f.new_keys = 0;
        let mut s = state_with(&f);
        s.tor.insert("192.0.2.9".parse().unwrap());
        let mut ok = 0;
        for i in 0..200u16 {
            if s.check(&ev(100 + i, 0, None, "x"), "192.0.2.9", 1.0)
                .is_ok()
            {
                ok += 1;
            }
        }
        assert_eq!(ok, 100); // 40 x 10 / 4
    }

    #[test]
    fn similar_texts_from_many_keys() {
        let mut f = cfg();
        f.similar_count = 3;
        f.new_keys = 0;
        let mut s = state_with(&f);
        let text = "you will all regret this ghuacaincetevs";
        assert!(s.check(&ev(1, 0, None, text), "192.0.2.1", 1.0).is_ok());
        assert!(s
            .check(
                &ev(2, 0, None, "you will all regret this ghuacaincftevu"),
                "192.0.2.2",
                2.0
            )
            .is_ok());
        assert_eq!(
            s.check(
                &ev(3, 0, None, "You will ALL regret this ghuacaincgtevv"),
                "192.0.2.3",
                3.0
            )
            .map_err(|r| r.reason()),
            Err("similar")
        );
        assert!(s
            .check(
                &ev(4, 0, None, "une phrase tout à fait différente"),
                "192.0.2.4",
                4.0
            )
            .is_ok());
    }

    #[test]
    fn patterns_block_content_and_nicknames() {
        let f = cfg();
        let mut s = state_with(&f);
        s.content = Some(RegexSet::new(["(?i)ghuacainc"]).unwrap());
        s.nicknames = Some(RegexSet::new(["(?i)^aubrey-plaza$"]).unwrap());
        assert_eq!(
            s.check(&ev(1, 0, None, "xx GHUACAINCetevs"), "192.0.2.1", 1.0)
                .map_err(|r| r.reason()),
            Err("pattern")
        );
        let mut e = ev(2, 0, None, "hello");
        e.tags[1][1] = "Aubrey-Plaza".into();
        assert!(s.check(&e, "192.0.2.1", 1.0).is_err());
    }

    #[test]
    fn key_memory_survives_a_file() {
        let dir = std::env::temp_dir().join(format!("flood-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.bin");
        let mut keys = HashMap::new();
        keys.insert([7u8; 32], KeyRec { first: 5, last: 9 });
        let mut data = MAGIC.to_vec();
        for (pk, r) in &keys {
            data.extend_from_slice(pk);
            data.extend_from_slice(&r.first.to_le_bytes());
            data.extend_from_slice(&r.last.to_le_bytes());
        }
        std::fs::write(&path, data).unwrap();
        let back = load_keys(&path);
        assert_eq!(
            back.get(&[7u8; 32]).map(|r| (r.first, r.last)),
            Some((5, 9))
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn refusal_messages_follow_the_draft() {
        let r = Refusal::Pow {
            have: 12,
            bits: 20,
            flood: true,
        };
        assert_eq!(r.message(), "difficulty 12 is less than 20");
        let full = format!("pow: {}", r.message());
        let re = regex::Regex::new(
            r"^pow: difficulty (0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-6]) is less than ([1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-6])$",
        )
        .unwrap();
        assert!(re.is_match(&full));
    }
}
