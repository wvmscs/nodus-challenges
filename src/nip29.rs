//! NIP-29 relay-based groups.
//!
//! A group lives on this relay. The relay keeps its state (metadata, flags,
//! admins and roles, members, invite codes), checks every event that carries
//! an `h` tag before it is stored, filters what each connection may read, and
//! publishes the state as relay-signed events 39000 to 39003.
//!
//! The state is not stored in its own tables: it is rebuilt at start-up by
//! replaying the stored moderation events (9000 to 9022) in time order,
//! with the same checks as when they arrived. A group deleted with 9008 or an
//! event deleted with 9005 is hidden in the database, like a NIP-09 deletion.
//!
//! The relay secret key is read from the environment (`NIP29_RELAY_SECRET`,
//! `nsec` or 64 hex characters); without it, from `nip29.key` in the data
//! folder, made at the first start. Never from the configuration file.
//!
//! Roles: `admin` may do every moderation action; `moderator` may add and
//! remove plain members, delete events and create invite codes.
//! The relay's own key acts as an admin of every group (it signs the
//! `put-user` it issues when a member joins with an invite code).
//!
//! Private groups can only be read by members: this needs NIP-42
//! authentication (`authorization.nip42_auth = true`), otherwise nobody can
//! read them.

use crate::config::Nip29 as Nip29Config;
use crate::db::QueryResult;
use crate::event::Event;
use crate::repo::NostrRepo;
use crate::subscription::Subscription;
use crate::utils::unix_time;
use bitcoin_hashes::{sha256, Hash};
use secp256k1::{KeyPair, Message, Secp256k1, XOnlyPublicKey};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, OnceLock, RwLock};
use tracing::{info, warn};

/// Environment variable that holds the relay secret key (hex).
pub const SECRET_ENV: &str = "NIP29_RELAY_SECRET";

pub const KIND_PUT_USER: u64 = 9000;
pub const KIND_REMOVE_USER: u64 = 9001;
pub const KIND_EDIT_METADATA: u64 = 9002;
pub const KIND_DELETE_EVENT: u64 = 9005;
pub const KIND_CREATE_GROUP: u64 = 9007;
pub const KIND_DELETE_GROUP: u64 = 9008;
pub const KIND_CREATE_INVITE: u64 = 9009;
pub const KIND_JOIN: u64 = 9021;
pub const KIND_LEAVE: u64 = 9022;
pub const KIND_GROUP_METADATA: u64 = 39000;
pub const KIND_GROUP_ADMINS: u64 = 39001;
pub const KIND_GROUP_MEMBERS: u64 = 39002;
pub const KIND_GROUP_ROLES: u64 = 39003;

/// Kinds replayed at start-up to rebuild the state.
const STATE_KINDS: [u64; 9] = [
    KIND_PUT_USER,
    KIND_REMOVE_USER,
    KIND_EDIT_METADATA,
    KIND_DELETE_EVENT,
    KIND_CREATE_GROUP,
    KIND_DELETE_GROUP,
    KIND_CREATE_INVITE,
    KIND_JOIN,
    KIND_LEAVE,
];

/// Number of recent event ids kept per group, for the `previous` check.
const RECENT: usize = 200;

/// What an author may do in a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Power {
    None,
    Member,
    Moderator,
    Admin,
}

/// One group and its state.
#[derive(Debug, Clone, Default)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub about: String,
    pub picture: String,
    /// Only members can read.
    pub private: bool,
    /// Joining needs an invite code.
    pub closed: bool,
    /// The metadata is only shown to members.
    pub hidden: bool,
    /// Only members can write.
    pub restricted: bool,
    /// Admins (hex key) and their roles.
    pub admins: BTreeMap<String, Vec<String>>,
    /// Members (hex key). Admins are members too.
    pub members: BTreeSet<String>,
    invites: HashSet<String>,
    recent: VecDeque<String>,
    /// While importing a group moved from another relay, late events are
    /// accepted until this time.
    import_until: Option<u64>,
}

impl Group {
    fn is_member(&self, pk: &str) -> bool {
        self.members.contains(pk) || self.admins.contains_key(pk)
    }
}

/// What the relay must do once an accepted event is stored.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The group whose state events must be published again.
    pub republish: Option<String>,
    /// Events to hide (9005).
    pub hide: Vec<String>,
    /// A group was deleted: hide all its events (9008).
    pub deleted_group: Option<String>,
    /// A member joined with an invite code: the relay issues a put-user.
    pub put_user: Option<(String, String)>,
}

/// The state of every group on this relay.
#[derive(Debug, Default)]
pub struct State {
    relay_pk: String,
    groups: HashMap<String, Group>,
    creators: Option<HashSet<String>>,
    max_age: u64,
    import_window: u64,
}

fn tag_value<'a>(ev: &'a Event, name: &str) -> Option<&'a str> {
    ev.tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == name)
        .map(|t| t[1].as_str())
}

fn tag_values<'a>(ev: &'a Event, name: &'a str) -> impl Iterator<Item = &'a str> {
    ev.tags
        .iter()
        .filter(move |t| t.len() >= 2 && t[0] == name)
        .map(|t| t[1].as_str())
}

fn has_flag(ev: &Event, name: &str) -> bool {
    ev.tags.iter().any(|t| !t.is_empty() && t[0] == name)
}

/// A group id is made of `a-z0-9-_`, 1 to 64 characters.
#[must_use]
pub fn valid_group_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// The group an event is about: its `h` tag, or the `d` tag of a state event.
#[must_use]
pub fn group_of(ev: &Event) -> Option<&str> {
    if (KIND_GROUP_METADATA..=KIND_GROUP_ROLES).contains(&ev.kind) {
        tag_value(ev, "d")
    } else {
        tag_value(ev, "h")
    }
}

impl State {
    #[must_use]
    pub fn new(relay_pk: &str, cfg: &Nip29Config) -> Self {
        State {
            relay_pk: relay_pk.to_owned(),
            groups: HashMap::new(),
            creators: cfg
                .creators
                .as_ref()
                .filter(|c| !c.is_empty())
                .map(|c| c.iter().cloned().collect()),
            max_age: cfg.max_age_seconds,
            import_window: cfg.import_window_seconds,
        }
    }

    #[must_use]
    pub fn group(&self, id: &str) -> Option<&Group> {
        self.groups.get(id)
    }

    fn power(&self, g: &Group, pk: &str) -> Power {
        if pk == self.relay_pk {
            return Power::Admin;
        }
        match g.admins.get(pk) {
            Some(roles) if roles.iter().any(|r| r == "admin") => Power::Admin,
            Some(roles) if roles.iter().any(|r| r == "moderator") => Power::Moderator,
            Some(_) => Power::Member,
            None if g.members.contains(pk) => Power::Member,
            None => Power::None,
        }
    }

    /// Checks an event before it is stored. `now` is `None` during the
    /// start-up replay (no time checks). Returns a NIP-01 `OK` message
    /// (with its prefix) when the event is refused.
    pub fn check(&self, ev: &Event, now: Option<u64>) -> Result<(), String> {
        if (KIND_GROUP_METADATA..=KIND_GROUP_ROLES).contains(&ev.kind) {
            if ev.pubkey != self.relay_pk {
                return Err("restricted: group state events are signed by the relay".into());
            }
            return Ok(());
        }
        let is_group_kind = (KIND_PUT_USER..=KIND_LEAVE).contains(&ev.kind);
        let Some(gid) = tag_value(ev, "h") else {
            if is_group_kind {
                return Err("invalid: missing h tag".into());
            }
            return Ok(());
        };
        if !valid_group_id(gid) {
            return Err("invalid: bad group id".into());
        }
        let group = self.groups.get(gid);
        if let Some(now) = now {
            let late = ev.created_at.saturating_add(self.max_age) < now;
            let importing = group.and_then(|g| g.import_until).is_some_and(|t| t >= now);
            let starts_import =
                ev.kind == KIND_CREATE_GROUP && group.is_none() && self.import_window > 0;
            if late && !importing && !starts_import {
                return Err("invalid: event too old for this group".into());
            }
        }
        if ev.kind == KIND_CREATE_GROUP {
            if group.is_some() {
                return Err("duplicate: group already exists".into());
            }
            if let Some(creators) = &self.creators {
                if !creators.contains(&ev.pubkey) {
                    return Err("restricted: you may not create groups on this relay".into());
                }
            }
            return Ok(());
        }
        let Some(g) = group else {
            return Err("invalid: unknown group".into());
        };
        let power = self.power(g, &ev.pubkey);
        match ev.kind {
            KIND_JOIN => {
                if g.is_member(&ev.pubkey) {
                    return Err("duplicate: already a member".into());
                }
                if g.closed && !tag_values(ev, "code").any(|c| g.invites.contains(c)) {
                    return Err("restricted: this group needs an invite code".into());
                }
                Ok(())
            }
            KIND_LEAVE => {
                if g.is_member(&ev.pubkey) {
                    Ok(())
                } else {
                    Err("invalid: not a member".into())
                }
            }
            KIND_PUT_USER => {
                let gives_roles = ev
                    .tags
                    .iter()
                    .any(|t| t.len() >= 3 && t[0] == "p" && !t[2].is_empty());
                let need = if gives_roles {
                    Power::Admin
                } else {
                    Power::Moderator
                };
                if power >= need {
                    Ok(())
                } else {
                    Err("restricted: not allowed to add members".into())
                }
            }
            KIND_REMOVE_USER => {
                let removes_admin = tag_values(ev, "p").any(|p| g.admins.contains_key(p));
                let need = if removes_admin {
                    Power::Admin
                } else {
                    Power::Moderator
                };
                if power >= need {
                    Ok(())
                } else {
                    Err("restricted: not allowed to remove this member".into())
                }
            }
            KIND_DELETE_EVENT | KIND_CREATE_INVITE => {
                if power >= Power::Moderator {
                    Ok(())
                } else {
                    Err("restricted: moderators only".into())
                }
            }
            k if (KIND_PUT_USER..=9020).contains(&k) => {
                if power >= Power::Admin {
                    Ok(())
                } else {
                    Err("restricted: admins only".into())
                }
            }
            _ => {
                if (g.restricted || g.private) && power < Power::Member {
                    return Err("restricted: only members can write in this group".into());
                }
                // NIP-29 `previous`: the first 8 hex characters of recent
                // events of this group. Only checked once the relay knows
                // enough recent events (not just after a restart).
                if g.recent.len() >= RECENT / 4 {
                    for p in tag_values(ev, "previous") {
                        if !g.recent.iter().any(|id| id.starts_with(p)) {
                            return Err("invalid: unknown previous event".into());
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Applies an accepted event to the state.
    pub fn apply(&mut self, ev: &Event, now: Option<u64>) -> Outcome {
        let mut out = Outcome::default();
        let Some(gid) = tag_value(ev, "h").map(str::to_owned) else {
            return out;
        };
        if ev.kind == KIND_CREATE_GROUP {
            let mut g = Group {
                id: gid.clone(),
                name: tag_value(ev, "name").unwrap_or(&gid).to_owned(),
                ..Group::default()
            };
            set_flags(&mut g, ev);
            g.admins.insert(ev.pubkey.clone(), vec!["admin".into()]);
            g.members.insert(ev.pubkey.clone());
            if let Some(now) = now {
                if ev.created_at.saturating_add(self.max_age) < now {
                    g.import_until = Some(now + self.import_window);
                    info!("nip29: importing group {}", gid);
                }
            }
            self.groups.insert(gid.clone(), g);
            out.republish = Some(gid);
            return out;
        }
        if ev.kind == KIND_DELETE_GROUP {
            self.groups.remove(&gid);
            out.deleted_group = Some(gid);
            return out;
        }
        let relay_pk = self.relay_pk.clone();
        let Some(g) = self.groups.get_mut(&gid) else {
            return out;
        };
        match ev.kind {
            KIND_PUT_USER => {
                for t in ev.tags.iter().filter(|t| t.len() >= 2 && t[0] == "p") {
                    g.members.insert(t[1].clone());
                    let roles: Vec<String> =
                        t[2..].iter().filter(|r| !r.is_empty()).cloned().collect();
                    if !roles.is_empty() {
                        g.admins.insert(t[1].clone(), roles);
                    }
                }
                out.republish = Some(gid);
            }
            KIND_REMOVE_USER => {
                for p in tag_values(ev, "p") {
                    g.members.remove(p);
                    g.admins.remove(p);
                }
                out.republish = Some(gid);
            }
            KIND_EDIT_METADATA => {
                if let Some(v) = tag_value(ev, "name") {
                    g.name = v.to_owned();
                }
                if let Some(v) = tag_value(ev, "about") {
                    g.about = v.to_owned();
                }
                if let Some(v) = tag_value(ev, "picture") {
                    g.picture = v.to_owned();
                }
                set_flags(g, ev);
                out.republish = Some(gid);
            }
            KIND_DELETE_EVENT => {
                out.hide = tag_values(ev, "e").map(str::to_owned).collect();
            }
            KIND_CREATE_INVITE => {
                for c in tag_values(ev, "code") {
                    g.invites.insert(c.to_owned());
                }
            }
            KIND_JOIN => {
                if g.closed {
                    // An invite code is used once.
                    let used: Vec<String> = tag_values(ev, "code")
                        .filter(|c| g.invites.contains(*c))
                        .map(str::to_owned)
                        .collect();
                    if let Some(c) = used.first() {
                        g.invites.remove(c);
                    }
                }
                g.members.insert(ev.pubkey.clone());
                if ev.pubkey != relay_pk {
                    out.put_user = Some((gid.clone(), ev.pubkey.clone()));
                }
                out.republish = Some(gid);
            }
            KIND_LEAVE => {
                g.members.remove(&ev.pubkey);
                g.admins.remove(&ev.pubkey);
                out.republish = Some(gid);
            }
            _ => {
                g.recent.push_back(ev.id.clone());
                if g.recent.len() > RECENT {
                    g.recent.pop_front();
                }
            }
        }
        out
    }

    /// Decides whether a connection, authenticated (NIP-42) as `reader` or
    /// not, may receive an event.
    #[must_use]
    pub fn can_read(&self, ev: &Event, reader: Option<&str>) -> bool {
        let Some(g) = group_of(ev).and_then(|id| self.groups.get(id)) else {
            return true;
        };
        if reader.is_some_and(|r| g.is_member(r) || r == self.relay_pk) {
            return true;
        }
        // A user reads its own addition and removal, also once removed: without it, a
        // removed member never learns it.
        if (ev.kind == KIND_PUT_USER || ev.kind == KIND_REMOVE_USER)
            && reader.is_some_and(|r| tag_values(ev, "p").any(|p| p == r))
        {
            return true;
        }
        if ev.kind == KIND_GROUP_METADATA {
            !g.hidden
        } else {
            !g.private
        }
    }

    /// The unsigned state events (kind, tags) of a group.
    #[must_use]
    pub fn state_events(&self, gid: &str) -> Vec<(u64, Vec<Vec<String>>)> {
        let Some(g) = self.groups.get(gid) else {
            return vec![];
        };
        let d = vec!["d".to_owned(), gid.to_owned()];
        let mut meta = vec![
            d.clone(),
            vec!["name".into(), g.name.clone()],
            vec!["about".into(), g.about.clone()],
            vec!["picture".into(), g.picture.clone()],
            vec![if g.private { "private" } else { "public" }.into()],
            vec![if g.closed { "closed" } else { "open" }.into()],
        ];
        if g.hidden {
            meta.push(vec!["hidden".into()]);
        }
        if g.restricted {
            meta.push(vec!["restricted".into()]);
        }
        let mut admins = vec![d.clone()];
        for (pk, roles) in &g.admins {
            let mut t = vec!["p".to_owned(), pk.clone()];
            t.extend(roles.iter().cloned());
            admins.push(t);
        }
        let mut members = vec![d.clone()];
        for pk in g.members.iter().chain(g.admins.keys()) {
            let t = vec!["p".to_owned(), pk.clone()];
            if !members.contains(&t) {
                members.push(t);
            }
        }
        let roles = vec![
            d,
            vec![
                "role".into(),
                "admin".into(),
                "every moderation action".into(),
            ],
            vec![
                "role".into(),
                "moderator".into(),
                "add and remove members, delete events, create invite codes".into(),
            ],
        ];
        vec![
            (KIND_GROUP_METADATA, meta),
            (KIND_GROUP_ADMINS, admins),
            (KIND_GROUP_MEMBERS, members),
            (KIND_GROUP_ROLES, roles),
        ]
    }
}

fn set_flags(g: &mut Group, ev: &Event) {
    for (on, off, flag) in [
        ("private", "public", &mut g.private),
        ("closed", "open", &mut g.closed),
        ("hidden", "visible", &mut g.hidden),
        ("restricted", "unrestricted", &mut g.restricted),
    ] {
        if has_flag(ev, on) {
            *flag = true;
        } else if has_flag(ev, off) {
            *flag = false;
        }
    }
}

/// Signs events with the relay key.
pub struct Signer {
    keypair: KeyPair,
    pubkey: String,
    /// Last `created_at` used per group and state kind, so that two updates
    /// in the same second still replace each other.
    last: std::sync::Mutex<HashMap<(String, u64), u64>>,
}

impl Signer {
    /// Builds a signer from a 64-hex secret key.
    pub fn from_hex(secret: &str) -> Result<Self, String> {
        let secp = Secp256k1::new();
        let keypair = KeyPair::from_seckey_str(&secp, secret.trim())
            .map_err(|_| "the NIP-29 relay key is not a valid secret key".to_string())?;
        let pubkey = XOnlyPublicKey::from_keypair(&keypair).to_string();
        Ok(Signer {
            keypair,
            pubkey,
            last: std::sync::Mutex::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn pubkey(&self) -> &str {
        &self.pubkey
    }

    fn created_at(&self, gid: &str, kind: u64) -> u64 {
        let now = unix_time();
        if !(KIND_GROUP_METADATA..=KIND_GROUP_ROLES).contains(&kind) {
            return now;
        }
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let key = (gid.to_owned(), kind);
        let prev = last.get(&key).copied().unwrap_or(0);
        let t = now.max(prev + 1);
        last.insert(key, t);
        t
    }

    /// Signs an event of this relay about group `gid`.
    #[must_use]
    pub fn sign(&self, gid: &str, kind: u64, tags: Vec<Vec<String>>) -> Event {
        let mut ev = Event {
            id: String::new(),
            pubkey: self.pubkey.clone(),
            delegated_by: None,
            created_at: self.created_at(gid, kind),
            kind,
            tags,
            content: String::new(),
            sig: String::new(),
            tagidx: None,
        };
        let canonical = ev.to_canonical().unwrap_or_default();
        let digest = sha256::Hash::hash(canonical.as_bytes());
        ev.id = format!("{digest:x}");
        let secp = Secp256k1::new();
        let msg = Message::from_slice(digest.as_ref()).expect("32-byte digest");
        ev.sig = secp
            .sign_schnorr_no_aux_rand(&msg, &self.keypair)
            .to_string();
        ev.build_index();
        ev
    }
}

static STATE: OnceLock<RwLock<State>> = OnceLock::new();
static SIGNER: OnceLock<Signer> = OnceLock::new();

/// True when NIP-29 is enabled and started.
pub fn active() -> bool {
    STATE.get().is_some()
}

/// The relay public key (hex), if NIP-29 is active.
pub fn relay_pubkey() -> Option<String> {
    SIGNER.get().map(|s| s.pubkey.clone())
}

/// File of the relay key in the data folder, when the environment does not give it.
pub const SECRET_FILE: &str = "nip29.key";

/// Starts NIP-29 if enabled. The relay key comes from the environment (`nsec` or hex);
/// without it, from `nip29.key` in the data folder, made at the first start.
pub fn init(cfg: &Nip29Config, nip42_auth: bool, data_dir: &str) -> Result<(), String> {
    if !cfg.enabled {
        return Ok(());
    }
    let secret = match std::env::var(SECRET_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => crate::keys::secret_to_hex(&s).map_err(|e| format!("{SECRET_ENV}: {e}"))?,
        None => {
            let path = std::path::Path::new(data_dir).join(SECRET_FILE);
            let (s, made) = crate::keys::load_or_create_secret(&path)?;
            if made {
                info!("nip29: new relay key written to {}", path.display());
            } else {
                info!("nip29: relay key read from {}", path.display());
            }
            s
        }
    };
    let signer = Signer::from_hex(&secret)?;
    let state = State::new(signer.pubkey(), cfg);
    if !nip42_auth {
        warn!("nip29: NIP-42 authentication is off: nobody can read private groups");
    }
    info!("nip29: groups enabled, relay key {}", signer.pubkey());
    SIGNER.set(signer).ok();
    // A relay restarted in the same process starts from an empty state too.
    let lock = STATE.get_or_init(|| RwLock::new(State::default()));
    *lock.write().unwrap_or_else(|e| e.into_inner()) = state;
    Ok(())
}

/// The number of groups the relay holds (0 when NIP-29 is off).
#[must_use]
pub fn group_count() -> usize {
    state_read().map_or(0, |s| s.groups.len())
}

fn state_read() -> Option<std::sync::RwLockReadGuard<'static, State>> {
    STATE
        .get()
        .map(|s| s.read().unwrap_or_else(|e| e.into_inner()))
}

fn state_write() -> Option<std::sync::RwLockWriteGuard<'static, State>> {
    STATE
        .get()
        .map(|s| s.write().unwrap_or_else(|e| e.into_inner()))
}

/// Turns a refusal from [`State::check`] (`prefix: text`) into a notice.
#[must_use]
pub fn refusal(id: String, msg: &str) -> crate::notice::Notice {
    use crate::notice::Notice;
    let (prefix, text) = msg.split_once(": ").unwrap_or(("blocked", msg));
    match prefix {
        "invalid" => Notice::invalid(id, text),
        "restricted" => Notice::restricted(id, text),
        "duplicate" => Notice::duplicate(id),
        _ => Notice::blocked(id, text),
    }
}

/// Checks a submitted event. `Ok` when NIP-29 is off.
pub fn check(ev: &Event) -> Result<(), String> {
    match state_read() {
        Some(s) => s.check(ev, Some(unix_time())),
        None => Ok(()),
    }
}

/// Decides whether a serialized event may be sent to a connection.
pub fn can_read_json(event_str: &str, reader: Option<&str>) -> bool {
    let Some(s) = state_read() else {
        return true;
    };
    // Most events have nothing to do with groups: skip the parsing.
    if !event_str.contains("[\"h\",") && !event_str.contains("\"kind\":390") {
        return true;
    }
    match serde_json::from_str::<Event>(event_str) {
        Ok(ev) => s.can_read(&ev, reader),
        Err(_) => false,
    }
}

/// True when an unauthenticated connection asks for the events of a private
/// group (`#h` or `#d`): the relay then closes the subscription with
/// `auth-required:` (NIP-42), so that the client authenticates and asks
/// again, instead of getting an empty history.
pub fn needs_auth(sub: &Subscription, reader: Option<&str>) -> bool {
    if reader.is_some() {
        return false;
    }
    let Some(s) = state_read() else {
        return false;
    };
    sub.filters.iter().any(|f| {
        f.tags.as_ref().is_some_and(|tags| {
            ['h', 'd'].iter().any(|c| {
                tags.get(c).is_some_and(|ids| {
                    ids.iter()
                        .any(|id| s.groups.get(id).is_some_and(|g| g.private || g.hidden))
                })
            })
        })
    })
}

/// Runs a query against the store and returns the events.
async fn fetch(repo: &Arc<dyn NostrRepo>, filter: serde_json::Value) -> Vec<Event> {
    let sub: Subscription =
        match serde_json::from_value(serde_json::json!(["REQ", "nip29", filter])) {
            Ok(s) => s,
            Err(e) => {
                warn!("nip29: bad internal filter: {e}");
                return vec![];
            }
        };
    let (tx, mut rx) = tokio::sync::mpsc::channel::<QueryResult>(100_000);
    let (_abandon_tx, abandon_rx) = tokio::sync::oneshot::channel::<()>();
    if let Err(e) = repo
        .query_subscription(sub, "nip29".into(), tx, abandon_rx)
        .await
    {
        warn!("nip29: query failed: {e:?}");
        return vec![];
    }
    let mut out = vec![];
    while let Some(r) = rx.recv().await {
        if r.event == "EOSE" {
            break;
        }
        if let Ok(ev) = serde_json::from_str::<Event>(&r.event) {
            out.push(ev);
        }
    }
    out
}

/// Order of moderation kinds that share the same second: a group is created,
/// then invites, joins and additions, then edits, then removals, then the
/// group deletion. The relay does not keep the arrival order of events.
fn same_second_rank(kind: u64) -> u8 {
    match kind {
        KIND_CREATE_GROUP => 0,
        KIND_CREATE_INVITE => 1,
        KIND_JOIN => 2,
        KIND_PUT_USER => 3,
        KIND_EDIT_METADATA => 4,
        KIND_DELETE_EVENT => 5,
        KIND_REMOVE_USER | KIND_LEAVE => 6,
        KIND_DELETE_GROUP => 7,
        _ => 8,
    }
}

/// Sorts moderation events in the order they are replayed.
fn replay_order(events: &mut [Event]) {
    events.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then(same_second_rank(a.kind).cmp(&same_second_rank(b.kind)))
            .then(a.id.cmp(&b.id))
    });
}

/// Rebuilds the state from the stored moderation events.
pub async fn replay(repo: &Arc<dyn NostrRepo>) {
    if !active() {
        return;
    }
    // Some stores cap a query at 1000 events: read page by page.
    let mut events: Vec<Event> = vec![];
    let mut seen: HashSet<String> = HashSet::new();
    let mut since = 0u64;
    loop {
        let page = fetch(
            repo,
            serde_json::json!({ "kinds": STATE_KINDS, "since": since }),
        )
        .await;
        let full = page.len() >= 1000;
        let mut newest = since;
        for ev in page {
            newest = newest.max(ev.created_at);
            if seen.insert(ev.id.clone()) {
                events.push(ev);
            }
        }
        if !full || newest == since {
            break;
        }
        since = newest;
    }
    replay_order(&mut events);
    let mut applied = 0;
    if let Some(mut s) = state_write() {
        for ev in &events {
            if s.check(ev, None).is_ok() {
                s.apply(ev, None);
                applied += 1;
            }
        }
        info!(
            "nip29: {} groups rebuilt from {} of {} events",
            s.groups.len(),
            applied,
            events.len()
        );
    }
}

/// Stores and broadcasts an event made by the relay.
async fn publish(
    repo: &Arc<dyn NostrRepo>,
    bcast_tx: &tokio::sync::broadcast::Sender<Event>,
    ev: Event,
) {
    match repo.write_event(&ev).await {
        Ok(n) if n > 0 => {
            bcast_tx.send(ev).ok();
        }
        Ok(_) => {}
        Err(e) => warn!("nip29: could not store relay event: {e:?}"),
    }
}

/// Hides events in the store.
async fn hide(repo: &Arc<dyn NostrRepo>, ids: Vec<String>) {
    if ids.is_empty() {
        return;
    }
    match repo.hide_events(&ids).await {
        Ok(n) => info!("nip29: hid {} events", n),
        Err(e) => warn!("nip29: could not hide events: {e:?}"),
    }
}

/// Applies an event once it is stored: updates the state, hides deleted
/// events and publishes the new group state.
pub async fn after_write(
    ev: &Event,
    repo: &Arc<dyn NostrRepo>,
    bcast_tx: &tokio::sync::broadcast::Sender<Event>,
) {
    let Some(signer) = SIGNER.get() else {
        return;
    };
    let out = match state_write() {
        Some(mut s) => s.apply(ev, Some(unix_time())),
        None => return,
    };
    if !out.hide.is_empty() {
        let gid = tag_value(ev, "h").unwrap_or_default();
        // Only events of this group may be deleted by its moderators.
        let found = fetch(repo, serde_json::json!({ "ids": out.hide, "#h": [gid] })).await;
        hide(repo, found.into_iter().map(|e| e.id).collect()).await;
    }
    if let Some(gid) = &out.deleted_group {
        // Hidden events are no longer returned: repeat until none is left.
        loop {
            let ids: Vec<String> = fetch(repo, serde_json::json!({ "#h": [gid] }))
                .await
                .into_iter()
                .map(|e| e.id)
                .collect();
            if ids.is_empty() || repo.hide_events(&ids).await.unwrap_or(0) == 0 {
                break;
            }
        }
        let mut ids: Vec<String> = vec![];
        ids.extend(
            fetch(
                repo,
                serde_json::json!({
                    "kinds": [KIND_GROUP_METADATA, KIND_GROUP_ADMINS, KIND_GROUP_MEMBERS, KIND_GROUP_ROLES],
                    "authors": [signer.pubkey()],
                    "#d": [gid],
                }),
            )
            .await
            .into_iter()
            .map(|e| e.id),
        );
        hide(repo, ids).await;
    }
    if let Some((gid, pk)) = &out.put_user {
        let put = signer.sign(
            gid,
            KIND_PUT_USER,
            vec![vec!["h".into(), gid.clone()], vec!["p".into(), pk.clone()]],
        );
        publish(repo, bcast_tx, put).await;
    }
    if let Some(gid) = &out.republish {
        let events = match state_read() {
            Some(s) => s.state_events(gid),
            None => vec![],
        };
        for (kind, tags) in events {
            publish(repo, bcast_tx, signer.sign(gid, kind, tags)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: &str = "rr";
    const ALICE: &str = "aa";
    const BOB: &str = "bb";
    const CAROL: &str = "cc";

    fn cfg() -> Nip29Config {
        Nip29Config {
            enabled: true,
            creators: None,
            max_age_seconds: 3600,
            import_window_seconds: 600,
        }
    }

    fn ev(id: &str, pk: &str, kind: u64, at: u64, tags: &[&[&str]]) -> Event {
        let mut e = Event::simple_event();
        e.id = id.into();
        e.pubkey = pk.into();
        e.kind = kind;
        e.created_at = at;
        e.tags = tags
            .iter()
            .map(|t| t.iter().map(|s| (*s).to_owned()).collect())
            .collect();
        e
    }

    fn admit(s: &mut State, e: &Event, now: u64) -> Result<Outcome, String> {
        s.check(e, Some(now))?;
        Ok(s.apply(e, Some(now)))
    }

    fn private_group(s: &mut State) {
        let create = ev(
            "c1",
            ALICE,
            KIND_CREATE_GROUP,
            1000,
            &[
                &["h", "srv"],
                &["name", "Server"],
                &["private"],
                &["closed"],
                &["restricted"],
            ],
        );
        let out = admit(s, &create, 1000).unwrap();
        assert_eq!(out.republish.as_deref(), Some("srv"));
    }

    #[test]
    fn creator_is_admin_and_flags_are_set() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        let g = s.group("srv").unwrap();
        assert!(g.private && g.closed && g.restricted && !g.hidden);
        assert_eq!(g.admins.get(ALICE).unwrap(), &vec!["admin".to_owned()]);
        let again = ev("c2", BOB, KIND_CREATE_GROUP, 1001, &[&["h", "srv"]]);
        assert!(s
            .check(&again, Some(1001))
            .unwrap_err()
            .starts_with("duplicate"));
    }

    #[test]
    fn non_members_cannot_write_or_read_a_private_group() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        let msg = ev("m1", BOB, 9, 1002, &[&["h", "srv"]]);
        assert!(s
            .check(&msg, Some(1002))
            .unwrap_err()
            .starts_with("restricted"));
        let alice_msg = ev("m2", ALICE, 9, 1002, &[&["h", "srv"]]);
        admit(&mut s, &alice_msg, 1002).unwrap();
        assert!(s.can_read(&alice_msg, Some(ALICE)));
        assert!(!s.can_read(&alice_msg, Some(BOB)));
        assert!(!s.can_read(&alice_msg, None));
        // The metadata of a private, not hidden, group stays readable.
        let meta = ev("s1", RELAY, KIND_GROUP_METADATA, 1002, &[&["d", "srv"]]);
        assert!(s.can_read(&meta, None));
        let members = ev("s2", RELAY, KIND_GROUP_MEMBERS, 1002, &[&["d", "srv"]]);
        assert!(!s.can_read(&members, None));
    }

    #[test]
    fn a_removed_member_reads_its_own_removal() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        let add = ev(
            "a1",
            ALICE,
            KIND_PUT_USER,
            1002,
            &[&["h", "srv"], &["p", BOB]],
        );
        admit(&mut s, &add, 1002).unwrap();
        let remove = ev(
            "r1",
            ALICE,
            KIND_REMOVE_USER,
            1003,
            &[&["h", "srv"], &["p", BOB]],
        );
        admit(&mut s, &remove, 1003).unwrap();
        assert!(!s.group("srv").unwrap().is_member(BOB));
        assert!(s.can_read(&remove, Some(BOB)));
        assert!(!s.can_read(&remove, Some(CAROL)));
        assert!(!s.can_read(&remove, None));
        // Nothing else of the group.
        let msg = ev("m1", ALICE, 9, 1004, &[&["h", "srv"]]);
        admit(&mut s, &msg, 1004).unwrap();
        assert!(!s.can_read(&msg, Some(BOB)));
    }

    #[test]
    fn join_with_a_one_time_invite_code() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        let join = ev(
            "j1",
            BOB,
            KIND_JOIN,
            1003,
            &[&["h", "srv"], &["code", "xyz"]],
        );
        assert!(s
            .check(&join, Some(1003))
            .unwrap_err()
            .starts_with("restricted"));
        let inv = ev(
            "i1",
            ALICE,
            KIND_CREATE_INVITE,
            1003,
            &[&["h", "srv"], &["code", "xyz"]],
        );
        admit(&mut s, &inv, 1003).unwrap();
        let out = admit(&mut s, &join, 1004).unwrap();
        assert_eq!(out.put_user, Some(("srv".into(), BOB.into())));
        assert!(s.group("srv").unwrap().is_member(BOB));
        // The code is used up.
        let join2 = ev(
            "j2",
            CAROL,
            KIND_JOIN,
            1005,
            &[&["h", "srv"], &["code", "xyz"]],
        );
        assert!(s.check(&join2, Some(1005)).is_err());
    }

    #[test]
    fn roles_limit_moderation() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        let put_mod = ev(
            "p1",
            ALICE,
            KIND_PUT_USER,
            1003,
            &[&["h", "srv"], &["p", BOB, "moderator"]],
        );
        admit(&mut s, &put_mod, 1003).unwrap();
        // A moderator adds a plain member…
        let put = ev(
            "p2",
            BOB,
            KIND_PUT_USER,
            1004,
            &[&["h", "srv"], &["p", CAROL]],
        );
        admit(&mut s, &put, 1004).unwrap();
        // …but cannot give roles, remove an admin or edit the metadata.
        let promote = ev(
            "p3",
            BOB,
            KIND_PUT_USER,
            1005,
            &[&["h", "srv"], &["p", CAROL, "admin"]],
        );
        assert!(s.check(&promote, Some(1005)).is_err());
        let kick_admin = ev(
            "r1",
            BOB,
            KIND_REMOVE_USER,
            1005,
            &[&["h", "srv"], &["p", ALICE]],
        );
        assert!(s.check(&kick_admin, Some(1005)).is_err());
        let edit = ev(
            "e1",
            BOB,
            KIND_EDIT_METADATA,
            1005,
            &[&["h", "srv"], &["name", "x"]],
        );
        assert!(s.check(&edit, Some(1005)).is_err());
        // A plain member cannot remove anyone.
        let kick = ev(
            "r2",
            CAROL,
            KIND_REMOVE_USER,
            1005,
            &[&["h", "srv"], &["p", BOB]],
        );
        assert!(s.check(&kick, Some(1005)).is_err());
        let kick = ev(
            "r3",
            ALICE,
            KIND_REMOVE_USER,
            1006,
            &[&["h", "srv"], &["p", CAROL]],
        );
        admit(&mut s, &kick, 1006).unwrap();
        assert!(!s.group("srv").unwrap().is_member(CAROL));
    }

    #[test]
    fn late_events_are_refused_except_during_an_import() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        let late = ev("m1", ALICE, 9, 1000, &[&["h", "srv"]]);
        assert!(s
            .check(&late, Some(10_000))
            .unwrap_err()
            .contains("too old"));
        // A group moved from another relay: its old creation opens a window.
        let create = ev("c9", BOB, KIND_CREATE_GROUP, 500, &[&["h", "moved"]]);
        admit(&mut s, &create, 10_000).unwrap();
        let old = ev("m9", BOB, 9, 600, &[&["h", "moved"]]);
        assert!(s.check(&old, Some(10_100)).is_ok());
        assert!(s.check(&old, Some(10_601)).is_err());
    }

    #[test]
    fn state_events_are_reserved_to_the_relay() {
        let s = State::new(RELAY, &cfg());
        let fake = ev("f1", ALICE, KIND_GROUP_MEMBERS, 1, &[&["d", "srv"]]);
        assert!(s.check(&fake, None).is_err());
        let real = ev("f2", RELAY, KIND_GROUP_MEMBERS, 1, &[&["d", "srv"]]);
        assert!(s.check(&real, None).is_ok());
    }

    #[test]
    fn delete_group_and_leave() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        let put = ev(
            "p1",
            ALICE,
            KIND_PUT_USER,
            1003,
            &[&["h", "srv"], &["p", BOB]],
        );
        admit(&mut s, &put, 1003).unwrap();
        let leave = ev("l1", BOB, KIND_LEAVE, 1004, &[&["h", "srv"]]);
        admit(&mut s, &leave, 1004).unwrap();
        assert!(!s.group("srv").unwrap().is_member(BOB));
        let del = ev("d1", ALICE, KIND_DELETE_GROUP, 1005, &[&["h", "srv"]]);
        let out = admit(&mut s, &del, 1005).unwrap();
        assert_eq!(out.deleted_group.as_deref(), Some("srv"));
        assert!(s.group("srv").is_none());
    }

    #[test]
    fn state_events_list_members_and_flags() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        let evs = s.state_events("srv");
        assert_eq!(evs.len(), 4);
        let meta = &evs[0].1;
        assert!(meta.contains(&vec!["private".to_owned()]));
        assert!(meta.contains(&vec!["closed".to_owned()]));
        let members = &evs[2].1;
        assert!(members.contains(&vec!["p".to_owned(), ALICE.to_owned()]));
    }

    #[test]
    fn signed_events_verify() {
        let signer = Signer::from_hex(&"01".repeat(32)).unwrap();
        let e = signer.sign(
            "srv",
            KIND_GROUP_METADATA,
            vec![vec!["d".into(), "srv".into()]],
        );
        assert!(e.validate().is_ok());
        let e2 = signer.sign(
            "srv",
            KIND_GROUP_METADATA,
            vec![vec!["d".into(), "srv".into()]],
        );
        assert!(e2.created_at > e.created_at);
    }

    #[test]
    fn same_second_events_replay_in_a_causal_order() {
        let mut evs = vec![
            ev(
                "ff",
                ALICE,
                KIND_REMOVE_USER,
                5,
                &[&["h", "srv"], &["p", BOB]],
            ),
            ev("ee", RELAY, KIND_PUT_USER, 5, &[&["h", "srv"], &["p", BOB]]),
            ev("dd", BOB, KIND_JOIN, 5, &[&["h", "srv"], &["code", "k"]]),
            ev(
                "cc",
                ALICE,
                KIND_CREATE_INVITE,
                5,
                &[&["h", "srv"], &["code", "k"]],
            ),
            ev(
                "bb",
                ALICE,
                KIND_CREATE_GROUP,
                5,
                &[&["h", "srv"], &["closed"]],
            ),
        ];
        replay_order(&mut evs);
        let mut s = State::new(RELAY, &cfg());
        for e in &evs {
            s.check(e, None).unwrap();
            s.apply(e, None);
        }
        assert!(!s.group("srv").unwrap().is_member(BOB));
    }

    #[test]
    fn group_ids() {
        assert!(valid_group_id("a1b2-c3_d"));
        assert!(!valid_group_id("A1"));
        assert!(!valid_group_id(""));
        assert!(!valid_group_id(&"a".repeat(65)));
    }
}
