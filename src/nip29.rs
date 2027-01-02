// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later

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
/// An admin of a group says that it is present (sent by its node now and then).
pub const KIND_ADMIN_PRESENCE: u64 = 9903;
/// The relay calls the admins of a group that has had no admin for a while, or says
/// that it deleted the group (tag `closed`). Only the relay signs it.
pub const KIND_PRESENCE_CALL: u64 = 9904;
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

/// An invite code of a group.
#[derive(Debug, Clone, Default)]
struct Invite {
    /// The 9009 event that made it: deleting that event (9005) withdraws the code.
    event: String,
    /// It serves until it is withdrawn (tag `reusable`, B2), not once.
    reusable: bool,
    /// Who made it (hex key): its codes are withdrawn when it is no longer an admin
    /// or a moderator.
    by: String,
    /// When the relay first took it (s): a member removed after this time does not
    /// come back with it.
    since: u64,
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
    /// Invite codes: code → the event that made it, and whether it serves until it is
    /// deleted (tag `reusable`, B2) instead of once.
    invites: HashMap<String, Invite>,
    recent: VecDeque<String>,
    /// While importing a group moved from another relay, late events are
    /// accepted until this time.
    import_until: Option<u64>,
    /// The group this one is a channel of (tag `parent` of its creation).
    pub parent: Option<String>,
    /// A channel with its own member list (tag `b2-reserved` of its creation): the
    /// relay does not put the server's members in it.
    pub reserved: bool,
    /// When each key was last removed (9001), in s: an invite code made before that
    /// time does not let it in again.
    removed: BTreeMap<String, u64>,
    /// When the group was deleted (9008). It takes no new event, and is erased
    /// `delete_after_days` later.
    pub deleted_at: Option<u64>,
    /// When an admin was last present (s).
    pub admin_seen: u64,
    /// When each admin was last present (s): another admin takes its role or removes
    /// it only after `presence_days` of absence.
    pub admins_seen: BTreeMap<String, u64>,
    /// Calls to the admins since then, and when the last one was made.
    pub calls: u32,
    pub last_call: u64,
}

impl Group {
    /// Withdraws the codes made by `pk` when it is no longer an admin or a moderator
    /// of the group. The members it let in stay.
    fn withdraw_codes_of(&mut self, pk: &str) {
        let keeps = self
            .admins
            .get(pk)
            .is_some_and(|r| r.iter().any(|r| r == "admin" || r == "moderator"));
        if !keeps {
            self.invites.retain(|_, i| i.by != pk);
        }
    }

    fn is_member(&self, pk: &str) -> bool {
        self.members.contains(pk) || self.admins.contains_key(pk)
    }

    fn is_admin(&self, pk: &str) -> bool {
        self.admins
            .get(pk)
            .is_some_and(|roles| roles.iter().any(|r| r == "admin"))
    }

    /// Notes that `pk` is present at `at`.
    fn saw(&mut self, pk: &str, at: u64) {
        let e = self.admins_seen.entry(pk.to_owned()).or_insert(0);
        *e = (*e).max(at);
    }

    /// True if the admin `pk` showed nothing for `period` (s) at `now`.
    fn is_absent(&self, pk: &str, now: u64, period: u64) -> bool {
        let seen = self.admins_seen.get(pk).copied().unwrap_or(0);
        now >= seen.saturating_add(period)
    }

    /// The admins (role `admin`) left once `gone` lose the role.
    fn admins_left(&self, gone: &[&str]) -> usize {
        self.admins
            .iter()
            .filter(|(pk, roles)| {
                roles.iter().any(|r| r == "admin") && !gone.contains(&pk.as_str())
            })
            .count()
    }
}

/// What the relay does for a group that has no admin present.
#[derive(Debug, PartialEq, Eq)]
pub enum Absence {
    /// Call the admins: the call number, and the admins.
    Call {
        group: String,
        call: u32,
        admins: Vec<String>,
    },
    /// No answer to the last call: delete the group and its channels.
    Close {
        group: String,
        channels: Vec<String>,
    },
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
    /// Put-users the relay issues: group, member, roles. A member who joined with an
    /// invite code is put in the server's group; every new member of a server (after a
    /// `join`, or put in by an admin) is put in each open channel of it; the members of
    /// a server are put in a new open channel.
    pub put_user: Vec<(String, String, Vec<String>)>,
    /// Other groups whose state events must be published again (the channels).
    pub republish_more: Vec<String>,
}

/// The state of every group on this relay.
#[derive(Debug, Default)]
pub struct State {
    relay_pk: String,
    groups: HashMap<String, Group>,
    creators: Option<HashSet<String>>,
    max_age: u64,
    import_window: u64,
    /// Seconds a deleted group is kept.
    delete_after: u64,
    /// Seconds without an admin before a call (0: no calls).
    presence: u64,
    presence_calls: u32,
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
        let mut s = State {
            relay_pk: relay_pk.to_owned(),
            ..State::default()
        };
        s.configure(cfg);
        s
    }

    /// Takes the settings of the configuration file (at start and on SIGHUP).
    pub fn configure(&mut self, cfg: &Nip29Config) {
        self.creators = cfg
            .creators
            .as_ref()
            .filter(|c| !c.is_empty())
            .map(|c| c.iter().cloned().collect());
        self.max_age = cfg.max_age_seconds;
        self.import_window = cfg.import_window_seconds;
        self.delete_after = cfg.delete_after_days.saturating_mul(86_400);
        self.presence = cfg.presence_days.saturating_mul(86_400);
        self.presence_calls = cfg.presence_calls;
    }

    /// Absence after which another admin may take an admin's role or remove it (s):
    /// `presence_days`, or 10 days when the calls are off.
    fn absent_after(&self) -> u64 {
        if self.presence > 0 {
            self.presence
        } else {
            10 * 86_400
        }
    }

    /// In a server's group and in its channels, another admin loses its role or is
    /// removed only when it is absent; an admin may always give up its own role (not
    /// the last admin). In a channel, an admin who shows in the server is present too.
    fn check_absent(&self, g: &Group, by: &str, targets: &[&str], now: u64) -> Result<(), String> {
        if by == self.relay_pk {
            return Ok(());
        }
        let period = self.absent_after();
        let server = g.parent.as_deref().and_then(|p| self.groups.get(p));
        if targets
            .iter()
            .filter(|t| **t != by && g.is_admin(t))
            .all(|t| {
                g.is_absent(t, now, period) && server.is_none_or(|s| s.is_absent(t, now, period))
            })
        {
            Ok(())
        } else {
            Err("restricted: this admin is present: only itself, or another admin after its absence, takes its role".into())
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
        if g.deleted_at.is_some() {
            return Err("blocked: this group is deleted".into());
        }
        let power = self.power(g, &ev.pubkey);
        // A group keeps at least one admin: the last admin deletes the group instead
        // (not checked on the replay of events stored before this rule).
        let keep_admin = now.is_some();
        match ev.kind {
            KIND_PRESENCE_CALL => {
                if ev.pubkey == self.relay_pk {
                    Ok(())
                } else {
                    Err("restricted: only the relay calls the admins".into())
                }
            }
            KIND_ADMIN_PRESENCE => {
                if power >= Power::Admin {
                    Ok(())
                } else {
                    Err("restricted: admins only".into())
                }
            }
            KIND_JOIN => {
                if g.is_member(&ev.pubkey) {
                    return Err("duplicate: already a member".into());
                }
                if g.closed && !tag_values(ev, "code").any(|c| g.invites.contains_key(c)) {
                    return Err(
                        "restricted: this group needs a valid invite code (this one was used, \
                         or withdrawn by an admin)"
                            .into(),
                    );
                }
                // A removed member comes back only with a code made after its removal.
                if let Some(removed) = g.removed.get(&ev.pubkey) {
                    if g.closed
                        && !tag_values(ev, "code")
                            .any(|c| g.invites.get(c).is_some_and(|i| i.since > *removed))
                    {
                        return Err("restricted: this invite code was made before you were \
                                    removed: ask for a new one"
                            .into());
                    }
                }
                Ok(())
            }
            KIND_LEAVE => {
                if !g.is_member(&ev.pubkey) {
                    Err("invalid: not a member".into())
                } else if keep_admin
                    && g.is_admin(&ev.pubkey)
                    && g.admins_left(&[ev.pubkey.as_str()]) == 0
                {
                    Err("restricted: the last admin cannot leave: name another admin, or delete the group".into())
                } else {
                    Ok(())
                }
            }
            KIND_PUT_USER => {
                let gives_roles = ev
                    .tags
                    .iter()
                    .any(|t| t.len() >= 3 && t[0] == "p" && !t[2].is_empty());
                // An addition sets the roles: an admin added without the role `admin`
                // loses it.
                let stripped: Vec<&str> = ev
                    .tags
                    .iter()
                    .filter(|t| t.len() >= 2 && t[0] == "p" && g.is_admin(&t[1]))
                    .filter(|t| !t[2..].iter().any(|r| r == "admin"))
                    .map(|t| t[1].as_str())
                    .collect();
                if keep_admin && !stripped.is_empty() && g.admins_left(&stripped) == 0 {
                    return Err("restricted: a group keeps at least one admin".into());
                }
                if let Some(now) = now {
                    self.check_absent(g, &ev.pubkey, &stripped, now)?;
                }
                let need = if gives_roles || !stripped.is_empty() {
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
                let removed: Vec<&str> = tag_values(ev, "p").collect();
                if keep_admin
                    && removed.iter().any(|p| g.is_admin(p))
                    && g.admins_left(&removed) == 0
                {
                    return Err("restricted: a group keeps at least one admin".into());
                }
                if let Some(now) = now {
                    self.check_absent(g, &ev.pubkey, &removed, now)?;
                }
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
            KIND_DELETE_GROUP
                if keep_admin
                    && g.parent.is_none()
                    && ev.pubkey != self.relay_pk
                    && g.admins_left(&[ev.pubkey.as_str()]) > 0 =>
            {
                // Only the last admin deletes a group (a channel follows its server).
                Err("restricted: other admins remain: only the last admin deletes the group".into())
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
                parent: tag_value(ev, "parent").map(str::to_owned),
                admin_seen: now.unwrap_or(ev.created_at),
                ..Group::default()
            };
            set_flags(&mut g, ev);
            g.reserved = ev
                .tags
                .iter()
                .any(|t| t.first().map(String::as_str) == Some(RESERVED_TAG));
            g.admins.insert(ev.pubkey.clone(), vec!["admin".into()]);
            g.members.insert(ev.pubkey.clone());
            g.saw(&ev.pubkey, now.unwrap_or(ev.created_at));
            // Every member of a server is a member of its open channels; its admins are
            // admins there too.
            if let Some(server) = g.parent.as_deref().and_then(|p| self.groups.get(p)) {
                if !g.reserved {
                    for pk in server.members.iter().chain(server.admins.keys()) {
                        if pk == &ev.pubkey || pk == &self.relay_pk || g.members.contains(pk) {
                            continue;
                        }
                        let roles = if server.is_admin(pk) {
                            vec!["admin".to_owned()]
                        } else {
                            vec![]
                        };
                        g.members.insert(pk.clone());
                        if !roles.is_empty() {
                            g.admins.insert(pk.clone(), roles.clone());
                        }
                        out.put_user.push((gid.clone(), pk.clone(), roles));
                    }
                }
            }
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
            // Kept for the operator, then erased by `due_erasures`.
            if let Some(g) = self.groups.get_mut(&gid) {
                g.deleted_at = Some(ev.created_at);
                info!("nip29: group {} deleted", gid);
            }
            if self.delete_after == 0 {
                self.groups.remove(&gid);
                out.deleted_group = Some(gid);
            }
            return out;
        }
        let relay_pk = self.relay_pk.clone();
        let Some(g) = self.groups.get_mut(&gid) else {
            return out;
        };
        let at = now.unwrap_or(ev.created_at);
        // An admin who writes in its group is present (also on the replay).
        if g.is_admin(&ev.pubkey) {
            g.saw(&ev.pubkey, at);
        }
        // New members of a server, with their roles in the server.
        let mut joined: Vec<(String, Vec<String>)> = Vec::new();
        match ev.kind {
            KIND_PUT_USER => {
                for t in ev.tags.iter().filter(|t| t.len() >= 2 && t[0] == "p") {
                    let roles: Vec<String> =
                        t[2..].iter().filter(|r| !r.is_empty()).cloned().collect();
                    if g.parent.is_none() && t[1] != relay_pk && !g.is_member(&t[1]) {
                        joined.push((t[1].clone(), roles.clone()));
                    }
                    g.members.insert(t[1].clone());
                    if roles.iter().any(|r| r == "admin") && !g.is_admin(&t[1]) {
                        // A new admin counts as present from now.
                        g.saw(&t[1], at);
                    }
                    if roles.is_empty() {
                        g.admins.remove(&t[1]);
                    } else {
                        g.admins.insert(t[1].clone(), roles);
                    }
                    g.withdraw_codes_of(&t[1]);
                }
                out.republish = Some(gid);
            }
            KIND_REMOVE_USER => {
                for p in tag_values(ev, "p") {
                    g.members.remove(p);
                    g.admins.remove(p);
                    g.removed.insert(p.to_owned(), at);
                    g.withdraw_codes_of(p);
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
                // Deleting the event of an invite code withdraws the code.
                g.invites.retain(|_, i| !out.hide.contains(&i.event));
            }
            KIND_CREATE_INVITE => {
                let reusable = ev
                    .tags
                    .iter()
                    .any(|t| t.first().map(String::as_str) == Some("reusable"));
                for c in tag_values(ev, "code") {
                    // The same code signed again keeps the time the relay first took it.
                    let since = g.invites.get(c).map_or(at, |i| i.since);
                    g.invites.insert(
                        c.to_owned(),
                        Invite {
                            event: ev.id.clone(),
                            reusable,
                            by: ev.pubkey.clone(),
                            since,
                        },
                    );
                }
            }
            KIND_JOIN => {
                if g.closed {
                    // An invite code is used once, unless it is reusable.
                    let used: Vec<String> = tag_values(ev, "code")
                        .filter(|c| g.invites.get(*c).is_some_and(|i| !i.reusable))
                        .map(str::to_owned)
                        .collect();
                    if let Some(c) = used.first() {
                        g.invites.remove(c);
                    }
                }
                g.members.insert(ev.pubkey.clone());
                if ev.pubkey != relay_pk {
                    out.put_user.push((gid.clone(), ev.pubkey.clone(), vec![]));
                    if g.parent.is_none() {
                        joined.push((ev.pubkey.clone(), vec![]));
                    }
                }
                out.republish = Some(gid);
            }
            KIND_LEAVE => {
                g.members.remove(&ev.pubkey);
                g.admins.remove(&ev.pubkey);
                g.withdraw_codes_of(&ev.pubkey);
                out.republish = Some(gid);
            }
            KIND_ADMIN_PRESENCE | KIND_PRESENCE_CALL => {}
            _ => {
                g.recent.push_back(ev.id.clone());
                if g.recent.len() > RECENT {
                    g.recent.pop_front();
                }
            }
        }
        // A new member of a server is a member of each of its open channels, whoever
        // put it in (the relay after a `join`, or an admin): a new admin of the server is
        // an admin there too, as in a new open channel.
        for (pk, roles) in joined {
            let roles: Vec<String> = if roles.iter().any(|r| r == "admin") {
                vec!["admin".to_owned()]
            } else {
                vec![]
            };
            let channels: Vec<String> = self
                .groups
                .values()
                .filter(|c| {
                    c.parent.as_deref() == tag_value(ev, "h")
                        && !c.reserved
                        && c.deleted_at.is_none()
                        && !c.is_member(&pk)
                })
                .map(|c| c.id.clone())
                .collect();
            for cid in channels {
                if let Some(c) = self.groups.get_mut(&cid) {
                    c.members.insert(pk.clone());
                    if !roles.is_empty() {
                        c.admins.insert(pk.clone(), roles.clone());
                    }
                }
                out.put_user.push((cid.clone(), pk.clone(), roles.clone()));
                if !out.republish_more.contains(&cid) {
                    out.republish_more.push(cid);
                }
            }
        }
        out
    }

    /// An admin is present (signed in, or wrote in a group): the calls of its groups
    /// stop.
    pub fn admin_present(&mut self, pk: &str, now: u64) {
        for g in self.groups.values_mut() {
            if g.deleted_at.is_none() && g.is_admin(pk) {
                g.admin_seen = g.admin_seen.max(now);
                g.saw(pk, now);
                g.calls = 0;
            }
        }
    }

    /// The groups without an admin present for too long: a call, or the deletion
    /// after the last call. Notes the calls as made.
    pub fn absences(&mut self, now: u64) -> Vec<Absence> {
        if self.presence == 0 {
            return vec![];
        }
        let mut out = vec![];
        for g in self.groups.values_mut() {
            if g.deleted_at.is_some() || g.parent.is_some() {
                continue;
            }
            let since = if g.calls == 0 {
                g.admin_seen
            } else {
                g.last_call
            };
            if now < since.saturating_add(self.presence) {
                continue;
            }
            if g.calls < self.presence_calls {
                g.calls += 1;
                g.last_call = now;
                out.push(Absence::Call {
                    group: g.id.clone(),
                    call: g.calls,
                    admins: g
                        .admins
                        .iter()
                        .filter(|(_, r)| r.iter().any(|x| x == "admin"))
                        .map(|(k, _)| k.clone())
                        .collect(),
                });
            } else {
                out.push(Absence::Close {
                    group: g.id.clone(),
                    channels: vec![],
                });
            }
        }
        for a in &mut out {
            if let Absence::Close { group, channels } = a {
                *channels = self
                    .groups
                    .values()
                    .filter(|c| c.parent.as_deref() == Some(group) && c.deleted_at.is_none())
                    .map(|c| c.id.clone())
                    .collect();
            }
        }
        out
    }

    /// The deleted groups whose time is over: removed from the state, to be erased.
    pub fn due_erasures(&mut self, now: u64) -> Vec<String> {
        let due: Vec<String> = self
            .groups
            .values()
            .filter(|g| {
                g.deleted_at
                    .is_some_and(|t| t.saturating_add(self.delete_after) <= now)
            })
            .map(|g| g.id.clone())
            .collect();
        for gid in &due {
            self.groups.remove(gid);
        }
        due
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

/// Tag of a channel's creation (B2) that says the channel keeps its own member list.
const RESERVED_TAG: &str = "b2-reserved";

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
/// The file where the relay keeps the presence of admins, in the data folder.
static PRESENCE_FILE: OnceLock<std::path::PathBuf> = OnceLock::new();

/// Name of the presence file in the data folder.
pub const PRESENCE_NAME: &str = "nip29-presence.json";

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
    PRESENCE_FILE
        .set(std::path::Path::new(data_dir).join(PRESENCE_NAME))
        .ok();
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

/// Takes the NIP-29 settings of the configuration file again (SIGHUP), without a
/// restart. `enabled` is read at start only.
pub fn reload(cfg: &Nip29Config) {
    if let Some(mut s) = state_write() {
        s.configure(cfg);
        info!(
            "nip29: settings read again (deleted groups kept {} days, admins called after {} days, {} calls)",
            cfg.delete_after_days, cfg.presence_days, cfg.presence_calls
        );
    }
}

/// A connection signed in (NIP-42) with this key: if it is an admin, it is present.
pub fn signed_in(pk: &str) {
    if let Some(mut s) = state_write() {
        s.admin_present(pk, unix_time());
    }
}

/// Saved presence of the admins of one group.
#[derive(serde::Serialize, serde::Deserialize)]
struct SavedPresence {
    seen: u64,
    calls: u32,
    last_call: u64,
    /// When each admin was last present.
    #[serde(default)]
    admins: BTreeMap<String, u64>,
}

/// Reads the presence of the admins after the replay. A group not in the file starts
/// now: a relay that lost the file does not call at once.
fn load_presence(s: &mut State, now: u64) {
    let saved: HashMap<String, SavedPresence> = PRESENCE_FILE
        .get()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    for g in s.groups.values_mut() {
        match saved.get(&g.id) {
            Some(p) => {
                g.admin_seen = p.seen;
                g.calls = p.calls;
                g.last_call = p.last_call;
                for (pk, at) in &p.admins {
                    g.saw(pk, *at);
                }
            }
            None => {
                g.admin_seen = now;
                let admins: Vec<String> = g.admins.keys().cloned().collect();
                for pk in admins {
                    g.saw(&pk, now);
                }
            }
        }
    }
}

fn save_presence(s: &State) {
    let Some(path) = PRESENCE_FILE.get() else {
        return;
    };
    let saved: HashMap<&str, SavedPresence> = s
        .groups
        .values()
        .filter(|g| g.deleted_at.is_none())
        .map(|g| {
            (
                g.id.as_str(),
                SavedPresence {
                    seen: g.admin_seen,
                    calls: g.calls,
                    last_call: g.last_call,
                    admins: g.admins_seen.clone(),
                },
            )
        })
        .collect();
    let tmp = path.with_extension("tmp");
    let write = serde_json::to_vec(&saved)
        .map_err(|e| e.to_string())
        .and_then(|b| std::fs::write(&tmp, b).map_err(|e| e.to_string()))
        .and_then(|()| std::fs::rename(&tmp, path).map_err(|e| e.to_string()));
    if let Err(e) = write {
        warn!("nip29: cannot save {}: {}", path.display(), e);
    }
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
        load_presence(&mut s, unix_time());
    }
}

/// How often the relay looks for absent admins and deleted groups to erase.
const UPKEEP_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

/// Every hour: calls the admins of groups without an admin present, deletes the
/// groups whose last call had no answer, erases the deleted groups whose time is over,
/// and saves the presence of the admins.
pub async fn upkeep(repo: Arc<dyn NostrRepo>, bcast_tx: tokio::sync::broadcast::Sender<Event>) {
    let Some(signer) = SIGNER.get() else {
        return;
    };
    let mut tick = tokio::time::interval(UPKEEP_EVERY);
    loop {
        tick.tick().await;
        let now = unix_time();
        let (absences, days, calls) = match state_write() {
            Some(mut s) => (s.absences(now), s.presence / 86_400, s.presence_calls),
            None => return,
        };
        for a in absences {
            match a {
                Absence::Call {
                    group,
                    call,
                    admins,
                } => {
                    info!(
                        "nip29: group {}: call {} of {} to its admins",
                        group, call, calls
                    );
                    let mut tags = vec![
                        vec!["h".to_owned(), group.clone()],
                        vec!["call".to_owned(), call.to_string(), calls.to_string()],
                        vec!["days".to_owned(), days.to_string()],
                    ];
                    tags.extend(admins.into_iter().map(|a| vec!["p".to_owned(), a]));
                    publish(
                        &repo,
                        &bcast_tx,
                        signer.sign(&group, KIND_PRESENCE_CALL, tags),
                    )
                    .await;
                }
                Absence::Close { group, channels } => {
                    info!("nip29: group {}: no admin answered; deleted", group);
                    let notice = signer.sign(
                        &group,
                        KIND_PRESENCE_CALL,
                        vec![
                            vec!["h".to_owned(), group.clone()],
                            vec!["closed".to_owned()],
                        ],
                    );
                    publish(&repo, &bcast_tx, notice).await;
                    for gid in channels.iter().chain(std::iter::once(&group)) {
                        let del = signer.sign(
                            gid,
                            KIND_DELETE_GROUP,
                            vec![vec!["h".to_owned(), gid.clone()]],
                        );
                        publish(&repo, &bcast_tx, del.clone()).await;
                        after_write(&del, &repo, &bcast_tx).await;
                    }
                }
            }
        }
        let due = match state_write() {
            Some(mut s) => s.due_erasures(now),
            None => return,
        };
        for gid in due {
            info!("nip29: group {} erased", gid);
            erase(&repo, signer, &gid).await;
        }
        if let Some(s) = state_read() {
            save_presence(&s);
        }
    }
}

/// Hides every event of a group and its state events.
async fn erase(repo: &Arc<dyn NostrRepo>, signer: &Signer, gid: &str) {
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
    let ids: Vec<String> = fetch(
        repo,
        serde_json::json!({
            "kinds": [KIND_GROUP_METADATA, KIND_GROUP_ADMINS, KIND_GROUP_MEMBERS, KIND_GROUP_ROLES],
            "authors": [signer.pubkey()],
            "#d": [gid],
        }),
    )
    .await
    .into_iter()
    .map(|e| e.id)
    .collect();
    hide(repo, ids).await;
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
        Some(mut s) => {
            let now = unix_time();
            // An admin who writes in a group is present.
            if group_of(ev)
                .and_then(|g| s.groups.get(g))
                .is_some_and(|g| g.is_admin(&ev.pubkey))
            {
                s.admin_present(&ev.pubkey, now);
            }
            s.apply(ev, Some(now))
        }
        None => return,
    };
    if !out.hide.is_empty() {
        let gid = tag_value(ev, "h").unwrap_or_default();
        // Only events of this group may be deleted by its moderators.
        let found = fetch(repo, serde_json::json!({ "ids": out.hide, "#h": [gid] })).await;
        hide(repo, found.into_iter().map(|e| e.id).collect()).await;
    }
    if let Some(gid) = &out.deleted_group {
        erase(repo, signer, gid).await;
    }
    for (gid, pk, roles) in &out.put_user {
        let mut p = vec!["p".to_owned(), pk.clone()];
        p.extend(roles.iter().cloned());
        let put = signer.sign(gid, KIND_PUT_USER, vec![vec!["h".into(), gid.clone()], p]);
        publish(repo, bcast_tx, put).await;
    }
    for gid in out.republish.iter().chain(out.republish_more.iter()) {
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
    const DAVE: &str = "dd";

    fn cfg() -> Nip29Config {
        Nip29Config {
            enabled: true,
            creators: None,
            max_age_seconds: 3600,
            import_window_seconds: 600,
            delete_after_days: 0,
            presence_days: 10,
            presence_calls: 3,
        }
    }

    const DAY: u64 = 86_400;

    fn put(id: &str, by: &str, at: u64, tag: &[&str]) -> Event {
        ev(id, by, KIND_PUT_USER, at, &[&["h", "srv"], tag])
    }

    #[test]
    fn a_present_admin_keeps_its_role() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        for (id, who) in [("p1", BOB), ("p2", CAROL)] {
            admit(&mut s, &put(id, ALICE, 1001, &["p", who, "admin"]), 1001).unwrap();
        }
        // Bob is present: Alice can neither take his role nor remove him.
        let t = 1000 + 5 * DAY;
        let here = ev("h1", BOB, KIND_ADMIN_PRESENCE, t, &[&["h", "srv"]]);
        admit(&mut s, &here, t).unwrap();
        let t = 1000 + 6 * DAY;
        let strip = put("p3", ALICE, t, &["p", BOB]);
        assert!(admit(&mut s, &strip, t).unwrap_err().contains("present"));
        let kick = ev(
            "r1",
            ALICE,
            KIND_REMOVE_USER,
            t,
            &[&["h", "srv"], &["p", BOB]],
        );
        assert!(admit(&mut s, &kick, t).unwrap_err().contains("present"));
        // Carol gives up her own role.
        admit(&mut s, &put("p4", CAROL, t, &["p", CAROL]), t).unwrap();
        assert!(!s.group("srv").unwrap().is_admin(CAROL));
        // Ten days after his last presence, Bob is absent: Alice takes his role.
        let t = 1000 + 15 * DAY;
        admit(&mut s, &put("p5", ALICE, t, &["p", BOB]), t).unwrap();
        assert!(!s.group("srv").unwrap().is_admin(BOB));
    }

    #[test]
    fn a_present_admin_keeps_its_role_in_a_channel() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        admit(&mut s, &put("p1", ALICE, 1001, &["p", BOB, "admin"]), 1001).unwrap();
        let chan = ev(
            "c2",
            ALICE,
            KIND_CREATE_GROUP,
            1002,
            &[&["h", "chan"], &["parent", "srv"], &["private"]],
        );
        admit(&mut s, &chan, 1002).unwrap();
        let add = ev(
            "p2",
            ALICE,
            KIND_PUT_USER,
            1003,
            &[&["h", "chan"], &["p", BOB, "admin"]],
        );
        admit(&mut s, &add, 1003).unwrap();
        // Bob shows in the server only: he is present in the channel too.
        let t = 1000 + 8 * DAY;
        let here = ev("h1", BOB, KIND_ADMIN_PRESENCE, t, &[&["h", "srv"]]);
        admit(&mut s, &here, t).unwrap();
        let t = 1000 + 12 * DAY;
        let kick = ev(
            "r1",
            ALICE,
            KIND_REMOVE_USER,
            t,
            &[&["h", "chan"], &["p", BOB]],
        );
        assert!(admit(&mut s, &kick, t).unwrap_err().contains("present"));
        let strip = ev(
            "p3",
            ALICE,
            KIND_PUT_USER,
            t,
            &[&["h", "chan"], &["p", BOB]],
        );
        assert!(admit(&mut s, &strip, t).unwrap_err().contains("present"));
        // Ten days after his last presence, Bob is absent: Alice removes him.
        let t = 1000 + 18 * DAY;
        let kick = ev(
            "r2",
            ALICE,
            KIND_REMOVE_USER,
            t,
            &[&["h", "chan"], &["p", BOB]],
        );
        admit(&mut s, &kick, t).unwrap();
        assert!(!s.group("chan").unwrap().is_member(BOB));
    }

    #[test]
    fn a_group_keeps_an_admin() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        admit(&mut s, &put("p1", ALICE, 1001, &["p", BOB]), 1001).unwrap();
        // The only admin cannot leave, be removed or lose the role.
        let leave = ev("l1", ALICE, KIND_LEAVE, 1002, &[&["h", "srv"]]);
        assert!(admit(&mut s, &leave, 1002)
            .unwrap_err()
            .contains("last admin"));
        let remove = ev(
            "r1",
            ALICE,
            KIND_REMOVE_USER,
            1002,
            &[&["h", "srv"], &["p", ALICE]],
        );
        assert!(admit(&mut s, &remove, 1002).is_err());
        assert!(admit(&mut s, &put("p2", ALICE, 1002, &["p", ALICE]), 1002).is_err());
        // The replay of old events does not apply the rule.
        assert!(s.check(&leave, None).is_ok());
        // With a second admin, the first may give up its role: an addition without the
        // role strips it.
        admit(&mut s, &put("p3", ALICE, 1003, &["p", BOB, "admin"]), 1003).unwrap();
        admit(&mut s, &put("p4", ALICE, 1004, &["p", ALICE]), 1004).unwrap();
        let g = s.group("srv").unwrap();
        assert!(!g.is_admin(ALICE) && g.is_member(ALICE) && g.is_admin(BOB));
        // A plain member may not strip an admin.
        assert!(admit(&mut s, &put("p5", ALICE, 1005, &["p", BOB]), 1005).is_err());
        // With two admins, nobody deletes the group; the last admin does.
        admit(&mut s, &put("p6", BOB, 1006, &["p", ALICE, "admin"]), 1006).unwrap();
        let del = ev("d1", BOB, KIND_DELETE_GROUP, 1007, &[&["h", "srv"]]);
        assert!(admit(&mut s, &del, 1007)
            .unwrap_err()
            .contains("last admin"));
        admit(&mut s, &put("p7", ALICE, 1008, &["p", ALICE]), 1008).unwrap();
        let del = ev("d2", BOB, KIND_DELETE_GROUP, 1009, &[&["h", "srv"]]);
        assert!(admit(&mut s, &del, 1009).is_ok());
    }

    #[test]
    fn a_deleted_group_is_kept_then_erased() {
        let mut s = State::new(
            RELAY,
            &Nip29Config {
                delete_after_days: 10,
                ..cfg()
            },
        );
        private_group(&mut s);
        let del = ev("d1", ALICE, KIND_DELETE_GROUP, 1005, &[&["h", "srv"]]);
        let out = admit(&mut s, &del, 1005).unwrap();
        assert_eq!(out.deleted_group, None);
        // Kept, readable by its members, but it takes no new event.
        let msg = ev("m1", ALICE, 9, 1006, &[&["h", "srv"]]);
        assert!(s
            .check(&msg, Some(1006))
            .unwrap_err()
            .starts_with("blocked"));
        assert!(s.can_read(&msg, Some(ALICE)));
        assert!(s.due_erasures(1005 + 10 * DAY - 1).is_empty());
        assert_eq!(s.due_erasures(1005 + 10 * DAY), vec!["srv".to_owned()]);
        assert!(s.group("srv").is_none());
    }

    #[test]
    fn absent_admins_are_called_then_the_group_is_deleted() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        let chan = ev(
            "c2",
            ALICE,
            KIND_CREATE_GROUP,
            1001,
            &[&["h", "chan"], &["parent", "srv"], &["private"]],
        );
        admit(&mut s, &chan, 1001).unwrap();
        let t0 = 1000;
        assert!(s.absences(t0 + 10 * DAY - 1).is_empty());
        let calls = s.absences(t0 + 10 * DAY);
        // One call, for the server only (the channel follows it).
        assert_eq!(
            calls,
            vec![Absence::Call {
                group: "srv".into(),
                call: 1,
                admins: vec![ALICE.into()]
            }]
        );
        // An admin who signs in stops the calls.
        s.admin_present(ALICE, t0 + 11 * DAY);
        assert!(s.absences(t0 + 20 * DAY).is_empty());
        let start = t0 + 21 * DAY;
        for n in 1..=3 {
            let at = start + (n - 1) * 10 * DAY;
            assert!(
                matches!(&s.absences(at)[..], [Absence::Call { call, .. }] if u64::from(*call) == n)
            );
        }
        assert_eq!(
            s.absences(start + 30 * DAY),
            vec![Absence::Close {
                group: "srv".into(),
                channels: vec!["chan".into()]
            }]
        );
        // Only the relay calls; only an admin says it is present.
        let call = ev("k1", BOB, KIND_PRESENCE_CALL, 1002, &[&["h", "srv"]]);
        assert!(s.check(&call, Some(1002)).is_err());
        let here = ev("k2", ALICE, KIND_ADMIN_PRESENCE, 1002, &[&["h", "srv"]]);
        assert!(s.check(&here, Some(1002)).is_ok());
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

    fn invite(id: &str, by: &str, at: u64, code: &str, reusable: bool) -> Event {
        let mut tags: Vec<&[&str]> = vec![&["h", "srv"]];
        let c = ["code", code];
        tags.push(&c);
        if reusable {
            tags.push(&["reusable"]);
        }
        ev(id, by, KIND_CREATE_INVITE, at, &tags)
    }

    fn join(id: &str, who: &str, at: u64, code: &str) -> Event {
        ev(id, who, KIND_JOIN, at, &[&["h", "srv"], &["code", code]])
    }

    #[test]
    fn codes_of_a_demoted_admin_are_withdrawn_and_its_members_stay() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        // Alice makes Carol an admin; Carol makes a link; Bob enters with it.
        admit(
            &mut s,
            &put("p1", ALICE, 1001, &["p", CAROL, "admin"]),
            1001,
        )
        .unwrap();
        admit(&mut s, &invite("i1", CAROL, 1002, "carol", true), 1002).unwrap();
        admit(&mut s, &join("j1", BOB, 1003, "carol"), 1003).unwrap();
        // Carol gives up her role: her link stops, Bob stays.
        admit(&mut s, &put("p2", CAROL, 1004, &["p", CAROL]), 1004).unwrap();
        assert!(s.group("srv").unwrap().is_member(BOB));
        assert!(admit(&mut s, &join("j2", DAVE, 1005, "carol"), 1005).is_err());
        // A link of an admin who stays still works.
        admit(&mut s, &invite("i2", ALICE, 1006, "alice", true), 1006).unwrap();
        admit(&mut s, &join("j3", DAVE, 1007, "alice"), 1007).unwrap();
    }

    #[test]
    fn codes_of_a_removed_or_leaving_moderator_are_withdrawn() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        admit(
            &mut s,
            &put("p1", ALICE, 1001, &["p", CAROL, "moderator"]),
            1001,
        )
        .unwrap();
        admit(&mut s, &invite("i1", CAROL, 1002, "carol", true), 1002).unwrap();
        admit(
            &mut s,
            &ev(
                "r1",
                ALICE,
                KIND_REMOVE_USER,
                1003,
                &[&["h", "srv"], &["p", CAROL]],
            ),
            1003,
        )
        .unwrap();
        assert!(admit(&mut s, &join("j1", BOB, 1004, "carol"), 1004).is_err());
        // A moderator who leaves: same.
        admit(
            &mut s,
            &put("p2", ALICE, 1005, &["p", DAVE, "moderator"]),
            1005,
        )
        .unwrap();
        admit(&mut s, &invite("i2", DAVE, 1006, "dave", true), 1006).unwrap();
        admit(
            &mut s,
            &ev("l1", DAVE, KIND_LEAVE, 1007, &[&["h", "srv"]]),
            1007,
        )
        .unwrap();
        assert!(admit(&mut s, &join("j2", BOB, 1008, "dave"), 1008).is_err());
    }

    #[test]
    fn a_removed_member_comes_back_only_with_a_newer_code() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        admit(&mut s, &invite("i1", ALICE, 1001, "old", true), 1001).unwrap();
        admit(&mut s, &join("j1", BOB, 1002, "old"), 1002).unwrap();
        admit(
            &mut s,
            &ev(
                "r1",
                ALICE,
                KIND_REMOVE_USER,
                1003,
                &[&["h", "srv"], &["p", BOB]],
            ),
            1003,
        )
        .unwrap();
        // The old link, even signed again later, keeps the time the relay first took it.
        admit(&mut s, &invite("i1b", ALICE, 1004, "old", true), 1004).unwrap();
        assert!(admit(&mut s, &join("j2", BOB, 1005, "old"), 1005).is_err());
        // Another person still enters with the old link.
        admit(&mut s, &join("j3", CAROL, 1006, "old"), 1006).unwrap();
        // A link made after the removal lets Bob in again.
        admit(&mut s, &invite("i2", ALICE, 1007, "new", true), 1007).unwrap();
        admit(&mut s, &join("j4", BOB, 1008, "new"), 1008).unwrap();
        assert!(s.group("srv").unwrap().is_member(BOB));
    }

    #[test]
    fn a_member_who_left_comes_back_with_a_valid_code() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        admit(&mut s, &invite("i1", ALICE, 1001, "k", true), 1001).unwrap();
        admit(&mut s, &join("j1", BOB, 1002, "k"), 1002).unwrap();
        admit(
            &mut s,
            &ev("l1", BOB, KIND_LEAVE, 1003, &[&["h", "srv"]]),
            1003,
        )
        .unwrap();
        admit(&mut s, &join("j2", BOB, 1004, "k"), 1004).unwrap();
        assert!(s.group("srv").unwrap().is_member(BOB));
    }

    fn channel(s: &mut State, id: &str, at: u64, reserved: bool) -> Outcome {
        let mut tags: Vec<&[&str]> = vec![&["private"], &["closed"], &["restricted"]];
        let h = ["h", id];
        tags.insert(0, &h);
        tags.push(&["parent", "srv"]);
        if reserved {
            tags.push(&["b2-reserved"]);
        }
        admit(s, &ev(id, ALICE, KIND_CREATE_GROUP, at, &tags), at).unwrap()
    }

    #[test]
    fn a_new_member_is_put_in_each_open_channel() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        channel(&mut s, "open", 1001, false);
        channel(&mut s, "resv", 1002, true);
        admit(&mut s, &invite("i1", ALICE, 1003, "k", true), 1003).unwrap();
        let out = admit(&mut s, &join("j1", BOB, 1004, "k"), 1004).unwrap();
        assert_eq!(
            out.put_user,
            vec![
                ("srv".into(), BOB.into(), vec![]),
                ("open".into(), BOB.into(), vec![])
            ]
        );
        assert_eq!(out.republish_more, vec!["open".to_owned()]);
        assert!(s.group("open").unwrap().is_member(BOB));
        assert!(!s.group("resv").unwrap().is_member(BOB));
    }

    #[test]
    fn a_member_that_an_admin_puts_in_is_put_in_each_open_channel() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        channel(&mut s, "open", 1001, false);
        channel(&mut s, "resv", 1002, true);
        let out = admit(&mut s, &put("p1", ALICE, 1003, &["p", BOB]), 1003).unwrap();
        assert_eq!(out.put_user, vec![("open".into(), BOB.into(), vec![])]);
        assert!(s.group("open").unwrap().is_member(BOB));
        assert!(!s.group("resv").unwrap().is_member(BOB));
        // A new admin of the server is an admin of the open channels.
        let out = admit(
            &mut s,
            &put("p2", ALICE, 1004, &["p", CAROL, "admin"]),
            1004,
        )
        .unwrap();
        assert_eq!(
            out.put_user,
            vec![("open".into(), CAROL.into(), vec!["admin".to_owned()])]
        );
        assert!(s.group("open").unwrap().is_admin(CAROL));
        // A role change of a member is not an entry: nothing more in the channels.
        let out = admit(
            &mut s,
            &put("p3", ALICE, 1005, &["p", BOB, "moderator"]),
            1005,
        )
        .unwrap();
        assert!(out.put_user.is_empty());
    }

    #[test]
    fn a_new_open_channel_holds_the_members_of_its_server() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        admit(&mut s, &put("p1", ALICE, 1001, &["p", BOB]), 1001).unwrap();
        admit(
            &mut s,
            &put("p2", ALICE, 1002, &["p", CAROL, "admin"]),
            1002,
        )
        .unwrap();
        let out = channel(&mut s, "open", 1003, false);
        let c = s.group("open").unwrap();
        assert!(c.is_member(BOB) && c.is_admin(CAROL));
        assert!(out.put_user.contains(&("open".into(), BOB.into(), vec![])));
        assert!(out
            .put_user
            .contains(&("open".into(), CAROL.into(), vec!["admin".into()])));
        let out = channel(&mut s, "resv", 1004, true);
        assert!(out.put_user.is_empty());
        assert!(!s.group("resv").unwrap().is_member(BOB));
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
        assert_eq!(out.put_user, vec![("srv".into(), BOB.into(), vec![])]);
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
    fn a_reusable_invite_code_serves_until_it_is_deleted() {
        let mut s = State::new(RELAY, &cfg());
        private_group(&mut s);
        let inv = ev(
            "i1",
            ALICE,
            KIND_CREATE_INVITE,
            1003,
            &[&["h", "srv"], &["code", "xyz"], &["reusable"]],
        );
        admit(&mut s, &inv, 1003).unwrap();
        for (id, who, at) in [("j1", BOB, 1004), ("j2", CAROL, 1005)] {
            let join = ev(id, who, KIND_JOIN, at, &[&["h", "srv"], &["code", "xyz"]]);
            admit(&mut s, &join, at).unwrap();
            assert!(s.group("srv").unwrap().is_member(who));
        }
        // An admin deletes the code's event: the code lets nobody in any more.
        let del = ev(
            "d1",
            ALICE,
            KIND_DELETE_EVENT,
            1006,
            &[&["h", "srv"], &["e", "i1"]],
        );
        admit(&mut s, &del, 1006).unwrap();
        let join = ev(
            "j3",
            DAVE,
            KIND_JOIN,
            1007,
            &[&["h", "srv"], &["code", "xyz"]],
        );
        let err = s.check(&join, Some(1007)).unwrap_err();
        assert!(err.starts_with("restricted"), "{err}");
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
