<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# NIP-29 groups

This relay can host [NIP-29](https://github.com/nostr-protocol/nips/blob/master/29.md)
relay-based groups: the relay controls who may write in a group and who may
read it, and publishes the group state. Clients may encrypt the content
end-to-end; the relay does not need to read it.

## Turning it on

```toml
[info]
relay_url = "wss://relay.example.org/"

[authorization]
nip42_auth = true   # needed to read private groups

[nip29]
enabled = true
```

The relay key signs the group state; its public key appears in NIP-11 as
`self`. It comes from the relay's environment (never from `config.toml`):

```sh
NIP29_RELAY_SECRET=<nsec or 64 hex characters>
```

Without this variable, the relay makes the key at its first start and keeps it
in `nip29.key` (mode 0600) in its data folder; it reads it again at each start.
The relay refuses to start if the key is wrong.

## What the relay does

| Step | Rule |
| --- | --- |
| Write | Every event with an `h` tag must target a known group (except `9007`, which creates it). In a `private` or `restricted` group, only members write. Events older than `max_age_seconds` are refused, except while a moved group is imported. `previous` tags must name recent events of the group. |
| Moderation | `9007` create (the author becomes `admin`), `9000` put-user, `9001` remove-user, `9002` edit-metadata and flags, `9005` delete-event, `9008` delete-group, `9009` create-invite, `9021` join, `9022` leave. Role `admin`: every action. Role `moderator`: add and remove plain members, delete events, create invite codes. |
| Join | In a `closed` group, `9021` needs a `code` created by `9009`; a code is used once. A `9009` with the tag `reusable` (B2: the invitation link of a server, as for a private channel) makes a code that serves until a `9005` deletes that `9009`. The relay then issues a `9000` put-user signed with its key. |
| Read | Events of a `private` group (and its `39001`/`39002` lists) are sent only to connections authenticated (NIP-42) as members. The `39000` metadata of a `hidden` group is sent only to members. |
| State | After each change the relay publishes `39000` metadata and flags, `39001` admins and roles, `39002` members, `39003` roles. Only the relay may publish these kinds. |
| Delete | `9005` hides the named events of the group. After `9008`, the group takes no new event; it is kept `delete_after_days` (default 10), so that the operator can save it, then the relay hides every event of the group and its state. |
| Admins | A group keeps at least one admin: the relay refuses the `9022` leave, the `9001` removal and the `9000` addition without the `admin` role that would leave it without one. The last admin deletes the group instead; while other admins remain, the relay refuses a `9008` on a group that is not a channel. A `9000` addition sets the roles: without roles, the user is a plain member. In a server and in each of its channels, an admin may always give up its own role; another admin takes its role (`9000` without `admin`) or removes it (`9001`) only when it has been absent for `presence_days` (default 10): no sign-in, no event in the group. In a channel, an event of the admin in the server's group (its `parent`) also shows it present. |
| Presence | An admin is present when it signs in (NIP-42) or writes in the group (`9903` says it only). After `presence_days` (default 10) without any admin, the relay publishes a call `9904` in the group (tags `call <n> <of>`, `days`, and `p` for each admin), once every `presence_days`, `presence_calls` times (default 3). Without an answer, it publishes a `9904` with the tag `closed`, then deletes the group and its channels (groups whose creation has a `parent` tag naming it). Only the relay signs `9904`; only an admin signs `9903`. |
| Restart | The state is rebuilt from the stored `9000`–`9022` events, with the same checks. |

Flags are tags of `9007` (at creation) or `9002`: `private`/`public`,
`closed`/`open`, `hidden`/`visible`, `restricted`/`unrestricted`.A members-only
group is created `private`, `closed` and `restricted`.

## Settings applied without a restart

`delete_after_days`, `presence_days`, `presence_calls`, `creators`,
`max_age_seconds` and `import_window_seconds` are read again on SIGHUP. The
relay keeps the presence of admins (of each group, and of each admin) in
`nip29-presence.json`, in its data folder.

## Moving a group

A group moves from another relay by replaying its events here, starting with
its original `9007` creation (signed by its creator). An old `9007` opens an
import window of `import_window_seconds`, during which the group's old events
are accepted if the rules above allow them.

## Limits

- The relay does not keep the arrival order of events: at restart, moderation
  events of the same second are replayed creation first, then invites, joins
  and additions, edits, removals and leaves, and the group deletion last.
- A connection that is not authenticated reads no private group.
- Clients that do not want to trust the relay can recompute the members
  from the `9000`/`9001` events signed by the admins instead of reading `39002`.
