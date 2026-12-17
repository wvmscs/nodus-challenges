<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Nostr event kinds of the NIP-29 groups: admin presence

NodusRetis (B2) is a messaging system for anonymous, encrypted and moderated exchanges.
Its groups ("servers") are NIP-29 groups on a relay like this one. A group must keep at
least one admin: a group without an admin cannot be moderated. Two event kinds, not
defined in NIP-29, let the relay see whether an admin is still present, call the admins
when none is, and tell the members when the relay deletes the group.

The list of every NodusRetis kind is in
[nodusretis-org](https://github.com/wvmscs/nodusretis-org/blob/main/docs/nostr-kinds.md).
The relay settings are in [`nip29.md`](nip29.md).

## 9903: Group admin presence

| Field | Value |
| --- | --- |
| `kind` | 9903. Regular: the relay stores it. |
| `pubkey` | The group key of the admin. A NodusRetis node has a different Nostr key in each group. |
| `tags` | `["h", <group id>]`. |
| `content` | Empty. |

- Who signs: an admin of the group. The relay refuses it from a member that is not an
  admin (`restricted: admins only`).
- When: the node of an admin sends it once every half period of presence (5 days with
  the default period of 10 days). It also sends it at once when it reads a call (9904)
  for its group.
- What it does: the relay notes the time as "an admin was present". An admin is also
  present when it signs in with NIP-42 or writes in the group; 9903 only says it when the
  admin has nothing else to do. The members read it to show which admins are present.

## 9904: Group admin presence call

| Field | Value |
| --- | --- |
| `kind` | 9904. Regular: the relay stores it. |
| `pubkey` | The key of the relay (the key that signs its NIP-29 group events). |
| `tags` | A call: `["h", <group id>]`, `["call", <n>, <total>]`, `["days", <period in days>]` and one `["p", <admin key>]` for each admin. A deletion: `["h", <group id>]` and `["closed"]`. |
| `content` | Empty. |

- Who signs: the relay only. The relay refuses a 9904 from any other key
  (`restricted: only the relay calls the admins`).
- When: after a period (`presence_days`, 10 days by default) with no admin present, the
  relay publishes call 1. If no admin answers, it publishes the next call after one more
  period, up to `presence_calls` calls (3 by default). `call` gives the number of this
  call and the total.
- After the last call without an answer, the relay publishes a 9904 with `closed`. Then it
  deletes the group and its channels (kind 9008 of NIP-29) and erases them after
  `delete_after_days`.
- What a client does: it shows the call to the members, and to the admins in the `p`
  tags. The node of an admin answers at once with a 9903. A client never acts alone on a
  9904: it only shows it. With `closed`, it shows the group as deleted by the relay.
- `days` tells the members the period of this relay. A client counts a group with no
  admin for four periods as archived.
