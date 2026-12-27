<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Flood control

A robot can create one key per message. Blocking or limiting a key does not stop it, and
a relay-wide limit refuses the real users as much as the robot. On 2026-12-01 a robot sent
about 50 messages per minute into the location channel `u0`, each with a new key and 12
bits of proof of work; every relay that carried it delivered each message to every reader.

What a robot cannot fake cheaply is time. The relay remembers when it first accepted each
key: the **age** of the key. Flood control uses it on the way in (admission) and on the
way out (subscriptions).

Settings: section `[flood]` of `config.toml`, commented there with their default values.
All of them are read again on SIGHUP, without a restart.

## Admission

In this order, for every event:

1. **Proof of work by kind** (`pow_by_kind`, else `limits.min_pow_difficulty`). The proof
   of work is the number of leading zero bits of the id, but no more than the target of
   the `nonce` tag when there is one (NIP-13). Refusal: `pow: difficulty <d> is less than <n>`, where `<d>` is
   the proof of work of the event and `<n>` the proof of work asked (form of the draft NIP
   and of the NIP-01 example).
2. **Patterns** chosen by the administrator, for the content and the nickname (`n` tag).
   Refusal: `blocked: ...`.
3. **Per address and per network** (/24, /48). Tor exits listed in `tor_exit_list` get
   larger limits. Refusal: `rate-limited: ...`.
4. **Per key.** Refusal: `rate-limited: too many events from this key`.
5. **Channel** (first `g` or `h` tag). When `new_keys` new keys post within
   `window_seconds`, the channel enters the **flood state** until it has been calm for
   `window_seconds`. In flood state, a key younger than `known_after_seconds` must bring
   `new_key_pow` bits (`pow: difficulty 12 is less than 20`), and at most
   `flood_new_keys_per_min` such keys pass per minute (`rate-limited: too many new keys in
   this channel`). Past `channel_per_min` events per minute, new keys are refused first.
   Optionally, nearly identical texts from many keys are refused (`similar_count`).
6. Accepted: a new key's age starts now.

Relay-wide limits (`messages_per_sec`, `ephemeral_messages_per_sec`) let known keys pass.

## Subscriptions

Two filter fields of a draft NIP let a reader stop the fan-out at the source:

```json
["REQ", "s", {"kinds": [20000], "#g": ["u0"], "min_key_age": 600, "min_pow": 8}]
```

- `min_key_age` (seconds): only events whose author the relay has known for at least
  this long (at most `min_key_age_max`). For stored events, the age is taken when the
  relay received the event (`first_seen` in the database). The writer chooses
  `created_at`, so the relay does not use it.
- `min_pow` (bits): only events with at least this proof of work.

With flood control off, `min_key_age` is ignored. For stored events the fields are
applied after the database query, so a `limit` may return fewer events.

## NIP-11

`limitation` gives `min_pow_difficulty` (also when it is 0), `new_key_pow` and
`min_key_age_max`, as section 3 of the draft NIP asks. The proof of work by kind
(`pow_by_kind`) is a policy of the relay: it is not published.

## Key ages

Kept in `flood-keys.bin` in the data folder (`key_memory_file`), written every five
minutes and at shutdown, read at start: a restart does not make every user new again.
One record per key: the key, the first and the last time (48 bytes).

## Channels followed

The relay follows at most `max_channels` channels at the same time (default 100,000).
When the table is full, it forgets the quietest channels that are not in flood state, a
tenth of the table at a time. If every channel is in flood state, a new channel is
treated as flooded without being followed: a new key needs `new_key_pow` bits.

## Metrics

`nostr_flood_refused_total{reason}` (`pow`, `new_key_pow`, `new_keys`, `key`, `ip`, `net`,
`channel`, `similar`, `pattern`), `nostr_flood_channels` (channels in flood state now),
`nostr_flood_keys` (keys whose age is kept). The log has one line when a channel enters
the flood state.
