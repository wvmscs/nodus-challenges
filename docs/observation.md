<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Relay observation

B2 qualification campaigns observe **their own traffic** on our private test
relay. The goal of this first step is twofold:

1. check that the flows the relay receives conform to the protocol;
2. check that what a relay operator can see (IP, metadata, content) does not
   let them work out who a B2 user is talking to.

To do that, the relay records everything it learns from its clients. A separate
analyser (see [Checks](#checks)) then reads that record.

Observation is **read-only** and best-effort: it never alters, delays or drops
relay traffic (if the observer cannot keep up, it skips records). It is **off by
default** and meant for a dedicated test relay, not a public one.

## Records

One JSON object per line, appended to `log_path`. Every record has `type` and
`at_ms` (relay Unix time, milliseconds).

| `type` | When | Fields |
| --- | --- | --- |
| `connect` | A client connects | `cid`, `ip`, `origin`, `user_agent` |
| `req` | A client opens a subscription | `cid`, `ip`, `sub_id`, `filters` |
| `submit` | A client sends an event, before any admission check | `cid`, `ip`, `user_agent`, `auth_pubkey` (NIP-42, hex), `event` |
| `broadcast` | The relay accepted an event and sent it to subscribers | `event` |
| `disconnect` | A client disconnects | `cid`, `ip`, `sent`, `received` |

`event` holds `id`, `pubkey`, `kind`, `created_at`, `content_len`, `tags`,
`geohash` (first `g` tag, if any) and `content` (unless `log_content = false`).
`cid` is the relay's connection id: it links a connection's records together.

Example:

```json
{"type":"submit","at_ms":1731160800123,"cid":"3f2a9c1e","ip":"10.89.77.40","user_agent":null,"auth_pubkey":null,"event":{"id":"…","pubkey":"…","kind":20420,"created_at":1731160800,"content_len":412,"tags":[["t","b2-v1"]],"content":"…"}}
```

Behind a reverse proxy, set `remote_ip_header` (`[network]` section, e.g.
`"x-forwarded-for"`) so that `ip` is the client's address, not the proxy's.

## Configuration

`[observation]` section of `config.toml`:

| Key | Meaning |
| --- | --- |
| `enabled` | Turn observation on (default `false`). |
| `log_path` | JSON Lines file to append to (required when enabled). |
| `log_content` | Log event content as well as metadata (default `true`). |
| `kinds` | Only these event kinds (empty/absent = any). |
| `authors` | Only authors whose hex pubkey starts with one of these prefixes. |
| `geohashes` | Only events with a `g` tag starting with one of these prefixes. |

The filters apply to `submit` and `broadcast` records; connections and
subscriptions are always recorded. All set filters must match (logical AND).

```toml
[observation]
enabled = true
log_path = "observation.jsonl"
kinds = [20420, 20000]   # B2 packets, geohash chat
```

## Checks

The analyser reads a campaign's record and gives one verdict per check, PASSED
or FAILED. It decodes B2 frames with B2's own decoder (`b2-proto`), so it lives
with the B2 code, not in this repository.

**Protocol conformity**

| Check | Expected |
| --- | --- |
| Event kind and tag | B2 events are kind 20420 with a `t` tag equal to the network topic (`b2-v1`). |
| Ephemeral | No kind 20420 event is kept in the relay database. |
| Frame | Content is valid base64 and decodes as a B2 frame (version, type, TTL, sizes within limits, at most 16 KiB). |
| Signature | Every signed frame verifies over the bytes received. |
| Size buckets | Private frames are padded to the protocol's size buckets. |

**What the relay can learn**

| Check | Expected |
| --- | --- |
| Network address | With Tor on, no `ip` is a test device's real address. |
| Nostr identity | A node's Nostr key changes at every start and is not linked to its B2 identity. |
| Subscriptions | All B2 nodes send the same filter: a `req` reveals no correspondent. |
| Correspondents | No decoded frame header lets the relay pair a sender with a recipient. |
| Encryption | No private payload contains a campaign's known test text (canary strings). |
| Timing and volume | Recorded per conversation; the analyser reports how well send and receive times line up (no fixed threshold yet). |

The correspondent check is expected to fail today: B2 frames use bitchat's wire
format, whose header carries the sender and recipient peer IDs in clear. The
analyser will measure it; the fix belongs to B2, not to the relay.
