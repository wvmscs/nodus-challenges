<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Relay observation

For B2 cross-test campaigns, the relay can log every event that transits it, so
a campaign can follow the traffic of the apps under test (AirHop, bitchat,
Sonar, the NodusRetis endpoints) as it passes through the Nostr side of the B2
network.

Observation is **read-only**: it taps the broadcast of accepted events and never
alters, delays or drops them. It is **off by default** and is meant for a
dedicated test relay, not a public one.

## What is logged

Each accepted event broadcast to subscribers, if it matches the filters, is
appended as one JSON object per line to the configured file:

```json
{"received_at":1731148800,"id":"…","pubkey":"…","kind":20000,"created_at":1731148799,"geohash":"ejb2b2","content_len":42,"tags":[["g","ejb2b2"]],"content":"…"}
```

- `received_at` — Unix time (seconds) at which the relay broadcast the event.
- `geohash` — value of the event's first `g` tag, when present.
- `content` — omitted when `log_content = false` (metadata only).

## Configuration

See the `[observation]` section of `config.toml`:

| Key | Meaning |
| --- | --- |
| `enabled` | Turn observation on (default `false`). |
| `log_path` | JSON Lines file to append to (required when enabled). |
| `log_content` | Log event content as well as metadata (default `true`). |
| `kinds` | Only these event kinds (empty/absent = any). |
| `authors` | Only authors whose hex pubkey starts with one of these prefixes. |
| `geohashes` | Only events with a `g` tag starting with one of these prefixes. |

All set filters must match (logical AND). Example — observe only the geohash
chat (kind 20000) of the campaign's Atlantic cell:

```toml
[observation]
enabled = true
log_path = "observation.jsonl"
kinds = [20000]
geohashes = ["ejb2b2"]
```

## Scope

Observation only sees events the relay accepts and broadcasts. It does not
record rejected events, nor the source IP (that is available earlier, in the
relay's own `info` logs). It is the first building block of this repository; the
attack tooling is separate and added later.
