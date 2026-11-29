<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Event admission under load

The relay answers every `EVENT` quickly, with `["OK", <id>, true, ""]` or
`["OK", <id>, false, "<prefix>: <text>"]` (NIP-01). It never sleeps and it
never stops reading a connection. When it cannot take an event now, it says
so with the prefix `rate-limited:`. The client can then try again later or
use another relay.

## Path of an event

1. **Connection.** Each connection has at most
   `limits.max_inflight_events_per_conn` events that wait for their `OK`
   (default 128). Past it, a new event is refused at once:
   `rate-limited: too many events waiting for an answer on this connection`.
   If the relay queue (`limits.event_persist_buffer`) is full, the event is
   refused at once: `rate-limited: relay is busy`.
2. **Admission.** Kind lists, author whitelist or payment, NIP-05 and the
   gRPC admission server. Up to `limits.admission_concurrency` events are
   checked at the same time (default 32); their order is kept. A gRPC
   verdict that does not come within `grpc.admission_timeout_ms` (default
   2000) counts as a server error: the event is permitted, as before.
3. **Ephemeral events** (kinds 20000 to 29999) without an `h` tag are
   broadcast at the end of admission. They do not wait for the disk and do
   not count against `limits.messages_per_sec`. An optional limit,
   `limits.ephemeral_messages_per_sec`, applies to them.
4. **Store.** The other events go one by one, in order: NIP-29 check, limit
   of stored events (`limits.messages_per_sec`), write, broadcast, `OK`.
   Ephemeral events of a NIP-29 group (with an `h` tag) also go through this
   stage, so that they see the group state left by the events before them.

## Refusals

| `OK` message | Cause |
| --- | --- |
| `rate-limited: too many events waiting for an answer on this connection, try again later` | `max_inflight_events_per_conn` reached |
| `rate-limited: relay is busy, try again later` | `event_persist_buffer` full |
| `rate-limited: relay write limit reached, try again later` | `messages_per_sec` reached |
| `rate-limited: relay ephemeral event limit reached, try again later` | `ephemeral_messages_per_sec` reached |

A `REQ` over `limits.subscriptions_per_min` gets
`["CLOSED", <sub id>, "rate-limited: too many subscriptions created, try again later"]`
at once. Before, the connection waited until the quota came back.

The Prometheus counter `nostr_events_rate_limited_total{reason}` counts them,
with the reasons `inflight`, `busy`, `closed`, `write_limit`,
`ephemeral_limit` and `subscription_limit`.

## Changes from nostr-rs-relay 0.10.0

| Before | Now |
| --- | --- |
| Over `messages_per_sec`, the single writer slept (`thread::sleep`) on a runtime thread; every client waited, without an answer. | The event is refused at once with `rate-limited:`. |
| Ephemeral events counted against `messages_per_sec` and waited behind disk writes. | They skip the disk stage and the disk limit. |
| A full queue stopped the connection of the sender (no reads, no `OK`, no broadcasts to it). | The event is refused at once. |
| gRPC admission: one event at a time, no time limit; a silent server stopped the relay. | Concurrent, ordered, with a time limit. |
| Over `subscriptions_per_min`, the connection waited (no `OK`, no events, no pings) until the quota came back. | The `REQ` gets `CLOSED` with `rate-limited:`. |
| NIP-05 check error: the event was dropped without an `OK`. | `OK false "error: ..."`. |
| Pay to relay: an error while charging an author ended the writer; the relay stored nothing more. | The error is logged; the writer goes on. |

Measured with `tests/admission.rs` (same test, before and after):
150 ephemeral events with `messages_per_sec = 1` took 45 s before and less
than 3 s now; 80 stored events over a limit of 60 were all accepted slowly
before, and now about 20 get `rate-limited:` at once.
