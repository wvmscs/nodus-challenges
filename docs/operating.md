<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Operating the relay

What an administrator needs to run this Nostr relay for a long time. The settings are in
[`config.toml`](../config.toml); the man page is [`man/nostr-rs-relay.md`](man/nostr-rs-relay.md).

## Inputs

- The connections of the clients (WebSocket), on the endpoints of `[network] listen`.
- The settings file (`--config`) and, when set, the event admission server
  (`[grpc] event_admission_server`, see [event-admission.md](event-admission.md)).
- With NIP-05 verification on (`[verified_users]`), the domains of the users, read every
  `verify_update_frequency`.
- Nothing else: the relay does not fetch events from other relays.

## Data kept and updates

| Data | Where | Updated |
| --- | --- | --- |
| Events (except ephemeral kinds 20000-29999, which are only forwarded) | SQLite `nostr.db` in `[database] data_directory` | At each accepted event; write-ahead log checkpoint every minute. |
| Users verified by NIP-05 | The same base | Every `verify_update_frequency`. |
| Logs | Standard output, or daily files in `[logging] folder_path` | Continuously. |
| Observation records (test relays only, off by default) | `[observation] log_path` (JSON Lines) | At each event observed. |

## Metrics

OpenMetrics on the endpoints of `[network] metrics_listen` only (empty: no metrics):
connections (`nostr_connections_open`, `nostr_connections_total`,
`nostr_disconnects_total`), commands (`nostr_cmd_event_total`, `nostr_cmd_req_total`,
`nostr_cmd_close_total`, `nostr_cmd_auth_total`), events (`nostr_events_sent_total`,
`nostr_events_rate_limited_total`, `nostr_events_write_seconds`, `nostr_event_queue`,
`nostr_event_queue_max`), queries (`nostr_query_seconds`, `nostr_filter_seconds`,
`nostr_query_abort_total`, `nostr_subscriptions_open`), database (`nostr_db_bytes`,
`nostr_db_connections`), flood control (`nostr_flood_channels`, `nostr_flood_keys`,
`nostr_flood_refused_total`), `nostr_relay_build_info`.

## Manual

The [README](../README.md), the documents of this folder (database maintenance, flood
control, event admission, reverse proxy, NIP-29), `nostr-rs-relay --help`, and the man
page.

## Data management

- Retention: events are kept without a time limit, except events with a NIP-40
  `expiration`, deleted every 10 minutes after they expire. A replaceable event replaces
  the previous one. Ephemeral events are never stored.
- Purge: an event deleted by its author (NIP-09) is hidden, not removed; see
  [database-maintenance.md](database-maintenance.md) to remove hidden events and vacuum.
- Deduplication: an event is stored once, by its id.
- Compaction: `auto_vacuum = FULL`; a full `vacuum` rebuilds the base (see
  database-maintenance.md).
- Formats: SQLite; logs as text; observation records as JSON Lines.

### Logs and observation records

The relay never deletes a log. Bound them as follows.

| Output | Rotation by the relay | What to do |
| --- | --- | --- |
| Standard output (no `[logging] folder_path`) | None | In Docker, the `json-file` options of the compose file (`max-size`, `max-file`) bound it. Under systemd, journald bounds it (`SystemMaxUse`, `MaxRetentionSec` in `journald.conf`). |
| Log files (`[logging] folder_path`) | A new file each day, `<file_prefix>.YYYY-MM-DD` | Old files stay. Delete them with a daily job, for example `find <folder_path> -name '<file_prefix>.*' -mtime +14 -delete`. |
| Observation records (`[observation] log_path`) | None; one file, opened once at start-up, in append mode | Rotate with `logrotate` and `copytruncate` (example below). Do not rename the file without `copytruncate`: the relay keeps writing to the renamed file until it restarts. Or stop observation (`enabled = false`) when the campaign ends, then delete the file. |

Example `logrotate` rule for the observation records (daily, 7 compressed copies):

```
/srv/relay/observation.jsonl {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
```

`copytruncate` can lose the records written between the copy and the truncation; observation is
best-effort anyway. `log_content = false` makes the records much smaller.

## Recommendations and estimates

Measured on 2026-12-03 on our test relay relay002 (observation on), 10 minutes, one
sample every 15 s:

| Memory | Processor | Network | Disk |
| --- | --- | --- | --- |
| 135 MB | 0.7 % of one core | sent 64 MB/h, received 9 MB/h | 5.5 GB; grows 474 MB/day (base and observation records) |

The disk growth is extrapolated from 10 minutes; the network counts only the TCP
connections open at the start and the end of the measure. Without observation, the disk
grows only with the stored events.


- Disk: grows with the stored events (`nostr_db_bytes` follows it). Nostr events compress
  about 4:1 in a backup.
- Network: what the clients send and read; the limits of `[limits]` (events per second,
  subscriptions per minute, sizes) bound one client.
- Processor and memory: the queries dominate. `[database] max_conn`,
  `[limits] max_blocking_threads` and `broadcast_buffer` bound them.
- Back the base up online with `sqlite3 .backup` (database-maintenance.md); keep the
  observation off on a public relay.
