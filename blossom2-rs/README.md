<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# blossom2-rs

The Blossom server of NodusRetis (B2). A B2 node puts there the files too large for its
links, encrypted (AES-256-GCM, key in the message): the server never sees their content.
French version: [`README.fr.md`](README.fr.md).

## What it is

- The protocol is [blossom-rs](https://crates.io/crates/blossom-rs) (MIT): BUD-01 (get),
  BUD-02 (upload, delete), BUD-06 (« would you take this file? »). Not copied: a
  dependency.
- This program adds the operation rules of B2:

| Rule | Value | Setting |
| --- | --- | --- |
| One file, at most | 32 MiB | `BLOSSOM2_MAX_FILE_MIB` |
| All the files, at most | 50 GB | `BLOSSOM2_MAX_TOTAL_GB` |
| Proof of work (NIP-13) on the upload authorisation | 20 bits up to 1 MiB, 24 beyond | — |
| Time a file is kept, then deleted (never earlier) | 14 days | `BLOSSOM2_KEEP_DAYS` |
| From 80 % of the total | 2 more bits of proof of work per 5 % | — |
| From 95 % of the total | every new file refused, `X-Reason: full` | — |

- Each B2 upload is signed by a new key and comes through Tor: a limit per key or per
  address means little. The proof of work and the total limit stop a flood.
- A refusal gives its reason in `X-Reason` (`pow: 22 bits required`, `full`, `too large`,
  `blocked`, `quarantined`); the B2 node takes it and uses its next server.
- Authorisation (BUD-11): kind 24242 only, `expiration` required and in the future,
  `created_at` at most 60 s ahead, an `x` tag equal to the hash of the body. NIP-98 is
  refused.
- Not offered: `/mirror` (the server fetches nothing for a client), `/media`, `/status`.
- **Type of a file** (BUD-01): the server keeps the type given at the upload
  (`Content-Type`). When the client gives no type, or `application/octet-stream`, the
  first bytes of the file decide. The register keeps the type, so it survives a restart.
  `GET`, `HEAD` and `GET /list/<key>` give it back.
- The server gives back only these types: `image/png`, `image/jpeg`, `image/gif`,
  `image/webp`, `image/avif`, `image/heic`, `video/mp4`, `video/quicktime`, `video/webm`,
  `audio/mpeg`, `audio/mp4`, `audio/ogg`, `audio/webm`, `application/pdf`, `text/plain`.
  Any other type goes out as `application/octet-stream`. Reason: a browser opens HTML,
  SVG or XML as a page of the server's domain. Each file also carries
  `X-Content-Type-Options: nosniff`.
- **Byte ranges** (BUD-01, `Range`): the server answers 206 with a part of the file. A
  video player on iOS needs it.

## What the host has

- **Register** (`<data>/register.sqlite`, `BLOSSOM2_REGISTER`): who put which file, when,
  from which address. Kept 365 days (`BLOSSOM2_REGISTER_DAYS`), also after the file goes.
  A file deleted by its depositor keeps its line, with the time of the deletion.
- **List and delete by the depositor** (BUD-12 `GET /list/<key>`, BUD-02 `DELETE`): with
  the key that put the file, and only its own files.
- **Black list of keys**: a blocked key cannot put a file. The host, or the AI agent of the
  host (from its analysis of the flows and the threats), changes it:

```sh
docker exec blossom2 blossom2-rs block <key> --reason "flood" --by agent
docker exec blossom2 blossom2-rs unblock <key>
docker exec blossom2 blossom2-rs blocked
```

- **Quarantine** of a file (answer 451, file kept apart in `<data>/quarantine/` for the
  authorities): `blossom2-rs quarantine <sha256> --reason "…"` (retype the hash, or
  `--yes`).
- **Who put a file, or what a key put**: `blossom2-rs register <sha256 or key>`.
- **Metrics** (OpenMetrics, `GET /metrics`): only on the endpoints of
  `BLOSSOM2_METRICS_LISTEN` (same syntax as `BLOSSOM2_LISTEN`; empty, the default: no
  metrics), never on those of `BLOSSOM2_LISTEN` (404). `blossom2-rs metrics` reads them.
  Space (`blossom2_bytes_used`, `blossom2_bytes_max`, `blossom2_blobs`), host lists
  (`blossom2_blocked_keys`, `blossom2_quarantined`), counters (`blossom2_uploads_total`,
  `blossom2_uploaded_bytes_total`, `blossom2_downloads_total` (files served whole),
  `blossom2_range_requests_total` (parts of files served: a video player asks several
  parts for one reading), `blossom2_deletions_total`,
  `blossom2_refusals_total{reason}`), request duration (`blossom2_request_seconds`,
  histogram), state (`blossom2_ready{part="register"|"data"}`: 1 when it works),
  `blossom2_build_info{version,commit}`.
- **Where it listens** (the administrator chooses, syntax of b2-listen, comma-separated):
  `BLOSSOM2_LISTEN`, e.g. `[2001:db8::1]:8000`, `192.0.2.1:8000`, `host:8000`, `:8000`
  (every interface, IPv6 first), `iface:eth0:8000`, `unix:/data/blossom2.sock?mode=660`.
  Default: `[::1]:8000, 127.0.0.1:8000`; in the image, `:8000`. While it runs, without a
  restart: `blossom2-rs listen <endpoints>` (`default`: back to `BLOSSOM2_LISTEN`;
  without: shows it).
- **Check**: `blossom2-rs check` (the HEALTHCHECK of the image) and `./conformite.sh`
  (from the machine and from outside, PASSED/FAILED per line).
- Every block, unblock and quarantine is logged (register and server log).
- Client address: the server reads `X-Forwarded-For` only from the front declared in
  `BLOSSOM2_TRUSTED_PROXY` (`*` = any; `install.sh` puts `*`, the port being published on the loopback by
  default).

## Operating

### Inputs

Only the requests of the clients: upload (BUD-02), get (BUD-01), « would you take this
file? » (BUD-06), list and delete by the depositor (BUD-12, BUD-02). The server fetches
nothing by itself (no `/mirror`). It reads its settings from the command line or the
environment, and the file `listen` of the folder of the files.

A yes to « would you take this file? » carries the header `X-Keep-Days`: the days the
server keeps a file (`BLOSSOM2_KEEP_DAYS`). The B2 app shows it to the sender of a link.

### Data kept and updates

| Data | Where | Updated |
| --- | --- | --- |
| Files, encrypted by the B2 nodes | `<data>/`, named by their SHA-256 | At each upload and deletion. |
| Register: who put which file, when, from which address | `<data>/register.sqlite` | At each upload, deletion, block and quarantine. |
| Files in quarantine | `<data>/quarantine/` | When the host puts a file there. |
| Listening endpoints set while running | `<data>/listen` | At `blossom2-rs listen`. |

### Metrics

See « Metrics » above: space, host lists, counters, request duration, state, build,
on `BLOSSOM2_METRICS_LISTEN` only.

### Manual

This README, `blossom2-rs --help`, and the man page
[`docs/man/blossom2-rs.md`](docs/man/blossom2-rs.md).

### Data management

- Retention: a file is kept `BLOSSOM2_KEEP_DAYS` (14 days), then deleted, never earlier.
  The check runs every hour. A line of the register is kept `BLOSSOM2_REGISTER_DAYS`
  (365 days), also after its file goes. A file in quarantine stays until the host
  removes it.
- Purge: the depositor deletes their own files; the host blocks a key or puts a file in
  quarantine. Deleting the folder of the files deletes everything, register included.
- Deduplication: a file is stored once, by its SHA-256, whoever puts it.
- Formats: the bytes as uploaded (encrypted by the node); SQLite for the register;
  OpenMetrics text for the metrics.

### Recommendations and estimates

Estimates from the settings, not measured yet:

- Disk: at most `BLOSSOM2_MAX_TOTAL_GB` (50 GB) for the files, plus the register, about
  one line per upload, kept a year.
- Network: what the clients upload and download, up to 32 MiB per file. Every upload
  costs the client a proof of work, which limits the rate.
- Processor: one SHA-256 of each file at upload; checking a proof of work costs little.
- Memory: to measure on the supervision.
- Put it behind the HTTPS front of the machine, listening on the loopback or a Unix
  socket; turn the metrics on only on an endpoint read by the supervision.

## Install (Docker rootless, never root)

On any machine with Docker rootless for the account of the service:

```sh
git clone https://github.com/wvmscs/nodus-challenges && cd nodus-challenges/blossom2-rs
BLOSSOM2_PUBLIC_URL=https://blossom.example.org ./install.sh
```

`install.sh` fetches the image `ghcr.io/wvmscs/blossom2-rs` (amd64, arm64; put there by
`./publish-image.sh`); if it cannot, it builds the image on the machine. By default the
machine publishes the server on its loopback, `[::1]:8000` then `127.0.0.1:8000`
(`BLOSSOM2_PORT`, `BLOSSOM2_PUBLISH`, `BLOSSOM2_LISTEN`: see the head of `install.sh`;
a Unix socket in the folder of the files is possible); the HTTPS front of the machine
(the one of the relay) sends `https://blossom.example.org` to it. The files are in
`~/.blossom2/data` (`BLOSSOM2_DATA`). Run `./install.sh` again to update: the files and
the register are kept. Then `./conformite.sh` with the same `BLOSSOM2_PUBLIC_URL`.

Warning: with the Docker rootless network driver `pasta` and the port driver `implicit`
(the default when `slirp4netns` is not installed), Docker does not keep the loopback
address: the port is listened on every IPv4 interface of the machine
([RootlessKit, port drivers](https://github.com/rootless-containers/rootlesskit/blob/master/docs/port.md)).
With `BLOSSOM2_TRUSTED_PROXY=*`, any client can then give a false `X-Forwarded-For`.
Check it with `pgrep -a rootlesskit`: with `--net=pasta --port-driver=implicit`, use
`slirp4netns` first (`DOCKERD_ROOTLESS_ROOTLESSKIT_NET=slirp4netns` in
`~/.config/systemd/user/docker.service.d/override.conf`, then
`systemctl --user daemon-reload && systemctl --user restart docker`), then check with
`ss -ltn` that the machine listens on `127.0.0.1` or `[::1]` only for this port; or give
the address of the front in `BLOSSOM2_TRUSTED_PROXY` in place of `*`.

Then put the address in the B2 nodes: `B2_BLOSSOM_SERVERS` in `nodusretis.env`
(`defaults.env`), or `b2 set blossom-servers https://blossom.example.org …`.

## Without Docker

```sh
cargo build --release
BLOSSOM2_PUBLIC_URL=https://blossom.example.org ./target/release/blossom2-rs
```

## Tests

`cargo test`: the test vectors of the specification (v1 to v14): deposit recorded with its
address, proof of work, `x` tag, authorisation refused, black list, list and delete by the
depositor only, two depositors, quarantine, full, routes not offered, metrics on their own
endpoints only, register kept after a restart, client address.
