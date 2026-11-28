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
- This program adds the operation rules of B2 (decision of the owner, 28/11/2026):

| Rule | Value | Setting |
| --- | --- | --- |
| One file, at most | 32 MiB | `BLOSSOM2_MAX_FILE_MIB` |
| All the files, at most | 50 GB | `BLOSSOM2_MAX_TOTAL_GB` |
| Proof of work (NIP-13) on the upload authorisation | 20 bits up to 1 MiB, 24 beyond | — |
| Time a file is kept, then deleted (never earlier) | 14 days | `BLOSSOM2_KEEP_DAYS` |
| From 80 % of the total | 2 more bits of proof of work per 5 % | — |
| From 95 % of the total | every new file refused, `X-Reason: full` | — |

- Each B2 upload is signed by a new key and comes through Tor: a limit per key or per
  address means nothing. The proof of work and the total limit stop a flood.
- A refusal gives its reason in `X-Reason` (`pow: 22 bits required`, `full`, `too large`);
  the B2 node takes it and uses its next server.
- Not offered: `/mirror` (the server fetches nothing for a client), `/media`, `/list`.

## Install (Docker rootless, never root)

On any machine with Docker rootless for the account of the service:

```sh
git clone https://github.com/wvmscs/nodus-challenges && cd nodus-challenges/blossom2-rs
BLOSSOM2_PUBLIC_URL=https://blossom.example.org ./install.sh
```

The server listens on `127.0.0.1:8000` (`BLOSSOM2_PORT`); the HTTPS front of the machine
(the one of the relay) sends `https://blossom.example.org` to it. The files are in
`~/.blossom2/data` (`BLOSSOM2_DATA`). Run `./install.sh` again to update: the files are
kept.

Then put the address in the B2 nodes: `B2_BLOSSOM_SERVERS` in `nodusretis.env`
(`defaults.env`), or `b2 set blossom-servers https://blossom.example.org …`.

## Without Docker

```sh
cargo build --release
BLOSSOM2_PUBLIC_URL=https://blossom.example.org ./target/release/blossom2-rs
```

## Tests

`cargo test`: refusal without enough proof of work, saturation said before the upload,
routes not offered, the rules themselves.
