<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# nostr-rs-relay(1)

## NAME

nostr-rs-relay - Nostr relay of NodusRetis

## SYNOPSIS

`nostr-rs-relay` [`--config` *file*] [`--db` *directory*]

`nostr-rs-relay key generate`

`nostr-rs-relay key show` *key*

## DESCRIPTION

Without a command, runs the Nostr relay: it receives events from clients over WebSocket,
stores them in SQLite (or PostgreSQL) and sends them to the subscriptions that match.
Ephemeral events are forwarded and never stored. Every setting is in the settings file.

## COMMANDS

`key generate`
: Make a key pair and show it (nsec, npub, hex). Nothing is kept.

`key show` *key*
: Show a public key (npub or hex) in both forms.

## OPTIONS

`-c`, `--config` *file*
: Settings file. Default: `config.toml` in the current folder.

`-d`, `--db` *directory*
: Folder of the database; replaces `[database] data_directory`.

## FILES

`config.toml`
: Settings: listening endpoints, limits, flood control, metrics, logging.

*data_directory*`/nostr.db`
: The events (SQLite), with its `-wal` and `-shm` files.

## EXAMPLES

`nostr-rs-relay --config /etc/relay/config.toml`
: Run the relay with its settings.

`sqlite3 -readonly nostr.db ".backup backup.db"`
: Back the base up while the relay runs.

## SEE ALSO

`docs/operating.md` (inputs, data, retention, estimates), `docs/database-maintenance.md`,
`docs/flood-control.md`.
