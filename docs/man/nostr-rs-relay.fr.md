<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->
<!-- translation of en: 560d7b8523b0 -->

# nostr-rs-relay - relais Nostr de NodusRetis

## SYNOPSIS

`nostr-rs-relay` [`--config` *fichier*] [`--db` *dossier*]

`nostr-rs-relay key generate`

`nostr-rs-relay key show` *clé*

## DESCRIPTION

Sans commande, fait tourner le relais Nostr : il reçoit les événements des clients par
WebSocket, les range dans SQLite (ou PostgreSQL) et les envoie aux abonnements qui
correspondent. Les événements éphémères sont transmis, jamais rangés. Tous les réglages
sont dans le fichier de réglages.

## COMMANDES

- `key generate`: Crée une paire de clés et l'affiche (nsec, npub, hex). Rien n'est gardé.
- `key show` *clé*: Affiche une clé publique (npub ou hex) sous ses deux formes.

## OPTIONS

- `-c`, `--config` *fichier*: Fichier de réglages. Par défaut : `config.toml` du dossier courant.
- `-d`, `--db` *dossier*: Dossier de la base ; remplace `[database] data_directory`.

## FICHIERS

- `config.toml`: Réglages : écoutes, limites, anti-inondation, métriques, journaux.
- `<data_directory>/nostr.db`: Les événements (SQLite), avec ses fichiers `-wal` et `-shm`.

## EXEMPLES

- `nostr-rs-relay --config /etc/relay/config.toml`: Lance le relais avec ses réglages.
- `sqlite3 -readonly nostr.db ".backup sauvegarde.db"`: Sauvegarde la base pendant que le relais tourne.

## VOIR AUSSI

`docs/operating.md` (entrées, données, rétention, estimations),
`docs/database-maintenance.md`, `docs/flood-control.md`.
