<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Relais et serveur Blossom de NodusRetis

Le relais Nostr et le serveur Blossom de NodusRetis (B2). Le relais est une branche de
[nostr-rs-relay](https://git.sr.ht/~gheartsfield/nostr-rs-relay) (MIT) ; son README
d'origine, en anglais, est dans [`README.md`](README.md#nostr-rs-relay).

Images : `ghcr.io/wvmscs/nodusretis-relay` et `ghcr.io/wvmscs/nodusretis-blossom`
(linux/amd64, linux/arm64). Installation avec le fichier compose de
[nodusretis-org](https://github.com/wvmscs/nodusretis-org) (`servers/`).

## Ce que cette branche ajoute

| Fonction | Réglages | Document |
| --- | --- | --- |
| Groupes NIP-29 gérés par le relais, authentification NIP-42 pour lire les groupes privés | `[nip29]`, `[authorization] nip42_auth`, `NIP29_RELAY_SECRET` | [docs/nip29.md](docs/nip29.md) |
| Contrôle d'inondation : preuve de travail par type (NIP-13), âge des clés, limites par adresse et par réseau | `[flood]`, `[limits]` | [docs/flood-control.md](docs/flood-control.md) |
| Événements éphémères (types 20000-29999, paquets B2 20420, canaux de lieu 20000) : relayés, jamais gardés, avec leur propre limite de débit | `[limits] ephemeral_messages_per_sec` | [config.toml](config.toml) |
| Points d'écoute choisis par l'administrateur : adresses, noms, interfaces, sockets Unix, IPv6 d'abord ; appliqués sur SIGHUP, sans redémarrage | `[network] listen`, `RELAY_LISTEN` | [config.toml](config.toml) |
| Métriques (OpenMetrics) sur leurs propres points d'écoute, coupées par défaut | `[network] metrics_listen`, `RELAY_METRICS_LISTEN` | [docs/operating.md](docs/operating.md) |
| Plusieurs noms pour un relais (`id` NIP-11, étiquette `relay` NIP-42) ; adresse du client lue seulement depuis les proxys autorisés | `[info] relay_aliases`, `[network] trusted_proxy` | [config.toml](config.toml) |
| Observation du trafic d'un relais d'essai (JSON Lines), coupée par défaut | `[observation]` | [docs/observation.md](docs/observation.md) |
| Admission des événements par un serveur gRPC externe | `[grpc]` | [docs/event-admission.md](docs/event-admission.md) |
| Commandes de clés : `nostr-rs-relay key generate` (crée une paire de clés, ne garde rien), `nostr-rs-relay key show <npub ou hex>` | — | `nostr-rs-relay key --help` |
| L'image démarre en root, donne son dossier de données à son compte, puis abandonne root | `RUN_AS` | [Dockerfile](Dockerfile) |
| Serveur Blossom (BUD-01, 02, 06) avec les règles de B2 : fichiers chiffrés, preuve de travail, 14 jours | `BLOSSOM2_*` | [blossom2-rs/README.fr.md](blossom2-rs/README.fr.md) |

Exploitation dans la durée (entrées, données gardées, métriques, rétention, journaux,
estimations) : [docs/operating.md](docs/operating.md) (en anglais).

NIP pris en charge par le relais : 01, 02, 05, 09, 11, 12, 13, 15, 16, 20, 22, 28, 29, 33,
40, 42, 91 (liste détaillée dans [`README.md`](README.md#features)).
