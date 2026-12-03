<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->
<!-- translation of en: b2ba530684bf -->

# blossom2-rs - serveur de fichiers Blossom de NodusRetis

## SYNOPSIS

`blossom2-rs` [*options*] [*commande*]

## DESCRIPTION

Sans commande, blossom2-rs fait tourner le serveur : les nœuds B2 y déposent, chiffrés,
les fichiers trop gros pour leurs liens. Le serveur garde chaque fichier une durée fixe,
demande une preuve de travail à chaque dépôt et refuse les nouveaux fichiers quand il est
presque plein. Avec une commande, il agit sur un serveur en marche (dans l'image :
`docker exec blossom2 blossom2-rs` *commande*).

## COMMANDES

- `quarantine <sha256> [--reason <texte>] [--by <qui>] [--yes]`: Ne sert plus un fichier et le garde à part pour une autorité.
- `block <clé> [--reason <texte>] [--by <qui>]`: Refuse tout nouveau fichier d'une clé de déposant.
- `unblock` *clé*: Retire une clé de la liste noire.
- `blocked`: Affiche la liste noire.
- `register` *sha256*|*clé*: Affiche les lignes du registre sur un fichier ou une clé.
- `check`: Vérifie que le serveur répond comme il doit.
- `metrics`: Affiche les métriques.
- `listen [<écoute>...|default]`: Affiche ou change les écoutes, tout de suite, sans redémarrage.

## OPTIONS

Chaque option a une variable d'environnement de même sens.

- `--listen`, `BLOSSOM2_LISTEN`: Écoutes, séparées par des virgules : `[2001:db8::1]:8000`, `hôte:8000`, `:8000`, `iface:eth0:8000`, `unix:/chemin`. Par défaut : la boucle locale, IPv6 d'abord.
- `--metrics-listen`, `BLOSSOM2_METRICS_LISTEN`: Écoutes de `GET /metrics`. Vide (par défaut) : pas de métriques.
- `--public-url`, `BLOSSOM2_PUBLIC_URL`: Adresse publique (`https://...`).
- `--data`, `BLOSSOM2_DATA`: Dossier des fichiers. Par défaut `./data`.
- `--register`, `BLOSSOM2_REGISTER`: Fichier du registre. Par défaut `register.sqlite` dans le dossier des fichiers.
- `--register-days`, `BLOSSOM2_REGISTER_DAYS`: Jours de garde d'une ligne du registre. Par défaut 365.
- `--keep-days`, `BLOSSOM2_KEEP_DAYS`: Jours de garde d'un fichier. Par défaut 14.
- `--max-file-mib`, `BLOSSOM2_MAX_FILE_MIB`: Plus gros fichier, en Mio. Par défaut 32.
- `--max-total-gb`, `BLOSSOM2_MAX_TOTAL_GB`: Tous les fichiers, en Go. Par défaut 50.
- `--trusted-proxy`, `BLOSSOM2_TRUSTED_PROXY`: Adresses du frontal HTTPS dont on lit `X-Forwarded-For`.

Preuve de travail : `--pow-small`, `--pow-large`, `--pow-small-max-kib`, `--busy-from`,
`--busy-step`, `--busy-pow-step`, `--full-from` (voir `blossom2-rs --help`).

## FICHIERS

- `<data>/`: Les fichiers, nommés par leur SHA-256.
- `<data>/register.sqlite`: Le registre.
- `<data>/quarantine/`: Les fichiers en quarantaine.
- `<data>/listen`: Les écoutes réglées en marche.

## EXEMPLES

- `docker exec blossom2 blossom2-rs block` *clé* `--reason flood`: Bloque une clé qui inonde le serveur.
- `docker exec blossom2 blossom2-rs listen unix:/data/blossom2.sock`: Écoute désormais sur un socket Unix.

## VOIR AUSSI

Le README de blossom2-rs, section Exploitation : entrées, données, rétention, estimations.
