<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# blossom2-rs

Le serveur Blossom de NodusRetis (B2). Un nœud B2 y dépose les fichiers trop gros pour ses
liens, chiffrés (AES-256-GCM, clé dans le message) : le serveur ne voit jamais leur
contenu. Version de référence : [`README.md`](README.md).

## Ce que c'est

- Le protocole est celui de [blossom-rs](https://crates.io/crates/blossom-rs) (MIT),
  utilisé comme dépendance : BUD-01, BUD-02, BUD-06.
- Ce programme ajoute les règles d'exploitation de B2 :
  32 Mio par fichier, 50 Go au total, preuve de travail NIP-13 de 20 bits jusqu'à 1 Mio
  et 24 au-delà, garde 14 jours, +2 bits par tranche de 5 % à partir de 80 %, refus
  « full » à partir de 95 %.
- Autorisation : type 24242 seul, `expiration` obligatoire, balise `x` = empreinte du
  fichier ; NIP-98 refusé. Un refus donne sa raison dans `X-Reason`.
- Pas de `/mirror`, `/media` ni `/status`.

## Ce qu'a l'hébergeur

- Registre (`<data>/register.sqlite`) : qui a déposé quel fichier, quand, depuis quelle
  adresse ; gardé 365 jours, même après le fichier.
- Liste et suppression par le déposant seul, avec sa clé (`GET /list/<clé>`, `DELETE`).
- Liste noire de clés, que l'hébergeur ou son agent IA modifie :
  `docker exec blossom2 blossom2-rs block <clé> --reason "…" --by agent`, `unblock`,
  `blocked`.
- Quarantaine d'un fichier (réponse 451, fichier mis à part) : `blossom2-rs quarantine
  <sha256> --reason "…"`.
- `blossom2-rs register <sha256 ou clé>` ; métriques OpenMetrics sur leurs propres points
  d'écoute seulement (`BLOSSOM2_METRICS_LISTEN`, vide par défaut : pas de métriques ;
  `blossom2-rs metrics`) ; `blossom2-rs check` (HEALTHCHECK) et `./conformite.sh`.
- Chaque blocage, déblocage et quarantaine est journalisé.

## Installation (Docker rootless, jamais root)

```sh
git clone https://github.com/wvmscs/nodus-challenges && cd nodus-challenges/blossom2-rs
BLOSSOM2_PUBLIC_URL=https://blossom.example.org ./install.sh
```

`install.sh` prend l'image `ghcr.io/wvmscs/blossom2-rs` (mise par `./publish-image.sh`),
sinon la construit sur place. Par défaut, la machine publie le serveur sur sa boucle locale,
`[::1]:8000` puis `127.0.0.1:8000`. L'exploitant choisit ailleurs : `BLOSSOM2_PUBLISH`, `BLOSSOM2_LISTEN`
(même syntaxe que b2-listen : adresse, nom, `:8000` pour toutes les interfaces, `iface:eth0:8000`,
socket Unix). En marche, sans redémarrage : `blossom2-rs listen <écoutes>`. Le frontal HTTPS de la machine lui envoie le
nom public. Fichiers dans `~/.blossom2/data`. Relancer `./install.sh` pour mettre à jour (fichiers et registre gardés), puis
`./conformite.sh`.
