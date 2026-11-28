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
- Ce programme ajoute les règles d'exploitation de B2 (décision du 28/11/2026) :
  32 Mio par fichier, 50 Go au total, preuve de travail NIP-13 de 20 bits jusqu'à 1 Mio
  et 24 au-delà, garde 14 jours, +2 bits par tranche de 5 % à partir de 80 %, refus
  « full » à partir de 95 %.
- Pas de `/mirror`, `/media` ni `/list`.

## Installation (Docker rootless, jamais root)

```sh
git clone https://github.com/wvmscs/nodus-challenges && cd nodus-challenges/blossom2-rs
BLOSSOM2_PUBLIC_URL=https://blossom.example.org ./install.sh
```

Le serveur écoute sur `127.0.0.1:8000` ; le frontal HTTPS de la machine lui envoie le
nom public. Fichiers dans `~/.blossom2/data`. Relancer `./install.sh` pour mettre à jour.
