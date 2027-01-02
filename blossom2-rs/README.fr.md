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
- Type du fichier (BUD-01) : le serveur garde le type donné au dépôt ; sans type (ou
  `application/octet-stream`), les premiers octets décident. Le registre le garde : il
  survit au redémarrage. `GET`, `HEAD` et `GET /list/<clé>` le rendent, seulement pour
  les images (sauf SVG), la vidéo, l'audio, le PDF et le texte brut ; sinon
  `application/octet-stream`. Chaque fichier porte `X-Content-Type-Options: nosniff`.
- Intervalles d'octets (`Range`) : réponse 206, nécessaire au lecteur vidéo d'iOS.
  Compteurs : `blossom2_downloads_total` (fichier entier), `blossom2_range_requests_total`
  (partie de fichier).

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

## Exploitation

### Entrées

Seulement les requêtes des clients : dépôt (BUD-02), lecture (BUD-01), « prendrais-tu
ce fichier ? » (BUD-06), liste et effacement par le déposant (BUD-12, BUD-02). Le serveur
ne va rien chercher lui-même (pas de `/mirror`). Il lit ses réglages sur la ligne de
commande ou dans l'environnement, et le fichier `listen` du dossier des fichiers.

Un oui à « prendrais-tu ce fichier ? » porte l'en-tête `X-Keep-Days` : les jours de
garde d'un fichier (`BLOSSOM2_KEEP_DAYS`). Une appli peut les montrer à qui envoie un lien.

### Données gardées et mises à jour

- Les fichiers, chiffrés par les nœuds B2, dans `<data>/`, nommés par leur SHA-256 : à
  chaque dépôt et effacement.
- Le registre (qui a déposé quel fichier, quand, depuis quelle adresse) :
  `<data>/register.sqlite`, à chaque dépôt, effacement, blocage et quarantaine.
- Les fichiers en quarantaine : `<data>/quarantine/`.
- Les écoutes réglées en marche : `<data>/listen`.

### Métriques

OpenMetrics sur `BLOSSOM2_METRICS_LISTEN` seulement (voir plus haut) : espace,
listes de l'hébergeur, compteurs, durée des requêtes, état, version. Liste des noms :
[README.md](README.md).

### Manuel

Ce README, `blossom2-rs --help` et la page man
[`docs/man/blossom2-rs.fr.md`](docs/man/blossom2-rs.fr.md).

### Gestion des données

- Rétention : un fichier est gardé `BLOSSOM2_KEEP_DAYS` (14 jours), puis effacé, jamais
  avant. La vérification passe toutes les heures. Une ligne du registre est gardée
  `BLOSSOM2_REGISTER_DAYS` (365 jours), même après son fichier. Un fichier en quarantaine
  reste jusqu'à ce que l'hébergeur le retire.
- Purge : le déposant efface ses fichiers ; l'hébergeur bloque une clé ou met un fichier
  en quarantaine. Effacer le dossier des fichiers efface tout, registre compris.
- Dédoublonnage : un fichier est rangé une fois, par son SHA-256, quel que soit le déposant.
- Formats : les octets tels que déposés (chiffrés par le nœud) ; SQLite pour le registre ;
  texte OpenMetrics pour les métriques.

### Recommandations et estimations

Estimations tirées des réglages, pas encore mesurées :

- Disque : au plus `BLOSSOM2_MAX_TOTAL_GB` (50 Go) pour les fichiers, plus le registre,
  environ une ligne par dépôt, gardée un an.
- Réseau : ce que les clients déposent et lisent, 32 Mio au plus par fichier. Chaque dépôt
  coûte une preuve de travail au client, ce qui limite le débit.
- Processeur : un SHA-256 par fichier déposé ; vérifier une preuve de travail coûte peu.
- Mémoire : à mesurer sur la supervision.
- Le placer derrière le frontal HTTPS de la machine, en écoute sur la boucle locale ou un
  socket Unix ; n'activer les métriques que sur une écoute lue par la supervision.

## Installation (Docker rootless, jamais root)

```sh
git clone https://github.com/wvmscs/nodus-challenges && cd nodus-challenges/blossom2-rs
BLOSSOM2_PUBLIC_URL=https://blossom.example.org ./install.sh
```

`install.sh` prend l'image `ghcr.io/wvmscs/blossom2-rs` (mise par `./publish-image.sh`),
sinon la construit sur place. Par défaut, la machine publie le serveur sur sa boucle locale,
`[::1]:8000` puis `127.0.0.1:8000`. L'exploitant choisit ailleurs : `BLOSSOM2_PUBLISH`, `BLOSSOM2_LISTEN`
(même syntaxe que b2-listen : adresse, nom, `:8000` pour toutes les interfaces, `iface:eth0:8000`,
socket Unix).

Attention : avec le pilote réseau `pasta` de Docker rootless et le pilote de ports `implicit`
(le choix par défaut quand `slirp4netns` n'est pas installé), Docker ne garde pas l'adresse
de la boucle locale : le port est écouté sur toutes les interfaces IPv4 de la machine
([RootlessKit, pilotes de ports](https://github.com/rootless-containers/rootlesskit/blob/master/docs/port.md)).
Avec `BLOSSOM2_TRUSTED_PROXY=*`, tout client peut alors donner un faux `X-Forwarded-For`.
Vérifiez avec `pgrep -a rootlesskit` : avec `--net=pasta --port-driver=implicit`, passez
d'abord à `slirp4netns` (`DOCKERD_ROOTLESS_ROOTLESSKIT_NET=slirp4netns` dans
`~/.config/systemd/user/docker.service.d/override.conf`, puis
`systemctl --user daemon-reload && systemctl --user restart docker`), puis vérifiez avec
`ss -ltn` que la machine écoute ce port seulement sur `127.0.0.1` ou `[::1]` ; ou donnez
l'adresse du frontal dans `BLOSSOM2_TRUSTED_PROXY` à la place de `*`.
 En marche, sans redémarrage : `blossom2-rs listen <écoutes>`. Le frontal HTTPS de la machine lui envoie le
nom public. Fichiers dans `~/.blossom2/data`. Relancer `./install.sh` pour mettre à jour (fichiers et registre gardés), puis
`./conformite.sh`.
