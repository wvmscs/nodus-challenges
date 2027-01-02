# NodusRetis relay and Blossom server

The Nostr relay and the Blossom server of NodusRetis (B2). The relay is a fork of
[nostr-rs-relay](https://git.sr.ht/~gheartsfield/nostr-rs-relay) (MIT); its upstream
README follows, [below](#nostr-rs-relay). French version: [`README.fr.md`](README.fr.md).

Images: `ghcr.io/wvmscs/nodusretis-relay` and `ghcr.io/wvmscs/nodusretis-blossom`
(linux/amd64, linux/arm64). Installation with the compose file of
[nodusretis-org](https://github.com/wvmscs/nodusretis-org) (`servers/`).

## What this fork adds

| Function | Settings | Document |
| --- | --- | --- |
| NIP-29 relay-based groups, NIP-42 authentication to read private groups | `[nip29]`, `[authorization] nip42_auth`, `NIP29_RELAY_SECRET` | [docs/nip29.md](docs/nip29.md) |
| Flood control: proof of work by kind (NIP-13), age of the keys, limits per address and per network | `[flood]`, `[limits]` | [docs/flood-control.md](docs/flood-control.md) |
| Ephemeral events (kinds 20000-29999, B2 packets 20420, location channels 20000): forwarded, never stored, with their own rate limit | `[limits] ephemeral_messages_per_sec` | [config.toml](config.toml) |
| Listening endpoints chosen by the administrator: addresses, names, interfaces, Unix sockets, IPv6 first; applied on SIGHUP, without a restart | `[network] listen`, `RELAY_LISTEN` | [config.toml](config.toml) |
| Metrics (OpenMetrics) on their own endpoints, off by default | `[network] metrics_listen`, `RELAY_METRICS_LISTEN` | [docs/operating.md](docs/operating.md) |
| Several names for one relay (NIP-11 `id`, NIP-42 `relay` tag); client address read only from trusted proxies | `[info] relay_aliases`, `[network] trusted_proxy` | [config.toml](config.toml) |
| Observation of a test relay's traffic (JSON Lines), off by default | `[observation]` | [docs/observation.md](docs/observation.md) |
| Event admission by an external gRPC server | `[grpc]` | [docs/event-admission.md](docs/event-admission.md) |
| Key commands: `nostr-rs-relay key generate` (makes a key pair, keeps nothing), `nostr-rs-relay key show <npub or hex>` | — | `nostr-rs-relay key --help` |
| The image starts as root, gives its data folder to its account, then drops root | `RUN_AS` | [Dockerfile](Dockerfile) |
| Blossom server (BUD-01, 02, 06) with the B2 rules: encrypted files, proof of work, 14 days | `BLOSSOM2_*` | [blossom2-rs/README.md](blossom2-rs/README.md) |
| Access service of the call server of the group calls (moq-auth of Nests): a NIP-98 event in, a token for the MoQ router out | `MOQ_AUTH_PRIVATE_KEY` | [moq-auth/README.md](moq-auth/README.md) |

Operating over time (inputs, data kept, metrics, retention, logs, estimates):
[docs/operating.md](docs/operating.md).

---

## [nostr-rs-relay](https://git.sr.ht/~gheartsfield/nostr-rs-relay)

This is a [nostr](https://github.com/nostr-protocol/nostr) relay,
written in Rust.  It currently supports the entire relay protocol, and
persists data with SQLite.  There is experimental support for
Postgresql.

The project master repository is available on
[sourcehut](https://sr.ht/~gheartsfield/nostr-rs-relay/), and is
mirrored on [GitHub](https://github.com/scsibug/nostr-rs-relay).

[![builds.sr.ht status](https://builds.sr.ht/~gheartsfield/nostr-rs-relay/commits/master.svg)](https://builds.sr.ht/~gheartsfield/nostr-rs-relay/commits/master?)

![Github CI](https://github.com/scsibug/nostr-rs-relay/actions/workflows/ci.yml/badge.svg)


## Features

[NIPs](https://github.com/nostr-protocol/nips) with a relay-specific implementation are listed here.

- [x] NIP-01: [Basic protocol flow description](https://github.com/nostr-protocol/nips/blob/master/01.md)
  * Core event model
  * Hide old metadata events
  * Id/Author prefix search
- [x] NIP-02: [Contact List and Petnames](https://github.com/nostr-protocol/nips/blob/master/02.md)
- [ ] NIP-03: [OpenTimestamps Attestations for Events](https://github.com/nostr-protocol/nips/blob/master/03.md)
- [x] NIP-05: [Mapping Nostr keys to DNS-based internet identifiers](https://github.com/nostr-protocol/nips/blob/master/05.md)
- [x] NIP-09: [Event Deletion](https://github.com/nostr-protocol/nips/blob/master/09.md)
- [x] NIP-11: [Relay Information Document](https://github.com/nostr-protocol/nips/blob/master/11.md)
- [x] NIP-12: [Generic Tag Queries](https://github.com/nostr-protocol/nips/blob/master/12.md)
- [x] NIP-13: [Proof of Work](https://github.com/nostr-protocol/nips/blob/master/13.md) (_by kind, see docs/flood-control.md_)
- [x] NIP-15: [End of Stored Events Notice](https://github.com/nostr-protocol/nips/blob/master/15.md)
- [x] NIP-16: [Event Treatment](https://github.com/nostr-protocol/nips/blob/master/16.md)
- [x] NIP-20: [Command Results](https://github.com/nostr-protocol/nips/blob/master/20.md)
- [x] NIP-22: [Event `created_at` limits](https://github.com/nostr-protocol/nips/blob/master/22.md) (_future-dated events only_)
- [ ] NIP-26: [Event Delegation](https://github.com/nostr-protocol/nips/blob/master/26.md) (_implemented, but currently disabled_)
- [x] NIP-28: [Public Chat](https://github.com/nostr-protocol/nips/blob/master/28.md)
- [x] NIP-29: [Relay-based Groups](https://github.com/nostr-protocol/nips/blob/master/29.md) (_see docs/nip29.md_)
- [x] NIP-33: [Parameterized Replaceable Events](https://github.com/nostr-protocol/nips/blob/master/33.md)
- [x] NIP-40: [Expiration Timestamp](https://github.com/nostr-protocol/nips/blob/master/40.md)
- [x] NIP-42: [Authentication of clients to relays](https://github.com/nostr-protocol/nips/blob/master/42.md) (_needed to read private NIP-29 groups_)
- [x] NIP-91: [AND operator for filters](https://github.com/nostr-protocol/nips/pull/1365)

## Quick Start

The provided `Dockerfile` will compile and build the server
application.  Use a bind mount to store the SQLite database outside of
the container image, and map the container's 8080 port to a host port
(7000 in the example below).

The examples below start a rootless podman container, mapping a local
data directory and config file.

```console
$ podman build --pull -t nostr-rs-relay .

$ mkdir data

$ podman unshare chown 100:100 data

$ podman run -it --rm -p 7000:8080 \
  --user=100:100 \
  -v $(pwd)/data:/usr/src/app/db:Z \
  -v $(pwd)/config.toml:/usr/src/app/config.toml:ro,Z \
  --name nostr-relay nostr-rs-relay:latest

Nov 19 15:31:15.013  INFO nostr_rs_relay: Starting up from main
Nov 19 15:31:15.017  INFO nostr_rs_relay::server: listening on: 0.0.0.0:8080
Nov 19 15:31:15.019  INFO nostr_rs_relay::server: db writer created
Nov 19 15:31:15.019  INFO nostr_rs_relay::server: control message listener started
Nov 19 15:31:15.019  INFO nostr_rs_relay::db: Built a connection pool "event writer" (min=1, max=4)
Nov 19 15:31:15.019  INFO nostr_rs_relay::db: opened database "/usr/src/app/db/nostr.db" for writing
Nov 19 15:31:15.019  INFO nostr_rs_relay::schema: DB version = 0
Nov 19 15:31:15.054  INFO nostr_rs_relay::schema: database pragma/schema initialized to v7, and ready
Nov 19 15:31:15.054  INFO nostr_rs_relay::schema: All migration scripts completed successfully.  Welcome to v7.
Nov 19 15:31:15.521  INFO nostr_rs_relay::db: Built a connection pool "client query" (min=4, max=128)
```

Use a `nostr` client such as
[`noscl`](https://github.com/fiatjaf/noscl) to publish and query
events.

```console
$ noscl publish "hello world"
Sent to 'ws://localhost:8090'.
Seen it on 'ws://localhost:8090'.
$ noscl home
Text Note [81cf...2652] from 296a...9b92 5 seconds ago
  hello world
```

A pre-built container is also available on DockerHub:
https://hub.docker.com/r/scsibug/nostr-rs-relay

## Build and Run (without Docker)

Building `nostr-rs-relay` requires an installation of Cargo & Rust: https://www.rust-lang.org/tools/install

The following OS packages will be helpful; on Debian/Ubuntu:
```console
$ sudo apt-get install build-essential cmake protobuf-compiler pkg-config libssl-dev
```

On OpenBSD:
```console
$ doas pkg_add rust protobuf
```

Clone this repository, and then build a release version of the relay:

```console
$ git clone -q https://git.sr.ht/\~gheartsfield/nostr-rs-relay
$ cd nostr-rs-relay
$ cargo build -q -r
```

The relay executable is now located in
`target/release/nostr-rs-relay`.  In order to run it with logging
enabled, execute it with the `RUST_LOG` variable set:

```console
$ RUST_LOG=warn,nostr_rs_relay=info ./target/release/nostr-rs-relay
Dec 26 10:31:56.455  INFO nostr_rs_relay: Starting up from main
Dec 26 10:31:56.464  INFO nostr_rs_relay::server: listening on: 0.0.0.0:8080
Dec 26 10:31:56.466  INFO nostr_rs_relay::server: db writer created
Dec 26 10:31:56.466  INFO nostr_rs_relay::db: Built a connection pool "event writer" (min=1, max=2)
Dec 26 10:31:56.466  INFO nostr_rs_relay::db: opened database "./nostr.db" for writing
Dec 26 10:31:56.466  INFO nostr_rs_relay::schema: DB version = 11
Dec 26 10:31:56.467  INFO nostr_rs_relay::db: Built a connection pool "maintenance writer" (min=1, max=2)
Dec 26 10:31:56.467  INFO nostr_rs_relay::server: control message listener started
Dec 26 10:31:56.468  INFO nostr_rs_relay::db: Built a connection pool "client query" (min=4, max=8)
```

You now have a running relay, on port `8080`.  Use a `nostr` client or
`websocat` to connect and send/query for events.

## Configuration

Operating the relay over time (inputs, data kept, metrics, retention, estimates):
[`docs/operating.md`](docs/operating.md).

The sample [`config.toml`](config.toml) file demonstrates the
configuration available to the relay.  This file is optional, but may
be mounted into a docker container like so:

```console
$ docker run -it -p 7000:8080 \
  --mount src=$(pwd)/config.toml,target=/usr/src/app/config.toml,type=bind \
  --mount src=$(pwd)/data,target=/usr/src/app/db,type=bind \
  --mount src=$(pwd)/index.html,target=/usr/src/app/index.html,type=bind \
  nostr-rs-relay
```

Options include rate-limiting, event size limits, and network address
settings.

Under load, the relay refuses events with `rate-limited:` instead of
making clients wait: see [Event admission under load](docs/event-admission.md).

Against floods of open channels (one new key per message), the relay
remembers the age of each key, puts a flooded channel in a flood state where
new keys pay proof of work within a quota, and lets readers ask for
`min_key_age` and `min_pow` in their filters: see
[Flood control](docs/flood-control.md).

Keys in `config.toml` (`info.pubkey`, `pubkey_whitelist`, `nip29.creators`)
may be written as `npub` or hex. To make a key pair:

```console
$ nostr-rs-relay key generate                # nsec, npub, and both in hex
$ nostr-rs-relay key show npub1...           # a public key as npub and hex
```

With Docker: `docker compose run --rm nostr_relay ./nostr-rs-relay key generate`.

## Reverse Proxy Configuration

For examples of putting the relay behind a reverse proxy (for TLS
termination, load balancing, and other features), see [Reverse
Proxy](docs/reverse-proxy.md).

### Only the proxy may connect (`trusted_proxy`)

Give the addresses of the proxy in `[network] trusted_proxy` (relay) or in
`BLOSSOM2_TRUSTED_PROXY` (Blossom). Then only the proxy may connect. The server refuses
a connection from any other address. The relay logs
`connection refused from <address>: not in network.trusted_proxy`. Blossom logs
`request refused from <address>: not in BLOSSOM2_TRUSTED_PROXY`. A Unix socket is always
accepted.

The server must see the real address of the proxy. Rootless Docker, with its default
settings, hides it: every connection comes from the gateway of the Docker network (for
example `172.18.0.1`). Correct this before you set `trusted_proxy`, or every client is
refused. Check what the relay sees now:

```sh
docker compose logs --since 1h nostr_relay | grep -o 'ip: "[^"]*"' | sort | uniq -c
```

If you see only one address, correct rootless Docker as its documentation says
(« docker run -p does not propagate source IP addresses »). First read the version of
the Docker server: `docker version --format '{{.Server.Version}}'`. Docker 29.6 and later
include RootlessKit 3, which keeps the source address.

- Docker 29.6 or later (RootlessKit 3.0 or later): write `{"userland-proxy": false}` in
  `~/.config/docker/daemon.json`. No package and no `sudo` are necessary. With an older
  Docker, update the `docker-ce` and `docker-ce-rootless-extras` packages first.
- If you cannot update Docker (RootlessKit before 3.0): use the `slirp4netns` network
  and port drivers. Install the
  `slirp4netns` package (Debian and Ubuntu 20.04 or later have it), and check that
  `command -v slirp4netns` gives a path. Then, in
  `~/.config/systemd/user/docker.service.d/override.conf`, write:

  ```ini
  [Service]
  Environment="DOCKERD_ROOTLESS_ROOTLESSKIT_NET=slirp4netns"
  Environment="DOCKERD_ROOTLESS_ROOTLESSKIT_PORT_DRIVER=slirp4netns"
  ```

  and run `systemctl --user daemon-reload`. The `pasta` driver is faster, but it needs
  the `passt` package, which old releases (for example Ubuntu 22.04) do not have. Use it
  only if `command -v pasta` gives a path: if the program is missing, Docker does not
  start.

Then run `systemctl --user restart docker`, and `docker compose up -d`. Run the check
again: you must see the address of the proxy, or the addresses of the clients if
`trusted_proxy` is not set yet.

To go back: remove the line from `daemon.json` or remove `override.conf`, then run
`systemctl --user daemon-reload`, `systemctl --user reset-failed docker`,
`systemctl --user restart docker` and `docker compose up -d`.

## Dev Channel

For development discussions, please feel free to use the [sourcehut
mailing list](https://lists.sr.ht/~gheartsfield/nostr-rs-relay-devel).

License
---
This project is MIT licensed.

External Documentation and Links
---

* [BlockChainCaffe's Nostr Relay Setup Guide](https://github.com/BlockChainCaffe/Nostr-Relay-Setup-Guide)
