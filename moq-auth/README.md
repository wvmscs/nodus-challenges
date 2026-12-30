<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# moq-auth: the access service of the call server

Image: `ghcr.io/wvmscs/nodusretis-call-auth`.

The call server of a NodusRetis relay carries the voice of the group calls. It has three
parts:

- the MoQ router (`moqdev/moq-relay`);
- the token checker (`moq auth serve`, image `moqdev/moq`), which the router asks for each
  session;
- this access service. It checks a NIP-98 event (kind 27235) and gives a token for one
  room (`nests/30312:<host>:<d>`), valid 600 seconds.

This service comes from [Nests](https://github.com/nostrnests/nests) (`moq-auth`, MIT
licence, [LICENSE](LICENSE)). The changes for NodusRetis:

- The signing key comes from the environment (`MOQ_AUTH_PRIVATE_KEY`), and every token
  carries its key ID (`kid`). The token checker reads the public key from a file; with a
  new key at each start, as in Nests, it would refuse the tokens after a restart.
- The image installs the dependencies of `package-lock.json` (`npm ci`) and runs as the
  account `node`, without root.
- The address of the client comes from `X-Forwarded-For` only behind a trusted proxy
  (`TRUSTED_PROXY`), and the request body has a size limit (`MAX_BODY_BYTES`).

## Settings (environment)

| Variable | Meaning |
| --- | --- |
| `MOQ_AUTH_PRIVATE_KEY` | Required. The ES256 private key written by `moq auth generate --algorithm ES256 --out private.jwk --public public.jwk` (the content of `private.jwk`). A secret: only in the environment. |
| `PORT`, `HOST` | Where the service listens (default `8080`, `::`: IPv6 and IPv4 on one socket, or `0.0.0.0` when the system has no IPv6). `HOST` takes one address or name, or several separated by commas: one socket for each. |
| `TRUSTED_PROXY` | The addresses of the HTTPS proxy, separated by commas; `*`: any address. The service reads the address of the client in `X-Forwarded-For` (its last address) only for a connection from one of them; else it uses the address of the connection. Empty (default): the header is not read. The rate limit (20 requests per minute) counts per client address. |
| `MAX_BODY_BYTES` | The largest request body, in bytes (default `4096`). A larger body gets the answer 413. |
| `ALLOWED_ORIGINS` | The web origins allowed to ask a token, separated by commas. |
| `NODE_ENV` | `production` in the image and in the package. |

Each variable can also have the prefix `CALL_AUTH_`, which comes first:
`CALL_AUTH_PRIVATE_KEY`, `CALL_AUTH_HOST`, `CALL_AUTH_PORT`, `CALL_AUTH_TRUSTED_PROXY`,
`CALL_AUTH_MAX_BODY_BYTES`, and `CALL_AUTH_ORIGINS` for `ALLOWED_ORIGINS`. The package
uses these names: its programs share one file of settings. An empty value counts as
absent.

The service answers `POST /auth` (NIP-98 header `Authorization: Nostr <event>`, body
`{"namespace": "...", "publish": true}`) and `GET /.well-known/jwks.json`. It keeps
nothing on disk.

The installation files are in
[nodusretis-org](https://github.com/wvmscs/nodusretis-org/tree/main/servers).

## The package, without Docker

`package/build.sh` makes the package `nodusretis-call-<version>-linux-x86_64.tar.gz`
for a Linux server without Docker. It holds the call server, installed in an ordinary
account (`~/.local`), without root:

- `bin/moq-relay` and `bin/moq` (the router and the token checker, from
  [moq](https://github.com/moq-dev/moq), MIT or Apache-2.0);
- `bin/nodusretis-call-auth`: this service, with Node.js inside, as one program
  ([single executable application](https://nodejs.org/api/single-executable-applications.html));
  Node.js is not installed on the server;
- `lib/nodusretis-call/libatomic.so.1`, which this program needs and which a minimal
  Debian does not always have;
- three user services in `share/systemd/user/`, and the model of the settings
  `share/doc/nodusretis-call/call.env`, with the licences.

The services read `~/.config/b2/call.env`. The private key of the tokens is in
`~/.config/b2/call/private.env`, which only the access service reads. The guide is in nodusretis-org
(`servers/README.md`, « Call server without Docker »).
