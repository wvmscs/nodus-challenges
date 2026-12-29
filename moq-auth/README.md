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

## Settings (environment)

| Variable | Meaning |
| --- | --- |
| `MOQ_AUTH_PRIVATE_KEY` | Required. The ES256 private key written by `moq auth generate --algorithm ES256 --out private.jwk --public public.jwk` (the content of `private.jwk`). A secret: only in the environment. |
| `PORT`, `HOST` | Where the service listens (default `8080`, `0.0.0.0`). |
| `ALLOWED_ORIGINS` | The web origins allowed to ask a token, separated by commas. |
| `NODE_ENV` | `production` in the image. |

The service answers `POST /auth` (NIP-98 header `Authorization: Nostr <event>`, body
`{"namespace": "...", "publish": true}`) and `GET /.well-known/jwks.json`. It keeps
nothing on disk.

The installation files are in
[nodusretis-org](https://github.com/wvmscs/nodusretis-org/tree/main/servers).
