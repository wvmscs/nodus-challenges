<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# blossom2-rs(1)

## NAME

blossom2-rs - Blossom file server of NodusRetis

## SYNOPSIS

`blossom2-rs` [*options*] [*command*]

## DESCRIPTION

Without a command, blossom2-rs runs the server: B2 nodes put there the files too large
for their links, encrypted. The server keeps each file for a fixed time, asks a proof of
work for each upload, and refuses new files when it is nearly full. With a command, it
acts on a running server (in the image: `docker exec blossom2 blossom2-rs` *command*).

## COMMANDS

`quarantine` *sha256* [`--reason` *text*] [`--by` *who*] [`--yes`]
: Stop serving a file and keep it apart for an authority.

`block` *key* [`--reason` *text*] [`--by` *who*]
: Refuse every new file from a depositor key.

`unblock` *key*
: Take a key off the black list.

`blocked`
: Show the black list.

`register` *sha256*|*key*
: Show the lines of the register about a file or a key.

`check`
: Check that the server answers as it must.

`metrics`
: Show the metrics.

`listen` [*endpoint*...|`default`]
: Show or change where the server listens, at once, without a restart.

## OPTIONS

Each option has an environment variable of the same meaning.

`--listen`, `BLOSSOM2_LISTEN`
: Endpoints, comma-separated: `[2001:db8::1]:8000`, `host:8000`, `:8000`,
  `iface:eth0:8000`, `unix:/path`. Default: the loopback, IPv6 first.

`--metrics-listen`, `BLOSSOM2_METRICS_LISTEN`
: Endpoints of `GET /metrics`. Empty (default): no metrics.

`--public-url`, `BLOSSOM2_PUBLIC_URL`
: Public address (`https://...`).

`--data`, `BLOSSOM2_DATA`
: Folder of the files. Default `./data`.

`--register`, `BLOSSOM2_REGISTER`
: Register file. Default `register.sqlite` in the folder of the files.

`--register-days`, `BLOSSOM2_REGISTER_DAYS`
: Days a line of the register is kept. Default 365.

`--keep-days`, `BLOSSOM2_KEEP_DAYS`
: Days a file is kept. Default 14.

`--max-file-mib`, `BLOSSOM2_MAX_FILE_MIB`
: Largest file, MiB. Default 32.

`--max-total-gb`, `BLOSSOM2_MAX_TOTAL_GB`
: All the files, GB. Default 50.

`--trusted-proxy`, `BLOSSOM2_TRUSTED_PROXY`
: Addresses of the HTTPS front whose `X-Forwarded-For` is read.

Proof of work: `--pow-small`, `--pow-large`, `--pow-small-max-kib`, `--busy-from`,
`--busy-step`, `--busy-pow-step`, `--full-from` (see `blossom2-rs --help`).

## FILES

*data*`/`
: The files, named by their SHA-256.

*data*`/register.sqlite`
: The register.

*data*`/quarantine/`
: Files in quarantine.

*data*`/listen`
: Endpoints set while running.

## EXAMPLES

`docker exec blossom2 blossom2-rs block` *key* `--reason flood`
: Block a key that floods the server.

`docker exec blossom2 blossom2-rs listen unix:/data/blossom2.sock`
: Listen on a Unix socket from now on.

## SEE ALSO

The README of blossom2-rs, section Operating: inputs, data, retention, estimates.
