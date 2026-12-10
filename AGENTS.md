<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Guidelines for agents (and contributors)

This repository holds the Nostr relay (a fork of nostr-rs-relay, MIT) and the Blossom
server (`blossom2-rs`) of NodusRetis (B2). The general rules of B2 apply: see `AGENTS.md`
in [wvmscs/nodus-retis](https://github.com/wvmscs/nodus-retis).

## Rules

1. **SPDX header on every new file**, in the file's comment syntax:
   <!-- REUSE-IgnoreStart -->
   `SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)` then
   `SPDX-License-Identifier: GPL-3.0-or-later`.
   <!-- REUSE-IgnoreEnd -->
   Code taken from a third party keeps its copyright and licence.
2. **Public repository**: no internal machine name, no laboratory address, no private
   workflow or scenario, no quotation or dated decision of the owner, in any file.
3. **No warnings**: `cargo fmt` and `clippy -D warnings` clean. Rust 1.92 minimum.
4. **Repository language: English (UK)**, simple (ASD-STE100 style), with `name.fr.md`
   next to a document when a French version is useful.
5. **Secrets only through the environment**: never in code, configuration, tests, logs or
   commits.
6. **Listening: the administrator chooses.** Never « 127.0.0.1 only » nor a fixed address;
   IPv6 first, then IPv4; applied without a restart.
7. **Installation from published artefacts**: images and compose files, never `git clone`
   nor a build on the server, never `sudo`. Images prepare their own data folders.
8. **Every workflow is started by hand** (`workflow_dispatch`). Nothing is compiled on the
   owner's Mac without the owner's agreement.
9. One branch per topic, PR to `main`, merged by the owner only. A PR stays a draft while
   the agent works on it. A follow-up or a fix goes into the open PR of the topic.
