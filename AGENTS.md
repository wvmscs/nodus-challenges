<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Guidelines for agents (and contributors)

This repository holds the Nostr relay (a fork of nostr-rs-relay, MIT) and the Blossom
server (`blossom2-rs`) of NodusRetis (B2).

## Rules of NodusRetis

nodus-retis is a private repository, so these rules are copied here.

<!-- common-rules:begin rules=1,2,3,5,6,8,11 -->
This copy is kept identical to the rules of the same numbers in `AGENTS.md` of
nodus-retis. Do not change it here: change the source, then run
`scripts/common-rules.py write` of nodus-retis.

- **Rule 1.** **SPDX header on every new file**, in the file's comment syntax, as at the top of this
  file:
  <!-- REUSE-IgnoreStart -->
  `SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)` then
  `SPDX-License-Identifier: GPL-3.0-or-later`.
  <!-- REUSE-IgnoreEnd -->
  Code taken from a third party also keeps its copyright and licence (see
  `THIRD_PARTY.md`). A file that cannot hold a comment (JSON…) goes into `REUSE.toml`.
  `reuse lint` must pass.
- **Rule 2.** **No warnings**: `cargo fmt` and `clippy -D warnings` clean.
- **Rule 3.** **Rust 1.96 minimum** (workspace `rust-version`); no pinned toolchain
  (`rust-toolchain.toml`) without a reason documented in `docs/decisions/`.
- **Rule 5.** **Secrets only through the environment** (`B2_NOSTR_RELAYS`,
  `B2_MATRIX_TOKEN`, `B2_DISCORD_TOKEN`, `B2_PIN`, `B2_ADMIN_KEY`, `B2_WEB_CODE`, `B2_CONTROL_KEY`, `B2_AI_KEY`): never in code, `config.toml`, tests,
  logs or commit messages. Test fleet host names stay in `~/.config/b2/parc.toml` and
  `~/.ssh/config`, outside the repository.
- **Rule 6.** Security: Tor is a setting of the node (yes or no), **on by default**. The administrator
  of the node sets it; the other profiles see it. Internet exchanges
  (Nostr) go through Tor, except in cases that are documented and that the user is told
  about first (e.g. map data). The administrator can always choose not to use Tor. For
  voice calls only, every user can choose a call without Tor (one call, or every call).
  The app never
  refuses to start because Tor is not available. Unless the administrator chose otherwise, the
  Internet exchanges wait until Tor is back: B2 never falls back to a direct connection.
  Tor encrypts nothing: it hides the link between the
  sender's IP address and the receiver, and the network operator can see that Tor is
  used. Never write « in clear » or « secure » about Tor; say « through Tor » or « without
  Tor »
  ([`docs/decisions/2026-11-22-tor-user-setting.md`](https://github.com/wvmscs/nodus-retis/blob/main/docs/decisions/2026-11-22-tor-user-setting.md));
  panic is a real wipe; an AI moderator has the rights it is given, like a human
  moderator: an AI given the right to ban bans without a human confirmation; every ban is
  logged
  ([`docs/decisions/2026-11-04-autonomous-ai-moderator.md`](https://github.com/wvmscs/nodus-retis/blob/main/docs/decisions/2026-11-04-autonomous-ai-moderator.md)).
- **Rule 8.** **Repository language: English (UK).** Every new production (documentation, comments,
  messages and logs, commits, PR titles and descriptions) is written directly in English.
  If a PR contains another language, it also carries the English translation: a separate
  English document next to the original (`name.md` in English, `name.<lang>.md` for the
  original, e.g. `name.fr.md`), and an extra English comment line next to a code comment
  in another language. Existing French content is translated progressively, at the latest
  when the repository goes public. Write in simple English (ASD-STE100 style): short
  sentences, one idea per sentence. Conversations with the owner may stay in French.
- **Rule 11.** **Listening: the administrator chooses.** Never implement « 127.0.0.1 only », nor any
  fixed address, path or pipe. Every function that accepts connections takes a list of
  endpoints of `b2-listen` (a network interface, an IP address, a name, every interface,
  a Unix socket or a Windows named pipe), IPv6 first then IPv4, set in `nodusretis.env`
  or the settings and applied at once, without a restart. A default value is allowed;
  it never limits the choice
  ([`docs/decisions/2026-11-30-listening-endpoints.md`](https://github.com/wvmscs/nodus-retis/blob/main/docs/decisions/2026-11-30-listening-endpoints.md)).
<!-- common-rules:end -->

## Rules of this repository

1. **Code taken from nostr-rs-relay** keeps its copyright and its MIT licence (rule 1).
2. **Public repository**: no internal machine name, no laboratory address, no private
   workflow or scenario, no quotation or dated decision of the owner, in any file.
3. **Installation from published artefacts**: images and compose files, never `git clone`
   nor a build on the server, never `sudo`. Images prepare their own data folders.
4. **Every workflow is started by hand** (`workflow_dispatch`). Nothing is compiled on the
   owner's Mac without the owner's agreement.
   Exception: `.github/workflows/ci.yml` also starts for a pull request to `main` from a
   fork. It runs on a GitHub-hosted runner, without any secret, with a read-only token. It
   runs only after the maintainer approves it.
5. One branch per topic, PR to `main`, merged by the owner only. A PR stays a draft while
   the agent works on it. The agent marks it « Ready for review » itself when it hands
   it over. A follow-up or a fix goes into the open PR of the topic. Before an agent
   opens a PR, it checks with the agent that coordinates the test runs that no open
   PR covers the same zone of code.
