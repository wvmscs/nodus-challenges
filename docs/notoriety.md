<!--
SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Notoriety tokens

Reference algorithm. The relay part is in `src/notoriety/`. The client part is in
nodus-retis.

## 1. Purpose

A robot can make a new key for each message. A limit per key does not stop it. The
notoriety token makes each new identity pay once:

1. A new identity does one calculation. It takes about 10 seconds on a phone.
2. The relay gives the identity one token. The token holds the notoriety level.
3. The level sets how fast the identity can post.
4. The level goes up only when the identity posts.
5. The identity keeps its level when it changes its key.

A reader can ask the relay for events of a minimum level only. The relay never reads
the content of an event. The token works on encrypted content too.

## 2. Terms

| Term | Meaning |
| --- | --- |
| Key | A Nostr public key (x-only, 32 bytes). |
| Identity | The person or program that holds one token. It can change its key. |
| Calculation | Equi-X with an effort (section 5). Paid once for each key and each relay. |
| Effort | The average number of Equi-X solutions that the calculation needs. The relay sets it. |
| Challenge | A sealed value from the relay. The calculation starts from it. |
| Token | A sealed value from the relay. It holds the level and the key that it is valid for. |
| Sealed | Encrypted and authenticated with a secret that only the relay knows (section 6). |
| Level | `0` none, `1` low, `2` medium, `3` high. |
| Covered kind | An event kind to which tokens apply (default: `20000`). |
| Rate list | Relay memory: one row for each key that presented a token. |
| Spent list | Relay memory: the number of each token that was exchanged for a new key. |

## 3. Levels

| Level | Brake | Goes up when |
| --- | --- | --- |
| 0 none | The relay policy for events without a token (section 8). | The key gets a token. |
| 1 low | 1 event per 30 s, burst of 3. | 10 events accepted, and 30 minutes at this level. |
| 2 medium | 1 event per 10 s, burst of 5. | 50 events accepted, and 24 hours at this level. |
| 3 high | No brake. | — |

The values are settings of the relay. The progress towards the next level is kept in
the rate list only. When the relay forgets the row, the progress starts again. The
level stays in the token.

## 4. Messages

All messages are JSON arrays, as in NIP-01. Keys, nonces, solutions and signatures are
lower-case hex. Challenges and tokens are the strings that the relay gave.

### Client to relay

| Message | Use |
| --- | --- |
| `["TOKEN","CHALLENGE",<pubkey>]` | Ask a challenge for a key. |
| `["TOKEN","SOLVE",<challenge>,<nonce>,<solution>]` | Send the result of the calculation. |
| `["TOKEN","PRESENT",<token>]` | Show a token to the relay. |
| `["TOKEN","CHANGE",<token>,<new pubkey>,<sig old>,<sig new>]` | Move a token to a new key. |

### Relay to client

| Message | Use |
| --- | --- |
| `["TOKEN","CHALLENGE",<pubkey>,<challenge>,<effort>]` | The challenge, and the effort. |
| `["TOKEN","ISSUED",<pubkey>,<token>,<level>]` | A new token. The client replaces the old one. |
| `["TOKEN","ACCEPTED",<pubkey>,<level>]` | The token is valid. |
| `["TOKEN","REFUSED",<pubkey>,<reason>]` | Refused. `<reason>` has a NIP-01 prefix (`invalid:`, `rate-limited:`). `<pubkey>` is empty when the relay cannot read the token. |

The relay sends `ISSUED` without a request when a key goes up one level. It sends it
on the connection of the event.

A token is never put in an event. Only the client and the relay see it.

### Sequence: new identity

```
Client                                   Relay
  | ["TOKEN","CHALLENGE",K]                |
  |--------------------------------------->|
  |       ["TOKEN","CHALLENGE",K,C,effort] |
  |<---------------------------------------|
  |  (calculation, about 10 s)             |
  | ["TOKEN","SOLVE",C,nonce,solution]     |
  |--------------------------------------->|  verify: one Equi-X check
  |          ["TOKEN","ISSUED",K,T,1]      |  row for K in the rate list
  |<---------------------------------------|
  | ["EVENT",{... pubkey K ...}]           |
  |--------------------------------------->|  brake of level 1
  |                  ["OK",id,true,""]     |
  |<---------------------------------------|
```

### Sequence: key change

```
Client                                   Relay
  | ["TOKEN","CHANGE",T,K2,sig1,sig2]      |
  |--------------------------------------->|  check T, sig1 by K1, sig2 by K2
  |                                        |  T goes into the spent list
  |          ["TOKEN","ISSUED",K2,T2,L]    |  row of K1 moves to K2
  |<---------------------------------------|
```

## 5. Calculation

The scheme is the one of Tor's client puzzle (proposal 327, "v1"), with its own
personalisation string.

1. `seed = SHA-256(challenge)`, where `challenge` is the string as sent.
2. For a 16-byte `nonce`: `input = "nostr notoriety v1\0" || seed || nonce || effort`
   (`effort` as 4 bytes, big-endian).
3. Solve Equi-X on `input`. It gives 0 to 8 solutions of 16 bytes.
4. A solution is good when `blake2b-32(input || solution) × effort` is less than
   2^32 (the product does not overflow 32 bits).
5. If no solution is good, add 1 to the nonce (little-endian) and go to step 2.

On average, the client solves Equi-X `effort` times. The relay verifies one solution:
one Equi-X verification and one hash. The memory of Equi-X makes a server or a graphics
card gain little against a phone.

The client starts from a random nonce. The relay refuses a solution after
`challenge_ttl` (default 600 s).

## 6. Challenge and token

A sealed value is `version (1 byte, 1) || nonce (24 bytes) || ciphertext`, in base64url
without padding. The cipher is XChaCha20-Poly1305 with the 32-byte secret of the relay.

| Value | Plain text |
| --- | --- |
| Challenge | `1 || pubkey (32) || expires (8) || random (8)` |
| Token | `2 || number (16, random) || pubkey (32) || level (1) || issued (8) || change start (8) || changes (1)` |

Times are Unix seconds, big-endian. The client cannot read or change a sealed value.

A token of one relay is valid on that relay only. Each relay has its own secret.

## 7. Relay rules

1. **Solve.** The relay checks the challenge, its time and the solution. It gives a
   level 1 token for the key of the challenge. It makes a row in the rate list.
2. **Present.** The relay checks the token: it opens, its life is not over, its number
   is not in the spent list. It makes or refreshes the row of the token's key. After
   half of the life (default 30 days), it gives a new token with the same key and level.
3. **Event of a covered kind.** The relay finds the row of the event's key:
   - no row: section 8;
   - a row: the brake of the level applies. Accepted: the progress goes up. When the
     rule of the level is met, the relay gives a token of the next level.
   An event with a token does not go through the other flood controls of the relay.
4. **Change.** The relay checks the token and both signatures. It allows
   `max_changes_per_hour` changes per hour and per token (default 2). It puts the
   token's number in the spent list until the end of the token's life. It gives a token
   for the new key with the same level. It moves the row of the old key to the new key.
5. **Forget.** A row is forgotten after `idle_forget` seconds without an event
   (default 3600). A number leaves the spent list at the end of its token's life.
6. **Limits.** At `max_rows` rows, or `max_spent` numbers, the relay refuses new ones
   (`rate-limited: relay full`).

The relay keeps no link between two keys. It sees the link only while it checks a
change.

The signed text for a change is
`SHA-256("nostr notoriety change v1\0" || token || new pubkey (32 bytes))`. Both keys
sign it with BIP-340.

## 8. Events without a token

The relay chooses:

- `accept` (default): the other flood controls of the relay apply. The level of the key
  is 0 for the readers.
- `refuse`: the relay answers `["OK",<id>,false,"token-required: ..."]`.

## 9. Readers

A filter can have the field `"min_level": <0..3>`. The relay then sends only the events
of covered kinds whose author has at least this level now. Events of other kinds pass.

What a client does with the levels is its choice. For example, in a crisis, a client
can ask for level 2 and up.

## 10. Client rules

1. Ask a token only for a relay where you write. Reading needs no token.
2. Compute one token at a time, outside of the event loop.
3. Present the token on each new connection, before the first event of its key. Present
   it again after `idle_forget / 2` seconds.
4. On `token-required:`, present the token again, then send the event again.
5. Replace the token with each `ISSUED`. Keep it as a secret of the identity.
6. Drop a token that the relay refuses with `invalid: token`.

## 11. NIP-11

The relay adds to `limitation`:

```json
"notoriety": { "effort": 1000, "kinds": [20000], "idle_forget": 3600, "token_required": false }
```

## 12. Memory of the relay

| List | One row | Made | Forgotten |
| --- | --- | --- | --- |
| Rate list | about 100 bytes | at a token or a presentation | after `idle_forget` without an event |
| Spent list | about 30 bytes | at each key change | at the end of the token's life |

The metrics `nostr_notoriety_rows`, `nostr_notoriety_spent` and `nostr_notoriety_bytes`
give the size.

## 13. Test vectors

| Item | Value |
| --- | --- |
| Challenge string | `AQ-example-challenge` |
| Seed | `0de2efe423ec58d036138df91eb447fd5c622e35b6464571823c6301ecf5992e` |
| Effort | 8 |
| First good nonce from zero | `01000000000000000000000000000000` |
| Its solution | `662a0ba9ed3b9be0a33b91d45c4e6dfb` |
| Change digest of token `AQ-example-token` and new key `11` × 32 | `3c85c0aad1bb63b2c81676cb4ef512a5f2ca7acd02bf85199cbd9be88aad648b` |

## 14. Settings

Section `[notoriety]` of `config.toml`. The secret is in `NOTORIETY_SECRET`, or in the
file `notoriety.key` of the data folder, made at the first start.

## 15. Open points

1. The effort that gives 10 s on a real phone: to measure.
2. The spent list is in memory only. After a restart of the relay, a spent token can be
   used for one more change.
3. For a stored event, the filter `min_level` uses the level of the author now, not at
   the time of the event.
