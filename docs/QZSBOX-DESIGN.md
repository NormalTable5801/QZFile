# QZSBOX Design (v0.6, pending review)

> Positioning: the sibling project of QZSFS — a **public-key envelope**. Generate a key pair locally and hand out the public key; the other side uses a small tool to seal any file into a single `.bin` that **only your local private key can open**. The sender needs no keys, no network, and no prior negotiation.
> **v1's positioning must be nailed down: this is "a confidentiality tool between acquaintances on a trusted channel", not "a trusted-delivery tool".** It guarantees content is not seen by bystanders; it **does not guarantee who sent the file**. Capability boundaries are in §7.
> This document is planning and decision freezing only, with no implementation. Once approved, work starts per §11.
> It shares QZSFS's cryptographic choices, its "single profile, zero degradation" discipline, and its CLI taste; it **does not share the on-disk format** (QZSFS is "a mountable encrypted volume", QZSBOX is "an envelope torn open once" — two different things).
> v0.6 change: removed the algorithm rejection table, the zero-install sender (former M5) rejection note, the "comparison with existing solutions" section, and three settled items; §15 keeps only two open items.
> v0.5 change: v1 is fixed to a single recipient — `slot_count` must be 1 on both the writing and reading side, and anything else is rejected (code 6); removed the multi-recipient/multi-slot wording; open items reduced to 2.
> v0.4 change: `chunk_size` changed to must-equal 65536; bech32 lengths corrected to the real values (enc 65 / sign 69) with a recomputable example; the body's AAD binding header+slots made explicit; the zero-install sender rejected for M5, v1 schedule 10 days.
> v0.3 change: **v1 does no signing** (confidentiality only); §7 rewritten as "risk statement for the missing origin authentication", with the v2 signing design given (frozen, unimplemented); format bits and identity model stay complete so that v2 does not invalidate any verified fingerprint; M3 back to 2 days.
> v0.2 change: added the signing system design; identity model fixed as one identity = two independent keys, X25519 + Ed25519; slots and trailer uniformly use `identity_tag`; signing algorithm fixed as "pure Ed25519 over a BLAKE3 digest"; trailer changed from 104 B to `4 + 72n`.
> v0.1: first draft.

---

## 0. Four things to state up front (to avoid directional misjudgment)

1. **A public key cannot encrypt a file directly.** RSA-4096 encrypts only about 190 bytes at a time; X25519 is key agreement, not an encryption function at all. So **hybrid encryption** is inevitable: the public key protects only a random 32 B file key, and the file itself is streamed through a symmetric AEAD in chunks. age, GPG, and libsodium's sealed box are all this structure. If you expect "feed the public key straight into the `.bin`", you will find it mathematically impossible — settled here, not discussed again.

2. **Handing out a public key ≠ being able to verify the other side's identity.** Anyone holding your public key can send you a `.bin`, including an impersonator. You **can open** it but **do not know who sent it**. v1 has **no solution** for this (signing is scheduled for v2); §7 lists the consequences one by one, and all v1 can do is two manual actions: "verify out of band" and "use only trusted channels".

3. **After sending, the sender cannot open it either.** The file key exists only inside the capsule and is unwrapped by the recipient's private key; the sender keeps no copy and derives none. That is the correct envelope semantics, but it surprises first-time users ("I can't even open the file I sent myself?"). If you truly need a copy, keep the original; v1 is fixed to a single recipient and has no "also seal to myself" slot.

4. **"Acquaintances sharing files" has preconditions; it is not a feeling.** Three must hold at once: ① the other side's fingerprint has been verified in person or by phone (a WeChat contact ≠ an acquaintance; accounts get stolen); ② the channel is one you control (not a public group, not a forwarding chain); ③ if the content is lost, resending once is acceptable, with no money or legal effect involved. If any one fails, escalate per §7.5's red lines to v2 signing rather than "just send it and hope".

---

## 1. Summary of conclusions

| Decision | Conclusion | Rationale |
|---|---|---|
| Positioning | **v1 = confidential transfer between acquaintances; no origin authentication** | The need is "only I can open it", not "prove who sent it"; signing is scheduled for v2, but the format bits are reserved now |
| Form | A single `.bin` capsule file + a standalone `qzsbox` CLI | Same discipline as QZSFS: one file, copyable, usable over any channel (IM/mail/USB/cloud) |
| Key algorithm | **X25519** (32 B public key) for encryption | Keys can be copied by hand or read aloud; RustCrypto has an audited implementation |
| Encryption | **Hybrid**: X25519-ECDH → HKDF-SHA256 → **XChaCha20-Poly1305** chunked streaming | The public key can protect only a 32 B file key; streaming means a 100 GB file still needs 64 KiB of memory |
| Chunking | 64 KiB per chunk, 16 B tag each, **0.0244%** overhead | Any size can stream, can fail early, memory is O(1) |
| Sender identity | **v1: no authentication (anonymous delivery)**. `capsule_type=2` is reserved, and the v1 reader rejects it outright | See §7; "ignore the signature and decrypt anyway" is never allowed |
| Identity model | One identity = **X25519 (receive) + Ed25519 (sign)**, two independent keys, **generated as a pair in v1** | Reusing a key across curves is taboo; more importantly, `identity_tag` binds both keys, so if v1 generated only one, adding signing in v2 would change every fingerprint and every acquaintance would have to re-verify |
| Signing algorithm (v2) | Pure Ed25519 over a 32 B BLAKE3 digest | Ed25519 + BLAKE3 in any language can verify it; deterministic signing needs no RNG |
| Recipient | **v1 fixed to a single recipient**: `slot_count` must be 1, anything else rejected (code 6) | No multi-recipient support; it is out of v1 scope, with no CLI or format semantics reserved |
| Private key storage | Passphrase + a key file encrypted with **Argon2id(256 MiB, t=3, p=4)** | The only root of trust must be encrypted at rest; parameters aligned with QZSFS, one place to change |
| Public key distribution | A bech32 text string (`qzsbox1…` / `qzsboxsign1…`, with checksum) + a 16-hex-digit fingerprint | Can be sent over WeChat, read aloud, and checksums catch typos |
| Profile | **Single mode**: unknown versions/algorithm bits are always rejected; no degradation, no guessing | Same spirit as QZSFS 7.4; "lenient reading" of an encrypted format is a vulnerability |
| Interop | No interop with age/GPG, but **public SPEC + test vectors** | The value of self-built is control, reuse, and teaching; if it does not interop, it must be locked down tight, proven internally consistent by vectors |
| Relation to QZSFS | A separate crate sharing `qzsfs-crypto`'s dependencies and discipline; usable later as a transport wrapper for QZSFS images | Sending an image to one person = QZSFS already encrypted + an outer layer open only to him |

**Architecture in one sentence**: `qzsbox-core` turns "read a file, write a capsule" into a one-way streaming state machine that knows only `Read/Write` and `Rng`; `qzsbox-crypto` is a thin wrapper over X25519/HKDF/AEAD/Argon2/Ed25519; `qzsbox-cli` only parses arguments. No backend, no mounting, no resident process — that is why it can run within a day.

---

## 2. Requirements and boundaries

### 2.1 What it does

| ID | Capability | v1 | Notes |
|---|---|---|---|
| F1 | Generate an identity locally | ✅ | `keygen`: one command, one passphrase, outputs the private key file + two public key lines + fingerprint |
| F2 | Export the public key | ✅ | Printable, storable as a file, pasteable into any chat window |
| F3 | Verify the public key fingerprint | ✅ | `pub inspect <pub>` prints the 16-digit fingerprint for phone/in-person comparison |
| F4 | Seal with a public key | ✅ | `seal -r <pub> -i <file> -o <file>.bin`; the sender needs no keys at all |
| F5 | Open with a private key | ✅ | `open -k <name> -i <x>.bin -o <file>`; failure leaves no partial output |
| F6 | Inspect without keys | ✅ | `inspect` shows version, recipient fingerprint, ciphertext length — **no private key needed** |
| F7 | Auto-select a slot on a multi-key machine | ✅ | With several private keys locally, it picks the right one by fingerprint instead of making the user remember |
| F8 | Back up / migrate private keys | ✅ | `export-key` emits ASCII armor (still passphrase-encrypted) for offline storage |
| F9 | Cross-platform consistency | ✅ | Same binary semantics on Windows and Linux (Arch / Ubuntu), capsules open on either end, byte-identical |
| F10 | Sender signing | ❌ v2 | `seal --sign`, the two-zone keyring, `pub verify/revoke` are all v2 (design frozen, see 7.6) |

### 2.2 Explicitly not done

- **v1 has no origin authentication**: no signing, no verification, no allowlist. This is the version's biggest capability gap; §7 explains it in full and **does not hide it in parentheses**.
- **No bidirectional channel**: no handshake, no session, no "reply". To reply, the other side generates an identity too.
- **No forward secrecy**: leaking the long-term private key = all historical capsules become openable. That is the cost of the envelope model; it goes into the threat model, with no "pseudo forward secrecy" hand-waving.
- **No anonymity/deniability**: no hidden recipient (the slot holds an 8 B fingerprint in plaintext, see the trade-off note in 4.3).
- **No M-of-N threshold multisig**: multisig offers only "all valid means valid", reasoning in 7.6.
- **No trusted timestamps**: signatures carry no time and cannot prove "when it was signed", reasoning in 7.6.
- **No PKI / certificate chains / key servers / web of trust**: out-of-band fingerprint verification is the only honest choice.
- **No compression, no multi-volume, no incremental**: one file, one capsule; whether to compress is the user's business.
- **No "forgot passphrase" recovery**: a forgotten private-key passphrase means it is gone, consistent with QZSFS.

### 2.3 Threat model (the lifeline of an encryption project, must be nailed down)

**Protection goals** (once the capsule leaves your machine):

1. Reading the capsule on IM / mail / cloud / USB / someone else's computer → no plaintext obtained.
2. No original file name, directory structure, creation time, or original size (approximately).
3. Flipping any single bit → opening fails with "authentication failed", **never emitting partial or garbage output**.
4. A truncated, spliced, header-swapped, or cross-capsule-harvested capsule → fails.
5. The sender needs no long-term key and no shared secret with you (no N² key-management problem).

**Not protected** (stated plainly, to avoid "so much for security"):

1. The recipient's private key stolen, coerced, or copied → everything is lost. **There is no second path.**
2. The recipient's machine already compromised (keylogging, memory scraping, reading the output file after opening).
3. **Who sent it, whether it was really them, whether it is the latest version** — v1 ignores this entirely, and v2 can only get as far as "signed by this key" (§7).
4. Metadata: capsule size, chunk count, file system mtime, delivery time, channel traces; the plaintext recipient fingerprint reveals "who it is for".
5. Traffic analysis, side channels (power, cache timing), implementation-level vulnerabilities.
6. Rollback/replacement: an attacker cannot read plaintext but can seal a fake with your public key — **v1 cannot tell, and this is §7.3's headline scenario.**
7. Everything temporal: when it was signed, when it was delivered, whether a key leak can be retroactively revoked.

**Key constraints**: after decryption, the private key exists only in memory until opening finishes, then `zeroize`; core dumps are prohibited; the source file is never modified; output goes through a temporary file + atomic rename, deleted on failure.

---

## 3. Algorithms

| Purpose | Algorithm | Parameters and basis |
|---|---|---|
| Public-key encryption | **X25519 + HKDF-SHA256 + AEAD** (hybrid) | RFC 7748; 32 B public key (65 characters as a bech32 string), copyable, no parameters to misconfigure |
| Symmetric encryption | **XChaCha20-Poly1305** | RFC 8439 + 24 B nonce extension; 1–2 GB/s per core in software, no AES-NI dependence |
| Signing (v2) | Ed25519 | RFC 8032; deterministic, no RNG dependence |
| Digest | BLAKE3 | signature digest, AAD |
| Passphrase KDF | Argon2id(256 MiB, t=3, p=4) | RFC 9106; the same parameter set as QZSFS |

QZSFS uses AES-256-GCM for block I/O, a different domain from this sibling; each is fixed and offers no suite selection.

**Conclusion**: a random 32 B file key → `HKDF-SHA256` derives `k_chunk` / `k_meta`; `k_chunk` drives 64 KiB chunked AEAD with nonce = `0^16 ‖ BE64(index)`. Because **every capsule's file_key is a fresh random value**, an index-derived nonce carries no reuse risk — a hard constraint, with an assertion in the implementation and a dedicated test.

---

## 4. Capsule format (byte level)

All integers little-endian. Fixed-length regions come first, with no "scan for a boundary"; parsing is deterministic.

### 4.1 Global layout

```
offset      region         length
0           Header        64 B      plaintext, recognizable (for inspect)
64          Slot          112 B     v1 fixed at 1 recipient
176         Meta          meta_len B (≤1024, AEAD ciphertext)
...         Body          n_chunks × (len_i + 16) B
[tail]      Trailer       4 + 72n B only for type=2; **v1 never writes it, and the reader rejects it on sight**
```

- **v1 is fixed to a single recipient**: `Header.slot_count` must be 1; anything else is rejected with code 6. There is no "multi-slot" branch.
- type=1 (v1's only output), the smallest capsule — empty file, single slot, no meta — is 64 + 112 + 16 = **192 B**.
- A 1 GiB body has a constant chunk overhead of 262 144 B (16384 chunks × 16 B tag), ≈ 0.0244% including the header.

### 4.2 Header (64 B, plaintext)

| Offset | Length | Field | Value |
|---|---|---|---|
| 0 | 8 | magic | `"QZSBOX01"` (exactly 8 B, no NUL) |
| 8 | 1 | format_ver | 1 |
| 9 | 1 | capsule_type | 1 = anonymous envelope (v1's only output); 2 = signed envelope (v1 rejects) |
| 10 | 1 | aead_id | 1 = XChaCha20-Poly1305 |
| 11 | 1 | kdf_id | 1 = HKDF-SHA256 |
| 12 | 4 | chunk_size | 65536 (fixed; any other value rejected, code 6) |
| 16 | 8 | plaintext_len | original byte count (u64) |
| 24 | 2 | slot_count | must be 1; any other value rejected, code 6 (v1 single recipient) |
| 26 | 2 | meta_len | 0–1024 |
| 28 | 36 | reserved | all zero; non-zero is rejected (future extension bits) |

- `slot_count` is fixed at 1: it is a format self-description constant, not a multi-recipient switch; any other value (including 0 and 2–65535) is rejected with code 6.

> Note: **creation time does not go into the plaintext header.** To show a time, use `inspect -k` to decrypt the meta, so that "who sent what to whom and when" does not leak from the file itself.

### 4.3 Slot (112 B)

| Offset | Length | Field |
|---|---|---|
| 0 | 8 | `recipient_tag` = the recipient's `identity_tag` (defined at the end of 7.6) |
| 8 | 32 | `ephemeral_pub` (a fresh X25519 public key generated by the sender each time) |
| 40 | 24 | `wrap_nonce` (random) |
| 64 | 48 | `wrapped_file_key` = AEAD(file_key 32 B) + tag 16 B |

The slot carries the 8 B `recipient_tag` in plaintext, so **the recipient is correlatable** (leak surface: §2.3 unprotected item 4); in exchange, `inspect` can say "this is for you" without touching the private key, and a multi-key machine can give a precise error.

### 4.4 Meta (AEAD ciphertext, plaintext is JSON)

```json
{"name":"quarterly-report.pdf","mtime":1767225600,"mode":420,"note":"","sender_hint":"zhang"}
```

- Key `k_meta`, nonce = `0^24` (this key is used only here, so it is safe), AAD = `header ‖ slots`.
- The original file name exists only here; **no plaintext name appears anywhere on disk**.
- `sender_hint` is an optional self-declared name from the sender — **pure decoration, untrustworthy**; the interface must label it "self-declared". v1 has no signature, so this name has the same strength as writing "Zhang" on a piece of paper.

### 4.5 Body (chunked)

```
record_i = ciphertext_i ‖ tag(16)
len_i    = chunk_size (last chunk: plaintext_len mod chunk_size, or 0 for an empty file)
n_chunks = max(1, ceil(plaintext_len / chunk_size))
nonce_i  = 0^16 ‖ BE64(i)
aad_i    = BLAKE3(header ‖ slots) ‖ BE64(i) ‖ final(1 byte)
```

- The length is **computed** from `plaintext_len`, never scanned, so truncation or appending necessarily mismatches → rejected outright.
- An empty file = one zero-length record + tag; authentication is still complete — not "nothing inside so nothing to check".

### 4.6 Trailer (type=2 only; never produced by v1)

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | `sig_count` n (the v2 writer fixes 1; the reader accepts 1–8) |
| 1 | 3 | reserved (all zero; non-zero rejected) |
| 4 | 72n | n × { `signer_tag`(8) ‖ `sig`(64) } |

- **v1's behavior**: the writer never produces a trailer; the reader seeing `capsule_type=2` **rejects immediately (code 6)**, never "ignore the trailer and keep decrypting". Reasoning in 7.3 scenario 1 — ignoring a signature treats an impersonable file as a verified one, which is worse than having no signing at all.
- Format details (coverage, `sig_set` binding, multisig semantics) are frozen in 7.6 and not implemented in v1.

---

## 5. Encryption flow

### 5.1 Seal (sender, public key only)

```
1. file_key ← CSPRNG(32)                       # unique per capsule, never reused
2. eph_sk, eph_pub ← X25519 key pair (fresh, discarded after use)
3. ss ← X25519(eph_sk, recipient_pub)          # must not be all-zero; all-zero = low-order point attack, reject
4. k_wrap ← HKDF-SHA256(ss, salt=SHA256(recipient_pub‖eph_pub), info="qzsbox:v1:wrap", 32)
5. fill Header (capsule_type=1) → AAD_h = header[0..64] ‖ recipient_tag ‖ eph_pub
   wrapped_file_key ← XChaCha20-Poly1305-Seal(k_wrap, wrap_nonce, AAD_h, file_key)
6. k_chunk ← HKDF(file_key, info="...:chunk"); k_meta ← HKDF(file_key, info="...:meta")
7. write meta_ct (AEAD(k_meta, 0^24, header‖slots, json))
8. stream the plaintext, sealing each chunk with Seal(k_chunk, nonce_i, aad_i) into the body
9. fsync → atomic rename; wipe memory (eph_sk / file_key / k_* all zeroized)
```

### 5.2 Open (recipient, private key only)

```
1. read the header: validate magic/version/algorithm bits; anything unknown → reject (no degradation)
2. if capsule_type ≠ 1 → **reject immediately, code 6** ("this version does not support signed envelopes").
   — never "ignore the signature and keep decrypting".
3. select a slot from the keyring by recipient_tag (no match → "not for you", exit code 4)
4. unlock the private key file (passphrase → Argon2id → decrypt the private key blob)
5. ss ← X25519(recipient_sk, eph_pub); all-zero → reject
6. derive k_wrap the same way → unwrap file_key (failure → exit code 3, without distinguishing "wrong key" from "corrupt file", to avoid becoming an oracle)
7. decrypt meta → original name/time (not written yet, only used to decide the output name and messages)
8. stream the body: Open chunk by chunk, writing chunk i to the temporary file as soon as it verifies; any failure → delete the temporary file, exit code 3
9. verify n_chunks is consistent with plaintext_len (truncation/append is caught here)
10. fsync → atomic rename to the target path; refuse if the target exists (unless an explicit --force, a destructive action)
```

**Opening constitutes no evidence of "who sent this".** After a successful `open`, the tool prints "authentication passed: content complete, not tampered with", and **never** "from Zhang". That must hold in the CLI strings too, not left to "the user will figure it out".

---

## 6. Key management

### 6.1 Directory

```
Windows: %USERPROFILE%\.qzsbox\
Linux:   ~/.qzsbox/ (same on Arch / Ubuntu)
├─ keys/<name>.key        0600, passphrase-encrypted private key (both enc and sign keys)
└─ keys/<name>.key.bak    armor backup produced by export-key, optionally stored elsewhere

(v2 adds: pub/ registry zone, trusted/ verified zone — v1 does not create these two directories)
```

### 6.2 Private key file format

```
 0   8  magic "QZSKEY01"
 8   1  version 1
 9   1  kdf_id 1 (Argon2id)
 10  1  aead_id 1
 11  1  reserved 0
 12  4  m_cost(KiB) 262144
 16  4  t_cost 3
 20  4  p_cost 4
 24  32 salt
 56  24 nonce
 80  ... wrapped_blob
```

`wrapped_blob` plaintext = `ver(1) ‖ enc_sk(32) ‖ enc_pub(32) ‖ sign_sk(32) ‖ sign_pub(32) ‖ created(8) ‖ name_len(1) ‖ name` (at least 138 + n bytes, plus a 16 B tag), AAD = the 0..80 header above (preventing anyone from lowering KDF parameters to cut the cost).

**v1 also generates `sign_sk` / `sign_pub` but does not use them** — reasoning in 7.7 (keep fingerprints stable), not reservation for its own sake. Both private keys live in the same blob under the same passphrase but are cryptographically independent: `enc_sk` only does X25519, `sign_sk` only does Ed25519, and they never derive from each other (reasoning in 7.6).

### 6.3 Outward form of public keys

```
enc   qzsbox1zj20ywmgqypwpa0u88509qh9smlz4asr2plcdh304aw9v7z6ac5qaxwxda   # 65 characters
sign  qzsboxsign19hs66ctkvpzhdwvwx2hgcvfgtnu9vg3rx5g7skrnt8sjvcjl4s9qrd5k4t # 69 characters; unused in v1, reserved for v2
      └─ bech32 (BIP-173) encoding of a 32 B public key: 32 B → 52 data characters + 6 checksum characters; two HRPs distinguish purpose
      └─ the example public keys are generated from `SHA-256("qzsbox example enc key v1")` / `SHA-256("qzsbox example sign key v1")` and are recomputable

fingerprint: 19A4 32B0 40EB 3324
      └─ the 16 hex digits of identity_tag (4-4-4-4 grouping) for out-of-band verification
```

- Case-insensitive, typos caught by the checksum, readable in 4-character groups; the enc string is 65 characters, sign 69. **One identity is always two lines and never just half** (v1 does not use the second line, but it determines the fingerprint, so it must travel together).
- The fingerprint is **8 B (16 hex) rather than 4 B**: 4 B is only 2³², so an attacker could generate 2³² keys offline to hit a "looks the same" fake fingerprint (tens of days on one machine, parallelizable); 8 B is 2⁶⁴, infeasible.
- **Fingerprint verification is v1's only security action**: the first public key exchange must be verified out of band (in person or by reading 16 digits over the phone). This is in the body, not an appendix — reasoning in 7.4.

---

## 7. Origin authentication: no signing in v1, and what that means

> This is the most important section of this version. §0 and the threat model say "v1 does not guarantee who sent it"; here it is broken into concrete scenarios, concrete consequences, concrete countermeasures, and concrete red lines. **Read it once before first use.**
>
> In one sentence: **v1 protects "others cannot see it", not "he is the one speaking".**

### 7.1 v1's real security boundary

| v1 guarantees | v1 absolutely does not guarantee |
|---|---|
| Bystanders in transit/storage, cloud drives, USB sticks, and stolen laptops get no plaintext | Who sent this file |
| If one bit is changed, or it is truncated or spliced, opening fails | That what you received is the same file the other side sent |
| Original file name, path, exact time, and content do not leak | That this is the latest version |
| The sender needs no key, account, or install (beyond the tool itself) | That you can prove afterwards "he really did send it" |
| The public key being public is not a risk by itself | That the public key you hold was not swapped by a man in the middle (unless the fingerprint was verified) |

Readers familiar with QZSFS will notice: the capability boundary is almost the same as "password-protect a zip", with the one addition that **you do not have to transmit the password** — and that is this project's entire value and exactly its entire limitation: **the eliminated "send the password" step is traded for "no shared secret to align on".**

### 7.2 Six concrete attack scenarios

| # | Attack | How it happens | Consequence | Detectable by v1 | v1 mitigation |
|---|---|---|---|---|---|
| 1 | **Impersonated delivery** | Your public key is public. An attacker seals "contract.pdf" with it and sends it to you (WeChat, mail, a group — any way) | You open the attacker's content thinking it came from him; if it is an .exe or a macro document, you are compromised immediately | **No** | Accept only from verified channels; ask out of band "what did you send, how big" |
| 2 | **Man-in-the-middle substitution** | Intercept the original capsule and replace it with one sealed under **your** public key (he does not need to decrypt, only to encrypt) | Content and file name both replaced, completely undetectable | **No** | Verify the `.bin`'s size or SHA-256 out of band (**this needs no signature**) |
| 3 | **Old-file replay** | Resend a three-month-old capsule as new (he has a copy) | Decisions made on stale data: old contract, old quote, old config | **No** | Put version numbers and dates in the file name/content; confirm out of band |
| 4 | **Public key swapped (distribution)** | While you send your public key, a man in the middle replaces it with his own | **"Only I can open it" fails outright** — the other side encrypts to his key and he can read it | **No** | **Verify the 16-digit fingerprint out of band**. The only solution, even in v1 |
| 5 | **Recipient correlation** | The plaintext `recipient_tag` reveals "this one is for whom" | The social graph leaks: who is sending what to whom | **No (design trade-off)** | Use a separate identity for highly sensitive cases; do not receive sensitive items under the same tag long-term |
| 6 | **Retroactive denial** | The other side says "I never sent this" | Cannot be proven | **No** | Unsolvable. Only process evidence (mail body, chat logs, out-of-band confirmation) |

The difference between scenarios 1 and 2 is worth remembering: **1 is "anyone can impersonate him and send to you"; 2 is "you really did receive his file, but it was swapped."** The former is mitigated by "channel + ask out of band"; the latter by "verify the hash out of band". Neither needs a signature, but both need you to **do one extra thing** — v1's entire security cost rests on that one thing.

### 7.3 Three lines that must not be crossed

1. **Never "ignore the signature and decrypt anyway".** v1 seeing `capsule_type=2` must hard-reject (code 6). Once implemented as "the signature does not matter, skip it and decrypt", every forgery before v2 ships passes silently — far more dangerous than not supporting signatures at all.
2. **Never describe a successful `open` as "origin trusted".** The CLI outputs only "authentication passed: content complete, not tampered with". The moment the wording slips, users treat "can open" as "he really sent it".
3. **Never skip fingerprint verification because "he is an acquaintance".** A WeChat contact is not an acquaintance; accounts get stolen and phones get lost. **Acquaintance = fingerprint verified + channel controlled + resendable**; missing any one means it is not an acquaintance.

### 7.4 Fingerprint verification (v1's only security action)

- **Signing governs the sending direction** (did he sign this?); **the fingerprint governs the receiving direction** (is this string really his public key?). v1 has only the latter.
- If the public key is swapped during distribution (scenario 4), the other side encrypts to the attacker's key and the attacker can read it — "only I can open it" never held at all. So `pub inspect` + reading the 16 digits over the phone **must be done**; it is the only operation in v1 that materially improves security.

The concrete procedure (30 seconds):

```
sender:   qzsbox export-pub alice > alice.pub
          qzsbox pub inspect alice.pub        # prints 19A4 32B0 40EB 3324
recipient:(phone) read the fingerprint aloud → compare; use this .pub only if all digits match
```

### 7.5 Red lines: any one of these means stop using v1 and wait for signing (or hand-deliver)

| Red line | Why |
|---|---|
| Involves money, contracts, quotes, or legal effect | The consequences of scenarios 1/2/3 are unbearable, and nothing can be proven |
| The other side's identity was never verified in person or by phone (including "a friend I have chatted with on WeChat for ages") | Accounts get stolen; with unverified identity, "acquaintance" does not hold |
| The channel is not fully controlled (public groups, mail forwarding chains, third-party cloud share links, relayed delivery) | Scenario 2's probability rises sharply |
| You need to prove afterwards "who gave me this and when" | v1 has zero evidential capability |
| Files that will be executed after receipt (.exe/.msi/.bat) or macro documents | Scenario 1's payload; opening it is the compromise |
| One-shot delivery with no second chance (tenders, notarization, key handover) | An error cannot be rolled back |

Conversely, **v1 suits**: transferring files between your own two machines; non-sensitive material between acquaintances whose fingerprints were verified (photos, assets, drafts, logs); anything that can simply be resent if lost; or — sealing a QZSFS image and sending it to someone (the image has its own passphrase layer, double protection).

### 7.6 The v2 signing system (design frozen, not implemented in v1)

It lives here so that "the format is reserved correctly now" and reviewers can judge whether v1's gap can be closed later.

**Summary**: one identity, two keys; sign outside the ciphertext, carrying only an 8 B `signer_tag`; pure Ed25519 over a BLAKE3 digest; all n signatures must be valid.

| Item | Decision | Rationale |
|---|---|---|
| Separate keys | `enc`(X25519) + `sign`(Ed25519), two independent keys | Montgomery and Edwards are isomorphic and convertible, but conversion bias lets "a flaw on the signing side contaminate the decryption side", extremely hard to spot in tests |
| Signing position | **encrypt-then-sign**, signing the outer ciphertext | Sign-then-encrypt makes the recipient learn "the origin is untrustworthy" only after decrypting — wasteful and impossible for whitelist pre-checks |
| Trailer content | Only `signer_tag`(8 B), **no `signer_pub`** | Putting the public key in announces "Zhang sent this to Li" to anyone, leaking the social graph; the public key comes only from the keyring |
| Signing algorithm | Pure Ed25519 over a 32 B BLAKE3 digest, **not Ed25519ph** | Libraries handle ph's `dom2`/context differently and JS reimplementations get stuck; signing a digest lets Ed25519 + BLAKE3 in any language verify it |
| Coverage | `BLAKE3("qzsbox-sig-v1" ‖ header ‖ slots ‖ meta_ct ‖ body ‖ sig_set)` | All header fields included, so "change type=1 to skip verification" is physically blocked |
| `sig_set` in the digest | `sig_set = count ‖ sort(signer_tag…)` | Removing a signer or inserting a fake one invalidates all signatures at once; without this, multisig means "delete the strictest one" |
| Multisig semantics | All n must be valid; **no M-of-N** | Threshold signatures have three traps ("can partial signatures be published", "aggregation order", "is an incomplete set complete"), and an error means "we thought 2 signed, actually 1" |
| Trust anchors | `pub/` (registry) and `trusted/` (verified) zones | `pub verify` requires typing the 16 digits by hand; the program never decides for the human |
| Revocation | Local `pub revoke`, meaning only "refuse from now on" | With no trusted time source, "valid until instant X" cannot be expressed; already-received items cannot be retroactively handled |

`identity_tag = BLAKE3("qzsbox-id-v1" ‖ enc_pub ‖ sign_pub)[0..8]`; both the slot's `recipient_tag` and the trailer's `signer_tag` are this value (one identity, one fingerprint).

**v1 rejects type=2 outright** (7.3 item 1).

### 7.7 Why v1 generates both keys

`identity_tag`'s definition binds both `enc_pub` **and** `sign_pub`. If v1 generated only `enc`, adding signing in v2 would change the tag definition — every verified fingerprint would be void and every acquaintance would have to re-verify, and fingerprint verification depends most on "that one human conversation".

- Cost: one extra 69-character line of text, 64 extra bytes in the private key file.
- The second line is "generated, not enabled" in v1, and `key list` labels it truthfully as `sign: unused (v1)`.

### 7.8 A paragraph for acquaintances (copy-paste ready)

> I encrypted this `.bin` with the public key matching my private key; nobody in transit or on a cloud drive can open it, only I can.
> But it **only proves the content was not damaged, not that I sent it** — anyone holding my public key can send you something that looks the same.
> So: for anything involving money, contracts, or programs that will be run, do not just look at the file — call me first and compare the file size or SHA-256.
> If you want to send me something, use the `alice.pub` I gave you (both lines), and verify the fingerprint `19A4 32B0 40EB 3324` with me on the phone.

---

## 8. Command line shape and the five-minute experiment

```bash
# ── identity (local, one-time) ────────────────────
qzsbox keygen alice                       # generate enc+sign (sign not enabled yet), set a passphrase, print the fingerprint
qzsbox export-pub alice > alice.pub       # two lines of text, send it however you like
qzsbox pub inspect alice.pub              # print the 16-digit fingerprint → verify by phone (v1's only security action)

# ── sender (only needs the tool + alice.pub) ──────
qzsbox seal -r alice.pub -i material.zip -o material.zip.bin

# ── recipient opens ──────────────────────────────
qzsbox inspect material.zip.bin           # no private key needed: type / recipient fingerprint / ciphertext length
qzsbox open -k alice -i material.zip.bin -o material.zip   # without -k it selects by fingerprint automatically

# ── operations ───────────────────────────────────
qzsbox key list                          # every identity locally: name / fingerprint / creation time / sign status
qzsbox export-key alice                  # ASCII armor private key backup (still passphrase-encrypted)
qzsbox inspect --json x.bin              # machine-readable, for scripts
qzsbox self-test                         # run the built-in test vectors to check the local implementation
```

*(`seal --sign`, `pub import/verify/revoke` appear only in v2.)*

**Acceptance experiment (user's view, 5 minutes, across two machines)**

| Step | Where | Action | Expected |
|---|---|---|---|
| 1 | Machine A | `keygen alice` → get `alice.key` + two public key lines + fingerprint | Private key file 0600, fingerprint 16 digits |
| 2 | A→B | Send `alice.pub` over; **verify the `pub inspect` fingerprint by phone** | The 16 digits read out match on both sides |
| 3 | Machine B | `seal -r alice.pub -i anyfile -o result.bin` | One `.bin`, size ≈ original + 0.0244% (about 0.02%) |
| 4 | B→A | Send the `.bin` back (IM/cloud/mail all fine) | — |
| 5 | Machine A | `inspect` shows "recipient = alice"; `open -k alice` restores the file | Hash matches the original |
| 6 | Machine A | Try `open` on a machine without `alice.key` | Exit code 4, "not for you" |
| 7 | Machine A | Flip one byte in the middle of the `.bin`, then `open` | Exit code 3, authentication failed, no output residue |
| 8 | Any | `strings result.bin \| grep <original file name>` | Nothing found |
| 9 | Machine A | Manually change header byte 9 from 1 to 2, then `open` | **Exit code 6, "this version does not support signed envelopes", never decrypts** |
| 10 | Any | `qzsbox seal --help` | **No `--sign` parameter exists** |

Steps 9 and 10 are v1's "negative acceptance": **proving it really does not secretly pretend to support signing**.

---

## 9. Engineering structure

```
qzsbox/
├─ Cargo.toml
├─ crates/
│  ├─ qzsbox-format/    # byte layout, bounds-checked accessors, offset self-checks, golden vectors
│  ├─ qzsbox-crypto/    # X25519 / HKDF / XChaCha20-Poly1305 / Argon2id / zeroize (v1)
│  │                    #   Ed25519 is left to v2, but dependency versions are locked into Cargo.lock now
│  ├─ qzsbox-core/      # seal / open / inspect streaming state machine, keyring, bech32
│  ├─ qzsbox-cli/       # the qzsbox executable (no network, no background, single file)
│  │                    # property tests, tamper matrix, fuzz seeds, golden capsules live under each crate's tests/
│  │                    # (the former qzsbox-tests empty shell was deleted, 2026-12-08)
└─ docs/
   ├─ SPEC.md           # §4/§5 expanded into a formal byte-level spec (§7.6 becomes its own SIGN-V2.md)
   ├─ THREAT-MODEL.md   # §2.3 + all of §7
   └─ VECTORS.md        # deterministic vectors with fixed keys + fixed nonces
```

Reuse: `qzsfs-crypto`'s dependency whitelist (`chacha20poly1305`, `argon2`, `hkdf`, `sha2`, `blake3`, `zeroize`, `subtle`, `rand_chacha`) is inherited as is, plus `x25519-dalek` and `bech32` (v2 adds `ed25519-dalek`). **No cryptographic primitive is implemented in-house** — the same red line as QZSFS 5.5.

---

## 10. Performance targets (NVMe, single thread)

| Metric | Target | Notes |
|---|---|---|
| Seal throughput | ≥ 800 MB/s | Software XChaCha20 does 1–2 GB/s per core; the bottleneck is disk and hashing |
| Open throughput | ≥ 800 MB/s | Same |
| Sealing a 1 GiB file | < 3 s | no signing overhead |
| Resident memory | < 16 MiB (excluding Argon2's 256 MiB) | chunked streaming, does not grow with file size |
| Unlock time | 0.6–1.0 s | Argon2id 256 MiB, same as QZSFS, intentionally slow |

---

## 11. Milestones (assume one person, 4–6 hours a day — estimates, not commitments)

| Phase | Scope | Deliverable | Acceptance | Duration |
|---|---|---|---|---|
| **M0 spec freeze** | §4/§5 expanded into SPEC, threat model (including all of §7), vector definitions, error code table | `docs/SPEC.md` | Struct size/offset self-checks pass; every format rule has a test; no "unknown means lenient" branch; the type=2 rejection path has a dedicated case | 1 day |
| **M1 crypto layer** | X25519, HKDF, XChaCha20, Argon2id, zeroize | `qzsbox-crypto` | RFC 7748 / 8439 / 9106 vectors all pass | 2 days |
| **M2 seal and open** | Format read/write, streaming state machine, CLI `seal/open/inspect` | A runnable CLI | 1 GiB round trip hash-identical; 1000 tampering sites 100% detected; empty and 1-byte files work | 3 days |
| **M3 identity and keys** | `keygen` (both keys), `export-pub`, `pub inspect`, `export-key`, multi-key slot selection | Complete CLI | 5 keys locally, the right one picked automatically; fingerprints identical on both ends; type=2 always code 6 | 2 days |
| **M4 robustness** | fuzz, truncation/append/header swap/cross-capsule splicing/Ctrl-C/ENOSPC/read-only source | Negative test set | No half-product left on any path; stable error codes; resumable after a crash | 2 days |
| **v2 (separately scheduled)** | Signing: `seal --sign`, two-zone keyring, `pub verify/revoke`, multisig | — | See 7.6 | +3 days |

Total ≈ 10 days to a complete v1. **Steps 1–8 of the §8 experiment can be completed at the end of M2 (about day 6)**, and steps 9–10's negative acceptance after M3. You can accept in stages.

---

## 12. Test and acceptance checklist

**Cryptographic correctness**
- [ ] RFC 7748 (X25519), RFC 8439 (ChaCha20-Poly1305), RFC 9106 (Argon2id) vectors all in CI
- [ ] Low-order point (all-zero shared secret) input → rejected, never silently continues
- [ ] Reusing the same file_key → assertion fires (a unit test reuses it on purpose and must panic)
- [ ] `self-test` passes with no network and no temporary directory

**Tampering and malformed input**
- [ ] 1000 random single-byte flips → 100% detected, not one "looks successful"
- [ ] Truncation to any position (including mid-last-chunk) → all rejected
- [ ] Appending garbage at the tail → rejected (length mismatch)
- [ ] Header swap (capsule A's header with capsule B's body) → rejected
- [ ] Replacing a slot with someone else's → rejected (AAD binds header + eph_pub)
- [ ] Unknown format_ver / aead_id / non-zero reserved → rejected, with uniform messages
- [ ] fuzz: random byte streams into `inspect` / `open` — no panic, no OOM, no out-of-bounds

**"No signing" must be enforced (v1's core negative test)**
- [ ] A hand-built type=2 capsule (with a valid trailer) → `open` returns 6, **must not decrypt and then ignore the signature**
- [ ] Changing the type byte to 2 without a trailer → rejected, not "quietly treated as type=1"
- [ ] `seal --sign`, `open --verify` and similar parameters do not exist in v1 (`--help` compared in full against the baseline)
- [ ] The success message of `open` contains no "from/sender/verified identity" (message snapshot test)

**Semantics**
- [ ] Empty file, 1 byte, exactly 64 KiB, 64 KiB+1 → round-trip identical
- [ ] A 4 GiB file (= 2³² B) → round-trip identical (verifies 64-bit length handling)
- [ ] File names with CJK/emoji/255 bytes → round-trip identical; illegal Windows characters produce a clear message and replacement policy when landing on disk
- [ ] Target file exists → refused, not overwritten
- [ ] 100 wrong passphrases → all fail with the same exit code and message (no "you are close" leak)
- [ ] Ctrl-C mid-`open` → no `.part` residue, the original capsule unmodified
- [ ] Read-only source / source in use / target disk full → clear error code, no half-product

**Cross-platform consistency (same standard as QZSFS)**
- [ ] The same capsule: sealed on Windows → opened on Linux (Arch/Ubuntu), and the reverse; plaintext SHA-256 and metadata byte-identical
- [ ] The same VECTORS set (fixed keys, fixed nonces) produces **byte-identical** capsules on both ends
- [ ] The 4096-byte path limit and the 255-UTF-16-unit name limit are consistent on both ends
- [ ] Binary I/O depends on no platform feature (no text mode, no newline conversion)

**Usability**
- [ ] `strings` / hex dumps reveal no original file name or business information beyond size
- [ ] Keyless `inspect` output is insufficient to infer content (only type/fingerprint/length)
- [ ] `--help` contains no "compatibility/degradation/lenient/skip verification" switch of any kind
- [ ] The paragraph in §7.8 appears in `keygen`'s closing output (not only in the docs)

---

## 13. Risk register

| Risk | Impact | Mitigation |
|---|---|---|
| **v1 has no origin authentication → impersonated delivery / man-in-the-middle substitution / old-file replay are all unsolvable** | **Extremely high** | The version's biggest known gap, not papered over with engineering: §7.2/7.3/7.5 make it a usage precondition and red lines; `keygen` prints the §7.8 paragraph directly; `open` messages must not imply origin |
| Users treat "it opens" as "he really sent it" | **Extremely high** | CLI message snapshot tests (§12); `inspect` always prints "anonymous delivery: origin unverifiable" for type=1; §0 item 2 up front |
| The public key is swapped during distribution → "only I can open it" fails | **Extremely high** | `pub inspect` + phone fingerprint check is v1's only solution; `keygen`/`export-pub` output both carry fingerprint guidance; §7.4 stands alone |
| "Acquaintance" gets relaxed to "WeChat contact" | High | §0 item 4 and 7.3 item 3 state the three preconditions; no "skip verification" convenience switch is provided |
| Private key lost → historical capsules permanently unopenable | **Extremely high** | `keygen` forces a backup reminder at the end; `export-key` produces armor; the docs recommend two offsite copies; **no recovery path is offered** (a feature, not a defect) |
| Private key leaked → all history openable (no forward secrecy) | High | The threat model says so; v2 could add "one-time/short-lived public keys" or a two-level hierarchy, but that significantly complicates things and is out of phase one |
| Users upgrade to v2 early and try to open new capsules with the old version | Medium | v1 hard-rejects type=2 (code 6) with clear "please upgrade to v2" guidance, no silent compatibility |
| Fingerprint verification is skipped, so every later judgment rests on a wrong public key | High | See the row above; also `export-pub` always ends with "please verify the fingerprint by phone", which cannot be turned off |
| Chunk nonce reuse (the same file_key used twice) | **Extremely high (once it happens, all plaintext is exposed)** | file_key is randomly generated per capsule + debug assertions + a dedicated test; file_key is forbidden from appearing in any reusable structure |
| A streaming state machine bug causes silent truncation/lost chunks | High | plaintext_len and n_chunks are cross-checked both ways; tamper matrix tests; fuzz |
| Senders do not want to install a tool | Medium | Provide a single-file static binary (no runtime dependencies) |
| Windows binary pipes broken by newline/encoding | Medium | Force `-o` to write files; no `-o -` stdout mode; the docs explain why |
| Argon2id 256 MiB fails on low-spec machines | Medium | Parameters unchanged (lowering them disarms the defense); the error points to "another machine/another environment" |
| Confusion with QZSFS images (both are `.bin`) | Low | Different magic; `inspect` sniffing `QZSFSBIN` says "this is a QZSFS image, please use qzsfs" |
| A self-built format with no external audit | Medium | Public SPEC + vectors; only audited crates; `cargo deny`/`cargo audit` in CI |
| Supply chain (crate poisoning/yanking) | Medium | Lock `Cargo.lock`, pin versions, `cargo deny` checks provenance and licenses |

---

## 14. Relationship to QZSFS

| | QZSFS | QZSBOX |
|---|---|---|
| What it is | A mountable encrypted volume (long-term storage) | A one-shot envelope (transfer between people) |
| Carrier | A `.bin` image, mounted as Z: or /mnt | A `.bin` capsule, used once and discarded |
| Keys | Passphrase-derived KEK wrapping a DEK, multiple key slots | One identity with two long-term keys (enc + sign), public key handed out |
| Across people | Not involved (single-user volume) | The core scenario |
| Origin authentication | Not needed (you talk to yourself) | **Not in v1, added in v2** |
| Shared | RustCrypto dependency whitelist, single-profile discipline, CLI taste, `zeroize`/mlock constraints | Same |

**Combined use** (the project's real shape): a QZSFS image is already encrypted, but sending it to someone still means "whoever gets it can try to crack it". Wrapping it in a QZSBOX capsule for the recipient's public key turns it into "only he can obtain that encrypted image, and he still needs the passphrase to mount it" — two independent layers, and failure of either alone is not fatal. Note: **this still does not solve "who sent it"**; substitution attacks remain (§7.2 scenario 2), except the attacker receives "an image he cannot open", downgrading the harm from "content leak" to "poisoning".

---

## 15. Two points for you to confirm (they do not block M0/M1)

1. **Must private keys be passphrase-protected?** I recommend **yes**, and no empty passphrases (leaving the only root of trust bare on disk equals having no envelope). If what you want is a "plug and run" lab experience, say so explicitly; I will change it to "allowed but warn every time", which goes onto the risk table.
2. **Default output naming**: when `seal -o` is omitted, use `<name>.bin` (e.g. `report.pdf` → `report.pdf.bin`), or `<name>.qsb` to distinguish QZSFS images? I lean to the former (matching your "send a .bin"), relying on magic to tell types apart.

---

## Appendix: error codes

| Code | Meaning | Scenario |
|---|---|---|
| 0 | Success | |
| 1 | Usage error | missing arguments, mutually exclusive arguments |
| 2 | I/O error | source missing, disk full, permissions |
| 3 | Authentication failed | ciphertext tampered, truncated, wrong file_key |
| 4 | Key mismatch | the capsule is not for any private key on this machine |
| 5 | Private key unlock failed | wrong passphrase, Argon2 parameters altered |
| 6 | Format unsupported | unknown magic/version/algorithm bits, non-zero reserved, slot_count ≠ 1; **and v1 encountering `capsule_type=2`** |
| 7 | State conflict | target exists (without --force), a leftover `.part` |

**Division of labor between 3, 4, and 6**: 4 = "not for you" (try another key); 3 = "the data itself is wrong" (resend); 6 = "this file uses a capability this version does not have" (upgrade or use another tool). The three must have distinct messages because user actions differ completely; but **within 3 the message must be uniform** (wrong key and corrupt ciphertext say the same thing), otherwise it becomes a padding oracle.
