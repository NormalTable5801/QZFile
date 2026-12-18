# QZFile Threat Model (v0.1)

> Scope: merge the threat models scattered across documents into **one ledger** — the boundary ledger in Outline §3, QZSFS §2.3 / §5.3 / §5.4, QZSBOX §2.3 / §7, UI §1.1 / §6.1.
> This document does three things only: align "protects against / does not protect against / what remains" item by item; map every protection to "which layer guarantees it, which acceptance covers it"; and put v1's gaps in the body (rule 1.2).
> **No new conclusions are introduced.** Where it conflicts with a source, the source document wins and a defect is recorded in §8 — this document never quietly overrules.
> Versions relied on: Outline v0.6 / QZSFS v0.9 / AGENT-MODE / QZSBOX v0.6 / UI v1.7 / SPEC v0.1.

---

## 0. One page

1. What is protected against are the losses of control "after data leaves your control": copied at rest (QZSFS locked), seen in transit (QZSBOX), delegated to an AI agent (QZSFS agent mode), implementation itself suspected (vectors and self-checks).
2. What is not protected is everything "inside control": an unlocked runtime, administrators/root, stolen private keys, side channels, cross-machine rollback, **content the agent was allowed to read leaving through the MCP client or model provider**, and **the one step the user skips — verifying the fingerprint**.
3. "What remains" is listed in full in §3; no unlisted leakage is accepted — if it cannot be listed, the design is unfinished.

**We guarantee "others cannot see it", not "he really said it"** (QZSBOX §7).

---

## 1. Attacker model (the common premise of this document)

| Attacker | Capabilities | In scope |
|---|---|---|
| **Offline holder** (has the `.bin`) | Read any byte, modify any byte, roll back to an old copy, replace the whole file | ✅ Reading and tampering prevented; ⚠️ rollback only best-effort locally |
| **Observer on the channel** (IM / email / cloud storage / USB stick) | Read, modify, truncate, splice, drop, replay | ✅ Read and modify prevented; ❌ replacement, replay, origin not protected (QZSBOX §7) |
| **Man in the middle on the channel** (including public-key distribution) | Re-seal a fake with **the recipient's public key**; swap his own public key to the recipient | ❌ Not protected by design; only out-of-band fingerprint and hash checks |
| **Other local processes (volume locked)** | Read the image file, watch the process list | ✅ No plaintext readable |
| **Other local processes (volume unlocked)** | Read the mount process's memory, keylog, inject | ❌ Not protected |
| **Local administrator / root / kernel-level malware** | Everything | ❌ Not protected |
| **Physical access to an unlocked machine** | Cold boot, DMA, disk removal, shoulder surfing | ❌ Not protected (page file see the constraint in §2.1) |
| **MCP / Agent client (Agent mode)** | Call the four MCP tools, try traversal, symlinks, unopened paths, or over-quota reads/writes | ✅ Path policy, quota, TTL, and audit chain enforced by the broker (`docs/AGENT-MODE.md`); ❌ does not stop the client from keeping or forwarding what it was allowed to read |
| **Implementation supply chain** | Poison dependencies, swap the toolchain, modify CI | ⚠️ Partial: allowlist + vectors + `deny`/`audit` (dependency inventory §3, QZSFS §5.5); does not protect against the upstream author |

**How to read this**: the table decides "whether something may be written as a guarantee". Anything on a ❌ row must never appear with the words "safe" or "protected" in user-facing text (ERRORS §4).

---

## 2. Ledgers

The template has four fixed columns: **protects against / does not protect against / what remains / key constraints** — the three columns "protection goals / non-protection / key constraints" from Outline §2.3, plus "what remains" from the boundary ledger in §3. The shape must not change.

### 2.1 QZSFS (storage)

| Column | Content |
|---|---|
| **Protects** | Image copied away, synced to cloud storage, laptop lost, disk read offline |
| **Does not protect** | ① Runtime attacks while unlocked and mounted (memory scraping, keylogging, malicious processes); ② administrators / root; ③ side channels (power, cache timing); ④ whole-image rollback (best-effort locally only; changing machines or deleting the local record defeats it); ⑤ size / access-pattern inference at traffic-analysis level |
| **Remains** | Nominal capacity, actual physical footprint, format version, number of used key slots and each slot's KDF parameters, used-space ratio, used inode count, directory count and approximate entry counts, file-name lengths and same-name relations within a directory (§3) |
| **Key constraints** | Keys exist in memory only after unlock, with `zeroize` and core dumps disabled; page-file leakage is on the risk list (Windows optionally `SeLockMemoryPrivilege`, Linux `mlock`); no cryptographic primitive implemented in-house |

### 2.2 QZSBOX (transfer)

| Column | Content |
|---|---|
| **Protects** | ① A capsule read on IM / email / cloud storage / a USB stick / someone else's computer yields no plaintext; ② no original file name, directory structure, creation time, or exact size; ③ a single flipped bit → open fails with "authentication failed", **never emitting half or garbage data**; ④ truncation, splicing, header swap, cross-capsule reuse → failure; ⑤ the sender needs no long-term key and no shared secret with you |
| **Does not protect** | ① The recipient's private key stolen / coerced / copied → everything is lost; ② the recipient's machine already compromised; ③ **who sent it, and whether it is the latest version** — v1 ignores both; ④ metadata: capsule size, block count, host mtime, delivery time, channel traces, plaintext recipient fingerprint; ⑤ traffic analysis and side channels, implementation flaws; ⑥ rollback / replacement (an attacker can re-seal with your public key); ⑦ anything temporal (when it was issued, whether it can be traced and revoked after a leak) |
| **Remains** | 8 B recipient fingerprint, approximate size and block count |
| **Key constraints** | The private key exists in memory only until opening finishes, with `zeroize`; core dumps disabled; the source file is never modified; output goes through a temporary file plus atomic rename, deleted on failure |

### 2.3 Vectors and self-checks (proof)

| Column | Content |
|---|---|
| **Protects** | Implementation drift, poisoned dependencies, implementation/specification mismatch |
| **Does not protect** | **A wrong specification** — vectors prove the implementation matches the spec, not that the spec is correct |
| **Remains** | Nothing |
| **Key constraints** | All vectors in CI, and each side must generate and compare its own; goldens record their input parameters and must never be just a pile of bytes (`qzsfs-format/tests/data/*.hex` is the first instance) |

### 2.4 GUI and control surface (a client outside the boundary)

The UI is not part of the security boundary — the boundary is `qzsfs-core` plus the active access-state process: `qzsfs mount` in human mode or the `qzsfs-agent` broker in agent mode. The UI is merely a client outside it (UI §1.1). So this column records not "how secure the GUI is" but "the GUI must not widen the boundary".

| Column | Content |
|---|---|
| **Protects** | I1 the GUI never holds the DEK / KEK and never touches passphrase bytes; I2 the passphrase never touches disk, argv/env, sockets, or the clipboard; I3 key material never enters "a process you cannot schedule" (a WebView renderer, the IME, a crash reporter); I4 the UI takes part in no security decision; I5 destructive actions cannot be completed in a single click; I6 the code we write contains no auto-updater and no network stack |
| **Does not protect** | System-level dumps cannot be fully prevented (H3 only sets `PR_SET_DUMPABLE=0` / disables WER and LocalDumps); Windows uses `WDA_EXCLUDEFROMCAPTURE` to exclude the passphrase window from screenshots/screen recording (H2, 2026-12-07); Linux has no equivalent, so screenshots/recording are not protected; the GUI dependency tree itself (GPU drivers, font stack, OS services, third-party libraries inside our process) |
| **Remains** | Nothing ("zero passphrase hits in a GUI process dump" is a UI §8 acceptance item, not a promise here) |
| **Key constraints** | The passphrase passes only through the two short-lived processes `qzsfs-unlock` and mount (H4); the passphrase field bypasses the IME, accepts only visible ASCII, and zeroizes its buffer on drop (H1); the GUI can be compiled out with `--features gui` |

### 2.5 QZSFS agent mode (MCP broker)

Agent mode is one of the two peer access states of QZSFS. The broker enforces path
policy on top of the vault; its guarantees and limits are in
[AGENT-MODE.md](AGENT-MODE.md).

| Column | Content |
|---|---|
| **Protects** | Unopened paths are hidden from `vault_list` and denied to `stat`/`read`/`write`; read-only paths cannot be written; write-only directories cannot be listed/read and overwrite requires an explicit switch; `..` traversal and symlinks are refused; per-call/session quotas and TTL bound access; human mounts and agent sessions are mutually exclusive per image; every tool call is appended to an HMAC-chained audit log with a tail anchor; policy and audit files are sealed/MACed with DEK-derived subkeys |
| **Does not protect** | Compromised host/admin/root or memory scraping while the broker is unlocked; an agent forwarding allowed content to a model provider; what the agent does outside the vault; access-pattern leakage from host file metadata; rollback of host-side files (the audit anchor detects truncation/tamper, not replacing both log and anchor from an older snapshot) |
| **Remains** | Existence and sizes of `<uuid>.policy`, `<uuid>.audit.jsonl`, `<uuid>.audit.anchor`, session registry/socket files, and the image's coarse access pattern |
| **Key constraints** | Keys exist only in the broker process and are dropped/wiped on stop or TTL expiry; the GUI never derives keys or handles passphrase bytes; MCP bridge has no network stack and only connects to a local broker endpoint |

---

## 3. "What remains" master table (what can leak)

This column is **what may be said publicly**: apart from the items below, neither the image nor the capsule leaks anything else. Merged from Outline §2.2 and QZSFS §5.3.

| Object | Leaks | Why acceptable |
|---|---|---|
| The image file itself | Nominal capacity, actual physical footprint (sparse) | Determined by host allocation granularity; no image format can hide it |
| Superblock plaintext header | Format version, number of used key slots, each slot's KDF parameters | Aids identification and lets `info` report capacity without a passphrase (D3) |
| Block bitmap | Used-space ratio | Unavoidable |
| Inode table | Number of used inodes | Same order as "used-space ratio" |
| Directory blocks | Directory count, approximate entry counts | Leaks per block, not per entry |
| File names | Length (padded to a multiple of 16 B), whether two names in one directory are equal | SIV preserves length, not "indistinguishability of equal names" |
| Journal | Nothing | Records are ciphertext blocks |
| Lease block | Nothing (fixed position) | Leaks no extra host information |
| Capsule | 8 B recipient fingerprint, approximate size and block count | The fingerprint is the only thing v1 can verify out of band |
| Platform difference: screenshot protection | Windows protects only the passphrase window (`WDA_EXCLUDEFROMCAPTURE`); other windows are captured normally; Linux protects nothing (H2 holds on Windows only) | User space cannot obtain system-level capture protection; the Windows covering is a convenience, not a promise |
| Platform difference: process memory dump | Linux always `PR_SET_DUMPABLE=0` (`deny_dump()` reports `Applied`); Windows can only tighten the process object DACL (reports `Mitigated`), and a same-user administrator / `SeDebugPrivilege` can still dump | Each platform reports its own state; Windows' `Mitigated` is never passed off as `Applied` (F2/F5) |
| Platform difference: file names | UTF-8 only: on Linux non-UTF-8 names get `EINVAL` at the FUSE adapter, while on Windows names come from UTF-16 and are legal Unicode by construction | The name domain is identical on both ends at the cost of being narrower than ext4 on Linux; deliberate, never widened |

---

## 4. Threat → countermeasure → enforcement point → acceptance

"Enforcement point" says which layer guarantees it; "status" says how far things have come — **a settled design is not written code**. The status column was rechecked against code and tests on 2026-12-08 (several rows had been stuck on the old "phase 3/4" wording).

| # | Threat | Countermeasure | Enforcement point | Status |
|---|---|---|---|---|
| T1 | Single-block tampering | AEAD tag; AAD binds `block_id ‖ class` (**`epoch` removed from AAD**, rationale in `crates/qzsfs-crypto/src/block.rs:13`) | `qzsfs-crypto` / SPEC §5 | ✅ Implemented; `qzsfs-core/tests/tamper.rs::tamper_matrix` covers data/metadata/directory/inode/superblock/journal |
| T2 | Whole-directory / whole-block replacement | Block AAD binds `block_id ‖ class`; directory entries bind `parent_inode ‖ dir_generation` (`dir.rs::dir_aad`) | SPEC §5 / §7 | ✅ Implemented, plus the directory-block case in `tamper_matrix` |
| T3 | Capacity quietly shrunk | `total_blocks` in the plaintext header; `validate()` blocks at the format layer, AAD at the cryptographic layer | `qzsfs-format` + SPEC §3 | ✅ Both the header and AAD sides done; `tamper_matrix` has a superblock `total_blocks` case |
| T4 | Unknown version / undefined feature / non-zero reserved bits | Always rejected — no guessing, no lenient reading | `qzsfs-format::validate` | ✅ Implemented + unit tests |
| T5 | File-name and directory-structure leakage | AES-256-SIV + whole-directory-block AEAD | SPEC §7 | ✅ Implemented; `qzsfs-core/tests/no_plaintext.rs` scans the whole image (no occurrence of names/content/label) |
| T6 | Both superblocks on one page destroyed by one power loss | D1 option b: A/B occupy blocks 0 / 1, different pages | SPEC §3 | ✅ Format settled; `tamper.rs::single_superblock_tamper_falls_back` verifies A broken → B |
| T7 | Whole-image rollback to an old version | Host record file + `last_mounted_at` / `mount_count` monotonicity (`epoch` not in AAD) | SPEC §10 | ⬜ Format fields settled; `mount_count` / `last_mounted_at` are only written as 0 with no comparison logic, and the host record file is unimplemented |
| T8 | Capsule flip / truncation / splicing / header swap | XChaCha20-Poly1305; header and last-chunk `final` bit in AAD; length rejected before cryptography | QZSBOX SPEC | ✅ Implemented; `qzsbox-core/src/capsule.rs::body_bit_flip_fails_auth` + `tests/fuzz_smoke.rs` |
| T9 | Forged "signed" capsule | `capsule_type=2` hard rejection (exit code 6), **never decrypt-and-ignore** | ERRORS §1 | ✅ Implemented; `qzsbox-cli/tests/cli.rs::inspect_rejects_signed_capsule_type` (exit code 6) |
| T10 | Cross-machine double write corrupting structures | Single-writer exclusivity + 5 s heartbeat lease | SPEC §10 / QZSFS §7.4.5 | ⬜ The layout reserves a lease block (`BlockClass::Lease`); holder / heartbeat / takeover unimplemented; `qzsfs lease` explicitly reports "not implemented" and refuses |
| T11 | Passphrase residue on disk / swap / dump | `zeroize`, core dumps disabled, `mlock` / `SeLockMemoryPrivilege` | Every key-holding process | ◑ `zeroize` and dump suppression done (`qzsfs-device::deny_dump`, Linux `Applied` / Windows `Mitigated`); `mlock` / `SeLockMemoryPrivilege` page locking unimplemented |
| T12 | Passphrase entering GUI / IME / WebView | H4 separate `qzsfs-unlock` + H1 direct input + I3 dependency-tree review | UI §3.4 / §6.1 | ✅ `qzsfs-unlock` holds the passphrase in its own process; the GUI only receives the verdict over a pipe (`qzsfs-gui/src/handshake.rs`, `state.rs:89`) |
| T13 | Impersonation, replacement, replay, public key swapped | **No technical countermeasure**; only out-of-band fingerprint / hash checks (the only thing a human can do) | QZSBOX §7 (see §7 here) | Design and wording done (phase 3); v1 still does not sign, and the capability boundary is unchanged |
| T14 | Private key theft | **Not protected.** There is no second path | — | Stating it in the documents suffices |
| T15 | Unruly concurrent writes behaving differently on the two ends | No adapter code written; `info` and documents mark the single non-equivalence | QZSFS §7.4.4 | Pending M5 measurement of whether a switch exists |
| T16 | Agent escapes its open paths or hides what it read | Per-path policy, path normalization, symlink refusal, quotas, TTL, per-image lock, HMAC audit chain + anchor | `qzsfs-agent` (`docs/AGENT-MODE.md`) | ✅ Implemented; `qzsfs-agent/tests/{agent,mcp}.rs` cover the policy matrix, traversal/symlink/overwrite/quota/TTL/lock, audit tamper/truncation, and MCP read/write/deny |

The value of the T13 / T14 rows: **they are proof of what we do not do**. Any day someone proposes "let's add a signature" or "let's add an allowlist", they should come back and read these two rows.

---

## 5. Key constraints (five that can veto anything)

1. **No cryptographic primitive implemented in-house**; constant-time comparison through `subtle` (Outline rule 1, QZSFS §5.5).
2. **Unknown means rejected**: version, feature bits, reserved bits, `capsule_type=2` — all rejected, with no "lenient read" branch.
3. **Wording must never loosen**: a successful `open` says only "content intact, untampered", never "from someone"; being openable ≠ a trustworthy origin (ERRORS §4).
4. **Keys never enter an uncontrollable process**: GUI, IME, WebView renderer, crash reporter — none of them (UI I1–I3).
5. **Destructive actions get no single-click path**: `destroy` and `lease break` must print evidence and require typing a confirmation string.

---

## 6. Known gaps in v1 (written here, not in an appendix)

1. **QZSBOX has no signatures**: impersonation, channel replacement, replay of old files, swapped public keys, and later repudiation — all five scenarios are unprotected (§7).
2. **QZSFS rollback resistance is local only**: deleting `%LOCALAPPDATA%\qzsfs\<uuid>.json` or changing machines bypasses it; no cross-machine or hardware-level guarantee is offered.
3. **No side-channel protection**: power, cache timing, and access patterns are all unprotected.
4. **Screenshot and dump protection is not equivalent across the two ends**: on Windows screenshot protection covers only the passphrase window (`WDA_EXCLUDEFROMCAPTURE`); Linux has none at all. For process dumps, Linux is hard-off (`PR_SET_DUMPABLE=0`, `qzsfs-device` reports `Applied`) while Windows only tightens the process object DACL (reports `Mitigated`; a same-user administrator can still dump). **The two states are reported separately and must never be merged into "hardened"** (UI H2 / H3, the `[hardening]` section of `qzsfs doctor`).
5. **The byte lock is the only non-equivalence**: the Windows kernel rejects unruly concurrent writes while Linux allows them (QZSFS §7.4.4).
6. **Agent mode boundary and manual checks**: the automated suite covers the policy matrix, path normalization, symlink refusal, quotas, TTL, per-image lock, audit tamper/truncation, and the MCP bridge, but interactive MCP client connectivity and the GUI desktop walkthrough remain manual acceptance items (AGENT-MODE §8). Content the agent is allowed to read can leave through the MCP client; the audit log records broker calls only, not activity outside the vault, and host-side policy/audit files can be rolled back if both log and anchor are replaced from an older snapshot.

---

> The following §7 is the full text of `QZSBOX-DESIGN.md` §7 — QZSBOX §11's M0 requirement is "the threat model contains all of section 7". The two must be word-for-word identical; any divergence is a document defect, fixed in place, never two competing stories.

## 7. Origin authentication: v1 does not sign, and what that means

> This is the most important section of this version. Section 0 and the threat model say "v1 does not guarantee who sent it"; here it is broken down into concrete scenarios, concrete consequences, concrete countermeasures, and concrete hard limits. **Reading it end to end before first use is recommended.**
>
> One sentence: **v1 protects "others cannot see it", not "he really said it".**

### 7.1 The real security boundary of v1

| What v1 guarantees | What v1 absolutely cannot guarantee |
|---|---|
| Observers on the channel, cloud storage, USB sticks, stolen laptops get no plaintext | Who sent this file |
| One bit changed, truncation, splicing → open fails | That what you received is the same file the other side sent |
| Original file name, path, exact time, and content do not leak | That this is the latest version |
| The sender needs no key, account, or install (beyond the tool itself) | That it can later be proven "he really sent it" |
| The public key being public is not itself a risk | That the public key in your hands was not swapped by a man in the middle (unless you verified the fingerprint) |

Readers familiar with QZSFS will notice: this is almost exactly the capability boundary of "password-protecting a zip", except for one addition — **no need to transmit the password** — and that is the project's entire value and exactly its entire limitation: **what is saved (transmitting a password) is bought at the price of "no shared secret to align on".**

### 7.2 Six concrete attack scenarios

| # | Attack | How it happens | Consequence | Detectable by v1? | v1 mitigation |
|---|---|---|---|---|---|
| 1 | **Impersonated delivery** | Your public key is public. An attacker seals a "contract.pdf" with it and sends it to you (WeChat, email, a group chat — anywhere) | You open the attacker's content believing it came from him; if it is an .exe or a macro document, you are compromised immediately | **No** | Only accept from verified channels; after receiving, ask out of band "what did you send, how big" |
| 2 | Man-in-the-middle replacement on the channel | Intercept the original capsule and replace it with another sealed under your public key (he needs no ability to decrypt, only to encrypt) | Both content and file name are swapped and you cannot tell | No | Verify the `.bin` size or SHA-256 out of band (this needs no signature at all) |
| 3 | **Old file replayed** | Resend a capsule from three months ago as if new (he has a copy) | Decisions made on stale data: old contracts, old quotes, old configurations | **No** | Put version numbers and dates in the name/content; confirm out of band |
| 4 | Public key swapped (distribution) | While you send your public key, a man in the middle swaps in his own | "Only I can open it" collapses — the other side encrypts to his key and he can read it too | No | Verifying the 16-digit fingerprint out of band is mandatory. The only solution, v1 included |
| 5 | **Recipient correlation** | The plaintext `recipient_tag` exposes "this is for whom" | The social graph leaks: who sends what to whom | **No (design trade-off)** | Use a separate identity for highly sensitive contexts; do not receive sensitive material under one tag long-term |
| 6 | **Later repudiation** | The other side says "I never sent this" | Nothing can be proven | **No** | Unsolvable. Only process traces help (email bodies, chat logs, out-of-band confirmation) |

The difference between scenarios 1 and 2 is worth remembering: **1 is "anyone can impersonate him and send to you"; 2 is "you did receive his material, but it was swapped".** The former is mitigated by "channel + one out-of-band question", the latter by "out-of-band hash verification". Neither needs a signature, but both require **one extra manual step** — v1's entire security cost is concentrated in that one step.

### 7.3 Three lines never to cross

1. **Never "ignore the signature and decrypt anyway".** On reading `capsule_type=2`, v1 must hard-reject (code 6). Implement it as "signatures do not matter, skip and decrypt" and every forgery before v2 ships passes silently — far more dangerous than not supporting signatures at all.
2. **Never describe a successful `open` as "trustworthy origin".** The CLI outputs only "Authentication passed: content intact, untampered". Once the wording loosens, users will treat "it opens" as "he sent it".
3. **Never skip fingerprint verification because "he is an acquaintance".** A WeChat friend is not an acquaintance; accounts get stolen and phones get lost. **Acquaintance = fingerprint verified + channel controlled + can resend**; missing any one disqualifies.

### 7.4 Fingerprint verification (v1's only security action)

- **Signatures govern the sending direction** (did he sign this); **fingerprints govern the receiving direction** (is this string of public key really his). v1 has only the latter.
- If the public key is swapped during distribution (scenario 4), the other side will encrypt to the attacker's key and the attacker can read it too — "only I can open it" was never true. So `pub inspect` plus reading the 16-digit fingerprint over the phone **must be done**; it is the only operation in v1 that materially improves security.

The concrete verification (30 seconds):

```
sender:   qzsbox export-pub alice > alice.pub
          qzsbox pub inspect alice.pub        # prints 19A4 32B0 40EB 3324
receiver: (by phone) read the fingerprint aloud → compare; use the .pub only if every digit matches
```

### 7.5 Hard limits: if any applies, stop using v1 and wait for signatures (or deliver by hand)

| hard limit | Why |
|---|---|
| Money, contracts, quotes, legal effect | The consequences of scenarios 1/2/3 are unbearable and unprovable |
| The other side's identity was never verified in person or by phone (including "a friend I've chatted with on WeChat for ages") | Accounts get stolen; without identity verification, "acquaintance" does not hold |
| The channel is not fully controlled (public groups, email forwarding chains, third-party share links, relayed delivery) | Scenario 2 becomes significantly more likely |
| You need to prove later "who gave me this and when" | v1 has zero evidential capability |
| Files that will be executed after receipt (.exe/.msi/.bat) or macro documents | The payload of scenario 1; opening is compromise |
| One-shot deliveries with no second chance (bids, notarization, key handover) | Errors cannot be rolled back |

Conversely, **v1 is suitable for**: transferring files between your own two machines; non-sensitive material between acquaintances whose fingerprints are verified (photos, assets, drafts, logs); cases where losing the content just means resending; or — sealing a QZSFS image and sending it over (the image has its own passphrase layer, giving two layers of protection).

### 7.6 The v2 signature system (design frozen, not implemented in v1)

It is here so that "the format reserves the right bits now" and so reviewers can judge whether v1's gaps can be closed later.

**Summary**: one identity, two keys; signing sits outside the ciphertext and carries only an 8 B `signer_tag`; pure Ed25519 over a BLAKE3 digest; all n signatures must be valid for the capsule to be valid.

| Item | Decision | Rationale |
|---|---|---|
| Separate keys | `enc` (X25519) + `sign` (Ed25519), two independent keys | Montgomery and Edwards are isomorphic and convertible, but conversion bias lets "flaws on the signing side contaminate the decryption side", which is extremely hard to catch in tests |
| Signature position | **encrypt-then-sign**, signing the outer ciphertext | Sign-then-encrypt makes the recipient learn "the origin is untrustworthy" only after decrypting: wasteful and impossible for allowlist pre-checks |
| Trailer content | Only `signer_tag` (8 B), **never `signer_pub`** | Putting the public key in announces "Zhang sent this to Li" to anyone, leaking the social graph; keys come only from the keyring |
| Signature algorithm | Pure Ed25519 over a 32 B BLAKE3 digest, **not Ed25519ph** | `dom2`/context handling for ph differs between libraries and blocks JS reimplementations; digest signing is verifiable by Ed25519 + BLAKE3 in any language |
| Coverage | `BLAKE3("qzsbox-sig-v1" ‖ header ‖ slots ‖ meta_ct ‖ body ‖ sig_set)` | All header fields are inside, so "change type=1 to skip verification" is physically blocked |
| `sig_set` in the digest | `sig_set = count ‖ sort(signer_tag…)` | Deleting a signer or inserting a fake invalidates all signatures at once; without it, multi-signature equals "delete the strictest one" |
| Multi-signature semantics | All n must be valid; **no M-of-N** | Threshold signatures carry three pitfalls — whether partial signatures may be published, aggregation order, whether incomplete quorums count — and the cost of error is "believing 2 people signed when 1 did" |
| Trust anchors | Two areas: `pub/` (registered) and `trusted/` (verified) | `pub verify` requires typing the 16-digit fingerprint; the program never judges for the human |
| Revocation | Local `pub revoke`, "refuse from now on" only | With no trusted time source, "valid until some moment" cannot be expressed; already-received items cannot be retroactively handled |

`identity_tag = BLAKE3("qzsbox-id-v1" ‖ enc_pub ‖ sign_pub)[0..8]`, and both the slot's `recipient_tag` and the trailer's `signer_tag` are this value (one identity, one fingerprint).

**v1 rejects anything of type=2** (7.3 item 1).

### 7.7 v1 generates both keys

The definition of `identity_tag` binds **both** `enc_pub` and `sign_pub`. If v1 generated only `enc`, adding signatures in v2 would change the tag definition — every verified fingerprint would be void and every acquaintance would have to re-verify, while fingerprint verification depends precisely on "that one human-to-human conversation".

- Cost: one extra 69-character line of text, 64 extra bytes in the private key file.
- In v1 the second line is "generated, not enabled", and `key list` honestly reports `sign: unused (v1)`.

### 7.8 A paragraph for acquaintances (ready to copy and paste)

> This `.bin` was encrypted with the public key matching my private key; nobody on the way or on cloud storage can open it, only I can.
> But it **only proves the content was not damaged, not that I sent it** — anyone with my public key can send you something that looks the same.
> So for money, contracts, or programs you will run: don't trust the file alone; call me and check the file size or SHA-256.
> If you want to send me something, use the `alice.pub` I gave you (both lines), and verify the fingerprint `19A4 32B0 40EB 3324` with me by phone.

---

## 8. Relationship to existing documents

| This document | Comes from | Relationship |
|---|---|---|
| §0 / §1 | Outline §2.1–§2.2, §3; QZSFS §2.3; AGENT-MODE; QZSBOX §2.3 | The boundary and loss-control lists merged into one attacker table, no judgment changed |
| §2.1 | QZSFS §2.3, §5.5; Outline §3 | Four columns copied verbatim; adds the `epoch` and local-record boundary |
| §2.2 | QZSBOX §2.3, §7.1 | Four columns copied verbatim |
| §2.3 | Outline §3 (vectors and self-checks), §2.2 row 3 | First time as a ledger: vectors can prove "the implementation matches the spec", not "the spec is right" |
| §2.4 | UI §1.1 (I1–I6), §6.1 (H1–H4) | The GUI enters the threat model for the first time: records only "must not widen the boundary" |
| §2.5 | AGENT-MODE | Agent mode as a peer access state of QZSFS; the broker's four-column ledger copied from AGENT-MODE |
| §3 | Outline §2.2; QZSFS §5.3 | Two exposure lists merged; QZSFS §5.3 is the sole authority |
| §4 | QZSFS §5.4, §7.4.4, §7.4.5; QZSBOX §12; SPEC §3 / §5 / §10; ERRORS §1 | Only the "enforcement point + status" columns are new; no threat is added |
| §7 | QZSBOX §7, full text | Included to satisfy QZSBOX §11's M0 requirement; the two must be word-for-word identical |
| §5 / §6 | Outline rules 1–6; QZSFS §2.3 / §7.4.4; UI §6.1 | Constraint summary; gaps are "known unknowns" |

**Not covered**: concrete algorithms and parameters (SPEC §1–§8), error codes and messages (ERRORS), performance costs (QZSFS §8.3), the platform-difference list (QZSFS §7). A threat model answers "whether", not "how elegantly".

**Maintenance rule**: where this document conflicts with a source, the source wins and a note is recorded here; a new threat must first be recorded in the corresponding section of the source document and then be backfilled into §4 — never "mentioned in passing" only here.
