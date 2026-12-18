# QZFile Project Outline (v0.6)

This document covers the abstract layer: what the project is, what it believes, what it consists of, and where its boundaries lie. Byte-level details live in "QZSFS-DESIGN.md" and "QZSBOX-DESIGN.md" and are not repeated here.

---

## 0. Positioning

- QZFile is a **three-state encrypted vault**: the same image is locked at rest, opens in human mode as a mounted drive for its owner, or opens in agent mode so an AI agent can reach only the paths the owner opened. Human mode and agent mode are peer access states; QZSBOX is a small companion envelope tool.
- It serves insiders first, not a market. **Open source since 2026-12-09 under GPL-3.0-or-later**: implementation, both byte-level SPECs, and the test vectors are published together, for audit and interoperability rather than for adoption targets.
- No pursuit of ecosystem, compatibility, or user numbers.
- Features may be sacrificed for "cleanliness" — the one luxury available to a project that does not have to chase users.
- Whether to build a feature depends not on "whether others have it" but on "whether it would give us a second behavior".

---

## 1. Spirit

### 1.1 Paranoia: two behaviors is a defect

- For the same image, the set of executable operations and their results must be byte-identical on both platforms (Strict Profile, zero semantic downgrade). The only exception is the mandatory byte lock in the WinFsp driver layer (see QZSFS §7.4.4): it changes neither the format, the data, nor the return codes; it only decides whether unruly concurrent writes are stopped by the kernel.
- Volume creation has no `--portable`, `--case-sensitive`, `--cipher` — with no second mode, there can be no mode mismatch.
- Timestamps in 100 ns rather than microseconds; path limit 4096; names counted as UTF-16; struct offsets self-checked.
- Unknown version, unknown algorithm bits, non-zero reserved bits: all rejected — no guessing, no lenient reading.

**Test**: for any new feature, if you can name a situation where it has two possible outcomes, its design is not finished.

### 1.2 Honesty: what cannot be guaranteed goes in the body

- The threat model precedes the design; "not protected" items are listed one by one and never relegated to an appendix.
- A successful `open` says only "content intact, untampered", never "sent by someone".
- v1 does not sign, so it does not pretend to: reading `capsule_type=2` is a hard rejection, not skipping the trailer and decrypting anyway.
- Performance costs are stated up front: small-IO throughput of a user-space file system is 20–40% below native, written in the body, not in a disclaimer.

**Test**: every sentence of "we guarantee…" must point to the document section where it is defined and the test that covers it.

### 1.3 Incrementalism: a verifiable process is enough

- Milestones have hard gates; work starts only after M0 freezes the specs.
- Negative acceptance matters as much as positive acceptance: proving it truly does not do what it should not.
- Every delivery must answer one sentence: "which hole does this plug that the last one did not."

**Test**: the deliverable must contain a case that used to fail and now passes.

---

## 2. Family structure

### 2.1 One shared question

Every member answers the same sentence:

> **once the data leaves your control, what is left that can be exploited?**

### 2.2 Loss modes

| Loss mode | Typical scenario | Component / state | What remains after control is lost |
|---|---|---|---|
| Copied at rest | Image copied, synced to cloud storage, laptop lost | QZSFS locked | Key-slot ciphertext, nominal capacity, actual physical footprint, format version, used-space ratio, used inode count, directory count and approximate entry counts |
| Delegated to an AI agent | Owner opens selected vault paths to an MCP client and lets the agent work on them | QZSFS agent mode | Content the agent was allowed to read can leave the machine through the MCP client or model provider; existence and sizes of policy and audit files; coarse access patterns; activity outside the vault is not recorded |
| Seen in transit | Capsule sent over IM / email / cloud storage / someone else's computer | QZSBOX | 8 B recipient fingerprint, approximate size and block count |
| The implementation itself is suspect | Code broken, dependency swapped, own memory faulty | Vectors and self-checks (not yet a member) | None, but problems must be detected immediately |

### 2.3 Foundation

The shared answer to all of them. Currently parasitic on the components; it should stand alone later:

- **Primitive allowlist**: only audited crates, no self-implemented cryptographic primitives, constant-time comparison via `subtle`.
- **Format rules**: bounds-checked accessors, no `unsafe` pointer casts, AEAD on every block, AAD binding position and epoch.
- **Threat-model template**: protection goals / non-protection / key constraints, three fixed columns.
- **Verification methods**: RFC/NIST vectors, tamper matrix, fuzzing, cross-platform golden files.

### 2.4 Admission criteria

A member must meet three criteria:

1. It corresponds to a clear "loss of control" mode, and "what remains" can be stated in one line.
2. One object, one file, one magic; anything unknown is rejected.
3. It uses only primitives from the foundation allowlist and has its own SPEC and threat model.

**Corollary**: a fourth component appears only when a fourth loss mode appears. Agent mode is a state of QZSFS and uses the same image, key slots and format.

---

## 3. Boundary ledger

One per component, three lines: protects against / does not protect against / what remains. QZSFS gets a sub-ledger for each of its two access states, human mode and agent mode.

**QZSFS (storage: locked and human mode)**
- Protects: image copied away, synced to cloud storage, disk read offline.
- Does not protect: runtime attacks while unlocked and mounted, administrators/root, side channels, whole-image rollback (best-effort local detection only; changing machines or deleting the local record defeats it), traffic analysis.
- Remains: nominal capacity, actual physical footprint (sparse file), format version, number of used key slots, used-space ratio, used inode count, directory count and approximate entry counts (see QZSFS §5.3; the lease block is encrypted and leaks no extra host information).

**QZSFS agent mode (MCP broker)**
- Protects: MCP tool calls beyond the owner's path policy, traversal and symlink escapes, over-quota reads or writes, sessions past their TTL, and overlapping human mounts and agent sessions.
- Does not protect: a compromised host, administrator or root, or memory scraping while the broker is unlocked; content the agent is allowed to read being kept or forwarded by the MCP client or model provider; agent activity outside the vault; rollback of host-side policy and audit files when both the log and the anchor are replaced from an older snapshot.
- Remains: existence and sizes of the `<uuid>.policy`, `<uuid>.audit.jsonl`, `<uuid>.audit.anchor` and session files, and the image's coarse access pattern.

**QZSBOX (transfer)**
- Protects: capsule read on the channel, single-bit flips, truncation/splicing/header swaps.
- Does not protect: who sent it (v1 has no signatures), private key theft, rollback and replacement, recipient correlation, later repudiation.
- Remains: 8 B recipient fingerprint, approximate size and block count.

**Vectors and self-checks (proof)**
- Protects: implementation drift, poisoned dependencies, implementation/specification mismatch.
- Does not protect: a wrong specification — vectors prove the implementation matches the spec, not that the spec is correct.
- Remains: nothing.

---

## 4. Rules

1. Do not implement cryptographic primitives yourself; all vectors go into CI.
2. Single profile, zero semantic downgrade, no compatibility switches; anything unknown is rejected. The only exception is the mandatory byte lock in the WinFsp driver layer (QZSFS §7.4.4), which affects neither format nor data.
3. The threat model comes first; capability boundaries are written in the body.
4. Wording must never loosen: opening ≠ trustworthy origin.
5. A breaking format change must ship with a migration or an explicit statement that old data is abandoned.
6. Consistent naming: one project prefix, one magic per container type.

---

## 5. Naming

| Item | Value |
|---|---|
| Project | QZFile (maintainer-run, started as a solo project) |
| States | locked / human mode / agent mode |
| Components | QZSFS = **QZSafeFileSystem** (three-state encrypted volume: locked, human mode, agent mode), QZSBOX (small public-key envelope companion) |
| File types | `.bin`, distinguished by magic: `QZSFSBIN` / `QZSBOX01`; the QZSBOX private key file is `QZSKEY01` |
| Code prefixes | `qzsfs-*` (including `qzsfs-agent`, `qzsfs-gui`, `qzsfs-unlock`) and `qzsbox-*` (Rust crate names match the CLI names) |
| `QZS` | Family prefix: QZS = **QZSafe** (QZSFS = QZSafeFileSystem); QZSBOX shares the prefix |

---

## 6. Open items

Two for QZSFS (whether to build hidden volumes, the feature-cut list), two for QZSBOX (whether private keys require a passphrase, default output naming). Details are in the final section of each document.

---

## Revision history


- **v0.2** — QZSFS is fixed as **QZSafeFileSystem** with the crate prefix `qzsfs-*`; the naming table gains `QZSKEY01`; the boundary ledger gains the format version, used inode count, and directory entry count; Strict Profile notes its single lock exception; QZSBOX open items drop from 4 to 3 (zero-install HTML rejected).
- **v0.3** — QZSFS nominal capacity defaults to 8 GiB, creatable from 64 MiB to 16 TiB, sparse physical growth on demand (the capacity ceiling is fixed at creation); QZSBOX v1 is fixed to a single recipient; open items drop to QZSFS 2 + QZSBOX 2.
- **v0.4** — the umbrella project is renamed **SafeFS → QZFile** (the repository directory follows as `QZFile`); member names, crate prefixes, magics, disk format, and all semantics are unchanged.
- **v0.5** — the body keeps only current conclusions — the empty "rejected index" table and the settled items in the "decision ledger" are removed; section 6 is now limited to open items.
- **v0.6** — positioning moves to the three-state vault (locked / human mode / agent mode); QZSFS human and agent modes become peer access states with separate boundary-ledger rows; QZSBOX is recorded as a small companion tool; naming adds the state names and `qzsfs-agent`.