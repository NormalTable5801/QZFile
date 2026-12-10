# QZFile Test Plan (v0.1)

> Scope: turn the acceptance items scattered across documents into **one executable, ordered table** — which layer, which machine, what criterion, and where things stand now.
> Sources: QZSFS §12, QZSBOX §12, UI §8, Kickoff Plan §3, Threat Model §4, ERRORS §4.
> **No new acceptance criteria are introduced.** Every number (200 rounds, ≥90%, 80%, 100k files, 4097 B) comes from those documents; this document only places them into layers and phases.

---

## 1. Three judging principles

1. **A case that cannot fail does not exist**. Every negative case must state "when it fails, which code and which message"; anything that says only "should reject" is treated as absent in review (rule 1.3).
2. **Exit codes and messages are authoritative**, not "looks right". Exit codes exist in exactly one table, ERRORS §1, and any new code must change that table first.
3. **A cross-platform conclusion can only come from each side's own artifacts**. Running one side and copying the result to the other is not a comparison, it is a retelling (dual-platform development §8).

---

## 2. Six layers and where they run

| Layer | Content | Where | Trigger |
|---|---|---|---|
| **L0** | Compile-time offset/size self-checks (`const assert`) | Both ends | `cargo build` |
| **L1** | Unit tests (accessors, rejection paths, length arithmetic, cryptography) | Both ends + CI | `cargo test` |
| **L2** | golden vectors (byte for byte) | Both ends + CI | `cargo test` |
| **L3** | Mount semantics (FUSE / WinFsp, POSIX, 100k files) | Real Linux primary / real Windows | manual scripts |
| **L4** | Crash and fault injection (`kill -9`, power loss) | Linux primary / Windows in-process only | manual (`kill -9` tier automated; power-loss tier see §5.1) |
| **L5** | Performance benchmarks (fio / in-house) | Linux NVMe | manual |
| **L6** | Two-end comparison (hashes, `info --json`, `fsck -n`) | Both ends | manual |

**Order matters**: L0/L1 are the cheapest and L5 the most expensive; each phase starts by making L0/L1 red once, then moves up.

---

## 3. Vector inventory (L1, all in CI)

| Group | Source | Coverage |
|---|---|---|
| X25519 | RFC 7748 §5.2 / §6.1 | Scalar multiplication, low-order points (an all-zero shared secret must be rejected) |
| ChaCha20-Poly1305 | RFC 8439 §2.8.2 / Appendix A | tag and ciphertext |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha Appendix A | 24 B nonce extension |
| HKDF-SHA256 | RFC 5869 Appendix A | three rounds of extract/expand |
| Argon2id | RFC 9106 §5 | fixed parameters (256 MiB / t=3 / p=4) |
| AES-256-GCM | NIST SP 800-38D cases | including 96-bit IV and empty AAD |
| AES-256-SIV | RFC 5297 Appendix A | dual SIV for file names |
| BLAKE3 | official test vectors | digest, AAD prefix |

**Rule**: vectors are exercised through each crate's own `tests/` (`qzsbox-core/tests/vectors.rs`, `qzsfs-crypto/tests/vectors.rs`); **constants are never copied into the implementation**; any vector change must answer "which version of the specification it came from".

---

## 4. golden registry (L2)

All four files live under `tests/data/`, and **each carries its own input parameters**; regenerating means comparing.

| File | Content | Length | SHA-256 | Criterion |
|---|---|---|---|---|
| `qzsfs-format/tests/data/empty-8gib.header.hex` | Empty-volume plaintext header | 1096 B | `571a4364b5f369fac8d54098b36e5bc16f9eebdd43092d09c0d15181705724b3` | Regenerate on both ends; file unchanged |
| `qzsfs-format/tests/data/empty-64mib.header.hex` | Same, smallest volume | 1096 B | `300a2c8a646ca21076789a186831e740641dd86ee9533d26303a5b62bee85664` | Same |
| `qzsbox-format/tests/data/empty-capsule.prefix.hex` | Empty capsule Header+Slot | 176 B | `3e7c720216798dfd78702b766117d948c45d58387270f98c412b63f56a586148` | Same |
| `qzsbox-core/tests/data/empty-capsule.192.hex` | **Whole** empty capsule (including the 16 B tag) | 192 B | `066a0276c358edc760f8f485e49cf7198dfe818179bddb09a28f921a1d40d1c0` | Regenerate with fixed `file_key`/ephemeral/`wrap_nonce`; file unchanged |
| `qzsfs-mkfs/tests/data/empty-8gib.blake3` | **Full 8 GiB empty image** (whole-image BLAKE3; regenerated once `mini-mkfs` supports test files, nonce-derived tags carry page numbers) | 8,809,504,768 B | BLAKE3 `00b2355ac1c22d270821f38c0ac3ae1a0b6b7542cbdf0220609b0d2c5b544e8f` | `QZ_GOLDEN_8GIB=1 cargo test --release -p qzsfs-mkfs` |

**QZSFS whole-image golden**: `mini-mkfs` builds an 8 GiB sparse image with `ImageSpec::empty_8gib()` (seed = 32 × `0x5a`, passphrase `qzsfs-test`, label `qzsfs-empty-8gib`), then hashes all 8 GiB with BLAKE3. The chain writes only 8 blocks (both superblocks, the lease, one page of each bitmap, the first inode-table block, the root directory data block, the backup layout) and the rest are zero holes — so "same seed, same bytes" is rechecked in under 4 seconds instead of copying 8 GiB.

**What it pins**: the layout arithmetic (every line of §2), the superblock AAD and the in-block dual-tag layout, the key slot's Argon2id→HKDF→AES-GCM wrapping, the root inode and the root directory's two SIV names, and the nonce/tag placement of the block-layer split region. Changing any offset or derivation string changes this 64-digit hex.

**QZSBOX 192 B whole segment**: the three inputs (`file_key`, ephemeral private key, `wrap_nonce`) are in the golden file's parameter lines, and regenerating means comparing; it simultaneously pins the `k_wrap` salt construction and "empty file = one zero-length record", two things documents alone cannot settle.

---

## 5. Negative matrix (by phase, from Kickoff Plan §3)

| Phase | Case that must fail first | Criterion |
|---|---|---|
| 3 QZSBOX | `capsule_type=2` | code 6, **must not decrypt and ignore** |
| 3 | Change to type=2 without a trailer | Rejected, not "treated as type=1" |
| 3 | Reuse of the same `file_key` | Assertion fires (deliberate reuse in the test) |
| 3 | `open` success message | Contains no "from / sender" |
| 4 QZSFS M1 | Flip any single byte | Authentication failure (code 3 / `EIO`) |
| 4 | 100 wrong passphrases | Message and code identical every time |
| 4 | Old passphrase after a change | Must fail |
| 5 M2 | Unknown `format_ver` / undefined feature bits / non-zero `reserved` | Uniformly rejected |
| 5 | `qzsbox inspect` on something sniffing `QZSFSBIN` | A hint, not a parse attempt |
| 6 M3 | `xattr` / ADS / immutable | `ENOTSUP` |
| 6 | `a:b`, `CON`, `name.`, trailing space | `EPERM` (both ends) |
| 6 | `A` vs `a` | `EEXIST` |
| 6 | 4097 B path | `ENAMETOOLONG` |
| 6 | Deleting an open file | Succeeds, no `EBUSY` |
| 7 M5 | Developer mode off + symlink inside the volume | Succeeds (D9 removed that precondition) |
| 7 | Launching the GUI elevated | Refuse to mount |
| 8 M4 | `fsck` after 200 power cuts | Zero errors |
| 8 | Windows power-cut smoke (`scripts/crash-smoke.ps1`) | After a forced kill: recover, clean fsck, read back a legal length, all zeros |
| 8 | Write-back cache: four adjacent small writes | Only one flush to disk; the new length is visible via `attr` before the flush |
| 8 | Write-back cache: distant seek writes | Split automatically; journal does not overflow |
| 8 | Allocator contiguity / hole reuse | Extents of one file contiguous; freed space filled first |
| 8 | Segmented reads + read-ahead window | Byte-identical to a whole-file read; holes read as zero |
| 8 | fsck: `..` pointing at the wrong parent / directory with two parents / duplicate entries / orphan directories | Each reports one item; a normal volume reports zero |
| 8 | `ENOSPC` | No "half-written visible file" |
| 8 | Crash between commit and home | `open_rw` replays automatically, content intact, `fsck` clean |
| 9 M7 | Full-text comparison of `--help` | No compatibility/downgrade/skip-verification switches |

---

**Mount smoke (L3, requires real Linux + `/dev/fuse`)**: `scripts/mount-readonly-smoke.sh` (mount, list, read, unmount, `fsck`) and `scripts/mount-rw-smoke.sh` (`mkdir` / redirected write / `mv` / `rm` / `rmdir`, then `fsck`). In the sandbox both skip voluntarily and exit 0; **a skip is not a pass**.

**Consistency scan criterion (L2)**: `fsck -n` now also checks **coverage continuity** of extent tables — gaps, overlaps, going past EOF, insufficient coverage, zero length, and an empty file carrying an extent are `extent-coverage`; a mismatch between file `size` and block count is `size-blocks-mismatch`. Short inlined symlinks occupy no blocks and count as 0 blocks.

Crash recovery (L3): `scripts/crash-recovery-smoke.sh` (CLI only, no `/dev/fuse` needed). After the writer is `kill -9`ed: `fsck` must be clean, `open_rw` must still be clean after journal replay, the target file's length must be an integer multiple of the transaction block count, and the content all zeros. Transaction size is computed at runtime from journal capacity (`core::write::txn_blocks`: `journal_frames − 16`, clamped to 1…384 blocks), not a fixed 128 blocks — 240 blocks (960 KiB) on a 64 MiB volume, 384 blocks (1.5 MiB) on 256 MiB and above. So "crash in the middle" shows up as "the last several whole transactions did not reach the disk"; a half block, a half transaction, or an out-of-range tail is not allowed. The script takes this number from `journal_frames=` in `qzsfs info --porcelain` rather than hardcoding a constant.

### 5.1 Power-loss tier (the second tier of L4)

`kill -9` proves only the **process killed** tier: the kernel is still there, the page cache is still there, and `fsync` semantics are intact.
It cannot prove "power loss" — **the only path that turns "rollback" into "corruption" is the layer below failing to honor `fsync`**
(network disks, some FUSE setups, SSDs without power-loss protection). This tier must make the whole machine vanish in a window where "a block is being written".

**Approach (measured locally: QEMU + host `kill -9`, no libvirt dependency)**

`virsh destroy` needs libvirt, which this machine lacks; the equivalent is `kill -9` on the QEMU process from the host — the guest's page cache and QEMU's write queue vanish together, and only writes already handed to the block device remain on disk. The shape is not pure memory:

- Data disk: a 320 MiB raw disk (`if=ide`, `cache=none`, `file.locking=off`) with ext4 on top (built into the kernel, no modules needed);
- Volume: an ordinary file `/work/vault.qzs` (64 MiB) inside that ext4, matching a real deployment where the volume lives on a file system;
- Guest: after mounting FUSE, write a marker file and `sync`, then stream 40 MiB of a pattern (32 B period) in 4 MiB chunks;
- Host: after seeing `SYNCED`, wait a random 1–6 s and `kill -9`, covering "just after fsync / mid-write / almost done";
- Restart verification: `recover` → `fsck` → `recover` again → `fsck` again (replay must be idempotent) → byte-for-byte read-back comparison.

```sh
KERNEL=/boot/vmlinuz-$(uname -r) sh scripts/powercut/prepare.sh   # one-time: initramfs + data disk + volume
python3 scripts/powercut/run.py 200                               # each round: write → kill -9 → verify
```

Criteria:

| # | Criterion | Now |
|---|---|---|
| 1 | Every round: `recover`/`fsck` zero errors, and still zero after a second replay | ✅ 200/200 (replay idempotence re-checked every 10 rounds; all 20 passed) |
| 2 | A marker file that was `fsync`ed must be on disk unchanged ("what was fsynced is not lost") | ✅ 200/200 |
| 3 | `/vault.bin` length is 4 KiB aligned and never exceeds the source; content = pattern prefix + trailing zero hole, with the hole starting on a block boundary and no non-zero bytes after it ("decrypts but content is wrong" also counts as red) | ✅ 200/200 |
| 4 | Torn sector (a half-written 4 KiB) | ⬜ outstanding debt, see below |

**Result (2026-12-09, Linux/TCG, 2 cores)**: 200/200 rounds passed, zero failures; every round replayed the journal and scanned with `fsck`, and the 20 extra "replay again" rounds also passed. The whole run took about 2.8 h of machine time and the sandbox was reset 3 times along the way; `run.py 200 auto` resumed from "the last fully verified round + 1", so rounds 1–200 are continuous with no gaps. Per-round logs: `scripts/powercut/work/logs/NNN-{write,verify}.log`.

**One observed phenomenon (now part of the criteria)**: when the crash happens mid-write, the file length runs ahead of the data —
`write_file_at` first `truncate`s the length to the end of this call, then writes data by transaction;
crashing between the two yields "length reached, data not yet" zero holes on read-back. So the criterion is "pattern prefix + trailing zero hole",
not "the whole file is the pattern". A zero hole is allocation semantics, not corruption, but it does mean **length cannot be used as evidence that data is on disk** —
anyone using this volume for backup/sync must rely on a successful `fsync` receipt, not the size `stat` reports.

**What this tier proves and does not**: `cache=none` makes QEMU bypass the host page cache straight to the block device,
so what `kill -9` takes away is "writes not yet handed to the device"; but the host storage's own cache is out of control —
whether the device truly persisted after `fsync` returned cannot be measured here. To create a "half-written sector" one would need
`blkdebug` injection on the QEMU side (`write_aio` event + `once` rule, writing only the first half), or `dm-flakey` failing one write;
neither is wired into the scripts yet and both are registered as debt. So this tier's conclusion boundary is "the guest + block-device stack is not corrupted when interrupted at any moment",
not "`fsync` semantics still hold when hardware lies".

**Another one already finished**: `scripts/crash-200.sh` (process `kill -9`) **passed 200/200** on Linux/release on 2026-12-09; the transaction granularity in its criteria is computed on the fly as `journal_frames − 16` (240 blocks = 960 KiB on a 64 MiB volume), no longer the old "multiple of 512 KiB" wording that mistook an upper-bound constant for the granularity.

## 6. Tamper matrix

**QZSFS** (phase 4): field-by-field flips on an empty 8 GiB volume — superblock plaintext header, key slots, Meta, each Body block, bitmaps, inode table, directory blocks, journal frames. One bit each, expecting "authentication failure"; not a single "looks successful" is allowed.

**The fixed table's eight rows** (`crates/qzsfs-core/tests/tamper.rs`, L1, runs on every `cargo test`):

| Tamper location | Expected | Notes |
|---|---|---|
| Data block nonce area, 1 B | `Auth` (3) | The nonce is part of the authentication chain too |
| Data block tag area, 1 B | `Auth` (3) | |
| Directory block body, 1 B | `Auth` (3) | Explodes when listing the directory, not when opening the volume |
| Inode table page, 1 B | `Auth` (3) | Explodes when reading the inode |
| Block bitmap page, 1 B | `Auth` (3) | `fsck` must not report it as "N problems" |
| Each of the two superblock ciphertext bodies, 1 B | `Auth` (3) | Must not downgrade to an empty volume |
| Each of the two plaintext header magics, 1 B | `Format` (6) | Rejected before any cryptography |
| Image truncated to 1 MiB | `Format` (6) | Rejected once at open |

**QZSBOX** (phase 3):

| Tamper | Expected |
|---|---|
| 1000 random position flips | 100% detected |
| Truncation at any position (including mid-last-chunk) | All rejected (code 3) |
| Trailing garbage appended | Rejected (length mismatch, code 3) |
| Header swap (A's header + B's body) | Rejected (AAD binds the header) |
| Slot swap (someone else's slot) | Rejected (AAD covers `recipient_tag ‖ eph_pub`) |
| Unknown `aead_id` / `kdf_id` / non-zero `reserved` | Code 6, uniform message |

All length checks live in one place, `CapsuleLayout::check_actual_len`, deliberately: **one criterion means there can never be two stories**.

---

## 7. Fuzzing (from phase 3, does not block M0)

| Target | Input | Exit condition |
|---|---|---|
| `qzsfs-format` accessors | random blocks + truncated blocks | no panic, no out-of-bounds, all errors are `SbError` |
| `qzsbox-format` prefix parsing | random byte streams | same, all errors are `QbError` |
| `qzsbox inspect` | random files + mutated valid capsules | no panic, no OOM, codes 0–7 |

Fuzz corpora go into the repository (`tests/corpus/`), and failing samples must become regression cases — **never just leave an issue and close it**.

---

## 8. Crash and fault injection (phase 8, three levels)

| Level | Means | Coverage | When |
|---|---|---|---|
| 1 | In-process injection (`qzsfs-device` wrapper: return `EIO` or drop on the Nth write / `fsync`) | Largest surface, reproducible, in CI | From phase 4 |
| 2 | `dm-flakey` (drop write windows in the Linux block layer) | Real page cache and write-back ordering | Phase 8 |
| 3 | QEMU + `virsh destroy` | Real power loss, half-written sectors | Phase 8 |

Uniform criterion: **after 200 interruptions `fsck` has zero errors, and no "half-written visible file" appears**. If none of the three levels can be run, the criterion is not lowered — the gap goes into §12.

---

## 9. Semantic consistency (phases 6–7)

| Item | Criterion | Where |
|---|---|---|
| In-house semantic cases | all 120 pass | both ends |
| `pjdfstest` | ≥90% pass (non-UTF-8 name cases are known inapplicable, see below) | Linux (FUSE mount point) |
| 100k-file volume | `ls` / `cat` / `readdir` correct; ciphertext order | Linux |
| Explorer copying 1 GiB | no hang, no leftovers | Windows |
| Two-end result comparison | normalized `diff` is empty | both ends |

`EBUSY`, case sensitivity, and timestamps are the three differences most likely to make "one end passes, the other fails"; the criteria must live in the cases, not in someone's memory (dual-platform development §6).

**Non-UTF-8 names: known inapplicable, do not count them in the denominator.** The name domain is UTF-8 on both ends (registered in `docs/THREAT-MODEL.md` §3). On Linux, `qzsfs-fuse` guards non-UTF-8 names with `OsStr::to_str()` at eight sites — `lookup`, `create`, `mkdir`, `unlink`, `rmdir`, `rename`, `link`, `symlink` — returning `EINVAL` (`crates/qzsfs-fuse/src/lib.rs`, the first being `reply.error(libc::EINVAL)` in `lookup`); on Windows names come from UTF-16 and are legal by construction. So `pjdfstest` cases that create non-UTF-8 names should be recorded as "not applicable" and removed from the 90% denominator, **with a note of which cases were removed**. Never widen the name domain to make the score look good — that would make the same image yield different name sets on the two systems.

---

## 10. Performance (phase 8)

Per the targets in QZSFS §8.1, **reaching 80% passes**; below 80% requires an attribution write-up (encryption overhead / user-space round trips / allocator), and the target may never be edited directly. The artifact is `PERF.md`: machine, kernel, image parameters, `fio` commands, median of three runs.

---

## 11. Message snapshots (same layer as L1, run by CI)

| Baseline | Content |
|---|---|
| Full `--help` text | One baseline file per CLI; introducing any "compatible/downgrade/lenient/skip" wording fails |
| Exit-code messages | One sentence per item from ERRORS §4, compared verbatim |
| `open` success message | Only "Authentication passed: content intact, untampered" is allowed; "from/sender/verified identity" fails |
| `type=2` message | Only "this version does not support signed envelopes"; never "can be ignored" |

---

## 12. Threat coverage matrix (continues THREAT-MODEL §4)

| Threat | Cases covering it | Layer |
|---|---|---|
| T1 Single-block tampering | §6 QZSFS tamper matrix | L1/L3 |
| T2 Whole-block replacement | Same + AAD position binding | L1/L3 |
| T3 Capacity shrunk | `capacity_agrees_with_layout` + tamper matrix | L1 |
| T4 Unknown version/bits | `rejects_each_kind_of_tamper` (both crates) | L1 |
| T5 File-name leakage | `strings` scan case (§12 usability) | L2 |
| T6 Both superblocks on one page | After power loss at least one SB is usable | L4 |
| T7 Whole-image rollback | Mount an old image → reject (code 3) | L3 |
| T8 Capsule flip/truncate/header swap | §6 QZSBOX tamper matrix | L1 |
| T9 `type=2` | `rejects_signed_capsule_outright` | L1 |
| T10 Cross-machine double write | lease heartbeat 30 s → refuse to mount | L3 |
| T11 Passphrase residue | dump search + `zeroize` assertions | L1/L3 |
| T12 Passphrase into GUI/IME | I1–I3 review + handle table | L3 |
| T13 Impersonation/replacement/replay | **no technical case**; only message and fingerprint-check prompt acceptance | L2 |
| T14 Private key theft | untestable; only acceptance that documents and messages say so | — |
| T15 Concurrent-write divergence | M5 measurement of whether a switch exists | L3 |

**T6 measurement conclusion (2026-12-08): ⬜ not measured.**

- Already established on the format side: A/B occupy one whole block each (block 0 / block 1), i.e. two page-aligned 4 KiB pages,
  and **no single 4 KiB write can span both pages at once**; `tamper.rs::single_superblock_tamper_falls_back`
  verifies the read path "A broken → use B".
- Not yet established: this is **layout reasoning**, not power-loss evidence. On real devices the "same page" risk comes from
  partial writes inside a 4 KiB page (sector tear) and write-cache reordering, and only the 200 power-loss rounds of §5.1 (plus
  `blkdebug` tear injection) can falsify it.
- Conclusion wording: T6 is recorded as "design sound, empirical evidence missing", the same source as outstanding item 8 in §13;
  it must not be written as "verified" before §5.1 turns ✅.

**How to read this**: its purpose is that every delivery can answer "which row did this plug".

---

## 13. Current debt (by priority)

1. **The streaming layer has unit tests but no cross-implementation evidence**: chunk order, last-chunk marker, length reconciliation, truncation/append/bit flips all have cases (31 in `qzsbox-core`), but "the other end computes it the same way" is currently witnessed only by the 192 B empty-capsule golden — multi-chunk + meta cross-end comparison waits for the Windows side to run the same.
2. **Three golden hashes not verified on Windows**: L6's "both ends agree" still lacks Windows-side evidence.
3. **The QZSFS whole-volume golden exists only on Linux**: Windows re-verification is the same debt as item 2.
4. **Fuzzing not built**: harness from phase 3; does not block M0.
5. **One Windows mount case left unverified**: W4 (save from VS Code).
6. **`scripts/crash-smoke.ps1` never actually run**: "create volume + force kill" is blocked by the local security policy and needs one manual run.
7. **Windows write throughput is low**: 3.7 MiB/s in release (Linux 26 MiB/s), the gap being `FlushFileBuffers` per transaction; group commit / parallel encryption not done.
8. **The power-loss tier has reached "whole machine killed" but not yet "a lying device"**: `crash-200` (process `kill -9`) is 200/200;
   the 200 QEMU whole-machine `kill -9` rounds of §5.1 are 200/200 as well (2026-12-09). `blkdebug` tear injection remains ⬜ —
   T6 can currently claim "an interrupted machine does not corrupt", not "a lying device does not corrupt".

### 13.1 Parity obligations (F1–F14)

A read-only cross-platform review on 2026-12-08 produced fourteen obligations. They are recorded here
because the schedule that used to carry them was retired (it was a plan with batches, effort estimates
and per-item ordering — none of that belongs in a reference document). Status lives in the debt list
above and in `WINFSP.md` §7.

| # | Obligation |
|---|---|
| F1 | `cfg(not(unix))` becomes `cfg(windows)`, plus `compile_error!` on any other target |
| F2 | `deny_dump` returns an explicit status that `doctor` shows |
| F3 | The three "cannot do"s are written into the threat model |
| F4 | The Windows named pipe carries an explicit DACL |
| F5 | Windows H3 (process-object DACL, mitigation level) is reported as what it is |
| F6 | `security-check.ps1` covers its four sections and runs in CI |
| F7 | The protocol golden lives in platform-neutral pure functions and runs on both ends |
| F8 | The 8 GiB whole-image golden is rerun on Windows |
| F9 | CI detects an empty test shell (count floor, or an explicit zero) |
| F10 | The Windows session-liveness criterion is a lock file, not a pid |
| F11 | The write-back cache lives in `qzsfs-core` and is shared by both backends |
| F12 | Windows packaging exists (zip first) |
| F13 | `gate.ps1` runs the same steps as `gate.sh` |
| F14 | The product owns the mount point: create it, preflight earlier, classify errors, wrap up on Ctrl-C |

**Without it**, for the six where the failure is concrete and was observed:

- F1: macOS compiles fine, and `status` forever reports "not mounted".
- F4: another user on the same machine can connect to the control channel and send `cancel`, or read `stat`.
- F7: renaming a protocol field goes red on Linux only, with no warning on Windows.
- F9: a crate whose `cfg` is wrong drops to zero tests, and CI stays green.
- F10: every force-killed backend leaves a permanent dead record in the GUI.
- F14: a first mount fails with `os error 2` while the message points at `/dev/fuse`; "mount point missing"
  and "fuse3 not installed" look identical; after `Ctrl-C` `umount` reports a dead transport and the next
  mount fails with `EBUSY`.

---

## 14. Relationship to existing documents

| This document | Source | Relationship |
|---|---|---|
| §1 / §11 | Outline rules 1.3 / 1.2; ERRORS §4 | Turns "negative first" into executable criteria |
| §2 / §8 | Kickoff Plan §5.1; dual-platform development §8 | Layering and the three injection levels follow the originals |
| §3 | QZSFS §5.5, QZSBOX §3 | Vector sources named one by one |
| §4 | Kickoff Plan phase 2 deliverables | Hashes are the values in the repository |
| §5 | Kickoff Plan §3 | Item by item |
| §6 | QZSFS §5.4, QZSBOX §12 | Merged into one tamper matrix |
| §9 / §10 | QZSFS §12, §8.1 | Criteria follow the originals; numbers unchanged |
| §12 | THREAT-MODEL §4 | Threat numbers correspond one to one |
| §13 | — | Debt list and parity obligations, updated per phase |

**Not covered**: concrete commands and scripts (exercising the crates from phase 3), the CI YAML structure (`.github/workflows/ci.yml`), performance tuning techniques (QZSFS §8.2).
