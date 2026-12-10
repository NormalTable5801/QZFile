# QZFile Kickoff Plan (v0.2)

> Scope: turn five frozen documents — the Project Outline, the QZSFS Design, the QZSBOX Design, the UI Technology Assessment, and the Dependency and Environment Inventory — into one **executable sequence**.
> This document answers only three questions: what comes first, why this order, and what makes each step count as done. It **changes no design conclusion of any of those documents**; design gaps found while reading are collected in §4 as M0 inputs, to be decided by M0, and are not smuggled in here.

---

## 0. Conclusion (one page)

Three ordering criteria, by priority:

| Criterion | Meaning | Consequence |
|---|---|---|
| **A Blockers first** | One-off actions needing admin rights, reinstalls, another machine, or another disk go to the front | Deferred, they block three things at once with no alternative path |
| **B Expose cheaply first** | The same class of rule violation costs about 1/10 as much on a small member as on a large one | QZSBOX goes before QZSFS |
| **C Irreversible decisions first** | "Get it wrong and start over" decisions must be settled before the first line of format code | STRIDE and the capacity definition must close in M0 |

**Main sequence**:

```
environment and skeleton → M0-A shared base → M0-B byte-level SPEC + self-check → QZSBOX end to end
    → QZSFS M1 (incl. mini-mkfs) → M2 read-only → M3 write path → M5 Windows
    → M4 crashes + M6 performance → M7 packaging
(G0 control protocol is inserted at the tail of M3; G1–G4 run in parallel with M4/M5)
```

Order: first run the smallest component through the whole rule set once, then start the 50-day mainline; inside the mainline, advance by "reads correctly → writes correctly → mounts → survives crashes → is fast → installs", not by document chapter order.

---

## 1. Phase table

Durations assume one person at 4–6 hours a day and are **estimates, not commitments**: more hands change when a milestone lands, not what it contains. The "Demoable" column means the smallest state you can show someone outside.

| # | Phase | Scope | Deliverable | Acceptance | Prereq | Duration | Demoable |
|---|---|---|---|---|---|---|---|
| **0** | Environment and skeleton | msvc triple, LLVM/libclang, WinFsp MSI, Developer Mode (D9 says it need not be on, see §7.1); empty workspace; `Cargo.lock`; two-platform CI dry run | One green two-platform pipeline | `cargo build` passes on both platforms; `cargo deny check` passes | — | 1 day | No (but every later step depends on it) |
| **1** | M0-A shared base | **One** error-code table (QZSFS errno mapping + QZSBOX 0–7 + control protocol), crate whitelist → `deny.toml`, mechanism rules for `zeroize` / constant time / no `unsafe`, test-vector list | `docs/ERRORS.md`, updated `deny.toml` | Exit codes of all three CLIs come from this one table | 0 | 1 day | — |
| **2** | M0-B SPEC freeze | QZSFS byte-level SPEC (§4 expands it) + QZSBOX SPEC + threat model + test plan + **struct-offset self-check code** + golden hexdump of the empty image / empty capsule | `docs/SPEC.md`, `docs/THREAT-MODEL.md`, layout assertions in `qzsfs-format` / `qzsbox-format` | All self-check assertions green; golden bytes identical on both ends; D1–D8 in §4 all closed | 1 | 3 days | — |
| **3** | QZSBOX M1–M3 | X25519/HKDF/XChaCha/Argon2id → streaming seal/open/inspect → keygen/export-pub/multi-key slot selection | A usable `qzsbox` binary | All items of QZSBOX §12; the 10-step acceptance experiment across two machines (including negative steps 9 and 10) | 2 | 8 days | **A file really transferred between two machines** |
| **4** | QZSFS M1 + mini-mkfs | Argon2id/AEAD/SIV/key slots/zeroize; a **test-only image writer** | `qzsfs-crypto` + a tool that produces a 100k-file test image | All RFC/NIST vectors pass; flipping any byte fails; old passphrase dead after rekey | 2 | 5.5 days | — |
| 5 | M2 read-only | Format parsing, inode, directory B+tree, extents, block cache, `statfs`, `fsck -n`; FUSE only in the last two days | Read-only mount | `ls`/`cat` correct on a 100k-file volume; `fsck -n` zero errors; ciphertext-order `readdir` confirmed | 4 | 8 days | Read-only mount |
| 6 | M3 write path | Create/write/truncate/rename/link/permissions/locks/`statfs`; minimal journal ships in week one | Read-write volume | 120 in-house semantic cases + `pjdfstest` ≥90%; sparse growth per the new definition | 5 | 10 days | Full read-write volume |
| **7** | M5 Windows | WinFsp backend, drive letter, POSIX open semantics, cache flush | `Z:` drive | Explorer copies 1 GiB without hanging; VS Code / git work; mount refused when prerequisites are missing | 6 | 8 days | **Both platforms have it** |
| **8** | M4 + M6 | Crash injection, `fsck` repair, checkpoint optimization; read-ahead / write coalescing / parallel encryption / allocator / benchmarks | Crash test report + `PERF.md` | 200 power cuts, zero errors; performance reaches 80% of §8.1 | 6, 7 | 12 days | — |
| **9** | M7 packaging + G0 | zip/MSI/PKGBUILD/deb; control protocol (`--events=jsonl`, `status`, `cancel`) | Installable packages + protocol contract tests | The same `.bin` is byte-identical across platforms; `--help` compared in full, no compatibility switches | 8 | 8 days | **Deliverable** |
| **10** | G1–G4 (parallel) | egui console, Windows side, packaging, QZSBOX mini-window | `qzsfs-gui` | All items of UI §8 (including "zero passphrase hits in a GUI process dump") | G0 of 9 | 22 days | Parallel with 8/9, off the critical path |

Total **≈64.5 working days** (about ten and a half weeks) to M7+G0, with the GUI running in parallel. The difference from the original 50 + 10 = 60 days comes from three explicitly priced items — M0 self-check code and golden bytes (+1), `mini-mkfs` (+1.5), environment skeleton (+1) — and one omission (QZSBOX's M4 robustness merged into M3).

---

## 2. Four differences from the existing schedule

### 2.1 QZSBOX moved entirely to the front (original: QZSFS first, QZSBOX later)

**Reasons**:

1. It **touches neither** FUSE nor WinFsp, needs no admin rights and no second disk — full positive and negative acceptance can be completed on a single local machine (seal it yourself, open it yourself, two keys).
2. It runs the most expensive batch of QZSFS **compliance tests** on a small scale first: tamper matrix, cross-platform golden bytes, `atomic rename + .part` cleanup, error-message snapshot, `--help` baseline comparison, unknown-means-reject. Written in the 10k-line QZSBOX this costs 2 days; retrofitted into the 80k-line QZSFS it costs 2 weeks.
3. It **produces real usage immediately**: one file transfer between two machines already exposes problems "I could not think of while writing docs" (Windows text mode, path length, overwrite by same name, Ctrl-C leftovers). QZSFS only has that ability three weeks later.
4. Lowest format risk: QZSBOX's 64 B header + 112 B slot will hardly change again; QZSFS's superblock may still be changed once by D1 after M0.

**Cost**: M2's "demoable read-only volume in week 3" slips to week 5.

**Counter-argument (if you would rather see a mount sooner)**: move phase 3 as a whole to after phase 5 and before phase 6. **Not recommended to move it to the end** — that means rewriting the test skeleton inside the large codebase, and all the benefit of criterion B drops to zero.

### 2.2 journal moved from M4 to week one of M3

The original schedule put the journal in M4 (consistency), but M3's first acceptance item is `rename` atomicity, and atomicity depends entirely on the journal. Writing "a write path without logging" first and adding logging in M4 amounts to rewriting the entire write path.

Handling: in week one of M3, build only the minimum viable subset of the journal — single transaction, `desc/data/commit` three records, replay, discard of a torn tail. M4 is left with checkpoint optimization, the `fsck` repair engine, and crash injection. No format change, only a scheduling change.

### 2.3 All one-off environment actions moved to phase 0

The original documents spread WinFsp installation, Developer Mode, and the msvc triple across M5 and the dependency inventory's "one-time preparation". All three **require you to click through a UAC prompt or change a system setting once**, and they fail in different ways (bindgen cannot find libclang, driver signing, symlink privileges). Pulling them all into day 1 leaves M5 with semantics only.

### 2.4 Gap fill: M2 lacks an "image producer"

M2's acceptance says "can read a 100k-file volume generated by `mkfs`", but the command surface in §10 has **no `mkfs`**, only `create` — and `create` belongs to M3. That is a real hole in the schedule.

**Handling**: add `mini-mkfs` to phase 4 (test-only, not in the CLI command surface): write blocks directly through `qzsfs-format` + `qzsfs-crypto`, bypassing core's write path, producing deterministic test images (same seed, same bytes). It doubles as the generator of the cross-platform golden image, which both M2 and §12's "byte-identical across platforms" rely on. The effort is already counted in phase 4's 5.5 days.

---

## 3. Write the "negative acceptance" first in every phase

Rule 1.3 requires "prove it really does not do what it should not". The way to enforce that: **the first thing in every phase is writing down the cases that must fail**, not adding them at the end.

| Phase | Cases it must fail first | Source document |
|---|---|---|
| 3 QZSBOX | `capsule_type=2` → exit code 6, **must not decrypt then ignore**; set type to 2 without a trailer → reject; reusing the same `file_key` → assertion panic; `open` success message contains no "from/sender" | QZSBOX §12 |
| 4 M1 | Flip any 1 byte → authentication failure; 100 wrong passphrases produce identical messages; old passphrase must fail after rekey | QZSFS §12 |
| 5 M2 | Unknown `format_ver`, undefined `feature_flags` bit, non-zero `reserved` → consistently rejected; `qzsbox inspect` sniffing a `QZSFSBIN` must warn instead of trying to parse | QZSFS §4.2 / QZSBOX §13 |
| 6 M3 | `xattr`/ADS/immutable → `ENOTSUP`; `a:b`, `CON`, `name.`, trailing space → `EPERM` (same on Linux); `A` vs `a` → `EEXIST`; a 4097-byte path → `ENAMETOOLONG`; deleting an open file → success (no `EBUSY`) | QZSFS §7.4.2 |
| 7 M5 | **Mounts with Developer Mode off, and creating / reading / following symlinks inside the volume all succeed** (D9; if not borne out, revert to "required"); launching the GUI elevated → mount refused; creating links on `Z:` does not trip host antivirus (reparse points handled by WinFsp callbacks) | QZSFS §7.4.3 / UI §9 |
| 8 M4 | `fsck` zero errors after 200 power cuts; no "half-written visible file" on `ENOSPC` | QZSFS §6, point 5 |
| 9 M7 | `--help` compared in full against the baseline, with no compatibility/degradation switch of any kind | QZSFS §12 |

---

## 4. Format decisions (D1–D8)

The eight items below are places found while reading that **will blow up during coding**. Since v0.2 none is left hanging: each has a settled conclusion, the derivation stays in the subsections below, **the table is authoritative**, and the byte-level definition is in `docs/SPEC.md`.

| # | Question | Conclusion | Defined in |
|---|---|---|---|
| D1 | STRIDE 4124 is unaligned | **Choose b**: separate nonce region (341/page) + separate tag region (256/page), data region in strict 4096 steps; one block write = one page write | SPEC §5 |
| D2 | Capacity definition | `--size` defines **nominal capacity = total_blocks × 4096**; image logical length = nominal + fixed overhead (8 GiB → 8.19 GiB), `info` reports both; `total_blocks = 2³²` allowed, `> 2³²` rejected. Also corrected: the 2³² limit is **cumulative encryption count**, not block count; the superblock records a `write_ops` counter | SPEC §9 |
| D3 | `info` without a passphrase | `total_blocks`, `image_uuid`, `format_ver` go into the plaintext header; without a passphrase report only the plaintext header + host physical usage; usage rate / label / mount history require `-k` | SPEC §3 |
| D4 | Superblock three-segment boundary | Plaintext header 1096 B (incl. nonce, key slot, seq) → tag 16 B → encrypted body 2984 B; AAD = plaintext header; **must unlock before choosing a copy** (A/B each own a page) | SPEC §3 |
| D5 | journal capacity self-consistency | Frame length **4224 B** (aligned to both 128 and 512), frame count `clamp(total_blocks/64, 256, 4096)`; 8 GiB → 4096 frames = 4224 blocks = **16.5 MiB** (exactly whole blocks, no remainder); checkpoint at 75% watermark | SPEC §8 |
| D6 | Derivation strings undefined | HKDF `info` for KEK→k_wrap, k_slot_mac, k_data/k_meta/k_name/k_mac all fixed; in-slot nonce = `salt[0..12]`; the division of labor between the two filename SIVs written out | SPEC §4 / §5 |
| D7 | epoch and rollback record | On read-write mount `epoch += 1`, `mount_count += 1`; read-only mount unchanged; record written atomically to `%LOCALAPPDATA%\qzsfs\<uuid>.json`; **present but unparsable → refuse to mount**, absent → allow with a warning | SPEC §10 |
| D8 | Error code table | Merge into one table in `docs/ERRORS.md`: exit codes 0–9 + QZSFS errno mapping + QZSBOX 0–7 ownership | ERRORS |
| D9 | "Developer Mode" in M5's mount prerequisites | **Delete the prerequisite.** The original design assumed "Windows needs Developer Mode to create symlinks", but QZSFS symlinks are just a target string in the inode, creation inside the volume goes through WinFsp callbacks, and never reaches NTFS's privilege gate. Changed to: mounting does not check; only a failing symlink creation inside the volume returns `EPERM` with a message. **M5 must measure "Developer Mode off + creating links inside the volume succeeds"**; if it does not hold, put the prerequisite back | SPEC §10 / ERRORS §2 |

### D1 STRIDE = 4124 B is not a multiple of 4 KiB (QZSFS §4.1)

`4124 = 4 × 1031`, merely 4-byte aligned — neither a multiple of 512 (LBA) nor of 4096 (page). The real problem is not the 0.68% space overhead but that **every block necessarily straddles two 4 KiB pages** (4124 > 4096). Six consequences follow:

| # | Problem | Mechanism | Consequence |
|---|---|---|---|
| P1 | Random-write amplification ~2× | Writing block k requires read-modify-write of two pages; NVMe LBA is 512 B, and 4124 spans 9 sectors with partial head and tail | §8.1's 4K random write ≥10k IOPS becomes essentially unreachable |
| P2 | Sparse degradation | Host sparse holes are page-granular; neighbour blocks live in the pages at both ends of a zero block | An isolated block occupies 8 KiB instead of 4.1 KiB; the `du` far below nominal capacity acceptance becomes distorted |
| P3 | Contradicts §12 acceptance | "Writing N blocks increases physical usage by about `N × 4124 B`" cannot hold under page-granular allocation | Either change the format or change the acceptance wording |
| P4 | **Both superblocks on one page** | SB A at 0, SB B at 4124, both inside the same 4 KiB page | A power cut may damage A and B together; "one intact copy at any moment" does not hold |
| P5 | Tear-write granularity becomes the page | One block write spans two pages, each holding half of a neighbour | The crash matrix expands by page rather than by block, and this class can only be hit with real power loss (qemu) |
| P6 | Propagates into the journal | Record frame `8+1+8+4+4124+16 = 4161`, so the 16 MiB region holds 4032 records, not 4096 | Both D5's capacity table and §4.1's layout table must change |

Options ("alignment" must first say to what: **page 4096** and **LBA 512**, not 64):

| Option | Approach | Overhead | Problems left |
|---|---|---|---|
| a | Stride 4160 (4 KiB + 64) | 1.5% | **Only 64 B aligned, neither page nor LBA** — not one of P1–P6 is solved, i.e. no change at all |
| a′ | Stride 4608 (4 KiB + 512) | 12.5% | LBA aligned, but each block still spans two pages: P1's page-level RMW, P2/P3's sparseness, and P4's same-page problem remain |
| **b** (recommended) | Move nonce/tag into a separate metadata region indexed by block number; data region in strict 4096 steps | 28 B/block (56 MiB on an 8 GiB volume) | One logical read takes two lookups; data and tag must share a journal transaction; `fsck` gains one consistency check |
| c | Keep 4124, change the acceptance wording | 0 | Accept P1–P6, degrade both performance and sparse goals, and turn P4 into a known risk |

**Recommend b.** The core reason is one sentence: **make "one block write = one page write" true again.** Once a block owns a page exclusively, a tear-write degrades into the binary question "this block is old or new", the two superblocks can each own a page and truly back each other up, and sparseness and IO alignment return to normal values. Nothing is degraded on the crypto side: AEAD nonces/tags are allowed to be stored detached anyway, and all RustCrypto libraries support it. The cost of b is enumerable (two lookups, same journal transaction, one more fsck check); P1–P6 are not.

**This decision fixes the journal frame length and the superblock layout and must be closed before the first line of `qzsfs-format`.**

### D2 Capacity definition (QZSFS §4.1 / §5.2 / §12)

- `--size 8G` → `total_blocks = 2²¹`, and per the current wording "image logical length = `total_blocks × 4124`" the `.bin` is actually **8,648,654,848 B (8.05 GiB / 8.65 GB)**. One sentence must nail this down, and `info` must show nominal capacity and physical length together, or the first `create` raises "why does an 8G volume occupy 8.65G".
- **16 TiB = 2³² blocks, exactly equal to §5.2's "at most 2³² blocks per key"**. It must say "`= 2³²` allowed, `> 2³²` rejected", otherwise the largest volume needs `rekey` right after creation.

### D3 `qzsfs info` has no passphrase but reports usage (QZSFS §10 vs §4.2 vs §5.3)

§10's `info` has no `-k` argument yet must output "nominal capacity, usage rate, key slot, cipher suite, profile"; but `total_blocks`/`free_blocks` live in the **encrypted body**. §5.3 then claims "the superblock's exposure includes the image's nominal capacity", contradicting §4.2's plaintext header field table. Only one of the three can be right.

**Recommendation**: put `total_blocks` and `image_uuid` together into the plaintext header (the `reserved` region, 48 B is enough); without a passphrase `info` reports only the plaintext header + physical usage, and other fields require `-k`. Then §5.3's statement holds and `info`'s default behavior is well defined.

### D4 Superblock "plaintext header / encrypted body / HMAC" boundary (QZSFS §4.2)

The plaintext header ends at 1072; where the encrypted body starts, where the AEAD's 12 B nonce is stored, which segments the AAD covers, whether `HMAC-SHA256(k_mac, …)` covers plaintext or ciphertext, and whether it sits inside or outside AEAD — none of this is defined yet. One ordering point must also be written down: `seq` is inside the encrypted body ⇒ **"take the copy with the larger seq" can only happen after unlocking**, which affects what `doctor`/`info` can decide up front.

### D5 journal capacity self-consistency (QZSFS §4.1 / §4.6)

The region is 16 MiB = 4096 blocks, but one record is ≈ `8+1+8+4+4124+16 = 4161 B`:

- 16 MiB ÷ 4161 ≈ **4032 records**, not 4096;
- conversely 4096 × 4124 = 16.11 MiB, also not 16 MiB.

The three numbers (region size / block count / frame length) cannot all hold at once. M0 must give the exact alignment value for the frame length and the threshold for "full watermark triggers checkpoint" — **and the frame length depends on D1's choice**.

### D6 Key slots and prefix derivation strings (QZSFS §4.3 / §4.5)

- `slot_hmac` only says "derived from that slot's KEK"; **without the `info` string there is no interoperability** — even the same person implementing twice would be incompatible. It must be fixed.
- Directory entries use `SIV(fold(name))` to derive the key and `SIV(name)` to store the display ciphertext. It must state clearly that "the folded encryption is only used to derive the key and never hits disk", and whether the two share the same AAD (currently AAD is `parent_inode ‖ dir_generation`; consistent in both places is fine, but it must be explicit).

### D7 When `epoch` increments and the local rollback record (QZSFS §5.4)

`epoch` participates in each block's AAD, so "when to +1" must be fixed (per mount? per checkpoint? doing both double-increments). The rollback record `$XDG_STATE_HOME/qzsfs/<uuid>.json` also needs its fields, write atomicity, and corruption handling (refuse to mount or warn) settled.

### D8 Merging the error code tables (QZSBOX appendix / QZSFS §10 / UI §4.6)

QZSBOX already defines 0–7; QZSFS has only `errno` with no exit-code table; UI §4.6 says "set uniformly by M0" without naming a file. **Merge into one table in `docs/ERRORS.md`**: `exit code → meaning → QZSFS errno mapping → QZSBOX code ownership`, shared by all three CLIs, with message snapshot tests keyed to it.

---

## 5. Reference environment and one-off actions

A Windows development box, with what each requirement means in practice. The right-hand column is a
reference configuration, not a description of one particular machine; the paths are the ones the
commands below assume.

| Item | Requirement | Reference configuration |
|---|---|---|
| rustc / cargo | available | 1.98.0-msvc, `rustup show` reports active (overridden by `rust-toolchain.toml`) |
| Default triple | must be msvc (`winfsp-sys` panics under gnu) | **both steps needed**: `rustup set default-host x86_64-pc-windows-msvc` (affects future installs) + `rustup default 1.98.0` (affects the current default toolchain). With only the first, `rustc -vV` still says gnu, because the default toolchain is `stable-x86_64-pc-windows-gnu`; inside the repository `rust-toolchain.toml` masks it, outside it blows up |
| VS 2022 Build Tools | required | 14.44.35207, `D:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools` |
| Windows SDK | required | 10.0.26100 |
| libclang | required (bindgen for `winfsp-sys`) | when missing, install LLVM 23.1.7 to `C:\Program Files\LLVM\bin` and set `LIBCLANG_PATH` as a user environment variable (3.0 GB, only for bindgen) |
| cargo tools | required | cargo-deny 0.22.3, cargo-audit 0.23.0, cargo-nextest 0.9.x |
| WinFsp | 2.x + Developer component | installed at **`D:\Program Files (x86)\WinFsp\`** (not on C:); from the 2026 release the layout is SxS, `InstallDir` and `SxsDir` are two registry values, and the `WinFsp.Launcher` service must be Running; `inc\winfsp\winfsp.h` and `lib\winfsp-x64.lib` must be present |
| Developer Mode | not required (see §7.1) | kept off: `AllowDevelopmentWithoutDevLicense = 0`. With it off, both ways of creating NTFS symlinks return 1314 and none lands; neither product nor tests depend on it |
| Privileges | non-admin is enough | installing WinFsp needs one UAC prompt |
| Disk | enough for an 8 GiB sparse image + 1 GiB data | tens of GB free on a data drive; **do not put images or crash tests on the system drive** |
| WSL | optional | needed only when there is no Linux partition; with a real Linux environment **do not install it**, see §7 |

Commands (phase 0, one by one):

```powershell
# run once within the first week
rustup toolchain install 1.98.0-x86_64-pc-windows-msvc --profile minimal --component rustfmt --component clippy
rustup set default-host x86_64-pc-windows-msvc   # key: the repo sets no triple, this step decides what gets installed later
rustup default 1.98.0                            # key: only this swaps the current default toolchain; without it rustc stays gnu
winget install LLVM.LLVM
setx LIBCLANG_PATH "C:\Program Files\LLVM\bin"
cargo install cargo-deny --locked; cargo install cargo-audit --locked; cargo install cargo-nextest --locked

# 1.98.0-gnu need not be installed: winfsp-sys's build.rs accepts only msvc and gnu+abi=llvm (dependency inventory §1.1)
# where items 1 and 2 go is in the §5 table (WinFsp lives on D:)
# 3 Developer Mode: **not required** (D9). The original documents treated it as a mount
#   prerequisite, on the grounds that "Windows needs it to create symlinks"; but this project's symlinks are only a target
#   string in the inode, creation inside the volume goes through WinFsp callbacks and never touches NTFS's privilege gate
#   (§7.1 has the controlled experiment). If M5 measures otherwise, put it back with the two lines below:
#   Settings → System → For developers → turn on "Developer Mode"
#   or in an admin PowerShell:
#   New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' `
#     -Name AllowDevelopmentWithoutDevLicense -Value 1 -PropertyType DWord -Force
#   verify: (Get-ItemProperty '...\AppModelUnlock').AllowDevelopmentWithoutDevLicense -eq 1
```

> Note: `rust-toolchain.toml` only sets `channel = "1.98.0"` (dependency inventory §1 explains why no triple is written). So **msvc takes effect via the machine's `default-host`, not via a repository file** — this step must be redone on a new machine and belongs in the README.

### 5.1 Linux side (the second platform, not an option)

The Strict Profile judges "the same image has the same operation set and the same results on both platforms", so the second platform is part of the mainline, not supplementary verification. The list is ordered by "when it is needed":

| When needed | What to install | Purpose |
|---|---|---|
| Phase 5 (M2) | `fuse3` `libfuse3-dev` `pkg-config` `base-devel` | Mounting |
| Phase 6 (M3) | `pjdfstest` (`make` after clone) | POSIX semantics comparison |
| Phase 8 (M4) | `qemu-system-x86` `libvirt` + a VM that can be `virsh destroy`ed | **the only vehicle for power-cut tests** |
| Phase 8 (M6) | `fio` `strace` `perf` | Performance and diagnostics |
| Phase 9 (M7) | `podman` (or docker) + `ubuntu:22.04` | Produce the deb (build baseline pinned at 22.04) |

**About qemu**: it does not run project code and takes no part in development. It has exactly one use in the whole project — **providing a machine whose power can be pulled at any time**. §3's negative acceptance requires 200 power cuts and 200 `kill -9`s, which cannot be done on a real machine: `kill -9` kills a process while the kernel page cache keeps writing back, so it cannot simulate power loss; and physically cutting power 200 times is impossible.

Three levels of handling, by cost from low to high:

1. **In-process fault injection** (done in phase 4, no external tools): a test wrapper in `qzsfs-device` returns `EIO` / drops / reorders at the N-th write and the M-th `fsync`. Largest coverage, reproducible, runs in CI.
2. **`dm-flakey`** (Linux block layer): drop all writes within a time window, then recover, and check `fsck`. Lighter than a VM, still goes through the real block layer and page cache.
3. **qemu + `virsh destroy`**: covers only what the other two cannot — real `fsync` completion semantics, host page-cache write-back order, and **sector-granular "half writes"**. If D1 keeps the unaligned 4124 stride, that "half write" really exists and someone must hit it.

Conclusion: **do not touch qemu before M4**; by then, if you do not want to keep a VM, 1 + 2 cover the acceptance, and qemu stays as an optional "cover the last unknown class" item.

How the two systems divide work, how code flows between them, the daily commands, and the six pitfalls are a separate document: **[DUAL-PLATFORM.md](DUAL-PLATFORM.md)**. Key points: phases 0–4 run the full case set on both ends (best place to exercise the rules); from phase 5 there is "only one side can run full acceptance" (M2's FUSE and 100k files); phase 8's power cuts happen only on Linux; CI only guards against regression and **cannot replace comparisons produced by each end**.

---

## 6. Day by day in week one

| Day | Content | Done when |
|---|---|---|
| **D1** | Toolchain download (background) → meanwhile create the empty workspace, `cargo generate-lockfile`, two-platform CI dry run, `cargo deny check` | One green pipeline; `cargo build` passes under both gnu and msvc |
| **D2** | M0-A: `docs/ERRORS.md` (D8), `deny.toml` aligned to the whitelist, `zeroize` / no-`unsafe` lints into crate-level `#![deny]` | `cargo clippy` fully green; every crate header has `#![deny(unsafe_code)]` |
| **D3** | Finalize D1 (STRIDE) and D2 (capacity definition), write them into the QZSFS §4.1 revision; write the `qzsfs-format` constants and offset tables | All struct `size_of` assertions green |
| **D4** | Finalize D3–D7; `docs/SPEC.md` chapters 1–5 (layout / superblock / key slot / block layer / inode); superblock and key-slot serialization + self-check | Empty-image golden hexdump generated and referenced by tests |
| **D5** | SPEC for directories and journal frames; QZSBOX SPEC proofread; `docs/THREAT-MODEL.md` merges the three threat models | M0 review checklist ticked item by item |

From week 2, enter phase 3 (QZSBOX M1).

## 7. Blockers and escalation paths

| Blocker | Trigger | Handling | Blocks mainline? |
|---|---|---|---|
| WinFsp install needs admin | every install/upgrade | one UAC prompt; if it fails, proceed with a directory mount or pure CLI. A system restore point is created automatically before installing; the 2026 release uses the SxS layout, with `InstallDir` and `SxsDir` as two values | No (blocks only M5) |
| Cross-platform byte-level comparison (product axis: Windows 11 22H2+ / Ubuntu 22.04+ / KDE Plasma 6, three equal implementations; development axis: development happens mainly on Linux) | after each golden set is produced | develop on Linux and produce the golden there first; once Windows/Arch are ready, run the same golden set to recheck hashes. Do not mix the two axes: the product is three equal platforms, the process is Linux-first development; there is no "primary platform / second platform" | No (does not block Linux-side progress) |
| Low free space on the system drive | M3 writes 1 GiB, M4 200 crashes | put images and test data on a data drive or the Linux partition | No |
| D1 choosing b changes journal frames | phase 2 | close it together with D1, do not leave it to phase 6 | Yes |
| Whether WinFsp byte locks can be disabled | M5 verification item | if they cannot, document it in `info` and the docs as the only non-equivalent point | No |
| Argon2id 256 MiB fails on a low-spec machine | phase 4 | do not change parameters; suggest a key-file slot instead | No |

### 7.1 Symlinks and Developer Mode

**Conclusion (engineering decision)**: Developer Mode stays off.

- Turning it off **does not affect this project**: product code never calls `CreateSymbolicLink` (a symlink target is just a string in the inode; on Windows, WinFsp answers reparse-point requests); semantic tests such as `pjdfstest` all run on the mounted volume, never through NTFS
- **Test fixtures must never depend on NTFS symlinks**. When genuinely needed there are only two ways: temporarily turn Developer Mode back on, or run as administrator
- **Zero fallbacks in product code**. Not one line of "probe whether the file exists after an error" — that welds environment quirks into the product
- **`env_precheck` reports environment capability without blocking**: can create → record `symlink=available`; reports 1314 and nothing was created → record `symlink=unavailable(reason: dev-mode-off)` and continue, because fixtures do not take that path

Two pitfalls to know before re-enabling Developer Mode: ① Huorong HIPS makes `CreateSymbolicLink` return bogus codes (the wrong code varies by volume); the criterion must be "can it be read through", not the return value, and this interference appears only with Developer Mode on; ② when assembling `REPARSE_DATA_BUFFER` yourself, `SYMLINK_FLAG_RELATIVE = 1` in `Flags` means a relative path, so pairing it with an absolute path requires 0 — writing 1 yields a structurally valid but unopenable dead link (`Get-Item` shows `LinkType=SymbolicLink` and everything looks fine, while `type` reports file not found).

Also: adding an antivirus exclusion is still optional, with speed as the only reason left — `target/` produces hundreds of MB of new files per round, and real-time scanning of each one makes incremental builds more than twice as slow. That is not the same as "turning protection off" and affects no acceptance.

---

## 8. How this document maps to existing ones

| This document | Source |
|---|---|
| Phases 1–2 | QZSFS §11 M0, QZSBOX §11 M0, UI §4.6 |
| Phase 3 | QZSBOX §11 M1–M3 (M4 merged in) |
| Phase 4 | QZSFS §11 M1 + new `mini-mkfs` |
| Phases 5–9 | QZSFS §11 M2–M7 (journal moved to M3) |
| Phase 10 | UI §7 G1–G4 |
| §3 negative acceptance | QZSFS §12, QZSBOX §12, UI §8, rule 1.3 |
| §4 D1–D9 | QZSFS §4.1–4.6, §5.2–5.4, §5.3, §7.4.3, §10; QZSBOX appendix; UI §4.6 |
| §5 environment | Dependency inventory §1–§6 |
| Dual-system division after §5.1 | See also [DUAL-PLATFORM.md](DUAL-PLATFORM.md) |
| §7 blockers | QZSFS §13, QZSBOX §13, UI §9, dependency inventory §4 |

---

## Revision history


- **v0.1** — first draft. Source document versions: Outline v0.5 / QZSFS v0.8 / QZSBOX v0.6 / UI v1.7 / Dependency v0.2.