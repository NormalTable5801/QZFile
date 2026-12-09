# Cross-Platform Remediation Plan (v0.4)

> This document turns the divergences found in the 2026-12-08 **read-only cross-platform review** into an executable, acceptable, batch-mergeable list.
> The judgment standard follows Dual-System Development §8: **green CI ≠ both ends agree**; only conclusions drawn from comparing each end's own artifacts count.
>
> **v0.4 change**: adds F14 "first Linux mount experience". It did not come out of the review — it came from **a collaborator's first real mount
> on Linux**, where four problems chained into a "needs a human teacher" path, and the first error message pointed
> in exactly the opposite direction. See §2 F14.

---

## 0. Current state and three principles

**Structural baseline (review conclusion)**

- Of 16 crates, 9 have **zero platform `cfg`**: `qzsfs-format / crypto / journal / mkfs / core`, `qzsbox-format / crypto / core` (after deleting the two empty shells `qzsfs-tests` / `qzsbox-tests` on 2026-12-08, this changed from 18/10 to 16/9);
- Platform forks exist in only 3 places: `qzsfs-fuse` (`cfg(unix)`), `qzsfs-winfsp` (`#![cfg(windows)]`), `qzsfs-control` (AF_UNIX ↔ named pipe, implemented in pairs);
- The format layer is fully explicit little-endian (`to_le_bytes` / `from_le_bytes`, 160-odd sites), and `.gitattributes` uses `* -text` to prohibit newline and encoding conversion globally.

**Conclusion**: for "Windows 11 x64 + Linux x64" this is engineering-grade cross-platform; for any other target it is **not portable**, and the current style makes ports "compile fine, behave wrong". Remediation targets only the former and does not expand the platform matrix.

**Three principles (the criteria for every change here)**

1. **The same assertion must run on both ends**, otherwise it protects only half. A check valid on one side must either be added to the other side or downgraded to "known uncovered" and written into the docs.
2. **Write platform checks as `cfg(windows)`, never `cfg(not(unix))`**. The latter treats "unknown platform" as Windows — the most insidious wrong semantics today.
3. **Capabilities that cannot be delivered must be reported explicitly**; no empty implementation pretending to succeed (which is exactly H3's state on Windows now).

---

## 1. Batches (master table)

| Batch | Item | Goal | Depends on | Effort | Gate delta |
|---|---|---|---|---|---|
| **1 Semantics correction** | F1 | `cfg(not(unix))` → `cfg(windows)` + `compile_error!` | — | 0.5 h | Three-platform `check` behaves as expected |
| | F2 | `deny_dump` returns an explicit status, visible to `doctor` | — | 2 h | Unit tests on both ends |
| | F3 | Document the three "cannot do"s | — | 1 h | Doc diff matches code line numbers |
| **2 Security parity** | F4 | Explicit DACL on the Windows named pipe | F1 | 0.5 d | Pipe DACL reads back as `D:P(...OW SY BA)` |
| | F5 | Windows H3 (process object DACL, mitigation level) | F2 | 1–1.5 d | `doctor` reports `mitigated` |
| | F6 | `security-check.ps1`, four sections | F4 | 0.5 d | CI `windows-2022` runs it |
| **3 Test parity** | F7 | Extract the protocol golden into platform-neutral pure functions, run on both platforms | — | 1 d | Windows test-count lower-bound assertion |
| | F8 | Rerun the 8 GiB whole-image golden on Windows | — | 0.5 d | Same BLAKE3 as Ubuntu/Arch |
| | F9 | CI empty-shell detection (count floor / explicit zero) | F7 | 0.5 d | Commenting out one `#[test]` turns CI red |
| **4 Functional parity** | F10 | Windows session liveness criterion (lock file) | F4 | 0.5 d | `status` self-cleans after a kill |
| | F11 | Move the write-back cache down into `qzsfs-core`, shared by both backends | F10 | 1–2 w | `crash-200` all green + W2 performance |
| | F12 | Windows packaging (zip first, MSI later) | — | 1 d | Unzip and run on a clean VM |
| | F13 | `gate.ps1` aligned with `gate.sh` | — | 0.5 d | CI's Windows job calls it |
| **5 First-mount experience** | F14 | Mount point owned by the product + preflight moved earlier + error classification + Ctrl-C wrap-up | — | 1 d | A new VM user mounts without reading docs; no dead mount after Ctrl-C |

**Batches 1 and 2 can land today**; batch 3 is one day; F11 gets its own branch and its own review round, never mixed with others.
**F14 is done** (code blocks A/B/C plus this document); the second batch's B-signal and D changes alter exit behavior and require rerunning
`gate.sh` / `gate.ps1` and `crash-200`.

---

## 2. Item by item

### F1 Precise platform checks (best value, zero behavior change)

**Current state**
`qzsfs-control/src/lib.rs` has 24 platform checks, 11 of them `#[cfg(not(unix))]` (491/499/502/510/516/523/610/617/655/672/688), likewise `is_mounted` (224) and `kernel_mounts` (231); `qzsfs-unlock/src/main.rs:96` too. Those branches contain **Windows logic** (check the drive letter, `\\.\pipe\`, `interprocess`). On macOS they compile fine and then: `is_mounted` checks `Path::exists("/Volumes/…")`, `kernel_mounts` is always empty, the control channel uses a named pipe.

**Fix**
1. Change every `cfg(not(unix))` → `cfg(windows)`; same for `qzsfs-unlock`'s non-unix branch.
2. Add one line at the top of `lib.rs` / `main.rs` in `qzsfs-control`, `qzsfs-cli`, `qzsfs-fuse`, `qzsfs-winfsp`, `qzsfs-gui`:
   ```rust
   #[cfg(not(any(target_os = "linux", windows)))]
   compile_error!("QZFile only supports Windows and Linux (docs/DUAL-PLATFORM.md §1)");
   ```
   **Note the guard is not `not(any(unix, windows))`**: macOS / *BSD are also `unix`, and that form would let them in, ending with a pile of `E0308` instead of one human sentence.
3. Add a line to `docs/DEPENDENCIES.md` §2: "platform range: `x86_64-pc-windows-msvc` / `x86_64-unknown-linux-gnu`; other targets are rejected at compile time".

**Acceptance**
- `cargo check --workspace` still green on both ends;
- after `rustup target add aarch64-apple-darwin`, `cargo check --workspace --target aarch64-apple-darwin` **must emit that `compile_error!`**, not "compile fine".

**Risk**: very low. The only "side effect" is exposing platforms that `not(unix)` used to sweep along as compile errors — which is the point.

---

### F2 H3 must not silently succeed on Windows

**Current state**
`qzsfs-device/src/lib.rs:17-32`: Linux calls `prctl(PR_SET_DUMPABLE,0)`; the non-Linux path is an empty block with the comment "no pretending here". But `dumpable()` (36-48) returns `true` on non-Linux — callers read "dumping still allowed", indistinguishable from Linux's semantics, and cannot tell "not done" from "done but failed".

**Fix** (one more level than the original proposal: `Mitigated`)
```rust
pub enum Harden { Applied, Mitigated, Unsupported, Failed(&'static str) }
pub fn deny_dump() -> Harden
pub fn dumpable() -> Option<bool>   // None = platform unsupported
```
- The call sites before opening a volume in `qzsfs-fuse` and before mounting in `qzsfs-winfsp` `match` on the return value;
- `qzsfs doctor` gains a `[hardening]` section: `applied` / `mitigated` / `unsupported` / `failed`; `dumpable` appears only on Linux.

**Acceptance**
- Windows: `qzsfs doctor`'s `[hardening]` section reports `mitigated`;
- Linux: still `applied`, `deny_dump_turns_the_flag_off` stays green;
- One unit test per end asserting the return value rather than the side effect.

**Risk**: the signature change touches 3 call sites with no behavior change; under `expect_used = warn`, do not casually `unwrap`.

---

### F3 Write the "cannot do"s into the threat model, not into the review record

**Fix**
- Add three rows to the leak-surface table in `docs/THREAT-MODEL.md`:
  - H2 anti-screenshot: **Windows only** (`SetWindowDisplayAffinity`); Linux has no equivalent, and under X11 the passphrase mini-window can be captured;
  - H3 dump prevention: **Linux only** (`prctl`); on Windows it is a mitigation or unimplemented;
  - Name domain: **UTF-8**; the FUSE side returns `EINVAL` for non-UTF-8 names (`qzsfs-fuse/src/lib.rs:515`).
- `docs/TEST-PLAN.md`: change `pjdfstest`'s "non-UTF-8 names" from a failure item to **known not applicable**, with the reasoning line numbers.

**Acceptance**: every "cannot do" in the docs points at a concrete code line; the next review need not rediscover it.

---

### F4 Explicit DACL on the Windows named pipe

**Current state**
`qzsfs-control/src/lib.rs:621-632`:
```rust
let inner = ListenerOptions::new().name(name).create_sync()?;
```
No security descriptor is set, so the pipe uses the default DACL. Yet the Unix side (`lib.rs:401-423`) is **explicit** — a `0700` directory + a `0600` socket — pinned line by line in section 1 of `scripts/security-check.sh`. Result: the same security assertion holds only on Linux.

Also, `ensure_dir` (109-114)'s `set_permissions(0700)` is inside `cfg(unix)`, and the Windows branch does nothing.

**Fix** (no new download — `interprocess 2.4.11` already ships the module; `widestring` was already in its dependency tree and becomes a direct dependency this round)
```rust
use interprocess::os::windows::local_socket::ListenerOptionsExt;   // not os::windows::ListenerOptionsExt
use interprocess::os::windows::security_descriptor::SecurityDescriptor;
use widestring::U16CString;

// D:P = protected DACL (no inheritance from the parent); OW=current user, SY=SYSTEM, BA=Administrators
const PIPE_SDDL: &str = "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)";
let sddl = U16CString::from_str(PIPE_SDDL)?;
let sd = SecurityDescriptor::deserialize(&sddl)?;
let inner = ListenerOptions::new().name(name).security_descriptor(sd).create_sync()?;
```
(`SecurityDescriptor::deserialize` takes exactly an SDDL string, see `src/os/windows/security_descriptor/owned.rs:55`; confirm the API shape with a `cargo check` first.)

**Acceptance**
- New Windows unit test: `connect` to the same pipe with a restricted token (identities other than `OW`) **must** get `ACCESS_DENIED`;
- `accesschk -q \\.\pipe\qzsfs-<id>` lists only the current user / SYSTEM / Administrators;
- The Linux `security-check.sh`'s original 7 sections stay byte-for-byte unchanged and green.

**Risk**: a wrong SDDL makes even the GUI unable to connect — `OW` must be there; a protected DACL (`D:P`) disables inheritance, which is exactly what we want. **After this change, run one real GUI mount**, not just unit tests.

---

### F5 Windows H3: say clearly that it is not an equivalent

**Current state**: same as F2; the Windows side has no dump protection at all.

**Fix (two levels, pick one; the full level is recommended)**
- Minimum level = F2, explicit reporting only.
- Full level: `GetCurrentProcess` + `SetSecurityInfo(SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, …)`, granting `PROCESS_ALL_ACCESS` to the current user / SYSTEM / Administrators and revoking everyone else.
  - **`PROTECTED_DACL_SECURITY_INFORMATION` must not be omitted**: with only `DACL_SECURITY_INFORMATION`, the `P` in the SDDL is dropped and reads back as `D:(A;;…)`, losing the protected semantics.
  - `SetHandleInformation(HANDLE_FLAG_INHERIT, 0)` is unnecessary: process pseudo-handles are not inheritable anyway, so it would be a no-op.

**One sentence that must go into the docs**: Windows has **no** equivalent of `PR_SET_DUMPABLE`. Administrators / `SeDebugPrivilege` can still dump; this level only "raises the bar", it does not "forbid". The threat model must record it as a mitigation, not as closed.

**Acceptance**
- Normal privileges: `procdump -ma <pid>` → access denied;
- Admin privileges can still dump (**this is expected behavior and must be written into the test comment**, not treated as a bug);
- `qzsfs doctor` reports `h3=mitigated`, not `applied`.

**Risk**: the `cfg(windows)` section of `qzsfs-device` needs `windows-sys` (`Win32_Security` / `Win32_System_Threading` / `Win32_Foundation`), which must be synced into `docs/DEPENDENCIES.md` §3's whitelist and `deny.toml` per discipline. Under `unsafe_code = deny`, use a local `#[allow(unsafe_code)]` with a SAFETY comment, the same style as the `prctl` site.

---

### F6 `security-check.ps1`

**Current state**: of the 14 scripts in `scripts/`, only `crash-smoke.ps1` is PowerShell; all 7 sections of `security-check.sh` are assertions that only hold on Linux.

**Fix**: add `scripts/security-check.ps1` with 4 sections to start:
1. The pipe DACL contains only `OW/SY/BA` (`accesschk` or `Get-Acl`);
2. The session directory is under `%TEMP%` and `icacls` output contains no `Everyone`;
3. `qzsfs info --porcelain` output contains no key material (reuse the Linux version's string assertions);
4. The pipe name disappears after `cancel` (`[IO.Directory]::GetFiles("\\.\pipe\")` — not `Get-ChildItem`, which is slow).

**Acceptance**: exit-code semantics match the `.sh` version; the CI `windows-2022` job calls it.

---

### F7 The protocol golden must run on both platforms

**Current state**
`crates/qzsfs-control/tests/contract.rs:15`: `#![cfg(unix)]`, so **the whole file** (golden bytes, split packets, coalesced packets, bad frames — four classes) is 0 cases on Windows. The Windows side has only one `named_pipe_roundtrip` at `lib.rs:722`. The protocol is shared by backend / CLI / GUI, and pinning bytes on one end pins only half.

**Fix**: split encoding/decoding out of the I/O (**no behavior change**; move the logic of `write_line` / `read_line` in `lib.rs:534-560` directly):
```rust
pub fn encode_line<T: Serialize>(v: &T) -> io::Result<Vec<u8>>;
pub fn decode_line(bytes: &[u8]) -> Result<Option<Command>, LineError>;
```
- `Conn`'s two methods call them;
- Golden assertions compare bytes against `encode_line`'s output → remove `#![cfg(unix)]` from `contract.rs`;
- The socketpair-dependent cases move to `tests/unix_stream.rs`, which keeps `#![cfg(unix)]`.

**Acceptance**
- `cargo test -p qzsfs-control` on `windows-2022` has at least as many cases as the current golden count (write the number into CI);
- On Linux, `cargo test --workspace`'s total count does not decrease;
- Split / coalesced / oversized / bad-JSON all green on both ends (the existing cases cover them — do not delete them).

**Risk**: medium-low. The only real risk is that `take(64 KiB).read_line`'s buffering semantics regress during the split — those four cases exist to prevent exactly that.

---

### F8 Rerun the 8 GiB whole-image golden on Windows

**Current state**: `docs/DUAL-PLATFORM.md:261` states plainly that Windows did not run it (the environment blocked writing 8 GiB). "Whole-volume byte-identical" currently has evidence from Ubuntu / Arch only; Windows has 64 MiB.

**Fix**: a separate job or manual checklist item:
```powershell
$env:QZ_GOLDEN_8GIB = '1'
cargo test --release -p qzsfs-mkfs
```
Requires ≥ 12 GiB free; on failure follow the §5 troubleshooting order first (① `git status` for CRLF ② `rustc -vV` commit ③ generation parameters), do not start by reading code.

**Acceptance**: passes against the same `empty_8gib.blake3` as Ubuntu/Arch (one hash; any difference is red).

---

### F9 CI empty-shell detection

**Current state**: `qzsfs-fuse` having 0 tests on Windows is **by design**; but "0 by design" and "forgot the `cfg`" look identical in CI results.

**Fix**: CI runs `cargo test --workspace -- --list` per platform, and a script counts and asserts:
- Linux total ≥ N, and `qzsfs-fuse` > 0;
- Windows total ≥ M (M must include the `qzsfs-control` golden count and the presence of the `qzsfs-winfsp` build artifact);
- **Explicitly assert** `qzsfs-fuse` is 0 cases on Windows (turn the "empty shell" into a checked fact rather than an unnoticed coincidence).

**Acceptance**: comment out one `#[test]` on purpose and CI must go red. Thresholds may only be raised; lowering requires a written reason.

---

### F10 Windows session liveness criterion

**Current state**
`qzsfs-control/src/lib.rs:254-266`: `pid_alive` always returns `true` on non-Linux (comment: "better to reconnect once more"). Consequence: `prune_stale` never clears stale sessions on Windows — a force-killed backend leaves a dead record in `status` / the GUI's left column.

**Fix** (recommended, zero new dependencies): the backend holds `<id>.lock` **exclusively** at startup:
```rust
use std::os::windows::fs::OpenOptionsExt;
let lock = OpenOptions::new().create(true).write(true).share_mode(0).open(&lock_path)?;
```
- Liveness = try to open exclusively: **cannot open = alive, can open = dead**, then delete the session file and the lock file;
- `pid_alive`'s Unix branch (`/proc`) is untouched;
- `prune_stale` calls a per-platform criterion instead of letting `pid_alive` pretend to return `true`.

**Acceptance**: on Windows `mount` → force-kill the backend → the next `qzsfs status` no longer lists it; a unit test spawns a process that exits immediately to cover the "dead" branch. On Linux, `security-check.sh`'s "nothing left after cancel" stays green.

**Risk**: the lock file and `interprocess`'s `AddrInUse` are two different signals (one judges the process, the other the pipe name); do not let them overwrite each other's verdicts.

---

### F11 Move the write-back cache down into `qzsfs-core`

**Current state**
`qzsfs-fuse/src/lib.rs` has the write-back cache, read-ahead, `flush_all`, and the `destroy` flush; `qzsfs-winfsp/src/lib.rs:7-10` states outright "no write-back cache; `write` goes straight to core". This is **functional** asymmetry between the two ends, not just performance.
Historical numbers (README, G2b): Windows 1 GiB write ≈102 MiB/s, read ≈182 MiB/s; Linux is affected by the same cache.

**Fix**: build `WriteCache` in `qzsfs-core` (dirty page table + flush policy + explicit `fsync` boundaries), make the fuse backend call it, and wire in the winfsp backend. **Commit-point semantics must not change** — "M3 write path: journal → home → superblock, each fsync'd" in `docs/KICKOFF-PLAN.md` and `crash-200`'s conclusions hang on that boundary.

**Acceptance**
- Linux `scripts/crash-200.sh` still all green (hard gate);
- Windows `mount_smoke --ignored` W2's 1 GiB write reaches ≥ 60% of the Linux baseline;
- `fsck -n` 0 issues on both ends;
- `docs/PERF.md` gains a two-end parity table.

**Risk**: **high** (crash consistency). Own branch, own review round, own QEMU smoke, not mixed with others. If not done soon, promote "Windows has no write-back cache" from a code comment into `PERF.md` and the threat model, so it is a **known trade-off** rather than an **undiscovered difference**.

---

### F12 Windows packaging

**Current state**: `packaging/` has only `PKGBUILD`; `scripts/` has deb / AppImage, and the Windows side produces nothing. `docs/DUAL-PLATFORM.md` §2 schedules "zip / MSI" in phase 9.

**Fix**: start with `scripts/package-zip.ps1` (portable directory + zip: `qzsfs.exe`, `qzsbox.exe`, `qzsfs-winfsp.exe`, `qzsfs-unlock.exe`, the GUI, docs), with `cargo-wix` MSI later.

**Constraints** (README licensing section; do not trip): WinFsp may only be listed as a **prerequisite** and must not be bundled; `winfsp` / `winfsp-sys` are GPL-3.0 statically linked into the artifact — no distribution means nothing to handle, but any external release requires a LICENSE and third-party notices first.

**Acceptance**: clean VM, unzip → `qzsfs info` runs → after installing WinFsp, `mount S:` succeeds → `fsck -n` clean.

---

### F13 `gate.ps1`

**Current state**: `scripts/gate.sh` has four gates (fmt / clippy / test / deny), and on Windows they can only be typed by hand; CI runs hand-written steps, which is **not the same command** a developer types locally — that is a drift source in itself.

**Fix**: add `scripts/gate.ps1` with four switches matching `--with-golden` / `--with-scale`; the CI Windows job calls it.

**Acceptance**: introduce one clippy warning on purpose and `pwsh scripts/gate.ps1` exits non-zero; in normal state its verdict matches `gate.sh`.

---

### F14 First Linux mount experience (mount point, errors, signals)

**Where this came from**: not from the review, but from a collaborator's first mount on Linux, where **four traps hit in a row**.
None was an environment problem; all were product defects; and the first trap's error message pointed him in exactly the opposite direction
(he went to check `/dev/fuse` and `/usr/bin/fusermount3`, and both were present).

**The real case (recorded verbatim so the next person does not repeat the walk)**

```text
$ qzsfs mount vault.qzs /mnt/d
挂载 vault.qzs → /mnt/d（只读）
  后端 ./qzsfs-fuse
控制通道：/run/user/1000/qzsfs/1234-1765000000.sock（会话 1234-1765000000）
挂载失败：No such file or directory (os error 2)（需要 /dev/fuse 与 fusermount3）
```

Three log lines, three misdirections:

1. `(os error 2)` actually came from `fuser 0.16`'s first mount step `mountpoint.canonicalize()?`
   (`fuser`'s `mnt/fuse_pure.rs:38`) — **`/mnt/d` did not exist**. Nothing to do with `/dev/fuse`.
2. `(needs /dev/fuse and fusermount3)` is a **hard-coded string** (originally `qzsfs-fuse/src/main.rs:293`),
   independent of `ErrorKind`, so it said the same thing for every failure.
3. `control channel: … (session …)` was printed before `mount2` — the session really had started, so the line itself is not wrong,
   but it looks like "already mounted" and contradicts the failure on the next line.

**Four defects (all product defects, none environmental)**

| # | Symptom | Root cause | Handling |
|---|---|---|---|
| 1 | The user has to `mkdir` the mount point | A Linux mount point must be an **existing empty directory**; `fusermount3` does not create it, and the CLI forwarded the path verbatim (originally `qzsfs-cli/src/mount.rs:53`) | The product now owns the mount point: an explicit path gets `create_dir_all`; if omitted, it picks a temp directory |
| 2 | The error message is fixed and misleading | The original `main.rs:293` ignored `ErrorKind` | Classify by `ENOENT` / `EPERM|EACCES` / `EBUSY` / `EEXIST`, and check "does the mount point exist" first |
| 3 | Session starts before the failure | `Session::start` ran before `mount2` | Move preflight earlier (`/dev/fuse` openable, `fusermount3` available, mount point writable); start the session only when all three pass |
| 4 | `Ctrl-C` breaks the mount | Zero signal handling in the repo; killed by `SIGINT` → `Drop` never runs, `umount2` never called → the kernel leaves a dead `Transport endpoint is not connected` mount | `sigaction` for `SIGINT|SIGTERM|SIGHUP` (`SA_RESTART`), the handler only sets a flag, a 100 ms polling thread runs exactly the same wrap-up as `qzsfs unmount`; a second `Ctrl-C` goes straight to `umount2(MNT_DETACH)` |

**Fix (three blocks A/B/C, landed)**

A. `crates/qzsfs-cli/src/mount.rs`, `main.rs` — **the mount point is owned by the product**

- `mount <volume> [mountpoint]`: the mount point is now optional.
- Default resolution order: `$QZSFS_SESSION_DIR/mnt/<volume stem>-<6-digit fingerprint>` (if set, it wins — used by tests and gates)
  → `$XDG_RUNTIME_DIR/qzsfs/mnt/…` →
  `$TMPDIR/qzsfs-<uid>/mnt/…` → `~/.local/share/qzsfs/mnt/…`.
  The first one that can be created is used; only when all three fail does it error out, with a complete command telling the user to "specify one".
- **Fingerprint = the first 6 characters of `blake3(volume absolute path)`**, containing no environment information (reasoning below).
- Explicit path missing → `create_dir_all`; when that fails, say **what → why → what to do**
  ("mount point unusable: … / the parent directory is not writable, or directories are not allowed here / try a writable one: …").
  Code numbers are appended only when unrecognizable: `mkdir` on `/proc` returns `ENOENT`, and dumping that at the user
  only sends them to check `/dev/fuse` — F14's lesson exactly.
- Mount point directory separated from the socket directory: the socket stays in `…/qzsfs/`, the mount point in the `…/qzsfs/mnt/` sublevel.
- Mounting the same volume twice → refuse (exit code 7), suggesting "already mounted at `<path>`, unmount first".
  **No `-2` suffix**: two write-back caches overwriting each other must be blocked.
- After unmount: if the directory was created by this process and is empty → delete it.
- The parent `qzsfs mount` ignores `SIGINT` (on Windows `SetConsoleCtrlHandler(NULL, TRUE)`) and only
  `wait`s for the child's exit code, leaving all wrap-up responsibility to the backend.

B. `crates/qzsfs-fuse/src/main.rs` — order, errors, signals

- `preflight` moves before `Session::start` **and before opening the volume**: a bad environment should not ask for a passphrase first.
- Error classification replaces the fixed message (`mount_error_hint`); `--control-only` is exempt from the three checks (it does not mount the kernel).
- Signal wrap-up: `static SHUTDOWN: AtomicBool` + `sigaction`; the existing 100 ms polling thread also reads this flag.
- This crate has no `#[cfg(windows)]` branch — it is an empty shell on Windows (`main` just `exit(2)`).

C. `crates/qzsfs-winfsp/` — align semantics on both ends

- `SetConsoleCtrlHandler`, the handler only sets a flag and returns `TRUE` (`CTRL_CLOSE` has only a 5 s window and must not block).
- `Cargo.toml`: add the `Win32_System_Console` feature to the `windows` crate.
- The path after `CTRL_C` matches `qzsfs unmount`: detach the drive letter (`drop(host)`) → reply `bye` → exit code 0.

**Debate points on "default mount point in a temp directory, fingerprint in the name"**

- **Right direction**: `$XDG_RUNTIME_DIR` needs no sudo, is cleaned on logout, and is isolated per uid — the same idea as
  auto-picking an idle drive letter on Windows ("the location" should not be the user's burden).
- **The hash input may only be the volume**, never time / timezone / location / desktop environment:
  - uniqueness is already guaranteed by "uid + volume file + no double mount", so those add no discrimination;
  - input entropy would be too low: a few hundred cities × a dozen DEs × minute-granular time ≈ 4.3 million combinations, which `blake3`
    enumerates in seconds, so "irreversible" does not hold here;
  - the path ends up in `ps`, `/proc/mounts`, shell history, logs, and screenshots. Encoding the location is **permanent residue**,
    and a stable correlatable identifier — a privacy problem, not fastidiousness.
- The observation "it does not change during a mount" is correct (the fingerprint is computed once at mount time), but the counter-argument
  is not "it would change" — it is **useless and harmful**. Short, no naming decisions, no collisions — all achievable by hashing only the volume path.

**Acceptance**

- Clean VM: `qzsfs mount vault.qzs` succeeds with one command, no `mkdir`, no docs, no sudo;
- An `/mnt/d`-style path: reports "mount point unusable: … the parent directory is not writable, or directories are not allowed here" with a
  command that can be copied as-is, instead of dumping `os error 2` at the user (measured in a QEMU guest: `mkdir` on `/proc`
  really returns `ENOENT`, whose `ErrorKind` differs completely from EACCES — an errno branch cannot fix it);
- Mounting the same volume twice: exit code 7, with the current mount point in the message;
- `Ctrl-C` while mounted: the mount point disappears from `/proc/self/mountinfo` immediately, and `qzsfs-fuse` exits 0;
- Windows: `qzsfs mount D:\v.qzs` auto-picks a drive letter; `Ctrl-C` while mounted makes the drive letter disappear and leaves no session in `status`.

**Risk**: medium-low. A wrong signal path means "pressing it does nothing", so the second `Ctrl-C` must have a fallback (added);
automatic deletion of the mount point directory happens only when this process created it and it is empty, so nothing of the user's is deleted.

---

## 3. Negative acceptance (what each item plugs)

Following Kickoff Plan discipline 1.3: every change must answer "without it, what fails silently".

- F1: without it, macOS compiles fine and `status` forever shows "not mounted".
- F4: without it, another user on the same machine can connect to the control channel and send `cancel` / read `stat`.
- F7: without it, renaming a protocol field goes red only on Linux, with zero warning on Windows.
- F9: without it, a crate whose `cfg` is wrong drops to 0 tests and CI stays green.
- F10: without it, every force-killed backend on Windows leaves a permanent dead record in the GUI.
- F14:
  - without automatic mount point creation, a new user's first mount is always `os error 2`, and the message sends them to check
    `/dev/fuse` (which really happened this time);
  - without error classification, "mount point does not exist" and "fuse3 not installed" look identical in the log;
  - without preflight, the log says "session started" and then "mount failed", making readers think the first half was success;
  - without signal wrap-up, after `Ctrl-C` `umount` reports `Transport endpoint is not connected`
    while the user thinks "it already exited" — and that dead mount makes the next mount fail with `EBUSY`.

## 4. Not-doing list (cheaper to write down than to say "later")

1. **Do not chase macOS / BSD**: no backend, no acceptance environment; rejected explicitly by `compile_error!`.
2. **Do not chase ARM / 32-bit**: outside the support matrix. The `.bin` format is LE with fixed widths and theoretically portable, but without acceptance it is as good as unsupported.
3. **No anti-screenshot on Linux**: X11 has no trustworthy API; a fake one is worse than none. Record it in the threat model only.
4. **Do not widen the name domain to arbitrary bytes**: widening breaks UTF-16 isomorphism on the WinFsp side, at a cost above the benefit.
5. **No new `cfg(not(unix))`**: treated as a lint-level defect in review; its presence is a bug.

## 5. Order and reasons

```
F1 ─┬─> F4 ─> F6
    └─> F2 ─> F5
F7 ─> F9
F10 ─> F11
F14 ─>（A+B+C together, before F12's packaging acceptance）
F12 / F13 can run in parallel
```

Reasons:
- F1 goes first because it turns "unknown platform" from a runtime error into a compile error, and only then can every later `cfg` be touched safely;
- F4/F6 go before F5 because a DACL is the kind that **can be pinned by unit tests**, whereas H3 can only test "the bar got higher";
- F7 goes before F9 because "count floor" is only meaningful once the two-platform cases exist;
- F14 goes before F12: packaging acceptance's first sentence is "unzip on a clean VM → `mount` succeeds",
  and if the user still has to `mkdir` the mount point, that acceptance can never pass;
- F11 goes last because it touches crash semantics and needs its own branch.

## 6. Relationship to existing documents

| This document | Aligned with | Notes |
|---|---|---|
| §0 structural baseline | `Cargo.toml` comments, `docs/QZSFS-DESIGN.md` §9 | "core does not know the OS" must be verifiable; this document gives three checkable criteria |
| §2 F4/F5 | `docs/THREAT-MODEL.md` leak-surface table | Two-end parity of security capabilities, landed as script assertions rather than prose promises |
| §2 F7/F9 | `docs/TEST-PLAN.md` six layers | Adds the dimension "the same layer must run on both ends" |
| §2 F11 | `docs/PERF.md`, `docs/KICKOFF-PLAN.md` M3 | Commit-point boundaries untouched; only the cache moves |
| §2 F14 | `docs/TEST-PLAN.md` §2 L4, `docs/WINFSP.md` §4 | Ctrl-C semantics identical on both ends; power-cut tier and T6 measurements scheduled into L4 |
| §4 | `docs/DUAL-PLATFORM.md` §1 | Support range made explicit; rejects "support it in passing" |
