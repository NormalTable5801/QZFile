# Windows Mount Backend (M5 / WinFsp)

> Status: **code complete, real-machine mount working** (first round 2026-12-06, 1 GiB added 2026-12-07).
> Creating directories / writing 32 MiB / **writing 1 GiB** / reading back / rename-overwrite / deleting an open file / `fsck` after unmount all pass;
> only W4 (save from VS Code) needs one manual click, see §5.
> The 1 GiB row was rechecked on 2026-12-07 with **no regression**: write 10.05 s (≈102 MiB/s), read 5.63 s (≈182 MiB/s),
> see §7-4.
> The three platforms are **equal implementations**: Windows is not a "spot-check platform", and gaps are recorded in `TEST-PLAN.md`'s debt list all the same.

---

## 1. Where it lives and how it grew

| Layer | File | Responsibility |
|---|---|---|
| Protocol adapter | `crates/qzsfs-winfsp/src/fs.rs` | Implements `FileSystemContext`: path ↔ inode, handles, directory-entry packing, NTSTATUS mapping |
| Write-back cache | Same file (`Cache`) | Accumulates dirty ranges per inode (1 MiB cap) + a 128 KiB read-ahead window, same policy as the fuse side |
| Mount entry | `crates/qzsfs-winfsp/src/lib.rs` | `mount()`: open volume (dirty volumes replay automatically), build `FileSystemHost`, `start()` |
| Command line | `crates/qzsfs-winfsp/src/bin/qzsfs-winfsp.rs` | `qzsfs-winfsp [--ro\|--rw] <image> <mountpoint> [passphrase]` |

Not a line of semantics lives here: all reads, writes, directories, renames, and truncations are forwarded to `qzsfs-core::Volume`,
the same path `qzsfs-fuse` takes. This layer only does "whatever shape WinFsp wants, translate into that shape".

**Why a write-back cache is mandatory**: without it, one 8 MiB `write` from WinFsp lands as 4 KiB transactions,
and 32 MiB took 4 minutes (debug) and was far slower than the fuse side. Now writes merge per inode,
and one stretch of data goes down in a single transaction.

Dependencies: `winfsp 0.13` (GPL-3.0, see §6) + `winfsp-sys 0.12` (only for the
`FILE_ACCESS_RIGHTS` / `FILE_FLAGS_AND_ATTRIBUTES` newtypes).
The build script calls `winfsp_link_delayload()`, so **WinFsp is not required at compile time and the DLL is resolved at runtime**;
machines with WinFsp installed usually have `bin` on PATH already; if not, run `set PATH=%PATH%;D:\Program Files (x86)\WinFsp\bin` manually.

---

## 2. Translation table

### 2.1 Paths

WinFsp hands over UTF-16 names like `\dir\file`; core understands `/dir/file`:

| WinFsp | core |
|---|---|
| `\` | `/` |
| `\a\b` | `/a/b` |
| `/a/b` (some callers pass slashes directly) | `/a/b` |

`split_path` handles "parent path + final component", and directories with a trailing separator (`\a\`) are accepted too.
The root has no parent; `create`/`rename` on the root return `STATUS_INVALID_PARAMETER` directly.

### 2.2 Error codes

| `MountError` | NTSTATUS |
|---|---|
| `NotFound` | `STATUS_OBJECT_NAME_NOT_FOUND` |
| `Exists` | `STATUS_OBJECT_NAME_COLLISION` |
| `NoSpace` | `STATUS_DISK_FULL` |
| `ReadOnly` | `STATUS_MEDIA_WRITE_PROTECTED` |
| `NotEmpty` | `STATUS_DIRECTORY_NOT_EMPTY` |
| `Auth` / `Unlock` | `STATUS_ACCESS_DENIED` |
| `Format` / `Layout` / `Io` | `STATUS_FILE_CORRUPT_ERROR` |

Note that `Auth` maps to "access denied" rather than "file corrupt": a wrong passphrase should fail at open
and never reach individual requests after mounting.

### 2.3 Time and attributes

- Windows `FILETIME` = Unix seconds plus `11644473600`, then × `10^7`; reverse by integer division.
- Directories get `FILE_ATTRIBUTE_DIRECTORY`, regular files `FILE_ATTRIBUTE_NORMAL`.
- **No creation time**: core's `Inode.crtime` is not writable through `utimes`, so `set_basic_info`
  ignores `creation_time` — a known gap, not a bug.
- The security descriptor is produced from the SDDL `O:BAG:BAD:(A;;FA;;;WD)` via `ConvertStringSecurityDescriptorToSecurityDescriptorW`
  (Everyone full control, owner/group Administrators), **never hand-rolled bytes**. A self-relative offset off by one in a hand-written SID/DACL
  makes Windows report `ERROR_INVALID_SECURITY_DESCR` (1338) at `CreateFile` — hit on the first real mount;
  an SD with an empty owner reports 1338 as well, so the SDDL gives `O:`/`G:` explicitly.
  The volume's `mode/uid/gid` do not map to Windows ACLs (`persistent_acls = false`).

### 2.4 Handles

`FileContext` is stored inline (`UmFileContextIsUserContext2 = 1`), so it must be small and bit-copyable:

```rust
struct Handle { ino: u64, is_dir: bool }   // 16 B
```

`cleanup` actually deletes only when `flags & FSP_CLEANUP_DELETE` — WinFsp's "close" and "delete"
are two notifications, and deletion must never happen in `close`.

---

## 3. Supported operations

| Operation | Implemented | Notes |
|---|---|---|
| Query security descriptor | ✅ | Fixed SD, see §2.3 |
| Open / create (files, directories) | ✅ | `FILE_DIRECTORY_FILE` dispatches to `mkdir` |
| Read / write | ✅ | `read_file_range` / `write_file_at`, with `write_to_eof` |
| Write-back cache | ✅ | Dirty ranges merged per inode (1 MiB cap) + 128 KiB read-ahead; flushed on `read`/`flush`/`close`/truncate/delete/rename/unmount |
| Truncate / overwrite | ✅ | `truncate`; `overwrite` = truncate to 0 |
| List directory | ✅ | Uses a `marker` to skip already-returned entries and fills WinFsp's buffer directly |
| Rename (including overwrite) | ✅ | Delete the target first, then `rename` |
| Set time / flush | ✅ | `utimes`; `flush` is synchronous per transaction anyway and only backfills `FileInfo` |
| Volume information | ✅ | `statfs` → total / free; volume label `QZSFS` |
| Symlinks | ⚠️ Presented as regular files | Real support needs reparse points; not in M5 |
| Hard links | ❌ | `VolumeParams` defaults to `HardLinks=0` |
| Named streams / EA | ❌ | Not declared |

---

## 4. How to run

Prerequisite: WinFsp 2.x installed (on this machine at `D:\Program Files (x86)\WinFsp`).

```powershell
# 1. let winfsp-sys find headers and libraries
$env:WINFSP_ROOT = 'D:\Program Files (x86)\WinFsp'

# 2. build (debug is enough; release is just faster)
cargo build -p qzsfs-winfsp

# 3. prepare a volume (use the repository CLI; parameters omitted here, see qzsfs --help)
#    passphrase via environment variable, keeping it out of command history
$env:QZSFS_PASSPHRASE = '...'

# 4. mount
.\target\debug\qzsfs-winfsp.exe --rw D:\vault.qzs Q:

# 5. unmount: "disconnect" in Explorer, or
net use Q: /delete
# or let the backend finish by itself (recommended; it flushes the write-back cache before detaching)
qzsfs unmount Q:
```

**Ctrl-C has the same semantics as on Linux** (`docs/CROSS-PLATFORM-REMEDIATION.md` §2 F14 C): the backend installs
`SetConsoleCtrlHandler`, and the handler **only sets a flag** (`CTRL_CLOSE_EVENT` gives a 5 s window,
so the cache must not be flushed inside the callback); when the main loop sees it, it follows the `unmount` path, `drop(host)` detaches the drive letter,
replies `bye`, and exits 0. The parent `qzsfs mount` ignores Ctrl-C and only waits for that exit code.

Before this, both ends simply "terminated the process": the write-back cache had no time to flush and not a single log line appeared — the next section's W9
covers only "can recover after being killed", not "looks like a clean exit but was actually a hard kill".

> Read-only mounts use `--ro`: dirty volumes open too (no replay), good for "let me look at what is inside first".
> Read-write mounts replay the journal automatically, matching `open_rw` on Linux.

**The GUI must be built with its own feature** (iron rule 5: no GUI by default):

```powershell
cargo build --release -p qzsfs-gui --features gui
```

This is easy to trip over: `cargo build --workspace` / `cargo test --workspace` build
`qzsfs-gui`'s **bin target** and overwrite `target\release\qzsfs-gui.exe` with a 128 KB
stub — double-clicking shows "this binary was built without the GUI". So **after the gate passes, build the
GUI one last time before handing it to a human**; the size of `qzsfs-gui.exe` tells you: a real window is around 7 MB, the stub 128 KB.

---

## 5. Acceptance checklist (L3)

Per the rules in `QA.md`, **a skip is not a pass**. The automated part is in
`crates/qzsfs-winfsp/tests/mount_smoke.rs` (`#[ignore]`, triggered manually):

```text
set WINFSP_ROOT=D:\Program Files (x86)\WinFsp
set PATH=%PATH%;D:\Program Files (x86)\WinFsp\bin
cargo test --release -p qzsfs-winfsp --test mount_smoke -- --ignored --nocapture
```

It creates a 64 MiB volume, mounts it at `Q:` (moving on if occupied), unmounts afterwards, and runs `fsck`.

| # | Case | Criterion | Status |
|---|---|---|---|
| W1 | Mount an empty volume, create directories/files | Drive letter appears; `mkdir` / write / read-back all succeed | ✅ Automated (2026-12-06) |
| W2 | Sequentially write a large file | 32 MiB written and read back identical; release: write **0.64 s (≈48 MiB/s)**, read **0.20 s (≈191 MiB/s)**. **1 GiB** (1.5 GiB volume) read back and verified MiB by MiB: write **10.05 s (≈102 MiB/s)**, read **5.63 s (≈182 MiB/s)** (rechecked 2026-12-07, see §7-4) | ✅ Both 32 MiB and 1 GiB pass automatically |
| W3 | Read out of the volume and compare byte by byte | 32 MiB identical | ✅ Automated |
| W4 | Open a directory in VS Code, edit a file, save | Save succeeds, reopening shows correct content; `fsck` reports 0 issues after unmount | ✅ Manual (2026-12-08, see §5.1) |
| W5 | `git init && git add && git commit` on the volume | Commit succeeds, `status` normal, no leftover `index.lock` | ✅ Automated (2026-12-06) |
| W6 | Delete a file that is open | `set_delete` records intent; deletion happens in `cleanup(DELETE)`; old handles can still read | ✅ Automated |
| W7 | Rename over an existing file | Target replaced, content correct | ✅ Automated |
| W8 | `fsck` after unmount | 0 issues | ✅ Automated |
| W9 | Force-kill the process while mounted | A new `--rw` mount replays automatically, `fsck` clean | ✅ Automated (spawn a mount child → write 2 MiB → kill → `open_rw` + `fsck`) |
| W10 | Mount with a wrong passphrase | Fails immediately, no drive letter appears, non-zero exit | ✅ Automated (`wrong_passphrase_never_mounts`) |

**Two traps hit during the first real mount** (both fixed; written down so they are not repeated):

1. **Security descriptor**: a hand-written self-relative SD was rejected by Windows with `ERROR_INVALID_SECURITY_DESCR` (1338);
   switched to SDDL generation, and the owner must not be empty.
2. **`set_delete` must be implemented**: the trait's default returns `STATUS_INVALID_DEVICE_REQUEST`,
   which Windows turns into "incorrect function" (error 1), and files simply cannot be deleted.

**Capacity note**: a 64 MiB volume has about 61 MiB of usable data and **cannot hold a 64 MiB file** (filling it returns
`STATUS_DISK_FULL`). Large-file acceptance needs a 512 MiB volume or larger.

### 5.1 W4, the one manual cell: save from VS Code (Windows)

W4 is the only item on the list that only a human can tick: the criterion is "the editor itself believes the save succeeded", which a script cannot stand in for.
Use a volume of **≥512 MiB** (the walkthrough below uses 1 GiB) and release binaries.

Terminal 1 (the mount, held open; press `Ctrl-C` at the end — it finishes via the `unmount` path before exiting):

```powershell
$env:WINFSP_ROOT = "D:\Program Files (x86)\WinFsp"
$env:PATH += ";D:\Program Files (x86)\WinFsp\bin"   # optional: the backend finds it via the registry; this is just insurance
cargo build --release -p qzsfs-cli -p qzsfs-winfsp

New-Item -ItemType Directory -Force D:\qzsfs-demo | Out-Null
Set-Content -Encoding ascii D:\qzsfs-demo\pass.txt demo-pass
.\target\release\qzsfs.exe create D:\qzsfs-demo\demo.qzs --size 1G --label demo `
    --passphrase-file D:\qzsfs-demo\pass.txt
.\target\release\qzsfs.exe mount D:\qzsfs-demo\demo.qzs Q: --rw `
    --passphrase-file D:\qzsfs-demo\pass.txt
```

Terminal 2 (Explorer works too; here we use VS Code's path):

```powershell
code Q:\
```

1. Create `hello.txt` under `Q:\`, type a few lines of CJK text → `Ctrl+S`;
2. Close the tab, reopen `Q:\hello.txt`, content matches what was just written;
3. Run `code Q:\hello.txt` from the command line once, edit a line, save again;
4. Optionally, something closer to daily use: `git init` and one commit inside `Q:\` — W5 is already automated,
   but VS Code's save and git's write are different paths, so a quick look is reassuring.

Wrap up (terminal 3):

```powershell
.\target\release\qzsfs.exe unmount Q:
.\target\release\qzsfs.exe fsck D:\qzsfs-demo\demo.qzs --passphrase-file D:\qzsfs-demo\pass.txt
```

**Pass criteria**: saving does not raise "cannot save", reopening shows the content character for character, and `fsck` reports 0 issues after unmount.
**Record**: change the W4 row in the §5 table to `✅ Manual (YYYY-MM-DD)` and update the status table in the README.
**On failure, check three things first**: `Q:` is occupied (switch to `R:`), `WINFSP_ROOT` points elsewhere (the process fails to start, no drive letter),
the volume is too small (writing it full returns `STATUS_DISK_FULL`).

### 5.2 Three traps hit by the first manual W4 (all fixed)

None of these was "the environment is wrong"; all were code or document debts. They are written down because **their symptoms all lie**.

1. **`--passphrase-file` was not recognized by the Windows backend** (2026-12-08). The CLI forwarded
   `--passphrase-file D:\...\pass.txt` verbatim, the backend did not know the switch, and treated it as the
   **third positional argument (a temporary passphrase)** — so it tried to open the volume with the literal file path, authentication failed,
   and `MountError::Auth` mapped to `STATUS_ACCESS_DENIED`. Symptom:
   `mount failed: NTRESULT (NTSTATUS(-1073741790))`, which looks like a permission problem but is a wrong passphrase.
   Fix: the backend accepts `--passphrase-file file` / `--passphrase-file=file`; and
   **unknown `-` / `--` arguments are always rejected** (a mistyped switch must never become a passphrase). Five parser tests pin it.
2. **Timestamp unit conversion was wrong** (same day). core's `atime/mtime/ctime/crtime` are already
   FILETIME (100 ns since 1601), and the backend multiplied by `1e7` again as if they were Unix seconds, saturating to
   `u64::MAX`. Symptom: `Test-Path Q:\sub` reports `Not a valid Win32 FileTime`,
   and Explorer/VS Code blow up the same way when reading timestamps. Fix: pass through unchanged, no conversion (the reverse
   `set_basic_info` likewise passes straight through); a unit test pins "FILETIME in = FILETIME out".
3. **When WinFsp's DLL is not on PATH, the process dies outright**. `winfsp-x64.dll` is delay-loaded, and without it the first call exits with `0xC06D007E`,
   with not a single line printed from the Rust side (looking like "a mysterious crash after mounting"). The old behavior warned before mounting "add this directory to PATH" — not enough,
   because **a GUI launched from Explorer does not have your terminal environment** (see §5.3). Now the backend loads the DLL itself before the first
   FFI: first `LoadLibraryW("winfsp-x64.dll")` so Windows searches in the default order (exe directory / PATH), and on failure reads the registry
   `HKLM\SOFTWARE\WOW6432Node\WinFsp` (written by the 32-bit installer, which is what 2.x uses)
   or `HKLM\SOFTWARE\WinFsp` for `InstallDir`, then loads `InstallDir\bin\winfsp-x64.dll` by absolute path;
   only when both fail does it error out. The `$env:PATH += ...` line in §5.1 is therefore
   **optional insurance**, no longer a prerequisite.

Measured (2026-12-08, this machine): `qzsfs mount ... --passphrase-file` → `Q:` appears →
write `hello.txt` (two CJK lines) and read it back identical → `mkdir Q:\sub` → `Get-Item` shows a normal timestamp
(`2026-12-08 17:09:18`) → `qzsfs unmount Q:` wraps up → `fsck` 0 issues.

### 5.3 The GUI's "backend exited (2)" is exactly item 3 above

The exit code on the GUI panel is not invented by the GUI but returned by the CLI: the CLI waits for the backend, and when the backend is terminated by a signal or exception `qzsfs` returns **2**. And `0xC06D007E` (DLL not found) is precisely the classic "the process vanished without a word" —
so the GUI has only a `2` and an empty log (the backend's `stderr` is inherited, and there is nowhere to see it when launched from Explorer).

Why "it always worked before": earlier mounts all ran in a terminal **where PATH was already set** (`cargo run`
or a typed `qzsfs mount`), and the process inherited that PATH from the shell; a double-clicked GUI does not.
So no commit broke this — in `git log`, the `--control/--session-id` chain has not changed how mounting works since
`e28e76a` merged; what was always broken was the premise "the DLL is found via PATH".

Reproduce and verify (no GUI needed): strip WinFsp from PATH and replay the GUI's call shape.

```powershell
$env:PATH = (($env:PATH -split ';' | Where-Object { $_ -notlike '*WinFsp*' }) -join ';')
.\target\release\qzsfs.exe mount D:\qzsfs-demo\demo.qzs Q: --rw `
    --passphrase-file D:\qzsfs-demo\pass.txt
```

Before the fix this command ended with "backend terminated by a signal" plus exit code 2 (exactly what the GUI panel showed);
after the fix `Q:` appears normally and `err` no longer contains the escalated warning.

### 5.4 W4 measurement record (2026-12-08, this machine)

GUI mounting `tmp\smoke.qzs` (passphrase `qzsfs-test`) → typing CJK text in VS Code, `Ctrl+S`, closing and reopening with identical content
→ unmount → `fsck`:

```text
inode 8 个（目录 3 / 文件 5 / 符号链接 0），数据块 8 个
位图：inode 8 置位、块 8 置位
干净：0 项问题
```

**W4 passes.** But it also turned up two files left from 12-07 in the old volume (`a.txt`, `d\y.txt`) with a recorded size of
4096 while the content is a few dozen bytes and the rest `\0`. The current build **cannot reproduce it**: new 5-byte files, `OpenOrCreate`
+`SetLength`, reserving 4096 then shrinking to 5, 5000→10 shrink, 26-byte CJK — all report sizes exactly equal to the
byte count (`from-vscode-now.txt` written live on the same volume is 23 bytes). Judged to be historical garbage left by a build
before the write-back cache change (`f42f1b9`), not a current defect; whether to delete the two files is up to the user.

Diagnostics: `qzsfs cat <image> <path>` to extract and count NULs; `qzsfs ls -l` for the recorded size; if the two disagree and the tail is all zeros, it is this kind of "block-level padding" artifact.

---

## 6. Licensing (settled, not open for discussion)

Separate the two layers first; this is exactly where confusion happens:

```text
qzsfs-core ──► winfsp crate (GPL-3.0, statically linked into our .exe)
                    │  delay-loaded at runtime
                    ▼
              WinFsp DLL (GPLv3 + FLOSS exception, provided by the user's own WinFsp install)
```

- **WinFsp itself is called indirectly**: we do not link it, do not bundle its binary, and only resolve the DLL at runtime via
  `winfsp_link_delayload()`; WinFsp's FLOSS exception covers "non-free software using it through documented interfaces" and does not infect this project's code.
- **But the `winfsp` / `winfsp-sys` Rust bindings are genuine GPL-3.0**, statically linked into the Windows artifact.
  The indirect call addresses the layer above and **does not change this layer's infectiousness** — distributing a binary means the whole exe goes GPL-3.0.

**Conclusion (revised 2026-12-09, on open-sourcing)**: the project is published under **GPL-3.0-or-later**, so this exception is now permanent and compliant rather than merely tolerated — no crate swap, no hand-written FFI.
Repository source is or-later; a distributed Windows binary is a combined work with these v3-only crates and is therefore offered as **GPL-3.0**. The practical cost is exactly one thing: a release must convey the Corresponding Source of the tag it was built from, shipped next to the binary.
The third-party notices live in `THIRD-PARTY-NOTICES.md` §1.1.

`deny.toml` keeps two `licenses.exceptions` (`winfsp` / `winfsp-sys`), with comments matching this section.
What does not change: **the WinFsp MSI is never bundled** — the runtime stays a prerequisite the user installs.

---

## 7. Known gaps (synced to TEST-PLAN §13)

1. W4 (save from VS Code) **passed manually on 2026-12-08** (GUI mounting `tmp\smoke.qzs` → VS Code writing CJK text and
   saving → reopening identical → `fsck` 0 issues after unmount); W2's 1 GiB ran automatically on 2026-12-07
   (correctness passes; throughput see item 4).
2. Symlinks, hard links, and named streams are unsupported.
3. `creation_time` is not writable; ACLs are not mapped.
4. ~~**Write throughput degrades with size**~~ — **rechecked 2026-12-07: a full release `--ignored` rerun gave 1 GiB write 10.05 s
   (≈102 MiB/s), read 5.63 s (≈182 MiB/s), 32 MiB write 48 MiB/s. The earlier 0.44 MiB/s could not be reproduced**
   (most likely that run used a debug build / old binary, or the 1.5 GiB volume hit fragmentation at the disk's tail).
   The 1 GiB case now passes stably (verified MiB by MiB), and the `WRITE_BACK_CAP` logic is unchanged;
   if it regresses again, check the "block count × extent count" path per the original judgment.
5. Debug switch: `QZSFS_WINFSP_DEBUG=1` prints write/flush call counts and cache flush counts on unmount.
6. Power loss is verified only up to "process killed" (W9); real disk removal / power loss with sector-level tearing is covered only by Linux's
   `crash-200.sh`.

## 8. GUI passphrase channel (G2a, 2026-12-07)

`qzsfs-gui` no longer says "passphrase actions unsupported on Windows". The implementation is an **anonymous pipe**, not handle numbers:

```text
qzsfs-gui ── pipe read end → stdin of qzsfs.exe mount      --passphrase-fd=0
          └─ pipe write end → stdout of qzsfs-unlock        --fd=1
```

- `os_pipe` uses `pipe(2)` on Unix and `CreatePipe` on Windows; handles are inheritable on both. After handing them over with
  `Stdio::from()`, the GUI holds neither end (`drop(command)` is `CloseHandle`).
- `qzsfs-winfsp` gained `--passphrase-fd=0`, with priority **pipe > positional argument > `QZSFS_PASSPHRASE`**.
  After reading the frame it **never touches stdin again**: that pipe is at EOF, and another `read_line` would return immediately, exiting the process
  and making the mount flash by. It now stays resident; the GUI ends the process or unmounts with `net use X: /delete`.
- Measured (2026-12-07): `qzsfs.exe mount ... --passphrase-fd=0` → winfsp mounts `S:` →
  write `from-cli.txt`, create a directory, write a child file → unmount → `fsck` 0 issues (3 directories, 4 files);
  the GUI test `handshake_delivers_one_frame_between_helper_and_cli` genuinely passes on Windows.

**One measured trap (not this project's problem)**: chaining shell pipes like
`cmd /c "echo pass | qzsfs-unlock ... | qzsfs mount ..."` makes the WinFsp mount return `0xC0000022 (ACCESS_DENIED)`; the same arguments from
`Process.Start` (stdin redirected to a pipe) or launched by the GUI work fine. Judged to be a limitation of the Job Object / window station
cmd runs in. When writing automation, do not chain mounts through cmd's `|`; use `Process.Start` and write the frame directly.
