# Windows Mount Backend (M5 / WinFsp)

The Windows side of the mount contract: WinFsp hands over NT-shaped requests, `qzsfs-core`
answers them, and this layer only translates. Coverage is the W1-W10 checklist in §5; known
differences between the two backends are in §7.

---

## 1. Where it lives

| Layer | File | Responsibility |
|---|---|---|
| Protocol adapter | `crates/qzsfs-winfsp/src/fs.rs` | Implements `FileSystemContext`: path ↔ inode, handles, directory-entry packing, NTSTATUS mapping |
| Write-back cache | Same file (`Cache`) | Accumulates dirty ranges per inode (1 MiB cap) + a 128 KiB read-ahead window, same policy as the fuse side |
| Mount entry | `crates/qzsfs-winfsp/src/lib.rs` | `mount()`: open volume (dirty volumes replay automatically), build `FileSystemHost`, `start()` |
| Command line | `crates/qzsfs-winfsp/src/bin/qzsfs-winfsp.rs` | `qzsfs-winfsp [--ro\|--rw] <image> <mountpoint> [passphrase]` |

Not a line of semantics lives here: all reads, writes, directories, renames, and truncations are forwarded to `qzsfs-core::Volume`,
the same path `qzsfs-fuse` takes. This layer only does "whatever shape WinFsp wants, translate into that shape".

**Why a write-back cache is mandatory**: without it, one 8 MiB `write` from WinFsp breaks into 4 KiB transactions,
which multiplies the journal traffic by three orders of magnitude. Now writes merge per inode, and one stretch
of data goes down in a single transaction.

Dependencies: `winfsp 0.13` (GPL-3.0, see §6) + `winfsp-sys 0.12` (only for the
`FILE_ACCESS_RIGHTS` / `FILE_FLAGS_AND_ATTRIBUTES` newtypes).
The build script calls `winfsp_link_delayload()`, so **WinFsp is not required at compile time and the DLL is resolved at runtime**;
machines with WinFsp installed usually have `bin` on PATH already; if not, run `set PATH=%PATH%;C:\Program Files (x86)\WinFsp\bin` manually.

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

Exit codes worth knowing: **2** means the backend was terminated by a signal or an exception (the GUI
panel shows the same number), and **0xC06D007E** means `winfsp-x64.dll` was not found — the process dies
before a line of Rust output.

Prerequisite: WinFsp 2.x installed. The paths below assume the MSI default, `C:\Program Files (x86)\WinFsp`; `WINFSP_ROOT` is what the commands read.

```powershell
# 1. let winfsp-sys find headers and libraries
$env:WINFSP_ROOT = 'C:\Program Files (x86)\WinFsp'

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

**Ctrl-C has the same semantics as on Linux** (`docs/TEST-PLAN.md` §13.1 F14): the backend installs
`SetConsoleCtrlHandler`, and the handler **only sets a flag** (`CTRL_CLOSE_EVENT` gives a 5 s window,
so the cache must not be flushed inside the callback); when the main loop sees it, it follows the `unmount` path, `drop(host)` detaches the drive letter,
replies `bye`, and exits 0. The parent `qzsfs mount` ignores Ctrl-C and only waits for that exit code.

> Read-only mounts use `--ro`: dirty volumes open too (no replay), good for "let me look at what is inside first".
> Read-write mounts replay the journal automatically, matching `open_rw` on Linux.

**The GUI must be built with its own feature** (hard rule 5: no GUI by default):

```powershell
cargo build --release -p qzsfs-gui --features gui
```

This is easy to trip over: `cargo build --workspace` / `cargo test --workspace` build
`qzsfs-gui`'s **bin target** and overwrite `target\release\qzsfs-gui.exe` with a 128 KB
stub — double-clicking shows "this binary was built without the GUI". So **after the gate passes, build the
GUI one last time before handing it to a human**; the size of `qzsfs-gui.exe` tells you: a real window is around 7 MB, the stub 128 KB.

---

## 5. Acceptance checklist (L3)

**A skip is not a pass.** The automated part is in
`crates/qzsfs-winfsp/tests/mount_smoke.rs` (`#[ignore]`, triggered manually):

```text
set WINFSP_ROOT=C:\Program Files (x86)\WinFsp
set PATH=%PATH%;C:\Program Files (x86)\WinFsp\bin
cargo test --release -p qzsfs-winfsp --test mount_smoke -- --ignored --nocapture
```

It creates a 64 MiB volume, mounts it at `Q:` (moving on if occupied), unmounts afterwards, and runs `fsck`.

| # | Case | Criterion | Status |
|---|---|---|---|
| W1 | Mount an empty volume, create directories/files | Drive letter appears; `mkdir` / write / read-back all succeed | ✅ Automated |
| W2 | Sequentially write a large file | 32 MiB and 1 GiB written and read back identical, verified MiB by MiB (throughput comes from `scripts/bench.sh`) | ✅ Both 32 MiB and 1 GiB automated |
| W3 | Read out of the volume and compare byte by byte | 32 MiB identical | ✅ Automated |
| W4 | Open a directory in VS Code, edit a file, save | Save succeeds, reopening shows correct content; `fsck` reports 0 issues after unmount | ✅ Manual (§5.1) |
| W5 | `git init && git add && git commit` on the volume | Commit succeeds, `status` normal, no leftover `index.lock` | ✅ Automated |
| W6 | Delete a file that is open | `set_delete` records intent; deletion happens in `cleanup(DELETE)`; old handles can still read | ✅ Automated |
| W7 | Rename over an existing file | Target replaced, content correct | ✅ Automated |
| W8 | `fsck` after unmount | 0 issues | ✅ Automated |
| W9 | Force-kill the process while mounted | A new `--rw` mount replays automatically, `fsck` clean | ✅ Automated |
| W10 | Mount with a wrong passphrase | Fails immediately, no drive letter appears, non-zero exit | ✅ Automated (`wrong_passphrase_never_mounts`) |

**Capacity note**: a 64 MiB volume has about 61 MiB of usable data and **cannot hold a 64 MiB file** (filling it returns
`STATUS_DISK_FULL`). Large-file acceptance needs a 512 MiB volume or larger.

### 5.1 W4, the one manual cell: save from VS Code (Windows)

W4 is the only item on the list that only a human can tick: the criterion is "the editor itself believes the save succeeded", which a script cannot stand in for.
Use a volume of **≥512 MiB** (the walkthrough below uses 1 GiB) and release binaries.

Terminal 1 (the mount, held open; press `Ctrl-C` at the end — it finishes via the `unmount` path before exiting):

```powershell
$env:WINFSP_ROOT = "C:\Program Files (x86)\WinFsp"
$env:PATH += ";C:\Program Files (x86)\WinFsp\bin"   # optional: the backend finds it via the registry; this is just insurance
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
**On failure, check three things first**: `Q:` is occupied (switch to `R:`), `WINFSP_ROOT` points elsewhere (the process fails to start, no drive letter),
the volume is too small (writing it full returns `STATUS_DISK_FULL`).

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

**Conclusion**: the project is published under **GPL-3.0-or-later**, so this exception is now permanent and compliant rather than merely tolerated — no crate swap, no hand-written FFI.
Repository source is or-later; a distributed Windows binary is a combined work with these v3-only crates and is therefore offered as **GPL-3.0**. The practical cost is exactly one thing: a release must convey the Corresponding Source of the tag it was built from, shipped next to the binary.
The third-party notices live in `THIRD-PARTY-NOTICES.md` §1.1.

`deny.toml` keeps two `licenses.exceptions` (`winfsp` / `winfsp-sys`), with comments matching this section.
What does not change: **the WinFsp MSI is never bundled** — the runtime stays a prerequisite the user installs.

---

## 7. Known gaps (synced to TEST-PLAN §13)

1. W4 (save from VS Code) passes manually; it is the only checklist cell that needs a human.
2. Symlinks, hard links, and named streams are unsupported.
3. `creation_time` is not writable; ACLs are not mapped.
4. **Write throughput**: no relative baseline yet, so no figure is quoted here (see `TEST-PLAN.md`
   §13 item 7, which records the numbers and no longer grades a ratio). One shape is worth remembering: an early release run collapsed to
   0.44 MiB/s and never reproduced; if it returns, look at the "block count × extent count" path first.
5. Debug switch: `QZSFS_WINFSP_DEBUG=1` prints write/flush call counts and cache flush counts on unmount.
6. Power loss is verified only up to "process killed" (W9); real disk removal / power loss with sector-level tearing is covered only by Linux's
   `crash-200.sh`.

## 8. GUI passphrase channel (G2a)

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

**A pitfall that belongs to cmd, not to this project**: chaining shell pipes like
`cmd /c "echo pass | qzsfs-unlock ... | qzsfs mount ..."` makes the WinFsp mount return `0xC0000022 (ACCESS_DENIED)`; the same arguments from
`Process.Start` (stdin redirected to a pipe) or launched by the GUI work fine. Judged to be a limitation of the Job Object / window station
cmd runs in. When writing automation, do not chain mounts through cmd's `|`; use `Process.Start` and write the frame directly.
