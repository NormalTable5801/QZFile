# Dual-Platform Development Handbook (v0.1)

> Practical operation for "two systems, one repository" — the daily loop is the same whether one person or several are working on it. It **does not repeat** the six rules in §4 of the "Dependency and Environment Inventory"; it only adds what that section does not say: how work is split, how code flows, what to run daily, and which conclusions hold only on which system.
> Factual basis: Windows is the primary development machine (`C:\src\QZFile`), Linux is the reference implementation and comparison machine; both share **one source tree and one `main`**.

---

## 1. Why dual-boot is the mainline, not a bonus

The Strict Profile set by the Project Outline is: **for the same `.bin`, the set of executable operations and their results must be byte-identical on both platforms**. That sentence turns Linux from "verify in passing" into half of the judging basis:

- Without Linux, `fsck`'s consistency judgment has only half the evidence;
- Without Linux, the 90% POSIX semantics pass rate of `pjdfstest` is unattainable (no equivalent on Windows);
- Without Linux, M4's power-loss tests degrade to in-process injection (the three levels and their order are set in Test Plan §8).

Conversely, Windows is not an accessory either: WinFsp's byte lock, drive letters, and Explorer's copy semantics cannot be tested on Linux at all.

**Division**: Linux decides "what the semantics should be", Windows decides "whether it can still be the same outside FUSE"; both green is passing.

---

## 2. Division table: where each phase happens

| Phase | Windows | Linux | Notes |
|---|---|---|---|
| 0 Environment and skeleton | primary | install tools + run `cargo test` once | Both sides green for the first time marks "the baseline holds" |
| 1 M0 documents and decisions | primary | read | Plain text, no platform differences |
| 2 Format and SPEC | writes the code | **pull and run tests on every commit** | The format is the core of Strict Profile; both ends must be green together |
| 3 QZSBOX | primary | primary | No mounting, no kernel; **100% of cases run on both ends**, the best place to practice cross-platform rules |
| 4 `mini-mkfs` + M1 | primary | primary | First cross-platform golden: same seed, images built on both ends, compare `SHA-256` |
| 5 M2 read-only volume | **core tests only** | **main battlefield** (FUSE + `pjdfstest` + 100k files) | The first "only one side can run full acceptance" |
| 6 M3 read-write | primary (WinFsp side) | primary (FUSE side) | 120 semantic cases run on both ends; outputs normalized then `diff`ed |
| 7 M5 Windows | **main battlefield** (`Z:` drive, Explorer, byte lock) | comparison (same cases) | The one phase where both platforms "have it" |
| 8 M4 crashes | in-process injection | **main battlefield** (qemu / `dm-flakey` / 200 power cuts) | See §6 |
| 9 M7 packaging | zip / MSI | PKGBUILD / deb (built in an `ubuntu:22.04` container) | Read each other's images |

**One rule**: from phase 5 on, any "both ends agree" conclusion must come from **each end's own artifacts**; running one side and copying the result to the other is a retelling, not a comparison.

---

## 3. How code flows

One repository, one `main`, no branching strategy (single developer; branches only add merge cost). Three things must hold:

1. **Do not share `target/`**. msvc and glibc artifacts, incremental caches, and file-lock semantics are incompatible, and pointing `CARGO_TARGET_DIR` across partitions brings path and hard-link problems. Each side's `.gitignore` excludes it.
2. **Do not share `~/.cargo/registry`**. The benefit is smaller than the risk: once the cargo versions diverge, the index cache corrupts in ways that produce very unintuitive errors.
3. **Line endings and text mode**: `core.autocrlf=false` plus a global conversion prohibition in `.gitattributes`. This is not fastidiousness — any automatic CRLF makes cross-platform golden comparison fail byte-wise, and the failure point is far from the cause.

**Flow**: commit and push on Windows → `git pull` on Linux → run tests → fix on Linux and push back. The reverse works the same. After every `pull`, the first thing is not reading code but running `cargo test`.

**Triples need no attention**: `rust-toolchain.toml` only sets `channel = "1.98.0"`, and the triple comes from each machine's `rustup default`. On Windows you must run `rustup default 1.98.0` (**setting only `default-host` is not enough**, see Kickoff Plan §5); on Linux `rustup default 1.98.0` naturally resolves to `x86_64-unknown-linux-gnu`. Changing machines means redoing this step.

---

## 4. Comparison table: the same thing on both sides

| Item | Windows | Linux | Who decides |
|---|---|---|---|
| Mount backend | `qzsfs-winfsp` (WinFsp ≥ 2.x) | `qzsfs-fuse` (FUSE3) | Separate implementations, semantics aligned to Linux |
| Mount point | `Z:` | `~/mnt/qzsfs` | — |
| Where images live | keep them off the system drive; e.g. `D:\qzsfs-img\` | ext4 partition, `~/qzsfs-img/` | Each on its native partition |
| Timestamp precision | 100 ns (FILETIME-compatible) | 100 ns (ext4 supports ns; we take 100 ns) | **we fix 100 ns ourselves**, not the host's |
| Permission bits | self-implemented, `nosuid,nodev` | same | Identical on both ends |
| Case sensitivity | self-implemented ASCII folding, no host dependence | same | Never rely on the file system |
| Path length | 4096 B limit, self-implemented (no `MAX_PATH`) | same | Same code |
| Sparse | created with `FSCTL_SET_SPARSE` before `SetEndOfFile`; verified by `fsutil sparse queryflag` in `gate.ps1`. Fails on exFAT / some SMB shares → creation **continues** but reports the image as not sparse | `ftruncate` leaves holes natively; verified by `allocated_bytes` in `tests/sparse.rs` | Same user-facing behaviour on both ends: never refuse to create, always report the real physical usage (`create` / `info` / `doctor`) |
| Symlinks | store the target string, handled by WinFsp callbacks | store the target string, handled by FUSE callbacks | Never call the host's `CreateSymbolicLink` |
| Large-image tests | disk-limited (D: 35 GB) | ext4 partition, 100k files / 1 GiB write | Linux primary, Windows spot checks |
| Crash tests | in-process injection | qemu power cut / `dm-flakey` / `kill -9` | Linux primary |
| One-command gate | `.\scripts\gate.ps1` | `scripts/gate.sh` | One-to-one; CI calls one on each |
| Security self-check | `scripts/security-check.ps1` (4 sections: pipe DACL / session directory / cancel cleanup / `info` leaks no keys) | `scripts/security-check.sh` (7 sections) | **the section counts really differ**; never take one side's "all green" as the other's conclusion |
| Process dump protection | process object DACL (`Mitigated`: administrators can still dump) | `PR_SET_DUMPABLE=0` (`Applied`) | Reported separately; the `[hardening]` section of `qzsfs doctor` lists them apart |
| Packaging | `.\scripts\package-zip.ps1` → `dist/QZFile-<ver>-<triple>.zip` (MSI later) | `scripts/package-deb.sh` / `package-appimage.sh` / `PKGBUILD` | In the Windows package, WinFsp can only be listed as a **prerequisite**, never bundled |

---

## 5. Daily commands (one set per side)

```powershell
# Windows (PowerShell, repository root)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check bans licenses sources
```

```bash
# Linux (repository root)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace          # nextest on Linux, much faster
cargo deny check
```

The four gates above are wrapped in `scripts/gate.sh`, one command, optionally with the two most expensive items:

```bash
scripts/gate.sh                # fmt + clippy + test + deny
scripts/gate.sh --with-golden  # plus the 8 GiB whole-image golden recheck (~2 s)
scripts/gate.sh --with-scale   # plus the 100k-file scale case (~1 s)
```

**Windows uses the same gate through a different entry point** (`.ps1` and `.sh` correspond one-to-one; the CI `windows-2022` job calls it — "the command CI runs" and "the command a human types" must be the same one):

```powershell
.\scripts\gate.ps1                # fmt + clippy + test + deny
.\scripts\gate.ps1 -WithGolden    # plus the 8 GiB whole-image golden recheck (needs ≥ 12 GiB free)
.\scripts\gate.ps1 -WithScale     # plus the 100k-file scale case
.\scripts\gate.ps1 -Root C:\src\QZFile
```

The `cargo deny` step fetches `RustSec/advisory-db` first; offline, `gate.ps1` reruns from the local cache and prints "the cache may be stale", and never treats being offline as "policy passed".

**The order of the four gates matters**: `fmt` is cheapest with the clearest failures, `clippy` next, `test` most expensive. Run the cheap ones first and save a lot of waiting.

**Comparing results across the two platforms** (every time after phase 4):

```bash
# an image built from the same seed, hashed once on each side
cargo run --release -p qzsfs-mkfs --bin mini-mkfs -- --size 8GiB --out img.bin
# mini-mkfs prints the whole-image BLAKE3; build an image with the same parameters on Windows and compare
# on Windows, compare with: Get-FileHash img.bin -Algorithm SHA256
```

When they disagree, check in this order instead of reading 80k lines immediately: ① is there CRLF in `git status`; ② do both sides' `rustc -vV` commits match; ③ are the generation parameters (seed / size / timestamp source) really the same set; ④ only then, implementation differences.

---

## 6. Six pitfalls (ordered by probability of being bitten)

1. **Running Linux-side acceptance on `ntfs-3g`**. Sparse semantics, 100 ns timestamps, permission bits, and `SEEK_HOLE` all distort, and the "inconsistency" measured is the host file system's fault. Put a copy on each native partition and compare `SHA-256` + `qzsfs info --json` + `fsck -n`.
2. **"Both ends should agree" errnos like `EBUSY`**. On Linux deleting an open file succeeds; on Windows it is `EBUSY` by default — so QZSFS mandates POSIX semantics, and the WinFsp backend must track the "open" state itself rather than ask the host. Such differences do not raise errors; they just make the same test pass on one end and fail on the other.
3. **Dual-boot clocks**. On Linux run `timedatectl set-local-rtc 0`, otherwise switching back and forth shifts the mtime baseline by 8 hours and timestamp round-trip cases turn massively red. The symptom is "fine yesterday, all red today".
4. **Case sensitivity**. Windows NTFS is case-insensitive by default, Linux ext4 is sensitive. **Our folding is self-implemented**; any place that accidentally uses host behavior (say, asking the host whether a name collides) diverges across ends. Criterion: wherever the code asks the host "does this file exist", check whether it is substituting for the folding logic.
5. **Disk space**. Keep the build tree and the test images on different drives if you can. An 8 GiB sparse image is fine, but M3's "write 1 GiB / 100k files" and M4's 200 crashes will eat the image drive too; both categories always run on the Linux partition.
6. **Developer mode is not a prerequisite (settled by M5)**. The frozen documents list it as a Windows mount prerequisite, but in this project a symlink is merely a target string inside the inode, in-volume operations go through WinFsp callbacks, and NTFS's privilege gate is never reached. M5 confirmed it: creating, reading and following symlinks on a mounted drive works with Developer Mode **off**. One caveat if a third-party HIPS is installed: with Developer Mode on, such a driver can make `CreateSymbolicLink` return bogus codes (`1314`/`87`, varying by volume), so the criterion is always "can it be read back", never the return value.

---

## 7. First Linux run: do these five things

```bash
# 1 toolchain (same minor as Windows)
rustup default 1.98.0
rustup component add rustfmt clippy

# 2 system dependencies (FUSE backend + semantic tests)
sudo apt install fuse3 libfuse3-dev pkg-config build-essential fio
git clone https://github.com/pjd/pjdfstest && cd pjdfstest && make

# 3 clock (one-time, permanent)
sudo timedatectl set-local-rtc 0

# 4 first baseline
cd ~/QZFile && cargo test --workspace

# 5 sparse and hole capability check (decides the "sparse" acceptance wording in §4)
truncate -s 1G /tmp/hole.bin && du -h --apparent-size /tmp/hole.bin && du -h /tmp/hole.bin
```

**Step 4 all green = the dual-system baseline holds**; do not start phase 3 before that.

---

## 8. Relationship with CI (never treat it as proof of equivalence)

The two CI runners (`ubuntu-22.04` / `windows-2022`) answer "**can it still compile and pass unit tests on a clean machine**", which is regression protection.

They do **not** cover:
- Behavior after a real FUSE / WinFsp mount (host kernel and driver version differences);
- Power loss, `kill -9`, and other scenarios that need a real VM;
- Volumes like 100k files or a 1 GiB write.

So green CI ≠ both ends agree. **"Both ends agree" can only come from comparing artifacts each of the two local systems produced**, with no shortcut.

### 8.1 Filling the "real kernel" cell with QEMU (Linux side)

The development sandbox has no `/dev/fuse` (it can `mknod` a node but lacks `CAP_SYS_ADMIN`, so `mount(2)` returns EPERM/ENOENT),
so "does mounting really work" can only be verified in a VM. **This is already a script**: `scripts/qemu-smoke.sh`.

```sh
# host prerequisites (Ubuntu): qemu-system-x86 qemu-utils cpio busybox-static linux-image-virtual
sudo apt-get install -y qemu-system-x86 qemu-utils cpio busybox-static linux-image-virtual
# the host's /boot/vmlinuz-* is 0600; copy it out first (the script cannot read root-only files)
sudo cp /boot/vmlinuz-$(uname -r) /tmp/vmlinuz && sudo chmod 644 /tmp/vmlinuz
sh scripts/qemu-smoke.sh --kernel /tmp/vmlinuz
# → PASS (only when all 8 stage markers are present in the log)
```

What it does: build four release binaries → assemble an initramfs containing only busybox plus the glibc closure →
`qemu-system-x86_64 -kernel ... -initrd ... -nographic -cpu max -accel tcg,thread=multi` →
run `/smoke.sh` in the guest: create a 128 MiB volume → mount read-write → write 32 MiB plus 200 small files →
control-channel unmount → `fsck` → remount and compare md5 on read-back → `kill -9` the backend (verify "a dead mount is visible, unreadable, and not dirty") →
lazy unmount → remount → `cancel` → final `fsck` → print `== PASS`.

**Why not a cloud image**: that needs a 600 MB download + cloud-init + SSH + image resizing, a dozen failure points in one pipeline,
and `qemu-img` cannot get a write lock on an overlay file system (the image must first be moved to `/tmp`).
The initramfs version goes from zero to a conclusion in about 4 minutes, and the guest has **no `fusermount` at all** — which caught a bug on the spot (see below).

**Four real problems this pipeline caught** (all invisible in the host sandbox):

1. `status` recognized only `fuse.qzsfs`. When root calls `mount(2)` directly (initramfs / containers / CI),
   `/proc/self/mountinfo` says `fuse qzsfs`, so **a genuinely mounted volume showed as "not mounted" in `status`**.
   Both forms are recognized now, and the scanning logic moved down into `qzsfs_control::kernel_mounts()`, shared by the CLI and the backend.
2. `mounted` never flipped true: it used to be set after `mount2` returned, and `mount2` returns only on unmount.
   Now `kernel_mounts()` reconciles every 100 ms — "the kernel decides", not "I called mount so it must be mounted".
3. Unmount "returned bye too early": the backend replied `bye` as soon as it received `Unmount`, the CLI reported success, and `/proc/mounts` still held a dead mount.
   Now the server waits for the kernel to detach (at most 2 s); if it cannot, it replies `error{code:9}` and stays alive;
   the CLI side now also **treats kernel state as authoritative** (success if the entry is gone from `/proc/mounts` within 5 s) and no longer treats `bye` as the sole criterion.
4. `qzsfs status | head -3` panicked: Rust ignores `SIGPIPE` by default, and `println!` hitting EPIPE aborts.
   Having a command-line tool's pipe closed is normal, so `main` restores `SIGPIPE` to `SIG_DFL` at startup.

It also confirmed: the unmount fallback cannot rely on `fusermount3` alone. The guest does not have it, and the backend falls back to `umount2(MNT_DETACH)`
(root only) — that fallback now lives in `qzsfs-fuse`'s unmount thread.

**Ctrl-C semantics are now identical on both ends** (`docs/TEST-PLAN.md` §13.1 F14):

| | Before | Now |
|---|---|---|
| Linux | no signal handling; `SIGINT` kills the process → `Drop` never runs, `umount2` never called → the kernel leaves `Transport endpoint is not connected` | `sigaction` catches `SIGINT/SIGTERM/SIGHUP` (`SA_RESTART`); the handler only sets a flag; a 100 ms polling thread finishes in the order of `qzsfs unmount`; a second Ctrl-C goes straight to `MNT_DETACH` |
| Windows | also terminates the process directly (the write-back cache has no time to flush; not a single log line) | `SetConsoleCtrlHandler` only sets a flag; the main loop does `drop(host)` to remove the drive letter, replies `bye`, exits 0 |
| Parent `qzsfs mount` | killed together with the backend, with no time to say anything | ignores Ctrl-C (Unix `SIG_IGN` / Windows `SetConsoleCtrlHandler(NULL, TRUE)`) and only waits for the backend's exit code |

There is exactly one criterion: **after Ctrl-C, `qzsfs status` must leave no session and `/proc/self/mountinfo`
(or the drive letter) must leave no mount**. A leftover dead mount makes the next mount fail with `EBUSY`.

The mount point is no longer prepared by the user either: `qzsfs mount <volume>` without a second argument mounts at
`$XDG_RUNTIME_DIR/qzsfs/mnt/<volume name>-<6-digit fingerprint>` (falling back to `$TMPDIR/qzsfs-<uid>/mnt/`,
then `~/.local/share/qzsfs/mnt/`), and an explicit path gets `mkdir -p` for the user.

**The performance reality of TCG**: under `-cpu max`, a 32 MiB write takes about 31 s (≈1 MB/s), versus about 7 MB/s natively on the host.
So the script does not run 1 GiB: that belongs on a real machine or one with KVM, and under TCG it would stretch a 4-minute smoke into 40 minutes.

### 8.2 Cross-distribution consistency (Arch, already run)

What must be proven is not "it compiles on Arch" but **that the image bytes are unchanged after swapping glibc / compiler / kernel**. The approach is an Arch rootfs + chroot, without a separate VM:

```sh
# 1. rootfs (~120 MB download, 624 MB extracted)
curl -LO https://geo.mirror.pkgbuild.com/iso/latest/archlinux-bootstrap-x86_64.tar.zst
sudo tar -I zstd -xf archlinux-bootstrap-x86_64.tar.zst -C /srv/arch
cd /srv/arch/root.x86_64
# containers/sandboxes have no mount privilege; chroot needs these added by hand:
sudo cp /etc/resolv.conf etc/resolv.conf
sudo mknod -m 666 dev/null c 1 3; sudo mknod -m 666 dev/urandom c 1 9
echo 'Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch' | sudo tee etc/pacman.d/mirrorlist
sudo sed -i 's/^\[options\]/[options]\nDisableSandbox/' etc/pacman.conf   # the alpm sandbox user cannot switch
sudo rm etc/mtab && printf '/dev/root / ext4 rw,relatime 0 0\n' | sudo tee etc/mtab  # mtab pointed at /proc/self/mounts
sudo chroot . pacman -Syy && sudo chroot . pacman -S --needed gcc make pkgconf

# 2. toolchain: copy the host's ~/.rustup in (the 1.98.0 rustup ships is distro-independent, saving hundreds of MB)
sudo cp -a ~/.rustup /srv/arch/root.x86_64/root/.rustup
sudo cp -a ~/.cargo/registry /srv/arch/root.x86_64/root/.cargo/registry

# 3. build + compare (no /proc, so rust 1.98's default lld wrapper fails; fall back to bfd)
sudo chroot . /bin/bash -c 'T=/root/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu; \
  export LD_LIBRARY_PATH=$T/lib CARGO_HOME=/root/.cargo RUSTC=$T/bin/rustc PATH=$T/bin:/usr/bin:/bin; \
  export RUSTFLAGS="-C link-arg=-fuse-ld=bfd"; \
  cd /src/QZFile && cargo build --release -p qzsfs-mkfs --offline && \
  QZ_GOLDEN_8GIB=1 cargo test --release -p qzsfs-mkfs --offline'
```

Results (Arch: glibc 2.4x, gcc 16.2.1, rustc 1.98.0; versus Ubuntu 22.04: glibc 2.35, gcc 11, same rustc):

| Artifact | Ubuntu 22.04 | Arch |
|---|---|---|
| 64 MiB whole-image BLAKE3 | `1f6aaabd…43c9` | `1f6aaabd…43c9` |
| 8 GiB empty-volume golden (`empty_8gib.blake3`) | pass | pass (`empty_8gib_golden ... ok`) |

### 8.3 What the Windows side can run today

`fuser 0.16`, which `qzsfs-fuse` depends on, builds only on Linux / macOS (its build script panics elsewhere). On Windows it cannot be built as an ordinary member; the treatment: move `fuser` / `libc` into `[target.'cfg(unix)'.dependencies]`, add `#![cfg(unix)]` to `lib.rs` and `tests/tree.rs`, and keep a non-unix `main` in `src/main.rs` (prints "FUSE required; use WinFsp on Windows, not implemented yet" and `exit 2`). On Windows the crate is an **empty shell**: it compiles, contributes no cases, and gets filled in when M5 wires up WinFsp.

On a Windows box with rustc 1.98.0 / `x86_64-pc-windows-msvc`:

| Command | Result |
|---|---|
| `cargo build --workspace --all-targets` | passes |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `cargo test --workspace` | all green (fuse's 11 cases compile only on unix; 0 on Windows) |
| `cargo fmt --all --check` | passes |

On Windows `golden_empty_64mib` matches the expected value in the repository — the same expected value reproduces on an MSVC artifact; it was not recomputed.

The whole-volume golden (8 GiB) has **not run** on Windows yet, so "whole-volume byte-identical across platforms" rests on Ubuntu / Arch evidence; on Windows there is the 64 MiB golden and the format-level argument above. Running the 8 GiB case there needs an 8 GiB image on a data drive, which is a manual, disk-heavy step (see `docs/WINFSP.md` §5 for the mount side).
Conclusion: **the golden does not depend on the distribution** — it is determined solely by what `rustc 1.98.0` generates from our code plus our format; change glibc / gcc / kernel and the bytes stay. Conversely, the `1.98.0` in `rust-toolchain.toml` is a real constraint: any distribution with a different compiler version must be pinned back before comparing.

---

## 9. Relationship to existing documents

| This document | Supplemented from | Notes |
|---|---|---|
| §1 / §2 | Outline Strict Profile, QZSFS §11, QZSBOX §11 | Turns "two platforms" into a per-phase execution location |
| §3 | Dependency inventory §1.1 / §4 | Adds triple resolution and flow (the original only said "do not share") |
| §4 | QZSFS §7.1 / §7.4 | Adds the "who decides" column so the two ends do not each interpret |
| §5 | — | New |
| §6 | Dependency inventory §4 + this round's measurements | Three new items: `EBUSY`, case sensitivity, Developer Mode |
| §7 | Dependency inventory §6 | From a checklist to an executable order |
