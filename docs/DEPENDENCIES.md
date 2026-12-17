# Dependency and Environment Inventory (v0.2)

> Dependencies live in **three non-overlapping layers**, and any flat list misses one of them.

## 0. Three layers and where versions come from

| Layer | Authority | Written by | Hand-written? |
|---|---|---|---|
| Toolchain (rustc/cargo version, components) | `rust-toolchain.toml` | human | ✅ Written once, untouched afterwards |
| Crate dependencies (name + version + checksum) | `Cargo.toml` holds constraints, **`Cargo.lock` freezes versions** | cargo | ❌ **Never hand-write version numbers** |
| System dependencies (libfuse3, WinFsp, LLVM, qemu…) | **this document** | human | ✅ The main value of this file |

`Cargo.lock` is the version authority at the crate layer: checksums, the full dependency graph, and `cargo build` verifies it itself.
**Versions have exactly one source** and are never hand-written: on the first day of M0/M1 run `cargo generate-lockfile`, commit it, and every platform builds from it thereafter.

---

## 1. Toolchain

Pinned to **1.98.0** (already in `rust-toolchain.toml`); both ends must match, or lint baselines and dependency resolution diverge.

### 1.1 Windows

The target triple has **only two valid choices**; the classic gnu one currently installed cannot be used:

| Triple | Status | Notes |
|---|---|---|
| `x86_64-pc-windows-gnu` | ❌ **Unusable** | The default of a plain rustup install on Windows. `winfsp-sys`'s `build.rs` recognizes only `msvc` and `gnu + abi=llvm`, and hits `panic("unsupported triple")` on this one |
| `x86_64-pc-windows-msvc` | ✅ **Recommended** | Needs VS Build Tools 2022 with the Desktop C++ workload, plus a Windows SDK (any current 10.0.2xxxx works); the Rust side is one `rustup toolchain install` away |
| `x86_64-pc-windows-gnullvm` | ⚠️ Fallback | Needs the full LLVM/llvm-mingw stack; little community validation, not the mainline |

```powershell
# recommended path
rustup toolchain install stable-x86_64-pc-windows-msvc
rustup default stable-x86_64-pc-windows-msvc

# bindgen needs libclang; MSYS2's clang64 does not count for this
winget install LLVM.LLVM
# set the environment variable once to the bin directory (not the dll)
setx LIBCLANG_PATH "C:\Program Files\LLVM\bin"
```

> Keeping the gnu toolchain does not affect core/CLI development; only the Windows-side cross-dependencies of `qzsfs-winfsp` and `qzsbox` require msvc.

### 1.2 Linux (dual-boot partition + collaborator)

```bash
rustup toolchain install 1.98.0 --component rustfmt clippy
cargo install cargo-deny cargo-audit cargo-nextest
rustup toolchain install nightly --component llvm-tools   # fuzzing only, not in the build
```

---

## 2. System dependencies

| Purpose | Windows | Ubuntu 22.04+ | Arch |
|---|---|---|---|
| Mount backend | **WinFsp 2.1 MSI** (admin, once; `github.com/winfsp/winfsp` → Releases) | `fuse3 libfuse3-dev` | `fuse3` |
| Headers/discovery | — | `pkg-config build-essential` | `base-devel pkgconf` |
| C toolchain | VS 2022 Build Tools | `gcc` | `base-devel` |
| deb baseline packaging | — | **container: `ubuntu:22.04`** (glibc 2.35) | `podman` / `docker` |
| AppImage packaging | — | `appimagetool` (AppImage build on PATH; without FUSE use `--appimage-extract` or `APPIMAGE_EXTRACT_AND_RUN=1`) | `appimagetool` (AUR) |
| Crash injection (M4) | WSL2 (`wsl --install`, needs elevation + reboot) | `qemu-system-x86 libvirt-daemon-system` | `qemu-full libvirt` |
| Stress/diagnostics | `diskspd`, `fsutil` | `fio strace perf` | `fio strace perf` |
| POSIX semantics | — | `pjdfstest` (`make` after cloning) | same |
| Symlink prerequisite | **Developer mode on** (QZSFS §7.4.3) | native support | native support |

Two runtime settings that are easy to forget:

```bash
# /etc/fuse.conf: needed when using -o allow_other
user_allow_other

# DEK resident in memory (QZSFS §2.3 key constraint), otherwise mlock fails
# /etc/security/limits.d/qzsfs.conf
*  soft  memlock  524288
*  hard  memlock  524288
```

Platform scope (F1, since 2026-12-08): only two columns in this table are first-class platforms — Windows 10/11 x64 (MSVC) and Linux x64 (glibc ≥ 2.35). macOS / *BSD / ARM are out of scope; every "anything not Unix is Windows" pattern in `crates/*/src` has been replaced with an explicit `cfg(windows)`, and the platform guard is a `target_os` allowlist (`#[cfg(not(any(target_os = "linux", windows)))] compile_error!`) — never `not(any(unix, windows))`, which would let macOS through and leave only a pile of `E0308`. Hence this table has no third column: adding a platform means adding a whole row of system dependencies plus an EXPLAIN, not editing a few `cfg`s.

---

## 3. Crate allowlist (versions resolved by cargo; only "whether" is frozen here)

Per QZSFS §5.5 and QZSBOX §9: **only audited crates, no self-implemented cryptographic primitives**.

| crate | Purpose | License | Notes |
|---|---|---|---|
| `aes-gcm` | Block AEAD (fixed AES-256-GCM) | MIT OR Apache-2.0 | Software fallback without AES-NI, identical results |
| `aes-siv` | Deterministic file-name encryption | MIT OR Apache-2.0 | RFC 5297 vectors |
| `chacha20poly1305` | QZSBOX body XChaCha20 | MIT OR Apache-2.0 | RFC 8439 |
| `argon2` | Passphrase KDF (256 MiB / t=3 / p=4) | MIT OR Apache-2.0 | RFC 9106 |
| `hkdf` `sha2` | Key derivation / hashing | MIT OR Apache-2.0 | |
| `hmac` | Key-slot `slot_hmac`, journal frame MAC (SPEC §4 / §8) | MIT OR Apache-2.0 | Added in phase 4, see the review note below |
| `blake3` | Directory keys, signature digests, AAD | CC0-1.0 OR Apache-2.0 | Builds with optional SIMD off |
| `zeroize` `subtle` | Wiping / constant-time comparison | MIT OR Apache-2.0 / BSD-3-Clause | Rewrites must not be optimized away |
| `rand_chacha` | CSPRNG | MIT OR Apache-2.0 | |
| `getrandom` | System entropy source (seeds the CSPRNG) | MIT OR Apache-2.0 | Added in phase 3, see the review note below |
| `x25519-dalek` | QZSBOX public-key encryption | BSD-3-Clause | RFC 7748 |
| `ed25519-dalek` | Signatures (v2; v1 only generates keys) | BSD-3-Clause | Version locked now |
| `bech32` | Public-key export encoding | MIT OR Apache-2.0 | BIP-173 |
| `fuser` | Linux FUSE3 backend | MIT | `cfg(target_os="linux")` only; **pinned to 0.16** (0.14 has RUSTSEC-2021-0154; 0.17 switches to a new API — `&self` + `INodeNo` — not followed in M2); `default-features = false`, no libfuse linkage, relies on `fusermount3` |
| `winfsp` `winfsp-sys` | Windows mount (Rust bindings) | **GPL-3.0** (exception, see below) | `cfg(windows)` only; requires WinFsp ≥ 2.x; `deny.toml` has two `licenses.exceptions` |
| `rayon` | Parallel encryption | MIT OR Apache-2.0 | |
| `byteorder` `thiserror` | Byte order / error types | MIT OR Apache-2.0 | |
| `libc` | errno constants in `qzsfs-fuse` (`ENOENT`/`EROFS`/`EIO`); `prctl` in `qzsfs-device::harden` | MIT OR Apache-2.0 | Added in phase 5; harden does one `PR_SET_DUMPABLE` with a SAFETY comment |
| `interprocess` | `LocalSocketStream` / `Listener` for Windows named pipes (`qzsfs-control`) | MIT OR Apache-2.0 | `cfg(windows)` only; the Unix side still uses `std::os::unix::net` untouched. Local IPC only, no networking |
| `widestring` | Converts `PIPE_SDDL` into a `U16CString` for `SecurityDescriptor` (`qzsfs-control`) | MIT OR Apache-2.0 | `cfg(windows)` only; a direct dependency added in F4, already in `interprocess`'s tree, so the lockfile adds no downloads |
| `windows-sys` | Process object DACL: `ConvertStringSecurityDescriptorToSecurityDescriptorW` / `SetSecurityInfo` (`qzsfs-device`) | MIT OR Apache-2.0 | `cfg(windows)` only; added in F5, pinned to 0.61 with only `Foundation`/`Security`/`Security_Authorization`/`System_Threading` enabled; F14 adds `Win32_Storage_FileSystem` + `Win32_System_IO` + `Win32_System_Ioctl` for `FSCTL_SET_SPARSE` (`FSCTL_SET_SPARSE` lives in `System_Ioctl`, not in `Storage_FileSystem`) and `FILE_STANDARD_INFO.AllocationSize`; `qzsfs_device::winfsp` adds `Win32_System_Registry` + `Win32_System_LibraryLoader` for the pre-check |
| `serde` `serde_json` | JSON encoding for control channel v1 (`qzsfs-control`), GUI display/model layer, and the agent broker/bridge (`qzsfs-agent`: policy, IPC, audit JSONL, MCP JSON-RPC) | MIT OR Apache-2.0 | Added 2026-12-07; **never** in `qzsfs-core`/`qzsfs-crypto`. `qzsfs-agent` adds no new crates: it reuses allowlisted `aes-gcm`, `hmac`, `sha2`, `serde`, `serde_json`, `clap`, and `getrandom` |
| `clap` | CLI argument parsing (`qzsfs-cli`, `derive` feature) | MIT OR Apache-2.0 | Added 2026-12-17 (PR #8); declared once in `[workspace.dependencies]` with the major constraint `4`, resolved to `4.6.10`; pulls 15 transitive crates, all `MIT OR Apache-2.0` except `strsim` (`MIT`), so no new license category and `deny.toml` is unchanged |
| `eframe` `egui` `egui_extras` `egui_plot` | GUI | MIT OR Apache-2.0 | Always `default-features = false` |
| `rfd` `single-instance` `tracing` | File dialogs / single instance / logging | MIT OR Apache-2.0 | GUI only |
| `winresource` | Emits the exe `VERSIONINFO` block | MIT | Build-dependency only, nothing linked in; Windows targets only; version from `CARGO_PKG_VERSION` |
| `egui_kittest` | GUI snapshot regression (dev) | MIT OR Apache-2.0 | |

**`deny.toml` already encodes the allowed license set from this table**; adding a license requires a review.
**Why the GUI pulls in eframe**: `eframe 0.38` (`default-features = false` plus `glow`/`default_fonts`/`x11`/`wayland`), together with `egui`, `winit`, `glow`, `ahash` and other transitive dependencies, were introduced with `cargo deny check licenses` reporting `licenses ok` — no new license category, so the allowlist is unchanged. It also confirmed: without the `gui` feature the dependency tree contains no eframe/egui (a parity requirement), and no `image`/`webbrowser`/HTTP client was pulled in (`eframe`'s `links` and `image` features are off). Two historical warnings remain, unrelated to the GUI: `winfsp`/`winfsp-sys` use the deprecated `GPL-3.0` identifier (already allowed via `licenses.exceptions`), and the allowlisted `MPL-2.0` has no matching crate yet.

**Why H4 adds these dependencies**:
- **New crate `qzsfs-unlock`**: a workspace-internal crate (`publish = false`), not a new external dependency. It depends only on `eframe` (same trimmed configuration as `qzsfs-gui`), `qzsfs-format`, and `zeroize` — **deliberately not linking** `qzsfs-core` / `qzsfs-crypto` / `egui_extras` / `egui_plot` / `rfd`, so that "the little passphrase window" contains no line of code that can touch the volume format.
- **`zeroize` moved from "crypto only" to a direct dependency of `qzsfs-cli` and `qzsfs-fuse`**: a passphrase read from an fd is wrapped in `Zeroizing`, and the three sources on the fuse side (environment variable / file / fd) are unified as `Option<Zeroizing<Vec<u8>>>`. Already allowlisted; no new license.
- **Two new licenses: `OFL-1.1`, `Ubuntu-font-1.0`**. They come from fonts, not code: `eframe`/`egui`'s `default_fonts` feature compiles `epaint_default_fonts` into the binary, whose SPDX is `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`. Fonts are "data carried along with the artifact", create no source-code infection, and do not affect a future GPL-3.0 open-source path; `deny.toml` has a comment saying so.
- `cargo deny check licenses` now has only the two historical warnings: `winfsp`/`winfsp-sys` using the deprecated `GPL-3.0` identifier (allowed via exceptions), and no crate hitting `MPL-2.0`.

**Resolved versions (locked when phase 3 first added real dependencies, see `Cargo.lock`)**: `chacha20poly1305 0.10.1`, `hkdf 0.12.4`, `sha2 0.10.9`, `blake3 1.8.9`, `x25519-dalek 3.0.0`, `zeroize 1.9.2`.

**Added in phase 4 (QZSFS encryption layer)**: `aes-gcm 0.10.3`, `aes-siv 0.7.0`, `hmac 0.12.1`, `argon2 0.5.3`.

> **`hmac` is the second "add one line" case**. Rationale: `slot_hmac` in SPEC §4 and the journal frame MAC in §8 are both HMAC-SHA256 (verify the MAC before touching GCM, so a tampered slot never even reaches decryption — one less side channel); `hmac` is already in `hkdf`'s dependency tree, so allowlisting it merely promotes a transitive dependency to a direct one without new code. License MIT OR Apache-2.0, already in `deny.toml`'s allowlist.
>
> **`sha2` will exist in both 0.10 and 0.11**: `ed25519-dalek 3.0` pulls `sha2 0.11` (with `digest 0.11`), while our code uses `sha2 0.10` (with `digest 0.10`, the ecosystem of `hkdf 0.12`/`hmac 0.12`). Both are allowlisted, not linked to each other, and `cargo deny` is green; merge when `hkdf`/`hmac` move to the 0.13 batch — never upgrade early just to make the lockfile look tidy.

> **Phase 3 added one dependency outside the allowlist: `getrandom`.** This is the inventory's first "add one line" case, following the §3 review process. Rationale: the CLI must seed `rand_chacha`, and the standard library on 1.98 has no `std::random` yet; `getrandom` is the rust-lang-maintained binding to the system entropy source (Linux `getrandom(2)` / Windows `BCryptGenRandom`), and there is no smaller alternative. It takes part in no cryptographic computation and only fetches seeds.
>
> **Lower-bound constraints (security requirements, not preferences)**: `x25519-dalek` must be ≥ 3.0 and `ed25519-dalek` must be ≥ 3.0 (2.x drags back `curve25519-dalek 4.1.3` and hits the same advisory again). `curve25519-dalek 4.1.3`, depended on by 2.x, hits `RUSTSEC-2026-0620` (the AVX-512 backend can miscompute scalar multiplication; x-only multiplication is unaffected, but `deny.toml`'s `ignore` stays empty, so it must be solved by version). 3.0 brings `curve25519-dalek 5.1.0`, outside the affected range. Any future downgrade must first run `cargo deny check advisories`.

> **One licensing exception needs to be stated clearly**: WinFsp itself is **GPLv3 + FLOSS exception**. We link to it dynamically through its DLL and ship its MSI alongside, which falls under the exception's "use by non-free software" and does not infect this project's code; but it is not a crate, so it is not in `deny.toml` and cannot be "upgraded freely" like other dependencies — upgrades require rechecking the exception terms.
>
> **The second exception added by M5: the `winfsp` / `winfsp-sys` crates themselves are GPL-3.0.** This is not the same as the FLOSS exception above: the exception covers only WinFsp's DLL, while the official Rust bindings are genuinely GPL-3.0 code statically linked into our binaries. `deny.toml` therefore gained two `licenses.exceptions`, with the cost written in the comments:
> - It affects Windows artifacts only; the Linux/Arch fuse backend does not link it;
> - **Once a Windows binary is distributed, the whole thing is GPL-3.0**;
> - Repository crates stay `publish = false` (never published to crates.io; distributed only as part of the repository and its artifacts);
> - If a closed-source Windows build is ever needed, these two crates must be replaced (writing FFI yourself still faces `winfsp-sys`'s license, or switch to `winfsp_wrs`).

> **Re-settled on open-sourcing (2026-12-09)**: the project is published under **GPL-3.0-or-later** (see `LICENSE`), so:
> - The `winfsp` / `winfsp-sys` GPL-3.0 exception is **accepted permanently**; no crate swap, no hand-written FFI;
> - Repository source is or-later; a distributed Windows binary is a combined work with these v3-only crates and is therefore offered as **GPL-3.0**, carrying its Corresponding Source (`THIRD-PARTY-NOTICES.md` §1.1);
> - Linux/Arch artifacts do not link them and carry no such obligation;
> - The old rule changes shape instead of disappearing: **binaries may be published — never without their source.**
>
> While here, state the "indirect call" relationship precisely to avoid future misreading: project code **does not link WinFsp itself**; the call chain is
> `qzsfs-core → winfsp crate (GPL-3.0, statically linked into our binaries) → delay-loads the WinFsp DLL at runtime`.
> In other words, the relationship to WinFsp itself is indeed indirect and dynamic (the DLL comes from a user-installed WinFsp, and the FLOSS exception covers such use),
> but the `winfsp` Rust binding is still statically linked into the artifact under GPL-3.0 — **"indirect call" addresses the WinFsp layer, not the crate layer**.
> That layer is handled by licensing the whole project GPL-3.0-or-later and shipping the notices.

---

## 4. Dual-platform collaboration rules (this section trips people up more than the dependencies)

1. **Do not share `target/`**. Windows (msvc) and Linux artifacts, incremental caches, and file-lock semantics are mutually incompatible, and a cross-partition `CARGO_TARGET_DIR` brings path and hard-link problems. Each side keeps its own; `.gitignore` already excludes it.
2. **Do not share `~/.cargo/registry`** (sharing is optional, but the benefit is smaller than the risk). It barely works when both `cargo` versions match; once they diverge, the index cache gets corrupted.
3. **Line-ending rules**: `core.autocrlf=false`, with the rules in `.gitattributes` (already in place). This is not fastidiousness — QZSFS §12 and QZSBOX §12 both require "no text mode, no line-ending conversion", and any automatic CRLF conversion breaks byte-for-byte cross-platform golden comparison.
4. **Do not run acceptance on images stored on ntfs-3g**. Sparse semantics, 100 ns timestamps, permission bits, and `SEEK_HOLE` all distort there, and the "inconsistency" you measure is the host FS's fault, not the project's. Correct approach: place a copy on each native partition and compare `SHA-256` + `qzsfs info --json` + `fsck -n` output.
5. **Dual-boot clocks**: on the Linux side run `timedatectl set-local-rtc 0` (interpret the RTC as UTC consistently), otherwise switching back and forth shifts the mtime baseline and interferes with the timestamp round-trip cases in §12.
6. **Disk quotas**: an 8 GiB sparse image fits on any modern drive, but M3's "write 1 GiB / 100k files" and M4's 200 crash tests want tens of GB of free space — run them on the Linux partition's ext4, not on the system drive.

---

## 5. CI matrix (the second safety net beyond the two systems)

| Runner | Runs | Why |
|---|---|---|
| `ubuntu-22.04` | Full unit tests, FUSE integration, `pjdfstest`, fuzz smoke, deb packaging | glibc 2.35 baseline; packages built on Arch do not run on 22.04 |
| `windows-2022` | core unit tests, `qzsfs-winfsp` build + smoke | Strict Profile's "byte-identical" needs a second platform to compare |
| Arch container (optional) | PKGBUILD, glibc 2.4x compatibility smoke | Compile/smoke only, no release artifacts |

---

## 6. One-time setup checklist

**Windows**
- [ ] `rustup toolchain install stable-x86_64-pc-windows-msvc` and set it as default
- [ ] Install LLVM and set `LIBCLANG_PATH`
- [ ] Install WinFsp 2.1 MSI as administrator; confirm `HKLM\SOFTWARE\WOW6432Node\WinFsp\InstallDir` exists
- [ ] Enable Developer Mode (symlink prerequisite)
- [ ] `wsl --install` + reboot (rehearse locally on the FUSE side; optional but strongly recommended)

**Linux**
- [ ] `fuse3 libfuse3-dev pkg-config build-essential`
- [ ] `cargo-deny cargo-audit cargo-nextest`
- [ ] `qemu-system-x86 libvirt` plus a test VM that can be `virsh destroy`ed (for M4)
- [ ] A cheaper smoke level: `qemu-system-x86 busybox-static cpio` is enough to run `scripts/qemu-smoke.sh`
      (host `vmlinuz` + a homemade initramfs, TCG without KVM, about 100 s for 8 stages; this is the path actually used in the sandbox)
- [ ] `fio`, `pjdfstest`
- [ ] `user_allow_other`, the `memlock` limits, `set-local-rtc 0`
- [ ] Bring up an `ubuntu:22.04` container and build the deb with it

**Repository**
- [ ] `cargo generate-lockfile` and commit `Cargo.lock` (first day of M0/M1)
- [ ] `cargo deny check` / `cargo audit` in the first CI pipeline

**Why the control channel adds `serde`**:
- **New internal crate `qzsfs-control`** (`publish = false`): protocol and file layout only; touches neither the volume format nor keys; depends only on `serde` + `serde_json` + (unix) `std::os::unix::net`.
- **New external dependencies `serde` / `serde_json`**: both `MIT OR Apache-2.0`, covered by the existing `deny.toml` set; one new allowlist row. Chosen over hand-written JSON because protocol fields will grow, and a hand-written parser that falls out of sync silently drops fields — more dangerous than one more audited crate.
- `qzsfs-gui` depends directly on `serde_json` to render `qzsbox inspect --json` as a field table (same reason, no new license category).
- `cargo deny check licenses` still reports `licenses ok`; the two historical warnings (`winfsp` deprecated identifier, `MPL-2.0` unmatched) are unchanged.

**What the QZSBOX workbench adds**:
- `qzsbox-cli` gained **`qzsfs-format`** (a workspace-internal crate, `publish = false`) and **`zeroize`** (`Apache-2.0 OR MIT`, already in the dependency set).
  - Why `qzsfs-format`: the passphrase frame `[u32 LE len][bytes]` must share **one implementation** with the `qzsfs` side — copying it into QZSBOX would plant a "format drift between the two" landmine.
  - Why `zeroize`: the read frame is wrapped in `Zeroizing`, consistent with the `qzsfs` side; no new license category.
- `qzsfs-unlock` still has only `eframe` + `qzsfs-format` + `zeroize`, and **does not link** `qzsbox-core` — the passphrase window neither needs nor should understand any cryptography.
- The GUI side added no external dependency: `handshake::run_box()` reuses the existing `Command` + `UnixStream::pair()` path.

---

## Revision history


- **v0.2** — §0 became "three layers of dependencies and where versions come from", dropping the comparison with `requirements.txt`.