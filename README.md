# QZFile

[![ci](https://github.com/NormalTable5801/QZFile/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NormalTable5801/QZFile/actions/workflows/ci.yml)
[![license: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![rust 1.98](https://img.shields.io/badge/rust-1.98-orange.svg?logo=rust)](rust-toolchain.toml)
[![platform: Windows 11 | Linux](https://img.shields.io/badge/platform-Windows%2011%20%7C%20Linux%20FUSE3-lightgrey.svg)](#platforms)
[![version 0.1.0](https://img.shields.io/badge/version-0.1.0-blue.svg)](CHANGELOG.md)

**English** | [简体中文](README.zh-CN.md)

> [!CAUTION]
> **Not audited, not for production.** No independent security audit has been performed. Do not store data you cannot afford to lose, and do not keep it as the only copy.

A local encrypted-storage toolkit: put your data into a single file, open it with a passphrase or a key, with native implementations on Windows and Linux. Our own code does not use the network, run a daemon, or talk to a cloud; third-party components we load are outside that claim.

> Built by an obsessive-compulsive with a deep interest in computers. The computing world cannot be made absolutely safe, but on the road toward safety, it is enough.

## Contents

- [What this is](#what-this-is)
- [Status](#status)
- [Security boundary](#security-boundary)
- [Platforms](#platforms)
- [Building](#building)
- [Quick start](#quick-start)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)
- [Development and acceptance](#development-and-acceptance)
- [Licensing](#licensing)
- [Contributing](#contributing)

## What this is

Two independent tools sharing one set of cryptographic rules but **not a disk format** — one is a mountable volume, the other a single-use envelope.

| Tool | What it does | Container (told apart by magic) |
|---|---|---|
| **QZSFS** — QZSafeFileSystem | Packs a directory into a single encrypted volume; once mounted, read and write it like an ordinary file system | `.bin` / `QZSFSBIN` |
| **QZSBOX** | Seals a single file into an envelope that only the recipient's private key can open | `.bin` / `QZSBOX01` |

What they share are four hard rules: a single profile (no compatibility switches), zero semantic downgrade, reject anything unknown, and never implement a cryptographic primitive yourself. The design keeps one direction only: cut features in favor of cleanliness, never compromise for the ecosystem.

![QZSFS block-level layout: superblock, journal, inode table, nonce area, tag area and data area along the block address axis of the image; one data block's ciphertext, nonce and tag live in three places; a file reaches its blocks through dir entry → inode → extent → data block](src/QZSFS-Block-Level-Layout-EN.png)

*Block layout of an 8 GiB image. Ciphertext, nonce and tag of a single data block sit in three separate areas, and a file walks dir entry → inode → extent → data block to find its own; the byte-level rules are in the [QZSFS SPEC](docs/SPEC.md).*

## Status

Version `0.1.0`, open source under **GPL-3.0-or-later** ([LICENSE](LICENSE)). The design is frozen (QZSFS v0.8 / QZSBOX v0.6 / two byte-level SPECs v0.1); implementation proceeds per the [kickoff plan](docs/KICKOFF-PLAN.md).

| Member | Status | Available commands |
|---|---|---|
| QZSBOX | **Available** | `keygen` `export-pub` `seal` `open` `inspect` |
| QZSFS | **Available** | `create` `passwd` `info` `ls` `cat` `stat` `put` `mkdir` `rm` `rmdir` `mv` `truncate` `recover` `fsck` `doctor` `bench` `mount` `unmount` `status` `cancel` `destroy` |
| GUI | **Available** (`--features gui`) | Create volume / mount / doctor / change passphrase / QZSBOX workbench / drag-and-drop import |

Both mount backends have been accepted on real machines: Windows WinFsp (drive letter plus 1 GiB read/write), Linux FUSE3 (mount point, plus one extra smoke round on a real QEMU kernel). `cargo test --workspace` passes 242 cases with 4 ignored on Windows (the `#[ignore]` cases that need a real mount).

**Known unimplemented**, explicitly rejected or failing outright, with no pretense of support:

- `rekey`, `lease break`, `fsck -y`
- Whole-image rollback detection (the format reserves `epoch` / `mount_count`; the host-side comparison is not written)
- Cross-machine write leases (the layout reserves a lease block; holder / heartbeat / takeover do not exist)
- Multi-level B+tree per directory — currently a single level over multiple blocks, at most 255 blocks per directory (≈ 1 MiB of directory entries)
- `mlock` / `SeLockMemoryPrivilege` page locking

Criteria and numbers from each real run are not archived separately; see `git log`.

## Security boundary

**Promised**: content confidentiality plus integrity.

- Data: AES-256-GCM at the block layer; file names encrypted deterministically with AES-256-SIV, with the lookup key ASCII-folded before encryption (case-insensitivity lives here)
- Position binding: block AAD = `block_id ‖ class`; directory entries additionally bind `parent_inode ‖ dir_generation` — swapping a block number, changing a class, or moving an entry into another directory all fail to decrypt
- Rejection policy: unknown version, undefined feature bits, non-zero reserved bits, `capsule_type=2` — all rejected, with no "lenient read" branch
- Passphrase: never a command-line argument (it would land in `ps` and the shell history); only `--passphrase-fd` / `--passphrase-file` / environment variables. The GUI has no passphrase field: it always spawns a separate `qzsfs-unlock`, connected to the child by a single pipe

**Not promised**:

- **Origin authentication.** QZSBOX v1 provides confidentiality only and **does not sign**: a successful open proves the content is intact and untampered, not who sent it. Against impersonation or a swapped public key there is no technical countermeasure — verify fingerprints out of band
- **Rollback resistance.** A whole image swapped for an older copy is currently undetectable
- **Ransomware / deletion resistance.** There is no second copy; `destroy` wipes the key slots and the data is unrecoverable
- **Hidden (deniable) volumes.** Not in this phase, and no format bits reserved
- **Platform equivalence.** Screenshot protection exists on Windows only and covers the passphrase window only; dump suppression is `Applied` on Linux but only `Mitigated` on Windows

Countermeasures, enforcement points, and current status for the 14 threats are in the [threat model](docs/THREAT-MODEL.md).

## Platforms

| Platform | Mount backend | Form | Acceptance |
|---|---|---|---|
| Windows 11 22H2+ | WinFsp 2.x | Drive letter (e.g. `Q:`) | Real machine, W1–W10 |
| Ubuntu 22.04+ | FUSE3 | Mount point | Real machine + real QEMU kernel |
| Arch / KDE Plasma 6 | FUSE3 | Mount point | Reference platform, same code |

The GUI is egui/eframe + OpenGL (llvmpipe software rendering without a GPU) with both X11 and Wayland compiled in. **CJK fonts are not embedded** (saves 20 MB); at runtime it looks for `NotoSansCJK` → `wqy-microhei` → `DejaVuSans`, and still opens a window when none is found, but CJK text renders as boxes and the log records it.

## Building

Prerequisite: Rust **1.98** (pinned by `rust-toolchain.toml`, edition 2024).

Windows additionally needs the **msvc target plus the WinFsp runtime**. The target takes two commands; skipping one breaks outside the repository:

```powershell
rustup set default-host x86_64-pc-windows-msvc   # affects toolchains installed later
rustup default 1.98.0                            # affects the current default toolchain
```

Linux needs `fuse3` (`libfuse3-dev`); for the GUI add CJK fonts: `fonts-noto-cjk` (Debian family) / `noto-fonts-cjk` (Arch).

```bash
cargo build --release -p qzsfs-cli -p qzsbox-cli -p qzsfs-mkfs
cargo build --release -p qzsfs-gui --features gui    # the GUI requires the feature
```

Two ordering pitfalls:

- **Test first, build the GUI last.** `cargo test --workspace` builds the bin target without `gui` and overwrites the previous exe with a ~129 KB stub (double-clicking the stub shows "GUI not compiled" rather than exiting silently)
- Line-ending and encoding conversion are globally disabled by `.gitattributes` (`* -text`); do not change `core.autocrlf`

Packaging: `scripts/package-zip.ps1` (Windows), `scripts/package-deb.sh`, `scripts/package-appimage.sh`, `packaging/PKGBUILD` (Arch). Each turns a local build into a zip / deb / AppImage / Arch package; anything passed on to someone else must carry the corresponding source alongside (see [licensing](#licensing)).

The project publishes no binaries and no crates.io packages (every workspace crate is `publish = false`): build from source, or use the scripts above to produce a deb / PKGBUILD / zip yourself.

## Quick start

QZSFS — create, mount, check:

```bash
qzsfs create  vault.bin --size 8G          # default 8 GiB; 64 MiB–16 TiB, 4 KiB aligned
qzsfs mount   vault.bin --rw               # no mount point: mounts to a temp dir, cleaned up on unmount
qzsfs mount   vault.bin /mnt/vault --rw    # Linux: explicit path (created for you if missing)
qzsfs mount   vault.bin Q: --rw            # Windows: explicit drive letter (auto-picks a free one otherwise)
qzsfs status                               # currently mounted volumes (including control sessions)
qzsfs unmount /mnt/vault                   # or Q:; Ctrl-C takes the same shutdown path, so don't use kill
qzsfs fsck    vault.bin                    # read-only consistency scan, exit code 6 on problems
```

QZSBOX — two keys, one envelope:

```bash
qzsbox keygen     --out me.key                      # generate an identity (X25519 + Ed25519)
qzsbox export-pub --key me.key                      # hand the public key to the other side
qzsbox seal       --to peer.pub --in secret.zip --out secret.bin
qzsbox open       --key me.key --in secret.bin --out secret.zip
qzsbox inspect    secret.bin                        # inspect the header without decrypting: recipient fingerprint, size, block count
```

Three ways to supply a passphrase, **never plaintext on the command line**: `--passphrase-fd <n>` (reads one frame `[u32 LE len][bytes]`), `--passphrase-file <file>` (first line), environment variables `QZSFS_PASSPHRASE` / `QZSBOX_PASSPHRASE`. The full command surface is in `qzsfs help` / `qzsbox help`; exit codes 0–9 and the errno mapping are in the [error code table](docs/ERRORS.md).

## Repository layout

```
crates/
  qzsfs-format/    on-disk structures, serialization, bounds-checked accessors, version upgrades
  qzsfs-crypto/    KDF, AEAD, SIV, HKDF, key slots, zeroize
  qzsfs-device/    BlockDevice trait: file image / memory / read-only wrapper
  qzsfs-journal/   WAL writes, commit, replay, checkpoint
  qzsfs-core/      path resolution, inodes, directory blocks, extents, allocator, cache, fsck
  qzsfs-fuse/      Linux FUSE3 backend (cfg(unix))
  qzsfs-winfsp/    Windows WinFsp backend (cfg(windows))
  qzsfs-control/   control channel: AF_UNIX / named pipe
  qzsfs-cli/       the qzsfs command line
  qzsfs-mkfs/      deterministic volume creation (tests and goldens only)
  qzsfs-testkit/   temporary-volume fixtures for tests (dev only, not shipped)
  qzsfs-gui/       egui front end (--features gui)
  qzsfs-unlock/    standalone passphrase window (the GUI's only passphrase entry)
  qz-cli-support/  argv plumbing (the only place that reads process arguments)
  qzsbox-format/   qzsbox-core/   qzsbox-cli/
docs/              design documents (16, see below)
scripts/           gates, acceptance, packaging, smoke tests
packaging/         PKGBUILD
src/               README figures (block-level layout, EN and CN)
```

17 crates, divided along the boundaries in [QZSFS §9](docs/QZSFS-DESIGN.md) / [QZSBOX §9](docs/QZSBOX-DESIGN.md): core knows nothing about operating systems, and the two backends only translate protocols.

## Documentation

| File | Content |
|---|---|
| [Project outline](docs/PROJECT-OUTLINE.md) | Positioning, spirit, family structure, boundary ledger |
| [QZSFS design](docs/QZSFS-DESIGN.md) | Disk format, key hierarchy, Strict Profile, milestones and acceptance |
| [QZSBOX design](docs/QZSBOX-DESIGN.md) | Capsule format, encryption flow, capability boundary of v1 without signatures |
| [QZSFS byte-level SPEC](docs/SPEC.md) | Constants, layout, superblock, key slots, block layer, inode, journal, mount order |
| [QZSBOX byte-level SPEC](docs/QZSBOX-SPEC.md) | Capsule layout, header and slots, Meta/Body, key derivation, parse order |
| [Threat model](docs/THREAT-MODEL.md) | Attacker model, four ledgers, what can leak, threat → enforcement point → status |
| [Error code table](docs/ERRORS.md) | Family exit codes 0–9, errno mapping, control protocol, message rules |
| [Test plan](docs/TEST-PLAN.md) | Six layers and where they run, vector and golden registry, tamper matrix, outstanding debt |
| [Kickoff plan](docs/KICKOFF-PLAN.md) | Phase order and rationale, open decisions, negative acceptance |
| [UI technology selection](docs/UI-ASSESSMENT.md) | Runtime form, security invariants I1–I6, control protocol |
| [Control channel v1](docs/CONTROL-CHANNEL-V1.md) | One JSON per line, session directory, state machine |
| [Dual-platform development](docs/DUAL-PLATFORM.md) | Which side each phase happens on, how code flows, daily commands, six pitfalls |
| [Dependencies and environment](docs/DEPENDENCIES.md) | Toolchains, system dependencies, crate allowlist, collaboration rules |
| [WINFSP](docs/WINFSP.md) | Windows backend implementation, W1–W10 acceptance record, license structure |
| [Performance](docs/PERF.md) | Benchmark methodology and measured numbers |
| [Glossary](docs/GLOSSARY.md) | The English terms `docs/` uses, and the two writing habits it follows |

## Development and acceptance

```bash
scripts/gate.sh                                # Linux: fmt + clippy + test + deny
pwsh scripts/gate.ps1                          # Windows: the same gate; CI calls it too
scripts/gate.sh --with-golden --with-scale     # plus the 8 GiB full-image golden and the 100k-file scale run
```

Tests come in six layers: unit / golden vectors / real-mount semantics / crash injection / performance / threat coverage. Which machine each layer runs on and what the criteria are is in the [test plan](docs/TEST-PLAN.md).

A few manual acceptance runs cannot be replaced by `cargo test`; the scripts live in `scripts/`: `mount-readonly-smoke.sh`, `mount-rw-smoke.sh` (real Linux mounts), `qemu-smoke.sh` (real QEMU kernel, standing in for `/dev/fuse`), `crash-200.sh` / `crash-smoke.ps1` (200 forced process kills), `scripts/powercut/` (200 rounds of whole-VM `kill -9` in QEMU: `prepare.sh` + `run.py`), `security-check.sh` / `.ps1`, `policy-check.sh`, `bench.sh`.

One rule: **green CI ≠ the two sides agree**. A cross-platform conclusion comes only from running both sides and comparing, see [dual-platform development](docs/DUAL-PLATFORM.md).

## Licensing

**GPL-3.0-or-later**: full text in [LICENSE](LICENSE), and every source file carries an SPDX header (`GPL-3.0-or-later`). Use, modify, and redistribute freely, commercially included; when you distribute, you must pass on the same license and provide the corresponding source, and you may not add further restrictions.

One distinction has to be stated: **a Windows build is, as a whole, GPL-3.0 (v3)**. Not because of WinFsp itself — that is a runtime prerequisite, never bundled, licensed GPLv3 with a FLOSS exception — but because the `winfsp` / `winfsp-sys` Rust bindings are GPL-3.0 and are statically linked into the exe. So a Windows build, once handed to someone else, must carry the source archive of the same commit alongside. Linux and Arch builds contain neither crate and are plain or-later.

- Third-party inventory, where each GPL obligation applies, and why a Windows build is v3: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
- License texts for the embedded fonts (Hack / Noto Emoji / Ubuntu Light / emoji-icon-font): [LICENSES/](LICENSES/) — keep them with any binary you redistribute
- Security policy and disclosure channel: [SECURITY.md](SECURITY.md)

**No warranty, and no third-party security audit.** A careful format and a thick test suite still do not mean "reviewed by cryptographers" — do not put data you cannot lose into it.

## Contributing

The repository is [NormalTable5801/QZFile](https://github.com/NormalTable5801/QZFile). Issues and pull requests are welcome, including ones that only poke holes in the design docs. Read [CONTRIBUTING.md](CONTRIBUTING.md) first:

- The rules are not negotiable: single profile, no semantic downgrade, unknown means reject, no home-grown cryptography
- `unsafe_code = "deny"` plus clippy's `unwrap_used` / `expect_used` / `panic` are the baseline; anything needing `unsafe` starts as an issue
- One gate command: `scripts/gate.sh` (`pwsh scripts/gate.ps1` on Windows) — the same one CI runs
- Branches: `dev` is the integration line (daily work lands here, normally ahead of `main`, not promised stable); `main` is the stable line (releases and hotfixes only); **open PRs against `dev`**
- A new dependency is a review: `docs/DEPENDENCIES.md` §3, `deny.toml`, and `THIRD-PARTY-NOTICES.md` change in the same commit

Security is the exception: **do not** open a public issue, use the private channel in [SECURITY.md](SECURITY.md). Release history is in [CHANGELOG.md](CHANGELOG.md).

The v0.1.0 design, implementation, and acceptance work was done by the original author. The project is maintained by [@NormalTable5801](https://github.com/NormalTable5801), and outside contributions go through the same gate as everything else.
