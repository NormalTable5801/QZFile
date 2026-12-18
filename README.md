# QZFile

![QZFile](src/qzfile-banner.png)

[![ci](https://github.com/NormalTable5801/QZFile/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NormalTable5801/QZFile/actions/workflows/ci.yml)
[![license: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![rust 1.98](https://img.shields.io/badge/rust-1.98-orange.svg?logo=rust)](rust-toolchain.toml)
[![platform: Windows 11 | Linux](https://img.shields.io/badge/platform-Windows%2011%20%7C%20Linux%20FUSE3-lightgrey.svg)](#platforms)
[![version 0.1.1](https://img.shields.io/badge/version-0.1.1-blue.svg)](CHANGELOG.md)

**English** | [简体中文](README.zh-CN.md)

> [!CAUTION]
> **Not audited, not for production.** No independent security audit has been performed. Do not store data you cannot afford to lose, and do not keep it as the only copy.

AI agents now hold real access to files and systems. Humans and agents stand on the same security boundary as equally important subjects of defense. QZFile is built for this era: one encrypted vault, with locked, human mode, and agent mode as three peer states.

Put your files into a single `.bin` vault, then choose how it is used: keep it locked with only ciphertext on disk; unlock it with a passphrase and mount it like a USB drive; or, when you need to use an agent, open only the paths and read/write permissions you specify, letting an MCP client access them under policy with an access log. Human mode and agent mode cannot run at the same time, and you decide when to switch. The project's own code does not touch the network, run a daemon, or rely on a cloud (third-party components it loads are outside that promise).

> QZFile is developed by a group of people with a deep interest in computers, and contributions are welcome. The computing world cannot be made absolutely safe, but being on the road toward safety is enough.

## Contents

- [What this is](#what-this-is)
- [Quick start](#quick-start)
- [Status](#status)
- [Security boundary](#security-boundary)
- [Platforms](#platforms)
- [Build it yourself](#build-it-yourself)
- [Documentation](#documentation)
- [Repository layout](#repository-layout)
- [Contributing](#contributing)
- [Licensing](#licensing)

## What this is

QZFile is built around a three-state encrypted volume, with a small single-file envelope tool alongside it:

| Component | Role | Container (told apart by magic) |
|---|---|---|
| **QZSFS** — QZSafeFileSystem | Encrypted volume with three peer states: **locked**, **human mode** (mounted drive or directory), **agent mode** (`qzsfs-agent` MCP broker with path policy) | `.bin` / `QZSFSBIN` |
| **QZSBOX** | Small companion tool: seals a single file into an envelope that only the recipient's private key can open | `.bin` / `QZSBOX01` |

The three states of a QZSFS volume:

| State | Who uses it | What is true |
|---|---|---|
| **Locked** | Nobody | Only the image and public header exist; no process holds keys |
| **Human mode** | You | Passphrase unlock plus a mount (WinFsp drive letter or FUSE3 directory); read and write the whole volume like a removable drive |
| **Agent mode** | An AI agent through MCP | `qzsfs-agent` holds the key; only paths in the owner's policy are visible or writable; read/write quotas, session TTL and an audit chain apply; no mount is created |

Human mode and agent mode are mutually exclusive per image, and switching is initiated by the owner.

## Quick start

### GUI (recommended)

Download a release and open the GUI to get started.

1. Download the package for your platform from [GitHub Releases](https://github.com/NormalTable5801/QZFile/releases/latest): the `QZFile-<version>-x86_64-pc-windows-msvc.zip` portable archive on Windows, or the `qzfile_<version>_amd64.deb` package on Linux.
2. On Windows, unzip it, make sure WinFsp 2.x is installed, then double-click `qzsfs-gui.exe`. On Linux, install the `.deb` and launch `qzsfs-gui`.
3. Create a vault: choose the `.bin` path and size, then set a passphrase when prompted.
4. Use it: unlock the vault and mount it as a drive or directory in human mode; or open the AI access panel, load the directory tree and policy, save the policy, start an AI session, and copy the MCP client snippet shown there.

Windows needs WinFsp 2.x and human-mode mounting on Linux needs FUSE3; see [Status](#status) for component availability.

Command-line users: run `qzsfs help` (and `qzsfs-agent help`, `qzsbox help`) to see all commands and arguments; exit codes and the errno mapping are in the [error code table](docs/ERRORS.md), and agent mode is documented in [docs/AGENT-MODE.md](docs/AGENT-MODE.md).

## Status

Version `0.1.1`, open source under **GPL-3.0-or-later** ([LICENSE](LICENSE)). The project is still under development.

QZSFS in all three states (locked / human mode / agent mode), the GUI (`--features gui`) and QZSBOX are all available.

**Known unimplemented** — explicitly rejected or failing outright:

- `rekey`, `lease break`
- Whole-image rollback detection (the format reserves `epoch` / `mount_count`; the host-side comparison is not written)
- Cross-machine write leases (the layout reserves a lease block; holder / heartbeat / takeover do not exist)
- Multi-level B+tree per directory — currently a single level over multiple blocks, at most 255 blocks per directory (≈ 1 MiB of directory entries)
- `mlock` / `SeLockMemoryPrivilege` page locking

## Security boundary

Principles: a single profile (no compatibility switches), zero semantic downgrade, reject anything unknown, and never implement a cryptographic primitive yourself.

**Protection**: content confidentiality plus integrity. The same volume format and cryptography apply in all three states; the two access states differ in who holds the key and what they can reach.

- Data: AES-256-GCM at the block layer; file names encrypted deterministically with AES-256-SIV, with the lookup key ASCII-folded before encryption (case-insensitivity lives here)
- Position binding: block AAD = `block_id ‖ class`; directory entries additionally bind `parent_inode ‖ dir_generation` — swapping a block number, changing a class, or moving an entry into another directory all fail to decrypt
- Rejection policy: unknown version, undefined feature bits, non-zero reserved bits, `capsule_type=2` — all rejected, with no "lenient read" branch
- Passphrase: never a command-line argument (it would land in `ps` and the shell history); only `--passphrase-fd` / `--passphrase-file` / environment variables. The GUI has no passphrase field: it always spawns a separate `qzsfs-unlock`, connected to the child by a single pipe
- Agent access: default deny; per-path rules are `read` (list/stat/read), `write_only` (directory stat and write only; overwriting requires `allow_overwrite`), or `rw` (list/stat/read/write), inherited from the nearest ancestor. One session per image; reads are capped at 256 KiB per call and 8 MiB per session, writes at 16 MiB per call, and sessions expire after 15/30/60 minutes. Each allowed or denied tool call enters an HMAC-SHA256 chain with a sealed tail anchor (`qzsfs-agent audit verify`)

**What it cannot do**:

- **Origin authentication.** QZSBOX v1 provides confidentiality only and **does not sign**: a successful open proves the content is intact and untampered, not who sent it. Against impersonation or a swapped public key there is no technical countermeasure — verify fingerprints out of band
- **Rollback resistance.** A whole image swapped for an older copy is currently undetectable
- **Ransomware / deletion resistance.** There is no second copy; `destroy` wipes the key slots and the data is unrecoverable
- **Hidden (deniable) volumes.** Not in this phase, and no format bits reserved
- **Platform equivalence.** Screenshot protection exists on Windows only and covers the passphrase window only; dump suppression is `Applied` on Linux but only `Mitigated` on Windows
- **Agent data flow.** The broker controls which vault paths are open, not what an MCP client or model provider does with content it has read; allowed content can leave the machine. MCP tools do not delete, rename or move files, and writes do not create parent directories

![QZSFS block-level layout: superblock, journal, inode table, nonce area, tag area and data area along the block address axis of the image; one data block's ciphertext, nonce and tag live in three places; a file reaches its blocks through dir entry → inode → extent → data block](src/QZSFS-Block-Level-Layout-EN.png)

*Block layout of an 8 GiB image. Ciphertext, nonce and tag of a single data block sit in three separate areas, and a file walks dir entry → inode → extent → data block to find its own; the byte-level rules are in the [QZSFS SPEC](docs/SPEC.md).*

Countermeasures, enforcement points, and current status for the 16 threats are in the [threat model](docs/THREAT-MODEL.md).

## Platforms

| Platform | Mount backend | Form |
|---|---|---|
| Windows 11 22H2+ | WinFsp 2.x | Drive letter (e.g. `Q:`) |
| Ubuntu 22.04+ | FUSE3 | Mount point |
| Arch / KDE Plasma 6 | FUSE3 | Mount point |

## Build it yourself

Prerequisite: Rust **1.98** (pinned by `rust-toolchain.toml`, edition 2024).

Windows additionally needs the **msvc target plus the WinFsp runtime**. The target takes two commands; skipping one breaks outside the repository:

```powershell
rustup set default-host x86_64-pc-windows-msvc   # affects toolchains installed later
rustup default 1.98.0                            # affects the current default toolchain
```

Linux needs `fuse3` (`libfuse3-dev`); for the GUI add CJK fonts: `fonts-noto-cjk` (Debian family) / `noto-fonts-cjk` (Arch).

```bash
cargo build --release -p qzsfs-cli -p qzsbox-cli -p qzsfs-mkfs -p qzsfs-agent -p qzsfs-unlock
cargo build --release -p qzsfs-gui --features gui    # the GUI requires the feature
```

## Documentation

| File | Content |
|---|---|
| [Project outline](docs/PROJECT-OUTLINE.md) | Positioning, spirit, family structure, boundary ledger |
| [QZSFS design](docs/QZSFS-DESIGN.md) | Disk format, key hierarchy, Strict Profile, milestones and acceptance |
| [QZSBOX design](docs/QZSBOX-DESIGN.md) | Capsule format, encryption flow, capability boundary of v1 without signatures |
| [QZSFS byte-level SPEC](docs/SPEC.md) | Constants, layout, superblock, key slots, block layer, inode, journal, mount order |
| [QZSBOX byte-level SPEC](docs/QZSBOX-SPEC.md) | Capsule layout, header and slots, Meta/Body, key derivation, parse order |
| [Threat model](docs/THREAT-MODEL.md) | Attacker model, five ledgers, what can leak, threat → enforcement point → status |
| [Error code table](docs/ERRORS.md) | Family exit codes 0–9, errno mapping, control protocol, message rules |
| [Test plan](docs/TEST-PLAN.md) | Six layers and where they run, vector and golden registry, tamper matrix, outstanding debt |
| [UI technology selection](docs/UI-ASSESSMENT.md) | Runtime form, security invariants I1–I6, control protocol |
| [Control channel v1](docs/CONTROL-CHANNEL-V1.md) | One JSON per line, session directory, state machine |
| [Agent mode](docs/AGENT-MODE.md) | Three-state model (locked / human / agent), MCP broker, policy semantics, audit chain, recovery passphrase |
| [Dependencies and environment](docs/DEPENDENCIES.md) | Toolchains, system dependencies, crate allowlist, collaboration rules |
| [WINFSP](docs/WINFSP.md) | Windows backend implementation, W1–W10 acceptance record, license structure |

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
  qzsfs-agent/     agent broker: per-path policy, HMAC audit chain, IPC, MCP bridge
  qzsfs-cli/       the qzsfs command line
  qzsfs-mkfs/      deterministic volume creation (tests and goldens only)
  qzsfs-testkit/   temporary-volume fixtures for tests (dev only, not shipped)
  qzsfs-gui/       egui front end (--features gui)
  qzsfs-unlock/    standalone passphrase window (the GUI's only passphrase entry)
  qz-cli-support/  argv plumbing (the only place that reads process arguments)
  qzsbox-format/   qzsbox-core/   qzsbox-cli/
docs/              design documents (13, see below)
scripts/           gates, acceptance, packaging, smoke tests
packaging/         PKGBUILD
src/               README figures (block-level layout, EN and CN)
```

18 crates, divided along the boundaries in [QZSFS §9](docs/QZSFS-DESIGN.md) / [QZSBOX §9](docs/QZSBOX-DESIGN.md): core knows nothing about operating systems, and the OS adapters only translate protocols while `qzsfs-agent` supplies the agent-mode access path.

## Contributing

The repository is [NormalTable5801/QZFile](https://github.com/NormalTable5801/QZFile). Issues and pull requests are welcome, including ones that only poke holes in the design. Read [CONTRIBUTING.md](CONTRIBUTING.md) first.

Security: **do not** open a public issue — **use the private channel in [SECURITY.md](SECURITY.md)**. Release history is in [CHANGELOG.md](CHANGELOG.md).

## Licensing

**GPL-3.0-or-later**: full text in [LICENSE](LICENSE), and every source file carries an SPDX header (`GPL-3.0-or-later`). Use, modify, and redistribute freely, commercially included; when you distribute, you must pass on the same license and provide the corresponding source, and you may not add further restrictions.

**A Windows build is, as a whole, GPL-3.0 (v3)**. The reason is that the `winfsp` / `winfsp-sys` Rust bindings are GPL-3.0 themselves and are statically linked into the exe. So handing a Windows build to someone else means shipping the source archive of the same commit alongside. Linux and Arch builds contain neither crate and are plain or-later.

- Third-party inventory, where each GPL obligation applies, and why a Windows build is v3: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
- License texts for the embedded fonts (Hack / Noto Emoji / Ubuntu Light / emoji-icon-font): [LICENSES/](LICENSES/) — keep them with any binary you redistribute
- Security policy and disclosure channel: [SECURITY.md](SECURITY.md)

**There is no guarantee for the project's security, and it has not undergone a third-party security audit!**
