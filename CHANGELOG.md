# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, a minor version may break the CLI surface; the
on-disk format changes only with a SPEC version bump.

## [0.2.0] — 2026-12-21

### Added

- QZSFS agent mode (`qzsfs-agent`): a third peer state alongside locked and human mode, with a default-deny path policy, read/write quotas, 15/30/60 minute TTLs, an HMAC-chained audit log, and a stdio MCP bridge; GUI AI access panel and recovery passphrase flow.
- `qzsfs-agent stop` stops the running broker cleanly; `qzsfs-agent tree`, `policy show|set`, and `audit verify` inspect and manage agent sessions.
- `qzsfs slot-add`: appends a passphrase slot to an existing volume for a recovery passphrase or another key holder.

### Changed

- One access session per image: a human mount and an agent session exclude each other, and a second session on the same image exits with code 7.
- The CLI now parses arguments with `clap`; the documented `cancel`, `lease`, `rekey`, and `control` forms are accepted.
- Documentation reframed around the three-state encrypted vault (locked / human mode / agent mode); QZSBOX is documented as a small companion envelope tool and `qzsfs-agent` is listed in the architecture and command surface.

### Fixed

- GUI: paths entered with surrounding quotes are accepted, and the MCP client snippet can be selected and copied.

## [0.1.1] — 2026-12-12

### Added

- `qzsfs fsck -y`: replays the journal and repairs orphaned inodes, dangling or duplicate directory entries, nlink, bitmaps and leaked blocks; damage that cannot be repaired without guessing aborts with exit 6.

### Changed

- Windows: every exe carries a `VERSIONINFO` block, and the zip bundles the CRT DLLs they import plus `SHA256SUMS.txt`.
- A missing WinFsp is reported in one sentence instead of an exit code `0xC06D007E`.

## [0.1.0] — 2026-12-09

First public release. The implementation covers the full CLI surface on both platforms.

### Added

- **QZSFS** — a single-file encrypted volume, mounted as a normal filesystem: `create`, `passwd`, `info`, `ls`, `cat`,
  `stat`, `put`, `mkdir`, `rm`, `rmdir`, `mv`, `truncate`, `recover`, `fsck`, `doctor`, `bench`, `mount`, `unmount`,
  `status`, `cancel`, `destroy`.
- **QZSBOX** — a public-key envelope for a single file: `keygen`, `export-pub`, `seal`, `open`, `inspect`.
  Confidentiality only; v1 does not sign.
- **Mount backends**: FUSE3 on Linux, WinFsp on Windows, both accepted on real hardware (WinFsp drive letter with 1 GiB
  read/write; FUSE3 mount point, plus a QEMU real-kernel smoke run).
- **GUI** (`--features gui`): create, mount, health check, passphrase change, QZSBOX workbench, drag-and-drop import.
  Passphrases never live in the GUI process — it spawns `qzsfs-unlock` and talks over a single pipe.
- **Control channel v1**: one JSON object per line over `AF_UNIX` or a Windows named pipe; `status`, `cancel`, `unmount`
  and GUI mount sessions share one implementation.
- **Documentation**: 12 design documents under `docs/` — project outline, both design docs, two byte-level SPECs, threat
  model, error table, test plan, UI assessment, control channel, dependency inventory, WinFsp backend notes.
- **Licensing and governance**: GPL-3.0-or-later, per-file SPDX headers, third-party notices for the GPL-3.0 WinFsp
  bindings and the four embedded fonts, security policy, contribution guide, code of conduct, issue and PR templates.

### Security

- AES-256-GCM block layer; AES-256-SIV deterministic name encryption with ASCII-folded lookup keys (case-insensitive
  matching lives here, not in a separate index).
- Position binding: block AAD is `block_id ‖ class`, directory entries additionally bind `parent_inode ‖ dir_generation`.
- Strict parsing: unknown version, undefined feature bits, non-zero reserved fields and `capsule_type=2` are rejected.
- Passphrase entry never through argv; `--passphrase-fd`, `--passphrase-file`, or the `QZSFS_PASSPHRASE` /
  `QZSBOX_PASSPHRASE` environment variables only.
- Supply chain: `Cargo.lock` committed, `cargo deny` in CI over licenses, sources, and advisories.

### Known gaps

Refused or reported as errors, never silently approximated: `rekey`, `lease break`, `fsck -y`, whole-image rollback
detection, cross-host write leases, multi-level B+tree directories (a directory holds at most 255 blocks ≈ 1 MiB of
entries), memory-page locking (`mlock` / `SeLockMemoryPrivilege`). QZSBOX v1 does not authenticate the sender. See the
README "Known unimplemented" section.
