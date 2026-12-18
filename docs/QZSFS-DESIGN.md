# QZSFS (QZSafeFileSystem) Design (v0.9, pending review)

> Goal: a **three-state encrypted vault** carried in a single `.bin` image. Locked: only the image and public header exist. Human mode (this document): a standard file system read and written directly by ordinary programs on Windows (as a drive letter) and Linux (as a FUSE mount point; Arch is the reference platform, Ubuntu 22.04+ shares the same backend). Agent mode (`qzsfs-agent`, detailed in "AGENT-MODE.md"): the key is held by the broker and only path-policy-allowed operations are exposed over MCP, with no mount. Human and agent modes are peer access states, mutually exclusive per image; switching is initiated by the owner.

---

## 1. Summary of conclusions

| Decision | Conclusion | Rationale |
|---|---|---|
| Language | **Rust (one workspace, two backends)** | Parsing on-disk structures means handling large numbers of untrusted offsets/lengths, and memory safety removes a whole class of bugs; the RustCrypto ecosystem has audited AEAD/Argon2; `fuser` and `winfsp` bindings are mature; one core compiles to both platforms |
| Image | Single `.bin` file, nominal capacity default **8 GiB** (64 MiB–16 TiB at creation, 4 KiB aligned); sparse, physical usage grows with writes, capacity ceiling fixed at creation | Easy to copy/back up/store on cloud drives; no need to occupy the disk up front; growing means creating a new image and migrating |
| Blocks and layout | 4 KiB logical blocks, ext4-style superblock + bitmaps + inode table + extent tree | Structure can be checked against textbooks, yet supports large files with low fragmentation |
| Encryption granularity | **Independent AEAD per block** (fixed AES-256-GCM), random nonce stored with the block | Enables random read/write and natural parallelism; one corrupt block does not affect others; no plaintext residue in a static image |
| Keys | Argon2id derives KEK → wraps a random DEK; **multiple key slots** | Changing the passphrase rewrites only a slot, not the whole disk; passphrase + key file two-factor |
| Consistency | Block-level redo journal (WAL, itself encrypted) + dual superblocks + offline fsck | Automatic recovery after power loss or a killed process; the journal leaks no plaintext |
| Windows | **WinFsp** (user-mode file system, mounted as `Z:` or a directory) | Windows has no native FUSE; WinFsp is the de facto standard, with transparent access from Explorer and any program |
| Linux | **FUSE3** (`fuser`), mounted at `~/qzsfs` or `/mnt/qzsfs`, usable in fstab/systemd; Arch is the reference platform, Ubuntu 22.04+ uses the same backend | Daily use without root, with semantics closest to POSIX |
| Compatibility | **Strict Profile, single mode: zero semantic degradation, no switches** (sole exception in 7.4.4) | The feature set is the intersection of both platforms; outside it, both ends reject consistently; no "degrade if the platform cannot" branch exists in the code (7.4) |
| Positioning | A self-built, teachable, controllable **three-state encrypted vault**: locked, human mode (mount), agent mode (MCP broker) | Format and semantics entirely our own: modifiable and auditable; the cost is owning the correctness risk |
| Access states | Human mode (WinFsp / FUSE3 mount) or agent mode (`qzsfs-agent` path-policy broker over MCP); one image runs at most one at a time | Human and agent modes are peers over the same `.bin`; no mount is needed for agent mode |

**Architecture**: `qzsfs-core` (an OS-independent FS kernel + crypto layer) exposes POSIX semantics upward and reads/writes the `.bin` downward through a `BlockDevice` trait. Above the core sit two kinds of adapters: the thin WinFsp / FUSE3 file-system adapters for human mode, and `qzsfs-agent` for agent mode (which uses core directly, without WinFsp or FUSE). The OS adapters **only translate protocols, never fix semantics** (a direct consequence of Strict Profile).

---

## 2. Requirements and security boundary

### 2.1 Functional requirements

1. Files: create, open, read, write, append, truncate, sparse, `fallocate`, `SEEK_DATA/HOLE`, 64-bit size, `fsync`, file locks.
2. Directories: multi-level, `readdir(plus)`, atomic `rename` (including across directories), correct `.`/`..` semantics, large-directory indexing.
3. Links: hard links (link count), symlinks (≤ 60 B inline, otherwise a data block).
4. Metadata: `stat/statfs`, permission bits (bits preserved, execution semantics not enabled), owner (fixed for a single-user volume), **100 ns** timestamps + creation time, volume label.
5. Consistency: write-ahead journal, crash recovery, offline `fsck` (check / auto-repair), read-only mounts.
6. Encryption: passphrase/key-file unlock, rekey, add/remove key slots, whole-volume wipe (fast key destruction).
7. Operations and lifecycle: `create / mount / status / unmount / info / doctor / passwd / fsck / bench / recover / rekey / lease break / destroy / cancel` (authoritative command table in §10); the human and agent access states add `qzsfs mount` and `qzsfs-agent` respectively, while core operations such as create, fsck and offline reads remain shared.
8. Exclusivity: an image runs at most one access state at a time (human mount or agent session), enforced by the per-image lock in §7.4.5; stopping the access state drops the key holder.

### 2.2 Explicitly not done

Device nodes, FIFO/socket files (consistent `EPERM` on both ends); extended attributes (xattr), alternate data streams (ADS), immutable/append-only flags (all three consistently `ENOTSUP` on both ends); mandatory locks (not implemented in core; the Windows driver-level byte lock cannot be disabled, see 7.4.4); setuid/setgid/sticky bits preserved while execution semantics are consistently not in force on both ends (Linux mounts fixed `nosuid,nodev`, see 7.4.2, without returning `ENOTSUP`); plus SELinux/AppArmor labels, full POSIX ACLs, quotas, snapshots/CoW, online compression, and TRIM passthrough (mapped to punch-hole). Scenarios that need extra metadata travelling with a file use ordinary files inside the volume (for example a conventional `.qzsfsmeta/` directory).

### 2.3 Threat model

**Protection goals**: when the image file is copied away, synced to a cloud drive, on a stolen laptop, or read offline from the disk, the attacker learns no file names, directory structure, file contents, or file sizes (approximately).

**Not protected**: runtime attacks while mounted and unlocked (memory scraping, keyloggers, malicious processes), admin/root privileges, side channels (power, cache timing), whole-image rollback to an old version (only local best-effort detection; transferring machines or deleting the local state record defeats it, and no cross-machine or hardware-level rollback resistance is provided), and traffic-analysis-level inference of sizes/access patterns.

**Key constraints**: keys exist in memory only after unlock, with `zeroize` and dumps prohibited; page-file leakage is on the risk table (Windows can use `SeLockMemoryPrivilege`, Linux uses `mlock`).

---

## 3. Overall architecture

```
Application (Explorer / cp / vim / git …)
        │  file API
┌───────┴─────────────┐        ┌──────────────────────┐
│ qzsfs-winfsp        │        │ qzsfs-fuse           │
│ drive Z: / dir mount│        │ /mnt/qzsfs           │
│ protocol translation│        │ protocol translation │
│ (no semantic fixup) │        │ (no semantic fixup)  │
└───────┬─────────────┘        └──────────┬───────────┘
        └──────────────┬──────────────────┘
                       ▼
        ┌──────────────────────────────┐
        │ qzsfs-core (100% portable)   │
        │ path resolution / inode      │
        │ dir tree / extent allocation │
        │ block cache / transactions   │
        │ permissions / lock table     │
        └───────┬──────────────┬───────┘
                ▼              ▼
        ┌──────────────┐  ┌──────────────┐
        │ qzsfs-crypto │  │ qzsfs-journal│
        │ KDF/AEAD/SIV │  │ WAL + replay │
        │ slots / wipe │  │ checkpoints  │
        └───────┬──────┘  └──────┬───────┘
                └────────┬───────┘
                         ▼
              ┌──────────────────────┐
              │ qzsfs-device         │
              │ image pread/pwrite   │
              │ (swappable: mem/raw) │
              └──────────────────────┘
```

Design principles:
- **core knows neither Windows nor Linux**, only three traits — `BlockDevice` + `Clock` + `Rng` — so the full unit-test suite runs on an in-memory device with no real mount.
- All on-disk structure access goes through `qzsfs-format`'s bounds-checked accessors (`read_u32_at` etc. returning `Result`); **`unsafe` pointer casts are forbidden**; the fuzz targets are exactly these accessors.
- Encryption happens in the block layer beneath core: core sees "4 KiB plaintext block numbers" and the data is encrypted transparently on write. That puts journal, bitmaps, inode tables, and directory blocks under protection automatically, with no per-structure crypto.
- **Both OS adapters only translate protocols, never fix semantics**. This is the structural result of Strict Profile: all semantic decisions have exactly one path, in core, and the adapters have no "probe platform capability + branch" (the sole exception is the WinFsp driver-level byte lock, see 7.4.4).
- **Two access paths over one core.** Human mode uses the WinFsp / FUSE3 adapters; agent mode uses `qzsfs-agent` directly over `qzsfs-core` with a default-deny path policy, quotas, TTL, an audit chain, and a stdio MCP bridge. Agent mode does not require WinFsp or FUSE, and the per-image lock keeps the two modes from overlapping.

---

## 4. On-disk layout

### 4.1 Global layout

Logical blocks are 4 KiB; the physical stride is `STRIDE = 4 KiB + 12 B nonce + 16 B tag = 4124 B` (0.68% overhead, traded for the simple, reliable assumption of "random nonce, no reuse risk").

```
offset(block)   region              size(default)     notes
0               Superblock A        1 block           primary superblock (holds key slots)
1               Superblock B        1 block           backup; the larger seq wins
2               Lease               1 block           cross-machine lease (AEAD, see 7.4.5)
3               Journal             16 MiB (4096 blk) ring redo log (encrypted)
3+4096          Inode bitmap        N/8 bytes         1 bit per inode
...             Block bitmap        M/8 bytes         1 bit per physical block
...             Inode table         256 B × inodes    fixed table, sized proportionally at creation
...             Extent overflow     dynamic           large-file extent tree nodes
...             Data region         remainder         file and directory contents
last block      Backup layout       1 block           redundant copy of layout parameters
```

- Inode density is 1 : 16384 (one inode per 16 KiB of data), adjustable at `create` and fixed afterwards; `--size` determines `total_blocks` and the inode count, the capacity ceiling never changes after creation, and v1 has no online grow (avoiding format bits reserved for an unimplemented grow).
- The last Backup layout block stores layout parameters only (total_blocks / inode_count / each region's start and length / STRIDE / format_ver), encrypted with AEAD(k_meta) and AAD-bound to its block number; it exists only for manual recovery when the primary and backup superblocks' layout fields disagree or are damaged but the key slots still work — normal mounts do not depend on it.
- Logical blocks are fixed at 4 KiB; physical offsets are `blk * 4124` (STRIDE) and **are not required to be 4 KiB aligned** — 4 KiB is the block length, not the physical alignment. Extents are described as "starting physical block number + length" in block units.
- The image file is a sparse file on the host file system: logical length = the layout's `image_bytes()` (nominal capacity plus fixed overhead), physical usage grows with writes. Creation marks the file sparse **before** setting its length — `FSCTL_SET_SPARSE` on Windows, a no-op on Linux where `ftruncate` already leaves holes. The order is mandatory: on NTFS setting the length first allocates every cluster and a later sparse flag releases none of them. If the host refuses (`ERROR_INVALID_FUNCTION` on exFAT or some SMB shares), creation still succeeds — the volume is usable, it just occupies its full nominal capacity — and `create` / `doctor` say so explicitly instead of leaving the user to find it in Explorer. Neither end calls `fallocate` / `SetFileValidData`. **v1 caveat:** unused inode-table blocks do reach disk, so an 8 GiB image costs about 137 MiB right after creation.
- When copying/backing up the image, preserve sparseness (Linux `cp --sparse=always`, Windows an image tool that supports sparse files); not preserving it only inflates the physical file to nominal capacity, without changing format or contents.
- `statfs` inside the volume uses `total_blocks` (nominal capacity) as its denominator; the host file's actual physical usage is shown by `qzsfs info` or `du` — the two are not the same thing.

### 4.2 Superblock (4 KiB)

```
plaintext header (recognizable, so tools can tell type and version)
  0    magic         8 B   "QZSFSBIN" (exactly 8 bytes, no NUL padding)
  8    format_ver    4 B
  12   block_size    4 B   4096
  16   image_uuid   16 B
  32   feature_flags 8 B   bit flags (only casefold=ascii defined; that bit is always 1 and only serves as format self-description; 0 or any undefined bit ⇒ refuse to mount)
  40   header_len    4 B
  44   reserved      4 B
  48   key_slots     8 × 128 B = 1024 B   (see 4.3)
  1072 reserved
encrypted body (decrypted with the DEK, AAD bound to the plaintext header above)
  fs_params: total_blocks, inode_count, inode_table_start, bitmap_start,
             journal_start/len, lease_start/len, data_start, free_blocks, free_inodes
  root_inode, epoch(32b), journal_head, journal_tail, last_seq(64b)
  volume_label[64], created_at, last_mounted_at, mount_count
  trailer checksum: HMAC-SHA256(k_mac, all plaintext above)  32 B
```

Two copies with a monotonically increasing `seq`: mounting takes the one that verifies with the largest `seq`; each checkpoint alternates between A/B so that one complete copy always exists.

### 4.3 Key slots (128 B each)

```
type(1) | kdf_id(1) | reserved(2) | kdf_params(12, m/t/p) | salt(32)
| wrapped_dek(32+16=48) | kcv(8, checksum of the DEK) | slot_hmac(16) | reserved2(8)
128 B total; all reserved fields are zero, and any non-zero value is rejected.
```
- `type`: 0 = passphrase (Argon2id), 1 = key file (HKDF-SHA256 + file hash); 2 and above undefined, rejected on read (no reservation for unimplemented semantics, which would be misread as supported).
- `slot_hmac` must verify without holding the DEK: the tag key is derived from that slot's KEK and used first to verify the slot header and `wrapped_dek`, then to unwrap the DEK; it must not depend on the DEK, or slot integrity cannot be judged before unlocking.
- 8 slots: "primary passphrase + emergency key file + a second passphrase of the same owner" can coexist. Multiple slots mean **multiple credentials**, not multiple users — a single-user volume's owner is fixed to its creator (2.1 / 7.2), and any slot unwraps to the same uid. Rekey = unwrap the DEK with the old key, rewrap with the new KEK, write a new slot, then blank the old slot and overwrite that whole block.
- Fast destruction: overwrite all slots and drop the DEK reference; the encrypted data becomes unrecoverable immediately (no need to wipe the whole disk).

### 4.4 Inode (256 B)

```
mode(2) nlink(2) uid(4) gid(4) size(8) blocks(8)
atime/mtime/ctime/crtime (8 B each, 100 ns ticks since 1601, FILETIME compatible)
flags(4) generation(4)  # generation prevents ABA / stale hard-link reuse
inline_extent[4] × 12 B  # logical block(4) + physical block(4) + length(4)
extent_root(8)           # root of the overflow extent B+tree
reserved(8)              # former xattr pointer; unused in Strict Profile
symlink_inline[60]       # short symlinks inline
acl_hint(4)              # always 0 (ACLs unused in Strict Profile)
reserved2(60)            # all zero; fields total 256 B
```

- Small files (≤ 16 KiB contiguous) are fully inline with zero extra metadata overhead.
- The extent tree is a B+tree keyed by logical block; the per-file limit is bounded by the 64-bit size and the extent format, with a design ceiling of 16 TiB.

### 4.5 Directories (B+tree blocks)

```
dir block: header{level, count, used, parent_inode, dir_generation}
entries: key(16 B = BLAKE3(SIV(fold(name)))[0..16]) | inode(8) | name_len(1) | name_ct(variable, SIV(original name))
```
- Sorted by `key`, binary search. **Design goal**: a directory exceeding one block splits into a B+tree automatically, so `lookup` in a 100k-file directory stays O(log n).
- Implementation status (write-back 2026-12-08): it is currently a single level of multiple blocks + extent leaf nodes, at most 255 blocks per directory (≈1 MiB of entries), and `lookup` binary-searches the block chain sequentially; `qzsfs-core/src/dir.rs:40` reports "multi-level directory B+tree not implemented" when `level != 0`. So 100k files is achieved by splitting into subdirectories (`qzsfs-core/tests/scale.rs`: 41 directories × 2500 files), not by a single-directory B+tree. A single directory with 100k files requires adding split/internal nodes first; until then, that O(log n) is a goal, not the current state.
- File names use **AES-256-SIV deterministic encryption**: the lookup key is **ASCII-folded first and then encrypted**, so `A` and `a` hit the same entry — that is exactly where Strict Profile's case insensitivity applies, and a collision at create/rename returns `EEXIST`.
- `name_ct` stores the SIV ciphertext of the **original name** for display, preserving case exactly; AAD = `parent_inode || dir_generation`, preventing entries from being moved to another directory.
- `readdir` order is ciphertext order (not lexicographic) — an inherent cost of an encrypted FS, consistent on both ends.
- Name lengths are padded to a multiple of 16 B to suppress length leakage; `..` stores no name, only the parent inode number.

### 4.6 Journal records

```
record = { seq(8) | type(1: desc/data/commit) | target_block(8) | len(4)
           | payload(encrypted block, 4124 B aligned) | tag(16) }
```
Transaction: `desc (list of involved blocks) → data (new ciphertext blocks) → commit`. Recovery replays only transactions that "have a commit and consecutive seq"; a torn tail transaction is discarded.

---

## 5. Cryptographic design (core chapter)

### 5.1 Key hierarchy

```
user passphrase ──Argon2id(m=256MiB, t=3, p=4, salt=32B)──► KEK (32 B, memory only)
                                                        │ AES-KeyWrap
random DEK (32 B, CSPRNG) ◄───────────────────────────────┘  stored in the key slot
        │ HKDF-SHA256(info="qzsfs:v1")
        ├─ k_data  data block AEAD
        ├─ k_meta  metadata block AEAD
        ├─ k_name  file name SIV
        └─ k_mac   superblock/journal commit HMAC
```
- Argon2id parameters live in the slot and can be upgraded with hardware; the default unlock takes ~0.6–1.0 s (256 MiB memory), enough brute-force cost.
- The KEK is `zeroize`d as soon as it is used; the DEK lives for the duration of the mount and is erased on unmount.

### 5.2 Block encryption

- Algorithm: **fixed AES-256-GCM**, no suite selection. Without AES-NI it falls back to a software implementation: slower, but the ciphertext format and decryption results are identical — a performance difference, not a compatibility difference.
- nonce: 12 B **random** per block, stored with the block (not derived from the block number, avoiding nonce reuse caused by block reallocation).
- AAD: `physical_block_id(8) || block_class(1) || 0×7` → a block moved elsewhere or interpreted as another type fails authentication. `block_class` is a fixed enum: data / meta / journal / lease / super. `epoch` stays a superblock field compared against the host rollback record and is deliberately not in the AAD (SPEC §5.1).
- At most 2³² blocks per key (16 TiB); beyond that a rekey is triggered (rewrite the DEK and re-encrypt; the command is `qzsfs rekey`, not a default path).
- **Sparse inside the volume**: all-zero blocks never hit disk (sparse); reads return a zero page and skip decryption — at the cost of leaking "this region is empty", which is acceptable. This is **fixed behavior with no off switch**: adding `--no-sparse` would introduce a second on-disk mode, violating zero degradation (7.4.2).

### 5.3 File names and metadata

| Object | Scheme | What it leaks |
|---|---|---|
| File names | AES-256-SIV, AAD = parent directory inode + generation | length (padded to a multiple of 16 B), whether the same name exists in the same directory |
| Directory structure | whole directory block under AEAD | number of directories, approximate entry count (block count) |
| Inode table | AEAD per block, AAD includes the inode block number | number of used inodes |
| Bitmaps | AEAD per block | used-space ratio (unavoidable) |
| Host image file | sparse file on the host FS | actual physical usage (approximate used space; same level as bitmap leakage, acceptable) |
| Superblock | plaintext header + encrypted body + HMAC | nominal image capacity, format version, number of used key slots and each slot's KDF parameters (plaintext header: acceptable and good for identification) |
| Journal | records are ciphertext blocks plus AEAD | none |
| Lease | AEAD(k_meta) per block, AAD bound to block_class=lease | none (fixed location, exposes nothing extra) |

### 5.4 Integrity, replay, rollback

- Single-block tampering → tag verification fails → `EIO`, plus a "block N authentication failed" message in `dmesg`/the event log; no garbage data is returned.
- Whole-directory / whole-block substitution → AAD binds position and epoch, so it fails.
- Whole-image rollback to an older image → the in-image `epoch` / `last_seq` monotonicity only stops "frame-level" replay; whole-image rollback needs an out-of-image record: locally the highest `epoch/last_seq` seen and the last mount time are stored in `$XDG_STATE_HOME/qzsfs/<image_uuid>.json` (Windows `%LOCALAPPDATA%\qzsfs\`), and a later mount that finds an older image **refuses to mount** with recovery guidance. That record is not part of the format and can be deleted or bypassed by switching machines, so this is **local best-effort detection**, not cross-machine or hardware-level rollback resistance; there is no tolerance switch.
- Cross-reference integrity between metadata and data is backstopped by the journal plus `fsck`'s reference-count checks.

### 5.5 Cryptographic implementation constraints

- Only audited crates: `aes-gcm`, `chacha20poly1305`, `aes-siv`, `argon2`, `hkdf`, `sha2`, `blake3`, `zeroize`, `subtle`, `rand_chacha`. **No cryptographic primitive is implemented in-house.**
- Constant-time comparison uses `subtle`; passphrase comparison and KCV checks all go through it.
- Test vectors: NIST GCM (including 96-bit IV and empty-AAD cases), RFC 5297 SIV, RFC 9106 Argon2id, all in CI.
- Every commit runs `cargo deny` (licenses/vulnerabilities) and `cargo audit`.

---

## 6. Consistency and recovery

1. **Write path**: core modifies a block → the new ciphertext block goes to the journal (`data`) → `commit` is written → `fdatasync` → a background checkpoint writes it back to its home location → the superblock's `journal_head` and `seq` are updated.
2. **Sync mode is fixed at `ordered`** (metadata first, data after), with no `--sync` switch: letting users lower durability would open a bypass for "crash damage", conflicting with Strict Profile's single mode.
3. **Recovery**: scan the journal tail before mounting and replay committed transactions; the `--recover` subcommand runs offline and prints a report.
4. **fsck**: phase 1 verifies all magic/AEAD and both superblock copies; phase 2 walks inodes and extents to build the "should-be bitmap" and compares it with the on-disk bitmap; phase 3 verifies link counts, directory-tree reachability, and orphan inodes → moved into `lost+found`; phase 4 rewrites bitmaps and counts. `-n` checks only, `-y` repairs automatically.
5. **Crash testing**: 200 `kill -9`s and 200 direct power cuts (`virsh destroy`) inside a QEMU VM; after every reboot `fsck` must report zero errors and sampled file hashes must match.

---

## 7. Feature matrix and platform semantics

### 7.1 POSIX semantics (the Linux side is the reference implementation)

| Capability | Implementation notes |
|---|---|
| `rename` atomicity | Same directory: replace by reinstalling the directory block in one transaction; cross-directory: both directories plus two inodes' link counts commit in one transaction |
| Hard links | `nlink` counting; directories may not be hard-linked; `generation` prevents a stale handle from pointing at a new file |
| Sparse files | Holes allocate no physical blocks; `SEEK_HOLE/DATA` are based on the extent tree |
| `O_DIRECT` | The flag is consistently ignored on both ends (no promise to bypass the cache); I/O still goes through the encryption layer |
| File locks | core maintains a `(inode, owner, range, type)` lock table supporting POSIX advisory locks and `flock`; no mandatory locks |
| `xattr` | Not provided; `ENOTSUP` on both ends |
| Timestamps | **100 ns granularity** (aligned with FILETIME); `crtime` stored separately; `relatime` implemented by core, not delegated to the OS |
| Permissions | core checks mode bits uniformly; the owner of a single-user volume is fixed; **root does not bypass** (same rule as on Windows) |

### 7.2 Windows adapter (WinFsp layer)

| Issue | Handling |
|---|---|
| No uid/gid | Single-user volume with a fixed owner; no SID mapping, no `chmod` projection; mode bits judged uniformly by core (same path as Linux) |
| Case | Fixed "preserve case + ASCII-insensitive", the same rule as Linux, with no mode-mismatch branch |
| Cache incoherence | Short `FileInfoTimeout` + `FlushAndPurgeOnCleanup`; external changes become visible after an Explorer refresh |
| Delete semantics | No recycle bin (delete means unlink); deleting/renaming an open file is allowed (unified POSIX semantics) |
| Share modes | **Windows share modes are ignored**; open semantics are unified as POSIX with no `EBUSY` branch |
| Name restrictions | Rejected uniformly by core (Linux rejects too); the backend does no second filtering; reserved names are rejected outright, never dodged with a suffix |
| Locks | Driver-level byte locks (mandatory) + core's advisory lock table; this is the only irreducible non-equivalence (7.4.4) |
| Long paths | `\\?\Z:\` supported; the path limit is uniformly 4096 bytes in core (7.4.2) |

### 7.3 Linux adapter (FUSE3 layer, Arch as reference platform)

- `fuser` with multiple threads; `-o allow_other`, `auto_unmount`; **no `default_permissions`** — permission checks live in core, avoiding the kernel's root-bypass semantics and keeping parity with Windows.
- Mounts fixed at `nosuid,nodev`, so setuid/setgid bits are consistently ineffective on both ends.
- One `fstab` line: `/home/u/qzsfs.bin /mnt/qzsfs fuse.qzsfs user,noauto 0 0`; a systemd user unit is provided too.
- Packaging via `PKGBUILD`, depending on `fuse3` and `rust` (build time).
- Ubuntu 22.04+ (glibc ≥ 2.35) uses the same `qzsfs-fuse` and the same mount parameters, adding only a deb package; no second backend is introduced.

### 7.4 Strict Profile: single mode, zero degradation

#### 7.4.1 A decidable definition of "zero degradation"

> For the same `.bin`, on Windows and Linux (Arch / Ubuntu), **the set of executable operations is exactly the same, and every operation's result (return code, metadata, bytes) is exactly the same**. Any operation that "works on A but not on B" is degradation and must not exist. The only exception is the mandatory nature of WinFsp's driver-level byte locks (7.4.4): it changes neither format nor data nor return codes, and only affects whether "undisciplined concurrent writes" are stopped by the kernel.

Corollary: divergences are not resolved by runtime negotiation but by **intersecting capabilities**. Inside the intersection both ends implement fully; outside it, **both ends consistently do not provide**. Hence no "platform does not support → degrade" branch exists in the code.

#### 7.4.2 The only way to create a volume (no tunable parameters)

The creation command is only `qzsfs create <file> --size <n>`; there is **no** `--portable`, `--case-sensitive`, or `--cipher` switch.

| Rule | Fixed value | How both ends stay identical |
|---|---|---|
| Naming | portable character set: no Windows reserved characters, control characters, trailing dot or space, or reserved device names | The same checks at creation and at runtime; Linux rejects too |
| Case | preserve case + ASCII-insensitive (`A`≡`a`), non-ASCII exact match | The only rule accepted by both Explorer and Linux tools; the fold table covers A–Z only |
| Name length | ≤ 255 UTF-16 code units | Counted in UTF-16, avoiding two different metrics |
| Path length | ≤ 4096 bytes, component ≤ 255 | The intersection of Linux `PATH_MAX` and WinFsp long paths |
| Timestamps | **100 ns granularity** | Aligned with FILETIME; Linux stores and reads at 100 ns too |
| Permissions | single-user volume: owner fixed to the creator; `chmod` mode judged uniformly by core | Decision logic only in core; hosts only display |
| Open semantics | pure POSIX: ignore Windows share modes; deleting/renaming an open file allowed | No `EBUSY` branch in the backend |
| Locks | advisory, single lock table in core | See 7.4.4 |
| Symlinks | enabled; Windows requires Developer Mode | A mount prerequisite; mount is refused when unmet |
| Extended attributes | **not provided**, `ENOTSUP` on both ends | Consistent rejection, see 2.2 |
| immutable / append-only | **not provided**, `ENOTSUP` on both ends | Windows cannot express them |
| setuid / setgid / sticky | bits preserved, execution semantics ineffective on both ends (Linux mounts `nosuid,nodev`) | Consistently ineffective rather than effective on one side |
| Encryption | fixed AES-256-GCM, no selectable suite | Software fallback without hardware acceleration; only a speed difference |
| Sparse files | supported, identical on both ends; **no off switch** (sparse is the only on-disk behavior) | |
| `O_DIRECT` | consistently ignored on both ends | No promise to bypass the cache |
| `mmap` | supported; `truncate` while mapped returns `EBUSY` on both ends | |

#### 7.4.3 Mount prerequisites (one decision: pass means full features, fail means refusal)

| Condition | When unmet |
|---|---|
| WinFsp ≥ 2.x installed (Windows only) | Refuse to mount, print install guidance |
| Developer Mode enabled (Windows only, symlinks) | Refuse to mount, print how to enable it |
| Available memory meets the chosen key slot's KDF demand (default passphrase slot reserves 512 MiB; Argon2 needs 256 MiB) | Refuse, suggest a key-file slot; if a low-spec passphrase slot is truly needed, create one explicitly and `info` marks it `weak-slot` |
| Image intact, lease usable | Refuse |
| Unfinished journal present | Run `recover` automatically, then mount (that is recovery, not degradation) |

#### 7.4.4 The one residual: mandatory locks

WinFsp's byte-range locks are enforced **in the driver** and cannot be turned off from the file system side; Linux FUSE can only offer advisory locks. So concurrent I/O that violates a lock is rejected by the kernel on Windows and allowed on Linux.

- Impact: it changes neither the on-disk format nor the data, only whether "undisciplined concurrent writes" are stopped.
- There is also a purely presentational difference: Explorer does not show uid/gid/mode or the hard-link count. That affects only visual inspection, not any API behavior, and does not count as degradation.
- Handling: no adapter code (it cannot be adapted); document it in the docs and in `info` as the known sole non-equivalence.
- M5 verification: confirm whether WinFsp offers a parameter that fully disables byte locks. If it does, this item disappears too and the residual goes to zero.

#### 7.4.5 Concurrency and leases (keep the mechanism, drop the escape hatch)

- Single-writer exclusion: Windows opens the image with `dwShareMode=FILE_SHARE_READ`; Linux uses `flock(LOCK_EX|LOCK_NB)`. The same per-image lock excludes human mode and agent mode: a mounted volume cannot start an agent session, and a running agent session makes a human mount report busy.
- Cross-machine lease: the lease block at logical block 2 (AEAD(k_meta), AAD bound to `block_class=lease`) holds `holder_hash=SHA256(hostname‖boot_id)`, pid, mount_id, and a heartbeat timestamp; heartbeats every 5 s. If another lease is found and its last heartbeat is < 30 s old → refuse to mount. The lease is never plaintext, so a copied image leaks no extra host information.
- Read-only and read-write mounts are mutually exclusive; read-only also reads the lease and refuses if a valid writer lease exists; read-only does not heartbeat and requires a clean journal.
- Takeover only via `qzsfs lease break`: print the other host's hash, pid, and last heartbeat, require a confirmation string, and force `recover` first. **It is a separate subcommand, not a mount parameter, and cannot be switched on casually.**

---

## 8. Performance design

### 8.1 Targets (NVMe, single thread, 4 KiB blocks)

| Metric | Target | Notes |
|---|---|---|
| Sequential read | ≥ 700 MB/s | Encryption should not be the bottleneck (AES-NI single core > 1.5 GB/s) |
| Sequential write | ≥ 500 MB/s | Affected by journal and checkpoints |
| 4K random read | ≥ 20k IOPS | Higher on cache hits |
| 4K random write | ≥ 10k IOPS | ordered mode |
| `create`+`stat` | ≥ 15k ops/s | Directory index (B+tree by design; currently single-level multi-block, see §4.5) |
| 100k-file `readdir` | < 300 ms | |
| Mounting an 8 GiB image | < 200 ms (excluding unlock) | unlock adds ~1 s |

### 8.2 Means

1. **Block cache**: LRU, default 256 MiB (configurable), caching plaintext blocks; dirty blocks coalesce into contiguous writes.
2. **Read-ahead**: sequential detection per file, starting at 128 KiB, doubling to 4 MiB on hits; falls back in random mode.
3. **Parallel encryption**: large I/O is split by block across a `rayon` thread pool, with a 1 MiB per-request cap (FUSE max 128 KiB/request; WinFsp can be larger).
4. **Write coalescing**: merge small writes from the same transaction into sequential journal writes, reducing `fsync` count.
5. **Allocator**: locality-based allocation in "block groups" (similar to ext4 flex_bg) to reduce fragmentation; sequential writes prefer appending to the tail of the previous extent.
6. **Zero copy**: `BlockDevice` does `pread/pwrite` directly against `Vec<u8>` buffers, avoiding repeated copies; Windows uses overlapped `ReadFile` I/O.
7. **Benchmarks**: `fio` (Linux), `diskspd` (Windows), and the built-in `qzsfs bench` (identical methodology across platforms).

### 8.3 Known performance costs

- A user-mode FS has 1–2 context switches per I/O, so small 4K random I/O loses 20–40% versus native NTFS/ext4 — an inherent WinFsp/FUSE cost, not an implementation problem.
- Encryption raises CPU usage; on low-power machines sequential throughput hits the CPU limit before the disk limit.
- Directory `readdir` is in ciphertext order, so some name-sorting tools will see "disorder".

---

## 9. Engineering structure

```
qzsfs/
├─ Cargo.toml                 # workspace
├─ crates/
│  ├─ qzsfs-format/             # on-disk structure definitions, serialization, bounds-checked accessors, version upgrades
│  ├─ qzsfs-crypto/             # KDF, AEAD, SIV, HKDF, key slots, zeroize
│  ├─ qzsfs-device/             # BlockDevice trait; file image / memory / read-only wrapper
│  ├─ qzsfs-journal/            # WAL writing, commit, replay, checkpoint
│  ├─ qzsfs-core/               # path resolution, inode, directory blocks (single-level multi-block; B+tree not implemented),
│  │                          #   extents, allocator, block cache, permissions, lock table, statfs, fsck engine
│  ├─ qzsfs-fuse/               # Linux FUSE3 backend (cfg(target_os="linux"))
│  ├─ qzsfs-winfsp/             # Windows backend (cfg(windows))
│  ├─ qzsfs-control/            # control channel: AF_UNIX / named pipe
│  ├─ qzsfs-agent/              # agent-mode broker: path policy, quotas, TTL, HMAC audit chain, IPC, MCP bridge
│  ├─ qzsfs-cli/                # qzsfs executable: create/mount/status/unmount/info/doctor/passwd/fsck/bench/recover/rekey/lease break/destroy
│  └─ qzsfs-gui/ · qzsfs-unlock/  # eframe frontend + separate passphrase process (windows built only with `--features gui`)
│                                # integration/property/fuzz/crash-injection cases live under each crate's tests/
│                                # (the former qzsfs-tests empty shell was deleted, 2026-12-08)
├─ docs/
│  ├─ SPEC.md                 # byte-level format specification (§4 of this document expanded into a formal spec)
│  └─ THREAT-MODEL.md
└─ packaging/
   ├─ windows/                # WinFsp prerequisite check + zip/MSI
   ├─ arch/PKGBUILD
   └─ deb/                    # Ubuntu 22.04 baseline
```

Feature flags: `--features fuse` / `winfsp`; by default only core + CLI are built (CI runs the full test suite on Linux, and the Windows runner builds core + winfsp and runs smoke tests).

---

## 10. Command line shape

```bash
# create: nominal capacity defaults to 8 GiB; --size accepts 64 MiB–16 TiB, must be 4 KiB aligned
# units are 1024-based (K/M/G/T = KiB/MiB/GiB/TiB)
qzsfs create qzsfs.bin                  # 8 GiB by default
qzsfs create qzsfs.bin --size 64G       # explicit nominal capacity
# sparse creation: logical length = nominal capacity, no preallocation; a full host disk yields ENOSPC on write

# mount (control-plane parameters do not change the on-disk format or semantics; they are not compatibility switches)
qzsfs mount qzsfs.bin Z:                      # Windows: auto-pick an idle drive letter; or --mountpoint C:\qzsfs
qzsfs mount qzsfs.bin /mnt/qzsfs --allow-other # Linux
qzsfs mount qzsfs.bin /mnt/qzsfs --control=socket --detach   # daemon session (stdin idle)
qzsfs mount qzsfs.bin /mnt/qzsfs --events=jsonl              # event stream for scripts/CI
qzsfs mount qzsfs.bin /mnt/qzsfs --passphrase-fd=3          # POSIX: GUI/scripts read the passphrase frame from an inherited fd
# Windows equivalent: --passphrase-handle=<hex> (only the handle number is passed, never the passphrase bytes)

# sessions and operations
qzsfs status [--json] [--watch] # query mounted sessions (through the control channel)
qzsfs unmount <target>          # unmount; --force requires a second confirmation
qzsfs cancel <task>             # cancel long tasks such as fsck/rekey
qzsfs info qzsfs.bin            # nominal capacity, physical usage, usage rate, key slots, cipher suite, profile summary
qzsfs doctor qzsfs.bin          # compliance check: does it satisfy Strict Profile (no target-platform parameter)
qzsfs passwd qzsfs.bin          # rekey / add or remove key slots / add a key file
qzsfs slot-add qzsfs.bin        # add one more passphrase slot: same DEK, new passphrase
qzsfs fsck qzsfs.bin -n         # check only; -y repairs automatically
qzsfs bench qzsfs.bin --size 1G # three groups: sequential/random/metadata
qzsfs recover qzsfs.bin         # offline journal replay
qzsfs rekey qzsfs.bin           # rewrite the DEK and re-encrypt beyond 2³² blocks (not a default path)
qzsfs lease break qzsfs.bin     # seize the lease: print evidence + second confirmation (not a mount parameter)
qzsfs destroy qzsfs.bin         # wipe all key slots (data becomes unrecoverable)
```

Agent mode has a separate CLI (`qzsfs-agent`; details in "AGENT-MODE.md"):

```bash
qzsfs-agent tree qzsfs.bin
qzsfs-agent policy set qzsfs.bin --policy-file policy.json
qzsfs-agent serve qzsfs.bin --ttl-minutes 30
qzsfs-agent stop [--session ID]
qzsfs-agent mcp
qzsfs-agent audit verify qzsfs.bin
```

---

## 11. Milestones (assume one person, 4–6 hours a day — estimates, not commitments)

| Phase | Scope | Deliverable | Acceptance | Duration |
|---|---|---|---|---|
| **M0 spec freeze** | Freeze Strict Profile, byte-level SPEC, capacity and sparse creation rules, threat model, error code table, test plan | A reviewable `docs/SPEC.md` | Struct size/offset self-checks pass; every rule in 7.4 has a corresponding test case; no compatibility switch exists in the CLI (`--control` / `--events` and similar control-plane parameters change neither format nor semantics) | 3 days |
| **M1 crypto layer** | Argon2id, AEAD, SIV, key slots, zeroize | `qzsfs-crypto` + test vectors | All RFC/NIST vectors pass; the old passphrase dies after rekey; flipping any byte always fails | 4 days |
| **M2 read-only FS** | Format parsing, inode, directories, extents, block cache, FUSE read-only mount | A read-only volume that can `ls/cat` | Can read a 100k-file volume generated by `mkfs`; `fsck -n` zero errors | 8 days |
| **M3 full write path** | Create/write/truncate/rename/link/permissions/locks/statfs | Read-write FUSE backend | POSIX test set (`pjdfstest` subset + 120 in-house cases) all green; an 8 GiB image's physical usage is far below nominal capacity after creation and grows by block after writing 1 GiB | 10 days |
| **M4 consistency** | journal, checkpoints, crash recovery, fsck repair | `qzsfs-journal` + `fsck` | 200 power cuts with zero data loss; `fsck` recovers from injected corruption | 6 days |
| **M5 Windows mount** | WinFsp backend, drive letters, POSIX open semantics, prerequisite checks, cache flush | A usable `Z:` drive | Explorer copies 1 GiB without hanging; VS Code / git work; mount is refused with guidance when Developer Mode is missing; both ends byte-identical | 8 days |
| **M6 performance** | Read-ahead, write coalescing, parallel encryption, allocator tuning, benchmarks | Performance report | Reaches ≥ 80% of the §8.1 table | 6 days |
| **M7 polish and delivery** | Packaging, docs, examples, cross-platform interoperability verification | zip/PKGBUILD/deb + user manual | The same `.bin` written on Windows and read on Arch/Ubuntu matches byte for byte in content and metadata | 5 days |

Total ≈ 50 working days (about 10 weeks). **A demoable read-only mount exists at the end of M2 (about week 3)**, and a full read-write volume at the end of M3, ready for early acceptance.

---

## 12. Test and acceptance checklist

**Encryption**
- [ ] `grep` finds no known plaintext string (including file names) in the image binary
- [ ] Flipping one byte at 1000 random positions → 100% detected, no silent bad data
- [ ] 100 wrong passphrases → all rejected, no information leak (identical messages)
- [ ] Rekey → old passphrase fails, new one works, data hash unchanged
- [ ] After `destroy`, the image cannot be unlocked with any slot

**Capacity and sparseness**
- [ ] `create` without `--size` gives 8 GiB; below 64 MiB or above 16 TiB is rejected; non-4 KiB-aligned is rejected
- [ ] A new image's `du` is far below nominal capacity; writing N blocks increases physical usage by about `N × 4124 B`; `info` shows both nominal capacity and physical usage — *measured on Linux 2026-12-10: 64 MiB image = 1.1 MiB on disk, and `info` now prints both numbers; the `N × 4124 B` part still needs a dedicated growth case.*
- [ ] On Windows the created file carries the sparse attribute; on Linux `SEEK_HOLE` sees the holes — *Linux half is covered by `crates/qzsfs-mkfs/tests/sparse.rs` (asserts allocated < 1/32 of nominal); the Windows attribute is asserted by `scripts/gate.ps1` via `fsutil sparse queryflag`, which has not yet run on a real Windows host.*
- [ ] When the host disk is full, writes return `ENOSPC` without producing a "half-written" visible file — *only the creation path is covered today (`CleanupOnDrop` in `writer.rs`); a run-time `ENOSPC` case on a deliberately tiny host volume is still missing.*

**Consistency**
- [ ] 200 power cuts + 200 `kill -9`s, `fsck` zero errors
- [ ] 8 concurrent processes doing random I/O for one hour; final file hashes match expectations
- [ ] A full disk (`ENOSPC`) does not damage existing data

**Functionality**
- [ ] 120 in-house semantic cases (cross-directory rename, hard-link counts, symlinks, sparse, locks, 100 ns timestamps)
- [ ] `pjdfstest` pass rate ≥ 90%, with not-applicable items (xattr/ACL/mandatory locks/setuid execution) whitelisted and justified one by one
- [ ] git clone / npm install / extracting 100k small files all succeed on the volume

**Cross-platform (Strict Profile: zero difference, item by item)**
- [ ] The same image written on Windows → read on Arch/Ubuntu: content, mode bits, and 100 ns timestamps byte-identical
- [ ] On Linux, creating `a:b`, `CON`, `name.`, and trailing spaces all return `EPERM` (same as Windows)
- [ ] `A` and `a` collide with `EEXIST` on both ends; `info` always shows `casefold=ascii`
- [ ] A 4097-byte path and a 256-UTF-16-unit name both give `ENAMETOOLONG` on both ends
- [ ] 100 ns timestamps round-trip exactly (verify with constructed non-whole-microsecond values)
- [ ] Deleting/renaming an open file succeeds on both ends (no `EBUSY`)
- [ ] xattr, immutable/append-only, ADS: `ENOTSUP` on both ends
- [ ] setuid bits ineffective on both ends (confirm `nosuid` in the Linux mount parameters)
- [ ] Symlinks: created on Linux → followed on Windows; with Developer Mode missing on Windows, **mount is refused**
- [ ] Two ends / two machines: a second writer is refused; `lease break` prints evidence and requires a second confirmation
- [ ] Rolling back to an older image on the same machine → mount refused with recovery guidance; deleting the local record or switching machines means no detection (a known limitation — never claim "rollback resistant")
- [ ] CLI smoke: `create/mount/info/doctor` have no compatibility parameters (`--help` compared in full against the baseline)

**Performance**: every row of §8.1 at ≥ 80%, with a report from `scripts/bench.sh`.

---

## 13. Risk register

| Risk | Impact | Mitigation |
|---|---|---|
| WinFsp install needs admin (current session is non-admin) | Blocks M5 | One UAC prompt at install; on failure, temporarily use a directory mount or the CLI; the first four phases are not blocked |
| Encryption plus journal explodes complexity | High | The journal stores only "already-encrypted final blocks", so recovery is fully decoupled from encryption (replay just writes blocks, never touching plaintext) |
| Strict Profile cuts xattr/ADS/immutable/setuid/mandatory locks, breaking some tools | Medium-high | The feature set is the intersection of both platforms and cannot satisfy both; the docs list affected software, and a compatibility survey with your actual toolchain runs before M0 |
| Unified limits change Linux habits (`:` unusable, 100 ns precision, 4096-byte paths) | Medium | That is the price of zero difference, identical on both ends; `create` prints a profile summary when done |
| Two ends / multiple machines writing the same image concurrently cause corruption | **Extremely high** | Exclusive lock + in-image lease heartbeat + read-only mount exclusivity; when locks are unreliable on SMB, the lease wins |
| Misuse of the ASCII case-fold boundary (non-ASCII exact match) | Low | Fold A–Z only; `info` always shows `casefold=ascii`; the docs give examples |
| Lock enforcement is stronger than Linux (WinFsp driver layer) | Medium | The only irreducible item; log it and mark it in the docs; M5 verifies whether it can be disabled |
| Argon2 unlock fails on low-memory machines | Medium | Default slots do not lower parameters; use a key-file slot; a low-spec slot must be created explicitly and is marked `weak-slot` by `info` (not a default path) |
| User-mode FS small-I/O performance shortfall | Medium | Large-request coalescing, block cache, read-ahead; state the expected gap versus a native FS clearly |
| Keys reach the page file / core dump | High | `zeroize` + `mlock`/`VirtualLock`, dumps disabled at startup; documented |
| GCM random nonce risk beyond 16 TiB | Low | Hard limit + rekey tool + block-count check at mount |
| Data loss in a self-built FS | High | ordered sync by default, dual superblocks, fsck, and crash testing moved to M4 rather than the end |
| Effort estimates are optimistic | Medium | M2/M3 are hard gates, so ship a demoable version first; features already out of profile (xattr/ADS/immutable/setuid) are not built and cost no schedule |

---

## 14. Dependencies and environment

| Item | Windows | Linux (Arch / Ubuntu) |
|---|---|---|
| Runtime dependency | WinFsp 2.x (MSI, one admin install) | `fuse3` (Arch: `pacman -S fuse3`; Ubuntu: `apt install fuse3 libfuse3-dev`, usually preinstalled) |
| Build | Rust stable (installed), MSVC or GNU toolchain | Rust stable (`rustup`) |
| Privileges | Admin needed to install the driver; daily mounting does not | Mounting needs no root (`user_allow_other` optional) |
| System settings | **Developer Mode** (a symlink prerequisite; mount refused when unmet) | Fixed `nosuid,nodev` |
| Minimum version | Windows 11 22H2+ (Win10 is EOL and not a verification target) | glibc ≥ 2.35 (current Arch / Ubuntu 22.04+) |
| Test tools | `diskspd`, `fsutil` | `fio`, `pjdfstest` |

Current machine state: `rustc/cargo` available, `gcc` available, **WinFsp not installed**, currently non-admin → M5 needs one elevated install; Developer Mode also needs to be enabled.

---

## 15. Two points for you to confirm (they do not block M0/M1)

1. **Whether a "hidden volume" (deniable) is needed**: a second passphrase unlocks a hidden partition whose existence cannot be proven from the outside. Implementation costs about +1 week and significantly increases format complexity. I recommend **not doing it in phase one and not reserving unimplemented format bits** — reserved bits get misread as "already supported"; if it is wanted later, do it as a format version bump with migration.
2. **Confirm the feature cut list**: Strict Profile removes xattr, ADS, immutable/append-only, setuid execution semantics (bits preserved but ineffective), and mandatory locks, and Linux users cannot use characters like `:`. If your current toolchain depends on any of these (for example some backup/sync tools use xattr, or SQLite relies on fcntl locks), tell me now and I will evaluate alternatives; otherwise we execute on zero difference with no switches offered.

---

## Appendix: references

- RFC 9106 — Argon2 (Argon2id parameters and security guidance)
- RFC 5297 — AES-SIV (deterministic authenticated encryption, used for file names)
- NIST SP 800-38D — GCM specification and IV uniqueness requirements
- WinFsp documentation (`winfsp.dev`): FSP callback semantics, caching, and `FileInfoTimeout`
- libfuse 3 documentation: `fuse_operations` semantics, `default_permissions`
- ext4 on-disk layout (kernel docs): engineering trade-offs of superblock/bitmap/inode/extent

---

## Revision history


- **v0.3** — compatibility converged to a **single Strict Profile** — zero semantic degradation, no switches. Of the 26 divergences, 19 were eliminated by constraints/unified limits, 4 were removed from the feature set, 1 became a consistent failure (setuid bit preserved but not in force), 1 became a mount prerequisite, 1 is irreducible (lock enforcement); all corresponding degradation code was deleted (7.4.7).
- **v0.4** — project named **QZSFS**; identifiers, crates, magic, and mount parameters renamed throughout.
- **v0.5** — all identifiers unified to `qzsfs` (CLI, crates, fstab, example paths); magic fixed to the 8-byte `"QZSFSBIN"`, fixing a previous field-length overflow.
- **v0.6** — internal contradictions fixed per review — key slots gained `reserved2(8)` to reach 128 B; added the encrypted lease region at logical block 2 (previously 7.4.8 had the mechanism but no layout); crate prefix unified to `qzsfs-*`; setuid/setgid/sticky explicitly "bits preserved, execution semantics not in force" (no longer counted under `ENOTSUP`); removed `--no-sparse`; rollback detection changed to local best-effort; added the Ubuntu 22.04+ baseline and the CLI command surface (status/unmount/cancel/rekey).
- v0.7 — capacity definition settled — nominal capacity defaults to 8 GiB, `create --size` accepts 64 MiB–16 TiB (4 KiB aligned); the image becomes a sparse file whose logical length equals nominal capacity and whose physical usage grows with writes; the capacity ceiling is fixed at creation and v1 has no online grow; `info` separates nominal capacity from physical usage.
- **v0.8** — removed the 26-item divergence handling table, the xattr→ADS mapping argument, the "cascading deletion degradation logic" table, and the "comparison with existing solutions" appendix; §7.4 subsections renumbered to 7.4.1–7.4.5 with cross-references synced.
- **v0.9** — positions QZSFS as a three-state encrypted vault (locked / human mode / agent mode); records `qzsfs-agent` as the peer adapter directly over `qzsfs-core`; adds access-state exclusivity, the `qzsfs-agent` crate and the agent CLI block.