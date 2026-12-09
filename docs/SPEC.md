# QZSFS Byte-Level Specification (SPEC v0.1)

> Scope: expand §4 / §5 / §6 of "QZSFS Design v0.8" into implementable byte-level definitions, and fold in the D1–D8 conclusions from "Kickoff Plan" §4.
> Where this document conflicts with the design document, **this document wins**; every number here is pinned by tests in `crates/qzsfs-format`, and changing a number requires changing the test or CI fails.
> All integers are **little-endian**; all offsets are in **bytes** counted from 0, and anything marked "block" is 4096 bytes.
> Undefined versions, algorithm bits, reserved bits: **always rejected** — no guessing, no lenient reading (Strict Profile).

---

## 1. Constants

| Name | Value | Notes |
|---|---|---|
| `BLOCK_SIZE` | 4096 | Logical block. One per volume; no second block size exists |
| `SECTOR_SIZE` | 512 | NVMe LBA, used only for alignment checks |
| `MAGIC` | `"QZSFSBIN"` | 8 bytes, no NUL |
| `FORMAT_VER` | 1 | Unknown is rejected |
| `NONCE_LEN` / `TAG_LEN` | 12 / 16 | AES-256-GCM |
| `NONCES_PER_PAGE` | 341 | 341 × 12 = 4092 ≤ 4096, the remaining 4 B always zero |
| `TAGS_PER_PAGE` | 256 | 256 × 16 = 4096, exactly one page |
| `KEY_SLOTS` / `SLOT_LEN` | 8 / 128 | Multiple slots mean multiple credentials, not multiple users |
| `SB_HEADER_LEN` | 1096 | Plaintext header, and the AAD length of the encrypted body |
| `SB_BODY_LEN` | 2984 | Includes the trailing 16 B tag |
| `META_PAYLOAD` | 4068 | Metadata block plaintext = 4096 − 12 − 16 |
| `INODES_PER_META_BLOCK` | 15 | 15 × 256 = 3840 ≤ 4068; an inode never spans blocks |
| `JOURNAL_FRAME_LEN` | 4224 | 4096 frames = 4224 blocks = 16.5 MiB, no remainder |

The 4096 block size and `SB_HEADER_LEN + TAG_LEN + SB_BODY_LEN = 4096` are enforced by `const assert` in `lib.rs`.

---

## 2. Global layout

**Conclusion of D1**: the data region uses strict 4096-byte steps, and nonces and tags form their own separate regions ("split regions"). The reason is to make **one block write = one page write**: a block owns a page, torn writes degrade to "is this block new or old", and the two superblocks each own a page as well.

| Block | Region | Size | Encryption |
|---|---|---|---|
| 0 | Superblock A | 1 block | Plaintext header + encrypted body (in-block nonce/tag) |
| 1 | Superblock B | 1 block | Same; the one with the larger `sb_seq` wins |
| 2 | Lease | 1 block | In-block envelope `nonce12 ‖ ct4068 ‖ tag16` |
| 3 … | Journal | `journal_blocks` | Frames of 4224 B, nonce/tag inside the frame |
| … | Inode bitmap | `inode_bitmap_blocks` | In-block envelope, plaintext 4068 |
| … | Block bitmap | `block_bitmap_blocks` | Same |
| … | Inode table | `inode_table_blocks` | Same, 15 inodes per block |
| … | Nonce area | `nonce_area_blocks` | **Not encrypted**: it is the index of ciphertexts |
| … | Tag area | `tag_area_blocks` | Same |
| … | Data | `total_blocks` | **Split region**: 4096-byte ciphertext owns one block |
| Last block | Backup layout | 1 block | In-block envelope |

Region sizes (`crates/qzsfs-format/src/layout.rs` is the only implementation):

```
inode_count          = total_blocks >> 2                 // one inode per 16 KiB
inode_bitmap_blocks  = ceil(inode_count / (4068 × 8))
block_bitmap_blocks  = ceil(total_blocks / (4068 × 8))
inode_table_blocks   = ceil(inode_count / 15)
journal_frames       = clamp(total_blocks / 64, 256, 4096)
journal_blocks       = ceil(journal_frames × 4224 / 4096)
nonce_area_blocks    = ceil(total_blocks / 341)
tag_area_blocks      = ceil(total_blocks / 256)
```

**8 GiB example (default, pinned by tests)**:

| Region | Start block | Blocks |
|---|---|---|
| Superblock A / B | 0 / 1 | 1 / 1 |
| Lease | 2 | 1 |
| Journal | 3 | 4,224 |
| Inode bitmap | 4,227 | 17 |
| Block bitmap | 4,244 | 65 |
| Inode table | 4,309 | 34,953 |
| Nonce area | 39,262 | 6,151 |
| Tag area | 45,413 | 8,192 |
| Data | 53,605 | 2,097,152 |
| Backup layout | 2,150,757 | 1 |
| **Image total** | — | **2,150,758 blocks** |

- Nominal capacity = 2,097,152 × 4096 = **8,589,934,592 B (8 GiB)**
- Image logical length = 2,150,758 × 4096 = **8,809,504,768 B (8.20 GiB)**
- Fixed overhead = **219,570,176 B (209.4 MiB, 2.56%)**, dominated by the 136.5 MiB inode table

64 MiB lower bound: `total_blocks = 16,384`, journal 256 frames = 264 blocks, image 17,041 blocks = 69,799,936 B (4.0% overhead). Journal frames scale with `total_blocks/64` precisely so small volumes do not carry a fixed 16.5 MiB burden.

---

## 3. Superblock (1 block)

### 3.1 Plaintext header (0 … 1096, whole range covered by AAD)

| Offset | Length | Field | Notes |
|---|---|---|---|
| 0 | 8 | `magic` | `"QZSFSBIN"` |
| 8 | 4 | `format_ver` | = 1 |
| 12 | 4 | `block_size` | = 4096 |
| 16 | 16 | `image_uuid` | Random at creation; used as HKDF salt and as the rollback record's file name |
| 32 | 8 | `feature_flags` | bit0 `casefold=ascii` **must be 1**; bits outside the set are rejected |
| 40 | 8 | `total_blocks` | **D3**: capacity is in the plaintext so `info` can report it without a passphrase |
| 48 | 2 | `header_len` | = 1096 |
| 50 | 2 | `reserved` | = 0 |
| 52 | 8 | `sb_seq` | Basis for choosing A/B; incremented on every checkpoint |
| 60 | 12 | `sb_nonce` | AES-GCM nonce of the encrypted body |
| 72 | 1024 | `key_slots[8]` | See §4 |
| 1096 | 16 | `sb_tag` | GCM tag of the encrypted body |
| 1112 | 2984 | `body` | 2968 bytes of ciphertext + 16-byte trailing tag |

`header_len` is always 1096 and describes the **AAD length** (everything before the tag). Binding `total_blocks`, `image_uuid`, `sb_seq`, and `sb_nonce` into the AAD makes "quietly shrinking the capacity" cryptographically impossible.

### 3.2 Encrypted body fields (offsets relative to body, plaintext 2968 B)

| Offset | Length | Field |
|---|---|---|
| 0 | 8 | `inode_count` |
| 8 | 8 | `inode_bitmap_start` |
| 16 | 8 | `inode_bitmap_blocks` |
| 24 | 8 | `block_bitmap_start` |
| 32 | 8 | `block_bitmap_blocks` |
| 40 | 8 | `inode_table_start` |
| 48 | 8 | `inode_table_blocks` |
| 56 | 8 | `journal_start` |
| 64 | 8 | `journal_blocks` |
| 72 | 8 | `journal_frames` |
| 80 | 8 | `nonce_area_start` |
| 88 | 8 | `nonce_area_blocks` |
| 96 | 8 | `tag_area_start` |
| 104 | 8 | `tag_area_blocks` |
| 112 | 8 | `data_start` |
| 120 | 8 | `total_blocks` |
| 128 | 8 | `free_blocks` |
| 136 | 8 | `free_inodes` |
| 144 | 8 | `root_inode` |
| 152 | 4 | `epoch`, incremented on every **read-write** mount |
| 156 | 4 | `state`: bit0 `dirty`, bit1 `needs_recovery`; all other bits must be 0 |
| 160 | 8 | `journal_head` (frame number) |
| 168 | 8 | `journal_tail` |
| 176 | 8 | `last_seq` |
| 184 | 8 | `write_ops`, **D2**: cumulative encryption count, not block count |
| 192 | 8 | `created_at` (100 ns since 1601) |
| 200 | 8 | `last_mounted_at` |
| 208 | 8 | `mount_count` |
| 216 | 64 | `volume_label`, UTF-8, zero-padded |
| 280 | 2688 | `reserved`, all zero |

### 3.3 Order of choosing the copy (D4)

`sb_seq` lives inside the encrypted body, so **unlocking must come first** before comparing. Fixed order:

1. Read block 0 and block 1 and run each through `PlainHeader::validate()` (no cryptography)
2. Unlock to obtain the DEK (§4) and derive `k_meta`
3. Try to decrypt the encrypted bodies of A and B separately: those whose tag verifies become candidates
4. Among candidates take the largest `sb_seq`; a single candidate is used as-is; zero candidates → refuse to mount, exit code 3
5. Compare the winner's `body` layout against the arithmetic (§10 step 6)

A and B sit in block 0 and block 1, i.e. different 4 KiB pages — the direct benefit of choosing D1 option b: one power loss cannot destroy both.

---

## 4. Key slots (128 B each)

| Offset | Length | Field | Notes |
|---|---|---|---|
| 0 | 1 | `type` | 0 = passphrase (Argon2id), 1 = key file; ≥2 rejected |
| 1 | 1 | `kdf_id` | 0 = Argon2id, 1 = HKDF-SHA256; others rejected |
| 2 | 2 | `reserved` | 0 |
| 4 | 4 | `m_cost` | KiB, default 262144 |
| 8 | 4 | `t_cost` | default 3 |
| 12 | 4 | `p_cost` | default 4 |
| 16 | 32 | `salt` | Random; also serves as the first 12 bytes of the wrapping nonce |
| 48 | 48 | `wrapped_dek` | AES-256-GCM(DEK 32) + tag 16 |
| 96 | 8 | `kcv` | SHA-256(DEK)[0..8] |
| 104 | 16 | `slot_hmac` | HMAC-SHA256(k_slot_mac, slot[0..104])[0..16] |
| 120 | 8 | `reserved2` | 0 |

### 4.1 Derivation strings (all fixed, no room for interpretation)

```
KEK        = Argon2id(passphrase, salt, m_cost, t_cost, p_cost) → 32 B
k_wrap     = HKDF-SHA256(ikm=KEK, salt=salt, info="qzsfs:v1:slot-wrap", L=32)
k_slot_mac = HKDF-SHA256(ikm=KEK, salt=salt, info="qzsfs:v1:slot-mac", L=32)
wrap_nonce = salt[0..12]
wrapped_dek= AES-256-GCM-Seal(k_wrap, wrap_nonce, aad=slot[0..48], DEK)   // 32+16
kcv        = SHA-256(DEK)[0..8]
slot_hmac  = HMAC-SHA256(k_slot_mac, slot[0..104])[0..16]

k_data = HKDF-SHA256(ikm=DEK, salt=image_uuid, info="qzsfs:v1:data", L=32)
k_meta = HKDF-SHA256(ikm=DEK, salt=image_uuid, info="qzsfs:v1:meta", L=32)
k_name = HKDF-SHA256(ikm=DEK, salt=image_uuid, info="qzsfs:v1:name", L=32)
k_mac  = HKDF-SHA256(ikm=DEK, salt=image_uuid, info="qzsfs:v1:mac",  L=32)
```

Using `image_uuid` as HKDF salt: the same passphrase derives different keys on two images, preventing "same passphrase, cross-volume comparison".

Key-file slot (`type=1`): `ikm = BLAKE3(all file bytes)`, everything else identical, with `info` replaced by `"qzsfs:v1:keyfile"`.

### 4.2 Two failures must produce the same message

A wrong passphrase and a tampered slot both manifest cryptographically as a `slot_hmac` mismatch or a GCM failure. **Outwardly we only report "unlock failed" (exit code 5)**, without distinguishing, or it becomes an oracle. `kcv` is used only for a post-unlock self-check and does not participate in the decision order.

---

## 5. Block layer

### 5.1 Data blocks (split region)

Block `i` (`0 ≤ i < total_blocks`) has three locations:

```
ciphertext : block (data_start + i), length 4096
nonce      : block (nonce_area_start + i / 341), page offset (i % 341) × 12, length 12
tag        : block (tag_area_start  + i / 256), page offset (i % 256) × 16, length 16
```

- The algorithm is fixed to **AES-256-GCM** with key `k_data`; no suite is selectable.
- The nonce is randomly regenerated on every write and written back to the nonce area; **never reused, never derived from the block number**.
- AAD is fixed at 16 B:

```
block_id u64 LE ‖ block_class u8 ‖ 0u8 × 7
```

`block_id` uses the **data-region index i** (not the absolute image block number), so layout changes do not invalidate the whole disk; `block_class`: 1 = data, 2 = metadata, 3 = journal payload, 4 = lease, 5 = superblock body.

**`epoch` is not in the block AAD** (v1.1 revision, 2026-12-05). The original text put `epoch` into the AAD, which directly conflicts with §10 step 10 "read-write mount does `epoch += 1`": with both in force, every read-write mount would make every block written by the previous generation undecryptable, and `fsck` would report a screenful of authentication failures on a volume that had just been unmounted cleanly. The decision keeps "`epoch` stays a superblock field used only for host-record comparison"; rationale and trade-offs are in D7 of `docs/KICKOFF-PLAN.md` §4.

### 5.2 Metadata blocks (in-block envelope)

Bitmaps, the inode table, backup layout, and lease all use:

```
nonce12 ‖ ciphertext(4068) ‖ tag16 = 4096
```

The reason is that they are read and written whole and are naturally one page each; split regions only pay off for "random writes of a single 4096-byte block". These are **two fixed layouts for two object types**, not a mode switch at runtime.

### 5.3 Zero blocks and sparseness

Blocks whose plaintext is all zero **are not written to disk**: no ciphertext, no nonce, no tag, and `write_ops` is not incremented. On read a zero page is returned and decryption is skipped. The cost is leaking "this region is empty"; this is the fixed behavior declared in §5.2, with no switch.

### 5.4 Cumulative encryption count (the D2 correction)

The security bound of random nonces constrains the number of **encryptions**, not blocks: rewriting the same block repeatedly keeps consuming nonce budget.

- `write_ops` increments by 1 per successfully encrypted block and is persisted with checkpoints
- `≥ 2³¹` (50%): `info` and the logs emit a `rekey-soon` warning without blocking mounts
- `≥ 2³²`: refuse writes, switch to a read-only mount and prompt `qzsfs rekey`; **never silently continue**

---

## 6. Inode (256 B)

| Offset | Length | Field | Notes |
|---|---|---|---|
| 0 | 2 | `mode` | Permission bits; single-user volume, owner fixed |
| 2 | 2 | `nlink` | Hard link count |
| 4 | 4 | `uid` | Single-user volume, owner fixed to the creator |
| 8 | 4 | `gid` | Same |
| 12 | 8 | `size` | Bytes |
| 20 | 8 | `blocks` | Allocated blocks (512 B units, matching `stat`) |
| 28 | 8 | `atime` | 100 ns since 1601 |
| 36 | 8 | `mtime` | Same |
| 44 | 8 | `ctime` | Same |
| 52 | 8 | `crtime` | Same, stored independently |
| 60 | 4 | `flags` | Must be 0 for now; undefined bits rejected |
| 64 | 4 | `generation` | Prevents ABA and stale handles pointing at a new file |
| 68 | 48 | `inline_extent[4]` | 12 B each: `logic u32 ‖ phys u32 ‖ len u32` |
| 116 | 8 | `extent_root` | Root of the overflow extent tree (data-region block), 0 = none |
| 124 | 8 | `reserved` | Former xattr pointer, always 0 |
| 132 | 60 | `symlink_inline` | Symlinks ≤ 60 B are inlined |
| 192 | 4 | `acl_hint` | Always 0 (Strict Profile uses no ACLs) |
| 196 | 60 | `reserved2` | Always 0 |

- Small files (≤ 16 KiB contiguous) are fully inlined in `inline_extent` with zero extra metadata.
- Timestamps are uniformly 100 ns (FILETIME-compatible); the Linux side also stores 100 ns without truncating to microseconds.

---

## 7. Directories and extents

### 7.1 Directory block (4096 plaintext)

A directory block is a data block and follows §5.1. The first 24 B are a header:

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | `level` (0 = leaf) |
| 4 | 4 | `count` |
| 8 | 4 | `used` |
| 12 | 8 | `parent_inode` |
| 20 | 4 | `dir_generation` |

Entries start at 24, sorted by `key` ascending, and are binary-searched:

| Length | Field |
|---|---|
| 16 | `key = BLAKE3(SIV(fold(name)))[0..16]` |
| 8 | `inode` |
| 1 | `name_len` (original name length) |
| 3 | reserved 0 |
| 16·⌈(name_len+16)/16⌉ | `name_ct = SIV(name)`; SIV outputs n+16, then zero-padded to a multiple of 16 |

- `fold` folds only A–Z, so `A` and `a` hit the same entry → case-insensitivity lives here; conflicts return `EEXIST`.
- `name_ct` stores the **original name** with its case preserved, for display.
- AAD is uniformly `parent_inode u64 ‖ dir_generation u32`; **the folded SIV is used only to compute the key and never written to disk**.
- `readdir` returns ciphertext order (i.e. `key` order), identical on both ends; this is the inherent cost of an encrypted FS.

### 7.2 Extent nodes

`extent_root` points to a block in the data region (through the split region of §5.1); inside the block:

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | `level` (0 = leaf) |
| 2 | 2 | `count` |
| 4 | 4 | reserved 0 |
| 8 | 8 | `next_leaf` (leaf chain, valid on leaves only) |
| 16 | 4080 | Entry area, 16 B per item, at most 255 items |

- Leaf entry: `logic u32 ‖ phys u32 ‖ len u32 ‖ reserved u32`, with `len` in blocks.
- Internal entry: `key u32 ‖ child u64 ‖ reserved u32`, where `key` is the subtree's minimum logical block.
- 32-bit logical block numbers cover the 2³²-block (16 TiB) ceiling.

---

## 8. Journal frame (4224 B)

| Offset | Length | Field | Notes |
|---|---|---|---|
| 0 | 8 | `seq` | Monotonic, continuous across transactions |
| 8 | 1 | `type` | 1 = desc, 2 = data, 3 = commit |
| 9 | 3 | `reserved` | 0 |
| 12 | 8 | `target` | Data block index i |
| 20 | 4 | `len` | Valid payload length: data frame = 4124, desc = 8·n, commit = 0 |
| 24 | 12 | `block_nonce` | Nonce of that block's ciphertext |
| 36 | 4 | `reserved2` | 0 |
| 40 | 4124 | `payload` | `ct(4096) ‖ block_tag(16)` |
| 4164 | 16 | `hmac` | HMAC-SHA256(k_mac, frame[0..4164])[0..16] |
| 4180 | 44 | `pad` | 0 |

- The payload holds the **already-encrypted final block**, so replay writes it straight back to its home location and the recovery path never touches plaintext.
- A transaction = `desc (list of involved blocks) → one data frame per block → commit`; only transactions with a commit and contiguous `seq` are replayed, and a truncated tail is discarded.
- High-water mark: a checkpoint triggers at ≥ 75% used frames; `journal_head == journal_tail` means clean.
- 4096 frames × 4224 B = 4224 blocks = 16.5 MiB; a 64 MiB volume scales down to 256 frames via `total_blocks/64`.

---

## 9. Capacity, sparseness, and `info` (D2 / D3)

| Concept | Definition | When `info` shows it |
|---|---|---|
| Nominal capacity | `total_blocks × 4096` | Always (plaintext header is readable) |
| Image logical length | `image_blocks × 4096` | Always |
| Fixed overhead | The difference between the two | Always |
| Host physical usage | `du` / `GetCompressedFileSize` | Always (no passphrase needed) |
| Used space / used inodes | `free_blocks` / `free_inodes` | **Requires `-k`** |
| Volume label, mount history, `write_ops` | Inside the encrypted body | **Requires `-k`** |

Two statements are fixed to avoid future arguments:

1. `--size 8G` means **how much data fits**, not the file size. The `.bin` of an 8 GiB volume is 8.20 GiB.
2. 16 TiB = 2³² blocks = the cumulative per-key encryption ceiling, **creation is allowed**; the limit is reached when full, after which `rekey` is required to continue writing.

---

## 10. Mount order (fixed 10 steps, order not interchangeable)

1. Open the image and read blocks 0 and 1
2. `PlainHeader::validate()`: magic / version / block size / header_len / reserved bits / feature bits; any mismatch is rejected (exit code 6)
3. Verify the file's logical length ≥ the `image_bytes` the layout needs (sparse may be larger, never smaller, otherwise exit code 2)
4. Unlock: try slots 0→7 in order, skipping unknown `type`/`kdf_id`; after obtaining the DEK run the `kcv` self-check (all fail → exit code 5)
5. Derive `k_meta`, try to decrypt the A/B bodies, and take the larger `sb_seq` (§3.3)
6. Compare the body's layout fields field by field against `Layout::from_total_blocks(total_blocks)`; any mismatch → exit code 7 (prevents "changing the layout to fool fsck")
7. Read the lease block: a valid lease held by someone else (last heartbeat < 30 s) → refuse (exit code 7)
8. If `state.dirty` or `journal_head != journal_tail` → run offline `recover` first, then continue (this is recovery, not downgrade)
9. Rollback comparison: if a local record exists and parses, and the image `epoch` is older → refuse (exit code 8); no record → allow with a warning; record exists but does not parse → refuse (exit code 9)
10. Write the lease heartbeat; on read-write mounts `epoch += 1` and `mount_count += 1`, written back to the superblock at checkpoint. `epoch` is **used only to compare with the host rollback record and participates in no block encryption** (see the revision in §5.1 and D7 in kickoff plan §4)

**Rejection list** (any hit refuses; there is no "ignore and continue" switch): bad magic, unknown version, block size not 4096, `header_len` not 1096, non-zero reserved bits, out-of-range feature bits, neither A nor B decrypts, layout fields inconsistent with the arithmetic, someone else holds a valid lease, rollback record corrupted, rollback detected.

---

## 11. Relationship to other documents

| This document | Expanded from | Notes |
|---|---|---|
| §2 / §9 | Design §4.1 | Replaces the original STRIDE 4124 table; journal 16.25 MiB becomes 16.5 MiB (frame 4224) |
| §3 / §4 | Design §4.2 / §4.3 / §5.1 | Adds AAD boundaries, copy selection order, and all derivation strings |
| §5 | Design §5.2 | D1 option b; adds `write_ops` |
| §6 / §7 | Design §4.4 / §4.5 | Fills in inode offsets and extent nodes |
| §8 | Design §4.6 | Frame length and capacity made self-consistent |
| §10 | Design §6 / §7.4.3 | Adds the D7 rollback record and exit codes |

To be expanded (phases 5–6, non-blocking for QZSBOX): allocator block-group partitioning, `fsck` phase details, `statfs` field mapping, lease block internal fields.
