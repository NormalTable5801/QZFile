// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! M3 写路径：分配器 + 写事务（journal 先落盘 → home → 超级块）。
//!
//! 一次 `put_file` 的顺序是固定的，和 SPEC §8 / §10 一致：
//!
//! 1. 把要写的每一块都**封好**（数据块 `ct ‖ tag` 分离存、元数据块块内封装）；
//! 2. 写 journal：`desc → data* → commit`，`fsync`；
//! 3. 写 home：数据块密文 / nonce / tag，元数据块整块，`fsync`；
//! 4. 写超级块：新 `sb_seq`（写另一槽）、`free_blocks` / `free_inodes` / `write_ops`、
//!    `journal_head = journal_tail = commit_seq + 1`，`fsync`。
//!
//! 崩在 2 之后 3 之前，`recover` 会把 journal 里**已提交**的事务重放回 home；
//! 崩在 3 之后 4 之前，home 已经是新的，超级块还是旧的。重放同样的块是幂等的。
//!
//! `epoch` 不参与块 AAD（§6.5.1 方案 A），所以写路径不必在挂载时给全盘换密钥。

use std::io::{Read, Seek, SeekFrom, Write};

use qzsfs_crypto::META_PLAIN_LEN;
use qzsfs_crypto::{BlockAad, BlockClass, dir_key, seal_data, seal_meta, seal_name};
use qzsfs_format::BLOCK_SIZE;
use qzsfs_format::body::STATE_NEEDS_RECOVERY;
use qzsfs_format::header::off;

/// 块长的 usize 形态（数组长度与切片下标用）。
const BS: usize = BLOCK_SIZE as usize;
use qzsfs_journal::{FRAME_LEN, Frame, PAYLOAD_LEN, committed_writes, frame_offset};

use crate::dir::dir_aad;
use crate::inode::{Extent, Inode};
use crate::volume::{MountError, Volume};

/// 普通文件。
pub const MODE_FILE: u16 = 0o100_644;
/// 目录的默认权限位（`mkdir` 没给 mode 时用）。
pub const MODE_DIR: u16 = 0o040_755;

/// 单位常量：真正的每事务块数见 `Volume::txn_blocks()`：`journal_frames - 16`
/// （留 16 帧给元数据），再夹在 `1..=CHUNK_BLOCKS * 3`。
/// **不是"固定 128 块一次事务"**：64 MiB 卷 journal 只有 256 帧，一个事务就是 240 块。
const CHUNK_BLOCKS: u64 = 128;
/// 符号链接。
pub const MODE_SYMLINK: u16 = 0o120_777;
/// 每页 inode 数（15 × 256 = 3840 ≤ 4068）。
const INODES_PER_PAGE: u64 = 15;
/// 目录项定长头。
const DIR_ENTRY_HEADER: usize = 28;

/// 一次事务里要写回 home 的一块。
#[derive(Debug, Clone)]
pub(crate) struct Pending {
    /// 绝对块号；数据块用 `data_start + 数据区序号`。
    pub target: u64,
    /// 数据块的 nonce；元数据块为全 0（块内自带）。
    pub nonce: [u8; 12],
    /// 数据块：`ct(4096) ‖ tag(16)`；元数据块：`整块(4096) ‖ 0×16`。
    pub sealed: [u8; PAYLOAD_LEN],
}

/// 目录项的（AAD 尾 16 B, 名字密文）二元组。
pub(crate) type DirRow = ([u8; 16], Vec<u8>);

pub(crate) use blocks::{bit_get, bit_set, random_nonce};

mod alloc;
mod blocks;
mod data;
mod dir;
mod file;
mod journal;
mod meta;
mod namespace;

#[cfg(test)]
mod tests;
