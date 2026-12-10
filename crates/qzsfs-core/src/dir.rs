// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 目录块（SPEC §7.1）：24 B 头 + 条目，条目按 16 B `key` 升序。
//!
//! 条目里的 `name_ct` 是 SIV(原名)，`key` 是 `BLAKE3(SIV(fold(name)))`：一个是显示用、
//! 一个是查找用，两者不能互相替代（折叠后的那次 SIV 绝不入盘）。

use qzsfs_crypto::{Key, open_name};
use qzsfs_format::BLOCK_SIZE;

use crate::volume::MountError;

/// 目录项长度上限：16 + 8 + 4 + `16·⌈(255+16)/16⌉`。
const ENTRY_HEADER: usize = 28;

/// 一条目录项（名字已解密）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// 查找键。
    pub key: [u8; 16],
    /// inode 号。
    pub inode: u64,
    /// 原名（大小写原样）。
    pub name: Vec<u8>,
}

/// 目录块明文的 AAD：`parent_inode u64 ‖ dir_generation u32`。
#[must_use]
pub(crate) fn dir_aad(parent_inode: u64, generation: u32) -> [u8; 12] {
    let mut aad = [0u8; 12];
    aad[..8].copy_from_slice(&parent_inode.to_le_bytes());
    aad[8..].copy_from_slice(&generation.to_le_bytes());
    aad
}

/// 解析一个目录块。`parent_inode` 用来核对块头自称的父 inode。
pub(crate) fn parse_dir_block(
    plain: &[u8; BLOCK_SIZE as usize],
    k_name: &Key,
    expect_parent: u64,
) -> Result<(u32, Vec<DirEntry>), MountError> {
    if plain[0] != 0 {
        return Err(MountError::Format(
            "directory block level is not 0 (multi-level directory B+tree is not implemented)",
        ));
    }
    let count = u32::from_le_bytes([plain[4], plain[5], plain[6], plain[7]]);
    let used = u32::from_le_bytes([plain[8], plain[9], plain[10], plain[11]]);
    let parent = u64::from_le_bytes([
        plain[12], plain[13], plain[14], plain[15], plain[16], plain[17], plain[18], plain[19],
    ]);
    let generation = u32::from_le_bytes([plain[20], plain[21], plain[22], plain[23]]);

    if parent != expect_parent {
        return Err(MountError::Format(
            "directory block parent_inode does not match the request",
        ));
    }
    if used < 24 || used as usize > BLOCK_SIZE as usize {
        return Err(MountError::Format("directory block used out of range"));
    }
    if u64::from(count) > (used as u64 - 24) / ENTRY_HEADER as u64 {
        return Err(MountError::Format(
            "directory block count disagrees with used",
        ));
    }

    let aad = dir_aad(parent, generation);
    let mut out = Vec::with_capacity(count as usize);
    let mut cursor = 24usize;
    for _ in 0..count {
        if cursor + ENTRY_HEADER > used as usize {
            return Err(MountError::Format("directory entry out of range"));
        }
        let mut key = [0u8; 16];
        key.copy_from_slice(&plain[cursor..cursor + 16]);
        let inode = u64::from_le_bytes([
            plain[cursor + 16],
            plain[cursor + 17],
            plain[cursor + 18],
            plain[cursor + 19],
            plain[cursor + 20],
            plain[cursor + 21],
            plain[cursor + 22],
            plain[cursor + 23],
        ]);
        let name_len = plain[cursor + 24] as usize;
        if name_len == 0 || name_len > 255 {
            return Err(MountError::Format("directory entry name_len out of range"));
        }
        let ct_len = name_len.max(16) + 16;
        let padded = ct_len.div_ceil(16) * 16;
        let start = cursor + ENTRY_HEADER;
        if start + padded > used as usize {
            return Err(MountError::Format("directory entry name out of range"));
        }
        let name = open_name(k_name, &aad, &plain[start..start + ct_len], name_len)?;
        out.push(DirEntry { key, inode, name });
        cursor = start + padded;
    }
    Ok((generation, out))
}

/// 条目长 16 B 的查找键是否严格升序（读端可以据此拒绝乱序块）。
#[must_use]
pub(crate) fn keys_ascending(entries: &[DirEntry]) -> bool {
    entries.windows(2).all(|w| w[0].key < w[1].key)
}
