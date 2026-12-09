// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 把结构体编成块字节：超级块体、inode、目录页、extent 叶节点。

use qzsfs_crypto::{Key, dir_key, seal_name};
use qzsfs_format::{BLOCK_SIZE, Layout, SuperblockBody};

use crate::error::MkfsError;
use crate::spec::TestFile;
use crate::{BODY_PLAIN, DirPages, Page, ROOT_INODE};

/// 体明文：字段顺序与编码都在 `qzsfs-format::body`，这里只填值。
pub(crate) fn encode_body(
    layout: &Layout,
    label: &str,
    write_ops: u64,
    created_at: u64,
    free_blocks: u64,
    free_inodes: u64,
) -> Result<[u8; BODY_PLAIN], MkfsError> {
    let body = SuperblockBody {
        inode_count: layout.inode_count,
        inode_bitmap_start: layout.inode_bitmap_start,
        inode_bitmap_blocks: layout.inode_bitmap_blocks,
        block_bitmap_start: layout.block_bitmap_start,
        block_bitmap_blocks: layout.block_bitmap_blocks,
        inode_table_start: layout.inode_table_start,
        inode_table_blocks: layout.inode_table_blocks,
        journal_start: layout.journal_start,
        journal_blocks: layout.journal_blocks,
        journal_frames: layout.journal_frames,
        nonce_area_start: layout.nonce_area_start,
        nonce_area_blocks: layout.nonce_area_blocks,
        tag_area_start: layout.tag_area_start,
        tag_area_blocks: layout.tag_area_blocks,
        data_start: layout.data_start,
        total_blocks: layout.total_blocks,
        free_blocks,
        free_inodes,
        root_inode: ROOT_INODE,
        epoch: 0,
        state: 0,
        // head / tail 是"下一条待写帧的 seq"。建卷时 `last_seq = 1`，
        // 所以第一笔事务从 2 开始：两者必须对齐，否则崩溃恢复会从 0 开始读到空槽。
        journal_head: 2,
        journal_tail: 2,
        last_seq: 1,
        write_ops,
        created_at,
        last_mounted_at: 0,
        mount_count: 0,
        volume_label: label.to_string(),
    };
    Ok(body.encode())
}

/// 根 inode（§6）：目录、1 个 extent、逻辑块 0 → data 序号 0。
pub(crate) fn encode_root_inode() -> [u8; 256] {
    let mut i = [0u8; 256];
    i[0..2].copy_from_slice(&0o40755u16.to_le_bytes()); // mode
    i[2..4].copy_from_slice(&2u16.to_le_bytes()); // nlink：. 与父目录的 ..
    i[12..20].copy_from_slice(&BLOCK_SIZE.to_le_bytes()); // size
    i[20..28].copy_from_slice(&(BLOCK_SIZE / 512).to_le_bytes()); // blocks，512 B 单位
    i[60..64].copy_from_slice(&0u32.to_le_bytes()); // flags
    i[64..68].copy_from_slice(&1u32.to_le_bytes()); // generation
    // inline_extent[0] = { logic 0, phys 0, len 1 }
    i[68..72].copy_from_slice(&0u32.to_le_bytes());
    i[72..76].copy_from_slice(&0u32.to_le_bytes());
    i[76..80].copy_from_slice(&1u32.to_le_bytes());
    i
}

/// 文件 inode（§6）：一个 inline extent 覆盖整段连续块。
pub(crate) fn encode_file_inode(f: &TestFile, phys: u64, blocks: u64) -> [u8; 256] {
    let mut i = [0u8; 256];
    i[0..2].copy_from_slice(&f.mode.to_le_bytes());
    i[2..4].copy_from_slice(&1u16.to_le_bytes()); // nlink
    i[12..20].copy_from_slice(&(f.data.len() as u64).to_le_bytes());
    i[20..28].copy_from_slice(&(blocks * (BLOCK_SIZE / 512)).to_le_bytes());
    i[64..68].copy_from_slice(&1u32.to_le_bytes()); // generation
    i[68..72].copy_from_slice(&0u32.to_le_bytes()); // logic
    i[72..76].copy_from_slice(&u32::try_from(phys).unwrap_or(0).to_le_bytes());
    i[76..80].copy_from_slice(&u32::try_from(blocks).unwrap_or(0).to_le_bytes());
    i
}

/// 一个目录块（§7.1）：24 B 头 + 若干条目，按 key 升序。
pub(crate) fn encode_dir(
    k_name: &Key,
    parent: u64,
    entries: &[(String, u64)],
) -> Result<Page, MkfsError> {
    let mut aad = [0u8; 12];
    aad[..8].copy_from_slice(&parent.to_le_bytes());
    // dir_generation = 0（与 inode 的 generation 分开：前者给目录项 AAD，后者防 ABA）

    let mut rows = Vec::new();
    for (name, ino) in entries {
        if name.len() > 255 {
            return Err(MkfsError::LabelTooLong);
        }
        let key = dir_key(k_name, &aad, name.as_bytes())?;
        let ct = seal_name(k_name, &aad, name.as_bytes())?;
        let ct_len = name.len().max(16) + 16;
        debug_assert_eq!(ct.len(), ct_len);
        let padded = ct_len.div_ceil(16) * 16;
        let mut e = Vec::with_capacity(28 + padded);
        e.extend_from_slice(&key);
        e.extend_from_slice(&ino.to_le_bytes());
        e.push(u8::try_from(name.len()).map_err(|_| MkfsError::LabelTooLong)?);
        e.extend_from_slice(&[0u8; 3]);
        e.extend_from_slice(&ct);
        e.resize(28 + padded, 0);
        rows.push((key, e));
    }
    rows.sort_by_key(|r| r.0);

    let mut block = [0u8; BLOCK_SIZE as usize];
    block[0] = 0; // level = 叶
    block[4..8].copy_from_slice(&(rows.len() as u32).to_le_bytes());
    block[12..20].copy_from_slice(&parent.to_le_bytes());
    let mut cursor = 24usize;
    for (_, e) in &rows {
        if cursor + e.len() > BLOCK_SIZE as usize {
            return Err(MkfsError::LabelTooLong); // 单块目录装不下，本工具不做多块目录
        }
        block[cursor..cursor + e.len()].copy_from_slice(e);
        cursor += e.len();
    }
    block[8..12].copy_from_slice(&(cursor as u32).to_le_bytes()); // used
    Ok(block)
}

/// 一条目录项的字节数：16 键 + 8 inode + 1 长度 + 3 保留 + 密文补齐到 16 的倍数。
pub(crate) fn entry_len(name_len: usize) -> usize {
    28 + (name_len.max(16) + 16).div_ceil(16) * 16
}

pub(crate) fn dir_aad(parent: u64, generation: u32) -> [u8; 12] {
    let mut aad = [0u8; 12];
    aad[..8].copy_from_slice(&parent.to_le_bytes());
    aad[8..].copy_from_slice(&generation.to_le_bytes());
    aad
}

/// 一个目录项（16 B 键 + 定长行），按 key 排序时才比得动。
pub(crate) fn dir_row(
    k_name: &Key,
    parent: u64,
    generation: u32,
    name: &str,
    ino: u64,
) -> Result<([u8; 16], Vec<u8>), MkfsError> {
    let aad = dir_aad(parent, generation);
    let key = dir_key(k_name, &aad, name.as_bytes())?;
    let ct = seal_name(k_name, &aad, name.as_bytes())?;
    let mut row = Vec::with_capacity(entry_len(name.len()));
    row.extend_from_slice(&key);
    row.extend_from_slice(&ino.to_le_bytes());
    row.push(u8::try_from(name.len()).map_err(|_| MkfsError::LabelTooLong)?);
    row.extend_from_slice(&[0u8; 3]);
    row.extend_from_slice(&ct);
    row.resize(entry_len(name.len()), 0);
    Ok((key, row))
}

/// 按 key 升序装块；每块都带自己的 24 B 头。返回每块的明文。
pub(crate) fn pack_dir(
    parent: u64,
    generation: u32,
    mut rows: Vec<([u8; 16], Vec<u8>)>,
) -> Result<DirPages, MkfsError> {
    rows.sort_by_key(|r| r.0);
    let mut blocks = Vec::new();
    let mut cur = [0u8; BLOCK_SIZE as usize];
    let mut cursor = 24usize;
    let mut count = 0u32;
    for (_, row) in rows {
        if cursor + row.len() > BLOCK_SIZE as usize && count > 0 {
            finish_dir_block(&mut cur, count, cursor as u32, parent, generation);
            blocks.push(cur);
            cur = [0u8; BLOCK_SIZE as usize];
            cursor = 24;
            count = 0;
        }
        if 24 + row.len() > BLOCK_SIZE as usize {
            return Err(MkfsError::LabelTooLong); // 单条就装不进一块
        }
        cur[cursor..cursor + row.len()].copy_from_slice(&row);
        cursor += row.len();
        count += 1;
    }
    finish_dir_block(&mut cur, count, cursor as u32, parent, generation);
    blocks.push(cur);
    Ok(blocks)
}

pub(crate) fn finish_dir_block(
    block: &mut Page,
    count: u32,
    used: u32,
    parent: u64,
    generation: u32,
) {
    block[0] = 0; // level = 叶
    block[4..8].copy_from_slice(&count.to_le_bytes());
    block[8..12].copy_from_slice(&used.to_le_bytes());
    block[12..20].copy_from_slice(&parent.to_le_bytes());
    block[20..24].copy_from_slice(&generation.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_inode(
    mode: u16,
    nlink: u16,
    size: u64,
    blocks: u64,
    extents: &[(u64, u64)],
    extent_root: u64,
) -> [u8; 256] {
    let mut i = [0u8; 256];
    i[0..2].copy_from_slice(&mode.to_le_bytes());
    i[2..4].copy_from_slice(&nlink.to_le_bytes());
    i[12..20].copy_from_slice(&size.to_le_bytes());
    i[20..28].copy_from_slice(&(blocks * (BLOCK_SIZE / 512)).to_le_bytes());
    i[64..68].copy_from_slice(&1u32.to_le_bytes()); // generation
    for (n, (phys, len)) in extents.iter().take(4).enumerate() {
        let at = 68 + n * 12;
        i[at + 4..at + 8].copy_from_slice(&u32::try_from(*phys).unwrap_or(0).to_le_bytes());
        i[at + 8..at + 12].copy_from_slice(&u32::try_from(*len).unwrap_or(0).to_le_bytes());
    }
    i[116..124].copy_from_slice(&extent_root.to_le_bytes());
    i
}

/// 一层 extent 叶节点：一条 `(logic 0, phys, len)` 覆盖整段连续块。
pub(crate) fn encode_extent_leaf(phys: u64, len: u64) -> Page {
    let mut b = [0u8; BLOCK_SIZE as usize];
    b[0] = 0;
    b[2..4].copy_from_slice(&1u16.to_le_bytes());
    b[16..20].copy_from_slice(&0u32.to_le_bytes());
    b[20..24].copy_from_slice(&u32::try_from(phys).unwrap_or(0).to_le_bytes());
    b[24..28].copy_from_slice(&u32::try_from(len).unwrap_or(0).to_le_bytes());
    b
}
