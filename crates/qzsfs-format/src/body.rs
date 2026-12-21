// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 超级块加密体（SPEC §3.2）：2968 B 的定长结构，`mini-mkfs` 写、`qzsfs-core` 读。
//!
//! 同一份编码/解码只留一处：建卷端和挂载端各写一遍字段偏移，是"能编过、
//! 跑起来才发现两边差 8 字节"的经典来源。

use std::fmt;

use crate::SB_BODY_LEN;

/// 体明文长度（去尾部 16 B tag）。
pub const BODY_PLAIN_LEN: usize = SB_BODY_LEN - 16;

pub const VOLUME_LABEL_LEN: usize = 64;

/// 各字段偏移，与 §3.2 的表逐行对应。
pub mod off {
    pub const INODE_COUNT: usize = 0;
    pub const INODE_BITMAP_START: usize = 8;
    pub const INODE_BITMAP_BLOCKS: usize = 16;
    pub const BLOCK_BITMAP_START: usize = 24;
    pub const BLOCK_BITMAP_BLOCKS: usize = 32;
    pub const INODE_TABLE_START: usize = 40;
    pub const INODE_TABLE_BLOCKS: usize = 48;
    pub const JOURNAL_START: usize = 56;
    pub const JOURNAL_BLOCKS: usize = 64;
    pub const JOURNAL_FRAMES: usize = 72;
    pub const NONCE_AREA_START: usize = 80;
    pub const NONCE_AREA_BLOCKS: usize = 88;
    pub const TAG_AREA_START: usize = 96;
    pub const TAG_AREA_BLOCKS: usize = 104;
    pub const DATA_START: usize = 112;
    pub const TOTAL_BLOCKS: usize = 120;
    pub const FREE_BLOCKS: usize = 128;
    pub const FREE_INODES: usize = 136;
    pub const ROOT_INODE: usize = 144;
    pub const RESERVED_152: usize = 152;
    pub const STATE: usize = 156;
    pub const JOURNAL_HEAD: usize = 160;
    pub const JOURNAL_TAIL: usize = 168;
    pub const LAST_SEQ: usize = 176;
    pub const WRITE_OPS: usize = 184;
    pub const CREATED_AT: usize = 192;
    pub const RESERVED_200: usize = 200;
    pub const RESERVED_208: usize = 208;
    pub const VOLUME_LABEL: usize = 216;
    pub const RESERVED: usize = 280;
}

pub const STATE_DIRTY: u32 = 1 << 0;
pub const STATE_NEEDS_RECOVERY: u32 = 1 << 1;
pub const STATE_KNOWN_MASK: u32 = STATE_DIRTY | STATE_NEEDS_RECOVERY;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyError {
    /// 保留区非 0。
    NonZeroReserved,
    /// `state` 出现未定义的位。
    UndefinedStateBit,
    /// 卷标不是合法 UTF-8 或含 NUL 之后的内容。
    BadLabel,
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonZeroReserved => write!(f, "superblock body reserved area is non-zero"),
            Self::UndefinedStateBit => write!(f, "superblock body state has undefined bits"),
            Self::BadLabel => write!(f, "superblock body volume label is invalid"),
        }
    }
}

impl std::error::Error for BodyError {}

/// §3.2 的全部字段。字段名与 SPEC 表一致，不做"更顺口"的改名。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuperblockBody {
    pub inode_count: u64,
    pub inode_bitmap_start: u64,
    pub inode_bitmap_blocks: u64,
    pub block_bitmap_start: u64,
    pub block_bitmap_blocks: u64,
    pub inode_table_start: u64,
    pub inode_table_blocks: u64,
    pub journal_start: u64,
    pub journal_blocks: u64,
    pub journal_frames: u64,
    pub nonce_area_start: u64,
    pub nonce_area_blocks: u64,
    pub tag_area_start: u64,
    pub tag_area_blocks: u64,
    pub data_start: u64,
    /// 数据区块数（= 标称容量 / 4096）。
    pub total_blocks: u64,
    pub free_blocks: u64,
    pub free_inodes: u64,
    pub root_inode: u64,
    /// `dirty` / `needs_recovery`。
    pub state: u32,
    /// journal 头（帧序号）。
    pub journal_head: u64,
    /// journal 尾（帧序号）。
    pub journal_tail: u64,
    /// 最近一次事务序号。
    pub last_seq: u64,
    /// 累计加密次数。
    pub write_ops: u64,
    /// 建卷时间（100 ns since 1601）。
    pub created_at: u64,
    /// 卷标（UTF-8，≤ 64 B，不足补 0）。
    pub volume_label: String,
}

fn put(b: &mut [u8; BODY_PLAIN_LEN], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn get(b: &[u8; BODY_PLAIN_LEN], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}

fn get32(b: &[u8; BODY_PLAIN_LEN], at: usize) -> u32 {
    let mut v = [0u8; 4];
    v.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(v)
}

impl SuperblockBody {
    /// 编码。保留区一律写 0，调用方没有改它的口子。
    #[must_use]
    pub fn encode(&self) -> [u8; BODY_PLAIN_LEN] {
        let mut b = [0u8; BODY_PLAIN_LEN];
        put(&mut b, off::INODE_COUNT, self.inode_count);
        put(&mut b, off::INODE_BITMAP_START, self.inode_bitmap_start);
        put(&mut b, off::INODE_BITMAP_BLOCKS, self.inode_bitmap_blocks);
        put(&mut b, off::BLOCK_BITMAP_START, self.block_bitmap_start);
        put(&mut b, off::BLOCK_BITMAP_BLOCKS, self.block_bitmap_blocks);
        put(&mut b, off::INODE_TABLE_START, self.inode_table_start);
        put(&mut b, off::INODE_TABLE_BLOCKS, self.inode_table_blocks);
        put(&mut b, off::JOURNAL_START, self.journal_start);
        put(&mut b, off::JOURNAL_BLOCKS, self.journal_blocks);
        put(&mut b, off::JOURNAL_FRAMES, self.journal_frames);
        put(&mut b, off::NONCE_AREA_START, self.nonce_area_start);
        put(&mut b, off::NONCE_AREA_BLOCKS, self.nonce_area_blocks);
        put(&mut b, off::TAG_AREA_START, self.tag_area_start);
        put(&mut b, off::TAG_AREA_BLOCKS, self.tag_area_blocks);
        put(&mut b, off::DATA_START, self.data_start);
        put(&mut b, off::TOTAL_BLOCKS, self.total_blocks);
        put(&mut b, off::FREE_BLOCKS, self.free_blocks);
        put(&mut b, off::FREE_INODES, self.free_inodes);
        put(&mut b, off::ROOT_INODE, self.root_inode);
        b[off::STATE..off::STATE + 4].copy_from_slice(&self.state.to_le_bytes());
        put(&mut b, off::JOURNAL_HEAD, self.journal_head);
        put(&mut b, off::JOURNAL_TAIL, self.journal_tail);
        put(&mut b, off::LAST_SEQ, self.last_seq);
        put(&mut b, off::WRITE_OPS, self.write_ops);
        put(&mut b, off::CREATED_AT, self.created_at);
        let label = self.volume_label.as_bytes();
        b[off::VOLUME_LABEL..off::VOLUME_LABEL + label.len().min(VOLUME_LABEL_LEN)]
            .copy_from_slice(&label[..label.len().min(VOLUME_LABEL_LEN)]);
        b
    }

    /// 解码。保留区、`state` 未定义位、卷标编码，任一不合即拒绝（未知即拒绝）。
    pub fn parse(b: &[u8; BODY_PLAIN_LEN]) -> Result<Self, BodyError> {
        if b[off::RESERVED_152..off::RESERVED_152 + 4]
            .iter()
            .any(|x| *x != 0)
            || b[off::RESERVED_200..off::RESERVED_200 + 8]
                .iter()
                .any(|x| *x != 0)
            || b[off::RESERVED_208..off::RESERVED_208 + 8]
                .iter()
                .any(|x| *x != 0)
            || b[off::RESERVED..].iter().any(|x| *x != 0)
        {
            return Err(BodyError::NonZeroReserved);
        }
        let state = get32(b, off::STATE);
        if state & !STATE_KNOWN_MASK != 0 {
            return Err(BodyError::UndefinedStateBit);
        }
        let raw = &b[off::VOLUME_LABEL..off::VOLUME_LABEL + VOLUME_LABEL_LEN];
        let end = raw.iter().position(|x| *x == 0).unwrap_or(raw.len());
        let volume_label = std::str::from_utf8(&raw[..end])
            .map_err(|_| BodyError::BadLabel)?
            .to_string();
        Ok(Self {
            inode_count: get(b, off::INODE_COUNT),
            inode_bitmap_start: get(b, off::INODE_BITMAP_START),
            inode_bitmap_blocks: get(b, off::INODE_BITMAP_BLOCKS),
            block_bitmap_start: get(b, off::BLOCK_BITMAP_START),
            block_bitmap_blocks: get(b, off::BLOCK_BITMAP_BLOCKS),
            inode_table_start: get(b, off::INODE_TABLE_START),
            inode_table_blocks: get(b, off::INODE_TABLE_BLOCKS),
            journal_start: get(b, off::JOURNAL_START),
            journal_blocks: get(b, off::JOURNAL_BLOCKS),
            journal_frames: get(b, off::JOURNAL_FRAMES),
            nonce_area_start: get(b, off::NONCE_AREA_START),
            nonce_area_blocks: get(b, off::NONCE_AREA_BLOCKS),
            tag_area_start: get(b, off::TAG_AREA_START),
            tag_area_blocks: get(b, off::TAG_AREA_BLOCKS),
            data_start: get(b, off::DATA_START),
            total_blocks: get(b, off::TOTAL_BLOCKS),
            free_blocks: get(b, off::FREE_BLOCKS),
            free_inodes: get(b, off::FREE_INODES),
            root_inode: get(b, off::ROOT_INODE),
            state,
            journal_head: get(b, off::JOURNAL_HEAD),
            journal_tail: get(b, off::JOURNAL_TAIL),
            last_seq: get(b, off::LAST_SEQ),
            write_ops: get(b, off::WRITE_OPS),
            created_at: get(b, off::CREATED_AT),
            volume_label,
        })
    }
}

const _: () = assert!(off::VOLUME_LABEL + VOLUME_LABEL_LEN <= BODY_PLAIN_LEN);

#[cfg(test)]
mod tests {
    use super::*;

    fn zero_body() -> SuperblockBody {
        SuperblockBody {
            inode_count: 0,
            inode_bitmap_start: 0,
            inode_bitmap_blocks: 0,
            block_bitmap_start: 0,
            block_bitmap_blocks: 0,
            inode_table_start: 0,
            inode_table_blocks: 0,
            journal_start: 0,
            journal_blocks: 0,
            journal_frames: 0,
            nonce_area_start: 0,
            nonce_area_blocks: 0,
            tag_area_start: 0,
            tag_area_blocks: 0,
            data_start: 0,
            total_blocks: 0,
            free_blocks: 0,
            free_inodes: 0,
            root_inode: 0,
            state: 0,
            journal_head: 0,
            journal_tail: 0,
            last_seq: 0,
            write_ops: 0,
            created_at: 0,
            volume_label: String::new(),
        }
    }

    #[test]
    fn reserved_gaps_must_decode_as_zero() {
        let raw = zero_body().encode();
        assert_eq!(SuperblockBody::parse(&raw), Ok(zero_body()));
        for at in [
            off::RESERVED_152,
            off::RESERVED_200,
            off::RESERVED_208,
            off::RESERVED,
        ] {
            let mut bad = raw;
            bad[at] = 1;
            assert_eq!(SuperblockBody::parse(&bad), Err(BodyError::NonZeroReserved));
        }
    }
}
