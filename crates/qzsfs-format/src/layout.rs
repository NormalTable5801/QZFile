// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 全局布局与容量算术（SPEC §2 / §9）
//!
//! D2 的结论落在本模块：`--size` 定义的是**标称容量**（= `total_blocks × 4096`），
//! 镜像的逻辑长度是标称容量加上固定开销。两者不是一回事，`info` 必须分开报。
//!
//! 所有字段单位都是**块**（4096 B），只有 `total_blocks`/`inode_count` 这类计数
//! 是"个"。这个约定写在这里一次，别处不再重复。

use core::fmt;

use crate::{BLOCK_SIZE, NONCES_PER_PAGE, TAGS_PER_PAGE};

/// 建卷下限：64 MiB。再小就装不下 journal 与 inode 表，不是"能用但慢"。
pub const MIN_SIZE_BYTES: u64 = 64 << 20;

/// 建卷上限：16 TiB。等于 2³² 块，正好是单密钥的累计加密次数硬上限。
pub const MAX_SIZE_BYTES: u64 = 16 << 40;

/// 每 2^INODE_DENSITY_SHIFT 个数据块一个 inode（默认 4 块 = 16 KiB）。
pub const INODE_DENSITY_SHIFT: u32 = 2;

/// 元数据块的明文长度：4096 − nonce(12) − tag(16)。
///
/// 元数据（位图、inode 表、backup layout）走"块内封装"，不走分离区：
/// 它们是整块读写、按块号线性访问，没有随机写单个 4 KiB 的必要，
/// 而整块 4096 落地天然不跨页。数据区才需要分离区（D1 选 b）。
pub const META_PAYLOAD: u64 = 4068;

/// 一个元数据块能表示的位图位数。
pub const BITS_PER_META_BLOCK: u64 = META_PAYLOAD * 8;

/// 一个 inode 表块容纳的 inode 数：15 × 256 = 3840 ≤ 4068，余 228 字节为 0。
///
/// 取 15 而不是"按字节流拼接"，是为了让 inode 绝不跨块：跨块会让一次 lookup
/// 变成两次解密，而 inode 表是全卷最热的随机读。
pub const INODES_PER_META_BLOCK: u64 = 15;

/// journal 帧长度：4096 帧恰好 4224 块 = 16.5 MiB，无零头（D5）。
pub const JOURNAL_FRAME_LEN: u64 = 4224;

/// journal 帧数下限。
pub const JOURNAL_MIN_FRAMES: u64 = 256;

/// journal 帧数上限。
pub const JOURNAL_MAX_FRAMES: u64 = 4096;

/// journal 帧数 = clamp(total_blocks / 64, 256, 4096)。
pub const JOURNAL_FRAMES_DIVISOR: u64 = 64;

const fn div_ceil(n: u64, d: u64) -> u64 {
    // n/d 向上取整，不做溢出加法
    n / d + if n.is_multiple_of(d) { 0 } else { 1 }
}

/// 建卷参数的非法原因。每一种都有独立文案，不合并。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    /// 小于 64 MiB
    TooSmall,
    /// 大于 16 TiB，或超过 2³² 块
    TooLarge,
    /// 非 4096 对齐
    NotAligned,
    /// 布局算术溢出（只可能出现在荒谬的输入上，仍要显式处理）
    Overflow,
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooSmall => write!(f, "容量小于 64 MiB"),
            Self::TooLarge => write!(f, "容量大于 16 TiB（2^32 块）"),
            Self::NotAligned => write!(f, "容量必须按 4096 字节对齐"),
            Self::Overflow => write!(f, "布局算术溢出"),
        }
    }
}

impl std::error::Error for LayoutError {}

/// 一份镜像的完整布局。创建时算出并写进超级块，之后只读。
///
/// 所有位置都是**块号**；换算字节偏移一律 `block * BLOCK_SIZE`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// 数据区可分配块数 = 标称容量 / 4096。全卷唯一的分母。
    pub total_blocks: u64,
    /// inode 总数，创建时按密度定死，不支持在线扩容。
    pub inode_count: u64,

    /// 超级块 A 所在块（恒为 0）
    pub sb_a: u64,
    /// 超级块 B 所在块（恒为 1）。与 A 不同页，这是 D1 的目的之一。
    pub sb_b: u64,
    /// 跨机租约块（恒为 2）
    pub lease_block: u64,

    pub journal_start: u64,
    pub journal_frames: u64,
    pub journal_blocks: u64,

    pub inode_bitmap_start: u64,
    pub inode_bitmap_blocks: u64,
    pub block_bitmap_start: u64,
    pub block_bitmap_blocks: u64,
    pub inode_table_start: u64,
    pub inode_table_blocks: u64,

    /// 数据块的 nonce 区（341 个 nonce / 页）
    pub nonce_area_start: u64,
    pub nonce_area_blocks: u64,
    /// 数据块的 tag 区（256 个 tag / 页）
    pub tag_area_start: u64,
    pub tag_area_blocks: u64,

    pub data_start: u64,
    /// 布局参数冗余副本（末尾 1 块，AEAD(k_meta)）
    pub backup_layout_block: u64,
    /// 镜像总块数（= 逻辑长度 / 4096）
    pub image_blocks: u64,
}

impl Layout {
    /// 由标称容量（字节）推导布局。
    pub fn from_size_bytes(size: u64) -> Result<Self, LayoutError> {
        if !size.is_multiple_of(BLOCK_SIZE) {
            return Err(LayoutError::NotAligned);
        }
        if size < MIN_SIZE_BYTES {
            return Err(LayoutError::TooSmall);
        }
        if size > MAX_SIZE_BYTES {
            return Err(LayoutError::TooLarge);
        }
        Self::from_total_blocks(size / BLOCK_SIZE)
    }

    /// 由数据区块数推导布局。建卷与挂载校验都从这里走，保证只有一条算术路径。
    pub fn from_total_blocks(total_blocks: u64) -> Result<Self, LayoutError> {
        if total_blocks * BLOCK_SIZE > MAX_SIZE_BYTES || total_blocks > (1u64 << 32) {
            return Err(LayoutError::TooLarge);
        }
        if total_blocks * BLOCK_SIZE < MIN_SIZE_BYTES {
            return Err(LayoutError::TooSmall);
        }

        let inode_count = total_blocks >> INODE_DENSITY_SHIFT;

        let inode_bitmap_blocks = div_ceil(inode_count, BITS_PER_META_BLOCK);
        let block_bitmap_blocks = div_ceil(total_blocks, BITS_PER_META_BLOCK);
        let inode_table_blocks = div_ceil(inode_count, INODES_PER_META_BLOCK);

        let journal_frames =
            (total_blocks / JOURNAL_FRAMES_DIVISOR).clamp(JOURNAL_MIN_FRAMES, JOURNAL_MAX_FRAMES);
        let journal_blocks = journal_frames
            .checked_mul(JOURNAL_FRAME_LEN)
            .map(|bytes| div_ceil(bytes, BLOCK_SIZE))
            .ok_or(LayoutError::Overflow)?;

        let nonce_area_blocks = div_ceil(total_blocks, NONCES_PER_PAGE);
        let tag_area_blocks = div_ceil(total_blocks, TAGS_PER_PAGE);

        let sb_a = 0;
        let sb_b = 1;
        let lease_block = 2;

        let journal_start = 3;
        let inode_bitmap_start = journal_start + journal_blocks;
        let block_bitmap_start = inode_bitmap_start + inode_bitmap_blocks;
        let inode_table_start = block_bitmap_start + block_bitmap_blocks;
        let nonce_area_start = inode_table_start + inode_table_blocks;
        let tag_area_start = nonce_area_start + nonce_area_blocks;
        let data_start = tag_area_start + tag_area_blocks;
        let backup_layout_block = data_start
            .checked_add(total_blocks)
            .ok_or(LayoutError::Overflow)?;
        let image_blocks = backup_layout_block + 1;

        Ok(Self {
            total_blocks,
            inode_count,
            sb_a,
            sb_b,
            lease_block,
            journal_start,
            journal_frames,
            journal_blocks,
            inode_bitmap_start,
            inode_bitmap_blocks,
            block_bitmap_start,
            block_bitmap_blocks,
            inode_table_start,
            inode_table_blocks,
            nonce_area_start,
            nonce_area_blocks,
            tag_area_start,
            tag_area_blocks,
            data_start,
            backup_layout_block,
            image_blocks,
        })
    }

    /// 标称容量（字节）：`statfs` 的分母，也是用户输入的那个数。
    pub fn nominal_bytes(&self) -> u64 {
        self.total_blocks * BLOCK_SIZE
    }

    /// 镜像逻辑长度（字节）。稀疏文件按此 `ftruncate` / `SetEndOfFile`。
    pub fn image_bytes(&self) -> u64 {
        self.image_blocks * BLOCK_SIZE
    }

    /// 固定开销（字节）：镜像长度 − 标称容量。inode 表通常是大头。
    pub fn overhead_bytes(&self) -> u64 {
        self.image_bytes() - self.nominal_bytes()
    }

    /// 检查各区域首尾相接、无重叠、无空洞。任何一处算错都会在这里被抓到。
    pub fn check_contiguous(&self) -> Result<(), LayoutError> {
        let mut cursor = 0u64;
        for (start, blocks) in [
            (self.sb_a, 1),
            (self.sb_b, 1),
            (self.lease_block, 1),
            (self.journal_start, self.journal_blocks),
            (self.inode_bitmap_start, self.inode_bitmap_blocks),
            (self.block_bitmap_start, self.block_bitmap_blocks),
            (self.inode_table_start, self.inode_table_blocks),
            (self.nonce_area_start, self.nonce_area_blocks),
            (self.tag_area_start, self.tag_area_blocks),
            (self.data_start, self.total_blocks),
            (self.backup_layout_block, 1),
        ] {
            if start != cursor {
                return Err(LayoutError::Overflow);
            }
            cursor = start.checked_add(blocks).ok_or(LayoutError::Overflow)?;
        }
        if cursor != self.image_blocks {
            return Err(LayoutError::Overflow);
        }
        Ok(())
    }

    /// 数据块序号 → 它在 nonce 区的（页块号，页内索引）。
    pub fn nonce_slot(&self, block: u64) -> (u64, u64) {
        (
            self.nonce_area_start + block / NONCES_PER_PAGE,
            block % NONCES_PER_PAGE,
        )
    }

    /// 数据块序号 → 它在 tag 区的（页块号，页内索引）。
    pub fn tag_slot(&self, block: u64) -> (u64, u64) {
        (
            self.tag_area_start + block / TAGS_PER_PAGE,
            block % TAGS_PER_PAGE,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 8 GiB 是默认值，它的每一个数都写进 SPEC 的示例表，改动必须同步文档。
    #[test]
    fn eight_gib_snapshot() {
        let l = Layout::from_size_bytes(8 << 30).unwrap();
        assert_eq!(l.total_blocks, 2_097_152);
        assert_eq!(l.inode_count, 524_288);
        assert_eq!(l.inode_bitmap_blocks, 17);
        assert_eq!(l.block_bitmap_blocks, 65);
        assert_eq!(l.inode_table_blocks, 34_953);
        assert_eq!(l.journal_frames, 4_096);
        assert_eq!(l.journal_blocks, 4_224);
        assert_eq!(l.nonce_area_blocks, 6_151);
        assert_eq!(l.tag_area_blocks, 8_192);
        assert_eq!(l.inode_bitmap_start, 4_227);
        assert_eq!(l.block_bitmap_start, 4_244);
        assert_eq!(l.inode_table_start, 4_309);
        assert_eq!(l.nonce_area_start, 39_262);
        assert_eq!(l.tag_area_start, 45_413);
        assert_eq!(l.data_start, 53_605);
        assert_eq!(l.backup_layout_block, 2_150_757);
        assert_eq!(l.image_blocks, 2_150_758);
        assert_eq!(l.image_bytes(), 8_809_504_768);
        assert_eq!(l.overhead_bytes(), 219_570_176);
        l.check_contiguous().unwrap();
    }

    #[test]
    fn minimum_size_snapshot() {
        let l = Layout::from_size_bytes(64 << 20).unwrap();
        assert_eq!(l.total_blocks, 16_384);
        assert_eq!(l.inode_count, 4_096);
        assert_eq!(l.journal_frames, 256);
        assert_eq!(l.journal_blocks, 264);
        assert_eq!(l.nonce_area_blocks, 49);
        assert_eq!(l.tag_area_blocks, 64);
        assert_eq!(l.data_start, 656);
        assert_eq!(l.image_blocks, 17_041);
        l.check_contiguous().unwrap();
    }

    #[test]
    fn max_size_is_exactly_two_pow_32_blocks() {
        // 16 TiB = 2^32 块 = 单密钥累计加密次数的硬上限：允许，但写满即到边界
        let l = Layout::from_size_bytes(16 << 40).unwrap();
        assert_eq!(l.total_blocks, 1u64 << 32);
        l.check_contiguous().unwrap();
        assert_eq!(
            Layout::from_size_bytes((16 << 40) + BLOCK_SIZE),
            Err(LayoutError::TooLarge)
        );
    }

    #[test]
    fn rejects_bad_sizes() {
        assert_eq!(
            Layout::from_size_bytes((64 << 20) - BLOCK_SIZE),
            Err(LayoutError::TooSmall)
        );
        assert_eq!(
            Layout::from_size_bytes((8 << 30) + 1),
            Err(LayoutError::NotAligned)
        );
    }

    /// 扫一遍区间内的所有容量：布局必须永远首尾相接，没有空洞也没有重叠。
    #[test]
    fn every_size_stays_contiguous() {
        for gib in 1..=17u64 {
            let size = gib << 30;
            let l = Layout::from_size_bytes(size).unwrap();
            l.check_contiguous().unwrap();
            assert_eq!(l.image_blocks * BLOCK_SIZE, l.image_bytes());
            assert!(l.image_bytes() > l.nominal_bytes());
        }
    }

    #[test]
    fn nonce_and_tag_slots_are_in_range() {
        let l = Layout::from_size_bytes(8 << 30).unwrap();
        let (np, ni) = l.nonce_slot(0);
        assert_eq!((np, ni), (l.nonce_area_start, 0));
        let (np, ni) = l.nonce_slot(l.total_blocks - 1);
        assert!(np < l.nonce_area_start + l.nonce_area_blocks);
        assert!(ni < NONCES_PER_PAGE);
        let (tp, ti) = l.tag_slot(l.total_blocks - 1);
        assert!(tp < l.tag_area_start + l.tag_area_blocks);
        assert!(ti < TAGS_PER_PAGE);
    }
}
