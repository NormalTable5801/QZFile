// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 超级块明文头（SPEC §3）
//!
//! 只处理 0..1096 这段明文：magic、版本、容量、uuid、seq、nonce、密钥槽。
//! 加密体（1112..4096）与 tag（1096..1112）属于 `qzsfs-crypto`，
//! 因为解它需要 DEK，而 DEK 来自密钥槽，所以顺序永远是：
//! 读明文头 → 解锁 → 取 DEK → 试解 A/B → 选 `sb_seq` 较大者。
//!
//! D3 的结论在这里：`total_blocks` 放明文头，`qzsfs info` 不带口令也能报容量。

use std::fmt;

use crate::{BLOCK_SIZE, FORMAT_VER, KEY_SLOTS, MAGIC, SB_HEADER_LEN, SLOT_LEN};

/// 明文头各字段的偏移。改这里必须同步 `PLAIN_LEN` 的 const 断言与 SPEC §3。
pub mod off {
    pub const MAGIC: usize = 0;
    pub const FORMAT_VER: usize = 8;
    pub const BLOCK_SIZE: usize = 12;
    pub const IMAGE_UUID: usize = 16;
    pub const FEATURE_FLAGS: usize = 32;
    pub const TOTAL_BLOCKS: usize = 40;
    pub const HEADER_LEN: usize = 48;
    pub const RESERVED: usize = 50;
    pub const SB_SEQ: usize = 52;
    pub const SB_NONCE: usize = 60;
    pub const KEY_SLOTS: usize = 72;
}

const _: () = assert!(off::SB_NONCE + 12 == off::KEY_SLOTS);
const _: () = assert!(off::KEY_SLOTS + 8 * SLOT_LEN == SB_HEADER_LEN);

/// feature_flags 中唯一定义的位：文件名按 ASCII 折叠（该位恒为 1）。
pub const FEATURE_CASEFOLD_ASCII: u64 = 1 << 0;

/// 已定义的 feature 位全集。出现集合外的位即拒绝挂载。
pub const FEATURE_KNOWN_MASK: u64 = FEATURE_CASEFOLD_ASCII;

/// 明文头校验失败的原因。每一项都有独立文案，不合并、不"宽容读"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbError {
    /// 缓冲区不足一个块
    Truncated,
    /// magic 不匹配（可能根本不是 QZSFS 镜像）
    BadMagic,
    /// 未知格式版本
    UnsupportedVersion,
    /// block_size 不是 4096
    BadBlockSize,
    /// header_len 不是 1096
    BadHeaderLen,
    /// 保留字段非 0
    NonZeroReserved,
    /// 出现未定义的 feature 位，或 casefold 位被清零
    UndefinedFeature,
    /// total_blocks 与布局不一致（由挂载流程填充）
    CapacityMismatch,
}

impl fmt::Display for SbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "buffer is smaller than one block"),
            Self::BadMagic => write!(f, "magic mismatch: not a QZSFS image"),
            Self::UnsupportedVersion => write!(f, "unknown format version"),
            Self::BadBlockSize => write!(f, "block size is not 4096"),
            Self::BadHeaderLen => write!(f, "plain-header length field is not 1096"),
            Self::NonZeroReserved => write!(f, "reserved field is non-zero"),
            Self::UndefinedFeature => write!(f, "undefined feature bits are set"),
            Self::CapacityMismatch => write!(f, "capacity and layout disagree"),
        }
    }
}

impl std::error::Error for SbError {}

/// 超级块明文头的只读视图。
///
/// 所有访问器都带边界检查；构造时一次性要求整块 4096 字节，
/// 之后各字段读取只做偏移，不做二次分配。
#[derive(Debug, Clone, Copy)]
pub struct PlainHeader<'a> {
    buf: &'a [u8],
}

impl<'a> PlainHeader<'a> {
    /// 要求在整块上构造：构造后就能保证 0..4096 全部可读。
    pub fn parse(buf: &'a [u8]) -> Result<Self, SbError> {
        if buf.len() < BLOCK_SIZE as usize {
            return Err(SbError::Truncated);
        }
        Ok(Self { buf })
    }

    fn u16_at(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.buf[at], self.buf[at + 1]])
    }

    fn u32_at(&self, at: usize) -> u32 {
        u32::from_le_bytes([
            self.buf[at],
            self.buf[at + 1],
            self.buf[at + 2],
            self.buf[at + 3],
        ])
    }

    fn u64_at(&self, at: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.buf[at..at + 8]);
        u64::from_le_bytes(b)
    }

    /// magic 原样 8 字节，便于 `doctor` 区分 `.bin` 的两种载体。
    pub fn magic(&self) -> [u8; 8] {
        let mut m = [0u8; 8];
        m.copy_from_slice(&self.buf[off::MAGIC..off::MAGIC + 8]);
        m
    }

    pub fn format_ver(&self) -> u32 {
        self.u32_at(off::FORMAT_VER)
    }

    pub fn block_size(&self) -> u32 {
        self.u32_at(off::BLOCK_SIZE)
    }

    pub fn image_uuid(&self) -> [u8; 16] {
        let mut u = [0u8; 16];
        u.copy_from_slice(&self.buf[off::IMAGE_UUID..off::IMAGE_UUID + 16]);
        u
    }

    pub fn feature_flags(&self) -> u64 {
        self.u64_at(off::FEATURE_FLAGS)
    }

    /// 标称容量对应的数据区块数。`total_blocks × 4096` 才是用户看到的"8 GiB"。
    pub fn total_blocks(&self) -> u64 {
        self.u64_at(off::TOTAL_BLOCKS)
    }

    pub fn header_len(&self) -> u16 {
        self.u16_at(off::HEADER_LEN)
    }

    /// 超级块序号：A/B 两份中取它更大且校验通过的那份。
    pub fn sb_seq(&self) -> u64 {
        self.u64_at(off::SB_SEQ)
    }

    /// 加密体的 nonce（12 B），随明文头一起被 AAD 绑定。
    pub fn sb_nonce(&self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n.copy_from_slice(&self.buf[off::SB_NONCE..off::SB_NONCE + 12]);
        n
    }

    /// 第 i 个密钥槽的原始 128 字节。解析与校验归 `qzsfs-crypto`。
    pub fn slot(&self, i: usize) -> Option<&'a [u8]> {
        if i >= KEY_SLOTS {
            return None;
        }
        let at = off::KEY_SLOTS + i * SLOT_LEN;
        Some(&self.buf[at..at + SLOT_LEN])
    }

    /// 加密体 AAD：明文头整段 0..1096。
    ///
    /// 把 total_blocks、uuid、seq、nonce 全部绑进认证，改任何一个字节都会
    /// 让加密体解不开：这是"容量不可被悄悄改小"的唯一保证。
    pub fn aad(&self) -> &'a [u8] {
        &self.buf[..SB_HEADER_LEN]
    }

    /// 结构自检。只判"这个头是不是本格式、本版本、本块长"，不判内容对错。
    pub fn validate(&self) -> Result<(), SbError> {
        if self.magic() != MAGIC {
            return Err(SbError::BadMagic);
        }
        if self.format_ver() != FORMAT_VER {
            return Err(SbError::UnsupportedVersion);
        }
        if u64::from(self.block_size()) != BLOCK_SIZE {
            return Err(SbError::BadBlockSize);
        }
        if usize::from(self.header_len()) != SB_HEADER_LEN {
            return Err(SbError::BadHeaderLen);
        }
        if self.u16_at(off::RESERVED) != 0 {
            return Err(SbError::NonZeroReserved);
        }
        let flags = self.feature_flags();
        if flags & FEATURE_CASEFOLD_ASCII == 0 || flags & !FEATURE_KNOWN_MASK != 0 {
            return Err(SbError::UndefinedFeature);
        }
        Ok(())
    }
}

/// 明文头的确定性写入端（SPEC §3）。
///
/// 只写 `0..1096` 这段 AAD；`sb_tag`（1096..1112）与加密体（1112..4096）保持全 0，
/// 由 `qzsfs-crypto` 在拿到 DEK 后就位，所以这个函数**不需要任何密码学**，
/// 也不产生随机数：同样的输入必须在任何平台上产出逐字节相同的块。
///
/// 它存在的唯一理由：让"空卷明文头"成为可比对的 golden。整卷 golden 要等
/// `mini-mkfs`（阶段 4），因为那里才有确定性的密钥派生。
#[derive(Debug, Clone, Copy)]
pub struct HeaderDraft {
    /// 建卷时确定的镜像 uuid（同时是 HKDF salt 与回滚记录文件名）。
    pub image_uuid: [u8; 16],
    /// 标称容量对应的数据区块数。
    pub total_blocks: u64,
    /// 超级块序号，A/B 选择依据。
    pub sb_seq: u64,
    /// 加密体 nonce，12 B。
    pub sb_nonce: [u8; 12],
}

impl HeaderDraft {
    /// 空卷草稿：`sb_seq` 与 `sb_nonce` 全 0，只用于 golden 与建卷前的占位。
    /// 真正建卷时这两个字段必须换成实际值，调用方负责。
    #[must_use]
    pub const fn blank(image_uuid: [u8; 16], total_blocks: u64) -> Self {
        Self {
            image_uuid,
            total_blocks,
            sb_seq: 0,
            sb_nonce: [0u8; 12],
        }
    }

    /// 写出一整块（4096 B）。除明文头外全 0，所以输出与调用顺序无关。
    #[must_use]
    pub fn encode(&self) -> [u8; BLOCK_SIZE as usize] {
        let mut out = [0u8; BLOCK_SIZE as usize];
        out[off::MAGIC..off::MAGIC + 8].copy_from_slice(&MAGIC);
        out[off::FORMAT_VER..off::FORMAT_VER + 4].copy_from_slice(&FORMAT_VER.to_le_bytes());
        out[off::BLOCK_SIZE..off::BLOCK_SIZE + 4]
            .copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        out[off::IMAGE_UUID..off::IMAGE_UUID + 16].copy_from_slice(&self.image_uuid);
        out[off::FEATURE_FLAGS..off::FEATURE_FLAGS + 8]
            .copy_from_slice(&FEATURE_CASEFOLD_ASCII.to_le_bytes());
        out[off::TOTAL_BLOCKS..off::TOTAL_BLOCKS + 8]
            .copy_from_slice(&self.total_blocks.to_le_bytes());
        out[off::HEADER_LEN..off::HEADER_LEN + 2]
            .copy_from_slice(&(SB_HEADER_LEN as u16).to_le_bytes());
        out[off::SB_SEQ..off::SB_SEQ + 8].copy_from_slice(&self.sb_seq.to_le_bytes());
        out[off::SB_NONCE..off::SB_NONCE + 12].copy_from_slice(&self.sb_nonce);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Layout, SB_BODY_LEN, SB_HEADER_LEN};

    fn blank_block() -> Vec<u8> {
        vec![0u8; BLOCK_SIZE as usize]
    }

    fn good_header() -> Vec<u8> {
        let mut b = blank_block();
        b[off::MAGIC..off::MAGIC + 8].copy_from_slice(&MAGIC);
        b[off::FORMAT_VER..off::FORMAT_VER + 4].copy_from_slice(&FORMAT_VER.to_le_bytes());
        b[off::BLOCK_SIZE..off::BLOCK_SIZE + 4].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        b[off::FEATURE_FLAGS..off::FEATURE_FLAGS + 8]
            .copy_from_slice(&FEATURE_CASEFOLD_ASCII.to_le_bytes());
        b[off::TOTAL_BLOCKS..off::TOTAL_BLOCKS + 8].copy_from_slice(&2_097_152u64.to_le_bytes());
        b[off::HEADER_LEN..off::HEADER_LEN + 2]
            .copy_from_slice(&(SB_HEADER_LEN as u16).to_le_bytes());
        b
    }

    #[test]
    fn parses_a_good_header() {
        let b = good_header();
        let h = PlainHeader::parse(&b).unwrap();
        h.validate().unwrap();
        assert_eq!(h.total_blocks(), 2_097_152);
        assert_eq!(h.sb_seq(), 0);
        assert_eq!(h.slot(0).unwrap().len(), SLOT_LEN);
        assert!(h.slot(KEY_SLOTS).is_none());
        assert_eq!(h.aad().len(), SB_HEADER_LEN);
    }

    /// 头 + tag + 体必须正好填满一块，否则某处偏移算错了。
    #[test]
    fn superblock_regions_fill_one_block() {
        assert_eq!(
            SB_HEADER_LEN + crate::TAG_LEN + SB_BODY_LEN,
            BLOCK_SIZE as usize
        );
    }

    #[test]
    fn rejects_short_buffer() {
        let b = vec![0u8; 100];
        assert_eq!(PlainHeader::parse(&b).unwrap_err(), SbError::Truncated);
    }

    #[test]
    fn rejects_each_kind_of_tamper() {
        let cases: [(usize, u8, SbError); 4] = [
            (off::MAGIC, b'X', SbError::BadMagic),
            (off::FORMAT_VER, 9, SbError::UnsupportedVersion),
            (off::HEADER_LEN, 8, SbError::BadHeaderLen),
            (off::FEATURE_FLAGS, 0, SbError::UndefinedFeature),
        ];
        for (at, val, want) in cases {
            let mut b = good_header();
            b[at] = val;
            let h = PlainHeader::parse(&b).unwrap();
            assert_eq!(h.validate(), Err(want), "offset {at}");
        }
    }

    #[test]
    fn rejects_undefined_feature_bit() {
        let mut b = good_header();
        b[off::FEATURE_FLAGS..off::FEATURE_FLAGS + 8]
            .copy_from_slice(&(FEATURE_CASEFOLD_ASCII | (1 << 40)).to_le_bytes());
        assert_eq!(
            PlainHeader::parse(&b).unwrap().validate(),
            Err(SbError::UndefinedFeature)
        );
    }

    #[test]
    fn rejects_nonzero_reserved() {
        let mut b = good_header();
        b[off::RESERVED] = 1;
        assert_eq!(
            PlainHeader::parse(&b).unwrap().validate(),
            Err(SbError::NonZeroReserved)
        );
    }

    /// 明文头的 total_blocks 必须与布局算术吻合，否则挂载前就能发现篡改。
    #[test]
    fn capacity_agrees_with_layout() {
        let b = good_header();
        let h = PlainHeader::parse(&b).unwrap();
        let l = Layout::from_total_blocks(h.total_blocks()).unwrap();
        assert_eq!(l.total_blocks, h.total_blocks());
    }

    fn draft() -> HeaderDraft {
        let mut image_uuid = [0u8; 16];
        for (i, b) in image_uuid.iter_mut().enumerate() {
            *b = i as u8;
        }
        HeaderDraft {
            image_uuid,
            total_blocks: 2_097_152,
            sb_seq: 7,
            sb_nonce: [0xAA; 12],
        }
    }

    /// 写入端与读取端必须互逆：否则 golden 通过而挂载失败，是最难查的一类。
    #[test]
    fn encode_roundtrips_through_parse() {
        let d = draft();
        let block = d.encode();
        let h = PlainHeader::parse(&block).unwrap();
        h.validate().unwrap();
        assert_eq!(h.image_uuid(), d.image_uuid);
        assert_eq!(h.total_blocks(), d.total_blocks);
        assert_eq!(h.sb_seq(), d.sb_seq);
        assert_eq!(h.sb_nonce(), d.sb_nonce);
        assert_eq!(h.aad().len(), SB_HEADER_LEN);
    }

    /// tag 与加密体留给 crypto：写入端多写一个字节都算越界。
    #[test]
    fn encode_leaves_tag_and_body_zero() {
        let block = draft().encode();
        assert!(block[SB_HEADER_LEN..].iter().all(|&b| b == 0));
    }

    /// 同样输入必须逐字节相同（跨平台比对的前提，不是可选优化）。
    #[test]
    fn encode_is_deterministic() {
        assert_eq!(draft().encode(), draft().encode());
    }
}
