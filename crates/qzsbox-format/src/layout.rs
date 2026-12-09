// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 胶囊长度算术（QZSBOX-SPEC §2 / §6）
//!
//! 一条原则：**长度全部算出来，不靠扫描**。截断与尾随垃圾在这一层就被抓成
//! `LengthMismatch`（码 3），而不是等某一块解不开。
//!
//! 所有偏移以"文件起点"为原点，单位字节。

use core::fmt;

use crate::{CHUNK_SIZE, META_MAX, PREFIX_LEN, TAG_LEN};

/// 长度算术的失败原因。真出现就说明调用方给了不可能的长度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    /// `meta_len` 超过 1024（格式上限，SPEC §1）
    MetaTooLong,
    /// 相加溢出 u64：`plaintext_len` 接近 2⁶⁴ 时无法表达
    Overflow,
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetaTooLong => write!(f, "meta 长度超过 1024"),
            Self::Overflow => write!(f, "长度超出可表达范围"),
        }
    }
}

impl std::error::Error for LayoutError {}

/// 一个胶囊的全部区段位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapsuleLayout {
    /// 原始字节数。
    pub plaintext_len: u64,
    /// Meta 密文长度；0 = 没有 meta。
    pub meta_len: u16,
    /// 块数：`max(1, ceil(plaintext_len / 65536))`，空文件也算 1 块。
    pub n_chunks: u64,
    /// Meta 起点（= 176）。
    pub meta_off: u64,
    /// Body 起点（= 176 + meta_len）。
    pub body_off: u64,
    /// Body 总长，**含每块的 16 B tag**。
    pub body_len: u64,
    /// 整个胶囊的长度。
    pub total_len: u64,
}

impl CapsuleLayout {
    /// 由头部两个长度字段推出全部区段。
    pub fn new(plaintext_len: u64, meta_len: u16) -> Result<Self, LayoutError> {
        if meta_len > META_MAX {
            return Err(LayoutError::MetaTooLong);
        }
        let chunk = u64::from(CHUNK_SIZE);
        // 空文件也要有一条 0 长度记录：认证不能因为"没内容"而缺席
        let n_chunks = plaintext_len.div_ceil(chunk).max(1);

        let meta_off = PREFIX_LEN as u64;
        let body_off = meta_off
            .checked_add(u64::from(meta_len))
            .ok_or(LayoutError::Overflow)?;
        let body_len = plaintext_len
            .checked_add(
                n_chunks
                    .checked_mul(TAG_LEN as u64)
                    .ok_or(LayoutError::Overflow)?,
            )
            .ok_or(LayoutError::Overflow)?;
        let total_len = body_off
            .checked_add(body_len)
            .ok_or(LayoutError::Overflow)?;

        Ok(Self {
            plaintext_len,
            meta_len,
            n_chunks,
            meta_off,
            body_off,
            body_len,
            total_len,
        })
    }

    /// 第 `i` 块的明文长度；`i >= n_chunks` 返回 `None`。
    ///
    /// 末块长度 = `plaintext_len mod 65536`，整除时取 65536，空文件取 0。
    #[must_use]
    pub fn chunk_len(&self, i: u64) -> Option<u64> {
        if i >= self.n_chunks {
            return None;
        }
        if i + 1 < self.n_chunks {
            return Some(u64::from(CHUNK_SIZE));
        }
        let chunk = u64::from(CHUNK_SIZE);
        let rem = self.plaintext_len % chunk;
        Some(if self.plaintext_len == 0 {
            0
        } else if rem == 0 {
            chunk
        } else {
            rem
        })
    }

    /// 第 `i` 条记录的落盘长度（密文 + tag）；越界返回 `None`。
    #[must_use]
    pub fn record_len(&self, i: u64) -> Option<u64> {
        self.chunk_len(i).map(|l| l + TAG_LEN as u64)
    }

    /// 第 `i` 条记录的起始偏移；越界返回 `None`。
    #[must_use]
    pub fn record_off(&self, i: u64) -> Option<u64> {
        if i >= self.n_chunks {
            return None;
        }
        // 前 i 块都是满块（末块才可能短），因此偏移是线性的
        Some(self.body_off + i * (u64::from(CHUNK_SIZE) + TAG_LEN as u64))
    }

    /// 用实际文件长度核对：不等即 `LengthMismatch`（码 3）。
    ///
    /// 这是"截断 / 尾部追加 / 换头"的统一拦截点：格式再合法，长度对不上就没得谈。
    pub fn check_actual_len(&self, actual: u64) -> Result<(), crate::QbError> {
        if actual == self.total_len {
            Ok(())
        } else {
            Err(crate::QbError::LengthMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 空文件 + 无 meta 的最小胶囊：64 + 112 + 16 = 192。
    #[test]
    fn empty_capsule_is_192_bytes() {
        let l = CapsuleLayout::new(0, 0).unwrap();
        assert_eq!(l.n_chunks, 1);
        assert_eq!(l.chunk_len(0), Some(0));
        assert_eq!(l.record_len(0), Some(16));
        assert_eq!(l.body_off, 176);
        assert_eq!(l.total_len, 192);
    }

    #[test]
    fn one_byte_capsule() {
        let l = CapsuleLayout::new(1, 0).unwrap();
        assert_eq!(l.n_chunks, 1);
        assert_eq!(l.total_len, 176 + 1 + 16);
    }

    /// 恰好整块不该多出一个 0 长度块。
    #[test]
    fn exact_chunk_boundary() {
        let chunk = u64::from(CHUNK_SIZE);
        let l = CapsuleLayout::new(chunk, 0).unwrap();
        assert_eq!(l.n_chunks, 1);
        assert_eq!(l.chunk_len(0), Some(chunk));
        assert_eq!(l.total_len, 176 + chunk + 16);

        let l = CapsuleLayout::new(chunk + 1, 0).unwrap();
        assert_eq!(l.n_chunks, 2);
        assert_eq!(l.chunk_len(0), Some(chunk));
        assert_eq!(l.chunk_len(1), Some(1));
        assert_eq!(l.total_len, 176 + chunk + 1 + 32);
    }

    /// 4 GiB：验证 64 位长度与 65536 块 tag 的加法。
    #[test]
    fn four_gib_snapshot() {
        let l = CapsuleLayout::new(4 << 30, 0).unwrap();
        assert_eq!(l.n_chunks, 65_536);
        assert_eq!(l.body_len, (4 << 30) + 65_536 * 16);
        assert_eq!(l.total_len, 176 + (4 << 30) + 1_048_576);
    }

    #[test]
    fn records_are_contiguous() {
        let l = CapsuleLayout::new(200_000, 128).unwrap();
        assert_eq!(l.meta_off, 176);
        assert_eq!(l.body_off, 176 + 128);
        assert_eq!(l.body_off + l.body_len, l.total_len);
        let mut off = l.body_off;
        for i in 0..l.n_chunks {
            assert_eq!(l.record_off(i), Some(off), "record {i}");
            off += l.record_len(i).unwrap();
        }
        assert_eq!(off, l.total_len);
    }

    #[test]
    fn rejects_oversized_meta() {
        assert_eq!(
            CapsuleLayout::new(0, META_MAX + 1).unwrap_err(),
            LayoutError::MetaTooLong
        );
    }

    #[test]
    fn rejects_unrepresentable_length() {
        assert_eq!(
            CapsuleLayout::new(u64::MAX, 0).unwrap_err(),
            LayoutError::Overflow
        );
    }

    #[test]
    fn length_mismatch_is_code_3() {
        let l = CapsuleLayout::new(0, 0).unwrap();
        l.check_actual_len(192).unwrap();
        assert_eq!(
            l.check_actual_len(193).unwrap_err(),
            crate::QbError::LengthMismatch
        );
        assert_eq!(crate::QbError::LengthMismatch.exit_code(), 3);
    }

    #[test]
    fn chunk_len_out_of_range_is_none() {
        let l = CapsuleLayout::new(10, 0).unwrap();
        assert_eq!(l.chunk_len(1), None);
        assert_eq!(l.record_off(1), None);
        assert_eq!(l.record_len(1), None);
    }
}
