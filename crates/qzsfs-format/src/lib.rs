// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 磁盘结构定义、序列化、带边界检查的访问器、偏移自检、版本升级
//!
//! 见 docs/QZSFS-DESIGN.md 与 docs/QZSBOX-DESIGN.md 的 §9（工程结构），
//! 字节级定义见 docs/SPEC.md。
//!
//! 本 crate 是"格式的唯一事实来源"：常量、偏移、布局算术、明文头校验都在这里，
//! core / crypto / journal 只引用它，不自己复制数字。任何一处偏移改动都必须
//! 在这里同时改常量与下面的 `const` 断言，编不过就是硬错误。
//!
//! 不做的事：不持有密钥、不做 AEAD、不读磁盘。
//!
//! 依赖纪律：`[dependencies]` **刻意保持为空**（CONTRIBUTING.md 第 5 条）。
//! 格式层是建卷端与挂载端共用的唯一实现，零依赖才能被单独审计、单独 fuzz，
//! 解析行为也不会随任何第三方 crate 的版本漂移。因此这里的错误类型手写
//! `Display` 与 `impl std::error::Error`：**不引入 thiserror 不是为了省事，
//! 是为了保住"这一层没有第三方代码"这个性质**。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::fmt;

pub mod body;
pub mod header;
pub mod layout;
pub mod pass_frame;

pub use body::{BODY_PLAIN_LEN, BodyError, SuperblockBody};
pub use header::{HeaderDraft, PlainHeader, SbError};
pub use layout::{Layout, LayoutError};

/// 逻辑块长度。整卷唯一，不存在第二块长（Strict Profile）。
pub const BLOCK_SIZE: u64 = 4096;

/// 物理扇区长度，用于对齐检查与 NVMe LBA 换算。
pub const SECTOR_SIZE: u64 = 512;

/// 载体 magic，恰好 8 字节，无 NUL 填充。
pub const MAGIC: [u8; 8] = *b"QZSFSBIN";

/// 当前格式版本。未知版本一律拒绝，不猜测。
pub const FORMAT_VER: u32 = 1;

/// AEAD nonce 长度（AES-256-GCM 固定 96 bit）。
pub const NONCE_LEN: usize = 12;

/// AEAD tag 长度。
pub const TAG_LEN: usize = 16;

/// 一个 nonce 页容纳的块数：341 × 12 = 4092 ≤ 4096，余 4 字节恒为 0。
pub const NONCES_PER_PAGE: u64 = 341;

/// 一个 tag 页容纳的块数：256 × 16 = 4096，正好占满一页。
pub const TAGS_PER_PAGE: u64 = 256;

/// 密钥槽个数。多槽是多凭证，不是多用户。
pub const KEY_SLOTS: usize = 8;

/// 单个密钥槽长度。
pub const SLOT_LEN: usize = 128;

/// 明文头（含密钥槽、不含 tag）长度，同时是超级块加密体的 AAD 长度。
pub const SB_HEADER_LEN: usize = 1096;

/// 超级块加密体长度（含尾部 16 B tag）。
pub const SB_BODY_LEN: usize = 2984;

// 下面几条是布局的"硬边界"：编译期自检，任何一处手抖都在这里编不过。
const _: () = assert!(SB_HEADER_LEN + TAG_LEN + SB_BODY_LEN == BLOCK_SIZE as usize);
const _: () = assert!(72 + KEY_SLOTS * SLOT_LEN == SB_HEADER_LEN);
const _: () = assert!(NONCES_PER_PAGE * NONCE_LEN as u64 <= BLOCK_SIZE);
const _: () = assert!(TAGS_PER_PAGE * TAG_LEN as u64 == BLOCK_SIZE);

// ────────────────────────────────────────────────────────────────
// 容量字符串解析：`8G` / `512M` / `1T` / 纯数字（字节）
// ────────────────────────────────────────────────────────────────

/// 容量字符串解析失败的原因。**每一种都对应一句不同的提示**，不合并成"参数错"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeError {
    /// 空串。
    Empty,
    /// 数字部分不是十进制整数。
    NotNumber,
    /// 乘完溢出 `u64`。
    Overflow,
}

impl fmt::Display for SizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "容量是空的"),
            Self::NotNumber => write!(f, "不是十进制数字（例：8G / 512M / 65536K）"),
            Self::Overflow => write!(f, "数值太大，乘完超出 u64"),
        }
    }
}

impl std::error::Error for SizeError {}

/// 解析 `8G` / `512M` / `64K` / `1T` / 纯数字（字节）。
///
/// 1024 进制（K/M/G/T），大小写都收；**不做四舍五入，不猜单位**。
/// 上界与对齐由 [`Layout::from_size_bytes`] 判——这里只管"字符串变数字"，
/// 免得 CLI 与 GUI 各写一份解析器、哪天漂移。
pub fn parse_size(s: &str) -> Result<u64, SizeError> {
    let t = s.trim();
    let last = t.chars().last().ok_or(SizeError::Empty)?;
    let (digits, mult) = match last.to_ascii_uppercase() {
        'K' => (&t[..t.len() - 1], 1u64 << 10),
        'M' => (&t[..t.len() - 1], 1u64 << 20),
        'G' => (&t[..t.len() - 1], 1u64 << 30),
        'T' => (&t[..t.len() - 1], 1u64 << 40),
        _ => (t, 1),
    };
    let n: u64 = digits.parse().map_err(|_| SizeError::NotNumber)?;
    n.checked_mul(mult).ok_or(SizeError::Overflow)
}
