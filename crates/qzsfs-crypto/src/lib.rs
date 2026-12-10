// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! QZSFS v1 加密层：Argon2id → HKDF → 密钥槽 / AES-256-GCM 块层 / AES-SIV 文件名。
//!
//! 依据 docs/SPEC.md §4（密钥槽）、§5（块层）、§7.1（目录项）与
//! docs/DEPENDENCIES.md §3（白名单）。三条纪律：
//!
//! 1. 原语全部来自审计过的 crate，本 crate 只做"按 SPEC 拼参数"；
//! 2. 所有派生串写死（`"qzsfs:v1:*"`），改一个字节就是改格式版本；
//! 3. 口令错与槽被改对外只有 [`QsError::Unlock`]（退出码 5）：§4.2 明确要求同一句话。

use std::fmt;

mod block;
mod kdf;
mod name;
mod slot;
mod superblock;

pub use block::{
    AAD_LEN, BLOCK_SIZE, BlockAad, BlockClass, ImageKeys, META_PLAIN_LEN, TAG_LEN, open_data,
    open_meta, seal_data, seal_meta,
};
pub use kdf::{KEY_LEN, NONCE_LEN, SALT_LEN, argon2id, hkdf32};
pub use name::{SIV_TAG_LEN, dir_key, fold_ascii, open_name, seal_name};
pub use slot::{SLOT_LEN, SlotParams, WRAPPED_DEK_LEN, open_slot, seal_slot, slot_params};
pub use superblock::{SB_BODY_PLAIN_LEN, open_superblock, seal_superblock};

/// 32 B 密钥。出作用域擦除。
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Key([u8; 32]);

impl Key {
    /// 从字节构造。
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// 借出字节。
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for Key {
    /// 常数时间比较：密钥不该在比较上泄露前缀命中长度。
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl Eq for Key {}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

/// 常数时间比较（长度不等先短路）。给帧层、槽层共用：比较的是 MAC/tag，不能按字节早退。
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 加密层的失败原因。**故意不细分"口令错"与"槽被改"**。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QsError {
    /// 解锁失败：口令错、槽被篡改、KDF 参数被改：对外一句话，码 5。
    Unlock,
    /// 块 / 目录项的 tag 不对，码 3。
    Auth,
    /// 结构不合法（type/kdf 未知、保留位非 0、长度不对），码 6。
    Format,
    /// KDF 参数被底层拒绝，码 6。
    Params,
}

impl QsError {
    /// 家族退出码（docs/ERRORS.md §1）。
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Unlock => 5,
            Self::Auth => 3,
            Self::Format | Self::Params => 6,
        }
    }
}

impl fmt::Display for QsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unlock => write!(
                f,
                "unlock failed: wrong passphrase, or the key slot was modified"
            ),
            Self::Auth => write!(
                f,
                "authentication failed: a block or directory entry is damaged"
            ),
            Self::Format => write!(f, "structure is invalid"),
            Self::Params => write!(f, "KDF parameters are invalid"),
        }
    }
}

impl std::error::Error for QsError {}
