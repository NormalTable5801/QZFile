// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! QZSBOX v1 密码层：X25519 + HKDF-SHA256 + XChaCha20-Poly1305。
//!
//! 见 docs/QZSBOX-SPEC.md §8（密钥派生与 AEAD 参数）与 docs/DEPENDENCIES.md §3（crate 白名单）。
//!
//! 这一层只做"薄封装"，三条纪律：
//!
//! 1. **不自己实现任何密码原语**，每个原语都来自白名单里审计过的 crate；
//! 2. **所有派生串写死在常量里**（info 串、salt 构造、AAD 布局），与 SPEC §8 一一对应，
//!    并且每个常量在上面都有出处注释——改一个字节就是改格式版本；
//! 3. **密钥只存在于 [`Key`] 类型里**，出作用域即擦除（zeroize），`Debug` 不打印内容。
//!
//! 本 crate 不认识文件、不知道胶囊长什么样：它只接收"字节 + 密钥 + nonce + aad"，
//! 返回"字节"。流式状态机在 `qzsbox-core`。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod aead;
mod kdf;
mod keys;

pub use aead::{AAD_LEN, chunk_aad, chunk_nonce, open, seal};
pub use kdf::{
    INFO_CHUNK, INFO_META, INFO_WRAP, Key, argon2id_key, derive_chunk_key, derive_meta_key,
    derive_wrap_key, hkdf_sha256, random_key, x25519_shared,
};
pub use keys::{ed25519_public_from_seed, x25519_public_from_secret};
pub use rand_chacha::rand_core::{CryptoRngCore, RngCore};

/// 对称密钥长度（QZSBOX §13：文件密钥 32 B）。
pub const KEY_LEN: usize = 32;
/// XChaCha20-Poly1305 的 nonce 长度（192 bit）。
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag 长度。
pub const TAG_LEN: usize = 16;

/// 密码层的失败原因。
///
/// 只有三种，而且**故意不做细分**：
/// - "密钥不对"与"数据被改"在 `AuthFailed` 里合并，避免成为判定 oracle（SPEC §10）。
/// - 上层（`qzsbox-core`）统一映射到退出码 3。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// 对端公钥落在小阶点上，X25519 输出全零。RFC 7748 §6.1 要求此时中止。
    WeakPublicKey,
    /// AEAD 认证失败：密钥不对或数据被篡改，两者不区分。
    AuthFailed,
    /// 待加密消息超出 AEAD 的长度上限（v1 单块 64 KiB，正常路径不可达）。
    LengthOverflow,
    /// KDF 参数被底层库拒绝（m/t/p 越界）。
    Params,
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WeakPublicKey => write!(f, "对端公钥无效（小阶点）"),
            Self::AuthFailed => write!(f, "认证失败：密钥不对或数据被篡改"),
            Self::LengthOverflow => write!(f, "消息超出 AEAD 长度上限"),
            Self::Params => write!(f, "KDF 参数不合法"),
        }
    }
}

impl core::error::Error for CryptoError {}
