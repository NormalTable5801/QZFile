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
//!    并且每个常量在上面都有出处注释：改一个字节就是改格式版本；
//! 3. **密钥只存在于 [`Key`] 类型里**，出作用域即擦除（zeroize），`Debug` 不打印内容。
//!
//! 这一层不认识文件、不知道胶囊长什么样：它只接收"字节 + 密钥 + nonce + aad"，
//! 返回"字节"。流式状态机在 crate 的其余模块。
//!
//! 失败原因直接用 [`crate::BoxError`]，不再单独定义一个密码层枚举：四种失败在出口上
//! 只分成两类（认证类 → 退出码 3、参数类 → 5），多一层枚举，调用方还得再匹配一遍。
//! 而"密钥不对"与"数据被改"对外必须是同一句话，这是 SPEC §9 的硬要求。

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

/// 对称密钥长度（QZSBOX-SPEC §8：文件密钥 32 B）。
pub const KEY_LEN: usize = 32;
/// XChaCha20-Poly1305 的 nonce 长度（192 bit）。
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag 长度。
pub const TAG_LEN: usize = 16;
