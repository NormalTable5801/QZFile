// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 胶囊字节布局、带边界检查的访问器、偏移自检、golden 向量
//!
//! 见 docs/QZSBOX-SPEC.md（字节级）与 docs/QZSBOX-DESIGN.md §4–§6。
//!
//! 本 crate 是胶囊格式的唯一事实来源：常量、偏移、长度算术、明文前缀校验
//! 都在这里；`qzsbox-core` / `qzsbox-crypto` 只引用它，不自己复制数字。
//!
//! 不做的事：不持有密钥、不做 AEAD、不读磁盘。
//!
//! 依赖纪律：`[dependencies]` **刻意保持为空**（CONTRIBUTING.md 第 5 条）。
//! 格式层是封口端与解封端共用的唯一实现，零依赖才能被单独审计、单独 fuzz，
//! 解析行为也不会随任何第三方 crate 的版本漂移。因此这里的错误类型手写
//! `Display` 与 `impl std::error::Error`：**不引入 thiserror 不是为了省事，
//! 是为了保住"这一层没有第三方代码"这个性质**。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod header;
pub mod layout;

pub use header::{CapsuleType, Header, HeaderDraft, QbError, SlotDraft};
pub use layout::{CapsuleLayout, LayoutError};

/// 载体 magic，恰好 8 B，无 NUL。
pub const MAGIC: [u8; 8] = *b"QZSBOX01";

/// 格式版本。未知版本一律拒绝。
pub const FORMAT_VER: u8 = 1;

/// 匿名信封：v1 唯一产出。
pub const CAPSULE_TYPE_PLAIN: u8 = 1;

/// 签名信封：v1 读端拒绝（码 6），写端不产生。
pub const CAPSULE_TYPE_SIGNED: u8 = 2;

/// AEAD 套件编号：1 = XChaCha20-Poly1305。
pub const AEAD_ID_XCHACHA20_POLY1305: u8 = 1;

/// KDF 套件编号：1 = HKDF-SHA256。
pub const KDF_ID_HKDF_SHA256: u8 = 1;

/// 分块长度，固定 65536；任何其他值拒绝（没有"块长可调"这种模式）。
pub const CHUNK_SIZE: u32 = 65_536;

/// Header 长度。
pub const HEADER_LEN: usize = 64;

/// 单槽长度。
pub const SLOT_LEN: usize = 112;

/// v1 的槽数：固定 1，不是多收件人开关。
pub const SLOT_COUNT_V1: u16 = 1;

/// Meta 上限。
pub const META_MAX: u16 = 1024;

/// AEAD tag 长度。
pub const TAG_LEN: usize = 16;

/// XChaCha20 nonce 长度。
pub const NONCE_LEN: usize = 24;

/// file_key 长度。
pub const FILE_KEY_LEN: usize = 32;

/// Header + Slot：解任何东西之前必须先读到的明文前缀。
pub const PREFIX_LEN: usize = HEADER_LEN + SLOT_LEN;

// 布局硬边界：任一处手抖都在这里编不过。
const _: () = assert!(HEADER_LEN == 64);
const _: () = assert!(SLOT_LEN == 8 + 32 + 24 + 48);
const _: () = assert!(PREFIX_LEN == 176);
const _: () = assert!(CHUNK_SIZE == 65_536);
