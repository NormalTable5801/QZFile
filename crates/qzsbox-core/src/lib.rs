// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! QZSBOX 核心：把"读一个文件、写一个胶囊"变成单向流式状态机。
//!
//! 见 docs/QZSBOX-SPEC.md（字节布局与解析顺序）与 docs/ERRORS.md（退出码）。
//!
//! 分工：本 crate 负责顺序、长度与"读完再落盘"的流程；`qzsbox-crypto` 负责原语；
//! `qzsbox-cli` 只做参数解析与文件落盘策略。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod capsule;
mod error;
mod keyring;
mod meta;
mod pubkey;

pub use capsule::{
    CapsuleInfo, Identity, OpenSummary, Recipient, SealSecrets, chunk_count, chunk_len,
    identity_tag, inspect, open, open_with_progress, seal, seal_with_progress, total_len,
};
pub use error::BoxError;
pub use keyring::{
    AEAD_XCHACHA20, KDF_ARGON2ID, KEY_HEADER_LEN, KEY_MAGIC, KEY_VERSION, KeyFile, MIN_BLOB_LEN,
    NAME_MAX, Params,
};
pub use meta::{KEYS, Meta};
pub use pubkey::{
    HRP_ENC, HRP_SIGN, decode_enc, decode_sign, encode_enc, encode_sign, fingerprint,
};
