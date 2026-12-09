// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 超级块体（SPEC §3）：明文头 1096 B 作 AAD，体 2968 B 走 AES-256-GCM。
//!
//! # 关于"两个 tag"
//!
//! §3.1 的表同时写了两处 16 B：`1096..1112` 的 `sb_tag`，和 `1112..4096` 的
//! "密文 2968 + 尾部 tag 16"。两行都成立的前提只有一个：**同一个 tag 写两遍**。
//! 本实现据此落盘，并把两处的一致性当成结构校验的一部分（不等即 `Format`，退出码 6）。
//! 这样任何一方单独撕裂都会在挂载阶段被拒，而不是被"挑一个信"。
//! 该口径若日后改成"只留一处"，改这一个文件即可，调用方不用动。

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use qzsfs_format::{PlainHeader, SB_BODY_LEN, SB_HEADER_LEN, TAG_LEN};

use crate::ct_eq;
use crate::kdf::NONCE_LEN;
use crate::{Key, QsError};

/// 体明文长度（§3.2 全字段合计 2968 B）。
pub const SB_BODY_PLAIN_LEN: usize = SB_BODY_LEN - TAG_LEN;

const OFF_TAG: usize = SB_HEADER_LEN;
const OFF_BODY: usize = SB_HEADER_LEN + TAG_LEN;
const OFF_TAIL_TAG: usize = OFF_BODY + SB_BODY_PLAIN_LEN;

const _: () = assert!(OFF_TAIL_TAG + TAG_LEN == 4096);

/// 把明文头 + 体封成完整一块。`header` 必须已经填好 `sb_nonce` 与密钥槽。
pub fn seal_superblock(
    k_meta: &Key,
    block: &[u8; 4096],
    body_plain: &[u8; SB_BODY_PLAIN_LEN],
) -> Result<[u8; 4096], QsError> {
    // `PlainHeader::parse` 按设计要求整块（0..4096 可读），所以入参就是整块。
    let parsed = PlainHeader::parse(block).map_err(|_| QsError::Format)?;
    parsed.validate().map_err(|_| QsError::Format)?;
    let nonce: [u8; NONCE_LEN] = parsed.sb_nonce();

    let header: &[u8; SB_HEADER_LEN] = block[..SB_HEADER_LEN]
        .try_into()
        .map_err(|_| QsError::Format)?;

    let cipher = Aes256Gcm::new_from_slice(k_meta.as_bytes()).map_err(|_| QsError::Format)?;
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: body_plain,
                aad: header,
            },
        )
        .map_err(|_| QsError::Format)?;
    debug_assert_eq!(sealed.len(), SB_BODY_PLAIN_LEN + TAG_LEN);

    let mut block = *block;
    block[OFF_TAG..OFF_TAG + TAG_LEN].copy_from_slice(&sealed[SB_BODY_PLAIN_LEN..]);
    block[OFF_BODY..OFF_BODY + SB_BODY_PLAIN_LEN].copy_from_slice(&sealed[..SB_BODY_PLAIN_LEN]);
    block[OFF_TAIL_TAG..].copy_from_slice(&sealed[SB_BODY_PLAIN_LEN..]);
    Ok(block)
}

/// 解一块超级块，返回体明文。头不合法 → `Format`；tag 不符 → `Auth`。
pub fn open_superblock(
    k_meta: &Key,
    block: &[u8; 4096],
) -> Result<([u8; SB_BODY_PLAIN_LEN], u64), QsError> {
    let header = &block[..SB_HEADER_LEN];
    // 同样按整块解析：`PlainHeader::parse` 要求 0..4096 可读。
    let parsed = PlainHeader::parse(block).map_err(|_| QsError::Format)?;
    parsed.validate().map_err(|_| QsError::Format)?;

    let head_tag = &block[OFF_TAG..OFF_TAG + TAG_LEN];
    let tail_tag = &block[OFF_TAIL_TAG..];
    if !ct_eq(head_tag, tail_tag) {
        return Err(QsError::Format);
    }

    let cipher = Aes256Gcm::new_from_slice(k_meta.as_bytes()).map_err(|_| QsError::Format)?;
    let mut msg = Vec::with_capacity(SB_BODY_PLAIN_LEN + TAG_LEN);
    msg.extend_from_slice(&block[OFF_BODY..OFF_BODY + SB_BODY_PLAIN_LEN]);
    msg.extend_from_slice(head_tag);
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&parsed.sb_nonce()),
            Payload {
                msg: &msg,
                aad: header,
            },
        )
        .map_err(|_| QsError::Auth)?;
    let body: [u8; SB_BODY_PLAIN_LEN] = plain.try_into().map_err(|_| QsError::Auth)?;
    Ok((body, parsed.sb_seq()))
}
