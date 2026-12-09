// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 块层（SPEC §5）：AES-256-GCM，数据块密文与 nonce / tag 分片存放，元数据块块内封装。

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};

use crate::kdf::NONCE_LEN;
use crate::{Key, QsError};

/// 块大小。
pub const BLOCK_SIZE: usize = 4096;
/// GCM tag 长度。
pub const TAG_LEN: usize = 16;
/// AAD 长度：`block_id u64 ‖ class u8 ‖ 0×7`。
///
/// **`epoch` 不在 AAD 里**（2026-12-05 定案，见 `docs/KICKOFF-PLAN.md` §6.5.1 方案 A）：
/// §10 要求读写挂载 `epoch += 1`，若它进 AAD，每次读写挂载都会让上一代写下的块全部解不开。
/// 回滚检测改由宿主记录文件 + `last_mounted_at` / `mount_count` 单调性承担。
pub const AAD_LEN: usize = 16;
/// 元数据块内的明文长度：4096 − 12 − 16。
pub const META_PLAIN_LEN: usize = BLOCK_SIZE - NONCE_LEN - TAG_LEN;

/// 块类别（SPEC §5.2 的 `block_class`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BlockClass {
    /// 数据块。
    Data = 1,
    /// 元数据块。
    Meta = 2,
    /// journal 块。
    Journal = 3,
    /// lease 块。
    Lease = 4,
    /// 超级块体。
    Superblock = 5,
}

/// 块 AAD。绑块号与类别：换个块号或换个类别都解不开。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockAad {
    /// 块号（卷内逻辑块号；数据块用**数据区序号**）。
    pub block_id: u64,
    /// 块类别。
    pub class: BlockClass,
}

impl BlockAad {
    /// 序列化成 16 B。
    #[must_use]
    pub fn to_bytes(self) -> [u8; AAD_LEN] {
        let mut out = [0u8; AAD_LEN];
        out[..8].copy_from_slice(&self.block_id.to_le_bytes());
        out[8] = self.class as u8;
        out
    }
}

/// 加一个数据块。返回 `(4096 B 密文, 16 B tag)`；nonce 由调用方给（落盘单独存放）。
pub fn seal_data(
    k_data: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: BlockAad,
    plaintext: &[u8; BLOCK_SIZE],
) -> Result<([u8; BLOCK_SIZE], [u8; TAG_LEN]), QsError> {
    let cipher = Aes256Gcm::new_from_slice(k_data.as_bytes()).map_err(|_| QsError::Format)?;
    let mut buf = *plaintext;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), &aad.to_bytes(), &mut buf)
        .map_err(|_| QsError::Format)?;
    Ok((buf, tag.into()))
}

/// 解一个数据块。
pub fn open_data(
    k_data: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: BlockAad,
    ciphertext: &[u8; BLOCK_SIZE],
    tag: &[u8; TAG_LEN],
) -> Result<[u8; BLOCK_SIZE], QsError> {
    let cipher = Aes256Gcm::new_from_slice(k_data.as_bytes()).map_err(|_| QsError::Format)?;
    let mut buf = *ciphertext;
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(nonce),
            &aad.to_bytes(),
            &mut buf,
            Tag::from_slice(tag),
        )
        .map_err(|_| QsError::Auth)?;
    Ok(buf)
}

/// 加一个元数据块：块内 `nonce(12) ‖ ct(4068) ‖ tag(16)`。
pub fn seal_meta(
    k_meta: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: BlockAad,
    plaintext: &[u8],
) -> Result<[u8; BLOCK_SIZE], QsError> {
    let plain: [u8; META_PLAIN_LEN] = plaintext.try_into().map_err(|_| QsError::Format)?;
    let cipher = Aes256Gcm::new_from_slice(k_meta.as_bytes()).map_err(|_| QsError::Format)?;
    let mut buf = plain;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), &aad.to_bytes(), &mut buf)
        .map_err(|_| QsError::Format)?;
    let mut block = [0u8; BLOCK_SIZE];
    block[..NONCE_LEN].copy_from_slice(nonce);
    block[NONCE_LEN..NONCE_LEN + META_PLAIN_LEN].copy_from_slice(&buf);
    block[NONCE_LEN + META_PLAIN_LEN..].copy_from_slice(&tag);
    Ok(block)
}

/// 解一个元数据块，nonce 从块头读。
pub fn open_meta(
    k_meta: &Key,
    block: &[u8; BLOCK_SIZE],
    aad: BlockAad,
) -> Result<[u8; META_PLAIN_LEN], QsError> {
    let cipher = Aes256Gcm::new_from_slice(k_meta.as_bytes()).map_err(|_| QsError::Format)?;
    let mut buf = [0u8; META_PLAIN_LEN];
    buf.copy_from_slice(&block[NONCE_LEN..NONCE_LEN + META_PLAIN_LEN]);
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&block[..NONCE_LEN]),
            &aad.to_bytes(),
            &mut buf,
            Tag::from_slice(&block[NONCE_LEN + META_PLAIN_LEN..]),
        )
        .map_err(|_| QsError::Auth)?;
    Ok(buf)
}

/// `k_data / k_meta / k_name / k_mac`：盐是 `image_uuid`，info 见 SPEC §4.1。
#[derive(Debug)]
pub struct ImageKeys {
    /// 数据块密钥。
    pub k_data: Key,
    /// 元数据块密钥。
    pub k_meta: Key,
    /// 文件名 SIV 密钥（32 B，即 AES-SIV-CMAC-256）。
    pub k_name: Key,
    /// 索引 MAC 密钥。
    pub k_mac: Key,
}

impl ImageKeys {
    /// 从 DEK 派生一套。
    #[must_use]
    pub fn derive(dek: &Key, image_uuid: &[u8; 16]) -> Self {
        Self {
            k_data: crate::hkdf32(dek.as_bytes(), image_uuid, b"qzsfs:v1:data"),
            k_meta: crate::hkdf32(dek.as_bytes(), image_uuid, b"qzsfs:v1:meta"),
            k_name: crate::hkdf32(dek.as_bytes(), image_uuid, b"qzsfs:v1:name"),
            k_mac: crate::hkdf32(dek.as_bytes(), image_uuid, b"qzsfs:v1:mac"),
        }
    }
}
