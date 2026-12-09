// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! Argon2id 与 HKDF-SHA256。SPEC §4.1 的全部 `qzsfs:v1:*` 派生串都在这里落地。

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::slot::SlotParams;
use crate::{Key, QsError};

/// AES-GCM 的 nonce 长度。
pub const NONCE_LEN: usize = 12;
/// 派生密钥长度（DEK / k_* 都是 32 B）。
pub const KEY_LEN: usize = 32;
/// 槽的 salt 长度。
pub const SALT_LEN: usize = 32;

/// 口令 → KEK。参数进镜像（§4），所以读取端必须照抄槽里写的 m/t/p。
pub fn argon2id(password: &[u8], salt: &[u8; SALT_LEN], p: SlotParams) -> Result<Key, QsError> {
    let params =
        Params::new(p.m_cost, p.t_cost, p.p_cost, Some(KEY_LEN)).map_err(|_| QsError::Params)?;
    let kdf = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; KEY_LEN];
    kdf.hash_password_into(password, salt, &mut out)
        .map_err(|_| QsError::Params)?;
    Ok(Key::from_bytes(out))
}

/// HKDF-SHA256 → 32 B。`salt` 为空时按 RFC 5869 处理（全零）。
#[must_use]
pub fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Key {
    let mut out = [0u8; KEY_LEN];
    // expand 只在 `len > 255*32` 时失败，32 B 不可能失败。
    #[allow(clippy::expect_used)]
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, &mut out)
        .expect("32 B 远小于 HKDF 上限");
    Key::from_bytes(out)
}
