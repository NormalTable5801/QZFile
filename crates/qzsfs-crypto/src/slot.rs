// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 密钥槽（SPEC §4）：128 B，口令槽 type=0 / kdf_id=0（Argon2id）。
//!
//! 字段布局与偏移一一对应 §4.1 表；改任何偏移都要同步改 `qzsfs-format` 的 golden。

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::kdf::{KEY_LEN, SALT_LEN, argon2id, hkdf32};
use crate::{Key, QsError, ct_eq};

/// 一个槽 128 B。
pub const SLOT_LEN: usize = 128;
/// 包好的 DEK：32 B 密文 + 16 B tag。
pub const WRAPPED_DEK_LEN: usize = 48;

const OFF_TYPE: usize = 0;
const OFF_KDF: usize = 1;
const OFF_M_COST: usize = 4;
const OFF_T_COST: usize = 8;
const OFF_P_COST: usize = 12;
const OFF_SALT: usize = 16;
const OFF_WRAPPED: usize = 48;
const OFF_KCV: usize = 96;
const OFF_HMAC: usize = 104;
const OFF_RESERVED2: usize = 120;

/// `slot_hmac` 覆盖前 104 B（type..kcv）。
const HMAC_COVER: usize = OFF_HMAC;
/// GCM 的 AAD = 槽前 48 B（type..salt），把 KDF 参数和 salt 都绑进 tag。
const WRAP_AAD: usize = OFF_WRAPPED;

/// 槽里的 Argon2id 参数。v1 默认 256 MiB / 3 轮 / 4 道。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotParams {
    /// `m_cost`，KiB。
    pub m_cost: u32,
    /// `t_cost`，轮数。
    pub t_cost: u32,
    /// `p_cost`，并行度。
    pub p_cost: u32,
}

impl SlotParams {
    /// v1 出厂参数（SPEC §4.3）；`mini-mkfs` 的测试镜像用小参数。
    pub const V1: Self = Self {
        m_cost: 262_144,
        t_cost: 3,
        p_cost: 4,
    };

    /// 单测用的小参数：16 MiB / 1 轮 / 1 道（**只能出现在测试与 golden 生成器里**）。
    pub const TEST: Self = Self {
        m_cost: 16_384,
        t_cost: 1,
        p_cost: 1,
    };
}

/// 把 DEK 包成一个口令槽。`salt` 由调用方给（`mini-mkfs` 要确定性，所以不在这里抽随机）。
pub fn seal_slot(
    dek: &Key,
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: SlotParams,
) -> Result<[u8; SLOT_LEN], QsError> {
    let kek = argon2id(password, salt, params)?;
    let k_wrap = hkdf32(kek.as_bytes(), salt, b"qzsfs:v1:slot-wrap");
    let k_mac = hkdf32(kek.as_bytes(), salt, b"qzsfs:v1:slot-mac");

    let mut slot = [0u8; SLOT_LEN];
    slot[OFF_TYPE] = 0; // type = 口令
    slot[OFF_KDF] = 0; // kdf_id = Argon2id
    slot[OFF_M_COST..OFF_M_COST + 4].copy_from_slice(&params.m_cost.to_le_bytes());
    slot[OFF_T_COST..OFF_T_COST + 4].copy_from_slice(&params.t_cost.to_le_bytes());
    slot[OFF_P_COST..OFF_P_COST + 4].copy_from_slice(&params.p_cost.to_le_bytes());
    slot[OFF_SALT..OFF_SALT + SALT_LEN].copy_from_slice(salt);

    // wrap_nonce = salt[0..12]（§4.1）
    let nonce = Nonce::from_slice(&salt[..12]);
    let cipher = Aes256Gcm::new_from_slice(k_wrap.as_bytes()).map_err(|_| QsError::Format)?;
    let sealed = cipher
        .encrypt(
            nonce,
            Payload {
                msg: dek.as_bytes(),
                aad: &slot[..WRAP_AAD],
            },
        )
        .map_err(|_| QsError::Format)?;
    debug_assert_eq!(sealed.len(), WRAPPED_DEK_LEN);
    slot[OFF_WRAPPED..OFF_WRAPPED + WRAPPED_DEK_LEN].copy_from_slice(&sealed);

    let digest = Sha256::digest(dek.as_bytes());
    slot[OFF_KCV..OFF_KCV + 8].copy_from_slice(&digest[..8]);

    let mac = hmac16(&k_mac, &slot[..HMAC_COVER]);
    slot[OFF_HMAC..OFF_HMAC + 16].copy_from_slice(&mac);
    Ok(slot)
}

/// 读出槽里的 KDF 参数（**不解锁**、不碰口令）。
///
/// `doctor` 用它回答"这个卷用的是哪套 Argon2id 参数"；参数被改坏的槽在这里就报结构错，
/// 不用等 Argon2 跑完 256 MiB 才发现。
pub fn slot_params(slot: &[u8; SLOT_LEN]) -> Result<SlotParams, QsError> {
    if slot[OFF_TYPE] != 0 || slot[OFF_KDF] != 0 {
        return Err(QsError::Format);
    }
    Ok(SlotParams {
        m_cost: read_u32(slot, OFF_M_COST),
        t_cost: read_u32(slot, OFF_T_COST),
        p_cost: read_u32(slot, OFF_P_COST),
    })
}

/// 用口令打开一个槽，拿回 DEK。口令错、槽被改、参数被改，一律 [`QsError::Unlock`]。
pub fn open_slot(slot: &[u8; SLOT_LEN], password: &[u8]) -> Result<Key, QsError> {
    if slot[OFF_TYPE] != 0 {
        return Err(QsError::Format);
    }
    if slot[OFF_KDF] != 0 {
        return Err(QsError::Format);
    }
    if slot[2..4] != [0, 0] || slot[OFF_RESERVED2..].iter().any(|b| *b != 0) {
        return Err(QsError::Format);
    }

    let params = SlotParams {
        m_cost: read_u32(slot, OFF_M_COST),
        t_cost: read_u32(slot, OFF_T_COST),
        p_cost: read_u32(slot, OFF_P_COST),
    };
    let salt: [u8; SALT_LEN] = slot[OFF_SALT..OFF_SALT + SALT_LEN]
        .try_into()
        .map_err(|_| QsError::Format)?;
    let kek = argon2id(password, &salt, params)?;
    let k_mac = hkdf32(kek.as_bytes(), &salt, b"qzsfs:v1:slot-mac");

    // 先验 slot_hmac：槽被人改过时连 GCM 都不必跑（也是"参数被改"的唯一拦口）。
    let expect = hmac16(&k_mac, &slot[..HMAC_COVER]);
    if !ct_eq(&expect, &slot[OFF_HMAC..OFF_HMAC + 16]) {
        return Err(QsError::Unlock);
    }

    let k_wrap = hkdf32(kek.as_bytes(), &salt, b"qzsfs:v1:slot-wrap");
    let cipher = Aes256Gcm::new_from_slice(k_wrap.as_bytes()).map_err(|_| QsError::Format)?;
    let dek = cipher
        .decrypt(
            Nonce::from_slice(&salt[..12]),
            Payload {
                msg: &slot[OFF_WRAPPED..OFF_WRAPPED + WRAPPED_DEK_LEN],
                aad: &slot[..WRAP_AAD],
            },
        )
        .map_err(|_| QsError::Unlock)?;
    let dek: [u8; KEY_LEN] = dek.try_into().map_err(|_| QsError::Unlock)?;
    let dek = Key::from_bytes(dek);

    let digest = Sha256::digest(dek.as_bytes());
    if !ct_eq(&digest[..8], &slot[OFF_KCV..OFF_KCV + 8]) {
        return Err(QsError::Unlock);
    }
    Ok(dek)
}

fn read_u32(slot: &[u8; SLOT_LEN], off: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&slot[off..off + 4]);
    u32::from_le_bytes(b)
}

fn hmac16(key: &Key, msg: &[u8]) -> [u8; 16] {
    #[allow(clippy::expect_used)]
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key.as_bytes()).expect("HMAC 接受任意长度密钥");
    mac.update(msg);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag[..16]);
    out
}
