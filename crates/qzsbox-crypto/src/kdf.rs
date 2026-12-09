// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 密钥派生：X25519 → HKDF-SHA256 → `k_wrap` / `k_chunk` / `k_meta`。
//!
//! 所有派生参数的出处都是 docs/QZSBOX-SPEC.md §8：
//!
//! ```text
//! ss       = X25519(eph_sk, recipient_pk)
//! k_wrap   = HKDF-SHA256(ss,  salt = SHA256(recipient_pk ‖ eph_pk), info = "qzsbox:v1:wrap")
//! k_chunk  = HKDF-SHA256(file_key, salt = 0^32, info = "qzsbox:v1:chunk")
//! k_meta   = HKDF-SHA256(file_key, salt = 0^32, info = "qzsbox:v1:meta")
//! ```
//!
//! 后两条的 salt/info 是 SPEC §13 B1 的补齐项：三个密钥必须来自不同的 info 串，
//! 否则 `k_chunk` 就等于 `k_meta`，正文与元数据之间就没有域隔离了。

use hkdf::Hkdf;
use rand_chacha::rand_core::CryptoRngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CryptoError, KEY_LEN};

/// 包文件密钥用的 info（SPEC §8）。
pub const INFO_WRAP: &[u8] = b"qzsbox:v1:wrap";
/// 正文分块加密用的 info（SPEC §8）。
pub const INFO_CHUNK: &[u8] = b"qzsbox:v1:chunk";
/// 元数据加密用的 info（SPEC §8，B1 补齐）。
pub const INFO_META: &[u8] = b"qzsbox:v1:meta";

// HKDF-SHA256 单次展开上限是 255 · HashLen = 8160 B；越界属于编程错误，
// 与其在运行时返回半个密钥，不如让它在编译期就过不去。
const _: () = assert!(KEY_LEN <= 255 * 32);

/// 32 B 对称密钥。
///
/// 故意不实现 `Copy`、不实现 `Display`：密钥要么被借用，要么被显式 `clone`，
/// 不会在表达式里被无声地复制到栈上的临时变量里。`Drop` 时整块清零。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    /// 从字节构造。调用方负责确认这 32 B 的来源。
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// 借出字节给 AEAD。不要把它存进结构体或日志。
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// 用调用方给的 CSPRNG 抽一个密钥。
    ///
    /// v1 的 `file_key` 必须**每个胶囊都是新的随机值**——正文 nonce 由块序号派生，
    /// 这条约束是"序号复用 nonce"不成立的前提（SPEC §8 硬约束）。
    pub fn random(rng: &mut impl CryptoRngCore) -> Self {
        let mut bytes = [0u8; KEY_LEN];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // 不打印任何密钥字节，连长度之外的线索也不给
        f.write_str("Key(<已隐藏>)")
    }
}

/// 抽一个 [`Key`]（[`Key::random`] 的自由函数形式）。
pub fn random_key(rng: &mut impl CryptoRngCore) -> Key {
    Key::random(rng)
}

/// HKDF-SHA256（RFC 5869）的薄封装，供向量测试与变长输出使用。
///
/// 生产路径只用 32 B，走 [`expand_32`]；这个函数存在是为了能逐字节对 RFC 向量。
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = vec![0u8; out_len];
    hk.expand(info, &mut okm)
        .map_err(|_| CryptoError::LengthOverflow)?;
    Ok(okm)
}

#[allow(clippy::expect_used)] // KEY_LEN 的上限由文件顶部的 const assert 保证，此分支不可达
fn expand_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Key {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; KEY_LEN];
    hk.expand(info, &mut okm).expect("KEY_LEN 在 HKDF 上限内");
    Key(okm)
}

/// X25519 共享密钥。
///
/// 全零输出意味着对端公钥落在小阶点上（RFC 7748 §6.1），必须中止而不能"当密钥用"。
pub fn x25519_shared(
    ephemeral_secret: &[u8; KEY_LEN],
    recipient_public: &[u8; KEY_LEN],
) -> Result<Key, CryptoError> {
    let secret = StaticSecret::from(*ephemeral_secret);
    let public = PublicKey::from(*recipient_public);
    let shared = secret.diffie_hellman(&public);

    // 按字节 OR 起来判断全零：不带提前退出的分支，避免时序侧信道（RFC 7748 §6.1 的建议）
    if shared.as_bytes().iter().fold(0u8, |acc, byte| acc | byte) == 0 {
        return Err(CryptoError::WeakPublicKey);
    }
    Ok(Key(*shared.as_bytes()))
}

/// 派生包裹文件密钥用的 `k_wrap`。
///
/// salt 里同时绑定了收件人公钥与本次的临时公钥：换了任何一端，`k_wrap` 就不同，
/// 因此槽位不能被整体搬到另一个胶囊里复用（SPEC §8）。
pub fn derive_wrap_key(
    shared: &Key,
    recipient_public: &[u8; KEY_LEN],
    ephemeral_public: &[u8; KEY_LEN],
) -> Key {
    let mut hasher = Sha256::new();
    hasher.update(recipient_public);
    hasher.update(ephemeral_public);
    let salt = hasher.finalize();

    expand_32(shared.as_bytes(), &salt, INFO_WRAP)
}

/// 派生正文分块密钥 `k_chunk`。
pub fn derive_chunk_key(file_key: &Key) -> Key {
    expand_32(file_key.as_bytes(), &[0u8; 32], INFO_CHUNK)
}

/// 派生元数据密钥 `k_meta`。
pub fn derive_meta_key(file_key: &Key) -> Key {
    expand_32(file_key.as_bytes(), &[0u8; 32], INFO_META)
}

/// Argon2id 口令派生（RFC 9106）。
///
/// v1 的默认参数是 256 MiB / t=3 / p=4（SPEC §10），但参数由调用方传：
/// 密钥文件头部把 m/t/p 写进去并纳入 AAD，读端按文件里声明的值重算，
/// 因此"改低 m_cost 省成本"只会让文件解不开（SPEC §10 末段）。
pub fn argon2id_key(
    passphrase: &[u8],
    salt: &[u8; 32],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Key, CryptoError> {
    use argon2::{Algorithm, Argon2, Params, Version};

    let params =
        Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN)).map_err(|_| CryptoError::Params)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(passphrase, salt, &mut out)
        .map_err(|_| CryptoError::Params)?;
    Ok(Key(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE_KEY: Key = Key::from_bytes([0x42; KEY_LEN]);
    const RECIPIENT: [u8; KEY_LEN] = [0x11; KEY_LEN];
    const EPHEMERAL: [u8; KEY_LEN] = [0x22; KEY_LEN];

    #[test]
    fn wrap_key_is_deterministic() {
        let shared = Key::from_bytes([0x7f; KEY_LEN]);
        let a = derive_wrap_key(&shared, &RECIPIENT, &EPHEMERAL);
        let b = derive_wrap_key(&shared, &RECIPIENT, &EPHEMERAL);
        assert_eq!(a.as_bytes(), b.as_bytes());
        // 与输入都不相同，确认真的过了一遍 KDF
        assert_ne!(a.as_bytes(), shared.as_bytes());
    }

    #[test]
    fn wrap_key_binds_both_public_keys() {
        let shared = Key::from_bytes([0x7f; KEY_LEN]);
        let base = derive_wrap_key(&shared, &RECIPIENT, &EPHEMERAL);

        let mut other_recipient = RECIPIENT;
        other_recipient[0] ^= 1;
        let mut other_ephemeral = EPHEMERAL;
        other_ephemeral[31] ^= 1;

        let moved_slot = derive_wrap_key(&shared, &other_recipient, &EPHEMERAL);
        let moved_eph = derive_wrap_key(&shared, &RECIPIENT, &other_ephemeral);

        assert_ne!(base.as_bytes(), moved_slot.as_bytes());
        assert_ne!(base.as_bytes(), moved_eph.as_bytes());
    }

    /// 域隔离：三个密钥两两不同。这条如果挂了，说明 info 串被写重了。
    #[test]
    fn chunk_and_meta_and_file_key_are_distinct() {
        let chunk = derive_chunk_key(&FILE_KEY);
        let meta = derive_meta_key(&FILE_KEY);
        assert_ne!(chunk.as_bytes(), meta.as_bytes());
        assert_ne!(chunk.as_bytes(), FILE_KEY.as_bytes());
        assert_ne!(meta.as_bytes(), FILE_KEY.as_bytes());
    }

    #[test]
    fn small_order_public_key_is_rejected() {
        // 全零点是小阶点，X25519 输出全零
        let err = x25519_shared(&[0x33; KEY_LEN], &[0u8; KEY_LEN]).unwrap_err();
        assert_eq!(err, CryptoError::WeakPublicKey);
    }

    #[test]
    fn random_keys_differ() {
        use rand_chacha::ChaCha20Rng;
        use rand_chacha::rand_core::SeedableRng;

        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        let a = random_key(&mut rng);
        let b = random_key(&mut rng);
        assert_ne!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn debug_does_not_leak_bytes() {
        let shown = format!("{FILE_KEY:?}");
        assert_eq!(shown, "Key(<已隐藏>)");
    }
}
