// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 私钥文件 `QZSKEY01`（SPEC §10）：Argon2id 派生的口令密钥 + XChaCha20-Poly1305。
//!
//! 文件布局：
//!
//! ```text
//! 0..8    magic = "QZSKEY01"
//! 8       version = 1
//! 9       kdf_id = 1 (Argon2id)
//! 10      aead_id = 1 (XChaCha20-Poly1305)
//! 11      reserved = 0
//! 12..16  m_cost KiB    16..20 t_cost    20..24 p_cost
//! 24..56  salt(32)      56..80 nonce(24)
//! 80..    AEAD(blob) ‖ tag
//! ```
//!
//! blob 明文 = `ver(1) ‖ enc_sk(32) ‖ enc_pub(32) ‖ sign_sk(32) ‖ sign_pub(32) ‖ created(8) ‖ name_len(1) ‖ name`。
//!
//! AAD 是头部 0..80：把 KDF 参数、salt、nonce 一起绑进认证，改低 `m_cost`
//! 不会让解锁变快，只会让文件解不开。

use std::time::{SystemTime, UNIX_EPOCH};

use qzsbox_crypto::{
    CryptoRngCore, argon2id_key, ed25519_public_from_seed, x25519_public_from_secret,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::BoxError;

/// magic。
pub const KEY_MAGIC: &[u8; 8] = b"QZSKEY01";
/// 格式版本。
pub const KEY_VERSION: u8 = 1;
/// KDF 套件：1 = Argon2id。
pub const KDF_ARGON2ID: u8 = 1;
/// AEAD 套件：1 = XChaCha20-Poly1305。
pub const AEAD_XCHACHA20: u8 = 1;
/// 头部长度（也是 AAD 长度）。
pub const KEY_HEADER_LEN: usize = 80;
/// blob 最短长度：1 + 32×4 + 8 + 1 = 138。
pub const MIN_BLOB_LEN: usize = 138;
/// 名字上限（1 B 长度字段）。
pub const NAME_MAX: usize = 255;

const _: () = assert!(KEY_HEADER_LEN == 8 + 1 + 1 + 1 + 1 + 4 + 4 + 4 + 32 + 24);
const _: () = assert!(MIN_BLOB_LEN == 1 + 32 * 4 + 8 + 1);

/// Argon2id 参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// 内存成本，KiB。
    pub m_cost: u32,
    /// 迭代次数。
    pub t_cost: u32,
    /// 并行度。
    pub p_cost: u32,
}

impl Params {
    /// v1 的固定参数：256 MiB / t=3 / p=4。
    pub const V1: Self = Self {
        m_cost: 262_144,
        t_cost: 3,
        p_cost: 4,
    };

    /// 读端接受的范围。**不是**"可调参数"：密钥文件自己声明参数并由 AAD 绑定，
    /// 这里只是挡住明显荒谬的值（避免一次解锁吃掉几百 GB 内存）。
    fn sane(self) -> bool {
        (8..=1_048_576).contains(&self.m_cost)
            && (1..=16).contains(&self.t_cost)
            && (1..=16).contains(&self.p_cost)
    }
}

/// 一份解开的私钥文件。
///
/// 出作用域即擦除（`ZeroizeOnDrop`）；`Debug` 只显示名字与指纹相关字段。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeyFile {
    /// X25519 私钥。
    pub enc_secret: [u8; 32],
    /// X25519 公钥（读入时校验与私钥一致）。
    pub enc_public: [u8; 32],
    /// Ed25519 私钥种子（v1 只生成、不使用）。
    pub sign_secret: [u8; 32],
    /// Ed25519 公钥。
    pub sign_public: [u8; 32],
    /// 创建时间，Unix 秒。
    pub created: u64,
    /// 人名/备注，仅本机可见。
    pub name: String,
}

impl std::fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyFile")
            .field("name", &self.name)
            .field("created", &self.created)
            .field("enc_public", &self.enc_public)
            .field("sign_public", &self.sign_public)
            .finish_non_exhaustive()
    }
}

impl KeyFile {
    /// 生成一份新身份。`created` 由调用方给，便于测试复现。
    pub fn generate(rng: &mut impl CryptoRngCore, name: &str, created: u64) -> Self {
        let mut enc_secret = [0u8; 32];
        let mut sign_secret = [0u8; 32];
        rng.fill_bytes(&mut enc_secret);
        rng.fill_bytes(&mut sign_secret);

        Self {
            enc_public: x25519_public_from_secret(&enc_secret),
            sign_public: ed25519_public_from_seed(&sign_secret),
            enc_secret,
            sign_secret,
            created,
            name: name.to_string(),
        }
    }

    /// 当前时间（Unix 秒），`keygen` 用。
    #[must_use]
    pub fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    /// 序列化成 `QZSKEY01` 字节（含口令加密）。
    pub fn to_bytes(
        &self,
        passphrase: &[u8],
        params: Params,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Vec<u8>, BoxError> {
        let name = self.name.as_bytes();
        if name.len() > NAME_MAX {
            return Err(BoxError::Usage("名字超过 255 字节".into()));
        }

        let mut salt = [0u8; 32];
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce);

        // ── 头部（80 B，同时是 AAD）
        let mut header = [0u8; KEY_HEADER_LEN];
        header[..8].copy_from_slice(KEY_MAGIC);
        header[8] = KEY_VERSION;
        header[9] = KDF_ARGON2ID;
        header[10] = AEAD_XCHACHA20;
        header[11] = 0;
        header[12..16].copy_from_slice(&params.m_cost.to_le_bytes());
        header[16..20].copy_from_slice(&params.t_cost.to_le_bytes());
        header[20..24].copy_from_slice(&params.p_cost.to_le_bytes());
        header[24..56].copy_from_slice(&salt);
        header[56..80].copy_from_slice(&nonce);

        // ── blob
        let mut blob = Vec::with_capacity(MIN_BLOB_LEN + name.len());
        blob.push(KEY_VERSION);
        blob.extend_from_slice(&self.enc_secret);
        blob.extend_from_slice(&self.enc_public);
        blob.extend_from_slice(&self.sign_secret);
        blob.extend_from_slice(&self.sign_public);
        blob.extend_from_slice(&self.created.to_le_bytes());
        blob.push(name.len() as u8);
        blob.extend_from_slice(name);

        let k_file = argon2id_key(
            passphrase,
            &salt,
            params.m_cost,
            params.t_cost,
            params.p_cost,
        )?;
        let sealed = qzsbox_crypto::seal(&k_file, &nonce, &header, &blob)?;

        let mut out = Vec::with_capacity(KEY_HEADER_LEN + sealed.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// 用口令解开。
    ///
    /// 失败一律 [`BoxError::BadPassphrase`]（码 5）：不区分"口令错"与"文件坏了"。
    pub fn from_bytes(bytes: &[u8], passphrase: &[u8]) -> Result<Self, BoxError> {
        if bytes.len() < KEY_HEADER_LEN + MIN_BLOB_LEN + 16 {
            return Err(BoxError::BadKeyFile);
        }
        let header = &bytes[..KEY_HEADER_LEN];
        if &header[..8] != KEY_MAGIC || header[8] != KEY_VERSION {
            return Err(BoxError::BadKeyFile);
        }
        if header[9] != KDF_ARGON2ID || header[10] != AEAD_XCHACHA20 || header[11] != 0 {
            return Err(BoxError::BadKeyFile);
        }

        let params = Params {
            m_cost: u32::from_le_bytes(
                header[12..16]
                    .try_into()
                    .map_err(|_| BoxError::BadKeyFile)?,
            ),
            t_cost: u32::from_le_bytes(
                header[16..20]
                    .try_into()
                    .map_err(|_| BoxError::BadKeyFile)?,
            ),
            p_cost: u32::from_le_bytes(
                header[20..24]
                    .try_into()
                    .map_err(|_| BoxError::BadKeyFile)?,
            ),
        };
        if !params.sane() {
            return Err(BoxError::BadKeyFile);
        }

        let mut salt = [0u8; 32];
        salt.copy_from_slice(&header[24..56]);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&header[56..80]);

        let k_file = argon2id_key(
            passphrase,
            &salt,
            params.m_cost,
            params.t_cost,
            params.p_cost,
        )
        .map_err(|_| BoxError::BadPassphrase)?;
        let blob = qzsbox_crypto::open(&k_file, &nonce, header, &bytes[KEY_HEADER_LEN..])
            .map_err(|_| BoxError::BadPassphrase)?;

        Self::parse_blob(&blob)
    }

    fn parse_blob(blob: &[u8]) -> Result<Self, BoxError> {
        if blob.len() < MIN_BLOB_LEN || blob[0] != KEY_VERSION {
            return Err(BoxError::BadKeyFile);
        }
        let mut at = 1;
        let mut take = |n: usize| -> Result<&[u8], BoxError> {
            if at + n > blob.len() {
                return Err(BoxError::BadKeyFile);
            }
            let slice = &blob[at..at + n];
            at += n;
            Ok(slice)
        };

        let mut enc_secret = [0u8; 32];
        enc_secret.copy_from_slice(take(32)?);
        let mut enc_public = [0u8; 32];
        enc_public.copy_from_slice(take(32)?);
        let mut sign_secret = [0u8; 32];
        sign_secret.copy_from_slice(take(32)?);
        let mut sign_public = [0u8; 32];
        sign_public.copy_from_slice(take(32)?);
        let created = u64::from_le_bytes(take(8)?.try_into().map_err(|_| BoxError::BadKeyFile)?);
        let name_len = take(1)?[0] as usize;
        let name_bytes = take(name_len)?;
        if at != blob.len() {
            return Err(BoxError::BadKeyFile);
        }

        // 公钥必须真的由私钥算出：文件里存的公钥若被改过，指纹就会说谎
        if x25519_public_from_secret(&enc_secret) != enc_public
            || ed25519_public_from_seed(&sign_secret) != sign_public
        {
            return Err(BoxError::BadKeyFile);
        }

        let name = String::from_utf8(name_bytes.to_vec()).map_err(|_| BoxError::BadKeyFile)?;
        Ok(Self {
            enc_secret,
            enc_public,
            sign_secret,
            sign_public,
            created,
            name,
        })
    }

    /// 走一遍 [`Self::to_bytes`] 再解回来的密钥，用于命令行自检。
    pub fn roundtrip_ok(&self, passphrase: &[u8], rng: &mut impl CryptoRngCore) -> bool {
        match self
            .to_bytes(passphrase, Params::V1, rng)
            .and_then(|bytes| Self::from_bytes(&bytes, passphrase))
        {
            Ok(other) => {
                other.enc_secret == self.enc_secret
                    && other.sign_secret == self.sign_secret
                    && other.name == self.name
            }
            Err(_) => false,
        }
    }
}

impl From<&KeyFile> for crate::Identity {
    fn from(key: &KeyFile) -> Self {
        Self {
            enc_secret: key.enc_secret,
            enc_public: key.enc_public,
            sign_public: key.sign_public,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;

    /// 测试用小参数：Argon2id 在 8 KiB / t=1 / p=1 下毫秒级完成。
    const FAST: Params = Params {
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
    };

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::from_seed([3u8; 32])
    }

    fn key() -> KeyFile {
        KeyFile::generate(&mut rng(), "测试身份", 1_767_225_600)
    }

    #[test]
    fn roundtrip_with_fast_params() {
        let mut rng = rng();
        let key = key();
        let bytes = key.to_bytes(b"correct horse", FAST, &mut rng).unwrap();
        assert_eq!(
            bytes.len(),
            KEY_HEADER_LEN + MIN_BLOB_LEN + "测试身份".len() + 16
        );

        let back = KeyFile::from_bytes(&bytes, b"correct horse").unwrap();
        assert_eq!(back.enc_secret, key.enc_secret);
        assert_eq!(back.sign_secret, key.sign_secret);
        assert_eq!(back.enc_public, key.enc_public);
        assert_eq!(back.name, "测试身份");
        assert_eq!(back.created, 1_767_225_600);
    }

    #[test]
    fn wrong_passphrase_is_code_5() {
        let mut rng = rng();
        let bytes = key().to_bytes(b"right", FAST, &mut rng).unwrap();
        let err = KeyFile::from_bytes(&bytes, b"wrong").unwrap_err();
        assert_eq!(err, BoxError::BadPassphrase);
        assert_eq!(err.exit_code(), 5);
    }

    #[test]
    fn tampering_with_params_or_salt_breaks_auth() {
        let mut rng = rng();
        let bytes = key().to_bytes(b"pw", FAST, &mut rng).unwrap();

        // 位翻转要保持在"参数仍然合法"的范围内（8→9 / 1→3），
        // 否则会先被参数范围挡成 6，验不到 AAD 这一层。
        for offset in [12usize, 16, 20, 24, 55, 56, 79] {
            let mut bad = bytes.clone();
            bad[offset] ^= if offset == 12 { 0x01 } else { 0x02 };
            let err = KeyFile::from_bytes(&bad, b"pw").unwrap_err();
            assert_eq!(err.exit_code(), 5, "offset {offset}");
        }
    }

    #[test]
    fn public_key_mismatch_is_rejected() {
        // 手工构造一份 blob，公钥与私钥不一致：解析必须拒绝
        let key = key();
        let mut blob = Vec::new();
        blob.push(KEY_VERSION);
        blob.extend_from_slice(&key.enc_secret);
        let mut lying = key.enc_public;
        lying[0] ^= 0xff;
        blob.extend_from_slice(&lying);
        blob.extend_from_slice(&key.sign_secret);
        blob.extend_from_slice(&key.sign_public);
        blob.extend_from_slice(&0u64.to_le_bytes());
        blob.push(1);
        blob.push(b'x');
        assert_eq!(
            KeyFile::parse_blob(&blob).unwrap_err(),
            BoxError::BadKeyFile
        );
    }

    #[test]
    fn oversized_name_is_refused() {
        let mut rng = rng();
        let mut key = key();
        key.name = "x".repeat(300);
        let err = key.to_bytes(b"pw", FAST, &mut rng).unwrap_err();
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn header_is_80_bytes_and_aad_covers_params() {
        assert_eq!(KEY_HEADER_LEN, 80);
        let mut rng = rng();
        let bytes = key().to_bytes(b"pw", FAST, &mut rng).unwrap();
        assert_eq!(&bytes[..8], KEY_MAGIC);
        assert_eq!(bytes[8], KEY_VERSION);
        assert_eq!(
            u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
            FAST.m_cost
        );
    }
}
