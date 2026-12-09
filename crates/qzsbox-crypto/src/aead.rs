// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! XChaCha20-Poly1305：包文件密钥、正文分块、元数据三处的加解密。
//!
//! nonce 与 AAD 的构造方式全部来自 docs/QZSBOX-SPEC.md §8：
//!
//! ```text
//! 包文件密钥  nonce = slot.wrap_nonce（24 B 随机，随槽位一起写盘）
//!            AAD   = header ‖ recipient_tag ‖ eph_pub
//! 正文第 i 块 nonce = 0^16 ‖ BE64(i)
//!            AAD   = BLAKE3(header ‖ slot) ‖ BE64(i) ‖ final
//! 元数据     nonce = 0^24
//!            AAD   = header ‖ slot
//! ```
//!
//! 正文 nonce 是"零前缀 + 块序号"，只有 8 B 是变量：这依赖 v1 的硬约束——
//! **每个胶囊的 file_key 都是新的随机值**，所以 (key, nonce) 对永不重复。
//! 这条约束的守卫在 `qzsbox-core`（它负责保证 file_key 来自 CSPRNG），
//! 本层只负责按序号拼 nonce，不做任何缓存。

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};

use crate::kdf::Key;
use crate::{CryptoError, NONCE_LEN, TAG_LEN};

/// 正文分块 AAD 的长度：BLAKE3 摘要 32 B + 块序号 8 B + 末块标记 1 B。
pub const AAD_LEN: usize = 32 + 8 + 1;

fn cipher(key: &Key) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.as_bytes().into())
}

/// 加密，返回 `密文 ‖ tag`。
pub fn seal(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    cipher(key)
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::LengthOverflow)
}

/// 解密，输入是 `密文 ‖ tag`。
///
/// 认证失败一律返回 [`CryptoError::AuthFailed`]：不区分"密钥不对"和"数据被改"，
/// 也不区分是哪一块坏的——这三件事对攻击者都是有用的信息（SPEC §10）。
pub fn open(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < TAG_LEN {
        return Err(CryptoError::AuthFailed);
    }
    cipher(key)
        .decrypt(nonce.into(), Payload { msg: sealed, aad })
        .map_err(|_| CryptoError::AuthFailed)
}

/// 正文第 `index` 块的 nonce：`0^16 ‖ BE64(index)`。
pub fn chunk_nonce(index: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[NONCE_LEN - 8..].copy_from_slice(&index.to_be_bytes());
    nonce
}

/// 正文第 `index` 块的 AAD。
///
/// - `prefix` 是 `header ‖ slot` 的原始字节（176 B），先压成 32 B 摘要再进 AAD，
///   这样每块的 AAD 只有 41 B，不必把 176 B 的头部复制 16 万次；
/// - `is_final` 是防截断的关键位：末块为 1，其余为 0。攻击者删掉尾部若干块后，
///   新的末块会带着 0 去验 tag，必然失败（SPEC §8，B2）。
pub fn chunk_aad(prefix: &[u8], index: u64, is_final: bool) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[..32].copy_from_slice(blake3::hash(prefix).as_bytes());
    aad[32..40].copy_from_slice(&index.to_be_bytes());
    aad[40] = u8::from(is_final);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::{derive_chunk_key, derive_meta_key};

    fn file_key() -> Key {
        Key::from_bytes([0x5a; 32])
    }

    #[test]
    fn chunk_nonce_layout() {
        // 第 0 块是 24 个零——这也是"零 nonce 只在第 0 块出现一次"的由来
        assert_eq!(chunk_nonce(0), [0u8; NONCE_LEN]);

        let n1 = chunk_nonce(1);
        assert_eq!(&n1[..16], &[0u8; 16]);
        assert_eq!(&n1[16..], &[0, 0, 0, 0, 0, 0, 0, 1]);

        // 序号是大端：第 256 块在倒数第二个字节上
        let n256 = chunk_nonce(256);
        assert_eq!(&n256[16..], &[0, 0, 0, 0, 0, 0, 1, 0]);

        // 最大序号也不溢出
        let nmax = chunk_nonce(u64::MAX);
        assert_eq!(&nmax[16..], &[0xff; 8]);
    }

    #[test]
    fn chunk_aad_layout() {
        let prefix = b"header-and-slot-bytes";
        let aad = chunk_aad(prefix, 7, false);

        assert_eq!(&aad[..32], blake3::hash(prefix).as_bytes());
        assert_eq!(&aad[32..40], &7u64.to_be_bytes());
        assert_eq!(aad[40], 0);

        // 末块标记必须改变 AAD——这是防截断的落点
        let last = chunk_aad(prefix, 7, true);
        assert_eq!(last[40], 1);
        assert_ne!(aad, last);

        // 序号不同、前缀不同，AAD 都必须不同
        assert_ne!(aad, chunk_aad(prefix, 8, false));
        assert_ne!(aad, chunk_aad(b"other-prefix", 7, false));
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = derive_chunk_key(&file_key());
        let nonce = chunk_nonce(3);
        let aad = chunk_aad(b"prefix", 3, true);
        let plaintext = vec![0xAB; 65536];

        let sealed = seal(&key, &nonce, &aad, &plaintext).unwrap();
        assert_eq!(sealed.len(), plaintext.len() + TAG_LEN);

        let opened = open(&key, &nonce, &aad, &sealed).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn ciphertext_bit_flip_is_rejected() {
        let key = derive_chunk_key(&file_key());
        let nonce = chunk_nonce(0);
        let aad = chunk_aad(b"prefix", 0, false);
        let mut sealed = seal(&key, &nonce, &aad, b"hello qzsbox").unwrap();

        sealed[0] ^= 1;
        assert_eq!(
            open(&key, &nonce, &aad, &sealed).unwrap_err(),
            CryptoError::AuthFailed
        );
    }

    #[test]
    fn tag_bit_flip_and_truncation_are_rejected() {
        let key = derive_meta_key(&file_key());
        let nonce = [0u8; NONCE_LEN];
        let aad = b"header-and-slot";
        let sealed = seal(&key, &nonce, aad, b"{\"name\":\"a.txt\"}").unwrap();

        let mut bad_tag = sealed.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x80;
        assert_eq!(
            open(&key, &nonce, aad, &bad_tag).unwrap_err(),
            CryptoError::AuthFailed
        );

        // 截断到不足一个 tag：必须在进 AEAD 之前就被挡掉
        assert_eq!(
            open(&key, &nonce, aad, &sealed[..TAG_LEN - 1]).unwrap_err(),
            CryptoError::AuthFailed
        );
    }

    #[test]
    fn aad_and_nonce_are_bound() {
        let key = derive_chunk_key(&file_key());
        let nonce = chunk_nonce(5);
        let aad = chunk_aad(b"prefix", 5, true);
        let sealed = seal(&key, &nonce, &aad, b"block body").unwrap();

        // 换 AAD（例如把末块标记从 1 改成 0）→ 失败
        let moved_flag = chunk_aad(b"prefix", 5, false);
        assert_eq!(
            open(&key, &nonce, &moved_flag, &sealed).unwrap_err(),
            CryptoError::AuthFailed
        );

        // 换 nonce → 失败
        assert_eq!(
            open(&key, &chunk_nonce(6), &aad, &sealed).unwrap_err(),
            CryptoError::AuthFailed
        );

        // 换密钥（同一个 file_key 的另一个派生）→ 失败
        let wrong_key = derive_meta_key(&file_key());
        assert_eq!(
            open(&wrong_key, &nonce, &aad, &sealed).unwrap_err(),
            CryptoError::AuthFailed
        );
    }
}
