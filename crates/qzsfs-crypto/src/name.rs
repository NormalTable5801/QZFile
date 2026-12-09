// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 文件名确定性加密（SPEC §7.1）：AES-SIV-CMAC-256（RFC 5297），32 B 密钥 = `k_name`。
//!
//! 同一个名字 + 同一个 `parent_inode ‖ dir_generation` 永远得到同一段密文，
//! 所以目录按名查表不需要建明文索引；代价是"同名可见"，威胁账里已认。

use aes_siv::KeyInit;
use aes_siv::siv::Aes128Siv;

use crate::{Key, QsError};

/// SIV 的 tag 长 16 B。
pub const SIV_TAG_LEN: usize = 16;

/// 名字折叠：仅 ASCII `A-Z → a-z`（SPEC §7.1 的 `casefold=ascii`）。
#[must_use]
pub fn fold_ascii(name: &[u8]) -> Vec<u8> {
    name.iter()
        .map(|b| {
            if b.is_ascii_uppercase() {
                b.to_ascii_lowercase()
            } else {
                *b
            }
        })
        .collect()
}

/// S2V 要求明文至少 16 B（RFC 5297 §2.4：不足一块要 pad 后再 CMAC）。
/// 短名统一补 0 到 16 B 再加密；长度由目录项的 `name_len` 记，解密后按它截断。
/// 这样密文长度恰好等于 §7.1 的 `16·⌈(name_len+16)/16⌉`——凡是 n < 16 的情形，
/// 补零与"输出补到 16 的倍数"落到同一个字节数，不会给两种实现留出歧义。
const SIV_MIN_PLAINTEXT: usize = 16;

/// 加密一个名字，返回 `tag(16) ‖ ciphertext(max(name.len(), 16))`。
pub fn seal_name(k_name: &Key, aad: &[u8], name: &[u8]) -> Result<Vec<u8>, QsError> {
    let mut siv = Aes128Siv::new_from_slice(k_name.as_bytes()).map_err(|_| QsError::Format)?;
    if name.len() >= SIV_MIN_PLAINTEXT {
        return siv.encrypt([aad], name).map_err(|_| QsError::Format);
    }
    let mut padded = vec![0u8; SIV_MIN_PLAINTEXT];
    padded[..name.len()].copy_from_slice(name);
    // 不裁剪：短名固定输出 32 B（tag 16 + 密文 16），与 §7.1 的
    // `16·⌈(name_len+16)/16⌉` 在 n < 16 时给出的 32 B 完全一致。
    siv.encrypt([aad], &padded).map_err(|_| QsError::Format)
}

/// 解密一个名字。`name_len` 是目录项里记下的原名长度。
pub fn open_name(
    k_name: &Key,
    aad: &[u8],
    sealed: &[u8],
    name_len: usize,
) -> Result<Vec<u8>, QsError> {
    if sealed.len() < SIV_TAG_LEN {
        return Err(QsError::Format);
    }
    let mut siv = Aes128Siv::new_from_slice(k_name.as_bytes()).map_err(|_| QsError::Format)?;
    if name_len >= SIV_MIN_PLAINTEXT {
        if sealed.len() != name_len + SIV_TAG_LEN {
            return Err(QsError::Format);
        }
        return siv.decrypt([aad], sealed).map_err(|_| QsError::Auth);
    }
    if sealed.len() < SIV_TAG_LEN + SIV_MIN_PLAINTEXT {
        return Err(QsError::Format);
    }
    // 短名：密文补回 16 B 再解，解出来按 name_len 截断。
    let plain = siv
        .decrypt([aad], &sealed[..SIV_TAG_LEN + SIV_MIN_PLAINTEXT])
        .map_err(|_| QsError::Auth)?;
    Ok(plain[..name_len].to_vec())
}

/// 目录项的 16 B 查找键：`BLAKE3(SIV(fold(name)))[0..16]`（SPEC §7.1）。
pub fn dir_key(k_name: &Key, aad: &[u8], name: &[u8]) -> Result<[u8; 16], QsError> {
    let sealed = seal_name(k_name, aad, &fold_ascii(name))?;
    let digest = blake3::hash(&sealed);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    Ok(out)
}
