// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 用 DEK 派生子密钥封存的宿主侧小文件（AES-256-GCM，magic 作 AAD）。

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use qzsfs_crypto::{Key, NONCE_LEN};

use crate::{AgentError, AgentResult};

pub fn seal(key: &Key, magic: &[u8], plaintext: &[u8]) -> AgentResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|_| AgentError::Crypto("subkey length is not 32 B".into()))?;
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce)
        .map_err(|_| AgentError::Crypto("system randomness is unavailable".into()))?;
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: magic,
            },
        )
        .map_err(|_| AgentError::Crypto("sealing failed".into()))?;
    let mut out = Vec::with_capacity(magic.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn open(key: &Key, magic: &[u8], bytes: &[u8]) -> AgentResult<Vec<u8>> {
    let header = magic.len() + NONCE_LEN;
    if bytes.len() < header || &bytes[..magic.len()] != magic {
        return Err(AgentError::Crypto(
            "sealed file is truncated or has an unexpected header".into(),
        ));
    }
    let nonce: [u8; NONCE_LEN] = bytes[magic.len()..header]
        .try_into()
        .map_err(|_| AgentError::Crypto("sealed file has a bad nonce".into()))?;
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|_| AgentError::Crypto("subkey length is not 32 B".into()))?;
    cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: &bytes[header..],
                aad: magic,
            },
        )
        .map_err(|_| AgentError::Crypto("sealed file failed authentication".into()))
}
