// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 从私钥算公钥、以及身份指纹（SPEC §10 / §11）。
//!
//! 三个函数都很短，但都**只在这里实现一次**：CLI、keyring、测试必须走同一条路径，
//! 否则"文件里写的公钥"和"私钥算出来的公钥"会悄悄不一致。

/// X25519 公钥（基点的标量乘）。
#[must_use]
pub fn x25519_public_from_secret(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*secret)).to_bytes()
}

/// Ed25519 公钥（从 32 B seed 派生）。
///
/// v1 只生成签名密钥、不验签（SPEC §10 末段：指纹同时绑 enc 与 sign，
/// 只生成 enc 会让已核过的指纹全部作废），所以这里只需要"从种子算公钥"。
#[must_use]
pub fn ed25519_public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_public_matches_rfc7748_alice() {
        let secret: [u8; 32] =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(
            hex::encode(x25519_public_from_secret(&secret)),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }

    /// RFC 8032 §7.1 的第一条测试向量（空消息、固定种子）。
    #[test]
    fn ed25519_public_matches_rfc8032_test_1() {
        let seed: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(
            hex::encode(ed25519_public_from_seed(&seed)),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
    }
}
