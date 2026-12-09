// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 公钥外发编码：bech32（BIP-173），HRP `qzsbox` / `qzsboxsign`（SPEC §11）。
//!
//! 为什么是 bech32 而不是 base64：它有校验和、全小写、没有容易看错的字符配，
//! 抄在纸上、念在电话里都能核对；代价是长度固定（32 B → 65 / 69 字符）。
//!
//! 指纹展示是 `identity_tag` 的 16 位十六进制，4-4-4-4 分组。
//! **一个身份固定两行**：enc 与 sign 必须一起给，因为指纹绑的是两者（SPEC §11）。

use bech32::{Bech32, Hrp};

use crate::BoxError;

/// 加密公钥的 HRP。
pub const HRP_ENC: &str = "qzsbox";
/// 签名公钥的 HRP。
pub const HRP_SIGN: &str = "qzsboxsign";

fn encode(hrp: &str, public: &[u8; 32]) -> Result<String, BoxError> {
    let hrp = Hrp::parse(hrp).map_err(|_| BoxError::BadPublicKey)?;
    bech32::encode::<Bech32>(hrp, public).map_err(|_| BoxError::BadPublicKey)
}

fn decode(hrp: &str, text: &str) -> Result<[u8; 32], BoxError> {
    let want = Hrp::parse(hrp).map_err(|_| BoxError::BadPublicKey)?;
    let (got, data) = bech32::decode(text).map_err(|_| BoxError::BadPublicKey)?;
    if got != want || data.len() != 32 {
        return Err(BoxError::BadPublicKey);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&data);
    Ok(out)
}

/// 加密公钥 → `qzsbox1…`（65 字符）。
pub fn encode_enc(public: &[u8; 32]) -> Result<String, BoxError> {
    encode(HRP_ENC, public)
}

/// 签名公钥 → `qzsboxsign1…`（69 字符）。
pub fn encode_sign(public: &[u8; 32]) -> Result<String, BoxError> {
    encode(HRP_SIGN, public)
}

/// `qzsbox1…` → 加密公钥。
pub fn decode_enc(text: &str) -> Result<[u8; 32], BoxError> {
    decode(HRP_ENC, text)
}

/// `qzsboxsign1…` → 签名公钥。
pub fn decode_sign(text: &str) -> Result<[u8; 32], BoxError> {
    decode(HRP_SIGN, text)
}

/// 指纹展示：8 B → `19A4 32B0 40EB 3324`。
#[must_use]
pub fn fingerprint(tag: [u8; 8]) -> String {
    let hex: String = tag.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{} {} {} {}",
        &hex[0..4],
        &hex[4..8],
        &hex[8..12],
        &hex[12..16]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENC: [u8; 32] = [0x11; 32];
    const SIGN: [u8; 32] = [0x44; 32];

    #[test]
    fn lengths_follow_spec() {
        assert_eq!(encode_enc(&ENC).unwrap().len(), 65);
        assert_eq!(encode_sign(&SIGN).unwrap().len(), 69);
    }

    #[test]
    fn roundtrip() {
        let enc = encode_enc(&ENC).unwrap();
        let sign = encode_sign(&SIGN).unwrap();
        assert!(enc.starts_with("qzsbox1"));
        assert!(sign.starts_with("qzsboxsign1"));
        assert_eq!(decode_enc(&enc).unwrap(), ENC);
        assert_eq!(decode_sign(&sign).unwrap(), SIGN);
    }

    #[test]
    fn hrp_confusion_is_rejected() {
        let sign = encode_sign(&SIGN).unwrap();
        assert_eq!(decode_enc(&sign).unwrap_err(), BoxError::BadPublicKey);
    }

    #[test]
    fn checksum_typo_is_rejected() {
        let mut enc = encode_enc(&ENC).unwrap();
        // 改最后一个字符：bech32 校验和必须挡住
        let last = enc.pop().unwrap();
        enc.push(if last == 'q' { 'p' } else { 'q' });
        assert!(decode_enc(&enc).is_err());
    }

    #[test]
    fn fingerprint_grouping() {
        assert_eq!(
            fingerprint([0x19, 0xa4, 0x32, 0xb0, 0x40, 0xeb, 0x33, 0x24]),
            "19A4 32B0 40EB 3324"
        );
    }
}
