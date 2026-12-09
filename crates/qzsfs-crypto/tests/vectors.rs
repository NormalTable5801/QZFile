// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 标准向量 + 往返 + 负向。向量出处写在每个用例的注释里——**不允许自证**。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use qzsfs_crypto::{
    BlockAad, BlockClass, ImageKeys, Key, QsError, SlotParams, dir_key, fold_ascii, open_data,
    open_meta, open_name, open_slot, seal_data, seal_meta, seal_name, seal_slot,
};

fn k(hex_str: &str) -> Key {
    let raw = hex::decode(hex_str).expect("固定向量");
    Key::from_bytes(raw.try_into().expect("32 B"))
}

/// NIST/McGrew-Viega AES-256-GCM：K=0^32、IV=0^12、明文为空 → tag `530f8afb…`。
/// 出处：NSS `bltest/tests/aes_gcm/test12.txt`（`E(K,Y0)` 一行即 tag）。
#[test]
fn gcm_256_empty_plaintext_tag() {
    let cipher = Aes256Gcm::new_from_slice(&[0u8; 32]).expect("32 B");
    let out = cipher
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload { msg: &[], aad: &[] },
        )
        .expect("加密空串");
    assert_eq!(hex::encode(out), "530f8afbc74536b9a963b4f1c4cb738b");
}

/// 同组第 13 例：明文 0^16 → C `cea7403d…`、T `d0d1c8a7…`
/// （T = GHASH `83de425c…` ⊕ `E(K,Y0)`，与 test13.txt 的两行自洽）。
#[test]
fn gcm_256_one_block() {
    let cipher = Aes256Gcm::new_from_slice(&[0u8; 32]).expect("32 B");
    let out = cipher
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: &[0u8; 16],
                aad: &[],
            },
        )
        .expect("加密 16 B");
    assert_eq!(hex::encode(&out[..16]), "cea7403d4d606b6e074ec5d3baf39d18");
    assert_eq!(hex::encode(&out[16..]), "d0d1c8a799996bf0265b98b5d48ab919");
}

/// RFC 5297 A.2（带 nonce 的子模式，三条 header）：钉住 AES-SIV-CMAC-256 的实现。
///
/// 为什么不钉 A.1：那份向量的明文是 14 B，而 S2V 要求至少 16 B（RFC 5297 §2.4），
/// 本项目对短名的契约是"补 0 到 16 B 再 SIV"（见 `name.rs`），两者算出来的不是
/// 同一个函数——把 A.1 的字节硬塞进来只能证明"我们没按契约办事"。所以短名另有用例。
#[test]
fn siv_rfc5297_a2() {
    use aes_siv::KeyInit;
    use aes_siv::siv::Aes128Siv;

    let key = hex::decode("7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f")
        .expect("key");
    let ad1 = hex::decode(concat!(
        "00112233445566778899aabbccddeeff",
        "deaddadadeaddadaffeeddccbbaa9988",
        "7766554433221100"
    ))
    .expect("ad1");
    let ad2 = hex::decode("102030405060708090a0").expect("ad2");
    let nonce = hex::decode("09f911029d74e35bd84156c5635688c0").expect("nonce");
    let pt = hex::decode(concat!(
        "7468697320697320736f6d6520706c61",
        "696e7465787420746f20656e63727970",
        "74207573696e67205349562d414553"
    ))
    .expect("pt");

    let mut siv = Aes128Siv::new_from_slice(&key).expect("32 B key");
    let out = siv.encrypt([&ad1, &ad2, &nonce], &pt).expect("SIV");
    assert_eq!(
        hex::encode(&out),
        concat!(
            "7bdb6e3b432667eb06f4d14bff2fbd0f",
            "cb900f2fddbe404326601965c889bf17",
            "dba77ceb094fa663b7a3f748ba8af829",
            "ea64ad544a272e9c485b62a3fd5c0d"
        )
    );
}

/// 短名契约：`n < 16` 时补 0 到 16 B，输出固定 32 B，且能原样解回。
#[test]
fn short_names_are_padded_to_16() {
    let key = k("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    let ad = [0u8; 12];
    for name in [&b"."[..], &b".."[..], b"a", b"readme"] {
        let sealed = seal_name(&key, &ad, name).expect("封短名");
        assert_eq!(sealed.len(), 32, "短名输出固定 32 B");
        assert_eq!(
            open_name(&key, &ad, &sealed, name.len()).expect("解短名"),
            name
        );
    }
}

#[test]
fn name_roundtrip_and_tamper() {
    let key = k("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let ad = [0u8; 12];
    let name = "项目计划书 v2.odt".as_bytes();
    let sealed = seal_name(&key, &ad, name).expect("封");
    assert_eq!(sealed.len(), name.len() + 16);
    assert_eq!(open_name(&key, &ad, &sealed, name.len()).expect("开"), name);

    let mut bad = sealed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(open_name(&key, &ad, &bad, name.len()), Err(QsError::Auth));

    // 换 AAD（父目录不同）也必须解不开
    let mut other_ad = [0u8; 12];
    other_ad[0] = 1;
    assert_eq!(
        open_name(&key, &other_ad, &sealed, name.len()),
        Err(QsError::Auth)
    );
}

#[test]
fn fold_ascii_is_case_only() {
    assert_eq!(fold_ascii(b"AbC-x_1"), b"abc-x_1");
    assert_eq!(fold_ascii("中文A".as_bytes()), "中文a".as_bytes());
    let key = k("ff00000000000000000000000000000000000000000000000000000000000001");
    let ad = [0u8; 12];
    assert_eq!(
        dir_key(&key, &ad, b"README.md").expect("k1"),
        dir_key(&key, &ad, b"readme.md").expect("k2")
    );
    assert_ne!(
        dir_key(&key, &ad, b"README.md").expect("k1"),
        dir_key(&key, &ad, b"README.rst").expect("k3")
    );
    let mut ad2 = ad;
    ad2[11] = 1;
    assert_ne!(
        dir_key(&key, &ad, b"README.md").expect("k1"),
        dir_key(&key, &ad2, b"README.md").expect("k4")
    );
}

#[test]
fn slot_roundtrip() {
    let dek = k("112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00");
    let salt = [0x42u8; 32];
    let slot = seal_slot(&dek, b"correct horse", &salt, SlotParams::TEST).expect("封槽");
    assert_eq!(slot.len(), 128);
    assert_eq!(slot[0], 0);
    assert_eq!(slot[1], 0);
    assert_eq!(&slot[16..48], &salt);
    assert_eq!(&slot[120..], &[0u8; 8]);
    let back = open_slot(&slot, b"correct horse").expect("解槽");
    assert_eq!(back.as_bytes(), dek.as_bytes());
}

#[test]
fn slot_wrong_password_and_tamper_are_unlock() {
    let dek = k("00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff");
    let salt = [7u8; 32];
    let slot = seal_slot(&dek, b"pw", &salt, SlotParams::TEST).expect("封槽");

    assert_eq!(open_slot(&slot, b"pw "), Err(QsError::Unlock));

    // 改 salt → hmac 先炸
    let mut s1 = slot;
    s1[16] ^= 0xff;
    assert_eq!(open_slot(&s1, b"pw"), Err(QsError::Unlock));

    // 改 KDF 参数（m_cost 加倍）→ hmac 也覆盖它
    let mut s2 = slot;
    s2[4] = s2[4].wrapping_add(1);
    assert_eq!(open_slot(&s2, b"pw"), Err(QsError::Unlock));

    // 只改 hmac 尾字节
    let mut s3 = slot;
    s3[119] ^= 1;
    assert_eq!(open_slot(&s3, b"pw"), Err(QsError::Unlock));
}

#[test]
fn slot_rejects_unknown_type_and_reserved() {
    let dek = k("0f".repeat(32).as_str());
    let slot = seal_slot(&dek, b"pw", &[1u8; 32], SlotParams::TEST).expect("封槽");

    let mut keyfile_slot = slot;
    keyfile_slot[0] = 1; // 密钥文件槽：本 crate 不做，交上层
    assert_eq!(open_slot(&keyfile_slot, b"pw"), Err(QsError::Format));

    let mut bad_kdf = slot;
    bad_kdf[1] = 9;
    assert_eq!(open_slot(&bad_kdf, b"pw"), Err(QsError::Format));

    let mut reserved = slot;
    reserved[2] = 1;
    assert_eq!(open_slot(&reserved, b"pw"), Err(QsError::Format));
}

#[test]
fn image_keys_are_distinct_and_image_bound() {
    let dek = k("aa".repeat(32).as_str());
    let a = ImageKeys::derive(&dek, &[0u8; 16]);
    let b = ImageKeys::derive(&dek, &[1u8; 16]);
    assert_ne!(a.k_data.as_bytes(), a.k_meta.as_bytes());
    assert_ne!(a.k_name.as_bytes(), a.k_mac.as_bytes());
    assert_ne!(a.k_data.as_bytes(), b.k_data.as_bytes());
}

#[test]
fn data_block_roundtrip_and_tamper() {
    let dek = k("bb".repeat(32).as_str());
    let keys = ImageKeys::derive(&dek, &[9u8; 16]);
    let aad = BlockAad {
        block_id: 42,
        class: BlockClass::Data,
    };
    let nonce = [3u8; 12];
    let mut plain = [0u8; 4096];
    for (i, b) in plain.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let (ct, tag) = seal_data(&keys.k_data, &nonce, aad, &plain).expect("封块");
    assert_ne!(&ct[..], &plain[..]);
    assert_eq!(
        open_data(&keys.k_data, &nonce, aad, &ct, &tag).expect("解块"),
        plain
    );

    let mut bad_tag = tag;
    bad_tag[0] ^= 1;
    assert_eq!(
        open_data(&keys.k_data, &nonce, aad, &ct, &bad_tag),
        Err(QsError::Auth)
    );

    // AAD 只绑块号与类别：换块号必须解不开（`epoch` 已不在 AAD 里，见 §6.5.1 方案 A）
    let mut other_block = aad;
    other_block.block_id += 1;
    assert_eq!(
        open_data(&keys.k_data, &nonce, other_block, &ct, &tag),
        Err(QsError::Auth)
    );

    let mut wrong_class = aad;
    wrong_class.class = BlockClass::Meta;
    assert_eq!(
        open_data(&keys.k_data, &nonce, wrong_class, &ct, &tag),
        Err(QsError::Auth)
    );
}

#[test]
fn meta_block_layout_and_roundtrip() {
    let dek = k("cc".repeat(32).as_str());
    let keys = ImageKeys::derive(&dek, &[0u8; 16]);
    let aad = BlockAad {
        block_id: 3,
        class: BlockClass::Meta,
    };
    let nonce = [0x5au8; 12];
    let plain = [0x11u8; qzsfs_crypto::META_PLAIN_LEN];
    let block = seal_meta(&keys.k_meta, &nonce, aad, &plain).expect("封元数据");
    assert_eq!(block.len(), 4096);
    assert_eq!(&block[..12], &nonce);
    assert_eq!(
        open_meta(&keys.k_meta, &block, aad).expect("解元数据"),
        plain
    );

    let mut bad = block;
    bad[4095] ^= 1;
    assert_eq!(open_meta(&keys.k_meta, &bad, aad), Err(QsError::Auth));
    assert_eq!(
        seal_meta(&keys.k_meta, &nonce, aad, &plain[..100]),
        Err(QsError::Format)
    );
}

#[test]
fn error_codes_match_errors_md() {
    assert_eq!(QsError::Unlock.exit_code(), 5);
    assert_eq!(QsError::Auth.exit_code(), 3);
    assert_eq!(QsError::Format.exit_code(), 6);
    assert_eq!(QsError::Params.exit_code(), 6);
}
