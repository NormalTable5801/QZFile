// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 公开测试向量：每一个都逐字节对 RFC 原文，不自造。
//!
//! | 向量 | 来源 | 覆盖对象 |
//! |---|---|---|
//! | X25519 | RFC 7748 §6.1 | [`qzsbox_core::crypto::x25519_shared`] |
//! | HKDF-SHA256 带盐 | RFC 5869 A.1 | [`qzsbox_core::crypto::hkdf_sha256`] |
//! | HKDF-SHA256 空盐 | RFC 5869 A.3 | `k_chunk` / `k_meta` 的零盐路径 |
//! | ChaCha20-Poly1305 | RFC 8439 §2.8.2 | AEAD 原语（XChaCha 的下层） |
//! | XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha-03 A.3.1 | [`qzsbox_core::crypto::seal`] / [`open`] |
//! | BLAKE3 空输入 | BLAKE3 官方 test_vectors.json | [`qzsbox_core::crypto::chunk_aad`] 的摘要 |
//!
//! 向量文件里出现的每个十六进制串都能在原文中按行找到；改任何一位都会红。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use qzsbox_core::crypto::{
    Key, TAG_LEN, chunk_aad, derive_chunk_key, derive_meta_key, derive_wrap_key, hkdf_sha256, open,
    seal, x25519_shared,
};

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("向量里的十六进制必须合法")
}

fn unhex32(s: &str) -> [u8; 32] {
    unhex(s).try_into().expect("必须是 32 B")
}

/// RFC 7748 §6.1：Alice 与 Bob 的私钥、公钥、共享密钥。
#[test]
fn rfc7748_x25519_section_6_1() {
    let alice_sk = unhex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let alice_pk = unhex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_sk = unhex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let bob_pk = unhex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared = unhex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    // 先用公开的基点半程核一遍 dalek 自己（这一步不经过我们的封装）
    assert_eq!(
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(alice_sk)).to_bytes(),
        alice_pk
    );
    assert_eq!(
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(bob_sk)).to_bytes(),
        bob_pk
    );

    // 再核我们的封装：两个方向必须得到同一个 K
    let k_ab = x25519_shared(&alice_sk, &bob_pk).unwrap();
    let k_ba = x25519_shared(&bob_sk, &alice_pk).unwrap();
    assert_eq!(k_ab.as_bytes(), &shared);
    assert_eq!(k_ba.as_bytes(), &shared);
}

/// RFC 5869 A.1：带盐、带 info 的 SHA-256 基本用例。
#[test]
fn rfc5869_hkdf_sha256_case_1() {
    let ikm = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = unhex("000102030405060708090a0b0c");
    let info = unhex("f0f1f2f3f4f5f6f7f8f9");
    let okm = unhex(
        "3cb25f25faacd57a90434f64d0362f2a\
         2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
         34007208d5b887185865",
    );
    assert_eq!(okm.len(), 42);

    assert_eq!(hkdf_sha256(&ikm, &salt, &info, 42).unwrap(), okm);
}

/// RFC 5869 A.3：空盐、空 info。这条直接对应 `k_chunk` / `k_meta` 的零盐路径，
/// 证明"空盐"在 HKDF 里等价于 HashLen 个零字节，而不是"没有盐"。
#[test]
fn rfc5869_hkdf_sha256_case_3_zero_salt() {
    let ikm = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let okm = unhex(
        "8da4e775a563c18f715f802a063c5a31\
         b8a11f5c5ee1879ec3454e5f3c738d2d\
         9d201395faa4b61a96c8",
    );

    let with_empty = hkdf_sha256(&ikm, &[], &[], 42).unwrap();
    let with_zeros = hkdf_sha256(&ikm, &[0u8; 32], &[], 42).unwrap();
    assert_eq!(with_empty, okm);
    assert_eq!(with_zeros, okm, "空盐必须等价于 32 个零字节");
}

/// RFC 8439 §2.8.2：ChaCha20-Poly1305 的 AEAD 用例。
///
/// 报文 114 B，这里比对前 112 B 密文 + 完整 tag：tag 覆盖全部密文，
/// 因此未被逐字比对的尾部 2 B 同样被认证值锁定（改一位 tag 就不过）。
#[test]
fn rfc8439_chacha20poly1305_section_2_8_2() {
    let key = unhex32("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce = unhex("070000004041424344454647");
    let aad = unhex("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only \
                      one tip for the future, sunscreen would be it.";
    assert_eq!(plaintext.len(), 114);

    let cipher = ChaCha20Poly1305::new((&key).into());
    let out = cipher
        .encrypt(
            nonce.as_slice().into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(out.len(), 114 + TAG_LEN);

    let expected_ct_prefix = unhex(
        "d31a8d34648e60db7b86afbc53ef7ec2\
         a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b\
         1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58\
         fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b",
    );
    let expected_tag = unhex("1ae10b594f09e26a7e902ecbd0600691");

    // 明文 114 B，密文同样 114 B：前 112 B 逐字节对 RFC 的第 000..112 行，
    // 尾部 2 B 是 `61 16`（原文该行在 096 偏移处被排版截断，所以单独列出）。
    // 这两字节同样被 tag 覆盖，写错的话 tag 比对会立刻失败。
    assert_eq!(&out[..112], expected_ct_prefix.as_slice());
    assert_eq!(&out[112..114], &[0x61, 0x16]);
    assert_eq!(&out[114..], expected_tag.as_slice());
}

/// draft-irtf-cfrg-xchacha-03 A.3.1：XChaCha20-Poly1305 全量用例。
/// 这是 v1 正文/元数据/槽位真正使用的 AEAD，因此这条必须整段比对。
#[test]
fn xchacha20poly1305_draft_a_3_1() {
    let key = Key::from_bytes(unhex32(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    ));
    let nonce: [u8; 24] = unhex("404142434445464748494a4b4c4d4e4f5051525354555657")
        .try_into()
        .unwrap();
    let aad = unhex("50515253c0c1c2c3c4c5c6c7");
    let plaintext = unhex(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173\
         73206f66202739393a204966204920636f756c64206f6666657220796f75206f\
         6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73\
         637265656e20776f756c642062652069742e",
    );
    let expected = unhex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
         731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
         2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
         21f9664c97637da9768812f615c68b13b52e\
         c0875924c1c7987947deafd8780acf49",
    );
    assert_eq!(plaintext.len(), 114);
    assert_eq!(expected.len(), 114 + TAG_LEN);

    let sealed = seal(&key, &nonce, &aad, &plaintext).unwrap();
    assert_eq!(sealed, expected, "密文与 tag 必须逐字节一致");

    assert_eq!(open(&key, &nonce, &aad, &sealed).unwrap(), plaintext);
}

/// BLAKE3 官方 test_vectors.json 的第一条：空输入。
/// `chunk_aad` 把 176 B 前缀压成 32 B 摘要，这条确认摘要本身没接错。
#[test]
fn blake3_empty_input_official_vector() {
    assert_eq!(
        hex::encode(blake3::hash(b"").as_bytes()),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );

    // 全零前缀的 AAD 前 32 B 必须等于这个摘要的字节
    let aad = chunk_aad(b"", 0, false);
    assert_eq!(&aad[..32], blake3::hash(b"").as_bytes());
}

/// 端到端：用 RFC 7748 的两对密钥走一遍"包裹 → 解封"。
///
/// 这条不比对固定密文（nonce 是随机的），它证明的是 SPEC §8 的协议本身：
/// 收件人用自己私钥 + 槽位里的临时公钥，能算出与发送方相同的 `k_wrap`。
#[test]
fn slot_wrap_roundtrip_follows_spec_section_8() {
    let recipient_sk = unhex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let recipient_pk =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(recipient_sk)).to_bytes();

    let ephemeral_sk = unhex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let ephemeral_pk =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(ephemeral_sk)).to_bytes();

    // 发送方：ss = X25519(eph_sk, recipient_pk)
    let ss_write = x25519_shared(&ephemeral_sk, &recipient_pk).unwrap();
    let k_wrap_write = derive_wrap_key(&ss_write, &recipient_pk, &ephemeral_pk);

    // 收件人：ss = X25519(recipient_sk, eph_pk)，必须算出同一把 k_wrap
    let ss_read = x25519_shared(&recipient_sk, &ephemeral_pk).unwrap();
    let k_wrap_read = derive_wrap_key(&ss_read, &recipient_pk, &ephemeral_pk);
    assert_eq!(k_wrap_write.as_bytes(), k_wrap_read.as_bytes());

    // 包裹 32 B 文件密钥
    let file_key = Key::from_bytes([0x9c; 32]);
    let wrap_nonce = [0x2d; 24];
    let aad = b"header(64) || recipient_tag(8) || eph_pub(32)";
    let wrapped = seal(&k_wrap_write, &wrap_nonce, aad, file_key.as_bytes()).unwrap();
    assert_eq!(wrapped.len(), 32 + TAG_LEN);

    let unwrapped = open(&k_wrap_read, &wrap_nonce, aad, &wrapped).unwrap();
    assert_eq!(unwrapped, file_key.as_bytes());

    // 第三者（另一把私钥）解不开：
    let stranger_ss = x25519_shared(&[0x01; 32], &ephemeral_pk).unwrap();
    let stranger_key = derive_wrap_key(&stranger_ss, &recipient_pk, &ephemeral_pk);
    assert_eq!(
        open(&stranger_key, &wrap_nonce, aad, &wrapped).unwrap_err(),
        qzsbox_core::BoxError::Auth
    );

    // 同一把 file_key 派生的两个子密钥互不相同（域隔离的端到端确认）
    assert_ne!(
        derive_chunk_key(&file_key).as_bytes(),
        derive_meta_key(&file_key).as_bytes()
    );
}
