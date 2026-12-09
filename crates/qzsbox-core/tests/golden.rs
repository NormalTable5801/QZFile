// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 192 B 空胶囊的整段 golden（QZSBOX-SPEC §12）。
//!
//! 与前三条 golden 不同，这一条跨进了密码学：末 16 B 是 XChaCha20-Poly1305 的 tag，
//! 因此它同时钉住了三件事：布局、`k_wrap` 的派生（salt 绑两端公钥）、以及空文件的
//! "一条 0 长度记录"写法。任何一个环节改动，192 B 都会变。
//!
//! 判据：**同样的输入，任何平台都必须产出逐字节相同的 192 B**。
//! 文件头部的参数行就是输入，hex 段就是字节。
//!
//! 重新生成（只在格式有意变更时做，并同步 docs/QZSBOX-SPEC.md）：
//! ```text
//! cargo run -p qzsbox-core --example empty_capsule_hex \
//!   > crates/qzsbox-core/tests/data/empty-capsule.192.hex
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;

use qzsbox_core::crypto::Key;
use qzsbox_core::{Identity, Meta, SealSecrets, inspect, open, seal};
use qzsbox_format::PREFIX_LEN;
use x25519_dalek::{PublicKey, StaticSecret};

struct Golden {
    plaintext_len: u64,
    meta_len: u16,
    recipient_secret: [u8; 32],
    sign_public: [u8; 32],
    file_key: [u8; 32],
    ephemeral_secret: [u8; 32],
    wrap_nonce: [u8; 24],
    bytes: Vec<u8>,
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len() % 2, 0, "hex 长度必须是偶数");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("非法 hex"))
        .collect()
}

fn fixed<const N: usize>(hex: &str) -> [u8; N] {
    let raw = unhex(hex);
    assert_eq!(raw.len(), N, "字段应为 {N} 字节，实际 {}", raw.len());
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    out
}

fn parse(text: &str) -> Golden {
    let mut plaintext_len = None;
    let mut meta_len = None;
    let mut recipient_secret = None;
    let mut sign_public = None;
    let mut file_key = None;
    let mut ephemeral_secret = None;
    let mut wrap_nonce = None;
    let mut in_hex = false;
    let mut bytes = Vec::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            in_hex |= line.contains("--- hex ---");
            continue;
        }
        if in_hex {
            bytes.extend(unhex(line));
            continue;
        }
        let (key, value) = line.split_once('=').expect("参数行必须是 k=v");
        match key {
            "plaintext_len" => plaintext_len = Some(value.parse().unwrap()),
            "meta_len" => meta_len = Some(value.parse().unwrap()),
            "recipient_secret" => recipient_secret = Some(fixed::<32>(value)),
            "sign_public" => sign_public = Some(fixed::<32>(value)),
            "file_key" => file_key = Some(fixed::<32>(value)),
            "ephemeral_secret" => ephemeral_secret = Some(fixed::<32>(value)),
            "wrap_nonce" => wrap_nonce = Some(fixed::<24>(value)),
            other => panic!("未知参数 {other}"),
        }
    }

    Golden {
        plaintext_len: plaintext_len.expect("缺 plaintext_len"),
        meta_len: meta_len.expect("缺 meta_len"),
        recipient_secret: recipient_secret.expect("缺 recipient_secret"),
        sign_public: sign_public.expect("缺 sign_public"),
        file_key: file_key.expect("缺 file_key"),
        ephemeral_secret: ephemeral_secret.expect("缺 ephemeral_secret"),
        wrap_nonce: wrap_nonce.expect("缺 wrap_nonce"),
        bytes,
    }
}

fn identity_from(g: &Golden) -> Identity {
    Identity {
        enc_secret: g.recipient_secret,
        enc_public: PublicKey::from(&StaticSecret::from(g.recipient_secret)).to_bytes(),
        sign_public: g.sign_public,
    }
}

#[test]
fn empty_capsule_golden_is_192_bytes_and_reproducible() {
    let text = include_str!("data/empty-capsule.192.hex");
    let g = parse(text);

    assert_eq!(g.bytes.len(), 192, "SPEC §12：最小胶囊是 64 + 112 + 16");
    assert_eq!(g.plaintext_len, 0);
    assert_eq!(g.meta_len, 0);

    let identity = identity_from(&g);
    let mut out = Vec::new();
    seal(
        &mut Cursor::new(Vec::<u8>::new()),
        &mut out,
        &identity.recipient(),
        g.plaintext_len,
        None::<&Meta>,
        &SealSecrets {
            file_key: Key::from_bytes(g.file_key),
            ephemeral_secret: g.ephemeral_secret,
            wrap_nonce: g.wrap_nonce,
        },
    )
    .unwrap();

    assert_eq!(out, g.bytes, "重新生成的 192 B 必须与 golden 逐字节相同");

    // 反向：golden 本身要能解开成空文件
    let mut plain = Vec::new();
    let summary = open(
        &mut Cursor::new(&g.bytes),
        g.bytes.len() as u64,
        &mut plain,
        &identity,
    )
    .unwrap();
    assert!(plain.is_empty());
    assert_eq!(summary.plaintext_len, 0);
    assert!(summary.meta.is_none());

    // inspect 不需要任何密钥，也要算出同样的总长
    let info = inspect(&g.bytes[..PREFIX_LEN], g.bytes.len() as u64).unwrap();
    assert_eq!(info.total_len, 192);
    assert_eq!(info.n_chunks, 1);
    assert_eq!(info.recipient_tag, identity.tag());
}
