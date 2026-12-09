// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 空胶囊明文前缀的 golden 向量（阶段 2，QZSBOX-SPEC §12）。
//!
//! 判据与其他 golden 相同：**同样的输入，任何平台都必须产出逐字节相同的 176 B**。
//! 文件头部的参数行是它的输入，hex 段是它的字节。
//!
//! 重新生成（只在格式有意变更时做，并同步 docs/QZSBOX-SPEC.md）：
//! ```text
//! cargo run -p qzsbox-format --example capsule_prefix_hex \
//!   > crates/qzsbox-format/tests/data/empty-capsule.prefix.hex
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qzsbox_format::{CapsuleLayout, Header, HeaderDraft, PREFIX_LEN, SlotDraft};

struct Golden {
    plaintext_len: u64,
    meta_len: u16,
    recipient_tag: [u8; 8],
    ephemeral_pub: [u8; 32],
    wrap_nonce: [u8; 24],
    bytes: Vec<u8>,
}

fn fixed<const N: usize>(hex: &str) -> [u8; N] {
    let raw = unhex(hex);
    assert_eq!(raw.len(), N, "字段长度应为 {N} 字节，实际 {}", raw.len());
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    out
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len() % 2, 0, "hex 长度必须是偶数");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("非法 hex"))
        .collect()
}

fn parse(text: &str) -> Golden {
    let mut plaintext_len = None;
    let mut meta_len = None;
    let mut recipient_tag = None;
    let mut ephemeral_pub = None;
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
            bytes.extend(
                line.split_whitespace()
                    .map(|t| u8::from_str_radix(t, 16).expect("非法 hex 字节")),
            );
            continue;
        }
        let (key, val) = line.split_once('=').expect("参数行必须形如 key=value");
        match key {
            "plaintext_len" => plaintext_len = Some(val.parse().expect("plaintext_len 必须是整数")),
            "meta_len" => meta_len = Some(val.parse().expect("meta_len 必须是整数")),
            "recipient_tag" => recipient_tag = Some(fixed::<8>(val)),
            "ephemeral_pub" => ephemeral_pub = Some(fixed::<32>(val)),
            "wrap_nonce" => wrap_nonce = Some(fixed::<24>(val)),
            other => panic!("golden 文件里有未知参数 {other:?}"),
        }
    }

    Golden {
        plaintext_len: plaintext_len.expect("缺少 plaintext_len="),
        meta_len: meta_len.expect("缺少 meta_len="),
        recipient_tag: recipient_tag.expect("缺少 recipient_tag="),
        ephemeral_pub: ephemeral_pub.expect("缺少 ephemeral_pub="),
        wrap_nonce: wrap_nonce.expect("缺少 wrap_nonce="),
        bytes,
    }
}

fn check(text: &str) {
    let g = parse(text);
    assert_eq!(g.bytes.len(), PREFIX_LEN, "golden 必须正好是 176 B");

    let header = HeaderDraft {
        plaintext_len: g.plaintext_len,
        meta_len: g.meta_len,
    };
    let slot = SlotDraft {
        recipient_tag: g.recipient_tag,
        ephemeral_pub: g.ephemeral_pub,
        wrap_nonce: g.wrap_nonce,
    };
    let mut built = Vec::with_capacity(PREFIX_LEN);
    built.extend_from_slice(&header.encode());
    built.extend_from_slice(&slot.encode());

    assert_eq!(&built[..], &g.bytes[..], "明文前缀与 golden 不一致");

    // 用读取端再核一次：格式自洽，且长度算术给出 192 B 的最小胶囊
    let h = Header::parse(&built).unwrap();
    h.validate().unwrap();
    let l = CapsuleLayout::new(h.plaintext_len(), h.meta_len()).unwrap();
    assert_eq!(l.total_len, 192);
    l.check_actual_len(192).unwrap();
}

#[test]
fn golden_empty_capsule_prefix() {
    check(include_str!("data/empty-capsule.prefix.hex"));
}
