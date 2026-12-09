// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 空卷明文头的 golden 向量（阶段 2，SPEC §3）。
//!
//! 判据只有一句：**同样的输入，任何平台都必须产出逐字节相同的 1096 B**。
//! 所以这里不写任何期望值——`tests/data/*.hex` 文件本身就是断言，
//! 文件头部的 `uuid` / `total_blocks` / `sb_seq` / `sb_nonce` 四行是它的输入。
//!
//! 跨平台用法：两端各跑一次 `cargo test -p qzsfs-format`；任一端字节不同，
//! 这里先红，而不是等到挂载或 `fsck` 才红。
//!
//! 重新生成（只在格式有意变更时做，并同步 docs/SPEC.md）：
//! ```text
//! cargo run -p qzsfs-format --example header_hex -- 8GiB \
//!   > crates/qzsfs-format/tests/data/empty-8gib.header.hex
//! ```

// 测试里失败就该直接 panic：这里断言的是"字节必须相等"，没有可恢复路径。
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qzsfs_format::{HeaderDraft, Layout, PlainHeader, SB_HEADER_LEN};

struct Golden {
    image_uuid: [u8; 16],
    total_blocks: u64,
    sb_seq: u64,
    sb_nonce: [u8; 12],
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
    let mut image_uuid = None;
    let mut total_blocks = None;
    let mut sb_seq = None;
    let mut sb_nonce = None;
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
            "uuid" => image_uuid = Some(fixed::<16>(val)),
            "sb_nonce" => sb_nonce = Some(fixed::<12>(val)),
            "total_blocks" => total_blocks = Some(val.parse().expect("total_blocks 必须是整数")),
            "sb_seq" => sb_seq = Some(val.parse().expect("sb_seq 必须是整数")),
            other => panic!("golden 文件里有未知参数 {other:?}"),
        }
    }

    Golden {
        image_uuid: image_uuid.expect("缺少 uuid="),
        total_blocks: total_blocks.expect("缺少 total_blocks="),
        sb_seq: sb_seq.expect("缺少 sb_seq="),
        sb_nonce: sb_nonce.expect("缺少 sb_nonce="),
        bytes,
    }
}

fn check(text: &str) {
    let g = parse(text);
    assert_eq!(g.bytes.len(), SB_HEADER_LEN, "golden 必须正好是明文头长度");

    let layout = Layout::from_total_blocks(g.total_blocks).expect("golden 的容量不合法");
    let draft = HeaderDraft {
        image_uuid: g.image_uuid,
        total_blocks: g.total_blocks,
        sb_seq: g.sb_seq,
        sb_nonce: g.sb_nonce,
    };
    let block = draft.encode();

    assert_eq!(
        &block[..SB_HEADER_LEN],
        &g.bytes[..],
        "明文头与 golden 不一致：要么改了布局，要么两端产出不同"
    );
    assert!(
        block[SB_HEADER_LEN..].iter().all(|&b| b == 0),
        "tag 与加密体必须留空给 crypto"
    );

    let h = PlainHeader::parse(&block).unwrap();
    h.validate().unwrap();
    assert_eq!(h.total_blocks(), layout.total_blocks);
    assert_eq!(h.aad().len(), SB_HEADER_LEN);
}

#[test]
fn golden_empty_8gib() {
    check(include_str!("data/empty-8gib.header.hex"));
}

#[test]
fn golden_empty_64mib() {
    check(include_str!("data/empty-64mib.header.hex"));
}
