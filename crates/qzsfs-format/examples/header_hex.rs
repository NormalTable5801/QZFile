// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 生成 golden 明文头 hexdump（阶段 2 的 golden 向量，SPEC §3）。
//!
//! 用法（仓库根）：
//! ```text
//! cargo run -p qzsfs-format --example header_hex -- 8GiB \
//!   > crates/qzsfs-format/tests/data/empty-8gib.header.hex
//! ```
//! 只打印 `0..1096` 那段 AAD（tag 与加密体本该全 0，不重复打印）。
//! 文件头部的 `uuid=` / `total_blocks=` / `sb_seq=` / `sb_nonce=` 四行是这一份
//! golden 的输入，`tests/golden.rs` 按它们重建同一份草稿：输入与字节放在一起，
//! 就不会出现"改了生成器、却不知道文件对应哪组输入"的情况。

// 只给开发者手动运行的生成器：参数错了就应该立刻炸，不需要错误处理路径。
#![allow(clippy::panic, clippy::expect_used)]

use qzsfs_format::{HeaderDraft, Layout, SB_HEADER_LEN};

/// 固定的 uuid 与 nonce：golden 的输入必须写死在文件里，不能用随机数。
const UUID: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const SEQ: u64 = 1;
const NONCE: [u8; 12] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
];

fn main() {
    let arg = qz_cli_support::args()
        .into_iter()
        .next()
        .unwrap_or_else(|| "8GiB".to_owned());
    let size = parse_size(&arg);
    let layout = Layout::from_size_bytes(size).expect("容量不在建卷区间内");
    let draft = HeaderDraft {
        image_uuid: UUID,
        total_blocks: layout.total_blocks,
        sb_seq: SEQ,
        sb_nonce: NONCE,
    };
    let block = draft.encode();

    println!("# QZSFS 空卷明文头 golden（SPEC §3，0..{SB_HEADER_LEN}）");
    println!("# 重新生成：cargo run -p qzsfs-format --example header_hex -- {arg}");
    println!("uuid={}", hex(&UUID));
    println!("total_blocks={}", layout.total_blocks);
    println!("sb_seq={SEQ}");
    println!("sb_nonce={}", hex(&NONCE));
    println!("# --- hex ---");
    for chunk in block[..SB_HEADER_LEN].chunks(32) {
        let line: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        println!("{}", line.join(" "));
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 只认 `64MiB` / `8GiB` 这种写法，避免把 `8G` 解释成 8e9。
fn parse_size(s: &str) -> u64 {
    let s = s.trim();
    let (num, shift) = if let Some(n) = s.strip_suffix("MiB") {
        (n, 20)
    } else if let Some(n) = s.strip_suffix("GiB") {
        (n, 30)
    } else {
        panic!("只支持 MiB / GiB，收到 {s:?}");
    };
    let n: u64 = num.trim().parse().expect("容量前缀必须是数字");
    n << shift
}
