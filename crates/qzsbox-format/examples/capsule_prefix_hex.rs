// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 生成空胶囊明文前缀（176 B）的 golden hexdump（QZSBOX-SPEC §12）。
//!
//! 用法（仓库根）：
//! ```text
//! cargo run -p qzsbox-format --example capsule_prefix_hex \
//!   > crates/qzsbox-format/tests/data/empty-capsule.prefix.hex
//! ```
//! 只打印 Header(64) + Slot(112)；Slot 的 `wrapped_file_key` 与正文 tag 是
//! 密码学产物，等阶段 3 用固定密钥生成后再钉。

// 只给开发者手动运行的生成器：参数错了就应该立刻炸。
#![allow(clippy::panic, clippy::expect_used)]

use qzsbox_format::{HeaderDraft, PREFIX_LEN, SlotDraft};

/// 收件人指纹用设计文档里的示例值（`19A4 32B0 40EB 3324`），便于人工对照。
const RECIPIENT_TAG: [u8; 8] = [0x19, 0xa4, 0x32, 0xb0, 0x40, 0xeb, 0x33, 0x24];

fn main() {
    let mut eph = [0u8; 32];
    for (i, b) in eph.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut nonce = [0u8; 24];
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = 0x20 + i as u8;
    }

    let header = HeaderDraft {
        plaintext_len: 0,
        meta_len: 0,
    };
    let slot = SlotDraft {
        recipient_tag: RECIPIENT_TAG,
        ephemeral_pub: eph,
        wrap_nonce: nonce,
    };

    let mut buf = [0u8; PREFIX_LEN];
    buf[..64].copy_from_slice(&header.encode());
    buf[64..].copy_from_slice(&slot.encode());

    println!("# QZSBOX 空胶囊明文前缀 golden（SPEC §12，0..{PREFIX_LEN}）");
    println!("# 重新生成：cargo run -p qzsbox-format --example capsule_prefix_hex");
    println!("plaintext_len=0");
    println!("meta_len=0");
    println!("recipient_tag={}", hex(&RECIPIENT_TAG));
    println!("ephemeral_pub={}", hex(&eph));
    println!("wrap_nonce={}", hex(&nonce));
    println!("# --- hex ---");
    for chunk in buf.chunks(32) {
        let line: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        println!("{}", line.join(" "));
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
