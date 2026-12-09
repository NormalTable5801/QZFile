// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 生成 192 B 空胶囊的 golden（QZSBOX-SPEC §12 的最后一行欠账）。
//!
//! 用法（仓库根）：
//! ```text
//! cargo run -p qzsbox-core --example empty_capsule_hex \
//!   > crates/qzsbox-core/tests/data/empty-capsule.192.hex
//! ```
//!
//! 三个秘密 + 收件人密钥全部写死，所以整条 192 B（含末 16 B tag）可复现。

// 只给开发者手动运行的生成器：参数错了就应该立刻炸。
#![allow(clippy::panic, clippy::expect_used)]

use std::io::Cursor;

use qzsbox_core::crypto::Key;
use qzsbox_core::{Identity, SealSecrets, seal};
use x25519_dalek::{PublicKey, StaticSecret};

const RECIPIENT_SECRET: [u8; 32] = [0x22; 32];
const SIGN_PUBLIC: [u8; 32] = [0x44; 32];
const FILE_KEY: [u8; 32] = [0x11; 32];
const EPHEMERAL_SECRET: [u8; 32] = [0x33; 32];
const WRAP_NONCE: [u8; 24] = [0x55; 24];

fn main() {
    let public = PublicKey::from(&StaticSecret::from(RECIPIENT_SECRET)).to_bytes();
    let identity = Identity {
        enc_secret: RECIPIENT_SECRET,
        enc_public: public,
        sign_public: SIGN_PUBLIC,
    };

    let mut out = Vec::new();
    seal(
        &mut Cursor::new(Vec::<u8>::new()),
        &mut out,
        &identity.recipient(),
        0,
        None,
        &SealSecrets {
            file_key: Key::from_bytes(FILE_KEY),
            ephemeral_secret: EPHEMERAL_SECRET,
            wrap_nonce: WRAP_NONCE,
        },
    )
    .expect("空胶囊必须能建出来");

    println!("# QZSBOX 空胶囊 golden（SPEC §12：header 64 + slot 112 + tag 16 = 192 B）");
    println!("# 重新生成：cargo run -p qzsbox-core --example empty_capsule_hex");
    println!("plaintext_len=0");
    println!("meta_len=0");
    println!(
        "recipient_secret={}",
        RECIPIENT_SECRET
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    println!(
        "sign_public={}",
        SIGN_PUBLIC
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    println!(
        "file_key={}",
        FILE_KEY
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    println!(
        "ephemeral_secret={}",
        EPHEMERAL_SECRET
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    println!(
        "wrap_nonce={}",
        WRAP_NONCE
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    println!("# --- hex ---");
    for chunk in out.chunks(16) {
        let line: String = chunk.iter().map(|b| format!("{b:02x}")).collect();
        println!("{line}");
    }
}
