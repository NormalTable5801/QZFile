// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! superblock 明文体的模糊测试目标。
//!
//! 体本身在 AEAD 之内，正常情况下攻击者改不动；但「用户拿到卷与口令」是真实场景
//! （别人递给你一个卷），这时体内字节完全由对方决定，必须自己扛住。

#![no_main]

use libfuzzer_sys::fuzz_target;
use qzsfs_format::{BODY_PLAIN_LEN, SuperblockBody};

fuzz_target!(|data: &[u8]| {
    if data.len() < BODY_PLAIN_LEN {
        return;
    }
    let mut buf = [0u8; BODY_PLAIN_LEN];
    buf.copy_from_slice(&data[..BODY_PLAIN_LEN]);

    let Ok(body) = SuperblockBody::parse(&buf) else {
        return;
    };

    // 编解码必须互为逆运算：否则同一条链上「写进去」和「读出来」会分叉。
    let re = body.encode();
    let body2 = SuperblockBody::parse(&re).expect("parse 放行的体必须能再编码后再解");
    assert_eq!(re, body2.encode(), "体解析与编码不互为逆运算");
});
