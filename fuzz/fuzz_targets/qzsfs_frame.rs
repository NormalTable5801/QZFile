// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 日志帧解码的模糊测试目标。
//!
//! 固定一把 MAC 密钥是刻意的：没有密钥的攻击者会在 HMAC 上直接被拒，测不到后面
//! 的解析路径。而「帧被改过但 MAC 仍然对」这张表必须自己站得住——恢复时读到的
//! 每一帧都可能来自一个断电瞬间的半写扇区。

#![no_main]

use libfuzzer_sys::fuzz_target;
use qzsfs_crypto::Key;
use qzsfs_journal::{FRAME_LEN, Frame};

fuzz_target!(|data: &[u8]| {
    if data.len() < FRAME_LEN {
        return;
    }
    let mut buf = [0u8; FRAME_LEN];
    buf.copy_from_slice(&data[..FRAME_LEN]);

    let k = Key::from_bytes([0x5a; 32]);
    let Ok(f) = Frame::decode(&buf, &k) else {
        return;
    };

    // 恢复流程会按 kind 分派、按 seq 排序、按 target 去重：全走一遍。
    let _ = (f.seq, f.kind, f.target, f.len, f.nonce);
    let _ = f.targets();

    // 解码通过必须能重编码再见一次同样的面：否则一份日志「读得进、写不回」。
    let re = f.encode(&k);
    let f2 = Frame::decode(&re, &k).expect("decode 放行的帧必须能再编码后再解");
    assert_eq!(re, f2.encode(&k), "帧解码与编码不互为逆运算");
});
