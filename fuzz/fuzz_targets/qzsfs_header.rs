// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 明文头（镜像第 0 块）的模糊测试目标。
//!
//! 这是**整卷里唯一未经认证就被解析的结构**：攻击者可以随意改写，读端必须先看它
//! 才知道 superblock 在哪。所以判据只有三条：不 panic、不越界、不把畸形字节当合法。

#![no_main]

use libfuzzer_sys::fuzz_target;
use qzsfs_format::{Layout, PlainHeader};

fuzz_target!(|data: &[u8]| {
    // 长度不足直接返回：`parse` 自带长度检查，这里只是省掉无意义的前缀拨弄。
    let Ok(h) = PlainHeader::parse(data) else {
        return;
    };

    // 访问器是给上层算偏移用的：只要 `parse` 放行，读一遍就不许炸。
    let _ = (
        h.magic(),
        h.format_ver(),
        h.block_size(),
        h.image_uuid(),
        h.feature_flags(),
        h.total_blocks(),
        h.header_len(),
        h.sb_seq(),
        h.sb_nonce(),
    );
    let _ = h.aad();
    for i in 0..4 {
        let _ = h.slot(i);
    }

    // 「不宽容接受畸形输入」的可执行版本：`validate()` 放行的头必须能算出布局。
    // 若二者口径分叉，同一份镜像就会出现「校验通过但挂不上」，或者更糟——
    // 挂载端拿着一个没被约束的 total_blocks 去算偏移。
    if h.validate().is_ok() {
        Layout::from_total_blocks(h.total_blocks()).unwrap_or_else(|e| {
            panic!("头通过 validate 但算不出布局：total_blocks={} 错误={e}", h.total_blocks())
        });
    }
});
