// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! QZSBOX 信封头部的模糊测试目标。
//!
//! 信封是「要交给别人」的产物：任何拿到文件的人都能改头里的每一个字节。
//! 这里只走解析与访问器——头部没有编码器（写入走 HeaderDraft），
//! 所以判据是「不 panic + 长度口径自洽」。

#![no_main]

use libfuzzer_sys::fuzz_target;
use qzsbox_format::Header;

fuzz_target!(|data: &[u8]| {
    let Ok(h) = Header::parse(data) else {
        return;
    };

    let _ = (
        h.magic(),
        h.format_ver(),
        h.aead_id(),
        h.kdf_id(),
        h.chunk_size(),
        h.plaintext_len(),
        h.slot_count(),
        h.meta_len(),
    );
    let _ = h.reserved();
    let _ = h.recipient_tag();
    let _ = h.slot();
    let _ = h.capsule_type();
    let _ = h.capsule_type_raw();
});
