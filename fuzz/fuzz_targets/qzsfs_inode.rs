// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! inode 解析的模糊测试目标。
//!
//! inode 解密后由上层直接拿去算「数据区序号 → 镜像块号」的映射，一旦长度字段
//! 回绕，读端就会读到别的文件甚至元数据区。这里把能导出的字段全走一遍，
//! 并对 extent 的加法做溢出断言。

#![no_main]

use libfuzzer_sys::fuzz_target;
use qzsfs_core::Inode;

fuzz_target!(|data: &[u8]| {
    if data.len() < 256 {
        return;
    }
    let Ok(ino) = Inode::parse(&data[..256]) else {
        return;
    };

    let _ = (
        ino.mode,
        ino.nlink,
        ino.uid,
        ino.gid,
        ino.size,
        ino.blocks,
        ino.flags,
        ino.generation,
        ino.extent_root,
    );

    for e in &ino.inline_extents {
        // 溢出即越界：logic + len 或 phys + len 回绕后，映射会落到合法范围之外。
        assert!(
            e.logic.checked_add(e.len).is_some(),
            "extent 逻辑块号 + 长度溢出（logic={} len={}）",
            e.logic,
            e.len
        );
        assert!(
            e.phys.checked_add(e.len).is_some(),
            "extent 数据区序号 + 长度溢出（phys={} len={}）",
            e.phys,
            e.len
        );
        let _ = e.map(u64::from(e.logic));
    }

    // 符号链接的 60 B 内联目标：只要不是 NUL 结尾就说明上游少了一道检查，
    // 这里不 panic，只把它走一遍长度计算。
    let _ = ino.symlink_inline.iter().position(|b| *b == 0);
});
