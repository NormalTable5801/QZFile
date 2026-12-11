// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! inode 解析的边界：extent 的 `logic/phys + len` 不许回绕。
//!
//! 这条断言来自模糊测试（`fuzz/fuzz_targets/qzsfs_inode.rs`）：一个 extent 只要
//! 起点正常、长度绕过 2^32，`logic + len` 就会回到小数值，映射于是指向别的块。
//! 解析层必须在入口拒绝它，而不是等上层算偏移时才发现。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qzsfs_core::{Inode, MountError};

/// 造一个 256 B 的 inode：一个内联 extent 全由参数决定，其余字段为 0。
fn raw_inode(mode: u16, logic: u32, phys: u32, len: u32) -> [u8; 256] {
    let mut raw = [0u8; 256];
    raw[0..2].copy_from_slice(&mode.to_le_bytes());
    raw[2..4].copy_from_slice(&1u16.to_le_bytes());
    // 第一个内联 extent 在 68..80。
    raw[68..72].copy_from_slice(&logic.to_le_bytes());
    raw[72..76].copy_from_slice(&phys.to_le_bytes());
    raw[76..80].copy_from_slice(&len.to_le_bytes());
    raw
}

#[test]
fn plain_extent_parses() {
    let ino = Inode::parse(&raw_inode(0o100_644, 3, 7, 10)).expect("正常 extent 必须解得出");
    assert_eq!(ino.inline_extents.len(), 1);
    let e = ino.inline_extents[0];
    assert_eq!((e.logic, e.phys, e.len), (3, 7, 10));
    assert_eq!(e.map(5), 9);
}

#[test]
fn logic_plus_len_overflow_is_rejected() {
    // 起点正常、长度绕过 2^32：`logic + len` 会回到一个"看着合法"的小数。
    let err = Inode::parse(&raw_inode(0o100_644, u32::MAX - 1, 7, 8)).unwrap_err();
    assert!(
        matches!(err, MountError::Format(m) if m.contains("extent overflows")),
        "逻辑块号溢出必须以 Format 拒绝，实际：{err:?}"
    );
}

#[test]
fn phys_plus_len_overflow_is_rejected() {
    let err = Inode::parse(&raw_inode(0o100_644, 0, u32::MAX, 2)).unwrap_err();
    assert!(
        matches!(err, MountError::Format(m) if m.contains("extent overflows")),
        "数据区序号溢出必须以 Format 拒绝，实际：{err:?}"
    );
}

#[test]
fn zero_length_extent_slot_is_skipped_not_rejected() {
    // 空槽是全 0：len == 0 时 logic/phys 不参与判断，也不许被当成溢出。
    let ino = Inode::parse(&raw_inode(0o040_755, 0, 0, 0)).expect("空 extent 槽必须合法");
    assert!(ino.inline_extents.is_empty());
    assert!(ino.is_dir());
}
