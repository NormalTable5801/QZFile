// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 只给人看的渲染：容量、字节串的十六进制。
//!
//! 两者的输出都被 `tests/cli.rs` 与脚本按行匹配，改动等于改 CLI 契约。

/// 1024 进制、一位小数。只用于给人看的输出，不参与任何算术。
pub(crate) fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut unit = 0usize;
    let mut denom = 1u64;
    while unit + 1 < UNITS.len() && bytes >= denom * 1024 {
        denom *= 1024;
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes} B");
    }
    let whole = bytes / denom;
    let frac = (bytes % denom) * 10 / denom;
    format!("{whole}.{frac} {}", UNITS[unit])
}

/// 小写十六进制，无分隔。`image_uuid` 与明文头的展示口径。
pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
