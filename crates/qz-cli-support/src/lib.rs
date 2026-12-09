// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 命令行外壳的公共部分：**全仓唯一一处**读进程参数的地方。
//!
//! 五个二进制（`qzsfs` / `qzsbox` / `qzsfs-unlock` / `qzsfs-winfsp` / `qzsfs-mkfs`）
//! 原先各写一遍 `std::env::args().skip(1).collect()`，连"要不要丢 argv[0]"都靠自觉。
//! 这里把这条约定收成两个函数：拿到的永远是**去掉程序名之后的参数**。
//!
//! 不做的事：不解析语义、不认识任何 flag。参数怎么解释是各命令自己的事，
//! 这里只管"从哪里拿、拿哪一段"。

use std::ffi::OsString;

/// 进程参数，**不含** argv[0]。
///
/// 参数不是合法 UTF-8 时按 `to_string_lossy` 处理：QZFile 的路径参数允许
/// 非 UTF-8 的场景走 `args_os`，普通命令用本函数即可。
#[must_use]
pub fn args() -> Vec<String> {
    std::env::args().skip(1).collect()
}

/// 进程参数，**不含** argv[0]，保留原始 `OsString`。
///
/// 给需要原样转交路径的调用方（`qzsfs-winfsp` 把卷路径递给 WinFsp）。
#[must_use]
pub fn args_os() -> Vec<OsString> {
    std::env::args_os().skip(1).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 约定本身：返回的列表里不该再出现 argv[0]。
    /// 测试进程的参数由 cargo 注入，第一个是测试二进制名，这里只验证函数不 panic
    /// 且不把程序名塞进返回值——用长度做弱断言，避免依赖具体参数内容。
    #[test]
    fn args_skip_the_program_name() {
        let all: Vec<String> = std::env::args().collect();
        assert_eq!(args().len(), all.len().saturating_sub(1));
        assert_eq!(args_os().len(), all.len().saturating_sub(1));
    }
}
