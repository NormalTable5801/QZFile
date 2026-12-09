// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs` 可执行入口：argv → [`qzsfs_cli::run`] → `ExitCode`。
//!
//! 命令与解析都在 lib 侧（`qzsfs_cli`）：`main` 进不了 `cargo test`，逻辑放这里
//! 就只能靠子进程测（The Book ch12-03）。

use std::process::ExitCode;

fn main() -> ExitCode {
    ignore_sigpipe();
    let args: Vec<String> = qz_cli_support::args();
    match qzsfs_cli::run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

/// 把 `SIGPIPE` 交还给内核。
///
/// Rust 启动时把它设成 `SIG_IGN`，于是 `println!` 遇到 EPIPE 会 **panic**：
/// `qzsfs status | head -3` 在 QEMU 客户机里就这么炸过一次（`head` 读完就关管道）。
/// 一个命令行工具被管道关掉是常态，正确反应是安静退出，不是恐慌。
fn ignore_sigpipe() {
    #[cfg(unix)]
    {
        // SAFETY: `signal` 只改本进程的信号处理函数，参数是常量 `SIG_DFL`；
        // 调用发生在单线程启动阶段，没有并发问题。
        #[allow(unsafe_code)]
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
}
