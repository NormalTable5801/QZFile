// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsbox` 的可执行入口：取参数、转交 [`qzsbox_cli::run`]、把错误变成退出码。
//!
//! 三件事以外不放任何逻辑：这样 `main.rs` 以后不会再长回几百行
//! （The Book ch12-03：bin 项目留薄 main，逻辑进 lib）。

use std::process::ExitCode;

fn main() -> ExitCode {
    let argv: Vec<String> = qz_cli_support::args();
    match qzsbox_cli::run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("qzsbox: {err}");
            if err.exit_code() == 1 {
                eprintln!("\n{}", qzsbox_cli::USAGE);
            }
            ExitCode::from(err.exit_code())
        }
    }
}
