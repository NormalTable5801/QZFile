// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs` 命令行的库侧：参数在 `args`，命令在 `commands`，入口在 `main.rs`。
//!
//! 入口只做四件事：解析参数、拼装配置、调用 [`run`]、把退出码交给 `ExitCode`
//! （The Book ch12-03 的 bin 项目结构）。这样命令逻辑可被 `cargo test` 直接调用，
//! 不必每个用例都起一个子进程。文件系统语义全在 `qzsfs-core`，CLI 不重复实现。
//!
//! 口令从 `--passphrase-file`、`QZSFS_PASSPHRASE`，或 H4 的 `--passphrase-fd=<n>`
//! （读一帧 `[u32 LE][bytes]`，见 `qzsfs_format::pass_frame`）来，**不走 argv**：
//! argv 会进 `ps` 与 shell 历史（与 `qzsbox` 同一条纪律）。
//!
//! 退出码：0 成功、1 用法或路径不存在、2 I/O、3 认证失败、5 解锁失败、6 结构不合法、
//! 7 状态冲突（目标已存在、卷不干净）。

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile supports Windows and Linux only (docs/DUAL-PLATFORM.md §1)");

mod args;
mod bench;
mod commands;
mod doctor;
mod mount;
mod pass;
mod render;
mod usage;

/// 跑一条命令。参数里**不含**程序名（`env::args().skip(1)` 之后的那一段）。
///
/// 返回 `Err(code)` 表示已经打印过原因，调用方只需要把它变成退出码。
/// 命令表。`run` 的 `match` 与这张表必须一致（`tests/parity.rs` 在 GUI 侧按它求子集，
/// `--help` 快照也按它列出），改 `match` 时同改这里。
pub const SUBCOMMANDS: &[&str] = &[
    "create", "passwd", "destroy", "doctor", "bench", "mount", "unmount", "status", "cancel",
    "info", "ls", "cat", "recover", "fsck", "rekey", "lease", "stat", "mkdir", "rm", "unlink",
    "rmdir", "mv", "truncate", "put",
];

pub fn run(args: &[String]) -> Result<(), u8> {
    let Some(cmd) = args.first() else {
        usage::print();
        return Err(1);
    };
    let rest = &args[1..];
    match cmd.as_str() {
        "create" => commands::create::cmd(rest),
        "passwd" => commands::keys::passwd_cmd(rest),
        "destroy" => commands::keys::destroy_cmd(rest),
        "doctor" => doctor::cmd(rest),
        "bench" => bench::cmd(rest),
        "mount" => commands::mount::cmd(rest),
        "unmount" => commands::mount::unmount_cmd(rest),
        "status" => commands::mount::status_cmd(rest),
        "cancel" => commands::mount::cancel_cmd(rest),
        "info" => commands::info::cmd(rest),
        "ls" => commands::inspect::ls_cmd(rest),
        "cat" => commands::inspect::cat_cmd(rest),
        "recover" => commands::check::recover_cmd(rest),
        "fsck" => commands::check::fsck_cmd(rest),
        "rekey" => commands::refused::rekey(),
        "lease" => commands::refused::lease(),
        "stat" => commands::inspect::stat_cmd(rest),
        "mkdir" => commands::mutate::mkdir_cmd(rest),
        "rm" | "unlink" => commands::mutate::rm_cmd(rest),
        "rmdir" => commands::mutate::rmdir_cmd(rest),
        "mv" => commands::mutate::mv_cmd(rest),
        "truncate" => commands::mutate::truncate_cmd(rest),
        "put" => commands::mutate::put_cmd(rest),
        "version" | "--version" => {
            println!("qzsfs {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" | "--help" | "-h" => {
            usage::print();
            Ok(())
        }
        other => {
            eprintln!("unknown command {other}");
            usage::print();
            Err(1)
        }
    }
}

/// `MountError` → 退出码：打印一次，再取 `qzsfs-core` 编好的号。
///
/// 退出码语义见本文件的 crate 文档与 `docs/ERRORS.md`。
pub(crate) fn exit_of(e: qzsfs_core::MountError) -> u8 {
    eprintln!("{e}");
    e.exit_code()
}
