// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs` 命令行的库侧：参数在 `args`，命令在 `commands`，入口在 `main.rs`。
//!
//! 入口只做两件事：解析参数、调用 [`run`]，把退出码交给 `ExitCode`
//! （The Book ch12-03 的 bin 项目结构）。这样命令逻辑可被 `cargo test` 直接调用，
//! 不必每个用例都起一个子进程。文件系统语义全在 `qzsfs-core`，CLI 不重复实现。
//!
//! 口令从 `--passphrase-file`、`QZSFS_PASSPHRASE`，或 H4 的 `--passphrase-fd=<n>`
//! （读一帧 `[u32 LE][bytes]`，见 `qzsfs_format::pass_frame`）来，**不走 argv**：
//! argv 会进 `ps` 与 shell 历史（与 `qzsbox` 同一条纪律）。
//!
//! 退出码：0 成功、1 用法或路径不存在、2 I/O、3 认证失败、5 解锁失败、6 结构不合法、
//! 7 状态冲突（目标已存在、卷不干净）。

use std::ffi::OsString;

use clap::Parser;

use crate::commands::{create, keys};

pub mod args;
mod bench;
mod commands;
mod doctor;
mod mount;
mod pass;
mod render;

use args::Args;
use commands::check;
use commands::info;
use commands::inspect;
use commands::mount::{CancelArgs, MountArgs, StatusArgs, UnmountArgs};
use commands::mutate;
use commands::refused;

/// 外部可见的退出码别名。
pub type FinalResult<T> = Result<T, u8>;

/// clap 解析出的顶层参数。
#[derive(clap::Parser)]
#[command(
    name = "qzsfs",
    version,
    about = "QZFile encrypted volume command line"
)]
struct CommandLineArguments {
    #[command(subcommand)]
    command: Command,
}

/// 完整子命令面。
#[derive(clap::Subcommand)]
enum Command {
    /// Create an empty volume.
    Create(create::CreateArgs),
    /// Change the passphrase: only the matching slot changes, nothing is re-encrypted.
    Passwd(Args),
    /// Add another passphrase slot that unlocks the same volume.
    SlotAdd(Args),
    /// Zero every key slot; the data can no longer be recovered.
    Destroy(keys::DestroyArgs),
    /// Read-only health check (structure, geometry, sparseness).
    Doctor(Args),
    /// Run benchmark groups on a temporary volume.
    Bench(bench::BenchArgs),
    /// Mount a volume in the foreground.
    Mount(MountArgs),
    /// Unmount a volume.
    #[command(name = "unmount")]
    Unmount(UnmountArgs),
    /// List mounted QZSFS volumes.
    Status(StatusArgs),
    /// Cancel a pending mount task.
    Cancel(CancelArgs),
    /// Show the plain header and, with a passphrase, the volume summary.
    Info(info::InfoArgs),
    /// List a directory inside the volume.
    Ls(inspect::LsArgs),
    /// Print a file from the volume.
    Cat(Args),
    /// Replay the journal.
    Recover(Args),
    /// Scan the volume; with -y, apply the safe repairs.
    Fsck(check::FsckArgs),
    /// Not implemented: refused explicitly (exit 9).
    Rekey(refused::RefusedArgs),
    /// Not implemented: refused explicitly (exit 9).
    Lease(refused::RefusedArgs),
    /// Show an inode's metadata and extents.
    Stat(Args),
    /// Create a directory.
    Mkdir(Args),
    /// Delete a file.
    #[command(alias = "unlink")]
    Rm(Args),
    /// Delete an empty directory.
    Rmdir(Args),
    /// Move or rename a file or directory.
    Mv(Args),
    /// Change a file's size.
    Truncate(Args),
    /// Create a new file from a local file.
    Put(Args),
    /// Print the version.
    Version,
}

/// 命令面清单：GUI 的 parity 测试按这张表核 qzsfs 支持的子命令。
/// `unlink` 是 `rm` 的别名，和 `Command` 的 clap 定义保持一一对应；
/// `help`（clap 自动）与 `version` 不列在这里。
pub const SUBCOMMANDS: &[&str] = &[
    "create", "passwd", "slot-add", "destroy", "doctor", "bench", "mount", "unmount", "status",
    "cancel", "info", "ls", "cat", "recover", "fsck", "rekey", "lease", "stat", "mkdir", "rm",
    "unlink", "rmdir", "mv", "truncate", "put",
];

/// 解析参数并执行命令；唯一读进程 argv 的地方在这里（经 `qz-cli-support`）。
pub fn run() -> FinalResult<()> {
    let mut argv: Vec<OsString> = Vec::new();
    argv.push(OsString::from("qzsfs"));
    argv.extend(qz_cli_support::args_os());
    run_from(argv)
}

/// 只做 clap 解析 + 分发。`--help` / `-h` / `--version` / `-V` 由 clap 生成，
/// 打印到 stdout 并返回 0；其余解析错误打印到 stderr，按项目约定退出码 1
/// （不是 clap 默认的 2）。
fn run_from<I, T>(argv: I) -> FinalResult<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match CommandLineArguments::try_parse_from(argv) {
        Ok(parsed) => dispatch(parsed.command),
        Err(err) => {
            let is_help = matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            let _ = err.print();
            if is_help { Ok(()) } else { Err(1) }
        }
    }
}

fn dispatch(command: Command) -> FinalResult<()> {
    match command {
        Command::Create(a) => create::cmd(a),
        Command::Passwd(a) => keys::passwd_cmd(a),
        Command::SlotAdd(a) => keys::slot_add_cmd(a),
        Command::Destroy(a) => keys::destroy_cmd(a),
        Command::Doctor(a) => doctor::cmd(a),
        Command::Bench(a) => bench::cmd(a),
        Command::Mount(a) => commands::mount::mount_cmd(a),
        Command::Unmount(a) => commands::mount::unmount_cmd(a),
        Command::Status(a) => commands::mount::status_cmd(a),
        Command::Cancel(a) => commands::mount::cancel_cmd(a),
        Command::Info(a) => info::cmd(a),
        Command::Ls(a) => inspect::ls_cmd(a),
        Command::Cat(a) => inspect::cat_cmd(a),
        Command::Recover(a) => check::recover_cmd(a),
        Command::Fsck(a) => check::fsck_cmd(a),
        Command::Rekey(_) => refused::rekey(),
        Command::Lease(_) => refused::lease(),
        Command::Stat(a) => inspect::stat_cmd(a),
        Command::Mkdir(a) => mutate::mkdir_cmd(a),
        Command::Rm(a) => mutate::rm_cmd(a),
        Command::Rmdir(a) => mutate::rmdir_cmd(a),
        Command::Mv(a) => mutate::mv_cmd(a),
        Command::Truncate(a) => mutate::truncate_cmd(a),
        Command::Put(a) => mutate::put_cmd(a),
        Command::Version => {
            println!("qzsfs {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    }
}

/// `qzsfs-core` 的 [`qzsfs_core::MountError`] → 本进程退出码。
pub(crate) fn exit_of(e: qzsfs_core::MountError) -> u8 {
    eprintln!("{e}");
    e.exit_code()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::collections::BTreeSet;

    use clap::CommandFactory;

    use super::*;

    #[test]
    fn subcommand_table_matches_clap() {
        let cmd = CommandLineArguments::command();
        let mut known: BTreeSet<String> = BTreeSet::new();
        for sub in cmd.get_subcommands() {
            known.insert(sub.get_name().to_string());
            for alias in sub.get_all_aliases() {
                known.insert(alias.to_string());
            }
        }
        for name in SUBCOMMANDS {
            assert!(
                known.contains(*name),
                "SUBCOMMANDS lists {name}, but clap does not define it"
            );
        }
        let listed: BTreeSet<&str> = SUBCOMMANDS.iter().copied().collect();
        for name in &known {
            if name == "help" || name == "version" {
                continue;
            }
            assert!(
                listed.contains(name.as_str()),
                "clap defines {name}, but SUBCOMMANDS does not list it"
            );
        }
    }

    #[test]
    fn version_and_help_are_success() {
        assert_eq!(run_from(["qzsfs", "version"]), Ok(()));
        assert_eq!(run_from(["qzsfs", "--version"]), Ok(()));
        assert_eq!(run_from(["qzsfs", "-V"]), Ok(()));
        assert_eq!(run_from(["qzsfs", "help"]), Ok(()));
        assert_eq!(run_from(["qzsfs", "--help"]), Ok(()));
        assert_eq!(run_from(["qzsfs", "help", "create"]), Ok(()));
    }

    #[test]
    fn usage_errors_exit_one() {
        assert_eq!(run_from(["qzsfs"]), Err(1));
        assert_eq!(run_from(["qzsfs", "frobnicate"]), Err(1));
        assert_eq!(run_from(["qzsfs", "cat"]), Err(1));
        assert_eq!(run_from(["qzsfs", "ls", "--bogus", "img"]), Err(1));
        assert_eq!(run_from(["qzsfs", "fsck", "img", "-y", "-y"]), Err(1));
    }

    #[test]
    fn unimplemented_commands_refuse_with_exit_nine() {
        assert_eq!(run_from(["qzsfs", "rekey"]), Err(9));
        assert_eq!(run_from(["qzsfs", "rekey", "qzsfs.bin"]), Err(9));
        assert_eq!(run_from(["qzsfs", "lease"]), Err(9));
        assert_eq!(run_from(["qzsfs", "lease", "break", "qzsfs.bin"]), Err(9));
    }
}
