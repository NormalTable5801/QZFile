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

use clap::Parser;

use crate::commands::{create, keys};

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile supports Windows and Linux only");

mod args;
mod bench;
mod commands;
mod doctor;
mod mount;
mod pass;
mod render;
mod usage;

type FinalResult<T> = Result<T, u8>;
/// Refactor: Use `Clap` Lib, instead of manually parsing.<br/>
/// #### Author: Lro-Steven-aq, Following GPLv3
/// 
/// It allows you use `CommandLineArguments::parse()`(returns `Self`)
/// or `CommandLineArguments::try_parse()`(returns Result<Self, E>) 
/// to immediately parse the commandline args.
/// 
/// if you want to test it, use:
/// ```ignore
/// CommandLineArguments::try_parse_from(&[ARGS]);
/// ```
/// Or
/// ```ignore
/// CommandLineArguments::parse_from(&[ARGS]);
/// ```
#[derive(clap::Parser)]
#[command(disable_help_subcommand = true)]
struct CommandLineArguments {

    #[command(subcommand)]
    command: Command,
}

/// The Subcommands the app can accept.  
/// #### Author: Lro-Steven-aq
/// 
/// you just need to:
/// ```ignore
/// match args.command {
///     Command::Create {arg1, arg2, ...} => xxx,
///     Command::xxx {} => xxx
///     ......
/// }
/// ```
#[derive(clap::Subcommand)]
enum Command {
    /*
    Each variant has its own `Args` value.
    Do NOT write logical process here.
     */
    Create(commands::create::CreateArgs),
    Passwd(args::Args),
    Destroy(keys::DestroyArgs),
    Doctor(args::Args),
    Bench(bench::BenchArguments),
    Mount(commands::mount::MountArguments),

    #[command(name = "unmount")]
    Umount(commands::mount::UmountArgs),
    Status(commands::mount::StatusArgs),
    Cancel(commands::mount::CancelArgs),
    Info(commands::info::InfoArgs),
    Ls(commands::inspect::LsArgs),
    Cat(args::Args),
    Recover(args::Args),
    Fsck(commands::check::FsckArgs),
    Rekey,
    Lease,
    Stat(args::Args),
    Mkdir(args::Args),

    #[command(alias = "unlink")]
    Rm(args::Args),
    Rmdir(args::Args),
    Mv(args::Args),
    Truncate(args::Args),
    Put(args::Args),

    Help,
    Version
}


pub fn new_run() -> FinalResult<()> {
    new_run_from(std::env::args_os())
}

/// 便于测试的版本。
///
/// clap 认不出的形状（`--help`，老写法等）交回原实现 [`run`]，
/// [`run`] 专门保留用来兜底。
/// 
#[allow(deprecated)]
fn new_run_from<I, T>(args: I) -> FinalResult<()>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let argv: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let Ok(parsed) = CommandLineArguments::try_parse_from(argv.clone()) else {
        // clap解析失败就反给 [`run`]
        let strings: Vec<String> = argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        return run(strings.get(1..).unwrap_or(&[]));
    };
    match parsed.command {
        Command::Create(create_args) => create::new_cmd(create_args),
        Command::Passwd(passwd_args) => keys::new_passwd_cmd(passwd_args),
        Command::Destroy(destroy_args) => keys::new_destroy_cmd(destroy_args),
        Command::Doctor(doctor_args) => doctor::new_cmd(doctor_args),
        Command::Bench(bench_args) => bench::new_cmd(bench_args),
        Command::Mount(mount_args) => commands::mount::new_cmd(mount_args),
        Command::Umount(umount_args) => commands::mount::new_umount_cmd(umount_args),
        Command::Status(status_args) => commands::mount::new_status_cmd(status_args),
        Command::Cancel(cancel_args) => commands::mount::new_cancel_cmd(cancel_args),
        Command::Info(info_args) => commands::info::new_cmd(info_args),
        Command::Ls(ls_args) => commands::inspect::new_ls_cmd(ls_args),
        Command::Cat(cat_args) => commands::inspect::new_cat_cmd(cat_args),
        Command::Recover(recover_args) => commands::check::new_recover_cmd(recover_args),
        Command::Fsck(fsck_args) => commands::check::new_fsck_cmd(fsck_args),
        Command::Rekey => commands::refused::new_rekey(),
        Command::Lease => commands::refused::new_lease(),
        Command::Stat(stat_args) => commands::inspect::new_stat_cmd(stat_args),
        Command::Mkdir(mkdir_args) => commands::mutate::new_mkdir_cmd(mkdir_args),
        Command::Rm(rm_args) => commands::mutate::new_rm_cmd(rm_args),
        Command::Rmdir(rmdir_args) => commands::mutate::new_rmdir_cmd(rmdir_args),
        Command::Mv(mv_args) => commands::mutate::new_mv_cmd(mv_args),
        Command::Truncate(truncate_args) => commands::mutate::new_truncate_cmd(truncate_args),
        Command::Put(put_args) => commands::mutate::new_put_cmd(put_args),
        Command::Help => {usage::print(); Ok(())}
        Command::Version => {
            println!("qzsfs {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }

    }
}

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

/// The important function, distributing to function(s) according to the args.<br/>
/// Now its structure is clear; but it's implementation function now accept `&[String]`,<br/>
/// not what it really need!!  
#[deprecated]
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
/// 
/// 尘羽评：退出码应该在main函数里面转换，
/// 前面的Err(E)也应该是std::error::Error的实现类型，
/// 然后统一处理，而不是这样一个个都返回Result<(), u8>直接返回错误码。
/// 返回Result<T, E>，然后使用一个函数映射到u8。
pub(crate) fn exit_of(e: qzsfs_core::MountError) -> u8 {
    eprintln!("{e}");
    e.exit_code()
}

/// Generated by llm.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod test {
    use super::*;
    use std::io::Write;
    use std::process::Command as Process;

    /// 子进程入口：`test_new_run` 用 `--exact test::child_entry --ignored --nocapture`
    /// 把它拉起来，用受控 argv 走 `run` 或 `new_run_from`，父进程据此比较
    /// stdout / stderr / 退出码。
    #[test]
    #[ignore = "spawned by test::test_new_run"]
    #[allow(deprecated)]
    fn child_entry() {
        let Ok(entry) = std::env::var("QZSFS_TEST_ENTRY") else {
            return;
        };
        let raw = std::env::var("QZSFS_TEST_ARGS").expect("QZSFS_TEST_ARGS");
        let args: Vec<String> = serde_json::from_str(&raw).expect("args json");
        let _ = std::io::stdout().flush();
        let result = match entry.as_str() {
            "run" => run(&args),
            "new_run" => new_run_from(std::iter::once("qzsfs".to_string()).chain(args)),
            other => panic!("unknown entry {other}"),
        };
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        std::process::exit(result.err().map_or(0, i32::from));
    }

    fn run_case(bin: &std::path::Path, entry: &str, args: &[&str]) -> (i32, String, String) {
        let out = Process::new(bin)
            .args(["--exact", "test::child_entry", "--ignored", "--nocapture"])
            .env("QZSFS_TEST_ENTRY", entry)
            .env(
                "QZSFS_TEST_ARGS",
                serde_json::to_string(args).expect("args json"),
            )
            .env("QZSFS_PASSPHRASE", "qzsfs-parity")
            .env_remove("QZSFS_NEW_PASSPHRASE")
            .output()
            .expect("spawn the test binary");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// `new_run` 应当和 `run` 表现一致：同一个 argv，同样的退出码与输出。
    #[test]
    fn test_new_run() {
        let bin = std::env::current_exe().expect("current executable");
        let cases: &[&[&str]] = &[
            &[],
            &["help"],
            &["version"],
            &["--version"],
            &["unknown"],
            &["rekey"],
            &["lease"],
            &["passwd"],
            &["destroy"],
            &["info", "qzsfs-parity-no-such.img"],
            &["fsck", "qzsfs-parity-no-such.img"],
            &["cat", "qzsfs-parity-no-such.img", "/x"],
            &["ls", "qzsfs-parity-no-such.img"],
            &["mkdir", "qzsfs-parity-no-such.img", "/x"],
            &["rmdir", "qzsfs-parity-no-such.img", "/x"],
            &["mount"],
            &["unmount"],
            &["cancel", "qzsfs-parity-no-such-session"],
        ];
        let mut diffs = String::new();
        for case in cases {
            let old = run_case(&bin, "run", case);
            let new = run_case(&bin, "new_run", case);
            if old != new {
                diffs.push_str(&format!(
                    "\ncase {case:?}\n  run     : code={} stdout={:?} stderr={:?}\n  new_run : code={} stdout={:?} stderr={:?}\n",
                    old.0, old.1, old.2, new.0, new.1, new.2
                ));
            }
        }
        assert!(
            diffs.is_empty(),
            "new_run differs from run in {} of {} cases:{diffs}",
            diffs.matches("\ncase ").count(),
            cases.len()
        );
    }
}
