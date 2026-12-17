// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs mount` / `unmount` / `status` / `cancel` 的命令行外壳。
//!
//! 这里只解析参数、校验位置参数，真正干活的是 [`crate::mount`]。挂载点的默认值
//! 与创建在那边的 `prepare_mountpoint` 里，CLI 不自己挂。

use std::path::{Path, PathBuf};

use crate::mount::{cancel, mount, status, unmount};

/// `mount` 的参数。
#[derive(clap::Args)]
pub(crate) struct MountArgs {
    /// Image file path.
    image: PathBuf,
    /// Mount point; when omitted a temporary directory is chosen (F14).
    mountpoint: Option<PathBuf>,
    /// Mount read-write (alias: `--read-write`).
    #[arg(long, alias = "read-write")]
    rw: bool,
    /// Read the passphrase from a file.
    #[arg(long = "passphrase-file", value_name = "FILE")]
    pass_file: Option<String>,
    /// Read one passphrase frame from an inherited fd.
    #[arg(
        long = "passphrase-fd",
        value_name = "N",
        value_parser = clap::value_parser!(i32).range(0..)
    )]
    pass_fd: Option<i32>,
    /// Control channel directory (`--control` uses the default; `--control=DIR` overrides it);
    /// `--no-control` turns it off.
    #[arg(
        long,
        value_name = "DIR",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "",
        conflicts_with = "no_control"
    )]
    control: Option<String>,
    /// Disable the control channel.
    #[arg(long)]
    no_control: bool,
    /// Session id (`--session-id=ID`); the GUI uses it to match its records.
    #[arg(long = "session-id", value_name = "ID")]
    session_id: Option<String>,
    /// Forwarded mount option for the backend.
    #[arg(long)]
    allow_other: bool,
    /// Forwarded mount option for the backend.
    #[arg(long)]
    default_permissions: bool,
}

/// `qzsfs mount <镜像> [挂载点] [--rw] [--passphrase-file 文件]`
///
/// 只解析、只校验位置参数（镜像必填、挂载点可选），挂载本身交给后端二进制。
pub(crate) fn mount_cmd(m: MountArgs) -> Result<(), u8> {
    let mut extra: Vec<&'static str> = Vec::new();
    if m.allow_other {
        extra.push("--allow-other");
    }
    if m.default_permissions {
        extra.push("--default-permissions");
    }
    // 控制通道默认开：`--no-control` 关掉，`--control=DIR` 换目录。
    let control = if m.no_control {
        None
    } else {
        Some(m.control.unwrap_or_default())
    };
    mount(crate::mount::MountRequest {
        image: &m.image,
        mountpoint: m.mountpoint.as_deref(),
        rw: m.rw,
        pass_file: m.pass_file.as_deref(),
        pass_fd: m.pass_fd,
        control: control.as_deref(),
        session_id: m.session_id.as_deref(),
        extra: &extra,
    })
}

/// `qzsfs unmount <挂载点>`
#[derive(clap::Args)]
pub(crate) struct UnmountArgs {
    /// Mount point to unmount.
    #[arg(value_name = "MOUNT_POINT")]
    mount_point: String,
}

pub(crate) fn unmount_cmd(a: UnmountArgs) -> Result<(), u8> {
    unmount(Path::new(&a.mount_point))
}

/// `qzsfs status [--json]`
#[derive(clap::Args)]
pub(crate) struct StatusArgs {
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

pub(crate) fn status_cmd(a: StatusArgs) -> Result<(), u8> {
    status(a.json)
}

/// `qzsfs cancel [--all] [任务]`
#[derive(clap::Args)]
pub(crate) struct CancelArgs {
    /// Cancel every control session.
    #[arg(long, conflicts_with = "target")]
    all: bool,
    /// Session id, prefix, or mount point to cancel; omitting both cancels every session.
    target: Option<String>,
}

pub(crate) fn cancel_cmd(a: CancelArgs) -> Result<(), u8> {
    cancel(if a.all { None } else { a.target.as_deref() })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: TestCommand,
    }

    #[derive(clap::Subcommand)]
    enum TestCommand {
        Mount(MountArgs),
        Cancel(CancelArgs),
    }

    fn parse(args: &[&str]) -> Result<TestCommand, clap::Error> {
        TestCli::try_parse_from(std::iter::once("qzsfs").chain(args.iter().copied()))
            .map(|parsed| parsed.command)
    }

    #[test]
    fn mount_control_accepts_optional_directory() {
        let TestCommand::Mount(m) = parse(&["mount", "img", "--control"]).unwrap() else {
            panic!("expected mount");
        };
        assert_eq!(m.control.as_deref(), Some(""));

        let TestCommand::Mount(m) =
            parse(&["mount", "img", "/mnt/vault", "--control=/tmp/qz"]).unwrap()
        else {
            panic!("expected mount");
        };
        assert_eq!(m.mountpoint.as_deref(), Some(Path::new("/mnt/vault")));
        assert_eq!(m.control.as_deref(), Some("/tmp/qz"));

        let TestCommand::Mount(m) = parse(&["mount", "img", "--control", "/mnt/vault"]).unwrap()
        else {
            panic!("expected mount");
        };
        assert_eq!(m.mountpoint.as_deref(), Some(Path::new("/mnt/vault")));
        assert_eq!(m.control.as_deref(), Some(""));
        assert!(parse(&["mount", "img", "--control", "--no-control"]).is_err());
    }

    #[test]
    fn cancel_accepts_all_and_rejects_conflicting_target() {
        let TestCommand::Cancel(a) = parse(&["cancel", "--all"]).unwrap() else {
            panic!("expected cancel");
        };
        assert!(a.all);
        assert_eq!(a.target, None);

        let TestCommand::Cancel(a) = parse(&["cancel", "abc123"]).unwrap() else {
            panic!("expected cancel");
        };
        assert!(!a.all);
        assert_eq!(a.target.as_deref(), Some("abc123"));

        assert!(parse(&["cancel", "--all", "abc123"]).is_err());
    }
}
