// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs mount` / `unmount` / `status` / `cancel` 的命令行外壳。
//!
//! 这里只解析参数、校验位置参数，真正干活的是 [`crate::mount`]。挂载点的默认值
//! 与创建在那边的 `prepare_mountpoint` 里，CLI 不自己挂。

use std::path::{Path, PathBuf};

use crate::args::{parse_fd, take_value};
use crate::mount::{cancel, mount, status, unmount};

struct MountArgs {
    image: PathBuf,
    /// `None` = 产品自己挑一个临时挂载点（F14）。
    mountpoint: Option<PathBuf>,
    rw: bool,
    pass_file: Option<String>,
    pass_fd: Option<i32>,
    /// 控制通道目录；`None` 表示关掉（`--no-control`）。
    /// `Some("")` 表示用默认目录（`--control`），`Some(dir)` 表示 `--control=dir`。
    control: Option<String>,
    /// 会话 id（`--session-id=ID`）。GUI 自己起会话时用它对齐记录。
    session_id: Option<String>,
    /// 原样转发给后端的挂载选项（`--allow-other` / `--default-permissions`）。
    opts: Vec<&'static str>,
}

/// `qzsfs mount <镜像> [挂载点] [--rw] [--passphrase-file 文件]`
///
/// 只解析、只校验位置参数（镜像必填、挂载点可选），挂载本身交给后端二进制。
pub(crate) fn cmd(args: &[String]) -> Result<(), u8> {
    let m = parse(args)?;
    mount(crate::mount::MountRequest {
        image: &m.image,
        mountpoint: m.mountpoint.as_deref(),
        rw: m.rw,
        pass_file: m.pass_file.as_deref(),
        pass_fd: m.pass_fd,
        control: m.control.as_deref(),
        session_id: m.session_id.as_deref(),
        extra: &m.opts,
    })
}

/// Arguments for `clap`.<br/>
/// 与`MountArgs`并存。<br/>
/// 因为为合不上了......
#[derive(clap::Args, Clone)]
pub(crate) struct MountArguments {
    image: PathBuf,
    /// `None` = 产品自己挑一个临时挂载点（F14）。
    mountpoint: Option<PathBuf>,

    /// allow: `--read-write`
    #[arg(long, alias = "read-write")]
    rw: bool,

    #[arg(long = "passphrase-file")]
    pass_file: Option<String>,

    /// assert fd > 0
    #[arg(long = "passphrase-fd", value_parser = clap::value_parser!(i32).range(0..))]
    pass_fd: Option<i32>,

    /// 控制通道目录（`--control=DIR`）；`--no-control` 关掉控制通道。
    #[arg(long, conflicts_with = "no_control")]
    control: Option<String>,

    #[arg(long)]
    no_control: bool,

    /// session id(`--session-id=ID`)
    #[arg(long)]
    session_id: Option<String>,

    /// Options sent to backend.
    #[arg(long)]
    allow_other: bool,

    #[arg(long)]
    default_permissions: bool,
}

pub(crate) fn new_cmd(m: MountArguments) -> crate::FinalResult<()> {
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

fn parse(args: &[String]) -> Result<MountArgs, u8> {
    let mut positional: Vec<PathBuf> = Vec::new();
    let mut rw = false;
    let mut pass_file: Option<String> = None;
    let mut pass_fd: Option<i32> = None;
    let mut opts: Vec<&'static str> = Vec::new();
    let mut control = Some(String::new());
    let mut session_id: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--rw" | "--read-write" => {
                rw = true;
                i += 1;
            }
            "--allow-other" => {
                opts.push("--allow-other");
                i += 1;
            }
            "--default-permissions" => {
                opts.push("--default-permissions");
                i += 1;
            }
            "--no-control" => {
                control = None;
                i += 1;
            }
            other if other.starts_with("--control=") => {
                control = Some(other["--control=".len()..].to_string());
                i += 1;
            }
            other if other.starts_with("--session-id=") => {
                session_id = Some(other["--session-id=".len()..].to_string());
                i += 1;
            }
            "--passphrase-file" => {
                pass_file = Some(take_value(args, &mut i, arg)?.to_string());
            }
            other if other.starts_with("--passphrase-fd=") => {
                let raw = &other["--passphrase-fd=".len()..];
                pass_fd = Some(parse_fd(
                    raw,
                    "--passphrase-fd",
                    "a non-negative integer fd",
                    true,
                )?);
                i += 1;
            }
            other if other.starts_with("--") => {
                eprintln!("unknown argument {other}");
                return Err(1);
            }
            other => {
                positional.push(PathBuf::from(other));
                i += 1;
            }
        }
    }
    match positional.as_slice() {
        [image] => Ok(MountArgs {
            image: image.clone(),
            mountpoint: None,
            rw,
            pass_file,
            pass_fd,
            control,
            session_id,
            opts,
        }),
        [image, mnt] => Ok(MountArgs {
            image: image.clone(),
            mountpoint: Some(mnt.clone()),
            rw,
            pass_file,
            pass_fd,
            control,
            session_id,
            opts,
        }),
        _ => {
            eprintln!(
                "usage: qzsfs mount <image> [mount-point] [--rw] [--passphrase-file FILE] [--passphrase-fd N]\\n\\
                 [--allow-other] [--default-permissions]"
            );
            Err(1)
        }
    }
}

/// `qzsfs unmount <挂载点>`
pub(crate) fn unmount_cmd(args: &[String]) -> Result<(), u8> {
    let pos: Vec<&String> = args.iter().filter(|x| !x.starts_with("--")).collect();
    match pos.as_slice() {
        [mnt] => unmount(Path::new(mnt.as_str())),
        _ => {
            eprintln!("usage: qzsfs unmount <mount-point>");
            Err(1)
        }
    }
}

#[derive(Clone, clap::Args)]
pub(crate) struct UmountArgs {
    mount_point: String
}
/// I'm Not sure that does it really work normally, like `unmount_cmd`
/// #### Author: Lro-Steven-aq
pub(crate) fn new_umount_cmd(a: UmountArgs) -> crate::FinalResult<()> {
    unmount(Path::new(&a.mount_point))
}

/// `qzsfs status [--json]`
pub(crate) fn status_cmd(args: &[String]) -> Result<(), u8> {
    status(args.iter().any(|x| x == "--json"))
}

#[derive(Clone, clap::Args)]
pub(crate) struct StatusArgs {

    #[arg(long)]
    json: bool
}

pub(crate) fn new_status_cmd(a: StatusArgs) -> crate::FinalResult<()> {
    status(a.json)
}

/// `qzsfs cancel [--json] [任务]`
pub(crate) fn cancel_cmd(args: &[String]) -> Result<(), u8> {
    // ignore `--json`? 
    // if there does not exist this switch, nothing will happen..
    let target = args.iter().find(|x| !x.starts_with("--json")).cloned(); 
    cancel(target.as_deref())
}

#[derive(Clone, clap::Args)]
pub(crate) struct CancelArgs {
    #[arg(long)]
    json: bool,
    target: Option<String>,
}

pub(crate) fn new_cancel_cmd(a: CancelArgs) -> crate::FinalResult<()> {
    // 老实现收下 `--json` 但不用它（`cancel` 没有 JSON 输出）；保持一致。
    let _ = a.json;
    cancel(a.target.as_deref())
}