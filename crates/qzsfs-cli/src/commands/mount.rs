// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs mount` / `unmount` / `status` / `cancel` 的命令行外壳。
//!
//! 这里只解析参数、校验位置参数，真正干活的是 [`crate::mount`]。挂载点的默认值
//! 与创建在那边的 `prepare_mountpoint` 里，CLI 不自己挂。

use std::path::{Path, PathBuf};

use crate::args::{parse_fd, take_value};
use crate::mount::{cancel, mount, status, unmount};

/// `qzsfs mount` 的参数。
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

/// `qzsfs status [--json]`
pub(crate) fn status_cmd(args: &[String]) -> Result<(), u8> {
    status(args.iter().any(|x| x == "--json"))
}

/// `qzsfs cancel [--json] [任务]`
pub(crate) fn cancel_cmd(args: &[String]) -> Result<(), u8> {
    let target = args.iter().find(|x| !x.starts_with("--json")).cloned();
    cancel(target.as_deref())
}
