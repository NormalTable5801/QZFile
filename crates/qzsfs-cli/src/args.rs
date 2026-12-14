// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 通用参数解析：镜像、口令、位置参数。
//!
//! 各命令共用这几件事：
//!
//! - 值型选项用 [`take_value`] 取（`--x v`）；fd 另有 `--passphrase-fd=<n>` 形式，
//!   由调用方就地切片；
//! - 纯开关用 [`take_switch`] 摘一次；
//! - fd 只记下来、**解析完再读**：`passwd` 的旧、新口令可能来自同一个 fd，
//!   顺序必须是"旧帧在前、新帧在后"。边解析边读会把顺序交给参数书写顺序，太脆。

use std::path::PathBuf;

use crate::pass;
use crate::usage;

/// 一次解析的产物：镜像、口令、剩余位置参数。
///
/// clap 侧只解析 `--passphrase-*` 的**来源**（文件路径 / fd）；`pass` / `new_pass`
/// 由 [`Args::resolve`] 按 [`parse_common`] 的同一口径读出来（文件 > fd > 环境变量）。
#[derive(clap::Args, Clone)]
pub(crate) struct Args {
    pub(crate) image: PathBuf,
    #[arg(skip)]
    pub(crate) pass: Option<Vec<u8>>,
    /// 只有 `passwd` 用：新口令（`--new-passphrase-file` 或 `QZSFS_NEW_PASSPHRASE`）。
    #[arg(skip)]
    pub(crate) new_pass: Option<Vec<u8>>,
    pub(crate) positional: Vec<String>,

    #[arg(long = "passphrase-file", value_name = "FILE")]
    pass_file: Option<PathBuf>,
    #[arg(long = "passphrase-fd", value_name = "N")]
    pass_fd: Option<i32>,
    #[arg(long = "new-passphrase-file", value_name = "FILE")]
    new_pass_file: Option<PathBuf>,
    #[arg(long = "new-passphrase-fd", value_name = "N")]
    new_pass_fd: Option<i32>,
}

impl Args {
    /// 把 clap 解析出的口令来源读成字节，口径与 [`parse_common`] 完全一致：
    /// 文件优先，其次 fd（同一 fd 读两帧），最后环境变量。
    pub(crate) fn resolve(&mut self) -> Result<(), u8> {
        if self.pass.is_none()
            && let Some(f) = &self.pass_file
        {
            self.pass = Some(pass::read_pass_file(&f.to_string_lossy())?);
        }
        if self.new_pass.is_none()
            && let Some(f) = &self.new_pass_file
        {
            self.new_pass = Some(pass::read_pass_file(&f.to_string_lossy())?);
        }
        if self.pass.is_none() && self.new_pass.is_none() {
            match (self.pass_fd, self.new_pass_fd) {
                (Some(a), Some(b)) if a == b => {
                    let (o, n) = pass::read_two_frames(a)?;
                    self.pass = Some(o);
                    self.new_pass = Some(n);
                }
                (Some(a), Some(b)) => {
                    self.pass = Some(pass::read_pass_fd(a)?);
                    self.new_pass = Some(pass::read_pass_fd(b)?);
                }
                (Some(a), None) => self.pass = Some(pass::read_pass_fd(a)?),
                (None, Some(b)) => self.new_pass = Some(pass::read_pass_fd(b)?),
                (None, None) => {}
            }
        } else {
            if self.pass.is_none()
                && let Some(fd) = self.pass_fd
            {
                self.pass = Some(pass::read_pass_fd(fd)?);
            }
            if self.new_pass.is_none()
                && let Some(fd) = self.new_pass_fd
            {
                self.new_pass = Some(pass::read_pass_fd(fd)?);
            }
        }
        if let Some(env) = std::env::var_os("QZSFS_PASSPHRASE")
            && self.pass.is_none()
        {
            self.pass = Some(env.to_string_lossy().into_owned().into_bytes());
        }
        if let Some(env) = std::env::var_os("QZSFS_NEW_PASSPHRASE")
            && self.new_pass.is_none()
        {
            self.new_pass = Some(env.to_string_lossy().into_owned().into_bytes());
        }
        Ok(())
    }
}

/// 取下一个参数作为值，并把游标推过"选项 + 值"。
///
/// 缺值时的消息与逐选项手写时完全一致：`<选项> 缺值`。
pub(crate) fn take_value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, u8> {
    match args.get(*i + 1) {
        Some(v) => {
            *i += 2;
            Ok(v.as_str())
        }
        None => {
            eprintln!("{flag} needs a value");
            Err(1)
        }
    }
}

/// 把选项值解析成 fd。
///
/// `nonneg = false` 时负数放行，由 `open_pass_fd` 统一报"不能是负数"（`parse_common`
/// 的老口径）；`nonneg = true` 当场就拒（`create` / `mount` 的老口径）。`demand` 是
/// "要…"后面那半句，三处措辞不同，逐字保留。
pub(crate) fn parse_fd(raw: &str, flag: &str, demand: &str, nonneg: bool) -> Result<i32, u8> {
    match raw.parse::<i32>() {
        Ok(n) if !nonneg || n >= 0 => Ok(n),
        _ => {
            eprintln!("{flag} expects {demand}, not {raw:?}");
            Err(1)
        }
    }
}

/// 摘掉一个纯开关（不带值）。返回（是否出现，剩下交给 [`parse_common`] 的参数）。
pub(crate) fn take_switch(args: &[String], name: &str) -> (bool, Vec<String>) {
    if !args.iter().any(|x| x == name) {
        return (false, args.to_vec());
    }
    (true, args.iter().filter(|x| *x != name).cloned().collect())
}

/// 抽出 `--passphrase-*` 与非选项参数。第一个非选项是镜像，其余按顺序给命令用。
pub(crate) fn parse_common(args: &[String]) -> Result<Args, u8> {
    let mut positional: Vec<String> = Vec::new();
    let mut pass: Option<Vec<u8>> = None;
    let mut new_pass: Option<Vec<u8>> = None;
    let mut pass_fd: Option<i32> = None;
    let mut new_pass_fd: Option<i32> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--new-passphrase-file" => {
                new_pass = Some(pass::read_pass_file(take_value(args, &mut i, arg)?)?);
            }
            "--passphrase-file" => {
                pass = Some(pass::read_pass_file(take_value(args, &mut i, arg)?)?);
            }
            "--new-passphrase-fd" => {
                let raw = take_value(args, &mut i, arg)?;
                new_pass_fd = Some(parse_fd(raw, arg, "an integer fd", false)?);
            }
            "--passphrase-fd" => {
                let raw = take_value(args, &mut i, arg)?;
                pass_fd = Some(parse_fd(raw, arg, "an integer fd", false)?);
            }
            other if other.starts_with("--new-passphrase-fd=") => {
                let raw = &other["--new-passphrase-fd=".len()..];
                new_pass_fd = Some(parse_fd(
                    raw,
                    "--new-passphrase-fd",
                    "an integer fd",
                    false,
                )?);
                i += 1;
            }
            other if other.starts_with("--passphrase-fd=") => {
                let raw = &other["--passphrase-fd=".len()..];
                pass_fd = Some(parse_fd(raw, "--passphrase-fd", "an integer fd", false)?);
                i += 1;
            }
            other if other.starts_with("--") => {
                eprintln!("unknown argument {other}");
                return Err(1);
            }
            other => {
                positional.push(other.to_string());
                i += 1;
            }
        }
    }
    if pass.is_none() && new_pass.is_none() {
        match (pass_fd, new_pass_fd) {
            (Some(a), Some(b)) if a == b => {
                let (o, n) = pass::read_two_frames(a)?;
                pass = Some(o);
                new_pass = Some(n);
            }
            (Some(a), Some(b)) => {
                pass = Some(pass::read_pass_fd(a)?);
                new_pass = Some(pass::read_pass_fd(b)?);
            }
            (Some(a), None) => pass = Some(pass::read_pass_fd(a)?),
            (None, Some(b)) => new_pass = Some(pass::read_pass_fd(b)?),
            (None, None) => {}
        }
    } else {
        if pass.is_none()
            && let Some(fd) = pass_fd
        {
            pass = Some(pass::read_pass_fd(fd)?);
        }
        if new_pass.is_none()
            && let Some(fd) = new_pass_fd
        {
            new_pass = Some(pass::read_pass_fd(fd)?);
        }
    }
    if let Some(env) = std::env::var_os("QZSFS_PASSPHRASE")
        && pass.is_none()
    {
        pass = Some(env.to_string_lossy().into_owned().into_bytes());
    }
    if let Some(env) = std::env::var_os("QZSFS_NEW_PASSPHRASE")
        && new_pass.is_none()
    {
        new_pass = Some(env.to_string_lossy().into_owned().into_bytes());
    }
    let Some(image) = positional.first().map(PathBuf::from) else {
        usage::print();
        return Err(1);
    };
    positional.remove(0);
    Ok(Args {
        image,
        pass,
        new_pass,
        positional,
        pass_file: None,
        pass_fd: None,
        new_pass_file: None,
        new_pass_fd: None,
    })
}
