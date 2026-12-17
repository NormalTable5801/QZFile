// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 通用参数：镜像、口令来源、剩余位置参数。
//!
//! 各条命令共用 [`Args`]（`#[command(flatten)]`）：clap 只解析 `--passphrase-*`
//! 的**来源**（文件路径 / fd）；真正的口令字节由 [`Args::resolve`] 在解析完成后读出来，
//! 口径是：文件 > fd（同一 fd 读两帧）> 环境变量。
//!
//! fd 延后到解析完再读，是因为 `passwd` 的旧、新口令可能来自同一个 fd，
//! 顺序必须是"旧帧在前、新帧在后"。边解析边读会把顺序交给参数书写顺序，太脆。

use std::path::PathBuf;

use crate::pass;

/// One parsed command line: image, remaining positional arguments and passphrase sources.
#[derive(clap::Args, Clone)]
pub(crate) struct Args {
    /// Image file path.
    pub(crate) image: PathBuf,
    /// Positional arguments after the image, handed to the command in order.
    #[arg(value_name = "ARG")]
    pub(crate) positional: Vec<String>,
    /// Read the passphrase from a file (trailing CR/LF stripped).
    #[arg(long = "passphrase-file", value_name = "FILE")]
    pass_file: Option<PathBuf>,
    /// Read one passphrase frame from an inherited fd.
    #[arg(long = "passphrase-fd", value_name = "N")]
    pass_fd: Option<i32>,
    /// `passwd` only: read the new passphrase from a file.
    #[arg(long = "new-passphrase-file", value_name = "FILE")]
    new_pass_file: Option<PathBuf>,
    /// `passwd` only: read the new passphrase from an fd (may share the old passphrase fd).
    #[arg(long = "new-passphrase-fd", value_name = "N")]
    new_pass_fd: Option<i32>,

    #[arg(skip)]
    pub(crate) pass: Option<Vec<u8>>,
    /// 只有 `passwd` 用：新口令（`--new-passphrase-file` / `--new-passphrase-fd` /
    /// `QZSFS_NEW_PASSPHRASE`）。
    #[arg(skip)]
    pub(crate) new_pass: Option<Vec<u8>>,
}

impl Args {
    /// 把 clap 解析出的口令来源读成字节：文件优先，其次 fd（同一 fd 读两帧），
    /// 最后环境变量。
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
