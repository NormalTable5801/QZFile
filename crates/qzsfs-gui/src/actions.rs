// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 动作 → 等价 CLI 命令。
//!
//! UI §6 铁律 3：**每个动作必须回显等价 CLI 命令**，GUI 不提供 CLI 做不到的能力。
//! 这里把"回显"做成类型上的一条路径：`Action` 是唯一能描述动作的东西，
//! 它自带 `cli()`，所以 UI 想说"我要建卷"就只能走这个枚举，顺手就拿到了命令行。
//!
//! 对等性（§3.2 的集合包含断言）将来由 CI 从 `Action` 的匹配臂生成，比人工 review 可靠。

use std::path::{Path, PathBuf};

/// 一个可以回显成 CLI 的动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// 建卷：`qzsfs create <镜像> --size <N> --label <名字>`
    Create {
        path: PathBuf,
        size: String,
        label: String,
    },
    /// 只读看头：`qzsfs info <镜像>`
    Info { path: PathBuf },
    /// 解锁体检：`qzsfs fsck <镜像>`
    Fsck { path: PathBuf },
    /// 挂载：`qzsfs mount <镜像> <挂载点> [--rw]`
    Mount {
        path: PathBuf,
        mountpoint: PathBuf,
        rw: bool,
    },
    /// 卸载：`qzsfs unmount <挂载点>`
    Unmount { mountpoint: PathBuf },
    /// 改密：`qzsfs passwd <镜像>`
    Passwd { path: PathBuf },
    /// 销毁：`qzsfs destroy <镜像> --yes`
    Destroy { path: PathBuf },
}

impl Action {
    /// 等价的 CLI 命令串。GUI 的每个按钮旁边都要能看见它。
    #[must_use]
    pub fn cli(&self) -> String {
        match self {
            Self::Create { path, size, label } => format!(
                "qzsfs create {} --size {size} --label {}",
                quote(path),
                quote_str(label)
            ),
            Self::Info { path } => format!("qzsfs info {}", quote(path)),
            Self::Fsck { path } => format!("qzsfs fsck {}", quote(path)),
            Self::Mount {
                path,
                mountpoint,
                rw,
            } => format!(
                "qzsfs mount {} {}{}",
                quote(path),
                quote(mountpoint),
                if *rw { " --rw" } else { "" }
            ),
            Self::Unmount { mountpoint } => format!("qzsfs unmount {}", quote(mountpoint)),
            Self::Passwd { path } => format!("qzsfs passwd {}", quote(path)),
            Self::Destroy { path } => format!("qzsfs destroy {} --yes", quote(path)),
        }
    }

    /// 口令永远从文件/环境来，不进 argv；这条约束也要在回显里体现。
    #[must_use]
    pub fn cli_with_pass_file(&self, pass_file: &Path) -> String {
        format!("{} --passphrase-file {}", self.cli(), quote(pass_file))
    }
}

/// 路径的引号处理：含空格时加引号，免得用户复制到 shell 里断成两段。
fn quote(p: &Path) -> String {
    quote_str(&p.display().to_string())
}

fn quote_str(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    if s.chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\'')
    {
        // 单引号是 POSIX 里唯一不用再关心 `$` / 反引号 / 反斜杠的写法；
        // 字符串里的单引号按 `'\''` 收尾再开。
        format!("'{}'", s.replace('\'', "'\\''"))
    } else {
        s.to_string()
    }
}
