// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 三态保险箱的 Agent broker：策略判定、审计链、会话与工具调用。
//!
//! 口令只由 broker 进程经管道持有；桥（M3）只转发 JSON-RPC。

pub mod audit;
pub mod broker;
pub mod codec;
pub mod mcp;
pub mod policy;
pub mod sealed;
pub mod session;
pub mod store;

/// qzsfs-agent 的 CLI 子命令表（GUI 对等性测试也读它）。
pub const SUBCOMMANDS: &[&str] = &["serve", "stop", "mcp", "tree", "audit", "policy"];

use std::fmt;

/// broker 侧错误（配置、I/O、解锁、锁冲突）。工具调用的策略拒绝走
/// [`broker::ToolError`]，两者不混。
#[derive(Debug)]
pub enum AgentError {
    /// 同一个镜像已被另一个挂载或 Agent 会话持有。
    Locked(String),
    /// 策略文件、参数或状态不合法。
    Invalid(String),
    Io(std::io::Error),
    Core(qzsfs_core::MountError),
    Crypto(String),
    Audit(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked(m) | Self::Invalid(m) | Self::Crypto(m) | Self::Audit(m) => f.write_str(m),
            Self::Io(e) => write!(f, "{e}"),
            Self::Core(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for AgentError {}

impl From<std::io::Error> for AgentError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<qzsfs_core::MountError> for AgentError {
    fn from(e: qzsfs_core::MountError) -> Self {
        Self::Core(e)
    }
}

pub type AgentResult<T> = Result<T, AgentError>;
