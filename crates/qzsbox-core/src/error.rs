// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsbox` 的退出码映射（docs/ERRORS.md §1）。
//!
//! 格式层的 [`QbError`] 只覆盖"读到的东西不对"；进程层还会遇到"不是给我的"
//! "口令错""目标已存在"这些和密码学无关的状态，两者在这里合成一个错误类型，
//! 由 CLI 统一取 `exit_code()`。
//!
//! 注意 **3 / 4 / 5 必须分开**：3 是"数据坏了或密钥错"，4 是"这封不是给我的"，
//! 5 是"口令错"。但 3 内部不再细分：密钥错与密文坏对外是同一句话。

use std::fmt;
use std::io;

use qzsbox_format::QbError;

/// `qzsbox` 的进程级错误。
#[derive(Debug)]
pub enum BoxError {
    /// 格式层拒绝（magic / 版本 / 算法位 / 保留位 / 长度不符）。
    Format(QbError),
    /// I/O 失败：源不存在、盘满、权限不足。
    Io(io::Error),
    /// 认证失败：tag 不对、密钥不对、密文被改。对外一句话。
    Auth,
    /// `recipient_tag` 与本机身份不匹配：这封不是给我的。
    RecipientMismatch,
    /// 私钥文件解锁失败（口令错或 KDF 参数被改）。
    BadPassphrase,
    /// 输出目标已存在且没给 `--force`。
    TargetExists,
    /// 命令行用法错误。
    Usage(String),
    /// 源文件比声明的长度更长（边读边写时发现源被改过）。
    SourceChanged,
    /// 元数据不是 SPEC §13.4 规定的规范形式。
    BadMeta,
    /// 私钥文件结构不对（magic / 版本 / 套件 / 长度）。
    BadKeyFile,
    /// 公钥字符串不是合法的 bech32，或 HRP 不对。
    BadPublicKey,
}

impl BoxError {
    /// 家族退出码。
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => 1,
            Self::Io(_) | Self::SourceChanged => 2,
            Self::Auth => 3,
            Self::RecipientMismatch => 4,
            Self::BadPassphrase => 5,
            Self::Format(e) => e.exit_code(),
            Self::BadMeta => 3,
            Self::BadKeyFile | Self::BadPublicKey => 6,
            Self::TargetExists => 7,
        }
    }
}

impl fmt::Display for BoxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Auth => write!(f, "authentication failed: content is incomplete or damaged"),
            Self::RecipientMismatch => write!(f, "this capsule is not for this key"),
            Self::BadPassphrase => write!(
                f,
                "cannot unlock the private key: wrong passphrase or changed parameters"
            ),
            Self::TargetExists => write!(f, "target exists (use --force to overwrite)"),
            Self::Usage(msg) => write!(f, "usage error: {msg}"),
            Self::SourceChanged => write!(f, "source file grew while it was being read"),
            Self::BadMeta => write!(f, "metadata is not in canonical form"),
            Self::BadKeyFile => write!(f, "private key file has the wrong structure"),
            Self::BadPublicKey => write!(f, "public key is not a valid bech32 string"),
        }
    }
}

impl std::error::Error for BoxError {}

/// 只供测试与断言使用：I/O 错误按 `ErrorKind` 比，格式错误按枚举比。
/// 生产路径不做错误相等性判断（那会把"哪种失败"变成可分支的信息）。
impl PartialEq for BoxError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Format(a), Self::Format(b)) => a == b,
            (Self::Io(a), Self::Io(b)) => a.kind() == b.kind(),
            (Self::Usage(a), Self::Usage(b)) => a == b,
            (Self::Auth, Self::Auth)
            | (Self::RecipientMismatch, Self::RecipientMismatch)
            | (Self::BadPassphrase, Self::BadPassphrase)
            | (Self::TargetExists, Self::TargetExists)
            | (Self::SourceChanged, Self::SourceChanged)
            | (Self::BadMeta, Self::BadMeta)
            | (Self::BadKeyFile, Self::BadKeyFile)
            | (Self::BadPublicKey, Self::BadPublicKey) => true,
            _ => false,
        }
    }
}

impl From<QbError> for BoxError {
    fn from(e: QbError) -> Self {
        Self::Format(e)
    }
}

impl From<io::Error> for BoxError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
