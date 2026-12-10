// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 失败原因，以及它的 `Display` / `From` 实现。

use std::fmt;

/// 失败原因。
#[derive(Debug)]
pub enum MkfsError {
    /// 系统调用失败。
    Io(std::io::Error),
    /// 布局参数不合法（太小 / 太大 / 不对齐）。
    Layout(qzsfs_format::LayoutError),
    /// 密码层拒绝（参数、长度、tag）。
    Crypto(qzsfs_crypto::QsError),
    /// 卷标超长。
    LabelTooLong,
    /// 系统熵源不可用（`create` 抽种子时）。已用尽/被策略禁用的内核熵源不重试。
    Entropy,
}

impl fmt::Display for MkfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "writing the image failed: {e}"),
            Self::Layout(e) => write!(f, "invalid layout: {e}"),
            Self::Crypto(e) => write!(f, "rejected by the crypto layer: {e}"),
            Self::LabelTooLong => write!(f, "volume label exceeds 64 B"),
            Self::Entropy => write!(
                f,
                "could not get system randomness (entropy source unavailable)"
            ),
        }
    }
}

impl std::error::Error for MkfsError {}

impl From<std::io::Error> for MkfsError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<qzsfs_crypto::QsError> for MkfsError {
    fn from(e: qzsfs_crypto::QsError) -> Self {
        Self::Crypto(e)
    }
}
