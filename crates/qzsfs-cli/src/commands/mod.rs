// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 命令外壳：解析自己的参数、调核心、打印结果。
//!
//! `lib.rs` 的 `run` 只把命令名分发到这里，`args` 提供各条命令共用的取值与 fd 解析。

pub(crate) mod check;
pub(crate) mod create;
pub(crate) mod info;
pub(crate) mod inspect;
pub(crate) mod keys;
pub(crate) mod mount;
pub(crate) mod mutate;
pub(crate) mod refused;
