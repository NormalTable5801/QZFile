// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 挂载会话的控制面 —— 实现在 `qzsfs_control::session`，这里只是把路径留在原处。
//!
//! 为什么挪走：Windows 后端（`qzsfs-winfsp`）需要同一套"建会话 / 接客户端 / 按协议回答"，
//! 而这段逻辑**一行都不碰 FUSE**（它只用 `qzsfs-control` 的 `Listener` / `Conn`）。
//! 留在 `qzsfs-fuse` 里，Windows 就得复制一份，协议迟早漂移。
//!
//! 现在载体由 `qzsfs-control` 按平台选：Linux = Unix domain socket，Windows = 命名管道。
//! `qzsfs-fuse` 这边照旧 `use qzsfs_fuse::control::Session`，一行调用点都不用改。

pub use qzsfs_control::session::{Session, Shared, StartOptions, describe};
