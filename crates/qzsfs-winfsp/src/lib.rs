//! Windows WinFsp 后端，只做协议翻译，不做语义修正。
//!
//! 语义全部落在 `qzsfs-core`：这里是 WinFsp 的 `FileSystemContext` 适配层。
//! 与 `qzsfs-fuse` 的分工一样——路径拆分、错误码映射、目录项打包，
//! 不碰块、不碰 journal。
//!
//! 已知简化（和 fuse 后端一致，文档里登记过）：
//! - 符号链接按普通文件呈现（WinFsp 要 reparse point 才能做真链接）；
//! - 没有写回缓存，`write` 直接落到 core（写回缓存是 fuse 侧先做的实验）；
//! - 权限位只存在卷里，Windows 侧统一给 Everyone 全权（`persistent_acls=false`）。

#![cfg(windows)]

mod fs;

pub use fs::{QzWinFs, mount};
