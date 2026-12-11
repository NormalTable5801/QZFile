// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! QZSFS 只读路径：开卷、选超级块、解槽、读 inode / 目录 / 文件。
//!
//! 顺序按 SPEC §3.3 与 §10 固定，不可交换：
//! ① 明文头校验（零密码学）→ ② 解锁拿 DEK → ③ 试解 A/B 取 `sb_seq` 最大者 →
//! ④ 布局与算术比对 → ⑤ 才允许读元数据。
//!
//! 这里没有并发，但**有**一层可选的写回缓存 [`WriteCache`]：两个挂载后端共用同一份，
//! 免得"同一批写在 FUSE 与 WinFsp 上行为不同"这种差异藏进两份复制代码里。

mod cache;
mod dir;
mod fsck;
mod inode;
mod slots;
mod volume;
mod write;

pub use cache::WriteCache;
pub use dir::DirEntry;
pub use fsck::{Fix, Issue, RepairResult, Report as FsckReport};
pub use inode::{Extent, Inode};
pub use qzsfs_format::SuperblockBody;
pub use volume::{MountError, StatFs, Volume, image_len};
pub use write::{MODE_DIR, MODE_FILE, MODE_SYMLINK};

/// 目录项查找键：`BLAKE3(SIV(fold(name)))[0..16]`（SPEC §7.1）。
pub use qzsfs_crypto::dir_key;
