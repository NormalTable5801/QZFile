// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `mkfs`：镜像写入器。两条路径，**同一套布局代码**：
//!
//! - [`build`] + [`ImageSpec`]：确定性（同一 seed 同一字节）。整镜像 golden 与
//!   "两端逐字节一致"靠它；`mini-mkfs` 二进制与全部测试走这条。
//! - [`create_image`] + [`CreateOptions`]：真实建卷（`qzsfs create`）。种子来自
//!   系统熵源、密钥槽用 [`SlotParams::V1`]（256 MiB / 3 轮 / 4 道）、`created_at` 写当下。
//!
//! 两条路的差别只有这三处输入，落盘算术完全共用，golden 用例因此能覆盖
//! `create` 写出来的字节结构。
//!
//! 落盘口径（SPEC 未写死的三处，集中记在这里，避免散落）：
//!
//! 1. **超级块的两个 tag 是同一个值**，见 `qzsfs_crypto::superblock` 的模块注释。
//! 2. **元数据块的 AAD `block_id` 取镜像绝对块号**；只有数据块（class=1）取
//!    "数据区序号 i"（§5.1 明确要求）。理由：元数据块没有数据区序号可言，
//!    而绝对块号同样唯一且不随卷内偏移变化。
//! 3. **`write_ops` 写"整个建卷过程会发生的加密次数"**（本函数算出来的定值），
//!    而不是"写超级块之前已经发生的次数"，后者会让 A、B 两份超级块记录不同的值。
//!
//! 建出来的空卷只含：两份超级块、租约块、两张位图各一块、inode 表一块、
//! 根目录一个数据块、备份布局块。其余块保持稀疏（读出来是全零），
//! 由分配器在首次分配时初始化。

mod create;
mod encode;
mod error;
mod material;
mod plan;
mod reader;
mod spec;
mod writer;

pub use create::{CreateOptions, create_image};
pub use error::MkfsError;
pub use reader::{image_hash, read_root_names};
pub use spec::{ImageReport, ImageSpec, TestDir, TestFile};
pub use writer::{build, build_tree};

use qzsfs_format::BLOCK_SIZE;
use qzsfs_format::body::BODY_PLAIN_LEN;

/// 根 inode 号恒为 0（SPEC §3.2 `root_inode`）。
pub const ROOT_INODE: u64 = 0;

/// 根目录的目录代际。
const ROOT_DIR_GENERATION: u32 = 0;

/// 体明文长度。
const BODY_PLAIN: usize = BODY_PLAIN_LEN;

/// 一个目录页（4 KiB）。
type Page = [u8; BLOCK_SIZE as usize];

/// 一个目录的全部页。
type DirPages = Vec<Page>;
