// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 真实建卷（`qzsfs create`）：与 golden 路径共用 [`crate::build`]，只换三处输入。
//!
//! 三处差别，别的一概相同（同一份 `Layout`、同一套超级块封法）：
//!
//! 1. **种子**来自系统熵源（`getrandom`），不是固定值——DEK、salt、uuid、每个
//!    nonce 都从它派生，所以两次 `create` 的字节必须不同；
//! 2. **密钥槽参数**用 [`SlotParams::V1`]（256 MiB / 3 轮 / 4 道），不是测试小参数；
//! 3. **`created_at`** 写当下，不是 0。
//!
//! 一句话：`create` 出来的卷必须能被 `mini-mkfs` 的 golden 用例读、被 `fsck` 判干净，
//! 差别只在"不可复现的那三个字段"。

use std::path::Path;

use qzsfs_crypto::SlotParams;

use crate::{ImageReport, ImageSpec, MkfsError, build};

/// `qzsfs create` 的输入。`total_blocks` 由调用方用 `Layout::from_size_bytes` 算好，
/// 校验（对齐 / 上下界）也只有那一条算术路径，这里不重复判断。
#[derive(Debug, Clone)]
pub struct CreateOptions {
    /// 标称容量对应的数据区块数。
    pub total_blocks: u64,
    /// 口令。空口令由 CLI 拒绝——这里不做兜底，否则"空口令也能建卷"会被静默接受。
    pub passphrase: Vec<u8>,
    /// 卷标（UTF-8，≤ 64 B）。
    pub label: String,
}

/// 建一个真实的空卷。`path` 会被截断重写（"目标已存在"由 CLI 判，不在这一层）。
///
/// 空卷只落少量块：两份超级块、租约块、两张位图、inode 表、根目录块、备份布局块；
/// 其余是稀疏洞（读出来全零，首次分配时由写路径初始化）。
pub fn create_image(path: &Path, opts: &CreateOptions) -> Result<ImageReport, MkfsError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| MkfsError::Entropy)?;

    let spec = ImageSpec {
        total_blocks: opts.total_blocks,
        seed,
        passphrase: opts.passphrase.clone(),
        label: opts.label.clone(),
        files: Vec::new(),
        dirs: Vec::new(),
        slot_params: SlotParams::V1,
        created_at: now_secs(),
    };
    build(path, &spec)
}

/// 当前 Unix 秒。取不到（系统时钟早于 1970）时写 0：宁可记录成 0，也不 panic。
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
