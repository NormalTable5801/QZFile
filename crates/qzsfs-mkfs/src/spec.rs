// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 建卷的输入与输出类型：`ImageSpec`、`ImageReport`，以及测试用的文件 / 目录描述。

use qzsfs_crypto::SlotParams;
use qzsfs_device::fs::Sparse;
use qzsfs_format::Layout;

/// 建卷输入。全是定值，没有"当前时间"这类隐含输入。
#[derive(Debug, Clone)]
pub struct ImageSpec {
    /// 标称容量对应的数据区块数。
    pub total_blocks: u64,
    /// 确定性种子：DEK、salt、uuid、每个 nonce 都从它派生。
    pub seed: [u8; 32],
    /// 包 DEK 用的口令。
    pub passphrase: Vec<u8>,
    /// 卷标（UTF-8，≤ 64 B）。
    pub label: String,
    /// 根目录下的测试文件（按顺序分配数据块，确定性）。
    pub files: Vec<TestFile>,
    /// 根目录下的子目录（`many_files` 用；与 `files` 互斥）。
    pub dirs: Vec<TestDir>,
    /// 密钥槽的 Argon2id 参数：真实建卷用 [`SlotParams::V1`]，golden/单测用 `TEST`。
    pub slot_params: SlotParams,
    /// 建卷时间（Unix 秒）。golden 必须是 0（不能含"当前时间"），真实建卷写当下。
    pub created_at: u64,
}

/// 建卷时写进根目录的一个文件。内容按 4096 对齐铺在连续块上（一个 inline extent 覆盖）。
#[derive(Debug, Clone)]
pub struct TestFile {
    /// 文件名（≤ 255 B）。
    pub name: String,
    /// 内容。
    pub data: Vec<u8>,
    /// 权限位（含类型位，普通文件用 `0o100644`）。
    pub mode: u16,
}

impl TestFile {
    /// 普通文件，`0o100644`。
    #[must_use]
    pub fn new(name: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            data: data.into(),
            mode: 0o100_644,
        }
    }
}

impl ImageSpec {
    /// 8 GiB 空卷 + 固定 seed。`TEST-PLAN.md` §4 那条 golden 用的就是它。
    #[must_use]
    pub fn empty_8gib() -> Self {
        Self {
            total_blocks: 2_097_152,
            seed: [0x5au8; 32],
            passphrase: b"qzsfs-test".to_vec(),
            label: "qzsfs-empty-8gib".to_string(),
            files: Vec::new(),
            dirs: Vec::new(),
            slot_params: SlotParams::TEST,
            created_at: 0,
        }
    }

    /// 64 MiB 下界卷，单测用（跑得快，布局分支与 8 GiB 同一条算术路径）。
    #[must_use]
    pub fn empty_64mib() -> Self {
        Self {
            total_blocks: 16_384,
            ..Self::empty_8gib()
        }
    }
}

/// 建卷结果。
#[derive(Debug, Clone)]
pub struct ImageReport {
    /// 布局（调用方可直接拿去比对 §2 的表）。
    pub layout: Layout,
    /// 镜像逻辑长度（字节）。
    pub image_bytes: u64,
    /// 写进超级块的 `write_ops`。
    pub write_ops: u64,
    /// 镜像 uuid（同时是 HKDF salt 与回滚记录文件名）。
    pub image_uuid: [u8; 16],
    /// 实际落盘的块数（其余是稀疏洞）。
    pub blocks_written: u64,
    /// 宿主文件是否真的拿到了稀疏语义。
    ///
    /// 这是"逻辑长度 ≠ 物理占用"能否成立的前提，也是唯一能让调用方在
    /// Windows / SMB / exFAT 上把"实占 = 标称容量"这件事告诉用户的地方。
    /// 不中断建卷：卷是可用的，只是费盘。
    pub sparse: Sparse,
    /// 稀疏**实测**是否生效（拉长之后问文件系统的已分配量）。
    ///
    /// 与 [`Self::sparse`] 的区别是"尝试"和"结果"：`sparse` 说平台调用有没有报错，
    /// 这个说洞到底留住了没有。宿主是网盘 / SMB / exFAT 时前者是 `Applied`、
    /// 后者是 `false`——用户看到的必须是后者。
    pub effective_sparse: bool,
}

/// 根目录下的一个子目录（只支持一层，够 10 万文件用）。
#[derive(Debug, Clone)]
pub struct TestDir {
    /// 目录名。
    pub name: String,
    /// 目录里的文件。
    pub files: Vec<TestFile>,
}

impl TestDir {
    /// 用 `f0000.txt` 这类确定性名字铺 `n` 个文件；每 50 个里有一个带内容，
    /// 其余是 0 字节，10 万文件不必真写 10 万块。
    #[must_use]
    pub fn with_files(name: impl Into<String>, n: usize) -> Self {
        let files = (0..n)
            .map(|i| {
                let data = if i % 50 == 0 {
                    format!("file {i}\n").into_bytes()
                } else {
                    Vec::new()
                };
                TestFile::new(format!("f{i:04}.txt"), data)
            })
            .collect();
        Self {
            name: name.into(),
            files,
        }
    }
}

impl ImageSpec {
    /// 8 GiB、`dirs` 个目录 × 每个 `per_dir` 个文件。
    #[must_use]
    pub fn many_files(dirs: usize, per_dir: usize) -> Self {
        Self {
            dirs: (0..dirs)
                .map(|i| TestDir::with_files(format!("d{i:04}"), per_dir))
                .collect(),
            ..Self::empty_8gib()
        }
    }
}
