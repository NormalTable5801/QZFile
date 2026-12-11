// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! inode（SPEC §6）：256 B 定长，15 个一页，**绝不跨块**。

use qzsfs_format::BLOCK_SIZE;

use crate::volume::MountError;

/// 一个 inline extent：`logic u32 ‖ phys u32 ‖ len u32`，`len` 单位块。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// 逻辑块号。
    pub logic: u32,
    /// 数据区序号（不是镜像绝对块号）。
    pub phys: u32,
    /// 连续块数。
    pub len: u32,
}

impl Extent {
    /// 是否覆盖某个逻辑块。
    #[must_use]
    pub fn covers(&self, logic: u64) -> bool {
        let end = u64::from(self.logic) + u64::from(self.len);
        logic >= u64::from(self.logic) && logic < end
    }

    /// 逻辑块 → 数据区序号。
    #[must_use]
    pub fn map(&self, logic: u64) -> u64 {
        u64::from(self.phys) + (logic - u64::from(self.logic))
    }
}

/// inode 的只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inode {
    /// 权限位（含类型位）。
    pub mode: u16,
    /// 硬链接数。
    pub nlink: u16,
    /// 属主。
    pub uid: u32,
    /// 属组。
    pub gid: u32,
    /// 字节数。
    pub size: u64,
    /// 已分配块数（512 B 单位）。
    pub blocks: u64,
    /// 访问时间（100 ns since 1601）。
    pub atime: u64,
    /// 修改时间。
    pub mtime: u64,
    /// 状态变更时间。
    pub ctime: u64,
    /// 创建时间。
    pub crtime: u64,
    /// 必须为 0。
    pub flags: u32,
    /// 防 ABA 的代际。
    pub generation: u32,
    /// 前四个 extent（小文件全内联）。
    pub inline_extents: Vec<Extent>,
    /// 溢出 extent 树的根（数据区序号），0 表示没有。
    pub extent_root: u64,
    /// ≤ 60 B 的符号链接目标直接内联（长目标走数据块，按 `size` 读）。
    pub symlink_inline: [u8; 60],
}

impl Inode {
    /// 从 256 B 解出。
    pub fn parse(raw: &[u8]) -> Result<Self, MountError> {
        if raw.len() != 256 {
            return Err(MountError::Format("inode length is not 256 B"));
        }
        let u16_at = |at: usize| u16::from_le_bytes([raw[at], raw[at + 1]]);
        let u32_at =
            |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        let u64_at = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&raw[at..at + 8]);
            u64::from_le_bytes(b)
        };

        if u32_at(60) != 0 {
            return Err(MountError::Format("inode flags are non-zero"));
        }
        if raw[124..132].iter().any(|b| *b != 0) || raw[192..256].iter().any(|b| *b != 0) {
            return Err(MountError::Format("inode reserved area is non-zero"));
        }

        let mut inline_extents = Vec::new();
        for i in 0..4 {
            let base = 68 + i * 12;
            let len = u32_at(base + 8);
            if len == 0 {
                continue;
            }
            let logic = u32_at(base);
            let phys = u32_at(base + 4);
            // `logic + len` / `phys + len` 回绕后，映射会落到合法范围之外：读端拿到
            // 一个「起点看着正常、长度绕过 2^32」的 extent，就会去读不属于它的块。
            // 这一步不做，就不算「解析过」——模糊测试（fuzz/fuzz_targets/qzsfs_inode.rs）
            // 就是拿这条断言把这个洞钉住的。
            if logic.checked_add(len).is_none() || phys.checked_add(len).is_none() {
                return Err(MountError::Format(
                    "inode extent overflows its 32-bit range",
                ));
            }
            inline_extents.push(Extent { logic, phys, len });
        }

        Ok(Self {
            mode: u16_at(0),
            nlink: u16_at(2),
            uid: u32_at(4),
            gid: u32_at(8),
            size: u64_at(12),
            blocks: u64_at(20),
            atime: u64_at(28),
            mtime: u64_at(36),
            ctime: u64_at(44),
            crtime: u64_at(52),
            flags: u32_at(60),
            generation: u32_at(64),
            inline_extents,
            extent_root: u64_at(116),
            symlink_inline: {
                let mut t = [0u8; 60];
                t.copy_from_slice(&raw[132..192]);
                t
            },
        })
    }

    /// 编回 256 B（`parse` 的逆）。写路径用；保留区一律 0。
    #[must_use]
    pub fn encode(&self) -> [u8; 256] {
        let mut out = [0u8; 256];
        out[0..2].copy_from_slice(&self.mode.to_le_bytes());
        out[2..4].copy_from_slice(&self.nlink.to_le_bytes());
        out[4..8].copy_from_slice(&self.uid.to_le_bytes());
        out[8..12].copy_from_slice(&self.gid.to_le_bytes());
        out[12..20].copy_from_slice(&self.size.to_le_bytes());
        out[20..28].copy_from_slice(&(self.blocks * (BLOCK_SIZE / 512)).to_le_bytes());
        out[28..36].copy_from_slice(&self.atime.to_le_bytes());
        out[36..44].copy_from_slice(&self.mtime.to_le_bytes());
        out[44..52].copy_from_slice(&self.ctime.to_le_bytes());
        out[52..60].copy_from_slice(&self.crtime.to_le_bytes());
        out[60..64].copy_from_slice(&self.flags.to_le_bytes());
        out[64..68].copy_from_slice(&self.generation.to_le_bytes());
        for (i, e) in self.inline_extents.iter().take(4).enumerate() {
            let at = 68 + i * 12;
            out[at..at + 4].copy_from_slice(&e.logic.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&e.phys.to_le_bytes());
            out[at + 8..at + 12].copy_from_slice(&e.len.to_le_bytes());
        }
        out[116..124].copy_from_slice(&self.extent_root.to_le_bytes());
        out[132..192].copy_from_slice(&self.symlink_inline);
        out
    }

    /// 目录。
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.mode & 0o170_000 == 0o040_000
    }

    /// 普通文件。
    #[must_use]
    pub fn is_file(&self) -> bool {
        self.mode & 0o170_000 == 0o100_000
    }

    /// 符号链接。
    #[must_use]
    pub fn is_symlink(&self) -> bool {
        self.mode & 0o170_000 == 0o120_000
    }

    /// 数据块数（4096 单位）。
    #[must_use]
    pub fn data_blocks(&self) -> u64 {
        self.size.div_ceil(BLOCK_SIZE)
    }
}
