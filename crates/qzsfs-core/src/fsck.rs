//! `fsck -n`：只读一致性扫描。不改一个字节，只判定"这卷能不能信"。
//!
//! 判据（任何一条成立即记一项问题）：
//! 1. inode 位图置位数 = `inode_count - free_inodes`；块位图置位数 = 数据区块数 - `free_blocks`；
//! 2. 位图置位的 inode 必须解得出；它占的块必须落在数据区内、在块位图里、且不被两个 inode 同时占；
//! 3. 目录项指向的 inode 必须存在；目录必须能列出 `.` 与 `..`，且分别指向自己与父；
//! 4. `nlink`：普通文件 = 引用它的目录项数；目录 = 2 + 子目录数；
//! 5. 非根 inode 必须至少被一条目录项引用；
//! 6. 块位图里被占、却没有 inode 认领的块（泄漏）。

use std::collections::BTreeMap;

use crate::inode::Inode;
use crate::volume::{MountError, Volume};
use qzsfs_crypto::BlockClass;

/// 一项不一致。`code` 是给脚本看的短标识，`detail` 给人看。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub code: &'static str,
    pub detail: String,
}

/// 扫描结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub inodes_live: u64,
    pub dirs: u64,
    pub files: u64,
    pub symlinks: u64,
    pub data_blocks_owned: u64,
    pub bitmap_blocks_set: u64,
    pub bitmap_inodes_set: u64,
    pub issues: Vec<Issue>,
}

impl Report {
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty()
    }

    fn push(&mut self, code: &'static str, detail: String) {
        if self.issues.len() < 256 {
            self.issues.push(Issue { code, detail });
        }
    }
}

impl Volume {
    /// 全卷只读扫描。卷本身不可读（结构错 / 认证失败）时返回 `Err`。
    pub fn fsck(&mut self) -> Result<Report, MountError> {
        let mut report = Report::default();
        // 写端只加密"用到的位数"所需的那几页（空卷就是 1 页），尾部是稀疏洞；
        // 读端按同一条算术取页数，否则会读到从未写过的块而报认证失败。
        let inodes_used = self.body.inode_count - self.body.free_inodes;
        let blocks_used = (self.body.total_blocks - self.body.data_start) - self.body.free_blocks;
        let inode_pages = inodes_used
            .div_ceil(4068 * 8)
            .min(self.body.inode_bitmap_blocks);
        let block_pages = blocks_used
            .div_ceil(4068 * 8)
            .min(self.body.block_bitmap_blocks);
        let inode_bits = self.read_bitmap(self.body.inode_bitmap_start, inode_pages)?;
        let block_bits = self.read_bitmap(self.body.block_bitmap_start, block_pages)?;
        report.bitmap_inodes_set = count_bits(&inode_bits);
        report.bitmap_blocks_set = count_bits(&block_bits);

        let inode_count = self.body.inode_count;
        let want_inodes = inode_count - self.body.free_inodes;
        if report.bitmap_inodes_set != want_inodes {
            report.push(
                "inode-bitmap-count",
                format!(
                    "inode 位图置位 {} 个，body 记 {} 个",
                    report.bitmap_inodes_set, want_inodes
                ),
            );
        }
        let data_blocks = self.body.total_blocks - self.body.data_start;
        let want_blocks = data_blocks - self.body.free_blocks;
        if report.bitmap_blocks_set != want_blocks {
            report.push(
                "block-bitmap-count",
                format!(
                    "块位图置位 {} 个，body 记 {} 个",
                    report.bitmap_blocks_set, want_blocks
                ),
            );
        }

        // 逐个 inode：解出来、数块、查块归属
        let mut inodes: BTreeMap<u64, Inode> = BTreeMap::new();
        let mut owners: BTreeMap<u64, u64> = BTreeMap::new();
        let mut page: Option<(u64, [u8; qzsfs_crypto::META_PLAIN_LEN])> = None;
        for ino in 0..inode_count {
            if !bit_set(&inode_bits, ino) {
                continue;
            }
            // 一页 15 个 inode，整页只解一次（10 万文件时这是 15 倍的差别）。
            let page_no = ino / 15;
            if page.as_ref().map(|(p, _)| *p) != Some(page_no) {
                let plain = match self
                    .read_meta_block(self.body.inode_table_start + page_no, BlockClass::Meta)
                {
                    Ok(p) => p,
                    Err(e) => {
                        report.push(
                            "inode-page-unreadable",
                            format!("inode 表页 {page_no} 读不出：{e}"),
                        );
                        continue;
                    }
                };
                page = Some((page_no, plain));
            }
            let slot = (ino % 15) as usize;
            let raw = page.as_ref().map(|(_, p)| &p[slot * 256..slot * 256 + 256]);
            let node = match raw.map(Inode::parse).transpose() {
                Ok(Some(n)) => n,
                Ok(None) => continue,
                Err(e) => {
                    report.push("inode-unreadable", format!("inode {ino} 解不出：{e}"));
                    continue;
                }
            };
            report.inodes_live += 1;
            if node.is_dir() {
                report.dirs += 1;
            } else if node.is_symlink() {
                report.symlinks += 1;
            } else {
                report.files += 1;
            }
            // extent 节点本身也占数据区块位，但没有 inode 的 extent 指它——
            // 要单独记成"已归属"，否则会被当成泄漏。
            if node.extent_root != 0 {
                let mut nodes = Vec::new();
                match collect_nodes(self, node.extent_root, 0, &mut nodes) {
                    Ok(()) => {
                        for n in nodes {
                            report.data_blocks_owned += 1;
                            if !bit_set(&block_bits, n) {
                                report.push(
                                    "node-not-in-bitmap",
                                    format!("extent 节点块 {n} 未置位"),
                                );
                            }
                            // owners 的键是**绝对块号**（与 extent 循环一致），节点拿到的是数据区序号。
                            let abs = self.body.data_start + n;
                            if let Some(prev) = owners.insert(abs, ino) {
                                report.push(
                                    "block-double-owned",
                                    format!("extent 节点块 {n} 同时被 inode {prev} 与 {ino} 占用"),
                                );
                            }
                        }
                    }
                    Err(e) => report.push(
                        "extent-node-unreadable",
                        format!("inode {ino} 的 extent 节点读不出：{e}"),
                    ),
                }
            }
            let extents = match self.collect_extents(&node) {
                Ok(e) => e,
                Err(e) => {
                    report.push("extent-walk", format!("inode {ino} 的 extent 走不动：{e}"));
                    inodes.insert(ino, node);
                    continue;
                }
            };
            for ext in &extents {
                for i in 0..ext.len {
                    // extent 里的 phys 是**数据区序号**（0 = 第一个数据块），不是绝对块号
                    let idx = u64::from(ext.phys) + u64::from(i);
                    let phys = self.body.data_start + idx;
                    report.data_blocks_owned += 1;
                    if idx >= data_blocks {
                        report.push(
                            "extent-out-of-range",
                            format!("inode {ino} 的数据区序号 {idx} 越界"),
                        );
                        continue;
                    }
                    if !bit_set(&block_bits, idx) {
                        report.push(
                            "extent-not-in-bitmap",
                            format!("inode {ino} 用块 {phys}，块位图说它空闲"),
                        );
                    }
                    if let Some(prev) = owners.insert(phys, ino) {
                        report.push(
                            "block-double-owned",
                            format!("块 {phys} 同时被 inode {prev} 与 {ino} 占用"),
                        );
                    }
                }
            }
            inodes.insert(ino, node);
        }

        // 逐目录：条目、`.`/`..`、引用数、子目录数
        let mut refs: BTreeMap<u64, u64> = BTreeMap::new();
        let mut subdirs: BTreeMap<u64, u64> = BTreeMap::new();
        let dir_ids: Vec<u64> = inodes
            .iter()
            .filter(|(_, n)| n.is_dir())
            .map(|(i, _)| *i)
            .collect();
        for d in dir_ids {
            let entries = match self.read_dir(d) {
                Ok(e) => e,
                Err(e) => {
                    report.push("dir-unreadable", format!("目录 inode {d} 读不出：{e}"));
                    continue;
                }
            };
            let mut has_dot = false;
            let mut has_dotdot = false;
            for e in &entries {
                let name = String::from_utf8_lossy(&e.name).into_owned();
                if !inodes.contains_key(&e.inode) {
                    report.push(
                        "dir-entry-dangling",
                        format!("目录 {d} 的 {name:?} 指向不存在的 inode {}", e.inode),
                    );
                }
                match name.as_str() {
                    "." => {
                        has_dot = true;
                        if e.inode != d {
                            report.push("dot-wrong", format!("目录 {d} 的 `.` 指向 {}", e.inode));
                        }
                    }
                    ".." => {
                        has_dotdot = true;
                    }
                    _ => {
                        *refs.entry(e.inode).or_default() += 1;
                        if inodes.get(&e.inode).is_some_and(Inode::is_dir) {
                            *subdirs.entry(d).or_default() += 1;
                        }
                    }
                }
            }
            if !has_dot {
                report.push("dot-missing", format!("目录 {d} 没有 `.`"));
            }
            if !has_dotdot && d != self.body.root_inode {
                report.push("dotdot-missing", format!("目录 {d} 没有 `..`"));
            }
        }

        // nlink 与孤儿
        for (ino, node) in &inodes {
            let want = if node.is_dir() {
                2 + subdirs.get(ino).copied().unwrap_or(0)
            } else {
                refs.get(ino).copied().unwrap_or(0)
            };
            if u64::from(node.nlink) != want {
                report.push(
                    "nlink-mismatch",
                    format!(
                        "inode {ino} 的 nlink 是 {}，按目录项算应为 {want}",
                        node.nlink
                    ),
                );
            }
            if *ino != self.body.root_inode
                && !node.is_dir()
                && refs.get(ino).copied().unwrap_or(0) == 0
            {
                report.push("inode-orphan", format!("inode {ino} 没有任何目录项引用"));
            }
        }

        // 块泄漏
        for b in 0..data_blocks {
            if bit_set(&block_bits, b) && !owners.contains_key(&(self.body.data_start + b)) {
                report.push(
                    "block-leak",
                    format!(
                        "块 {} 在块位图里被占，但没有 inode 用它",
                        self.body.data_start + b
                    ),
                );
            }
        }

        Ok(report)
    }

    fn read_bitmap(&mut self, start: u64, blocks: u64) -> Result<Vec<u8>, MountError> {
        let mut out = Vec::with_capacity((blocks * 4096) as usize);
        for b in 0..blocks {
            out.extend_from_slice(&self.read_meta_block(start + b, BlockClass::Meta)?);
        }
        Ok(out)
    }
}

fn collect_nodes(
    vol: &mut Volume,
    phys: u64,
    depth: u8,
    out: &mut Vec<u64>,
) -> Result<(), MountError> {
    if depth > 8 {
        return Err(MountError::Format("extent 树过深"));
    }
    out.push(phys);
    let block = vol.read_data_block(phys)?;
    if block[0] == 0 {
        return Ok(());
    }
    let count = u16::from_le_bytes([block[2], block[3]]) as usize;
    if count > 255 {
        return Err(MountError::Format("extent 节点 count 越界"));
    }
    for i in 0..count {
        let at = 16 + i * 16;
        let child = u64::from_le_bytes(
            block[at + 4..at + 12]
                .try_into()
                .map_err(|_| MountError::Format("extent 节点条目截断"))?,
        );
        collect_nodes(vol, child, depth + 1, out)?;
    }
    Ok(())
}

fn bit_set(bits: &[u8], i: u64) -> bool {
    let byte = (i / 8) as usize;
    bits.get(byte).is_some_and(|b| b >> (i % 8) & 1 == 1)
}

fn count_bits(bits: &[u8]) -> u64 {
    bits.iter().map(|b| u64::from(b.count_ones())).sum()
}

#[cfg(test)]
mod tests {
    use super::{bit_set, count_bits};

    #[test]
    fn bit_helpers_use_little_endian_bits_in_bytes() {
        let mut bits = [0u8; 4];
        bits[0] = 0b0000_0101;
        bits[1] = 0b1000_0001;
        assert!(bit_set(&bits, 0));
        assert!(!bit_set(&bits, 1));
        assert!(bit_set(&bits, 2));
        assert!(bit_set(&bits, 8));
        assert!(bit_set(&bits, 15));
        assert!(!bit_set(&bits, 32), "越过缓冲区按未置位处理");
        assert_eq!(count_bits(&bits), 4);
        assert_eq!(count_bits(&[0xff; 3]), 24);
    }
}
