// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `fsck -n`：只读一致性扫描。不改一个字节，只判定"这卷能不能信"。
//!
//! 判据（任何一条成立即记一项问题）：
//! 1. inode 位图置位数 = `inode_count - free_inodes`；块位图置位数 = 数据区块数 - `free_blocks`；
//! 2. 位图置位的 inode 必须解得出；它占的块必须落在数据区内、在块位图里、且不被两个 inode 同时占；
//! 3. 目录项指向的 inode 必须存在；目录必须能列出 `.` 与 `..`，且分别指向自己与父；
//! 4. `nlink`：普通文件 = 引用它的目录项数；目录 = 2 + 子目录数；
//! 5. 非根 inode 必须至少被一条目录项引用；
//! 6. 块位图里被占、却没有 inode 认领的块（泄漏）；
//! 7. extent 表必须**正好覆盖** `0..块数`：有洞、有重叠、末条伸过 `size` 都算坏
//!    （`inline_extent` 与 extent 叶节点同时非空会在这里露出来）；
//! 8. 普通文件的 `size` 必须落在 `(块数-1, 块数] × 4096` 区间里；
//! 9. 目录里不许有重名条目；`..` 必须指向**真正含它的父目录**（根目录指自己），
//!    一个目录不许有两个父（目录硬链接）；
//! 10. 目录既没被任何目录项引用、又不在根上，算孤儿目录。

use std::collections::{BTreeMap, BTreeSet};

use crate::inode::Inode;
use crate::volume::{MountError, Volume};
use crate::write::Pending;
use qzsfs_crypto::BlockClass;

/// 每个 inode 被几个目录项引用；目录那张表是"直接子目录数"。两张表同型，
/// 重建完一起交给 nlink 重算。
type Counts = BTreeMap<u64, u64>;

/// 一条被修掉的项。`code` 与 `Issue::code` 共用一套词表，脚本一条规则处理两边。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fix {
    pub code: &'static str,
    pub detail: String,
}

/// `fsck -y` 的结果：改了什么、改完还剩什么、或者为什么整体拒绝动手。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepairResult {
    pub fixes: Vec<Fix>,
    /// 修完再扫一遍剩下的问题。
    pub remaining: Vec<Issue>,
    /// 见到结构性损坏就整体拒绝：一个字节都不改。
    pub refused: Option<String>,
}

impl RepairResult {
    pub fn is_clean(&self) -> bool {
        self.refused.is_none() && self.remaining.is_empty()
    }
}

/// 见到这些就只能停手。
///
/// 它们的共同点是"已经不知道哪些块还活着"：extent 表破了、inode 解不开、同一块
/// 被两个 inode 认领。这种情况下按现有信息重建块位图，会把**仍在使用的块标成空闲**，
/// 下一个新文件分配到这里就直接盖掉旧数据——比不修更糟。宁可报"修不了，请导出后
/// 手工处理"，也不做这种猜测。能修的只有记账（位图/计数/nlink）和命名空间
/// （悬挂目录项、重名、`.`/`..`）这两类，它们都不涉及"这块数据到底是谁的"。
const STRUCTURAL: &[(&str, &str)] = &[
    (
        "inode-page-unreadable",
        "inode table page does not parse; whether its 15 inodes are alive is unknown",
    ),
    (
        "inode-unreadable",
        "inode does not parse; which blocks it owns is unknown",
    ),
    ("extent-walk", "extent tree walk broke off halfway"),
    ("extent-node-unreadable", "extent leaf node does not parse"),
    ("extent-out-of-range", "extent points outside the data area"),
    (
        "extent-coverage",
        "extent list has holes, overlaps, or runs past size",
    ),
    ("dir-unreadable", "directory block does not parse"),
    (
        "block-double-owned",
        "one block claimed by two inodes; deleting either would be wrong",
    ),
    (
        "dir-multi-parent",
        "a directory is referenced by two parents",
    ),
];

/// 一项不一致。`code` 是给脚本看的短标识，`detail` 给人看。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub code: &'static str,
    pub detail: String,
}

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

/// 扫描期间的累计状态：报告、两张位图、inode 表与块归属。
///
/// 七个阶段共用的东西都放在这里，方法之间只靠它传递，不再一长串参数。
struct Scan<'a> {
    vol: &'a mut Volume,
    report: Report,
    inode_bits: Vec<u8>,
    block_bits: Vec<u8>,
    data_blocks: u64,
    inodes: BTreeMap<u64, Inode>,
    owners: BTreeMap<u64, u64>,
    refs: BTreeMap<u64, u64>,
    subdirs: BTreeMap<u64, u64>,
    parents: BTreeMap<u64, u64>,
    dotdots: BTreeMap<u64, u64>,
}

impl Volume {
    /// 全卷只读扫描。卷本身不可读（结构错 / 认证失败）时返回 `Err`。
    pub fn fsck(&mut self) -> Result<Report, MountError> {
        let mut scan = Scan::open(self)?;
        scan.check_bitmap_counts();
        scan.check_inodes();
        scan.check_dirs();
        scan.check_parent_links();
        scan.check_links();
        scan.check_leaks();
        Ok(scan.report)
    }

    fn read_bitmap(&mut self, start: u64, blocks: u64) -> Result<Vec<u8>, MountError> {
        let mut out = Vec::with_capacity((blocks * 4096) as usize);
        for b in 0..blocks {
            out.extend_from_slice(&self.read_meta_block(start + b, BlockClass::Meta)?);
        }
        Ok(out)
    }
}

impl<'a> Scan<'a> {
    /// 读两张位图，顺手记下置位数。
    ///
    /// 写端只加密"用到的位数"所需的那几页（空卷就是 1 页），尾部是稀疏洞；
    /// 读端按同一条算术取页数，否则会读到从未写过的块而报认证失败。
    fn open(vol: &'a mut Volume) -> Result<Self, MountError> {
        let inodes_used = vol.body.inode_count - vol.body.free_inodes;
        let blocks_used = (vol.body.total_blocks - vol.body.data_start) - vol.body.free_blocks;
        let inode_pages = inodes_used
            .div_ceil(4068 * 8)
            .min(vol.body.inode_bitmap_blocks);
        let block_pages = blocks_used
            .div_ceil(4068 * 8)
            .min(vol.body.block_bitmap_blocks);
        let inode_start = vol.body.inode_bitmap_start;
        let block_start = vol.body.block_bitmap_start;
        let inode_bits = vol.read_bitmap(inode_start, inode_pages)?;
        let block_bits = vol.read_bitmap(block_start, block_pages)?;
        let data_blocks = vol.body.total_blocks - vol.body.data_start;
        Ok(Self {
            report: Report {
                bitmap_inodes_set: count_bits(&inode_bits),
                bitmap_blocks_set: count_bits(&block_bits),
                ..Report::default()
            },
            vol,
            inode_bits,
            block_bits,
            data_blocks,
            inodes: BTreeMap::new(),
            owners: BTreeMap::new(),
            refs: BTreeMap::new(),
            subdirs: BTreeMap::new(),
            parents: BTreeMap::new(),
            dotdots: BTreeMap::new(),
        })
    }

    /// 位图置位数必须等于 body 记的已用数。
    fn check_bitmap_counts(&mut self) {
        let want_inodes = self.vol.body.inode_count - self.vol.body.free_inodes;
        if self.report.bitmap_inodes_set != want_inodes {
            self.report.push(
                "inode-bitmap-count",
                format!(
                    "inode bitmap has {} bits set, body records {}",
                    self.report.bitmap_inodes_set, want_inodes
                ),
            );
        }
        let want_blocks = self.data_blocks - self.vol.body.free_blocks;
        if self.report.bitmap_blocks_set != want_blocks {
            self.report.push(
                "block-bitmap-count",
                format!(
                    "block bitmap has {} bits set, body records {}",
                    self.report.bitmap_blocks_set, want_blocks
                ),
            );
        }
    }

    /// 逐个 inode：解出来、数类型、查它占的块。
    fn check_inodes(&mut self) {
        let inode_count = self.vol.body.inode_count;
        let mut page: Option<(u64, [u8; qzsfs_crypto::META_PLAIN_LEN])> = None;
        for ino in 0..inode_count {
            if !bit_set(&self.inode_bits, ino) {
                continue;
            }
            let Some(node) = self.load_inode(ino, &mut page) else {
                continue;
            };
            self.report.inodes_live += 1;
            if node.is_dir() {
                self.report.dirs += 1;
            } else if node.is_symlink() {
                self.report.symlinks += 1;
            } else {
                self.report.files += 1;
            }
            self.check_extent_nodes(ino, &node);
            self.check_extents(ino, &node);
            self.inodes.insert(ino, node);
        }
    }

    /// 解一个 inode。一页 15 个，整页只解一次（10 万文件时这是 15 倍的差别）。
    fn load_inode(
        &mut self,
        ino: u64,
        page: &mut Option<(u64, [u8; qzsfs_crypto::META_PLAIN_LEN])>,
    ) -> Option<Inode> {
        let page_no = ino / 15;
        if page.as_ref().map(|(p, _)| *p) != Some(page_no) {
            let start = self.vol.body.inode_table_start;
            let plain = match self.vol.read_meta_block(start + page_no, BlockClass::Meta) {
                Ok(p) => p,
                Err(e) => {
                    self.report.push(
                        "inode-page-unreadable",
                        format!("inode table page {page_no} unreadable: {e}"),
                    );
                    return None;
                }
            };
            *page = Some((page_no, plain));
        }
        let slot = (ino % 15) as usize;
        let raw = page.as_ref().map(|(_, p)| &p[slot * 256..slot * 256 + 256]);
        match raw.map(Inode::parse).transpose() {
            Ok(Some(n)) => Some(n),
            Ok(None) => None,
            Err(e) => {
                self.report.push(
                    "inode-unreadable",
                    format!("inode {ino} cannot be decoded: {e}"),
                );
                None
            }
        }
    }

    /// extent 叶节点本身也占数据区块位，但没有 inode 的 extent 指它，
    /// 要单独记成"已归属"，否则会被当成泄漏。
    fn check_extent_nodes(&mut self, ino: u64, node: &Inode) {
        if node.extent_root == 0 {
            return;
        }
        let mut nodes = Vec::new();
        match collect_nodes(self.vol, node.extent_root, 0, &mut nodes) {
            Ok(()) => {
                for n in nodes {
                    self.report.data_blocks_owned += 1;
                    if !bit_set(&self.block_bits, n) {
                        self.report.push(
                            "node-not-in-bitmap",
                            format!("extent node block {n} is not marked in the bitmap"),
                        );
                    }
                    let abs = self.vol.body.data_start + n;
                    if let Some(prev) = self.owners.insert(abs, ino) {
                        self.report.push(
                            "block-double-owned",
                            format!(
                                "extent node block {n} is claimed by both inode {prev} and {ino}"
                            ),
                        );
                    }
                }
            }
            Err(e) => self.report.push(
                "extent-node-unreadable",
                format!("inode {ino}: extent node unreadable: {e}"),
            ),
        }
    }

    /// extent 表与它认领的块：覆盖范围、`size` 与块数、越界、重复归属。
    fn check_extents(&mut self, ino: u64, node: &Inode) {
        let inline_only =
            node.is_symlink() && node.inline_extents.is_empty() && node.extent_root == 0;
        let blocks = if inline_only { 0 } else { node.data_blocks() };
        if node.is_file() {
            let lo = blocks.saturating_sub(1) * qzsfs_format::BLOCK_SIZE;
            let hi = blocks * qzsfs_format::BLOCK_SIZE;
            if node.size <= lo && !(blocks == 0 && node.size == 0) || node.size > hi {
                self.report.push(
                    "size-blocks-mismatch",
                    format!(
                        "inode {ino}: size {} does not match {blocks} blocks (expected within ({lo}, {hi}])",
                        node.size
                    ),
                );
            }
        }
        let extents = match self.vol.collect_extents(node) {
            Ok(e) => e,
            Err(e) => {
                self.report.push(
                    "extent-walk",
                    format!("inode {ino}: extent walk stopped: {e}"),
                );
                return;
            }
        };
        if let Some(detail) = coverage_issue(ino, &extents, blocks) {
            self.report.push(
                "extent-coverage",
                format!(
                    "{detail}（mode={:#o} size={} blocks={}）",
                    node.mode, node.size, node.blocks
                ),
            );
        }
        let data_start = self.vol.body.data_start;
        for ext in &extents {
            for i in 0..ext.len {
                let idx = u64::from(ext.phys) + u64::from(i);
                let phys = data_start + idx;
                self.report.data_blocks_owned += 1;
                if idx >= self.data_blocks {
                    self.report.push(
                        "extent-out-of-range",
                        format!("inode {ino}: data block index {idx} out of range"),
                    );
                    continue;
                }
                if !bit_set(&self.block_bits, idx) {
                    self.report.push(
                        "extent-not-in-bitmap",
                        format!(
                            "inode {ino} uses block {phys}, but the block bitmap says it is free"
                        ),
                    );
                }
                if let Some(prev) = self.owners.insert(phys, ino) {
                    self.report.push(
                        "block-double-owned",
                        format!("block {phys} is claimed by both inode {prev} and {ino}"),
                    );
                }
            }
        }
    }

    /// 逐目录：条目、`.`/`..`、重名、引用数、子目录数、父子互指。
    fn check_dirs(&mut self) {
        let dir_ids: Vec<u64> = self
            .inodes
            .iter()
            .filter(|(_, n)| n.is_dir())
            .map(|(i, _)| *i)
            .collect();
        for d in dir_ids {
            let entries = match self.vol.read_dir(d) {
                Ok(e) => e,
                Err(e) => {
                    self.report.push(
                        "dir-unreadable",
                        format!("directory inode {d} unreadable: {e}"),
                    );
                    continue;
                }
            };
            let mut has_dot = false;
            let mut seen: std::collections::BTreeSet<Vec<u8>> = std::collections::BTreeSet::new();
            for e in &entries {
                let name = String::from_utf8_lossy(&e.name).into_owned();
                if !self.inodes.contains_key(&e.inode) {
                    self.report.push(
                        "dir-entry-dangling",
                        format!(
                            "directory {d}: {name:?} points to inode {}, which does not exist",
                            e.inode
                        ),
                    );
                }
                if !seen.insert(e.name.clone()) {
                    self.report.push(
                        "dir-duplicate-name",
                        format!("directory {d} has two entries named {name:?}"),
                    );
                }
                match name.as_str() {
                    "." => {
                        has_dot = true;
                        if e.inode != d {
                            self.report.push(
                                "dot-wrong",
                                format!("directory {d}: `.` points to {}", e.inode),
                            );
                        }
                    }
                    ".." => {
                        self.dotdots.insert(d, e.inode);
                        if !self.inodes.get(&e.inode).is_some_and(Inode::is_dir) {
                            self.report.push(
                                "dotdot-wrong",
                                format!("directory {d}: `..` points to inode {}, which is not a directory", e.inode),
                            );
                        }
                    }
                    _ => {
                        *self.refs.entry(e.inode).or_default() += 1;
                        if self.inodes.get(&e.inode).is_some_and(Inode::is_dir) {
                            *self.subdirs.entry(d).or_default() += 1;
                            if let Some(prev) = self.parents.insert(e.inode, d)
                                && prev != d
                            {
                                self.report.push(
                                    "dir-multi-parent",
                                    format!(
                                        "directory inode {} is linked under both {prev} and {d}",
                                        e.inode
                                    ),
                                );
                            }
                        }
                    }
                }
            }
            if !has_dot {
                self.report
                    .push("dot-missing", format!("directory {d} has no `.`"));
            }
        }
    }

    /// 父子互指：`..` 必须等于"真正含它的那个父目录"，根目录指向自己。
    fn check_parent_links(&mut self) {
        let root = self.vol.body.root_inode;
        let dir_ids: Vec<u64> = self
            .inodes
            .iter()
            .filter(|(_, n)| n.is_dir())
            .map(|(i, _)| *i)
            .collect();
        for d in dir_ids {
            let why = parent_link_issue(
                d,
                self.dotdots.get(&d).copied(),
                self.parents.get(&d).copied(),
                root,
            );
            if let Some(why) = why {
                self.report.push("dotdot-wrong", why);
            }
        }
    }

    /// nlink 与孤儿 inode。
    fn check_links(&mut self) {
        let root = self.vol.body.root_inode;
        for (ino, node) in &self.inodes {
            let want = if node.is_dir() {
                2 + self.subdirs.get(ino).copied().unwrap_or(0)
            } else {
                self.refs.get(ino).copied().unwrap_or(0)
            };
            if u64::from(node.nlink) != want {
                self.report.push(
                    "nlink-mismatch",
                    format!(
                        "inode {ino}: nlink is {}, but directory entries imply {want}",
                        node.nlink
                    ),
                );
            }
            if *ino != root && !node.is_dir() && self.refs.get(ino).copied().unwrap_or(0) == 0 {
                self.report.push(
                    "inode-orphan",
                    format!("inode {ino} is not referenced by any directory entry"),
                );
            }
        }
    }

    /// 块泄漏：位图里被占、却没有 inode 认领的块。
    fn check_leaks(&mut self) {
        let data_start = self.vol.body.data_start;
        for b in 0..self.data_blocks {
            if bit_set(&self.block_bits, b) && !self.owners.contains_key(&(data_start + b)) {
                self.report.push(
                    "block-leak",
                    format!(
                        "block {} is marked used, but no inode references it",
                        data_start + b
                    ),
                );
            }
        }
    }
}

impl Volume {
    /// `fsck -y`：先重放 journal，再扫一遍，然后只修能确定的那两类问题。
    ///
    /// 修的顺序刻意是"先命名空间、再位图"：位图最后写，崩溃在这个中间时位图是
    /// **多标**（泄漏块、不会复用），而不是少标（复用活块、丢数据）。
    pub fn repair(&mut self) -> Result<RepairResult, MountError> {
        self.require_rw()?;
        self.replay()?;
        let mut scan = Scan::open(self)?;
        scan.check_bitmap_counts();
        scan.check_inodes();
        scan.check_dirs();
        scan.check_parent_links();
        scan.check_links();
        scan.check_leaks();
        scan.repair_now()
    }
}

impl<'a> Scan<'a> {
    fn repair_now(&mut self) -> Result<RepairResult, MountError> {
        if let Some(refused) = self.refuse_structural() {
            return Ok(refused);
        }

        let root = self.vol.body.root_inode;
        let mut fixes: Vec<Fix> = Vec::new();
        let doomed = self.collect_orphans(root, &mut fixes);

        let mut pending: Vec<Pending> = Vec::new();
        let mut pages: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let (refs, subdirs) =
            self.rebuild_dirs(root, &doomed, &mut fixes, &mut pending, &mut pages)?;
        self.fix_links(&doomed, &refs, &subdirs, &mut fixes, &mut pages)?;
        self.clear_doomed(&doomed, &mut pages)?;
        if !pending.is_empty() || !pages.is_empty() {
            self.vol.flush_inode_pages(pages, &mut pending)?;
            self.vol.commit(std::mem::take(&mut pending))?;
        }

        self.rebuild_bitmaps(&doomed, &mut fixes)?;

        let remaining = self.rescan()?;
        Ok(RepairResult {
            fixes,
            remaining,
            refused: None,
        })
    }

    /// 见到结构性损坏就整体拒绝：一个字节都不改。
    fn refuse_structural(&self) -> Option<RepairResult> {
        let (code, detail) = self.report.issues.iter().find_map(|i| {
            STRUCTURAL
                .iter()
                .find(|(c, _)| *c == i.code)
                .map(|(c, why)| (*c, format!("{why}（{}）", i.detail)))
        })?;
        Some(RepairResult {
            refused: Some(format!("{code}: {detail}")),
            remaining: self.report.issues.clone(),
            ..RepairResult::default()
        })
    }

    /// 孤儿普通文件 / 符号链接：没有任何目录项引用它，直接回收。
    /// 目录不在这里处理：删一棵树要先确认整棵子树都是孤儿，那是另一件事。
    fn collect_orphans(&self, root: u64, fixes: &mut Vec<Fix>) -> BTreeSet<u64> {
        let mut doomed: BTreeSet<u64> = BTreeSet::new();
        for (ino, node) in &self.inodes {
            if *ino == root || node.is_dir() {
                continue;
            }
            if self.refs.get(ino).copied().unwrap_or(0) == 0 {
                doomed.insert(*ino);
                fixes.push(Fix {
                    code: "inode-orphan",
                    detail: format!(
                        "inode {ino} has no directory entry pointing at it; reclaimed ({} blocks)",
                        node.blocks
                    ),
                });
            }
        }
        doomed
    }

    /// 逐目录重算该有的条目：丢悬挂项、去重、补齐并修正 `.` 与 `..`。
    ///
    /// 返回重建后的两张表：每个 inode 被几个目录项引用、每个目录有几个子目录，
    /// 后面重算 nlink 要用。
    fn rebuild_dirs(
        &mut self,
        root: u64,
        doomed: &BTreeSet<u64>,
        fixes: &mut Vec<Fix>,
        pending: &mut Vec<Pending>,
        pages: &mut BTreeMap<u64, Vec<u8>>,
    ) -> Result<(Counts, Counts), MountError> {
        let dirs: Vec<u64> = self
            .inodes
            .iter()
            .filter(|(_, n)| n.is_dir())
            .map(|(i, _)| *i)
            .collect();
        let mut refs: Counts = Counts::new();
        let mut subdirs: Counts = Counts::new();

        for d in dirs {
            let node = self.inodes[&d].clone();
            let Ok(entries) = self.vol.read_dir(d) else {
                continue;
            };
            let generation = self.vol.dir_generation(&node)?;
            let mut want: Vec<(Vec<u8>, u64)> = Vec::new();
            let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
            for e in &entries {
                if e.name == b"." || e.name == b".." {
                    continue;
                }
                if !seen.insert(e.name.clone()) {
                    fixes.push(Fix {
                        code: "dir-duplicate-name",
                        detail: format!(
                            "duplicate name {:?} in directory {d}; kept the first entry",
                            String::from_utf8_lossy(&e.name)
                        ),
                    });
                    continue;
                }
                if !self.inodes.contains_key(&e.inode) || doomed.contains(&e.inode) {
                    fixes.push(Fix {
                        code: "dir-entry-dangling",
                        detail: format!(
                            "{:?} in directory {d} points at inode {}, which does not exist; removed",
                            String::from_utf8_lossy(&e.name),
                            e.inode
                        ),
                    });
                    continue;
                }
                want.push((e.name.clone(), e.inode));
            }
            want.push((b".".to_vec(), d));
            let up = if d == root {
                root
            } else {
                self.parents
                    .get(&d)
                    .copied()
                    .filter(|p| *p != d)
                    .unwrap_or(root)
            };
            want.push((b"..".to_vec(), up));

            for (name, ino) in &want {
                if name == b"." || name == b".." {
                    continue;
                }
                *refs.entry(*ino).or_default() += 1;
                if self.inodes.get(ino).is_some_and(Inode::is_dir) {
                    *subdirs.entry(d).or_default() += 1;
                }
            }

            let mut have: Vec<(Vec<u8>, u64)> =
                entries.iter().map(|e| (e.name.clone(), e.inode)).collect();
            have.sort();
            let mut sorted = want.clone();
            sorted.sort();
            if have == sorted {
                continue;
            }
            let mut rows = Vec::with_capacity(sorted.len());
            for (name, ino) in &sorted {
                rows.push(self.vol.dir_row(d, generation, name, *ino)?);
            }
            rows.sort_by_key(|r| r.0);
            self.vol
                .apply_dir(d, &node, generation, rows, pending, pages)?;
            fixes.push(Fix {
                code: "dir-entries",
                detail: format!(
                    "rebuilt the entries of directory {d} from real inodes (including `.` and `..`)"
                ),
            });
        }

        Ok((refs, subdirs))
    }

    /// nlink 按"现在真的有谁引用我"重算。
    fn fix_links(
        &mut self,
        doomed: &BTreeSet<u64>,
        refs: &Counts,
        subdirs: &Counts,
        fixes: &mut Vec<Fix>,
        pages: &mut BTreeMap<u64, Vec<u8>>,
    ) -> Result<(), MountError> {
        for (ino, node) in &self.inodes {
            if doomed.contains(ino) {
                continue;
            }
            let want = if node.is_dir() {
                2 + subdirs.get(ino).copied().unwrap_or(0)
            } else {
                refs.get(ino).copied().unwrap_or(0)
            };
            if u64::from(node.nlink) == want {
                continue;
            }
            let mut nm = node.clone();
            nm.nlink = u16::try_from(want).unwrap_or(u16::MAX);
            self.vol.stage_inode(pages, *ino, &nm)?;
            fixes.push(Fix {
                code: "nlink-mismatch",
                detail: format!("inode {ino} nlink {} → {want}", node.nlink),
            });
        }
        Ok(())
    }

    /// 被回收的 inode 清零（mode = 0 就是"这个槽是空的"）。
    fn clear_doomed(
        &mut self,
        doomed: &BTreeSet<u64>,
        pages: &mut BTreeMap<u64, Vec<u8>>,
    ) -> Result<(), MountError> {
        for ino in doomed {
            let zero = Inode {
                mode: 0,
                nlink: 0,
                uid: 0,
                gid: 0,
                size: 0,
                blocks: 0,
                atime: 0,
                mtime: 0,
                ctime: 0,
                crtime: 0,
                flags: 0,
                generation: 0,
                inline_extents: Vec::new(),
                extent_root: 0,
                symlink_inline: [0u8; 60],
            };
            self.vol.stage_inode(pages, *ino, &zero)?;
        }
        Ok(())
    }

    /// 两张位图按真实占用重建（这才是 `fsck -y` 的主活：泄漏块、漏标块）。
    fn rebuild_bitmaps(
        &mut self,
        doomed: &BTreeSet<u64>,
        fixes: &mut Vec<Fix>,
    ) -> Result<(), MountError> {
        let mut pending: Vec<Pending> = Vec::new();
        let data_start = self.vol.body.data_start;
        let blk_pages = self.vol.body.block_bitmap_blocks;
        let ino_pages = self.vol.body.inode_bitmap_blocks;
        let mut blk = vec![0u8; (blk_pages * qzsfs_crypto::META_PLAIN_LEN as u64) as usize];
        for (&phys, &owner) in &self.owners {
            if doomed.contains(&owner) {
                continue;
            }
            let idx = phys.saturating_sub(data_start);
            if idx < self.data_blocks {
                blk[(idx / 8) as usize] |= 1 << (idx % 8);
            }
        }
        let mut ino_bits = vec![0u8; (ino_pages * qzsfs_crypto::META_PLAIN_LEN as u64) as usize];
        for ino in self.inodes.keys() {
            if doomed.contains(ino) {
                continue;
            }
            if (*ino / 8) as usize >= ino_bits.len() {
                return Err(MountError::Format("inode number beyond the inode bitmap"));
            }
            ino_bits[(*ino / 8) as usize] |= 1 << (ino % 8);
        }

        let chunk = usize::try_from(self.vol.body.journal_frames.saturating_sub(8))
            .unwrap_or(1)
            .max(1);
        let blk_start = self.vol.body.block_bitmap_start;
        for (i, page) in blk.chunks(qzsfs_crypto::META_PLAIN_LEN).enumerate() {
            let p = self.vol.pending_meta(blk_start + i as u64, page)?;
            pending_mark(&mut pending, p, chunk, &mut *self.vol)?;
        }
        self.vol.commit(std::mem::take(&mut pending))?;

        let ino_start = self.vol.body.inode_bitmap_start;
        for (i, page) in ino_bits.chunks(qzsfs_crypto::META_PLAIN_LEN).enumerate() {
            let p = self.vol.pending_meta(ino_start + i as u64, page)?;
            pending_mark(&mut pending, p, chunk, &mut *self.vol)?;
        }
        self.vol.commit(std::mem::take(&mut pending))?;

        let used_inodes = count_bits(&ino_bits);
        let used_blocks = count_bits(&blk);
        self.vol.body.free_inodes = self.vol.body.inode_count.saturating_sub(used_inodes);
        self.vol.body.free_blocks = self.data_blocks.saturating_sub(used_blocks);
        self.vol.blk_bits = None;
        self.vol.ino_bits = None;
        self.vol.write_superblock()?;
        fixes.push(Fix {
            code: "bitmap-rebuilt",
            detail: format!(
                "bitmap rewritten from real usage: inodes {used_inodes}/{}, data blocks {used_blocks}/{}",
                self.vol.body.inode_count, self.data_blocks
            ),
        });
        Ok(())
    }

    /// 修完再扫一遍：剩下的是这次不肯猜的部分。
    fn rescan(&mut self) -> Result<Vec<Issue>, MountError> {
        let mut after = Scan::open(&mut *self.vol)?;
        after.check_bitmap_counts();
        after.check_inodes();
        after.check_dirs();
        after.check_parent_links();
        after.check_links();
        after.check_leaks();
        Ok(after.report.issues)
    }
}

/// 攒够 `chunk` 页就提交一次：一个事务放不下整张位图（大卷上一次就是几百页）。
fn pending_mark(
    pending: &mut Vec<Pending>,
    p: Pending,
    chunk: usize,
    vol: &mut Volume,
) -> Result<(), MountError> {
    pending.push(p);
    if pending.len() >= chunk {
        vol.commit(std::mem::take(pending))?;
    }
    Ok(())
}

/// 目录的 `..` 是否和"真正含它的父目录"一致。
///
/// - 根目录：允许没有 `..`（老卷），有就必须指向自己；
/// - 非根：必须有 `..`，且必须等于父目录；
/// - 找不到父目录（没被任何目录项引用）单独报，免得把"孤儿"说成 `..` 错。
fn parent_link_issue(
    dir: u64,
    dotdot: Option<u64>,
    parent: Option<u64>,
    root: u64,
) -> Option<String> {
    if dir == root {
        return match dotdot {
            Some(p) if p != root => Some(format!(
                "root {dir}: `..` points to {p}, but should point to itself"
            )),
            _ => None,
        };
    }
    let Some(parent) = parent else {
        return Some(format!(
            "directory {dir} is not referenced by any entry (orphan)"
        ));
    };
    match dotdot {
        None => Some(format!("directory {dir} has no `..`")),
        Some(p) if p != parent => Some(format!(
            "directory {dir}: `..` points to {p}, but the entry that holds it lives under {parent}"
        )),
        Some(_) => None,
    }
}

/// extent 表是否**不重不漏**地覆盖 `0..blocks`。
/// 空文件（`blocks == 0`）必须一条 extent 都没有。
fn coverage_issue(ino: u64, extents: &[crate::inode::Extent], blocks: u64) -> Option<String> {
    let mut cursor = 0u64;
    for e in extents {
        if u64::from(e.len) == 0 {
            return Some(format!("inode {ino} has a zero-length extent"));
        }
        if u64::from(e.logic) != cursor {
            let what = if u64::from(e.logic) < cursor {
                "overlap"
            } else {
                "hole"
            };
            return Some(format!(
                "inode {ino}: extent {what} at logical block {cursor} (next one starts at {})",
                e.logic
            ));
        }
        cursor += u64::from(e.len);
        if cursor > blocks {
            return Some(format!(
                "inode {ino}: extent runs past end of file ({cursor} > {blocks})"
            ));
        }
    }
    if cursor != blocks {
        return Some(format!(
            "inode {ino}: extents cover only {cursor} blocks, but the inode says {blocks}"
        ));
    }
    None
}

fn collect_nodes(
    vol: &mut Volume,
    phys: u64,
    depth: u8,
    out: &mut Vec<u64>,
) -> Result<(), MountError> {
    if depth > 8 {
        return Err(MountError::Format("extent tree is too deep"));
    }
    out.push(phys);
    let block = vol.read_data_block(phys)?;
    if block[0] == 0 {
        return Ok(());
    }
    let count = u16::from_le_bytes([block[2], block[3]]) as usize;
    if count > 255 {
        return Err(MountError::Format("extent node count out of range"));
    }
    for i in 0..count {
        let at = 16 + i * 16;
        let child = u64::from_le_bytes(
            block[at + 4..at + 12]
                .try_into()
                .map_err(|_| MountError::Format("extent node entries are truncated"))?,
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
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::coverage_issue;
    use super::parent_link_issue;
    use super::{bit_set, count_bits};
    use crate::inode::Extent;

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

    fn e(logic: u32, len: u32) -> Extent {
        Extent {
            logic,
            phys: logic,
            len,
        }
    }

    #[test]
    fn parent_link_rules() {
        assert_eq!(parent_link_issue(9, Some(7), Some(7), 0), None);
        assert_eq!(parent_link_issue(0, None, None, 0), None);
        assert_eq!(parent_link_issue(0, Some(0), None, 0), None);
        assert!(parent_link_issue(0, Some(3), None, 0).is_some());
        assert!(parent_link_issue(9, None, Some(7), 0).is_some());
        let why = parent_link_issue(9, Some(3), Some(7), 0).unwrap();
        assert!(
            why.contains("the entry that holds it lives under 7"),
            "{why}"
        );
        assert!(parent_link_issue(9, Some(9), None, 0).is_some());
    }

    #[test]
    fn extent_coverage_accepts_exact_cover() {
        let ext = vec![e(0, 4), e(4, 1), e(5, 10)];
        assert_eq!(coverage_issue(7, &ext, 15), None);
        assert_eq!(coverage_issue(8, &[], 0), None, "空文件不该有 extent");
    }

    #[test]
    fn extent_coverage_catches_hole_overlap_and_overrun() {
        let hole = vec![e(0, 4), e(5, 1)];
        assert!(coverage_issue(9, &hole, 6).unwrap().contains("hole"));
        let overlap = vec![e(0, 4), e(3, 2)];
        assert!(coverage_issue(9, &overlap, 5).unwrap().contains("overlap"));
        let over = vec![e(0, 6)];
        assert!(
            coverage_issue(9, &over, 5)
                .unwrap()
                .contains("runs past end of file")
        );
        let short = vec![e(0, 2)];
        assert!(
            coverage_issue(9, &short, 5)
                .unwrap()
                .contains("extents cover only 2 blocks")
        );
        let zero = vec![e(0, 2), e(2, 0), e(2, 3)];
        assert!(
            coverage_issue(9, &zero, 5)
                .unwrap()
                .contains("zero-length extent")
        );
        assert!(coverage_issue(9, &[e(0, 1)], 0).is_some());
    }
}
