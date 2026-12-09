// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 分配器：事务容量、连续块、inode 号，以及 inode 页的暂存与冲刷。

use super::*;

impl Volume {
    /// 在数据区里找一段连续空闲块并占位。返回数据区序号。
    /// 一次事务最多带多少数据块：journal 能装多少就装多少（留 16 帧给 meta），
    /// 但 desc 帧最多 515 个目标，一块数据还常带位图页 / inode 页 / extent 节点的
    /// 零头，384 是实测不会撑爆 desc 的上限。
    pub(crate) fn txn_blocks(&self) -> u64 {
        self.body
            .journal_frames
            .saturating_sub(16)
            .clamp(1, CHUNK_BLOCKS * 3)
    }

    pub(crate) fn alloc_run(
        &mut self,
        n: u64,
        pending: &mut Vec<Pending>,
    ) -> Result<Vec<u64>, MountError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let total = self.body.total_blocks - self.body.data_start;
        if n > total {
            return Err(MountError::NoSpace);
        }
        let hint = if total == 0 {
            0
        } else {
            self.alloc_hint % total
        };
        let bits = self.blk_bits()?;
        let mut best: Option<u64> = None;
        // 从上次的位置往后找，找不到再回头扫前半段。顺序写时这就是"接着上一块放"，
        // 文件在盘上是连续的；旧实现每次从 0 开始，写满卷是 O(n²) 的扫描。
        'search: for (lo, hi) in [(hint, total), (0, hint)] {
            let mut run = 0u64;
            let mut run_start = 0u64;
            for i in lo..hi {
                if bit_get(bits, i) {
                    run = 0;
                    continue;
                }
                if run == 0 {
                    run_start = i;
                }
                run += 1;
                if run == n {
                    best = Some(run_start);
                    break 'search;
                }
            }
        }
        let Some(first) = best else {
            return Err(MountError::NoSpace);
        };
        let bits = self.blk_bits()?;
        for i in first..first + n {
            bit_set(bits, i);
        }
        self.sync_blk_bits(pending)?;
        self.alloc_hint = if first + n >= total { 0 } else { first + n };
        Ok((first..first + n).collect())
    }

    /// 占一个 inode 号。
    pub(crate) fn alloc_inode(&mut self, pending: &mut Vec<Pending>) -> Result<u64, MountError> {
        let count = self.body.inode_count;
        let bits = self.ino_bits()?;
        let mut found = None;
        for i in 0..count {
            if !bit_get(bits, i) {
                found = Some(i);
                break;
            }
        }
        let Some(i) = found else {
            return Err(MountError::NoSpace);
        };
        let bits = self.ino_bits()?;
        bit_set(bits, i);
        self.sync_ino_bits(pending)?;
        Ok(i)
    }

    /// 把 inode 暂存进"页 → 明文"缓冲。**同一页上的两个 inode 必须合并成一次写**，
    /// 否则后写的那次会覆盖前一次（父目录与新建文件常常同页）。
    pub(crate) fn stage_inode(
        &mut self,
        pages: &mut std::collections::BTreeMap<u64, Vec<u8>>,
        ino: u64,
        node: &Inode,
    ) -> Result<(), MountError> {
        let page = self.body.inode_table_start + ino / INODES_PER_PAGE;
        let slot = (ino % INODES_PER_PAGE) as usize;
        if let std::collections::btree_map::Entry::Vacant(slot) = pages.entry(page) {
            let plain = self.read_meta_block(page, BlockClass::Meta)?.to_vec();
            slot.insert(plain);
        }
        let plain = pages
            .get_mut(&page)
            .ok_or(MountError::Format("inode 页缺失"))?;
        plain[slot * 256..slot * 256 + 256].copy_from_slice(&node.encode());
        Ok(())
    }

    pub(crate) fn flush_inode_pages(
        &self,
        pages: std::collections::BTreeMap<u64, Vec<u8>>,
        pending: &mut Vec<Pending>,
    ) -> Result<(), MountError> {
        for (page, plain) in pages {
            pending.push(self.pending_meta(page, &plain)?);
        }
        Ok(())
    }
}
