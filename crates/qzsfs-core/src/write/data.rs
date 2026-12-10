// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 写数据：偏移写、extent 装填、`truncate`。

use super::*;

impl Volume {
    /// 按字节偏移写。大于一个事务能装下的量就**分块提交**（每块一次事务），
    /// 否则大文件会被 journal 帧数卡死（64 MiB 卷只有 256 帧 ≈ 1 MiB）。
    pub fn write_file_at(&mut self, ino: u64, offset: u64, data: &[u8]) -> Result<u64, MountError> {
        let step = (self.txn_blocks() * BLOCK_SIZE) as usize;
        let end = offset.saturating_add(data.len() as u64);
        let old_size = self.read_inode(ino)?.size;
        if end > old_size && end - old_size > step as u64 {
            self.truncate(ino, end)?;
        }
        if data.len() > step {
            let mut done = 0usize;
            while done < data.len() {
                let end = (done + step).min(data.len());
                self.write_file_chunk(ino, offset + done as u64, &data[done..end])?;
                done = end;
            }
            return Ok(offset + data.len() as u64);
        }
        self.write_file_chunk(ino, offset, data)
    }

    /// 一个事务内的按偏移写：只碰被覆盖的那几块（读 → 改 → 整块重封），
    /// 越过文件尾时补零块、必要时建/复用 extent 叶节点。
    pub(crate) fn write_file_chunk(
        &mut self,
        ino: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, MountError> {
        self.require_rw()?;
        if data.is_empty() {
            return Ok(offset);
        }
        let mut node = self.read_inode(ino)?;
        if node.is_dir() {
            return Err(MountError::Format("is a directory; cannot write"));
        }
        let end = usize::try_from(offset)
            .ok()
            .and_then(|o| o.checked_add(data.len()))
            .ok_or(MountError::Format("offset too large"))?;
        let end = end as u64;
        let old_size = node.size;
        let old_blocks = node.data_blocks();
        let new_blocks = end.div_ceil(BLOCK_SIZE);
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        let mut phys = self.phys_of(&node)?;

        if new_blocks > old_blocks {
            let add = new_blocks - old_blocks;
            let run = self.alloc_run(add, &mut pending)?;
            self.body.free_blocks -= add;
            phys.extend_from_slice(&run);
            let (ext, leaf) = self.fit_extents(&phys, node.extent_root, &mut pending)?;
            node.inline_extents = ext;
            node.extent_root = leaf;
        }

        let first = offset / BLOCK_SIZE;
        let last = (end - 1) / BLOCK_SIZE;
        let mut touched: std::collections::BTreeMap<u64, [u8; BS]> =
            std::collections::BTreeMap::new();
        for logic in first..=last {
            let plain = if logic >= old_blocks {
                [0u8; BS]
            } else {
                self.read_data_block(phys[logic as usize])?
            };
            touched.insert(logic, plain);
        }
        if new_blocks > old_blocks && old_blocks > 0 && old_size % BLOCK_SIZE != 0 {
            let tail = (old_size % BLOCK_SIZE) as usize;
            if let std::collections::btree_map::Entry::Vacant(v) = touched.entry(old_blocks - 1) {
                let plain = self.read_data_block(phys[(old_blocks - 1) as usize])?;
                v.insert(plain);
            }
            if let Some(plain) = touched.get_mut(&(old_blocks - 1)) {
                plain[tail..].fill(0);
            }
        }
        for (logic, plain) in touched.iter_mut() {
            let block_start = logic * BLOCK_SIZE;
            let from = offset.max(block_start);
            let to = end.min(block_start + BLOCK_SIZE);
            let src = (from - offset) as usize;
            plain[(from - block_start) as usize..(to - block_start) as usize]
                .copy_from_slice(&data[src..src + (to - from) as usize]);
        }
        for logic in old_blocks..new_blocks {
            if !touched.contains_key(&logic) {
                pending.push(self.pending_data(phys[logic as usize], &[0u8; BS])?);
            }
        }
        for (logic, plain) in &touched {
            pending.push(self.pending_data(phys[*logic as usize], plain)?);
        }

        node.size = old_size.max(end);
        node.blocks = node.size.div_ceil(BLOCK_SIZE);
        self.stage_inode(&mut pages, ino, &node)?;
        self.flush_inode_pages(pages, &mut pending)?;
        self.commit(pending)?;
        Ok(end)
    }

    /// 把 `phys`（按逻辑序）写成 extent 布局：≤ 4 块走 inline，> 4 块用一个叶节点。
    ///
    /// 旧叶节点能复用就复用（`old_leaf`），省一次分配 + 一次释放。
    /// 返回 `(inline_extents, extent_root)`；调用方负责把不再需要的旧叶节点还回去。
    pub(crate) fn fit_extents(
        &mut self,
        phys: &[u64],
        old_leaf: u64,
        pending: &mut Vec<Pending>,
    ) -> Result<(Vec<Extent>, u64), MountError> {
        let mut runs: Vec<Extent> = Vec::new();
        let mut i = 0usize;
        while i < phys.len() {
            let start = i;
            while i + 1 < phys.len() && phys[i + 1] == phys[i] + 1 {
                i += 1;
            }
            runs.push(Extent {
                logic: u32::try_from(start).map_err(|_| MountError::NoSpace)?,
                phys: u32::try_from(phys[start]).map_err(|_| MountError::NoSpace)?,
                len: u32::try_from(i + 1 - start).map_err(|_| MountError::NoSpace)?,
            });
            i += 1;
        }
        if phys.len() <= 4 {
            return Ok((runs, 0));
        }
        if runs.len() > 255 {
            return Err(MountError::Format("extent leaf cannot hold that many runs"));
        }
        let leaf = if old_leaf != 0 {
            old_leaf
        } else {
            let run = self.alloc_run(1, pending)?;
            self.body.free_blocks -= 1;
            run[0]
        };
        let mut plain = [0u8; BS];
        plain[2..4].copy_from_slice(
            &u16::try_from(runs.len())
                .map_err(|_| MountError::Format("too many extent entries"))?
                .to_le_bytes(),
        );
        for (k, e) in runs.iter().enumerate() {
            let at = 16 + k * 16;
            plain[at..at + 4].copy_from_slice(&e.logic.to_le_bytes());
            plain[at + 4..at + 8].copy_from_slice(&e.phys.to_le_bytes());
            plain[at + 8..at + 12].copy_from_slice(&e.len.to_le_bytes());
        }
        pending.push(self.pending_data(leaf, &plain)?);
        Ok((Vec::new(), leaf))
    }

    /// 按逻辑序取出一个文件当前占的全部数据块（有洞就是 `Format`，写路径不接受洞）。
    pub(crate) fn phys_of(&mut self, node: &Inode) -> Result<Vec<u64>, MountError> {
        let blocks = node.data_blocks();
        let extents = self.collect_extents(node)?;
        let mut out = Vec::with_capacity(blocks as usize);
        for ext in &extents {
            for logic in u64::from(ext.logic)..u64::from(ext.logic) + u64::from(ext.len) {
                out.push(ext.map(logic));
            }
        }
        if out.len() as u64 != blocks {
            return Err(MountError::Format("file has a hole"));
        }
        Ok(out)
    }

    /// 改文件大小。缩：还掉尾部块（含不再需要的 extent 叶节点）；扩：分配并**真的写**零块。
    /// 一次扩太多时按事务容量分段提交。
    pub fn truncate(&mut self, ino: u64, new_size: u64) -> Result<(), MountError> {
        let step = self.txn_blocks() * BLOCK_SIZE;
        let mut cur = self.read_inode(ino)?.size;
        while new_size > cur.saturating_add(step) {
            cur += step;
            self.truncate_inner(ino, cur)?;
        }
        self.truncate_inner(ino, new_size)
    }

    pub(crate) fn truncate_inner(&mut self, ino: u64, new_size: u64) -> Result<(), MountError> {
        self.require_rw()?;
        let mut node = self.read_inode(ino)?;
        if node.is_dir() {
            return Err(MountError::Format("is a directory; cannot truncate"));
        }
        let old_blocks = node.data_blocks();
        let new_blocks = new_size.div_ceil(BLOCK_SIZE);
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        let old_leaf = node.extent_root;
        let mut phys = self.phys_of(&node)?;

        if new_blocks < old_blocks {
            let mut free: Vec<u64> = phys.split_off(new_blocks as usize);
            let reusable = if new_blocks > 4 { old_leaf } else { 0 };
            if old_leaf != 0 && reusable == 0 {
                free.push(old_leaf);
            }
            self.free_blocks(&free, &mut pending)?;
            self.body.free_blocks += free.len() as u64;
            let (ext, leaf) = self.fit_extents(&phys, reusable, &mut pending)?;
            node.inline_extents = ext;
            node.extent_root = leaf;
        } else if new_blocks > old_blocks {
            if old_blocks > 0
                && node.size % BLOCK_SIZE != 0
                && let Some(last) = phys.last().copied()
            {
                let mut plain = self.read_data_block(last)?;
                let tail = (node.size % BLOCK_SIZE) as usize;
                plain[tail..].fill(0);
                pending.push(self.pending_data(last, &plain)?);
            }
            let add = new_blocks - old_blocks;
            let run = self.alloc_run(add, &mut pending)?;
            for idx in &run {
                pending.push(self.pending_data(*idx, &[0u8; BS])?);
            }
            self.body.free_blocks -= add;
            phys.extend_from_slice(&run);
            let (ext, leaf) = self.fit_extents(&phys, old_leaf, &mut pending)?;
            node.inline_extents = ext;
            node.extent_root = leaf;
        }
        node.size = new_size;
        node.blocks = new_blocks;
        self.stage_inode(&mut pages, ino, &node)?;
        self.flush_inode_pages(pages, &mut pending)?;
        self.commit(pending)
    }
}
