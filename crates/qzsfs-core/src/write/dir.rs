// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 目录：行打包、代际盐、行读取与重装，以及块与 inode 的回收。

use super::*;

impl Volume {
    pub(crate) fn dir_row(
        &self,
        parent: u64,
        generation: u32,
        name: &[u8],
        ino: u64,
    ) -> Result<([u8; 16], Vec<u8>), MountError> {
        let aad = dir_aad(parent, generation);
        let key = dir_key(&self.keys.k_name, &aad, name)?;
        let ct = seal_name(&self.keys.k_name, &aad, name)?;
        let ct_len = name.len().max(16) + 16;
        let padded = ct_len.div_ceil(16) * 16;
        let mut row = vec![0u8; DIR_ENTRY_HEADER + padded];
        row[..16].copy_from_slice(&key);
        row[16..24].copy_from_slice(&ino.to_le_bytes());
        row[24] = u8::try_from(name.len()).map_err(|_| MountError::Format("name too long"))?;
        row[DIR_ENTRY_HEADER..DIR_ENTRY_HEADER + ct_len].copy_from_slice(&ct);
        Ok((key, row))
    }

    pub(crate) fn pack_dir(
        &self,
        parent: u64,
        generation: u32,
        mut rows: Vec<DirRow>,
    ) -> Result<Vec<[u8; BLOCK_SIZE as usize]>, MountError> {
        rows.sort_by_key(|r| r.0);
        let mut blocks = Vec::new();
        let mut cur = [0u8; BS];
        let mut cursor = 24usize;
        let mut count = 0u32;
        for (_, row) in rows {
            if cursor + row.len() > BS && count > 0 {
                Self::finish_dir_block(&mut cur, count, cursor as u32, parent, generation);
                blocks.push(cur);
                cur = [0u8; BS];
                cursor = 24;
                count = 0;
            }
            if 24 + row.len() > BS {
                return Err(MountError::Format(
                    "a single directory entry does not fit in one block",
                ));
            }
            cur[cursor..cursor + row.len()].copy_from_slice(&row);
            cursor += row.len();
            count += 1;
        }
        Self::finish_dir_block(&mut cur, count, cursor as u32, parent, generation);
        blocks.push(cur);
        Ok(blocks)
    }

    pub(crate) fn finish_dir_block(
        block: &mut [u8; BLOCK_SIZE as usize],
        count: u32,
        used: u32,
        parent: u64,
        generation: u32,
    ) {
        block[4..8].copy_from_slice(&count.to_le_bytes());
        block[8..12].copy_from_slice(&used.to_le_bytes());
        block[12..20].copy_from_slice(&parent.to_le_bytes());
        block[20..24].copy_from_slice(&generation.to_le_bytes());
    }

    /// 目录块头里的 `dir_generation`（目录项 AAD 的盐）。
    pub(crate) fn dir_gen(&mut self, _parent: u64, node: &Inode) -> Result<u32, MountError> {
        let phys = self
            .map_block(node, 0)?
            .ok_or(MountError::Format("the first directory block is a hole"))?;
        let first = self.read_data_block(phys)?;
        Ok(u32::from_le_bytes([
            first[20], first[21], first[22], first[23],
        ]))
    }

    /// 把现有目录项重新装成"行"（名字已解密，重新 SIV 后与旧密文逐字节相同）。
    pub(crate) fn rows_of(
        &mut self,
        parent: u64,
        generation: u32,
    ) -> Result<Vec<DirRow>, MountError> {
        self.rows_of_excluding(parent, generation, &[])
    }

    /// 同上，但跳过名字等于 `exclude` 里的那些项（删改名用）。比对的是**解密后的原名**，
    /// 不是密文长度：按长度筛会误删同长度的另一项。
    pub(crate) fn rows_of_excluding(
        &mut self,
        parent: u64,
        generation: u32,
        exclude: &[&[u8]],
    ) -> Result<Vec<DirRow>, MountError> {
        let mut rows = Vec::new();
        for entry in self.read_dir(parent)? {
            if exclude.contains(&entry.name.as_slice()) {
                continue;
            }
            let (key, row) = self.dir_row(parent, generation, &entry.name, entry.inode)?;
            debug_assert_eq!(
                key, entry.key,
                "the recomputed SIV must match the key on disk"
            );
            rows.push((key, row));
        }
        Ok(rows)
    }

    /// 重装一个目录：装块、复用旧物理块、多退少补、更新目录 inode。
    ///
    /// 注意：目录块头与目录项 AAD 里的 `parent_inode` 其实是**这个目录自己的 inode 号**
    /// （与 `Volume::read_dir` 的 `expect_parent` 一致），所以 `rename` 搬走一个目录时
    /// 它的块不用重封，只有 `..` 这一条要改。
    pub(crate) fn apply_dir(
        &mut self,
        ino: u64,
        node: &Inode,
        generation: u32,
        rows: Vec<DirRow>,
        pending: &mut Vec<Pending>,
        pages: &mut std::collections::BTreeMap<u64, Vec<u8>>,
    ) -> Result<(), MountError> {
        let old_blocks = node.data_blocks();
        let blocks = self.pack_dir(ino, generation, rows)?;
        let n = blocks.len() as u64;
        let need_leaf = n > 4;
        if n > 255 {
            return Err(MountError::Format(
                "directory exceeds 255 blocks; one extent leaf cannot hold it",
            ));
        }
        let mut old_phys = Vec::with_capacity(old_blocks as usize);
        for logic in 0..old_blocks {
            old_phys.push(
                self.map_block(node, logic)?
                    .ok_or(MountError::Format("directory has a hole"))?,
            );
        }
        let keep = old_blocks.min(n);
        let mut phys: Vec<u64> = old_phys[..keep as usize].to_vec();
        let mut surplus: Vec<u64> = old_phys[keep as usize..].to_vec();
        if node.extent_root != 0 {
            surplus.push(node.extent_root);
        }
        if !surplus.is_empty() {
            self.free_blocks(&surplus, pending)?;
            self.body.free_blocks += surplus.len() as u64;
        }
        let extra = (n - keep) + u64::from(need_leaf);
        let mut leaf_index = None;
        if extra > 0 {
            self.body.free_blocks -= extra;
            let run = self.alloc_run(extra, pending)?;
            let take = (n - keep) as usize;
            phys.extend_from_slice(&run[..take]);
            if need_leaf {
                leaf_index = Some(run[take]);
            }
        }

        for (i, plain) in blocks.iter().enumerate() {
            pending.push(self.pending_data(phys[i], plain)?);
        }

        let mut nm = node.clone();
        // 目录项变了，目录自己的 mtime/ctime 就得跟着走（POSIX 要求）。少了这两行，
        // pjdfstest 里"建完子项后父目录时间没变"那一类断言会直接红。
        let now = self.now_ft();
        nm.mtime = now;
        nm.ctime = now;
        nm.size = n * BLOCK_SIZE;
        nm.blocks = n;
        nm.extent_root = 0;
        nm.inline_extents.clear();
        if let Some(leaf_index) = leaf_index {
            let mut leaf = [0u8; BS];
            let mut entries: Vec<(u32, u32, u32)> = Vec::new();
            let mut i = 0usize;
            while i < phys.len() {
                let start = i;
                while i + 1 < phys.len() && phys[i + 1] == phys[i] + 1 {
                    i += 1;
                }
                entries.push((
                    u32::try_from(start).map_err(|_| MountError::NoSpace)?,
                    u32::try_from(phys[start]).map_err(|_| MountError::NoSpace)?,
                    u32::try_from(i + 1 - start).map_err(|_| MountError::NoSpace)?,
                ));
                i += 1;
            }
            leaf[2..4].copy_from_slice(
                &u16::try_from(entries.len())
                    .map_err(|_| MountError::Format("too many directory extent entries"))?
                    .to_le_bytes(),
            );
            for (k, (logic, p, len)) in entries.iter().enumerate() {
                let at = 16 + k * 16;
                leaf[at..at + 4].copy_from_slice(&logic.to_le_bytes());
                leaf[at + 4..at + 8].copy_from_slice(&p.to_le_bytes());
                leaf[at + 8..at + 12].copy_from_slice(&len.to_le_bytes());
            }
            pending.push(self.pending_data(leaf_index, &leaf)?);
            nm.extent_root = leaf_index;
        } else {
            nm.inline_extents = (0..n)
                .map(|i| Extent {
                    logic: i as u32,
                    phys: u32::try_from(phys[i as usize]).unwrap_or(0),
                    len: 1,
                })
                .collect();
        }
        self.stage_inode(pages, ino, &nm)
    }

    /// 清掉一批数据区块的位图位。
    pub(crate) fn free_blocks(
        &mut self,
        idxs: &[u64],
        pending: &mut Vec<Pending>,
    ) -> Result<(), MountError> {
        if idxs.is_empty() {
            return Ok(());
        }
        let bits = self.blk_bits()?;
        for i in idxs {
            let byte = (*i / 8) as usize;
            if byte < bits.len() {
                bits[byte] &= !(1 << (*i % 8));
            }
        }
        if let Some(lo) = idxs.iter().min() {
            self.alloc_hint = self.alloc_hint.min(*lo);
        }
        self.sync_blk_bits(pending)
    }

    /// 释放一个 inode：清位图位、把表里的 256 B 抹成 0。
    pub(crate) fn free_inode(
        &mut self,
        ino: u64,
        pending: &mut Vec<Pending>,
        pages: &mut std::collections::BTreeMap<u64, Vec<u8>>,
    ) -> Result<(), MountError> {
        {
            let bits = self.ino_bits()?;
            let byte = (ino / 8) as usize;
            if byte < bits.len() {
                bits[byte] &= !(1 << (ino % 8));
            }
        }
        self.sync_ino_bits(pending)?;
        let page = self.body.inode_table_start + ino / INODES_PER_PAGE;
        let slot = (ino % INODES_PER_PAGE) as usize;
        if let std::collections::btree_map::Entry::Vacant(v) = pages.entry(page) {
            let plain = self.read_meta_block(page, BlockClass::Meta)?.to_vec();
            v.insert(plain);
        }
        if let Some(plain) = pages.get_mut(&page) {
            plain[slot * 256..slot * 256 + 256].fill(0);
        }
        Ok(())
    }

    /// 一个文件占的全部数据块（含 extent 叶节点自己那块）。
    pub(crate) fn owned_blocks(&mut self, node: &Inode) -> Result<Vec<u64>, MountError> {
        let mut out = Vec::new();
        for e in self.collect_extents(node)? {
            for i in 0..u64::from(e.len) {
                out.push(e.map(u64::from(e.logic) + i));
            }
        }
        if node.extent_root != 0 {
            out.push(node.extent_root);
        }
        Ok(out)
    }
}
