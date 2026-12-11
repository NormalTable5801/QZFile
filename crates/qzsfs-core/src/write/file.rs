// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 建文件：`put_file` 及其分块、inode 暂存、目录项追加。

use super::*;

/// 一次 `put_file` 已经落好的数据块：`run[..nblocks]` 是数据块，
/// `run[nblocks]`（`need_leaf` 时）是 extent 叶节点。
pub(crate) struct Placed<'a> {
    data: &'a [u8],
    nblocks: u64,
    need_leaf: bool,
    run: &'a [u64],
}

impl Volume {
    /// 在 `parent` 目录下建一个普通文件并写入 `data`，返回新 inode 号。
    ///
    /// M3 的边界：父目录 ≤ 4 块（不新建 extent 树），
    /// 文件按连续 extent 分配（≤ 4 块走 inline，> 4 块用一个 extent 叶节点）。
    pub fn put_file(&mut self, parent: u64, name: &str, data: &[u8]) -> Result<u64, MountError> {
        self.put_file_mode(parent, name, data, 0o644)
    }

    /// 带权限位建文件（`create` 走这条；只取低 12 位，类型位是普通文件）。
    pub fn put_file_mode(
        &mut self,
        parent: u64,
        name: &str,
        data: &[u8],
        mode: u16,
    ) -> Result<u64, MountError> {
        self.put_file_inner_mode(parent, name, data, false, mode, 0, 0)
    }

    /// 带权限位与属主建文件（FUSE `create` 走这条）。
    pub fn put_file_mode_owned(
        &mut self,
        parent: u64,
        name: &str,
        data: &[u8],
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<u64, MountError> {
        self.put_file_inner_mode(parent, name, data, false, mode, uid, gid)
    }

    /// `stop_after_journal` 只给崩溃测试用：写完 journal 就返回，不写 home。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn put_file_inner_mode(
        &mut self,
        parent: u64,
        name: &str,
        data: &[u8],
        stop_after_journal: bool,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<u64, MountError> {
        self.require_rw()?;
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(MountError::Format("invalid name length"));
        }
        let pnode = self.read_inode(parent)?;
        if !pnode.is_dir() {
            return Err(MountError::Format("parent path is not a directory"));
        }
        if self.lookup(parent, bytes)?.is_some() {
            return Err(MountError::Exists);
        }
        if data.len() as u64 > self.txn_blocks() * BLOCK_SIZE && !stop_after_journal {
            return self.put_large_file(parent, name, data, mode, uid, gid);
        }
        if pnode.data_blocks() == 0 {
            return Err(MountError::Format("parent directory has no blocks"));
        }
        let generation = self.dir_generation(&pnode)?;

        let mut pending: Vec<Pending> = Vec::new();
        let mut inode_pages: std::collections::BTreeMap<u64, Vec<u8>> =
            std::collections::BTreeMap::new();

        let nblocks = data.len().div_ceil(BS) as u64;
        let need_leaf = nblocks > 4;
        let alloc_n = nblocks + u64::from(need_leaf);
        let run = self.alloc_run(alloc_n, &mut pending)?;
        self.stage_data_blocks(data, nblocks, &run, &mut pending)?;

        let ino = self.stage_file_inode(
            Placed {
                data,
                nblocks,
                need_leaf,
                run: &run,
            },
            &mut pending,
            &mut inode_pages,
            mode,
            uid,
            gid,
        )?;

        self.add_dir_entry(parent, generation, bytes, ino, &mut pending, inode_pages)?;

        self.body.free_inodes -= 1;
        self.body.free_blocks -= alloc_n;
        if stop_after_journal {
            self.journal_only(pending)?;
        } else {
            self.commit(pending)?;
        }
        Ok(ino)
    }

    /// 超出一个事务容量的文件：建空文件，再按事务容量分块补写。
    pub(crate) fn put_large_file(
        &mut self,
        parent: u64,
        name: &str,
        data: &[u8],
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<u64, MountError> {
        let ino = self.put_file_inner_mode(parent, name, &[], false, mode, uid, gid)?;
        let step = (self.txn_blocks() * BLOCK_SIZE) as usize;
        let mut off = 0usize;
        while off < data.len() {
            let end = (off + step).min(data.len());
            if let Err(e) = self.write_file_chunk(ino, off as u64, &data[off..end]) {
                let _ = self.unlink(parent, name);
                return Err(e);
            }
            off = end;
        }
        Ok(ino)
    }

    /// 目录块头里的 `dir_generation` 是目录项 AAD 的盐，必须沿用它。
    pub(crate) fn dir_generation(&mut self, pnode: &Inode) -> Result<u32, MountError> {
        let first_phys = self
            .map_block(pnode, 0)?
            .ok_or(MountError::Format("the first directory block is a hole"))?;
        let first = self.read_data_block(first_phys)?;
        Ok(u32::from_le_bytes([
            first[20], first[21], first[22], first[23],
        ]))
    }

    /// 文件的数据块按 `run` 的分配顺序落进待提交列表。
    pub(crate) fn stage_data_blocks(
        &mut self,
        data: &[u8],
        nblocks: u64,
        run: &[u64],
        pending: &mut Vec<Pending>,
    ) -> Result<(), MountError> {
        for b in 0..nblocks {
            let from = (b as usize) * BS;
            let to = (from + BS).min(data.len());
            let mut plain = [0u8; BS];
            plain[..to - from].copy_from_slice(&data[from..to]);
            let p = self.pending_data(run[b as usize], &plain)?;
            pending.push(p);
        }
        Ok(())
    }

    /// 新建文件的 inode：块数超过 4 时挂一个 extent 叶节点，否则把 extent 内联。
    pub(crate) fn stage_file_inode(
        &mut self,
        placed: Placed<'_>,
        pending: &mut Vec<Pending>,
        inode_pages: &mut std::collections::BTreeMap<u64, Vec<u8>>,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<u64, MountError> {
        let Placed {
            data,
            nblocks,
            need_leaf,
            run,
        } = placed;
        let now = self.now_ft();
        let ino = self.alloc_inode(pending)?;
        let mut node = Inode {
            mode: 0o100_000 | (mode & 0o7777),
            nlink: 1,
            uid,
            gid,
            size: data.len() as u64,
            blocks: nblocks,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            flags: 0,
            generation: 1,
            inline_extents: Vec::new(),
            extent_root: 0,
            symlink_inline: [0u8; 60],
        };
        if nblocks == 0 {
        } else if need_leaf {
            let leaf_index = run[nblocks as usize];
            let mut leaf = [0u8; BS];
            leaf[2..4].copy_from_slice(&1u16.to_le_bytes()); // count
            leaf[16..20].copy_from_slice(&0u32.to_le_bytes()); // logic
            leaf[20..24].copy_from_slice(&u32::try_from(run[0]).unwrap_or(0).to_le_bytes());
            leaf[24..28].copy_from_slice(&u32::try_from(nblocks).unwrap_or(0).to_le_bytes());
            pending.push(self.pending_data(leaf_index, &leaf)?);
            node.extent_root = leaf_index;
            node.inline_extents = Vec::new();
        } else {
            node.inline_extents = vec![Extent {
                logic: 0,
                phys: u32::try_from(run[0]).map_err(|_| MountError::NoSpace)?,
                len: u32::try_from(nblocks).map_err(|_| MountError::NoSpace)?,
            }];
        }
        self.stage_inode(inode_pages, ino, &node)?;
        Ok(ino)
    }

    /// 把新条目写进父目录，并刷掉攒下的 inode 页。
    pub(crate) fn add_dir_entry(
        &mut self,
        parent: u64,
        generation: u32,
        bytes: &[u8],
        ino: u64,
        pending: &mut Vec<Pending>,
        inode_pages: std::collections::BTreeMap<u64, Vec<u8>>,
    ) -> Result<(), MountError> {
        let pnode = self.read_inode(parent)?;
        let mut inode_pages = inode_pages;
        let mut rows = self.rows_of(parent, generation)?;
        rows.push(self.dir_row(parent, generation, bytes, ino)?);
        self.apply_dir(parent, &pnode, generation, rows, pending, &mut inode_pages)?;
        self.flush_inode_pages(inode_pages, pending)?;
        Ok(())
    }
}
