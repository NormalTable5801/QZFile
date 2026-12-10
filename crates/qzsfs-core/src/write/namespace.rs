// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 命名空间：`mkdir` / `unlink` / `rmdir` / `rename`。

use super::*;

impl Volume {
    /// 建目录。父目录 `nlink += 1`（子目录计数），新目录 `nlink = 2`（`.` 与父项）。
    pub fn mkdir(&mut self, parent: u64, name: &str) -> Result<u64, MountError> {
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
        let generation = self.dir_gen(parent, &pnode)?;
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();

        let ino = self.alloc_inode(&mut pending)?;
        let block = self.alloc_run(1, &mut pending)?[0];

        let child_gen = 1u32;
        let mut rows = vec![
            self.dir_row(ino, child_gen, b".", ino)?,
            self.dir_row(ino, child_gen, b"..", parent)?,
        ];
        rows.sort_by_key(|r| r.0);
        let blocks = self.pack_dir(ino, child_gen, rows)?;
        pending.push(self.pending_data(block, &blocks[0])?);

        let now = self.now_ft();
        let child = Inode {
            mode: 0o040_755,
            nlink: 2,
            uid: 0,
            gid: 0,
            size: BLOCK_SIZE,
            blocks: 1,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            flags: 0,
            generation: 1,
            inline_extents: vec![Extent {
                logic: 0,
                phys: u32::try_from(block).map_err(|_| MountError::NoSpace)?,
                len: 1,
            }],
            extent_root: 0,
            symlink_inline: [0u8; 60],
        };
        self.stage_inode(&mut pages, ino, &child)?;

        let mut pnm = pnode.clone();
        pnm.nlink += 1;
        let mut prows = self.rows_of(parent, generation)?;
        prows.push(self.dir_row(parent, generation, bytes, ino)?);
        self.apply_dir(parent, &pnm, generation, prows, &mut pending, &mut pages)?;
        self.flush_inode_pages(pages, &mut pending)?;

        self.body.free_inodes -= 1;
        self.body.free_blocks -= 1;
        self.commit(pending)?;
        Ok(ino)
    }

    /// 删文件（含它占的全部数据块与 extent 叶节点）。
    pub fn unlink(&mut self, parent: u64, name: &str) -> Result<(), MountError> {
        self.require_rw()?;
        let pnode = self.read_inode(parent)?;
        if !pnode.is_dir() {
            return Err(MountError::Format("parent path is not a directory"));
        }
        let ino = self
            .lookup(parent, name.as_bytes())?
            .ok_or(MountError::NotFound)?;
        let node = self.read_inode(ino)?;
        if node.is_dir() {
            return Err(MountError::Format("is a directory; use rmdir"));
        }
        let generation = self.dir_gen(parent, &pnode)?;
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();

        let rows = self.rows_of_excluding(parent, generation, &[name.as_bytes()])?;
        self.apply_dir(parent, &pnode, generation, rows, &mut pending, &mut pages)?;

        if node.nlink > 1 {
            let mut nm = node;
            nm.nlink -= 1;
            nm.ctime = self.now_ft();
            self.stage_inode(&mut pages, ino, &nm)?;
            self.flush_inode_pages(pages, &mut pending)?;
            return self.commit(pending);
        }
        let owned = self.owned_blocks(&node)?;
        self.free_blocks(&owned, &mut pending)?;
        self.free_inode(ino, &mut pending, &mut pages)?;
        self.flush_inode_pages(pages, &mut pending)?;

        self.body.free_blocks += owned.len() as u64;
        self.body.free_inodes += 1;
        self.commit(pending)
    }

    /// 删空目录。非空 → 退出码 7。
    pub fn rmdir(&mut self, parent: u64, name: &str) -> Result<(), MountError> {
        self.require_rw()?;
        let pnode = self.read_inode(parent)?;
        if !pnode.is_dir() {
            return Err(MountError::Format("parent path is not a directory"));
        }
        let ino = self
            .lookup(parent, name.as_bytes())?
            .ok_or(MountError::NotFound)?;
        let child = self.read_inode(ino)?;
        if !child.is_dir() {
            return Err(MountError::Format("not a directory"));
        }
        let entries = self.read_dir(ino)?;
        let real: Vec<_> = entries
            .iter()
            .filter(|e| e.name != b"." && e.name != b"..")
            .collect();
        if !real.is_empty() {
            return Err(MountError::NotEmpty);
        }
        let generation = self.dir_gen(parent, &pnode)?;
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();

        let mut pnm = pnode.clone();
        pnm.nlink = pnm.nlink.saturating_sub(1);
        let rows = self.rows_of_excluding(parent, generation, &[name.as_bytes()])?;
        self.apply_dir(parent, &pnm, generation, rows, &mut pending, &mut pages)?;

        let owned = self.owned_blocks(&child)?;
        self.free_blocks(&owned, &mut pending)?;
        self.free_inode(ino, &mut pending, &mut pages)?;
        self.flush_inode_pages(pages, &mut pending)?;

        self.body.free_blocks += owned.len() as u64;
        self.body.free_inodes += 1;
        self.commit(pending)
    }

    /// `cur` 是不是 `ancestor` 自己或它的后代（沿 `..` 往上走）。
    pub(crate) fn is_under(&mut self, ancestor: u64, cur: u64) -> Result<bool, MountError> {
        let root = self.body.root_inode;
        let mut at = cur;
        for _ in 0..1024 {
            if at == ancestor {
                return Ok(true);
            }
            if at == root {
                return Ok(false);
            }
            let parent = self
                .read_dir(at)?
                .into_iter()
                .find(|e| e.name == b"..")
                .map(|e| e.inode)
                .ok_or(MountError::Format("directory is missing the `..` entry"))?;
            if parent == at {
                return Ok(false);
            }
            at = parent;
        }
        Err(MountError::Format("the `..` chain forms a cycle"))
    }

    /// 改名 / 移动（同卷；文件与目录）。目标已存在 → 退出码 7。
    /// 目录只能在同一卷内移动，且不能移进自己的子树。
    pub fn rename(
        &mut self,
        parent: u64,
        name: &str,
        new_parent: u64,
        new_name: &str,
    ) -> Result<(), MountError> {
        self.require_rw()?;
        let pnode = self.read_inode(parent)?;
        let ino = self
            .lookup(parent, name.as_bytes())?
            .ok_or(MountError::NotFound)?;
        let node = self.read_inode(ino)?;
        if new_name.is_empty() || new_name.len() > 255 {
            return Err(MountError::Format("invalid name length"));
        }
        if parent == new_parent && name == new_name {
            return Ok(());
        }
        let qnode = self.read_inode(new_parent)?;
        if !qnode.is_dir() {
            return Err(MountError::Format("target parent path is not a directory"));
        }
        if self.lookup(new_parent, new_name.as_bytes())?.is_some() {
            return Err(MountError::Exists);
        }
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        let gen_a = self.dir_gen(parent, &pnode)?;

        if node.is_dir() {
            if parent == new_parent {
                let mut rows = self.rows_of_excluding(parent, gen_a, &[name.as_bytes()])?;
                rows.push(self.dir_row(parent, gen_a, new_name.as_bytes(), ino)?);
                self.apply_dir(parent, &pnode, gen_a, rows, &mut pending, &mut pages)?;
            } else {
                if self.is_under(ino, new_parent)? {
                    return Err(MountError::Format(
                        "cannot move a directory into its own subtree",
                    ));
                }
                let gen_b = self.dir_gen(new_parent, &qnode)?;
                let mut pnm = pnode.clone();
                pnm.nlink = pnm.nlink.saturating_sub(1);
                let a_rows = self.rows_of_excluding(parent, gen_a, &[name.as_bytes()])?;
                self.apply_dir(parent, &pnm, gen_a, a_rows, &mut pending, &mut pages)?;
                let mut qnm = qnode.clone();
                qnm.nlink += 1;
                let mut b_rows = self.rows_of(new_parent, gen_b)?;
                b_rows.push(self.dir_row(new_parent, gen_b, new_name.as_bytes(), ino)?);
                self.apply_dir(new_parent, &qnm, gen_b, b_rows, &mut pending, &mut pages)?;
                let gen_dir = self.dir_gen(ino, &node)?;
                let mut rows = self.rows_of_excluding(ino, gen_dir, &[b".."])?;
                rows.push(self.dir_row(ino, gen_dir, b"..", new_parent)?);
                self.apply_dir(ino, &node, gen_dir, rows, &mut pending, &mut pages)?;
            }
            self.flush_inode_pages(pages, &mut pending)?;
            return self.commit(pending);
        }

        if parent == new_parent {
            let mut rows = self.rows_of_excluding(parent, gen_a, &[name.as_bytes()])?;
            rows.push(self.dir_row(parent, gen_a, new_name.as_bytes(), ino)?);
            let pnm = pnode.clone();
            self.apply_dir(parent, &pnm, gen_a, rows, &mut pending, &mut pages)?;
        } else {
            let gen_b = self.dir_gen(new_parent, &qnode)?;
            let a_rows = self.rows_of_excluding(parent, gen_a, &[name.as_bytes()])?;
            self.apply_dir(parent, &pnode, gen_a, a_rows, &mut pending, &mut pages)?;
            let mut b_rows = self.rows_of(new_parent, gen_b)?;
            b_rows.push(self.dir_row(new_parent, gen_b, new_name.as_bytes(), ino)?);
            self.apply_dir(new_parent, &qnode, gen_b, b_rows, &mut pending, &mut pages)?;
        }
        self.flush_inode_pages(pages, &mut pending)?;
        self.commit(pending)
    }
}
