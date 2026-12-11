// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 命名空间：`mkdir` / `unlink` / `rmdir` / `rename`。

use super::*;

impl Volume {
    /// 建目录。父目录 `nlink += 1`（子目录计数），新目录 `nlink = 2`（`.` 与父项）。
    ///
    /// 不给 mode 时按 0755 建（CLI / 测试用）；FUSE 的 `mkdir` 会把内核传来的
    /// mode 透过来——内核已经按 umask 掩过一次，这里不再掩。
    pub fn mkdir(&mut self, parent: u64, name: &str) -> Result<u64, MountError> {
        self.mkdir_mode(parent, name, MODE_DIR & 0o7777)
    }

    /// 带权限位建目录：只取低 12 位，类型位是目录。
    pub fn mkdir_mode(&mut self, parent: u64, name: &str, mode: u16) -> Result<u64, MountError> {
        self.mkdir_mode_owned(parent, name, mode, 0, 0)
    }

    /// 带权限位与属主建目录。FUSE 会把请求进程的 uid/gid 传进来：POSIX 要求新目录
    /// 的 uid 是调用者的 euid、gid 是父目录的 gid（父目录有 setgid 位时）或调用者的 egid。
    pub fn mkdir_mode_owned(
        &mut self,
        parent: u64,
        name: &str,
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
        // 父目录带 setgid 时，子目录继承父目录的组（POSIX 语义）。
        let gid = if pnode.mode & 0o2000 != 0 {
            pnode.gid
        } else {
            gid
        };
        let child = Inode {
            mode: 0o040_000 | (mode & 0o7777),
            nlink: 2,
            uid,
            gid,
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

    /// 建特殊文件（FIFO / 字符设备 / 块设备 / socket）。
    ///
    /// 0.1.0 起支持特殊文件，但没有第二个存储位置放设备号：`chr`/`blk` 的 `rdev`
    /// 以小端 u64 落在 `symlink_inline` 的前 8 字节——这个字段只有符号链接在用，
    /// 类型位不会同时是 `S_IFLNK`，所以不冲突。格式上不改一个字节。
    pub fn mknod_owned(
        &mut self,
        parent: u64,
        name: &str,
        mode: u16,
        uid: u32,
        gid: u32,
        rdev: u64,
    ) -> Result<u64, MountError> {
        self.require_rw()?;
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(MountError::Format("invalid name length"));
        }
        let kind = mode & 0o170_000;
        if kind != 0o010_000 && kind != 0o020_000 && kind != 0o060_000 && kind != 0o140_000 {
            return Err(MountError::Format("not a special file type"));
        }
        let pnode = self.read_inode(parent)?;
        if !pnode.is_dir() {
            return Err(MountError::NotDir);
        }
        if self.lookup(parent, bytes)?.is_some() {
            return Err(MountError::Exists);
        }
        let generation = self.dir_gen(parent, &pnode)?;
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();

        let ino = self.alloc_inode(&mut pending)?;
        let now = self.now_ft();
        let gid = if pnode.mode & 0o2000 != 0 {
            pnode.gid
        } else {
            gid
        };
        let mut inline = [0u8; 60];
        if kind == 0o020_000 || kind == 0o060_000 {
            inline[..8].copy_from_slice(&rdev.to_le_bytes());
        }
        let child = Inode {
            mode: kind | (mode & 0o7777),
            nlink: 1,
            uid,
            gid,
            size: 0,
            blocks: 0,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            flags: 0,
            generation: 1,
            inline_extents: Vec::new(),
            extent_root: 0,
            symlink_inline: inline,
        };
        self.stage_inode(&mut pages, ino, &child)?;

        let mut prows = self.rows_of(parent, generation)?;
        prows.push(self.dir_row(parent, generation, bytes, ino)?);
        self.apply_dir(parent, &pnode, generation, prows, &mut pending, &mut pages)?;
        self.flush_inode_pages(pages, &mut pending)?;

        self.body.free_inodes -= 1;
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

    /// 改名 / 移动（同卷；文件与目录）。
    ///
    /// POSIX 语义：目标已存在时被**覆盖**，且覆盖与改名在同一次 commit 里完成——
    /// 崩溃只可能看到"整体生效"或"整体没发生"，不会看到"目标没了、源还在"。
    /// 类型冲突按 rename(2) 报错：源是目录、目标是文件 → `ENOTDIR`；反之 → `EISDIR`；
    /// 目标是非空目录 → `ENOTEMPTY`。
    pub fn rename(
        &mut self,
        parent: u64,
        name: &str,
        new_parent: u64,
        new_name: &str,
    ) -> Result<(), MountError> {
        self.require_rw()?;
        let Some(plan) = self.plan_rename(parent, name, new_parent, new_name)? else {
            return Ok(());
        };

        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        // 先摘被覆盖的目标（与 unlink / rmdir 同一条路径，只是不单独 commit）。
        let drop_dir = self.release_target(&plan, &mut pending, &mut pages)?;
        if plan.node.is_dir() {
            self.relink_dir(&plan, drop_dir, &mut pending, &mut pages)?;
        } else {
            self.relink_leaf(&plan, &mut pending, &mut pages)?;
        }
        self.flush_inode_pages(pages, &mut pending)?;
        self.commit(pending)
    }

    /// 校验并把两端定位好。返回 `None` 表示这本身就是一次空操作。
    fn plan_rename<'n>(
        &mut self,
        parent: u64,
        name: &'n str,
        new_parent: u64,
        new_name: &'n str,
    ) -> Result<Option<RenamePlan<'n>>, MountError> {
        let pnode = self.read_inode(parent)?;
        if !pnode.is_dir() {
            return Err(MountError::NotDir);
        }
        let ino = self
            .lookup(parent, name.as_bytes())?
            .ok_or(MountError::NotFound)?;
        let node = self.read_inode(ino)?;
        if new_name.is_empty() || new_name.len() > 255 {
            return Err(MountError::Format("invalid name length"));
        }
        if parent == new_parent && name == new_name {
            return Ok(None);
        }
        let qnode = self.read_inode(new_parent)?;
        if !qnode.is_dir() {
            return Err(MountError::NotDir);
        }
        if node.is_dir() && self.is_under(ino, new_parent)? {
            return Err(MountError::Format(
                "cannot move a directory into its own subtree",
            ));
        }

        // 目标已存在：先判定类型冲突与目录是否为空，摘除放在调用方。
        let target = self.lookup(new_parent, new_name.as_bytes())?;
        if let Some(tino) = target {
            if tino == ino {
                return Ok(None);
            }
            let tnode = self.read_inode(tino)?;
            if node.is_dir() && !tnode.is_dir() {
                return Err(MountError::NotDir);
            }
            if !node.is_dir() && tnode.is_dir() {
                return Err(MountError::IsDir);
            }
            if tnode.is_dir() {
                let entries = self.read_dir(tino)?;
                if entries.iter().any(|e| e.name != b"." && e.name != b"..") {
                    return Err(MountError::NotEmpty);
                }
            }
        }

        let gen_a = self.dir_gen(parent, &pnode)?;
        let gen_b = if new_parent == parent {
            gen_a
        } else {
            self.dir_gen(new_parent, &qnode)?
        };
        Ok(Some(RenamePlan {
            name,
            new_name,
            parent,
            new_parent,
            ino,
            node,
            pnode,
            qnode,
            target,
            gen_a,
            gen_b,
        }))
    }

    /// 摘掉被覆盖的目标。返回它是不是一个目录（父目录的 nlink 要跟着减）。
    fn release_target(
        &mut self,
        plan: &RenamePlan<'_>,
        pending: &mut Vec<Pending>,
        pages: &mut std::collections::BTreeMap<u64, Vec<u8>>,
    ) -> Result<bool, MountError> {
        let Some(tino) = plan.target else {
            return Ok(false);
        };
        let tnode = self.read_inode(tino)?;
        if tnode.is_dir() {
            let owned = self.owned_blocks(&tnode)?;
            self.free_blocks(&owned, pending)?;
            self.free_inode(tino, pending, pages)?;
            self.body.free_blocks += owned.len() as u64;
            self.body.free_inodes += 1;
            return Ok(true);
        }
        if tnode.nlink > 1 {
            let mut nm = tnode.clone();
            nm.nlink -= 1;
            nm.ctime = self.now_ft();
            self.stage_inode(pages, tino, &nm)?;
            return Ok(false);
        }
        let owned = self.owned_blocks(&tnode)?;
        self.free_blocks(&owned, pending)?;
        self.free_inode(tino, pending, pages)?;
        self.body.free_blocks += owned.len() as u64;
        self.body.free_inodes += 1;
        Ok(false)
    }

    /// 目录改名：两种情形都要动 nlink，跨目录时还要改被搬目录自己的 `..`。
    fn relink_dir(
        &mut self,
        plan: &RenamePlan<'_>,
        drop_dir: bool,
        pending: &mut Vec<Pending>,
        pages: &mut std::collections::BTreeMap<u64, Vec<u8>>,
    ) -> Result<(), MountError> {
        let (parent, new_parent, ino) = (plan.parent, plan.new_parent, plan.ino);
        let (gen_a, gen_b) = (plan.gen_a, plan.gen_b);
        if parent == new_parent {
            // 同目录内改名：源行与目标行都要从这一版目录里消失，再插回新名字。
            let mut pnm = plan.pnode.clone();
            if drop_dir {
                pnm.nlink = pnm.nlink.saturating_sub(1);
            }
            let mut rows = self.rows_of_excluding(
                parent,
                gen_a,
                &[plan.name.as_bytes(), plan.new_name.as_bytes()],
            )?;
            rows.push(self.dir_row(parent, gen_a, plan.new_name.as_bytes(), ino)?);
            return self.apply_dir(parent, &pnm, gen_a, rows, pending, pages);
        }

        // 跨目录搬目录：源父少一个子目录，新父多一个；若覆盖了一个目录则再减回来。
        let mut pnm = plan.pnode.clone();
        pnm.nlink = pnm.nlink.saturating_sub(1);
        let mut qnm = plan.qnode.clone();
        qnm.nlink += 1;
        if drop_dir {
            qnm.nlink = qnm.nlink.saturating_sub(1);
        }
        let a_rows = self.rows_of_excluding(parent, gen_a, &[plan.name.as_bytes()])?;
        self.apply_dir(parent, &pnm, gen_a, a_rows, pending, pages)?;
        let mut b_rows = self.rows_of_excluding(new_parent, gen_b, &[plan.new_name.as_bytes()])?;
        b_rows.push(self.dir_row(new_parent, gen_b, plan.new_name.as_bytes(), ino)?);
        self.apply_dir(new_parent, &qnm, gen_b, b_rows, pending, pages)?;
        let gen_dir = self.dir_gen(ino, &plan.node)?;
        let mut rows = self.rows_of_excluding(ino, gen_dir, &[b".."])?;
        rows.push(self.dir_row(ino, gen_dir, b"..", new_parent)?);
        self.apply_dir(ino, &plan.node, gen_dir, rows, pending, pages)
    }

    /// 普通文件改名：只动两张目录表。
    fn relink_leaf(
        &mut self,
        plan: &RenamePlan<'_>,
        pending: &mut Vec<Pending>,
        pages: &mut std::collections::BTreeMap<u64, Vec<u8>>,
    ) -> Result<(), MountError> {
        let (parent, new_parent, ino) = (plan.parent, plan.new_parent, plan.ino);
        let (gen_a, gen_b) = (plan.gen_a, plan.gen_b);
        if parent == new_parent {
            let mut rows = self.rows_of_excluding(
                parent,
                gen_a,
                &[plan.name.as_bytes(), plan.new_name.as_bytes()],
            )?;
            rows.push(self.dir_row(parent, gen_a, plan.new_name.as_bytes(), ino)?);
            return self.apply_dir(parent, &plan.pnode, gen_a, rows, pending, pages);
        }
        let a_rows = self.rows_of_excluding(parent, gen_a, &[plan.name.as_bytes()])?;
        self.apply_dir(parent, &plan.pnode, gen_a, a_rows, pending, pages)?;
        let mut b_rows = self.rows_of_excluding(new_parent, gen_b, &[plan.new_name.as_bytes()])?;
        b_rows.push(self.dir_row(new_parent, gen_b, plan.new_name.as_bytes(), ino)?);
        self.apply_dir(new_parent, &plan.qnode, gen_b, b_rows, pending, pages)
    }
}

/// 一次 rename 定位好的两端：校验做完，剩下只是搬目录项。
struct RenamePlan<'a> {
    name: &'a str,
    new_name: &'a str,
    parent: u64,
    new_parent: u64,
    ino: u64,
    node: Inode,
    pnode: Inode,
    qnode: Inode,
    target: Option<u64>,
    gen_a: u32,
    gen_b: u32,
}
