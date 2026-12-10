// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 元数据：chmod / chown / utimes / link / symlink，以及崩溃恢复。

use super::*;

impl Volume {
    pub(crate) fn commit_inode(&mut self, ino: u64, node: &Inode) -> Result<(), MountError> {
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        self.stage_inode(&mut pages, ino, node)?;
        self.flush_inode_pages(pages, &mut pending)?;
        self.commit(pending)
    }

    pub(crate) fn must_exist(&mut self, ino: u64) -> Result<Inode, MountError> {
        if ino >= self.body.inode_count {
            return Err(MountError::NotFound);
        }
        let node = self.read_inode(ino)?;
        if node.mode == 0 {
            return Err(MountError::NotFound);
        }
        Ok(node)
    }

    /// 改权限位：只替换 `0o7777`，类型位保持（`chmod` 不能把文件变成目录）。
    pub fn chmod(&mut self, ino: u64, mode: u16) -> Result<(), MountError> {
        self.require_rw()?;
        let mut node = self.must_exist(ino)?;
        node.mode = (node.mode & 0o170_000) | (mode & 0o7777);
        node.ctime = self.now_ft();
        self.commit_inode(ino, &node)
    }

    /// 改属主 / 属组（`None` 表示这一项不动）。
    pub fn chown(
        &mut self,
        ino: u64,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), MountError> {
        self.require_rw()?;
        let mut node = self.must_exist(ino)?;
        if let Some(uid) = uid {
            node.uid = uid;
        }
        if let Some(gid) = gid {
            node.gid = gid;
        }
        node.ctime = self.now_ft();
        self.commit_inode(ino, &node)
    }

    /// 改时间戳（单位：1601 起的 100 ns；`None` 表示不动）。
    pub fn utimes(
        &mut self,
        ino: u64,
        atime: Option<u64>,
        mtime: Option<u64>,
    ) -> Result<(), MountError> {
        self.require_rw()?;
        let mut node = self.must_exist(ino)?;
        if let Some(t) = atime {
            node.atime = t;
        }
        if let Some(t) = mtime {
            node.mtime = t;
        }
        node.ctime = self.now_ft();
        self.commit_inode(ino, &node)
    }

    /// 硬链接：给已存在的文件在同一目录/另一目录下加一条目录项，`nlink += 1`。
    /// 目录不允许（会成环），跨卷也不可能（接口只在一个卷里）。
    pub fn link(&mut self, parent: u64, name: &str, ino: u64) -> Result<(), MountError> {
        self.require_rw()?;
        let mut node = self.must_exist(ino)?;
        if node.is_dir() {
            return Err(MountError::Format(
                "cannot create a hard link to a directory",
            ));
        }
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
        let mut rows = self.rows_of(parent, generation)?;
        rows.push(self.dir_row(parent, generation, bytes, ino)?);
        self.apply_dir(parent, &pnode, generation, rows, &mut pending, &mut pages)?;
        node.nlink = node.nlink.saturating_add(1);
        node.ctime = self.now_ft();
        self.stage_inode(&mut pages, ino, &node)?;
        self.flush_inode_pages(pages, &mut pending)?;
        self.commit(pending)
    }

    /// 符号链接：目标 ≤ 60 B 内联在 inode 里，更长的按普通文件数据存。
    pub fn symlink(&mut self, parent: u64, name: &str, target: &str) -> Result<u64, MountError> {
        self.require_rw()?;
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(MountError::Format("invalid name length"));
        }
        if target.is_empty() {
            return Err(MountError::Format("symlink target is empty"));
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
        let now = self.now_ft();
        let mut node = Inode {
            mode: MODE_SYMLINK,
            nlink: 1,
            uid: 0,
            gid: 0,
            size: target.len() as u64,
            blocks: 0,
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
        if target.len() <= 60 {
            node.symlink_inline[..target.len()].copy_from_slice(target.as_bytes());
        } else {
            let data = target.as_bytes();
            let nblocks = data.len().div_ceil(BS) as u64;
            let run = self.alloc_run(nblocks, &mut pending)?;
            for b in 0..nblocks {
                let from = (b as usize) * BS;
                let to = (from + BS).min(data.len());
                let mut plain = [0u8; BS];
                plain[..to - from].copy_from_slice(&data[from..to]);
                pending.push(self.pending_data(run[b as usize], &plain)?);
            }
            self.body.free_blocks -= nblocks;
            let (ext, leaf) = self.fit_extents(&run, 0, &mut pending)?;
            node.inline_extents = ext;
            node.extent_root = leaf;
            node.blocks = nblocks;
        }
        let ino = self.alloc_inode(&mut pending)?;
        self.stage_inode(&mut pages, ino, &node)?;
        let mut rows = self.rows_of(parent, generation)?;
        rows.push(self.dir_row(parent, generation, bytes, ino)?);
        self.apply_dir(parent, &pnode, generation, rows, &mut pending, &mut pages)?;
        self.flush_inode_pages(pages, &mut pending)?;
        self.body.free_inodes -= 1;
        self.commit(pending)?;
        Ok(ino)
    }

    /// 读符号链接目标：内联的直接取，长目标按数据块读。
    pub fn readlink(&mut self, ino: u64) -> Result<Vec<u8>, MountError> {
        let node = self.must_exist(ino)?;
        if !node.is_symlink() {
            return Err(MountError::Format("not a symlink"));
        }
        if node.size <= 60 {
            Ok(node.symlink_inline[..node.size as usize].to_vec())
        } else {
            self.read_file(ino)
        }
    }

    /// 打开并恢复一个脏卷。干净卷上也安全（只会清一次 `needs_recovery`）。
    pub fn recover(
        path: impl AsRef<std::path::Path>,
        passphrase: &[u8],
    ) -> Result<Self, MountError> {
        let mut vol = Self::open_inner(path, passphrase, true, true)?;
        vol.replay()?;
        Ok(vol)
    }

    /// 重放 journal 并清脏标记。干净卷上是空操作（不写盘）。
    pub(crate) fn replay(&mut self) -> Result<(), MountError> {
        let head = self.body.journal_head;
        let tail = self.body.journal_tail;
        let dirty = head != tail || self.body.state & qzsfs_format::body::STATE_NEEDS_RECOVERY != 0;
        if !dirty {
            return Ok(());
        }
        if head > tail {
            if head - tail > self.body.journal_frames {
                return Err(MountError::Layout(
                    "journal head/tail span exceeds capacity",
                ));
            }
            let mut frames = Vec::new();
            for seq in tail..head {
                let off = frame_offset(self.body.journal_start, self.body.journal_frames, seq);
                let mut raw = [0u8; FRAME_LEN];
                self.file.seek(SeekFrom::Start(off))?;
                self.file.read_exact(&mut raw)?;
                match Frame::decode(&raw, &self.keys.k_mac) {
                    Ok(f) => frames.push(f),
                    Err(_) => break,
                }
            }
            let writes = committed_writes(&frames);
            for w in &writes {
                let p = Pending {
                    target: w.target,
                    nonce: w.nonce,
                    sealed: w.sealed,
                };
                self.apply_write(&p)?;
            }
            self.file.sync_all()?;
        }
        self.body.journal_tail = head.max(tail);
        self.body.journal_head = self.body.journal_tail;
        self.body.last_seq = self.body.journal_tail.saturating_sub(1);
        self.body.state &= !STATE_NEEDS_RECOVERY;
        self.write_superblock()?;
        Ok(())
    }
}
