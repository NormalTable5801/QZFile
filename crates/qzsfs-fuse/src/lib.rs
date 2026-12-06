//! QZSFS 的只读 FUSE 前端：把 `qzsfs-core` 的 inode / 目录 / 文件读接口摊成
//! 内核要的那几个回调。
//!
//! **这里没有缓存、没有预读、没有并发**：`Tree` 自己拿一把锁，一次一个请求。
//! M2 的目标是"能看到、能读对"，性能留给缓存层（M4）再说。
//!
//! inode 号映射：QZSFS 的根是 0，FUSE 的根必须是 1，所以 `fuse = qzsfs + 1`。
//! 这一层只做算术，不改格式。

#![deny(unsafe_code)]

use std::ffi::OsStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    FileAttr, FileType, Filesystem, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry,
    ReplyOpen, ReplyStatfs, Request,
};
use qzsfs_core::{Inode, MountError, StatFs, Volume};

/// 元数据缓存时长：1 秒。只读卷内容不变，但 M3 接上写路径后这个值要跟着失效逻辑走。
const TTL: Duration = Duration::from_secs(1);

/// 一次目录项：FUSE 要的 inode 号、类型、名字。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ino: u64,
    pub kind: FileKind,
    pub name: String,
}

/// FUSE 的类型只关心这几种，其余一律按普通文件报。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Dir,
    File,
    Symlink,
}

impl FileKind {
    fn of(node: &Inode) -> Self {
        if node.is_dir() {
            Self::Dir
        } else if node.is_symlink() {
            Self::Symlink
        } else {
            Self::File
        }
    }

    fn to_fuse(self) -> FileType {
        match self {
            Self::Dir => FileType::Directory,
            Self::File => FileType::RegularFile,
            Self::Symlink => FileType::Symlink,
        }
    }
}

/// 只读树：所有 FUSE 回调都落到它上面。单独抽出来是为了能在没有 `/dev/fuse`
/// 的环境里直接测（挂载本身测不了，逻辑可以）。
#[derive(Debug)]
pub struct Tree {
    vol: Volume,
}

impl Tree {
    pub fn open(image: impl AsRef<std::path::Path>, passphrase: &[u8]) -> Result<Self, MountError> {
        Ok(Self {
            vol: Volume::open(image, passphrase)?,
        })
    }

    pub fn statfs_info(&self) -> StatFs {
        self.vol.statfs()
    }

    /// QZSFS inode → FUSE inode。
    fn fuse_ino(ino: u64) -> u64 {
        ino + 1
    }

    /// FUSE inode → QZSFS inode。
    fn qz_ino(ino: u64) -> Result<u64, MountError> {
        ino.checked_sub(1)
            .ok_or(MountError::Format("FUSE 根之前没有 inode"))
    }

    pub fn attr(&mut self, fuse_ino: u64) -> Result<FileAttr, MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        let node = self.vol.read_inode(ino)?;
        Ok(to_attr(Self::fuse_ino(ino), &node))
    }

    pub fn lookup(&mut self, parent: u64, name: &str) -> Result<FileAttr, MountError> {
        let parent = Self::qz_ino(parent)?;
        let ino = self
            .vol
            .lookup(parent, name.as_bytes())?
            .ok_or(MountError::NotFound)?;
        let node = self.vol.read_inode(ino)?;
        Ok(to_attr(Self::fuse_ino(ino), &node))
    }

    /// 列目录。`offset` 是"从第几条开始"，`.` 与 `..` 也在里面（格式里就存着）。
    pub fn readdir(&mut self, fuse_ino: u64, offset: usize) -> Result<Vec<Entry>, MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        let node = self.vol.read_inode(ino)?;
        if !node.is_dir() {
            return Err(MountError::Format("不是目录"));
        }
        let mut out = Vec::new();
        for (i, e) in self.vol.read_dir(ino)?.into_iter().enumerate() {
            if i < offset {
                continue;
            }
            let child = self.vol.read_inode(e.inode)?;
            out.push(Entry {
                ino: Self::fuse_ino(e.inode),
                kind: FileKind::of(&child),
                name: String::from_utf8_lossy(&e.name).into_owned(),
            });
        }
        Ok(out)
    }

    /// 按字节偏移读。M2 每次整文件读再切片：卷内文件是 inline extent，
    /// 大文件的分段读要等 extent 树与缓存层（M4），这里先把语义做对。
    pub fn read(&mut self, fuse_ino: u64, offset: u64, size: u32) -> Result<Vec<u8>, MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        let data = self.vol.read_file(ino)?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let end = start.saturating_add(size as usize).min(data.len());
        Ok(data[start..end].to_vec())
    }

    pub fn readlink(&mut self, fuse_ino: u64) -> Result<Vec<u8>, MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        let node = self.vol.read_inode(ino)?;
        if !node.is_symlink() {
            return Err(MountError::Format("不是符号链接"));
        }
        self.vol.read_file(ino)
    }
}

fn to_attr(ino: u64, node: &Inode) -> FileAttr {
    FileAttr {
        ino,
        size: node.size,
        blocks: node.blocks,
        atime: filetime(node.atime),
        mtime: filetime(node.mtime),
        ctime: filetime(node.ctime),
        crtime: filetime(node.crtime),
        kind: FileKind::of(node).to_fuse(),
        perm: node.mode & 0o7777,
        nlink: u32::from(node.nlink),
        uid: node.uid,
        gid: node.gid,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

/// QZSFS 的时间是"1601-01-01 起的 100 ns"。换算到 `SystemTime`，越界就退回纪元。
fn filetime(raw: u64) -> SystemTime {
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if raw <= EPOCH_DIFF_100NS {
        return UNIX_EPOCH;
    }
    let diff = raw - EPOCH_DIFF_100NS;
    let secs = diff / 10_000_000;
    let nanos = (diff % 10_000_000) * 100;
    UNIX_EPOCH + Duration::new(secs, nanos as u32)
}

fn errno(e: &MountError) -> i32 {
    match e {
        MountError::NotFound => libc::ENOENT,
        MountError::Io(_) => libc::EIO,
        _ => libc::EIO,
    }
}

impl Filesystem for Tree {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        match self.lookup(parent, name) {
            Ok(attr) => reply.entry(&TTL, &attr, 0),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        match self.attr(ino) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn readlink(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyData) {
        match self.readlink(ino) {
            Ok(target) => reply.data(&target),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn open(&mut self, _req: &Request<'_>, _ino: u64, flags: i32, reply: ReplyOpen) {
        // 只读卷：任何带写意图的 open 都直接 EROFS，不要放进来再在 write 上失败。
        let write = libc::O_WRONLY | libc::O_RDWR | libc::O_APPEND | libc::O_TRUNC | libc::O_CREAT;
        if flags & write != 0 {
            reply.error(libc::EROFS);
            return;
        }
        reply.opened(0, 0);
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        match self.read(ino, offset as u64, size) {
            Ok(data) => reply.data(&data),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let entries = match self.readdir(ino, offset as usize) {
            Ok(e) => e,
            Err(e) => {
                reply.error(errno(&e));
                return;
            }
        };
        for (i, e) in entries.iter().enumerate() {
            let next = offset as usize + i + 1;
            if reply.add(e.ino, next as i64, e.kind.to_fuse(), &e.name) {
                break;
            }
        }
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        let fs = self.statfs_info();
        reply.statfs(
            fs.blocks_total,
            fs.blocks_free,
            fs.blocks_free,
            fs.inodes_total,
            fs.inodes_free,
            4096,
            255,
            4096,
        );
    }

    fn access(&mut self, _req: &Request<'_>, _ino: u64, mask: i32, reply: ReplyEmpty) {
        if mask & libc::W_OK != 0 {
            reply.error(libc::EROFS);
        } else {
            reply.ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::filetime;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn filetime_handles_pre_epoch_and_zero_as_epoch() {
        assert_eq!(filetime(0), UNIX_EPOCH);
        assert_eq!(filetime(116_444_736_000_000_000), UNIX_EPOCH);
        assert_eq!(
            filetime(116_444_736_000_000_000 + 15_000_000),
            UNIX_EPOCH + Duration::from_millis(1500)
        );
    }
}
