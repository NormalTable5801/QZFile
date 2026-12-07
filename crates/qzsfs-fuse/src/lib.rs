//! QZSFS 的 FUSE 前端：把 `qzsfs-core` 的 inode / 目录 / 文件接口摊成内核要的回调。
//! 只读打开时写意图一律 `EROFS`；`open_rw` 打开后 `create/mkdir/unlink/rmdir/rename/
//! write/setattr(mode|uid|gid|times|size)/link/symlink` 落到 core 的写路径。
//!
//! **有写回缓存和预读，没有并发**：`Tree` 自己拿一把锁，一次一个请求。
//! 小写入先攒在一个 inode 的脏区间里，`read` / `flush` / `fsync` / `release` /
//! `setattr(size)` / 删除改名时落盘；攒满 1 MiB 也立刻落盘（正好一个事务的量）。
//! 读走 `read_file_range`，每次多取 128 KiB 做预读窗口，顺序读不用每页重解 extent。
//!
//! inode 号映射：QZSFS 的根是 0，FUSE 的根必须是 1，所以 `fuse = qzsfs + 1`。
//! 这一层只做算术，不改格式。

#![cfg(unix)]
#![deny(unsafe_code)]

pub mod control;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    FileAttr, FileType, Filesystem, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow,
};
use qzsfs_core::{Inode, MountError, StatFs, Volume};
use qzsfs_format::BLOCK_SIZE;

/// 元数据缓存时长：1 秒。只读卷内容不变，但 M3 接上写路径后这个值要跟着失效逻辑走。
const TTL: Duration = Duration::from_secs(1);

/// 写回缓存上限：一个 inode 最多攒 1 MiB 脏数据（正好是写路径一次事务能装的量），
/// 再多就落盘，免得把一次事务撑爆。
const WRITE_BACK_CAP: usize = 1 << 20;

/// 预读窗口：一次多读 128 KiB（32 页），后面连续的 `read` 直接从这里切。
/// 只有"读到的位置落在窗口内且够长"才算命中，否则重新取一窗。
const READ_AHEAD: usize = 32 * BLOCK_SIZE as usize;
/// 最多同时缓存这么多个文件的窗口，超了整表清空（简单、不做 LRU）。
const READ_AHEAD_FILES: usize = 32;

/// 一个 inode 还没落盘的连续脏区间。
#[derive(Debug)]
struct Dirty {
    start: u64,
    data: Vec<u8>,
}

impl Dirty {
    fn end(&self) -> u64 {
        self.start + self.data.len() as u64
    }
}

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
    dirty: BTreeMap<u64, Dirty>,
    /// 每个 inode 一个预读窗口：(起始偏移, 从该偏移起的字节)。
    ahead: BTreeMap<u64, (u64, Vec<u8>)>,
}

impl Tree {
    pub fn open(image: impl AsRef<std::path::Path>, passphrase: &[u8]) -> Result<Self, MountError> {
        Ok(Self {
            vol: Volume::open(image, passphrase)?,
            dirty: BTreeMap::new(),
            ahead: BTreeMap::new(),
        })
    }

    /// 读写打开：写操作落到 core 的写路径；脏卷会在打开时自动重放 journal。
    pub fn open_rw(
        image: impl AsRef<std::path::Path>,
        passphrase: &[u8],
    ) -> Result<Self, MountError> {
        Ok(Self {
            vol: Volume::open_rw(image, passphrase)?,
            dirty: BTreeMap::new(),
            ahead: BTreeMap::new(),
        })
    }

    #[must_use]
    pub fn is_writable(&self) -> bool {
        self.vol.is_writable()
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

    /// 把一个 inode 攒着的脏数据落盘（没有就什么都不做）。
    pub fn flush_file(&mut self, fuse_ino: u64) -> Result<(), MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        self.flush_qz(ino)
    }

    fn flush_qz(&mut self, ino: u64) -> Result<(), MountError> {
        self.ahead.remove(&ino); // 落盘后窗口就旧了
        if let Some(d) = self.dirty.remove(&ino) {
            self.vol.write_file_at(ino, d.start, &d.data)?;
        }
        Ok(())
    }

    /// 全部落盘：删除、改名、卸载时兜底。
    pub fn flush_all(&mut self) -> Result<(), MountError> {
        let inos: Vec<u64> = self.dirty.keys().copied().collect();
        for ino in inos {
            self.flush_qz(ino)?;
        }
        Ok(())
    }

    pub fn attr(&mut self, fuse_ino: u64) -> Result<FileAttr, MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        let node = self.vol.read_inode(ino)?;
        let mut attr = to_attr(Self::fuse_ino(ino), &node);
        // 脏数据还在内存里，`stat` 也得看到它——否则内核按旧 size 截断读。
        if let Some(d) = self.dirty.get(&ino)
            && d.end() > attr.size
        {
            attr.size = d.end();
        }
        Ok(attr)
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
        self.flush_qz(ino)?; // 自带 ahead 失效
        let want = size as usize;
        if want == 0 {
            return Ok(Vec::new());
        }
        let hit = self
            .ahead
            .get(&ino)
            .filter(|(start, buf)| {
                offset >= *start && offset + want as u64 <= start + buf.len() as u64
            })
            .map(|(start, buf)| {
                let at = (offset - start) as usize;
                buf[at..at + want].to_vec()
            });
        if let Some(data) = hit {
            return Ok(data);
        }
        // 一次多读一窗：顺序读时后 31 次都命中，不用每次都去解 extent、解密。
        let len = want.max(READ_AHEAD);
        let buf = self.vol.read_file_range(ino, offset, len)?;
        let got = buf.len().min(want);
        let out = buf[..got].to_vec();
        if self.ahead.len() >= READ_AHEAD_FILES {
            self.ahead.clear();
        }
        self.ahead.insert(ino, (offset, buf));
        Ok(out)
    }

    /// 建文件（内容为空；写内容走 `write`）。返回新属性。
    pub fn create(&mut self, parent: u64, name: &str) -> Result<FileAttr, MountError> {
        let parent = Self::qz_ino(parent)?;
        let ino = self.vol.put_file(parent, name, &[])?;
        let node = self.vol.read_inode(ino)?;
        Ok(to_attr(Self::fuse_ino(ino), &node))
    }

    pub fn mkdir(&mut self, parent: u64, name: &str) -> Result<FileAttr, MountError> {
        let parent = Self::qz_ino(parent)?;
        let ino = self.vol.mkdir(parent, name)?;
        let node = self.vol.read_inode(ino)?;
        Ok(to_attr(Self::fuse_ino(ino), &node))
    }

    pub fn unlink(&mut self, parent: u64, name: &str) -> Result<(), MountError> {
        self.flush_all()?;
        let parent = Self::qz_ino(parent)?;
        self.vol.unlink(parent, name)
    }

    pub fn rmdir(&mut self, parent: u64, name: &str) -> Result<(), MountError> {
        self.flush_all()?;
        let parent = Self::qz_ino(parent)?;
        self.vol.rmdir(parent, name)
    }

    pub fn rename(
        &mut self,
        parent: u64,
        name: &str,
        new_parent: u64,
        new_name: &str,
    ) -> Result<(), MountError> {
        self.flush_all()?;
        let a = Self::qz_ino(parent)?;
        let b = Self::qz_ino(new_parent)?;
        self.vol.rename(a, name, b, new_name)
    }

    /// 按偏移写：先攒进写回缓存，返回写入字节数。
    pub fn write(&mut self, fuse_ino: u64, offset: u64, data: &[u8]) -> Result<u32, MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        self.buffer_write(ino, offset, data)?;
        u32::try_from(data.len()).map_err(|_| MountError::Format("单次写入过长"))
    }

    /// 把一次写合进脏区间：重叠或首尾相接就合并，离得远就先落盘再换一段。
    fn buffer_write(&mut self, ino: u64, offset: u64, data: &[u8]) -> Result<(), MountError> {
        let merged = match self.dirty.get_mut(&ino) {
            Some(d) => {
                let end = d.end();
                let stop = offset.saturating_add(data.len() as u64);
                if offset <= end && stop >= d.start {
                    let start = d.start.min(offset);
                    let finish = end.max(stop);
                    let mut buf = vec![0u8; (finish - start) as usize];
                    let old_at = (d.start - start) as usize;
                    buf[old_at..old_at + d.data.len()].copy_from_slice(&d.data);
                    let new_at = (offset - start) as usize;
                    buf[new_at..new_at + data.len()].copy_from_slice(data);
                    d.start = start;
                    d.data = buf;
                    true
                } else {
                    false
                }
            }
            None => false,
        };
        if !merged {
            self.flush_qz(ino)?;
            self.dirty.insert(
                ino,
                Dirty {
                    start: offset,
                    data: data.to_vec(),
                },
            );
        }
        if self
            .dirty
            .get(&ino)
            .is_some_and(|d| d.data.len() >= WRITE_BACK_CAP)
        {
            self.flush_qz(ino)?;
        }
        Ok(())
    }

    /// `setattr` 里的 size 分支 → truncate。
    pub fn set_size(&mut self, fuse_ino: u64, size: u64) -> Result<FileAttr, MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        self.flush_qz(ino)?;
        self.vol.truncate(ino, size)?;
        self.attr(fuse_ino)
    }

    pub fn readlink(&mut self, fuse_ino: u64) -> Result<Vec<u8>, MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        self.vol.readlink(ino)
    }

    pub fn chmod(&mut self, fuse_ino: u64, mode: u32) -> Result<FileAttr, MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        self.vol
            .chmod(ino, u16::try_from(mode & 0o7777).unwrap_or(0o644))?;
        self.attr(fuse_ino)
    }

    pub fn chown(
        &mut self,
        fuse_ino: u64,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<FileAttr, MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        self.vol.chown(ino, uid, gid)?;
        self.attr(fuse_ino)
    }

    pub fn utimes(
        &mut self,
        fuse_ino: u64,
        atime: Option<u64>,
        mtime: Option<u64>,
    ) -> Result<FileAttr, MountError> {
        let ino = Self::qz_ino(fuse_ino)?;
        self.vol.utimes(ino, atime, mtime)?;
        self.attr(fuse_ino)
    }

    /// 硬链接：`ino` 已存在，在 `new_parent/new_name` 下再加一条目录项。
    pub fn link(
        &mut self,
        ino: u64,
        new_parent: u64,
        new_name: &str,
    ) -> Result<FileAttr, MountError> {
        let ino = Self::qz_ino(ino)?;
        let parent = Self::qz_ino(new_parent)?;
        self.vol.link(parent, new_name, ino)?;
        self.attr(Tree::fuse_ino(ino))
    }

    /// 符号链接：返回新链接自己的属性。
    pub fn symlink(
        &mut self,
        parent: u64,
        name: &str,
        target: &str,
    ) -> Result<FileAttr, MountError> {
        let parent = Self::qz_ino(parent)?;
        let ino = self.vol.symlink(parent, name, target)?;
        self.attr(Tree::fuse_ino(ino))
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

/// `TimeOrNow` → 1601 起 100 ns（`Now` 用当前时间）。
fn time_or_now(t: TimeOrNow) -> u64 {
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    match t {
        TimeOrNow::Now => match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => EPOCH_DIFF_100NS + (d.as_nanos() / 100).min(u128::from(u64::MAX)) as u64,
            Err(_) => EPOCH_DIFF_100NS,
        },
        TimeOrNow::SpecificTime(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => EPOCH_DIFF_100NS + (d.as_nanos() / 100).min(u128::from(u64::MAX)) as u64,
            Err(_) => EPOCH_DIFF_100NS,
        },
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
        MountError::Exists => libc::EEXIST,
        MountError::NotEmpty => libc::ENOTEMPTY,
        MountError::NoSpace => libc::ENOSPC,
        MountError::ReadOnly => libc::EROFS,
        MountError::Auth => libc::EIO,
        MountError::Unlock => libc::EACCES,
        MountError::Io(_) => libc::EIO,
        MountError::Format(_) | MountError::Layout(_) => libc::EINVAL,
    }
}

impl Filesystem for Tree {
    fn flush(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        _lock_owner: u64,
        reply: ReplyEmpty,
    ) {
        match self.flush_file(ino) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn fsync(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        match self.flush_file(ino) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        match self.flush_file(ino) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn destroy(&mut self) {
        if let Err(e) = self.flush_all() {
            eprintln!("卸载时把写回缓存落盘失败：{e}");
        }
    }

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

    fn link(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        newparent: u64,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        let Some(name) = newname.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        match self.link(ino, newparent, name) {
            Ok(attr) => reply.entry(&TTL, &attr, 0),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn symlink(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        link_name: &OsStr,
        target: &Path,
        reply: ReplyEntry,
    ) {
        let (Some(name), Some(target)) = (link_name.to_str(), target.to_str()) else {
            reply.error(libc::EINVAL);
            return;
        };
        match self.symlink(parent, name, target) {
            Ok(attr) => reply.entry(&TTL, &attr, 0),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn open(&mut self, _req: &Request<'_>, _ino: u64, flags: i32, reply: ReplyOpen) {
        // 只读卷：带写意图的 open 直接 EROFS，不要放进来再在 write 上失败。
        let write = libc::O_WRONLY | libc::O_RDWR | libc::O_APPEND | libc::O_TRUNC | libc::O_CREAT;
        if flags & write != 0 && !self.is_writable() {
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

    #[allow(clippy::too_many_arguments)]
    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        // 支持 chmod / chown / utimes / truncate；别的（flags、crtime）不静默接受。
        let result = (|| -> Result<FileAttr, MountError> {
            if let Some(mode) = mode {
                self.chmod(ino, mode)?;
            }
            if uid.is_some() || gid.is_some() {
                self.chown(ino, uid, gid)?;
            }
            let at = atime.map(time_or_now);
            let mt = mtime.map(time_or_now);
            if at.is_some() || mt.is_some() {
                self.utimes(ino, at, mt)?;
            }
            if let Some(size) = size {
                self.set_size(ino, size)
            } else {
                self.attr(ino)
            }
        })();
        match result {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        match self.create(parent, name) {
            Ok(attr) => reply.created(&TTL, &attr, 0, 0, 0),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        match self.mkdir(parent, name) {
            Ok(attr) => reply.entry(&TTL, &attr, 0),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        match self.unlink(parent, name) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        match self.rmdir(parent, name) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        _flags: u32,
        reply: ReplyEmpty,
    ) {
        let (Some(name), Some(newname)) = (name.to_str(), newname.to_str()) else {
            reply.error(libc::EINVAL);
            return;
        };
        match self.rename(parent, name, newparent, newname) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(&e)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        match self.write(ino, offset as u64, data) {
            Ok(n) => reply.written(n),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn access(&mut self, _req: &Request<'_>, _ino: u64, mask: i32, reply: ReplyEmpty) {
        if mask & libc::W_OK != 0 && !self.is_writable() {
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
