//! `FileSystemContext` 的 WinFsp 实现：路径 → inode，句柄 → inode，目录项 → `DirInfo`。
//!
//! 写路径和 fuse 侧对齐：小写先攒在内存（按 inode 合并成一段连续脏区间），
//! 攒满 1 MiB 或遇到 `flush`/`read`/截断/删除/改名/卸载才真正落一次事务。
//! 没有这一层，WinFsp 每个 4 KiB 写都会变成"journal + 两次 fsync"，复制大文件慢到不可用。

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use qzsfs_core::{Inode, MountError, Volume};
use qzsfs_format::BLOCK_SIZE;
use winfsp::filesystem::{
    DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo, VolumeInfo,
    WideNameInfo,
};
use winfsp::host::{CoarseGuard, FileSystemHost, VolumeParams};
use winfsp::{FspError, Result, U16CStr};
use winfsp_sys::{FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES};

// ── NTSTATUS（只列真正会用到的，避免把 windows crate 拖进来）────────────────
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
const STATUS_DISK_FULL: u32 = 0xC000_007F;
const STATUS_MEDIA_WRITE_PROTECTED: u32 = 0xC000_00A2;
const STATUS_DIRECTORY_NOT_EMPTY: u32 = 0xC000_0101;
const STATUS_FILE_CORRUPT_ERROR: u32 = 0xC000_0102;
const STATUS_NOT_A_DIRECTORY: u32 = 0xC000_0103;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;

/// `create_options` 里的两个关键位。
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
/// `cleanup` 的 `flags` 里"删除"那一位（WinFsp `FSP_CLEANUP_DELETE`）。
const FSP_CLEANUP_DELETE: u32 = 0x0000_0001;

/// `FileInfo.file_attributes`。
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

/// 一个 inode 最多攒 1 MiB 脏数据（正好是写路径一次事务能装的量）。
const WRITE_BACK_CAP: usize = 1 << 20;
/// 预读窗口 128 KiB，后面连续的读直接切；最多缓存 32 个文件，超了整表清空。
const READ_AHEAD: usize = 32 * BLOCK_SIZE as usize;
const READ_AHEAD_FILES: usize = 32;

/// 打开句柄：只要 inode 号和"是不是目录"。16 B，正好塞进 WinFsp 的 FileContext2。
#[derive(Clone, Copy, Debug)]
pub struct Handle {
    ino: u64,
    is_dir: bool,
}

/// 还没落盘的一段连续脏数据。
struct Dirty {
    start: u64,
    data: Vec<u8>,
}

impl Dirty {
    fn end(&self) -> u64 {
        self.start + self.data.len() as u64
    }
}

/// 写回缓存 + 预读窗口。
#[derive(Default)]
struct Cache {
    dirty: BTreeMap<u64, Dirty>,
    ahead: BTreeMap<u64, (u64, Vec<u8>)>,
}

/// 挂载点背后的文件系统实例。语义全部转给 `Volume`。
pub struct QzWinFs {
    vol: Mutex<Volume>,
    cache: Mutex<Cache>,
}

impl std::fmt::Debug for QzWinFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QzWinFs")
    }
}

impl QzWinFs {
    fn lock(&self) -> MutexGuard<'_, Volume> {
        match self.vol.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    fn cache(&self) -> MutexGuard<'_, Cache> {
        match self.cache.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// 把一个 inode 攒着的脏数据落盘（调用方已持有 `vol` 的锁）。
    fn flush_with(&self, vol: &mut Volume, ino: u64) -> std::result::Result<(), MountError> {
        self.cache().ahead.remove(&ino);
        let pending = self.cache().dirty.remove(&ino);
        if let Some(d) = pending {
            debug::CACHE_FLUSHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            vol.write_file_at(ino, d.start, &d.data)?;
        }
        Ok(())
    }

    /// 全部落盘：删除、改名、卸载前兜底。
    fn flush_all_with(&self, vol: &mut Volume) -> std::result::Result<(), MountError> {
        let inos: Vec<u64> = self.cache().dirty.keys().copied().collect();
        for ino in inos {
            self.flush_with(vol, ino)?;
        }
        Ok(())
    }

    /// 脏区间末端（`stat` 要按它报 size，否则内核按旧长度截断）。
    fn dirty_end(&self, ino: u64) -> Option<u64> {
        self.cache().dirty.get(&ino).map(Dirty::end)
    }

    /// 把一次写合进脏区间：重叠或首尾相接就合并，离得远就先落盘再换一段。
    fn buffer_write(
        &self,
        vol: &mut Volume,
        ino: u64,
        offset: u64,
        data: &[u8],
    ) -> std::result::Result<(), MountError> {
        let mut pending: Vec<Dirty> = Vec::new();
        {
            let mut c = self.cache();
            let merged = match c.dirty.get_mut(&ino) {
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
            if !merged
                && let Some(old) = c.dirty.insert(
                    ino,
                    Dirty {
                        start: offset,
                        data: data.to_vec(),
                    },
                )
            {
                pending.push(old);
            }
            if c.dirty
                .get(&ino)
                .is_some_and(|d| d.data.len() >= WRITE_BACK_CAP)
                && let Some(d) = c.dirty.remove(&ino)
            {
                pending.push(d);
            }
        }
        for d in pending {
            vol.write_file_at(ino, d.start, &d.data)?;
        }
        Ok(())
    }
}

impl Drop for QzWinFs {
    fn drop(&mut self) {
        // 卸载兜底：尽力把脏数据写回去，错误没法报给谁，只能忽略。
        let mut vol = self.lock();
        let _ = self.flush_all_with(&mut vol);
        if std::env::var_os("QZSFS_WINFSP_DEBUG").is_some() {
            eprintln!(
                "winfsp: write_calls={} write_bytes={} flush_calls={} cache_flushes={}",
                debug::WRITE_CALLS.load(std::sync::atomic::Ordering::Relaxed),
                debug::WRITE_BYTES.load(std::sync::atomic::Ordering::Relaxed),
                debug::FLUSH_CALLS.load(std::sync::atomic::Ordering::Relaxed),
                debug::CACHE_FLUSHES.load(std::sync::atomic::Ordering::Relaxed),
            );
        }
    }
}

mod debug {
    use std::sync::atomic::AtomicU64;
    pub(super) static WRITE_CALLS: AtomicU64 = AtomicU64::new(0);
    pub(super) static WRITE_BYTES: AtomicU64 = AtomicU64::new(0);
    pub(super) static FLUSH_CALLS: AtomicU64 = AtomicU64::new(0);
    pub(super) static CACHE_FLUSHES: AtomicU64 = AtomicU64::new(0);
}

fn err(code: u32) -> FspError {
    FspError::NTSTATUS(code as i32)
}

fn map_err(e: MountError) -> FspError {
    match e {
        MountError::NotFound => err(STATUS_OBJECT_NAME_NOT_FOUND),
        MountError::Exists => err(STATUS_OBJECT_NAME_COLLISION),
        MountError::NoSpace => err(STATUS_DISK_FULL),
        MountError::ReadOnly => err(STATUS_MEDIA_WRITE_PROTECTED),
        MountError::NotEmpty => err(STATUS_DIRECTORY_NOT_EMPTY),
        MountError::Auth => err(STATUS_ACCESS_DENIED),
        MountError::Unlock => err(STATUS_ACCESS_DENIED),
        MountError::Format(_) | MountError::Layout(_) => err(STATUS_FILE_CORRUPT_ERROR),
        MountError::Io(_) => err(STATUS_FILE_CORRUPT_ERROR),
    }
}

/// WinFsp 给的是 `\dir\file`，core 认 `/dir/file`；根是 `\` 与 `/` 都算。
fn to_path(name: &U16CStr) -> String {
    let raw = name.to_string_lossy();
    let mut out = String::with_capacity(raw.len() + 1);
    for ch in raw.chars() {
        out.push(if ch == '\\' { '/' } else { ch });
    }
    if out.is_empty() {
        out.push('/');
    }
    if !out.starts_with('/') {
        out.insert(0, '/');
    }
    out
}

/// `/a/b` → (`/a`, `b`)；根没有父，交给调用方判。
fn split_path(path: &str) -> Option<(String, String)> {
    let trimmed = path.trim_end_matches('/');
    let at = trimmed.rfind('/')?;
    let parent = if at == 0 {
        "/".to_string()
    } else {
        trimmed[..at].to_string()
    };
    let leaf = trimmed[at + 1..].to_string();
    if leaf.is_empty() {
        None
    } else {
        Some((parent, leaf))
    }
}

// 时间不换算：core 的 inode 里 `atime/mtime/ctime/crtime` 本来就是
// **100 ns since 1601**（与 Windows `FILETIME` 同一把尺），直接搬进 `FileInfo`
// 就是对的。这里曾经按"Unix 秒"再换算一次，结果是秒数被当成 FILETIME 再乘 1e7，
// 饱和成 u64::MAX——`Test-Path`、资源管理器、VS Code 都会报
// "Not a valid Win32 FileTime"。FUSE 侧的 `filetime()` 走的是反方向，没这个问题。

fn attributes(node: &Inode) -> u32 {
    if node.is_dir() {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    }
}

fn fill_file_info(info: &mut FileInfo, node: &Inode, ino: u64) {
    info.file_attributes = attributes(node);
    info.reparse_tag = 0;
    info.file_size = node.size;
    info.allocation_size = node.blocks.saturating_mul(BLOCK_SIZE).div_ceil(4096) * 4096;
    info.creation_time = node.crtime;
    info.last_access_time = node.atime;
    info.last_write_time = node.mtime;
    info.change_time = node.ctime;
    info.index_number = ino + 1;
    info.hard_links = u32::from(node.nlink);
    info.ea_size = 0;
}

/// 最小自相对安全描述符：DACL 只有一条"Everyone 全权"。
///
/// WinFsp 要一个可用的 SD 才会放行访问；QZSFS 的权限位在卷里，
/// Windows 侧不做 ACL 映射（`persistent_acls=false`），所以统一给全权。
///
/// 不手搓字节：SID/DACL 的自相对偏移错一位就是 `ERROR_INVALID_SECURITY_DESCR`
/// （第一次真挂载时踩到的正是这条），交给 Windows 按 SDDL 生成。
/// owner/group 也显式给：自相对 SD 里 owner 为空时 CreateFile 同样报 1338。
#[allow(unsafe_code)]
fn security_descriptor() -> Vec<u8> {
    use std::sync::OnceLock;
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::PSECURITY_DESCRIPTOR;
    use windows::core::w;

    static SD: OnceLock<Vec<u8>> = OnceLock::new();
    SD.get_or_init(|| {
        let mut raw = PSECURITY_DESCRIPTOR::default();
        let mut len = 0u32;
        // SAFETY: 纯 Win32 调用，成功后 raw 指向块内自相对 SD，长度为 len。
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w!("O:BAG:BAD:(A;;FA;;;WD)"),
                SDDL_REVISION_1,
                &mut raw,
                Some(&mut len),
            )
        };
        if ok.is_err() || raw.0.is_null() || len == 0 {
            return Vec::new();
        }
        // SAFETY: 上面保证 raw 非空且 len 字节可读。
        let bytes =
            unsafe { std::slice::from_raw_parts(raw.0.cast::<u8>(), len as usize) }.to_vec();
        // SAFETY: LocalAlloc 配的，用 LocalFree 还。
        unsafe {
            LocalFree(Some(windows::Win32::Foundation::HLOCAL(raw.0)));
        }
        bytes
    })
    .clone()
}

impl FileSystemContext for QzWinFs {
    type FileContext = Handle;

    // 这条是 WinFsp 的 C 接口：它给一块可写的 `c_void` 缓冲，长度由它自己保证。
    #[allow(unsafe_code)]
    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        security_descriptor_buf: Option<&mut [std::ffi::c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> Result<FileSecurity> {
        let path = to_path(file_name);
        let mut vol = self.lock();
        let ino = vol.resolve(&path).map_err(map_err)?;
        let node = vol.read_inode(ino).map_err(map_err)?;
        let sd = security_descriptor();
        if let Some(buf) = security_descriptor_buf {
            let n = buf.len().min(sd.len());
            // SAFETY: 调用方给的缓冲区长度就是 buf.len()，只写 min 那么多。
            let dst = unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), n) };
            dst.copy_from_slice(&sd[..n]);
        }
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: sd.len() as u64,
            attributes: attributes(&node),
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: FILE_ACCESS_RIGHTS,
        file_info: &mut OpenFileInfo,
    ) -> Result<Self::FileContext> {
        let path = to_path(file_name);
        let mut vol = self.lock();
        let ino = vol.resolve(&path).map_err(map_err)?;
        let node = vol.read_inode(ino).map_err(map_err)?;
        if create_options & FILE_DIRECTORY_FILE != 0 && !node.is_dir() {
            return Err(err(STATUS_NOT_A_DIRECTORY));
        }
        fill_file_info(file_info.as_mut(), &node, ino);
        Ok(Handle {
            ino,
            is_dir: node.is_dir(),
        })
    }

    fn close(&self, context: Self::FileContext) {
        let mut vol = self.lock();
        let _ = self.flush_with(&mut vol, context.ino);
    }

    #[allow(clippy::too_many_arguments)]
    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: FILE_ACCESS_RIGHTS,
        _file_attributes: FILE_FLAGS_AND_ATTRIBUTES,
        _security_descriptor: Option<&[std::ffi::c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> Result<Self::FileContext> {
        let path = to_path(file_name);
        let Some((parent_path, leaf)) = split_path(&path) else {
            return Err(err(STATUS_INVALID_PARAMETER));
        };
        let mut vol = self.lock();
        let parent = vol.resolve(&parent_path).map_err(map_err)?;
        let ino = if create_options & FILE_DIRECTORY_FILE != 0 {
            vol.mkdir(parent, &leaf).map_err(map_err)?
        } else {
            vol.put_file(parent, &leaf, &[]).map_err(map_err)?
        };
        let node = vol.read_inode(ino).map_err(map_err)?;
        fill_file_info(file_info.as_mut(), &node, ino);
        Ok(Handle {
            ino,
            is_dir: node.is_dir(),
        })
    }

    fn cleanup(&self, context: &Self::FileContext, file_name: Option<&U16CStr>, flags: u32) {
        let mut vol = self.lock();
        // 关句柄先把这个 inode 的脏数据落掉。
        let _ = self.flush_with(&mut vol, context.ino);
        if flags & FSP_CLEANUP_DELETE == 0 {
            return;
        }
        let Some(name) = file_name else { return };
        let path = to_path(name);
        let Some((parent_path, leaf)) = split_path(&path) else {
            return;
        };
        // 删除/改名要让所有目录项看到最新状态。
        let _ = self.flush_all_with(&mut vol);
        let Ok(parent) = vol.resolve(&parent_path) else {
            return;
        };
        let result = if context.is_dir {
            vol.rmdir(parent, &leaf)
        } else {
            vol.unlink(parent, &leaf)
        };
        // 已经删掉（比如同名两次 cleanup）不算错
        let _ = result;
    }

    fn flush(&self, context: Option<&Self::FileContext>, file_info: &mut FileInfo) -> Result<()> {
        debug::FLUSH_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut vol = self.lock();
        let Some(handle) = context else {
            // 整卷 flush：把缓存里所有 inode 都落盘。
            self.flush_all_with(&mut vol).map_err(map_err)?;
            return Ok(());
        };
        self.flush_with(&mut vol, handle.ino).map_err(map_err)?;
        let node = vol.read_inode(handle.ino).map_err(map_err)?;
        fill_file_info(file_info, &node, handle.ino);
        Ok(())
    }

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> Result<()> {
        let mut vol = self.lock();
        let node = vol.read_inode(context.ino).map_err(map_err)?;
        fill_file_info(file_info, &node, context.ino);
        if let Some(end) = self.dirty_end(context.ino)
            && end > file_info.file_size
        {
            file_info.file_size = end;
            file_info.allocation_size = end.div_ceil(4096) * 4096;
        }
        Ok(())
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker<'_>,
        buffer: &mut [u8],
    ) -> Result<u32> {
        let mut vol = self.lock();
        let entries = vol.read_dir(context.ino).map_err(map_err)?;
        let mut cursor = 0u32;
        let mut skipping = marker.inner_as_cstr().is_some();
        let marker_name = marker.inner_as_cstr().map(|m| m.to_string_lossy());
        for entry in entries {
            let name = String::from_utf8_lossy(&entry.name).into_owned();
            if skipping {
                if Some(&name) == marker_name.as_ref() {
                    skipping = false;
                }
                continue;
            }
            let node = vol.read_inode(entry.inode).map_err(map_err)?;
            let mut info = DirInfo::<255>::new();
            fill_file_info(info.file_info_mut(), &node, entry.inode);
            info.set_name(OsString::from(&name))?;
            if !info.append_to_buffer(buffer, &mut cursor) {
                break;
            }
        }
        DirInfo::<255>::finalize_buffer(buffer, &mut cursor);
        Ok(cursor)
    }

    fn rename(
        &self,
        _context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> Result<()> {
        let old = to_path(file_name);
        let new = to_path(new_file_name);
        let Some((old_parent, old_leaf)) = split_path(&old) else {
            return Err(err(STATUS_INVALID_PARAMETER));
        };
        let Some((new_parent, new_leaf)) = split_path(&new) else {
            return Err(err(STATUS_INVALID_PARAMETER));
        };
        let mut vol = self.lock();
        self.flush_all_with(&mut vol).map_err(map_err)?;
        let a = vol.resolve(&old_parent).map_err(map_err)?;
        let b = vol.resolve(&new_parent).map_err(map_err)?;
        if replace_if_exists {
            match vol.resolve(&new) {
                Ok(target) => {
                    let node = vol.read_inode(target).map_err(map_err)?;
                    if node.is_dir() {
                        let _ = vol.rmdir(b, &new_leaf);
                    } else {
                        let _ = vol.unlink(b, &new_leaf);
                    }
                }
                Err(MountError::NotFound) => {}
                Err(e) => return Err(map_err(e)),
            }
        }
        vol.rename(a, &old_leaf, b, &new_leaf).map_err(map_err)
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        creation_time: u64,
        last_access_time: u64,
        last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> Result<()> {
        // core 只存 atime/mtime；创建时间（creation_time）没有对应字段，忽略。
        let _ = creation_time;
        let mut vol = self.lock();
        // 传进来的就是 FILETIME，与 core 同一单位，别再"换回 Unix 秒"。
        let atime = (last_access_time != 0).then_some(last_access_time);
        let mtime = (last_write_time != 0).then_some(last_write_time);
        vol.utimes(context.ino, atime, mtime).map_err(map_err)?;
        let node = vol.read_inode(context.ino).map_err(map_err)?;
        fill_file_info(file_info, &node, context.ino);
        Ok(())
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        _set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> Result<()> {
        let mut vol = self.lock();
        self.flush_with(&mut vol, context.ino).map_err(map_err)?;
        vol.truncate(context.ino, new_size).map_err(map_err)?;
        let node = vol.read_inode(context.ino).map_err(map_err)?;
        fill_file_info(file_info, &node, context.ino);
        Ok(())
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        _file_attributes: FILE_FLAGS_AND_ATTRIBUTES,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> Result<()> {
        let mut vol = self.lock();
        self.flush_with(&mut vol, context.ino).map_err(map_err)?;
        vol.truncate(context.ino, 0).map_err(map_err)?;
        let node = vol.read_inode(context.ino).map_err(map_err)?;
        fill_file_info(file_info, &node, context.ino);
        Ok(())
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> Result<u32> {
        let want = buffer.len();
        if want == 0 {
            return Ok(0);
        }
        let mut vol = self.lock();
        self.flush_with(&mut vol, context.ino).map_err(map_err)?;

        let hit = {
            let cache = self.cache();
            cache
                .ahead
                .get(&context.ino)
                .filter(|(start, buf)| {
                    offset >= *start && offset + want as u64 <= start + buf.len() as u64
                })
                .map(|(start, buf)| {
                    let at = (offset - start) as usize;
                    buf[at..at + want].to_vec()
                })
        };
        if let Some(data) = hit {
            buffer.copy_from_slice(&data);
            return Ok(want as u32);
        }
        // 一次多读一窗：顺序读时后 31 次都命中，不用每次都去解 extent、解密。
        let len = want.max(READ_AHEAD);
        let buf = vol
            .read_file_range(context.ino, offset, len)
            .map_err(map_err)?;
        let got = buf.len().min(want);
        buffer[..got].copy_from_slice(&buf[..got]);
        {
            let mut cache = self.cache();
            if cache.ahead.len() >= READ_AHEAD_FILES {
                cache.ahead.clear();
            }
            cache.ahead.insert(context.ino, (offset, buf));
        }
        Ok(got as u32)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        _constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> Result<u32> {
        debug::WRITE_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        debug::WRITE_BYTES.fetch_add(buffer.len() as u64, std::sync::atomic::Ordering::Relaxed);
        let mut vol = self.lock();
        let node = vol.read_inode(context.ino).map_err(map_err)?;
        let at = if write_to_eof { node.size } else { offset };
        self.buffer_write(&mut vol, context.ino, at, buffer)
            .map_err(map_err)?;
        let node = vol.read_inode(context.ino).map_err(map_err)?;
        fill_file_info(file_info, &node, context.ino);
        if let Some(end) = self.dirty_end(context.ino)
            && end > file_info.file_size
        {
            file_info.file_size = end;
            file_info.allocation_size = end.div_ceil(4096) * 4096;
        }
        Ok(buffer.len() as u32)
    }

    /// 删除意向登记。真正的删除在 `cleanup`（带 `FSP_CLEANUP_DELETE`）里做，
    /// 这样"打开中的文件被删"不会立刻断掉别人手里的句柄。
    ///
    /// 必须实现：trait 默认实现返回 `STATUS_INVALID_DEVICE_REQUEST`，
    /// Windows 会把它翻成"函数不正确"（错误 1），表现就是删不掉文件。
    fn set_delete(
        &self,
        _context: &Self::FileContext,
        _file_name: &U16CStr,
        _delete_file: bool,
    ) -> Result<()> {
        Ok(())
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> Result<()> {
        let vol = self.lock();
        let fs = vol.statfs();
        out_volume_info.total_size = fs.total_bytes();
        out_volume_info.free_size = fs.free_bytes();
        out_volume_info.set_volume_label("QZSFS");
        Ok(())
    }
}

fn volume_params() -> VolumeParams {
    let mut p = VolumeParams::new();
    p.filesystem_name("QZSFS");
    p.case_sensitive_search(true);
    p.case_preserved_names(true);
    p.unicode_on_disk(true);
    p.persistent_acls(false);
    p.max_component_length(255);
    p.sector_size(4096);
    p.sectors_per_allocation_unit(1);
    p.volume_serial_number(0x515A_5346);
    p
}

/// 挂载一个 QZSFS 卷。返回的 host 必须活到卸载为止。
pub fn mount(
    image: &Path,
    passphrase: &[u8],
    mount_point: &OsStr,
    read_only: bool,
) -> Result<FileSystemHost<QzWinFs, CoarseGuard>> {
    let vol = if read_only {
        Volume::open(image, passphrase).map_err(map_err)?
    } else {
        Volume::open_rw(image, passphrase).map_err(map_err)?
    };
    let mut params = volume_params();
    params.read_only_volume(read_only);
    let context = QzWinFs {
        vol: Mutex::new(vol),
        cache: Mutex::new(Cache::default()),
    };
    let mut host = FileSystemHost::<QzWinFs, CoarseGuard>::new(params, context)?;
    host.mount(mount_point)?;
    host.start()?;
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::expect_used)]
    fn cstr(s: &str) -> winfsp::U16CString {
        winfsp::U16CString::from_str(s).expect("测试用名字都是合法 UTF-16")
    }

    #[test]
    fn windows_separators_become_posix() {
        assert_eq!(to_path(&cstr("\\")), "/");
        assert_eq!(to_path(&cstr("\\a\\b")), "/a/b");
        assert_eq!(to_path(&cstr("/a/b")), "/a/b");
        assert_eq!(to_path(&cstr("a")), "/a");
    }

    #[test]
    fn split_handles_root_and_trailing_slash() {
        assert_eq!(split_path("/a/b"), Some(("/a".into(), "b".into())));
        assert_eq!(split_path("/a"), Some(("/".into(), "a".into())));
        // 目录路径带尾分隔符：父目录仍是 "/"
        assert_eq!(split_path("/a/b/"), Some(("/a".into(), "b".into())));
        assert_eq!(split_path("/a/"), Some(("/".into(), "a".into())));
        assert_eq!(split_path("/"), None);
    }

    /// core 的 inode 时间就是 FILETIME，`fill_file_info` 必须原样搬。
    ///
    /// 这条钉的是 W4 里撞出来的 bug：之前按"Unix 秒"又换算一次，
    /// 秒数被当 FILETIME 乘 1e7 后饱和成 `u64::MAX`，`Test-Path` / 资源管理器
    /// 直接报 "Not a valid Win32 FileTime"。
    #[test]
    fn file_times_pass_through_without_conversion() {
        let node = Inode {
            mode: 0o10_0644,
            nlink: 1,
            uid: 0,
            gid: 0,
            size: 0,
            blocks: 0,
            atime: 134_000_000_000_000_000,
            mtime: 134_000_000_100_000_000,
            ctime: 134_000_000_200_000_000,
            crtime: 134_000_000_300_000_000,
            flags: 0,
            generation: 0,
            inline_extents: Vec::new(),
            extent_root: 0,
            symlink_inline: [0; 60],
        };
        let mut info = FileInfo::default();
        fill_file_info(&mut info, &node, 0);
        assert_eq!(info.last_access_time, node.atime);
        assert_eq!(info.last_write_time, node.mtime);
        assert_eq!(info.change_time, node.ctime);
        assert_eq!(info.creation_time, node.crtime);
        // 9999-12-31 的 FILETIME 上限：超过它 .NET 会判成非法
        const MAX_FILETIME: u64 = 2_650_467_743_999_999_999;
        assert!(info.last_write_time <= MAX_FILETIME);
    }

    #[test]
    fn security_descriptor_is_self_relative_with_one_ace() {
        let sd = security_descriptor();
        assert!(!sd.is_empty(), "SDDL 生成失败");
        assert_eq!(sd[0], 1, "revision");
        let control = u16::from_le_bytes([sd[2], sd[3]]);
        assert_eq!(control & 0x8000, 0x8000, "SE_SELF_RELATIVE");
        assert_eq!(control & 0x0004, 0x0004, "SE_DACL_PRESENT");
        let dacl_off = u32::from_le_bytes([sd[16], sd[17], sd[18], sd[19]]) as usize;
        assert!(dacl_off >= 20 && dacl_off + 8 <= sd.len(), "DACL 偏移越界");
        assert_eq!(sd[dacl_off], 2, "ACL revision");
        assert_eq!(
            u16::from_le_bytes([sd[dacl_off + 4], sd[dacl_off + 5]]),
            1,
            "只放一条 ACE"
        );
    }
}
