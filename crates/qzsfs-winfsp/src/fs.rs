//! `FileSystemContext` 的 WinFsp 实现：路径 → inode，句柄 → inode，目录项 → `DirInfo`。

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
const STATUS_SUCCESS: u32 = 0x0000_0000;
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

/// 打开句柄：只要 inode 号和"是不是目录"。16 B，正好塞进 WinFsp 的 FileContext2。
#[derive(Clone, Copy, Debug)]
pub struct Handle {
    ino: u64,
    is_dir: bool,
}

/// 挂载点背后的文件系统实例。语义全部转给 `Volume`。
#[derive(Debug)]
pub struct QzWinFs {
    vol: Mutex<Volume>,
}

impl QzWinFs {
    fn lock(&self) -> MutexGuard<'_, Volume> {
        match self.vol.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }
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

fn unix_to_filetime(secs: u64) -> u64 {
    secs.saturating_add(11_644_473_600)
        .saturating_mul(10_000_000)
}

fn filetime_to_unix(ft: u64) -> u64 {
    (ft / 10_000_000).saturating_sub(11_644_473_600)
}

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
    info.creation_time = unix_to_filetime(node.crtime);
    info.last_access_time = unix_to_filetime(node.atime);
    info.last_write_time = unix_to_filetime(node.mtime);
    info.change_time = unix_to_filetime(node.ctime);
    info.index_number = ino + 1;
    info.hard_links = u32::from(node.nlink);
    info.ea_size = 0;
}

/// 最小自相对安全描述符：DACL 只有一条"Everyone 全权"。
///
/// WinFsp 要一个可用的 SD 才会放行访问；QZSFS 的权限位在卷里，
/// Windows 侧不做 ACL 映射（`persistent_acls=false`），所以统一给全权。
fn security_descriptor() -> Vec<u8> {
    // SECURITY_DESCRIPTOR: rev=1, sbz1=0, control=SE_SELF_RELATIVE|SE_DACL_PRESENT,
    // owner/group/sacl 偏移 0，dacl 偏移 = 20。
    let mut sd = vec![0u8; 20];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
    sd[16..20].copy_from_slice(&20u32.to_le_bytes());
    // ACL: rev=2, size=8+20, ace_count=1
    let mut acl = vec![0u8; 8];
    acl[0] = 2;
    acl[2..4].copy_from_slice(&28u16.to_le_bytes());
    acl[4..6].copy_from_slice(&1u16.to_le_bytes());
    // ACCESS_ALLOWED_ACE: type=0, size=20, mask=FILE_ALL_ACCESS(0x1F01FF), SID=S-1-1-0
    let mut ace = vec![0u8; 20];
    ace[0] = 0;
    ace[2..4].copy_from_slice(&20u16.to_le_bytes());
    ace[4..8].copy_from_slice(&0x001F_01FFu32.to_le_bytes());
    ace[8] = 1; // SID revision
    ace[9] = 1; // sub-authority count
    ace[12..17].copy_from_slice(&[0, 0, 0, 0, 1]);
    acl.extend_from_slice(&ace);
    sd.extend_from_slice(&acl);
    sd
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

    fn close(&self, _context: Self::FileContext) {}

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
        if flags & FSP_CLEANUP_DELETE == 0 {
            return;
        }
        let Some(name) = file_name else { return };
        let path = to_path(name);
        let Some((parent_path, leaf)) = split_path(&path) else {
            return;
        };
        let mut vol = self.lock();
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
        let Some(handle) = context else {
            // 整卷 flush：每个事务本来就同步落盘，这里没事可做
            return Ok(());
        };
        let mut vol = self.lock();
        let node = vol.read_inode(handle.ino).map_err(map_err)?;
        fill_file_info(file_info, &node, handle.ino);
        Ok(())
    }

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> Result<()> {
        let mut vol = self.lock();
        let node = vol.read_inode(context.ino).map_err(map_err)?;
        fill_file_info(file_info, &node, context.ino);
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
        let atime = (last_access_time != 0).then(|| filetime_to_unix(last_access_time));
        let mtime = (last_write_time != 0).then(|| filetime_to_unix(last_write_time));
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
        vol.truncate(context.ino, 0).map_err(map_err)?;
        let node = vol.read_inode(context.ino).map_err(map_err)?;
        fill_file_info(file_info, &node, context.ino);
        Ok(())
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> Result<u32> {
        let mut vol = self.lock();
        let data = vol
            .read_file_range(context.ino, offset, buffer.len())
            .map_err(map_err)?;
        buffer[..data.len()].copy_from_slice(&data);
        Ok(data.len() as u32)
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
        let mut vol = self.lock();
        let node = vol.read_inode(context.ino).map_err(map_err)?;
        let at = if write_to_eof { node.size } else { offset };
        vol.write_file_at(context.ino, at, buffer)
            .map_err(map_err)?;
        let node = vol.read_inode(context.ino).map_err(map_err)?;
        fill_file_info(file_info, &node, context.ino);
        Ok(buffer.len() as u32)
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
    // 只在编译期占个位：`STATUS_SUCCESS` 在 WinFsp 的 Result 里不出现
    let _ = STATUS_SUCCESS;
    let mut params = volume_params();
    params.read_only_volume(read_only);
    let context = QzWinFs {
        vol: Mutex::new(vol),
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

    #[test]
    fn filetime_roundtrip() {
        let t = 1_700_000_000u64;
        assert_eq!(filetime_to_unix(unix_to_filetime(t)), t);
        // 1970-01-01 的 FILETIME 基准
        assert_eq!(unix_to_filetime(0) / 10_000_000, 11_644_473_600);
    }

    #[test]
    fn security_descriptor_is_self_relative_with_one_ace() {
        let sd = security_descriptor();
        assert_eq!(sd.len(), 48);
        assert_eq!(sd[0], 1, "revision");
        let control = u16::from_le_bytes([sd[2], sd[3]]);
        assert_eq!(control & 0x8000, 0x8000, "SE_SELF_RELATIVE");
        let dacl_off = u32::from_le_bytes([sd[16], sd[17], sd[18], sd[19]]) as usize;
        assert_eq!(dacl_off, 20);
        assert_eq!(sd[dacl_off], 2, "ACL revision");
        assert_eq!(
            u16::from_le_bytes([sd[dacl_off + 2], sd[dacl_off + 3]]),
            28,
            "ACL 只装一条 ACE"
        );
    }
}
