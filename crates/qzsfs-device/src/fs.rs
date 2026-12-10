// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 宿主文件能力：把"这个镜像到底占了多少磁盘"变成可查询、可断言的东西。
//!
//! 背景（`docs/QZSFS-DESIGN.md` §6）：镜像是一个逻辑长度 = 标称容量的稀疏文件，
//! 物理占用应随写入增长。Linux 的 `ftruncate` 天然留洞；NTFS 必须先给文件置上
//! `FILE_ATTRIBUTE_SPARSE_FILE`，否则 `SetEndOfFile` 会为**整个**逻辑长度分配簇——
//! 一个 8 GiB 空卷会立刻吃掉 8.20 GiB，而它其实只写了 8 个块。
//!
//! 两个入口都返回三态，纪律与 [`crate::Harden`] 相同：**没做到的事不许报成做到**。
//! `Unsupported` 是"这个文件系统没有这个能力"（SMB / exFAT / FAT32 常见），
//! 不是失败，但调用方必须把它显示出来，不能静默降级。

use std::fs::File;

/// 稀疏标记的结果。
///
/// 三态是为了让 `create` 与 `doctor` 能说实话：把 `Unsupported` 折算成 `Applied`，
/// 用户就会在毫不知情的情况下被吃掉整个标称容量。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sparse {
    /// 已具备稀疏语义：Windows 置位成功，或 Linux 的 `ftruncate` 天然如此。
    Applied,
    /// 这个文件系统不支持稀疏（不是错误，但必须显示给用户）。
    Unsupported,
    /// 尝试了但失败，附带错误类别。
    Failed(std::io::ErrorKind),
}

impl Sparse {
    /// 给日志与 `doctor` 用的一句话。
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::Applied => "稀疏已生效",
            Self::Unsupported => "此位置不支持稀疏，将按标称容量占用磁盘",
            Self::Failed(_) => "稀疏置位失败，将按标称容量占用磁盘",
        }
    }

    /// 稳定标识：`doctor --porcelain` 与脚本按它断言，不要按中文断。
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Unsupported => "unsupported",
            Self::Failed(_) => "failed",
        }
    }

    /// 是否真的拿到了稀疏语义。调用方用它决定要不要提示用户"会占满"。
    #[must_use]
    pub fn is_sparse(self) -> bool {
        matches!(self, Self::Applied)
    }
}

/// 宿主文件的实际分配量。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alloc {
    /// 文件系统报出的已分配字节数。
    Known(u64),
    /// 拿不到（极少见：句柄失效或被平台拒绝）。
    Unsupported,
}

/// 给文件置上稀疏标记。
///
/// **必须在下一次 `set_len` 之前调用**：先 `set_len` 再置位，已经分配的簇不会归还，
/// 等于白做。对同一文件重复调用是幂等的。
pub fn mark_sparse(file: &File) -> Sparse {
    imp::mark_sparse(file)
}

/// 读宿主文件实际分配了多少字节（不是逻辑长度）。
///
/// Linux 取 `st_blocks × 512`；Windows 取 `FILE_STANDARD_INFO.AllocationSize`。
/// 稀疏文件上这个值远小于 `metadata().len()`，两者的差就是"没落盘的洞"。
pub fn allocated_bytes(file: &File) -> Alloc {
    imp::allocated_bytes(file)
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{Alloc, Sparse};
    use std::fs::File;
    use std::os::unix::fs::MetadataExt;

    pub(super) fn mark_sparse(_file: &File) -> Sparse {
        // `ftruncate` 在 ext4 / xfs / btrfs 上天然留洞：长度变了，但只分配写到过的块。
        // 不需要额外动作，也不该假装"打了一个标记"。
        Sparse::Applied
    }

    pub(super) fn allocated_bytes(file: &File) -> Alloc {
        match file.metadata() {
            // st_blocks 的单位固定是 512 B，与 st_blksize 无关。
            Ok(meta) => Alloc::Known(meta.blocks().saturating_mul(512)),
            Err(_) => Alloc::Unsupported,
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::{Alloc, Sparse};
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandleEx,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

    // 文件系统明确表示"我不支持这个"的两个 errno。其余一律算 Failed：
    // 拒绝访问、句柄无效之类是环境问题，不该被说成"平台没有这个能力"。
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SUPPORTED: i32 = 50;

    pub(super) fn mark_sparse(file: &File) -> Sparse {
        let mut returned: u32 = 0;
        // SAFETY: `file` 在本函数内始终存活，句柄有效；输入/输出缓冲都是空，
        // 唯一的可写指针指向本栈帧上的 `returned`，长度由系统自己填。
        #[allow(unsafe_code)]
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            return Sparse::Applied;
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(ERROR_INVALID_FUNCTION) | Some(ERROR_NOT_SUPPORTED) => Sparse::Unsupported,
            _ => Sparse::Failed(err.kind()),
        }
    }

    pub(super) fn allocated_bytes(file: &File) -> Alloc {
        let mut info = std::mem::MaybeUninit::<FILE_STANDARD_INFO>::zeroed();
        // SAFETY: 缓冲区大小由 `size_of` 给出且与结构体一致；
        // 句柄来自存活的 `file`；系统只会写这一个结构体。
        #[allow(unsafe_code)]
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileStandardInfo,
                info.as_mut_ptr().cast(),
                std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Alloc::Unsupported;
        }
        // SAFETY: 上一步返回非零，表示缓冲区已按 FILE_STANDARD_INFO 完整写入。
        #[allow(unsafe_code)]
        let info = unsafe { info.assume_init() };
        Alloc::Known(info.AllocationSize.max(0) as u64)
    }
}

#[cfg(test)]
// 与仓库其它测试文件同一条口径：断言失败就该炸，不在这里做错误恢复。
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::{Alloc, Sparse, allocated_bytes, mark_sparse};
    use std::io::Write;

    use qzsfs_testkit::Scratch;

    /// 64 MiB 足够让"未稀疏"和"已稀疏"差出三个数量级，又不用真的写什么。
    const PROBE: u64 = 64 << 20;

    /// 探针文件的落脚点是 `target/scratch`，不是 `%TEMP%`。
    ///
    /// 这个探针要 64 MiB；留在系统临时目录里，跑一次 `cargo test` 就在
    /// C 盘留下一份（docs/DISK-USAGE.md）。守卫随返回值一起交出去，
    /// 用例结束才删。
    fn probe_file(tag: &str) -> (Scratch, std::fs::File) {
        let keep = Scratch::file(tag, "probe.bin");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&keep)
            .expect("建探针文件");
        (keep, file)
    }

    #[test]
    fn set_len_after_mark_sparse_allocates_nothing() {
        let (keep, file) = probe_file("tail");
        if !qzsfs_testkit::keeps_holes(keep.dir_path()) {
            eprintln!(
                "跳过：{} 不保留空洞，稀疏在本机无从验证",
                keep.dir_path().display()
            );
            return;
        }
        let sparse = mark_sparse(&file);
        // 平台没有能力时这个用例不该假装通过：显式分叉，让 CI 上看得出是哪一档。
        match sparse {
            Sparse::Applied => {}
            other => panic!("本平台未拿到稀疏语义：{other:?}"),
        }
        file.set_len(PROBE).expect("拉长");
        let alloc = allocated_bytes(&file);
        if let Alloc::Known(bytes) = alloc {
            assert!(bytes < 1 << 20, "逻辑 {PROBE} B 的空文件不该分配 {bytes} B");
        }
        drop(file);
    }

    #[test]
    fn allocation_tracks_written_bytes_only() {
        let (keep, file) = probe_file("write");
        if !qzsfs_testkit::keeps_holes(keep.dir_path()) {
            eprintln!(
                "跳过：{} 不保留空洞，分配量在本机无从验证",
                keep.dir_path().display()
            );
            return;
        }
        assert_eq!(mark_sparse(&file), Sparse::Applied, "置位失败");
        file.set_len(PROBE).expect("拉长");

        let mut writer = &file;
        writer.write_all(&[0xa5u8; 4096]).expect("写一页");
        // 必须是 `sync_all`（FlushFileBuffers），不是 `flush`：
        // Windows 上 `File::flush` 是空操作（本就没有用户态缓冲），数据还在文件缓存里，
        // NTFS 也还没为本页分配簇 —— 此时 AllocationSize 仍是 0。
        // Linux 上 `st_blocks` 在 write 返回时就已计入，所以这个差别只在 Windows 现形。
        file.sync_all().expect("落盘");

        if let Alloc::Known(bytes) = allocated_bytes(&file) {
            assert!(bytes >= 4096, "写过一页，分配量不该是 {bytes} B");
            assert!(bytes < 1 << 20, "只写了一页，分配量不该到 {bytes} B");
        }
        drop(file);
    }

    #[test]
    fn describe_and_code_are_stable() {
        assert_eq!(Sparse::Applied.code(), "applied");
        assert_eq!(Sparse::Unsupported.code(), "unsupported");
        assert_eq!(Sparse::Failed(std::io::ErrorKind::Other).code(), "failed");
        assert!(Sparse::Applied.is_sparse());
        assert!(!Sparse::Unsupported.is_sparse());
    }
}
