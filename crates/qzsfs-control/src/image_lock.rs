// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 按镜像的互斥锁：同一个卷同一时刻只允许一个持有卷的会话。
//!
//! 持有者是挂载后端（`qzsfs-fuse` / `qzsfs-winfsp`）与 Agent broker。
//! 锁文件放在会话目录，文件名是规范路径的 FNV-1a 64 位散列（`image-<16 hex>.lock`），
//! 不随进程改名、不依赖镜像内容：同一镜像经不同相对路径打开时落到同一把锁。
//!
//! 互斥靠操作系统的文件锁（Unix `flock`，Windows `LockFileEx`，由
//! `std::fs::File::try_lock` 提供），drops 句柄即释放。锁文件本身不删除：
//! 删掉再建会让两个进程各锁一个 inode，锁就失效了。

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

use crate::session::{ensure_dir, session_dir};

/// 持有一把镜像锁期间，别的进程拿不到同一镜像的锁；drop 即释放。
#[derive(Debug)]
pub struct ImageLock {
    _file: File,
    path: PathBuf,
}

impl ImageLock {
    /// 在默认会话目录下取锁。已被别的会话持有时返回 `io::ErrorKind::WouldBlock`。
    pub fn acquire(image: &Path) -> io::Result<Self> {
        Self::acquire_in(&session_dir(), image)
    }

    /// 在指定会话目录下取锁（测试用）。
    pub fn acquire_in(dir: &Path, image: &Path) -> io::Result<Self> {
        ensure_dir(dir)?;
        let path = lock_path(dir, image);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file, path }),
            Err(TryLockError::WouldBlock) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "{} is already held by another mount or agent session; stop that session first",
                    image.display()
                ),
            )),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }

    /// 这把锁对应的文件路径。
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn lock_path(dir: &Path, image: &Path) -> PathBuf {
    let id = fnv1a64(&normalized_key(image));
    dir.join(format!("image-{id:016x}.lock"))
}

/// 规范路径转成散列输入的字节：Windows 上大小写不敏感，统一转小写。
fn normalized_key(image: &Path) -> Vec<u8> {
    let canonical = fs::canonicalize(image).unwrap_or_else(|_| {
        if image.is_absolute() {
            image.to_path_buf()
        } else {
            std::env::current_dir().map_or_else(|_| image.to_path_buf(), |d| d.join(image))
        }
    });
    let mut text = canonical.to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        text = text.to_lowercase();
    }
    let mut key = b"qzsfs-image-lock-v1\0".to_vec();
    key.extend_from_slice(text.as_bytes());
    key
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}
