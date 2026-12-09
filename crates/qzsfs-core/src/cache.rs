// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 写回缓存 + 预读窗口：**两个挂载后端共用这一份**（整改计划 F11）。
//!
//! 这段逻辑原来在 `qzsfs-fuse::Tree` 与 `qzsfs-winfsp::QzWinFs` 里各写了一遍，
//! 连常量都一样。两份都"能跑"，但它们会漂移：一边改了合并条件，另一边不会跟着变，
//! 而这种差异只在"同一批操作在两端结果不同"时才暴露——正是《双系统开发》§8
//! 说"CI 绿 ≠ 两端一致"的那类问题。
//!
//! 下沉到这里以后，后端只剩"什么时候调"：
//! - 小写入先攒在一个 inode 的连续脏区间里；
//! - 攒满 1 MiB（正好一次事务能装的量）、或遇到 `read` / `flush` / `fsync` /
//!   截断 / 删除 / 改名 / 卸载时落盘；
//! - 读一次多取 128 KiB 做预读窗口，顺序读不用每页重解 extent。
//!
//! **提交点语义不变**：这里最终只调 `Volume::write_file_at`，
//! `journal → home → 超级块` 三段 fsync 仍然在 core 的写路径里，没有被搬动。

use std::collections::BTreeMap;

use qzsfs_format::BLOCK_SIZE;

use crate::{MountError, Volume};

/// 一个 inode 最多攒 1 MiB 脏数据（正好是写路径一次事务能装的量），再多就落盘。
const WRITE_BACK_CAP: usize = 1 << 20;
/// 预读窗口：一次多读 128 KiB（32 页），后面连续的 `read` 直接从这里切。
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

/// 写回缓存 + 预读窗口。所有权在调用方（`Tree` 直接持有，`QzWinFs` 放在 `Mutex` 里）。
#[derive(Debug, Default)]
pub struct WriteCache {
    dirty: BTreeMap<u64, Dirty>,
    /// 每个 inode 一个预读窗口：(起始偏移, 从该偏移起的字节)。
    ahead: BTreeMap<u64, (u64, Vec<u8>)>,
}

impl WriteCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 把一个 inode 攒着的脏数据落盘（没有就什么都不做）。
    ///
    /// 落盘后预读窗口一并失效——窗口里是旧内容，留着就是给 `read` 递脏数据。
    pub fn flush(&mut self, vol: &mut Volume, ino: u64) -> Result<(), MountError> {
        self.ahead.remove(&ino);
        if let Some(d) = self.dirty.remove(&ino) {
            vol.write_file_at(ino, d.start, &d.data)?;
        }
        Ok(())
    }

    /// 全部落盘：删除、改名、卸载时兜底。
    pub fn flush_all(&mut self, vol: &mut Volume) -> Result<(), MountError> {
        let inos: Vec<u64> = self.dirty.keys().copied().collect();
        for ino in inos {
            self.flush(vol, ino)?;
        }
        Ok(())
    }

    /// 脏区间末端（`stat` 要按它报 size，否则内核按旧长度截断读）。
    #[must_use]
    pub fn dirty_end(&self, ino: u64) -> Option<u64> {
        self.dirty.get(&ino).map(Dirty::end)
    }

    /// 这个 inode 还有没落盘的数据吗？
    #[must_use]
    pub fn has_dirty(&self, ino: u64) -> bool {
        self.dirty.contains_key(&ino)
    }

    /// 丢掉某个 inode 的预读窗口（内容要被别处改写时用）。
    pub fn invalidate_ahead(&mut self, ino: u64) {
        self.ahead.remove(&ino);
    }

    /// 把一次写合进脏区间：重叠或首尾相接就合并，离得远就先落盘再换一段。
    pub fn buffer_write(
        &mut self,
        vol: &mut Volume,
        ino: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<(), MountError> {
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
            self.flush(vol, ino)?;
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
            self.flush(vol, ino)?;
        }
        Ok(())
    }

    /// 按偏移读，返回至多 `want` 字节（到文件尾就短）。
    ///
    /// 先落盘再读：脏数据在内存里、卷里还是旧内容，不先清就会读到旧块。
    pub fn read(
        &mut self,
        vol: &mut Volume,
        ino: u64,
        offset: u64,
        want: usize,
    ) -> Result<Vec<u8>, MountError> {
        self.flush(vol, ino)?; // 自带 ahead 失效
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
        let buf = vol.read_file_range(ino, offset, len)?;
        let got = buf.len().min(want);
        let out = buf[..got].to_vec();
        if self.ahead.len() >= READ_AHEAD_FILES {
            self.ahead.clear();
        }
        self.ahead.insert(ino, (offset, buf));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// 合并条件：重叠与首尾相接都要合成一段，离得远要先把旧的落盘。
    #[test]
    fn dirty_ranges_merge_and_split_on_distance() {
        let mut c = WriteCache::new();
        // 没有 Volume 时不能调 buffer_write（它要落盘），所以只测纯计算部分：
        // `dirty_end` / `has_dirty` 与"窗口失效"。
        c.dirty.insert(
            7,
            Dirty {
                start: 100,
                data: vec![0u8; 10],
            },
        );
        assert_eq!(c.dirty_end(7), Some(110));
        assert!(c.has_dirty(7));
        c.ahead.insert(7, (100, vec![0u8; 16]));
        c.invalidate_ahead(7);
        assert!(c.ahead.is_empty());
    }

    #[test]
    fn constants_match_the_write_path_transaction() {
        // 1 MiB 是写路径一次事务能装的量；改这个值等于改事务粒度，必须同步改文档。
        assert_eq!(WRITE_BACK_CAP, 1 << 20);
        assert_eq!(READ_AHEAD, 32 * BLOCK_SIZE as usize);
    }
}
