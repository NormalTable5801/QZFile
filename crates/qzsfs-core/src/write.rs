// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! M3 写路径：分配器 + 写事务（journal 先落盘 → home → 超级块）。
//!
//! 一次 `put_file` 的顺序是固定的，和 SPEC §8 / §10 一致：
//!
//! 1. 把要写的每一块都**封好**（数据块 `ct ‖ tag` 分离存、元数据块块内封装）；
//! 2. 写 journal：`desc → data* → commit`，`fsync`；
//! 3. 写 home：数据块密文 / nonce / tag，元数据块整块，`fsync`；
//! 4. 写超级块：新 `sb_seq`（写另一槽）、`free_blocks` / `free_inodes` / `write_ops`、
//!    `journal_head = journal_tail = commit_seq + 1`，`fsync`。
//!
//! 崩在 2 之后 3 之前，`recover` 会把 journal 里**已提交**的事务重放回 home；
//! 崩在 3 之后 4 之前，home 已经是新的，超级块还是旧的——重放同样的块是幂等的。
//!
//! `epoch` 不参与块 AAD（§6.5.1 方案 A），所以写路径不必在挂载时给全盘换密钥。

use std::io::{Read, Seek, SeekFrom, Write};

use qzsfs_crypto::META_PLAIN_LEN;
use qzsfs_crypto::{BlockAad, BlockClass, dir_key, seal_data, seal_meta, seal_name};
use qzsfs_format::BLOCK_SIZE;
use qzsfs_format::body::STATE_NEEDS_RECOVERY;
use qzsfs_format::header::off;

/// 块长的 usize 形态（数组长度与切片下标用）。
const BS: usize = BLOCK_SIZE as usize;
use qzsfs_journal::{FRAME_LEN, Frame, PAYLOAD_LEN, committed_writes, frame_offset};

use crate::dir::dir_aad;
use crate::inode::{Extent, Inode};
use crate::volume::{MountError, Volume};

/// 普通文件。
pub const MODE_FILE: u16 = 0o100_644;

/// 单位常量：真正的每事务块数见 `Volume::txn_blocks()`——`journal_frames - 16`
/// （留 16 帧给元数据），再夹在 `1..=CHUNK_BLOCKS * 3`。
/// **不是"固定 128 块一次事务"**：64 MiB 卷 journal 只有 256 帧，一个事务就是 240 块。
const CHUNK_BLOCKS: u64 = 128;
/// 符号链接。
pub const MODE_SYMLINK: u16 = 0o120_777;
/// 每页 inode 数（15 × 256 = 3840 ≤ 4068）。
const INODES_PER_PAGE: u64 = 15;
/// 目录项定长头。
const DIR_ENTRY_HEADER: usize = 28;

/// 一次事务里要写回 home 的一块。
#[derive(Debug, Clone)]
pub(crate) struct Pending {
    /// 绝对块号；数据块用 `data_start + 数据区序号`。
    pub target: u64,
    /// 数据块的 nonce；元数据块为全 0（块内自带）。
    pub nonce: [u8; 12],
    /// 数据块：`ct(4096) ‖ tag(16)`；元数据块：`整块(4096) ‖ 0×16`。
    pub sealed: [u8; PAYLOAD_LEN],
}

fn bit_get(buf: &[u8], i: u64) -> bool {
    let byte = (i / 8) as usize;
    byte < buf.len() && buf[byte] & (1 << (i % 8)) != 0
}

fn bit_set(buf: &mut [u8], i: u64) {
    let byte = (i / 8) as usize;
    if byte < buf.len() {
        buf[byte] |= 1 << (i % 8);
    }
}

fn random_nonce() -> Result<[u8; 12], MountError> {
    let mut n = [0u8; 12];
    getrandom::getrandom(&mut n).map_err(|_| MountError::Format("系统随机数不可用"))?;
    Ok(n)
}

impl Volume {
    /// 现在，换算成"1601-01-01 起的 100 ns"（与 inode 时间戳同一口径）。
    fn now_ft(&self) -> u64 {
        const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => EPOCH_DIFF_100NS + (d.as_nanos() / 100).min(u128::from(u64::MAX)) as u64,
            Err(_) => EPOCH_DIFF_100NS,
        }
    }

    pub(crate) fn require_rw(&self) -> Result<(), MountError> {
        if self.writable {
            Ok(())
        } else {
            Err(MountError::ReadOnly)
        }
    }

    fn aad(block: u64, class: BlockClass) -> BlockAad {
        BlockAad {
            block_id: block,
            class,
        }
    }

    fn pending_meta(&self, block: u64, plain: &[u8]) -> Result<Pending, MountError> {
        let nonce = random_nonce()?;
        let sealed_block = seal_meta(
            &self.keys.k_meta,
            &nonce,
            Self::aad(block, BlockClass::Meta),
            plain,
        )?;
        let mut sealed = [0u8; PAYLOAD_LEN];
        sealed[..BLOCK_SIZE as usize].copy_from_slice(&sealed_block);
        Ok(Pending {
            target: block,
            nonce: [0u8; 12],
            sealed,
        })
    }

    fn pending_data(
        &self,
        index: u64,
        plain: &[u8; BLOCK_SIZE as usize],
    ) -> Result<Pending, MountError> {
        let nonce = random_nonce()?;
        let (ct, tag) = seal_data(
            &self.keys.k_data,
            &nonce,
            Self::aad(index, BlockClass::Data),
            plain,
        )?;
        let mut sealed = [0u8; PAYLOAD_LEN];
        sealed[..BLOCK_SIZE as usize].copy_from_slice(&ct);
        // PAYLOAD_LEN = 4124 > 4096 + 16：尾部 12 B 只是对齐填充，tag 紧跟密文。
        sealed[BS..BS + 16].copy_from_slice(&tag);
        Ok(Pending {
            target: self.body.data_start + index,
            nonce,
            sealed,
        })
    }
}

/// 一块位图（`pages` 页，每页 4068 B 明文）的读写。
impl Volume {
    fn read_bitmap_pages(
        &mut self,
        start: u64,
        pages: u64,
        class: BlockClass,
    ) -> Result<Vec<u8>, MountError> {
        let mut out = Vec::with_capacity((pages * META_PLAIN_LEN as u64) as usize);
        for p in 0..pages {
            out.extend_from_slice(&self.read_meta_block(start + p, class)?);
        }
        Ok(out)
    }

    /// 取块位图的工作副本（第一次用时从盘上读一次）。
    fn blk_bits(&mut self) -> Result<&mut Vec<u8>, MountError> {
        if self.blk_bits.is_none() {
            let v = self.read_bitmap_pages(
                self.body.block_bitmap_start,
                self.body.block_bitmap_blocks,
                BlockClass::Meta,
            )?;
            self.blk_bits = Some(v);
        }
        self.blk_bits
            .as_mut()
            .ok_or(MountError::Format("块位图缺失"))
    }

    fn ino_bits(&mut self) -> Result<&mut Vec<u8>, MountError> {
        if self.ino_bits.is_none() {
            let v = self.read_bitmap_pages(
                self.body.inode_bitmap_start,
                self.body.inode_bitmap_blocks,
                BlockClass::Meta,
            )?;
            self.ino_bits = Some(v);
        }
        self.ino_bits
            .as_mut()
            .ok_or(MountError::Format("inode 位图缺失"))
    }

    /// 把工作副本整片重封到 `pending`。**同一页只能有一份待写**：
    /// 先删掉旧的那份，再按当前副本重铺——否则"先释放再分配"会互相覆盖。
    fn sync_blk_bits(&self, pending: &mut Vec<Pending>) -> Result<(), MountError> {
        let Some(bits) = &self.blk_bits else {
            return Ok(());
        };
        let start = self.body.block_bitmap_start;
        pending
            .retain(|p| !(p.target >= start && p.target < start + self.body.block_bitmap_blocks));
        for (i, chunk) in bits.chunks(META_PLAIN_LEN).enumerate() {
            pending.push(self.pending_meta(start + i as u64, chunk)?);
        }
        Ok(())
    }

    fn sync_ino_bits(&self, pending: &mut Vec<Pending>) -> Result<(), MountError> {
        let Some(bits) = &self.ino_bits else {
            return Ok(());
        };
        let start = self.body.inode_bitmap_start;
        pending
            .retain(|p| !(p.target >= start && p.target < start + self.body.inode_bitmap_blocks));
        for (i, chunk) in bits.chunks(META_PLAIN_LEN).enumerate() {
            pending.push(self.pending_meta(start + i as u64, chunk)?);
        }
        Ok(())
    }
}

impl Volume {
    /// 在数据区里找一段连续空闲块并占位。返回数据区序号。
    /// 一次事务最多带多少数据块：journal 能装多少就装多少（留 16 帧给 meta），
    /// 但 desc 帧最多 515 个目标，一块数据还常带位图页 / inode 页 / extent 节点的
    /// 零头，384 是实测不会撑爆 desc 的上限。
    fn txn_blocks(&self) -> u64 {
        self.body
            .journal_frames
            .saturating_sub(16)
            .clamp(1, CHUNK_BLOCKS * 3)
    }

    fn alloc_run(&mut self, n: u64, pending: &mut Vec<Pending>) -> Result<Vec<u64>, MountError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let total = self.body.total_blocks - self.body.data_start;
        if n > total {
            return Err(MountError::NoSpace);
        }
        let hint = if total == 0 {
            0
        } else {
            self.alloc_hint % total
        };
        let bits = self.blk_bits()?;
        let mut best: Option<u64> = None;
        // 从上次的位置往后找，找不到再回头扫前半段。顺序写时这就是"接着上一块放"，
        // 文件在盘上是连续的；旧实现每次从 0 开始，写满卷是 O(n²) 的扫描。
        'search: for (lo, hi) in [(hint, total), (0, hint)] {
            let mut run = 0u64;
            let mut run_start = 0u64;
            for i in lo..hi {
                if bit_get(bits, i) {
                    run = 0;
                    continue;
                }
                if run == 0 {
                    run_start = i;
                }
                run += 1;
                if run == n {
                    best = Some(run_start);
                    break 'search;
                }
            }
        }
        let Some(first) = best else {
            return Err(MountError::NoSpace);
        };
        let bits = self.blk_bits()?;
        for i in first..first + n {
            bit_set(bits, i);
        }
        self.sync_blk_bits(pending)?;
        self.alloc_hint = if first + n >= total { 0 } else { first + n };
        Ok((first..first + n).collect())
    }

    /// 占一个 inode 号。
    fn alloc_inode(&mut self, pending: &mut Vec<Pending>) -> Result<u64, MountError> {
        let count = self.body.inode_count;
        let bits = self.ino_bits()?;
        let mut found = None;
        for i in 0..count {
            if !bit_get(bits, i) {
                found = Some(i);
                break;
            }
        }
        let Some(i) = found else {
            return Err(MountError::NoSpace);
        };
        let bits = self.ino_bits()?;
        bit_set(bits, i);
        self.sync_ino_bits(pending)?;
        Ok(i)
    }

    /// 把 inode 暂存进"页 → 明文"缓冲。**同一页上的两个 inode 必须合并成一次写**，
    /// 否则后写的那次会覆盖前一次（父目录与新建文件常常同页）。
    fn stage_inode(
        &mut self,
        pages: &mut std::collections::BTreeMap<u64, Vec<u8>>,
        ino: u64,
        node: &Inode,
    ) -> Result<(), MountError> {
        let page = self.body.inode_table_start + ino / INODES_PER_PAGE;
        let slot = (ino % INODES_PER_PAGE) as usize;
        if let std::collections::btree_map::Entry::Vacant(slot) = pages.entry(page) {
            let plain = self.read_meta_block(page, BlockClass::Meta)?.to_vec();
            slot.insert(plain);
        }
        let plain = pages
            .get_mut(&page)
            .ok_or(MountError::Format("inode 页缺失"))?;
        plain[slot * 256..slot * 256 + 256].copy_from_slice(&node.encode());
        Ok(())
    }

    fn flush_inode_pages(
        &self,
        pages: std::collections::BTreeMap<u64, Vec<u8>>,
        pending: &mut Vec<Pending>,
    ) -> Result<(), MountError> {
        for (page, plain) in pages {
            pending.push(self.pending_meta(page, &plain)?);
        }
        Ok(())
    }
}

/// 目录装配：与 `mini-mkfs` 同一套字节布局，`used` 字段必须写（阶段 5 踩过一次）。
impl Volume {
    fn dir_row(
        &self,
        parent: u64,
        generation: u32,
        name: &[u8],
        ino: u64,
    ) -> Result<([u8; 16], Vec<u8>), MountError> {
        let aad = dir_aad(parent, generation);
        let key = dir_key(&self.keys.k_name, &aad, name)?;
        let ct = seal_name(&self.keys.k_name, &aad, name)?;
        let ct_len = name.len().max(16) + 16;
        let padded = ct_len.div_ceil(16) * 16;
        let mut row = vec![0u8; DIR_ENTRY_HEADER + padded];
        row[..16].copy_from_slice(&key);
        row[16..24].copy_from_slice(&ino.to_le_bytes());
        row[24] = u8::try_from(name.len()).map_err(|_| MountError::Format("名字过长"))?;
        row[DIR_ENTRY_HEADER..DIR_ENTRY_HEADER + ct_len].copy_from_slice(&ct);
        Ok((key, row))
    }

    fn pack_dir(
        &self,
        parent: u64,
        generation: u32,
        mut rows: Vec<DirRow>,
    ) -> Result<Vec<[u8; BLOCK_SIZE as usize]>, MountError> {
        rows.sort_by_key(|r| r.0);
        let mut blocks = Vec::new();
        let mut cur = [0u8; BS];
        let mut cursor = 24usize;
        let mut count = 0u32;
        for (_, row) in rows {
            if cursor + row.len() > BS && count > 0 {
                Self::finish_dir_block(&mut cur, count, cursor as u32, parent, generation);
                blocks.push(cur);
                cur = [0u8; BS];
                cursor = 24;
                count = 0;
            }
            if 24 + row.len() > BS {
                return Err(MountError::Format("单条目录项装不进一块"));
            }
            cur[cursor..cursor + row.len()].copy_from_slice(&row);
            cursor += row.len();
            count += 1;
        }
        Self::finish_dir_block(&mut cur, count, cursor as u32, parent, generation);
        blocks.push(cur);
        Ok(blocks)
    }

    fn finish_dir_block(
        block: &mut [u8; BLOCK_SIZE as usize],
        count: u32,
        used: u32,
        parent: u64,
        generation: u32,
    ) {
        block[4..8].copy_from_slice(&count.to_le_bytes());
        block[8..12].copy_from_slice(&used.to_le_bytes());
        block[12..20].copy_from_slice(&parent.to_le_bytes());
        block[20..24].copy_from_slice(&generation.to_le_bytes());
    }
}

/// 事务：journal → home → 超级块。
impl Volume {
    /// 把一组 `Pending` 当成一个事务提交。成功返回时 home 与超级块都已落盘。
    pub(crate) fn commit(&mut self, pending: Vec<Pending>) -> Result<(), MountError> {
        self.require_rw()?;
        if pending.is_empty() {
            return Ok(());
        }
        let frames = pending.len() as u64 + 2;
        if frames > self.body.journal_frames {
            return Err(MountError::Format("journal 帧数不够装一个事务"));
        }

        let base = self.body.last_seq + 1;
        let targets: Vec<u64> = pending.iter().map(|p| p.target).collect();
        let mut seq = base;
        let mut buf = Vec::with_capacity(frames as usize * FRAME_LEN);
        let desc = Frame::desc(seq, &targets).map_err(|_| MountError::Format("desc 装不下"))?;
        buf.extend_from_slice(&desc.encode(&self.keys.k_mac));
        seq += 1;
        for p in &pending {
            let f = Frame::data(seq, p.target, p.nonce, &p.sealed);
            buf.extend_from_slice(&f.encode(&self.keys.k_mac));
            seq += 1;
        }
        let commit_seq = seq;
        buf.extend_from_slice(&Frame::commit(commit_seq).encode(&self.keys.k_mac));

        // 1. journal。**必须逐帧按 seq 定位**：journal 是环形的，一个事务跨过环尾时
        //    连着往下写会越过 journal 区，直接覆盖后面的 inode 位图 / inode 表
        //    （64 MiB 下第 33 个文件就会踩到，症状是 inode 表页读出来 Auth）。
        for (i, frame) in buf.chunks(FRAME_LEN).enumerate() {
            let seq = base + i as u64;
            let at = frame_offset(self.body.journal_start, self.body.journal_frames, seq);
            self.write_at(at, frame)?;
        }
        self.file.sync_all()?;

        // 2. 提交点：先让超级块承认"这个事务在 journal 里已经完整"。
        //    没有这一步，崩在 home 写到一半时超级块仍是旧的（head == tail），
        //    开卷会以为 journal 是空的，位图/超级块计数就对不上了（断电 200 次
        //    验收里第 151 次就是这么炸的）。tail 不动，head 推到 commit 之后。
        let old_tail = self.body.journal_tail;
        self.body.journal_head = commit_seq + 1;
        self.body.journal_tail = old_tail;
        self.write_superblock()?;
        #[cfg(test)]
        if self.crash_at == Some(1) {
            // 模拟"commit 已落盘、home 一个字都没写"的瞬间掉电
            self.crash_at = None;
            return Ok(());
        }

        // 3. home
        for p in &pending {
            self.apply_write(p)?;
        }
        self.file.sync_all()?;

        // 4. 收尾超级块：head = tail = commit 之后
        self.body.last_seq = commit_seq;
        self.body.journal_head = commit_seq + 1;
        self.body.journal_tail = commit_seq + 1;
        self.body.write_ops += pending.len() as u64;
        let out = self.write_superblock();
        // 事务落盘后位图副本作废，下次重新读盘，避免"内存里的旧值"覆盖新事务。
        self.blk_bits = None;
        self.ino_bits = None;
        out
    }

    /// 崩溃测试用：只把 journal 帧写下去（连 fsync），不碰 home 与超级块。
    fn journal_only(&mut self, pending: Vec<Pending>) -> Result<(), MountError> {
        let frames = pending.len() as u64 + 2;
        if frames > self.body.journal_frames {
            return Err(MountError::Format("journal 帧数不够装一个事务"));
        }
        let base = self.body.last_seq + 1;
        let targets: Vec<u64> = pending.iter().map(|p| p.target).collect();
        let mut seq = base;
        let mut buf = Vec::with_capacity(frames as usize * FRAME_LEN);
        let desc = Frame::desc(seq, &targets).map_err(|_| MountError::Format("desc 装不下"))?;
        buf.extend_from_slice(&desc.encode(&self.keys.k_mac));
        seq += 1;
        for p in &pending {
            let f = Frame::data(seq, p.target, p.nonce, &p.sealed);
            buf.extend_from_slice(&f.encode(&self.keys.k_mac));
            seq += 1;
        }
        let commit_seq = seq;
        buf.extend_from_slice(&Frame::commit(commit_seq).encode(&self.keys.k_mac));
        for (i, frame) in buf.chunks(FRAME_LEN).enumerate() {
            let seq = base + i as u64;
            let at = frame_offset(self.body.journal_start, self.body.journal_frames, seq);
            self.write_at(at, frame)?;
        }
        self.file.sync_all()?;
        // 把 head 推到 commit 之后（tail 不动）——这正是崩溃现场的样子。
        self.body.journal_head = commit_seq + 1;
        self.body.last_seq = commit_seq;
        self.write_superblock()
    }

    /// 写一块到 home。数据块拆三处，元数据块整块写。
    pub(crate) fn apply_write(&mut self, p: &Pending) -> Result<(), MountError> {
        if p.target >= self.body.data_start {
            let index = p.target - self.body.data_start;
            let mut ct = [0u8; BS];
            ct.copy_from_slice(&p.sealed[..BLOCK_SIZE as usize]);
            self.write_at(p.target * BLOCK_SIZE, &ct)?;
            let (nb, no) = self.layout.nonce_slot(index);
            self.write_at(nb * BLOCK_SIZE + no * 12, &p.nonce)?;
            let (tb, to) = self.layout.tag_slot(index);
            self.write_at(tb * BLOCK_SIZE + to * 16, &p.sealed[BS..BS + 16])?;
        } else {
            self.write_at(p.target * BLOCK_SIZE, &p.sealed[..BLOCK_SIZE as usize])?;
        }
        Ok(())
    }

    /// 把当前 `body` 封进**另一份**超级块槽位，`sb_seq + 1`。
    fn write_superblock(&mut self) -> Result<(), MountError> {
        let new_seq = self.seq + 1;
        let slot = if new_seq % 2 == 1 { 0 } else { 1 };
        let mut block = self.sb_raw;
        block[off::SB_SEQ..off::SB_SEQ + 8].copy_from_slice(&new_seq.to_le_bytes());
        let nonce = random_nonce()?;
        block[off::SB_NONCE..off::SB_NONCE + 12].copy_from_slice(&nonce);
        let plain = self.body.encode();
        let sealed = qzsfs_crypto::seal_superblock(&self.keys.k_meta, &block, &plain)?;
        self.write_at(slot * BLOCK_SIZE, &sealed)?;
        self.file.sync_all()?;
        self.sb_raw = sealed;
        self.seq = new_seq;
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), MountError> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(buf)?;
        Ok(())
    }
}

/// 目录行：`(查找键, 整条字节)`。
type DirRow = ([u8; 16], Vec<u8>);

/// 目录重装与块回收：`put` / `mkdir` / `rm` / `mv` 共用。
impl Volume {
    /// 目录块头里的 `dir_generation`（目录项 AAD 的盐）。
    fn dir_gen(&mut self, _parent: u64, node: &Inode) -> Result<u32, MountError> {
        let phys = self
            .map_block(node, 0)?
            .ok_or(MountError::Format("目录首块是空洞"))?;
        let first = self.read_data_block(phys)?;
        Ok(u32::from_le_bytes([
            first[20], first[21], first[22], first[23],
        ]))
    }

    /// 把现有目录项重新装成"行"（名字已解密，重新 SIV 后与旧密文逐字节相同）。
    fn rows_of(&mut self, parent: u64, generation: u32) -> Result<Vec<DirRow>, MountError> {
        self.rows_of_excluding(parent, generation, &[])
    }

    /// 同上，但跳过名字等于 `exclude` 里的那些项（删改名用）。比对的是**解密后的原名**，
    /// 不是密文长度——按长度筛会误删同长度的另一项。
    fn rows_of_excluding(
        &mut self,
        parent: u64,
        generation: u32,
        exclude: &[&[u8]],
    ) -> Result<Vec<DirRow>, MountError> {
        let mut rows = Vec::new();
        for entry in self.read_dir(parent)? {
            if exclude.contains(&entry.name.as_slice()) {
                continue;
            }
            let (key, row) = self.dir_row(parent, generation, &entry.name, entry.inode)?;
            debug_assert_eq!(key, entry.key, "重新 SIV 必须与盘上 key 一致");
            rows.push((key, row));
        }
        Ok(rows)
    }

    /// 重装一个目录：装块、复用旧物理块、多退少补、更新目录 inode。
    ///
    /// 注意：目录块头与目录项 AAD 里的 `parent_inode` 其实是**这个目录自己的 inode 号**
    /// （与 `Volume::read_dir` 的 `expect_parent` 一致），所以 `rename` 搬走一个目录时
    /// 它的块不用重封，只有 `..` 这一条要改。
    fn apply_dir(
        &mut self,
        ino: u64,
        node: &Inode,
        generation: u32,
        rows: Vec<DirRow>,
        pending: &mut Vec<Pending>,
        pages: &mut std::collections::BTreeMap<u64, Vec<u8>>,
    ) -> Result<(), MountError> {
        let old_blocks = node.data_blocks();
        let blocks = self.pack_dir(ino, generation, rows)?;
        let n = blocks.len() as u64;
        // 目录 > 4 块时没有 inline 位置了，改用一个 extent 叶节点；叶节点 255 条封顶，
        // 但每次重装都是"每块一条（连续合并）"，所以目录最多 255 块 ≈ 1 MiB 目录项。
        let need_leaf = n > 4;
        if n > 255 {
            return Err(MountError::Format(
                "目录超过 255 块，一个 extent 叶节点装不下",
            ));
        }
        let mut old_phys = Vec::with_capacity(old_blocks as usize);
        for logic in 0..old_blocks {
            old_phys.push(
                self.map_block(node, logic)?
                    .ok_or(MountError::Format("目录有空洞"))?,
            );
        }
        let keep = old_blocks.min(n);
        let mut phys: Vec<u64> = old_phys[..keep as usize].to_vec();
        let mut surplus: Vec<u64> = old_phys[keep as usize..].to_vec();
        // 旧 extent 叶节点整块还掉；目录缩回 ≤ 4 块时它就彻底消失。
        if node.extent_root != 0 {
            surplus.push(node.extent_root);
        }
        if !surplus.is_empty() {
            self.free_blocks(&surplus, pending)?;
            self.body.free_blocks += surplus.len() as u64;
        }
        let extra = (n - keep) + u64::from(need_leaf);
        let mut leaf_index = None;
        if extra > 0 {
            self.body.free_blocks -= extra;
            let run = self.alloc_run(extra, pending)?;
            let take = (n - keep) as usize;
            phys.extend_from_slice(&run[..take]);
            if need_leaf {
                leaf_index = Some(run[take]);
            }
        }

        for (i, plain) in blocks.iter().enumerate() {
            pending.push(self.pending_data(phys[i], plain)?);
        }

        let mut nm = node.clone();
        nm.size = n * BLOCK_SIZE;
        nm.blocks = n;
        nm.extent_root = 0;
        nm.inline_extents.clear();
        if let Some(leaf_index) = leaf_index {
            let mut leaf = [0u8; BS];
            // 物理块连续的合并成一条 extent，省叶节点条目。
            let mut entries: Vec<(u32, u32, u32)> = Vec::new();
            let mut i = 0usize;
            while i < phys.len() {
                let start = i;
                while i + 1 < phys.len() && phys[i + 1] == phys[i] + 1 {
                    i += 1;
                }
                entries.push((
                    u32::try_from(start).map_err(|_| MountError::NoSpace)?,
                    u32::try_from(phys[start]).map_err(|_| MountError::NoSpace)?,
                    u32::try_from(i + 1 - start).map_err(|_| MountError::NoSpace)?,
                ));
                i += 1;
            }
            leaf[2..4].copy_from_slice(
                &u16::try_from(entries.len())
                    .map_err(|_| MountError::Format("目录 extent 条目过多"))?
                    .to_le_bytes(),
            );
            for (k, (logic, p, len)) in entries.iter().enumerate() {
                let at = 16 + k * 16;
                leaf[at..at + 4].copy_from_slice(&logic.to_le_bytes());
                leaf[at + 4..at + 8].copy_from_slice(&p.to_le_bytes());
                leaf[at + 8..at + 12].copy_from_slice(&len.to_le_bytes());
            }
            pending.push(self.pending_data(leaf_index, &leaf)?);
            nm.extent_root = leaf_index;
        } else {
            nm.inline_extents = (0..n)
                .map(|i| Extent {
                    logic: i as u32,
                    phys: u32::try_from(phys[i as usize]).unwrap_or(0),
                    len: 1,
                })
                .collect();
        }
        self.stage_inode(pages, ino, &nm)
    }

    /// 清掉一批数据区块的位图位。
    fn free_blocks(&mut self, idxs: &[u64], pending: &mut Vec<Pending>) -> Result<(), MountError> {
        if idxs.is_empty() {
            return Ok(());
        }
        let bits = self.blk_bits()?;
        for i in idxs {
            let byte = (*i / 8) as usize;
            if byte < bits.len() {
                bits[byte] &= !(1 << (*i % 8));
            }
        }
        // 刚腾出来的洞优先复用，别让连续写一路往卷尾跑。
        if let Some(lo) = idxs.iter().min() {
            self.alloc_hint = self.alloc_hint.min(*lo);
        }
        self.sync_blk_bits(pending)
    }

    /// 释放一个 inode：清位图位、把表里的 256 B 抹成 0。
    fn free_inode(
        &mut self,
        ino: u64,
        pending: &mut Vec<Pending>,
        pages: &mut std::collections::BTreeMap<u64, Vec<u8>>,
    ) -> Result<(), MountError> {
        {
            let bits = self.ino_bits()?;
            let byte = (ino / 8) as usize;
            if byte < bits.len() {
                bits[byte] &= !(1 << (ino % 8));
            }
        }
        self.sync_ino_bits(pending)?;
        let page = self.body.inode_table_start + ino / INODES_PER_PAGE;
        let slot = (ino % INODES_PER_PAGE) as usize;
        if let std::collections::btree_map::Entry::Vacant(v) = pages.entry(page) {
            let plain = self.read_meta_block(page, BlockClass::Meta)?.to_vec();
            v.insert(plain);
        }
        if let Some(plain) = pages.get_mut(&page) {
            plain[slot * 256..slot * 256 + 256].fill(0);
        }
        Ok(())
    }

    /// 一个文件占的全部数据块（含 extent 叶节点自己那块）。
    fn owned_blocks(&mut self, node: &Inode) -> Result<Vec<u64>, MountError> {
        let mut out = Vec::new();
        for e in self.collect_extents(node)? {
            for i in 0..u64::from(e.len) {
                out.push(e.map(u64::from(e.logic) + i));
            }
        }
        if node.extent_root != 0 {
            out.push(node.extent_root);
        }
        Ok(out)
    }
}

/// 建文件。
impl Volume {
    /// 在 `parent` 目录下建一个普通文件并写入 `data`，返回新 inode 号。
    ///
    /// M3 的边界（写进 `docs/KICKOFF-PLAN.md`）：父目录 ≤ 4 块（不新建 extent 树），
    /// 文件按连续 extent 分配（≤ 4 块走 inline，> 4 块用一个 extent 叶节点）。
    pub fn put_file(&mut self, parent: u64, name: &str, data: &[u8]) -> Result<u64, MountError> {
        self.put_file_inner(parent, name, data, false)
    }

    /// `stop_after_journal` 只给崩溃测试用：写完 journal 就返回，不写 home。
    fn put_file_inner(
        &mut self,
        parent: u64,
        name: &str,
        data: &[u8],
        stop_after_journal: bool,
    ) -> Result<u64, MountError> {
        self.require_rw()?;
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(MountError::Format("名字长度不合法"));
        }
        let pnode = self.read_inode(parent)?;
        if !pnode.is_dir() {
            return Err(MountError::Format("父路径不是目录"));
        }
        if self.lookup(parent, bytes)?.is_some() {
            return Err(MountError::Exists);
        }
        // 大文件：先建空文件，再按事务容量分块写。否则一个事务装不下（journal 只有 256 帧）。
        if data.len() as u64 > self.txn_blocks() * BLOCK_SIZE && !stop_after_journal {
            let ino = self.put_file_inner(parent, name, &[], false)?;
            let step = (self.txn_blocks() * BLOCK_SIZE) as usize;
            let mut off = 0usize;
            while off < data.len() {
                let end = (off + step).min(data.len());
                if let Err(e) = self.write_file_chunk(ino, off as u64, &data[off..end]) {
                    // 写一半失败（比如 ENOSPC）：把半截文件删掉，别留个"看起来正常"的残file。
                    let _ = self.unlink(parent, name);
                    return Err(e);
                }
                off = end;
            }
            return Ok(ino);
        }
        if pnode.data_blocks() == 0 {
            return Err(MountError::Format("父目录没有块"));
        }

        // 目录块头里的 dir_generation 是目录项 AAD 的盐，必须沿用它。
        let first_phys = self
            .map_block(&pnode, 0)?
            .ok_or(MountError::Format("目录首块是空洞"))?;
        let first = self.read_data_block(first_phys)?;
        let generation = u32::from_le_bytes([first[20], first[21], first[22], first[23]]);

        let mut pending: Vec<Pending> = Vec::new();
        let mut inode_pages: std::collections::BTreeMap<u64, Vec<u8>> =
            std::collections::BTreeMap::new();

        // 1. 数据块
        let nblocks = data.len().div_ceil(BS) as u64;
        let need_leaf = nblocks > 4;
        let alloc_n = nblocks + u64::from(need_leaf);
        let run = self.alloc_run(alloc_n, &mut pending)?;

        for b in 0..nblocks {
            let from = (b as usize) * BS;
            let to = (from + BS).min(data.len());
            let mut plain = [0u8; BS];
            plain[..to - from].copy_from_slice(&data[from..to]);
            let p = self.pending_data(run[b as usize], &plain)?;
            pending.push(p);
        }

        // 2. 文件 inode
        let now = self.now_ft();
        let ino = self.alloc_inode(&mut pending)?;
        let mut node = Inode {
            mode: MODE_FILE,
            nlink: 1,
            uid: 0,
            gid: 0,
            size: data.len() as u64,
            blocks: nblocks,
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
        if nblocks == 0 {
            // 空文件：没有任何 extent。
        } else if need_leaf {
            let leaf_index = run[nblocks as usize];
            let mut leaf = [0u8; BS];
            leaf[2..4].copy_from_slice(&1u16.to_le_bytes()); // count
            leaf[16..20].copy_from_slice(&0u32.to_le_bytes()); // logic
            leaf[20..24].copy_from_slice(&u32::try_from(run[0]).unwrap_or(0).to_le_bytes());
            leaf[24..28].copy_from_slice(&u32::try_from(nblocks).unwrap_or(0).to_le_bytes());
            pending.push(self.pending_data(leaf_index, &leaf)?);
            node.extent_root = leaf_index;
            node.inline_extents = Vec::new();
        } else {
            node.inline_extents = vec![Extent {
                logic: 0,
                phys: u32::try_from(run[0]).map_err(|_| MountError::NoSpace)?,
                len: u32::try_from(nblocks).map_err(|_| MountError::NoSpace)?,
            }];
        }
        self.stage_inode(&mut inode_pages, ino, &node)?;

        // 3. 重装父目录（含父 inode 更新）
        let mut rows = self.rows_of(parent, generation)?;
        rows.push(self.dir_row(parent, generation, bytes, ino)?);
        self.apply_dir(
            parent,
            &pnode,
            generation,
            rows,
            &mut pending,
            &mut inode_pages,
        )?;
        self.flush_inode_pages(inode_pages, &mut pending)?;

        // 5. 记账 + 提交
        self.body.free_inodes -= 1;
        self.body.free_blocks -= alloc_n;
        if stop_after_journal {
            self.journal_only(pending)?;
        } else {
            self.commit(pending)?;
        }
        Ok(ino)
    }
}

/// 目录项级写操作：`mkdir` / `unlink` / `rmdir` / `rename` / `truncate`。
///
/// 每条都遵守同一套顺序：**先改元数据（位图、inode 页、目录块）→ 记账 → 一次事务提交**。
/// 中间任何一步返回 `Err`，都还没写 journal，卷保持原样。
impl Volume {
    /// 建目录。父目录 `nlink += 1`（子目录计数），新目录 `nlink = 2`（`.` 与父项）。
    pub fn mkdir(&mut self, parent: u64, name: &str) -> Result<u64, MountError> {
        self.require_rw()?;
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(MountError::Format("名字长度不合法"));
        }
        let pnode = self.read_inode(parent)?;
        if !pnode.is_dir() {
            return Err(MountError::Format("父路径不是目录"));
        }
        if self.lookup(parent, bytes)?.is_some() {
            return Err(MountError::Exists);
        }
        let generation = self.dir_gen(parent, &pnode)?;
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();

        let ino = self.alloc_inode(&mut pending)?;
        let block = self.alloc_run(1, &mut pending)?[0];

        // 新目录自己那块：`.` 与 `..`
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
            return Err(MountError::Format("父路径不是目录"));
        }
        let ino = self
            .lookup(parent, name.as_bytes())?
            .ok_or(MountError::NotFound)?;
        let node = self.read_inode(ino)?;
        if node.is_dir() {
            return Err(MountError::Format("是目录，用 rmdir"));
        }
        let generation = self.dir_gen(parent, &pnode)?;
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();

        let rows = self.rows_of_excluding(parent, generation, &[name.as_bytes()])?;
        self.apply_dir(parent, &pnode, generation, rows, &mut pending, &mut pages)?;

        if node.nlink > 1 {
            // 还有别的目录项（硬链接）：只减 nlink，inode 与数据块都留着。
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
            return Err(MountError::Format("父路径不是目录"));
        }
        let ino = self
            .lookup(parent, name.as_bytes())?
            .ok_or(MountError::NotFound)?;
        let child = self.read_inode(ino)?;
        if !child.is_dir() {
            return Err(MountError::Format("不是目录"));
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
    fn is_under(&mut self, ancestor: u64, cur: u64) -> Result<bool, MountError> {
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
                .ok_or(MountError::Format("目录缺少 .. 项"))?;
            if parent == at {
                return Ok(false);
            }
            at = parent;
        }
        Err(MountError::Format("目录 .. 链成环"))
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
            return Err(MountError::Format("名字长度不合法"));
        }
        if parent == new_parent && name == new_name {
            return Ok(());
        }
        let qnode = self.read_inode(new_parent)?;
        if !qnode.is_dir() {
            return Err(MountError::Format("目标父路径不是目录"));
        }
        if self.lookup(new_parent, new_name.as_bytes())?.is_some() {
            return Err(MountError::Exists);
        }
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        let gen_a = self.dir_gen(parent, &pnode)?;

        if node.is_dir() {
            // 目录块 AAD 绑的是**目录自己的 inode 号**，位置变了也不用重封；
            // 跨父移动只需改 `..` 这一条，再更新两侧父目录的项与 nlink。
            if parent == new_parent {
                let mut rows = self.rows_of_excluding(parent, gen_a, &[name.as_bytes()])?;
                rows.push(self.dir_row(parent, gen_a, new_name.as_bytes(), ino)?);
                self.apply_dir(parent, &pnode, gen_a, rows, &mut pending, &mut pages)?;
            } else {
                if self.is_under(ino, new_parent)? {
                    return Err(MountError::Format("不能把目录移到它自己的子树里"));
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

    /// 按字节偏移写。大于一个事务能装下的量就**分块提交**（每块一次事务），
    /// 否则大文件会被 journal 帧数卡死（64 MiB 卷只有 256 帧 ≈ 1 MiB）。
    pub fn write_file_at(&mut self, ino: u64, offset: u64, data: &[u8]) -> Result<u64, MountError> {
        let step = (self.txn_blocks() * BLOCK_SIZE) as usize;
        // 跳过文件尾写（seek 到远处再写）会把中间那段"补零块"一次性塞进同一个事务，
        // 光按 data.len() 切片挡不住这种。先用 truncate 分块把长度撑到位，再写数据。
        let end = offset.saturating_add(data.len() as u64);
        let old_size = self.read_inode(ino)?.size;
        if end > old_size && end - old_size > step as u64 {
            self.truncate(ino, end)?;
        }
        if data.len() > step {
            let mut done = 0usize;
            while done < data.len() {
                let end = (done + step).min(data.len());
                self.write_file_chunk(ino, offset + done as u64, &data[done..end])?;
                done = end;
            }
            return Ok(offset + data.len() as u64);
        }
        self.write_file_chunk(ino, offset, data)
    }

    /// 一个事务内的按偏移写：只碰被覆盖的那几块（读 → 改 → 整块重封），
    /// 越过文件尾时补零块、必要时建/复用 extent 叶节点。
    fn write_file_chunk(&mut self, ino: u64, offset: u64, data: &[u8]) -> Result<u64, MountError> {
        self.require_rw()?;
        if data.is_empty() {
            return Ok(offset);
        }
        let mut node = self.read_inode(ino)?;
        if node.is_dir() {
            return Err(MountError::Format("是目录，不能写"));
        }
        let end = usize::try_from(offset)
            .ok()
            .and_then(|o| o.checked_add(data.len()))
            .ok_or(MountError::Format("偏移过大"))?;
        let end = end as u64;
        let old_size = node.size;
        let old_blocks = node.data_blocks();
        let new_blocks = end.div_ceil(BLOCK_SIZE);
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        let mut phys = self.phys_of(&node)?;

        if new_blocks > old_blocks {
            let add = new_blocks - old_blocks;
            let run = self.alloc_run(add, &mut pending)?;
            self.body.free_blocks -= add;
            phys.extend_from_slice(&run);
            let (ext, leaf) = self.fit_extents(&phys, node.extent_root, &mut pending)?;
            node.inline_extents = ext;
            node.extent_root = leaf;
        }

        // 受影响块：先按需读出来（新块当作全 0），再改、再整块重封。
        let first = offset / BLOCK_SIZE;
        let last = (end - 1) / BLOCK_SIZE;
        let mut touched: std::collections::BTreeMap<u64, [u8; BS]> =
            std::collections::BTreeMap::new();
        for logic in first..=last {
            let plain = if logic >= old_blocks {
                [0u8; BS]
            } else {
                self.read_data_block(phys[logic as usize])?
            };
            touched.insert(logic, plain);
        }
        // 扩长时，旧尾块超出旧 size 的尾巴必须清零（不能让旧内容露出来）。
        if new_blocks > old_blocks && old_blocks > 0 && old_size % BLOCK_SIZE != 0 {
            let tail = (old_size % BLOCK_SIZE) as usize;
            if let std::collections::btree_map::Entry::Vacant(v) = touched.entry(old_blocks - 1) {
                let plain = self.read_data_block(phys[(old_blocks - 1) as usize])?;
                v.insert(plain);
            }
            if let Some(plain) = touched.get_mut(&(old_blocks - 1)) {
                plain[tail..].fill(0);
            }
        }
        for (logic, plain) in touched.iter_mut() {
            let block_start = logic * BLOCK_SIZE;
            let from = offset.max(block_start);
            let to = end.min(block_start + BLOCK_SIZE);
            let src = (from - offset) as usize;
            plain[(from - block_start) as usize..(to - block_start) as usize]
                .copy_from_slice(&data[src..src + (to - from) as usize]);
        }
        // 新块要么在 `touched` 里（已被改成要写的内容），要么还没封过：位图置位但
        // 没封过的块读出来是 Auth，所以剩下的新块补一次全 0 写。
        for logic in old_blocks..new_blocks {
            if !touched.contains_key(&logic) {
                pending.push(self.pending_data(phys[logic as usize], &[0u8; BS])?);
            }
        }
        for (logic, plain) in &touched {
            pending.push(self.pending_data(phys[*logic as usize], plain)?);
        }

        node.size = old_size.max(end);
        node.blocks = node.size.div_ceil(BLOCK_SIZE);
        self.stage_inode(&mut pages, ino, &node)?;
        self.flush_inode_pages(pages, &mut pending)?;
        self.commit(pending)?;
        Ok(end)
    }

    /// 把 `phys`（按逻辑序）写成 extent 布局：≤ 4 块走 inline，> 4 块用一个叶节点。
    ///
    /// 旧叶节点能复用就复用（`old_leaf`），省一次分配 + 一次释放。
    /// 返回 `(inline_extents, extent_root)`；调用方负责把不再需要的旧叶节点还回去。
    fn fit_extents(
        &mut self,
        phys: &[u64],
        old_leaf: u64,
        pending: &mut Vec<Pending>,
    ) -> Result<(Vec<Extent>, u64), MountError> {
        // 连续物理块合并成一条 extent。
        let mut runs: Vec<Extent> = Vec::new();
        let mut i = 0usize;
        while i < phys.len() {
            let start = i;
            while i + 1 < phys.len() && phys[i + 1] == phys[i] + 1 {
                i += 1;
            }
            runs.push(Extent {
                logic: u32::try_from(start).map_err(|_| MountError::NoSpace)?,
                phys: u32::try_from(phys[start]).map_err(|_| MountError::NoSpace)?,
                len: u32::try_from(i + 1 - start).map_err(|_| MountError::NoSpace)?,
            });
            i += 1;
        }
        if phys.len() <= 4 {
            return Ok((runs, 0));
        }
        if runs.len() > 255 {
            return Err(MountError::Format("extent 叶节点装不下这么多段"));
        }
        let leaf = if old_leaf != 0 {
            old_leaf
        } else {
            let run = self.alloc_run(1, pending)?;
            self.body.free_blocks -= 1;
            run[0]
        };
        let mut plain = [0u8; BS];
        plain[2..4].copy_from_slice(
            &u16::try_from(runs.len())
                .map_err(|_| MountError::Format("extent 条目过多"))?
                .to_le_bytes(),
        );
        for (k, e) in runs.iter().enumerate() {
            let at = 16 + k * 16;
            plain[at..at + 4].copy_from_slice(&e.logic.to_le_bytes());
            plain[at + 4..at + 8].copy_from_slice(&e.phys.to_le_bytes());
            plain[at + 8..at + 12].copy_from_slice(&e.len.to_le_bytes());
        }
        pending.push(self.pending_data(leaf, &plain)?);
        Ok((Vec::new(), leaf))
    }

    /// 按逻辑序取出一个文件当前占的全部数据块（有洞就是 `Format`，写路径不接受洞）。
    fn phys_of(&mut self, node: &Inode) -> Result<Vec<u64>, MountError> {
        // 旧实现是"每个逻辑块调一次 `map_block`"，而 `map_block` 每次都
        // `collect_extents`（读整棵 extent 树 + 排序）。写 1 GiB 时这是
        // 26 万次 × 1024 个叶节点 = 天文数字的块解密，实测 10 分钟写不完。
        // 现在整棵树只在**这里读一次**，然后按 extent 顺序平铺展开。
        let blocks = node.data_blocks();
        let extents = self.collect_extents(node)?;
        let mut out = Vec::with_capacity(blocks as usize);
        for ext in &extents {
            for logic in u64::from(ext.logic)..u64::from(ext.logic) + u64::from(ext.len) {
                out.push(ext.map(logic));
            }
        }
        if out.len() as u64 != blocks {
            return Err(MountError::Format("文件有空洞"));
        }
        Ok(out)
    }

    /// 改文件大小。缩：还掉尾部块（含不再需要的 extent 叶节点）；扩：分配并**真的写**零块。
    /// 一次扩太多时按事务容量分段提交。
    pub fn truncate(&mut self, ino: u64, new_size: u64) -> Result<(), MountError> {
        let step = self.txn_blocks() * BLOCK_SIZE;
        let mut cur = self.read_inode(ino)?.size;
        while new_size > cur.saturating_add(step) {
            cur += step;
            self.truncate_inner(ino, cur)?;
        }
        self.truncate_inner(ino, new_size)
    }

    fn truncate_inner(&mut self, ino: u64, new_size: u64) -> Result<(), MountError> {
        self.require_rw()?;
        let mut node = self.read_inode(ino)?;
        if node.is_dir() {
            return Err(MountError::Format("是目录，不能 truncate"));
        }
        let old_blocks = node.data_blocks();
        let new_blocks = new_size.div_ceil(BLOCK_SIZE);
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        let old_leaf = node.extent_root;
        let mut phys = self.phys_of(&node)?;

        if new_blocks < old_blocks {
            let mut free: Vec<u64> = phys.split_off(new_blocks as usize);
            // 缩到 ≤ 4 块才把叶节点还回去；还大于 4 块就得继续用那个叶节点，
            // 先还再复用会让 inode 指着一个位图里已经清掉的块（fsck 报 node-not-in-bitmap）。
            let reusable = if new_blocks > 4 { old_leaf } else { 0 };
            if old_leaf != 0 && reusable == 0 {
                free.push(old_leaf);
            }
            self.free_blocks(&free, &mut pending)?;
            self.body.free_blocks += free.len() as u64;
            let (ext, leaf) = self.fit_extents(&phys, reusable, &mut pending)?;
            node.inline_extents = ext;
            node.extent_root = leaf;
        } else if new_blocks > old_blocks {
            // 旧尾块超出旧 size 的部分清零：扩出来的部分必须是 0，不能带出旧尾巴。
            if old_blocks > 0
                && node.size % BLOCK_SIZE != 0
                && let Some(last) = phys.last().copied()
            {
                let mut plain = self.read_data_block(last)?;
                let tail = (node.size % BLOCK_SIZE) as usize;
                plain[tail..].fill(0);
                pending.push(self.pending_data(last, &plain)?);
            }
            let add = new_blocks - old_blocks;
            let run = self.alloc_run(add, &mut pending)?;
            // 新块必须真的写下去（全 0 密文）：位图置位但没封过的块读出来是 Auth。
            for idx in &run {
                pending.push(self.pending_data(*idx, &[0u8; BS])?);
            }
            self.body.free_blocks -= add;
            phys.extend_from_slice(&run);
            let (ext, leaf) = self.fit_extents(&phys, old_leaf, &mut pending)?;
            node.inline_extents = ext;
            node.extent_root = leaf;
        }
        node.size = new_size;
        node.blocks = new_blocks;
        self.stage_inode(&mut pages, ino, &node)?;
        self.flush_inode_pages(pages, &mut pending)?;
        self.commit(pending)
    }
}

/// 元数据与链接：`chmod` / `chown` / `utimes` / `link` / `symlink`。
///
/// 这几个都只改 inode（`link` 还多改一条目录项），一条事务里提交。
impl Volume {
    fn commit_inode(&mut self, ino: u64, node: &Inode) -> Result<(), MountError> {
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        self.stage_inode(&mut pages, ino, node)?;
        self.flush_inode_pages(pages, &mut pending)?;
        self.commit(pending)
    }

    fn must_exist(&mut self, ino: u64) -> Result<Inode, MountError> {
        if ino >= self.body.inode_count {
            return Err(MountError::NotFound);
        }
        let node = self.read_inode(ino)?;
        // 表槽位被抹成 0 = 这个 inode 没被分配（删过），别当成"模式为 0 的文件"。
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
            return Err(MountError::Format("不能给目录建硬链接"));
        }
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(MountError::Format("名字长度不合法"));
        }
        let pnode = self.read_inode(parent)?;
        if !pnode.is_dir() {
            return Err(MountError::Format("父路径不是目录"));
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
            return Err(MountError::Format("名字长度不合法"));
        }
        if target.is_empty() {
            return Err(MountError::Format("符号链接目标为空"));
        }
        let pnode = self.read_inode(parent)?;
        if !pnode.is_dir() {
            return Err(MountError::Format("父路径不是目录"));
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
            return Err(MountError::Format("不是符号链接"));
        }
        if node.size <= 60 {
            Ok(node.symlink_inline[..node.size as usize].to_vec())
        } else {
            self.read_file(ino)
        }
    }
}

/// 恢复：把 journal 里已提交的事务重放回 home，再清脏标记。
impl Volume {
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
                return Err(MountError::Layout("journal head/tail 跨度超过容量"));
            }
            let mut frames = Vec::new();
            for seq in tail..head {
                let off = frame_offset(self.body.journal_start, self.body.journal_frames, seq);
                let mut raw = [0u8; FRAME_LEN];
                self.file.seek(SeekFrom::Start(off))?;
                self.file.read_exact(&mut raw)?;
                match Frame::decode(&raw, &self.keys.k_mac) {
                    Ok(f) => frames.push(f),
                    // 尾部残缺（崩在写帧中间）：丢掉，剩下已提交的照样重放。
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
        // 序列号推到已重放事务的 commit 之后，下一次 commit 不会复用旧 seq。
        self.body.last_seq = self.body.journal_tail.saturating_sub(1);
        self.body.state &= !STATE_NEEDS_RECOVERY;
        self.write_superblock()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::path::PathBuf;

    use qzsfs_mkfs::{ImageSpec, build};

    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("qzsfs-write-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("vol.img")
    }

    fn fixture(tag: &str) -> (PathBuf, ImageSpec) {
        let path = scratch(tag);
        let spec = ImageSpec::empty_64mib();
        build(&path, &spec).unwrap();
        (path, spec)
    }

    #[test]
    fn put_read_back_and_fsck_clean() {
        let (path, spec) = fixture("put");
        let data = b"hello from the write path\n".to_vec();
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            let ino = vol.put_file(0, "a.txt", &data).unwrap();
            assert_eq!(ino, 1);
            assert!(matches!(
                vol.put_file(0, "a.txt", b"again"),
                Err(MountError::Exists)
            ));
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        assert_eq!(vol.resolve("/a.txt").unwrap(), 1);
        assert_eq!(vol.read_file(1).unwrap(), data);
        let report = vol.fsck().unwrap();
        assert!(
            report.issues.is_empty(),
            "fsck 不该有问题：{:?}",
            report.issues
        );
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn allocator_appends_contiguously() {
        let (path, spec) = fixture("alloc");
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let a = vol.put_file(0, "a.bin", &vec![0x11u8; 16 * BS]).unwrap();
        let b = vol.put_file(0, "b.bin", &vec![0x22u8; 16 * BS]).unwrap();
        let na = vol.read_inode(a).unwrap();
        let pa = vol.phys_of(&na).unwrap();
        let nb = vol.read_inode(b).unwrap();
        let pb = vol.phys_of(&nb).unwrap();
        assert_eq!(pa.len(), 16);
        assert_eq!(pb.len(), 16);
        // 每个文件自己连续，且第二个文件紧接在第一个后面
        assert!(pa.windows(2).all(|w| w[1] == w[0] + 1), "a 不连续：{pa:?}");
        assert!(pb.windows(2).all(|w| w[1] == w[0] + 1), "b 不连续：{pb:?}");
        // 中间可能夹一个 extent 叶节点，但整体必须紧邻，不能回到卷头去重扫
        assert!(pb[0] > pa[15], "b 跑到了 a 前面：{pa:?} {pb:?}");
        assert!(pb[0] - pa[15] <= 4, "a 和 b 之间隔了太多块");
        assert!(vol.fsck().unwrap().issues.is_empty());
        drop(vol);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn freed_hole_is_reused_first() {
        let (path, spec) = fixture("reuse");
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let a = vol.put_file(0, "a.bin", &vec![1u8; 8 * BS]).unwrap();
        let na = vol.read_inode(a).unwrap();
        let pa = vol.phys_of(&na).unwrap();
        vol.unlink(0, "a.bin").unwrap();
        // 新文件应落回刚腾出来的那段，而不是卷尾
        let c = vol.put_file(0, "c.bin", &vec![3u8; 8 * BS]).unwrap();
        let nc = vol.read_inode(c).unwrap();
        let pc = vol.phys_of(&nc).unwrap();
        assert_eq!(pc, pa, "没有复用刚释放的洞");
        assert!(vol.fsck().unwrap().issues.is_empty());
        drop(vol);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn put_multi_block_file_uses_extent_leaf() {
        let (path, spec) = fixture("big");
        // 5 块 = 20480 B，超过 4 条 inline extent，必须走 extent 叶节点
        let data: Vec<u8> = (0..20_480u32).map(|i| (i % 251) as u8).collect();
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            vol.put_file(0, "big.bin", &data).unwrap();
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        let ino = vol.resolve("/big.bin").unwrap();
        let node = vol.read_inode(ino).unwrap();
        assert_ne!(node.extent_root, 0);
        assert_eq!(vol.read_file(ino).unwrap(), data);
        assert!(vol.fsck().unwrap().issues.is_empty());
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn ranged_read_matches_whole_file_and_fills_holes() {
        let (path, spec) = fixture("range");
        let data: Vec<u8> = (0..20_000u32).map(|i| (i % 253) as u8).collect();
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let ino = vol.put_file(0, "r.bin", &data).unwrap();
        let whole = vol.read_file(ino).unwrap();
        for (off, len) in [
            (0u64, 1usize),
            (0, 4096),
            (4095, 4096),
            (10_000, 5000),
            (19_000, 4096),
        ] {
            let got = vol.read_file_range(ino, off, len).unwrap();
            let end = (off as usize + len).min(data.len());
            assert_eq!(got, whole[off as usize..end], "偏移 {off} 长度 {len}");
        }
        // 越过文件尾 → 空
        assert!(vol.read_file_range(ino, 20_000, 100).unwrap().is_empty());
        // 中间挖洞：写远端再读中间，洞必须是零
        vol.write_file_at(ino, 3 * 4096, &[9u8; 4096]).unwrap();
        vol.truncate(ino, 4096).unwrap();
        let mid = vol.read_file_range(ino, 0, 8 * 4096).unwrap();
        assert_eq!(mid.len(), 4096);
        assert!(vol.fsck().unwrap().issues.is_empty());
        drop(vol);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn empty_file_has_no_blocks() {
        let (path, spec) = fixture("empty");
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            vol.put_file(0, "zero.txt", b"").unwrap();
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        assert_eq!(vol.read_file(1).unwrap(), Vec::<u8>::new());
        assert!(vol.fsck().unwrap().issues.is_empty());
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn crash_at_commit_point_is_replayed_by_rw_open() {
        let (path, spec) = fixture("commitpoint");
        let data = vec![0x5Au8; 8192];
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            vol.crash_at = Some(1); // commit 已落盘，home 一个字都没写
            vol.put_file(0, "x.bin", &data).unwrap();
        }
        // 只读开卷必须拒开脏卷（重放要写盘）
        assert!(Volume::open(&path, &spec.passphrase).is_err());
        // 读写开卷自动重放，文件必须完整出现
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        assert_eq!(vol.read_file(1).unwrap(), data);
        assert!(vol.fsck().unwrap().issues.is_empty());
        drop(vol);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn crash_after_journal_is_recovered() {
        let (path, spec) = fixture("crash");
        let data = b"survives a crash".to_vec();
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            vol.put_file_inner(0, "c.txt", &data, true).unwrap();
        }
        // 脏卷：只读打开必须被拒；读写打开自动重放
        assert!(matches!(
            Volume::open(&path, &spec.passphrase),
            Err(MountError::Layout(_))
        ));
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            assert_eq!(vol.resolve("/c.txt").unwrap(), 1);
            assert_eq!(vol.body.journal_head, vol.body.journal_tail);
        }
        // 恢复后内容在
        {
            let mut vol = Volume::recover(&path, &spec.passphrase).unwrap();
            assert_eq!(vol.resolve("/c.txt").unwrap(), 1);
            assert_eq!(vol.read_file(1).unwrap(), data);
            assert_eq!(vol.body.journal_head, vol.body.journal_tail);
            assert_eq!(vol.body.state & STATE_NEEDS_RECOVERY, 0);
            assert!(vol.fsck().unwrap().issues.is_empty());
        }
        // 再开一次，说明恢复是幂等的：建卷 1 个 inode（根），put 之后再恢复，仍只用 2 个
        let vol = Volume::open(&path, &spec.passphrase).unwrap();
        assert_eq!(vol.body.free_inodes, vol.body.inode_count - 2);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn mkdir_put_rmdir_roundtrip() {
        let (path, spec) = fixture("mkdir");
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            let dir = vol.mkdir(0, "docs").unwrap();
            assert!(vol.read_inode(dir).unwrap().is_dir());
            assert_eq!(vol.read_inode(dir).unwrap().nlink, 2);
            assert_eq!(vol.read_inode(0).unwrap().nlink, 3);
            vol.put_file(dir, "a.txt", b"inside docs").unwrap();
            assert!(matches!(vol.rmdir(0, "docs"), Err(MountError::NotEmpty)));
        }
        {
            let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
            let ino = vol.resolve("/docs/a.txt").unwrap();
            assert_eq!(vol.read_file(ino).unwrap(), b"inside docs");
            assert!(vol.fsck().unwrap().issues.is_empty());
        }
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            let dir = vol.resolve("/docs").unwrap();
            vol.unlink(dir, "a.txt").unwrap();
            vol.rmdir(0, "docs").unwrap();
            assert_eq!(vol.read_inode(0).unwrap().nlink, 2);
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        assert!(matches!(vol.resolve("/docs"), Err(MountError::NotFound)));
        assert!(vol.fsck().unwrap().issues.is_empty());
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn big_directory_uses_extent_leaf_and_shrinks_back() {
        let (path, spec) = fixture("bigdir");
        let names: Vec<String> = (0..300).map(|i| format!("f{i:03}")).collect();
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            let dir = vol.mkdir(0, "many").unwrap();
            for name in &names {
                vol.put_file(dir, name, b"x").unwrap();
            }
            let node = vol.read_inode(dir).unwrap();
            assert!(node.data_blocks() > 4, "300 条目录项应超过 4 块");
            assert_ne!(node.extent_root, 0, "超过 4 块必须建 extent 叶节点");
        }
        {
            let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
            let dir = vol.resolve("/many").unwrap();
            assert_eq!(vol.read_dir(dir).unwrap().len(), 302, "300 项 + . + ..");
            assert_eq!(vol.resolve("/many/f299").unwrap(), 301);
            assert_eq!(vol.read_file(301).unwrap(), b"x");
            let report = vol.fsck().unwrap();
            assert!(
                report.issues.is_empty(),
                "fsck 不该有问题：{:?}",
                report.issues
            );
        }
        {
            // 全删掉：目录应缩回 inline（extent 叶节点要还回去，否则 fsck 记泄漏）
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            let dir = vol.resolve("/many").unwrap();
            for name in &names {
                vol.unlink(dir, name).unwrap();
            }
            let node = vol.read_inode(dir).unwrap();
            assert!(node.data_blocks() <= 4, "只剩 . 和 .. 时应缩回 1 块");
            assert_eq!(node.extent_root, 0, "缩回 inline 后叶节点必须清掉");
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        assert!(vol.fsck().unwrap().issues.is_empty());
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn rename_directory_across_parents_rewrites_aad() {
        let (path, spec) = fixture("mvdir");
        let moved;
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            let a = vol.mkdir(0, "a").unwrap();
            let x = vol.mkdir(0, "x").unwrap();
            let f_ino = vol.put_file(a, "f.txt", b"inside a").unwrap();
            moved = a;
            // 同目录改名
            vol.rename(0, "a", 0, "b").unwrap();
            assert_eq!(vol.resolve("/b/f.txt").unwrap(), f_ino);
            // 跨目录移动：目录块 AAD 绑的是它自己的 inode，所以只有 `..` 要改
            vol.rename(0, "b", x, "moved").unwrap();
            assert!(matches!(vol.resolve("/b"), Err(MountError::NotFound)));
            let f = vol.resolve("/x/moved/f.txt").unwrap();
            assert_eq!(vol.read_file(f).unwrap(), b"inside a");
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        let dir = vol.resolve("/x/moved").unwrap();
        assert_eq!(dir, moved);
        let node = vol.read_inode(dir).unwrap();
        assert_eq!(node.nlink, 2);
        assert_eq!(vol.read_dir(dir).unwrap().len(), 3);
        let dotdot = vol
            .read_dir(dir)
            .unwrap()
            .into_iter()
            .find(|e| e.name == b"..")
            .unwrap();
        assert_eq!(dotdot.inode, vol.resolve("/x").unwrap(), ".. 要指向新父");
        // 根目录原本 nlink=2，mk a / mk x 各 +1，搬走 a 之后剩 3
        assert_eq!(vol.read_inode(0).unwrap().nlink, 3, "旧父的 nlink 要减回去");
        let report = vol.fsck().unwrap();
        assert!(
            report.issues.is_empty(),
            "fsck 不该有问题：{:?}",
            report.issues
        );
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn rename_directory_into_itself_is_refused() {
        let (path, spec) = fixture("mvdir-loop");
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            let a = vol.mkdir(0, "a").unwrap();
            let inner = vol.mkdir(a, "in").unwrap();
            assert!(matches!(
                vol.rename(0, "a", inner, "loop"),
                Err(MountError::Format(_))
            ));
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        assert!(vol.resolve("/a/in").is_ok());
        assert!(vol.fsck().unwrap().issues.is_empty());
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn unlink_gives_blocks_back() {
        let (path, spec) = fixture("unlink");
        let free_before;
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            free_before = vol.body.free_blocks;
            vol.put_file(0, "gone.bin", &vec![9u8; 12_000]).unwrap();
            assert!(vol.body.free_blocks < free_before);
        }
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            vol.unlink(0, "gone.bin").unwrap();
            assert_eq!(vol.body.free_blocks, free_before);
            assert!(vol.fsck().unwrap().issues.is_empty());
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        assert!(matches!(
            vol.resolve("/gone.bin"),
            Err(MountError::NotFound)
        ));
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn rename_inside_and_across_dirs() {
        let (path, spec) = fixture("rename");
        let ino;
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            vol.mkdir(0, "a").unwrap();
            vol.mkdir(0, "b").unwrap();
            ino = vol.put_file(0, "one.txt", b"1").unwrap();
            assert_eq!(ino, 3);
        }
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            vol.rename(0, "one.txt", 0, "two.txt").unwrap();
            assert!(matches!(vol.resolve("/one.txt"), Err(MountError::NotFound)));
            assert_eq!(vol.resolve("/two.txt").unwrap(), ino);
            let a = vol.resolve("/a").unwrap();
            vol.rename(0, "two.txt", a, "moved.txt").unwrap();
            let moved = vol.resolve("/a/moved.txt").unwrap();
            assert_eq!(vol.read_file(moved).unwrap(), b"1");
            assert!(vol.fsck().unwrap().issues.is_empty());
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        let moved = vol.resolve("/a/moved.txt").unwrap();
        assert_eq!(vol.read_file(moved).unwrap(), b"1");
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn truncate_grows_and_shrinks() {
        let (path, spec) = fixture("trunc");
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            vol.put_file(0, "t.bin", b"abcdefgh").unwrap();
        }
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            vol.truncate(1, 10_000).unwrap();
            let data = vol.read_file(1).unwrap();
            assert_eq!(data.len(), 10_000);
            assert_eq!(&data[..8], b"abcdefgh");
            assert!(data[8..].iter().all(|b| *b == 0), "增长部分必须是 0");
            assert!(vol.fsck().unwrap().issues.is_empty());
        }
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            vol.truncate(1, 4).unwrap();
            assert_eq!(vol.read_file(1).unwrap(), b"abcd");
            assert!(vol.fsck().unwrap().issues.is_empty());
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        assert_eq!(vol.read_file(1).unwrap(), b"abcd");
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn write_at_offset_overwrites_and_extends() {
        let (path, spec) = fixture("offset");
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            let ino = vol.put_file(0, "w.txt", b"abcdef").unwrap();
            let end = vol.write_file_at(ino, 3, b"XY").unwrap();
            assert_eq!(end, 5);
            assert_eq!(vol.read_file(ino).unwrap(), b"abcXYf");
            let end = vol.write_file_at(ino, 8, b"Z").unwrap();
            assert_eq!(end, 9);
            let got = vol.read_file(ino).unwrap();
            assert_eq!(&got[..6], b"abcXYf");
            assert_eq!(&got[6..8], &[0, 0]);
            assert_eq!(got[8], b'Z');
            let r = vol.fsck().unwrap();
            assert!(r.issues.is_empty(), "{:?}", r.issues);
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        assert_eq!(vol.read_file(1).unwrap().len(), 9);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn write_at_only_touches_the_blocks_it_covers() {
        let (path, spec) = fixture("patchwrite");
        let data: Vec<u8> = (0..12 * 4096u32).map(|i| (i % 241) as u8).collect();
        let ino;
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            ino = vol.put_file(0, "p.bin", &data).unwrap();
            let free_before = vol.body.free_blocks;
            // 不跨块的块内改写：一个块都不该新分配
            let at = 5 * 4096 + 100;
            vol.write_file_at(ino, at, b"XY").unwrap();
            assert_eq!(vol.body.free_blocks, free_before, "原地改写不该分配新块");
            let got = vol.read_file(ino).unwrap();
            assert_eq!(got.len(), data.len(), "原地改写不能改大小");
            assert_eq!(&got[at as usize..at as usize + 2], b"XY");
            assert_eq!(&got[..at as usize], &data[..at as usize]);
            assert_eq!(
                &got[at as usize + 2..],
                &data[at as usize + 2..],
                "除目标字节外一个字节都不能变"
            );
            // 跨块改写
            let at2 = 7 * 4096 - 3;
            vol.write_file_at(ino, at2, b"abcdef").unwrap();
            let got = vol.read_file(ino).unwrap();
            assert_eq!(&got[at2 as usize..at2 as usize + 6], b"abcdef");
            // 跳过一段再写：洞按 0 读，大小到新尾
            let at3 = 20 * 4096 + 7;
            vol.write_file_at(ino, at3, b"tail").unwrap();
            let got = vol.read_file(ino).unwrap();
            assert_eq!(got.len() as u64, at3 + 4);
            assert!(got[15 * 4096..at3 as usize].iter().all(|b| *b == 0));
            assert_eq!(&got[at3 as usize..], b"tail");
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        let report = vol.fsck().unwrap();
        assert!(
            report.issues.is_empty(),
            "fsck 不该有问题：{:?}",
            report.issues
        );
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn truncate_and_write_at_survive_extent_tree_files() {
        let (path, spec) = fixture("bigtrunc");
        // 20 块 = 81920 B，先走 extent 叶节点
        let data: Vec<u8> = (0..20 * 4096u32).map(|i| (i % 253) as u8).collect();
        let ino;
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            ino = vol.put_file(0, "big.bin", &data).unwrap();
            assert_ne!(vol.read_inode(ino).unwrap().extent_root, 0);
            // 缩到 3 块：叶节点要还回去，回到 inline
            vol.truncate(ino, 3 * 4096).unwrap();
            let node = vol.read_inode(ino).unwrap();
            assert_eq!(node.data_blocks(), 3);
            assert_eq!(node.extent_root, 0, "缩回 4 块以内必须清掉叶节点");
            assert_eq!(vol.read_file(ino).unwrap(), data[..3 * 4096]);
            // 再扩到 9 块：重新建叶节点，新块是 0
            vol.truncate(ino, 9 * 4096).unwrap();
            let node = vol.read_inode(ino).unwrap();
            assert_eq!(node.data_blocks(), 9);
            assert_ne!(node.extent_root, 0);
            let got = vol.read_file(ino).unwrap();
            assert_eq!(&got[..3 * 4096], &data[..3 * 4096]);
            assert!(got[3 * 4096..].iter().all(|b| *b == 0), "扩出来的必须是 0");
            // 偏移写到第 7 块（走 extent 树也要能写）
            let tail = vol.write_file_at(ino, 7 * 4096, b"tail").unwrap();
            assert_eq!(tail, 7 * 4096 + 4);
            let got = vol.read_file(ino).unwrap();
            assert_eq!(&got[7 * 4096..7 * 4096 + 4], b"tail");
            // 缩到 8 块：仍 > 4 块，叶节点必须留着**且在位图里**（先还再复用会
            // 让 inode 指着一个已清位的块，fsck 报 node-not-in-bitmap）。
            vol.truncate(ino, 8 * 4096).unwrap();
            let node = vol.read_inode(ino).unwrap();
            assert_eq!(node.data_blocks(), 8);
            assert_ne!(node.extent_root, 0, "还大于 4 块就不能把叶节点还回去");
            assert!(
                vol.fsck().unwrap().issues.is_empty(),
                "缩到 8 块后叶节点必须还在位图里"
            );
            // 缩到 0：块全还，inode 不留 extent
            vol.truncate(ino, 0).unwrap();
            let node = vol.read_inode(ino).unwrap();
            assert_eq!(node.data_blocks(), 0);
            assert_eq!(node.extent_root, 0);
            assert!(node.inline_extents.is_empty());
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        assert_eq!(vol.read_file(ino).unwrap(), Vec::<u8>::new());
        let report = vol.fsck().unwrap();
        assert!(
            report.issues.is_empty(),
            "fsck 不该有问题：{:?}",
            report.issues
        );
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn multi_megabyte_file_is_written_in_chunks() {
        let (path, spec) = fixture("chunked");
        // 2 MiB = 512 块，远超一个事务能装的 128 块
        let data: Vec<u8> = (0..2 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
        let ino;
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            ino = vol.put_file(0, "big.bin", &data).unwrap();
            let node = vol.read_inode(ino).unwrap();
            assert_eq!(node.size, data.len() as u64);
            assert!(node.crtime > 0 && node.mtime > 0, "新建文件必须打上时间戳");
            assert_eq!(
                vol.read_file(ino).unwrap(),
                data,
                "分块写的内容必须逐字节一致"
            );
            // 追加一大段（同样跨事务）
            let extra: Vec<u8> = (0..1024 * 1024u32).map(|i| (i % 97) as u8).collect();
            vol.write_file_at(ino, data.len() as u64, &extra).unwrap();
            let got = vol.read_file(ino).unwrap();
            assert_eq!(got.len(), data.len() + extra.len());
            assert_eq!(&got[data.len()..], &extra[..]);
            // 一次扩到 4 MiB（跨事务扩）
            vol.truncate(ino, 4 * 1024 * 1024).unwrap();
            assert_eq!(vol.read_inode(ino).unwrap().size, 4 * 1024 * 1024);
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        let got = vol.read_file(ino).unwrap();
        assert_eq!(got.len(), 4 * 1024 * 1024);
        assert_eq!(&got[..data.len()], &data[..]);
        assert_eq!(
            &got[data.len()..data.len() + 1024 * 1024],
            &{
                let e: Vec<u8> = (0..1024 * 1024u32).map(|i| (i % 97) as u8).collect();
                e
            }[..]
        );
        assert!(got[data.len() + 1024 * 1024..].iter().all(|b| *b == 0));
        let report = vol.fsck().unwrap();
        assert!(
            report.issues.is_empty(),
            "fsck 不该有问题：{:?}",
            report.issues
        );
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn chmod_chown_utimes_link_and_symlink() {
        let (path, spec) = fixture("meta");
        let long_target = "x".repeat(200);
        let ino;
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            ino = vol.put_file(0, "f.txt", b"body").unwrap();
            vol.chmod(ino, 0o640).unwrap();
            let node = vol.read_inode(ino).unwrap();
            assert_eq!(node.mode, 0o100_640, "类型位不能被 chmod 改掉");
            assert_ne!(node.ctime, 0, "chmod 要更新 ctime");

            vol.chown(ino, Some(1000), Some(100)).unwrap();
            let node = vol.read_inode(ino).unwrap();
            assert_eq!((node.uid, node.gid), (1000, 100));

            vol.utimes(ino, Some(1_234_567), Some(7_654_321)).unwrap();
            let node = vol.read_inode(ino).unwrap();
            assert_eq!((node.atime, node.mtime), (1_234_567, 7_654_321));
            assert_eq!(vol.read_file(ino).unwrap(), b"body", "改元数据不能碰数据");

            // 硬链接：两条目录项指向同一个 inode
            vol.link(0, "g.txt", ino).unwrap();
            assert_eq!(vol.resolve("/g.txt").unwrap(), ino);
            assert_eq!(vol.read_inode(ino).unwrap().nlink, 2);
            vol.unlink(0, "g.txt").unwrap();
            assert_eq!(vol.read_inode(ino).unwrap().nlink, 1);
            assert_eq!(vol.read_file(ino).unwrap(), b"body");
            // 目录不能建硬链接
            let d = vol.mkdir(0, "d").unwrap();
            assert!(matches!(vol.link(0, "d2", d), Err(MountError::Format(_))));

            // 短目标内联、长目标走数据块
            let s1 = vol.symlink(0, "s1", "f.txt").unwrap();
            let s2 = vol.symlink(0, "s2", &long_target).unwrap();
            assert_eq!(vol.read_dir(0).unwrap().len(), 6);
            assert_eq!(vol.readlink(s1).unwrap(), b"f.txt");
            assert_eq!(vol.readlink(s2).unwrap(), long_target.as_bytes());
            assert!(vol.read_inode(s2).unwrap().data_blocks() > 0);
            let short = vol.read_inode(s1).unwrap();
            assert!(short.inline_extents.is_empty() && short.extent_root == 0);
            assert_eq!(vol.read_file(s1).unwrap(), b"f.txt");
        }
        {
            let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
            let s1 = vol.resolve("/s1").unwrap();
            let s2 = vol.resolve("/s2").unwrap();
            assert_eq!(vol.readlink(s1).unwrap(), b"f.txt");
            assert_eq!(vol.readlink(s2).unwrap(), long_target.as_bytes());
        }
        {
            // 删长符号链接要把它的数据块还回去，否则 fsck 记泄漏
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            let s2 = vol.resolve("/s2").unwrap();
            vol.unlink(0, "s2").unwrap();
            assert!(matches!(vol.readlink(s2), Err(MountError::NotFound)));
        }
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        let report = vol.fsck().unwrap();
        assert!(
            report.issues.is_empty(),
            "fsck 不该有问题：{:?}",
            report.issues
        );
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn too_big_file_is_no_space() {
        let (path, spec) = fixture("nospace");
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let huge = vec![0u8; 64 * 1024 * 1024];
        assert!(matches!(
            vol.put_file(0, "huge.bin", &huge),
            Err(MountError::NoSpace)
        ));
        // 失败的写入不能留下半截 inode：卷仍然干净
        let report = vol.fsck().unwrap();
        assert!(report.issues.is_empty(), "{:?}", report.issues);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }
}
