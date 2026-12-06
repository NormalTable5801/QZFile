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
    pub(crate) fn require_rw(&self) -> Result<(), MountError> {
        if self.writable {
            Ok(())
        } else {
            Err(MountError::Format("以只读方式打开，不能写"))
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

    /// 把改动过的位图页写成一串 `Pending`。`before` 是改动前的快照。
    fn bitmap_pending(
        &self,
        start: u64,
        before: &[u8],
        after: &[u8],
        pending: &mut Vec<Pending>,
    ) -> Result<(), MountError> {
        for (p, (b, a)) in before
            .chunks(META_PLAIN_LEN)
            .zip(after.chunks(META_PLAIN_LEN))
            .enumerate()
        {
            if b != a {
                pending.push(self.pending_meta(start + p as u64, a)?);
            }
        }
        Ok(())
    }
}

impl Volume {
    /// 在数据区里找一段连续空闲块并占位。返回数据区序号。
    fn alloc_run(&mut self, n: u64, pending: &mut Vec<Pending>) -> Result<Vec<u64>, MountError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let total = self.body.total_blocks - self.body.data_start;
        if n > total {
            return Err(MountError::NoSpace);
        }
        let start = self.body.block_bitmap_start;
        let pages = self.body.block_bitmap_blocks;
        let before = self.read_bitmap_pages(start, pages, BlockClass::Meta)?;
        let mut after = before.clone();

        let mut best: Option<u64> = None;
        let mut run = 0u64;
        let mut run_start = 0u64;
        for i in 0..total {
            if bit_get(&before, i) {
                run = 0;
                continue;
            }
            if run == 0 {
                run_start = i;
            }
            run += 1;
            if run == n {
                best = Some(run_start);
                break;
            }
        }
        let Some(first) = best else {
            return Err(MountError::NoSpace);
        };
        for i in first..first + n {
            bit_set(&mut after, i);
        }
        self.bitmap_pending(start, &before, &after, pending)?;
        Ok((first..first + n).collect())
    }

    /// 占一个 inode 号。
    fn alloc_inode(&mut self, pending: &mut Vec<Pending>) -> Result<u64, MountError> {
        let start = self.body.inode_bitmap_start;
        let pages = self.body.inode_bitmap_blocks;
        let before = self.read_bitmap_pages(start, pages, BlockClass::Meta)?;
        let mut after = before.clone();
        for i in 0..self.body.inode_count {
            if !bit_get(&before, i) {
                bit_set(&mut after, i);
                self.bitmap_pending(start, &before, &after, pending)?;
                return Ok(i);
            }
        }
        Err(MountError::NoSpace)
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
        mut rows: Vec<([u8; 16], Vec<u8>)>,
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

        // 1. journal
        let start = frame_offset(self.body.journal_start, self.body.journal_frames, base);
        self.write_at(start, &buf)?;
        self.file.sync_all()?;

        // 2. home
        for p in &pending {
            self.apply_write(p)?;
        }
        self.file.sync_all()?;

        // 3. 超级块
        self.body.last_seq = commit_seq;
        self.body.journal_head = commit_seq + 1;
        self.body.journal_tail = commit_seq + 1;
        self.body.write_ops += pending.len() as u64;
        self.write_superblock()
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
        let start = frame_offset(self.body.journal_start, self.body.journal_frames, base);
        self.write_at(start, &buf)?;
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

/// 建文件。
impl Volume {
    /// 在 `parent` 目录下建一个普通文件并写入 `data`，返回新 inode 号。
    ///
    /// M3 的边界（写进 `docs/开工计划.md`）：父目录 ≤ 4 块（不新建 extent 树），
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
        let dir_blocks = pnode.data_blocks();
        if dir_blocks == 0 || dir_blocks > 4 {
            return Err(MountError::Format("父目录块数超出 M3 支持范围（1..=4）"));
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
        let ino = self.alloc_inode(&mut pending)?;
        let mut node = Inode {
            mode: MODE_FILE,
            nlink: 1,
            uid: 0,
            gid: 0,
            size: data.len() as u64,
            blocks: nblocks,
            atime: 0,
            mtime: 0,
            ctime: 0,
            crtime: 0,
            flags: 0,
            generation: 1,
            inline_extents: Vec::new(),
            extent_root: 0,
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

        // 3. 重装父目录
        let mut rows = Vec::new();
        for entry in self.read_dir(parent)? {
            let (key, row) = self.dir_row(parent, generation, &entry.name, entry.inode)?;
            debug_assert_eq!(key, entry.key);
            rows.push((key, row));
        }
        rows.push(self.dir_row(parent, generation, bytes, ino)?);
        let blocks = self.pack_dir(parent, generation, rows)?;
        if blocks.len() > 4 {
            return Err(MountError::Format("目录将超过 4 块，M3 未支持"));
        }
        // 目录块：先复用现有物理块，不够再分配
        let mut phys: Vec<u64> = Vec::new();
        for logic in 0..dir_blocks {
            phys.push(
                self.map_block(&pnode, logic)?
                    .ok_or(MountError::Format("目录有空洞"))?,
            );
        }
        if blocks.len() as u64 > dir_blocks {
            let extra = self.alloc_run(blocks.len() as u64 - dir_blocks, &mut pending)?;
            phys.extend(extra);
        }
        for (i, plain) in blocks.iter().enumerate() {
            pending.push(self.pending_data(phys[i], plain)?);
        }

        // 4. 父目录 inode（inline extent，最多 4 块）
        let mut pnm = pnode.clone();
        pnm.size = blocks.len() as u64 * BLOCK_SIZE;
        pnm.blocks = blocks.len() as u64;
        pnm.inline_extents = (0..blocks.len())
            .map(|i| Extent {
                logic: i as u32,
                phys: u32::try_from(phys[i]).unwrap_or(0),
                len: 1,
            })
            .collect();
        pnm.extent_root = 0;
        self.stage_inode(&mut inode_pages, parent, &pnm)?;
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

/// 恢复：把 journal 里已提交的事务重放回 home，再清脏标记。
impl Volume {
    /// 打开并恢复一个脏卷。干净卷上也安全（只会清一次 `needs_recovery`）。
    pub fn recover(
        path: impl AsRef<std::path::Path>,
        passphrase: &[u8],
    ) -> Result<Self, MountError> {
        let mut vol = Self::open_inner(path, passphrase, true, true)?;
        let head = vol.body.journal_head;
        let tail = vol.body.journal_tail;
        if head > tail {
            if head - tail > vol.body.journal_frames {
                return Err(MountError::Layout("journal head/tail 跨度超过容量"));
            }
            let mut frames = Vec::new();
            for seq in tail..head {
                let off = frame_offset(vol.body.journal_start, vol.body.journal_frames, seq);
                let mut raw = [0u8; FRAME_LEN];
                vol.file.seek(SeekFrom::Start(off))?;
                vol.file.read_exact(&mut raw)?;
                match Frame::decode(&raw, &vol.keys.k_mac) {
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
                vol.apply_write(&p)?;
            }
            vol.file.sync_all()?;
        }
        vol.body.journal_tail = head.max(tail);
        vol.body.journal_head = vol.body.journal_tail;
        vol.body.state &= !STATE_NEEDS_RECOVERY;
        vol.write_superblock()?;
        Ok(vol)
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
    fn crash_after_journal_is_recovered() {
        let (path, spec) = fixture("crash");
        let data = b"survives a crash".to_vec();
        {
            let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
            vol.put_file_inner(0, "c.txt", &data, true).unwrap();
        }
        // 脏卷：读写打开必须被拒
        assert!(matches!(
            Volume::open_rw(&path, &spec.passphrase),
            Err(MountError::Layout(_))
        ));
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
