// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 提交：`commit` 走 journal → home → 超级块，含 `apply_write` 与按偏移写。

use super::*;

impl Volume {
    /// 把一组 `Pending` 当成一个事务提交。成功返回时 home 与超级块都已落盘。
    pub(crate) fn commit(&mut self, pending: Vec<Pending>) -> Result<(), MountError> {
        self.require_rw()?;
        if pending.is_empty() {
            return Ok(());
        }
        let frames = pending.len() as u64 + 2;
        if frames > self.body.journal_frames {
            return Err(MountError::Format(
                "journal has too few frames for one transaction",
            ));
        }

        let base = self.body.last_seq + 1;
        let targets: Vec<u64> = pending.iter().map(|p| p.target).collect();
        let mut seq = base;
        let mut buf = Vec::with_capacity(frames as usize * FRAME_LEN);
        let desc =
            Frame::desc(seq, &targets).map_err(|_| MountError::Format("desc does not fit"))?;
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
        // 第 1 次 fsync：journal 帧（含 commit 帧）+ "脏"超级块一起刷。
        //
        // 脏标记必须在这次 fsync 里落下去，否则崩在这里会留下一个"看起来干净、
        // 其实 home 还没写"的卷——只读打开就会拿着过期的元数据继续用。超级块自己
        // 的 fsync 省掉（那次是纯冗余，`journal_tail` 根本没动），两次写一起刷。
        self.body.journal_head = commit_seq + 1;
        self.write_superblock_unsynced()?;
        self.file.sync_all()?;
        #[cfg(test)]
        if self.crash_at == Some(1) {
            self.crash_at = None;
            return Ok(());
        }

        // 第 2 次 fsync（在 `write_superblock` 里）：home 的所有块 + 新超级块一起刷。
        //
        // 这里原本还有一次"写完 journal 就先写超级块 + fsync"，那是纯冗余：那个
        // 超级块只改 `journal_head`（内存里的优化值），`journal_tail` 没动，
        // 恢复扫 journal 本来就从 tail 开始扫、看到 commit 帧就重放。省掉它以后
        // 一个事务 4 次 fsync 变 2 次，写放大与延迟都降一半（P3 的口径）。
        // 顺序仍然安全：崩溃在两次 fsync 之间时，超级块还是旧的 `last_seq`，
        // 重放同一批块是幂等的（写进去的内容完全相同）。
        for p in &pending {
            self.apply_write(p)?;
        }

        self.body.last_seq = commit_seq;
        self.body.journal_head = commit_seq + 1;
        self.body.journal_tail = commit_seq + 1;
        self.body.write_ops += pending.len() as u64;
        let out = self.write_superblock();
        self.blk_bits = None;
        self.ino_bits = None;
        out
    }

    /// 崩溃测试用：只把 journal 帧写下去（连 fsync），不碰 home 与超级块。
    pub(crate) fn journal_only(&mut self, pending: Vec<Pending>) -> Result<(), MountError> {
        let frames = pending.len() as u64 + 2;
        if frames > self.body.journal_frames {
            return Err(MountError::Format(
                "journal has too few frames for one transaction",
            ));
        }
        let base = self.body.last_seq + 1;
        let targets: Vec<u64> = pending.iter().map(|p| p.target).collect();
        let mut seq = base;
        let mut buf = Vec::with_capacity(frames as usize * FRAME_LEN);
        let desc =
            Frame::desc(seq, &targets).map_err(|_| MountError::Format("desc does not fit"))?;
        buf.extend_from_slice(&desc.encode(&self.keys.k_mac));
        seq += 1;
        for p in &pending {
            let f = Frame::data(seq, p.target, p.nonce, &p.sealed);
            buf.extend_from_slice(&f.encode(&self.keys.k_mac));
            seq += 1;
        }
        let commit_seq = seq;
        buf.extend_from_slice(&Frame::commit(commit_seq).encode(&self.keys.k_mac));
        self.write_frames(base, &buf)?;
        self.file.sync_all()?;
        self.body.journal_head = commit_seq + 1;
        self.body.last_seq = commit_seq;
        self.write_superblock()
    }


    /// 把一串 journal 帧连着写出去。
    ///
    /// 之前是"一帧一次 `write_at`"：一个 3 MiB 事务就是 ~750 次 seek+write。
    /// 帧在环里是**连续**的（只在绕回开头时断一次），所以按圈段合并成大块写，
    /// 系统调用数从"帧数"降到"绕圈数+1"。
    fn write_frames(&mut self, base: u64, buf: &[u8]) -> Result<(), MountError> {
        let frames = self.body.journal_frames;
        let total = buf.len() / FRAME_LEN;
        let start = self.body.journal_start;
        let mut done = 0usize;
        while done < total {
            let seq = base + done as u64;
            let pos = (seq % frames) as usize;
            let run = (frames as usize - pos).min(total - done);
            let at = frame_offset(start, frames, seq);
            self.write_at(at, &buf[done * FRAME_LEN..(done + run) * FRAME_LEN])?;
            done += run;
        }
        Ok(())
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

    /// 写超级块但不 fsync：给"这次刷盘要和 journal 帧一起做"的场合用。
    pub(crate) fn write_superblock_unsynced(&mut self) -> Result<(), MountError> {
        let new_seq = self.seq + 1;
        let slot = if new_seq % 2 == 1 { 0 } else { 1 };
        let mut block = self.sb_raw;
        block[off::SB_SEQ..off::SB_SEQ + 8].copy_from_slice(&new_seq.to_le_bytes());
        let nonce = random_nonce()?;
        block[off::SB_NONCE..off::SB_NONCE + 12].copy_from_slice(&nonce);
        let plain = self.body.encode();
        let sealed = qzsfs_crypto::seal_superblock(&self.keys.k_meta, &block, &plain)?;
        self.write_at(slot * BLOCK_SIZE, &sealed)?;
        self.sb_raw = sealed;
        self.seq = new_seq;
        Ok(())
    }

    /// 写超级块并刷盘（绝大多数调用点要的就是这个）。
    pub(crate) fn write_superblock(&mut self) -> Result<(), MountError> {
        self.write_superblock_unsynced()?;
        self.file.sync_all()?;
        Ok(())
    }

    pub(crate) fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), MountError> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(buf)?;
        Ok(())
    }
}
