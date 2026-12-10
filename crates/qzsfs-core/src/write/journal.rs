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
        self.file.sync_all()?;

        let old_tail = self.body.journal_tail;
        self.body.journal_head = commit_seq + 1;
        self.body.journal_tail = old_tail;
        self.write_superblock()?;
        #[cfg(test)]
        if self.crash_at == Some(1) {
            self.crash_at = None;
            return Ok(());
        }

        for p in &pending {
            self.apply_write(p)?;
        }
        self.file.sync_all()?;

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
        for (i, frame) in buf.chunks(FRAME_LEN).enumerate() {
            let seq = base + i as u64;
            let at = frame_offset(self.body.journal_start, self.body.journal_frames, seq);
            self.write_at(at, frame)?;
        }
        self.file.sync_all()?;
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
    pub(crate) fn write_superblock(&mut self) -> Result<(), MountError> {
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

    pub(crate) fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), MountError> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(buf)?;
        Ok(())
    }
}
