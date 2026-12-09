// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 块级基础：写权限检查、位图位操作、时间戳、AAD、把一块封成 `Pending`，以及两张位图的读写。

use super::*;

pub(crate) fn bit_get(buf: &[u8], i: u64) -> bool {
    let byte = (i / 8) as usize;
    byte < buf.len() && buf[byte] & (1 << (i % 8)) != 0
}

pub(crate) fn bit_set(buf: &mut [u8], i: u64) {
    let byte = (i / 8) as usize;
    if byte < buf.len() {
        buf[byte] |= 1 << (i % 8);
    }
}

pub(crate) fn random_nonce() -> Result<[u8; 12], MountError> {
    let mut n = [0u8; 12];
    getrandom::getrandom(&mut n).map_err(|_| MountError::Format("系统随机数不可用"))?;
    Ok(n)
}

impl Volume {
    /// 现在，换算成"1601-01-01 起的 100 ns"（与 inode 时间戳同一口径）。
    pub(crate) fn now_ft(&self) -> u64 {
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

    pub(crate) fn aad(block: u64, class: BlockClass) -> BlockAad {
        BlockAad {
            block_id: block,
            class,
        }
    }

    pub(crate) fn pending_meta(&self, block: u64, plain: &[u8]) -> Result<Pending, MountError> {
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

    pub(crate) fn pending_data(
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

    pub(crate) fn read_bitmap_pages(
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
    pub(crate) fn blk_bits(&mut self) -> Result<&mut Vec<u8>, MountError> {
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

    pub(crate) fn ino_bits(&mut self) -> Result<&mut Vec<u8>, MountError> {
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
    /// 先删掉旧的那份，再按当前副本重铺，否则"先释放再分配"会互相覆盖。
    pub(crate) fn sync_blk_bits(&self, pending: &mut Vec<Pending>) -> Result<(), MountError> {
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

    pub(crate) fn sync_ino_bits(&self, pending: &mut Vec<Pending>) -> Result<(), MountError> {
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
