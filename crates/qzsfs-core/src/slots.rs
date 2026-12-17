// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 密钥槽管理：改密、销毁。
//!
//! 两者的共同点：**只改明文头里的槽区，然后重封两份超级块**。超级块的 tag 覆盖
//! 明文头（AAD），所以动了槽就必须重封体。否则读端第一件事就是 tag 不匹配，
//! 一个刚刚改密成功的卷会被自己的 `fsck` 判成"数据被篡改"。
//!
//! 两条纪律：
//!
//! 1. **改密沿用原来的 Argon2id 参数**。把 256 MiB 悄悄换成 64 MiB 等于降低这个卷的
//!    安全强度，而用户看不出来；参数要改就单独作为一次显式操作，不能夹在改密里。
//! 2. **只动命中的那个槽**。别的槽可能对应别的口令或密钥文件，改密不是"清空重来"。

use std::io::{Read, Seek, SeekFrom, Write};

use qzsfs_crypto::{
    Key, SALT_LEN, SLOT_LEN, open_superblock, seal_slot, seal_superblock, slot_params,
};
use qzsfs_format::header::off;
use qzsfs_format::{BLOCK_SIZE, KEY_SLOTS, PlainHeader};

use crate::volume::{MountError, Volume};

impl Volume {
    /// 改密：用现有 DEK 以新口令重封**命中的那个槽**，两份超级块各自重封。
    ///
    /// 调用前必须已经用旧口令解锁（`Volume::open_rw`），所以这里不再要旧口令——
    /// 再问一次只会多一次 Argon2（256 MiB），安全性不增加。
    pub fn change_passphrase(&mut self, new_pass: &[u8]) -> Result<(), MountError> {
        self.require_writable_slots()?;
        if new_pass.is_empty() {
            return Err(MountError::Format("new passphrase must not be empty"));
        }

        let params = self.current_slot_params()?;
        let mut salt = [0u8; SALT_LEN];
        getrandom::getrandom(&mut salt)
            .map_err(|_| MountError::Format("system randomness is unavailable"))?;
        let slot = seal_slot(&self.dek, new_pass, &salt, params)?;
        let index = self.slot_index;

        self.rewrite_headers(&move |header: &mut [u8; BLOCK_SIZE as usize]| {
            let at = off::KEY_SLOTS + index * SLOT_LEN;
            header[at..at + SLOT_LEN].copy_from_slice(&slot);
        })
    }

    /// 追加一个口令槽：用当前 DEK 与新口令封一个新槽，写进第一个全零槽，再重封两份超级块。
    ///
    /// 已有槽原样保留；返回新槽的编号。8 个槽都占用时返回 `MountError::Format`。
    /// KDF 参数沿用命中槽，新口令与旧口令指向同一份 DEK。
    pub fn add_passphrase_slot(&mut self, new_pass: &[u8]) -> Result<usize, MountError> {
        self.require_writable_slots()?;
        if new_pass.is_empty() {
            return Err(MountError::Format("new passphrase must not be empty"));
        }

        let header = PlainHeader::parse(&self.sb_raw)
            .map_err(|_| MountError::Format("superblock plain header is invalid"))?;
        let index = (0..KEY_SLOTS)
            .find(|i| header.slot(*i).is_some_and(|s| s.iter().all(|b| *b == 0)))
            .ok_or(MountError::Format("all key slots are in use"))?;

        let params = self.current_slot_params()?;
        let mut salt = [0u8; SALT_LEN];
        getrandom::getrandom(&mut salt)
            .map_err(|_| MountError::Format("system randomness is unavailable"))?;
        let slot = seal_slot(&self.dek, new_pass, &salt, params)?;

        self.rewrite_headers(&move |header: &mut [u8; BLOCK_SIZE as usize]| {
            let at = off::KEY_SLOTS + index * SLOT_LEN;
            header[at..at + SLOT_LEN].copy_from_slice(&slot);
        })?;
        Ok(index)
    }

    /// 销毁：清空全部槽，再重封两份超级块。
    ///
    /// 前提是**已经解锁**：DEK 还在内存里，所以还能重封体。写到盘上之后，
    /// 镜像里再没有任何东西能推出这个 DEK：数据不可恢复，但格式仍然合法
    /// （`info` 还能报明文头，解锁一律码 5）。
    pub fn destroy_keys(&mut self) -> Result<(), MountError> {
        self.require_writable_slots()?;
        self.rewrite_headers(&|header: &mut [u8; BLOCK_SIZE as usize]| {
            header[off::KEY_SLOTS..off::KEY_SLOTS + KEY_SLOTS * SLOT_LEN].fill(0);
        })?;
        self.dek = Key::from_bytes([0u8; 32]);
        Ok(())
    }

    fn require_writable_slots(&self) -> Result<(), MountError> {
        if self.writable {
            Ok(())
        } else {
            Err(MountError::ReadOnly)
        }
    }

    /// 读"命中那个槽"的 KDF 参数。改密沿用它，不悄悄降档。
    fn current_slot_params(&self) -> Result<qzsfs_crypto::SlotParams, MountError> {
        let header = PlainHeader::parse(&self.sb_raw)
            .map_err(|_| MountError::Format("superblock plain header is invalid"))?;
        let slot = header
            .slot(self.slot_index)
            .ok_or(MountError::Format("slot index out of range"))?;
        let arr: &[u8; SLOT_LEN] = slot
            .try_into()
            .map_err(|_| MountError::Format("slot length is not 128 B"))?;
        slot_params(arr).map_err(|_| MountError::Format("slot KDF parameters are unreadable"))
    }

    /// 对 A、B 两份超级块各自做一次"改头 + 重封 + 写回"。
    ///
    /// 打不开体的那一份跳过（它本来就不是胜出版本）；但**胜出的那一块必须成功**，
    /// 否则内存里的 `sb_raw` 与盘上不一致，下一次写超级块会把旧槽原样写回去。
    fn rewrite_headers(
        &mut self,
        apply: &dyn Fn(&mut [u8; BLOCK_SIZE as usize]),
    ) -> Result<(), MountError> {
        let mut winner: Option<[u8; BLOCK_SIZE as usize]> = None;

        for block in [0u64, 1u64] {
            let mut raw = [0u8; BLOCK_SIZE as usize];
            self.file.seek(SeekFrom::Start(block * BLOCK_SIZE))?;
            self.file.read_exact(&mut raw)?;

            let Ok(header) = PlainHeader::parse(&raw) else {
                continue;
            };
            if header.validate().is_err() {
                continue;
            }
            let Ok((body, _seq)) = open_superblock(&self.keys.k_meta, &raw) else {
                continue;
            };

            apply(&mut raw);
            let sealed = seal_superblock(&self.keys.k_meta, &raw, &body)?;

            self.file.seek(SeekFrom::Start(block * BLOCK_SIZE))?;
            self.file.write_all(&sealed)?;

            if block == self.sb_block {
                winner = Some(sealed);
            }
        }
        self.file.sync_all()?;

        match winner {
            Some(bytes) => {
                self.sb_raw = bytes;
                Ok(())
            }
            None => Err(MountError::Format(
                "the winning superblock could not be re-sealed; giving up",
            )),
        }
    }
}
