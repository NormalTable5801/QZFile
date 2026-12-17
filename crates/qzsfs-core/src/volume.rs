// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 开卷与读块（SPEC §3.3 / §10）：这是只读路径的全部入口。

use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use qzsfs_crypto::{
    BlockAad, BlockClass, ImageKeys, Key, META_PLAIN_LEN, dir_key as crypto_dir_key, open_data,
    open_meta, open_slot, open_superblock,
};
use qzsfs_format::body::SuperblockBody;
use qzsfs_format::{BLOCK_SIZE, Layout, PlainHeader, TAG_LEN};

use crate::dir::{DirEntry, parse_dir_block};
use crate::inode::{Extent, Inode};

/// `statfs` 的返回，单位与 `statvfs(3)` 对齐：块数 + 块大小。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatFs {
    pub block_size: u64,
    pub blocks_total: u64,
    pub blocks_free: u64,
    pub inodes_total: u64,
    pub inodes_free: u64,
}

impl StatFs {
    pub fn total_bytes(&self) -> u64 {
        self.blocks_total * self.block_size
    }

    pub fn free_bytes(&self) -> u64 {
        self.blocks_free * self.block_size
    }
}

/// 只读路径的失败原因。**每一条都有独立的处置**，不合并成"挂载失败"。
#[derive(Debug)]
pub enum MountError {
    /// 系统调用失败。
    Io(std::io::Error),
    /// 结构不合法：码 6。
    Format(&'static str),
    /// 解锁失败：口令错或槽被改。码 5。
    Unlock,
    /// 认证失败：块或目录项被改。码 3。
    Auth,
    /// 布局与算术不一致，或两份超级块都不可用。码 6。
    Layout(&'static str),
    /// 路径不存在。
    NotFound,
    /// 容量用尽（码 2，`ENOSPC`）。
    NoSpace,
    /// 目标已存在（码 7，`EEXIST`）。
    Exists,
    /// 目录非空（码 7，`ENOTEMPTY`）。
    NotEmpty,
    /// 该是目录却不是（`ENOTDIR`，码 7）。
    NotDir,
    /// 该是文件却是目录（`EISDIR`，码 7）。
    IsDir,
    /// 只读卷上要求写（码 7；后端映射 `EROFS`）。
    ReadOnly,
}

impl MountError {
    /// 家族退出码（docs/ERRORS.md §1）。
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Io(_) => 2,
            Self::Format(_) | Self::Layout(_) => 6,
            Self::Unlock => 5,
            Self::Auth => 3,
            Self::NotFound => 1,
            Self::NoSpace => 2,
            Self::Exists | Self::NotEmpty | Self::ReadOnly | Self::NotDir | Self::IsDir => 7,
        }
    }
}

impl fmt::Display for MountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "reading the image failed: {e}"),
            Self::Format(m) => write!(f, "invalid structure: {m}"),
            Self::Unlock => write!(
                f,
                "unlock failed: wrong passphrase, or the key slot was modified"
            ),
            Self::Auth => write!(f, "authentication failed: data was tampered with"),
            Self::Layout(m) => write!(f, "layout mismatch: {m}"),
            Self::NotFound => write!(f, "path does not exist"),
            Self::NoSpace => write!(f, "out of space: the volume has no free blocks"),
            Self::Exists => write!(f, "target already exists"),
            Self::NotDir => write!(f, "a path component is not a directory"),
            Self::IsDir => write!(f, "target is a directory"),
            Self::NotEmpty => write!(f, "directory is not empty"),
            Self::ReadOnly => write!(f, "opened read-only; cannot write"),
        }
    }
}

impl std::error::Error for MountError {}

impl From<std::io::Error> for MountError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<qzsfs_crypto::QsError> for MountError {
    fn from(e: qzsfs_crypto::QsError) -> Self {
        match e {
            qzsfs_crypto::QsError::Unlock => Self::Unlock,
            qzsfs_crypto::QsError::Auth => Self::Auth,
            qzsfs_crypto::QsError::Format => Self::Format("rejected by the crypto layer"),
            qzsfs_crypto::QsError::Params => Self::Format("KDF parameters are invalid"),
        }
    }
}

/// 打开后的卷。读路径只读，写路径见 `write.rs`。
#[derive(Debug)]
pub struct Volume {
    pub(crate) file: File,
    /// 胜出超级块的原始 4096 B（写回时要保留密钥槽，只改 seq / nonce / 体）。
    pub(crate) sb_raw: [u8; BLOCK_SIZE as usize],
    /// 是否以读写方式打开。
    pub(crate) writable: bool,
    /// 块位图的工作副本（一次事务内多次分配/释放都改它，最后只写一次页）。
    pub(crate) blk_bits: Option<Vec<u8>>,
    /// inode 位图的工作副本。
    pub(crate) ino_bits: Option<Vec<u8>>,
    /// 仅测试：在指定阶段模拟掉电（1 = commit 已落盘、home 还没写）。
    #[cfg(test)]
    pub(crate) crash_at: Option<u8>,
    /// 上一次分配到的位置（数据区序号）。纯内存提示，不进盘、不影响 fsck：
    /// 顺序写时从这里接着找，块自然连成段，也免了每次都从 0 扫一遍。
    pub(crate) alloc_hint: u64,
    /// 布局（由明文头的 `total_blocks` 反推，已与体逐字段比对过）。
    pub layout: Layout,
    /// 胜出超级块的体。
    pub body: SuperblockBody,
    /// 胜出超级块的 `sb_seq`。
    pub seq: u64,
    /// 镜像 uuid。
    pub image_uuid: [u8; 16],
    pub(crate) keys: ImageKeys,
    /// 数据加密密钥。改密 / 销毁槽要用它重封；只在内存里，出作用域即擦除。
    pub(crate) dek: Key,
    /// 解锁命中的槽下标（0..`KEY_SLOTS`）。改密只动这一个槽，别的槽保持原样。
    pub(crate) slot_index: usize,
    /// 胜出的超级块所在块号（0 = A、1 = B）。改槽之后要同步 `sb_raw`，
    /// 否则下一次写超级块会把旧槽原样写回去、把刚改的口令又"恢复"成旧的。
    pub(crate) sb_block: u64,
}

impl Volume {
    /// 按 SPEC §3.3 的固定顺序开卷。
    ///
    /// `passphrase` 先试 A 的槽、再试 B 的槽；8 个槽里只要有一个解得开就用它。
    pub fn open(path: impl AsRef<Path>, passphrase: &[u8]) -> Result<Self, MountError> {
        Self::open_inner(path, passphrase, false, false)
    }

    /// 读写打开：脏卷先重放 journal 再回来（内核挂载就是这条路）。
    /// 纯只读的 [`Volume::open`] 仍然拒开脏卷，因为重放要写盘。
    pub fn open_rw(path: impl AsRef<Path>, passphrase: &[u8]) -> Result<Self, MountError> {
        let mut vol = Self::open_inner(path, passphrase, true, true)?;
        vol.replay()?;
        Ok(vol)
    }

    pub(crate) fn open_inner(
        path: impl AsRef<Path>,
        passphrase: &[u8],
        writable: bool,
        allow_dirty: bool,
    ) -> Result<Self, MountError> {
        let mut file = open_image_file(path, writable)?;
        let sb_a = read_block_raw(&mut file, 0)?;
        let sb_b = read_block_raw(&mut file, 1)?;

        let ha = valid_header(&sb_a);
        let hb = valid_header(&sb_b);
        if ha.is_none() && hb.is_none() {
            return Err(MountError::Format(
                "neither superblock has a valid plain header",
            ));
        }

        let (uuid, slot_index, dek) =
            unlock_superblocks(&sb_a, &sb_b, ha.as_ref(), hb.as_ref(), passphrase)?;

        if let Some(b) = hb.as_ref()
            && b.image_uuid() != uuid
        {
            return Err(MountError::Layout(
                "the two superblocks disagree on image_uuid",
            ));
        }

        let keys = ImageKeys::derive(&dek, &uuid);
        let (seq, body, header_total_blocks, sb_block) =
            pick_superblock(&sb_a, &sb_b, ha.as_ref(), hb.as_ref(), &keys)?;

        let layout = Layout::from_total_blocks(header_total_blocks)
            .map_err(|_| MountError::Layout("total_blocks does not imply a layout"))?;
        check_layout(&layout, &body)?;
        check_image_len(&file, &layout)?;
        if !allow_dirty {
            check_clean(&body)?;
        }

        let sb_raw = if sb_block == 0 { sb_a } else { sb_b };

        Ok(Self {
            file,
            sb_raw,
            writable,
            blk_bits: None,
            ino_bits: None,
            #[cfg(test)]
            crash_at: None,
            alloc_hint: 0,
            layout,
            body,
            seq,
            image_uuid: uuid,
            keys,
            dek,
            slot_index,
            sb_block,
        })
    }

    fn read_block(&mut self, block: u64) -> Result<[u8; BLOCK_SIZE as usize], MountError> {
        read_block_raw(&mut self.file, block)
    }

    /// 读一个块内封装的元数据块，返回 4068 B 明文。
    pub fn read_meta_block(
        &mut self,
        block: u64,
        class: BlockClass,
    ) -> Result<[u8; META_PLAIN_LEN], MountError> {
        let raw = self.read_block(block)?;
        let aad = BlockAad {
            block_id: block,
            class,
        };
        Ok(open_meta(&self.keys.k_meta, &raw, aad)?)
    }

    /// 读一个数据块（分离区：密文、nonce、tag 三处）。
    pub fn read_data_block(&mut self, index: u64) -> Result<[u8; BLOCK_SIZE as usize], MountError> {
        if index >= self.body.total_blocks {
            return Err(MountError::Format("data block index out of range"));
        }
        let ct = self.read_block(self.body.data_start + index)?;
        let (nb, no) = self.layout.nonce_slot(index);
        let mut nonce = [0u8; 12];
        self.read_at(nb * BLOCK_SIZE + no * 12, &mut nonce)?;
        let (tb, to) = self.layout.tag_slot(index);
        let mut tag = [0u8; TAG_LEN];
        self.read_at(tb * BLOCK_SIZE + to * 16, &mut tag)?;

        let aad = BlockAad {
            block_id: index,
            class: BlockClass::Data,
        };
        Ok(open_data(&self.keys.k_data, &nonce, aad, &ct, &tag)?)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), MountError> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buf)?;
        Ok(())
    }

    /// 读 inode。`ino` 必须 < `inode_count`。
    pub fn read_inode(&mut self, ino: u64) -> Result<Inode, MountError> {
        if ino >= self.body.inode_count {
            return Err(MountError::Format("inode number out of range"));
        }
        let per_block = 15u64;
        let block = self.body.inode_table_start + ino / per_block;
        let slot = (ino % per_block) as usize;
        let plain = self.read_meta_block(block, BlockClass::Meta)?;
        Inode::parse(&plain[slot * 256..slot * 256 + 256])
    }

    /// 列目录。多块目录按逻辑顺序拼起来；`level != 0` 的块一律拒绝。
    pub fn read_dir(&mut self, ino: u64) -> Result<Vec<DirEntry>, MountError> {
        let node = self.read_inode(ino)?;
        if !node.is_dir() {
            return Err(MountError::Format("not a directory"));
        }
        let mut out = Vec::new();
        let mut dir_generation: Option<u32> = None;
        for logic in 0..node.data_blocks() {
            let phys = self.map_block(&node, logic)?;
            let Some(phys) = phys else {
                return Err(MountError::Format("directory has a hole"));
            };
            let plain = self.read_data_block(phys)?;
            let (generation, entries) = parse_dir_block(&plain, &self.keys.k_name, ino)?;
            match dir_generation {
                None => dir_generation = Some(generation),
                Some(g) if g != generation => {
                    return Err(MountError::Format(
                        "directory blocks disagree on dir_generation",
                    ));
                }
                Some(_) => {}
            }
            if !crate::dir::keys_ascending(&entries) {
                return Err(MountError::Format(
                    "directory block entries are not sorted by key",
                ));
            }
            out.extend(entries);
        }
        Ok(out)
    }

    /// 按名查目录项（大小写不敏感，见 §7.1 的 `fold`）。
    pub fn lookup(&mut self, parent: u64, name: &[u8]) -> Result<Option<u64>, MountError> {
        let node = self.read_inode(parent)?;
        if !node.is_dir() {
            return Err(MountError::Format("not a directory"));
        }
        let phys = self
            .map_block(&node, 0)?
            .ok_or(MountError::Format("the first directory block is a hole"))?;
        let plain = self.read_data_block(phys)?;
        let (generation, _) = crate::dir::parse_dir_block(&plain, &self.keys.k_name, parent)?;
        let aad = crate::dir::dir_aad(parent, generation);
        let want = crypto_dir_key(&self.keys.k_name, &aad, name)?;
        for entry in self.read_dir(parent)? {
            if entry.key == want {
                return Ok(Some(entry.inode));
            }
        }
        Ok(None)
    }

    /// 绝对路径 → inode。支持 `.`、`..`、重复斜杠；不跟随符号链接。
    pub fn resolve(&mut self, path: &str) -> Result<u64, MountError> {
        let mut cur = self.body.root_inode;
        let mut stack: Vec<u64> = Vec::new();
        for part in path.split('/') {
            match part {
                "" | "." => continue,
                ".." => {
                    if let Some(prev) = stack.pop() {
                        cur = prev;
                    }
                    continue;
                }
                name => {
                    let next = self
                        .lookup(cur, name.as_bytes())?
                        .ok_or(MountError::NotFound)?;
                    stack.push(cur);
                    cur = next;
                }
            }
        }
        Ok(cur)
    }

    /// `statfs` 口径：容量与可用空间都只算**数据区**（元数据区是固定开销）。
    ///
    /// 与 `free_blocks` 同一口径，M3 的分配器也按这个数判"还能不能写"。
    /// 是否以读写方式打开。
    #[must_use]
    pub fn is_writable(&self) -> bool {
        self.writable
    }

    /// 从卷的 DEK 派生一把用途隔离的子密钥：`HKDF-SHA256(DEK, image_uuid, info)`。
    ///
    /// `info` 由调用方固定为 `qzsfs:v1:*` 形式的常量串，不同用途必须用不同串；
    /// 同一卷同一 `info` 每次得到同一把密钥，与解锁口令无关。
    #[must_use]
    pub fn subkey(&self, info: &[u8]) -> Key {
        qzsfs_crypto::hkdf32(self.dek.as_bytes(), &self.image_uuid, info)
    }

    pub fn statfs(&self) -> StatFs {
        let data_blocks = self.body.total_blocks - self.body.data_start;
        StatFs {
            block_size: 4096,
            blocks_total: data_blocks,
            blocks_free: self.body.free_blocks,
            inodes_total: self.body.inode_count,
            inodes_free: self.body.free_inodes,
        }
    }

    /// 读整个文件（inode 的 `size` 字节）。稀疏洞读成 0。
    pub fn read_file(&mut self, ino: u64) -> Result<Vec<u8>, MountError> {
        let node = self.read_inode(ino)?;
        if node.is_dir() {
            return Err(MountError::Format("is a directory, not a file"));
        }
        if node.is_symlink() && node.size <= 60 {
            return Ok(node.symlink_inline[..node.size as usize].to_vec());
        }
        let mut out = vec![0u8; node.size as usize];
        let extents = self.collect_extents(&node)?;
        for ext in &extents {
            for i in 0..u64::from(ext.len) {
                let logic = u64::from(ext.logic) + i;
                let start = logic * BLOCK_SIZE;
                if start >= node.size {
                    break;
                }
                let block = self.read_data_block(ext.map(logic))?;
                let end = (start + BLOCK_SIZE).min(node.size);
                let n = (end - start) as usize;
                out[start as usize..start as usize + n].copy_from_slice(&block[..n]);
            }
        }
        Ok(out)
    }

    /// 读文件的任意一段（不整文件读）。没有 extent 覆盖的地方给零，超出 size 的截掉。
    ///
    /// FUSE 的 `read` 走这里：内核一次只要 4–128 KiB，没必要为了它把整个文件解一遍。
    pub fn read_file_range(
        &mut self,
        ino: u64,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, MountError> {
        let node = self.read_inode(ino)?;
        if node.is_dir() {
            return Err(MountError::Format("is a directory, not a file"));
        }
        if offset >= node.size || len == 0 {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(len as u64).min(node.size);
        if node.is_symlink() && node.size <= 60 {
            return Ok(node.symlink_inline[offset as usize..end as usize].to_vec());
        }
        let mut out = vec![0u8; (end - offset) as usize];
        let first = offset / BLOCK_SIZE;
        let last = (end - 1) / BLOCK_SIZE;
        let extents = self.collect_extents(&node)?;
        for logic in first..=last {
            let Some(phys) = extents
                .iter()
                .find(|e| e.covers(logic))
                .map(|e| e.map(logic))
            else {
                continue; // 洞：保持零
            };
            let block = self.read_data_block(phys)?;
            let block_start = logic * BLOCK_SIZE;
            let copy_start = offset.max(block_start);
            let copy_end = end.min(block_start + BLOCK_SIZE);
            out[(copy_start - offset) as usize..(copy_end - offset) as usize].copy_from_slice(
                &block[(copy_start - block_start) as usize..(copy_end - block_start) as usize],
            );
        }
        Ok(out)
    }

    /// 逻辑块 → 数据区序号；没有覆盖就是洞。
    pub fn map_block(&mut self, node: &Inode, logic: u64) -> Result<Option<u64>, MountError> {
        let extents = self.collect_extents(node)?;
        let at = extents.partition_point(|e| u64::from(e.logic) <= logic);
        if at == 0 {
            return Ok(None);
        }
        let ext = &extents[at - 1];
        Ok(ext.covers(logic).then(|| ext.map(logic)))
    }

    /// 汇总 inline extent 与 extent 树。树只走一层叶子（内部节点递归）。
    pub fn collect_extents(&mut self, node: &Inode) -> Result<Vec<Extent>, MountError> {
        let mut out = node.inline_extents.clone();
        if node.extent_root != 0 {
            out.extend(self.read_extent_tree(node.extent_root, 0)?);
        }
        out.sort_by_key(|e| e.logic);
        Ok(out)
    }

    fn read_extent_tree(&mut self, phys: u64, depth: u8) -> Result<Vec<Extent>, MountError> {
        if depth > 8 {
            return Err(MountError::Format("extent tree is too deep"));
        }
        let block = self.read_data_block(phys)?;
        let level = block[0];
        let count = u16::from_le_bytes([block[2], block[3]]) as usize;
        let mut out = Vec::new();
        if level == 0 {
            if count > 255 || 16 + count * 16 > BLOCK_SIZE as usize {
                return Err(MountError::Format("extent leaf count out of range"));
            }
            for i in 0..count {
                let at = 16 + i * 16;
                let logic = u32::from_le_bytes(block[at..at + 4].try_into().unwrap_or([0; 4]));
                let p = u32::from_le_bytes(block[at + 4..at + 8].try_into().unwrap_or([0; 4]));
                let len = u32::from_le_bytes(block[at + 8..at + 12].try_into().unwrap_or([0; 4]));
                if len == 0 {
                    return Err(MountError::Format("extent length is 0"));
                }
                out.push(Extent {
                    logic,
                    phys: p,
                    len,
                });
            }
        } else {
            if count > 255 || 16 + count * 16 > BLOCK_SIZE as usize {
                return Err(MountError::Format(
                    "extent interior node count out of range",
                ));
            }
            for i in 0..count {
                let at = 16 + i * 16;
                let child = u64::from_le_bytes(block[at + 4..at + 12].try_into().unwrap_or([0; 8]));
                out.extend(self.read_extent_tree(child, depth + 1)?);
            }
        }
        Ok(out)
    }
}

fn check_layout(layout: &Layout, body: &SuperblockBody) -> Result<(), MountError> {
    let pairs: [(&str, u64, u64); 16] = [
        ("inode_count", layout.inode_count, body.inode_count),
        (
            "inode_bitmap_start",
            layout.inode_bitmap_start,
            body.inode_bitmap_start,
        ),
        (
            "inode_bitmap_blocks",
            layout.inode_bitmap_blocks,
            body.inode_bitmap_blocks,
        ),
        (
            "block_bitmap_start",
            layout.block_bitmap_start,
            body.block_bitmap_start,
        ),
        (
            "block_bitmap_blocks",
            layout.block_bitmap_blocks,
            body.block_bitmap_blocks,
        ),
        (
            "inode_table_start",
            layout.inode_table_start,
            body.inode_table_start,
        ),
        (
            "inode_table_blocks",
            layout.inode_table_blocks,
            body.inode_table_blocks,
        ),
        ("journal_start", layout.journal_start, body.journal_start),
        ("journal_blocks", layout.journal_blocks, body.journal_blocks),
        ("journal_frames", layout.journal_frames, body.journal_frames),
        (
            "nonce_area_start",
            layout.nonce_area_start,
            body.nonce_area_start,
        ),
        (
            "nonce_area_blocks",
            layout.nonce_area_blocks,
            body.nonce_area_blocks,
        ),
        ("tag_area_start", layout.tag_area_start, body.tag_area_start),
        (
            "tag_area_blocks",
            layout.tag_area_blocks,
            body.tag_area_blocks,
        ),
        ("data_start", layout.data_start, body.data_start),
        ("total_blocks", layout.total_blocks, body.total_blocks),
    ];
    for (name, want, got) in pairs {
        if want != got {
            let _ = name;
            return Err(MountError::Layout(
                "the body's region parameters disagree with the arithmetic in §2",
            ));
        }
    }
    if body.free_blocks > body.total_blocks {
        return Err(MountError::Layout("free_blocks exceeds total_blocks"));
    }
    if body.root_inode >= body.inode_count {
        return Err(MountError::Layout("root_inode out of range"));
    }
    Ok(())
}

fn unlock_any(
    _block: &[u8; BLOCK_SIZE as usize],
    header: &PlainHeader<'_>,
    passphrase: &[u8],
) -> Option<(usize, Key)> {
    for i in 0..qzsfs_format::KEY_SLOTS {
        let Some(slot) = header.slot(i) else { continue };
        if slot[0] != 0 {
            continue; // 只处理口令槽；密钥文件槽要等 keyfile 支持
        }
        let arr: [u8; 128] = slot.try_into().ok()?;
        if let Ok(dek) = open_slot(&arr, passphrase) {
            return Some((i, dek));
        }
    }
    None
}

fn read_block_raw(file: &mut File, block: u64) -> Result<[u8; BLOCK_SIZE as usize], MountError> {
    file.seek(SeekFrom::Start(block * BLOCK_SIZE))?;
    let mut buf = [0u8; BLOCK_SIZE as usize];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn open_image_file(path: impl AsRef<Path>, writable: bool) -> Result<File, MountError> {
    if writable {
        Ok(std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?)
    } else {
        Ok(File::open(path)?)
    }
}

/// 明文头解析 + 校验，任一失败都视作这一块头不可用。
fn valid_header(raw: &[u8; BLOCK_SIZE as usize]) -> Option<PlainHeader<'_>> {
    PlainHeader::parse(raw)
        .ok()
        .filter(|h| h.validate().is_ok())
}

/// 解锁：先 A 后 B，8 个槽里第一个解得开的就是它。
fn unlock_superblocks(
    sb_a: &[u8; BLOCK_SIZE as usize],
    sb_b: &[u8; BLOCK_SIZE as usize],
    ha: Option<&PlainHeader<'_>>,
    hb: Option<&PlainHeader<'_>>,
    passphrase: &[u8],
) -> Result<([u8; 16], usize, Key), MountError> {
    for (raw, header) in [(sb_a, ha), (sb_b, hb)] {
        let Some(h) = header else { continue };
        if let Some((slot_index, dek)) = unlock_any(raw, h, passphrase) {
            return Ok((h.image_uuid(), slot_index, dek));
        }
    }
    Err(MountError::Unlock)
}

/// 两块超级块都试解体，取 seq 最大的那块。都解不开就是认证失败。
fn pick_superblock(
    sb_a: &[u8; BLOCK_SIZE as usize],
    sb_b: &[u8; BLOCK_SIZE as usize],
    ha: Option<&PlainHeader<'_>>,
    hb: Option<&PlainHeader<'_>>,
    keys: &ImageKeys,
) -> Result<(u64, SuperblockBody, u64, u64), MountError> {
    let mut candidates: Vec<(u64, SuperblockBody, u64, u64)> = Vec::new();
    for (block, header) in [(0u64, ha), (1u64, hb)] {
        let Some(h) = header else { continue };
        let raw = if block == 0 { sb_a } else { sb_b };
        let Ok((body_plain, seq)) = open_superblock(&keys.k_meta, raw) else {
            continue;
        };
        let body = SuperblockBody::parse(&body_plain).map_err(|e| {
            MountError::Format(match e {
                qzsfs_format::BodyError::NonZeroReserved => {
                    "superblock body reserved area is non-zero"
                }
                qzsfs_format::BodyError::UndefinedStateBit => {
                    "superblock body state has undefined bits"
                }
                qzsfs_format::BodyError::BadLabel => "superblock body volume label is invalid",
            })
        })?;
        candidates.push((seq, body, h.total_blocks(), block));
    }
    if candidates.is_empty() {
        return Err(MountError::Auth);
    }
    candidates.sort_by_key(|c| c.0);
    candidates.pop().ok_or(MountError::Auth)
}

/// 镜像长度必须够：截断的镜像能读出前两块，但后面每一次读都会撞 EOF，
/// 那不是"卷坏了某一块"，而是整卷不可用：在开卷处一次拒掉（码 6）。
fn check_image_len(file: &File, layout: &Layout) -> Result<(), MountError> {
    let expected = layout.image_blocks * BLOCK_SIZE;
    if image_len(file)? < expected {
        return Err(MountError::Format(
            "image is shorter than expected; it looks truncated",
        ));
    }
    Ok(())
}

/// 镜像的字节长度。
///
/// `stat` 对**块设备**返回 `st_size = 0`（大小在内核的 gendisk 里，不在 inode 里），
/// 所以卷放在裸分区 / 块设备上时，只信 `metadata().len()` 会把一个完好的卷判成
/// "截断"。这里在长度为 0 时补一次 `SEEK_END`：对块设备它问的是设备容量，
/// 对普通文件它返回同一个数，两条路给出同一个答案。
pub fn image_len(file: &File) -> Result<u64, MountError> {
    let len = file.metadata()?.len();
    if len != 0 {
        return Ok(len);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if file.metadata()?.file_type().is_block_device() {
            let mut probe = file.try_clone()?;
            return Ok(probe.seek(SeekFrom::End(0))?);
        }
    }
    Ok(0)
}

/// 没拿 allow_dirty 时，needs_recovery 或 journal 未清空都拒挂。
fn check_clean(body: &SuperblockBody) -> Result<(), MountError> {
    if body.state & qzsfs_format::body::STATE_NEEDS_RECOVERY != 0 {
        return Err(MountError::Layout(
            "the volume is marked needs_recovery; run recover before mounting",
        ));
    }
    if body.journal_head != body.journal_tail {
        return Err(MountError::Layout(
            "journal is not empty (head≠tail); run recover first",
        ));
    }
    Ok(())
}
