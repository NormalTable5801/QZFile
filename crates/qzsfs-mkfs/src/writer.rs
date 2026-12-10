// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 落盘：按阶段写租约、位图、inode 表、数据区、超级块。

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::Path;

use qzsfs_crypto::{BlockAad, BlockClass, ImageKeys, seal_data, seal_meta, seal_superblock};
use qzsfs_device::fs::{Alloc, Sparse, allocated_bytes, mark_sparse};
use qzsfs_format::header::{HeaderDraft, off};
use qzsfs_format::{BLOCK_SIZE, Layout};

use crate::encode::{
    encode_body, encode_dir, encode_extent_leaf, encode_file_inode, encode_inode, encode_root_inode,
};
use crate::error::MkfsError;
use crate::material::{count_write_ops, derive_material, derive_nonce};
use crate::plan::{DataPlan, InodePlan, pack_directories, place_data, plan_inodes};
use crate::spec::{ImageReport, ImageSpec};
use crate::{BODY_PLAIN, DirPages, Page, ROOT_INODE};

/// 建卷。`path` 会被截断重写；返回的镜像长度 = `layout.image_bytes()`。
///
/// 分配顺序是确定的：数据区序号 0 归根目录，之后按 `spec.files` 顺序连续铺。
pub fn build(path: &Path, spec: &ImageSpec) -> Result<ImageReport, MkfsError> {
    if !spec.dirs.is_empty() {
        return build_tree(path, spec);
    }
    if spec.label.len() > 64 {
        return Err(MkfsError::LabelTooLong);
    }
    let layout = Layout::from_total_blocks(spec.total_blocks).map_err(MkfsError::Layout)?;

    // 先把分配算清楚（不落盘），因为 write_ops 要进超级块。
    let file_blocks: Vec<u64> = spec
        .files
        .iter()
        .map(|f| (f.data.len() as u64).div_ceil(BLOCK_SIZE))
        .collect();
    let used_data_blocks = 1 + file_blocks.iter().sum::<u64>();
    let inodes_used = 1 + spec.files.len() as u64;
    if used_data_blocks > layout.total_blocks {
        return Err(MkfsError::Layout(qzsfs_format::LayoutError::Overflow));
    }
    if inodes_used > layout.inode_count {
        return Err(MkfsError::Layout(qzsfs_format::LayoutError::Overflow));
    }
    let write_ops = count_write_ops(inodes_used, used_data_blocks);

    let material = derive_material(spec)?;
    let keys = &material.keys;

    let body = encode_body(
        &layout,
        &spec.label,
        write_ops,
        spec.created_at,
        // free_blocks 只数**数据区**：位图覆盖的正是 data_start..total_blocks，
        // 元数据区与超级块是固定开销，不参与"还剩多少块可写"。
        layout.total_blocks - layout.data_start - used_data_blocks,
        layout.inode_count - inodes_used,
    )?;

    let cleanup = CleanupOnDrop::new(path);
    let mut img = open_image(path, &layout)?;
    write_lease(&mut img, keys, spec, &layout)?;
    write_bitmaps(&mut img, keys, spec, &layout, inodes_used, used_data_blocks)?;

    // inode 0 = 根目录，1..=n = 各文件；数据区序号 0 留给根目录。
    let mut extents: Vec<(u64, u64)> = Vec::new(); // (phys, len)
    let mut cursor = 1u64;
    for len in &file_blocks {
        extents.push((cursor, *len));
        cursor += *len;
    }
    let mut raw_inodes = Vec::with_capacity(inodes_used as usize);
    raw_inodes.push(encode_root_inode());
    for (i, f) in spec.files.iter().enumerate() {
        raw_inodes.push(encode_file_inode(f, extents[i].0, extents[i].1));
    }
    debug_assert_eq!(raw_inodes.len() as u64, inodes_used);
    write_inode_table(&mut img, keys, spec, &layout, &raw_inodes, inodes_used)?;
    write_files_area(&mut img, keys, spec, &extents)?;
    write_superblocks(
        &mut img,
        keys,
        spec,
        &layout,
        &body,
        material.image_uuid,
        &material.slot,
    )?;

    let img = img.finish()?;
    cleanup.defuse();
    Ok(ImageReport {
        layout,
        image_bytes: layout.image_bytes(),
        write_ops,
        image_uuid: material.image_uuid,
        blocks_written: img.written,
        sparse: img.sparse,
        effective_sparse: img.effective_sparse,
    })
}

pub(crate) fn write_data_block(
    img: &mut Image,
    keys: &ImageKeys,
    index: u64,
    plain: &Page,
    seed: &[u8; 32],
) -> Result<(), MkfsError> {
    let aad = BlockAad {
        block_id: index,
        class: BlockClass::Data,
    };
    let nonce = derive_nonce(seed, &format!("nonce:data:{index}"));
    let (ct, tag) = seal_data(&keys.k_data, &nonce, aad, plain)?;
    let layout_data_start = img.data_start;
    img.put(layout_data_start + index, &ct)?;
    // nonce_slot / tag_slot 给的是"页块号 + 页内**索引**"，字节偏移要乘 12 / 16。
    let (nb, no) = img.layout.nonce_slot(index);
    img.put_raw(nb * BLOCK_SIZE + no * 12, &nonce)?;
    let (tb, to) = img.layout.tag_slot(index);
    img.put_raw(tb * BLOCK_SIZE + to * 16, &tag)?;
    Ok(())
}

/// 落盘器：按块 / 按字节写，记录真正写过的块数。
pub(crate) struct Image {
    pub(crate) out: BufWriter<File>,
    pub(crate) written: u64,
    /// 只给数据块算 nonce/tag 区间用，不参与写入地址。
    pub(crate) layout: Layout,
    /// 数据区起始块。
    pub(crate) data_start: u64,
    /// 打开文件时拿到的稀疏语义；随 `ImageReport` 交回调用方。
    pub(crate) sparse: Sparse,
    /// 稀疏**是否真的生效**（实测，不是"我们调用了"）。
    ///
    /// `Sparse::Applied` 只说明平台调用没报错：Linux 上根本不调用任何东西
    /// （`ftruncate` 理应有洞），Windows 上只是置了个标志位。真正留没留住洞，
    /// 只有问文件系统自己才知道——`hpvs_fs`、部分 SMB 共享、exFAT 都会在
    /// `set_len` / `SetEndOfFile` 时直接分配簇，而 `mark_sparse` 一声不吭。
    /// 这个字段是 `create` / `doctor` 警告用户的唯一依据。
    pub(crate) effective_sparse: bool,
}

/// 建卷中途失败时的现场清理：成功才 `defuse()`，否则 `Drop` 把半成品删掉。
///
/// 不清理是硬伤：`create --size 1T` 会先把文件拉到 1 TiB，满盘时 ENOSPC 退出，
/// 用户目录里就留下一个几乎等于标称容量的空文件——比失败本身更难解释。
struct CleanupOnDrop<'a> {
    path: &'a Path,
    armed: bool,
}

impl<'a> CleanupOnDrop<'a> {
    fn new(path: &'a Path) -> Self {
        Self { path, armed: true }
    }

    /// 报告已经拿到，落盘是完整的——撤销清理。
    fn defuse(mut self) {
        self.armed = false;
    }
}

impl Drop for CleanupOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            // 删不掉也只能算了：原始错误已经在往上抛，这里再 panic 会盖掉它。
            let _ = std::fs::remove_file(self.path);
        }
    }
}

pub(crate) struct Finished {
    pub(crate) written: u64,
    /// 见 [`Image::effective_sparse`]。
    pub(crate) effective_sparse: bool,
    /// 从 `Image` 原样带过来：`finish` 之后 `Image` 就没了，
    /// 但报告里必须留下"这个文件到底稀疏没稀疏"。
    pub(crate) sparse: Sparse,
}

impl Image {
    pub(crate) fn put(&mut self, block_no: u64, data: &[u8]) -> std::io::Result<()> {
        self.out.seek(SeekFrom::Start(block_no * BLOCK_SIZE))?;
        self.out.write_all(data)?;
        self.written += 1;
        Ok(())
    }

    pub(crate) fn put_raw(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        self.out.seek(SeekFrom::Start(offset))?;
        self.out.write_all(data)?;
        Ok(())
    }

    pub(crate) fn finish(mut self) -> std::io::Result<Finished> {
        self.out.flush()?;
        self.out.get_ref().sync_all()?;
        Ok(Finished {
            written: self.written,
            effective_sparse: self.effective_sparse,
            sparse: self.sparse,
        })
    }
}

pub(crate) fn open_image(path: &Path, layout: &Layout) -> Result<Image, MkfsError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    // 顺序是硬的：先置稀疏，再拉长。
    //
    // 反过来（先 set_len 再置位）在 NTFS 上不会归还已经分配的簇，等于白做。
    // 失败不中止建卷：卷本身仍然可用，只是物理占用会等于标称容量——
    // 这个事实必须随 `ImageReport.sparse` 交回去，由 CLI / doctor 说给用户听。
    let sparse = mark_sparse(&file);
    file.set_len(layout.image_bytes())?;
    // 实测：拉长之后、写第一个块之前，问一次文件系统"你到底分配了多少"。
    //
    // 支持稀疏的宿主此时应当是 0；不支持的宿主已经是满额。1/4 是个宽松的线
    // （实测空 8 GiB 卷在支持稀疏的 Linux 上占 0，在 hpvs_fs 上占 100%）。
    // 读不到分配量时退回"平台调用是否成功"这个弱判据，并如实标成 Unknown 语义。
    let effective_sparse = match allocated_bytes(&file) {
        Alloc::Known(bytes) => bytes.saturating_mul(4) < layout.image_bytes(),
        Alloc::Unsupported => sparse.is_sparse(),
    };
    Ok(Image {
        out: BufWriter::new(file),
        written: 0,
        layout: *layout,
        data_start: layout.data_start,
        sparse,
        effective_sparse,
    })
}

/// 租约块：明文全零，整体加密，免得"全零"本身成为信号。
pub(crate) fn write_lease(
    img: &mut Image,
    keys: &ImageKeys,
    spec: &ImageSpec,
    layout: &Layout,
) -> Result<(), MkfsError> {
    let lease = seal_meta(
        &keys.k_meta,
        &derive_nonce(&spec.seed, "nonce:lease"),
        BlockAad {
            block_id: layout.lease_block,
            class: BlockClass::Lease,
        },
        &[0u8; qzsfs_crypto::META_PLAIN_LEN],
    )?;
    img.put(layout.lease_block, &lease)?;
    Ok(())
}

/// 两张位图：按页填，末页补零。整张都要封，只封第一页的话后面几页读回来是 Auth。
pub(crate) fn write_bitmaps(
    img: &mut Image,
    keys: &ImageKeys,
    spec: &ImageSpec,
    layout: &Layout,
    inodes_used: u64,
    used_data_blocks: u64,
) -> Result<(), MkfsError> {
    for (start, pages, used, tag) in [
        (
            layout.inode_bitmap_start,
            layout.inode_bitmap_blocks,
            inodes_used,
            "inode-bitmap",
        ),
        (
            layout.block_bitmap_start,
            layout.block_bitmap_blocks,
            used_data_blocks,
            "block-bitmap",
        ),
    ] {
        for page in 0..pages {
            let mut payload = [0u8; qzsfs_crypto::META_PLAIN_LEN];
            let base = page * 4068 * 8;
            for bit in 0..4068 * 8 {
                let i = base + bit;
                if i >= used {
                    break;
                }
                payload[(bit / 8) as usize] |= 1 << (bit % 8);
            }
            let block = start + page;
            let sealed = seal_meta(
                &keys.k_meta,
                &derive_nonce(&spec.seed, &format!("nonce:{tag}:{page}")),
                BlockAad {
                    block_id: block,
                    class: BlockClass::Meta,
                },
                &payload,
            )?;
            img.put(block, &sealed)?;
        }
    }
    Ok(())
}

/// 按编号顺序生成 inode 明文：0 根、1..=D 目录、其后文件。
pub(crate) fn inode_images(
    spec: &ImageSpec,
    plan: &InodePlan,
    data: &DataPlan,
    root_blocks: &[Page],
    dir_blocks: &[DirPages],
) -> Vec<[u8; 256]> {
    let dir_count = spec.dirs.len() as u64;
    let mut raw: Vec<[u8; 256]> = Vec::with_capacity(plan.inodes_used as usize);
    let root_ext: Vec<(u64, u64)> = if data.root_node == 0 {
        vec![(data.root_phys, root_blocks.len() as u64)]
    } else {
        Vec::new()
    };
    raw.push(encode_inode(
        0o40_755,
        u16::try_from(2 + dir_count).unwrap_or(u16::MAX),
        (root_blocks.len() as u64) * BLOCK_SIZE,
        root_blocks.len() as u64,
        &root_ext,
        data.root_node,
    ));
    for (d, _dir) in spec.dirs.iter().enumerate() {
        let b = dir_blocks[d].len() as u64;
        let ext: Vec<(u64, u64)> = if data.dir_nodes[d] == 0 {
            vec![(data.dir_phys[d], b)]
        } else {
            Vec::new()
        };
        raw.push(encode_inode(
            0o40_755,
            2,
            b * BLOCK_SIZE,
            b,
            &ext,
            data.dir_nodes[d],
        ));
    }
    for (d, dir) in spec.dirs.iter().enumerate() {
        for (f, file) in dir.files.iter().enumerate() {
            let blocks = (file.data.len() as u64).div_ceil(BLOCK_SIZE);
            let ext: Vec<(u64, u64)> = if blocks == 0 {
                Vec::new()
            } else {
                vec![(data.file_phys[d][f], blocks)]
            };
            raw.push(encode_inode(
                file.mode,
                1,
                file.data.len() as u64,
                blocks,
                &ext,
                0,
            ));
        }
    }
    raw
}

/// 每页 15 个 inode，整张表都要封。
pub(crate) fn write_inode_table(
    img: &mut Image,
    keys: &ImageKeys,
    spec: &ImageSpec,
    layout: &Layout,
    raw_inodes: &[[u8; 256]],
    inodes_used: u64,
) -> Result<(), MkfsError> {
    for page in 0..layout.inode_table_blocks {
        let mut payload = [0u8; qzsfs_crypto::META_PLAIN_LEN];
        for slot in 0..15u64 {
            let ino = page * 15 + slot;
            if ino >= inodes_used {
                break;
            }
            let at = (slot as usize) * 256;
            payload[at..at + 256].copy_from_slice(&raw_inodes[ino as usize]);
        }
        let block = layout.inode_table_start + page;
        let sealed = seal_meta(
            &keys.k_meta,
            &derive_nonce(&spec.seed, &format!("nonce:inode-table:{page}")),
            BlockAad {
                block_id: block,
                class: BlockClass::Meta,
            },
            &payload,
        )?;
        img.put(block, &sealed)?;
    }
    Ok(())
}

/// 数据区：目录块 → 目录 extent 节点 → 文件块。
pub(crate) fn write_data_area(
    img: &mut Image,
    keys: &ImageKeys,
    spec: &ImageSpec,
    data: &DataPlan,
    root_blocks: &[Page],
    dir_blocks: &[DirPages],
) -> Result<(), MkfsError> {
    for (i, block) in root_blocks.iter().enumerate() {
        write_data_block(img, keys, data.root_phys + i as u64, block, &spec.seed)?;
    }
    if data.root_node != 0 {
        let node = encode_extent_leaf(data.root_phys, root_blocks.len() as u64);
        write_data_block(img, keys, data.root_node, &node, &spec.seed)?;
    }
    for (d, blocks) in dir_blocks.iter().enumerate() {
        for (i, block) in blocks.iter().enumerate() {
            write_data_block(img, keys, data.dir_phys[d] + i as u64, block, &spec.seed)?;
        }
        if data.dir_nodes[d] != 0 {
            let node = encode_extent_leaf(data.dir_phys[d], blocks.len() as u64);
            write_data_block(img, keys, data.dir_nodes[d], &node, &spec.seed)?;
        }
    }
    for (d, dir) in spec.dirs.iter().enumerate() {
        for (f, file) in dir.files.iter().enumerate() {
            if file.data.is_empty() {
                continue;
            }
            let blocks = (file.data.len() as u64).div_ceil(BLOCK_SIZE);
            for b in 0..blocks {
                let start = (b as usize) * BLOCK_SIZE as usize;
                let end = (start + BLOCK_SIZE as usize).min(file.data.len());
                let mut plain = [0u8; BLOCK_SIZE as usize];
                plain[..end - start].copy_from_slice(&file.data[start..end]);
                write_data_block(img, keys, data.file_phys[d][f] + b, &plain, &spec.seed)?;
            }
        }
    }
    Ok(())
}

/// 数据区：序号 0 是根目录块，之后按 `extents` 连续铺文件块。
pub(crate) fn write_files_area(
    img: &mut Image,
    keys: &ImageKeys,
    spec: &ImageSpec,
    extents: &[(u64, u64)],
) -> Result<(), MkfsError> {
    let mut names: Vec<(String, u64)> = spec
        .files
        .iter()
        .enumerate()
        .map(|(i, f)| (f.name.clone(), (i + 1) as u64))
        .collect();
    names.push((".".to_string(), ROOT_INODE));
    names.push(("..".to_string(), ROOT_INODE));
    let dir_plain = encode_dir(&keys.k_name, ROOT_INODE, &names)?;
    write_data_block(img, keys, 0, &dir_plain, &spec.seed)?;

    for (i, f) in spec.files.iter().enumerate() {
        let (phys, blocks) = extents[i];
        for b in 0..blocks {
            let start = (b as usize) * BLOCK_SIZE as usize;
            let end = (start + BLOCK_SIZE as usize).min(f.data.len());
            let mut plain = [0u8; BLOCK_SIZE as usize];
            if start < f.data.len() {
                plain[..end - start].copy_from_slice(&f.data[start..end]);
            }
            write_data_block(img, keys, phys + b, &plain, &spec.seed)?;
        }
    }
    Ok(())
}

/// 收尾：备份布局块（体明文的副本，独立 nonce）与两份超级块。
/// A 的 sb_seq 更大，所以默认赢家是 A。
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_superblocks(
    img: &mut Image,
    keys: &ImageKeys,
    spec: &ImageSpec,
    layout: &Layout,
    body: &[u8; BODY_PLAIN],
    image_uuid: [u8; 16],
    slot: &[u8],
) -> Result<(), MkfsError> {
    let mut backup_plain = [0u8; qzsfs_crypto::META_PLAIN_LEN];
    backup_plain[..BODY_PLAIN].copy_from_slice(body);
    let backup = seal_meta(
        &keys.k_meta,
        &derive_nonce(&spec.seed, "nonce:backup-layout"),
        BlockAad {
            block_id: layout.backup_layout_block,
            class: BlockClass::Meta,
        },
        &backup_plain,
    )?;
    img.put(layout.backup_layout_block, &backup)?;

    for (block_no, seq, tag) in [(layout.sb_a, 1u64, "sb-a"), (layout.sb_b, 0u64, "sb-b")] {
        let nonce = derive_nonce(&spec.seed, &format!("nonce:{tag}"));
        let mut header = HeaderDraft {
            image_uuid,
            total_blocks: layout.total_blocks,
            sb_seq: seq,
            sb_nonce: nonce,
        }
        .encode();
        header[off::KEY_SLOTS..off::KEY_SLOTS + 128].copy_from_slice(slot);
        let sb = seal_superblock(&keys.k_meta, &header, body)?;
        img.put(block_no, &sb)?;
    }
    Ok(())
}

pub fn build_tree(path: &Path, spec: &ImageSpec) -> Result<ImageReport, MkfsError> {
    if spec.label.len() > 64 {
        return Err(MkfsError::LabelTooLong);
    }
    if !spec.files.is_empty() {
        return Err(MkfsError::LabelTooLong); // 两种模式不混用
    }
    let layout = Layout::from_total_blocks(spec.total_blocks).map_err(MkfsError::Layout)?;

    let material = derive_material(spec)?;
    let keys = &material.keys;

    let plan = plan_inodes(spec, &layout)?;
    let (root_blocks, dir_blocks) = pack_directories(keys, spec, &plan)?;
    let data = place_data(spec, &root_blocks, &dir_blocks, layout.total_blocks)?;

    let write_ops = count_write_ops(plan.inodes_used, data.used_data_blocks);

    let body = encode_body(
        &layout,
        &spec.label,
        write_ops,
        spec.created_at,
        layout.total_blocks - layout.data_start - data.used_data_blocks,
        layout.inode_count - plan.inodes_used,
    )?;

    let cleanup = CleanupOnDrop::new(path);
    let mut img = open_image(path, &layout)?;
    write_lease(&mut img, keys, spec, &layout)?;
    write_bitmaps(
        &mut img,
        keys,
        spec,
        &layout,
        plan.inodes_used,
        data.used_data_blocks,
    )?;

    let raw_inodes = inode_images(spec, &plan, &data, &root_blocks, &dir_blocks);
    debug_assert_eq!(raw_inodes.len() as u64, plan.inodes_used);
    write_inode_table(&mut img, keys, spec, &layout, &raw_inodes, plan.inodes_used)?;
    write_data_area(&mut img, keys, spec, &data, &root_blocks, &dir_blocks)?;

    write_superblocks(
        &mut img,
        keys,
        spec,
        &layout,
        &body,
        material.image_uuid,
        &material.slot,
    )?;

    let img = img.finish()?;
    cleanup.defuse();
    Ok(ImageReport {
        layout,
        image_bytes: layout.image_bytes(),
        write_ops,
        image_uuid: material.image_uuid,
        blocks_written: img.written,
        sparse: img.sparse,
        effective_sparse: img.effective_sparse,
    })
}

#[cfg(test)]
// 与仓库其它测试同一条口径：断言失败就该炸。
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::CleanupOnDrop;

    /// 守卫必须真的删：这是 `create --size 1T` 满盘失败后不留大文件的唯一保险。
    #[test]
    fn cleanup_guard_removes_half_written_image() {
        let dir = std::env::temp_dir().join(format!("qzsfs-mkfs-cleanup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("half.img");
        std::fs::write(&path, b"half").unwrap();

        {
            let _guard = CleanupOnDrop::new(&path);
        } // drop 在这里发生
        assert!(!path.exists(), "守卫没有删掉半成品");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// `defuse()` 之后不许再删：成功建出来的卷不能被自己拆掉。
    #[test]
    fn defused_guard_keeps_the_image() {
        let dir = std::env::temp_dir().join(format!("qzsfs-mkfs-defuse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keep.img");
        std::fs::write(&path, b"keep").unwrap();

        {
            let guard = CleanupOnDrop::new(&path);
            guard.defuse();
        }
        assert!(path.exists(), "defuse 之后文件不该被删");

        std::fs::remove_dir_all(&dir).ok();
    }
}
