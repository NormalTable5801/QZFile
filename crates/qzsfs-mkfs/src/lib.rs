//! `mini-mkfs`：**测试专用**镜像写入器（开工计划.md §7 的处置）。
//!
//! 它不实现 `mkfs` 命令面，也不进 `qzsfs-cli`：只经 `qzsfs-format`（布局）
//! 与 `qzsfs-crypto`（密钥槽 / 块层 / SIV）直接写块。存在的唯一理由是
//! **同一 seed 产出同一字节**——整镜像 golden 与"两端逐字节一致"都靠它。
//!
//! 落盘口径（SPEC 未写死的三处，集中记在这里，避免散落）：
//!
//! 1. **超级块的两个 tag 是同一个值**，见 `qzsfs_crypto::superblock` 的模块注释。
//! 2. **元数据块的 AAD `block_id` 取镜像绝对块号**；只有数据块（class=1）取
//!    "数据区序号 i"（§5.1 明确要求）。理由：元数据块没有数据区序号可言，
//!    而绝对块号同样唯一且不随卷内偏移变化。
//! 3. **`write_ops` 写"整个建卷过程会发生的加密次数"**（本函数算出来的定值），
//!    而不是"写超级块之前已经发生的次数"——后者会让 A、B 两份超级块记录不同的值。
//!
//! 建出来的空卷只含：两份超级块、租约块、两张位图各一块、inode 表一块、
//! 根目录一个数据块、备份布局块。其余块保持稀疏（读出来是全零），
//! 由分配器在首次分配时初始化。

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use qzsfs_crypto::{
    BlockAad, BlockClass, ImageKeys, Key, SlotParams, dir_key, seal_data, seal_meta, seal_name,
    seal_slot, seal_superblock,
};
use qzsfs_format::body::BODY_PLAIN_LEN;
use qzsfs_format::header::{HeaderDraft, off};
use qzsfs_format::{BLOCK_SIZE, Layout, SuperblockBody};

/// 根 inode 号恒为 0（SPEC §3.2 `root_inode`）。
pub const ROOT_INODE: u64 = 0;
/// 根目录的目录代际。
const ROOT_DIR_GENERATION: u32 = 0;
/// 体明文长度。
const BODY_PLAIN: usize = BODY_PLAIN_LEN;

/// 建卷输入。全是定值，没有"当前时间"这类隐含输入。
#[derive(Debug, Clone)]
pub struct ImageSpec {
    /// 标称容量对应的数据区块数。
    pub total_blocks: u64,
    /// 确定性种子：DEK、salt、uuid、每个 nonce 都从它派生。
    pub seed: [u8; 32],
    /// 包 DEK 用的口令。
    pub passphrase: Vec<u8>,
    /// 卷标（UTF-8，≤ 64 B）。
    pub label: String,
    /// 根目录下的测试文件（按顺序分配数据块，确定性）。
    pub files: Vec<TestFile>,
}

/// 建卷时写进根目录的一个文件。内容按 4096 对齐铺在连续块上（一个 inline extent 覆盖）。
#[derive(Debug, Clone)]
pub struct TestFile {
    /// 文件名（≤ 255 B）。
    pub name: String,
    /// 内容。
    pub data: Vec<u8>,
    /// 权限位（含类型位，普通文件用 `0o100644`）。
    pub mode: u16,
}

impl TestFile {
    /// 普通文件，`0o100644`。
    #[must_use]
    pub fn new(name: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            data: data.into(),
            mode: 0o100_644,
        }
    }
}

impl ImageSpec {
    /// 8 GiB 空卷 + 固定 seed。`TEST-PLAN.md` §4 那条 golden 用的就是它。
    #[must_use]
    pub fn empty_8gib() -> Self {
        Self {
            total_blocks: 2_097_152,
            seed: [0x5au8; 32],
            passphrase: b"qzsfs-test".to_vec(),
            label: "qzsfs-empty-8gib".to_string(),
            files: Vec::new(),
        }
    }

    /// 64 MiB 下界卷，单测用（跑得快，布局分支与 8 GiB 同一条算术路径）。
    #[must_use]
    pub fn empty_64mib() -> Self {
        Self {
            total_blocks: 16_384,
            ..Self::empty_8gib()
        }
    }
}

/// 建卷结果。
#[derive(Debug, Clone)]
pub struct ImageReport {
    /// 布局（调用方可直接拿去比对 §2 的表）。
    pub layout: Layout,
    /// 镜像逻辑长度（字节）。
    pub image_bytes: u64,
    /// 写进超级块的 `write_ops`。
    pub write_ops: u64,
    /// 镜像 uuid（同时是 HKDF salt 与回滚记录文件名）。
    pub image_uuid: [u8; 16],
    /// 实际落盘的块数（其余是稀疏洞）。
    pub blocks_written: u64,
}

/// 失败原因。
#[derive(Debug)]
pub enum MkfsError {
    /// 系统调用失败。
    Io(std::io::Error),
    /// 布局参数不合法（太小 / 太大 / 不对齐）。
    Layout(qzsfs_format::LayoutError),
    /// 密码层拒绝（参数、长度、tag）。
    Crypto(qzsfs_crypto::QsError),
    /// 卷标超长。
    LabelTooLong,
}

impl core::fmt::Display for MkfsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "写镜像失败：{e}"),
            Self::Layout(e) => write!(f, "布局不合法：{e}"),
            Self::Crypto(e) => write!(f, "密码层拒绝：{e}"),
            Self::LabelTooLong => write!(f, "卷标超过 64 B"),
        }
    }
}

impl std::error::Error for MkfsError {}

impl From<std::io::Error> for MkfsError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<qzsfs_crypto::QsError> for MkfsError {
    fn from(e: qzsfs_crypto::QsError) -> Self {
        Self::Crypto(e)
    }
}

/// 派生：`BLAKE3("qzsfs:mkfs:v1:" ‖ label ‖ seed)`。
fn derive(seed: &[u8; 32], label: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"qzsfs:mkfs:v1:");
    h.update(label.as_bytes());
    h.update(seed);
    *h.finalize().as_bytes()
}

fn derive_nonce(seed: &[u8; 32], label: &str) -> [u8; 12] {
    let full = derive(seed, label);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

/// 建卷。`path` 会被截断重写；返回的镜像长度 = `layout.image_bytes()`。
///
/// 分配顺序是确定的：数据区序号 0 归根目录，之后按 `spec.files` 顺序连续铺。
pub fn build(path: &Path, spec: &ImageSpec) -> Result<ImageReport, MkfsError> {
    if spec.label.len() > 64 {
        return Err(MkfsError::LabelTooLong);
    }
    let layout = Layout::from_total_blocks(spec.total_blocks).map_err(MkfsError::Layout)?;

    // —— 先把分配算清楚（不落盘），因为 write_ops 要进超级块 ——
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
    let inode_table_pages = inodes_used.div_ceil(15);
    let inode_bitmap_pages = inodes_used.div_ceil(4068 * 8);
    let block_bitmap_pages = used_data_blocks.div_ceil(4068 * 8);
    let write_ops = 1 // 租约
        + inode_bitmap_pages
        + block_bitmap_pages
        + inode_table_pages
        + used_data_blocks
        + 1 // 备份布局
        + 2; // 两份超级块

    // —— 密钥材料：全部从 seed 派生（测试专用；真实 mkfs 走 CSPRNG）——
    let dek = Key::from_bytes(derive(&spec.seed, "dek"));
    let salt = derive(&spec.seed, "salt");
    let uuid_full = derive(&spec.seed, "uuid");
    let mut image_uuid = [0u8; 16];
    image_uuid.copy_from_slice(&uuid_full[..16]);
    let keys = ImageKeys::derive(&dek, &image_uuid);
    let slot = seal_slot(&dek, &spec.passphrase, &salt, SlotParams::TEST)?;

    let body = encode_body(
        &layout,
        &spec.label,
        write_ops,
        // free_blocks 只数**数据区**：位图覆盖的正是 data_start..total_blocks，
        // 元数据区与超级块是固定开销，不参与"还剩多少块可写"。
        layout.total_blocks - layout.data_start - used_data_blocks,
        layout.inode_count - inodes_used,
    )?;

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.set_len(layout.image_bytes())?;
    let mut img = Image {
        out: BufWriter::new(file),
        written: 0,
        layout,
        data_start: layout.data_start,
    };

    let epoch = 0u32;

    // 1. 租约块（明文全零 = 无租约，但整体加密，免得"全零"本身成为信号）
    let lease = seal_meta(
        &keys.k_meta,
        &derive_nonce(&spec.seed, "nonce:lease"),
        BlockAad {
            block_id: layout.lease_block,
            epoch,
            class: BlockClass::Lease,
        },
        &[0u8; qzsfs_crypto::META_PLAIN_LEN],
    )?;
    img.put(layout.lease_block, &lease)?;

    // 2. inode 位图：0..=n 置位
    let mut inode_bitmap = [0u8; qzsfs_crypto::META_PLAIN_LEN];
    for i in 0..inodes_used {
        inode_bitmap[(i / 8) as usize] |= 1 << (i % 8);
    }
    for page in 0..inode_bitmap_pages {
        let block = layout.inode_bitmap_start + page;
        let mut payload = [0u8; qzsfs_crypto::META_PLAIN_LEN];
        if page == 0 {
            payload = inode_bitmap;
        }
        let sealed = seal_meta(
            &keys.k_meta,
            &derive_nonce(&spec.seed, &format!("nonce:inode-bitmap:{page}")),
            BlockAad {
                block_id: block,
                epoch,
                class: BlockClass::Meta,
            },
            &payload,
        )?;
        img.put(block, &sealed)?;
    }

    // 3. 块位图：0..used_data_blocks 置位
    let mut block_bitmap = [0u8; qzsfs_crypto::META_PLAIN_LEN];
    for i in 0..used_data_blocks {
        block_bitmap[(i / 8) as usize] |= 1 << (i % 8);
    }
    for page in 0..block_bitmap_pages {
        let block = layout.block_bitmap_start + page;
        let mut payload = [0u8; qzsfs_crypto::META_PLAIN_LEN];
        if page == 0 {
            payload = block_bitmap;
        }
        let sealed = seal_meta(
            &keys.k_meta,
            &derive_nonce(&spec.seed, &format!("nonce:block-bitmap:{page}")),
            BlockAad {
                block_id: block,
                epoch,
                class: BlockClass::Meta,
            },
            &payload,
        )?;
        img.put(block, &sealed)?;
    }

    // 4. inode 表：inode 0 = 根目录，1..=n = 各文件
    let mut extents: Vec<(u64, u64)> = Vec::new(); // (phys, len)
    let mut cursor = 1u64; // 数据区序号 0 留给根目录
    for len in &file_blocks {
        extents.push((cursor, *len));
        cursor += *len;
    }
    for page in 0..inode_table_pages {
        let mut payload = [0u8; qzsfs_crypto::META_PLAIN_LEN];
        for slot in 0..15u64 {
            let ino = page * 15 + slot;
            if ino >= inodes_used {
                break;
            }
            let raw = if ino == 0 {
                encode_root_inode()
            } else {
                let idx = (ino - 1) as usize;
                let f = &spec.files[idx];
                encode_file_inode(f, extents[idx].0, extents[idx].1)
            };
            let at = (slot as usize) * 256;
            payload[at..at + 256].copy_from_slice(&raw);
        }
        let block = layout.inode_table_start + page;
        let sealed = seal_meta(
            &keys.k_meta,
            &derive_nonce(&spec.seed, &format!("nonce:inode-table:{page}")),
            BlockAad {
                block_id: block,
                epoch,
                class: BlockClass::Meta,
            },
            &payload,
        )?;
        img.put(block, &sealed)?;
    }

    // 5. 数据区：0 = 根目录，1.. = 文件
    let mut names: Vec<(String, u64)> = spec
        .files
        .iter()
        .enumerate()
        .map(|(i, f)| (f.name.clone(), (i + 1) as u64))
        .collect();
    names.push((".".to_string(), ROOT_INODE));
    names.push(("..".to_string(), ROOT_INODE));
    let dir_plain = encode_dir(&keys.k_name, ROOT_INODE, &names)?;
    write_data_block(&mut img, &keys, 0, &dir_plain, &spec.seed, epoch)?;

    for (i, f) in spec.files.iter().enumerate() {
        let (phys, blocks) = extents[i];
        for b in 0..blocks {
            let start = (b as usize) * BLOCK_SIZE as usize;
            let end = (start + BLOCK_SIZE as usize).min(f.data.len());
            let mut plain = [0u8; BLOCK_SIZE as usize];
            if start < f.data.len() {
                plain[..end - start].copy_from_slice(&f.data[start..end]);
            }
            write_data_block(&mut img, &keys, phys + b, &plain, &spec.seed, epoch)?;
        }
    }

    // 6. 备份布局块（体明文的副本，独立 nonce）
    let mut backup_plain = [0u8; qzsfs_crypto::META_PLAIN_LEN];
    backup_plain[..BODY_PLAIN].copy_from_slice(&body);
    let backup = seal_meta(
        &keys.k_meta,
        &derive_nonce(&spec.seed, "nonce:backup-layout"),
        BlockAad {
            block_id: layout.backup_layout_block,
            epoch,
            class: BlockClass::Meta,
        },
        &backup_plain,
    )?;
    img.put(layout.backup_layout_block, &backup)?;

    // 7. 两份超级块：A 的 sb_seq 更大，所以默认赢家是 A
    for (block_no, seq, tag) in [(layout.sb_a, 1u64, "sb-a"), (layout.sb_b, 0u64, "sb-b")] {
        let nonce = derive_nonce(&spec.seed, &format!("nonce:{tag}"));
        let mut header = HeaderDraft {
            image_uuid,
            total_blocks: layout.total_blocks,
            sb_seq: seq,
            sb_nonce: nonce,
        }
        .encode();
        header[off::KEY_SLOTS..off::KEY_SLOTS + 128].copy_from_slice(&slot);
        let sb = seal_superblock(&keys.k_meta, &header, &body)?;
        img.put(block_no, &sb)?;
    }

    let img = img.finish()?;
    Ok(ImageReport {
        layout,
        image_bytes: layout.image_bytes(),
        write_ops,
        image_uuid,
        blocks_written: img.written,
    })
}

fn write_data_block(
    img: &mut Image,
    keys: &ImageKeys,
    index: u64,
    plain: &[u8; BLOCK_SIZE as usize],
    seed: &[u8; 32],
    epoch: u32,
) -> Result<(), MkfsError> {
    let aad = BlockAad {
        block_id: index,
        epoch,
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

/// 流式计算整镜像的 BLAKE3（8 GiB 也只要几秒）。
pub fn image_hash(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// 体明文：字段顺序与编码都在 `qzsfs-format::body`，这里只填值。
fn encode_body(
    layout: &Layout,
    label: &str,
    write_ops: u64,
    free_blocks: u64,
    free_inodes: u64,
) -> Result<[u8; BODY_PLAIN], MkfsError> {
    let body = SuperblockBody {
        inode_count: layout.inode_count,
        inode_bitmap_start: layout.inode_bitmap_start,
        inode_bitmap_blocks: layout.inode_bitmap_blocks,
        block_bitmap_start: layout.block_bitmap_start,
        block_bitmap_blocks: layout.block_bitmap_blocks,
        inode_table_start: layout.inode_table_start,
        inode_table_blocks: layout.inode_table_blocks,
        journal_start: layout.journal_start,
        journal_blocks: layout.journal_blocks,
        journal_frames: layout.journal_frames,
        nonce_area_start: layout.nonce_area_start,
        nonce_area_blocks: layout.nonce_area_blocks,
        tag_area_start: layout.tag_area_start,
        tag_area_blocks: layout.tag_area_blocks,
        data_start: layout.data_start,
        total_blocks: layout.total_blocks,
        free_blocks,
        free_inodes,
        root_inode: ROOT_INODE,
        epoch: 0,
        state: 0,
        journal_head: 0,
        journal_tail: 0,
        last_seq: 1,
        write_ops,
        // created_at / last_mounted_at 故意写 0：golden 不能含"当前时间"。
        created_at: 0,
        last_mounted_at: 0,
        mount_count: 0,
        volume_label: label.to_string(),
    };
    Ok(body.encode())
}

/// 根 inode（§6）：目录、1 个 extent、逻辑块 0 → data 序号 0。
fn encode_root_inode() -> [u8; 256] {
    let mut i = [0u8; 256];
    i[0..2].copy_from_slice(&0o40755u16.to_le_bytes()); // mode
    i[2..4].copy_from_slice(&2u16.to_le_bytes()); // nlink：. 与父目录的 ..
    i[12..20].copy_from_slice(&BLOCK_SIZE.to_le_bytes()); // size
    i[20..28].copy_from_slice(&(BLOCK_SIZE / 512).to_le_bytes()); // blocks，512 B 单位
    i[60..64].copy_from_slice(&0u32.to_le_bytes()); // flags
    i[64..68].copy_from_slice(&1u32.to_le_bytes()); // generation
    // inline_extent[0] = { logic 0, phys 0, len 1 }
    i[68..72].copy_from_slice(&0u32.to_le_bytes());
    i[72..76].copy_from_slice(&0u32.to_le_bytes());
    i[76..80].copy_from_slice(&1u32.to_le_bytes());
    i
}

/// 文件 inode（§6）：一个 inline extent 覆盖整段连续块。
fn encode_file_inode(f: &TestFile, phys: u64, blocks: u64) -> [u8; 256] {
    let mut i = [0u8; 256];
    i[0..2].copy_from_slice(&f.mode.to_le_bytes());
    i[2..4].copy_from_slice(&1u16.to_le_bytes()); // nlink
    i[12..20].copy_from_slice(&(f.data.len() as u64).to_le_bytes());
    i[20..28].copy_from_slice(&(blocks * (BLOCK_SIZE / 512)).to_le_bytes());
    i[64..68].copy_from_slice(&1u32.to_le_bytes()); // generation
    i[68..72].copy_from_slice(&0u32.to_le_bytes()); // logic
    i[72..76].copy_from_slice(&u32::try_from(phys).unwrap_or(0).to_le_bytes());
    i[76..80].copy_from_slice(&u32::try_from(blocks).unwrap_or(0).to_le_bytes());
    i
}

/// 一个目录块（§7.1）：24 B 头 + 若干条目，按 key 升序。
fn encode_dir(
    k_name: &Key,
    parent: u64,
    entries: &[(String, u64)],
) -> Result<[u8; BLOCK_SIZE as usize], MkfsError> {
    let mut aad = [0u8; 12];
    aad[..8].copy_from_slice(&parent.to_le_bytes());
    // dir_generation = 0（与 inode 的 generation 分开：前者给目录项 AAD，后者防 ABA）

    let mut rows = Vec::new();
    for (name, ino) in entries {
        if name.len() > 255 {
            return Err(MkfsError::LabelTooLong);
        }
        let key = dir_key(k_name, &aad, name.as_bytes())?;
        let ct = seal_name(k_name, &aad, name.as_bytes())?;
        let ct_len = name.len().max(16) + 16;
        debug_assert_eq!(ct.len(), ct_len);
        let padded = ct_len.div_ceil(16) * 16;
        let mut e = Vec::with_capacity(28 + padded);
        e.extend_from_slice(&key);
        e.extend_from_slice(&ino.to_le_bytes());
        e.push(u8::try_from(name.len()).map_err(|_| MkfsError::LabelTooLong)?);
        e.extend_from_slice(&[0u8; 3]);
        e.extend_from_slice(&ct);
        e.resize(28 + padded, 0);
        rows.push((key, e));
    }
    rows.sort_by_key(|r| r.0);

    let mut block = [0u8; BLOCK_SIZE as usize];
    block[0] = 0; // level = 叶
    block[4..8].copy_from_slice(&(rows.len() as u32).to_le_bytes());
    block[12..20].copy_from_slice(&parent.to_le_bytes());
    let mut cursor = 24usize;
    for (_, e) in &rows {
        if cursor + e.len() > BLOCK_SIZE as usize {
            return Err(MkfsError::LabelTooLong); // 单块目录装不下，本工具不做多块目录
        }
        block[cursor..cursor + e.len()].copy_from_slice(e);
        cursor += e.len();
    }
    block[8..12].copy_from_slice(&(cursor as u32).to_le_bytes()); // used
    Ok(block)
}

/// 落盘器：按块 / 按字节写，记录真正写过的块数。
struct Image {
    out: BufWriter<File>,
    written: u64,
    /// 只给数据块算 nonce/tag 区间用，不参与写入地址。
    layout: Layout,
    /// 数据区起始块。
    data_start: u64,
}

struct Finished {
    written: u64,
}

impl Image {
    fn put(&mut self, block_no: u64, data: &[u8]) -> std::io::Result<()> {
        self.out.seek(SeekFrom::Start(block_no * BLOCK_SIZE))?;
        self.out.write_all(data)?;
        self.written += 1;
        Ok(())
    }

    fn put_raw(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        self.out.seek(SeekFrom::Start(offset))?;
        self.out.write_all(data)?;
        Ok(())
    }

    fn finish(mut self) -> std::io::Result<Finished> {
        self.out.flush()?;
        self.out.get_ref().sync_all()?;
        Ok(Finished {
            written: self.written,
        })
    }
}

/// 从镜像里解出根目录的两条名字，给测试与 `qzsfs info` 的自检用。
pub fn read_root_names(path: &Path, spec: &ImageSpec) -> Result<Vec<Vec<u8>>, MkfsError> {
    let layout = Layout::from_total_blocks(spec.total_blocks).map_err(MkfsError::Layout)?;
    let dek = Key::from_bytes(derive(&spec.seed, "dek"));
    let uuid_full = derive(&spec.seed, "uuid");
    let mut image_uuid = [0u8; 16];
    image_uuid.copy_from_slice(&uuid_full[..16]);
    let keys = ImageKeys::derive(&dek, &image_uuid);

    let mut f = File::open(path)?;
    let mut block = [0u8; BLOCK_SIZE as usize];
    f.seek(SeekFrom::Start(layout.data_start * BLOCK_SIZE))?;
    f.read_exact(&mut block)?;

    let (nb, no) = layout.nonce_slot(0);
    let mut nonce = [0u8; 12];
    f.seek(SeekFrom::Start(nb * BLOCK_SIZE + no * 12))?;
    f.read_exact(&mut nonce)?;
    let (tb, to) = layout.tag_slot(0);
    let mut tag = [0u8; 16];
    f.seek(SeekFrom::Start(tb * BLOCK_SIZE + to * 16))?;
    f.read_exact(&mut tag)?;

    let plain = qzsfs_crypto::open_data(
        &keys.k_data,
        &nonce,
        BlockAad {
            block_id: 0,
            epoch: 0,
            class: BlockClass::Data,
        },
        &block,
        &tag,
    )?;

    let mut aad = [0u8; 12];
    aad[..8].copy_from_slice(&ROOT_INODE.to_le_bytes());
    aad[8..].copy_from_slice(&ROOT_DIR_GENERATION.to_le_bytes());
    let count = u32::from_le_bytes(plain[4..8].try_into().unwrap_or([0; 4]));
    let mut cursor = 24;
    let mut names = Vec::new();
    for _ in 0..count {
        let name_len = plain[cursor + 24] as usize;
        let ct_len = name_len.max(16) + 16;
        let padded = ct_len.div_ceil(16) * 16;
        let ct = &plain[cursor + 28..cursor + 28 + ct_len];
        names.push(qzsfs_crypto::open_name(&keys.k_name, &aad, ct, name_len)?);
        cursor += 28 + padded;
    }
    Ok(names)
}
