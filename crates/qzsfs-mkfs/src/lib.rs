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
use qzsfs_format::header::{HeaderDraft, off};
use qzsfs_format::{BLOCK_SIZE, Layout, SB_BODY_LEN, TAG_LEN};

/// 根 inode 号恒为 0（SPEC §3.2 `root_inode`）。
pub const ROOT_INODE: u64 = 0;
/// 根目录的目录代际。
const ROOT_DIR_GENERATION: u32 = 0;
/// 体明文长度。
const BODY_PLAIN: usize = SB_BODY_LEN - TAG_LEN;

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
pub fn build(path: &Path, spec: &ImageSpec) -> Result<ImageReport, MkfsError> {
    if spec.label.len() > 64 {
        return Err(MkfsError::LabelTooLong);
    }
    let layout = Layout::from_total_blocks(spec.total_blocks).map_err(MkfsError::Layout)?;

    // —— 密钥材料：全部从 seed 派生（测试专用；真实 mkfs 走 CSPRNG）——
    let dek = Key::from_bytes(derive(&spec.seed, "dek"));
    let salt = derive(&spec.seed, "salt");
    let uuid_full = derive(&spec.seed, "uuid");
    let mut image_uuid = [0u8; 16];
    image_uuid.copy_from_slice(&uuid_full[..16]);
    let keys = ImageKeys::derive(&dek, &image_uuid);
    let slot = seal_slot(&dek, &spec.passphrase, &salt, SlotParams::TEST)?;

    // 这次建卷总共会加密多少块：租约 1 + 两张位图各 1 + inode 表 1 + 根目录 1
    // + 备份布局 1 + 超级块 2。
    let write_ops = 8u64;

    let body = encode_body(&layout, &spec.label, write_ops)?;
    debug_assert_eq!(body.len(), BODY_PLAIN);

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
    };

    // 1. 租约块（明文全零 = 无租约，但整体加密，免得"全零"本身成为信号）
    let lease_nonce = derive_nonce(&spec.seed, "nonce:lease");
    let lease = seal_meta(
        &keys.k_meta,
        &lease_nonce,
        BlockAad {
            block_id: layout.lease_block,
            epoch: 0,
            class: BlockClass::Lease,
        },
        &[0u8; qzsfs_crypto::META_PLAIN_LEN],
    )?;
    img.put(layout.lease_block, &lease)?;

    // 2. inode 位图：只置 inode 0（根）
    let mut inode_bitmap = [0u8; qzsfs_crypto::META_PLAIN_LEN];
    inode_bitmap[0] = 0b0000_0001;
    let inode_bm_nonce = derive_nonce(&spec.seed, "nonce:inode-bitmap");
    let inode_bm = seal_meta(
        &keys.k_meta,
        &inode_bm_nonce,
        BlockAad {
            block_id: layout.inode_bitmap_start,
            epoch: 0,
            class: BlockClass::Meta,
        },
        &inode_bitmap,
    )?;
    img.put(layout.inode_bitmap_start, &inode_bm)?;

    // 3. 块位图：数据区只用了 data 序号 0（根目录那一块）
    let mut block_bitmap = [0u8; qzsfs_crypto::META_PLAIN_LEN];
    block_bitmap[0] = 0b0000_0001;
    let block_bm_nonce = derive_nonce(&spec.seed, "nonce:block-bitmap");
    let block_bm = seal_meta(
        &keys.k_meta,
        &block_bm_nonce,
        BlockAad {
            block_id: layout.block_bitmap_start,
            epoch: 0,
            class: BlockClass::Meta,
        },
        &block_bitmap,
    )?;
    img.put(layout.block_bitmap_start, &block_bm)?;

    // 4. inode 表首块：inode 0 = 根目录
    let mut inode_table = [0u8; qzsfs_crypto::META_PLAIN_LEN];
    inode_table[..256].copy_from_slice(&encode_root_inode());
    let inode_tbl_nonce = derive_nonce(&spec.seed, "nonce:inode-table");
    let inode_tbl = seal_meta(
        &keys.k_meta,
        &inode_tbl_nonce,
        BlockAad {
            block_id: layout.inode_table_start,
            epoch: 0,
            class: BlockClass::Meta,
        },
        &inode_table,
    )?;
    img.put(layout.inode_table_start, &inode_tbl)?;

    // 5. 根目录数据块（data 序号 0）
    let dir_plain = encode_root_dir(&keys.k_name)?;
    let dir_nonce = derive_nonce(&spec.seed, "nonce:data:0");
    let (dir_ct, dir_tag) = seal_data(
        &keys.k_data,
        &dir_nonce,
        BlockAad {
            block_id: 0,
            epoch: 0,
            class: BlockClass::Data,
        },
        &dir_plain,
    )?;
    img.put(layout.data_start, &dir_ct)?;
    // nonce / tag 分离区
    let (n_block, n_off) = layout.nonce_slot(0);
    img.put_raw(n_block * BLOCK_SIZE + n_off, &dir_nonce)?;
    let (t_block, t_off) = layout.tag_slot(0);
    img.put_raw(t_block * BLOCK_SIZE + t_off, &dir_tag)?;

    // 6. 备份布局块（体明文的副本，独立 nonce）
    // 备份块明文 = 体明文 + 尾部补零到 4068 B（体只有 2968 B，元数据块固定 4068 B）
    let mut backup_plain = [0u8; qzsfs_crypto::META_PLAIN_LEN];
    backup_plain[..BODY_PLAIN].copy_from_slice(&body);
    let backup_nonce = derive_nonce(&spec.seed, "nonce:backup-layout");
    let backup = seal_meta(
        &keys.k_meta,
        &backup_nonce,
        BlockAad {
            block_id: layout.backup_layout_block,
            epoch: 0,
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
        // 头 + 体在同一块里，所以整块交给密码层（§3.1 的 AAD 就是块内前 1096 B）。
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

/// 块 0 的字段偏移（§3.2）。
mod body_off {
    pub(crate) const INODE_COUNT: usize = 0;
    pub(crate) const INODE_BITMAP_START: usize = 8;
    pub(crate) const INODE_BITMAP_BLOCKS: usize = 16;
    pub(crate) const BLOCK_BITMAP_START: usize = 24;
    pub(crate) const BLOCK_BITMAP_BLOCKS: usize = 32;
    pub(crate) const INODE_TABLE_START: usize = 40;
    pub(crate) const INODE_TABLE_BLOCKS: usize = 48;
    pub(crate) const JOURNAL_START: usize = 56;
    pub(crate) const JOURNAL_BLOCKS: usize = 64;
    pub(crate) const JOURNAL_FRAMES: usize = 72;
    pub(crate) const NONCE_AREA_START: usize = 80;
    pub(crate) const NONCE_AREA_BLOCKS: usize = 88;
    pub(crate) const TAG_AREA_START: usize = 96;
    pub(crate) const TAG_AREA_BLOCKS: usize = 104;
    pub(crate) const DATA_START: usize = 112;
    pub(crate) const TOTAL_BLOCKS: usize = 120;
    pub(crate) const FREE_BLOCKS: usize = 128;
    pub(crate) const FREE_INODES: usize = 136;
    pub(crate) const ROOT_INODE: usize = 144;
    pub(crate) const EPOCH: usize = 152;
    pub(crate) const STATE: usize = 156;
    pub(crate) const JOURNAL_HEAD: usize = 160;
    pub(crate) const JOURNAL_TAIL: usize = 168;
    pub(crate) const LAST_SEQ: usize = 176;
    pub(crate) const WRITE_OPS: usize = 184;
    pub(crate) const CREATED_AT: usize = 192;
    pub(crate) const LAST_MOUNTED_AT: usize = 200;
    pub(crate) const MOUNT_COUNT: usize = 208;
    pub(crate) const VOLUME_LABEL: usize = 216;
    pub(crate) const VOLUME_LABEL_LEN: usize = 64;
}

fn encode_body(
    layout: &Layout,
    label: &str,
    write_ops: u64,
) -> Result<[u8; BODY_PLAIN], MkfsError> {
    let mut b = [0u8; BODY_PLAIN];
    let w = |b: &mut [u8; BODY_PLAIN], off: usize, v: u64| {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    };

    w(&mut b, body_off::INODE_COUNT, layout.inode_count);
    w(
        &mut b,
        body_off::INODE_BITMAP_START,
        layout.inode_bitmap_start,
    );
    w(
        &mut b,
        body_off::INODE_BITMAP_BLOCKS,
        layout.inode_bitmap_blocks,
    );
    w(
        &mut b,
        body_off::BLOCK_BITMAP_START,
        layout.block_bitmap_start,
    );
    w(
        &mut b,
        body_off::BLOCK_BITMAP_BLOCKS,
        layout.block_bitmap_blocks,
    );
    w(
        &mut b,
        body_off::INODE_TABLE_START,
        layout.inode_table_start,
    );
    w(
        &mut b,
        body_off::INODE_TABLE_BLOCKS,
        layout.inode_table_blocks,
    );
    w(&mut b, body_off::JOURNAL_START, layout.journal_start);
    w(&mut b, body_off::JOURNAL_BLOCKS, layout.journal_blocks);
    w(&mut b, body_off::JOURNAL_FRAMES, layout.journal_frames);
    w(&mut b, body_off::NONCE_AREA_START, layout.nonce_area_start);
    w(
        &mut b,
        body_off::NONCE_AREA_BLOCKS,
        layout.nonce_area_blocks,
    );
    w(&mut b, body_off::TAG_AREA_START, layout.tag_area_start);
    w(&mut b, body_off::TAG_AREA_BLOCKS, layout.tag_area_blocks);
    w(&mut b, body_off::DATA_START, layout.data_start);
    w(&mut b, body_off::TOTAL_BLOCKS, layout.total_blocks);
    w(&mut b, body_off::FREE_BLOCKS, layout.total_blocks - 1); // 数据区只用了 1 块
    w(&mut b, body_off::FREE_INODES, layout.inode_count - 1); // 只有根 inode
    w(&mut b, body_off::ROOT_INODE, ROOT_INODE);
    b[body_off::EPOCH..body_off::EPOCH + 4].copy_from_slice(&0u32.to_le_bytes());
    b[body_off::STATE..body_off::STATE + 4].copy_from_slice(&0u32.to_le_bytes());
    w(&mut b, body_off::JOURNAL_HEAD, 0);
    w(&mut b, body_off::JOURNAL_TAIL, 0);
    w(&mut b, body_off::LAST_SEQ, 1);
    w(&mut b, body_off::WRITE_OPS, write_ops);
    // created_at / last_mounted_at 故意写 0：golden 不能含"当前时间"。
    w(&mut b, body_off::CREATED_AT, 0);
    w(&mut b, body_off::LAST_MOUNTED_AT, 0);
    w(&mut b, body_off::MOUNT_COUNT, 0);
    debug_assert!(label.len() <= body_off::VOLUME_LABEL_LEN);
    b[body_off::VOLUME_LABEL..body_off::VOLUME_LABEL + label.len()]
        .copy_from_slice(label.as_bytes());
    Ok(b)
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

/// 根目录块（§7.1）：24 B 头 + "." 与 ".." 两条，按 key 升序。
fn encode_root_dir(k_name: &Key) -> Result<[u8; BLOCK_SIZE as usize], MkfsError> {
    let mut aad = [0u8; 12];
    aad[..8].copy_from_slice(&ROOT_INODE.to_le_bytes());
    aad[8..].copy_from_slice(&ROOT_DIR_GENERATION.to_le_bytes());

    let mut entries = Vec::new();
    for name in [&b"."[..], &b".."[..]] {
        let key = dir_key(k_name, &aad, name)?;
        let ct = seal_name(k_name, &aad, name)?;
        // 记录里的密文字段 = max(name_len,16) + 16，再补到 16 的倍数。
        let ct_len = name.len().max(16) + 16;
        debug_assert_eq!(ct.len(), ct_len);
        let padded = ct_len.div_ceil(16) * 16;
        let mut e = Vec::with_capacity(28 + padded);
        e.extend_from_slice(&key);
        e.extend_from_slice(&ROOT_INODE.to_le_bytes());
        e.push(u8::try_from(name.len()).map_err(|_| MkfsError::LabelTooLong)?);
        e.extend_from_slice(&[0u8; 3]);
        e.extend_from_slice(&ct);
        e.resize(28 + padded, 0);
        entries.push((key, e));
    }
    entries.sort_by_key(|e| e.0);

    let mut block = [0u8; BLOCK_SIZE as usize];
    block[0] = 0; // level = 叶
    block[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    block[12..20].copy_from_slice(&ROOT_INODE.to_le_bytes());
    block[20..24].copy_from_slice(&ROOT_DIR_GENERATION.to_le_bytes());
    let mut cursor = 24;
    for (_, e) in &entries {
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
    f.seek(SeekFrom::Start(nb * BLOCK_SIZE + no))?;
    f.read_exact(&mut nonce)?;
    let (tb, to) = layout.tag_slot(0);
    let mut tag = [0u8; 16];
    f.seek(SeekFrom::Start(tb * BLOCK_SIZE + to))?;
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
