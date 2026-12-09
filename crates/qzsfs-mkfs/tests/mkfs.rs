// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 空卷镜像的可验证性质：布局、解锁、体字段、根目录、确定性、篡改。
//!
//! 8 GiB 整镜像 golden 需要建一个 8 GiB 稀疏文件再全量哈希，所以默认不跑：
//! `QZ_GOLDEN_8GIB=1 cargo test -p qzsfs-mkfs --release -- --nocapture` 才启用。
//! golden 值存在 `tests/data/empty-8gib.blake3`（一行十六进制）。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

use qzsfs_crypto::{ImageKeys, Key, SlotParams, open_slot, open_superblock, slot_params};
use qzsfs_format::header::off;
use qzsfs_format::{BLOCK_SIZE, Layout, PlainHeader, SB_HEADER_LEN, SuperblockBody};
use qzsfs_mkfs::{CreateOptions, ImageSpec, build, create_image, image_hash, read_root_names};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qzsfs-mkfs-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("empty.img")
}

fn derive_dek(spec: &ImageSpec) -> Key {
    // 与 lib 里的 derive 同构：BLAKE3("qzsfs:mkfs:v1:" ‖ label ‖ seed)
    let mut h = blake3::Hasher::new();
    h.update(b"qzsfs:mkfs:v1:");
    h.update(b"dek");
    h.update(&spec.seed);
    Key::from_bytes(*h.finalize().as_bytes())
}

fn read_block(path: &Path, block: u64) -> [u8; BLOCK_SIZE as usize] {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).unwrap();
    f.seek(SeekFrom::Start(block * BLOCK_SIZE)).unwrap();
    let mut buf = [0u8; BLOCK_SIZE as usize];
    f.read_exact(&mut buf).unwrap();
    buf
}

#[test]
fn builds_64mib_and_every_field_checks_out() {
    let spec = ImageSpec::empty_64mib();
    let path = scratch("layout");
    let report = build(&path, &spec).unwrap();

    assert_eq!(report.image_bytes, std::fs::metadata(&path).unwrap().len());
    assert_eq!(report.image_bytes, report.layout.image_bytes());
    assert_eq!(report.layout.total_blocks, 16_384);
    // 1 租约 + 1 inode 位图 + 1 块位图 + 274 张 inode 表页（**整表都封**）+ 1 数据 + 1 备份 + 2 超级块
    assert_eq!(report.blocks_written, 281);
    assert_eq!(report.write_ops, 8);

    // 明文头：不用口令也能读
    let sb_a = read_block(&path, report.layout.sb_a);
    let hdr = PlainHeader::parse(&sb_a).unwrap();
    hdr.validate().unwrap();
    assert_eq!(hdr.total_blocks(), 16_384);
    assert_eq!(hdr.image_uuid(), report.image_uuid);
    assert_eq!(hdr.sb_seq(), 1);

    // 用口令解槽，再解体
    let dek = open_slot(&hdr.slot(0).unwrap().try_into().unwrap(), &spec.passphrase).unwrap();
    assert_eq!(dek.as_bytes(), derive_dek(&spec).as_bytes());
    let keys = ImageKeys::derive(&dek, &hdr.image_uuid());
    let (body, seq) = open_superblock(&keys.k_meta, &sb_a).unwrap();
    assert_eq!(seq, 1);

    let rd = |at: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&body[at..at + 8]);
        u64::from_le_bytes(b)
    };
    let l = &report.layout;
    assert_eq!(rd(0), l.inode_count);
    assert_eq!(rd(8), l.inode_bitmap_start);
    assert_eq!(rd(112), l.data_start);
    assert_eq!(rd(120), l.total_blocks);
    // free_blocks 只数数据区：数据区块数 − 1（根目录）
    assert_eq!(rd(128), l.total_blocks - l.data_start - 1);
    assert_eq!(rd(136), l.inode_count - 1);
    assert_eq!(rd(144), 0); // root inode
    assert_eq!(rd(184), 8); // write_ops
    assert_eq!(&body[216..216 + 16], b"qzsfs-empty-8gib");

    // B 也是合法候选，只是 seq 更小
    let sb_b = read_block(&path, report.layout.sb_b);
    let hdr_b = PlainHeader::parse(&sb_b).unwrap();
    assert_eq!(hdr_b.sb_seq(), 0);
    let (_, seq_b) = open_superblock(&keys.k_meta, &sb_b).unwrap();
    assert_eq!(seq_b, 0);

    // 根目录：两条名字解得回来（顺序按密文 key，不比大小）
    let mut names = read_root_names(&path, &spec).unwrap();
    names.sort();
    assert_eq!(names, vec![b".".to_vec(), b"..".to_vec()]);

    // 两张位图都只置了第 0 位（块内封装，必须解密后才看得到明文）
    let ibm = read_block(&path, l.inode_bitmap_start);
    let ibm_plain = qzsfs_crypto::open_meta(
        &keys.k_meta,
        &ibm,
        qzsfs_crypto::BlockAad {
            block_id: l.inode_bitmap_start,
            class: qzsfs_crypto::BlockClass::Meta,
        },
    )
    .unwrap();
    assert_eq!(ibm_plain[0], 0b0000_0001);
    assert!(ibm_plain[1..].iter().all(|b| *b == 0));

    let bbm = read_block(&path, l.block_bitmap_start);
    let bbm_plain = qzsfs_crypto::open_meta(
        &keys.k_meta,
        &bbm,
        qzsfs_crypto::BlockAad {
            block_id: l.block_bitmap_start,
            class: qzsfs_crypto::BlockClass::Meta,
        },
    )
    .unwrap();
    assert_eq!(bbm_plain[0], 0b0000_0001);
    assert!(bbm_plain[1..].iter().all(|b| *b == 0));

    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn same_seed_same_bytes() {
    let spec = ImageSpec::empty_64mib();
    let p1 = scratch("det1");
    let p2 = scratch("det2");
    build(&p1, &spec).unwrap();
    build(&p2, &spec).unwrap();
    assert_eq!(image_hash(&p1).unwrap(), image_hash(&p2).unwrap());

    // 换 label 就换字节（label 进体、也进 golden 语义）
    let mut other = spec.clone();
    other.label = "另一个卷".to_string();
    let p3 = scratch("det3");
    build(&p3, &other).unwrap();
    assert_ne!(image_hash(&p1).unwrap(), image_hash(&p3).unwrap());

    for p in [p1, p2, p3] {
        std::fs::remove_dir_all(p.parent().unwrap()).ok();
    }
}

#[test]
fn tampering_any_superblock_byte_is_detected() {
    use std::io::{Seek, SeekFrom, Write};

    let spec = ImageSpec::empty_64mib();
    let path = scratch("tamper");
    let report = build(&path, &spec).unwrap();
    let sb_a = read_block(&path, report.layout.sb_a);
    let hdr = PlainHeader::parse(&sb_a).unwrap();
    let dek = open_slot(&hdr.slot(0).unwrap().try_into().unwrap(), &spec.passphrase).unwrap();
    let keys = ImageKeys::derive(&dek, &hdr.image_uuid());

    // 改体里的一个字节（total_blocks 之外，避免先撞结构校验）
    let mut bad = sb_a;
    bad[SB_HEADER_LEN + 16 + 100] ^= 1;
    assert!(open_superblock(&keys.k_meta, &bad).is_err());

    // 改明文头的 total_blocks：AAD 变了，tag 必须对不上
    let mut bad2 = sb_a;
    bad2[off::TOTAL_BLOCKS] ^= 1;
    assert!(open_superblock(&keys.k_meta, &bad2).is_err());

    // 只改尾部那份 tag 的副本：两处不一致 → 结构错
    let mut bad3 = sb_a;
    bad3[4095] ^= 1;
    assert!(open_superblock(&keys.k_meta, &bad3).is_err());

    // 落盘一份被改过的超级块，确认读端同样拒绝
    let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.seek(SeekFrom::Start(report.layout.sb_a * BLOCK_SIZE))
        .unwrap();
    f.write_all(&bad).unwrap();
    f.flush().unwrap();
    let after = read_block(&path, report.layout.sb_a);
    assert!(open_superblock(&keys.k_meta, &after).is_err());

    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn wrong_passphrase_does_not_unlock() {
    let spec = ImageSpec::empty_64mib();
    let path = scratch("pw");
    let report = build(&path, &spec).unwrap();
    let sb_a = read_block(&path, report.layout.sb_a);
    let hdr = PlainHeader::parse(&sb_a).unwrap();
    let slot: [u8; 128] = hdr.slot(0).unwrap().try_into().unwrap();
    assert!(open_slot(&slot, b"wrong").is_err());
    assert!(open_slot(&slot, &spec.passphrase).is_ok());
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

/// 8 GiB 整镜像 golden。只有这个用例会碰 8 GiB 稀疏文件。
#[test]
fn empty_8gib_golden() {
    if std::env::var("QZ_GOLDEN_8GIB").as_deref() != Ok("1") {
        eprintln!("跳过：设 QZ_GOLDEN_8GIB=1 才跑（需要约 8 GiB 稀疏文件 + 全量哈希）");
        return;
    }
    let spec = ImageSpec::empty_8gib();
    let path = scratch("8gib");
    let report = build(&path, &spec).unwrap();
    assert_eq!(report.layout.total_blocks, 2_097_152);
    assert_eq!(report.image_bytes, 8_809_504_768);
    let hash = image_hash(&path).unwrap();
    let hex = hash.to_vec();
    let hex: String = hex.iter().map(|b| format!("{b:02x}")).collect();

    let golden_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/empty-8gib.blake3");
    if let Ok(want) = std::fs::read_to_string(&golden_path) {
        assert_eq!(hex, want.trim(), "8 GiB 空卷 golden 不符");
    } else {
        std::fs::create_dir_all(golden_path.parent().unwrap()).unwrap();
        std::fs::write(&golden_path, format!("{hex}\n")).unwrap();
        eprintln!("已写出 golden：{hex}");
    }
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

/// 布局参数与 SPEC §2 的 8 GiB 表逐行对齐（不写盘，纯算术）。
#[test]
fn layout_matches_spec_table() {
    let l = Layout::from_total_blocks(2_097_152).unwrap();
    assert_eq!((l.sb_a, l.sb_b, l.lease_block), (0, 1, 2));
    assert_eq!((l.journal_start, l.journal_blocks), (3, 4_224));
    assert_eq!((l.inode_bitmap_start, l.inode_bitmap_blocks), (4_227, 17));
    assert_eq!((l.block_bitmap_start, l.block_bitmap_blocks), (4_244, 65));
    assert_eq!((l.inode_table_start, l.inode_table_blocks), (4_309, 34_953));
    assert_eq!((l.nonce_area_start, l.nonce_area_blocks), (39_262, 6_151));
    assert_eq!((l.tag_area_start, l.tag_area_blocks), (45_413, 8_192));
    assert_eq!(l.data_start, 53_605);
    assert_eq!(l.backup_layout_block, 2_150_757);
    assert_eq!(l.image_blocks, 2_150_758);
    assert_eq!(l.image_bytes(), 8_809_504_768);
    assert_eq!(l.overhead_bytes(), 219_570_176);
}

/// 真实建卷（`qzsfs create` 走这条）：与 golden 路径的差别只有三处输入。
#[test]
fn create_image_differs_from_golden_only_in_three_inputs() {
    let a = scratch("create-a");
    let b = scratch("create-b");
    let opts = CreateOptions {
        total_blocks: 16_384,
        passphrase: b"pw".to_vec(),
        label: "real".to_string(),
    };
    let ra = create_image(&a, &opts).unwrap();
    let rb = create_image(&b, &opts).unwrap();

    // 1. 种子来自熵源：两次建卷的 uuid 与字节都必须不同
    assert_ne!(ra.image_uuid, rb.image_uuid, "两次建卷的 uuid 必须不同");
    assert_ne!(
        image_hash(&a).unwrap(),
        image_hash(&b).unwrap(),
        "两次建卷的字节必须不同"
    );

    // 结构与 golden 路径一致：头能过、槽能解、错口令解不开
    let head = read_block(&a, 0);
    let header = PlainHeader::parse(&head).unwrap();
    header.validate().unwrap();
    let slot: &[u8; qzsfs_crypto::SLOT_LEN] = header.slot(0).unwrap().try_into().unwrap();
    // 2. 槽参数是 v1（256 MiB / 3 / 4），不是测试小参数
    assert_eq!(slot_params(slot).unwrap(), SlotParams::V1);
    let dek = open_slot(slot, b"pw").unwrap();
    assert!(open_slot(slot, b"wrong").is_err());

    // 3. created_at 写当下（golden 是 0），其余字段来自同一份算术
    let keys = ImageKeys::derive(&dek, &header.image_uuid());
    let (body, seq) = open_superblock(&keys.k_meta, &head).unwrap();
    let body = SuperblockBody::parse(&body).unwrap();
    assert_eq!(seq, 1);
    assert!(body.created_at > 0, "created_at 必须写当下");
    assert_eq!(body.total_blocks, 16_384);
    assert_eq!(body.volume_label, "real");
    assert_eq!(
        body.free_blocks,
        16_384 - Layout::from_total_blocks(16_384).unwrap().data_start - 1
    );

    std::fs::remove_dir_all(a.parent().unwrap()).ok();
    std::fs::remove_dir_all(b.parent().unwrap()).ok();
}
