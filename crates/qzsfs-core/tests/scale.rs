// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! M2 的规模验收：10 万文件、多块目录、extent 节点，一条路走完开卷 → 列目录 → 读文件 → fsck。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::time::Instant;

use qzsfs_core::Volume;
use qzsfs_mkfs::{ImageSpec, build};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qzsfs-scale-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("vol.img")
}

#[test]
fn hundred_thousand_files_open_list_read_and_fsck() {
    if std::env::var("QZ_SCALE_100K").as_deref() != Ok("1") {
        eprintln!("跳过：设 QZ_SCALE_100K=1 才跑（要建 8 GiB 稀疏镜像，约 1 分钟）");
        return;
    }
    let path = scratch("100k");
    let spec = ImageSpec::many_files(40, 2500); // 40 × 2500 = 100 000
    let t0 = Instant::now();
    let report = build(&path, &spec).unwrap();
    let build_time = t0.elapsed();
    assert_eq!(report.layout.total_blocks, 2_097_152);

    let t1 = Instant::now();
    let mut vol = Volume::open(&path, b"qzsfs-test").unwrap();
    assert_eq!(vol.body.volume_label, "qzsfs-empty-8gib");
    assert_eq!(vol.body.free_inodes, vol.body.inode_count - 100_041);

    // 根目录 40 个子目录，每个子目录 2500 项（多块 + extent 节点）
    let root = vol.read_dir(0).unwrap();
    assert_eq!(root.len(), 42, "40 个目录 + . + ..");

    let d0 = vol.resolve("/d0000").unwrap();
    let entries = vol.read_dir(d0).unwrap();
    assert_eq!(entries.len(), 2502);

    for e in vol.read_dir(d0).unwrap().iter().take(5) {
        eprintln!(
            "entry {} -> ino {}",
            String::from_utf8_lossy(&e.name),
            e.inode
        );
    }
    for ino in 41..44 {
        let n = vol.read_inode(ino).unwrap();
        eprintln!("raw ino {ino}: size {} mode {:o}", n.size, n.mode);
    }
    // 抽查：每个目录的 f0000.txt 有内容，f0001.txt 是空文件
    for d in [0u64, 7, 39] {
        let p = format!("/d{d:04}/f0000.txt");
        let ino = vol.resolve(&p).unwrap();
        assert_eq!(vol.read_file(ino).unwrap(), b"file 0\n");
        let p = format!("/d{d:04}/f0001.txt");
        let ino = vol.resolve(&p).unwrap();
        assert!(vol.read_file(ino).unwrap().is_empty());
    }

    {
        use qzsfs_crypto::BlockClass;
        for page in 0..vol.body.inode_bitmap_blocks.min(6) {
            let r = vol.read_meta_block(vol.body.inode_bitmap_start + page, BlockClass::Meta);
            eprintln!(
                "ibit {page}: {}",
                r.map(|_| "ok".to_string())
                    .unwrap_or_else(|e| format!("{e}"))
            );
        }
        for page in 0..vol.body.block_bitmap_blocks.min(3) {
            let r = vol.read_meta_block(vol.body.block_bitmap_start + page, BlockClass::Meta);
            eprintln!(
                "bbit {page}: {}",
                r.map(|_| "ok".to_string())
                    .unwrap_or_else(|e| format!("{e}"))
            );
        }
    }
    let t2 = Instant::now();
    let report = vol.fsck().unwrap();
    let fsck_time = t2.elapsed();
    assert!(report.is_clean(), "{:?}", report.issues);
    assert_eq!(report.inodes_live, 100_041);
    assert_eq!(report.dirs, 41);
    assert_eq!(report.files, 100_000);

    eprintln!("建卷 {build_time:?}、开卷 {t1:?}→读 {t2:?}、fsck {fsck_time:?}");
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}
