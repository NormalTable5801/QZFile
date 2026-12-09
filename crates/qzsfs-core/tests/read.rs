// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 只读路径：用 `mini-mkfs` 建的真镜像当夹具，开卷 → 列目录 → 按名解析 → 读文件。
//!
//! 这些用例的价值在"跨 crate"：镜像由另一个 crate 按 SPEC 写成，
//! 本 crate 只按 SPEC 读——两边独立实现同一份偏移表，读得出来才算对。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use qzsfs_core::{MountError, Volume};
use qzsfs_mkfs::{ImageSpec, TestFile, build};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qzsfs-core-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("vol.img")
}

fn spec_with_files() -> ImageSpec {
    ImageSpec {
        files: vec![
            TestFile::new("hello.txt", "你好，QZSFS\n".as_bytes().to_vec()),
            TestFile::new("zeros.bin", vec![0u8; 9000]),
            TestFile::new("a".repeat(200), vec![7u8; 4096]),
        ],
        ..ImageSpec::empty_64mib()
    }
}

#[test]
fn opens_and_reads_everything_mkfs_wrote() {
    let path = scratch("read");
    let spec = spec_with_files();
    let report = build(&path, &spec).unwrap();
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();

    assert_eq!(vol.seq, 1, "A 的 sb_seq 更大，必须是它赢");
    assert_eq!(vol.image_uuid, report.image_uuid);
    assert_eq!(vol.body.volume_label, spec.label);
    assert_eq!(vol.body.total_blocks, 16_384);
    assert_eq!(vol.layout.data_start, vol.body.data_start);
    assert_eq!(vol.body.free_inodes, vol.body.inode_count - 4);
    // free_blocks 只数数据区：数据区块数 − 已用数据块（目录 1 + 文件 1/3/1）
    assert_eq!(
        vol.body.free_blocks,
        (vol.body.total_blocks - vol.body.data_start) - 6
    );

    // 根目录
    let root = vol.body.root_inode;
    let mut names: Vec<String> = vol
        .read_dir(root)
        .unwrap()
        .into_iter()
        .map(|e| String::from_utf8(e.name).unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            ".".to_string(),
            "..".to_string(),
            "a".repeat(200),
            "hello.txt".to_string(),
            "zeros.bin".to_string()
        ]
    );

    // 按名解析 + 读内容
    assert_eq!(vol.resolve("/").unwrap(), root);
    assert_eq!(vol.resolve("/hello.txt").unwrap(), 1);
    let ino_hello = vol.resolve("/hello.txt").unwrap();
    assert_eq!(
        vol.read_file(ino_hello).unwrap(),
        "你好，QZSFS\n".as_bytes()
    );
    let ino_zeros = vol.resolve("/zeros.bin").unwrap();
    assert_eq!(vol.read_file(ino_zeros).unwrap(), vec![0u8; 9000]);
    let long = format!("/{}", "a".repeat(200));
    let ino_long = vol.resolve(&long).unwrap();
    assert_eq!(vol.read_file(ino_long).unwrap(), vec![7u8; 4096]);

    // 大小写不敏感（fold 只折 ASCII），以及路径里的 . / ..
    assert_eq!(vol.resolve("/HELLO.TXT").unwrap(), 1);
    assert_eq!(vol.resolve("/./hello.txt").unwrap(), 1);
    assert_eq!(vol.resolve("/zeros.bin/..").unwrap(), root);

    // 越界与不存在
    assert!(matches!(vol.resolve("/nope"), Err(MountError::NotFound)));
    assert!(matches!(
        vol.read_inode(999_999),
        Err(MountError::Format(_))
    ));

    // inode 字段
    let ino = vol.read_inode(1).unwrap();
    assert!(ino.is_file());
    assert_eq!(ino.size, "你好，QZSFS\n".len() as u64);
    assert_eq!(ino.inline_extents.len(), 1);
    assert_eq!(ino.inline_extents[0].len, 1);
    assert_eq!(vol.read_inode(root).unwrap().nlink, 2);

    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn wrong_passphrase_is_unlock_and_exit_five() {
    let path = scratch("pw");
    let spec = spec_with_files();
    build(&path, &spec).unwrap();
    match Volume::open(&path, b"wrong") {
        Err(e) => {
            assert!(matches!(e, MountError::Unlock));
            assert_eq!(e.exit_code(), 5);
        }
        Ok(_) => panic!("错口令不该开卷"),
    }
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn tampered_data_block_is_auth_error() {
    use std::io::{Seek, SeekFrom, Write};

    let path = scratch("tamper");
    let spec = spec_with_files();
    let report = build(&path, &spec).unwrap();
    let vol_probe = Volume::open(&path, &spec.passphrase).unwrap();
    let data_start = vol_probe.layout.data_start;
    drop(vol_probe);

    // 改第一个文件的数据块（数据区序号 1）里的一个字节
    let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.seek(SeekFrom::Start((data_start + 1) * 4096 + 17))
        .unwrap();
    f.write_all(&[0xff]).unwrap();
    f.sync_all().unwrap();

    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    let ino = vol.resolve("/hello.txt").unwrap();
    assert!(matches!(vol.read_file(ino), Err(MountError::Auth)));
    assert_eq!(report.write_ops, 1 + 1 + 1 + 1 + 6 + 1 + 2);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn header_tamper_fails_over_to_b_then_refuses() {
    use std::io::{Seek, SeekFrom, Write};

    let path = scratch("hdr");
    let spec = spec_with_files();
    build(&path, &spec).unwrap();

    // 只改 A 的 total_blocks（偏移 40 在明文头里，属于 AAD）：
    // A 的 tag 必然对不上，于是 B 顶上——seq 从 1 掉到 0，布局仍是 16384。
    let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.seek(SeekFrom::Start(40)).unwrap();
    f.write_all(&1u64.to_le_bytes()).unwrap();
    f.sync_all().unwrap();

    let vol = Volume::open(&path, &spec.passphrase).unwrap();
    assert_eq!(vol.seq, 0, "A 坏了之后必须是 B 生效");
    assert_eq!(vol.body.total_blocks, 16_384);

    // 再把 B 的头也改坏：两块候选都不成立 → 拒（不是"挑一个信"）
    let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.seek(SeekFrom::Start(4096 + 40)).unwrap();
    f.write_all(&1u64.to_le_bytes()).unwrap();
    f.sync_all().unwrap();

    match Volume::open(&path, &spec.passphrase) {
        Err(MountError::Auth | MountError::Layout(_) | MountError::Format(_)) => {}
        other => panic!("两块头都被改之后不该开卷：{other:?}"),
    }
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn both_headers_broken_is_format_error() {
    use std::io::{Seek, SeekFrom, Write};

    let path = scratch("both");
    let spec = spec_with_files();
    build(&path, &spec).unwrap();

    // 两块超级块的 magic 全砸掉 → 没有任何候选头
    let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    for block in [0u64, 1] {
        f.seek(SeekFrom::Start(block * 4096)).unwrap();
        f.write_all(&[0u8; 8]).unwrap();
    }
    f.sync_all().unwrap();

    match Volume::open(&path, &spec.passphrase) {
        Err(MountError::Format(_)) => {}
        other => panic!("两块头都坏时应当是格式错：{other:?}"),
    }
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn fsck_clean_volume_reports_zero_issues() {
    let path = scratch("fsck");
    let spec = spec_with_files();
    build(&path, &spec).unwrap();
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    let report = vol.fsck().unwrap();
    assert!(report.is_clean(), "{:?}", report.issues);
    assert_eq!(report.inodes_live, 4, "根 + 三个文件");
    assert_eq!(report.dirs, 1);
    assert_eq!(report.files, 3);
    assert_eq!(report.symlinks, 0);
    assert_eq!(report.data_blocks_owned, 6, "目录 1 + 文件 1/3/1");
    assert_eq!(report.bitmap_blocks_set, 6);
    assert_eq!(report.bitmap_inodes_set, 4);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}
