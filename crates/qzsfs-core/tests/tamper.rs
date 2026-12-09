// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 篡改矩阵：把镜像里各类块各改一个字节，确认读端**报码而不是 panic**。
//!
//! 这不是模糊测试，是一张固定表：每一行对应 SPEC 里一处"认证覆盖到哪里"的承诺。
//! 期望的判据只有两条——① 错误类别对（`Auth` = 3 / `Format` = 6）；
//! ② 进程不 panic、不越界、不死循环（用 `unwrap_err` 本身就是判据：
//! 若实现 panic，测试直接失败）。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use qzsfs_core::{MountError, Volume};
use qzsfs_format::{BLOCK_SIZE, Layout};
use qzsfs_mkfs::{ImageSpec, TestFile, build};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qzsfs-tamper-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("vol.img")
}

fn spec() -> ImageSpec {
    ImageSpec {
        files: vec![
            TestFile::new("hello.txt", "你好，QZSFS\n".as_bytes().to_vec()),
            TestFile::new("zeros.bin", vec![0u8; 9000]),
        ],
        ..ImageSpec::empty_64mib()
    }
}

/// 把镜像拷一份出来当某个用例的私有夹具（8 GiB 卷也能用，稀疏会保留）。
fn clone_image(src: &Path, tag: &str) -> PathBuf {
    let dst = scratch(tag);
    std::fs::copy(src, &dst).unwrap();
    dst
}

/// 翻转镜像里 `off` 处的 1 个字节。
fn flip(path: &Path, off: u64) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    f.seek(SeekFrom::Start(off)).unwrap();
    let mut b = [0u8; 1];
    f.read_exact(&mut b).unwrap();
    b[0] ^= 0xff;
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(&b).unwrap();
    f.sync_all().unwrap();
}

fn block_off(block: u64) -> u64 {
    block * BLOCK_SIZE
}

/// 根目录里 `hello.txt` 的第一个数据块的**数据区序号**。
fn hello_phys(img: &Path, pass: &[u8]) -> u64 {
    let mut vol = Volume::open(img, pass).unwrap();
    let ino = vol.resolve("/hello.txt").unwrap();
    let node = vol.read_inode(ino).unwrap();
    let ext = vol.collect_extents(&node).unwrap();
    u64::from(ext.first().expect("hello.txt 至少一块").phys)
}

#[test]
fn tamper_matrix() {
    let base = scratch("base");
    let spec = spec();
    build(&base, &spec).unwrap();
    let pass = spec.passphrase.clone();
    let layout = Layout::from_total_blocks(spec.total_blocks).unwrap();
    let phys = hello_phys(&base, &pass);

    // ① 数据块的 nonce 槽被改 → 读该文件必须 Auth
    {
        let img = clone_image(&base, "nonce");
        let (page, idx) = layout.nonce_slot(phys);
        flip(&img, block_off(page) + idx * 12);
        let mut vol = Volume::open(&img, &pass).unwrap();
        let ino = vol.resolve("/hello.txt").unwrap();
        assert!(matches!(vol.read_file(ino), Err(MountError::Auth)));
    }

    // ② 数据块的 tag 槽被改 → Auth
    {
        let img = clone_image(&base, "tag");
        let (page, idx) = layout.tag_slot(phys);
        flip(&img, block_off(page) + idx * 16);
        let mut vol = Volume::open(&img, &pass).unwrap();
        let ino = vol.resolve("/hello.txt").unwrap();
        assert!(matches!(vol.read_file(ino), Err(MountError::Auth)));
    }

    // ③ 目录块正文被改（根目录固定是数据区第 0 块）→ 列目录必须 Auth
    {
        let img = clone_image(&base, "dir");
        flip(&img, block_off(layout.data_start) + 100);
        let mut vol = Volume::open(&img, &pass).unwrap();
        let root = vol.body.root_inode;
        assert!(matches!(vol.read_dir(root), Err(MountError::Auth)));
    }

    // ④ inode 表页被改 → 读 inode 必须 Auth
    {
        let img = clone_image(&base, "inode");
        flip(&img, block_off(layout.inode_table_start) + 24);
        let mut vol = Volume::open(&img, &pass).unwrap();
        assert!(matches!(vol.read_inode(0), Err(MountError::Auth)));
    }

    // ⑤ 块位图页被改 → fsck 必须报 Auth，而不是把卷判成"有 X 个问题"
    {
        let img = clone_image(&base, "bitmap");
        flip(&img, block_off(layout.block_bitmap_start) + 8);
        let mut vol = Volume::open(&img, &pass).unwrap();
        assert!(matches!(vol.fsck(), Err(MountError::Auth)));
    }

    // ⑥ 两份超级块密文体都被改 → 两份都解不开就是 Auth（码 3），不能"降级成空卷"
    {
        let img = clone_image(&base, "sb");
        flip(&img, 2000); // A 的加密体里
        flip(&img, block_off(1) + 2000); // B 的加密体里
        assert!(matches!(Volume::open(&img, &pass), Err(MountError::Auth)));
    }

    // ⑦ 明文头 magic 被改（两份都改）→ Format（码 6），零密码学就拒
    {
        let img = clone_image(&base, "magic");
        flip(&img, 0);
        flip(&img, block_off(1));
        assert!(matches!(
            Volume::open(&img, &pass),
            Err(MountError::Format(_))
        ));
    }

    // ⑧ 镜像被截断到 1 MiB → 报错而不是越界 panic
    {
        let img = clone_image(&base, "trunc");
        let f = OpenOptions::new().write(true).open(&img).unwrap();
        f.set_len(1024 * 1024).unwrap();
        drop(f);
        match Volume::open(&img, &pass) {
            Err(MountError::Format(_)) | Err(MountError::Io(_)) => {}
            Err(MountError::Layout(_)) => {}
            other => panic!("截断镜像不该开得起来：{other:?}"),
        }
    }

    std::fs::remove_dir_all(base.parent().unwrap()).ok();
}

/// 未篡改的同一份镜像必须**照常**读得出——防止上面八条靠"反正都报错"混过去。
#[test]
fn untampered_copy_still_reads() {
    let base = scratch("clean");
    let spec = spec();
    build(&base, &spec).unwrap();
    let img = clone_image(&base, "clean-copy");
    let mut vol = Volume::open(&img, &spec.passphrase).unwrap();
    let ino = vol.resolve("/hello.txt").unwrap();
    assert_eq!(vol.read_file(ino).unwrap(), "你好，QZSFS\n".as_bytes());
    std::fs::remove_dir_all(base.parent().unwrap()).ok();
}

/// 超级块 A 被改、B 完好 → 必须回退到 B（seq 0），而不是整体拒挂。
#[test]
fn single_superblock_tamper_falls_back() {
    let base = scratch("fallback");
    let spec = spec();
    build(&base, &spec).unwrap();
    let img = clone_image(&base, "fallback-copy");
    flip(&img, 2000);
    let vol = Volume::open(&img, &spec.passphrase).unwrap();
    assert_eq!(vol.seq, 0, "A 解不开时应当用 B 的 seq");
    std::fs::remove_dir_all(base.parent().unwrap()).ok();
}

/// `hello_phys` 依赖的 `collect_extents` 本身也算一条断言：extent 的 phys 必须落在数据区里。
#[test]
fn hello_block_is_inside_data_area() {
    let base = scratch("phys");
    let spec = spec();
    build(&base, &spec).unwrap();
    let layout = Layout::from_total_blocks(spec.total_blocks).unwrap();
    let phys = hello_phys(&base, &spec.passphrase);
    assert!(phys < layout.total_blocks - layout.data_start);
    std::fs::remove_dir_all(base.parent().unwrap()).ok();
}
