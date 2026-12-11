// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 写路径的单元测试：每个用例建一个临时卷，跑完再 `fsck`。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

use qzsfs_mkfs::{ImageSpec, build};
use qzsfs_testkit::Scratch;

fn scratch(tag: &str) -> Scratch {
    Scratch::file(tag, "vol.img")
}

fn fixture(tag: &str) -> (Scratch, ImageSpec) {
    let path = scratch(tag);
    let spec = ImageSpec::empty_64mib();
    build(&path, &spec).unwrap();
    (path, spec)
}

#[test]
fn put_read_back_and_fsck_clean() {
    let (path, spec) = fixture("put");
    let data = b"hello from the write path\n".to_vec();
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let ino = vol.put_file(0, "a.txt", &data).unwrap();
        assert_eq!(ino, 1);
        assert!(matches!(
            vol.put_file(0, "a.txt", b"again"),
            Err(MountError::Exists)
        ));
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    assert_eq!(vol.resolve("/a.txt").unwrap(), 1);
    assert_eq!(vol.read_file(1).unwrap(), data);
    let report = vol.fsck().unwrap();
    assert!(
        report.issues.is_empty(),
        "fsck 不该有问题：{:?}",
        report.issues
    );
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn allocator_appends_contiguously() {
    let (path, spec) = fixture("alloc");
    let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
    let a = vol.put_file(0, "a.bin", &vec![0x11u8; 16 * BS]).unwrap();
    let b = vol.put_file(0, "b.bin", &vec![0x22u8; 16 * BS]).unwrap();
    let na = vol.read_inode(a).unwrap();
    let pa = vol.phys_of(&na).unwrap();
    let nb = vol.read_inode(b).unwrap();
    let pb = vol.phys_of(&nb).unwrap();
    assert_eq!(pa.len(), 16);
    assert_eq!(pb.len(), 16);
    assert!(pa.windows(2).all(|w| w[1] == w[0] + 1), "a 不连续：{pa:?}");
    assert!(pb.windows(2).all(|w| w[1] == w[0] + 1), "b 不连续：{pb:?}");
    assert!(pb[0] > pa[15], "b 跑到了 a 前面：{pa:?} {pb:?}");
    assert!(pb[0] - pa[15] <= 4, "a 和 b 之间隔了太多块");
    assert!(vol.fsck().unwrap().issues.is_empty());
    drop(vol);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn freed_hole_is_reused_first() {
    let (path, spec) = fixture("reuse");
    let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
    let a = vol.put_file(0, "a.bin", &vec![1u8; 8 * BS]).unwrap();
    let na = vol.read_inode(a).unwrap();
    let pa = vol.phys_of(&na).unwrap();
    vol.unlink(0, "a.bin").unwrap();
    let c = vol.put_file(0, "c.bin", &vec![3u8; 8 * BS]).unwrap();
    let nc = vol.read_inode(c).unwrap();
    let pc = vol.phys_of(&nc).unwrap();
    assert_eq!(pc, pa, "没有复用刚释放的洞");
    assert!(vol.fsck().unwrap().issues.is_empty());
    drop(vol);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn put_multi_block_file_uses_extent_leaf() {
    let (path, spec) = fixture("big");
    let data: Vec<u8> = (0..20_480u32).map(|i| (i % 251) as u8).collect();
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.put_file(0, "big.bin", &data).unwrap();
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    let ino = vol.resolve("/big.bin").unwrap();
    let node = vol.read_inode(ino).unwrap();
    assert_ne!(node.extent_root, 0);
    assert_eq!(vol.read_file(ino).unwrap(), data);
    assert!(vol.fsck().unwrap().issues.is_empty());
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn ranged_read_matches_whole_file_and_fills_holes() {
    let (path, spec) = fixture("range");
    let data: Vec<u8> = (0..20_000u32).map(|i| (i % 253) as u8).collect();
    let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
    let ino = vol.put_file(0, "r.bin", &data).unwrap();
    let whole = vol.read_file(ino).unwrap();
    for (off, len) in [
        (0u64, 1usize),
        (0, 4096),
        (4095, 4096),
        (10_000, 5000),
        (19_000, 4096),
    ] {
        let got = vol.read_file_range(ino, off, len).unwrap();
        let end = (off as usize + len).min(data.len());
        assert_eq!(got, whole[off as usize..end], "偏移 {off} 长度 {len}");
    }
    assert!(vol.read_file_range(ino, 20_000, 100).unwrap().is_empty());
    vol.write_file_at(ino, 3 * 4096, &[9u8; 4096]).unwrap();
    vol.truncate(ino, 4096).unwrap();
    let mid = vol.read_file_range(ino, 0, 8 * 4096).unwrap();
    assert_eq!(mid.len(), 4096);
    assert!(vol.fsck().unwrap().issues.is_empty());
    drop(vol);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn empty_file_has_no_blocks() {
    let (path, spec) = fixture("empty");
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.put_file(0, "zero.txt", b"").unwrap();
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    assert_eq!(vol.read_file(1).unwrap(), Vec::<u8>::new());
    assert!(vol.fsck().unwrap().issues.is_empty());
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn crash_at_commit_point_is_replayed_by_rw_open() {
    let (path, spec) = fixture("commitpoint");
    let data = vec![0x5Au8; 8192];
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.crash_at = Some(1); // commit 已落盘，home 一个字都没写
        vol.put_file(0, "x.bin", &data).unwrap();
    }
    assert!(Volume::open(&path, &spec.passphrase).is_err());
    let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
    assert_eq!(vol.read_file(1).unwrap(), data);
    assert!(vol.fsck().unwrap().issues.is_empty());
    drop(vol);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn crash_after_journal_is_recovered() {
    let (path, spec) = fixture("crash");
    let data = b"survives a crash".to_vec();
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.put_file_inner_mode(0, "c.txt", &data, true, 0o644, 0, 0)
            .unwrap();
    }
    assert!(matches!(
        Volume::open(&path, &spec.passphrase),
        Err(MountError::Layout(_))
    ));
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        assert_eq!(vol.resolve("/c.txt").unwrap(), 1);
        assert_eq!(vol.body.journal_head, vol.body.journal_tail);
    }
    {
        let mut vol = Volume::recover(&path, &spec.passphrase).unwrap();
        assert_eq!(vol.resolve("/c.txt").unwrap(), 1);
        assert_eq!(vol.read_file(1).unwrap(), data);
        assert_eq!(vol.body.journal_head, vol.body.journal_tail);
        assert_eq!(vol.body.state & STATE_NEEDS_RECOVERY, 0);
        assert!(vol.fsck().unwrap().issues.is_empty());
    }
    let vol = Volume::open(&path, &spec.passphrase).unwrap();
    assert_eq!(vol.body.free_inodes, vol.body.inode_count - 2);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn mkdir_put_rmdir_roundtrip() {
    let (path, spec) = fixture("mkdir");
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let dir = vol.mkdir(0, "docs").unwrap();
        assert!(vol.read_inode(dir).unwrap().is_dir());
        assert_eq!(vol.read_inode(dir).unwrap().nlink, 2);
        assert_eq!(vol.read_inode(0).unwrap().nlink, 3);
        vol.put_file(dir, "a.txt", b"inside docs").unwrap();
        assert!(matches!(vol.rmdir(0, "docs"), Err(MountError::NotEmpty)));
    }
    {
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        let ino = vol.resolve("/docs/a.txt").unwrap();
        assert_eq!(vol.read_file(ino).unwrap(), b"inside docs");
        assert!(vol.fsck().unwrap().issues.is_empty());
    }
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let dir = vol.resolve("/docs").unwrap();
        vol.unlink(dir, "a.txt").unwrap();
        vol.rmdir(0, "docs").unwrap();
        assert_eq!(vol.read_inode(0).unwrap().nlink, 2);
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    assert!(matches!(vol.resolve("/docs"), Err(MountError::NotFound)));
    assert!(vol.fsck().unwrap().issues.is_empty());
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn big_directory_uses_extent_leaf_and_shrinks_back() {
    let (path, spec) = fixture("bigdir");
    let names: Vec<String> = (0..300).map(|i| format!("f{i:03}")).collect();
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let dir = vol.mkdir(0, "many").unwrap();
        for name in &names {
            vol.put_file(dir, name, b"x").unwrap();
        }
        let node = vol.read_inode(dir).unwrap();
        assert!(node.data_blocks() > 4, "300 条目录项应超过 4 块");
        assert_ne!(node.extent_root, 0, "超过 4 块必须建 extent 叶节点");
    }
    {
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        let dir = vol.resolve("/many").unwrap();
        assert_eq!(vol.read_dir(dir).unwrap().len(), 302, "300 项 + . + ..");
        assert_eq!(vol.resolve("/many/f299").unwrap(), 301);
        assert_eq!(vol.read_file(301).unwrap(), b"x");
        let report = vol.fsck().unwrap();
        assert!(
            report.issues.is_empty(),
            "fsck 不该有问题：{:?}",
            report.issues
        );
    }
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let dir = vol.resolve("/many").unwrap();
        for name in &names {
            vol.unlink(dir, name).unwrap();
        }
        let node = vol.read_inode(dir).unwrap();
        assert!(node.data_blocks() <= 4, "只剩 . 和 .. 时应缩回 1 块");
        assert_eq!(node.extent_root, 0, "缩回 inline 后叶节点必须清掉");
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    assert!(vol.fsck().unwrap().issues.is_empty());
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn rename_directory_across_parents_rewrites_aad() {
    let (path, spec) = fixture("mvdir");
    let moved;
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let a = vol.mkdir(0, "a").unwrap();
        let x = vol.mkdir(0, "x").unwrap();
        let f_ino = vol.put_file(a, "f.txt", b"inside a").unwrap();
        moved = a;
        vol.rename(0, "a", 0, "b").unwrap();
        assert_eq!(vol.resolve("/b/f.txt").unwrap(), f_ino);
        vol.rename(0, "b", x, "moved").unwrap();
        assert!(matches!(vol.resolve("/b"), Err(MountError::NotFound)));
        let f = vol.resolve("/x/moved/f.txt").unwrap();
        assert_eq!(vol.read_file(f).unwrap(), b"inside a");
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    let dir = vol.resolve("/x/moved").unwrap();
    assert_eq!(dir, moved);
    let node = vol.read_inode(dir).unwrap();
    assert_eq!(node.nlink, 2);
    assert_eq!(vol.read_dir(dir).unwrap().len(), 3);
    let dotdot = vol
        .read_dir(dir)
        .unwrap()
        .into_iter()
        .find(|e| e.name == b"..")
        .unwrap();
    assert_eq!(dotdot.inode, vol.resolve("/x").unwrap(), ".. 要指向新父");
    assert_eq!(vol.read_inode(0).unwrap().nlink, 3, "旧父的 nlink 要减回去");
    let report = vol.fsck().unwrap();
    assert!(
        report.issues.is_empty(),
        "fsck 不该有问题：{:?}",
        report.issues
    );
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn rename_directory_into_itself_is_refused() {
    let (path, spec) = fixture("mvdir-loop");
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let a = vol.mkdir(0, "a").unwrap();
        let inner = vol.mkdir(a, "in").unwrap();
        assert!(matches!(
            vol.rename(0, "a", inner, "loop"),
            Err(MountError::Format(_))
        ));
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    assert!(vol.resolve("/a/in").is_ok());
    assert!(vol.fsck().unwrap().issues.is_empty());
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn unlink_gives_blocks_back() {
    let (path, spec) = fixture("unlink");
    let free_before;
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        free_before = vol.body.free_blocks;
        vol.put_file(0, "gone.bin", &vec![9u8; 12_000]).unwrap();
        assert!(vol.body.free_blocks < free_before);
    }
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.unlink(0, "gone.bin").unwrap();
        assert_eq!(vol.body.free_blocks, free_before);
        assert!(vol.fsck().unwrap().issues.is_empty());
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    assert!(matches!(
        vol.resolve("/gone.bin"),
        Err(MountError::NotFound)
    ));
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn rename_inside_and_across_dirs() {
    let (path, spec) = fixture("rename");
    let ino;
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.mkdir(0, "a").unwrap();
        vol.mkdir(0, "b").unwrap();
        ino = vol.put_file(0, "one.txt", b"1").unwrap();
        assert_eq!(ino, 3);
    }
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.rename(0, "one.txt", 0, "two.txt").unwrap();
        assert!(matches!(vol.resolve("/one.txt"), Err(MountError::NotFound)));
        assert_eq!(vol.resolve("/two.txt").unwrap(), ino);
        let a = vol.resolve("/a").unwrap();
        vol.rename(0, "two.txt", a, "moved.txt").unwrap();
        let moved = vol.resolve("/a/moved.txt").unwrap();
        assert_eq!(vol.read_file(moved).unwrap(), b"1");
        assert!(vol.fsck().unwrap().issues.is_empty());
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    let moved = vol.resolve("/a/moved.txt").unwrap();
    assert_eq!(vol.read_file(moved).unwrap(), b"1");
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn truncate_grows_and_shrinks() {
    let (path, spec) = fixture("trunc");
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.put_file(0, "t.bin", b"abcdefgh").unwrap();
    }
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.truncate(1, 10_000).unwrap();
        let data = vol.read_file(1).unwrap();
        assert_eq!(data.len(), 10_000);
        assert_eq!(&data[..8], b"abcdefgh");
        assert!(data[8..].iter().all(|b| *b == 0), "增长部分必须是 0");
        assert!(vol.fsck().unwrap().issues.is_empty());
    }
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.truncate(1, 4).unwrap();
        assert_eq!(vol.read_file(1).unwrap(), b"abcd");
        assert!(vol.fsck().unwrap().issues.is_empty());
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    assert_eq!(vol.read_file(1).unwrap(), b"abcd");
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn write_at_offset_overwrites_and_extends() {
    let (path, spec) = fixture("offset");
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let ino = vol.put_file(0, "w.txt", b"abcdef").unwrap();
        let end = vol.write_file_at(ino, 3, b"XY").unwrap();
        assert_eq!(end, 5);
        assert_eq!(vol.read_file(ino).unwrap(), b"abcXYf");
        let end = vol.write_file_at(ino, 8, b"Z").unwrap();
        assert_eq!(end, 9);
        let got = vol.read_file(ino).unwrap();
        assert_eq!(&got[..6], b"abcXYf");
        assert_eq!(&got[6..8], &[0, 0]);
        assert_eq!(got[8], b'Z');
        let r = vol.fsck().unwrap();
        assert!(r.issues.is_empty(), "{:?}", r.issues);
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    assert_eq!(vol.read_file(1).unwrap().len(), 9);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn write_at_only_touches_the_blocks_it_covers() {
    let (path, spec) = fixture("patchwrite");
    let data: Vec<u8> = (0..12 * 4096u32).map(|i| (i % 241) as u8).collect();
    let ino;
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        ino = vol.put_file(0, "p.bin", &data).unwrap();
        let free_before = vol.body.free_blocks;
        let at = 5 * 4096 + 100;
        vol.write_file_at(ino, at, b"XY").unwrap();
        assert_eq!(vol.body.free_blocks, free_before, "原地改写不该分配新块");
        let got = vol.read_file(ino).unwrap();
        assert_eq!(got.len(), data.len(), "原地改写不能改大小");
        assert_eq!(&got[at as usize..at as usize + 2], b"XY");
        assert_eq!(&got[..at as usize], &data[..at as usize]);
        assert_eq!(
            &got[at as usize + 2..],
            &data[at as usize + 2..],
            "除目标字节外一个字节都不能变"
        );
        let at2 = 7 * 4096 - 3;
        vol.write_file_at(ino, at2, b"abcdef").unwrap();
        let got = vol.read_file(ino).unwrap();
        assert_eq!(&got[at2 as usize..at2 as usize + 6], b"abcdef");
        let at3 = 20 * 4096 + 7;
        vol.write_file_at(ino, at3, b"tail").unwrap();
        let got = vol.read_file(ino).unwrap();
        assert_eq!(got.len() as u64, at3 + 4);
        assert!(got[15 * 4096..at3 as usize].iter().all(|b| *b == 0));
        assert_eq!(&got[at3 as usize..], b"tail");
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    let report = vol.fsck().unwrap();
    assert!(
        report.issues.is_empty(),
        "fsck 不该有问题：{:?}",
        report.issues
    );
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn truncate_and_write_at_survive_extent_tree_files() {
    let (path, spec) = fixture("bigtrunc");
    let data: Vec<u8> = (0..20 * 4096u32).map(|i| (i % 253) as u8).collect();
    let ino;
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        ino = vol.put_file(0, "big.bin", &data).unwrap();
        assert_ne!(vol.read_inode(ino).unwrap().extent_root, 0);
        vol.truncate(ino, 3 * 4096).unwrap();
        let node = vol.read_inode(ino).unwrap();
        assert_eq!(node.data_blocks(), 3);
        assert_eq!(node.extent_root, 0, "缩回 4 块以内必须清掉叶节点");
        assert_eq!(vol.read_file(ino).unwrap(), data[..3 * 4096]);
        vol.truncate(ino, 9 * 4096).unwrap();
        let node = vol.read_inode(ino).unwrap();
        assert_eq!(node.data_blocks(), 9);
        assert_ne!(node.extent_root, 0);
        let got = vol.read_file(ino).unwrap();
        assert_eq!(&got[..3 * 4096], &data[..3 * 4096]);
        assert!(got[3 * 4096..].iter().all(|b| *b == 0), "扩出来的必须是 0");
        let tail = vol.write_file_at(ino, 7 * 4096, b"tail").unwrap();
        assert_eq!(tail, 7 * 4096 + 4);
        let got = vol.read_file(ino).unwrap();
        assert_eq!(&got[7 * 4096..7 * 4096 + 4], b"tail");
        vol.truncate(ino, 8 * 4096).unwrap();
        let node = vol.read_inode(ino).unwrap();
        assert_eq!(node.data_blocks(), 8);
        assert_ne!(node.extent_root, 0, "还大于 4 块就不能把叶节点还回去");
        assert!(
            vol.fsck().unwrap().issues.is_empty(),
            "缩到 8 块后叶节点必须还在位图里"
        );
        vol.truncate(ino, 0).unwrap();
        let node = vol.read_inode(ino).unwrap();
        assert_eq!(node.data_blocks(), 0);
        assert_eq!(node.extent_root, 0);
        assert!(node.inline_extents.is_empty());
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    assert_eq!(vol.read_file(ino).unwrap(), Vec::<u8>::new());
    let report = vol.fsck().unwrap();
    assert!(
        report.issues.is_empty(),
        "fsck 不该有问题：{:?}",
        report.issues
    );
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn multi_megabyte_file_is_written_in_chunks() {
    let (path, spec) = fixture("chunked");
    let data: Vec<u8> = (0..2 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let ino;
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        ino = vol.put_file(0, "big.bin", &data).unwrap();
        let node = vol.read_inode(ino).unwrap();
        assert_eq!(node.size, data.len() as u64);
        assert!(node.crtime > 0 && node.mtime > 0, "新建文件必须打上时间戳");
        assert_eq!(
            vol.read_file(ino).unwrap(),
            data,
            "分块写的内容必须逐字节一致"
        );
        let extra: Vec<u8> = (0..1024 * 1024u32).map(|i| (i % 97) as u8).collect();
        vol.write_file_at(ino, data.len() as u64, &extra).unwrap();
        let got = vol.read_file(ino).unwrap();
        assert_eq!(got.len(), data.len() + extra.len());
        assert_eq!(&got[data.len()..], &extra[..]);
        vol.truncate(ino, 4 * 1024 * 1024).unwrap();
        assert_eq!(vol.read_inode(ino).unwrap().size, 4 * 1024 * 1024);
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    let got = vol.read_file(ino).unwrap();
    assert_eq!(got.len(), 4 * 1024 * 1024);
    assert_eq!(&got[..data.len()], &data[..]);
    assert_eq!(
        &got[data.len()..data.len() + 1024 * 1024],
        &{
            let e: Vec<u8> = (0..1024 * 1024u32).map(|i| (i % 97) as u8).collect();
            e
        }[..]
    );
    assert!(got[data.len() + 1024 * 1024..].iter().all(|b| *b == 0));
    let report = vol.fsck().unwrap();
    assert!(
        report.issues.is_empty(),
        "fsck 不该有问题：{:?}",
        report.issues
    );
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn chmod_chown_utimes_link_and_symlink() {
    let (path, spec) = fixture("meta");
    let long_target = "x".repeat(200);
    let ino;
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        ino = vol.put_file(0, "f.txt", b"body").unwrap();
        vol.chmod(ino, 0o640).unwrap();
        let node = vol.read_inode(ino).unwrap();
        assert_eq!(node.mode, 0o100_640, "类型位不能被 chmod 改掉");
        assert_ne!(node.ctime, 0, "chmod 要更新 ctime");

        vol.chown(ino, Some(1000), Some(100)).unwrap();
        let node = vol.read_inode(ino).unwrap();
        assert_eq!((node.uid, node.gid), (1000, 100));

        vol.utimes(ino, Some(1_234_567), Some(7_654_321)).unwrap();
        let node = vol.read_inode(ino).unwrap();
        assert_eq!((node.atime, node.mtime), (1_234_567, 7_654_321));
        assert_eq!(vol.read_file(ino).unwrap(), b"body", "改元数据不能碰数据");

        vol.link(0, "g.txt", ino).unwrap();
        assert_eq!(vol.resolve("/g.txt").unwrap(), ino);
        assert_eq!(vol.read_inode(ino).unwrap().nlink, 2);
        vol.unlink(0, "g.txt").unwrap();
        assert_eq!(vol.read_inode(ino).unwrap().nlink, 1);
        assert_eq!(vol.read_file(ino).unwrap(), b"body");
        let d = vol.mkdir(0, "d").unwrap();
        assert!(matches!(vol.link(0, "d2", d), Err(MountError::Format(_))));

        let s1 = vol.symlink(0, "s1", "f.txt").unwrap();
        let s2 = vol.symlink(0, "s2", &long_target).unwrap();
        assert_eq!(vol.read_dir(0).unwrap().len(), 6);
        assert_eq!(vol.readlink(s1).unwrap(), b"f.txt");
        assert_eq!(vol.readlink(s2).unwrap(), long_target.as_bytes());
        assert!(vol.read_inode(s2).unwrap().data_blocks() > 0);
        let short = vol.read_inode(s1).unwrap();
        assert!(short.inline_extents.is_empty() && short.extent_root == 0);
        assert_eq!(vol.read_file(s1).unwrap(), b"f.txt");
    }
    {
        let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
        let s1 = vol.resolve("/s1").unwrap();
        let s2 = vol.resolve("/s2").unwrap();
        assert_eq!(vol.readlink(s1).unwrap(), b"f.txt");
        assert_eq!(vol.readlink(s2).unwrap(), long_target.as_bytes());
    }
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        let s2 = vol.resolve("/s2").unwrap();
        vol.unlink(0, "s2").unwrap();
        assert!(matches!(vol.readlink(s2), Err(MountError::NotFound)));
    }
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    let report = vol.fsck().unwrap();
    assert!(
        report.issues.is_empty(),
        "fsck 不该有问题：{:?}",
        report.issues
    );
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn too_big_file_is_no_space() {
    let (path, spec) = fixture("nospace");
    let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
    let huge = vec![0u8; 64 * 1024 * 1024];
    assert!(matches!(
        vol.put_file(0, "huge.bin", &huge),
        Err(MountError::NoSpace)
    ));
    let report = vol.fsck().unwrap();
    assert!(report.issues.is_empty(), "{:?}", report.issues);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

// ---------------------------------------------------------------------------
// `fsck -y`：修复引擎
//
// 这些用例故意用写路径的内部件（stage_inode / alloc_run / apply_dir）造出
// "只可能是坏卷才有"的状态，再看修复器能不能把它收回到 fsck 干净。
// ---------------------------------------------------------------------------

/// 改 nlink + 造一个泄漏块 → 修完 fsck 必须干净。
#[test]
fn repair_fixes_nlink_and_reclaims_leaked_block() {
    let (path, spec) = fixture("repair-nlink");
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.put_file(0, "a.txt", b"x").unwrap();
        let mut node = vol.read_inode(1).unwrap();
        node.nlink = 9;
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        vol.stage_inode(&mut pages, 1, &node).unwrap();
        vol.flush_inode_pages(pages, &mut pending).unwrap();
        // 再白拿一个块：位图会置位，但没有任何 inode 认领它 = 泄漏
        vol.alloc_run(1, &mut pending).unwrap();
        vol.commit(pending).unwrap();
    }
    let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
    let before = vol.fsck().unwrap();
    assert!(before.issues.iter().any(|i| i.code == "nlink-mismatch"));
    assert!(before.issues.iter().any(|i| i.code == "block-leak"));

    let result = vol.repair().unwrap();
    assert!(result.refused.is_none(), "{:?}", result.refused);
    assert!(result.remaining.is_empty(), "{:?}", result.remaining);
    assert!(result.fixes.iter().any(|f| f.code == "nlink-mismatch"));
    assert!(result.fixes.iter().any(|f| f.code == "bitmap-rebuilt"));
    let after = vol.fsck().unwrap();
    assert!(after.issues.is_empty(), "{:?}", after.issues);
    assert_eq!(vol.read_inode(1).unwrap().nlink, 1);
    drop(vol);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

/// 目录项指向一个根本不存在的 inode → 修掉这条项，目录本身还在。
#[test]
fn repair_drops_dangling_directory_entry() {
    let (path, spec) = fixture("repair-dangling");
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.put_file(0, "keep.txt", b"keep").unwrap();
        let root = vol.read_inode(0).unwrap();
        let dgen = vol.dir_generation(&root).unwrap();
        let mut rows = vol.rows_of(0, dgen).unwrap();
        rows.push(vol.dir_row(0, dgen, b"ghost.txt", 400).unwrap());
        rows.sort_by_key(|r| r.0);
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        vol.apply_dir(0, &root, dgen, rows, &mut pending, &mut pages)
            .unwrap();
        vol.flush_inode_pages(pages, &mut pending).unwrap();
        vol.commit(pending).unwrap();
    }
    let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
    let before = vol.fsck().unwrap();
    assert!(
        before.issues.iter().any(|i| i.code == "dir-entry-dangling"),
        "{:?}",
        before.issues
    );
    let result = vol.repair().unwrap();
    assert!(result.remaining.is_empty(), "{:?}", result.remaining);
    assert!(matches!(
        vol.resolve("/ghost.txt"),
        Err(MountError::NotFound)
    ));
    assert_eq!(vol.resolve("/keep.txt").unwrap(), 1);
    assert!(vol.fsck().unwrap().issues.is_empty());
    drop(vol);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

/// 一块被两个 inode 认领：修不了，必须整体拒绝，而且一个字节都不改。
#[test]
fn repair_refuses_when_a_block_has_two_owners() {
    let (path, spec) = fixture("repair-refuse");
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.put_file(0, "a.txt", &[0x11u8; 8192]).unwrap();
        vol.put_file(0, "b.txt", &[0x22u8; 4096]).unwrap();
        let a = vol.read_inode(1).unwrap();
        let mut b = vol.read_inode(2).unwrap();
        // 让 b 的 extent 指向 a 的第一块
        b.inline_extents = vec![Extent {
            logic: 0,
            phys: a.inline_extents[0].phys,
            len: 1,
        }];
        let mut pending = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        vol.stage_inode(&mut pages, 2, &b).unwrap();
        vol.flush_inode_pages(pages, &mut pending).unwrap();
        vol.commit(pending).unwrap();
    }
    let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
    assert!(
        vol.fsck()
            .unwrap()
            .issues
            .iter()
            .any(|i| i.code == "block-double-owned")
    );
    let result = vol.repair().unwrap();
    assert!(
        result
            .refused
            .as_deref()
            .unwrap_or("")
            .contains("block-double-owned"),
        "{:?}",
        result.refused
    );
    assert!(result.fixes.is_empty(), "拒绝时不许改任何东西");
    drop(vol);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}
