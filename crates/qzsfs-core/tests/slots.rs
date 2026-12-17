// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 密钥槽管理（`passwd` / `destroy`）的边界：改密之后旧口令必须失效、新口令必须能读；
//! 销毁之后任何口令都解不开，但格式仍然合法、明文头仍然读得出。
//!
//! 用 mini-mkfs 建卷（`SlotParams::TEST`，16 MiB / 1 轮），所以一条用例几十毫秒；
//! 生产参数（256 MiB / 3 轮）的路径由 `qzsfs-cli` 的黑盒用例覆盖。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use qzsfs_core::{MountError, Volume};
use qzsfs_format::PlainHeader;
use qzsfs_mkfs::{ImageSpec, TestFile, build};
use qzsfs_testkit::Scratch;

const OLD: &[u8] = b"old-pass";
const NEW: &[u8] = b"new-pass";

fn scratch(tag: &str) -> Scratch {
    Scratch::file(tag, "vol.img")
}

fn image(tag: &str) -> Scratch {
    let path = scratch(tag);
    let spec = ImageSpec {
        passphrase: OLD.to_vec(),
        files: vec![TestFile::new("seed.txt", b"seed\n".to_vec())],
        ..ImageSpec::empty_64mib()
    };
    build(&path, &spec).unwrap();
    path
}

fn slot_bytes_used(path: &Path) -> usize {
    let block = std::fs::read(path).unwrap();
    let header = PlainHeader::parse(&block[..4096]).ok().unwrap();
    (0..qzsfs_format::KEY_SLOTS)
        .filter(|i| header.slot(*i).is_some_and(|s| s.iter().any(|b| *b != 0)))
        .count()
}

#[test]
fn change_passphrase_switches_slots_and_keeps_data() {
    let path = image("passwd");

    {
        let mut vol = Volume::open_rw(&path, OLD).unwrap();
        vol.change_passphrase(NEW).unwrap();
    }

    assert!(matches!(Volume::open(&path, OLD), Err(MountError::Unlock)));
    let mut vol = Volume::open(&path, NEW).unwrap();
    let root = vol.resolve("/").unwrap();
    let ino = vol.resolve("/seed.txt").unwrap();
    assert_eq!(vol.read_file(ino).unwrap(), b"seed\n");
    assert_eq!(vol.fsck().unwrap().issues.len(), 0);
    assert_eq!(root, 0);
}

/// 改密之后再写一笔、再开卷：如果 `sb_raw` 没跟着换，写超级块时会把旧槽写回去，
/// 新口令会在"下一次写"之后悄悄失效。这条用例专门盯它。
#[test]
fn change_passphrase_survives_later_writes() {
    let path = image("passwd-write");

    {
        let mut vol = Volume::open_rw(&path, OLD).unwrap();
        vol.change_passphrase(NEW).unwrap();
        let root = vol.resolve("/").unwrap();
        vol.put_file(root, "after.txt", b"after\n").unwrap();
    }

    assert!(matches!(Volume::open(&path, OLD), Err(MountError::Unlock)));
    let mut vol = Volume::open(&path, NEW).unwrap();
    let ino = vol.resolve("/after.txt").unwrap();
    assert_eq!(vol.read_file(ino).unwrap(), b"after\n");
    assert_eq!(vol.fsck().unwrap().issues.len(), 0);
}

#[test]
fn destroy_clears_every_slot_and_keeps_format_valid() {
    let path = image("destroy");
    assert_eq!(slot_bytes_used(&path), 1, "建卷只该写一个槽");

    {
        let mut vol = Volume::open_rw(&path, OLD).unwrap();
        vol.destroy_keys().unwrap();
    }

    assert_eq!(slot_bytes_used(&path), 0, "销毁后槽区必须全零");
    assert!(matches!(Volume::open(&path, OLD), Err(MountError::Unlock)));
    assert!(matches!(Volume::open(&path, NEW), Err(MountError::Unlock)));
    assert!(matches!(Volume::open(&path, b""), Err(MountError::Unlock)));
}

#[test]
fn add_passphrase_slot_unlocks_with_either_and_survives_writes() {
    let path = image("slot-add");
    let recovery = b"recovery-pass".to_vec();

    {
        let mut vol = Volume::open_rw(&path, OLD).unwrap();
        let index = vol.add_passphrase_slot(&recovery).unwrap();
        assert_eq!(index, 1, "第一个空槽是 1 号");
        let root = vol.resolve("/").unwrap();
        vol.put_file(root, "after.txt", b"after\n").unwrap();
    }

    assert_eq!(slot_bytes_used(&path), 2);
    for pass in [OLD, recovery.as_slice()] {
        let mut vol = Volume::open(&path, pass).unwrap();
        let ino = vol.resolve("/after.txt").unwrap();
        assert_eq!(vol.read_file(ino).unwrap(), b"after\n");
        assert_eq!(vol.fsck().unwrap().issues.len(), 0);
    }
    assert!(matches!(
        Volume::open(&path, b"wrong-pass"),
        Err(MountError::Unlock)
    ));
}

#[test]
fn change_passphrase_leaves_other_slots_working() {
    let path = image("slot-add-passwd");
    let recovery = b"recovery-pass".to_vec();
    {
        let mut vol = Volume::open_rw(&path, OLD).unwrap();
        vol.add_passphrase_slot(&recovery).unwrap();
        vol.change_passphrase(NEW).unwrap();
    }
    assert!(matches!(Volume::open(&path, OLD), Err(MountError::Unlock)));
    assert!(Volume::open(&path, NEW).is_ok());
    assert!(Volume::open(&path, &recovery).is_ok());
}

#[test]
fn add_passphrase_slot_rejects_empty_and_full_slots() {
    let path = image("slot-full");
    let mut vol = Volume::open_rw(&path, OLD).unwrap();
    assert!(matches!(
        vol.add_passphrase_slot(b""),
        Err(MountError::Format(_))
    ));
    for i in 1..qzsfs_format::KEY_SLOTS {
        let pass = format!("extra-{i}");
        assert_eq!(vol.add_passphrase_slot(pass.as_bytes()).unwrap(), i);
    }
    let too_many = vol.add_passphrase_slot(b"one-too-many");
    assert!(matches!(too_many, Err(MountError::Format(_))));
    drop(vol);
    assert_eq!(slot_bytes_used(&path), qzsfs_format::KEY_SLOTS);
    assert!(Volume::open(&path, b"extra-7").is_ok());
}

#[test]
fn empty_new_passphrase_is_rejected() {
    let path = image("empty-new");
    let mut vol = Volume::open_rw(&path, OLD).unwrap();
    assert!(matches!(
        vol.change_passphrase(b""),
        Err(MountError::Format(_))
    ));
    drop(vol);
    assert!(Volume::open(&path, OLD).is_ok());
}
