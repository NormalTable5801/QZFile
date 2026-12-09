// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 验收项"密文序确认"：镜像里不该出现明文文件名、明文内容或明文目录项。
//! 做法是把整镜像当字节流扫一遍，找几个足够长的特征串。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Read;
use std::path::PathBuf;

use qzsfs_core::Volume;
use qzsfs_mkfs::{ImageSpec, TestFile, build};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qzsfs-plain-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("vol.img")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn names_and_contents_never_appear_in_the_raw_image() {
    let path = scratch("scan");
    let secret_name = "top-secret-document.txt";
    let secret_body = b"the quick brown fox jumps over the lazy dog";
    let spec = ImageSpec {
        files: vec![TestFile::new(secret_name, secret_body.to_vec())],
        ..ImageSpec::empty_64mib()
    };
    build(&path, &spec).unwrap();

    // 先确认明文确实读得出来（否则下面"扫不到"没有意义）
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    let ino = vol.resolve(&format!("/{secret_name}")).unwrap();
    assert_eq!(vol.read_file(ino).unwrap(), secret_body);
    drop(vol);

    let mut raw = Vec::new();
    std::fs::File::open(&path)
        .unwrap()
        .read_to_end(&mut raw)
        .unwrap();
    assert!(
        !contains(&raw, secret_name.as_bytes()),
        "文件名明文进了镜像"
    );
    assert!(!contains(&raw, secret_body), "文件内容明文进了镜像");
    assert!(!contains(&raw, b"hello.txt"), "占位名不该出现");
    assert!(
        !contains(&raw, b"qzsfs-empty-8gib"),
        "卷标属体，不该以明文出现"
    );
    // 正对照：明文头本来就该是明文
    assert!(contains(&raw, b"QZSFSBIN"));

    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

/// M3 写路径也必须"密文序"：经 `put_file` 落盘的名字与内容，同样不许以明文出现。
#[test]
fn written_through_put_file_never_appears_in_clear() {
    let path = scratch("put-scan");
    let spec = ImageSpec::empty_64mib();
    build(&path, &spec).unwrap();

    let name = "written-after-mkfs-secret.txt";
    let body = b"content created by the M3 write path, never in clear";
    {
        let mut vol = Volume::open_rw(&path, &spec.passphrase).unwrap();
        vol.put_file(0, name, body).unwrap();
    }

    // 先证明读得出来
    let mut vol = Volume::open(&path, &spec.passphrase).unwrap();
    let ino = vol.resolve(&format!("/{name}")).unwrap();
    assert_eq!(vol.read_file(ino).unwrap(), body);
    drop(vol);

    let mut raw = Vec::new();
    std::fs::File::open(&path)
        .unwrap()
        .read_to_end(&mut raw)
        .unwrap();
    assert!(!contains(&raw, name.as_bytes()), "写路径把文件名写成了明文");
    assert!(!contains(&raw, body), "写路径把内容写成了明文");
    assert!(contains(&raw, b"QZSFSBIN"));
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}
