//! 挂载本身要 `/dev/fuse`，沙箱里没有——所以这里测的是挂载点背后的那层翻译：
//! inode 号映射、属性换算、目录列举、按偏移读。逻辑对了，回调只是搬运。

#![cfg(unix)]

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fuser::FileType;
use qzsfs_fuse::{FileKind, Tree};
use qzsfs_mkfs::{ImageSpec, TestFile, build};

struct Fixture {
    dir: std::path::PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("qzsfs-fuse-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = ImageSpec {
            files: vec![
                TestFile::new("hello.txt", b"hello from qzsfs\n".to_vec()),
                TestFile::new(
                    "big.bin",
                    (0..9000u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>(),
                ),
            ],
            ..ImageSpec::empty_64mib()
        };
        build(&dir.join("vol.img"), &spec).unwrap();
        Self { dir }
    }

    fn tree(&self) -> Tree {
        Tree::open(self.dir.join("vol.img"), b"qzsfs-test").unwrap()
    }

    fn tree_rw(&self) -> Tree {
        Tree::open_rw(self.dir.join("vol.img"), b"qzsfs-test").unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

#[test]
fn root_is_fuse_ino_one_and_is_a_directory() {
    let fx = Fixture::new("root");
    let mut tree = fx.tree();
    let attr = tree.attr(1).unwrap();
    assert_eq!(attr.ino, 1);
    assert_eq!(attr.kind, FileType::Directory);
    assert_eq!(attr.perm & 0o777, 0o755);
    assert_eq!(attr.nlink, 2);
}

#[test]
fn lookup_maps_qzsfs_ino_zero_based_to_fuse_one_based() {
    let fx = Fixture::new("lookup");
    let mut tree = fx.tree();
    // qzsfs: 根 0、hello.txt 1、big.bin 2 → fuse: 1 / 2 / 3
    let hello = tree.lookup(1, "hello.txt").unwrap();
    assert_eq!(hello.ino, 2);
    assert_eq!(hello.kind, FileType::RegularFile);
    assert_eq!(hello.size, 17);
    assert_eq!(hello.perm & 0o777, 0o644);
    assert_eq!(hello.nlink, 1);

    let big = tree.lookup(1, "big.bin").unwrap();
    assert_eq!(big.ino, 3);
    assert_eq!(big.size, 9000);
    assert_eq!(big.blocks, 24, "9000 B 占 3 块，按 512 B 记 24");

    assert!(tree.lookup(1, "nope").is_err());
    assert!(
        tree.lookup(2, "hello.txt").is_err(),
        "普通文件当目录查要失败"
    );
}

#[test]
fn readdir_lists_dot_dotdot_and_files() {
    let fx = Fixture::new("readdir");
    let mut tree = fx.tree();
    let mut names: Vec<String> = tree
        .readdir(1, 0)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    assert_eq!(names, vec![".", "..", "big.bin", "hello.txt"]);

    let kinds: Vec<FileKind> = tree
        .readdir(1, 0)
        .unwrap()
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert!(
        kinds
            .iter()
            .all(|k| *k == FileKind::Dir || *k == FileKind::File)
    );

    // offset 是"从第几条开始"：跳过前 2 条应只剩两个文件
    let rest = tree.readdir(1, 2).unwrap();
    assert_eq!(rest.len(), 2);
    assert!(rest.iter().all(|e| e.kind == FileKind::File));
}

#[test]
fn read_slices_by_offset_and_clamps_at_eof() {
    let fx = Fixture::new("read");
    let mut tree = fx.tree();
    assert_eq!(tree.read(2, 0, 5).unwrap(), b"hello");
    assert_eq!(tree.read(2, 6, 4).unwrap(), b"from");
    assert_eq!(tree.read(2, 100, 10).unwrap(), b"", "越界读返回空，不报错");

    let big = tree.read(3, 4090, 12).unwrap();
    let want: Vec<u8> = (4090..4102u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(big, want, "跨块读要接得上");
}

#[test]
fn statfs_matches_data_area_accounting() {
    let fx = Fixture::new("statfs");
    let tree = fx.tree();
    let fs = tree.statfs_info();
    assert_eq!(fs.block_size, 4096);
    assert_eq!(fs.blocks_total, 16_384 - 656);
    assert_eq!(
        fs.blocks_free,
        fs.blocks_total - 5,
        "根目录 1 + 16B 1 + 9000B 3"
    );
    assert_eq!(fs.inodes_total, 4096);
    assert_eq!(fs.inodes_free, 4093);
}

#[test]
fn wrong_passphrase_is_refused_before_any_mount() {
    let fx = Fixture::new("wrong");
    match Tree::open(fx.dir.join("vol.img"), b"wrong") {
        Err(qzsfs_core::MountError::Unlock) => {}
        Err(e) => panic!("错口令不该建出树：{e}"),
        Ok(_) => panic!("错口令居然建出了树"),
    }
}

#[test]
fn writable_tree_creates_writes_and_unlinks() {
    let fx = Fixture::new("rw");
    {
        let mut tree = fx.tree_rw();
        assert!(tree.is_writable());
        let dir = tree.mkdir(1, "newdir").unwrap();
        let file = tree.create(dir.ino, "made.txt").unwrap();
        assert_eq!(tree.write(file.ino, 0, b"hello via fuse").unwrap(), 14);
        let got = tree.read(file.ino, 0, 100).unwrap();
        assert_eq!(got, b"hello via fuse");
        // 偏移写扩展
        assert_eq!(tree.write(file.ino, 14, b"!").unwrap(), 1);
        assert_eq!(tree.read(file.ino, 0, 100).unwrap(), b"hello via fuse!");

        let renamed = tree.rename(dir.ino, "made.txt", 1, "moved.txt");
        assert!(renamed.is_ok());
        tree.unlink(1, "moved.txt").unwrap();
        tree.rmdir(1, "newdir").unwrap();
    }
    // 只读打开看到的是写后的样子
    let mut tree = fx.tree();
    assert!(!tree.is_writable());
    let root = tree.readdir(1, 0).unwrap();
    assert!(!root.iter().any(|e| e.name == "moved.txt"));
    assert!(!root.iter().any(|e| e.name == "newdir"));
}

#[test]
fn symlink_link_and_setattr_flow_through_the_tree() {
    let fx = Fixture::new("links");
    let mut tree = fx.tree_rw();
    let root = 1;

    // 符号链接：建、读目标、看起来是 Link
    let link = tree.symlink(root, "shortcut", "hello.txt").unwrap();
    assert_eq!(link.kind, FileType::Symlink);
    assert_eq!(tree.readlink(link.ino).unwrap(), b"hello.txt");

    // 硬链接：nlink 变 2，两条名字查得到同一个 inode
    let target = tree.lookup(root, "hello.txt").unwrap();
    let linked = tree.link(target.ino, root, "alias.txt").unwrap();
    assert_eq!(linked.ino, target.ino);
    assert_eq!(linked.nlink, 2);
    assert_eq!(tree.lookup(root, "alias.txt").unwrap().ino, target.ino);

    // chmod / chown / utimes
    let after = tree.chmod(target.ino, 0o600).unwrap();
    assert_eq!(after.perm & 0o777, 0o600);
    let after = tree.chown(target.ino, Some(1000), Some(1000)).unwrap();
    assert_eq!((after.uid, after.gid), (1000, 1000));
    let after = tree.utimes(target.ino, Some(0), Some(0)).unwrap();
    assert_eq!(after.mtime, std::time::UNIX_EPOCH);

    // 删掉 alias 之后 inode 还在（nlink 回到 1）
    tree.unlink(root, "alias.txt").unwrap();
    assert_eq!(tree.lookup(root, "hello.txt").unwrap().nlink, 1);
    assert_eq!(tree.read(target.ino, 0, 5).unwrap(), b"hello");
}

#[test]
fn read_only_tree_refuses_writes() {
    let fx = Fixture::new("ro");
    let mut tree = fx.tree();
    assert!(matches!(
        tree.create(1, "nope.txt"),
        Err(qzsfs_core::MountError::ReadOnly)
    ));
    assert!(matches!(
        tree.mkdir(1, "nope"),
        Err(qzsfs_core::MountError::ReadOnly)
    ));
}

#[test]
fn set_size_truncates_through_tree() {
    let fx = Fixture::new("trunc");
    let mut tree = fx.tree_rw();
    let hello = tree.lookup(1, "hello.txt").unwrap();
    let attr = tree.set_size(hello.ino, 5).unwrap();
    assert_eq!(attr.size, 5);
    assert_eq!(tree.read(hello.ino, 0, 100).unwrap(), b"hello");
}
