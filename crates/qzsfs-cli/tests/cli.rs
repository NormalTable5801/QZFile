//! `qzsfs` 的黑盒用例：用 `mini-mkfs` 建镜像，只经进程边界验证命令面与退出码。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;

use qzsfs_mkfs::{ImageSpec, TestFile, build};

struct Fixture {
    dir: PathBuf,
    image: PathBuf,
    pass_file: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("qzsfs-cli-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("vol.img");
        let spec = ImageSpec {
            files: vec![
                TestFile::new("hello.txt", b"hello from qzsfs\n".to_vec()),
                TestFile::new("data.bin", vec![0xab; 5000]),
            ],
            ..ImageSpec::empty_64mib()
        };
        build(&image, &spec).unwrap();
        let pass_file = dir.join("pass.txt");
        std::fs::write(&pass_file, "qzsfs-test\n").unwrap();
        Self {
            dir,
            image,
            pass_file,
        }
    }

    fn run(&self, args: &[&str]) -> (i32, Vec<u8>, String) {
        self.run_env(args, None)
    }

    fn run_env(&self, args: &[&str], pass_env: Option<&str>) -> (i32, Vec<u8>, String) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_qzsfs"));
        cmd.args(args);
        cmd.env_remove("QZSFS_PASSPHRASE");
        if let Some(p) = pass_env {
            cmd.env("QZSFS_PASSPHRASE", p);
        }
        let out = cmd.output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            out.stdout,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

#[test]
fn info_without_passphrase_reads_header_only() {
    let fx = Fixture::new("info");
    let (code, out, _) = fx.run(&["info", fx.image.to_str().unwrap()]);
    assert_eq!(code, 0);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("标称容量       16384 块"));
    assert!(out.contains("密钥槽         已用 1 / 8"));
    assert!(!out.contains("卷标"), "不给口令不该显示体里的字段");
}

#[test]
fn info_with_passphrase_shows_body() {
    let fx = Fixture::new("info-pass");
    let (code, out, _) = fx.run_env(
        &[
            "info",
            fx.image.to_str().unwrap(),
            "--passphrase-file",
            fx.pass_file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(code, 0);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("卷标           qzsfs-empty-8gib"));
    assert!(out.contains("超级块 seq     1"));
}

#[test]
fn ls_lists_root_and_hides_nothing() {
    let fx = Fixture::new("ls");
    let (code, out, err) = fx.run_env(&["ls", fx.image.to_str().unwrap()], Some("qzsfs-test"));
    assert_eq!(code, 0, "stderr: {err}");
    let out = String::from_utf8(out).unwrap();
    let mut names: Vec<&str> = out.lines().map(|l| l.split_once('\t').unwrap().1).collect();
    names.sort();
    assert_eq!(names, vec![".", "..", "data.bin", "hello.txt"]);
}

#[test]
fn cat_returns_exact_bytes() {
    let fx = Fixture::new("cat");
    let (code, out, _) = fx.run_env(
        &["cat", fx.image.to_str().unwrap(), "/hello.txt"],
        Some("qzsfs-test"),
    );
    assert_eq!(code, 0);
    assert_eq!(out, b"hello from qzsfs\n");

    let (code, out, _) = fx.run_env(
        &["cat", fx.image.to_str().unwrap(), "/data.bin"],
        Some("qzsfs-test"),
    );
    assert_eq!(code, 0);
    assert_eq!(out.len(), 5000);
    assert!(out.iter().all(|b| *b == 0xab));
}

#[test]
fn stat_reports_extent() {
    let fx = Fixture::new("stat");
    let (code, out, _) = fx.run_env(
        &["stat", fx.image.to_str().unwrap(), "/data.bin"],
        Some("qzsfs-test"),
    );
    assert_eq!(code, 0);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("size       5000"));
    assert!(out.contains("logic 0 → phys"));
}

#[test]
fn wrong_passphrase_exits_five() {
    let fx = Fixture::new("wrong");
    let (code, _, err) = fx.run_env(
        &["ls", fx.image.to_str().unwrap()],
        Some("not-the-password"),
    );
    assert_eq!(code, 5, "stderr: {err}");
    assert!(err.contains("解锁失败"));
}

#[test]
fn missing_path_exits_one() {
    let fx = Fixture::new("missing");
    let (code, _, _) = fx.run_env(
        &["cat", fx.image.to_str().unwrap(), "/nope"],
        Some("qzsfs-test"),
    );
    assert_eq!(code, 1);
}

#[test]
fn unknown_command_exits_one() {
    let fx = Fixture::new("usage");
    let (code, _, _) = fx.run(&["frobnicate"]);
    assert_eq!(code, 1);
}

#[test]
fn fsck_on_fresh_volume_exits_zero() {
    let fx = Fixture::new("fsck");
    let (code, out, err) = fx.run_env(&["fsck", fx.image.to_str().unwrap()], Some("qzsfs-test"));
    assert_eq!(code, 0, "stderr: {err}");
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("干净：0 项问题"));
    assert!(out.contains("inode 3 个（目录 1 / 文件 2 / 符号链接 0）"));
}

#[test]
fn fsck_requires_passphrase() {
    let fx = Fixture::new("fsck-nopass");
    let (code, _, err) = fx.run(&["fsck", fx.image.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("要解锁"));
}

#[test]
fn ls_long_shows_mode_and_size() {
    let fx = Fixture::new("ls-l");
    let (code, out, err) = fx.run_env(
        &["ls", fx.image.to_str().unwrap(), "-l"],
        Some("qzsfs-test"),
    );
    assert_eq!(code, 0, "stderr: {err}");
    let out = String::from_utf8(out).unwrap();
    let hello = out
        .lines()
        .find(|l| l.ends_with(" hello.txt"))
        .expect("长格式里应有 hello.txt");
    assert!(hello.starts_with("-644"), "实际：{hello}");
    assert!(
        hello.contains(" 17 "),
        "size 列应显示 17（\"hello from qzsfs\\n\"）：{hello}"
    );
}

#[test]
fn put_then_cat_roundtrip() {
    let fx = Fixture::new("put");
    let local = fx.dir.join("upload.bin");
    std::fs::write(&local, b"written through the CLI\n").unwrap();
    let (code, out, err) = fx.run_env(
        &[
            "put",
            fx.image.to_str().unwrap(),
            "/up.txt",
            local.to_str().unwrap(),
        ],
        Some("qzsfs-test"),
    );
    assert_eq!(code, 0, "stderr: {err}");
    assert!(String::from_utf8_lossy(&out).contains("inode"));

    let (code, out, err) = fx.run_env(
        &["cat", fx.image.to_str().unwrap(), "/up.txt"],
        Some("qzsfs-test"),
    );
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out, b"written through the CLI\n");

    // 再 put 同名：退出码 7（EEXIST），且不破坏原文件
    let (code, _, err) = fx.run_env(
        &[
            "put",
            fx.image.to_str().unwrap(),
            "/up.txt",
            local.to_str().unwrap(),
        ],
        Some("qzsfs-test"),
    );
    assert_eq!(code, 7, "stderr: {err}");
    let (code, out, _) = fx.run_env(
        &["cat", fx.image.to_str().unwrap(), "/up.txt"],
        Some("qzsfs-test"),
    );
    assert_eq!(code, 0);
    assert_eq!(out, b"written through the CLI\n");
}

#[test]
fn put_into_missing_dir_is_not_found() {
    let fx = Fixture::new("put-miss");
    let local = fx.dir.join("x.bin");
    std::fs::write(&local, b"x").unwrap();
    let (code, _, _) = fx.run_env(
        &[
            "put",
            fx.image.to_str().unwrap(),
            "/nope/x.bin",
            local.to_str().unwrap(),
        ],
        Some("qzsfs-test"),
    );
    assert_eq!(code, 1);
}

#[test]
fn mkdir_put_mv_rm_rmdir_and_fsck_stay_clean() {
    let fx = Fixture::new("tree");
    let local = fx.dir.join("payload.txt");
    std::fs::write(&local, b"payload\n").unwrap();
    let env = Some("qzsfs-test");
    let img = fx.image.to_str().unwrap();

    assert_eq!(fx.run_env(&["mkdir", img, "/d"], env).0, 0);
    assert_eq!(
        fx.run_env(&["put", img, "/d/p.txt", local.to_str().unwrap()], env)
            .0,
        0
    );
    assert_eq!(fx.run_env(&["mv", img, "/d/p.txt", "/d/q.txt"], env).0, 0);
    let (code, out, _) = fx.run_env(&["cat", img, "/d/q.txt"], env);
    assert_eq!(code, 0);
    assert_eq!(out, b"payload\n");

    // 非空目录不能删
    assert_eq!(fx.run_env(&["rmdir", img, "/d"], env).0, 7);
    assert_eq!(fx.run_env(&["rm", img, "/d/q.txt"], env).0, 0);
    assert_eq!(fx.run_env(&["rmdir", img, "/d"], env).0, 0);
    // 删不存在的
    assert_eq!(fx.run_env(&["rm", img, "/d/q.txt"], env).0, 1);

    let (code, out, err) = fx.run_env(&["fsck", img], env);
    assert_eq!(code, 0, "fsck 应零问题：{err}");
    assert!(String::from_utf8_lossy(&out).contains("问题"));
}

#[test]
fn mv_moves_a_whole_directory() {
    let fx = Fixture::new("mvdir");
    let img = fx.image.to_str().unwrap();
    let env = Some("qzsfs-test");
    let local = fx.dir.join("in.txt");
    std::fs::write(&local, b"inner\n").unwrap();

    assert_eq!(fx.run_env(&["mkdir", img, "/src"], env).0, 0);
    assert_eq!(fx.run_env(&["mkdir", img, "/dst"], env).0, 0);
    assert_eq!(
        fx.run_env(&["put", img, "/src/in.txt", local.to_str().unwrap()], env)
            .0,
        0
    );
    assert_eq!(fx.run_env(&["mv", img, "/src", "/dst/moved"], env).0, 0);
    // 老路径没了，新路径整棵都在
    assert_eq!(fx.run_env(&["cat", img, "/src/in.txt"], env).0, 1);
    let (code, out, _) = fx.run_env(&["cat", img, "/dst/moved/in.txt"], env);
    assert_eq!(code, 0);
    assert_eq!(out, b"inner\n");
    // 不能把目录挪进自己的子树（不能静默成功，也不能把树弄坏）
    assert_eq!(fx.run_env(&["mkdir", img, "/dst/moved/sub"], env).0, 0);
    assert_ne!(
        fx.run_env(&["mv", img, "/dst/moved", "/dst/moved/sub/loop"], env)
            .0,
        0
    );
    assert_eq!(fx.run_env(&["cat", img, "/dst/moved/in.txt"], env).0, 0);

    let (code, _, err) = fx.run_env(&["fsck", img], env);
    assert_eq!(code, 0, "fsck 应零问题：{err}");
}

#[test]
fn truncate_through_cli_changes_size() {
    let fx = Fixture::new("trunc");
    let img = fx.image.to_str().unwrap();
    let env = Some("qzsfs-test");
    assert_eq!(fx.run_env(&["truncate", img, "/hello.txt", "4"], env).0, 0);
    let (code, out, _) = fx.run_env(&["cat", img, "/hello.txt"], env);
    assert_eq!(code, 0);
    assert_eq!(out, b"hell");
}
