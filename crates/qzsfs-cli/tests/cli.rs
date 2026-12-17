// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs` 的黑盒用例：用 `mini-mkfs` 建镜像，只经进程边界验证命令面与退出码。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;

use qzsfs_mkfs::{ImageSpec, TestFile, build};
use qzsfs_testkit::Scratch;

struct Fixture {
    /// 唯一作用是活到用例结束、析构时删目录；没人读它，所以带下划线。
    _keep: Scratch,
    /// `keep` 的目录，单独存一份省得每个调用点都 `.dir_path()`。
    dir: PathBuf,
    image: PathBuf,
    pass_file: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let keep = Scratch::dir(tag);
        let dir = keep.dir_path().to_path_buf();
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
            _keep: keep,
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

#[test]
fn info_without_passphrase_reads_header_only() {
    let fx = Fixture::new("info");
    let (code, out, _) = fx.run(&["info", fx.image.to_str().unwrap()]);
    assert_eq!(code, 0);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("nominal        16384 blocks"));
    assert!(out.contains("key slots      used 1 / 8"));
    assert!(!out.contains("\nlabel"), "不给口令不该显示体里的字段");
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
    assert!(out.contains("label          qzsfs-empty-8gib"));
    assert!(out.contains("superblock seq 1"));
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
    assert!(err.contains("unlock failed"));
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
    assert!(out.contains("clean: 0 problems"));
    assert!(out.contains("inodes 3 (dirs 1 / files 2 / symlinks 0)"));
}

#[test]
fn fsck_requires_passphrase() {
    let fx = Fixture::new("fsck-nopass");
    let (code, _, err) = fx.run(&["fsck", fx.image.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("needs the passphrase"));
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

    assert_eq!(fx.run_env(&["rmdir", img, "/d"], env).0, 7);
    assert_eq!(fx.run_env(&["rm", img, "/d/q.txt"], env).0, 0);
    assert_eq!(fx.run_env(&["rmdir", img, "/d"], env).0, 0);
    assert_eq!(fx.run_env(&["rm", img, "/d/q.txt"], env).0, 1);

    let (code, out, err) = fx.run_env(&["fsck", img], env);
    assert_eq!(code, 0, "fsck 应零问题：{err}");
    assert!(String::from_utf8_lossy(&out).contains("problems"));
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
    assert_eq!(fx.run_env(&["cat", img, "/src/in.txt"], env).0, 1);
    let (code, out, _) = fx.run_env(&["cat", img, "/dst/moved/in.txt"], env);
    assert_eq!(code, 0);
    assert_eq!(out, b"inner\n");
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

/// 不需要预置镜像的命令（`create`）直接跑进程边界。
fn run_bin(args: &[&str]) -> (i32, Vec<u8>, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_qzsfs"));
    cmd.args(args);
    cmd.env_remove("QZSFS_PASSPHRASE");
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `create` 写出来的卷必须当场能过 `fsck`。这条才证明建卷真的自洽，
/// 而不只是"文件长度对了"。
#[test]
fn create_builds_a_volume_that_fsck_accepts() {
    let keep = Scratch::dir("cli-create");
    let dir = keep.dir_path();
    let img = dir.join("new.qzs");
    let pass_file = dir.join("p.txt");
    std::fs::write(&pass_file, "s3cret\n").unwrap();
    let (i, p) = (img.to_str().unwrap(), pass_file.to_str().unwrap());

    let (code, out, err) = run_bin(&[
        "create",
        i,
        "--size",
        "64M",
        "--label",
        "新卷",
        "--passphrase-file",
        p,
    ]);
    assert_eq!(code, 0, "建卷失败：{err}");
    assert!(
        String::from_utf8_lossy(&out).contains("image created"),
        "缺少建卷摘要：{out:?}"
    );

    let (code, _, err) = run_bin(&["fsck", i, "--passphrase-file", p]);
    assert_eq!(code, 0, "create 出来的卷 fsck 必须干净：{err}");

    let (code, _, err) = run_bin(&["create", i, "--passphrase-file", p]);
    assert_eq!(code, 7, "{err}");
    assert!(err.contains("target exists"), "{err}");

    // --force 才覆盖
    let (code, _, err) = run_bin(&[
        "create",
        i,
        "--force",
        "--size",
        "64M",
        "--passphrase-file",
        p,
    ]);
    assert_eq!(code, 0, "{err}");

    let x1 = dir.join("x1.qzs");
    let x2 = dir.join("x2.qzs");
    let x3 = dir.join("x3.qzs");
    assert_eq!(
        run_bin(&[
            "create",
            x1.to_str().unwrap(),
            "--size",
            "65537",
            "--passphrase-file",
            p
        ])
        .0,
        1
    );
    assert_eq!(
        run_bin(&[
            "create",
            x2.to_str().unwrap(),
            "--size",
            "32M",
            "--passphrase-file",
            p
        ])
        .0,
        1
    );
    assert_eq!(
        run_bin(&["create", x3.to_str().unwrap(), "--size", "64M"]).0,
        1
    );
    assert!(
        !x1.exists() && !x2.exists() && !x3.exists(),
        "参数不合法时不该落盘"
    );
}

#[test]
fn doctor_reports_healthy_and_refuses_garbage() {
    let fx = Fixture::new("doctor");
    let img = fx.image.to_str().unwrap();
    let pf = fx.pass_file.to_str().unwrap();

    let (code, out, err) = fx.run_env(&["doctor", img, "--passphrase-file", pf], None);
    assert_eq!(code, 0, "健康卷不该有阻断：{err}");
    let out = String::from_utf8_lossy(&out);
    assert!(out.contains("verdict: healthy"), "{out}");
    assert!(out.contains("fsck"), "{out}");

    let (code, out, _) = fx.run(&["doctor", img]);
    assert_eq!(code, 0);
    assert!(String::from_utf8_lossy(&out).contains("skipped: passphrase required"));

    let junk = fx.dir.join("junk.bin");
    std::fs::write(&junk, vec![0u8; 8192]).unwrap();
    let (code, _, _) = fx.run(&["doctor", junk.to_str().unwrap()]);
    assert_eq!(code, 6);
}

#[test]
fn passwd_switches_slots_through_cli() {
    let fx = Fixture::new("passwd");
    let img = fx.image.to_str().unwrap();
    let pf = fx.pass_file.to_str().unwrap();
    let new_file = fx.dir.join("new.txt");
    std::fs::write(&new_file, "new-secret\n").unwrap();
    let np = new_file.to_str().unwrap();

    assert_eq!(
        fx.run_env(&["passwd", img, "--passphrase-file", pf], None)
            .0,
        1
    );

    let (code, _, err) = fx.run_env(
        &[
            "passwd",
            img,
            "--passphrase-file",
            pf,
            "--new-passphrase-file",
            np,
        ],
        None,
    );
    assert_eq!(code, 0, "{err}");

    assert_eq!(fx.run_env(&["ls", img, "--passphrase-file", pf], None).0, 5);
    let (code, out, _) = fx.run_env(&["cat", img, "/hello.txt"], Some("new-secret"));
    assert_eq!(code, 0);
    assert_eq!(out, b"hello from qzsfs\n");
}

#[test]
fn slot_add_opens_volume_with_both_passphrases() {
    let fx = Fixture::new("slot-add");
    let img = fx.image.to_str().unwrap();
    let pf = fx.pass_file.to_str().unwrap();
    let rec_file = fx.dir.join("recovery.txt");
    std::fs::write(&rec_file, "recovery-secret\n").unwrap();
    let rf = rec_file.to_str().unwrap();

    assert_eq!(
        fx.run_env(&["slot-add", img, "--passphrase-file", pf], None)
            .0,
        1
    );

    let (code, _, err) = fx.run_env(
        &[
            "slot-add",
            img,
            "--passphrase-file",
            pf,
            "--new-passphrase-file",
            rf,
        ],
        None,
    );
    assert_eq!(code, 0, "{err}");

    let (code, out, _) = fx.run_env(&["cat", img, "/hello.txt"], Some("qzsfs-test"));
    assert_eq!(code, 0);
    assert_eq!(out, b"hello from qzsfs\n");
    let (code, out, _) = fx.run_env(&["cat", img, "/hello.txt"], Some("recovery-secret"));
    assert_eq!(code, 0);
    assert_eq!(out, b"hello from qzsfs\n");
}

#[test]
fn destroy_needs_yes_and_makes_unlock_impossible() {
    let fx = Fixture::new("destroy");
    let img = fx.image.to_str().unwrap();
    let pf = fx.pass_file.to_str().unwrap();

    assert_eq!(
        fx.run_env(&["destroy", img, "--passphrase-file", pf], None)
            .0,
        1
    );

    let (code, _, err) = fx.run_env(&["destroy", img, "--yes", "--passphrase-file", pf], None);
    assert_eq!(code, 0, "{err}");

    assert_eq!(fx.run_env(&["ls", img, "--passphrase-file", pf], None).0, 5);
    assert_eq!(fx.run(&["info", img]).0, 0);
}

/// 只在 Unix 上跑：`status` 靠会话目录（Unix socket）盘点挂载，Windows 侧要等 G2
/// （命名管道版会话目录），本版本 `qzsfs status` 在 Windows 上显式 exit 9。
#[cfg(unix)]
#[test]
fn status_never_lies_about_mounts() {
    let (code, out, err) = run_bin(&["status"]);
    assert_eq!(code, 0, "{err}");
    let out = String::from_utf8_lossy(&out);
    assert!(out.contains("no QZSFS volume is mounted"), "{out}");
}

// ── porcelain：给 GUI / 脚本的机器可读面 ────────────────────────────────

#[test]
fn info_porcelain_keys_are_exactly_the_whitelist() {
    let fx = Fixture::new("info-porcelain");
    let (code, out, err) = fx.run(&[
        "info",
        fx.image.to_str().unwrap(),
        "--porcelain",
        "--passphrase-file",
        fx.pass_file.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    let text = String::from_utf8_lossy(&out);
    let mut keys: Vec<&str> = Vec::new();
    for line in text.lines() {
        let (k, v) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("不是 key=value：{line}"));
        assert!(!v.is_empty(), "{k} 是空值");
        keys.push(k);
    }
    let mut unique = keys.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), keys.len(), "有重复的键：{keys:?}");

    let mut expected = vec![
        "allocated_bytes",
        "block_bitmap_start",
        "block_size",
        "body_total_blocks",
        "data_start",
        "epoch",
        "feature_flags",
        "format_ver",
        "free_blocks",
        "free_bytes",
        "free_inodes",
        "image_bytes",
        "image_uuid",
        "inodes",
        "journal",
        "inode_bitmap_start",
        "inode_table_start",
        "journal_blocks",
        "journal_frames",
        "journal_start",
        "label",
        "nominal_bytes",
        "seq",
        "slots_used",
        "sparse",
        "total_blocks",
        "used_blocks",
        "write_ops",
    ];
    expected.sort_unstable();
    assert_eq!(unique, expected, "porcelain 键集变了：{text}");
}

#[test]
fn info_porcelain_has_no_secret_shaped_key() {
    let fx = Fixture::new("info-secret");
    let (code, out, _) = fx.run(&[
        "info",
        fx.image.to_str().unwrap(),
        "--porcelain",
        "--passphrase-file",
        fx.pass_file.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let text = String::from_utf8_lossy(&out).to_lowercase();
    for bad in [
        "passphrase",
        "kek",
        "dek",
        "secret",
        "master_key",
        "slot_key",
    ] {
        assert!(!text.contains(bad), "porcelain 输出里出现 {bad:?}：{text}");
    }
}
