// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! GUI 内核的可验证性：这些用例不需要窗口、不需要显示器，`cargo test -p qzsfs-gui` 就能跑。
//!
//! 盯四类东西：建卷参数**由 core 判**、动作能回显 CLI、明文头与 porcelain 解析正确、
//! H4 的"helper 写一帧、CLI 读一帧"真的走得通。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Stdio;

use qzsfs_gui::actions::Action;
use qzsfs_gui::handshake::{Tools, run_with};
use qzsfs_gui::state::{App, CreateForm, VolumeView, parse_fsck, parse_kv, strip_path_quotes};
use qzsfs_mkfs::{ImageSpec, TestFile, build};
use qzsfs_testkit::Scratch;

const PASS: &str = "qzsfs-test";

fn scratch(tag: &str) -> Scratch {
    Scratch::dir(tag)
}

/// 返回 (守卫, 镜像路径)：守卫必须活到用例结束，否则临时目录会在 build 之前就被删掉。
fn built_volume(tag: &str) -> (Scratch, PathBuf) {
    let keep = scratch(tag);
    let path = keep.join("vol.img");
    let spec = ImageSpec {
        files: vec![TestFile::new("hello.txt", b"hello\n".to_vec())],
        label: "gui-test-vol".to_string(),
        ..ImageSpec::empty_64mib()
    };
    build(&path, &spec).unwrap();
    (keep, path)
}

#[test]
fn create_form_validation_comes_from_core() {
    let mut f = CreateForm {
        path: "/tmp/x.bin".to_string(),
        ..CreateForm::default()
    };

    let p = f.plan().unwrap();
    assert_eq!(p.blocks, 2_097_152);

    f.size = "65537".to_string();
    assert!(f.plan().is_err(), "未对齐的容量必须被拒");

    f.size = "17T".to_string();
    assert!(f.plan().is_err());
    f.size = "32M".to_string();
    assert!(f.plan().is_err());

    f.size = "64M".to_string();
    f.label = "x".repeat(65);
    assert!(f.plan().is_err());
    f.label = "短标".to_string();
    assert!(f.plan().is_ok());

    f.path = "   ".to_string();
    assert!(f.plan().is_err());
    f.path = "/tmp/y.bin".to_string();
    f.size = "八吉".to_string();
    assert!(f.plan().is_err());
}

#[test]
fn quoted_path_is_unwrapped() {
    assert_eq!(strip_path_quotes("\"E:\\tmp\\a.bin\""), "E:\\tmp\\a.bin");
    assert_eq!(strip_path_quotes("  \"/tmp/a b.bin\"  "), "/tmp/a b.bin");
    assert_eq!(strip_path_quotes("/tmp/a.bin"), "/tmp/a.bin");
    assert_eq!(strip_path_quotes("\"unterminated"), "\"unterminated");

    let keep = scratch("quoted");
    let target = keep.join("new.bin");
    let form = CreateForm {
        path: format!("\"{}\"", target.display()),
        ..CreateForm::default()
    };
    assert_eq!(form.plan().unwrap().path, target);
}

#[test]
fn actions_echo_equivalent_cli() {
    let create = Action::Create {
        path: PathBuf::from("/tmp/a b/c.bin"),
        size: "64M".to_string(),
        label: "卷".to_string(),
    };
    let cli = create.cli();
    assert!(cli.contains("qzsfs create"), "{cli}");
    assert!(
        cli.contains("'/tmp/a b/c.bin'"),
        "带空格的路径要加引号：{cli}"
    );

    let mount = Action::Mount {
        path: PathBuf::from("/v.img"),
        mountpoint: PathBuf::from("/mnt/qzsfs"),
        rw: true,
    };
    assert!(mount.cli().contains("--rw"), "{}", mount.cli());
    assert!(mount.cli().contains("/mnt/qzsfs"));

    let destroy = Action::Destroy {
        path: PathBuf::from("/v.img"),
    };
    assert!(destroy.cli().contains("--yes"));

    let with_pass = mount.cli_with_pass_file(&PathBuf::from("/tmp/p"));
    assert!(
        with_pass.contains("--passphrase-file /tmp/p"),
        "{with_pass}"
    );
}

#[test]
fn header_summary_reports_real_values_without_passphrase() {
    let (_keep, path) = built_volume("header");
    let view = VolumeView::open(&path).unwrap();
    assert_eq!(view.header.format_ver, 1);
    assert_eq!(view.header.total_blocks, 16_384);
    assert_eq!(view.header.nominal_bytes, 64 * 1024 * 1024);
    assert_eq!(view.header.uuid_hex.len(), 32);
    assert_eq!(view.header.slots_used, 1);
    assert!(view.unlocked.is_none(), "只读明文头不该带体摘要");
    assert_eq!(view.status_text(), "未解锁");
}

#[test]
fn porcelain_info_fills_body_summary() {
    let text = "\
format_ver=1
block_size=4096
total_blocks=16384
nominal_bytes=67108864
image_uuid=0123456789abcdef0123456789abcdef
feature_flags=0x0000000000000001
slots_used=1
seq=1
label=演示卷
epoch=0
inodes=4096
free_inodes=4095
used_blocks=657
body_total_blocks=16384
free_blocks=15727
free_bytes=64417792
journal=clean
write_ops=8
";
    let (_keep, path) = built_volume("porcelain");
    let mut view = VolumeView::open(&path).unwrap();
    view.apply_info(text).unwrap();
    let body = view.unlocked.clone().unwrap();
    assert_eq!(body.label, "演示卷");
    assert_eq!(body.inodes, 4096);
    assert_eq!(body.used_blocks, 657);
    assert_eq!(body.free_blocks, 15727);
    assert_eq!(body.free_bytes, 64_417_792);
    assert!(!body.journal_pending);
    assert_eq!(body.write_ops, 8);
    assert_eq!(view.status_text(), "已解锁");
}

#[test]
fn porcelain_parsers_reject_garbage_instead_of_defaulting() {
    assert!(parse_kv("not a pair").is_err());
    assert!(parse_kv("label=x").is_ok());

    let (_keep, path) = built_volume("garbage");
    let mut view = VolumeView::open(&path).unwrap();
    let err = view.apply_info("label=x\n").unwrap_err();
    assert!(err.contains("inodes"), "{err}");
    assert!(view.unlocked.is_none(), "解析失败不该留下半个摘要");

    let mut view2 = VolumeView::open(&path).unwrap();
    assert!(view2.apply_info("inodes=abc\n").is_err());

    let clean = "clean=1\nissues=0\ninodes=1\ndirs=1\nfiles=0\nsymlinks=0\ndata_blocks=1\n";
    let v = parse_fsck(clean).unwrap();
    assert!(v.clean);
    assert_eq!(v.files, 0);
    assert!(parse_fsck("clean=1\n").is_err(), "缺键要报错");
}

#[test]
fn app_collects_created_and_unlocked_views() {
    let mut app = App::new();
    let (_keep, path) = built_volume("app");
    let view = VolumeView::open(&path).unwrap();
    app.apply_created("qzsfs create /x --size 64M", view);
    assert_eq!(app.volumes.len(), 1);
    assert!(app.log.last().unwrap().contains("qzsfs create"));

    let mut view = app.volumes[0].clone();
    view.apply_info("label=演示\ninodes=4096\nused_blocks=657\nfree_blocks=15727\nfree_bytes=1\njournal=clean\nwrite_ops=8\n")
        .unwrap();
    app.apply_unlocked(0, view);
    assert_eq!(app.volumes[0].unlocked.as_ref().unwrap().label, "演示");
    assert!(app.notice.as_ref().unwrap().0, "解锁成功要给绿色提示");
}

/// `target/<profile>/` 下找兄弟二进制：**优先当前 profile**。
///
/// 不能无条件先找 debug：那个目录里可能躺着上一轮的旧产物，用它测出来的结论是假的
/// （踩过：12-06 的 `qzsfs.exe` 不认 `--porcelain`，测试报"未知参数"，其实是跑错了二进制）。
fn sibling_bin(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let exe = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    let current = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let first = root.join("target").join(current).join(&exe);
    if first.exists() {
        return first;
    }
    for profile in ["debug", "release"] {
        let cand = root.join("target").join(profile).join(&exe);
        if cand.exists() {
            return cand;
        }
    }
    first
}

/// 真跑一遍 H4：helper 写一帧、`qzsfs` 读一帧。需要先构建 `qzsfs` / `qzsfs-unlock`。
/// 两个平台同一条路径：匿名管道 + stdin/stdout，G2 之后不再分叉。
#[test]
fn handshake_delivers_one_frame_between_helper_and_cli() {
    let tools = Tools {
        cli: sibling_bin("qzsfs"),
        helper: sibling_bin("qzsfs-unlock"),
        qzsbox: sibling_bin("qzsbox"),
        agent: sibling_bin("qzsfs-agent"),
    };
    if !tools.complete() {
        eprintln!(
            "跳过：先 cargo build --workspace（{} 缺）",
            tools.cli.display()
        );
        return;
    }

    let (_keep, path) = built_volume("handshake");
    let args = vec![
        "info".to_string(),
        path.display().to_string(),
        "--porcelain".to_string(),
    ];

    let keep_pass = scratch("handshake");
    let pass_file = keep_pass.join("pass.txt");
    std::fs::write(&pass_file, format!("{PASS}\n")).unwrap();
    let stdin = Stdio::from(std::fs::File::open(&pass_file).unwrap());

    let hs = run_with(&tools, &args, &["--from-stdin".to_string()], stdin).unwrap();
    assert_eq!(hs.cli_code, Some(0), "stderr={}", hs.cli_stderr);
    assert_eq!(hs.helper_code, Some(0));
    assert!(
        hs.cli_stdout.contains("label=gui-test-vol"),
        "{}",
        hs.cli_stdout
    );

    let mut view = VolumeView::open(&path).unwrap();
    view.apply_info(&hs.cli_stdout).unwrap();
    assert_eq!(view.unlocked.unwrap().label, "gui-test-vol");

    let keep_empty = scratch("handshake-cancel");
    let empty = keep_empty.join("empty.txt");
    std::fs::write(&empty, "").unwrap();
    let stdin = Stdio::from(std::fs::File::open(&empty).unwrap());
    let hs = run_with(&tools, &args, &["--from-stdin".to_string()], stdin).unwrap();
    assert_eq!(hs.helper_code, Some(3), "空输入应当算取消");
    assert_ne!(hs.cli_code, Some(0), "取消之后不能报成功");
    assert!(hs.summary().contains("cancelled"), "{}", hs.summary());
}
