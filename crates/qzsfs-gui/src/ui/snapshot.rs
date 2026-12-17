// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 界面回归：把整窗画进无头的 egui 帧，再按无障碍树断言"这一段画的是这些字"。
//!
//! 四个区域对应 UI §8 的回归项：挂载会话列表、密钥槽表、错误提示、进度状态。
//!
//! 不做像素比对。像素取决于跑测试那台机器的字形栅格化与 DPI，同一份代码在两台
//! 机器上不同，这种"快照"只会逼人不断重录基线，挡不住任何回归。这里断言的是
//! 内容与位置关系（哪个区域出现了哪行字），跨机器稳定。
//!
//! 状态直接注入，不起子进程、不碰会话目录：一条回归测试不该依赖 `qzsfs` 在哪、
//! 也不该因为本机正好挂着一个卷而变红。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use egui_kittest::{Harness, kittest::Queryable};

use qzsfs_control::{PROTOCOL, SessionInfo};
use qzsfs_gui::agent::{AuditLine, Granularity, PolicyDoc, TreeDoc, TreeEntry};
use qzsfs_gui::i18n::Lang;
use qzsfs_gui::state::{
    BodySummary, FsckView, HeaderSummary, Job, JobOutcome, SlotRow, VolumeView,
};

use super::Gui;

/// 一个写着英文界面的空窗，会话目录已"刚刷过"，注入的状态不会被 `tick` 覆盖。
fn gui() -> Gui {
    let mut gui = Gui::new();
    gui.lang = Lang::En;
    gui.sessions_at = Instant::now();
    gui.agent_audit_at = Instant::now();
    gui
}

/// 和窗口入口同一套上下文准备（系统字体、缺字策略），只是不建窗口。
fn harness(gui: Gui) -> Harness<'static, Gui> {
    Harness::builder()
        .with_context_setup(super::shell::init_ctx)
        // kittest 会在 context_setup 之后把缺字策略设回 Panic；画到 ✓ 之类
        // 字体里没有的符号就会 panic。真窗口按 Tofu 画，测试也照此。
        .allow_missing_glyphs()
        .build_ui_state(|ui, gui: &mut Gui| gui.draw(ui), gui)
}

/// 无障碍树里有没有这段字。同一段字可能出现在多处（列表行与详情标题），
/// 所以只问"有没有"，不问"唯一一个"。
fn has(h: &Harness<'_, Gui>, text: &str) -> bool {
    h.get_all_by_label_contains(text).count() > 0
}

fn count(h: &Harness<'_, Gui>, text: &str) -> usize {
    h.get_all_by_label_contains(text).count()
}

fn volume(name: &str) -> VolumeView {
    VolumeView {
        path: PathBuf::from("/tmp/qz-snapshot").join(name),
        header: HeaderSummary {
            format_ver: 1,
            total_blocks: 2_097_152,
            nominal_bytes: 8_589_934_592,
            uuid_hex: "0f1e2d3c4b5a6978".to_string(),
            slots_used: 2,
            seq: 7,
        },
        slots: vec![
            SlotRow {
                index: 0,
                kind: "argon2id".to_string(),
                params: "m=64 MiB,t=3,p=1".to_string(),
            },
            SlotRow {
                index: 1,
                kind: "argon2id".to_string(),
                params: "m=256 MiB,t=4,p=2".to_string(),
            },
        ],
        unlocked: None,
    }
}

fn session(uuid: &str, mountpoint: &str, started_at: u64) -> SessionInfo {
    SessionInfo {
        protocol: PROTOCOL,
        session: uuid.to_string(),
        image: "/tmp/qz-snapshot/vault.bin".to_string(),
        mountpoint: mountpoint.to_string(),
        rw: false,
        pid: 4000 + started_at as u32,
        socket: format!("/run/qzsfs/{uuid}.sock"),
        started_at,
    }
}

/// 挂载会话列表：目录里有几个会话，左栏就要出现几行，带 uuid 与挂载点。
#[test]
fn mount_list_shows_every_session() {
    let mut gui = gui();
    gui.sessions = vec![
        session("1111aaaa-0000-4000-8000-000000000001", "/mnt/qz-one", 1),
        session("2222bbbb-0000-4000-8000-000000000002", "/mnt/qz-two", 2),
    ];

    let mut harness = harness(gui);
    harness.run();

    assert!(has(&harness, "Mount sessions"), "左栏没有挂载会话这一节");
    assert!(has(&harness, "2 active"));
    for (uuid, mnt) in [
        ("1111aaaa-0000-4000-8000-000000000001", "/mnt/qz-one"),
        ("2222bbbb-0000-4000-8000-000000000002", "/mnt/qz-two"),
    ] {
        assert!(has(&harness, uuid), "会话 {uuid} 没画出来");
        assert!(has(&harness, mnt), "会话 {uuid} 的挂载点 {mnt} 没画出来");
    }
}

/// 密钥槽表：选中的卷把每个槽的序号、类型、KDF 参数摆成一张表。
#[test]
fn key_slot_table_lists_each_slot() {
    let mut gui = gui();
    gui.app.volumes.push(volume("vault.bin"));
    gui.selected = Some(0);

    let mut harness = harness(gui);
    harness.run();

    assert!(has(&harness, "Type"));
    assert!(has(&harness, "KDF parameters"));
    assert_eq!(count(&harness, "argon2id"), 2, "两个槽要各占一行");
    // 参数各归各的槽：不能两行都写第一槽的参数。
    assert!(has(&harness, "m=64 MiB,t=3,p=1"));
    assert!(has(&harness, "m=256 MiB,t=4,p=2"));
    assert!(has(&harness, "2 / 8 used"));
    assert!(has(&harness, "Add recovery passphrase"));
    assert!(has(&harness, "cannot recover a lost passphrase"));
}

/// 错误提示：顶栏要原样出现失败文案，而不是只写"出错了"。
#[test]
fn error_hint_reaches_top_bar_verbatim() {
    let mut gui = gui();
    gui.app
        .note(false, "passphrase rejected: no slot opens with it");

    let mut harness = harness(gui);
    harness.run();

    assert!(
        has(&harness, "passphrase rejected: no slot opens with it"),
        "失败文案没出现在顶栏"
    );
}

/// 进度状态：跑着作业时顶栏要有"停手"按钮、计时与本槽字节进度。
#[test]
fn progress_state_shows_counter_and_stop() {
    let mut gui = gui();
    gui.job = Some(Job::spawn_tracked("fsck", |progress| {
        progress.set(1024 * 1024, 4 * 1024 * 1024);
        std::thread::sleep(Duration::from_secs(3));
        JobOutcome::Boxed {
            what: "fsck".to_string(),
            ok: true,
            stdout: String::new(),
            stderr: String::new(),
        }
    }));

    let mut harness = harness(gui);
    // 转圈动画每帧都要求重画，`run()` 永远不会"稳定"；这里只推进两帧。
    harness.run_steps(2);

    assert!(has(&harness, "Stop waiting"), "跑作业时没有停手按钮");
    assert!(has(&harness, "1.0 MiB / 4.0 MiB"), "字节进度没画出来");
}

/// 提权运行：顶栏必须说明挂载已禁用，否则用户会以为是别的原因挂不上。
#[test]
fn elevated_run_explains_why_mounting_is_off() {
    let mut gui = gui();
    gui.elevated = true;
    gui.app.volumes.push(volume("vault.bin"));
    gui.selected = Some(0);

    let mut harness = harness(gui);
    harness.run();

    assert!(
        has(&harness, "Running elevated (root): mounting is disabled"),
        "提权运行时顶栏没给说明"
    );
}

/// 卷列表：一个卷一行，写名字、状态、容量；未解锁的卷详情给出"先解锁"。
#[test]
fn volume_list_and_locked_detail() {
    let mut gui = gui();
    gui.app.volumes.push(volume("vault.bin"));
    gui.selected = Some(0);

    let mut harness = harness(gui);
    harness.run();

    assert!(count(&harness, "vault.bin") >= 2, "列表行与详情标题各一处");
    assert!(has(&harness, "8.0 GiB"));
    assert!(has(&harness, "Locked"));
}

/// 体检结论画在卷详情里，且只画给它对应的那个卷。
#[test]
fn fsck_verdict_belongs_to_its_volume() {
    let mut gui = gui();
    let mut v = volume("vault.bin");
    v.unlocked = Some(BodySummary {
        label: "vault".to_string(),
        inodes: 262_144,
        used_blocks: 40,
        free_blocks: 1_048_536,
        free_bytes: 4_294_701_056,
        journal_pending: false,
        write_ops: 3,
    });
    gui.app.volumes.push(v);
    gui.selected = Some(0);
    gui.last_fsck = Some((
        PathBuf::from("/tmp/qz-snapshot/vault.bin"),
        FsckView {
            clean: true,
            issues: 0,
            inodes: 3,
            dirs: 2,
            files: 1,
            data_blocks: 1,
        },
    ));

    let mut harness = harness(gui);
    harness.run();

    assert!(has(&harness, "vault"));
    assert!(has(&harness, "clean"));
}

/// 三态保险箱面板：目录树、粒度标签、覆盖标记、会话控制、MCP 片段与访问时间线。
#[test]
fn agent_panel_shows_policy_tree_and_audit() {
    let mut gui = gui();
    let mut v = volume("vault.bin");
    v.unlocked = Some(BodySummary {
        label: "vault".to_string(),
        inodes: 3,
        used_blocks: 40,
        free_blocks: 1_048_536,
        free_bytes: 4_294_701_056,
        journal_pending: false,
        write_ops: 3,
    });
    gui.app.volumes.push(v);
    gui.selected = Some(0);

    let mut policy = PolicyDoc::default();
    policy.set_rule("/", Some(Granularity::Read), false);
    policy.set_rule("/docs/readme.md", Some(Granularity::Rw), false);
    policy.set_rule("/out", Some(Granularity::WriteOnly), true);
    let tree = TreeDoc {
        version: 1,
        image_uuid: "0f1e2d3c4b5a6978".to_string(),
        entries: vec![
            TreeEntry {
                path: "/docs".to_string(),
                kind: "dir".to_string(),
                size: 0,
            },
            TreeEntry {
                path: "/docs/readme.md".to_string(),
                kind: "file".to_string(),
                size: 12,
            },
            TreeEntry {
                path: "/out".to_string(),
                kind: "dir".to_string(),
                size: 0,
            },
        ],
        truncated: false,
        policy: policy.clone(),
    };
    gui.agent_idx = Some(0);
    gui.agent_tree = Some(tree);
    gui.agent_policy = Some(policy);
    gui.agent_audit = vec![
        AuditLine {
            seq: 1,
            ts: 0,
            session: "s".to_string(),
            op: "read".to_string(),
            path: "/docs/readme.md".to_string(),
            bytes: 12,
            result: "allow".to_string(),
            reason: None,
        },
        AuditLine {
            seq: 2,
            ts: 10,
            session: "s".to_string(),
            op: "write".to_string(),
            path: "/etc/passwd".to_string(),
            bytes: 0,
            result: "deny".to_string(),
            reason: Some("not_open".to_string()),
        },
    ];

    let mut harness = harness(gui);
    harness.run();

    assert!(has(&harness, "AI access granularity"));
    assert!(has(&harness, "open files 1"));
    assert!(has(&harness, "write-only dirs 1"));
    assert!(has(&harness, "/docs/readme.md"));
    assert!(has(&harness, "/out"));
    assert!(has(&harness, "(overrides parent)"));
    assert!(has(&harness, "Allow overwriting existing files"));
    assert!(has(&harness, "Start AI session"));
    assert!(has(&harness, "MCP configuration snippet"));
    assert!(has(&harness, "Access timeline"));
    assert!(has(&harness, "/etc/passwd"));
    assert!(has(&harness, "not_open"));
}
