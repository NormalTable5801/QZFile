// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! GUI 的控制通道客户端：拿一个**假后端**（真的 socket、真的 JSON，但不挂卷）
//! 验"连上 → 收到 stat → 发卸载 → 收 bye"这条链路。
//!
//! 为什么要假后端：真后端要开卷（`Argon2id` 256 MiB，debug 下 10 s 起），
//! 而且沙箱没有 `/dev/fuse`。这条用例只测**客户端**，协议那头的真后端由
//! `qzsfs-control` 自己的用例和 `--control-only` 的手工联调覆盖。
//!
//! 整文件只在 Unix 上编译：控制通道的 `Conn` 在 Windows 侧是空结构体（G2 未做），
//! 这条链路本身在 Windows 上尚不存在。

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use qzsfs_control::{Command, Event, Listener, PROTOCOL, SessionInfo, Stat};
use qzsfs_gui::control::Attach;
use qzsfs_testkit::Scratch;

/// 返回 `(守卫, 目录)`：守卫必须活到用例结束，它一析构目录就没了。
///
/// 每个测试一个目录：`Scratch` 用 `pid + tag` 命名，同一秒启动的两个测试
/// 也不会撞进同一个目录——以前按 `pid + 秒` 命名时，先跑完的那个
/// `remove_dir_all` 会把另一个的 socket 删掉，症状是"偶发 ENOENT"，
/// 跑十次能挂一次。
///
/// 目录落在 `target/scratch`，不是 `%TEMP%`（docs/DISK-USAGE.md）。
fn session_dir(tag: &str) -> (Scratch, std::path::PathBuf) {
    // 这里必须用短路径形态：socket 路径受 `sun_path`（108 字节）限制，
    // 仓库检出路径一深，`target/scratch/...` 就会报 SUN_LEN。
    let keep = Scratch::short_dir(tag);
    qzsfs_control::ensure_dir(keep.dir_path()).unwrap();
    let dir = keep.dir_path().to_path_buf();
    (keep, dir)
}

#[test]
fn attach_polls_stat_and_unmounts() {
    let (_keep, dir) = session_dir("gui-control-attach");
    let sock = dir.join("fake.sock");

    // 假后端：accept 一次，回 ready，然后按命令回 stat / bye。
    let listener = Listener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        let mut conn = listener.accept().unwrap();
        let _ = conn.send_event(&Event::Ready {
            protocol: PROTOCOL,
            session: "fake-1".to_string(),
            image: "/i.img".to_string(),
            mountpoint: "/m".to_string(),
            rw: true,
            pid: std::process::id(),
            backend: "fake".to_string(),
        });
        loop {
            match conn.recv_command() {
                Ok(Some(Command::Ping | Command::Stat)) => {
                    let _ = conn.send_event(&Event::Stat {
                        stat: Stat {
                            session: "fake-1".to_string(),
                            image: "/i.img".to_string(),
                            mountpoint: "/m".to_string(),
                            rw: true,
                            pid: std::process::id(),
                            uptime_secs: 7,
                            mounted: true,
                            cancel_requested: false,
                        },
                    });
                }
                Ok(Some(Command::Unmount)) => {
                    let _ = conn.send_event(&Event::Bye { code: 0 });
                    return;
                }
                Ok(Some(_)) => {}
                _ => return,
            }
        }
    });

    let info = SessionInfo {
        protocol: PROTOCOL,
        session: "fake-1".to_string(),
        image: "/i.img".to_string(),
        mountpoint: "/m".to_string(),
        rw: true,
        pid: std::process::id(),
        socket: sock.display().to_string(),
        started_at: qzsfs_control::now_secs(),
    };

    let mut attach = Attach::connect(&info).expect("连不上假后端");
    assert_eq!(attach.session, "fake-1");

    // 首帧 Ready + 一次 Ping 的 Stat，最多等 3 s（线程启动 + 200 ms 读超时）。
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut stat = None;
    while Instant::now() < deadline && stat.is_none() {
        std::thread::sleep(Duration::from_millis(50));
        for ev in attach.drain() {
            if let Event::Stat { stat: s } = ev {
                stat = Some(s);
            }
        }
    }
    let stat = stat.expect("3 s 内没收到 stat");
    assert!(stat.mounted);
    assert_eq!(stat.uptime_secs, 7);

    // 卸载 → bye → 客户端标记关闭
    assert!(attach.send(Command::Unmount));
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !attach.closed() {
        std::thread::sleep(Duration::from_millis(50));
        let _ = attach.drain();
    }
    assert!(attach.closed(), "收到 bye 之后必须标记为关闭");
    server.join().unwrap();
}

#[test]
fn attach_refuses_a_dead_socket() {
    let (_keep, dir) = session_dir("gui-control-dead");
    let info = SessionInfo {
        protocol: PROTOCOL,
        session: "gone".to_string(),
        image: "/i.img".to_string(),
        mountpoint: "/m".to_string(),
        rw: false,
        pid: std::process::id(),
        socket: dir.join("nope.sock").display().to_string(),
        started_at: 0,
    };
    assert!(
        Attach::connect(&info).is_err(),
        "不存在的 socket 必须连不上"
    );
}
