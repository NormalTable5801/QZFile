// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 控制通道 v1（G0）：挂载后端与"想知道它在干什么"的人之间的那条线。
//!
//! 设计口径见 `docs/CONTROL-CHANNEL-V1.md`。三条硬约束：
//!
//! 1. **只在本机**：Unix socket（权限 0600，在 `$XDG_RUNTIME_DIR` 或临时目录下），
//!    不监听任何网络地址；
//! 2. **不碰密钥**：协议里没有任何口令 / KEK / DEK 字段，`--control` 与
//!    `--passphrase-fd` 是两条互不相交的路（`--control` 永不接受 `--passphrase-stdin`）；
//! 3. **一问一答可退化**：客户端随时可以掉线，后端不因为它卡住；所有事件都是
//!    独立的一行 JSON，读一半崩掉不会污染下一条。
//!
//! 这里只放"协议 + 会话目录"，不放任何挂载逻辑。`qzsfs-fuse` 用它，`qzsfs` CLI
//! 用它，GUI 也用它，三边共用同一份定义，避免"各写一套 JSON"。

// 平台范围只有一个答案：Windows 与 Linux。第三种目标必须在这里红，
// 而不是"编译通过、然后走 Windows 分支的语义"（F1 / 整改计划 §2）。
#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile 只支持 Windows 与 Linux（docs/DUAL-PLATFORM.md §1）");

use serde::{Deserialize, Serialize};

/// 传输层：一条连接、一个监听器，JSONL 一帧一行。
pub mod frame;
/// 会话目录与注册表：会话文件、锁、存活判定、按挂载点查找。
pub mod session;

pub use frame::{Conn, Listener, connect, fetch_stat};
pub use session::{
    SessionLock, ensure_dir, explain_dir_creation, find_by_id, find_by_mountpoint, is_mounted,
    kernel_mounts, list_sessions, make_session_id, now_secs, pid_alive, prune_stale,
    remove_session, session_alive, session_dir, session_lock_path, write_session,
};

/// 协议版本。字段只增不改；不认识的 `ev` 客户端应当忽略而不是崩。
pub const PROTOCOL: u32 = 1;

/// 客户端 → 后端。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    /// 活着吗？回一条 `stat`。
    Ping,
    /// 要一份快照。
    Stat,
    /// 请求中止当前长操作（KDF 之后的都算）。后端可以不接。
    Cancel { reason: Option<String> },
    /// 请求优雅卸载。后端回 `bye` 再退出。
    Unmount,
}

/// 后端 → 客户端。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum Event {
    /// 会话就绪：挂载点、只读/读写、进程号都在这儿。
    Ready {
        protocol: u32,
        session: String,
        image: String,
        mountpoint: String,
        rw: bool,
        pid: u32,
        backend: String,
    },
    /// 一份快照。
    Stat { stat: Stat },
    /// 长操作进度。`total == 0` 表示"总量未知"。
    Progress { op: String, done: u64, total: u64 },
    /// 可恢复的错误说明（会话还活着）。
    Error { code: i32, msg: String },
    /// 收尾。收到它就可以关连接了。
    Bye { code: i32 },
}

/// 一份快照。字段都是"后端自己知道的事"，不猜。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stat {
    pub session: String,
    pub image: String,
    pub mountpoint: String,
    pub rw: bool,
    pub pid: u32,
    pub uptime_secs: u64,
    pub mounted: bool,
    pub cancel_requested: bool,
}

/// 会话目录里的一个文件。GUI/CLI 靠它找到 socket，不需要扫 `/proc`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub protocol: u32,
    pub session: String,
    pub image: String,
    pub mountpoint: String,
    pub rw: bool,
    pub pid: u32,
    pub socket: String,
    pub started_at: u64,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    use std::fs;
    use std::path::PathBuf;

    /// 返回 `(守卫, 目录)`：守卫要活到用例结束，它一析构目录就没了。
    ///
    /// 落在 `target/scratch`，不进 `%TEMP%`（docs/DISK-USAGE.md）。
    /// 以前的名字里带 `pid + 秒`，同一秒启动的两个用例会撞进同一个目录，
    /// 先跑完的那个 `remove_dir_all` 把另一个的 socket 删掉。
    fn tmpdir(tag: &str) -> (qzsfs_testkit::Scratch, PathBuf) {
        let keep = qzsfs_testkit::Scratch::dir(tag);
        ensure_dir(keep.dir_path()).unwrap();
        let dir = keep.dir_path().to_path_buf();
        (keep, dir)
    }

    /// Windows 侧的控制通道：真起一根命名管道、真跑一问一答。
    /// 钉的是"载体换了，JSONL 语义没换"。
    #[cfg(windows)]
    #[test]
    fn named_pipe_roundtrip_carries_the_same_jsonl() {
        let (_keep, dir) = tmpdir("control-pipe");
        let path = dir.join("s1.sock");
        let listener = Listener::bind(&path).unwrap();
        let socket = listener.path().to_string_lossy().into_owned();
        assert!(
            socket.starts_with(r"\\.\pipe\qzsfs-"),
            "会话文件里该存管道全名，实际 {socket}"
        );

        let info = SessionInfo {
            protocol: PROTOCOL,
            session: "s1".to_string(),
            image: r"C:\v.img".to_string(),
            mountpoint: "Q:".to_string(),
            rw: false,
            pid: std::process::id(),
            socket,
            started_at: 1,
        };

        let server = std::thread::spawn(move || {
            let mut conn = listener.accept().unwrap();
            assert!(matches!(conn.recv_command().unwrap(), Some(Command::Ping)));
            conn.send_event(&Event::Stat {
                stat: Stat {
                    session: "s1".to_string(),
                    image: r"C:\v.img".to_string(),
                    mountpoint: "Q:".to_string(),
                    rw: false,
                    pid: 4242,
                    uptime_secs: 7,
                    mounted: false,
                    cancel_requested: false,
                },
            })
            .unwrap();
        });

        let stat = fetch_stat(&info, std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(stat.session, "s1");
        assert_eq!(stat.uptime_secs, 7);
        server.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    // Windows 侧还没有会话目录（命名管道版是 G2 之后的活）：`prune_stale` 那边
    // 判"进程是否还活着"靠 POSIX 语义，这里不假装它成立。
    #[cfg(unix)]
    #[test]
    fn session_roundtrip_and_prune() {
        let (_keep, dir) = tmpdir("control-session");
        let info = SessionInfo {
            protocol: PROTOCOL,
            session: "4242-1".to_string(),
            image: "/tmp/v.img".to_string(),
            mountpoint: "/mnt/x".to_string(),
            rw: false,
            pid: std::process::id(),
            socket: "/tmp/x.sock".to_string(),
            started_at: 1,
        };
        write_session(&dir, &info).unwrap();
        let got = list_sessions(&dir);
        assert_eq!(got, vec![info.clone()]);
        assert_eq!(find_by_mountpoint(&dir, "/mnt/x"), Some(info.clone()));
        assert_eq!(find_by_id(&dir, "4242"), Some(info.clone()));

        // 死 pid 会被清掉；本进程的不会
        let mut dead = info.clone();
        dead.session = "999999-1".to_string();
        dead.pid = 999_999;
        write_session(&dir, &dead).unwrap();
        assert_eq!(prune_stale(&dir), 1);
        assert_eq!(list_sessions(&dir).len(), 1);

        remove_session(&dir, &info.session).unwrap();
        assert!(list_sessions(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn command_and_event_are_one_json_line() {
        let cmd: Command = serde_json::from_str(r#"{"cmd":"cancel","reason":"user"}"#).unwrap();
        assert_eq!(
            cmd,
            Command::Cancel {
                reason: Some("user".to_string())
            }
        );
        let ev = Event::Progress {
            op: "write".to_string(),
            done: 3,
            total: 10,
        };
        let line = serde_json::to_string(&ev).unwrap();
        assert!(line.starts_with(r#"{"ev":"progress""#), "{line}");
        // 不认识的 ev 让客户端忽略，而不是解析失败
        let err = serde_json::from_str::<Event>(r#"{"ev":"cache_hit","rate":0.5}"#).unwrap_err();
        assert!(err.to_string().contains("unknown variant"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn listener_refuses_second_bind_and_serves_ping() {
        let (_keep, dir) = tmpdir("control-sock");
        let path = dir.join("s.sock");
        let listener = Listener::bind(&path).unwrap();
        // 第二个 bind 必须报占用，而不是把第一个的 socket 删掉
        let err = match Listener::bind(&path) {
            Err(e) => e,
            Ok(_) => panic!("第二个 bind 不该成功"),
        };
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);

        // 后端：一直服务到有人发 Unmount。注意 bind 时那次"探活连接"也会进 backlog，
        // 它会以 EOF 收场，不能因此就把监听器关掉。
        let handle = std::thread::spawn(move || {
            loop {
                let Ok(mut conn) = listener.accept() else {
                    break;
                };
                loop {
                    match conn.recv_command() {
                        Ok(Some(Command::Ping)) => {
                            conn.send_event(&Event::Stat {
                                stat: Stat {
                                    session: "s".to_string(),
                                    image: "/i".to_string(),
                                    mountpoint: "/m".to_string(),
                                    rw: true,
                                    pid: std::process::id(),
                                    uptime_secs: 1,
                                    mounted: true,
                                    cancel_requested: false,
                                },
                            })
                            .unwrap();
                        }
                        Ok(Some(Command::Unmount)) => {
                            conn.send_event(&Event::Bye { code: 0 }).unwrap();
                            return;
                        }
                        Ok(Some(_)) => {}
                        // 客户端不打招呼就走（fetch_stat 问完即断）是正常的
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        });

        let info = SessionInfo {
            protocol: PROTOCOL,
            session: "s".to_string(),
            image: "/i".to_string(),
            mountpoint: "/m".to_string(),
            rw: true,
            pid: std::process::id(),
            socket: path.display().to_string(),
            started_at: 0,
        };
        let stat = fetch_stat(&info, std::time::Duration::from_secs(2)).unwrap();
        assert!(stat.mounted && stat.rw);

        let mut conn = connect(&info).unwrap();
        conn.send_command(&Command::Unmount).unwrap();
        assert!(matches!(
            conn.recv_event(),
            Ok(Some(Event::Bye { code: 0 }))
        ));
        drop(conn);
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
