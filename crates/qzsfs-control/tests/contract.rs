// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 协议契约测试：**一行一条 JSON** 这件事，靠这一组用例钉住。
//!
//! 为什么要有它：协议是三方（后端 / CLI / GUI）共用的，谁改一个字段名都不会
//! 让编译失败，只会让"另一侧看不懂"。所以这里比对的是**字节**，不是"字段大致相等"。
//!
//! 覆盖四件事：
//! 1. golden：每条命令/事件的 JSON 逐字节等于固件（字段名、顺序、tag 都在里面）；
//! 2. 半包：一行分两次写，读端仍能拼出一条完整命令；
//! 3. 粘包：一次写入两行，读端要分两次读出两条；
//! 4. 坏帧：没换行的尾巴、超过 64 KiB 的行、坏 JSON —— 都是**错误**，不是 panic。
//!
//! 整文件只在 Unix 上编译：会话目录与 `Conn` 走 Unix domain socket，
//! Windows 侧的控制通道（命名管道版）是 G2 之后的活，本版还没有。

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::os::unix::net::UnixStream;

use qzsfs_control::{Command, Event, Stat};

fn pair() -> (UnixStream, UnixStream) {
    UnixStream::pair().expect("socketpair")
}

fn json<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("serialize")
}

// ── 1. golden：字节级固件 ──────────────────────────────────────────────
//
// 这些字符串就是"协议长什么样"。改动任何字段名/顺序/标签，这里会先红，
// 逼人想清楚"这对 CLI 与 GUI 是不是破坏性变更"。

#[test]
fn command_golden_bytes() {
    assert_eq!(json(&Command::Ping), r#"{"cmd":"ping"}"#);
    assert_eq!(json(&Command::Stat), r#"{"cmd":"stat"}"#);
    assert_eq!(
        json(&Command::Cancel { reason: None }),
        r#"{"cmd":"cancel","reason":null}"#
    );
    assert_eq!(
        json(&Command::Cancel {
            reason: Some("EOF".to_string())
        }),
        r#"{"cmd":"cancel","reason":"EOF"}"#
    );
    assert_eq!(json(&Command::Unmount), r#"{"cmd":"unmount"}"#);
}

#[test]
fn event_golden_bytes() {
    let ready = Event::Ready {
        protocol: 1,
        session: "42-1700000000".to_string(),
        image: "/v/demo.qzs".to_string(),
        mountpoint: "/mnt".to_string(),
        rw: false,
        pid: 42,
        backend: "qzsfs-fuse".to_string(),
    };
    assert_eq!(
        json(&ready),
        r#"{"ev":"ready","protocol":1,"session":"42-1700000000","image":"/v/demo.qzs","mountpoint":"/mnt","rw":false,"pid":42,"backend":"qzsfs-fuse"}"#
    );

    let stat = Event::Stat {
        stat: Stat {
            session: "42-1700000000".to_string(),
            image: "/v/demo.qzs".to_string(),
            mountpoint: "/mnt".to_string(),
            rw: true,
            pid: 42,
            uptime_secs: 7,
            mounted: true,
            cancel_requested: false,
        },
    };
    assert_eq!(
        json(&stat),
        r#"{"ev":"stat","stat":{"session":"42-1700000000","image":"/v/demo.qzs","mountpoint":"/mnt","rw":true,"pid":42,"uptime_secs":7,"mounted":true,"cancel_requested":false}}"#
    );

    assert_eq!(
        json(&Event::Progress {
            op: "seal".to_string(),
            done: 1024,
            total: 4096
        }),
        r#"{"ev":"progress","op":"seal","done":1024,"total":4096}"#
    );
    assert_eq!(
        json(&Event::Error {
            code: 9,
            msg: "还没摘掉".to_string()
        }),
        r#"{"ev":"error","code":9,"msg":"还没摘掉"}"#
    );
    assert_eq!(json(&Event::Bye { code: 0 }), r#"{"ev":"bye","code":0}"#);
}

/// 固件里**不许出现**的字段名：口令类的东西只要有一个字段名进来，泄露面就开了。
#[test]
fn no_secret_shaped_fields_anywhere() {
    let all = [
        json(&Command::Ping),
        json(&Command::Stat),
        json(&Command::Cancel { reason: None }),
        json(&Command::Unmount),
        json(&Event::Bye { code: 0 }),
    ]
    .join("\n");
    for bad in ["passphrase", "key", "kek", "dek", "secret", "master"] {
        assert!(
            !all.contains(bad),
            "控制协议里出现了 {bad:?} 这个字段名：{all}"
        );
    }
}

// ── 2/3. 半包与粘包 ────────────────────────────────────────────────────

#[test]
fn split_line_is_reassembled() {
    let (mut client, server) = pair();
    let mut conn = qzsfs_control::Conn::from_stream(server).expect("conn");
    // 一半一半地写：`{"cmd":"pi` + `ng"}\n`
    client.write_all(b"{\"cmd\":\"pi").expect("write half");
    client.flush().expect("flush");
    client.write_all(b"ng\"}\n").expect("write rest");
    client.flush().expect("flush");
    assert_eq!(conn.recv_command().expect("decoded"), Some(Command::Ping));
}

#[test]
fn two_lines_in_one_write_are_two_messages() {
    let (mut client, server) = pair();
    let mut conn = qzsfs_control::Conn::from_stream(server).expect("conn");
    client
        .write_all(b"{\"cmd\":\"ping\"}\n{\"cmd\":\"unmount\"}\n")
        .expect("write");
    client.flush().expect("flush");
    assert_eq!(conn.recv_command().expect("first"), Some(Command::Ping));
    assert_eq!(conn.recv_command().expect("second"), Some(Command::Unmount));
}

// ── 4. 坏帧必须是错误，不是 panic ──────────────────────────────────────

#[test]
fn truncated_tail_is_an_error() {
    let (mut client, server) = pair();
    let mut conn = qzsfs_control::Conn::from_stream(server).expect("conn");
    client.write_all(b"{\"cmd\":\"ping\"}").expect("write");
    client.flush().expect("flush");
    // 必须关掉写端：不关就是"对端还在等下一段"，读端有理由继续等。
    // 关掉之后读到的是一条没有换行的残帧——这才是要判的错。
    drop(client);
    let err = conn.recv_command().expect_err("没有换行就该报错");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn oversized_line_is_rejected() {
    let (mut client, server) = pair();
    let mut conn = qzsfs_control::Conn::from_stream(server).expect("conn");
    // 70 KiB 没有换行：必须被 64 KiB 上限拦住，而不是先吃掉 70 KiB 内存。
    let blob = vec![b'a'; 70 * 1024];
    client.write_all(&blob).expect("write");
    client.flush().expect("flush");
    let err = conn.recv_command().expect_err("超长行该报错");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn bad_json_is_an_error_not_a_panic() {
    let (mut client, server) = pair();
    let mut conn = qzsfs_control::Conn::from_stream(server).expect("conn");
    client.write_all(b"{not json}\n").expect("write");
    client.flush().expect("flush");
    assert!(conn.recv_command().is_err());
}

#[test]
fn unknown_event_is_an_error_so_callers_must_decide() {
    let (mut client, server) = pair();
    let mut conn = qzsfs_control::Conn::from_stream(server).expect("conn");
    // 将来的版本可能加新事件；v1 的实现必须"报错让调用方忽略"，
    // 而不是把未知事件当成某条已知事件（那会静默丢语义）。
    client
        .write_all(b"{\"ev\":\"hologram\",\"x\":1}\n")
        .expect("write");
    client.flush().expect("flush");
    assert!(conn.recv_event().is_err());
}

#[test]
fn eof_is_none_not_error() {
    let (client, server) = pair();
    drop(client);
    let mut conn = qzsfs_control::Conn::from_stream(server).expect("conn");
    assert_eq!(conn.recv_command().expect("eof"), None);
}

// ── 往返：一条命令从写到读，语义不丢 ──────────────────────────────────

#[test]
fn round_trip_every_command() {
    let (a, b) = pair();
    let mut writer = qzsfs_control::Conn::from_stream(a).expect("w");
    let mut reader = qzsfs_control::Conn::from_stream(b).expect("r");
    let cases = [
        Command::Ping,
        Command::Stat,
        Command::Cancel {
            reason: Some("用户点了取消".to_string()),
        },
        Command::Unmount,
    ];
    for cmd in &cases {
        writer.send_command(cmd).expect("send");
        assert_eq!(reader.recv_command().expect("recv"), Some(cmd.clone()));
    }
}
