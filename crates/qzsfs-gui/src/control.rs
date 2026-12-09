// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! GUI 侧的控制通道客户端：**一条后台线程管一条连接**，界面只收发消息。
//!
//! 为什么不直接在 UI 线程读：`recv` 是阻塞的，一读就得卡住整窗。所以这里
//! 固定成"线程持有 `Conn`"，而且**读和写各占一半**：
//!
//! ```text
//!   UI ──cmd_tx──> 写线程 ──send──> socket          （顺手每 500 ms 补一次 Ping）
//!   UI <──ev_rx─── 写线程 <─ev_rx── 读线程 <─recv── socket
//! ```
//!
//! 为什么要拆两根：Unix 上可以用 `SO_RCVTIMEO` 让 `recv` 每 200 ms 返回一次，
//! 一套循环"先发后读"就够了；**Windows 的命名管道没有读超时**（
//! `Conn::set_read_timeout` 在那边是空操作），单循环就会卡死在 `recv`，
//! 连上之后再也发不出 `Unmount`——实测症状就是"挂载成功，卸载按钮点了没反应"。
//! 拆开之后两个平台同一条路径。
//!
//! 线程退出条件：收到 `Bye`、对端关连接、或 UI 丢掉 `Attach`（`cmd_tx` 断）。

use std::io;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::{Duration, Instant};

use qzsfs_control::{Command, Conn, Event, SessionInfo, connect};

/// 一次"连上去看着它"的订阅。
pub struct Attach {
    pub session: String,
    pub mountpoint: String,
    cmd_tx: Sender<Command>,
    ev_rx: Receiver<Event>,
    closed: bool,
}

impl std::fmt::Debug for Attach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attach")
            .field("session", &self.session)
            .field("closed", &self.closed)
            .finish()
    }
}

impl Attach {
    /// 连一个会话。连不上就是连不上——不重试、不假装"马上就绪"。
    pub fn connect(info: &SessionInfo) -> io::Result<Self> {
        let conn = connect(info)?;
        conn.set_read_timeout(Some(Duration::from_millis(200)))?;
        let (cmd_tx, cmd_rx) = channel::<Command>();
        let (ev_tx, ev_rx) = channel::<Event>();
        std::thread::spawn(move || pump(conn, cmd_rx, ev_tx));
        Ok(Self {
            session: info.session.clone(),
            mountpoint: info.mountpoint.clone(),
            cmd_tx,
            ev_rx,
            closed: false,
        })
    }

    /// 发一条命令。连接已经断了就返回 false，调用方据此改状态。
    pub fn send(&self, cmd: Command) -> bool {
        self.cmd_tx.send(cmd).is_ok()
    }

    /// 把积压的事件一次性取空。
    pub fn drain(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        loop {
            match self.ev_rx.try_recv() {
                Ok(ev) => {
                    if matches!(ev, Event::Bye { .. }) {
                        self.closed = true;
                    }
                    out.push(ev);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.closed = true;
                    break;
                }
            }
        }
        out
    }

    #[must_use]
    pub fn closed(&self) -> bool {
        self.closed
    }
}

/// 写半边：把 UI 的命令写出去，把读线程收来的事件转给 UI，顺手补 Ping。
///
/// 这个循环**一次都不阻塞在读上**——读全在 [`read_loop`] 里。
fn pump(mut conn: Conn, cmd_rx: Receiver<Command>, ev_tx: Sender<Event>) {
    // 复制一份句柄给读线程：Unix 是 `dup`，Windows 是 `DuplicateHandle`。
    let reader = match conn.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let (in_tx, in_rx) = channel::<Event>();
    std::thread::spawn(move || read_loop(reader, in_tx));

    let mut last_ping = Instant::now();
    loop {
        // 1) 先把 UI 想说的话发出去（卸载/取消就靠这一步，不能被读挡住）
        loop {
            match cmd_rx.try_recv() {
                Ok(cmd) => {
                    if conn.send_command(&cmd).is_err() {
                        return;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }
        // 2) 把读线程收到的事件转给 UI
        loop {
            match in_rx.try_recv() {
                Ok(ev) => {
                    let bye = matches!(ev, Event::Bye { .. });
                    if ev_tx.send(ev).is_err() || bye {
                        return;
                    }
                }
                Err(TryRecvError::Empty) => break,
                // 读线程退了（对端关连接）——这边也没有继续的意义
                Err(TryRecvError::Disconnected) => return,
            }
        }
        // 3) 定期要一份快照：界面上的"已挂载 / 已跑 N 秒"靠它刷新
        if last_ping.elapsed() >= Duration::from_millis(500) {
            if conn.send_command(&Command::Ping).is_err() {
                return;
            }
            last_ping = Instant::now();
        }
        // 让出 CPU：50 ms 一轮，界面的手感远在这个量级之上。
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 读半边：阻塞地收事件，收到就丢给 `pump`。
fn read_loop(mut conn: Conn, tx: Sender<Event>) {
    loop {
        match conn.recv_event() {
            Ok(Some(ev)) => {
                let bye = matches!(ev, Event::Bye { .. });
                if tx.send(ev).is_err() || bye {
                    return;
                }
            }
            Ok(None) => return,
            // Unix 上留着的 200 ms 读超时到点就是这个，不是错误
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return,
        }
    }
}
