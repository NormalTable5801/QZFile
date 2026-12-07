//! GUI 侧的控制通道客户端：**一条后台线程管一条连接**，界面只收发消息。
//!
//! 为什么不直接在 UI 线程读：`recv` 是阻塞的，一读就得卡住整窗；而且
//! `status` 类的调用要设超时才有意义。所以这里固定成"线程持有 `Conn`"：
//!
//! ```text
//!   UI ──cmd_tx──> 线程 ──send──> socket
//!   UI <──ev_rx─── 线程 <─recv──  socket      （读超时 200 ms，顺手每 500 ms 补一次 Ping）
//! ```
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

/// 线程主体：只管搬运，不做判断。
fn pump(mut conn: Conn, cmd_rx: Receiver<Command>, ev_tx: Sender<Event>) {
    let mut last_ping = Instant::now();
    loop {
        // 1) 先把 UI 想说的话发出去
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
        // 2) 再读一条事件；读超时就当"这一轮没消息"
        match conn.recv_event() {
            Ok(Some(ev)) => {
                let bye = matches!(ev, Event::Bye { .. });
                if ev_tx.send(ev).is_err() || bye {
                    return;
                }
            }
            Ok(None) => return,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return,
        }
        // 3) 定期要一份快照：界面上的"已挂载 / 已跑 N 秒"靠它刷新
        if last_ping.elapsed() >= Duration::from_millis(500) {
            if conn.send_command(&Command::Ping).is_err() {
                return;
            }
            last_ping = Instant::now();
        }
    }
}
