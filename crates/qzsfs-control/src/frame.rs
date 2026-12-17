// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 控制通道的传输层：把一条本机连接变成"一行一帧"的 JSONL。
//!
//! 协议字面量（`Command` / `Event` / `Stat`）在 crate 根定义，这里只管怎么把它
//! 送过去、怎么读回来，以及一行 64 KiB 的上限。载体差异（Unix socket / 命名管道）
//! 全部落在本模块内部，上层拿到的只有 [`Conn`] 与 [`Listener`]。

#[cfg(unix)]
use std::fs;
use std::io::{self, BufRead, BufReader, Read as _, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::session::ensure_dir;
use crate::{Command, Event, SessionInfo, Stat};

// ── 传输 ──────────────────────────────────────────────────────────────

/// 一条连接。读是逐行 JSON，写是逐条刷。
#[cfg(unix)]
#[derive(Debug)]
pub struct Conn {
    reader: BufReader<std::os::unix::net::UnixStream>,
    writer: std::os::unix::net::UnixStream,
}

#[cfg(unix)]
impl Conn {
    /// 用一条已连上的流建 `Conn`（读写各持一份 fd）。
    ///
    /// 复制失败只可能是 fd 用尽，这属于"环境坏了"，不是协议错误，所以返回 `io::Result`
    /// 让调用方决定怎么报，而不是在这里 panic（库里 `expect` 一律不写）。
    pub fn from_stream(stream: std::os::unix::net::UnixStream) -> io::Result<Self> {
        let writer = stream.try_clone()?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer,
        })
    }

    fn write_line<T: Serialize>(&mut self, v: &T) -> io::Result<()> {
        let mut line = serde_json::to_vec(v).map_err(io::Error::other)?;
        line.push(b'\n');
        self.writer.write_all(&line)?;
        self.writer.flush()
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        const MAX_LINE: u64 = 64 * 1024;
        let mut line = String::new();
        let n = (&mut self.reader).take(MAX_LINE).read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        if !line.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                if n as u64 >= MAX_LINE {
                    "control-channel line exceeds 64 KiB"
                } else {
                    "control-channel frame ended without a newline"
                },
            ));
        }
        Ok(Some(line))
    }

    /// 后端 → 客户端：发一条事件，立刻 flush（攒着就等于"界面不动"）。
    pub fn send_event(&mut self, ev: &Event) -> io::Result<()> {
        self.write_line(ev)
    }

    /// 客户端 → 后端：发一条命令。
    pub fn send_command(&mut self, cmd: &Command) -> io::Result<()> {
        self.write_line(cmd)
    }

    /// 读一条命令（后端用）。对端关掉返回 `Ok(None)`，属正常收尾。
    pub fn recv_command(&mut self) -> io::Result<Option<Command>> {
        match self.read_line()? {
            None => Ok(None),
            Some(line) => serde_json::from_str(line.trim())
                .map(Some)
                .map_err(io::Error::other),
        }
    }

    /// 读一条事件（客户端用）。不认识的 `ev` 返回错误，调用方自行决定忽略。
    pub fn recv_event(&mut self) -> io::Result<Option<Event>> {
        match self.read_line()? {
            None => Ok(None),
            Some(line) => serde_json::from_str(line.trim())
                .map(Some)
                .map_err(io::Error::other),
        }
    }

    /// 任意 JSON 一帧一行发送（Agent broker 的 IPC 复用这条传输）。
    pub fn send_json<T: Serialize>(&mut self, v: &T) -> io::Result<()> {
        self.write_line(v)
    }

    /// 读一帧任意 JSON；对端关闭返回 `Ok(None)`。
    pub fn recv_json<T: serde::de::DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        match self.read_line()? {
            None => Ok(None),
            Some(line) => serde_json::from_str(line.trim())
                .map(Some)
                .map_err(io::Error::other),
        }
    }

    /// 给读设个超时：`status` 这类"问一句就走"的调用方不该被一个卡死的后端拖住。
    pub fn set_read_timeout(&self, dur: Option<std::time::Duration>) -> io::Result<()> {
        self.reader.get_ref().set_read_timeout(dur)
    }

    /// 再拿一份句柄：读一半进线程、写留在原地（GUI 的 pump 需要这个）。
    pub fn try_clone(&self) -> io::Result<Self> {
        Self::from_stream(self.writer.try_clone()?)
    }
}

/// 后端侧的监听器。`Drop` 会把 socket 文件删掉。
#[cfg(unix)]
#[derive(Debug)]
pub struct Listener {
    inner: std::os::unix::net::UnixListener,
    path: PathBuf,
}

#[cfg(unix)]
impl Listener {
    /// 绑定一个 socket。文件已存在时先删（上一个后端崩溃留下的），
    /// 但**不删别人正在用的**：先探一下能否连上，能连就报"已经在跑"。
    pub fn bind(path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            ensure_dir(parent)?;
        }
        if path.exists() {
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("{} already has a backend listening", path.display()),
                    ));
                }
                Err(_) => {
                    let _ = fs::remove_file(path);
                }
            }
        }
        let inner = std::os::unix::net::UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            inner,
            path: path.to_path_buf(),
        })
    }

    pub fn accept(&self) -> io::Result<Conn> {
        let (stream, _) = self.inner.accept()?;
        Conn::from_stream(stream)
    }

    /// 设超时，让"没有客户端"时 accept 能返回而不是永远阻塞。
    pub fn set_nonblocking(&self, yes: bool) -> io::Result<()> {
        self.inner.set_nonblocking(yes)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(unix)]
impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
pub fn connect(info: &SessionInfo) -> io::Result<Conn> {
    let stream = std::os::unix::net::UnixStream::connect(&info.socket)?;
    Conn::from_stream(stream)
}

/// 连上、要一份快照。`status` 与 GUI 的"附加"都走这条。
#[cfg(unix)]
pub fn fetch_stat(info: &SessionInfo, timeout: std::time::Duration) -> io::Result<Stat> {
    let mut conn = connect(info)?;
    conn.set_read_timeout(Some(timeout))?;
    conn.send_command(&Command::Ping)?;
    for _ in 0..16 {
        match conn.recv_event()? {
            Some(Event::Stat { stat }) => return Ok(stat),
            Some(_) => continue,
            None => break,
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "backend did not provide a snapshot",
    ))
}

// ── 非 Unix：命名管道（G2b） ──────────────────────────────────────────

#[cfg(windows)]
use interprocess::TryClone;
#[cfg(windows)]
use interprocess::local_socket::{
    ConnectOptions, GenericNamespaced, ListenerNonblockingMode, ListenerOptions, Stream, prelude::*,
};
#[cfg(windows)]
use interprocess::os::windows::local_socket::ListenerOptionsExt;
#[cfg(windows)]
use interprocess::os::windows::security_descriptor::SecurityDescriptor;
#[cfg(windows)]
use widestring::U16CString;

/// Windows 命名管道的前缀。会话文件里存全名，方便人直接看。
#[cfg(windows)]
const PIPE_PREFIX: &str = r"\\.\pipe\";

/// 管道的 DACL（F4）。
///
/// - `D:P`：受保护 DACL，不继承任何父级 ACE，**只**认下面这三条；
/// - `OW`：当前用户（创建者），`GA` = GENERIC_ALL；
/// - `SY`：SYSTEM；`BA`：Administrators。
///
/// Unix 侧对应的是"目录 0700 / socket 0600"，`scripts/security-check.sh` 逐条钉住；
/// 这里给 Windows 一个同强度的显式断言，而不是靠内核默认安全描述符。
#[cfg(windows)]
const PIPE_SDDL: &str = "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)";

#[cfg(windows)]
fn to_ns(flat: &str) -> io::Result<interprocess::local_socket::Name<'static>> {
    flat.to_owned()
        .to_ns_name::<GenericNamespaced>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

/// 会话目录下的 `<id>.sock` → 管道扁平名 `qzsfs-<id>`。
#[cfg(windows)]
fn flat_name(path: &Path) -> String {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("qzsfs");
    format!("qzsfs-{stem}")
}

#[cfg(windows)]
#[derive(Debug)]
pub struct Conn {
    reader: BufReader<Stream>,
    writer: Stream,
}

#[cfg(windows)]
impl Conn {
    /// 用一条已连上的管道建 `Conn`（读写各持一份句柄）。
    pub fn from_stream(stream: Stream) -> io::Result<Self> {
        let writer = stream.try_clone()?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer,
        })
    }

    fn write_line<T: Serialize>(&mut self, v: &T) -> io::Result<()> {
        let mut line = serde_json::to_vec(v).map_err(io::Error::other)?;
        line.push(b'\n');
        self.writer.write_all(&line)?;
        self.writer.flush()
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        const MAX_LINE: u64 = 64 * 1024;
        let mut line = String::new();
        let n = (&mut self.reader).take(MAX_LINE).read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        if !line.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                if n as u64 >= MAX_LINE {
                    "control-channel line exceeds 64 KiB"
                } else {
                    "control-channel frame ended without a newline"
                },
            ));
        }
        Ok(Some(line))
    }

    /// 后端 → 客户端：发一条事件，立刻 flush。
    pub fn send_event(&mut self, ev: &Event) -> io::Result<()> {
        self.write_line(ev)
    }

    /// 客户端 → 后端：发一条命令。
    pub fn send_command(&mut self, cmd: &Command) -> io::Result<()> {
        self.write_line(cmd)
    }

    /// 读一条命令（后端用）。对端关掉返回 `Ok(None)`。
    pub fn recv_command(&mut self) -> io::Result<Option<Command>> {
        match self.read_line()? {
            None => Ok(None),
            Some(line) => serde_json::from_str(line.trim())
                .map(Some)
                .map_err(io::Error::other),
        }
    }

    /// 读一条事件（客户端用）。
    pub fn recv_event(&mut self) -> io::Result<Option<Event>> {
        match self.read_line()? {
            None => Ok(None),
            Some(line) => serde_json::from_str(line.trim())
                .map(Some)
                .map_err(io::Error::other),
        }
    }

    /// 任意 JSON 一帧一行发送（Agent broker 的 IPC 复用这条传输）。
    pub fn send_json<T: Serialize>(&mut self, v: &T) -> io::Result<()> {
        self.write_line(v)
    }

    /// 读一帧任意 JSON；对端关闭返回 `Ok(None)`。
    pub fn recv_json<T: serde::de::DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        match self.read_line()? {
            None => Ok(None),
            Some(line) => serde_json::from_str(line.trim())
                .map(Some)
                .map_err(io::Error::other),
        }
    }

    /// 命名管道没有 `SO_RCVTIMEO` 那样的读超时：这里接受调用但**什么都不做**。
    /// 需要"别被卡死的后端拖住"的调用方走 [`fetch_stat`]，它用一根线程 +
    /// `recv_timeout` 实现超时，不依赖载体。
    pub fn set_read_timeout(&self, _dur: Option<std::time::Duration>) -> io::Result<()> {
        Ok(())
    }

    /// 再拿一份句柄：读一半进线程、写留在原地。
    ///
    /// 这条在 Windows 上不是"优化"，是**必需**：`set_read_timeout` 在这里是空操作，
    /// 谁把阻塞读放在自己的主循环里，谁就再也发不出命令（GUI 的 pump 就这样栽过：
    /// 连上之后点"卸载"永远没反应）。
    pub fn try_clone(&self) -> io::Result<Self> {
        Self::from_stream(self.writer.try_clone()?)
    }
}

/// 后端侧的监听器。命名管道句柄一关就消失，不需要像 Unix 那样 `remove_file`。
#[cfg(windows)]
#[derive(Debug)]
pub struct Listener {
    inner: interprocess::local_socket::Listener,
    shown: PathBuf,
}

#[cfg(windows)]
impl Listener {
    /// 绑定一根管道。同名管道已存在时 `create_sync` 直接 `AddrInUse`：
    /// 这正是 Unix 那边"先探活、别抢别人"的等价物，而且不需要探。
    ///
    /// 安全描述符是**显式**给的（`PIPE_SDDL`）：默认 DACL 取决于创建者令牌，
    /// 没有一条能被测试钉住；显式写完，"别的用户连不上"才是一句可以验的话。
    pub fn bind(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            ensure_dir(parent)?;
        }
        let flat = flat_name(path);
        let name = to_ns(&flat)?;
        let sddl = U16CString::from_str(PIPE_SDDL)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let sd = SecurityDescriptor::deserialize(&sddl)?;
        let inner = ListenerOptions::new()
            .name(name)
            .security_descriptor(sd)
            .create_sync()?;
        Ok(Self {
            inner,
            shown: PathBuf::from(format!("{PIPE_PREFIX}{flat}")),
        })
    }

    pub fn accept(&self) -> io::Result<Conn> {
        let stream = self.inner.accept()?;
        Conn::from_stream(stream)
    }

    /// 让"没有客户端"时 accept 能返回。命名管道只有 Accept 方向可设非阻塞。
    pub fn set_nonblocking(&self, yes: bool) -> io::Result<()> {
        self.inner.set_nonblocking(if yes {
            ListenerNonblockingMode::Accept
        } else {
            ListenerNonblockingMode::Neither
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.shown
    }
}

#[cfg(windows)]
pub fn connect(info: &SessionInfo) -> io::Result<Conn> {
    let flat = info
        .socket
        .strip_prefix(PIPE_PREFIX)
        .unwrap_or(&info.socket)
        .to_owned();
    let name = to_ns(&flat)?;
    let stream = ConnectOptions::new().name(name).connect_sync()?;
    Conn::from_stream(stream)
}

/// 连上、要一份快照。`status` 与 GUI 的"附加"都走这条。
///
/// 与 Unix 版语义相同，只是"超时"换了个实现：命名管道没有读超时，就用一根线程
/// 阻塞读、主线程 `recv_timeout`。线程可能在超时后仍然挂着，但它不持锁、不写盘，
/// 进程退出即结束，比让 GUI 卡在一条死管道上强。
#[cfg(windows)]
pub fn fetch_stat(info: &SessionInfo, timeout: std::time::Duration) -> io::Result<Stat> {
    let info = info.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(fetch_stat_blocking(&info));
    });
    match rx.recv_timeout(timeout) {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "backend did not answer before the timeout",
        )),
    }
}

#[cfg(windows)]
fn fetch_stat_blocking(info: &SessionInfo) -> io::Result<Stat> {
    let mut conn = connect(info)?;
    conn.send_command(&Command::Ping)?;
    for _ in 0..16 {
        match conn.recv_event()? {
            Some(Event::Stat { stat }) => return Ok(stat),
            Some(_) => continue,
            None => break,
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "backend did not provide a snapshot",
    ))
}
