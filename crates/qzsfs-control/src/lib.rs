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
//! 这里只放"协议 + 会话目录"，不放任何挂载逻辑——`qzsfs-fuse` 用它，`qzsfs` CLI
//! 用它，GUI 也用它，三边共用同一份定义，避免"各写一套 JSON"。

// 平台范围只有一个答案：Windows 与 Linux。第三种目标必须在这里红，
// 而不是"编译通过、然后走 Windows 分支的语义"（F1 / 整改计划 §2）。
#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile 只支持 Windows 与 Linux（docs/DUAL-PLATFORM.md §1）");

use std::fs;
use std::io::{self, BufRead, BufReader, Read as _, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// 会话生命周期（后端侧）：建会话文件、接客户端、按协议回答。
/// 两个挂载后端共用这一份，换载体不改协议。
pub mod session;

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

/// 会话文件放哪：`QZSFS_SESSION_DIR` 优先（测试与 CI 用），
/// 其次 `$XDG_RUNTIME_DIR/qzsfs`，最后退回临时目录。
#[must_use]
pub fn session_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("QZSFS_SESSION_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime).join("qzsfs");
    }
    std::env::temp_dir().join("qzsfs-sessions")
}

/// 建目录（0700）。已经存在就算了。
pub fn ensure_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// "挂载点建不出来"的人话解释，认不出就返回 `None`。
///
/// 同一个原因在不同文件系统上回不同的码：`/proc` 上 `mkdir` 回 `ENOENT`，
/// `/sys` 回 `EROFS`，家目录权限不对回 `EACCES`——对用户是同一件事（这个位置
/// 建不了目录），但 `(os error 2)` 只会把人引去查 `/dev/fuse`（F14 就是被这
/// 一句话带偏的）。认得出的情形给一句能照做的解释；认不出的（`ENOSPC` 之类）
/// 让调用方把原文附上，别猜。
#[must_use]
pub fn explain_dir_creation(e: &io::Error) -> Option<&'static str> {
    match e.kind() {
        io::ErrorKind::PermissionDenied
        | io::ErrorKind::ReadOnlyFilesystem
        | io::ErrorKind::NotFound => Some("父目录不可写，或这个位置不允许建目录"),
        _ => None,
    }
}

/// 会话 id：`<pid>-<启动秒>`，人能读，唯一性够用（同一进程不可能挂两次）。
#[must_use]
pub fn make_session_id(pid: u32) -> String {
    format!("{pid}-{}", now_secs())
}

/// Unix 秒。时钟回拨时给 0，不 panic。
#[must_use]
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn session_file(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.json"))
}

/// 会话锁文件。Windows 上它是"后端还活着"的唯一可靠判据；Unix 上不建。
#[must_use]
pub fn session_lock_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.lock"))
}

/// 后端持有的会话锁。
///
/// - Windows：`<id>.lock` 以 `share_mode(0)` 打开（不许别人再开）。别的进程想开就打不开——
///   这就是"这个会话的进程还活着"的可执行判据，不需要 `OpenProcess`、不需要新依赖。
/// - Unix：`/proc/<pid>` 已经够用，这里是个空类型，不落任何文件。
#[cfg(unix)]
#[derive(Debug)]
pub struct SessionLock;

#[cfg(unix)]
impl SessionLock {
    /// Unix 上没有它要做的：进程存活由 `/proc` 回答。
    pub fn acquire(_dir: &Path, _id: &str) -> io::Result<Self> {
        Ok(Self)
    }
}

#[cfg(windows)]
#[derive(Debug)]
pub struct SessionLock {
    file: Option<fs::File>,
    path: PathBuf,
}

#[cfg(windows)]
impl SessionLock {
    /// 建锁并独占持有。失败就是失败：拿不到锁的会话不该把自己写进会话目录，
    /// 否则别人会把它误判成"死会话"清掉。
    pub fn acquire(dir: &Path, id: &str) -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;

        ensure_dir(dir)?;
        let path = session_lock_path(dir, id);
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .share_mode(0)
            .open(&path)?;
        Ok(Self {
            file: Some(file),
            path,
        })
    }
}

#[cfg(windows)]
impl Drop for SessionLock {
    fn drop(&mut self) {
        // 先把句柄关掉再删：Windows 上打开着的文件删不掉。
        self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

/// 写会话文件（先写临时文件再改名，读的人不会看到半个 JSON）。
pub fn write_session(dir: &Path, info: &SessionInfo) -> io::Result<PathBuf> {
    ensure_dir(dir)?;
    let final_path = session_file(dir, &info.session);
    let tmp = dir.join(format!(".{}.json.tmp", info.session));
    let body = serde_json::to_vec_pretty(info).map_err(io::Error::other)?;
    fs::write(&tmp, body)?;
    fs::rename(&tmp, &final_path)?;
    Ok(final_path)
}

/// 删会话文件；不存在不算错。锁文件一并清掉（Windows 上进程还活着时删不掉，
/// 删不掉也不算错——那正说明会话还该留着）。
pub fn remove_session(dir: &Path, id: &str) -> io::Result<()> {
    let result = match fs::remove_file(session_file(dir, id)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    };
    let _ = fs::remove_file(session_lock_path(dir, id));
    result
}

/// 内核里真挂着的 QZSFS：`(挂载点, 镜像, 是否读写)`。
///
/// 两种形态都要认——
/// - 非 root 走 `fusermount3` 时，它是 `-o fsname=qzsfs,subtype=qzsfs`，
///   `/proc/self/mountinfo` 里写成 `fuse.qzsfs qzsfs`；
/// - root 直接 `mount(2)`（initramfs / 容器 / CI）时没有 subtype，写成 `fuse qzsfs`。
///
/// 只认第一种是**在 QEMU 客户机里实测才发现的**：真挂上的卷在 `status` 里显示"未挂载"。
#[cfg(unix)]
#[must_use]
pub fn kernel_mounts() -> Vec<(String, String, bool)> {
    fn unescape(s: &str) -> String {
        // 内核把空格写成 `\040`、制表符 `\011`、换行 `\012`、反斜杠 `\134`。
        let bytes = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 3 < bytes.len() {
                let oct = &s[i + 1..i + 4];
                if let Ok(v) = u8::from_str_radix(oct, 8) {
                    out.push(char::from(v));
                    i += 4;
                    continue;
                }
            }
            out.push(char::from(bytes[i]));
            i += 1;
        }
        out
    }

    let Ok(text) = fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for line in text.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let post_fields: Vec<&str> = post.split(' ').collect();
        if post_fields.len() < 2 {
            continue;
        }
        let (fstype, source) = (post_fields[0], post_fields[1]);
        let ours = fstype == "fuse.qzsfs" || (fstype == "fuse" && source == "qzsfs");
        if !ours {
            continue;
        }
        let pre_fields: Vec<&str> = pre.split(' ').collect();
        if pre_fields.len() < 6 {
            continue;
        }
        let rw = !pre_fields[5].split(',').any(|o| o == "ro");
        rows.push((unescape(pre_fields[4]), unescape(source), rw));
    }
    rows
}

/// 这个挂载点现在在内核里挂着吗？（后端用它把 `mounted` 翻真）
#[cfg(unix)]
#[must_use]
pub fn is_mounted(mountpoint: &str) -> bool {
    kernel_mounts().iter().any(|(m, _, _)| m == mountpoint)
}

/// Windows 没有 `/proc/self/mountinfo`：盘符还能打开就算挂着。
///
/// 判据刻意选"存在"而不是"可写"：只读挂载也是挂着的，而 `Q:` 这种
/// 挂载点一旦被卸掉，`exists()` 立刻变 false（WinFsp 会删掉重定向点）。
#[cfg(windows)]
#[must_use]
pub fn is_mounted(mountpoint: &str) -> bool {
    std::path::Path::new(mountpoint).exists()
}

/// Windows 没有内核挂载表这一层：会话列表就是全部事实。
#[cfg(windows)]
#[must_use]
pub fn kernel_mounts() -> Vec<(String, String, bool)> {
    Vec::new()
}

/// 列出会话。坏文件跳过（别人半路 rename 失败也不该让界面炸）。
#[must_use]
pub fn list_sessions(dir: &Path) -> Vec<SessionInfo> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<SessionInfo> = entries
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| fs::read(e.path()).ok())
        .filter_map(|bytes| serde_json::from_slice::<SessionInfo>(&bytes).ok())
        .filter(|s| s.protocol == PROTOCOL)
        .collect();
    out.sort_by_key(|s| s.started_at);
    out
}

/// 这个 pid 还活着吗？Linux 看 `/proc`，其他平台一律当作活着（宁可多连一次）。
#[must_use]
pub fn pid_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(windows)]
    {
        // Windows 没有 `/proc`：真实判据在 `session_alive` 里（持锁文件），
        // 这里保留"不知道就当活着"的保守语义，只作为兜底。
        let _ = pid;
        true
    }
}

/// 这个会话的进程还活着吗？判据按平台给，不假装一边的语义在另一边成立。
///
/// - Unix：`/proc/<pid>`（`pid_alive`），Linux 上精确；
/// - Windows：没有 `/proc`。后端启动时以 `share_mode(0)` 独占 `<id>.lock`，
///   所以"能独占打开 = 没人持有 = 已经死了"。这也让 Windows 的 `status`
///   不再永久保留被强杀后端的死记录。
#[must_use]
pub fn session_alive(dir: &Path, info: &SessionInfo) -> bool {
    #[cfg(unix)]
    {
        let _ = dir;
        pid_alive(info.pid)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let _ = info.pid;
        let path = session_lock_path(dir, &info.session);
        match fs::OpenOptions::new().write(true).share_mode(0).open(&path) {
            // 打开成功 = 没有别人持有 = 后端已经退了
            Ok(_) => false,
            // 锁文件不在：老版本会话，或崩溃在建锁之前
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            // 共享冲突（32 = ERROR_SHARING_VIOLATION）：持有者活着
            Err(e) if e.raw_os_error() == Some(32) => true,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => true,
            // 其它错误（磁盘、权限模型）：保守当活着，宁可多留一条也不误删别人的会话
            Err(_) => true,
        }
    }
}

/// 清掉"进程已经没了"的会话文件，返回清掉几个。
pub fn prune_stale(dir: &Path) -> usize {
    let mut n = 0;
    for s in list_sessions(dir) {
        if !session_alive(dir, &s) && remove_session(dir, &s.session).is_ok() {
            n += 1;
        }
    }
    n
}

/// 按挂载点找会话（`unmount /mnt/x` 用）。
#[must_use]
pub fn find_by_mountpoint(dir: &Path, mountpoint: &str) -> Option<SessionInfo> {
    list_sessions(dir)
        .into_iter()
        .rev()
        .find(|s| s.mountpoint == mountpoint)
}

/// 按 id 精确找（允许只给前缀，方便手打）。
#[must_use]
pub fn find_by_id(dir: &Path, id: &str) -> Option<SessionInfo> {
    let all = list_sessions(dir);
    all.iter()
        .find(|s| s.session == id)
        .or_else(|| all.iter().find(|s| s.session.starts_with(id)))
        .cloned()
}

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
    /// 复制失败只可能是 fd 用尽——这属于"环境坏了"，不是协议错误，所以返回 `io::Result`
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
        // 一行最多 64 KiB：协议里最长的一条是 `error.msg`，正常不到 1 KiB。
        // 不设上限的话，一个坏掉（或被换掉）的对端发一条无换行的长串就能把
        // 后端的内存吃掉——本机 socket 0600 也不该赌"对端一定讲道理"。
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
                    "控制通道的一行超过 64 KiB"
                } else {
                    "控制通道的帧没有换行就结束了"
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

    /// 读一条命令（后端用）。对端关掉返回 `Ok(None)`——正常收尾，不是错误。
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
                        format!("{} 已经有后端在监听", path.display()),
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

/// 连一个会话。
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
        "后端没有给出快照",
    ))
}

// ── 非 Unix：命名管道（G2b） ──────────────────────────────────────────
//
// 同一套 JSONL 协议，载体换成 Windows 命名管道 `\\.\pipe\qzsfs-<会话 id>`。
// 会话文件里的 `socket` 字段在 Windows 上存的就是这个管道名，所以上层
// （CLI / GUI / 后端）不需要知道平台差异——它只把 `SessionInfo::socket` 传进来。
//
// 这一段与 Unix 那一段是**刻意的两份实现**，不是能合并却没合并：Unix 那条路
// 已被 `security-check.sh` 钉住（目录 0700 / socket 0600 / `sudo -u nobody` 连不上），
// 动它要重跑一整套验收；Windows 这边换载体必然换语义（没有文件、没有 chmod、
// accept 不能 select），硬套一层抽象只会把两边的差异藏进 if。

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
/// - `D:P`：受保护 DACL，不继承任何父级 ACE——**只**认下面这三条；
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
        // 与 Unix 同一条上限：一行最多 64 KiB，坏掉的对端不能把内存吃掉。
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
                    "控制通道的一行超过 64 KiB"
                } else {
                    "控制通道的帧没有换行就结束了"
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

    /// 命名管道没有 `SO_RCVTIMEO` 那样的读超时：这里接受调用但**什么都不做**。
    /// 需要"别被卡死的后端拖住"的调用方走 [`fetch_stat`]——它用一根线程 +
    /// `recv_timeout` 实现超时，不依赖载体。
    pub fn set_read_timeout(&self, _dur: Option<std::time::Duration>) -> io::Result<()> {
        Ok(())
    }

    /// 再拿一份句柄：读一半进线程、写留在原地。
    ///
    /// 这条在 Windows 上不是"优化"，是**必需**：`set_read_timeout` 在这里是空操作，
    /// 谁把阻塞读放在自己的主循环里，谁就再也发不出命令（GUI 的 pump 就这样栽过——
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
    /// 绑定一根管道。同名管道已存在时 `create_sync` 直接 `AddrInUse`——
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

/// 连一个会话。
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
/// 进程退出即结束——比让 GUI 卡在一条死管道上强。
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
            "后端没有在超时内回应",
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
        "后端没有给出快照",
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "qzsfs-control-test-{}-{}-{tag}",
            std::process::id(),
            now_secs()
        ));
        ensure_dir(&dir).unwrap();
        dir
    }

    /// Windows 侧的控制通道：真起一根命名管道、真跑一问一答。
    /// 钉的是"载体换了，JSONL 语义没换"。
    #[cfg(windows)]
    #[test]
    fn named_pipe_roundtrip_carries_the_same_jsonl() {
        let dir = tmpdir("pipe");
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
        let dir = tmpdir("session");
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
        let dir = tmpdir("sock");
        let path = dir.join("s.sock");
        let listener = Listener::bind(&path).unwrap();
        // 第二个 bind 必须报占用，而不是把第一个的 socket 删掉
        let err = match Listener::bind(&path) {
            Err(e) => e,
            Ok(_) => panic!("第二个 bind 不该成功"),
        };
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);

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
