// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 挂载会话的控制面（G0 + G2b）：把"这个后端在干什么"变成一条本机连接。
//!
//! 这个模块只做三件事：**建会话文件、接客户端、按协议回答**。
//! 它不读卷、不碰密钥、不影响挂载语义，所以它可以被 `--control-only`
//! 单独跑起来做协议联调（沙箱没有 `/dev/fuse` 时就是这么验的）。
//!
//! 载体由 [`qzsfs_control::Listener`] / `Conn` 决定：Linux 是 Unix domain socket，
//! Windows 是命名管道。**这里一行平台判断都没有**（除了"挂载点还在不在"那一处），
//! 换载体不改协议，也不改这一层。
//!
//! 撤销与卸载的落点：
//! - `cancel` → 置位 `cancel`，正在跑的长操作（fsck / 大写入）自查；
//! - `unmount` → 置位 `unmount`，后端主循环据此收尾（Linux 调 `fusermount3 -u`，
//!   Windows 是把 WinFsp host drop 掉），盘符/挂载点消失之后才回 `bye`。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::frame::{Conn, Listener};
use crate::{Command, Event, PROTOCOL, SessionInfo, Stat};

/// 一次挂载会话的全部可观测状态。
#[derive(Debug)]
pub struct Shared {
    pub info: SessionInfo,
    /// `Ready` 事件里的后端名（`qzsfs-fuse` / `qzsfs-winfsp`）。
    pub backend: String,
    started: Instant,
    mounted: AtomicBool,
    cancel: AtomicBool,
    unmount: AtomicBool,
    /// 最近一次进度（`op`, `done`, `total`），给"刚连上的客户端"补一帧。
    progress: Mutex<Option<(String, u64, u64)>>,
    /// 后端自己的退出码：卸载是 0，被取消是 7。
    exit_code: Mutex<i32>,
    pub events_stdout: bool,
}

/// 锁中毒了也照常用里面的值。
///
/// 这两个字段都是"最新覆盖"语义（进度、退出码）：某个客户端线程 panic 留下的
/// 半更新不影响后手读到的东西。为此把整个后端拖下水（`expect` 直接 panic）是最坏的选择。
trait MutexExt<T> {
    fn with_or_recover<R>(&self, f: impl FnOnce(&mut T) -> R) -> R;
    fn get_or_recover(&self) -> T
    where
        T: Clone;
    fn set_or_recover(&self, v: T);
}

impl<T> MutexExt<T> for Mutex<T> {
    fn with_or_recover<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        match self.lock() {
            Ok(mut guard) => f(&mut guard),
            Err(poisoned) => f(&mut poisoned.into_inner()),
        }
    }

    fn get_or_recover(&self) -> T
    where
        T: Clone,
    {
        self.with_or_recover(|v| v.clone())
    }

    fn set_or_recover(&self, v: T) {
        self.with_or_recover(|slot| *slot = v);
    }
}

impl Shared {
    fn stat(&self) -> Stat {
        Stat {
            session: self.info.session.clone(),
            image: self.info.image.clone(),
            mountpoint: self.info.mountpoint.clone(),
            rw: self.info.rw,
            pid: self.info.pid,
            uptime_secs: self.started.elapsed().as_secs(),
            mounted: self.mounted.load(Ordering::Relaxed),
            cancel_requested: self.cancel.load(Ordering::Relaxed),
        }
    }

    pub fn set_mounted(&self, yes: bool) {
        self.mounted.store(yes, Ordering::Relaxed);
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn unmount_requested(&self) -> bool {
        self.unmount.load(Ordering::Relaxed)
    }

    pub fn exit_code(&self) -> i32 {
        self.exit_code.get_or_recover()
    }

    fn set_exit(&self, code: i32) {
        self.exit_code.set_or_recover(code);
    }
}

/// 一个跑起来的会话：监听器 + 会话文件 + 共享状态。
#[derive(Debug)]
pub struct Session {
    pub shared: Arc<Shared>,
    pub dir: PathBuf,
    _listener: Arc<Listener>,
    /// Windows 的存活判据：会话文件出现之前就得先拿到锁，
    /// 否则别的进程会把"还没建锁"误判成"已经死了"（F10）。
    _lock: SessionLock,
}

/// `--control-only` 之类没有真实挂载的场景也能用：只建会话、只服务协议。
#[derive(Debug)]
pub struct StartOptions {
    pub dir: PathBuf,
    pub session: String,
    pub image: PathBuf,
    pub mountpoint: PathBuf,
    pub rw: bool,
    pub events_stdout: bool,
    /// `Ready` 事件里报的后端名。
    pub backend: String,
}

impl StartOptions {
    #[must_use]
    pub fn new(image: &Path, mountpoint: &Path, rw: bool) -> Self {
        Self {
            dir: session_dir(),
            session: make_session_id(std::process::id()),
            image: image.to_path_buf(),
            mountpoint: mountpoint.to_path_buf(),
            rw,
            events_stdout: false,
            backend: "qzsfs-fuse".to_string(),
        }
    }

    /// 换后端名（Windows 传 `qzsfs-winfsp`）。
    #[must_use]
    pub fn with_backend(mut self, name: &str) -> Self {
        self.backend = name.to_string();
        self
    }

    /// 换会话目录（测试用）。
    #[must_use]
    pub fn with_dir(mut self, dir: PathBuf) -> Self {
        self.dir = dir;
        self
    }
}

impl Session {
    /// 建 socket/管道、写会话文件、起 accept 线程。失败就是失败，不降级——
    /// "以为有控制通道其实没有"比"没有"更难查。
    pub fn start(opts: StartOptions) -> io::Result<Self> {
        let socket_path = opts.dir.join(format!("{}.sock", opts.session));
        // 先拿锁、再写会话文件：只要会话文件被人看见，锁就一定在持有者手里。
        let lock = SessionLock::acquire(&opts.dir, &opts.session)?;
        let listener = Arc::new(Listener::bind(&socket_path)?);
        // 载体自己决定"地址"长什么样：Unix 是文件路径，Windows 是 `\\.\pipe\...`。
        let info = SessionInfo {
            protocol: PROTOCOL,
            session: opts.session.clone(),
            image: opts.image.display().to_string(),
            mountpoint: opts.mountpoint.display().to_string(),
            rw: opts.rw,
            pid: std::process::id(),
            socket: listener.path().display().to_string(),
            started_at: crate::now_secs(),
        };
        write_session(&opts.dir, &info)?;

        let shared = Arc::new(Shared {
            info,
            backend: opts.backend,
            started: Instant::now(),
            mounted: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
            unmount: AtomicBool::new(false),
            progress: Mutex::new(None),
            exit_code: Mutex::new(0),
            events_stdout: opts.events_stdout,
        });

        let accept_listener = Arc::clone(&listener);
        let accept_shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            loop {
                match accept_listener.accept() {
                    Ok(conn) => {
                        let s = Arc::clone(&accept_shared);
                        // 一个客户端一条线程：GUI 那条长连接不能把 `status` 堵死。
                        std::thread::spawn(move || serve(conn, s));
                    }
                    Err(e) => {
                        // 监听器关了 = 会话结束，正常退出线程
                        eprintln!("控制通道停止接受连接：{e}");
                        return;
                    }
                }
            }
        });

        Ok(Self {
            shared,
            dir: opts.dir,
            _listener: listener,
            _lock: lock,
        })
    }

    /// 发一帧事件给"监听 stdout 的那条腿"（`--events=jsonl`）。
    pub fn emit(&self, ev: &Event) {
        if self.shared.events_stdout {
            emit_stdout(ev);
        }
    }

    /// 进度：记下来（给后连的客户端补一帧），同时广播给 stdout。
    pub fn progress(&self, op: &str, done: u64, total: u64) {
        self.shared
            .progress
            .set_or_recover(Some((op.to_string(), done, total)));
        self.emit(&Event::Progress {
            op: op.to_string(),
            done,
            total,
        });
    }

    /// 等到"有人要求卸载"或"被取消"。返回退出码。
    pub fn wait_for_exit(&self) -> i32 {
        loop {
            if self.shared.unmount_requested() {
                return 0;
            }
            if self.shared.cancelled() {
                return 7;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// 一帧事件的 stdout 形态：一行 JSON，CLI/GUI 都能直接读。
fn emit_stdout(ev: &Event) {
    if let Ok(line) = serde_json::to_string(ev) {
        println!("{line}");
        // 不 flush 就等于"日志卡在缓冲里"：stdout 被管道接走时尤其明显。
        use std::io::Write;
        let _ = std::io::stdout().flush();
    }
}

/// 挂载点还占用着吗？判据由 `qzsfs_control::is_mounted` 按平台给：
/// Linux 查 `/proc/self/mountinfo`，Windows 看盘符还能不能打开。
fn kernel_mounted(mountpoint: &str) -> bool {
    crate::is_mounted(mountpoint)
}

/// 服务一个客户端，直到它断开或要求卸载。
fn serve(mut conn: Conn, shared: Arc<Shared>) {
    let _ = conn.send_event(&Event::Ready {
        protocol: PROTOCOL,
        session: shared.info.session.clone(),
        image: shared.info.image.clone(),
        mountpoint: shared.info.mountpoint.clone(),
        rw: shared.info.rw,
        pid: shared.info.pid,
        backend: shared.backend.clone(),
    });
    if let Some((op, done, total)) = shared.progress.get_or_recover() {
        let _ = conn.send_event(&Event::Progress { op, done, total });
    }
    loop {
        match conn.recv_command() {
            Ok(Some(Command::Ping | Command::Stat)) => {
                if conn
                    .send_event(&Event::Stat {
                        stat: shared.stat(),
                    })
                    .is_err()
                {
                    return;
                }
            }
            Ok(Some(Command::Cancel { reason })) => {
                shared.cancel.store(true, Ordering::Relaxed);
                shared.set_exit(7);
                let msg = reason.unwrap_or_else(|| "客户端要求取消".to_string());
                let _ = conn.send_event(&Event::Error { code: 7, msg });
                let _ = conn.send_event(&Event::Stat {
                    stat: shared.stat(),
                });
            }
            Ok(Some(Command::Unmount)) => {
                shared.unmount.store(true, Ordering::Relaxed);
                // **不能立刻回 bye**：bye 的语义是"我已经不占用这个挂载点了"。
                // 先等内核/后端把挂载点摘掉，再回。QEMU 客户机实测：抢在前面回
                // bye，CLI 报成功、`/proc/mounts` 里却还留着一条死挂载——
                // 用户看到的是"卸了但还挂着"。Windows 同理：盘符还在就不算卸完。
                let mnt = shared.info.mountpoint.clone();
                let deadline = Instant::now() + Duration::from_secs(2);
                while kernel_mounted(&mnt) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(50));
                }
                if kernel_mounted(&mnt) {
                    // 摘不掉就说清楚，会话继续活着（还能再试一次，或让用户看日志）。
                    let _ = conn.send_event(&Event::Error {
                        code: 9,
                        msg: format!("{mnt} 还没有被摘下（可能被别的进程占着）"),
                    });
                    continue;
                }
                let _ = conn.send_event(&Event::Bye { code: 0 });
                return;
            }
            Ok(None) => return,
            Err(_) => return,
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // 会话文件先删：别人 list 的时候不该再看到这个会话。
        let _ = remove_session(&self.dir, &self.shared.info.session);
        // Unix 上还要删 socket 文件（accept 线程还阻塞在那儿，`Listener::drop`
        // 一时轮不到）；Windows 上 `socket` 是管道名，删文件这步自然失败，忽略。
        let _ = std::fs::remove_file(&self.shared.info.socket);
    }
}

/// 只读快照，给 `--control-only` 的收尾日志用。
#[must_use]
pub fn describe(shared: &Shared) -> String {
    let s = shared.stat();
    format!(
        "会话 {} · {} → {}（{}）pid {}",
        s.session,
        s.image,
        s.mountpoint,
        if s.rw { "读写" } else { "只读" },
        s.pid
    )
}

// ── 会话目录与注册表 ──────────────────────────────────────────────────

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
/// `/sys` 回 `EROFS`，家目录权限不对回 `EACCES`，对用户是同一件事（这个位置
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
/// - Windows：`<id>.lock` 以 `share_mode(0)` 打开（不许别人再开）。别的进程想开就打不开：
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
/// 删不掉也不算错，那正说明会话还该留着）。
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
/// 两种形态都要认：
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
