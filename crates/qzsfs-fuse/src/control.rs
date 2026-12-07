//! 挂载会话的控制面（G0）：把"这个后端在干什么"变成一条本机 socket。
//!
//! 这个模块只做三件事：**建会话文件、接客户端、按协议回答**。
//! 它不读卷、不碰密钥、不影响挂载语义——所以它可以被 `--control-only`
//! 单独跑起来做协议联调（沙箱没有 `/dev/fuse` 时就是这么验的）。
//!
//! 撤销与卸载的落点：
//! - `cancel` → 置位 `cancel`，正在跑的长操作（fsck / 大写入）自查；
//! - `unmount` → 置位 `unmount`，真实挂载态下由这儿调 `fusermount3 -u`，
//!   `--control-only` 下直接退出。

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qzsfs_control::{
    Command, Conn, Event, Listener, PROTOCOL, SessionInfo, Stat, make_session_id, remove_session,
    session_dir, write_session,
};

/// 一次挂载会话的全部可观测状态。
#[derive(Debug)]
pub struct Shared {
    pub info: SessionInfo,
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
        }
    }
}

#[cfg(unix)]
impl Session {
    /// 建 socket、写会话文件、起 accept 线程。失败就是失败，不降级——
    /// "以为有控制通道其实没有"比"没有"更难查。
    pub fn start(opts: StartOptions) -> io::Result<Self> {
        let socket_path = opts.dir.join(format!("{}.sock", opts.session));
        let info = SessionInfo {
            protocol: PROTOCOL,
            session: opts.session.clone(),
            image: opts.image.display().to_string(),
            mountpoint: opts.mountpoint.display().to_string(),
            rw: opts.rw,
            pid: std::process::id(),
            socket: socket_path.display().to_string(),
            started_at: qzsfs_control::now_secs(),
        };
        let listener = Arc::new(Listener::bind(&socket_path)?);
        write_session(&opts.dir, &info)?;

        let shared = Arc::new(Shared {
            info,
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
        // 不 flush 就等于"日志卡在缓冲里"——stdout 被管道接走时尤其明显。
        use std::io::Write;
        let _ = std::io::stdout().flush();
    }
}

/// 服务一个客户端，直到它断开或要求卸载。
#[cfg(unix)]
fn serve(mut conn: Conn, shared: Arc<Shared>) {
    let _ = conn.send_event(&Event::Ready {
        protocol: PROTOCOL,
        session: shared.info.session.clone(),
        image: shared.info.image.clone(),
        mountpoint: shared.info.mountpoint.clone(),
        rw: shared.info.rw,
        pid: shared.info.pid,
        backend: "qzsfs-fuse".to_string(),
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
                // 先等内核把挂载点摘掉（`mount2` 返回、`Drop` 跑完），再回。
                // QEMU 客户机实测：抢在前面回 bye，CLI 报成功、`/proc/mounts` 里
                // 却还留着一条死挂载——用户看到的是"卸了但还挂着"。
                let mnt = shared.info.mountpoint.clone();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                while qzsfs_control::is_mounted(&mnt) && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                if qzsfs_control::is_mounted(&mnt) {
                    // 摘不掉就说清楚，会话继续活着（还能再试一次，或让用户看日志）。
                    let _ = conn.send_event(&Event::Error {
                        code: 9,
                        msg: format!("内核没有摘下 {mnt}（可能被别的进程占着）"),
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

#[cfg(unix)]
impl Drop for Session {
    fn drop(&mut self) {
        // 会话文件先删：别人 list 的时候不该再看到这个会话。
        let _ = remove_session(&self.dir, &self.shared.info.session);
        // socket 也删：accept 线程还阻塞在那儿，`Listener::drop` 一时轮不到，
        // 留着这个文件就成了"看起来有会话、连上去没人"。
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
