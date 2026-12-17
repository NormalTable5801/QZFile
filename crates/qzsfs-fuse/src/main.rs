// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs-fuse`：把镜像挂到一个目录上。默认只读；加 `--rw` 走 M3 写路径
//! （`create/mkdir/unlink/rmdir/rename/write/setattr(size)`）。
//!
//! 需要 `/dev/fuse` 与 `fusermount3`（Ubuntu: `apt install fuse3`）。没有这两样时，
//! 命令会在挂载这一步报错，而 `qzsfs info/ls/cat` 仍然可用。
//!
//! 口令只从 `QZSFS_PASSPHRASE`、`--passphrase-file` 或 H4 的 `--passphrase-fd=N`
//! （读一帧）来，不进 argv。
//!
//! G0 起这个进程同时是**控制通道的服务端**：`--control[=<目录>]` 建会话、
//! 写会话文件、开本机 socket；`status` / `cancel` / `unmount` / GUI 都连它。
//! `--control-only` 只起会话不挂内核（沙箱与 CI 的协议联调用）。

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile supports Windows and Linux only");

#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::ExitCode;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use fuser::MountOption;
#[cfg(unix)]
use qzsfs_fuse::Tree;
#[cfg(unix)]
use qzsfs_fuse::control::{Session, StartOptions};

/// 收到 SIGINT / SIGTERM / SIGHUP 了。
///
/// handler 里**只置位**：信号处理器只能做 async-signal-safe 的事，
/// 打印、加锁、分配内存都不在其中。真正的收尾在 100 ms 轮询线程里做。
#[cfg(unix)]
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// 第二次 Ctrl-C：不再客气，直接 `umount2(MNT_DETACH)`。
#[cfg(unix)]
static FORCE_SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
fn shutdown_requested() -> bool {
    SHUTDOWN.load(Ordering::SeqCst)
}

#[cfg(unix)]
extern "C" fn on_shutdown_signal(_sig: libc::c_int) {
    if SHUTDOWN.swap(true, Ordering::SeqCst) {
        FORCE_SHUTDOWN.store(true, Ordering::SeqCst);
    }
}

/// 接 SIGINT / SIGTERM / SIGHUP，带 `SA_RESTART`。
///
/// 少了它：被 SIGINT 杀掉的进程不跑 `Drop`、不调 `umount2`，内核里留下一条
/// `Transport endpoint is not connected` 的死挂载（F14 第 4 条）。
#[cfg(unix)]
fn install_shutdown_hook() {
    // SAFETY: `sigaction` / `sigemptyset` 只写本进程的信号处置表和这个局部结构体；
    // `action` 在两次调用期间存活，`SA_RESTART` 让被中断的 syscall 自动重试。
    #[allow(unsafe_code)]
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_shutdown_signal as extern "C" fn(libc::c_int) as usize;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaction(sig, &action, std::ptr::null_mut());
        }
    }
}

/// root 可以走 `umount2(MNT_DETACH)` 兜底，没有 fusermount 也能收尾。
#[cfg(unix)]
fn is_root() -> bool {
    // SAFETY: `geteuid` 只读本进程的凭证，没有副作用。
    #[allow(unsafe_code)]
    let uid = unsafe { libc::geteuid() };
    uid == 0
}

#[cfg(unix)]
fn find_in_path(prog: &str) -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join(prog);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for dir in ["/bin", "/usr/bin", "/sbin", "/usr/sbin"] {
        let cand = Path::new(dir).join(prog);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// 挂载前三项检查：挂载点、`/dev/fuse`、`fusermount3`。
///
/// 顺序有意义：先看挂载点（最常见、最容易修），再看 `/dev/fuse`（容器里没有），
/// 最后看 fusermount3（没装 fuse3）。**三项全过才起控制会话**，否则"会话已起"
/// 那句日志会和随后的挂载失败并列出现，读起来像已经挂上了。
///
/// 返回"这个挂载点目录是不是本次建的"。
#[cfg(unix)]
fn preflight(mountpoint: &Path) -> Result<bool, String> {
    let created = match std::fs::metadata(mountpoint) {
        Ok(m) if m.is_dir() => false,
        Ok(_) => {
            return Err(format!(
                "mount point {} exists but is not a directory",
                mountpoint.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(mountpoint).map_err(|e| {
                let why = qzsfs_control::explain_dir_creation(&e)
                    .map_or_else(|| e.to_string(), str::to_string);
                format!("cannot create mount point {}: {why}", mountpoint.display())
            })?;
            true
        }
        Err(e) => return Err(format!("mount point {}: {e}", mountpoint.display())),
    };

    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("/dev/fuse is missing: this environment has no FUSE (in a container, pass --device /dev/fuse)".into());
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(
                "cannot open /dev/fuse (PermissionDenied): in a container, pass --device /dev/fuse and grant SYS_ADMIN"
                    .into(),
            );
        }
        Err(e) => return Err(format!("cannot open /dev/fuse: {e}")),
    }

    if find_in_path("fusermount3").is_none() && find_in_path("fusermount").is_none() && !is_root() {
        return Err(
            "fusermount3 not found: install fuse3 (apt install fuse3 / pacman -S fuse3)".into(),
        );
    }
    Ok(created)
}

/// 挂载失败时说人话。原来那句"需要 /dev/fuse 与 fusermount3"是写死的，
/// 和真实原因无关。`/mnt/d` 那次就是被它指错了方向（F14 第 1、2 条）。
#[cfg(unix)]
fn mount_error_hint(e: &std::io::Error, mountpoint: &Path) -> String {
    if !mountpoint.is_dir() {
        return format!(
            "mount point {} does not exist or is not a directory",
            mountpoint.display()
        );
    }
    match e.raw_os_error() {
        Some(libc::ENOENT) => {
            "/dev/fuse or fusermount3 is missing (apt install fuse3, and make sure /dev/fuse exists)".to_string()
        }
        Some(libc::EPERM | libc::EACCES) => {
            "permission denied: the container did not hand /dev/fuse to this process, or the mount point is not yours".to_string()
        }
        Some(libc::EBUSY) => "something is already mounted here; unmount it first".to_string(),
        Some(libc::EEXIST) => "this directory already has a mount of that name; unmount it first".to_string(),
        _ => match e.kind() {
            std::io::ErrorKind::PermissionDenied => {
                "permission denied: /dev/fuse or the mount point is unusable".to_string()
            }
            std::io::ErrorKind::NotFound => "/dev/fuse or fusermount3 is missing".to_string(),
            std::io::ErrorKind::AlreadyExists => "something is already mounted here".to_string(),
            _ => format!("{e}"),
        },
    }
}

/// 与 `qzsfs unmount` 完全相同的收尾顺序，只是由信号触发。
///
/// 先 `fusermount3 -u`（非 root 也能用），再 `fusermount -u`，最后
/// `umount2(MNT_DETACH)`。第二次 Ctrl-C 跳过前两条，直接 MNT_DETACH。
#[cfg(unix)]
fn teardown_mount(mnt: &str) {
    if !FORCE_SHUTDOWN.load(Ordering::SeqCst) {
        for prog in ["fusermount3", "fusermount"] {
            if std::process::Command::new(prog)
                .args(["-u", mnt])
                .status()
                .is_ok_and(|s| s.success())
            {
                return;
            }
        }
    }
    detach(mnt);
}

/// 卸载后：目录是本次建的、且空了，就删掉。
#[cfg(unix)]
fn cleanup_mountpoint(path: &Path, created: bool) {
    if !created {
        return;
    }
    if qzsfs_control::is_mounted(&path.to_string_lossy()) {
        return;
    }
    match std::fs::remove_dir(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
        Err(e) => eprintln!("could not remove mount point {}: {e}", path.display()),
    }
}

#[cfg(windows)]
fn main() {
    eprintln!("qzsfs-fuse needs FUSE (Linux); on Windows use qzsfs-winfsp.");
    std::process::exit(2);
}

#[cfg(unix)]
fn main() -> ExitCode {
    run()
}

#[cfg(unix)]
/// 解析出来的开关、位置参数与口令。
#[cfg(unix)]
struct Opts {
    image: Option<PathBuf>,
    mountpoint: Option<PathBuf>,
    rw: bool,
    control: bool,
    control_dir: Option<PathBuf>,
    session_id: Option<String>,
    control_only: bool,
    events_stdout: bool,
    /// `--allow-other`：允许非挂载者访问。默认不开（FUSE 默认只给挂载者）。
    allow_other: bool,
    /// `--default-permissions`：权限判定交给内核（按 inode 的 mode/uid/gid）。
    default_permissions: bool,
    pass: Option<zeroize::Zeroizing<Vec<u8>>>,
}

#[cfg(unix)]
impl Opts {
    fn new() -> Self {
        Self {
            image: None,
            mountpoint: None,
            rw: false,
            control: false,
            control_dir: None,
            session_id: None,
            control_only: false,
            events_stdout: false,
            allow_other: false,
            default_permissions: false,
            pass: std::env::var_os("QZSFS_PASSPHRASE")
                .map(|v| zeroize::Zeroizing::new(v.to_string_lossy().into_owned().into_bytes())),
        }
    }

    /// 位置参数：第一个是镜像，第二个是挂载点，多余的丢掉。
    fn push_positional(&mut self, value: &str) {
        if self.image.is_none() {
            self.image = Some(PathBuf::from(value));
        } else if self.mountpoint.is_none() {
            self.mountpoint = Some(PathBuf::from(value));
        }
    }

    /// `--passphrase-fd=N`：GUI 只传句柄编号，字节从继承来的管道读一帧。
    fn take_pass_fd(&mut self, flag: &str) -> Result<(), ExitCode> {
        let raw = &flag["--passphrase-fd=".len()..];
        let Ok(n) = raw.parse::<i32>() else {
            eprintln!("--passphrase-fd expects an integer, not {raw:?}");
            return Err(ExitCode::from(1));
        };
        let frame = if n == 0 {
            qzsfs_format::pass_frame::read_frame(&mut std::io::stdin().lock())
        } else {
            let path = format!("/proc/self/fd/{n}");
            match std::fs::File::open(&path) {
                Ok(mut f) => qzsfs_format::pass_frame::read_frame(&mut f),
                Err(e) => {
                    eprintln!("cannot open --passphrase-fd={n} ({path}): {e}");
                    return Err(ExitCode::from(1));
                }
            }
        };
        match frame {
            Ok(buf) => {
                self.pass = Some(zeroize::Zeroizing::new(buf));
                Ok(())
            }
            Err(e) => {
                eprintln!("reading the passphrase failed: {e}");
                Err(ExitCode::from(5))
            }
        }
    }

    /// `--passphrase-file 文件`：顺带吃掉后面那个值，返回下一次的下标。
    fn take_pass_file(&mut self, args: &[String], i: usize) -> Result<usize, ExitCode> {
        let Some(f) = args.get(i + 1) else {
            eprintln!("--passphrase-file needs a value");
            return Err(ExitCode::from(1));
        };
        match std::fs::read(f) {
            Ok(mut raw) => {
                while raw.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
                    raw.pop();
                }
                self.pass = Some(zeroize::Zeroizing::new(raw));
                Ok(i + 2)
            }
            Err(e) => {
                eprintln!("reading the passphrase file failed: {e}");
                Err(ExitCode::from(2))
            }
        }
    }
}

/// 解析命令行。`Err` 里带的是已打好原因的退出码，调用方直接返回。
#[cfg(unix)]
fn parse_args(args: &[String]) -> Result<Opts, ExitCode> {
    let mut o = Opts::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        i = match a {
            "--rw" | "--read-write" => {
                o.rw = true;
                i + 1
            }
            "--control" => {
                o.control = true;
                i + 1
            }
            "--control-only" => {
                o.control = true;
                o.control_only = true;
                i + 1
            }
            "--events=jsonl" => {
                o.events_stdout = true;
                i + 1
            }
            "--allow-other" => {
                o.allow_other = true;
                i + 1
            }
            "--default-permissions" => {
                o.default_permissions = true;
                i + 1
            }
            "--passphrase-file" => o.take_pass_file(args, i)?,
            other if other.starts_with("--control=") => {
                o.control = true;
                o.control_dir = Some(PathBuf::from(&other["--control=".len()..]));
                i + 1
            }
            other if other.starts_with("--session-id=") => {
                o.session_id = Some(other["--session-id=".len()..].to_string());
                i + 1
            }
            other if other.starts_with("--passphrase-fd=") => {
                o.take_pass_fd(other)?;
                i + 1
            }
            other if other.starts_with("--") => {
                eprintln!("unknown argument {other}");
                return Err(ExitCode::from(1));
            }
            other => {
                o.push_positional(other);
                i + 1
            }
        };
    }
    Ok(o)
}

/// H3（Linux 这一半）：关掉 dumpable。先于开卷：口令还在手里的时候就该关。
/// 结果照实回报：`Applied` 之外的任何状态都不许静默吞掉（F2）。
#[cfg(unix)]
fn report_dump_hardening() {
    match qzsfs_device::harden::deny_dump() {
        qzsfs_device::Harden::Applied | qzsfs_device::Harden::Mitigated => {}
        other => eprintln!("H3：{}（{}）", other.code(), other.describe()),
    }
}

/// 控制通道在"内核挂上"之前就位：GUI 先看清会话，再等 mounted 翻转。
#[cfg(unix)]
fn start_session(
    opts: &Opts,
    image: &Path,
    mountpoint: &Path,
    created_mountpoint: bool,
) -> Result<Option<Session>, ExitCode> {
    if !opts.control {
        return Ok(None);
    }
    let mut start = StartOptions::new(image, mountpoint, opts.rw);
    if let Some(dir) = &opts.control_dir {
        start.dir = dir.clone();
    }
    if let Some(id) = &opts.session_id {
        start.session = id.clone();
    }
    start.events_stdout = opts.events_stdout;
    match Session::start(start) {
        Ok(s) => {
            if opts.events_stdout {
                println!(
                    "{}",
                    serde_json::json!({"ev":"session","session":s.shared.info.session,
                        "socket":s.shared.info.socket,"pid":s.shared.info.pid})
                );
            } else {
                eprintln!(
                    "control channel: {} (session {})",
                    s.shared.info.socket, s.shared.info.session
                );
            }
            Ok(Some(s))
        }
        Err(e) => {
            eprintln!("control channel did not start: {e}");
            cleanup_mountpoint(mountpoint, created_mountpoint);
            Err(ExitCode::from(2))
        }
    }
}

/// 不挂内核：只把会话挂在那儿等人问话，适合沙箱 / CI 联调。
#[cfg(unix)]
fn run_control_only(session: Option<&Session>, mountpoint: &Path) -> ExitCode {
    println!(
        "control-only: {} not mounted, session {}",
        mountpoint.display(),
        session.map_or_else(|| "-".to_string(), |s| s.shared.info.session.clone())
    );
    let code = match session {
        Some(s) => loop {
            if s.shared.unmount_requested() {
                break 0i32;
            }
            if s.shared.cancelled() {
                break 7i32;
            }
            std::thread::sleep(Duration::from_millis(50));
        },
        None => 0,
    };
    ExitCode::from(u8::try_from(code).unwrap_or(2))
}

#[cfg(unix)]
fn mount_options(rw: bool, opts: &Opts) -> Vec<MountOption> {
    let mut options = vec![
        MountOption::FSName("qzsfs".to_string()),
        MountOption::Subtype("qzsfs".to_string()),
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::NoExec,
    ];
    // 两条都是显式选择：默认只给挂载者访问、权限判定由 qzsfs 自己决定。
    if opts.allow_other {
        options.push(MountOption::AllowOther);
    }
    if opts.default_permissions {
        options.push(MountOption::DefaultPermissions);
    }
    options.push(if rw { MountOption::RW } else { MountOption::RO });
    options
}

/// 卸载/取消/信号 → 让内核先断，mount2 自然返回。
///
/// 之前只有"控制通道说卸载"这一条路，于是 Ctrl-C（默认动作 = 杀进程）就成了
/// 一条静默的数据损坏路径：`Drop` 不跑、`umount2` 不调，内核挂载点留在
/// `Transport endpoint is not connected` 状态。现在四条路汇到同一个函数：
/// 控制通道的 unmount / cancel、SIGINT/SIGTERM/SIGHUP、第二次 Ctrl-C（直接 MNT_DETACH）。
///
/// 兜底不能只有 `fusermount3`：initramfs / 容器 / CI 里往往一个 fusermount 都没有，
/// QEMU 客户机实测就是这种情况，所以 `umount2(MNT_DETACH)` 这一档必须在。
#[cfg(unix)]
fn install_teardown_watcher(session: Option<&Session>, mountpoint: &Path) {
    let shared = session.map(|s| std::sync::Arc::clone(&s.shared));
    let mnt = mountpoint.to_string_lossy().into_owned();
    std::thread::spawn(move || {
        let mut seen_mounted = false;
        loop {
            seen_mounted |= qzsfs_control::is_mounted(&mnt);
            let asked = shared
                .as_ref()
                .is_some_and(|s| s.unmount_requested() || s.cancelled());
            let signalled =
                shutdown_requested() && (seen_mounted || FORCE_SHUTDOWN.load(Ordering::SeqCst));
            if asked || signalled {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        teardown_mount(&mnt);
    });
}

/// `mounted` 由内核的 mountinfo 说了算：mount2 要等到卸载才返回，不能拿它当"挂上了"。
#[cfg(unix)]
fn install_mounted_reporter(session: Option<&Session>, mountpoint: &Path) {
    if let Some(s) = session {
        let shared = std::sync::Arc::clone(&s.shared);
        let mnt = mountpoint.to_string_lossy().into_owned();
        std::thread::spawn(move || {
            loop {
                shared.set_mounted(qzsfs_control::is_mounted(&mnt));
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
    }
}

#[cfg(unix)]
fn run() -> ExitCode {
    let args: Vec<String> = qz_cli_support::args();
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(code) => return code,
    };
    let (Some(image), Some(mountpoint)) = (opts.image.as_deref(), opts.mountpoint.as_deref())
    else {
        eprintln!(
            "usage: qzsfs-fuse <image> <mountpoint> [--rw] [--passphrase-file FILE | --passphrase-fd N]\n\
             \x20     [--control[=DIR]] [--session-id=ID] [--events=jsonl] [--control-only]"
        );
        return ExitCode::from(1);
    };
    let Some(pass) = opts.pass.as_ref() else {
        eprintln!(
            "this needs the passphrase: pass --passphrase-file / --passphrase-fd=N, or set QZSFS_PASSPHRASE"
        );
        return ExitCode::from(1);
    };

    // ── 挂载前检查（F14） ──
    let created_mountpoint = match preflight_or_exit(&opts, mountpoint) {
        Ok(created) => created,
        Err(code) => return code,
    };
    report_dump_hardening();

    // 按镜像互斥：拿不到锁说明另一个挂载或 Agent 会话正持有这个卷，开卷前就退出。
    let _image_lock = match qzsfs_control::ImageLock::acquire(image) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("{e}");
            cleanup_mountpoint(mountpoint, created_mountpoint);
            return ExitCode::from(7);
        }
    };

    let tree = match if opts.rw {
        Tree::open_rw(image, pass)
    } else {
        Tree::open(image, pass)
    } {
        Ok(t) => t,
        Err(e) => {
            eprintln!("opening the volume failed: {e}");
            cleanup_mountpoint(mountpoint, created_mountpoint);
            return ExitCode::from(e.exit_code());
        }
    };

    let session = match start_session(&opts, image, mountpoint, created_mountpoint) {
        Ok(s) => s,
        Err(code) => return code,
    };
    if opts.control_only {
        return run_control_only(session.as_ref(), mountpoint);
    }

    install_shutdown_hook();
    install_teardown_watcher(session.as_ref(), mountpoint);
    install_mounted_reporter(session.as_ref(), mountpoint);

    match fuser::mount2(tree, mountpoint, &mount_options(opts.rw, &opts)) {
        Ok(()) => {
            if let Some(s) = session.as_ref() {
                s.shared.set_mounted(false);
                s.emit(&qzsfs_control::Event::Bye { code: 0 });
            }
            cleanup_mountpoint(mountpoint, created_mountpoint);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mount failed: {e}");
            eprintln!("  {}", mount_error_hint(&e, mountpoint));
            cleanup_mountpoint(mountpoint, created_mountpoint);
            ExitCode::from(2)
        }
    }
}

/// 挂载前检查（F14）：三项全过才往下走。返回"挂载点是不是这次新建的"。
///
/// 放在开卷之前、`Session::start` 之前：环境不对时不该先向用户要口令，
/// 也不该先报"会话已起"再报挂载失败。
/// `--control-only` 不挂内核，不该被这三项卡住。
#[cfg(unix)]
fn preflight_or_exit(opts: &Opts, mountpoint: &Path) -> Result<bool, ExitCode> {
    if opts.control_only {
        return Ok(false);
    }
    match preflight(mountpoint) {
        Ok(created) => Ok(created),
        Err(msg) => {
            eprintln!("pre-mount checks failed: {msg}");
            Err(ExitCode::from(2))
        }
    }
}

/// 兜底卸载：`umount2(MNT_DETACH)`。
///
/// 只有 root 能这么干，而且 MNT_DETACH 是"立刻从命名空间摘掉、等没人用了再收"，
/// 对 FUSE 来说正合适：内核会关掉 `/dev/fuse`，`mount2` 随即返回。
#[cfg(unix)]
#[allow(unsafe_code)]
fn detach(mountpoint: &str) {
    use std::ffi::CString;
    /// `MNT_DETACH`（`sys/mount.h`）。
    const MNT_DETACH: std::os::raw::c_int = 2;

    let Ok(path) = CString::new(mountpoint) else {
        return;
    };
    // SAFETY: `path` 是有效的 NUL 结尾 C 字符串，且在本调用期间存活；
    // `umount2` 只读它，不保留指针。失败返回 -1；此时也无事可做，errno 不看。
    unsafe {
        libc::umount2(path.as_ptr(), MNT_DETACH);
    }
}
