// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs-winfsp`：把 QZSFS 卷挂到 Windows 上。
//!
//! ```text
//! set QZSFS_PASSPHRASE=...
//! qzsfs-winfsp --rw D:\vault.qzs Q:
//! ```
//!
//! 口令四条来源，**都不走 argv 里"看得出来"的位置**：`--passphrase-fd=0`（H4：
//! GUI 递过来的管道，读一帧）、`--passphrase-file 文件`、环境变量
//! `QZSFS_PASSPHRASE`、或第三个位置参数（只给控制台临时用）。
//!
//! 控制通道（G2b）：`--control[=目录]` 会建会话文件 + 一根命名管道，
//! `qzsfs status` / `qzsfs cancel` / GUI 的"挂载会话"都靠它。
//! `--control-only` 不挂载、只起会话，用来联调协议。
//!
//! 卸载：控制通道里发 `unmount`（CLI 的 `qzsfs unmount` 就是），或 `net use Q: /delete`
//! 之后按回车，或直接结束进程。
//!
//! **Ctrl-C 与 Linux 侧同一语义**（F14）：控制台事件
//! 处理器只置位，主循环看到之后 `drop(host)` 摘盘符，和 `qzsfs unmount` 走同一条路。
//! 在此之前 Ctrl-C 是直接终止进程：写回缓存来不及刷、盘符留着、日志一个字都没有。

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile supports Windows and Linux only (docs/DUAL-PLATFORM.md §1)");

#[cfg(not(windows))]
fn main() {
    eprintln!("qzsfs-winfsp is the Windows-only backend; on Linux use qzsfs-fuse.");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    imp::main()
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::time::Duration;

    use qzsfs_control::Event;
    use qzsfs_control::session::{Session, StartOptions};
    use qzsfs_winfsp::mount;

    use std::sync::atomic::{AtomicBool, Ordering};

    /// 收到 Ctrl-C / Ctrl-Break / 控制台关闭了。
    ///
    /// 处理器里**只置位**：`CTRL_CLOSE_EVENT` 只给 5 s 窗口，在处理器里刷缓存
    /// 就是和系统比快；真正的摘盘符在主循环里做，和 `qzsfs unmount` 同一条路径。
    static SHUTDOWN: AtomicBool = AtomicBool::new(false);

    fn shutdown_requested() -> bool {
        SHUTDOWN.load(Ordering::SeqCst)
    }

    /// 返回 `TRUE` = 事件已处理，系统别再按默认动作杀进程。
    ///
    /// 返回类型是 `windows_core::BOOL`（`windows-result` 里的 newtype，不是 `i32` 别名），
    /// 所以写 `BOOL::from(true)` 而不是 `1`。
    #[allow(unsafe_code)]
    unsafe extern "system" fn on_console_ctrl(_ctrl_type: u32) -> windows::core::BOOL {
        SHUTDOWN.store(true, Ordering::SeqCst);
        windows::core::BOOL::from(true)
    }

    /// 挂载后把 Ctrl-C 接过来：先收尾，再退出。
    ///
    /// 在此之前这一端是"直接终止进程"，和 Linux 侧改之前完全一样。
    #[allow(unsafe_code)]
    fn install_shutdown_hook() {
        use windows::Win32::System::Console::{PHANDLER_ROUTINE, SetConsoleCtrlHandler};

        // SAFETY: 只注册本文件里的一个固定函数，不捕获任何指针；返回 `Err` 表示
        // 没装上（极少见），此时行为退回"默认终止"，不影响挂载本身。
        // 显式标成 `PHANDLER_ROUTINE`：返回值类型的别名在 windows 0.61 里是
        // `windows_core::BOOL`，靠类型标注做强制转换，别让编译器去猜。
        let handler: PHANDLER_ROUTINE = Some(on_console_ctrl);
        unsafe {
            let _ = SetConsoleCtrlHandler(None, false);
            let _ = SetConsoleCtrlHandler(handler, true);
        }
    }

    fn usage() -> ExitCode {
        eprintln!(
            "usage: qzsfs-winfsp [--ro|--rw] [--control[=DIR]] [--session-id=ID] \
             [--events=jsonl] [--control-only] [--passphrase-file FILE] \
             <volume image> <mountpoint> [passphrase]\n\
             passphrase precedence: --passphrase-fd=0 (reads one frame) > --passphrase-file > \
             the third positional argument > the QZSFS_PASSPHRASE environment variable. \
             Unknown -- options are rejected, never taken as a passphrase."
        );
        ExitCode::from(2)
    }

    /// 从继承来的管道读一帧口令。Windows 上只支持 fd 0（stdin）：
    /// GUI（`qzsfs-gui`）与 `qzsfs mount` 递下来的都是 0。
    fn read_pass_fd(fd: i32) -> Result<Vec<u8>, String> {
        if fd != 0 {
            return Err(format!(
                "--passphrase-fd={fd}: only 0 (stdin) is supported on Windows, and 0 is the channel the GUI passes in"
            ));
        }
        let mut stdin = std::io::stdin();
        qzsfs_format::pass_frame::read_frame(&mut stdin)
            .map_err(|e| format!("reading the passphrase frame failed: {e}"))
    }

    /// `--passphrase-file` 读出来的口令，**去掉结尾的 CR/LF**，与 CLI 同一口径。
    fn read_pass_file(path: &Path) -> Result<Vec<u8>, String> {
        let mut raw = std::fs::read(path)
            .map_err(|e| format!("reading the passphrase file {} failed: {e}", path.display()))?;
        while raw.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            raw.pop();
        }
        if raw.is_empty() {
            return Err(format!("passphrase file {} is empty", path.display()));
        }
        Ok(raw)
    }

    /// 解析出来的开关与位置参数。
    #[derive(Debug, Default)]
    struct Args {
        read_only: bool,
        pass_fd: Option<i32>,
        pass_file: Option<PathBuf>,
        control: Option<PathBuf>,
        session_id: Option<String>,
        events_stdout: bool,
        control_only: bool,
        /// 依次是：镜像、挂载点、[临时口令]。
        positional: Vec<OsString>,
    }

    /// 只解析开关，**未知的 `-` / `--` 一律拒绝**。
    ///
    /// 一个拼错的开关落进位置参数，会被后端当成口令去开卷，报出来是
    /// `STATUS_ACCESS_DENIED`：看着像权限问题，其实是口令错了。
    /// 宁可在这里报错，也不要把命令行拼错翻译成认证失败。
    fn parse_args(argv: impl IntoIterator<Item = OsString>) -> Result<Args, String> {
        let mut args = Args::default();
        let mut it = argv.into_iter();
        while let Some(arg) = it.next() {
            let text = arg.to_string_lossy().into_owned();
            match text.as_str() {
                "--ro" | "-r" => args.read_only = true,
                "--rw" | "-w" => args.read_only = false,
                "--control" => args.control = Some(qzsfs_control::session_dir()),
                "--events=jsonl" => args.events_stdout = true,
                "--control-only" => args.control_only = true,
                "--passphrase-file" => {
                    let Some(v) = it.next() else {
                        return Err("--passphrase-file needs a value".to_string());
                    };
                    args.pass_file = Some(PathBuf::from(v));
                }
                _ => {
                    if let Some(rest) = text.strip_prefix("--passphrase-fd=") {
                        match rest.parse::<i32>() {
                            Ok(n) if n >= 0 => args.pass_fd = Some(n),
                            _ => {
                                return Err(format!(
                                    "--passphrase-fd expects a non-negative integer, not {rest:?}"
                                ));
                            }
                        }
                    } else if let Some(rest) = text.strip_prefix("--passphrase-file=") {
                        if rest.is_empty() {
                            return Err("--passphrase-file= must be followed by a path".to_string());
                        }
                        args.pass_file = Some(PathBuf::from(rest));
                    } else if let Some(dir) = text.strip_prefix("--control=") {
                        args.control = Some(PathBuf::from(dir));
                    } else if let Some(id) = text.strip_prefix("--session-id=") {
                        args.session_id = Some(id.to_string());
                    } else if text.starts_with('-') && text != "-" {
                        return Err(format!(
                            "unknown argument {text:?} (typo? the backend does not guess)"
                        ));
                    } else {
                        args.positional.push(arg);
                    }
                }
            }
        }
        Ok(args)
    }

    /// WinFsp 的 DLL 名（按目标架构）。
    const DLL_NAME: &str = if cfg!(target_arch = "aarch64") {
        "winfsp-a64.dll"
    } else if cfg!(target_arch = "x86") {
        "winfsp-x86.dll"
    } else {
        "winfsp-x64.dll"
    };

    /// 挂载前先把 WinFsp 的 DLL 加载进来。
    ///
    /// 绑定是 `/DELAYLOAD` 的：找不到时进程会在第一次调用时直接死掉（退出码
    /// `0xC06D007E`），Rust 侧一个字都印不出来，看着像"挂载后秘制崩溃"，CLI 还会
    /// 把它归一成"后端被信号终止"（退出码 2）。
    ///
    /// 光警告不够：GUI 从资源管理器起，进程的 PATH 就是系统 PATH，通常没有
    /// `WinFsp\bin`，用户也没有地方去设。所以照 winfsp 官方 crate 的顺序自己加载：
    /// 先按名字让 Windows 找（exe 同目录 / PATH），再查安装时写进注册表的
    /// `InstallDir`。后者比猜 `Program Files` 准。
    fn ensure_winfsp_loaded() -> Result<(), String> {
        if try_load(DLL_NAME) {
            return Ok(());
        }
        if let Some(dir) = winfsp_install_dir() {
            let dll = Path::new(&dir).join("bin").join(DLL_NAME);
            if dll.is_file() && try_load(&dll.to_string_lossy()) {
                return Ok(());
            }
        }
        Err(format!(
            "cannot find {DLL_NAME} (WinFsp). It is delay-loaded, so without it the first call exits\n\
             with 0xC06D007E and no other message. Install WinFsp 2.x, or add its\n\
             bin directory to PATH:\n\
             \x20 $env:PATH += ';C:\\Program Files (x86)\\WinFsp\\bin'"
        ))
    }

    /// `LoadLibraryW` 一次。成功**不释放**：delay-load 之后再按名字找的就是这一个
    /// 模块，句柄得活到进程结束。
    #[allow(unsafe_code)]
    fn try_load(path: &str) -> bool {
        use windows::Win32::System::LibraryLoader::LoadLibraryW;
        use windows::core::PCWSTR;

        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: 只把一根以 NUL 结尾的 UTF-16 交给 LoadLibraryW；wide 活到调用
        // 返回，句柄刻意不 FreeLibrary，不留悬垂。
        unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())).is_ok() }
    }

    /// 读注册表里的 WinFsp 安装目录（`InstallDir`）。
    ///
    /// 2.x 的安装包是 32 位的，写的是 `WOW6432Node` 那份，所以先看它；原生 64 位
    /// 装法写另一份。读不到就返 None，交给调用方报错。
    #[allow(unsafe_code)]
    fn winfsp_install_dir() -> Option<String> {
        use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
        use windows::core::w;

        for subkey in [w!(r"SOFTWARE\WOW6432Node\WinFsp"), w!(r"SOFTWARE\WinFsp")] {
            let mut buf = [0u16; 260];
            let mut bytes = std::mem::size_of_val(&buf) as u32;
            // SAFETY: 容量按字节报给系统，系统不会写过界；失败时 buf 不读。
            let ok = unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    subkey,
                    w!("InstallDir"),
                    RRF_RT_REG_SZ,
                    None,
                    Some(buf.as_mut_ptr().cast()),
                    Some(&mut bytes),
                )
                .is_ok()
            };
            if ok && bytes >= 2 {
                let len = (bytes as usize / 2).saturating_sub(1);
                return Some(String::from_utf16_lossy(&buf[..len]));
            }
        }
        None
    }

    #[allow(unreachable_code)]
    pub(crate) fn main() -> ExitCode {
        let argv: Vec<OsString> = qz_cli_support::args_os();
        if argv
            .iter()
            .any(|a| matches!(a.to_string_lossy().as_ref(), "-h" | "--help"))
        {
            return usage();
        }
        match parse_args(argv) {
            Ok(parsed) => run(parsed),
            Err(e) => {
                eprintln!("{e}");
                usage()
            }
        }
    }

    /// 参数就绪之后的两条路：只起控制通道，或者真挂载。
    fn run(parsed: Args) -> ExitCode {
        let Args {
            read_only,
            pass_fd,
            pass_file,
            control,
            session_id,
            events_stdout,
            control_only,
            positional,
        } = parsed;

        let (Some(image), Some(mount_point)) = (positional.first(), positional.get(1)) else {
            return usage();
        };
        if positional.len() > 3 {
            eprintln!(
                "extra positional arguments: {:?} (at most three: image, mount point, temporary passphrase)",
                &positional[3..]
            );
            return ExitCode::from(2);
        }
        let image = PathBuf::from(image);

        let mut opts = StartOptions::new(&image, Path::new(mount_point), !read_only)
            .with_backend("qzsfs-winfsp");
        if let Some(id) = &session_id {
            opts.session = id.clone();
        }
        if let Some(dir) = &control {
            opts.dir = dir.clone();
        }
        opts.events_stdout = events_stdout;

        if control_only {
            return run_control_only(opts);
        }

        let passphrase = match resolve_passphrase(pass_fd, pass_file.as_deref(), positional.get(2))
        {
            Ok(p) => p,
            Err(code) => return code,
        };
        mount_and_wait(
            opts,
            &image,
            mount_point,
            read_only,
            pass_fd.is_some(),
            control.is_some(),
            &passphrase,
        )
    }

    /// 优先级：管道（GUI 递的）> 口令文件 > 位置参数 > 环境变量。管道排第一是因为
    /// 它是唯一"口令不进 argv、也不进环境块"的路。
    fn resolve_passphrase(
        pass_fd: Option<i32>,
        pass_file: Option<&Path>,
        third: Option<&OsString>,
    ) -> Result<Vec<u8>, ExitCode> {
        if let Some(fd) = pass_fd {
            return read_pass_fd(fd).map_err(|e| {
                eprintln!("{e}");
                ExitCode::from(2)
            });
        }
        if let Some(path) = pass_file {
            return read_pass_file(path).map_err(|e| {
                eprintln!("{e}");
                ExitCode::from(2)
            });
        }
        if let Some(p) = third {
            return Ok(p.to_string_lossy().into_owned().into_bytes());
        }
        match std::env::var("QZSFS_PASSPHRASE") {
            Ok(p) => Ok(p.into_bytes()),
            Err(_) => {
                eprintln!(
                    "missing passphrase: give --passphrase-fd=0, --passphrase-file FILE, \
                     a third positional argument, or set QZSFS_PASSPHRASE."
                );
                Err(ExitCode::from(2))
            }
        }
    }

    /// ── 只起控制通道，不挂载（联调协议用） ──
    fn run_control_only(opts: StartOptions) -> ExitCode {
        let session = match Session::start(opts) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("control channel did not start: {e}");
                return ExitCode::from(6);
            }
        };
        println!(
            "control channel ready: {}",
            qzsfs_control::session::describe(&session.shared)
        );
        if session.shared.events_stdout {
            session.emit(&qzsfs_control::Event::Ready {
                protocol: qzsfs_control::PROTOCOL,
                session: session.shared.info.session.clone(),
                image: session.shared.info.image.clone(),
                mountpoint: session.shared.info.mountpoint.clone(),
                rw: session.shared.info.rw,
                pid: session.shared.info.pid,
                backend: session.shared.backend.clone(),
            });
        }
        let code = session.wait_for_exit();
        ExitCode::from(u8::try_from(code).unwrap_or(7))
    }

    /// ── 真挂载 ──
    fn mount_and_wait(
        opts: StartOptions,
        image: &Path,
        mount_point: &OsString,
        read_only: bool,
        pass_from_fd: bool,
        want_control: bool,
        passphrase: &[u8],
    ) -> ExitCode {
        if let Err(e) = ensure_winfsp_loaded() {
            eprintln!("{e}");
            return ExitCode::from(2);
        }

        let h3 = qzsfs_device::harden::deny_dump();
        match h3 {
            qzsfs_device::Harden::Applied | qzsfs_device::Harden::Mitigated => {}
            other => eprintln!("H3：{}（{}）", other.code(), other.describe()),
        }

        println!(
            "mounted {} → {} ({})",
            image.display(),
            mount_point.to_string_lossy(),
            if read_only { "read-only" } else { "read-write" }
        );
        install_shutdown_hook();
        let host = match mount(image, passphrase, mount_point, read_only) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("mount failed: {e} ({e:?})");
                return ExitCode::from(5);
            }
        };

        let session = if want_control {
            match Session::start(opts) {
                Ok(s) => {
                    s.shared.set_mounted(true);
                    println!("control-channel session {}", s.shared.info.session);
                    Some(s)
                }
                Err(e) => {
                    eprintln!("control channel did not start (mount continues): {e}");
                    None
                }
            }
        } else {
            None
        };

        match session {
            Some(session) => wait_with_session(session, host),
            None if pass_from_fd => wait_for_shutdown(host),
            None => wait_for_enter(host),
        }
    }

    /// 主循环：等"有人要求卸载/取消"，或 Ctrl-C。
    fn wait_with_session<H>(session: Session, host: H) -> ExitCode {
        let code = loop {
            if session.shared.unmount_requested() || shutdown_requested() {
                break 0u8;
            }
            if session.shared.cancelled() {
                break 7u8;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        if shutdown_requested() {
            println!("Ctrl-C: removing the drive letter the same way unmount does");
        }
        session.shared.set_mounted(false);
        drop(host);
        session.emit(&Event::Bye {
            code: i32::from(code),
        });
        drop(session);
        ExitCode::from(code)
    }

    /// GUI 场景（无控制通道时）：stdin 就是那根口令管道，读帧之后已经 EOF，
    /// 再 `read_line` 会立刻拿到 EOF，那会让进程当场退出、挂载一闪而过。
    fn wait_for_shutdown<H>(host: H) -> ExitCode {
        println!("mounted (lifecycle managed by the GUI).");
        while !shutdown_requested() {
            std::thread::sleep(Duration::from_millis(200));
        }
        drop(host);
        ExitCode::SUCCESS
    }

    /// 回车退出是给人用的；Ctrl-C 也要能收尾，所以不能阻塞在 `read_line` 上。
    fn wait_for_enter<H>(host: H) -> ExitCode {
        println!("mounted; press Enter to exit (Ctrl-C also cleans up first).");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            let _ = tx.send(());
        });
        loop {
            if shutdown_requested() {
                println!("Ctrl-C: removing the drive letter the same way unmount does");
                break;
            }
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
        drop(host);
        ExitCode::SUCCESS
    }

    #[cfg(test)]
    #[allow(clippy::expect_used)]
    mod tests {
        use super::*;

        fn argv(items: &[&str]) -> Vec<OsString> {
            items.iter().map(OsString::from).collect()
        }

        /// W4 撞出来的那个 bug：`--passphrase-file` 没被识别，路径落进位置参数，
        /// 后端拿它当口令，报 `STATUS_ACCESS_DENIED`。
        #[test]
        fn passphrase_file_is_a_flag_not_the_passphrase() {
            let a = parse_args(argv(&["v.qzs", "Q:", "--rw", "--passphrase-file", "p.txt"]))
                .expect("应当解析成功");
            assert_eq!(a.pass_file.as_deref(), Some(Path::new("p.txt")));
            assert_eq!(a.positional, argv(&["v.qzs", "Q:"]));
            assert!(!a.read_only);
            assert!(a.pass_fd.is_none());
        }

        #[test]
        fn passphrase_file_also_takes_the_equals_form() {
            let a = parse_args(argv(&["--passphrase-file=C:\\t\\p.txt", "v.qzs", "Q:"]))
                .expect("应当解析成功");
            assert_eq!(a.pass_file.as_deref(), Some(Path::new("C:\\t\\p.txt")));
            assert_eq!(a.positional, argv(&["v.qzs", "Q:"]));
        }

        /// 拼错的开关必须报错，不能被当成第三个位置参数。
        #[test]
        fn unknown_flag_is_refused_instead_of_becoming_the_passphrase() {
            let e = parse_args(argv(&["v.qzs", "Q:", "--passwrod-file", "p.txt"]))
                .expect_err("拼错的开关必须拒绝");
            assert!(e.contains("--passwrod-file"), "{e}");
        }

        #[test]
        fn missing_value_after_passphrase_file_is_refused() {
            let e =
                parse_args(argv(&["v.qzs", "Q:", "--passphrase-file"])).expect_err("缺值必须拒绝");
            assert!(e.contains("needs a value"), "{e}");
        }

        /// 控制台临时给口令的旧路子（第三个位置参数）不能被这次改动挤掉。
        #[test]
        fn third_positional_is_still_the_console_passphrase() {
            let a = parse_args(argv(&["v.qzs", "Q:", "临时口令"])).expect("应当解析成功");
            assert_eq!(a.positional.len(), 3);
            assert!(a.pass_file.is_none());
            assert!(a.pass_fd.is_none());
        }
    }
}
