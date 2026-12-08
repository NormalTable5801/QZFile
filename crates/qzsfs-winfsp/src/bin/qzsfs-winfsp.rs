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

#[cfg(not(windows))]
fn main() {
    eprintln!("qzsfs-winfsp 是 Windows 专用后端；Linux 请用 qzsfs-fuse。");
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

    fn usage() -> ExitCode {
        eprintln!(
            "用法: qzsfs-winfsp [--ro|--rw] [--control[=目录]] [--session-id=ID] \
             [--events=jsonl] [--control-only] [--passphrase-file 文件] \
             <卷镜像> <挂载点> [口令]\n\
             口令优先级：--passphrase-fd=0（读一帧）> --passphrase-file > 第三个位置参数 \
             > 环境变量 QZSFS_PASSPHRASE。未知的 -- 参数直接拒绝，不当口令用。"
        );
        ExitCode::from(2)
    }

    /// 从继承来的管道读一帧口令。Windows 上只支持 fd 0（stdin）——
    /// GUI（`qzsfs-gui`）与 `qzsfs mount` 递下来的都是 0。
    fn read_pass_fd(fd: i32) -> Result<Vec<u8>, String> {
        if fd != 0 {
            return Err(format!(
                "--passphrase-fd={fd}：Windows 上只支持 0（stdin），GUI 递过来的通道就是 0"
            ));
        }
        let mut stdin = std::io::stdin();
        qzsfs_format::pass_frame::read_frame(&mut stdin).map_err(|e| format!("读口令帧失败：{e}"))
    }

    /// `--passphrase-file` 读出来的口令，**去掉结尾的 CR/LF**，与 CLI 同一口径。
    fn read_pass_file(path: &Path) -> Result<Vec<u8>, String> {
        let mut raw =
            std::fs::read(path).map_err(|e| format!("读口令文件 {} 失败：{e}", path.display()))?;
        while raw.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            raw.pop();
        }
        if raw.is_empty() {
            return Err(format!("口令文件 {} 是空的", path.display()));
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
    /// 这条不是洁癖：`--passphrase-file` 曾经没被识别，落进位置参数，
    /// 后端拿"文件路径"当口令去开卷，报出来是 `STATUS_ACCESS_DENIED`——
    /// 看着像权限问题，其实是口令错了。宁可在这里报错，
    /// 也不要把命令行拼错翻译成认证失败。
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
                        return Err("--passphrase-file 缺值".to_string());
                    };
                    args.pass_file = Some(PathBuf::from(v));
                }
                _ => {
                    if let Some(rest) = text.strip_prefix("--passphrase-fd=") {
                        match rest.parse::<i32>() {
                            Ok(n) if n >= 0 => args.pass_fd = Some(n),
                            _ => {
                                return Err(format!(
                                    "--passphrase-fd 要一个非负整数，而不是 {rest:?}"
                                ));
                            }
                        }
                    } else if let Some(rest) = text.strip_prefix("--passphrase-file=") {
                        if rest.is_empty() {
                            return Err("--passphrase-file= 后面要跟路径".to_string());
                        }
                        args.pass_file = Some(PathBuf::from(rest));
                    } else if let Some(dir) = text.strip_prefix("--control=") {
                        args.control = Some(PathBuf::from(dir));
                    } else if let Some(id) = text.strip_prefix("--session-id=") {
                        args.session_id = Some(id.to_string());
                    } else if text.starts_with('-') && text != "-" {
                        return Err(format!("未知参数 {text:?}（拼错了？后端不猜）"));
                    } else {
                        args.positional.push(arg);
                    }
                }
            }
        }
        Ok(args)
    }

    /// WinFsp 的 `winfsp-x64.dll` 是 **delay-load**：找不到时进程会在第一次调用
    /// 直接死掉（退出码 `0xC06D007E`），Rust 侧一个字都印不出来——看着像"挂载后
    /// 秘制崩溃"。所以挂载前先自己找一遍，找不到就把话说明白。
    ///
    /// 只警告、不拦：路径解析是 Windows 的事，我们猜漏了不该把一个本来能挂的
    /// 环境判死；但至少日志里得有人告诉他该加哪个目录。
    fn warn_if_winfsp_dll_missing() {
        let dll = "winfsp-x64.dll";
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
            && dir.join(dll).is_file()
        {
            return;
        }
        if let Some(path) = std::env::var_os("PATH")
            && std::env::split_paths(&path).any(|d| d.join(dll).is_file())
        {
            return;
        }
        for guess in [
            r"C:\Program Files (x86)\WinFsp\bin",
            r"C:\Program Files\WinFsp\bin",
        ] {
            if Path::new(guess).join(dll).is_file() {
                return;
            }
        }
        eprintln!(
            "警告：找不到 {dll}（WinFsp）。它是 delay-load 的，缺了会在第一次调用时\n\
             以 0xC06D007E 直接退出，看不到别的提示。把 WinFsp 的 bin 目录加进 PATH：\n\
             \x20 $env:PATH += ';D:\\Program Files (x86)\\WinFsp\\bin'"
        );
    }

    #[allow(unreachable_code)]
    pub(crate) fn main() -> ExitCode {
        let argv: Vec<OsString> = std::env::args_os().skip(1).collect();
        if argv
            .iter()
            .any(|a| matches!(a.to_string_lossy().as_ref(), "-h" | "--help"))
        {
            return usage();
        }
        let parsed = match parse_args(argv) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{e}");
                return usage();
            }
        };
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
                "多余的位置参数：{:?}（最多三个：镜像、挂载点、临时口令）",
                &positional[3..]
            );
            return ExitCode::from(2);
        }
        let image = PathBuf::from(image);
        let mount_path = Path::new(mount_point);

        // 会话参数：两个分支（真挂载 / --control-only）共用。
        let mut opts =
            StartOptions::new(&image, mount_path, !read_only).with_backend("qzsfs-winfsp");
        if let Some(id) = &session_id {
            opts.session = id.clone();
        }
        if let Some(dir) = &control {
            opts.dir = dir.clone();
        }
        opts.events_stdout = events_stdout;

        // ── 只起控制通道，不挂载（联调协议用） ──
        if control_only {
            let session = match Session::start(opts) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("控制通道起不来：{e}");
                    return ExitCode::from(6);
                }
            };
            println!(
                "控制通道就绪：{}",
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
            return ExitCode::from(u8::try_from(code).unwrap_or(7));
        }

        // ── 真挂载 ──
        // 优先级：管道（GUI 递的）> 口令文件 > 位置参数 > 环境变量。管道排第一是因为
        // 它是唯一"口令不进 argv、也不进环境块"的路。
        let passphrase = if let Some(fd) = pass_fd {
            match read_pass_fd(fd) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            }
        } else if let Some(path) = &pass_file {
            match read_pass_file(path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            }
        } else if let Some(p) = positional.get(2) {
            p.to_string_lossy().into_owned().into_bytes()
        } else {
            match std::env::var("QZSFS_PASSPHRASE") {
                Ok(p) => p.into_bytes(),
                Err(_) => {
                    eprintln!(
                        "缺口令：给 --passphrase-fd=0、--passphrase-file 文件、\
                         第三个参数，或设 QZSFS_PASSPHRASE。"
                    );
                    return ExitCode::from(2);
                }
            }
        };

        warn_if_winfsp_dll_missing();

        println!(
            "挂载 {} → {}（{}）",
            image.display(),
            mount_point.to_string_lossy(),
            if read_only { "只读" } else { "读写" }
        );
        let host = match mount(&image, &passphrase, mount_point, read_only) {
            Ok(h) => h,
            Err(e) => {
                // 光印 Display 只有"挂载失败: NTRESULT"这种没信息量的话，Debug 才带 NTSTATUS。
                eprintln!("挂载失败: {e}（{e:?}）");
                return ExitCode::from(5);
            }
        };

        // 会话要在挂载成功之后才建：挂不上就不该留下"看起来活着"的会话。
        let session = if control.is_some() {
            match Session::start(opts) {
                Ok(s) => {
                    s.shared.set_mounted(true);
                    println!("控制通道会话 {}", s.shared.info.session);
                    Some(s)
                }
                Err(e) => {
                    // 控制通道起不来不降级成"假装有"：说清楚，然后继续挂载。
                    eprintln!("控制通道起不来（挂载继续）：{e}");
                    None
                }
            }
        } else {
            None
        };

        // 主循环：等"有人要求卸载/取消"。没有控制通道时退回原来的两种收尾。
        if let Some(session) = session {
            let code = loop {
                if session.shared.unmount_requested() {
                    break 0u8;
                }
                if session.shared.cancelled() {
                    break 7u8;
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            // 摘盘符：host 一 drop，WinFsp 就把挂载点放掉。
            session.shared.set_mounted(false);
            drop(host);
            session.emit(&Event::Bye {
                code: i32::from(code),
            });
            drop(session);
            return ExitCode::from(code);
        }

        if pass_fd.is_some() {
            // GUI 场景（无控制通道时）：stdin 就是那根口令管道，读帧之后已经 EOF，
            // 再 `read_line` 会立刻拿到 EOF —— 那会让进程当场退出、挂载一闪而过。
            println!("已挂载（由 GUI 管理生命周期）。");
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        println!("已挂载，回车退出（或在资源管理器里断开）。");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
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

        /// 拼错的开关必须报错，不能被当成第三个位置参数（否则又是"口令错"冒充"权限错"）。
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
            assert!(e.contains("缺值"), "{e}");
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
