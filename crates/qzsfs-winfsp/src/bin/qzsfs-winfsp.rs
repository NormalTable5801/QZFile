//! `qzsfs-winfsp`：把 QZSFS 卷挂到 Windows 上。
//!
//! ```text
//! set QZSFS_PASSPHRASE=...
//! qzsfs-winfsp --rw D:\vault.qzs Q:
//! ```
//!
//! 口令三条来源，**都不走 argv**：`--passphrase-fd=0`（H4：GUI 递过来的管道，
//! 读一帧）、环境变量 `QZSFS_PASSPHRASE`、或第三个位置参数（只给控制台临时用）。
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
             [--events=jsonl] [--control-only] <卷镜像> <挂载点> [口令]\n\
             口令优先从 --passphrase-fd=0 读一帧，其次取环境变量 QZSFS_PASSPHRASE。"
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

    #[allow(unreachable_code)]
    pub(crate) fn main() -> ExitCode {
        let mut read_only = false;
        let mut pass_fd: Option<i32> = None;
        let mut control: Option<PathBuf> = None;
        let mut session_id: Option<String> = None;
        let mut events_stdout = false;
        let mut control_only = false;
        let mut args: Vec<OsString> = Vec::new();

        for arg in std::env::args_os().skip(1) {
            let text = arg.to_string_lossy().into_owned();
            match text.as_str() {
                "--ro" | "-r" => read_only = true,
                "--rw" | "-w" => read_only = false,
                "-h" | "--help" => return usage(),
                "--control" => control = Some(qzsfs_control::session_dir()),
                "--events=jsonl" => events_stdout = true,
                "--control-only" => control_only = true,
                _ => {
                    if let Some(rest) = text.strip_prefix("--passphrase-fd=") {
                        match rest.parse::<i32>() {
                            Ok(n) if n >= 0 => pass_fd = Some(n),
                            _ => {
                                eprintln!("--passphrase-fd 要一个非负整数，而不是 {rest:?}");
                                return ExitCode::from(2);
                            }
                        }
                    } else if let Some(dir) = text.strip_prefix("--control=") {
                        control = Some(PathBuf::from(dir));
                    } else if let Some(id) = text.strip_prefix("--session-id=") {
                        session_id = Some(id.to_string());
                    } else {
                        args.push(arg);
                    }
                }
            }
        }

        let (Some(image), Some(mount_point)) = (args.first(), args.get(1)) else {
            return usage();
        };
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
        // 优先级：管道（GUI 递的）> 位置参数 > 环境变量。管道排第一是因为
        // 它是唯一"口令不进 argv、也不进环境块"的路。
        let passphrase = if let Some(fd) = pass_fd {
            match read_pass_fd(fd) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            }
        } else if let Some(p) = args.get(2) {
            p.to_string_lossy().into_owned().into_bytes()
        } else {
            match std::env::var("QZSFS_PASSPHRASE") {
                Ok(p) => p.into_bytes(),
                Err(_) => {
                    eprintln!("缺口令：给 --passphrase-fd=0、第三个参数，或设 QZSFS_PASSPHRASE。");
                    return ExitCode::from(2);
                }
            }
        };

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
}
