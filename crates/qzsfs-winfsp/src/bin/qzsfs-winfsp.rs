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
//! 卸载：`net use Q: /delete`，或直接按 Ctrl-C 结束进程。
//! 只读挂载用 `--ro`（卷脏了也能开，但不会重放）。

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
    use std::process::ExitCode;

    use qzsfs_winfsp::mount;

    fn usage() -> ExitCode {
        eprintln!(
            "用法: qzsfs-winfsp [--ro|--rw] <卷镜像> <挂载点> [口令]\n\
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
        let mut args: Vec<OsString> = Vec::new();
        for arg in std::env::args_os().skip(1) {
            let text = arg.to_string_lossy().into_owned();
            match text.as_str() {
                "--ro" | "-r" => read_only = true,
                "--rw" | "-w" => read_only = false,
                "-h" | "--help" => return usage(),
                _ => {
                    if let Some(rest) = text.strip_prefix("--passphrase-fd=") {
                        match rest.parse::<i32>() {
                            Ok(n) if n >= 0 => pass_fd = Some(n),
                            _ => {
                                eprintln!("--passphrase-fd 要一个非负整数，而不是 {rest:?}");
                                return ExitCode::from(2);
                            }
                        }
                    } else {
                        args.push(arg);
                    }
                }
            }
        }
        let (Some(image), Some(mount_point)) = (args.first(), args.get(1)) else {
            return usage();
        };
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

        let image = std::path::PathBuf::from(image);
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
        if pass_fd.is_some() {
            // GUI 场景：stdin 就是那根口令管道，读帧之后已经被消耗掉，
            // 再 `read_line` 会立刻拿到 EOF —— 那会让进程当场退出、挂载一闪而过。
            // 这里改成不碰 stdin，靠 GUI 结束进程（或 `net use Q: /delete`）卸载。
            println!("已挂载（由 GUI 管理生命周期）。");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        println!("已挂载，回车退出（或在资源管理器里断开）。");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        drop(host);
        ExitCode::SUCCESS
    }
}
