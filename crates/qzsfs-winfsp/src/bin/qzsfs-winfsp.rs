//! `qzsfs-winfsp`：把 QZSFS 卷挂到 Windows 上。
//!
//! ```text
//! set QZSFS_PASSPHRASE=...
//! qzsfs-winfsp --rw D:\vault.qzs Q:
//! ```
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
             口令不给就从环境变量 QZSFS_PASSPHRASE 读。"
        );
        ExitCode::from(2)
    }

    pub(crate) fn main() -> ExitCode {
        let mut read_only = false;
        let mut args: Vec<OsString> = Vec::new();
        for arg in std::env::args_os().skip(1) {
            match arg.to_string_lossy().as_ref() {
                "--ro" | "-r" => read_only = true,
                "--rw" | "-w" => read_only = false,
                "-h" | "--help" => return usage(),
                _ => args.push(arg),
            }
        }
        let (Some(image), Some(mount_point)) = (args.first(), args.get(1)) else {
            return usage();
        };
        let passphrase = match args.get(2) {
            Some(p) => p.to_string_lossy().into_owned().into_bytes(),
            None => match std::env::var("QZSFS_PASSPHRASE") {
                Ok(p) => p.into_bytes(),
                Err(_) => {
                    eprintln!("缺口令：给第三个参数，或设 QZSFS_PASSPHRASE。");
                    return ExitCode::from(2);
                }
            },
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
                eprintln!("挂载失败: {e}");
                return ExitCode::from(5);
            }
        };
        println!("已挂载，回车退出（或在资源管理器里断开）。");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        drop(host);
        ExitCode::SUCCESS
    }
}
