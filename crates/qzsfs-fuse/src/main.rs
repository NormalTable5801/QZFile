//! `qzsfs-fuse`：把镜像挂到一个目录上。默认只读；加 `--rw` 走 M3 写路径
//! （`create/mkdir/unlink/rmdir/rename/write/setattr(size)`）。
//!
//! 需要 `/dev/fuse` 与 `fusermount3`（Ubuntu: `apt install fuse3`）。没有这两样时，
//! 命令会在挂载这一步报错，而 `qzsfs info/ls/cat` 仍然可用。
//!
//! 口令只从 `QZSFS_PASSPHRASE` 或 `--passphrase-file` 来，不进 argv。

#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::ExitCode;

#[cfg(unix)]
use fuser::MountOption;
#[cfg(unix)]
use qzsfs_fuse::Tree;

#[cfg(not(unix))]
fn main() {
    eprintln!("qzsfs-fuse 需要 FUSE（Linux/macOS）；Windows 侧要接 WinFsp，尚未实现");
    std::process::exit(2);
}

#[cfg(unix)]
fn main() -> ExitCode {
    run()
}

#[cfg(unix)]
fn run() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut image: Option<PathBuf> = None;
    let mut mountpoint: Option<PathBuf> = None;
    let mut rw = false;
    let mut pass: Option<Vec<u8>> =
        std::env::var_os("QZSFS_PASSPHRASE").map(|v| v.to_string_lossy().into_owned().into_bytes());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rw" | "--read-write" => {
                rw = true;
                i += 1;
            }
            "--passphrase-file" => {
                let Some(f) = args.get(i + 1) else {
                    eprintln!("--passphrase-file 缺值");
                    return ExitCode::from(1);
                };
                match std::fs::read(f) {
                    Ok(mut raw) => {
                        while raw.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
                            raw.pop();
                        }
                        pass = Some(raw);
                    }
                    Err(e) => {
                        eprintln!("读口令文件失败：{e}");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            other if other.starts_with("--") => {
                eprintln!("未知参数 {other}");
                return ExitCode::from(1);
            }
            other => {
                if image.is_none() {
                    image = Some(PathBuf::from(other));
                } else if mountpoint.is_none() {
                    mountpoint = Some(PathBuf::from(other));
                }
                i += 1;
            }
        }
    }
    let (Some(image), Some(mountpoint)) = (image, mountpoint) else {
        eprintln!("用法：qzsfs-fuse <镜像> <挂载点> [--rw] [--passphrase-file 文件]");
        return ExitCode::from(1);
    };
    let Some(pass) = pass else {
        eprintln!("要解锁：给 --passphrase-file 或设 QZSFS_PASSPHRASE");
        return ExitCode::from(1);
    };

    let tree = match if rw {
        Tree::open_rw(&image, &pass)
    } else {
        Tree::open(&image, &pass)
    } {
        Ok(t) => t,
        Err(e) => {
            eprintln!("开卷失败：{e}");
            return ExitCode::from(e.exit_code());
        }
    };
    let mut options = vec![
        MountOption::FSName("qzsfs".to_string()),
        MountOption::Subtype("qzsfs".to_string()),
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::NoExec,
    ];
    if rw {
        options.push(MountOption::RW);
    } else {
        options.push(MountOption::RO);
    }
    match fuser::mount2(tree, &mountpoint, &options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("挂载失败：{e}（需要 /dev/fuse 与 fusermount3）");
            ExitCode::from(2)
        }
    }
}
