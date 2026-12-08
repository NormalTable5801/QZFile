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

// 平台范围：Windows / Linux。第三种目标在这里红。
#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile 只支持 Windows 与 Linux（docs/双系统开发.md §1）");

#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::ExitCode;

#[cfg(unix)]
use fuser::MountOption;
#[cfg(unix)]
use qzsfs_fuse::Tree;
#[cfg(unix)]
use qzsfs_fuse::control::{Session, StartOptions};

#[cfg(windows)]
fn main() {
    eprintln!("qzsfs-fuse 需要 FUSE（Linux）；Windows 侧用 qzsfs-winfsp。");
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
    let mut control = false;
    let mut control_dir: Option<PathBuf> = None;
    let mut session_id: Option<String> = None;
    let mut control_only = false;
    let mut events_stdout = false;
    // 三种来源（环境变量 / 文件 / H4 的 fd 帧）都收进 Zeroizing：
    // 用完即擦，不依赖"编译器应该会覆盖"。
    let mut pass: Option<zeroize::Zeroizing<Vec<u8>>> = std::env::var_os("QZSFS_PASSPHRASE")
        .map(|v| zeroize::Zeroizing::new(v.to_string_lossy().into_owned().into_bytes()));
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rw" | "--read-write" => {
                rw = true;
                i += 1;
            }
            "--control" => {
                control = true;
                i += 1;
            }
            "--control-only" => {
                control = true;
                control_only = true;
                i += 1;
            }
            "--events=jsonl" => {
                events_stdout = true;
                i += 1;
            }
            other if other.starts_with("--control=") => {
                control = true;
                control_dir = Some(PathBuf::from(&other["--control=".len()..]));
                i += 1;
            }
            other if other.starts_with("--session-id=") => {
                session_id = Some(other["--session-id=".len()..].to_string());
                i += 1;
            }
            other if other.starts_with("--passphrase-fd=") => {
                // H4：GUI 只传句柄编号，字节从继承来的管道读一帧。
                let raw = &other["--passphrase-fd=".len()..];
                let Ok(n) = raw.parse::<i32>() else {
                    eprintln!("--passphrase-fd 要一个整数，而不是 {raw:?}");
                    return ExitCode::from(1);
                };
                // fd 0/1/2 直接走标准流：调用方塞的可能是 socketpair，
                // `/proc/self/fd` 对 socket 打不开。
                let frame = if n == 0 {
                    qzsfs_format::pass_frame::read_frame(&mut std::io::stdin().lock())
                } else {
                    let path = format!("/proc/self/fd/{n}");
                    match std::fs::File::open(&path) {
                        Ok(mut f) => qzsfs_format::pass_frame::read_frame(&mut f),
                        Err(e) => {
                            eprintln!("--passphrase-fd={n} 打不开（{path}）：{e}");
                            return ExitCode::from(1);
                        }
                    }
                };
                match frame {
                    Ok(buf) => pass = Some(zeroize::Zeroizing::new(buf)),
                    Err(e) => {
                        eprintln!("读口令失败：{e}");
                        return ExitCode::from(5);
                    }
                }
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
                        pass = Some(zeroize::Zeroizing::new(raw));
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
        eprintln!(
            "用法：qzsfs-fuse <镜像> <挂载点> [--rw] [--passphrase-file 文件 | --passphrase-fd N]\n\
             \x20     [--control[=目录]] [--session-id=ID] [--events=jsonl] [--control-only]"
        );
        return ExitCode::from(1);
    };
    let Some(pass) = pass else {
        eprintln!("要解锁：给 --passphrase-file / --passphrase-fd=N，或设 QZSFS_PASSPHRASE");
        return ExitCode::from(1);
    };

    // H3（Linux 这一半）：关掉 dumpable。先于开卷——口令还在手里的时候就该关。
    // 结果照实回报：`Applied` 之外的任何状态都不许静默吞掉（F2）。
    let h3 = qzsfs_device::harden::deny_dump();
    match h3 {
        qzsfs_device::Harden::Applied | qzsfs_device::Harden::Mitigated => {}
        other => eprintln!("H3：{}（{}）", other.code(), other.describe()),
    }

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

    // 控制通道在"内核挂上"之前就位：GUI 先看清会话，再等 mounted 翻转。
    let session = if control {
        let mut opts = StartOptions::new(&image, &mountpoint, rw);
        if let Some(dir) = control_dir {
            opts.dir = dir;
        }
        if let Some(id) = session_id {
            opts.session = id;
        }
        opts.events_stdout = events_stdout;
        match Session::start(opts) {
            Ok(s) => {
                if events_stdout {
                    println!(
                        "{}",
                        serde_json::json!({"ev":"session","session":s.shared.info.session,
                            "socket":s.shared.info.socket,"pid":s.shared.info.pid})
                    );
                } else {
                    eprintln!(
                        "控制通道：{}（会话 {}）",
                        s.shared.info.socket, s.shared.info.session
                    );
                }
                Some(s)
            }
            Err(e) => {
                eprintln!("控制通道起不来：{e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    if control_only {
        // 不挂内核：只把会话挂在那儿等人问话，适合沙箱 / CI 联调。
        println!(
            "control-only：{} 未挂载，会话 {}",
            mountpoint.display(),
            session
                .as_ref()
                .map_or_else(|| "-".to_string(), |s| s.shared.info.session.clone())
        );
        let code = session.as_ref().map_or(0, |s| s.wait_for_exit());
        return ExitCode::from(u8::try_from(code).unwrap_or(2));
    }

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

    // 卸载/取消请求 → 让内核先断，mount2 自然返回。
    //
    // 三条路，从"最不打扰"到"最兜底"：
    // 1. `fusermount3 -u`（桌面机的常规路径，非 root 也能工作）；
    // 2. `fusermount -u`（老发行版）；
    // 3. `umount2(MNT_DETACH)` 直接系统调用——initramfs / 容器 / CI 里往往**一个
    //    fusermount 都没有**，QEMU 客户机实测就是这种情况，前两条都不可用。
    //    这一步要 root，所以只在前两条失败后才走。
    if let Some(s) = session.as_ref() {
        let mnt = mountpoint.to_string_lossy().into_owned();
        let shared = std::sync::Arc::clone(&s.shared);
        std::thread::spawn(move || {
            loop {
                if shared.unmount_requested() || shared.cancelled() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            for prog in ["fusermount3", "fusermount"] {
                if std::process::Command::new(prog)
                    .args(["-u", &mnt])
                    .status()
                    .is_ok_and(|s| s.success())
                {
                    return;
                }
            }
            detach(&mnt);
        });
    }

    // `mounted` 由内核的 mountinfo 说了算：mount2 要等到卸载才返回，不能拿它当"挂上了"。
    if let Some(s) = session.as_ref() {
        let shared = std::sync::Arc::clone(&s.shared);
        let mnt = mountpoint.to_string_lossy().into_owned();
        std::thread::spawn(move || {
            loop {
                shared.set_mounted(qzsfs_control::is_mounted(&mnt));
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
    }

    match fuser::mount2(tree, &mountpoint, &options) {
        Ok(()) => {
            if let Some(s) = session.as_ref() {
                s.shared.set_mounted(false);
                s.emit(&qzsfs_control::Event::Bye { code: 0 });
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("挂载失败：{e}（需要 /dev/fuse 与 fusermount3）");
            ExitCode::from(2)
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
    // `umount2` 只读它，不保留指针。失败返回 -1，我们不看 errno（失败了也无事可做）。
    unsafe {
        libc::umount2(path.as_ptr(), MNT_DETACH);
    }
}
