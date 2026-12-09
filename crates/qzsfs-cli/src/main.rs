// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs`：`create` 只写空卷；`info` 不带口令也能跑；`ls` / `cat` / `stat` /
//! `fsck` / `put` 要解锁。
//!
//! 口令从 `--passphrase-file`、`QZSFS_PASSPHRASE`，或 H4 的 `--passphrase-fd=<n>`
//! （读一帧 `[u32 LE][bytes]`，见 `qzsfs_format::pass_frame`）来，**不走 argv**：
//! argv 会进 `ps` 与 shell 历史（与 `qzsbox` 同一条纪律）。
//!
//! 退出码：0 成功、1 用法或路径不存在、2 I/O、3 认证失败、5 解锁失败、6 结构不合法、
//! 7 状态冲突（目标已存在、卷不干净）。

// 平台范围：Windows / Linux。第三种目标在这里红。
#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile 只支持 Windows 与 Linux（docs/DUAL-PLATFORM.md §1）");

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use qzsfs_core::{MountError, Volume};
use qzsfs_format::{Layout, PlainHeader};

mod bench;
mod doctor;
mod mount;

fn main() -> ExitCode {
    ignore_sigpipe();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

/// 把 `SIGPIPE` 交还给内核。
///
/// Rust 启动时把它设成 `SIG_IGN`，于是 `println!` 遇到 EPIPE 会 **panic**：
/// `qzsfs status | head -3` 在 QEMU 客户机里就这么炸过一次（`head` 读完就关管道）。
/// 一个命令行工具被管道关掉是常态，正确反应是安静退出，不是恐慌。
fn ignore_sigpipe() {
    #[cfg(unix)]
    {
        // SAFETY: `signal` 只改本进程的信号处理函数，参数是常量 `SIG_DFL`；
        // 调用发生在单线程启动阶段，没有并发问题。
        #[allow(unsafe_code)]
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
}

fn run(args: &[String]) -> Result<(), u8> {
    let Some(cmd) = args.first() else {
        usage();
        return Err(1);
    };
    match cmd.as_str() {
        "create" => create(&args[1..]),
        "passwd" => {
            let a = parse_common(&args[1..])?;
            let old = require_pass(a.pass)?;
            let Some(new) = a.new_pass else {
                eprintln!("改密要新口令：--new-passphrase-file 或 QZSFS_NEW_PASSPHRASE");
                return Err(1);
            };
            passwd(&a.image, old, new)
        }
        "destroy" => {
            if !args.iter().any(|x| x == "--yes") {
                eprintln!("destroy 会清空全部密钥槽，数据不可恢复；确认后加 --yes 重跑");
                return Err(1);
            }
            let rest: Vec<String> = args[1..]
                .iter()
                .filter(|x| *x != "--yes")
                .cloned()
                .collect();
            let a = parse_common(&rest)?;
            destroy(&a.image, require_pass(a.pass)?)
        }
        "doctor" => {
            let a = parse_common(&args[1..])?;
            doctor::run(&a.image, a.pass)
        }
        "bench" => bench_cmd(&args[1..]),
        "mount" => {
            let m = parse_mount(&args[1..])?;
            mount::mount(
                &m.image,
                m.mountpoint.as_deref(),
                m.rw,
                m.pass_file.as_deref(),
                m.pass_fd,
                m.control.as_deref(),
                m.session_id.as_deref(),
            )
        }
        "unmount" => {
            let pos: Vec<&String> = args[1..].iter().filter(|x| !x.starts_with("--")).collect();
            match pos.as_slice() {
                [mnt] => mount::unmount(Path::new(mnt.as_str())),
                _ => {
                    eprintln!("用法：qzsfs unmount <挂载点>");
                    Err(1)
                }
            }
        }
        "status" => mount::status(args.iter().any(|x| x == "--json")),
        "cancel" => {
            let target = args[1..].iter().find(|x| !x.starts_with("--json")).cloned();
            mount::cancel(target.as_deref())
        }
        "info" => {
            let porcelain = args.iter().any(|x| x == "--porcelain");
            let a = parse_common(
                &args[1..]
                    .iter()
                    .filter(|x| *x != "--porcelain")
                    .cloned()
                    .collect::<Vec<_>>(),
            )?;
            info(&a.image, a.pass.as_deref(), porcelain)
        }
        "ls" => {
            let long = args.iter().any(|x| x == "-l");
            let a = parse_common(
                &args[1..]
                    .iter()
                    .filter(|x| *x != "-l")
                    .cloned()
                    .collect::<Vec<_>>(),
            )?;
            let path = a.positional.first().map_or("/", String::as_str);
            ls(&a.image, require_pass(a.pass)?, path, long)
        }
        "cat" => {
            let a = parse_common(&args[1..])?;
            let Some(path) = a.positional.first() else {
                eprintln!("qzsfs cat 需要路径");
                return Err(1);
            };
            cat(&a.image, require_pass(a.pass)?, path)
        }
        "recover" => {
            let a = parse_common(&args[1..])?;
            recover(&a.image, require_pass(a.pass)?)
        }
        "fsck" => {
            // `-y` 是 SPEC 里的修复档；修复引擎没有实现，就必须当场拒绝——
            // 静默按只读跑一遍、然后回一个 0，是最坏的一种"假装"。
            if args.iter().any(|x| x == "-y") {
                eprintln!("本版本没有 fsck -y：修复引擎未实现，只有只读扫描");
                eprintln!("  能做的：`qzsfs fsck <镜像>` 看明细，再按 docs/ERRORS.md §4 处置");
                return Err(1);
            }
            let porcelain = args.iter().any(|x| x == "--porcelain");
            let a = parse_common(
                &args[1..]
                    .iter()
                    .filter(|x| *x != "--porcelain")
                    .cloned()
                    .collect::<Vec<_>>(),
            )?;
            fsck(&a.image, require_pass(a.pass)?, porcelain)
        }
        "rekey" => {
            eprintln!("rekey 要重写全部数据块（只在 write_ops 逼近 2^32 时才需要），本版本未实现");
            eprintln!("  能做的：doctor 看 write_ops；接近上限时另建新卷再拷数据");
            Err(9)
        }
        "lease" => {
            eprintln!("lease 子系统未实现：布局里预留了租约块，但没有 holder / 心跳 / 接管");
            eprintln!("  能做的：不要在两台机器上同时写同一个卷");
            Err(9)
        }
        "stat" => {
            let a = parse_common(&args[1..])?;
            let Some(path) = a.positional.first() else {
                eprintln!("qzsfs stat 需要路径");
                return Err(1);
            };
            stat(&a.image, require_pass(a.pass)?, path)
        }
        "mkdir" => {
            let a = parse_common(&args[1..])?;
            let Some(path) = a.positional.first() else {
                eprintln!("qzsfs mkdir 需要路径");
                return Err(1);
            };
            mkdir(&a.image, require_pass(a.pass)?, path)
        }
        "rm" | "unlink" => {
            let a = parse_common(&args[1..])?;
            let Some(path) = a.positional.first() else {
                eprintln!("qzsfs rm 需要路径");
                return Err(1);
            };
            remove(&a.image, require_pass(a.pass)?, path, false)
        }
        "rmdir" => {
            let a = parse_common(&args[1..])?;
            let Some(path) = a.positional.first() else {
                eprintln!("qzsfs rmdir 需要路径");
                return Err(1);
            };
            remove(&a.image, require_pass(a.pass)?, path, true)
        }
        "mv" => {
            let a = parse_common(&args[1..])?;
            let (Some(from), Some(to)) = (a.positional.first(), a.positional.get(1)) else {
                eprintln!("qzsfs mv 需要 <源> <目标>");
                return Err(1);
            };
            rename(&a.image, require_pass(a.pass)?, from, to)
        }
        "truncate" => {
            let a = parse_common(&args[1..])?;
            let (Some(path), Some(size)) = (a.positional.first(), a.positional.get(1)) else {
                eprintln!("qzsfs truncate 需要 <路径> <字节数>");
                return Err(1);
            };
            let Ok(size) = size.parse::<u64>() else {
                eprintln!("字节数不合法：{size}");
                return Err(1);
            };
            truncate(&a.image, require_pass(a.pass)?, path, size)
        }
        "put" => {
            let a = parse_common(&args[1..])?;
            let (Some(path), Some(local)) = (a.positional.first(), a.positional.get(1)) else {
                eprintln!("qzsfs put 需要 <卷内路径> <本地文件>");
                return Err(1);
            };
            put(&a.image, require_pass(a.pass)?, path, Path::new(local))
        }
        "version" | "--version" => {
            println!("qzsfs {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" | "--help" | "-h" => {
            usage();
            Ok(())
        }
        other => {
            eprintln!("未知命令 {other}");
            usage();
            Err(1)
        }
    }
}

fn usage() {
    println!(
        "用法：
  qzsfs create <镜像> [--size 8G] [--label 名字] [--force] [--passphrase-file 文件 | --passphrase-fd N]
      建空卷；--size 64M–16T（1024 进制、4 KiB 对齐），已存在要 --force
  qzsfs passwd <镜像> [--passphrase-file 旧] [--new-passphrase-file 新]
      改密：只换命中的那个槽，卷内数据不重新加密（同一把 DEK）
      也可两段都走一个 fd：--passphrase-fd 3 --new-passphrase-fd 3
      （同一 fd 上按先旧帧、后新帧的顺序读，GUI 的 helper 就是这么写的）
  qzsfs destroy <镜像> --yes [--passphrase-file 文件]
      清空全部密钥槽，数据不可恢复
  qzsfs mount <镜像> [挂载点] [--rw] [--passphrase-file 文件]
      前台挂载（转交 qzsfs-fuse / qzsfs-winfsp）；不写挂载点就挂到临时目录
      Ctrl-C 由后端收尾（等同 unmount），父进程只等它退出
  qzsfs unmount <挂载点>
  qzsfs status
      报内核里挂着的 QZSFS 卷（无控制通道，只报挂载点/源/读写）
  qzsfs doctor <镜像> [--passphrase-file 文件]
      只读体检：明文头 / 布局 / 槽 / journal / fsck，有阻断项退出码 6
  qzsfs bench [--size 256M] [--file 32M] [--ops 200] [--dir 目录]
      在自己的临时卷上跑三组基准（跑完删卷，不碰你的数据）
  qzsfs info <镜像> [--passphrase-file 文件]
  qzsfs ls   <镜像> [路径] [-l] [--passphrase-file 文件]
  qzsfs cat  <镜像> <路径> [--passphrase-file 文件]
  qzsfs stat <镜像> <路径> [--passphrase-file 文件]
  qzsfs recover <镜像> [--passphrase-file 文件]  重放 journal（脏卷先跑这个）
  qzsfs fsck <镜像> [--passphrase-file 文件]     只读扫描，有问题退出码 6
  qzsfs put  <镜像> <卷内路径> <本地文件> [--passphrase-file 文件]   建新文件（不覆盖）
  qzsfs mkdir    <镜像> <路径> [--passphrase-file 文件]
  qzsfs rm       <镜像> <路径> [--passphrase-file 文件]             删文件
  qzsfs rmdir    <镜像> <路径> [--passphrase-file 文件]             删空目录
  qzsfs mv       <镜像> <源> <目标> [--passphrase-file 文件]         改名/移动文件
  qzsfs truncate <镜像> <路径> <字节数> [--passphrase-file 文件]
  qzsfs version | help

口令也可以放环境变量 QZSFS_PASSPHRASE（不设口令参数，免得进 ps 与历史）。

未实现、会明确拒绝（不假装）：rekey / lease break / fsck -y / cancel"
    );
}

/// 一次解析的产物：镜像、口令、剩余位置参数。
struct Args {
    image: PathBuf,
    pass: Option<Vec<u8>>,
    /// 只有 `passwd` 用：新口令（`--new-passphrase-file` 或 `QZSFS_NEW_PASSPHRASE`）。
    new_pass: Option<Vec<u8>>,
    positional: Vec<String>,
}

/// 抽出 `--passphrase-file` 与非选项参数。第一个非选项是镜像，其余按顺序给命令用。
/// 读一个口令文件：去掉行尾的 CR/LF。`passwd` 的旧、新口令都走这里。
fn read_pass_file(f: &str) -> Result<Vec<u8>, u8> {
    match std::fs::read(f) {
        Ok(mut raw) => {
            while raw.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
                raw.pop();
            }
            Ok(raw)
        }
        Err(e) => {
            eprintln!("读口令文件失败：{e}");
            Err(2)
        }
    }
}

/// 从继承来的 fd 读一帧口令。读完立刻把缓冲区裹进 `Zeroizing`。
///
/// 这个 fd 是 `qzsfs-unlock` 的写端：GUI 只传编号，字节不经过 GUI。
/// 不用 `from_raw_fd`（要 unsafe，本仓禁用）：`/proc/self/fd/<n>` 重新打开同一个
/// 管道对象，语义相同、所有权清楚——关掉返回的 `File` 不会动原 fd。
///
/// **但普通文件不能这样做**：`open("/proc/self/fd/3")` 对普通文件是"按路径重新打开"，
/// 偏移从 0 起，读第二帧会又读到第一帧（实测过：改密后"新口令"其实等于旧口令）。
/// 所以两帧同 fd 时必须**只打开一次**，用同一个句柄连续读——见 `read_two_frames`。
///
/// 跨平台（G2）：`fd == 0` 两个平台都走标准流——GUI 把匿名管道的读端塞成子进程的
/// stdin，Unix 的 `pipe(2)` 与 Windows 的 `CreatePipe` 在这条路上没有差别。
/// Windows 没有 `/proc/self/fd`，所以 v1 只认 0；需要更多编号时再走 handle 传递。
fn open_pass_fd(fd: i32) -> Result<Box<dyn std::io::Read>, u8> {
    if fd < 0 {
        eprintln!("--passphrase-fd 不能是负数：{fd}");
        return Err(1);
    }
    // fd 0 直接用标准流：调用方塞的是管道（Unix socketpair / Windows 匿名管道），
    // `/proc/self/fd` 对 socket 打不开，标准流这条路两边都吃得下。
    if fd == 0 {
        return Ok(Box::new(std::io::stdin()));
    }
    #[cfg(unix)]
    {
        let path = format!("/proc/self/fd/{fd}");
        match std::fs::File::open(&path) {
            Ok(f) => Ok(Box::new(f)),
            Err(e) => {
                eprintln!("--passphrase-fd={fd} 打不开（{path}）：{e}");
                Err(2)
            }
        }
    }
    #[cfg(windows)]
    {
        eprintln!("--passphrase-fd={fd}：Windows 上只支持 0（stdin）——GUI 递过来的通道就是 0");
        Err(2)
    }
}

fn read_one_frame(fd: i32, r: &mut dyn std::io::Read) -> Result<Vec<u8>, u8> {
    match qzsfs_format::pass_frame::read_frame(&mut *r) {
        Ok(buf) => {
            let kept = zeroize::Zeroizing::new(buf);
            Ok(kept.to_vec())
        }
        Err(e) => {
            eprintln!("从 fd {fd} 读口令失败：{e}");
            Err(2)
        }
    }
}

fn read_pass_fd(fd: i32) -> Result<Vec<u8>, u8> {
    let mut r = open_pass_fd(fd)?;
    read_one_frame(fd, &mut *r)
}

/// 同一个 fd 上读两帧：旧口令、新口令。只打开一次，避免普通文件偏移被重置。
fn read_two_frames(fd: i32) -> Result<(Vec<u8>, Vec<u8>), u8> {
    let mut r = open_pass_fd(fd)?;
    let old = read_one_frame(fd, &mut *r)?;
    let new = read_one_frame(fd, &mut *r)?;
    Ok((old, new))
}

fn parse_common(args: &[String]) -> Result<Args, u8> {
    let mut positional: Vec<String> = Vec::new();
    let mut pass: Option<Vec<u8>> = None;
    let mut new_pass: Option<Vec<u8>> = None;
    // fd 只记下来，**解析完再读**：`passwd` 的旧、新口令可能来自同一个 fd，
    // 顺序必须是"旧帧在前、新帧在后"。边解析边读会把顺序交给参数书写顺序，太脆。
    let mut pass_fd: Option<i32> = None;
    let mut new_pass_fd: Option<i32> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--new-passphrase-file" => {
                let Some(f) = args.get(i + 1) else {
                    eprintln!("--new-passphrase-file 缺值");
                    return Err(1);
                };
                new_pass = Some(read_pass_file(f)?);
                i += 2;
            }
            "--passphrase-file" => {
                let Some(f) = args.get(i + 1) else {
                    eprintln!("--passphrase-file 缺值");
                    return Err(1);
                };
                pass = Some(read_pass_file(f)?);
                i += 2;
            }
            "--new-passphrase-fd" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--new-passphrase-fd 缺值");
                    return Err(1);
                };
                let Ok(fd) = v.parse::<i32>() else {
                    eprintln!("--new-passphrase-fd 要一个整数 fd，而不是 {v:?}");
                    return Err(1);
                };
                new_pass_fd = Some(fd);
                i += 2;
            }
            "--passphrase-fd" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--passphrase-fd 缺值");
                    return Err(1);
                };
                let Ok(fd) = v.parse::<i32>() else {
                    eprintln!("--passphrase-fd 要一个整数 fd，而不是 {v:?}");
                    return Err(1);
                };
                pass_fd = Some(fd);
                i += 2;
            }
            other if other.starts_with("--new-passphrase-fd=") => {
                let raw = &other["--new-passphrase-fd=".len()..];
                let Ok(fd) = raw.parse::<i32>() else {
                    eprintln!("--new-passphrase-fd 要一个整数 fd，而不是 {raw:?}");
                    return Err(1);
                };
                new_pass_fd = Some(fd);
                i += 1;
            }
            other if other.starts_with("--passphrase-fd=") => {
                let raw = &other["--passphrase-fd=".len()..];
                let Ok(fd) = raw.parse::<i32>() else {
                    eprintln!("--passphrase-fd 要一个整数 fd，而不是 {raw:?}");
                    return Err(1);
                };
                pass_fd = Some(fd);
                i += 1;
            }
            other if other.starts_with("--") => {
                eprintln!("未知参数 {other}");
                return Err(1);
            }
            other => {
                positional.push(other.to_string());
                i += 1;
            }
        }
    }
    // 同一个 fd 上两帧：先旧、后新。helper 也是这个顺序写。
    if pass.is_none() && new_pass.is_none() {
        match (pass_fd, new_pass_fd) {
            (Some(a), Some(b)) if a == b => {
                let (o, n) = read_two_frames(a)?;
                pass = Some(o);
                new_pass = Some(n);
            }
            (Some(a), Some(b)) => {
                pass = Some(read_pass_fd(a)?);
                new_pass = Some(read_pass_fd(b)?);
            }
            (Some(a), None) => pass = Some(read_pass_fd(a)?),
            (None, Some(b)) => new_pass = Some(read_pass_fd(b)?),
            (None, None) => {}
        }
    } else {
        if pass.is_none()
            && let Some(fd) = pass_fd
        {
            pass = Some(read_pass_fd(fd)?);
        }
        if new_pass.is_none()
            && let Some(fd) = new_pass_fd
        {
            new_pass = Some(read_pass_fd(fd)?);
        }
    }
    if let Some(env) = std::env::var_os("QZSFS_PASSPHRASE")
        && pass.is_none()
    {
        pass = Some(env.to_string_lossy().into_owned().into_bytes());
    }
    if let Some(env) = std::env::var_os("QZSFS_NEW_PASSPHRASE")
        && new_pass.is_none()
    {
        new_pass = Some(env.to_string_lossy().into_owned().into_bytes());
    }
    let Some(image) = positional.first().map(PathBuf::from) else {
        usage();
        return Err(1);
    };
    positional.remove(0);
    Ok(Args {
        image,
        pass,
        new_pass,
        positional,
    })
}

fn require_pass(pass: Option<Vec<u8>>) -> Result<Vec<u8>, u8> {
    pass.ok_or_else(|| {
        eprintln!("这条命令要解锁：给 --passphrase-file 或设 QZSFS_PASSPHRASE");
        1
    })
}

// ————————————————————————————————————————————————————————————————
// passwd / destroy：动密钥槽
// ————————————————————————————————————————————————————————————————

/// 改密。旧口令已经在本进程里完成解锁，新口令只用来重封槽。
fn passwd(image: &Path, old: Vec<u8>, new: Vec<u8>) -> Result<(), u8> {
    if new.is_empty() {
        eprintln!("新口令不能为空");
        return Err(1);
    }
    let mut vol = Volume::open_rw(image, &old).map_err(map_err)?;
    vol.change_passphrase(&new).map_err(map_err)?;
    println!("已改密 {}", image.display());
    println!("  只有命中的那个槽换成了新口令，其它槽保持原样");
    println!("  卷内数据没有重新加密：同一把 DEK，换的是包住它的口令");
    Ok(())
}

/// 销毁密钥。已经解锁才能调（DEK 在内存里，还要用它重封体）。
fn destroy(image: &Path, pass: Vec<u8>) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(map_err)?;
    let blocks = vol.body.total_blocks;
    vol.destroy_keys().map_err(map_err)?;
    println!("已销毁 {}", image.display());
    println!("  全部密钥槽已清零，DEK 不再存在于镜像中");
    println!("  数据区仍在（{blocks} 块），但没有任何口令能解锁");
    Ok(())
}

// ————————————————————————————————————————————————————————————————
// create：建空卷
// ————————————————————————————————————————————————————————————————

/// `create` 的参数。单独解析：它有三个自己的选项，而且**不需要**已有镜像。
struct CreateArgs {
    image: PathBuf,
    /// 标称容量（字节），默认 8 GiB。
    size: u64,
    label: String,
    force: bool,
    pass: Option<Vec<u8>>,
}

/// `qzsfs create <镜像> [--size 8G] [--label 名字] [--force] [--passphrase-file 文件 | --passphrase-fd N]`
///
/// 只有一条建卷路径：`qzsfs-mkfs::create_image`（与 golden 共用布局代码）。
/// 这里只做三件事——算容量、拒绝覆盖、把口令从文件 / fd（H4 管道）/ 环境变量拿进来。
fn create(args: &[String]) -> Result<(), u8> {
    let a = parse_create(args)?;

    let layout = Layout::from_size_bytes(a.size).map_err(|e| {
        eprintln!("容量不合法：{e}");
        eprintln!("--size 取值 64M–16T，1024 进制（K/M/G/T），必须 4 KiB 对齐");
        1
    })?;

    let Some(pass) = a.pass else {
        eprintln!("建卷要口令：给 --passphrase-file 或设 QZSFS_PASSPHRASE");
        return Err(1);
    };
    if pass.is_empty() {
        eprintln!("口令不能为空");
        return Err(1);
    }

    if a.image.exists() && !a.force {
        eprintln!("目标已存在：{}（要覆盖加 --force）", a.image.display());
        return Err(7);
    }

    let report = qzsfs_mkfs::create_image(
        &a.image,
        &qzsfs_mkfs::CreateOptions {
            total_blocks: layout.total_blocks,
            passphrase: pass,
            label: a.label.clone(),
        },
    )
    .map_err(|e| {
        eprintln!("{e}");
        match e {
            qzsfs_mkfs::MkfsError::Io(_) | qzsfs_mkfs::MkfsError::Entropy => 2,
            qzsfs_mkfs::MkfsError::LabelTooLong => 1,
            qzsfs_mkfs::MkfsError::Layout(_) | qzsfs_mkfs::MkfsError::Crypto(_) => 6,
        }
    })?;

    println!("已建卷 {}", a.image.display());
    println!(
        "  标称容量   {}（{} 块 × 4 KiB）",
        human(layout.nominal_bytes()),
        layout.total_blocks
    );
    println!(
        "  镜像长度   {}（逻辑长度；稀疏，实际落盘 {} 块）",
        human(report.image_bytes),
        report.blocks_written
    );
    println!("  卷标       {}", a.label);
    println!("  image_uuid {}", hex(&report.image_uuid));
    println!(
        "  密钥槽     1 / {}（口令槽，Argon2id 256 MiB / 3 轮 / 4 道）",
        qzsfs_format::KEY_SLOTS
    );
    println!("  write_ops  {}", report.write_ops);
    Ok(())
}

fn parse_create(args: &[String]) -> Result<CreateArgs, u8> {
    let mut positional: Vec<String> = Vec::new();
    let mut size: Option<u64> = None;
    let mut label: Option<String> = None;
    let mut force = false;
    let mut pass: Option<Vec<u8>> = None;
    // H4：GUI 递过来的管道编号。建卷也要接，否则 GUI 的"新建卷"必失败。
    let mut pass_fd: Option<i32> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--size" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--size 缺值");
                    return Err(1);
                };
                size = Some(qzsfs_format::parse_size(v).map_err(|e| {
                    eprintln!("--size 解析不了：{v}（{e}；例：8G / 512M）");
                    1
                })?);
                i += 2;
            }
            "--label" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--label 缺值");
                    return Err(1);
                };
                label = Some(v.clone());
                i += 2;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--passphrase-fd" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--passphrase-fd 缺值");
                    return Err(1);
                };
                match v.parse::<i32>() {
                    Ok(n) if n >= 0 => pass_fd = Some(n),
                    _ => {
                        eprintln!("--passphrase-fd 要一个非负整数，而不是 {v:?}");
                        return Err(1);
                    }
                }
                i += 2;
            }
            other if other.starts_with("--passphrase-fd=") => {
                let raw = &other["--passphrase-fd=".len()..];
                match raw.parse::<i32>() {
                    Ok(n) if n >= 0 => pass_fd = Some(n),
                    _ => {
                        eprintln!("--passphrase-fd 要一个非负整数，而不是 {raw:?}");
                        return Err(1);
                    }
                }
                i += 1;
            }
            "--passphrase-file" => {
                let Some(f) = args.get(i + 1) else {
                    eprintln!("--passphrase-file 缺值");
                    return Err(1);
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
                        return Err(2);
                    }
                }
                i += 2;
            }
            other if other.starts_with("--") => {
                eprintln!("未知参数 {other}");
                return Err(1);
            }
            other => {
                positional.push(other.to_string());
                i += 1;
            }
        }
    }
    // 口令来源三条，与 `parse_common` 同一顺序：文件 / fd（H4 管道） / 环境变量。
    // 建卷也要走 `--passphrase-fd`：GUI 触发的每一次带口令动作都是这条通道，
    // 少了它，GUI 的"新建卷"会在 KDF 之前就被 CLI 判成"未知参数"退出。
    if pass.is_none()
        && let Some(fd) = pass_fd
    {
        pass = Some(read_pass_fd(fd)?);
    }
    if let Some(env) = std::env::var_os("QZSFS_PASSPHRASE")
        && pass.is_none()
    {
        pass = Some(env.to_string_lossy().into_owned().into_bytes());
    }

    if positional.len() > 1 {
        eprintln!("create 只收一个镜像路径，多给了：{}", positional[1]);
        return Err(1);
    }
    let Some(image) = positional.first().map(PathBuf::from) else {
        eprintln!("create 需要镜像路径");
        usage();
        return Err(1);
    };
    Ok(CreateArgs {
        image,
        size: size.unwrap_or(8 << 30),
        label: label.unwrap_or_else(|| "QZSFS".to_string()),
        force,
        pass,
    })
}

/// `qzsfs bench [--size 卷] [--file 数据量] [--ops 次数] [--dir 目录]`
///
/// 没有镜像参数：bench 自己建临时卷（理由见 `bench` 模块注释）。
fn bench_cmd(args: &[String]) -> Result<(), u8> {
    let mut plan = bench::Plan::default();
    let mut dir = std::env::temp_dir();
    let mut i = 0;
    while i < args.len() {
        let take = |i: usize, name: &str| -> Result<String, u8> {
            match args.get(i + 1) {
                Some(v) => Ok(v.clone()),
                None => {
                    eprintln!("{name} 缺值");
                    Err(1)
                }
            }
        };
        match args[i].as_str() {
            "--size" => {
                let v = take(i, "--size")?;
                plan.volume_bytes = qzsfs_format::parse_size(&v).map_err(|e| {
                    eprintln!("--size 解析不了：{v}（{e}）");
                    1
                })?;
                i += 2;
            }
            "--file" => {
                let v = take(i, "--file")?;
                plan.file_bytes = qzsfs_format::parse_size(&v).map_err(|e| {
                    eprintln!("--file 解析不了：{v}（{e}）");
                    1
                })?;
                i += 2;
            }
            "--ops" => {
                let v = take(i, "--ops")?;
                plan.random_ops = v.parse().map_err(|_| {
                    eprintln!("--ops 要整数：{v}");
                    1
                })?;
                plan.meta_ops = plan.random_ops;
                i += 2;
            }
            "--dir" => {
                dir = PathBuf::from(take(i, "--dir")?);
                i += 2;
            }
            other => {
                eprintln!("未知参数 {other}");
                return Err(1);
            }
        }
    }
    bench::run(&plan, &dir)
}

/// `qzsfs mount <镜像> [挂载点] [--rw] [--passphrase-file 文件]`
///
/// 只解析、只校验位置参数（镜像必填、挂载点可选），挂载本身交给后端二进制。
/// 挂载点的默认值与创建在 `mount::prepare_mountpoint` 里，CLI 不自己挂。
struct MountArgs {
    image: PathBuf,
    /// `None` = 产品自己挑一个临时挂载点（F14）。
    mountpoint: Option<PathBuf>,
    rw: bool,
    pass_file: Option<String>,
    pass_fd: Option<i32>,
    /// 控制通道目录；`None` 表示关掉（`--no-control`）。
    /// `Some("")` 表示用默认目录（`--control`），`Some(dir)` 表示 `--control=dir`。
    control: Option<String>,
    /// 会话 id（`--session-id=ID`）。GUI 自己起会话时用它对齐记录。
    session_id: Option<String>,
}

fn parse_mount(args: &[String]) -> Result<MountArgs, u8> {
    let mut positional: Vec<PathBuf> = Vec::new();
    let mut rw = false;
    let mut pass_file: Option<String> = None;
    let mut pass_fd: Option<i32> = None;
    let mut control = Some(String::new());
    let mut session_id: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rw" | "--read-write" => {
                rw = true;
                i += 1;
            }
            "--no-control" => {
                control = None;
                i += 1;
            }
            other if other.starts_with("--control=") => {
                control = Some(other["--control=".len()..].to_string());
                i += 1;
            }
            other if other.starts_with("--session-id=") => {
                session_id = Some(other["--session-id=".len()..].to_string());
                i += 1;
            }
            "--passphrase-file" => {
                let Some(f) = args.get(i + 1) else {
                    eprintln!("--passphrase-file 缺值");
                    return Err(1);
                };
                pass_file = Some(f.clone());
                i += 2;
            }
            other if other.starts_with("--passphrase-fd=") => {
                let raw = &other["--passphrase-fd=".len()..];
                match raw.parse::<i32>() {
                    Ok(n) if n >= 0 => pass_fd = Some(n),
                    _ => {
                        eprintln!("--passphrase-fd 要一个非负整数 fd，而不是 {raw:?}");
                        return Err(1);
                    }
                }
                i += 1;
            }
            other if other.starts_with("--") => {
                eprintln!("未知参数 {other}");
                return Err(1);
            }
            other => {
                positional.push(PathBuf::from(other));
                i += 1;
            }
        }
    }
    match positional.as_slice() {
        [image] => Ok(MountArgs {
            image: image.clone(),
            mountpoint: None,
            rw,
            pass_file,
            pass_fd,
            control,
            session_id,
        }),
        [image, mnt] => Ok(MountArgs {
            image: image.clone(),
            mountpoint: Some(mnt.clone()),
            rw,
            pass_file,
            pass_fd,
            control,
            session_id,
        }),
        _ => {
            eprintln!(
                "用法：qzsfs mount <镜像> [挂载点] [--rw] [--passphrase-file 文件] [--passphrase-fd N]"
            );
            Err(1)
        }
    }
}

/// 1024 进制、一位小数。只用于给人看的输出，不参与任何算术。
fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut unit = 0usize;
    let mut denom = 1u64;
    while unit + 1 < UNITS.len() && bytes >= denom * 1024 {
        denom *= 1024;
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes} B");
    }
    let whole = bytes / denom;
    let frac = (bytes % denom) * 10 / denom;
    format!("{whole}.{frac} {}", UNITS[unit])
}

fn map_err(e: MountError) -> u8 {
    eprintln!("{e}");
    e.exit_code()
}

/// `qzsfs info`：明文头一定要读；给了口令再读卷内摘要。
///
/// `--porcelain` 输出 `key=value` 行（每个键只出现一次），给 GUI / 脚本用；
/// 这是 G0 的 JSON 之前的最小机器可读契约，**键名改动等于协议改动**，要同步文档。
fn info(image: &Path, pass: Option<&[u8]>, porcelain: bool) -> Result<(), u8> {
    use std::io::Read;
    let mut f = std::fs::File::open(image).map_err(|e| {
        eprintln!("打开镜像失败：{e}");
        2
    })?;
    let mut block = [0u8; 4096];
    f.read_exact(&mut block).map_err(|e| {
        eprintln!("读超级块失败：{e}");
        2
    })?;
    let header = PlainHeader::parse(&block).map_err(|e| {
        eprintln!("明文头不合法：{e}");
        6
    })?;
    header.validate().map_err(|e| {
        eprintln!("明文头不合法：{e}");
        6
    })?;

    let mut used_slots = 0;
    for i in 0..qzsfs_format::KEY_SLOTS {
        if let Some(slot) = header.slot(i)
            && slot[0] == 0
            && slot[1] == 0
            && slot[16..48].iter().any(|b| *b != 0)
        {
            used_slots += 1;
        }
    }

    let mut kv: Vec<(&str, String)> = vec![
        ("format_ver", header.format_ver().to_string()),
        ("block_size", header.block_size().to_string()),
        ("total_blocks", header.total_blocks().to_string()),
        ("nominal_bytes", (header.total_blocks() * 4096).to_string()),
        ("image_uuid", hex(&header.image_uuid())),
        (
            "feature_flags",
            format!("0x{:016x}", header.feature_flags()),
        ),
        ("slots_used", used_slots.to_string()),
    ];

    if let Some(pass) = pass {
        let vol = Volume::open(image, pass).map_err(map_err)?;
        let fs = vol.statfs();
        let used_blocks = vol.body.total_blocks - vol.body.free_blocks;
        kv.push(("seq", vol.seq.to_string()));
        kv.push(("label", vol.body.volume_label.clone()));
        kv.push(("epoch", vol.body.epoch.to_string()));
        kv.push(("inodes", vol.body.inode_count.to_string()));
        kv.push(("free_inodes", vol.body.free_inodes.to_string()));
        kv.push(("used_blocks", used_blocks.to_string()));
        kv.push(("body_total_blocks", vol.body.total_blocks.to_string()));
        kv.push(("free_blocks", vol.body.free_blocks.to_string()));
        kv.push(("free_bytes", fs.free_bytes().to_string()));
        kv.push((
            "journal",
            if vol.body.journal_head == vol.body.journal_tail {
                "clean".to_string()
            } else {
                "pending".to_string()
            },
        ));
        kv.push(("write_ops", vol.body.write_ops.to_string()));
        // 事务粒度由 journal 容量决定（`txn_blocks()`），脚本要按它判"已提交部分"的边界，
        // 不能再把 128 块那个上限常量当粒度硬编码。
        kv.push(("journal_frames", vol.body.journal_frames.to_string()));
        kv.push(("journal_blocks", vol.body.journal_blocks.to_string()));

        if porcelain {
            for (k, v) in &kv {
                println!("{k}={v}");
            }
            return Ok(());
        }

        println!("magic          QZSFSBIN");
        println!("format_ver     {}", header.format_ver());
        println!("block_size     {}", header.block_size());
        println!("image_uuid     {}", hex(&header.image_uuid()));
        println!("feature_flags  0x{:016x}", header.feature_flags());
        println!(
            "标称容量       {} 块 = {} B",
            header.total_blocks(),
            header.total_blocks() * 4096
        );
        println!(
            "密钥槽         已用 {used_slots} / {}",
            qzsfs_format::KEY_SLOTS
        );
        println!("卷标           {}", vol.body.volume_label);
        println!("超级块 seq     {}", vol.seq);
        println!("epoch          {}", vol.body.epoch);
        println!(
            "inode 数       {}（空闲 {}）",
            vol.body.inode_count, vol.body.free_inodes
        );
        println!(
            "数据块         已用 {used_blocks} / {}",
            vol.body.total_blocks
        );
        println!(
            "journal        {} 帧（{} 块）",
            vol.body.journal_frames, vol.body.journal_blocks
        );
        println!("write_ops      {}", vol.body.write_ops);
        println!(
            "可用空间       {} B / {} B（{} 空闲块）",
            fs.free_bytes(),
            fs.total_bytes(),
            fs.blocks_free
        );
        return Ok(());
    }

    if porcelain {
        for (k, v) in &kv {
            println!("{k}={v}");
        }
        return Ok(());
    }

    println!("magic          QZSFSBIN");
    println!("format_ver     {}", header.format_ver());
    println!("block_size     {}", header.block_size());
    println!("image_uuid     {}", hex(&header.image_uuid()));
    println!("feature_flags  0x{:016x}", header.feature_flags());
    println!(
        "标称容量       {} 块 = {} B",
        header.total_blocks(),
        header.total_blocks() * 4096
    );
    println!(
        "密钥槽         已用 {used_slots} / {}",
        qzsfs_format::KEY_SLOTS
    );
    println!("（没给口令：卷内摘要跳过）");
    Ok(())
}

fn ls(image: &Path, pass: Vec<u8>, path: &str, long: bool) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(map_err)?;
    let ino = vol.resolve(path).map_err(map_err)?;
    let node = vol.read_inode(ino).map_err(map_err)?;
    if !node.is_dir() {
        eprintln!("{path} 不是目录");
        return Err(1);
    }
    for e in vol.read_dir(ino).map_err(map_err)? {
        let name = String::from_utf8_lossy(&e.name).into_owned();
        if long {
            let node = vol.read_inode(e.inode).map_err(map_err)?;
            let kind = if node.is_dir() {
                'd'
            } else if node.is_symlink() {
                'l'
            } else {
                '-'
            };
            println!(
                "{kind}{:03o} {:>10} {:>10} {}",
                node.mode & 0o777,
                node.size,
                e.inode,
                name
            );
        } else {
            println!("{}\t{}", e.inode, name);
        }
    }
    Ok(())
}

fn cat(image: &Path, pass: Vec<u8>, path: &str) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(map_err)?;
    let ino = vol.resolve(path).map_err(map_err)?;
    let data = vol.read_file(ino).map_err(map_err)?;
    let mut out = std::io::stdout().lock();
    out.write_all(&data).map_err(|e| {
        eprintln!("写标准输出失败：{e}");
        2
    })?;
    out.flush().ok();
    Ok(())
}

fn recover(image: &Path, pass: Vec<u8>) -> Result<(), u8> {
    let vol = Volume::recover(image, &pass).map_err(map_err)?;
    println!(
        "journal 已重放：head = tail = {}，位图 inode {} 个 / 块 {} 个",
        vol.body.journal_head, vol.body.inode_count, vol.body.total_blocks
    );
    Ok(())
}

fn fsck(image: &Path, pass: Vec<u8>, porcelain: bool) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(map_err)?;
    let report = vol.fsck().map_err(map_err)?;
    if porcelain {
        // 机器可读：只看 stdout。明细仍在 stderr，退出码语义不变（0 干净 / 6 有问题）。
        println!("clean={}", u8::from(report.is_clean()));
        println!("issues={}", report.issues.len());
        println!("inodes={}", report.inodes_live);
        println!("dirs={}", report.dirs);
        println!("files={}", report.files);
        println!("symlinks={}", report.symlinks);
        println!("data_blocks={}", report.data_blocks_owned);
    } else {
        println!(
            "inode {} 个（目录 {} / 文件 {} / 符号链接 {}），数据块 {} 个",
            report.inodes_live,
            report.dirs,
            report.files,
            report.symlinks,
            report.data_blocks_owned
        );
        println!(
            "位图：inode {} 置位、块 {} 置位",
            report.bitmap_inodes_set, report.bitmap_blocks_set
        );
    }
    if report.is_clean() {
        if !porcelain {
            println!("干净：0 项问题");
        }
        return Ok(());
    }
    for issue in &report.issues {
        eprintln!("[{}] {}", issue.code, issue.detail);
    }
    eprintln!("共 {} 项问题", report.issues.len());
    Err(6)
}

fn stat(image: &Path, pass: Vec<u8>, path: &str) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(map_err)?;
    let ino = vol.resolve(path).map_err(map_err)?;
    let node = vol.read_inode(ino).map_err(map_err)?;
    println!("inode      {ino}");
    println!("mode       0o{:o}", node.mode);
    println!("nlink      {}", node.nlink);
    println!("size       {}", node.size);
    println!("blocks     {}", node.blocks);
    println!("generation {}", node.generation);
    let extents = vol.collect_extents(&node).map_err(map_err)?;
    println!("extents    {}", extents.len());
    for e in extents {
        println!("  logic {} → phys {} × {}", e.logic, e.phys, e.len);
    }
    Ok(())
}

/// 把卷内路径拆成 (父路径, 名字)。
fn split_path(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((dir, name)) => (if dir.is_empty() { "/" } else { dir }, name),
        None => ("/", path),
    }
}

fn fail(e: MountError) -> u8 {
    eprintln!("{e}");
    e.exit_code()
}

fn mkdir(image: &Path, pass: Vec<u8>, path: &str) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(map_err)?;
    let (parent_path, name) = split_path(path);
    if name.is_empty() {
        eprintln!("卷内路径缺少目录名");
        return Err(1);
    }
    let parent = vol.resolve(parent_path).map_err(map_err)?;
    let ino = vol.mkdir(parent, name).map_err(fail)?;
    println!("已建目录 {path}（inode {ino}）");
    Ok(())
}

fn remove(image: &Path, pass: Vec<u8>, path: &str, dir: bool) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(map_err)?;
    let (parent_path, name) = split_path(path);
    if name.is_empty() {
        eprintln!("不能删除根目录");
        return Err(1);
    }
    let parent = vol.resolve(parent_path).map_err(map_err)?;
    if dir {
        vol.rmdir(parent, name).map_err(fail)?;
        println!("已删目录 {path}");
    } else {
        vol.unlink(parent, name).map_err(fail)?;
        println!("已删文件 {path}");
    }
    Ok(())
}

fn rename(image: &Path, pass: Vec<u8>, from: &str, to: &str) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(map_err)?;
    let (from_dir, from_name) = split_path(from);
    let (to_dir, to_name) = split_path(to);
    if from_name.is_empty() || to_name.is_empty() {
        eprintln!("源或目标缺少名字");
        return Err(1);
    }
    let a = vol.resolve(from_dir).map_err(map_err)?;
    let b = vol.resolve(to_dir).map_err(map_err)?;
    vol.rename(a, from_name, b, to_name).map_err(fail)?;
    println!("已移动 {from} → {to}");
    Ok(())
}

fn truncate(image: &Path, pass: Vec<u8>, path: &str, size: u64) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(map_err)?;
    let ino = vol.resolve(path).map_err(map_err)?;
    vol.truncate(ino, size).map_err(fail)?;
    println!("已把 {path} 设为 {size} 字节");
    Ok(())
}

/// 建新文件。父目录必须是已存在的目录，名字已存在 → 退出码 7。
/// 建新文件，**流式**：一次只在内存里放 4 MiB。
///
/// 以前是 `fs::read` 整份读进来再 `put_file(&data)`——1 GiB 的文件就吃 1 GiB 常驻内存，
/// 这不是"慢一点"，是"小机器上直接 OOM"。命令行没有内核写回缓存可分块，
/// 所以这里自己切：先建空文件，再按 4 MiB 偏移写。
fn put(image: &Path, pass: Vec<u8>, path: &str, local: &Path) -> Result<(), u8> {
    const STEP: usize = 4 * 1024 * 1024;

    let mut file = File::open(local).map_err(|e| {
        eprintln!("读本地文件失败：{e}");
        2
    })?;
    let declared = file.metadata().map(|m| m.len()).map_err(|e| {
        eprintln!("读本地文件失败：{e}");
        2
    })?;

    let mut vol = Volume::open_rw(image, &pass).map_err(map_err)?;
    let (parent_path, name) = match path.rsplit_once('/') {
        Some((dir, name)) => (if dir.is_empty() { "/" } else { dir }, name),
        None => ("/", path),
    };
    if name.is_empty() {
        eprintln!("卷内路径缺少文件名");
        return Err(1);
    }
    let parent = vol.resolve(parent_path).map_err(map_err)?;

    // 先占名字（`put_file` 会查重、查权限），带 0 字节数据只是个空壳。
    let ino = vol.put_file(parent, name, &[]).map_err(|e| {
        let code = e.exit_code();
        eprintln!("{e}");
        code
    })?;

    let mut buf = vec![0u8; STEP];
    let mut off = 0u64;
    let mut next_report = 256u64 << 20;
    loop {
        let n = read_full(&mut file, &mut buf).map_err(|e| {
            eprintln!("读本地文件失败：{e}");
            2
        })?;
        if n == 0 {
            break;
        }
        if let Err(e) = vol.write_file_at(ino, off, &buf[..n]) {
            // 写一半失败（ENOSPC 等）：删掉半截文件，别留个"看起来正常"的残file。
            let _ = vol.unlink(parent, name);
            let code = e.exit_code();
            eprintln!("{e}");
            return Err(code);
        }
        off += n as u64;
        if off >= next_report {
            eprintln!("  已写 {} MiB / {} MiB", off >> 20, declared >> 20);
            next_report += 256 << 20;
        }
    }

    // 源文件在写的过程中被改短/加长：与"声明长度"对不上就别装作成功。
    if off != declared {
        let _ = vol.unlink(parent, name);
        eprintln!("源文件在写入过程中变了（声明 {declared} B，实读 {off} B）");
        return Err(7);
    }

    println!("已写入 {path}（inode {ino}，{off} 字节）");
    Ok(())
}

/// 读满一整个 `buf`（除文件尾），把"短读"当正常而不是错误。
fn read_full(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::io::Read;
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
