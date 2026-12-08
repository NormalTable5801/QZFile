//! `mount` / `unmount` / `status`：CLI 与挂载后端之间的那层壳。
//!
//! 这一层只做三件活：**找兄弟二进制、转发参数、汇总内核说法**。
//! 真正的挂载语义全在 `qzsfs-fuse`（Linux）与 `qzsfs-winfsp`（Windows）里，
//! CLI 不重复实现——重复实现等于两份挂载行为，Strict Profile 立刻失效。
//!
//! 边界要说清：`status` 只报**两边真实存在的东西**——控制会话（后端自己说的）
//! 和内核/系统那半边（Linux 的 `/proc/self/mountinfo`；Windows 没有挂载表，
//! 盘符是否还在由会话的 `mounted` 表达）。队列深度、缓存命中这类一概不编。

use std::path::{Path, PathBuf};
use std::process::Command;

/// 找同目录下的兄弟二进制；找不到就退回 PATH 查找（`cargo install` 的场景）。
fn sibling(name: &str) -> PathBuf {
    let exe = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    if let Ok(me) = std::env::current_exe()
        && let Some(dir) = me.parent()
    {
        let cand = dir.join(&exe);
        if cand.exists() {
            return cand;
        }
    }
    PathBuf::from(exe)
}

/// `qzsfs mount <镜像> <挂载点> [--rw] [--passphrase-file 文件 | --passphrase-fd N]`
///
/// 阻塞式：和 `sshfs` / `mount` 一样，前台进程就是挂载会话本身。
/// 口令透传两条路都支持——环境变量由子进程继承，文件路径原样转发；
/// **CLI 不把口令本身塞进 argv**（会进 `ps` 与 shell 历史）。
pub(crate) fn mount(
    image: &Path,
    mountpoint: &Path,
    rw: bool,
    pass_file: Option<&str>,
    pass_fd: Option<i32>,
    control: Option<&str>,
    session_id: Option<&str>,
) -> Result<(), u8> {
    let name = if cfg!(windows) {
        "qzsfs-winfsp"
    } else {
        "qzsfs-fuse"
    };
    let bin = sibling(name);

    let mut cmd = Command::new(&bin);
    cmd.arg(image).arg(mountpoint);
    if rw {
        cmd.arg("--rw");
    }
    if let Some(f) = pass_file {
        cmd.arg("--passphrase-file").arg(f);
    }
    // 控制通道默认开：没有它，`status`/`cancel`/GUI 只能看到内核那一层。
    // 载体按平台选（Linux socket / Windows 命名管道），参数名一样。
    if let Some(id) = session_id {
        cmd.arg(format!("--session-id={id}"));
    }
    if let Some(dir) = control {
        if dir.is_empty() {
            cmd.arg("--control");
        } else {
            cmd.arg(format!("--control={dir}"));
        }
    }
    if let Some(n) = pass_fd {
        // H4：只转发编号，不读内容——读了后端就没得读了。
        // fd 是本进程从 GUI 继承来的，后端再继承一层；CLOEXEC 由 GUI 那侧负责清。
        cmd.arg(format!("--passphrase-fd={n}"));
    }

    println!(
        "挂载 {} → {}（{}）",
        image.display(),
        mountpoint.display(),
        if rw { "读写" } else { "只读" }
    );
    println!("  后端 {}", bin.display());
    if control.is_some() {
        println!("  控制通道 {}", qzsfs_control::session_dir().display());
    }

    let status = cmd.status().map_err(|e| {
        eprintln!("起不来 {}：{e}", bin.display());
        eprintln!("  先 `cargo build --workspace`，或确认它在 PATH 里");
        2
    })?;

    match status.code() {
        Some(0) => Ok(()),
        Some(c) if (0..=255).contains(&c) => Err(c as u8),
        _ => {
            eprintln!("后端被信号终止");
            // Windows 上"没有退出码"最常见的一种是 delay-load 找不到 WinFsp 的 DLL：
            // 进程被系统直接带走，一个字都留不下。这里替他点一句，省得对着 2 发呆。
            #[cfg(windows)]
            eprintln!(
                "（Windows：若后端是 winfsp 的，多半是找不到 winfsp-x64.dll——\
                 装 WinFsp 2.x，或把它的 bin 加进 PATH）"
            );
            Err(2)
        }
    }
}

/// `qzsfs status`：把"会话"和"内核"两边对齐着报。
///
/// 会话列表来自控制通道的会话目录；内核那半边在 Linux 来自 `/proc/self/mountinfo`，
/// 在 Windows 恒为空（那边没有可读的挂载表，盘符是否还在由会话的 `mounted` 表达）。
/// 两者不是一回事：`--control-only` 有会话没挂载；内核里挂着的也可能是老版本
/// 后端（没会话）。分开列，不合并成一行假装一致。
pub(crate) fn status(json: bool) -> Result<(), u8> {
    use qzsfs_control::{fetch_stat, list_sessions, prune_stale, session_dir};

    let dir = session_dir();
    let stale = prune_stale(&dir);
    if stale > 0 && !json {
        println!("（清掉 {stale} 个进程已退出的会话文件）");
    }
    let sessions = list_sessions(&dir);
    let kernel = qzsfs_control::kernel_mounts();

    if json {
        let mut rows = Vec::new();
        for s in &sessions {
            let stat = fetch_stat(s, std::time::Duration::from_millis(400)).ok();
            rows.push(serde_json::json!({
                "session": s.session,
                "pid": s.pid,
                "image": s.image,
                "mountpoint": s.mountpoint,
                "rw": s.rw,
                "started_at": s.started_at,
                "reachable": stat.is_some(),
                "mounted": stat.as_ref().map(|x| x.mounted),
                "uptime_secs": stat.as_ref().map(|x| x.uptime_secs),
                "cancel_requested": stat.as_ref().map(|x| x.cancel_requested),
            }));
        }
        let kernel_rows: Vec<serde_json::Value> = kernel
            .iter()
            .map(|(mnt, src, rw)| serde_json::json!({"mountpoint": mnt, "image": src, "rw": rw}))
            .collect();
        let doc = serde_json::json!({
            "protocol": qzsfs_control::PROTOCOL,
            "session_dir": dir.display().to_string(),
            "sessions": rows,
            "kernel": kernel_rows,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
        return Ok(());
    }

    if sessions.is_empty() && kernel.is_empty() {
        println!("没有挂载中的 QZSFS 卷，也没有控制会话");
        return Ok(());
    }
    if !sessions.is_empty() {
        println!("控制会话 {} 个（{}）：", sessions.len(), dir.display());
        for s in &sessions {
            let mark = match fetch_stat(s, std::time::Duration::from_millis(400)) {
                Ok(st) if st.mounted => "挂载中",
                Ok(_) => "未挂载",
                Err(_) => "连不上（进程可能刚退）",
            };
            println!(
                "  {:<18} {:<12} {}  {} → {}",
                s.session,
                mark,
                if s.rw { "读写" } else { "只读" },
                s.image,
                s.mountpoint
            );
        }
    }
    if !kernel.is_empty() {
        println!("内核里 {} 个 fuse.qzsfs：", kernel.len());
        for (mnt, src, rw) in &kernel {
            println!(
                "  {:<28} {}  {}",
                mnt,
                if *rw { "读写" } else { "只读" },
                src
            );
        }
    }
    Ok(())
}

/// `qzsfs cancel <会话|挂载点|--all>`：让后端自己收手，而不是杀进程。
pub(crate) fn cancel(target: Option<&str>) -> Result<(), u8> {
    use qzsfs_control::{
        Command, Event, connect, find_by_id, find_by_mountpoint, list_sessions, session_dir,
    };

    let dir = session_dir();
    let picked: Vec<_> = if target == Some("--all") || target.is_none() {
        list_sessions(&dir)
    } else {
        // 先按会话 id 找，找不到再按挂载点找：`Q:` 这种盘符既不是 `/` 开头、
        // 也不像 id，靠"先 id 后挂载点"两条路都吃得下。
        let t = target.unwrap_or_default();
        find_by_id(&dir, t)
            .or_else(|| find_by_mountpoint(&dir, t))
            .into_iter()
            .collect()
    };
    if picked.is_empty() {
        eprintln!("没找到会话：{}", target.unwrap_or("（会话目录是空的）"));
        return Err(2);
    }
    let mut failed = false;
    for s in picked {
        match connect(&s) {
            Ok(mut conn) => {
                let _ = conn.send_command(&Command::Cancel {
                    reason: Some("qzsfs cancel".to_string()),
                });
                loop {
                    match conn.recv_event() {
                        Ok(Some(Event::Bye { code })) => {
                            println!("会话 {} 已收尾（退出码 {code}）", s.session);
                            break;
                        }
                        Ok(Some(Event::Error { code, msg })) => {
                            println!("会话 {}：取消已受理（{code} {msg}）", s.session);
                        }
                        Ok(Some(Event::Stat { stat })) => {
                            println!(
                                "会话 {}：cancel_requested={}",
                                stat.session, stat.cancel_requested
                            );
                            break;
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) | Err(_) => break,
                    }
                }
            }
            Err(e) => {
                eprintln!("会话 {} 连不上：{e}", s.session);
                failed = true;
            }
        }
    }
    if failed { Err(2) } else { Ok(()) }
}

/// `qzsfs unmount <挂载点>`
///
/// 先请会话自己退（后端能把写回缓存刷了、把 journal 收干净），
/// 判据是**挂载点真的没了**：Linux 看 `/proc/self/mountinfo`，Windows 看盘符还在不在。
/// 5 s 内没摘下来才走平台兜底（`fusermount3 -u` / `net use X: /delete`）。
pub(crate) fn unmount(mountpoint: &Path) -> Result<(), u8> {
    let mnt = mountpoint.to_string_lossy().into_owned();
    let dir = qzsfs_control::session_dir();
    if let Some(info) = qzsfs_control::find_by_mountpoint(&dir, &mnt)
        && let Ok(mut conn) = qzsfs_control::connect(&info)
    {
        let _ = conn.send_command(&qzsfs_control::Command::Unmount);
        // "卸载成功"的判据是**挂载点没了**，不是"后端说了一声 bye"。
        // QEMU 客户机实测：后端可能因为写回还没落地而晚一两秒回 bye，
        // 早先按 bye 判会让 CLI 报"没回 bye"，转头又去 fusermount 撞一遍墙。
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if !qzsfs_control::is_mounted(&mnt) {
                println!("会话 {} 已收尾，{} 已摘掉", info.session, mnt);
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        eprintln!(
            "会话 {} 5 s 内没把 {} 摘下来，改用系统兜底",
            info.session, mnt
        );
    }
    unmount_fallback(mountpoint)
}

#[cfg(unix)]
fn unmount_fallback(mountpoint: &Path) -> Result<(), u8> {
    let mnt = mountpoint.to_string_lossy().into_owned();
    for (prog, args) in [
        ("fusermount3", vec!["-u", mnt.as_str()]),
        ("fusermount", vec!["-u", mnt.as_str()]),
        ("umount", vec![mnt.as_str()]),
    ] {
        match Command::new(prog).args(&args).status() {
            Ok(s) if s.success() => {
                println!("已卸载 {}", mountpoint.display());
                return Ok(());
            }
            Ok(s) => {
                eprintln!("  {prog} 失败：退出码 {:?}", s.code());
            }
            Err(e) => {
                eprintln!("  {prog} 不可用：{e}");
            }
        }
    }
    eprintln!("卸载失败：{} 可能本来就没挂载", mountpoint.display());
    Err(2)
}

/// Windows 没有 `fusermount`：托管盘符的 `net use /delete` 就是等价物。
#[cfg(windows)]
fn unmount_fallback(mountpoint: &Path) -> Result<(), u8> {
    let mnt = mountpoint.to_string_lossy().into_owned();
    // `net use` 要 `Q:` 而不是 `Q:\`
    let drive: String = mnt.trim_end_matches(['\\', '/']).to_string();
    match Command::new("net")
        .args(["use", &drive, "/delete", "/y"])
        .status()
    {
        Ok(s) if s.success() => {
            println!("已断开 {drive}");
            Ok(())
        }
        Ok(s) => {
            eprintln!("net use {drive} /delete 失败：退出码 {:?}", s.code());
            Err(2)
        }
        Err(e) => {
            eprintln!("net 不可用：{e}");
            Err(2)
        }
    }
}
