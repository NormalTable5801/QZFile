// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `mount` / `unmount` / `status`：CLI 与挂载后端之间的那层壳。
//!
//! 这一层只做三件活：**找兄弟二进制、转发参数、汇总内核说法**。
//! 真正的挂载语义全在 `qzsfs-fuse`（Linux）与 `qzsfs-winfsp`（Windows）里，
//! CLI 不重复实现——重复实现等于两份挂载行为，Strict Profile 立刻失效。
//!
//! 边界要说清：`status` 只报**两边真实存在的东西**——控制会话（后端自己说的）
//! 和内核/系统那半边（Linux 的 `/proc/self/mountinfo`；Windows 没有挂载表，
//! 盘符是否还在由会话的 `mounted` 表达）。队列深度、缓存命中这类一概不编。
//!
//! **挂载点由产品负责**（F14，`docs/CROSS-PLATFORM-REMEDIATION.md` §2）。原来第二个位置参数
//! 是必填、且路径原样转发，于是"Linux 挂载点必须是已存在的空目录"这条内核约束
//! 落在使用者头上；`/mnt/d` 那次事故就是被它绊住的（`No such file or directory`
//! 被当成 `/dev/fuse` 缺失）。现在的规则：
//!
//! - 不写挂载点：`$XDG_RUNTIME_DIR/qzsfs/mnt/<卷名>-<6 位指纹>` → `$TMPDIR/qzsfs-<uid>/mnt/…`
//!   → `~/.local/share/qzsfs/mnt/…`，第一个建得出来的就用（登出自清、不用 sudo、按 uid 隔离）；
//! - 写了挂载点：不存在就 `create_dir_all`，建不出来说"父目录不可写"而不是抛 `os error 2`；
//! - 同一个卷已经在挂着：直接拒绝（两份写回缓存互相覆盖是必须拦的）；
//! - 卸载后：目录是本进程建的且为空，就删掉。
//!
//! 指纹只哈希**卷的绝对路径**。时间、时区、地点、桌面环境一律不进哈希：
//! 唯一性已经由「uid + 卷 + 同卷不许挂两次」给足，那几项不增加区分度，
//! 却会把地点永久写进 `ps` / `/proc/mounts` / 日志 / 截图。

use std::path::{Path, PathBuf};
use std::process::Command;

/// 挂载点准备好了：挂到哪儿，以及"这个目录是不是本进程建的"。
#[derive(Debug, Clone)]
pub(crate) struct PreparedMount {
    pub path: PathBuf,
    /// 本进程建的目录：卸载后为空就删掉，不留垃圾。
    pub created: bool,
}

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

/// 卷的 6 位指纹：`blake3(卷绝对路径)` 前 6 个十六进制字符。
///
/// **只哈希卷**。时间、时区、地点、桌面环境都不进来——见文件头那段理由。
#[cfg(unix)]
fn volume_fingerprint(volume: &Path) -> String {
    let abs = canonical(volume);
    let hash = blake3::hash(abs.to_string_lossy().as_bytes());
    hash.to_hex().as_str().chars().take(6).collect()
}

/// 绝对路径；卷还不存在时退回"当前目录 + 相对路径"，不 panic、不编造。
fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir().map_or_else(|_| path.to_path_buf(), |d| d.join(path))
        }
    })
}

/// 默认挂载点的目录名：`<卷名>-<6 位指纹>`。
///
/// 卷名只留能当目录名的字符（空格、冒号、斜杠都换掉），最多 32 个字符：
/// 目标路径要短到能一眼认出来，也短到 `sun_path`（108 B）塞得下 socket 目录。
#[cfg(unix)]
fn default_mount_name(image: &Path) -> String {
    let stem = image
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "volume".to_string());
    let safe: String = stem
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    format!("{safe}-{}", volume_fingerprint(image))
}

/// 同一个卷不许挂两次。判据两条：控制会话里的镜像路径，以及内核挂载表的源。
///
/// 不做 `-2` 后缀式的"第二个挂载点"：两个后端各有一份写回缓存，
/// 同一个卷上并行写就是互相覆盖，这不是"更方便"，是数据损坏。
fn reject_duplicate(image: &Path) -> Result<(), u8> {
    let me = canonical(image);
    let dir = qzsfs_control::session_dir();
    let _ = qzsfs_control::prune_stale(&dir);
    for s in qzsfs_control::list_sessions(&dir) {
        if canonical(Path::new(&s.image)) == me {
            eprintln!(
                "{} 已经挂在 {}（会话 {}）",
                image.display(),
                s.mountpoint,
                s.session
            );
            eprintln!(
                "  同一个卷不许挂两次：两份写回缓存会互相覆盖。先 `qzsfs unmount {}`",
                s.mountpoint
            );
            return Err(7);
        }
    }
    // 没有控制通道的老后端只能看内核那一层（Linux）。Windows 没有可读的挂载表。
    for (mnt, src, _) in qzsfs_control::kernel_mounts() {
        if canonical(Path::new(&src)) == me {
            eprintln!("{} 已经挂在 {mnt}（内核挂载表里看得见）", image.display());
            eprintln!("  先 `qzsfs unmount {mnt}`");
            return Err(7);
        }
    }
    Ok(())
}

/// 建目录没成功时的两种情形：占位的是文件，或者根本建不出来。
#[cfg(unix)]
enum DirError {
    /// 路径已经存在，但不是目录。
    NotADir,
    /// `create_dir_all` 的原错误，交给 `report_dir_problem` 分型。
    Io(std::io::Error),
}

/// 建目录；返回"是不是本进程建的"。
#[cfg(unix)]
fn ensure_dir(dir: &Path) -> Result<bool, DirError> {
    match std::fs::metadata(dir) {
        Ok(m) if m.is_dir() => Ok(false),
        Ok(_) => Err(DirError::NotADir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir).map_err(DirError::Io)?;
            Ok(true)
        }
        Err(e) => Err(DirError::Io(e)),
    }
}

/// 显式挂载点建不出来时说什么：**是什么 → 为什么 → 怎么办**。
///
/// `(os error 2)` 只在不认识这个错误码时才出现。`/proc` 上 `mkdir` 回的正是
/// `ENOENT`，原样抛给用户只会让人去查 `/dev/fuse`——F14 的真实教训。
#[cfg(unix)]
fn report_dir_problem(path: &Path, err: &DirError) {
    eprintln!("挂载点不能用：{}", path.display());
    match err {
        DirError::NotADir => eprintln!("  这个路径已经存在，但不是目录"),
        DirError::Io(e) => match qzsfs_control::explain_dir_creation(e) {
            Some(why) => eprintln!("  {why}"),
            None => eprintln!("  建不出来：{e}"),
        },
    }
    eprintln!("  换一个可写的：qzsfs mount <卷> ~/mnt/<名字>，或加 sudo");
}

/// 默认挂载点候选目录，顺序就是"越短命越好"：登录期的运行目录 → 临时目录 → 家目录。
#[cfg(unix)]
fn default_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(dir) = std::env::var_os("QZSFS_SESSION_DIR") {
        roots.push(PathBuf::from(dir).join("mnt"));
    } else if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        roots.push(PathBuf::from(runtime).join("qzsfs").join("mnt"));
    }
    roots.push(
        std::env::temp_dir()
            .join(format!("qzsfs-{}", uid_string()))
            .join("mnt"),
    );
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("qzsfs")
                .join("mnt"),
        );
    }
    roots
}

/// 本进程的真实 uid。挂载点按 uid 隔离，`/tmp` 才是共享的。
#[cfg(unix)]
fn uid_string() -> String {
    // SAFETY: `getuid` 只读本进程的凭证，没有副作用，也不需要释放任何东西。
    #[allow(unsafe_code)]
    let uid = unsafe { libc::getuid() };
    uid.to_string()
}

/// 目录可写吗？`access(2)` 而不是"试着建个文件"——后者会在用户的目录里留垃圾。
#[cfg(unix)]
fn writable(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `path` 是有效的 NUL 结尾路径字符串，在本调用期间存活；
    // `access` 只读它，不保留指针。
    #[allow(unsafe_code)]
    unsafe {
        libc::access(path.as_ptr(), libc::W_OK) == 0
    }
}

#[cfg(unix)]
fn dir_is_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).map_or(true, |mut it| it.next().is_none())
}

/// Linux：挂载点是一个已存在的目录，产品负责把它建出来。
#[cfg(unix)]
fn prepare_dir(image: &Path, requested: Option<&Path>) -> Result<PreparedMount, u8> {
    let (path, created) = match requested {
        Some(p) => match ensure_dir(p) {
            Ok(created) => (p.to_path_buf(), created),
            Err(err) => {
                report_dir_problem(p, &err);
                return Err(2);
            }
        },
        None => {
            let name = default_mount_name(image);
            let mut last = String::from("没有候选目录");
            let mut picked = None;
            for root in default_roots() {
                let cand = root.join(&name);
                match ensure_dir(&cand) {
                    Ok(created) => {
                        picked = Some((cand, created));
                        break;
                    }
                    Err(DirError::NotADir) => {
                        last = format!("{} 存在，但不是目录", cand.display());
                    }
                    Err(DirError::Io(e)) => {
                        let why = qzsfs_control::explain_dir_creation(&e)
                            .map_or_else(|| e.to_string(), str::to_string);
                        last = format!("{}：{why}", cand.display());
                    }
                }
            }
            match picked {
                Some(x) => x,
                None => {
                    eprintln!("挑不出可用的默认挂载点：{last}");
                    eprintln!(
                        "  指定一个：qzsfs mount {} ~/mnt/{}",
                        image.display(),
                        default_mount_name(image)
                    );
                    return Err(2);
                }
            }
        }
    };

    if !dir_is_empty(&path) {
        eprintln!(
            "提示：{} 不是空目录，挂上之后里面的东西会被盖住（卸载后回来）",
            path.display()
        );
    }
    if !writable(&path) {
        eprintln!("挂载点不可写：{}", path.display());
        eprintln!("  FUSE 要往这个目录上挂，目录本身必须可写");
        return Err(2);
    }
    Ok(PreparedMount { path, created })
}

/// Windows：挂载点是盘符（`Q:`）。WinFsp 也接受目录，那不是这次改动的范围。
#[cfg(windows)]
fn prepare_drive(requested: Option<&Path>) -> Result<PreparedMount, u8> {
    let path = match requested {
        Some(p) => {
            let text = p.to_string_lossy();
            match normalize_drive(&text) {
                Some(drive) => {
                    if Path::new(&format!("{drive}\\")).exists() {
                        eprintln!("{drive} 已被占用：换一个空闲盘符，或不写挂载点让产品自己挑");
                        return Err(7);
                    }
                    PathBuf::from(drive)
                }
                // 目录挂载点原样转发：语义由 WinFsp 决定，这里不替它建目录。
                None => p.to_path_buf(),
            }
        }
        None => PathBuf::from(free_drive()),
    };
    Ok(PreparedMount {
        path,
        created: false,
    })
}

#[cfg(windows)]
fn normalize_drive(text: &str) -> Option<String> {
    let trimmed = text.trim_end_matches(['\\', '/']);
    let mut chars = trimmed.chars();
    let letter = chars.next()?;
    if letter.is_ascii_alphabetic() && chars.next() == Some(':') && chars.next().is_none() {
        Some(format!("{letter}:"))
    } else {
        None
    }
}

/// `Q:` 起往后找，再退回 `D:`..`P:`。全被占就还 `Q:`，让后端报真实错误。
#[cfg(windows)]
fn free_drive() -> String {
    for letter in (b'Q'..=b'Z').chain(b'D'..b'P') {
        let cand = format!("{}:", letter as char);
        if !Path::new(&format!("{cand}\\")).exists() {
            return cand;
        }
    }
    "Q:".to_string()
}

/// 决定挂到哪儿，并把它准备好。重复挂载的检查放在最前面——建目录之前就该拒绝。
fn prepare_mountpoint(image: &Path, requested: Option<&Path>) -> Result<PreparedMount, u8> {
    reject_duplicate(image)?;
    #[cfg(unix)]
    {
        prepare_dir(image, requested)
    }
    #[cfg(windows)]
    {
        prepare_drive(requested)
    }
}

/// 卸载后收尾：目录是本进程建的、且已经空了，就删掉。
///
/// 只在"没挂着"的时候删：卸载失败还留着挂载点时删目录只会得到一个 EBUSY，
/// 反而把真正的错误盖住。
fn cleanup_mountpoint(prepared: &PreparedMount) {
    if !prepared.created {
        return;
    }
    let mnt = prepared.path.to_string_lossy().into_owned();
    if qzsfs_control::is_mounted(&mnt) {
        return;
    }
    match std::fs::remove_dir(&prepared.path) {
        Ok(()) => println!("  已删掉临时挂载点 {}", prepared.path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
        Err(e) => eprintln!("  挂载点 {} 没删掉：{e}", prepared.path.display()),
    }
}

/// 父进程不理 Ctrl-C，只等后端退出码。
///
/// 少了这一句，`qzsfs mount` 会比后端先死：后端收不到 SHUTDOWN、`Drop` 不跑、
/// `umount2` 不调，内核里留下一条 `Transport endpoint is not connected` 的
/// 死挂载（F14 第 4 条）。信号收尾的唯一责任方是后端。
fn ignore_interrupts() {
    #[cfg(unix)]
    {
        // SAFETY: `signal` 只改本进程对 SIGINT 的处理函数，参数是常量 `SIG_IGN`；
        // 调用发生在起子进程之前，此后本进程不再改它。
        #[allow(unsafe_code)]
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_IGN);
        }
    }
    #[cfg(windows)]
    {
        use windows::Win32::System::Console::SetConsoleCtrlHandler;

        // SAFETY: 处理函数传 NULL、add 传 true，是 Win32 文档里"本进程忽略 Ctrl-C"
        // 的写法：不注册回调、不捕获任何指针。子进程有自己的 handler，不受影响。
        #[allow(unsafe_code)]
        unsafe {
            let _ = SetConsoleCtrlHandler(None, true);
        }
    }
}

/// `qzsfs mount <镜像> [挂载点] [--rw] [--passphrase-file 文件 | --passphrase-fd N]`
///
/// 阻塞式：和 `sshfs` / `mount` 一样，前台进程就是挂载会话本身。
/// 口令透传两条路都支持——环境变量由子进程继承，文件路径原样转发；
/// **CLI 不把口令本身塞进 argv**（会进 `ps` 与 shell 历史）。
pub(crate) fn mount(
    image: &Path,
    mountpoint: Option<&Path>,
    rw: bool,
    pass_file: Option<&str>,
    pass_fd: Option<i32>,
    control: Option<&str>,
    session_id: Option<&str>,
) -> Result<(), u8> {
    let prepared = prepare_mountpoint(image, mountpoint)?;
    let name = if cfg!(windows) {
        "qzsfs-winfsp"
    } else {
        "qzsfs-fuse"
    };
    let bin = sibling(name);

    let mut cmd = Command::new(&bin);
    cmd.arg(image).arg(&prepared.path);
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
        prepared.path.display(),
        if rw { "读写" } else { "只读" }
    );
    println!("  后端 {}", bin.display());
    if prepared.created {
        println!("  挂载点由 qzsfs 创建，卸载后为空会删掉");
    }
    if control.is_some() {
        println!("  控制通道 {}", qzsfs_control::session_dir().display());
    }

    ignore_interrupts();

    let status = match cmd.status() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("起不来 {}：{e}", bin.display());
            eprintln!("  先 `cargo build --workspace`，或确认它在 PATH 里");
            cleanup_mountpoint(&prepared);
            return Err(2);
        }
    };

    let code = match status.code() {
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
    };
    cleanup_mountpoint(&prepared);
    code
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

/// 默认挂载点的命名规则（F14）。只在 Unix 上跑：Windows 那边挂的是盘符，没有"名字"。
#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// 同一个卷、同一个名字；形状是 `<卷名>-<6 位指纹>`。
    #[test]
    fn default_name_is_stable_for_the_same_volume() {
        let a = default_mount_name(Path::new("/tmp/vault.qzs"));
        let b = default_mount_name(Path::new("/tmp/vault.qzs"));
        assert_eq!(a, b);
        assert!(a.starts_with("vault-"), "{a}");

        let (stem, tail) = a.rsplit_once('-').expect("应当有分隔符");
        assert_eq!(stem, "vault");
        assert_eq!(tail.len(), 6, "指纹是 6 个十六进制字符：{a}");
        assert!(tail.chars().all(|c| c.is_ascii_hexdigit()), "{a}");
    }

    /// 不同卷必须不同名——"不用想名字也不冲突"全靠这一条。
    #[test]
    fn different_volumes_get_different_names() {
        let a = default_mount_name(Path::new("/tmp/a.qzs"));
        let b = default_mount_name(Path::new("/tmp/b.qzs"));
        assert_ne!(a, b);
    }

    /// 空格、冒号、中文都不能原样进目录名；整体要短到塞得进 `sun_path`。
    #[test]
    fn name_is_a_safe_directory_component() {
        let name = default_mount_name(Path::new("/tmp/我的 卷:1.qzs"));
        assert!(!name.contains(' '), "{name}");
        assert!(!name.contains(':'), "{name}");
        assert!(!name.contains('/'), "{name}");
        assert!(name.chars().count() <= 40, "{name}");
    }
}
