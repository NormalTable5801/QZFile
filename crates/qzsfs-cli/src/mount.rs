// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `mount` / `unmount` / `status`：CLI 与挂载后端之间的那层壳。
//!
//! 这一层只做三件活：**找兄弟二进制、转发参数、汇总内核说法**。
//! 真正的挂载语义全在 `qzsfs-fuse`（Linux）与 `qzsfs-winfsp`（Windows）里，
//! CLI 不重复实现：两份挂载行为会让 Strict Profile 立刻失效。
//!
//! 边界要说清：`status` 只报**两边真实存在的东西**，即控制会话（后端自己说的）
//! 和内核/系统那半边（Linux 的 `/proc/self/mountinfo`；Windows 没有挂载表，
//! 盘符是否还在由会话的 `mounted` 表达）。队列深度、缓存命中这类一概不编。
//!
//! **挂载点由产品负责**（F14）。"Linux 挂载点必须是已存在的空目录"这条内核约束
//! 不落在使用者头上。规则：
//!
//! - 不写挂载点：`$XDG_RUNTIME_DIR/qzsfs/mnt/<卷名>-<6 位指纹>` → `$TMPDIR/qzsfs-<uid>/mnt/…`
//!   → `~/.local/share/qzsfs/mnt/…`，第一个建得出来的就用（登出自清、不用 sudo、按 uid 隔离）；
//! - 写了挂载点：不存在就 `create_dir_all`，建不出来说"父目录不可写"而不是抛 `os error 2`；
//! - 同一个卷已经在挂着：直接拒绝（两份写回缓存互相覆盖是必须拦的）；
//! - 卸载后：目录是本进程建的且为空，就删掉。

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
                "{} is already mounted at {} (session {})",
                image.display(),
                s.mountpoint,
                s.session
            );
            eprintln!(
                "  the same volume must not be mounted twice: two write-back caches would overwrite each other. Run `qzsfs unmount {}` first",
                s.mountpoint
            );
            return Err(7);
        }
    }
    for (mnt, src, _) in qzsfs_control::kernel_mounts() {
        if canonical(Path::new(&src)) == me {
            eprintln!(
                "{} is already mounted at {mnt} (visible in the kernel mount table)",
                image.display()
            );
            eprintln!("  run `qzsfs unmount {mnt}` first");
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
/// `ENOENT`；原样抛给用户只会让人去查 `/dev/fuse`，这是 F14 的教训。
#[cfg(unix)]
fn report_dir_problem(path: &Path, err: &DirError) {
    eprintln!("mount point unusable: {}", path.display());
    match err {
        DirError::NotADir => eprintln!("  the path exists but is not a directory"),
        DirError::Io(e) => match qzsfs_control::explain_dir_creation(e) {
            Some(why) => eprintln!("  {why}"),
            None => eprintln!("  could not create it: {e}"),
        },
    }
    eprintln!("  pick a writable one: qzsfs mount <volume> ~/mnt/<name>, or use sudo");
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

/// 目录可写吗？问 `access(2)`：试着建文件会在用户的目录里留垃圾。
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
            let mut last = String::from("no candidate directory");
            let mut picked = None;
            for root in default_roots() {
                let cand = root.join(&name);
                match ensure_dir(&cand) {
                    Ok(created) => {
                        picked = Some((cand, created));
                        break;
                    }
                    Err(DirError::NotADir) => {
                        last = format!("{} exists but is not a directory", cand.display());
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
                    eprintln!("could not pick a usable default mount point: {last}");
                    eprintln!(
                        "  name one explicitly: qzsfs mount {} ~/mnt/{}",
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
            "note: {} is not empty; its contents will be hidden while mounted (they return after unmount)",
            path.display()
        );
    }
    if !writable(&path) {
        eprintln!("mount point is not writable: {}", path.display());
        eprintln!("  FUSE mounts onto this directory, so the directory itself must be writable");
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
                        eprintln!(
                            "{drive} is taken: pick a free drive letter, or omit the mount point and let QZFile choose"
                        );
                        return Err(7);
                    }
                    PathBuf::from(drive)
                }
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

/// 决定挂到哪儿，并把它准备好。重复挂载的检查放在最前面：建目录之前就该拒绝。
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
        Ok(()) => println!(
            "  removed the temporary mount point {}",
            prepared.path.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
        Err(e) => eprintln!(
            "  could not remove mount point {}: {e}",
            prepared.path.display()
        ),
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
/// 口令透传两条路都支持：环境变量由子进程继承，文件路径原样转发；
/// **CLI 不把口令本身塞进 argv**（会进 `ps` 与 shell 历史）。
/// 一次挂载请求。命令行与 GUI 都以这个形状交给后端，字段与后端的选项一一对应。
pub(crate) struct MountRequest<'a> {
    pub image: &'a Path,
    pub mountpoint: Option<&'a Path>,
    pub rw: bool,
    pub pass_file: Option<&'a str>,
    pub pass_fd: Option<i32>,
    pub control: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub extra: &'a [&'static str],
}

pub(crate) fn mount(req: MountRequest<'_>) -> Result<(), u8> {
    let MountRequest {
        image,
        mountpoint,
        rw,
        pass_file,
        pass_fd,
        control,
        session_id,
        extra,
    } = req;
    // WinFsp 不随包分发。先问一句再打印 "mounted"：后端在 delay-load 上死掉时
    // 用户只看到退出码 2，而上面那行"已挂载"已经打出去了。
    #[cfg(windows)]
    if let Err(e) = qzsfs_device::winfsp::locate() {
        eprintln!("{e}");
        return Err(2);
    }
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
        cmd.arg(format!("--passphrase-fd={n}"));
    }
    for opt in extra {
        cmd.arg(opt);
    }

    println!(
        "mounted {} → {} ({})",
        image.display(),
        prepared.path.display(),
        if rw { "read-write" } else { "read-only" }
    );
    println!("  backend {}", bin.display());
    if prepared.created {
        println!("  the mount point is created by qzsfs and removed on unmount if empty");
    }
    if control.is_some() {
        println!(
            "  control channel {}",
            qzsfs_control::session_dir().display()
        );
    }

    ignore_interrupts();

    let status = match cmd.status() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("could not start {}: {e}", bin.display());
            eprintln!("  run `cargo build --workspace`, or make sure it is on PATH");
            cleanup_mountpoint(&prepared);
            return Err(2);
        }
    };

    let code = match status.code() {
        Some(0) => Ok(()),
        Some(c) if (0..=255).contains(&c) => Err(c as u8),
        _ => {
            eprintln!("the backend was killed by a signal");
            #[cfg(windows)]
            eprintln!(
                "(Windows: with the winfsp backend this usually means winfsp-x64.dll is missing. \
                 Install WinFsp 2.x, or add its bin directory to PATH)"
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
        println!("(removed {stale} session files of exited processes)");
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
        println!("no QZSFS volume is mounted, and there are no control sessions");
        return Ok(());
    }
    if !sessions.is_empty() {
        println!("{} control sessions ({}):", sessions.len(), dir.display());
        for s in &sessions {
            let mark = match fetch_stat(s, std::time::Duration::from_millis(400)) {
                Ok(st) if st.mounted => "mounted",
                Ok(_) => "not mounted",
                Err(_) => "unreachable (the process may have just exited)",
            };
            println!(
                "  {:<18} {:<12} {}  {} → {}",
                s.session,
                mark,
                if s.rw { "read-write" } else { "read-only" },
                s.image,
                s.mountpoint
            );
        }
    }
    if !kernel.is_empty() {
        println!("{} fuse.qzsfs mounts in the kernel:", kernel.len());
        for (mnt, src, rw) in &kernel {
            println!(
                "  {:<28} {}  {}",
                mnt,
                if *rw { "read-write" } else { "read-only" },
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
        let t = target.unwrap_or_default();
        find_by_id(&dir, t)
            .or_else(|| find_by_mountpoint(&dir, t))
            .into_iter()
            .collect()
    };
    if picked.is_empty() {
        eprintln!(
            "no session found: {}",
            target.unwrap_or("(the session directory is empty)")
        );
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
                            println!("session {} finished (exit code {code})", s.session);
                            break;
                        }
                        Ok(Some(Event::Error { code, msg })) => {
                            println!("session {}: cancel accepted ({code} {msg})", s.session);
                        }
                        Ok(Some(Event::Stat { stat })) => {
                            println!(
                                "session {}: cancel_requested={}",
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
                eprintln!("cannot reach session {}: {e}", s.session);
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
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if !qzsfs_control::is_mounted(&mnt) {
                println!("session {} finished; {} is unmounted", info.session, mnt);
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        eprintln!(
            "session {} did not unmount {} within 5 s; falling back to the system",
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
                println!("unmounted {}", mountpoint.display());
                return Ok(());
            }
            Ok(s) => {
                eprintln!("  {prog} failed: exit code {:?}", s.code());
            }
            Err(e) => {
                eprintln!("  {prog} unavailable: {e}");
            }
        }
    }
    eprintln!(
        "unmount failed: {} may not have been mounted",
        mountpoint.display()
    );
    Err(2)
}

/// Windows 没有 `fusermount`：托管盘符的 `net use /delete` 就是等价物。
#[cfg(windows)]
fn unmount_fallback(mountpoint: &Path) -> Result<(), u8> {
    let mnt = mountpoint.to_string_lossy().into_owned();
    let drive: String = mnt.trim_end_matches(['\\', '/']).to_string();
    match Command::new("net")
        .args(["use", &drive, "/delete", "/y"])
        .status()
    {
        Ok(s) if s.success() => {
            println!("disconnected {drive}");
            Ok(())
        }
        Ok(s) => {
            eprintln!("net use {drive} /delete failed: exit code {:?}", s.code());
            Err(2)
        }
        Err(e) => {
            eprintln!("net is unavailable: {e}");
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

        let (stem, tail) = a.rsplit_once('-').expect("expected a separator");
        assert_eq!(stem, "vault");
        assert_eq!(tail.len(), 6, "the fingerprint is 6 hex characters: {a}");
        assert!(tail.chars().all(|c| c.is_ascii_hexdigit()), "{a}");
    }

    /// 不同卷必须不同名；"不用想名字也不冲突"全靠这一条。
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
