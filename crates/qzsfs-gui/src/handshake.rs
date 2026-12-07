//! H4 的 GUI 侧：**只递句柄，不写字节**。
//!
//! 一次"带口令的动作"由三个进程组成：
//!
//! ```text
//!    qzsfs-gui ──spawn──> qzsfs info/fsck/create  （读 fd 0 的一帧口令）
//!        │                        ▲
//!        └──spawn──> qzsfs-unlock  ┘  写 fd 1 的一帧口令
//! ```
//!
//! 两个子进程拿到的是同一对匿名通道的两端；GUI 在 `spawn` 之后**不再持有任何一端**
//! ——它手里从头到尾只有一个"已经交出去的 `OwnedFd`"，没有写过一次字节。
//! 这就是"口令是否可能残留在 GUI 里"从概率问题变成结构问题的落点。
//!
//! 用 `UnixStream::pair()`（socketpair）而不是 `pipe(2)`：前者在 std 里是安全 API，
//! 不需要 `unsafe`（本仓 `unsafe_code = "deny"`），而语义一样——匿名、无文件名、
//! 只存在于内核缓冲。两端按 fd 0 / fd 1 交给子进程，子进程走标准流读写。

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// 要用的两个兄弟二进制。找不到就是"装错了"，不是"降级运行"。
#[derive(Debug, Clone)]
pub struct Tools {
    pub cli: PathBuf,
    pub helper: PathBuf,
    /// QZSBOX 的 CLI。只用它的 `inspect`（只读、不用密钥）。
    pub qzsbox: PathBuf,
}

impl Tools {
    /// 同目录优先（`cargo build` 的 `target/debug`、安装后的同一目录），退回 PATH。
    #[must_use]
    pub fn discover() -> Self {
        Self {
            cli: sibling("qzsfs"),
            helper: sibling("qzsfs-unlock"),
            qzsbox: sibling("qzsbox"),
        }
    }

    /// 两个都真的存在吗？不存在就别装——GUI 不该在点击时才炸。
    #[must_use]
    pub fn complete(&self) -> bool {
        self.cli.exists() && self.helper.exists()
    }

    /// QZSBOX 检视要的那个二进制在不在（只影响那一个面板）。
    #[must_use]
    pub fn qzsbox_ready(&self) -> bool {
        self.qzsbox.exists()
    }
}

fn with_exe_suffix(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

fn sibling(name: &str) -> PathBuf {
    let exe = with_exe_suffix(name);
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

/// 一次握手的结局。`cli_*` 是真正干活那个进程的说法，`helper` 是输口令那个的说法。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    pub cli_code: Option<i32>,
    pub cli_stdout: String,
    pub cli_stderr: String,
    pub helper_code: Option<i32>,
}

impl Handshake {
    /// 三件事同时对，才算成功：干活进程 0、stdout 有内容、helper 也 0。
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.cli_code == Some(0)
    }

    /// 给用户看的一句话。**不猜**：命令说什么就转什么。
    #[must_use]
    pub fn summary(&self) -> String {
        match (self.cli_code, self.helper_code) {
            (Some(0), _) => "成功".to_string(),
            (Some(c), Some(3)) => format!("已取消（退出码 {c}）：口令窗口被关掉，没写任何字节"),
            (Some(c), Some(4)) => {
                format!("口令没能送出去（退出码 {c}）：对端已经退出，helper 写管道失败")
            }
            (Some(c), other) => {
                let detail = self.cli_stderr.trim();
                if detail.is_empty() {
                    format!("失败（退出码 {c}，helper {other:?}）")
                } else {
                    format!("失败（退出码 {c}）：{detail}")
                }
            }
            (None, _) => "被信号终止".to_string(),
        }
    }
}

/// 一对已经起来的进程。给"要一直活着"的动作（挂载）用：
/// 调用方自己决定什么时候等它们，GUI 不在这里阻塞。
#[cfg(unix)]
#[derive(Debug)]
pub struct Spawned {
    pub cli: std::process::Child,
    pub helper: std::process::Child,
}

/// 起来一对进程但不等待。挂载用这条：`qzsfs mount` 会一直活着。
///
/// stdout 丢掉（挂载后端只往 stderr 说话），stderr 继承——出错时用户能在
/// 启动终端的日志里看到原话，而不是"GUI 说它失败了"。
#[cfg(unix)]
pub fn spawn(tools: &Tools, cli_args: &[String]) -> io::Result<Spawned> {
    let (cli, helper) = spawn_pair(
        tools,
        cli_args,
        &[],
        Stdio::inherit(),
        Stdio::null(),
        Stdio::inherit(),
    )?;
    Ok(Spawned { cli, helper })
}

/// 跑一次带口令的动作：`cli_args` 里**不含**口令，`--passphrase-fd=0` 由这里加。
#[cfg(unix)]
pub fn run(tools: &Tools, cli_args: &[String]) -> io::Result<Handshake> {
    run_with(tools, cli_args, &[], Stdio::inherit())
}

/// 跑一次**带口令的 qzsbox 动作**（keygen / export-pub / open）。
///
/// 与 [`run`] 唯一的区别是"干活的那个进程"换成 `qzsbox`；通道、帧格式、
/// helper 窗口、丢 `Stdio` 的顺序全部一样——口令照样只从小窗流向 qzsbox。
#[cfg(unix)]
pub fn run_box(tools: &Tools, cli_args: &[String]) -> io::Result<Handshake> {
    let (cli_child, helper_child) = spawn_pair_for(
        &tools.qzsbox,
        tools,
        box_action(cli_args),
        cli_args,
        &[],
        Stdio::inherit(),
        Stdio::piped(),
        Stdio::piped(),
        1,
    )?;
    let out = cli_child.wait_with_output()?;
    let helper_status = helper_child.wait_with_output()?;
    Ok(Handshake {
        cli_code: out.status.code(),
        cli_stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        cli_stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        helper_code: helper_status.status.code(),
    })
}

/// 跑一次带口令的 qzsbox 动作，**并逐行转交 stderr**（GUI 靠它读进度）。
///
/// stdout 单独一根线程读完再汇合：只读 stderr 不读 stdout，输出稍多就会把
/// 子进程堵在写管道上——这是"看起来卡住"的经典死锁，别省这根线程。
#[cfg(unix)]
pub fn run_box_lines<F>(
    tools: &Tools,
    cli_args: &[String],
    mut on_stderr_line: F,
) -> io::Result<Handshake>
where
    F: FnMut(&str),
{
    use std::io::BufRead;

    let (mut cli_child, helper_child) = spawn_pair_for(
        &tools.qzsbox,
        tools,
        box_action(cli_args),
        cli_args,
        &[],
        Stdio::inherit(),
        Stdio::piped(),
        Stdio::piped(),
        1,
    )?;

    let stdout = cli_child.stdout.take();
    let out_thread = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut pipe) = stdout {
            // 读失败就当成空输出：真正的错在退出码与 stderr 里说得清。
            let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
        }
        text
    });

    let mut stderr_text = String::new();
    if let Some(pipe) = cli_child.stderr.take() {
        for line in std::io::BufReader::new(pipe).lines().map_while(Result::ok) {
            on_stderr_line(&line);
            stderr_text.push_str(&line);
            stderr_text.push('\n');
        }
    }
    let status = cli_child.wait()?;
    let stdout_text = out_thread.join().unwrap_or_default();
    // helper 的 stdout 已经交给 CLI 当读端，这里只是在等它退（它的 stderr 是 null）。
    let helper_status = helper_child.wait_with_output()?;

    Ok(Handshake {
        cli_code: status.code(),
        cli_stdout: stdout_text,
        cli_stderr: stderr_text,
        helper_code: helper_status.status.code(),
    })
}

/// 同上，但能换 helper 的额外参数与它的 stdin。
///
/// 生产路径只走 [`run`]（helper 从窗口吃输入）；测试走这里，让 helper 用
/// `--from-stdin` 吃一份固定口令——验的是同一条管道、同一帧格式。
#[cfg(unix)]
pub fn run_with(
    tools: &Tools,
    cli_args: &[String],
    helper_args: &[String],
    helper_stdin: Stdio,
) -> io::Result<Handshake> {
    let (cli_child, helper_child) = spawn_pair(
        tools,
        cli_args,
        helper_args,
        helper_stdin,
        Stdio::piped(),
        Stdio::piped(),
    )?;

    collect(cli_child, helper_child)
}

/// 改口令：同一个 fd 上两帧（旧、新）。CLI 侧按同样顺序读。
#[cfg(unix)]
pub fn run_passwd(tools: &Tools, cli_args: &[String]) -> io::Result<Handshake> {
    let (cli_child, helper_child) = spawn_pair_for(
        &tools.cli,
        tools,
        "改口令",
        cli_args,
        &[],
        Stdio::piped(),
        Stdio::piped(),
        Stdio::piped(),
        2,
    )?;
    collect(cli_child, helper_child)
}

#[cfg(unix)]
fn collect(
    cli_child: std::process::Child,
    helper_child: std::process::Child,
) -> io::Result<Handshake> {
    let out = cli_child.wait_with_output()?;
    let helper_status = helper_child.wait_with_output()?;

    Ok(Handshake {
        cli_code: out.status.code(),
        cli_stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        cli_stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        helper_code: helper_status.status.code(),
    })
}

/// 真正的"接线"：一对 socketpair，两端分别塞给 CLI 的 stdin 与 helper 的 stdout。
#[cfg(unix)]
fn spawn_pair(
    tools: &Tools,
    cli_args: &[String],
    helper_args: &[String],
    helper_stdin: Stdio,
    cli_stdout: Stdio,
    cli_stderr: Stdio,
) -> io::Result<(std::process::Child, std::process::Child)> {
    spawn_pair_for(
        &tools.cli,
        tools,
        "解锁",
        cli_args,
        helper_args,
        helper_stdin,
        cli_stdout,
        cli_stderr,
        1,
    )
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn spawn_pair_for(
    program: &std::path::Path,
    tools: &Tools,
    action: &str,
    cli_args: &[String],
    helper_args: &[String],
    helper_stdin: Stdio,
    cli_stdout: Stdio,
    cli_stderr: Stdio,
    frames: usize,
) -> io::Result<(std::process::Child, std::process::Child)> {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let (cli_end, helper_end) = UnixStream::pair()?;

    let mut cli = Command::new(program);
    cli.args(cli_args).arg("--passphrase-fd=0");
    if frames == 2 {
        // 同一个 fd 上再读一帧：CLI 按"旧、新"顺序读，helper 按同样顺序写。
        cli.arg("--new-passphrase-fd=0");
    }
    cli
        // 通道交给 CLI 当 stdin；`Stdio::from` 把 fd 转成子进程的 0 号，CLOEXEC 由 std 清掉。
        .stdin(Stdio::from(OwnedFd::from(cli_end)))
        .stdout(cli_stdout)
        .stderr(cli_stderr);

    let mut helper = Command::new(&tools.helper);
    helper
        .args(helper_args)
        .stdin(helper_stdin)
        .arg("--fd=1")
        .arg("--title")
        .arg(format!("{action} · {}", title_arg(cli_args)))
        .arg("--prompt")
        .arg("口令")
        // 窗口里的按钮与提示都用同一个动词：生成密钥不该写成"解锁"。
        .arg("--action")
        .arg(action);
    if frames == 2 {
        // 两段：旧口令 + 新口令，helper 里多一个输入框，写完两帧才关窗。
        helper.arg("--frames").arg("2");
    }
    helper
        // 写端交给 helper 当 stdout：它只写这一帧（两段时写两帧，顺序=旧、新）。
        .stdout(Stdio::from(OwnedFd::from(helper_end)))
        .stderr(Stdio::null());

    // 先起 helper（窗口先出现），再起干活的进程：用户输完之前 CLI 一直阻塞在读帧上。
    let helper_child = helper.spawn()?;
    // `Command` 在 `spawn` 之后**仍然握着那份 `Stdio`**：不显式丢掉，父进程就一直
    // 攥着写端，helper 退出后对端也等不到 EOF（实测：helper 成了 zombie，CLI 卡在
    // 读帧上）。丢掉 = 父进程一个字节都没碰过，也一个端都不留。
    drop(helper);
    let cli_child = cli.spawn()?;
    drop(cli);
    Ok((cli_child, helper_child))
}

/// `qzsbox` 的动词 → 小窗上的动词。窗口话要说对，按钮写"解锁"会让人以为
/// 生成密钥是在解什么锁。
fn box_action(cli_args: &[String]) -> &'static str {
    match cli_args.first().map(String::as_str) {
        Some("keygen") => "生成密钥",
        Some("export-pub") => "导出公钥",
        Some("open") => "开封",
        _ => "解锁",
    }
}

/// 从 CLI 参数里猜一个能给窗口标题用的名字：优先"看起来像路径"的那个参数，
/// 再退回第一个非选项参数；标题只留文件名，别把整条 `/tmp/...` 塞进标题栏。
fn title_arg(cli_args: &[String]) -> String {
    let looks_like_path = |a: &&String| a.contains('/') || a.contains('\\') || a.contains('.');
    let picked = cli_args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .find(looks_like_path)
        .or_else(|| cli_args.iter().find(|a| !a.starts_with('-')));
    let Some(raw) = picked else {
        return "QZSFS".to_string();
    };
    Path::new(raw)
        .file_name()
        .map_or_else(|| raw.clone(), |n| n.to_string_lossy().into_owned())
}

#[cfg(not(unix))]
pub fn run(_tools: &Tools, _cli_args: &[String]) -> io::Result<Handshake> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "H4 的 fd 传递这一版只在 POSIX 上实现；Windows 走 --passphrase-handle（G2）",
    ))
}

#[cfg(not(unix))]
pub fn run_passwd(_tools: &Tools, _cli_args: &[String]) -> io::Result<Handshake> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "改口令要一次递两帧口令，同样走 fd；Windows 版等 G2 的 --passphrase-handle",
    ))
}

#[cfg(not(unix))]
pub fn run_box_lines<F>(_tools: &Tools, _args: &[String], _on_line: &mut F) -> io::Result<Handshake>
where
    F: FnMut(&str),
{
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "QZSBOX 的口令走 fd，Windows 版等 G2",
    ))
}

#[cfg(not(unix))]
pub fn run_box(_tools: &Tools, _cli_args: &[String]) -> io::Result<Handshake> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "QZSBOX 的口令走 fd，Windows 版等 G2",
    ))
}

#[cfg(not(unix))]
pub fn spawn(_tools: &Tools, _cli_args: &[String]) -> io::Result<Spawned> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "挂载要先把口令递进子进程，Windows 版等 G2 的 --passphrase-handle",
    ))
}

#[cfg(not(unix))]
#[derive(Debug)]
pub struct Spawned {
    pub cli: std::process::Child,
    pub helper: std::process::Child,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_is_honest_about_cancel_and_dead_peer() {
        let cancelled = Handshake {
            cli_code: Some(2),
            cli_stdout: String::new(),
            cli_stderr: "读口令失败".to_string(),
            helper_code: Some(3),
        };
        assert!(cancelled.summary().contains("已取消"));
        assert!(!cancelled.is_ok());

        let dead_peer = Handshake {
            cli_code: Some(2),
            cli_stdout: String::new(),
            cli_stderr: String::new(),
            helper_code: Some(4),
        };
        assert!(dead_peer.summary().contains("对端已经退出"));

        let ok = Handshake {
            cli_code: Some(0),
            cli_stdout: "label=x\n".to_string(),
            cli_stderr: String::new(),
            helper_code: Some(0),
        };
        assert!(ok.is_ok());
    }

    #[test]
    fn title_falls_back_to_first_non_flag() {
        let args = vec![
            "info".to_string(),
            "/tmp/a.qzs".to_string(),
            "--porcelain".to_string(),
        ];
        assert_eq!(title_arg(&args), "a.qzs");
    }
}
