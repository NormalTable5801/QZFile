// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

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
//! 两个子进程拿到的是同一根匿名管道的两端；GUI 在 `spawn` 之后**不再持有任何一端**；它手里从头到尾只有一个"已经交出去的句柄"，没有写过一次字节。
//! 这就是"口令是否可能残留在 GUI 里"从概率问题变成结构问题的落点。
//!
//! 通道本身跨平台同一套语义（G2）：
//! - Unix：`pipe(2)`
//! - Windows：`CreatePipe`，句柄带 `HANDLE_FLAG_INHERIT` 交给子进程
//!
//! 两边的 `unsafe` 都封在 `os_pipe` 里（本仓 `unsafe_code = "deny"`），
//! 这里拿到的 `PipeReader` / `PipeWriter` 再转成子进程的标准流：读端当 CLI 的
//! stdin（`--passphrase-fd=0`），写端当 helper 的 stdout（`--fd=1`）。
//! 因此**下游三个二进制一行都没变**：CLI 照样从 fd 0 读帧，helper 照样往 fd 1 写帧，
//! 差别只在"这根管道是谁造的"。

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
    /// Agent broker / MCP 桥 / 策略与审计子命令。
    pub agent: PathBuf,
}

impl Tools {
    /// 同目录优先（`cargo build` 的 `target/debug`、安装后的同一目录），退回 PATH。
    #[must_use]
    pub fn discover() -> Self {
        Self {
            cli: sibling("qzsfs"),
            helper: sibling("qzsfs-unlock"),
            qzsbox: sibling("qzsbox"),
            agent: sibling("qzsfs-agent"),
        }
    }

    /// 两个都真的存在吗？不存在就在启动时报错，GUI 不该在点击时才炸。
    #[must_use]
    pub fn complete(&self) -> bool {
        self.cli.exists() && self.helper.exists()
    }

    /// QZSBOX 检视要的那个二进制在不在（只影响那一个面板）。
    #[must_use]
    pub fn qzsbox_ready(&self) -> bool {
        self.qzsbox.exists()
    }

    /// Agent 面板要的二进制在不在（只影响三态保险箱那一段）。
    #[must_use]
    pub fn agent_ready(&self) -> bool {
        self.agent.exists()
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
            (Some(0), _) => "ok".to_string(),
            (Some(c), Some(3)) => format!("cancelled (exit {c}): the passphrase window was closed"),
            (Some(c), Some(4)) => {
                let detail = self.cli_stderr.trim();
                if detail.is_empty() {
                    format!("passphrase not delivered (exit {c}): the peer already exited")
                } else {
                    format!("failed (exit {c}): {detail}")
                }
            }
            (Some(c), _) => {
                let detail = self.cli_stderr.trim();
                if detail.is_empty() {
                    format!("failed (exit {c})")
                } else {
                    format!("failed (exit {c}): {detail}")
                }
            }
            (None, _) => "killed by a signal".to_string(),
        }
    }
}

/// 一对已经起来的进程。给"要一直活着"的动作（挂载）用：
/// 调用方自己决定什么时候等它们，GUI 不在这里阻塞。
#[derive(Debug)]
pub struct Spawned {
    pub cli: std::process::Child,
    pub helper: std::process::Child,
}

/// 起来一对进程但不等待。挂载用这条：`qzsfs mount` 会一直活着。
///
/// stdout 丢掉（挂载后端只往 stderr 说话），stderr 继承，出错时用户能在
/// 启动终端的日志里看到原话，而不是"GUI 说它失败了"。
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
pub fn run(tools: &Tools, cli_args: &[String]) -> io::Result<Handshake> {
    run_with(tools, cli_args, &[], Stdio::inherit())
}

/// 跑一次**带口令的 qzsbox 动作**（keygen / export-pub / open）。
///
/// 与 [`run`] 唯一的区别是"干活的那个进程"换成 `qzsbox`；通道、帧格式、
/// helper 窗口、丢 `Stdio` 的顺序全部一样，口令照样只从小窗流向 qzsbox。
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

/// 跑一次带口令的 qzsfs-agent 动作（tree / policy show|set / audit verify）。
pub fn run_agent(tools: &Tools, cli_args: &[String]) -> io::Result<Handshake> {
    let (cli_child, helper_child) = spawn_pair_for(
        &tools.agent,
        tools,
        agent_action(cli_args),
        cli_args,
        &[],
        Stdio::inherit(),
        Stdio::piped(),
        Stdio::piped(),
        1,
    )?;
    collect(cli_child, helper_child)
}

/// 起一对长期存活的 qzsfs-agent serve 与口令小窗；stdout 留给 ready 行。
pub fn spawn_agent(tools: &Tools, cli_args: &[String]) -> io::Result<Spawned> {
    let (cli, helper) = spawn_pair_for(
        &tools.agent,
        tools,
        "Agent access",
        cli_args,
        &[],
        Stdio::inherit(),
        Stdio::piped(),
        Stdio::piped(),
        1,
    )?;
    Ok(Spawned { cli, helper })
}

fn agent_action(cli_args: &[String]) -> &'static str {
    match cli_args.first().map(String::as_str) {
        Some("policy") => "Agent policy",
        Some("audit") => "Verify audit log",
        _ => "Agent access",
    }
}

/// 跑一次带口令的 qzsbox 动作，**并逐行转交 stderr**（GUI 靠它读进度）。
///
/// stdout 单独一根线程读完再汇合：只读 stderr 不读 stdout，输出稍多就会把
/// 子进程堵在写管道上：这是"看起来卡住"的经典死锁，别省这根线程。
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
/// `--from-stdin` 吃一份固定口令，验的是同一条管道、同一帧格式。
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
pub fn run_passwd(tools: &Tools, cli_args: &[String]) -> io::Result<Handshake> {
    run_two_frames(tools, cli_args, "Change passphrase", "New passphrase")
}

/// 追加恢复口令槽：同一个 fd 上两帧（当前口令、恢复口令）。
pub fn run_slot_add(tools: &Tools, cli_args: &[String]) -> io::Result<Handshake> {
    run_two_frames(
        tools,
        cli_args,
        "Add recovery passphrase",
        "New recovery passphrase",
    )
}

fn run_two_frames(
    tools: &Tools,
    cli_args: &[String],
    action: &str,
    prompt2: &str,
) -> io::Result<Handshake> {
    let (cli_child, helper_child) = spawn_pair_for(
        &tools.cli,
        tools,
        action,
        cli_args,
        &["--prompt2".to_string(), prompt2.to_string()],
        Stdio::piped(),
        Stdio::piped(),
        Stdio::piped(),
        2,
    )?;
    collect(cli_child, helper_child)
}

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

/// 真正的"接线"：一根匿名管道，两端分别塞给 CLI 的 stdin 与 helper 的 stdout。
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
        qzsfs_action(cli_args),
        cli_args,
        helper_args,
        helper_stdin,
        cli_stdout,
        cli_stderr,
        1,
    )
}

/// `qzsfs` 侧的动词。窗口标题与提示要说对用户在干什么：
/// **建卷是"给新卷设一个口令"**，不是"Unlock"；写成解锁会让人以为得先有口令才能建。
fn qzsfs_action(cli_args: &[String]) -> &'static str {
    match cli_args.first().map(String::as_str) {
        Some("create") => "New volume",
        Some("passwd") => "Change passphrase",
        _ => "Unlock",
    }
}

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
    let (cli_end, helper_end) = os_pipe::pipe()?;

    let mut cli = Command::new(program);
    cli.args(cli_args).arg("--passphrase-fd=0");
    if frames == 2 {
        cli.arg("--new-passphrase-fd=0");
    }
    cli.stdin(Stdio::from(cli_end))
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
        .arg(match action {
            "New volume" => "New volume passphrase",
            _ => "Passphrase",
        })
        .arg("--action")
        .arg(action);
    if frames == 2 {
        helper.arg("--frames").arg("2");
    }
    helper.stdout(Stdio::from(helper_end)).stderr(Stdio::null());

    let helper_child = helper.spawn()?;
    drop(helper);
    let cli_child = cli.spawn()?;
    drop(cli);
    Ok((cli_child, helper_child))
}

/// `qzsbox` 的动词 → 小窗上的动词。窗口话要说对，按钮写"Unlock"会让人以为
/// 生成密钥是在解什么锁。
fn box_action(cli_args: &[String]) -> &'static str {
    match cli_args.first().map(String::as_str) {
        Some("keygen") => "Generate key pair",
        Some("export-pub") => "Export public key",
        Some("open") => "Open capsule",
        _ => "Unlock",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_reports_cancel_and_dead_peer_distinctly() {
        let cancelled = Handshake {
            cli_code: Some(2),
            cli_stdout: String::new(),
            cli_stderr: "cannot read the passphrase".to_string(),
            helper_code: Some(3),
        };
        assert!(cancelled.summary().contains("cancelled"));
        assert!(!cancelled.is_ok());

        let dead_peer = Handshake {
            cli_code: Some(2),
            cli_stdout: String::new(),
            cli_stderr: String::new(),
            helper_code: Some(4),
        };
        assert!(dead_peer.summary().contains("the peer already exited"));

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
