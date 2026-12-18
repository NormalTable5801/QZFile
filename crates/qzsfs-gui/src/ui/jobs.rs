// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 后台作业：起一条 `qzsbox` / 握手动作，回来后把结果落到状态上。

use eframe::egui;
use std::time::{Duration, Instant};

use qzsfs_gui::handshake::Tools;
use qzsfs_gui::state::{Job, JobOutcome, VolumeView, strip_path_quotes};

use super::Gui;
use super::util::{DropTarget, classify_drop, head_magic};

impl Gui {
    /// 收尾：把作业结果落到状态上。判据都在 `App::apply_*` 里，这里只做搬运。
    pub(crate) fn apply_job(&mut self, done: Result<JobOutcome, String>) {
        match done {
            Err(e) => self.app.notice = Some((false, e)),
            Ok(JobOutcome::Unlocked(idx, res)) => match res {
                Ok(view) => {
                    self.app.apply_unlocked(idx, view);
                    self.last_fsck = None;
                }
                Err(e) => self.app.note(false, e),
            },
            Ok(JobOutcome::Passwd(idx, res)) => match res {
                Ok(()) => {
                    let path = self.app.volumes.get(idx).map(|v| v.path.clone());
                    if let Some(v) = self.app.volumes.get_mut(idx) {
                        v.lock();
                    }
                    self.last_fsck = None;
                    if let Some(p) = &path {
                        self.app
                            .log
                            .push(format!("change passphrase {}", p.display()));
                    }
                    let mounted = path.as_deref().is_some_and(|p| self.mounted_here(p));
                    self.app.note(
                        true,
                        if mounted {
                            "passphrase changed; the current mount still uses the old one, remount to apply it"
                        } else {
                            "passphrase changed; the old one no longer works, unlock again"
                        },
                    );
                }
                Err(e) => self.app.note(false, e),
            },
            Ok(JobOutcome::Fscked(idx, res)) => match res {
                Ok(r) => {
                    let path = self.app.volumes.get(idx).map(|v| v.path.clone());
                    self.app.apply_fsck(idx, r.clone());
                    self.last_fsck = path.map(|p| (p, r));
                }
                Err(e) => self.app.note(false, e),
            },
            Ok(JobOutcome::Created { cli, res }) => match res {
                Ok(view) => {
                    self.app.apply_created(&cli, view);
                    let idx = self.app.volumes.len().saturating_sub(1);
                    self.select(Some(idx));
                    self.app.note(
                        true,
                        "volume created; back up the image and add a recovery passphrase",
                    );
                }
                Err(e) => self.app.note(false, e),
            },
            Ok(JobOutcome::Boxed {
                what,
                ok,
                stdout,
                stderr,
            }) => self.on_boxed(&what, ok, &stdout, &stderr),
            Ok(JobOutcome::AgentLoaded(idx, res)) => match res {
                Ok(tree) => {
                    self.agent_idx = Some(idx);
                    self.agent_policy = Some(tree.policy.clone());
                    self.agent_tree = Some(tree);
                    self.agent_dirty = false;
                    self.agent_audit_at = Instant::now() - Duration::from_secs(5);
                    self.app.note(true, "agent tree and policy loaded");
                }
                Err(e) => self.app.note(false, e),
            },
            Ok(JobOutcome::AgentSaved(idx, res)) => match res {
                Ok(()) => {
                    if let (Some(tree), Some(policy)) = (&mut self.agent_tree, &self.agent_policy) {
                        tree.policy = policy.clone();
                    }
                    self.agent_dirty = false;
                    let path = self
                        .app
                        .volumes
                        .get(idx)
                        .map(|v| v.path.display().to_string())
                        .unwrap_or_default();
                    self.app.log.push(format!("agent policy saved {path}"));
                    self.app.note(
                        true,
                        "policy saved; it takes effect on the next agent session",
                    );
                }
                Err(e) => self.app.note(false, e),
            },
            Ok(JobOutcome::SlotAdded(idx, res)) => self.on_slot_added(idx, res),
            Ok(JobOutcome::AgentVerified(idx, res)) => self.on_agent_verified(idx, res),
        }
    }

    /// 审计链校验结果：成功时把原话挂到对应卷名下显示。
    fn on_agent_verified(&mut self, idx: usize, res: Result<String, String>) {
        let path = self.app.volumes.get(idx).map(|v| v.path.clone());
        match res {
            Ok(text) => {
                if let Some(p) = path {
                    self.agent_verified = Some((p, text));
                }
                self.app.note(true, "audit chain verified");
            }
            Err(e) => self.app.note(false, e),
        }
    }

    /// 追加恢复口令的结果：重新读明文头刷新槽表，提示分开备份。
    fn on_slot_added(&mut self, idx: usize, res: Result<(), String>) {
        match res {
            Ok(()) => {
                let path = self.app.volumes.get(idx).map(|v| v.path.clone());
                if let Some(p) = &path {
                    if let Ok(view) = VolumeView::open(p)
                        && let Some(v) = self.app.volumes.get_mut(idx)
                    {
                        v.slots = view.slots;
                        v.header = view.header;
                    }
                    self.app
                        .log
                        .push(format!("recovery passphrase added to {}", p.display()));
                }
                self.app.note(
                    true,
                    "recovery passphrase added; store it somewhere separate from the original",
                );
            }
            Err(e) => self.app.note(false, e),
        }
    }

    /// QZSBOX 动作回来了：导公钥要把公钥挂到导它的私钥名下，其余动作只留一段原话。
    fn on_boxed(&mut self, what: &str, ok: bool, stdout: &str, stderr: &str) {
        self.app.log.push(format!("qzsbox {what}"));
        if ok && what == "Export public key" {
            let key = self
                .box_pub_pending
                .take()
                .unwrap_or_else(|| strip_path_quotes(&self.box_key).to_string());
            self.box_pub = Some((key, stdout.trim().to_string()));
            let hint = stderr.trim();
            self.box_msg = (!hint.is_empty()).then(|| hint.to_string());
            self.app
                .note(true, "public key exported (see the box below)");
            return;
        }
        if ok && what == "Generate key pair" {
            self.box_pub = None;
            self.box_pub_pending = None;
        }
        let text = if ok {
            let mut both = stdout.trim().to_string();
            let err = stderr.trim();
            if !err.is_empty() {
                both.push('\n');
                both.push_str(err);
            }
            both
        } else {
            let err = stderr.trim();
            if err.is_empty() {
                stdout.trim().to_string()
            } else {
                err.to_string()
            }
        };
        self.box_msg = Some(text);
        self.app.note(
            ok,
            if ok {
                format!("qzsbox {what} finished")
            } else {
                format!("qzsbox {what} failed")
            },
        );
    }

    /// 拖文件进窗口：先看头 8 字节的 magic，再看扩展名，归到对应的位置。
    ///
    /// 只认第一个文件：这是一次"填一格"的交互，不是批量队列。
    /// `.bin` 既是卷镜像的推荐后缀（建卷框自己就提示 `D:\vault.bin`），也可能是胶囊，
    /// 所以不能只看后缀：拖一个卷进来就当卷打开，别往"开封"框里塞。
    pub(crate) fn accept_dropped(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        let Some(path) = dropped.first().map(|f| f.path().to_path_buf()) else {
            return;
        };
        let shown = path.display().to_string();
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());

        let mut log_drop = true;
        match classify_drop(&path, self.box_key.trim().is_empty(), head_magic(&path)) {
            DropTarget::Volume => {
                log_drop = false;
                match self.app.add_volume(&path) {
                    Ok(idx) => self.select(Some(idx)),
                    Err(e) => self.app.note(false, e),
                }
            }
            DropTarget::Capsule => {
                self.box_open_in.clone_from(&shown);
                self.qzsbox_path.clone_from(&shown);
                self.app.notice =
                    Some((true, format!("placed in {name}: ready to open or inspect")));
            }
            DropTarget::RecipientPub => {
                self.box_seal_to.clone_from(&shown);
                self.app.notice = Some((true, format!("recipient public key: {name}")));
            }
            DropTarget::PrivateKey => {
                self.box_key.clone_from(&shown);
                self.app.notice = Some((true, format!("private key: {name}")));
            }
            DropTarget::Plaintext => {
                self.box_seal_in.clone_from(&shown);
                self.app.notice = Some((true, format!("plaintext: {name}")));
            }
        }
        if log_drop {
            self.app.log.push(format!("dropped {shown}"));
        }
    }

    /// 输出已存在且没勾"覆盖"？带口令的动作要先拦下来：`qzsbox` 会**先**撞
    /// 冲突退出，而小窗已经在等人输口令，用户只会看到一个永远不动的窗口。
    pub(crate) fn out_blocked(&self, path: &str) -> bool {
        !self.box_force && std::path::Path::new(path).exists()
    }

    /// 起一条 QZSBOX 动作。`needs_pass` 决定走不走小窗（H4 握手）还是直接跑。
    pub(crate) fn start_box(&mut self, what: &str, args: Vec<String>, needs_pass: bool) {
        if self.job.is_some() {
            self.app.notice = Some((false, "the previous action is still running".to_string()));
            return;
        }
        let tools = self.tools.clone();
        let label = what.to_string();
        let mut args = args;
        if matches!(args.first().map(String::as_str), Some("seal" | "open")) {
            args.push("--progress=jsonl".to_string());
        }

        let job = Job::spawn_tracked(label.clone(), move |progress| {
            let mut notes = String::new();
            let mut on_line = |line: &str| {
                if let Some((done, total)) = parse_progress_line(line) {
                    progress.set(done, total);
                } else if !line.trim().is_empty() {
                    notes.push_str(line);
                    notes.push('\n');
                }
            };

            let outcome: std::io::Result<(bool, String, String)> = if needs_pass {
                qzsfs_gui::handshake::run_box_lines(&tools, &args, &mut on_line)
                    .map(|h| (h.is_ok(), h.cli_stdout, h.cli_stderr))
            } else {
                run_qzsbox_lines(&tools.qzsbox, &args, &mut on_line)
            };
            let strip_progress = |s: String| -> String {
                s.lines()
                    .filter(|l| parse_progress_line(l).is_none())
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            match outcome {
                Ok((ok, stdout, stderr)) => JobOutcome::Boxed {
                    what: label,
                    ok,
                    stdout,
                    stderr: strip_progress(stderr),
                },
                Err(e) => JobOutcome::Boxed {
                    what: label,
                    ok: false,
                    stdout: String::new(),
                    stderr: format!("cannot start qzsbox: {e}"),
                },
            }
        });
        self.job = Some(job);
        self.app.log.push(format!("qzsbox {} started", what));
    }
}

/// `{"t":"progress","done":N,"total":M}` → `(N, M)`；别的行返回 `None`。
///
/// 手写解析而不是拉 `serde_json`：这一行只有三个字段，而且**必须容忍**
/// 残行：宁可静默跳过，也不要为一个进度数字 panic。
pub(crate) fn parse_progress_line(line: &str) -> Option<(u64, u64)> {
    let line = line.trim();
    if !line.starts_with('{') || !line.contains("\"t\":\"progress\"") {
        return None;
    }
    let field = |key: &str| -> Option<u64> {
        let at = line.find(key)? + key.len();
        let rest = line[at..].trim_start_matches([':', ' ']);
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..end].parse().ok()
    };
    Some((field("\"done\":")?, field("\"total\":")?))
}

/// 不需要口令的子进程：起、逐行读 stderr、等退出。
///
/// 与 `handshake::run_box_lines` 的唯一区别是没有 helper、没有 fd 通道。
/// 纪律一样：stdout 也要有线程读，否则管道写满就卡死。
pub(crate) fn run_qzsbox_lines(
    program: &std::path::Path,
    args: &[String],
    on_line: &mut dyn FnMut(&str),
) -> std::io::Result<(bool, String, String)> {
    use std::io::BufRead;

    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;

    let mut stdout_pipe = child.stdout.take();
    let out_thread = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(pipe) = stdout_pipe.as_mut() {
            let _ = std::io::Read::read_to_string(pipe, &mut text);
        }
        text
    });

    let mut notes = String::new();
    if let Some(pipe) = child.stderr.take() {
        for line in std::io::BufReader::new(pipe).lines().map_while(Result::ok) {
            if parse_progress_line(&line).is_none() && !line.trim().is_empty() {
                notes.push_str(&line);
                notes.push('\n');
            }
            on_line(&line);
        }
    }
    let status = child.wait()?;
    let stdout = out_thread.join().unwrap_or_default();
    let ok = status.success();
    let stderr = if ok {
        notes
    } else if notes.trim().is_empty() {
        format!("exit code {:?}", status.code())
    } else {
        notes
    };
    Ok((ok, stdout, stderr))
}

/// 跑 `qzsbox inspect --json`。这条命令不碰密钥、耗时在毫秒级，
/// 所以可以就地跑；凡是"可能要等 KDF"的动作都不许这么干（见 `Job`）。
pub(crate) fn run_qzsbox_inspect(tools: &Tools, path: &str) -> Result<String, String> {
    let bin = &tools.qzsbox;
    let out = std::process::Command::new(bin)
        .args(["inspect", path, "--json"])
        .output()
        .map_err(|e| format!("cannot start {}: {e}", bin.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "qzsbox exit {:?}: {}",
            out.status.code(),
            err.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
