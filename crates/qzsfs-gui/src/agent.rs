// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 三态保险箱的 GUI 侧模型：策略文档、目录树、审计事件、访问着色。
//!
//! 这里不接触密钥：策略与目录树都来自 qzsfs-agent tree 子进程的 JSON，
//! 策略保存交给 qzsfs-agent policy set；GUI 只编辑这份 JSON 文档。
//! 审计日志在宿主侧是明文 JSONL（带 MAC 链），GUI 只读展示，校验交给
//! qzsfs-agent audit verify 子进程。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

fn default_version() -> u32 {
    1
}

/// 与 qzsfs-agent 策略 JSON 对应的文档模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDoc {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub rules: BTreeMap<String, PolicyRule>,
}

impl Default for PolicyDoc {
    fn default() -> Self {
        Self {
            version: 1,
            rules: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub granularity: Granularity,
    #[serde(default)]
    pub allow_overwrite: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Granularity {
    Read,
    WriteOnly,
    Rw,
}

impl PolicyDoc {
    pub fn parse(text: &str) -> Result<Self, String> {
        serde_json::from_str(text).map_err(|e| format!("policy JSON: {e}"))
    }

    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| format!("policy JSON: {e}"))
    }

    #[must_use]
    pub fn rule_for(&self, path: &str) -> Option<&PolicyRule> {
        self.rules.get(&path.to_ascii_lowercase())
    }

    pub fn set_rule(
        &mut self,
        path: &str,
        granularity: Option<Granularity>,
        allow_overwrite: bool,
    ) {
        let key = path.to_ascii_lowercase();
        match granularity {
            None => {
                self.rules.remove(&key);
            }
            Some(g) => {
                self.rules.insert(
                    key,
                    PolicyRule {
                        granularity: g,
                        allow_overwrite: g == Granularity::WriteOnly && allow_overwrite,
                    },
                );
            }
        }
    }

    /// 沿祖先找最近规则（与 broker 的继承规则一致）。
    #[must_use]
    pub fn effective(&self, path: &str) -> Option<Granularity> {
        let mut cur = path.to_ascii_lowercase();
        loop {
            if let Some(rule) = self.rules.get(&cur) {
                return Some(rule.granularity);
            }
            if cur == "/" {
                return None;
            }
            match cur.rfind('/') {
                Some(0) => cur = "/".to_string(),
                Some(at) => cur.truncate(at),
                None => return None,
            }
        }
    }

    /// 父级最近规则（用于标“已覆盖父级”）。
    #[must_use]
    pub fn inherited(&self, path: &str) -> Option<Granularity> {
        let folded = path.to_ascii_lowercase();
        if folded == "/" {
            return None;
        }
        let parent = match folded.rfind('/') {
            Some(0) => "/".to_string(),
            Some(at) => folded[..at].to_string(),
            None => "/".to_string(),
        };
        self.effective(&parent)
    }

    /// 与 qzsfs-agent 的路径规范形一致（ASCII 小写、绝对路径）。
    #[must_use]
    pub fn normalize(path: &str) -> String {
        let folded = path.to_ascii_lowercase();
        if folded.len() > 1 && folded.ends_with('/') {
            folded.trim_end_matches('/').to_string()
        } else {
            folded
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TreeDoc {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub image_uuid: String,
    #[serde(default)]
    pub entries: Vec<TreeEntry>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub policy: PolicyDoc,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TreeEntry {
    pub path: String,
    pub kind: String,
    #[serde(default)]
    pub size: u64,
}

impl TreeDoc {
    pub fn parse(text: &str) -> Result<Self, String> {
        let doc: Self = serde_json::from_str(text).map_err(|e| format!("tree JSON: {e}"))?;
        if doc.version != 1 {
            return Err(format!("unsupported tree JSON version {}", doc.version));
        }
        Ok(doc)
    }

    #[must_use]
    pub fn open_files(&self, policy: &PolicyDoc) -> usize {
        self.entries
            .iter()
            .filter(|e| e.kind == "file")
            .filter(|e| {
                matches!(
                    policy.effective(&e.path),
                    Some(Granularity::Read | Granularity::Rw)
                )
            })
            .count()
    }

    #[must_use]
    pub fn write_only_dirs(&self, policy: &PolicyDoc) -> usize {
        self.entries
            .iter()
            .filter(|e| e.kind == "dir")
            .filter(|e| policy.effective(&e.path) == Some(Granularity::WriteOnly))
            .count()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditLine {
    pub seq: u64,
    #[serde(default)]
    pub ts: u64,
    #[serde(default)]
    pub session: String,
    pub op: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub bytes: u64,
    pub result: String,
    #[serde(default)]
    pub reason: Option<String>,
}

impl AuditLine {
    #[must_use]
    pub fn denied(&self) -> bool {
        self.result == "deny"
    }

    #[must_use]
    pub fn is_session_event(&self) -> bool {
        self.op == "session_start" || self.op == "session_end"
    }
}

/// 读审计 JSONL；坏行跳过，不把界面拖崩。
#[must_use]
pub fn parse_audit(text: &str) -> Vec<AuditLine> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<AuditLine>(l).ok())
        .collect()
}

/// 与 qzsfs-agent 相同的宿主数据目录规则。
#[must_use]
pub fn agent_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("QZFILE_AGENT_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    if cfg!(windows)
        && let Some(dir) = std::env::var_os("APPDATA")
        && !dir.is_empty()
    {
        return Path::new(&dir).join("QZFile").join("agent");
    }
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME")
        && !dir.is_empty()
    {
        return Path::new(&dir).join("qzfile").join("agent");
    }
    let home = std::env::var_os("HOME").unwrap_or_default();
    Path::new(&home)
        .join(".local")
        .join("share")
        .join("qzfile")
        .join("agent")
}

#[must_use]
pub fn audit_path(image_uuid: &str) -> PathBuf {
    agent_dir().join(format!("{image_uuid}.audit.jsonl"))
}

#[must_use]
pub fn load_audit(image_uuid: &str) -> Vec<AuditLine> {
    if image_uuid.is_empty() {
        return Vec::new();
    }
    match std::fs::read_to_string(audit_path(image_uuid)) {
        Ok(text) => parse_audit(&text),
        Err(_) => Vec::new(),
    }
}

/// 访问着色标记：红=拒绝，橙=写，蓝=读，灰=开放未触碰，无=未开放。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMark {
    Denied,
    Written,
    Read,
    OpenUntouched,
    Closed,
}

/// 路径（或其子路径）在策略与审计里的访问标记。
#[must_use]
pub fn access_mark(policy: &PolicyDoc, audit: &[AuditLine], path: &str) -> AccessMark {
    let p = policy_norm(path);
    let prefix = format!("{p}/");
    let related = audit.iter().filter(|e| !e.is_session_event()).filter(|e| {
        let ep = policy_norm(&e.path);
        ep == p || ep.starts_with(&prefix)
    });
    let mut mark = AccessMark::Closed;
    for ev in related {
        if ev.denied() {
            mark = AccessMark::Denied;
            break;
        }
        if ev.result == "allow" {
            let next = if ev.op == "write" {
                AccessMark::Written
            } else {
                AccessMark::Read
            };
            if next == AccessMark::Written || mark == AccessMark::Closed {
                mark = next;
            }
        }
    }
    if mark != AccessMark::Closed {
        return mark;
    }
    if policy.effective(&p).is_some() {
        AccessMark::OpenUntouched
    } else {
        AccessMark::Closed
    }
}

fn policy_norm(path: &str) -> String {
    let folded = path.to_ascii_lowercase();
    if folded.len() > 1 {
        folded.trim_end_matches('/').to_string()
    } else {
        folded
    }
}

/// Unix 秒转 HH:MM:SS（UTC；界面只用来排序和定位）。
#[must_use]
pub fn format_ts(ts: u64) -> String {
    let secs = ts % 86_400;
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// 给 MCP 客户端复制的配置片段（stdio，桥自己发现正在运行的 broker 会话）。
#[must_use]
pub fn mcp_config_snippet(agent_bin: &Path) -> String {
    let cmd = agent_bin.display().to_string().replace('\\', "\\\\");
    format!(
        "{{\n  \"mcpServers\": {{\n    \"qzfile\": {{\n      \"command\": \"{cmd}\",\n      \"args\": [\"mcp\"]\n    }}\n  }}\n}}"
    )
}

/// 一条跑着的 Agent broker 会话（qzsfs-agent serve + qzsfs-unlock）。
pub struct AgentJob {
    pub image: PathBuf,
    pub ttl_minutes: u64,
    pub session: Option<String>,
    pub socket: Option<String>,
    started: Instant,
    cli: std::process::Child,
    helper: Option<std::process::Child>,
    ready_rx: std::sync::mpsc::Receiver<String>,
    err_rx: std::sync::mpsc::Receiver<String>,
    err_thread: Option<std::thread::JoinHandle<()>>,
    stderr: String,
    pub last_err: Option<String>,
    pub exit: Option<i32>,
}

impl std::fmt::Debug for AgentJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentJob")
            .field("image", &self.image)
            .field("session", &self.session)
            .field("exit", &self.exit)
            .finish()
    }
}

impl AgentJob {
    /// 起 qzsfs-agent serve <image> --ttl-minutes N，口令由小窗经管道送入。
    pub fn start(
        image: PathBuf,
        ttl_minutes: u64,
        tools: &crate::handshake::Tools,
    ) -> Result<Self, String> {
        use std::io::BufRead;
        if !tools.agent_ready() {
            return Err(format!(
                "cannot find {}: agent sessions are unavailable",
                tools.agent.display()
            ));
        }
        let args = vec![
            "serve".to_string(),
            image.display().to_string(),
            "--ttl-minutes".to_string(),
            ttl_minutes.to_string(),
        ];
        let spawned = crate::handshake::spawn_agent(tools, &args)
            .map_err(|e| format!("cannot start qzsfs-agent: {e}"))?;
        let mut cli = spawned.cli;
        let helper = spawned.helper;
        let stdout = cli.stdout.take().ok_or_else(|| {
            "qzsfs-agent started without a stdout pipe for its ready line".to_string()
        })?;
        let stderr = cli.stderr.take().ok_or_else(|| {
            "qzsfs-agent started without a stderr pipe for error details".to_string()
        })?;
        let (tx, ready_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
            {
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
        let (err_tx, err_rx) = std::sync::mpsc::channel();
        let err_thread = std::thread::spawn(move || {
            for line in std::io::BufReader::new(stderr)
                .lines()
                .map_while(Result::ok)
            {
                if err_tx.send(line).is_err() {
                    return;
                }
            }
        });
        Ok(Self {
            image,
            ttl_minutes,
            session: None,
            socket: None,
            started: Instant::now(),
            cli,
            helper: Some(helper),
            ready_rx,
            err_rx,
            err_thread: Some(err_thread),
            stderr: String::new(),
            last_err: None,
            exit: None,
        })
    }

    pub fn poll(&mut self) {
        while let Ok(line) = self.ready_rx.try_recv() {
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if v.get("ev").and_then(Value::as_str) == Some("ready") {
                self.session = v.get("session").and_then(Value::as_str).map(str::to_string);
                self.socket = v.get("socket").and_then(Value::as_str).map(str::to_string);
            }
        }
        if self.exit.is_none()
            && let Ok(Some(status)) = self.cli.try_wait()
        {
            self.exit = Some(status.code().unwrap_or(-1));
            if let Some(handle) = self.err_thread.take() {
                let _ = handle.join();
            }
            while let Ok(line) = self.err_rx.try_recv() {
                if !self.stderr.is_empty() {
                    self.stderr.push(' ');
                }
                self.stderr.push_str(line.trim());
            }
            if self.session.is_none() {
                let code = self.exit.unwrap_or(-1);
                self.last_err = Some(if self.stderr.is_empty() {
                    format!("agent exited before publishing ready (exit {code})")
                } else {
                    format!(
                        "agent exited before publishing ready (exit {code}): {}",
                        self.stderr
                    )
                });
            }
        }
        if let Some(h) = self.helper.as_mut()
            && matches!(h.try_wait(), Ok(Some(_)))
        {
            self.helper = None;
        }
    }

    #[must_use]
    pub fn active(&self) -> bool {
        self.exit.is_none() && self.session.is_some()
    }

    #[must_use]
    pub fn elapsed_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    #[must_use]
    pub fn remaining_secs(&self) -> u64 {
        self.ttl_minutes
            .saturating_mul(60)
            .saturating_sub(self.elapsed_secs())
    }

    /// 通过 broker IPC 发 stop：先落 session_end 再清钥退出。
    pub fn request_stop(&self) -> bool {
        let Some(socket) = &self.socket else {
            return false;
        };
        let info = qzsfs_control::SessionInfo {
            protocol: qzsfs_control::PROTOCOL,
            session: self.session.clone().unwrap_or_default(),
            image: self.image.display().to_string(),
            mountpoint: String::new(),
            rw: true,
            pid: 0,
            socket: socket.clone(),
            started_at: 0,
        };
        let Ok(mut conn) = qzsfs_control::connect(&info) else {
            return false;
        };
        let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
        if conn
            .send_json(&serde_json::json!({ "cmd": "stop" }))
            .is_err()
        {
            return false;
        }
        matches!(conn.recv_json::<Value>(), Ok(Some(v)) if v["ok"] == true)
    }

    /// 最后手段：杀进程（审计里不会有 session_end）。
    pub fn kill(&mut self) {
        let _ = self.cli.kill();
        if let Some(mut h) = self.helper.take() {
            let _ = h.kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_inheritance_and_override_markers() {
        let mut policy = PolicyDoc::default();
        assert_eq!(policy.effective("/docs/a.md"), None);
        policy.set_rule("/", Some(Granularity::Read), false);
        policy.set_rule("/out", Some(Granularity::WriteOnly), true);
        assert_eq!(policy.effective("/docs/a.md"), Some(Granularity::Read));
        assert_eq!(policy.inherited("/out"), Some(Granularity::Read));
        assert_eq!(policy.effective("/OUT"), Some(Granularity::WriteOnly));
        assert_eq!(
            policy.rule_for("/out"),
            Some(&PolicyRule {
                granularity: Granularity::WriteOnly,
                allow_overwrite: true
            })
        );
        policy.set_rule("/out", None, false);
        assert_eq!(policy.effective("/out"), Some(Granularity::Read));
    }

    #[test]
    fn access_mark_prefers_deny_then_write() {
        let mut policy = PolicyDoc::default();
        policy.set_rule("/docs", Some(Granularity::Rw), false);
        let mut audit = vec![AuditLine {
            seq: 1,
            ts: 1,
            session: "s".to_string(),
            op: "read".to_string(),
            path: "/docs/a".to_string(),
            bytes: 1,
            result: "allow".to_string(),
            reason: None,
        }];
        assert_eq!(access_mark(&policy, &audit, "/docs/a"), AccessMark::Read);
        assert_eq!(
            access_mark(&policy, &[], "/docs/a"),
            AccessMark::OpenUntouched
        );
        assert_eq!(access_mark(&policy, &[], "/other"), AccessMark::Closed);
        audit.push(AuditLine {
            seq: 2,
            ts: 2,
            session: "s".to_string(),
            op: "write".to_string(),
            path: "/docs/a".to_string(),
            bytes: 0,
            result: "allow".to_string(),
            reason: None,
        });
        assert_eq!(access_mark(&policy, &audit, "/docs/a"), AccessMark::Written);
        audit.push(AuditLine {
            seq: 3,
            ts: 3,
            session: "s".to_string(),
            op: "write".to_string(),
            path: "/docs/a".to_string(),
            bytes: 0,
            result: "deny".to_string(),
            reason: Some("denied".to_string()),
        });
        assert_eq!(access_mark(&policy, &audit, "/docs/a"), AccessMark::Denied);
        // 目录聚合子路径。
        assert_eq!(access_mark(&policy, &audit, "/docs"), AccessMark::Denied);
    }

    #[test]
    fn audit_parse_skips_bad_lines_and_tree_parses() {
        let text = r#"
{"seq":1,"ts":60,"session":"s","op":"session_start","path":"","bytes":0,"result":"allow"}
not json
{"seq":2,"ts":61,"session":"s","op":"stat","path":"/a","bytes":0,"result":"allow"}
{"seq":3,"ts":62,"session":"s","op":"write","path":"/b","bytes":4,"result":"deny","reason":"not_open"}
"#;
        let lines = parse_audit(text);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].is_session_event());
        assert!(lines[2].denied());
        assert_eq!(lines[2].reason.as_deref(), Some("not_open"));
        assert_eq!(format_ts(3661), "01:01:01");

        let tree = r#"{"version":1,"image_uuid":"abc","entries":[{"path":"/a.md","kind":"file","size":3}],"truncated":false,"policy":{"version":1,"rules":{}}}"#;
        assert!(TreeDoc::parse(tree).is_ok());
        assert!(TreeDoc::parse(r#"{"version":9}"#).is_err());
        let snippet = mcp_config_snippet(Path::new(r"C:\bin\qzsfs-agent.exe"));
        assert!(snippet.contains("mcpServers"));
        assert!(snippet.contains(r"C:\\bin\\qzsfs-agent.exe"));
        assert!(snippet.contains("\"mcp\""));
    }
}
