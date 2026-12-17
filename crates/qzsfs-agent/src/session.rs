// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! Broker 会话登记：让 `qzsfs-agent mcp` 发现正在运行的 broker。
//!
//! 文件名 `<session>.agent.json`，与挂载会话的 `<id>.json` 分开；即使被
//! `qzsfs-control::list_sessions` 扫到，也因字段不同而解析失败并被跳过。

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{AgentError, AgentResult};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSession {
    pub session: String,
    /// `Listener::path()` 的字符串形式：Unix 上是 socket 文件，Windows 上是完整管道名。
    pub socket: String,
    pub pid: u32,
    pub image_uuid: String,
    pub started_at: u64,
}

pub fn session_file(dir: &Path, session: &str) -> PathBuf {
    dir.join(format!("{session}.agent.json"))
}

pub fn write_session(dir: &Path, info: &AgentSession) -> AgentResult<()> {
    fs::create_dir_all(dir)?;
    let final_path = session_file(dir, &info.session);
    let tmp = dir.join(format!(".{}.agent.json.tmp", info.session));
    let body = serde_json::to_vec(&info)
        .map_err(|e| AgentError::Invalid(format!("serializing agent session failed: {e}")))?;
    fs::write(&tmp, body)?;
    fs::rename(&tmp, &final_path)?;
    Ok(())
}

pub fn remove_session(dir: &Path, session: &str) {
    let _ = fs::remove_file(session_file(dir, session));
}

/// 列出登记的 broker 会话，最新启动的在前。坏文件跳过。
#[must_use]
pub fn discover(dir: &Path, filter_session: Option<&str>) -> Vec<AgentSession> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<AgentSession> = entries
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(".agent.json"))
        })
        .filter_map(|e| fs::read(e.path()).ok())
        .filter_map(|bytes| serde_json::from_slice::<AgentSession>(&bytes).ok())
        .filter(|s| filter_session.is_none_or(|want| s.session == want))
        .collect();
    out.sort_by(|a, b| b.started_at.cmp(&a.started_at).then(b.pid.cmp(&a.pid)));
    out
}
