// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! Agent 宿主侧文件的存放位置与小工具。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::{AgentError, AgentResult};

/// 宿主侧 Agent 数据目录（策略、审计日志、锚点）。
///
/// 顺序：`QZFILE_AGENT_DIR` → Windows `%APPDATA%\QZFile\agent` →
/// `$XDG_DATA_HOME/qzfile/agent` → `~/.local/share/qzfile/agent`。
pub fn agent_dir() -> AgentResult<PathBuf> {
    if let Some(dir) = std::env::var_os("QZFILE_AGENT_DIR")
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir));
    }
    if cfg!(windows)
        && let Some(dir) = std::env::var_os("APPDATA")
        && !dir.is_empty()
    {
        return Ok(Path::new(&dir).join("QZFile").join("agent"));
    }
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME")
        && !dir.is_empty()
    {
        return Ok(Path::new(&dir).join("qzfile").join("agent"));
    }
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| AgentError::Invalid("cannot locate the agent data directory".into()))?;
    Ok(Path::new(&home)
        .join(".local")
        .join("share")
        .join("qzfile")
        .join("agent"))
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

pub fn policy_path(dir: &Path, image_uuid: &[u8; 16]) -> PathBuf {
    dir.join(format!("{}.policy", hex(image_uuid)))
}

pub fn audit_path(dir: &Path, image_uuid: &[u8; 16]) -> PathBuf {
    dir.join(format!("{}.audit.jsonl", hex(image_uuid)))
}

pub fn anchor_path(dir: &Path, image_uuid: &[u8; 16]) -> PathBuf {
    dir.join(format!("{}.audit.anchor", hex(image_uuid)))
}

/// 覆盖写一个小文件：先写同目录临时文件，再替换目标。
pub fn write_replacing(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(windows)]
    {
        if path.exists() {
            fs::remove_file(path)?;
        }
    }
    fs::rename(&tmp, path)
}
