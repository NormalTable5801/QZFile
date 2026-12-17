// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 审计日志：追加 JSONL + HMAC 链 + 封存锚点。
//!
//! 每行去掉 `mac` 后的字节与上一行的 MAC 一起算 `HMAC-SHA256(k_audit, ...)`；
//! `k_audit = HKDF(DEK, image_uuid, "qzsfs:v1:agent-audit")`。锚点用同一把密钥封存，
//! 记住最新 `seq` 与 `mac`：删掉日志末尾几行会和锚点对不上。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use qzsfs_core::Volume;
use qzsfs_crypto::Key;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::store::{anchor_path, audit_path, hex, unhex, write_replacing};
use crate::{AgentError, AgentResult, sealed};

pub const AUDIT_INFO: &[u8] = b"qzsfs:v1:agent-audit";
const ANCHOR_MAGIC: &[u8] = b"QZAA1";

type HmacSha256 = Hmac<Sha256>;

/// 一行事件的固定字段（不含 `mac`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Line {
    pub seq: u64,
    pub ts: u64,
    pub session: String,
    pub op: String,
    pub path: String,
    pub bytes: u64,
    pub result: String,
    pub reason: Option<String>,
    pub prev_mac: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Anchor {
    seq: u64,
    mac: String,
}

/// 校验成功的汇总。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub events: u64,
    pub last_seq: u64,
}

/// 正在追加的日志句柄。
#[derive(Debug)]
pub struct AuditLog {
    path: PathBuf,
    anchor: PathBuf,
    key: Key,
    session: String,
    seq: u64,
    mac: [u8; 32],
}

impl AuditLog {
    /// 打开已有日志（先验链与锚点）或开始一条新日志。
    pub fn open(vol: &Volume, dir: &Path, session: &str) -> AgentResult<Self> {
        let key = vol.subkey(AUDIT_INFO);
        let path = audit_path(dir, &vol.image_uuid);
        let anchor = anchor_path(dir, &vol.image_uuid);
        let log_exists = path.exists();
        let anchor_exists = anchor.exists();
        let (seq, mac) = match (log_exists, anchor_exists) {
            (false, false) => (0u64, [0u8; 32]),
            (false, true) => {
                return Err(AgentError::Audit(format!(
                    "audit log is missing while its anchor exists: {}",
                    path.display()
                )));
            }
            (true, false) => {
                return Err(AgentError::Audit(format!(
                    "audit anchor is missing: {}",
                    anchor.display()
                )));
            }
            (true, true) => {
                let text = fs::read_to_string(&path)?;
                let (events, last_seq, last_mac) = verify_text(&key, &text)?;
                let anchor_bytes = fs::read(&anchor)?;
                let anchor_plain = sealed::open(&key, ANCHOR_MAGIC, &anchor_bytes)?;
                let stored: Anchor = serde_json::from_slice(&anchor_plain).map_err(|e| {
                    AgentError::Audit(format!("audit anchor is not valid JSON: {e}"))
                })?;
                if stored.seq != last_seq || stored.mac != hex(&last_mac) {
                    return Err(AgentError::Audit(format!(
                        "audit log tail does not match its anchor (log: seq {last_seq}, anchor: seq {}; {events} lines read)",
                        stored.seq
                    )));
                }
                (last_seq, last_mac)
            }
        };
        Ok(Self {
            path,
            anchor,
            key,
            session: session.to_string(),
            seq,
            mac,
        })
    }

    /// 追加一行并把锚点推到最新。先落盘再返回，写失败由调用方拒绝本次调用。
    pub fn append(
        &mut self,
        op: &str,
        path: &str,
        bytes: u64,
        allowed: bool,
        reason: Option<&str>,
    ) -> AgentResult<()> {
        let seq = self.seq + 1;
        let line = Line {
            seq,
            ts: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            session: self.session.clone(),
            op: op.to_string(),
            path: path.to_string(),
            bytes,
            result: if allowed { "allow" } else { "deny" }.to_string(),
            reason: reason.map(str::to_string),
            prev_mac: hex(&self.mac),
        };
        let base = serde_json::to_string(&line)
            .map_err(|e| AgentError::Audit(format!("serializing audit line failed: {e}")))?;
        let mac = compute_mac(&self.key, &self.mac, base.as_bytes())?;
        let body = &base[..base.len().saturating_sub(1)];
        let full = format!("{body},\"mac\":\"{}\"}}\n", hex(&mac));

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(full.as_bytes())?;
        file.sync_all()?;

        let anchor = Anchor {
            seq,
            mac: hex(&mac),
        };
        let anchor_plain = serde_json::to_vec(&anchor)
            .map_err(|e| AgentError::Audit(format!("serializing audit anchor failed: {e}")))?;
        let sealed = sealed::seal(&self.key, ANCHOR_MAGIC, &anchor_plain)?;
        write_replacing(&self.anchor, &sealed)?;

        self.seq = seq;
        self.mac = mac;
        Ok(())
    }

    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.seq
    }
}

fn compute_mac(key: &Key, prev: &[u8; 32], base: &[u8]) -> AgentResult<[u8; 32]> {
    let mut hmac = HmacSha256::new_from_slice(key.as_bytes())
        .map_err(|_| AgentError::Crypto("HMAC key length is invalid".into()))?;
    hmac.update(prev);
    hmac.update(base);
    Ok(hmac.finalize().into_bytes().into())
}

/// 逐行验链；返回（行数，最后一行的 seq，最后一行的 MAC 原始字节）。
fn verify_text(key: &Key, text: &str) -> AgentResult<(u64, u64, [u8; 32])> {
    let mut prev = [0u8; 32];
    let mut last_seq = 0u64;
    let mut count = 0u64;
    for (idx, raw) in text.lines().enumerate() {
        let no = idx + 1;
        if raw.is_empty() {
            return Err(AgentError::Audit(format!("audit line {no} is empty")));
        }
        let marker = ",\"mac\":\"";
        let Some(pos) = raw.rfind(marker) else {
            return Err(AgentError::Audit(format!(
                "audit line {no} has no mac field"
            )));
        };
        if !raw.ends_with("\"}") {
            return Err(AgentError::Audit(format!(
                "audit line {no} has a malformed mac field"
            )));
        }
        let mac_hex = &raw[pos + marker.len()..raw.len() - 2];
        let mac_bytes = unhex(mac_hex)
            .filter(|b| b.len() == 32)
            .ok_or_else(|| AgentError::Audit(format!("audit line {no} has a bad mac hex")))?;
        let base = format!("{}}}", &raw[..pos]);
        let line: Line = serde_json::from_str(&base)
            .map_err(|e| AgentError::Audit(format!("audit line {no} is not valid JSON: {e}")))?;
        if line.seq != count + 1 {
            return Err(AgentError::Audit(format!(
                "audit line {no} has seq {} where {} was expected",
                line.seq,
                count + 1
            )));
        }
        if line.prev_mac != hex(&prev) {
            return Err(AgentError::Audit(format!(
                "audit line {no} prev_mac does not match the previous line"
            )));
        }
        let mut hmac = HmacSha256::new_from_slice(key.as_bytes())
            .map_err(|_| AgentError::Crypto("HMAC key length is invalid".into()))?;
        hmac.update(&prev);
        hmac.update(base.as_bytes());
        if hmac.verify_slice(&mac_bytes).is_err() {
            return Err(AgentError::Audit(format!(
                "audit line {no} failed its MAC check"
            )));
        }
        prev.copy_from_slice(&mac_bytes);
        last_seq = line.seq;
        count += 1;
    }
    Ok((count, last_seq, prev))
}

/// 独立校验一个镜像的审计日志与锚点（`qzsfs-agent audit verify`）。
pub fn verify(vol: &Volume, dir: &Path) -> AgentResult<VerifyReport> {
    let key = vol.subkey(AUDIT_INFO);
    let path = audit_path(dir, &vol.image_uuid);
    let anchor = anchor_path(dir, &vol.image_uuid);
    let text = fs::read_to_string(&path).map_err(|e| {
        AgentError::Invalid(format!(
            "no audit log for this image at {}: {e}",
            path.display()
        ))
    })?;
    let (events, last_seq, last_mac) = verify_text(&key, &text)?;
    let anchor_bytes = fs::read(&anchor).map_err(|e| {
        AgentError::Audit(format!(
            "audit anchor is missing at {}: {e}",
            anchor.display()
        ))
    })?;
    let anchor_plain = sealed::open(&key, ANCHOR_MAGIC, &anchor_bytes)?;
    let stored: Anchor = serde_json::from_slice(&anchor_plain)
        .map_err(|e| AgentError::Audit(format!("audit anchor is not valid JSON: {e}")))?;
    if stored.seq != last_seq || stored.mac != hex(&last_mac) {
        return Err(AgentError::Audit(format!(
            "audit log tail does not match its anchor (log: seq {last_seq}, anchor: seq {})",
            stored.seq
        )));
    }
    Ok(VerifyReport { events, last_seq })
}
