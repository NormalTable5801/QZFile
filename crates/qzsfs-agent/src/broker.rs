// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 持有卷的会话：策略判定、配额、TTL、工具调用与审计落盘。

use std::path::Path;
use std::time::{Duration, Instant};

use qzsfs_control::ImageLock;
use qzsfs_core::{MountError, Volume};
use serde::{Deserialize, Serialize};

use crate::audit::AuditLog;
use crate::policy::{DenyReason, Granularity, Op, Policy, Target, normalize_path, split_parent};
use crate::store::hex;
use crate::{AgentError, AgentResult, codec};

pub const DEFAULT_MAX_READ_CHUNK: u64 = 256 * 1024;
pub const DEFAULT_MAX_READ_SESSION: u64 = 8 * 1024 * 1024;
pub const DEFAULT_MAX_WRITE: u64 = 16 * 1024 * 1024;

/// 会话限额；TTL 在 [`Broker::open`] 单独给。
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_read_chunk: u64,
    pub max_read_session: u64,
    pub max_write: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_read_chunk: DEFAULT_MAX_READ_CHUNK,
            max_read_session: DEFAULT_MAX_READ_SESSION,
            max_write: DEFAULT_MAX_WRITE,
        }
    }
}

/// 工具调用。
#[derive(Debug, Clone)]
pub enum ToolCall {
    Stat {
        path: String,
    },
    List {
        path: String,
    },
    Read {
        path: String,
        offset: u64,
        limit: Option<u64>,
    },
    Write {
        path: String,
        content: String,
        encoding: String,
    },
}

impl ToolCall {
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::Stat { .. } => "stat",
            Self::List { .. } => "list",
            Self::Read { .. } => "read",
            Self::Write { .. } => "write",
        }
    }

    pub fn raw_path(&self) -> &str {
        match self {
            Self::Stat { path }
            | Self::List { path }
            | Self::Read { path, .. }
            | Self::Write { path, .. } => path,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryInfo {
    pub name: String,
    pub kind: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum Reply {
    Stat {
        path: String,
        kind: String,
        size: u64,
        mtime: u64,
    },
    List {
        path: String,
        entries: Vec<EntryInfo>,
    },
    Read {
        path: String,
        encoding: String,
        content: String,
        bytes: u64,
        offset: u64,
        total_size: u64,
        eof: bool,
    },
    Write {
        path: String,
        bytes: u64,
        created: bool,
    },
}

/// 工具调用失败：原因码 + 人话。
#[derive(Debug, Clone)]
pub struct ToolError {
    pub reason: DenyReason,
    pub message: String,
}

impl ToolError {
    fn new(reason: DenyReason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }
}

struct ExecErr {
    reason: DenyReason,
    message: String,
    norm_path: Option<String>,
}

impl ExecErr {
    fn new(reason: DenyReason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
            norm_path: None,
        }
    }
    fn at(mut self, path: &str) -> Self {
        self.norm_path = Some(path.to_string());
        self
    }
}

impl std::fmt::Debug for Broker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Broker")
            .field("policy", &self.policy)
            .field("limits", &self.limits)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

/// 持有卷的会话。
pub struct Broker {
    vol: Volume,
    policy: Policy,
    audit: AuditLog,
    limits: Limits,
    deadline: Instant,
    read_used: u64,
    _lock: ImageLock,
}

impl Broker {
    /// 取镜像锁、解锁卷、加载封存策略与审计日志，记 `session_start`。
    pub fn open(
        image: &Path,
        passphrase: &[u8],
        dir: &Path,
        limits: Limits,
        ttl: Duration,
        session: &str,
    ) -> AgentResult<Self> {
        let lock = ImageLock::acquire(image).map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                AgentError::Locked(e.to_string())
            } else {
                AgentError::Io(e)
            }
        })?;
        let vol = Volume::open_rw(image, passphrase)?;
        let policy = Policy::load(&vol, dir)?;
        let mut audit = AuditLog::open(&vol, dir, session)?;
        audit.append(
            "session_start",
            "/",
            0,
            true,
            Some(&format!("ttl_secs={}", ttl.as_secs())),
        )?;
        Ok(Self {
            vol,
            policy,
            audit,
            limits,
            deadline: Instant::now() + ttl,
            read_used: 0,
            _lock: lock,
        })
    }

    #[must_use]
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    #[must_use]
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    #[must_use]
    pub fn image_uuid_hex(&self) -> String {
        hex(&self.vol.image_uuid)
    }

    /// 记 `session_end`；调用方随后 drop broker（卷与密钥一起清零）。
    pub fn stop(&mut self, reason: &str) -> AgentResult<()> {
        self.audit.append("session_end", "/", 0, true, Some(reason))
    }

    /// 执行一次工具调用并落审计（先落审计再返回）。
    pub fn handle(&mut self, call: &ToolCall) -> Result<Reply, ToolError> {
        let op = call.op_name();
        if self.is_expired() {
            let path = sanitize_path(call.raw_path());
            let _ = self
                .audit
                .append(op, &path, 0, false, Some(DenyReason::Expired.as_str()));
            return Err(ToolError::new(DenyReason::Expired, "session expired"));
        }
        match self.exec(call) {
            Ok((reply, bytes, norm_path)) => {
                if let Err(e) = self.audit.append(op, &norm_path, bytes, true, None) {
                    return Err(ToolError::new(
                        DenyReason::IoError,
                        format!("audit write failed: {e}"),
                    ));
                }
                Ok(reply)
            }
            Err(err) => {
                let path = err
                    .norm_path
                    .clone()
                    .unwrap_or_else(|| sanitize_path(call.raw_path()));
                if let Err(e) = self
                    .audit
                    .append(op, &path, 0, false, Some(err.reason.as_str()))
                {
                    return Err(ToolError::new(
                        DenyReason::IoError,
                        format!("audit write failed: {e}"),
                    ));
                }
                Err(ToolError::new(err.reason, err.message))
            }
        }
    }

    fn exec(&mut self, call: &ToolCall) -> Result<(Reply, u64, String), ExecErr> {
        match call {
            ToolCall::Stat { path } => self.exec_stat(path),
            ToolCall::List { path } => self.exec_list(path),
            ToolCall::Read {
                path,
                offset,
                limit,
            } => self.exec_read(path, *offset, *limit),
            ToolCall::Write {
                path,
                content,
                encoding,
            } => self.exec_write(path, content, encoding),
        }
    }

    fn exec_stat(&mut self, raw: &str) -> Result<(Reply, u64, String), ExecErr> {
        let norm = normalize_path(raw).map_err(|r| ExecErr::new(r, "invalid path"))?;
        let resolved = self.vol.resolve(&norm);
        let node = match resolved {
            Ok(ino) => Some(self.vol.read_inode(ino).map_err(core_err)?),
            Err(MountError::NotFound) => None,
            Err(e) => return Err(core_err(e).at(&norm)),
        };
        let exists = node.is_some();
        let is_dir = node.as_ref().is_some_and(|n| !n.is_symlink() && n.is_dir());
        self.policy
            .authorize(&norm, Op::Stat, Target { exists, is_dir })
            .map_err(|r| ExecErr::new(r, "access denied by policy").at(&norm))?;
        let Some(node) = node else {
            return Err(ExecErr::new(DenyReason::NotFound, "no such path").at(&norm));
        };
        if node.is_symlink() {
            return Err(
                ExecErr::new(DenyReason::Symlink, "symbolic links are not exposed").at(&norm),
            );
        }
        let kind = if node.is_dir() { "dir" } else { "file" }.to_string();
        Ok((
            Reply::Stat {
                path: norm.clone(),
                kind,
                size: node.size,
                mtime: node.mtime,
            },
            0,
            norm,
        ))
    }

    fn exec_list(&mut self, raw: &str) -> Result<(Reply, u64, String), ExecErr> {
        let norm = normalize_path(raw).map_err(|r| ExecErr::new(r, "invalid path"))?;
        self.policy
            .authorize(
                &norm,
                Op::List,
                Target {
                    exists: true,
                    is_dir: true,
                },
            )
            .map_err(|r| ExecErr::new(r, "listing is denied by policy").at(&norm))?;
        let ino = self.vol.resolve(&norm).map_err(|e| core_err(e).at(&norm))?;
        let node = self
            .vol
            .read_inode(ino)
            .map_err(|e| core_err(e).at(&norm))?;
        if node.is_symlink() {
            return Err(
                ExecErr::new(DenyReason::Symlink, "symbolic links are not exposed").at(&norm),
            );
        }
        if !node.is_dir() {
            return Err(
                ExecErr::new(DenyReason::NotADirectory, "path is not a directory").at(&norm),
            );
        }
        let entries = self.vol.read_dir(ino).map_err(|e| core_err(e).at(&norm))?;
        let mut out = Vec::new();
        for entry in entries {
            let name = String::from_utf8_lossy(&entry.name).into_owned();
            if name == "." || name == ".." {
                continue;
            }
            let child_folded = if norm == "/" {
                format!("/{}", name.to_ascii_lowercase())
            } else {
                format!("{}/{}", norm, name.to_ascii_lowercase())
            };
            let allowed = matches!(
                self.policy.granularity_at(&child_folded),
                Some(Granularity::Read | Granularity::Rw)
            );
            if !allowed {
                continue;
            }
            let child = self
                .vol
                .read_inode(entry.inode)
                .map_err(|e| core_err(e).at(&norm))?;
            if child.is_symlink() {
                continue;
            }
            out.push(EntryInfo {
                name,
                kind: if child.is_dir() { "dir" } else { "file" }.to_string(),
                size: child.size,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok((
            Reply::List {
                path: norm.clone(),
                entries: out,
            },
            0,
            norm,
        ))
    }

    fn exec_read(
        &mut self,
        raw: &str,
        offset: u64,
        limit: Option<u64>,
    ) -> Result<(Reply, u64, String), ExecErr> {
        let norm = normalize_path(raw).map_err(|r| ExecErr::new(r, "invalid path"))?;
        self.policy
            .authorize(
                &norm,
                Op::Read,
                Target {
                    exists: true,
                    is_dir: false,
                },
            )
            .map_err(|r| ExecErr::new(r, "reading is denied by policy").at(&norm))?;
        let requested = match limit {
            Some(l) if l > self.limits.max_read_chunk => {
                return Err(ExecErr::new(
                    DenyReason::TooLarge,
                    "read limit exceeds the per-call cap",
                )
                .at(&norm));
            }
            Some(l) => l,
            None => self.limits.max_read_chunk,
        };
        let ino = self.vol.resolve(&norm).map_err(|e| core_err(e).at(&norm))?;
        let node = self
            .vol
            .read_inode(ino)
            .map_err(|e| core_err(e).at(&norm))?;
        if node.is_symlink() {
            return Err(
                ExecErr::new(DenyReason::Symlink, "symbolic links are not exposed").at(&norm),
            );
        }
        if !node.is_file() {
            return Err(ExecErr::new(DenyReason::NotAFile, "path is not a regular file").at(&norm));
        }
        let total = node.size;
        let avail = total.saturating_sub(offset);
        let n = requested.min(avail);
        if self.read_used.saturating_add(n) > self.limits.max_read_session {
            return Err(
                ExecErr::new(DenyReason::QuotaExceeded, "session read quota exceeded").at(&norm),
            );
        }
        let data = if n == 0 {
            Vec::new()
        } else {
            self.vol
                .read_file_range(ino, offset, usize::try_from(n).unwrap_or(usize::MAX))
                .map_err(|e| core_err(e).at(&norm))?
        };
        let bytes = data.len() as u64;
        self.read_used = self.read_used.saturating_add(bytes);
        let (encoding, content) = match String::from_utf8(data) {
            Ok(text) => ("utf8", text),
            Err(e) => ("base64", codec::encode(e.as_bytes())),
        };
        Ok((
            Reply::Read {
                path: norm.clone(),
                encoding: encoding.to_string(),
                content,
                bytes,
                offset,
                total_size: total,
                eof: offset.saturating_add(bytes) >= total,
            },
            bytes,
            norm,
        ))
    }

    fn exec_write(
        &mut self,
        raw: &str,
        content: &str,
        encoding: &str,
    ) -> Result<(Reply, u64, String), ExecErr> {
        let norm = normalize_path(raw).map_err(|r| ExecErr::new(r, "invalid path"))?;
        if norm == "/" {
            return Err(
                ExecErr::new(DenyReason::IsDirectory, "cannot overwrite the volume root").at(&norm),
            );
        }
        // 粗判：未开放 / 只读 在这里就拒绝，不暴露路径是否存在。
        self.policy
            .authorize(
                &norm,
                Op::Write,
                Target {
                    exists: false,
                    is_dir: false,
                },
            )
            .map_err(|r| ExecErr::new(r, "writing is denied by policy").at(&norm))?;
        let data = decode_content(encoding, content, &norm)?;
        if data.len() as u64 > self.limits.max_write {
            return Err(
                ExecErr::new(DenyReason::TooLarge, "write exceeds the per-call cap").at(&norm),
            );
        }
        let (parent_path, name) = split_parent(raw);
        let parent_ino = self
            .vol
            .resolve(&parent_path)
            .map_err(|e| core_err(e).at(&norm))?;
        let parent = self
            .vol
            .read_inode(parent_ino)
            .map_err(|e| core_err(e).at(&norm))?;
        if parent.is_symlink() {
            return Err(
                ExecErr::new(DenyReason::Symlink, "symbolic links are not exposed").at(&norm),
            );
        }
        if !parent.is_dir() {
            return Err(
                ExecErr::new(DenyReason::NotADirectory, "parent path is not a directory").at(&norm),
            );
        }
        let existing = match self.vol.lookup(parent_ino, name.as_bytes()) {
            Ok(found) => found,
            Err(MountError::NotFound) => None,
            Err(e) => return Err(core_err(e).at(&norm)),
        };
        let created = match existing {
            Some(ino) => {
                self.overwrite_existing(ino, &data, &norm)?;
                false
            }
            None => {
                self.vol
                    .put_file(parent_ino, &name, &data)
                    .map_err(|e| core_err(e).at(&norm))?;
                true
            }
        };
        let bytes = data.len() as u64;
        Ok((
            Reply::Write {
                path: norm.clone(),
                bytes,
                created,
            },
            bytes,
            norm,
        ))
    }

    fn overwrite_existing(&mut self, ino: u64, data: &[u8], norm: &str) -> Result<(), ExecErr> {
        let node = self.vol.read_inode(ino).map_err(|e| core_err(e).at(norm))?;
        if node.is_symlink() {
            return Err(
                ExecErr::new(DenyReason::Symlink, "symbolic links are not exposed").at(norm),
            );
        }
        self.policy
            .authorize(
                norm,
                Op::Write,
                Target {
                    exists: true,
                    is_dir: node.is_dir(),
                },
            )
            .map_err(|r| ExecErr::new(r, "overwriting is denied by policy").at(norm))?;
        self.vol
            .truncate(ino, 0)
            .map_err(|e| core_err(e).at(norm))?;
        if !data.is_empty() {
            self.vol
                .write_file_at(ino, 0, data)
                .map_err(|e| core_err(e).at(norm))?;
        }
        Ok(())
    }
}

fn decode_content(encoding: &str, content: &str, norm: &str) -> Result<Vec<u8>, ExecErr> {
    match encoding {
        "text" => Ok(content.as_bytes().to_vec()),
        "base64" => codec::decode(content)
            .map_err(|r| ExecErr::new(r, "content is not valid base64").at(norm)),
        other => Err(ExecErr::new(
            DenyReason::InvalidRequest,
            format!("unknown encoding {other}"),
        )
        .at(norm)),
    }
}

fn core_err(e: MountError) -> ExecErr {
    match e {
        MountError::NotFound => ExecErr::new(DenyReason::NotFound, "no such path"),
        other => ExecErr::new(DenyReason::IoError, other.to_string()),
    }
}

fn sanitize_path(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).take(512).collect();
    if cleaned.is_empty() {
        "(empty)".to_string()
    } else {
        cleaned
    }
}

/// 桥到 broker 的线上请求（JSONL，`cmd` 作标签）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum WireRequest {
    Ping,
    Stat {
        path: String,
    },
    List {
        path: String,
    },
    Read {
        path: String,
        #[serde(default)]
        offset: u64,
        #[serde(default)]
        limit: Option<u64>,
    },
    Write {
        path: String,
        content: String,
        #[serde(default = "default_encoding")]
        encoding: String,
    },
    Stop,
}

fn default_encoding() -> String {
    "text".to_string()
}

impl WireRequest {
    #[must_use]
    pub fn as_tool_call(&self) -> Option<ToolCall> {
        match self {
            Self::Ping | Self::Stop => None,
            Self::Stat { path } => Some(ToolCall::Stat { path: path.clone() }),
            Self::List { path } => Some(ToolCall::List { path: path.clone() }),
            Self::Read {
                path,
                offset,
                limit,
            } => Some(ToolCall::Read {
                path: path.clone(),
                offset: *offset,
                limit: *limit,
            }),
            Self::Write {
                path,
                content,
                encoding,
            } => Some(ToolCall::Write {
                path: path.clone(),
                content: content.clone(),
                encoding: encoding.clone(),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply: Option<Reply>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl WireResponse {
    #[must_use]
    pub fn ok() -> Self {
        Self {
            ok: true,
            reply: None,
            reason: None,
            message: None,
        }
    }
    #[must_use]
    pub fn reply(reply: Reply) -> Self {
        Self {
            ok: true,
            reply: Some(reply),
            reason: None,
            message: None,
        }
    }
    #[must_use]
    pub fn err(reason: DenyReason, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            reply: None,
            reason: Some(reason.as_str().to_string()),
            message: Some(message.into()),
        }
    }
    #[must_use]
    pub fn from_tool_error(e: &ToolError) -> Self {
        Self::err(e.reason, e.message.clone())
    }
}
