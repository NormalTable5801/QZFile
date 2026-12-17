// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 按路径的开放粒度：默认未开放，目录按最近祖先继承，子项可显式覆盖。
//!
//! 规则表落在宿主侧，用 `HKDF(DEK, "qzsfs:v1:agent-policy")` 封存，
//! 锁定状态下宿主上看不到明文路径。

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use qzsfs_core::Volume;
use serde::{Deserialize, Serialize};

use crate::store::{policy_path, write_replacing};
use crate::{AgentError, AgentResult, sealed};

pub const POLICY_INFO: &[u8] = b"qzsfs:v1:agent-policy";
const POLICY_MAGIC: &[u8] = b"QZAP1";
const MAX_PATH_BYTES: usize = 4096;

/// 拒绝原因码，写进审计日志的 `reason`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyReason {
    NotOpen,
    ReadOnly,
    WriteOnly,
    OverwriteDenied,
    PathInvalid,
    Symlink,
    TooLarge,
    QuotaExceeded,
    Expired,
    NotFound,
    NotADirectory,
    NotAFile,
    IsDirectory,
    Exists,
    InvalidRequest,
    IoError,
}

impl DenyReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotOpen => "not_open",
            Self::ReadOnly => "read_only",
            Self::WriteOnly => "write_only",
            Self::OverwriteDenied => "overwrite_denied",
            Self::PathInvalid => "path_invalid",
            Self::Symlink => "symlink",
            Self::TooLarge => "too_large",
            Self::QuotaExceeded => "quota_exceeded",
            Self::Expired => "expired",
            Self::NotFound => "not_found",
            Self::NotADirectory => "not_a_directory",
            Self::NotAFile => "not_a_file",
            Self::IsDirectory => "is_directory",
            Self::Exists => "exists",
            Self::InvalidRequest => "invalid_request",
            Self::IoError => "io_error",
        }
    }
}

/// 打开粒度：`read` / `write-only`（仅目录）/ `rw`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Granularity {
    Read,
    WriteOnly,
    Rw,
}

/// 一条规则：粒度 + 只写目录是否允许覆盖已有文件。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub granularity: Granularity,
    #[serde(default)]
    pub allow_overwrite: bool,
}

/// 完整策略。`rules` 的键是规范化后的卷内绝对路径（ASCII 小写，与卷的折叠一致）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub rules: BTreeMap<String, Rule>,
}

fn default_version() -> u32 {
    1
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            rules: BTreeMap::new(),
        }
    }
}

/// 操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    List,
    Stat,
    Read,
    Write,
}

/// 目标现状（写覆盖判定与只写目录 stat 用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub exists: bool,
    pub is_dir: bool,
}

impl Policy {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 写一条规则；路径必须是规范形式，否则 `PathInvalid`。
    pub fn set_rule(
        &mut self,
        path: &str,
        granularity: Granularity,
        allow_overwrite: bool,
    ) -> Result<(), DenyReason> {
        let folded = normalize_path(path)?;
        self.rules.insert(
            folded,
            Rule {
                granularity,
                allow_overwrite,
            },
        );
        Ok(())
    }

    pub fn remove_rule(&mut self, path: &str) -> Result<bool, DenyReason> {
        let folded = normalize_path(path)?;
        Ok(self.rules.remove(&folded).is_some())
    }

    /// 从封存文件读策略。文件不存在时返回 `Invalid`（必须先配置）。
    pub fn load(vol: &Volume, dir: &Path) -> AgentResult<Self> {
        let path = policy_path(dir, &vol.image_uuid);
        let bytes = fs::read(&path).map_err(|e| {
            AgentError::Invalid(format!(
                "cannot read policy {}: {e} (configure agent access in the GUI first)",
                path.display()
            ))
        })?;
        let key = vol.subkey(POLICY_INFO);
        let plain = sealed::open(&key, POLICY_MAGIC, &bytes)?;
        let policy: Self = serde_json::from_slice(&plain)
            .map_err(|e| AgentError::Invalid(format!("policy is not valid JSON: {e}")))?;
        policy.validate()?;
        Ok(policy)
    }

    /// 读策略；文件不存在时返回默认空策略（首次配置前）。
    pub fn load_or_default(vol: &Volume, dir: &Path) -> AgentResult<Self> {
        let path = policy_path(dir, &vol.image_uuid);
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::load(vol, dir)
    }

    pub fn save(&self, vol: &Volume, dir: &Path) -> AgentResult<()> {
        self.validate()?;
        let key = vol.subkey(POLICY_INFO);
        let plain = serde_json::to_vec(self)
            .map_err(|e| AgentError::Invalid(format!("serializing policy failed: {e}")))?;
        let sealed = sealed::seal(&key, POLICY_MAGIC, &plain)?;
        write_replacing(&policy_path(dir, &vol.image_uuid), &sealed)?;
        Ok(())
    }

    fn validate(&self) -> AgentResult<()> {
        for key in self.rules.keys() {
            let folded = normalize_path(key)
                .map_err(|_| AgentError::Invalid(format!("policy path is invalid: {key}")))?;
            if &folded != key {
                return Err(AgentError::Invalid(format!(
                    "policy path is not normalized: {key}"
                )));
            }
        }
        Ok(())
    }

    fn find_rule(&self, path: &str) -> Option<(&str, &Rule)> {
        let mut cur = path;
        loop {
            if let Some((rule_path, rule)) = self.rules.get_key_value(cur) {
                return Some((rule_path.as_str(), rule));
            }
            if cur == "/" {
                return None;
            }
            cur = match cur.rfind('/') {
                Some(0) => "/",
                Some(at) => &cur[..at],
                None => return None,
            };
        }
    }

    /// 路径当前命中的有效粒度（列表过滤用）。
    #[must_use]
    pub fn granularity_at(&self, path: &str) -> Option<Granularity> {
        self.find_rule(path).map(|(_, rule)| rule.granularity)
    }

    /// 判定一次操作。`path` 必须是 [`normalize_path`] 的输出。
    pub fn authorize(&self, path: &str, op: Op, target: Target) -> Result<(), DenyReason> {
        let Some((rule_path, rule)) = self.find_rule(path) else {
            return Err(DenyReason::NotOpen);
        };
        match op {
            Op::List => match rule.granularity {
                Granularity::Read | Granularity::Rw => Ok(()),
                Granularity::WriteOnly => Err(DenyReason::WriteOnly),
            },
            Op::Stat => match rule.granularity {
                Granularity::Read | Granularity::Rw => Ok(()),
                Granularity::WriteOnly => {
                    if target.is_dir && path == rule_path {
                        Ok(())
                    } else {
                        Err(DenyReason::WriteOnly)
                    }
                }
            },
            Op::Read => match rule.granularity {
                Granularity::Read | Granularity::Rw => Ok(()),
                Granularity::WriteOnly => Err(DenyReason::WriteOnly),
            },
            Op::Write => match rule.granularity {
                Granularity::Rw => {
                    if target.exists && target.is_dir {
                        Err(DenyReason::IsDirectory)
                    } else {
                        Ok(())
                    }
                }
                Granularity::WriteOnly => {
                    let under = if rule_path == "/" {
                        path != "/" && path.starts_with('/')
                    } else {
                        path.len() > rule_path.len()
                            && path.starts_with(rule_path)
                            && path.as_bytes()[rule_path.len()] == b'/'
                    };
                    if !under {
                        return Err(DenyReason::WriteOnly);
                    }
                    if target.exists {
                        if target.is_dir {
                            return Err(DenyReason::IsDirectory);
                        }
                        if !rule.allow_overwrite {
                            return Err(DenyReason::OverwriteDenied);
                        }
                    }
                    Ok(())
                }
                Granularity::Read => Err(DenyReason::ReadOnly),
            },
        }
    }
}

/// 路径语法检查与规范化：必须以 `/` 开头，拒绝 `..`、`.`、空段、`\`、NUL、超长段或路径。
/// 返回 ASCII 小写（与卷的大小写折叠一致）的规范路径。
pub fn normalize_path(raw: &str) -> Result<String, DenyReason> {
    if raw.is_empty()
        || raw.len() > MAX_PATH_BYTES
        || !raw.starts_with('/')
        || raw.contains('\\')
        || raw.contains('\0')
    {
        return Err(DenyReason::PathInvalid);
    }
    if raw == "/" {
        return Ok("/".to_string());
    }
    if raw.ends_with('/') {
        return Err(DenyReason::PathInvalid);
    }
    for seg in raw[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.len() > 255 {
            return Err(DenyReason::PathInvalid);
        }
    }
    Ok(raw.to_ascii_lowercase())
}

/// 写路径拆成（规范化父目录，原样的文件名）。`path` 必须已通过 [`normalize_path`]。
pub fn split_parent(raw: &str) -> (String, String) {
    let folded = raw.to_ascii_lowercase();
    match folded.rfind('/') {
        Some(0) => ("/".to_string(), raw[1..].to_string()),
        Some(at) => (folded[..at].to_string(), raw[at + 1..].to_string()),
        None => ("/".to_string(), raw.to_string()),
    }
}
