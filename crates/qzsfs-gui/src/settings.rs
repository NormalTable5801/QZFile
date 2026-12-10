// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 界面自己的设置：目前只有语言。
//!
//! 存成一个小 `settings.json`，路径按平台惯例找一个可写目录（见 [`Settings::path`]）。
//! 读不到、读坏了都不拦启动：退回默认值，并把一句英文写进日志。
//!
//! 刻意不用 eframe 的 persistence：它会把整份 UI 状态落盘，这里只需要一项。

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::i18n::{self, Lang};

/// 语言偏好：跟随系统，或钉死一种。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LangPref {
    #[default]
    System,
    Zh,
    En,
}

impl LangPref {
    /// 写进文件的标记。
    #[must_use]
    pub fn tag(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Zh => "zh",
            Self::En => "en",
        }
    }

    /// 认标记；认不出返回 `None`。
    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag.to_ascii_lowercase().as_str() {
            "system" | "auto" => Some(Self::System),
            "zh" => Some(Self::Zh),
            "en" => Some(Self::En),
            _ => None,
        }
    }

    /// 落到具体语言。
    #[must_use]
    pub fn resolve(self) -> Lang {
        match self {
            Self::System => i18n::detect(),
            Self::Zh => Lang::Zh,
            Self::En => Lang::En,
        }
    }
}

/// 界面设置。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub lang: LangPref,
}

impl Settings {
    /// 读设置。第二项是"读失败的原因"（英文，给日志用）；没有文件不算失败。
    #[must_use]
    pub fn load() -> (Self, Option<String>) {
        let Some(path) = Self::path() else {
            return (Self::default(), None);
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => match Self::parse(&text) {
                Some(settings) => (settings, None),
                None => (
                    Self::default(),
                    Some(format!(
                        "settings: {} is not valid JSON, using defaults",
                        path.display()
                    )),
                ),
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (Self::default(), None),
            Err(err) => (
                Self::default(),
                Some(format!("settings: cannot read {}: {err}", path.display())),
            ),
        }
    }

    /// 落盘。目录不在就建。
    pub fn save(&self) -> std::io::Result<()> {
        let Some(path) = Self::path() else {
            return Err(std::io::Error::other("no config directory"));
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, self.render())
    }

    /// 解析 `settings.json`。缺字段按默认走，整体不是 JSON 才返回 `None`。
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(text).ok()?;
        let lang = value
            .get("language")
            .and_then(serde_json::Value::as_str)
            .and_then(LangPref::from_tag)
            .unwrap_or_default();
        Some(Self { lang })
    }

    /// 生成文件内容（一项也写成合法 JSON，方便人手改）。
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        // 写字符串不可能失败；失败了也只剩半句 JSON，由 `write!` 的约定兜住。
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"language\": \"{}\"", self.lang.tag());
        let _ = writeln!(out, "}}");
        out
    }

    /// 设置文件路径。
    ///
    /// 顺序：`QZFILE_CONFIG_DIR` → `%APPDATA%\QZFile` → `$XDG_CONFIG_HOME/qzfile`
    /// → `~/.config/qzfile`。都拿不到（没有 HOME 的怪环境）就不落盘。
    #[must_use]
    pub fn path() -> Option<PathBuf> {
        if let Some(dir) = std::env::var_os("QZFILE_CONFIG_DIR") {
            if !dir.is_empty() {
                return Some(Path::new(&dir).join("settings.json"));
            }
        }
        if cfg!(windows) {
            if let Some(dir) = std::env::var_os("APPDATA") {
                if !dir.is_empty() {
                    return Some(Path::new(&dir).join("QZFile").join("settings.json"));
                }
            }
        }
        if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
            if !dir.is_empty() {
                return Some(Path::new(&dir).join("qzfile").join("settings.json"));
            }
        }
        let home = std::env::var_os("HOME")?;
        if home.is_empty() {
            return None;
        }
        Some(
            Path::new(&home)
                .join(".config")
                .join("qzfile")
                .join("settings.json"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_parse_round_trip() {
        for pref in [LangPref::System, LangPref::Zh, LangPref::En] {
            let settings = Settings { lang: pref };
            assert_eq!(Settings::parse(&settings.render()), Some(settings));
        }
    }

    #[test]
    fn unknown_or_missing_language_falls_back_to_system() {
        assert_eq!(
            Settings::parse("{}").map(|s| s.lang),
            Some(LangPref::System)
        );
        assert_eq!(
            Settings::parse("{\"language\":\"fr\"}").map(|s| s.lang),
            Some(LangPref::System)
        );
        assert_eq!(Settings::parse("not json"), None);
    }
}
