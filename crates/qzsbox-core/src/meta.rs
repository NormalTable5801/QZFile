// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! Meta 段：固定五个键、固定键序、无空格的 JSON（docs/QZSBOX-SPEC.md §5 / §13.4）。
//!
//! 为什么自己写这 80 行而不引 serde：
//!
//! 1. 依赖白名单里没有 JSON 库（`docs/DEPENDENCIES.md` §3），而 Meta 的字段是**封闭的**五个；
//! 2. 更重要：Meta 是**逐字节被回读校验**的（同样的输入必须写出同样的字节），
//!    通用库的输出格式（键序、浮点、转义）会随版本变，这里不能接受这种不确定性。
//!
//! 规范化形式：`{"name":…,"mtime":…,"mode":…,"note":…,"sender_hint":…}`，
//! 逗号后无空格，字符串按下面 [`escape`] 的规则转义，非 ASCII 原样保留（UTF-8）。
//! 读端**要求输入就是规范形式**：解析后再序列化一遍，与原字节不同即拒绝（码 3）。

use crate::BoxError;

/// 解出来的元数据。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Meta {
    /// 原始文件名（唯一允许出现明文名的地方）。
    pub name: String,
    /// Unix 秒。
    pub mtime: u64,
    /// POSIX 权限位，例 420 = 0o644。
    pub mode: u16,
    /// 备注，可为空。
    pub note: String,
    /// 发送者**自称**，界面必须标注不可信。
    pub sender_hint: String,
}

impl Meta {
    /// 序列化成规范形式。
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\":{},\"mtime\":{},\"mode\":{},\"note\":{},\"sender_hint\":{}}}",
            quote(&self.name),
            self.mtime,
            self.mode,
            quote(&self.note),
            quote(&self.sender_hint)
        )
    }

    /// 从规范形式解析。任何偏差（未知键、重复键、非规范转义、键序不对）都拒绝。
    pub fn parse(text: &str) -> Result<Self, BoxError> {
        let body = text
            .strip_prefix('{')
            .and_then(|t| t.strip_suffix('}'))
            .ok_or(BoxError::BadMeta)?;

        let fields = split_top_level(body)?;
        if fields.len() != 5 {
            return Err(BoxError::BadMeta);
        }

        let mut meta = Self::default();
        for (index, field) in fields.iter().enumerate() {
            let (key, raw) = field.split_once(':').ok_or(BoxError::BadMeta)?;
            // 键序固定：位置不对就是非规范形式
            if key != quote(KEYS[index]) {
                return Err(BoxError::BadMeta);
            }
            match index {
                0 => meta.name = unquote(raw)?,
                1 => meta.mtime = parse_u64(raw)?,
                2 => meta.mode = parse_u16(raw)?,
                3 => meta.note = unquote(raw)?,
                4 => meta.sender_hint = unquote(raw)?,
                _ => return Err(BoxError::BadMeta),
            }
        }

        // 规范形式的最终判据：重写一遍必须与原文逐字节相同
        if meta.to_json() != text {
            return Err(BoxError::BadMeta);
        }
        Ok(meta)
    }
}

/// 规范键序（SPEC §13.4）。
pub const KEYS: [&str; 5] = ["name", "mtime", "mode", "note", "sender_hint"];

fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn unquote(raw: &str) -> Result<String, BoxError> {
    let inner = raw
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .ok_or(BoxError::BadMeta)?;

    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            if (ch as u32) < 0x20 {
                return Err(BoxError::BadMeta);
            }
            out.push(ch);
            continue;
        }
        match chars.next().ok_or(BoxError::BadMeta)? {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => {
                let hex: String = chars.by_ref().take(4).collect();
                let code = u32::from_str_radix(&hex, 16).map_err(|_| BoxError::BadMeta)?;
                out.push(char::from_u32(code).ok_or(BoxError::BadMeta)?);
            }
            _ => return Err(BoxError::BadMeta),
        }
    }
    Ok(out)
}

fn parse_u64(raw: &str) -> Result<u64, BoxError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BoxError::BadMeta);
    }
    // 前导零不是规范形式（"007" 会被重写判据挡掉，这里先挡一次省得误导）
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(BoxError::BadMeta);
    }
    raw.parse::<u64>().map_err(|_| BoxError::BadMeta)
}

fn parse_u16(raw: &str) -> Result<u16, BoxError> {
    let value = parse_u64(raw)?;
    u16::try_from(value).map_err(|_| BoxError::BadMeta)
}

/// 按顶层逗号切分对象体，字符串内的逗号不算。
fn split_top_level(body: &str) -> Result<Vec<&str>, BoxError> {
    let mut parts = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut start = 0;

    for (index, byte) in body.bytes().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b',' => {
                parts.push(&body[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if in_string {
        return Err(BoxError::BadMeta);
    }
    parts.push(&body[start..]);
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Meta {
        Meta {
            name: "季度报告.pdf".into(),
            mtime: 1_767_225_600,
            mode: 420,
            note: String::new(),
            sender_hint: "zhang".into(),
        }
    }

    #[test]
    fn canonical_form_matches_spec_example() {
        assert_eq!(
            sample().to_json(),
            "{\"name\":\"季度报告.pdf\",\"mtime\":1767225600,\"mode\":420,\"note\":\"\",\"sender_hint\":\"zhang\"}"
        );
    }

    #[test]
    fn roundtrip() {
        let text = sample().to_json();
        assert_eq!(Meta::parse(&text).unwrap(), sample());
    }

    #[test]
    fn escapes_roundtrip() {
        let mut meta = sample();
        meta.name = "a\"b\\c\nd\te\u{1}".into();
        let text = meta.to_json();
        assert_eq!(Meta::parse(&text).unwrap(), meta);
    }

    #[test]
    fn rejects_non_canonical_forms() {
        let cases = [
            // 未知键
            "{\"name\":\"a\",\"mtime\":1,\"mode\":420,\"note\":\"\",\"sender_hint\":\"x\",\"evil\":1}",
            // 键序不对
            "{\"mtime\":1,\"name\":\"a\",\"mode\":420,\"note\":\"\",\"sender_hint\":\"x\"}",
            // 逗号后有空格
            "{\"name\":\"a\", \"mtime\":1,\"mode\":420,\"note\":\"\",\"sender_hint\":\"x\"}",
            // 前导零
            "{\"name\":\"a\",\"mtime\":007,\"mode\":420,\"note\":\"\",\"sender_hint\":\"x\"}",
            // 缺一个键
            "{\"name\":\"a\",\"mtime\":1,\"mode\":420,\"note\":\"\"}",
            // 不是对象
            "[]",
            // 未转义的控制字符
            "{\"name\":\"a\nb\",\"mtime\":1,\"mode\":420,\"note\":\"\",\"sender_hint\":\"x\"}",
        ];
        for case in cases {
            assert_eq!(Meta::parse(case).unwrap_err().exit_code(), 3, "{case}");
        }
    }

    #[test]
    fn emoji_and_cjk_survive() {
        let mut meta = sample();
        meta.name = "报告📦.tar.gz".into();
        let text = meta.to_json();
        assert!(text.contains("报告📦"));
        assert_eq!(Meta::parse(&text).unwrap().name, "报告📦.tar.gz");
    }
}
