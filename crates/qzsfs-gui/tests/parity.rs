// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

// 读不到源码目录就让测试红，用 expect 是这里的意图。
#![allow(clippy::expect_used)]

//! UI §3.2 的一半：GUI 调用的每个子命令都必须在 CLI 的命令表里。
//!
//! 另一半（每个事件都能从 `--events=jsonl` 拿到）由类型系统保证：GUI 直接 match
//! `qzsfs_control::Event`，新增事件不实现就编不过。
//!
//! 扫描方式是"源码里的字面量"，因为 GUI 把子命令当 `Vec<String>` 的第一项传给
//! `handshake::run`，形态固定：`vec!["create".to_string()` 或 `.args(["inspect"`。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `"xxx".to_string()` 紧跟 `vec![` 的第一个元素，或 `.args(["xxx"`。
fn commands_in(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(found) = text[at..].find("vec![") {
        let start = at + found + "vec![".len();
        let window = &text[start..(start + 40).min(text.len())];
        if let Some(quote) = window.find('"') {
            let rest = &window[quote + 1..];
            if let Some(end) = rest.find('"') {
                let word = &rest[..end];
                if word.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
                    && !word.is_empty()
                    && rest[end + 1..].trim_start().starts_with(".to_string()")
                {
                    out.insert(word.to_string());
                }
            }
        }
        at = start;
    }
    let mut at = 0;
    while let Some(found) = text[at..].find(".args([") {
        let start = at + found + ".args([".len();
        let window = &text[start..(start + 40).min(text.len())];
        if let Some(quote) = window.find('"') {
            let rest = &window[quote + 1..];
            if let Some(end) = rest.find('"') {
                let word = &rest[..end];
                if !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
                    out.insert(word.to_string());
                }
            }
        }
        at = start;
    }
    let _ = bytes;
    out
}

#[test]
fn every_gui_command_is_a_cli_subcommand() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    assert!(files.len() > 5, "没扫到 GUI 源码：{root:?}");

    let mut used = BTreeSet::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read source");
        used.extend(commands_in(&text));
    }

    let mut known: BTreeSet<&str> = qzsfs_cli::SUBCOMMANDS.iter().copied().collect();
    known.extend(qzsbox_cli::SUBCOMMANDS.iter().copied());
    known.extend(qzsfs_agent::SUBCOMMANDS.iter().copied());
    let unknown: Vec<&String> = used
        .iter()
        .filter(|c| !known.contains(c.as_str()))
        .collect();
    assert!(
        unknown.is_empty(),
        "GUI 调了命令表里没有的子命令：{unknown:?}（已扫到 {used:?}）"
    );
    assert!(!used.is_empty(), "一个子命令都没扫到，扫描规则可能失效");
}
