// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsbox` 二进制的黑盒用例：只看命令行行为与退出码，不碰密码学细节。
//!
//! Argon2id 的 256 MiB 参数不适合进快速 CI，所以这里不跑 `keygen`/`open` 的完整链路
//! （那条链路由 `qzsbox-core` 的 keyring 单测用 8 KiB 参数覆盖）；这里覆盖的是
//! "参数面 + 退出码 + 文案"这三件最容易在重构里漂掉的事。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::process::Command;

fn qzsbox() -> Command {
    Command::new(env!("CARGO_BIN_EXE_qzsbox"))
}

fn unhex(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut in_hex = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            in_hex |= line.contains("--- hex ---");
            continue;
        }
        if !in_hex || line.is_empty() {
            continue;
        }
        let mut i = 0;
        while i + 1 < line.len() + 1 && i + 2 <= line.len() {
            out.push(u8::from_str_radix(&line[i..i + 2], 16).unwrap());
            i += 2;
        }
    }
    out
}

fn golden_capsule() -> Vec<u8> {
    let text = include_str!("../../qzsbox-core/tests/data/empty-capsule.192.hex");
    let bytes = unhex(text);
    assert_eq!(bytes.len(), 192);
    bytes
}

#[test]
fn version_and_help_exit_zero() {
    for args in [vec!["version"], vec!["help"], vec!["--help"]] {
        let out = qzsbox().args(&args).output().unwrap();
        assert!(out.status.success(), "{args:?} 应当成功");
        assert!(!out.stdout.is_empty(), "{args:?} 应当有输出");
    }
}

#[test]
fn unknown_command_is_usage_error() {
    let out = qzsbox().arg("frobnicate").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn missing_argument_is_usage_error() {
    let out = qzsbox().arg("seal").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("--to"), "缺参提示应点名具体参数：{text}");
}

#[test]
fn inspect_reports_golden_without_any_key() {
    let path = std::env::temp_dir().join(format!("qzsbox-golden-{}.qzb", std::process::id()));
    fs::write(&path, golden_capsule()).unwrap();

    let out = qzsbox().arg("inspect").arg(&path).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // ERRORS §4.2：type=1 必须固定打印这句
    assert!(text.contains("匿名投递：无法验证来源"), "{text}");
    assert!(text.contains("192 B"), "{text}");

    let json = qzsbox()
        .arg("inspect")
        .arg(&path)
        .arg("--json")
        .output()
        .unwrap();
    let json_text = String::from_utf8_lossy(&json.stdout);
    assert!(json_text.contains("\"plaintext_len\":0"), "{json_text}");
    assert!(
        json_text.contains("\"source\":\"anonymous\""),
        "{json_text}"
    );

    fs::remove_file(&path).unwrap();
}

#[test]
fn inspect_below_prefix_is_code_6() {
    // SPEC §9 第 1 步：不足 176 B 是"连头都不完整"，码 6，不是"文件坏了"（码 3）
    let path = std::env::temp_dir().join(format!("qzsbox-trunc-{}.qzb", std::process::id()));
    let mut bytes = golden_capsule();
    bytes.truncate(100);
    fs::write(&path, &bytes).unwrap();

    let out = qzsbox().arg("inspect").arg(&path).output().unwrap();
    assert_eq!(out.status.code(), Some(6));

    fs::remove_file(&path).unwrap();
}

#[test]
fn inspect_length_mismatch_is_code_3() {
    // 前缀完整但长度对不上：这才是"文件坏了"
    let path = std::env::temp_dir().join(format!("qzsbox-len-{}.qzb", std::process::id()));
    let mut bytes = golden_capsule();
    bytes.push(0);
    fs::write(&path, &bytes).unwrap();

    let out = qzsbox().arg("inspect").arg(&path).output().unwrap();
    assert_eq!(out.status.code(), Some(3));

    fs::remove_file(&path).unwrap();
}

#[test]
fn inspect_rejects_signed_capsule_type() {
    // type=2：v1 必须在解析阶段就拒绝（码 6），不继续解密
    let path = std::env::temp_dir().join(format!("qzsbox-type2-{}.qzb", std::process::id()));
    let mut bytes = golden_capsule();
    bytes[9] = 2;
    fs::write(&path, &bytes).unwrap();

    let out = qzsbox().arg("inspect").arg(&path).output().unwrap();
    assert_eq!(out.status.code(), Some(6));

    fs::remove_file(&path).unwrap();
}

#[test]
fn passphrase_is_required_for_keyed_commands() {
    // 没有 --passphrase-file、也没有环境变量：必须停在用法错误，而不是去猜口令
    let out = qzsbox()
        .env_remove("QZSBOX_PASSPHRASE")
        .args(["export-pub", "--key", "/nonexistent.key"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("--passphrase-file"), "{text}");
}
