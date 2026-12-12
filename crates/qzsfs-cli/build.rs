// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

// 给 exe 写 VERSIONINFO：Rust 的 msvc 目标默认不带资源，右键属性里一片空白，
// 任务管理器也只显示文件名。只在 Windows 目标上编这段，Linux 侧不进。
//
// 版本号只有 Cargo.toml 一个来源（docs/DEPENDENCIES.md §0）：这里读 CARGO_PKG_VERSION，
// 不读 git tag——源码包和浅克隆里没有 .git。

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = numeric_version(&std::env::var("CARGO_PKG_VERSION").unwrap_or_default());
    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "QZFile");
    res.set("FileDescription", "QZFile: encrypted volume command line");
    res.set("OriginalFilename", "qzsfs.exe");
    res.set("CompanyName", "QZFile contributors");
    res.set("LegalCopyright", "Copyright (C) 2026 QZFile contributors");
    res.set("FileVersion", &version);
    res.set("ProductVersion", &version);
    // 图标：资源管理器、任务栏、Alt-Tab 都读这里。
    let icon = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/qzfile.ico");
    if icon.is_file() {
        res.set_icon(&icon.to_string_lossy());
    }
    if let Err(e) = res.compile() {
        eprintln!("VERSIONINFO resource failed: {e}");
        std::process::exit(1);
    }
}

/// VERSIONINFO 只认四段数字；`0.1.0` 补成 `0.1.0.0`。
fn numeric_version(v: &str) -> String {
    let mut parts: Vec<String> = v
        .split('.')
        .map(|p| p.chars().take_while(|c| c.is_ascii_digit()).collect())
        .map(|p: String| if p.is_empty() { "0".to_string() } else { p })
        .collect();
    parts.resize(4, "0".to_string());
    parts.truncate(4);
    parts.join(".")
}
