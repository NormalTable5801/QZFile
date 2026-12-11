// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs-gui` 入口。默认不编 GUI（铁律 5）：没有 `gui` feature 时只报一句就退。
//!
//! 编译窗口：`cargo build --release -p qzsfs-gui --features gui`。
//!
//! **注意**：`cargo test --workspace` 会构建 bin target，把带 GUI 的 exe 覆盖成这个桩。
//! 桩在 Windows 上会弹一个必须点掉的框，不会静默闪退（踩过：双击只闪一下控制台）。

// 带 GUI 的构建是窗口程序：双击不该先弹一个控制台。桩构建与测试构建保留控制台，
// 前者要打一行字，后者要能被 `cargo test` 收走输出。
#![cfg_attr(
    all(windows, feature = "gui", not(test)),
    windows_subsystem = "windows"
)]

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile 只支持 Windows 与 Linux（docs/DUAL-PLATFORM.md §1）");

#[cfg(feature = "gui")]
fn main() -> eframe::Result {
    let initial = qz_cli_support::args().into_iter().next();
    ui::run(initial)
}

#[cfg(not(feature = "gui"))]
fn main() {
    let msg = "This binary was built without the GUI.\n\nRebuild it with:\n  cargo build --release -p qzsfs-gui --features gui";
    eprintln!("{msg}");
    #[cfg(windows)]
    popup(msg);
    std::process::exit(2);
}

/// 只在"没有 gui feature 的 Windows 构建"里存在：弹一个系统消息框说清楚缺什么。
#[cfg(all(windows, not(feature = "gui")))]
fn popup(msg: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};

    let text: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
    let cap: Vec<u16> = "QZSFS Console"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    #[allow(unsafe_code)]
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            cap.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(feature = "gui")]
mod ui;
