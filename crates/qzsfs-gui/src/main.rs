// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs-gui` 入口。默认不编 GUI（铁律 5）：没有 `gui` feature 时只报一句就退。
//!
//! 编译窗口：`cargo build --release -p qzsfs-gui --features gui`。
//!
//! **注意**：`cargo test --workspace` 会构建 bin target，把带 GUI 的 exe 覆盖成这个桩。
//! 桩在 Windows 上会弹一个必须点掉的框，不会静默闪退（踩过：双击只闪一下控制台）。

// 平台范围：Windows / Linux。第三种目标在这里红。
#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile 只支持 Windows 与 Linux（docs/DUAL-PLATFORM.md §1）");

#[cfg(feature = "gui")]
fn main() -> eframe::Result {
    // 可选参数：启动时就打开一个卷（文件管理器"用 QZSFS 打开"、或调试时少点两下）
    let initial = qz_cli_support::args().into_iter().next();
    ui::run(initial)
}

#[cfg(not(feature = "gui"))]
fn main() {
    let msg = "这个二进制没有编译 GUI。\n\n请用下面的命令重编：\n  cargo build --release -p qzsfs-gui --features gui";
    eprintln!("{msg}");
    // 双击启动时控制台一闪而过，光 `eprintln` 等于没提示：给一个必须点掉的框。
    #[cfg(windows)]
    popup(msg);
    std::process::exit(2);
}

/// 只在"没有 gui feature 的 Windows 构建"里存在：弹一个系统消息框说清楚缺什么。
#[cfg(all(windows, not(feature = "gui")))]
fn popup(msg: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};

    let text: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
    let cap: Vec<u16> = "QZSFS 管理台"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // `MessageBoxW` 没有安全封装（windows-sys 是纯 FFI），与 H2 那条同一口径。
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
