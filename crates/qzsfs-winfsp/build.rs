// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

fn main() {
    // WinFsp 只支持 delayload：链接期不要求 DLL 在场，运行时才解析。
    #[cfg(windows)]
    {
        winfsp::build::winfsp_link_delayload();
        // 导入符号全走 winfsp crate 的封装，直接写 /DELAYLOAD 的 DLL 没有导入项，
        // 链接器会报 LNK4199；在构建脚本里压掉，比在源码里 allow lint 稳。
        println!("cargo:rustc-link-arg=/IGNORE:4199");
    }
}
