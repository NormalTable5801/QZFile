// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! WinFsp 运行时的定位与加载。
//!
//! WinFsp 是前置依赖，不随包分发（安装包由用户自己装）。`winfsp` 绑定是
//! `/DELAYLOAD` 的：DLL 找不到时进程在第一次调用就退出（`0xC06D007E`），
//! Rust 侧一个字都印不出来。所以三个前端（后端自己、`qzsfs mount`、GUI）都在
//! 动手之前先问这里，缺了就用同一段话报错。

use std::path::{Path, PathBuf};

/// 按目标架构的 DLL 名。
pub const DLL_NAME: &str = if cfg!(target_arch = "aarch64") {
    "winfsp-a64.dll"
} else if cfg!(target_arch = "x86") {
    "winfsp-x86.dll"
} else {
    "winfsp-x64.dll"
};

/// 缺 WinFsp 时给用户看的话。三个前端共用，免得三处各说各的。
///
/// 这里**不写 URL**：仓库的红线是"自己的代码里没有 URL 字面量"，安装地址放在
/// `START-HERE.txt` 与 README 里，那两处改起来不用重编。
#[must_use]
pub fn missing_message() -> String {
    format!(
        "WinFsp is not installed ({DLL_NAME} not found). It is a separate prerequisite: \
         the installer is not part of this package.\n\
         \x20 Install WinFsp 2.x (the MSI lives in the winfsp/winfsp GitHub repository) \
         and try again.\n\
         \x20 Installed somewhere else? Add its bin directory to PATH, or set WINFSP_ROOT."
    )
}

/// 只找文件、不加载 DLL：`Ok` 表示 delay-load 拿得到它。
pub fn locate() -> Result<PathBuf, String> {
    candidates()
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(missing_message)
}

/// 加载一次。成功后**不释放**：delay-load 之后按名字找到的就是这一个模块。
pub fn ensure_loaded() -> Result<(), String> {
    if try_load(DLL_NAME) {
        return Ok(());
    }
    let dll = locate()?;
    if try_load(&dll.to_string_lossy()) {
        Ok(())
    } else {
        Err(missing_message())
    }
}

/// 候选路径，按"最可能命中"排。注册表的 `InstallDir` 比猜目录准，
/// 但它可能指向 D: 之类的非默认位置，所以默认目录只作兜底。
fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(root) = std::env::var_os("WINFSP_ROOT") {
        out.push(Path::new(&root).join("bin").join(DLL_NAME));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        out.push(dir.join(DLL_NAME));
    }
    for key in [r"SOFTWARE\WOW6432Node\WinFsp", r"SOFTWARE\WinFsp"] {
        if let Some(dir) = install_dir(key) {
            out.push(Path::new(&dir).join("bin").join(DLL_NAME));
        }
    }
    out.push(PathBuf::from(r"C:\Program Files (x86)\WinFsp\bin").join(DLL_NAME));
    out.push(PathBuf::from(r"C:\Program Files\WinFsp\bin").join(DLL_NAME));
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            out.push(dir.join(DLL_NAME));
        }
    }
    out
}

/// `LoadLibraryW` 一次。句柄活到进程结束，不留悬垂。
#[allow(unsafe_code)]
fn try_load(path: &str) -> bool {
    use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;

    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: 只把一根以 NUL 结尾的 UTF-16 交给 LoadLibraryW；wide 活到调用返回，
    // 返回的句柄刻意不 FreeLibrary（delay-load 之后还要按名字找它）。
    unsafe { !LoadLibraryW(wide.as_ptr()).is_null() }
}

/// 读注册表里的 `InstallDir`。2.x 的安装包是 32 位的，写的是 `WOW6432Node` 那份。
#[allow(unsafe_code)]
fn install_dir(subkey: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};

    let key: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let value: Vec<u16> = "InstallDir"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut buf = [0u16; 260];
    let mut bytes = std::mem::size_of_val(&buf) as u32;
    // SAFETY: 容量按字节报给系统，系统不会写过界；失败时 buf 不读。
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if rc != 0 || bytes < 2 {
        return None;
    }
    let len = (bytes as usize / 2).saturating_sub(1);
    Some(String::from_utf16_lossy(&buf[..len]))
}

#[cfg(test)]
mod tests {
    use super::{DLL_NAME, locate};

    /// 装了就给出可用的文件路径；没装就必须给出能照着做的提示。
    /// 两种结果都合法，但"返回 Ok 却指不到文件"不行。
    #[test]
    fn locate_reports_a_path_or_an_actionable_message() {
        match locate() {
            Ok(p) => {
                assert!(p.is_file(), "{p:?}");
                assert!(
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(DLL_NAME)),
                    "{p:?} 不是 {DLL_NAME}"
                );
            }
            Err(msg) => assert!(msg.contains("winfsp/winfsp"), "提示里没有安装来源：{msg}"),
        }
    }
}
