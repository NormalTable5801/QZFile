// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 界面用的小工具：平台默认值、路径提示、字节数写法、拖入文件的归类。

use std::path::Path;

/// 默认挂载点：只在界面上做默认值，最终仍由 `qzsfs mount` 判。
///
/// Windows 上没有 `/mnt`，默认值若照抄 Linux 就是"点一下必然失败"。
/// 所以那边挑第一个没被占用的盘符（Q: 起往后找），找不到就留空让用户填。
#[cfg(windows)]
pub(crate) fn default_mountpoint() -> String {
    for letter in b'Q'..=b'Z' {
        let drive = format!("{}:", letter as char);
        if !std::path::Path::new(&format!("{drive}\\")).exists() {
            return drive;
        }
    }
    String::new()
}

#[cfg(not(windows))]
pub(crate) fn default_mountpoint() -> String {
    "/mnt/qzsfs".to_string()
}

/// 输入框的路径提示按平台给：Linux 写 `/path/to/x`，Windows 写 `D:\x`。
#[must_use]
pub(crate) fn p_hint(unix: &'static str, win: &'static str) -> &'static str {
    if cfg!(windows) { win } else { unix }
}

/// 本进程是不是以提权身份在跑。
///
/// 挂载必须以普通用户身份进行：root 下挂出来的挂载点与文件属主都是 root，
/// 会话目录与 socket 也只对 root 开放，桌面上其他程序连不上；而且 H3 的
/// `PR_SET_DUMPABLE` 对 root 无效，防 dump 那层整个失效。所以宁可不挂。
///
/// Windows 侧同理：管理员令牌挂出的盘符落在提权会话，普通权限的资源管理器
/// 看不见；UIPI 挡住拖放；解析 bug 直接变成管理员权限的执行。判断取令牌的
/// elevation，Administrators 组但未提权仍算普通用户。
#[cfg(unix)]
pub(crate) fn elevated() -> bool {
    // SAFETY: `geteuid` 只读本进程的凭证，无副作用，也不涉及任何借用。
    #[allow(unsafe_code)]
    let uid = unsafe { libc::geteuid() };
    uid == 0
}

/// 查本进程令牌的 elevation：UAC 提权后为真，普通用户（哪怕是
/// Administrators 组成员、只是没提权）为假。
#[cfg(windows)]
pub(crate) fn elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: 只读本进程令牌；句柄由本函数自己开、自己关，
    // `TOKEN_ELEVATION` 是定长 POD，长度按 `size_of` 传，不存在越界写。
    #[allow(unsafe_code)]
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            // 查不到就当成提权：宁可不给挂，也不要在管理员会话里挂出去。
            return true;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            std::ptr::addr_of_mut!(elev).cast(),
            u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(0),
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

/// 拖进来的文件要落到哪里。
///
/// `pub(crate)`：`jobs.rs` 里 `accept_dropped` 要按它分派，拆分出去之后就跨模块了。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DropTarget {
    /// 卷镜像（magic 说了算）：直接当卷打开，进左栏
    Volume,
    /// `.qzsbox` / 头是 `QZSBOX01` 的 `.bin`：胶囊本体
    Capsule,
    /// `.pub`：收件人公钥
    RecipientPub,
    /// 私钥（没有可靠特征，只能靠"私钥框还空着"来猜）
    PrivateKey,
    /// 其余一律当明文
    Plaintext,
}

/// 文件头 8 字节。读不出来（不存在、太短、没权限）就是 `None`。
pub(crate) fn head_magic(path: &Path) -> Option<[u8; 8]> {
    use std::io::Read;
    let mut buf = [0u8; 8];
    std::fs::File::open(path).ok()?.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// 决定拖进来的文件落到哪里。
///
/// 判据顺序：**magic 优先**（内容不会撒谎），再退回扩展名，最后按"私钥框空不空"猜。
/// 单独抽出来是因为这条判断**必须能测**：窗口级真拖一次成本很高（要一个真的
/// XDND 源），而"拖错框"是用户一眼就能看见的错。
pub(crate) fn classify_drop(
    path: &Path,
    key_slot_empty: bool,
    magic: Option<[u8; 8]>,
) -> DropTarget {
    if magic == Some(qzsfs_format::MAGIC) {
        return DropTarget::Volume;
    }
    if magic == Some(qzsbox_format::MAGIC) {
        return DropTarget::Capsule;
    }
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "qzsbox" => DropTarget::Capsule,
        "bin" => DropTarget::Volume,
        "pub" => DropTarget::RecipientPub,
        _ if key_slot_empty => DropTarget::PrivateKey,
        _ => DropTarget::Plaintext,
    }
}

/// 把字节数写成"人话"（`1.5 MiB`）。界面用，判据不用，所以放 UI 层。
pub(crate) fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

#[cfg(test)]
mod drop_tests {
    use super::{DropTarget, classify_drop};
    use std::path::Path;

    #[test]
    fn capsule_goes_to_open_and_inspect() {
        assert_eq!(
            classify_drop(Path::new("/x/a.qzsbox"), false, None),
            DropTarget::Capsule
        );
        assert_eq!(
            classify_drop(Path::new("/x/a.BIN"), false, Some(qzsbox_format::MAGIC)),
            DropTarget::Capsule
        );
    }

    #[test]
    fn volume_image_is_not_a_capsule() {
        assert_eq!(
            classify_drop(Path::new("/x/vault.bin"), false, Some(qzsfs_format::MAGIC)),
            DropTarget::Volume
        );
        assert_eq!(
            classify_drop(Path::new("/x/vault.bin"), false, None),
            DropTarget::Volume
        );
    }

    #[test]
    fn pub_goes_to_recipient() {
        assert_eq!(
            classify_drop(Path::new("/x/friend.pub"), false, None),
            DropTarget::RecipientPub
        );
    }

    #[test]
    fn unknown_ext_uses_key_slot_emptiness() {
        assert_eq!(
            classify_drop(Path::new("/x/me.key"), true, None),
            DropTarget::PrivateKey
        );
        assert_eq!(
            classify_drop(Path::new("/x/me.key"), false, None),
            DropTarget::Plaintext
        );
        assert_eq!(
            classify_drop(Path::new("/x/note"), true, None),
            DropTarget::PrivateKey
        );
    }
}
