// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 设备层 + 运行时加固。
//!
//! 这里现在只放 H3：**不让别人把我们的内存 dump 走**。口令窗口、挂载后端都调用它。
//!
//! - Linux：`prctl(PR_SET_DUMPABLE, 0)`：之后 `/proc/<pid>/mem`、`gcore`、
//!   `ptrace` 都被内核挡掉，core dump 也不再落盘。
//! - Windows：没有 `PR_SET_DUMPABLE` 的等价物。这里用**进程对象 DACL** 做缓解：
//!   把访问权收成"当前用户 / SYSTEM / Administrators"，其他主体连
//!   `PROCESS_VM_READ` 都拿不到。**它不是等价物**：管理员与 `SeDebugPrivilege`
//!   仍然能 dump，威胁模型里按"缓解"记，不按"已堵"记。
//! - 第三种平台：`compile_error!`（整改计划 F1）。
//!
//! **返回值是这套加固的契约**：`Applied` / `Unsupported` / `Failed` 三态必须能被
//! 调用方与 `qzsfs doctor` 看见。空实现假装成功是 F2 要修掉的那件事。
//!
//! 为什么允许 `unsafe`：`prctl` 与 `SetSecurityInfo` 都没有安全封装，标准库也不提供。
//! 参数是常量或本进程句柄，不涉及外部指针的生命周期。每处 `unsafe` 都附 SAFETY。

// 平台范围：Windows / Linux。第三种目标在这里红，而不是走 Windows 分支的语义。
#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile 只支持 Windows 与 Linux（docs/DUAL-PLATFORM.md §1）");

/// 宿主文件能力：稀疏标记与"实际占了多少磁盘"。
///
/// 建卷（`qzsfs-mkfs`）与 `doctor` 都靠它说实话：镜像的**逻辑长度**是标称容量，
/// **物理占用**才是宿主真正付出的一块。两者不一致是设计的一部分，但只有在
/// 稀疏真正生效时才会不一致。
pub mod fs;

/// H3 的实际结果。`Unsupported` 不是失败：那个平台确实没有等价能力。
///
/// `Mitigated` 单列出来，是因为 Windows 那一档**不是等价物**：把"提高门槛"
/// 报成 `Applied` 就是给自己记假账（整改计划 F5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Harden {
    /// 加固真的生效了（Linux `PR_SET_DUMPABLE=0`）。
    Applied,
    /// 只做到了缓解：门槛变高，但管理员 / `SeDebugPrivilege` 仍能 dump。
    Mitigated,
    /// 平台没有等价物，什么都没做（不是错误）。
    Unsupported,
    /// 尝试了但失败；字符串是原因（不做格式化，避免在热路径分配）。
    Failed(&'static str),
}

impl Harden {
    /// 给日志与 `doctor` 用的一句话。
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::Applied => "已生效",
            Self::Mitigated => "已缓解（管理员 / SeDebugPrivilege 仍可 dump）",
            Self::Unsupported => "未生效（平台无等价物）",
            Self::Failed(why) => why,
        }
    }

    /// 稳定标识：`doctor --porcelain` 与脚本按它断言，不要按 `describe` 的中文断。
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Mitigated => "mitigated",
            Self::Unsupported => "unsupported",
            Self::Failed(_) => "failed",
        }
    }
}

pub mod harden {

    use super::Harden;

    /// 关掉本进程的 dump 能力。幂等；失败不 panic，但**必须**把结果交回去。
    pub fn deny_dump() -> Harden {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: PR_SET_DUMPABLE 只改本进程的一个内核标志，
            // 参数 0 是合法值，不涉及指针、不涉及生命周期。
            #[allow(unsafe_code)]
            let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
            if rc == 0 {
                Harden::Applied
            } else {
                eprintln!("H3：关 dumpable 失败（prctl 返回 {rc}），继续运行");
                Harden::Failed("prctl 失败")
            }
        }
        #[cfg(windows)]
        {
            deny_dump_windows()
        }
    }

    /// 当前是否还允许 dump。
    ///
    /// - Linux：`Some(true/false)`，读的是内核标志；
    /// - Windows：`None`。进程 DACL 没有"可读回"的布尔量，
    ///   用 `Some(true)` 假装"还允许"就是 F2 要消除的那种混淆。
    #[must_use]
    pub fn dumpable() -> Option<bool> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: PR_GET_DUMPABLE 只读一个整数标志，无指针参数。
            #[allow(unsafe_code)]
            let v = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
            Some(v == 1)
        }
        #[cfg(windows)]
        {
            None
        }
    }

    /// Windows：收紧**本进程对象**的 DACL。
    ///
    /// 与命名管道同一个 SDDL 形状（`D:P` 受保护 DACL，只认 OW/SY/BA）。
    /// 效果：同一台机器上的其他普通用户拿不到 `PROCESS_VM_READ`；
    /// 管理员 / `SeDebugPrivilege` 仍可 dump（见模块注释）。
    #[cfg(windows)]
    fn deny_dump_windows() -> Harden {
        use std::ptr::null_mut;

        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            SE_KERNEL_OBJECT, SetSecurityInfo,
        };
        use windows_sys::Win32::Security::{
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
            PROTECTED_DACL_SECURITY_INFORMATION,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        const SDDL: &str = "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)";
        let wide: Vec<u16> = SDDL.encode_utf16().chain(std::iter::once(0)).collect();

        let mut sd: *mut std::ffi::c_void = null_mut();
        // SAFETY: 传入的是以 NUL 结尾的 UTF-16（`wide` 在本函数存活），
        // 输出写到栈上的 `sd`；失败时 `sd` 保持 null，调用方不释放。
        #[allow(unsafe_code)]
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Harden::Failed("SDDL 解析失败");
        }

        let mut present = 0i32;
        let mut defaulted = 0i32;
        let mut dacl: *mut windows_sys::Win32::Security::ACL = null_mut();
        // SAFETY: `sd` 是上一步返回的有效安全描述符；三个输出都指向本栈帧。
        #[allow(unsafe_code)]
        let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
        if ok == 0 || present == 0 || dacl.is_null() {
            // SAFETY: `sd` 由 ConvertString... 分配，LocalFree 是它的配对释放。
            #[allow(unsafe_code)]
            unsafe {
                LocalFree(sd);
            }
            return Harden::Failed("取不到 DACL");
        }

        // SAFETY: 句柄是本进程的伪句柄（不需要关闭）；`dacl` 指向 `sd` 内部的 ACL，
        // 在 `SetSecurityInfo` 返回前 `sd` 不会被释放。
        //
        // `PROTECTED_DACL_SECURITY_INFORMATION` 不能省：只传 `DACL_SECURITY_INFORMATION`
        // 时 SDDL 里的 `P`（protected）被丢掉：`SetSecurityInfo` 只接管 ACL 本体，
        // 保护位得单独要求。少了它，回读出来的 SDDL 是 `D:(A;;…)`，我们等于
        // "按自己写的 DACL 设了，但允许以后被继承覆盖"。
        #[allow(unsafe_code)]
        let rc = unsafe {
            SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        // SAFETY: 同上，`sd` 的所有权在这里结束。
        #[allow(unsafe_code)]
        unsafe {
            LocalFree(sd);
        }

        if rc == 0 {
            Harden::Mitigated
        } else {
            eprintln!("H3：SetSecurityInfo 失败（Win32 错误码 {rc}），继续运行");
            Harden::Failed("SetSecurityInfo 失败")
        }
    }
} // mod harden

#[cfg(test)]
mod tests {
    // 只有 Linux 那条测试用到它；Windows 上不带 cfg 会被算成未使用的 import。
    use super::Harden;
    #[cfg(any(target_os = "linux", windows))]
    use super::harden;

    #[cfg(target_os = "linux")]
    #[test]
    fn deny_dump_turns_the_flag_off() {
        // 测试进程自己会被改掉，所以先记原值，结束时尽量还原，
        // 免得同一个线程里后续测试依赖 dumpable 的行为。
        let before = harden::dumpable();
        let result = harden::deny_dump();
        assert_eq!(result, Harden::Applied, "Linux 上 prctl 必须成功");
        assert_eq!(
            harden::dumpable(),
            Some(false),
            "PR_SET_DUMPABLE=0 之后 PR_GET_DUMPABLE 必须是 0"
        );
        if before == Some(true) {
            // SAFETY: 同 deny_dump，只是把值设回去。
            #[allow(unsafe_code)]
            unsafe {
                libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn deny_dump_reports_mitigated_and_has_no_boolean_probe() {
        // Windows 上没有可读回的布尔量：`dumpable()` 必须是 None，
        // 否则调用方会把"没做"读成"允许"。
        assert_eq!(harden::dumpable(), None);
        // 成功也只是"缓解"：这一档不许报成 applied。
        assert_eq!(harden::deny_dump(), Harden::Mitigated);
    }

    /// F5 的验收：`procdump` 是外部工具、要另开权限跑，CI 里不装。
    /// 这里改断**加固之后的实际 DACL**：比"函数返回 Mitigated"强一档，
    /// 因为它证明 SDDL 真的落到进程对象上了，而不是只做了一次字符串解析。
    ///
    /// 管理员仍能 dump 是**预期行为**，不在这里断言（也没法在同一进程内证）。
    #[cfg(windows)]
    #[test]
    fn process_dacl_is_protected_and_excludes_other_users() {
        use std::ptr::null_mut;

        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
            SE_KERNEL_OBJECT,
        };
        use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        assert_eq!(harden::deny_dump(), Harden::Mitigated);

        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: 伪句柄 `GetCurrentProcess()` 不需要关闭；四个 SID/ACL 出参传 null 表示
        // 不要它们，最后一个出参指向本栈帧上的 `sd`，失败时保持 null。
        #[allow(unsafe_code)]
        let rc = unsafe {
            GetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        assert_eq!(rc, 0, "GetSecurityInfo 失败（Win32 错误码 {rc}）");
        assert!(!sd.is_null());

        let mut text: *mut u16 = null_mut();
        // SAFETY: `sd` 是上一步得到的有效描述符；`text` 由 API 用 LocalAlloc 分配，
        // 下面用 LocalFree 释放。长度出参不要，传 null。
        #[allow(unsafe_code)]
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                null_mut(),
            )
        };
        let sddl = if ok == 0 || text.is_null() {
            String::new()
        } else {
            // SAFETY: `text` 是 API 写的以 NUL 结尾的 UTF-16 串，长度取到 NUL 为止；
            // 只在本函数内读取，释放放在断言之后。
            #[allow(unsafe_code)]
            let len = unsafe {
                let mut n = 0usize;
                while *text.add(n) != 0 {
                    n += 1;
                }
                n
            };
            // SAFETY: 同上，`len` 已按 NUL 截断，切片不越过分配范围。
            #[allow(unsafe_code)]
            let owned = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(text, len)) };
            owned
        };

        // SAFETY: 两个指针分别来自 GetSecurityInfo 与 ConvertString...，
        // LocalFree 是它们的配对释放；释放后本函数不再使用。
        #[allow(unsafe_code)]
        unsafe {
            if !text.is_null() {
                LocalFree(text.cast());
            }
            LocalFree(sd);
        }

        eprintln!("进程对象 DACL：{sddl}");
        assert!(!sddl.is_empty(), "拿不到 SDDL 就无法断言加固结果");
        // 受保护 DACL：不继承父目录/父对象的 ACE。
        assert!(sddl.starts_with("D:P"), "必须是受保护 DACL：{sddl}");
        // 这些是"其他普通用户"能看到我们的入口；一个都不许留。
        for sid in [";;;WD)", ";;;BU)", ";;;AU)", ";;;AN)", ";;;IU)"] {
            assert!(
                !sddl.contains(sid),
                "DACL 里不该出现 {sid}：{sddl}（H3 只对当前用户/SYSTEM/Administrators 开放）"
            );
        }
        // 至少要有 SYSTEM 与 Administrators 两条，否则连正常维护都做不了。
        assert!(sddl.contains(";;;SY)"), "缺 SYSTEM：{sddl}");
        assert!(sddl.contains(";;;BA)"), "缺 Administrators：{sddl}");
    }
}
