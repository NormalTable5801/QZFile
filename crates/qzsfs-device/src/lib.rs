//! 设备层 + 运行时加固。
//!
//! 这里现在只放 H3：**不让别人把我们的内存 dump 走**。口令窗口、挂载后端都调用它。
//!
//! - Linux：`prctl(PR_SET_DUMPABLE, 0)`——之后 `/proc/<pid>/mem`、`gcore`、
//!   `ptrace` 都被内核挡掉，core dump 也不再落盘（配合 `RLIMIT_CORE=0` 更彻底，
//!   但那个要改 shell 的 ulimit，不在进程自己能管的范围）。
//! - Windows：`SetProcessMitigationPolicy` / 句柄继承那一套属 G2，未做；
//!   本函数在非 Linux 上是**空实现**，但调用点照旧，语义是"尽力而为"。
//!
//! 为什么允许一处 `unsafe`：`prctl` 没有安全封装，标准库也不提供。
//! 这是本 crate 唯一的 FFI 调用，参数是常量，返回值只用于日志。

pub mod harden {

    /// 关掉本进程的 dumpable 位。幂等，失败也不 panic（只记一行 stderr）。
    pub fn deny_dump() {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: PR_SET_DUMPABLE 只改本进程的一个内核标志，
            // 参数 0 是合法值，不涉及指针、不涉及生命周期。
            #[allow(unsafe_code)]
            let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
            if rc != 0 {
                eprintln!("H3：关 dumpable 失败（prctl 返回 {rc}），继续运行");
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            // Windows 侧的等价物（进程缓解策略）在 G2 做，这里不装样子。
        }
    }

    /// 当前是否还允许 dump。测试与 `doctor` 用。
    #[must_use]
    pub fn dumpable() -> bool {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: PR_GET_DUMPABLE 只读一个整数标志，无指针参数。
            #[allow(unsafe_code)]
            let v = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
            v == 1
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }
} // mod harden

#[cfg(test)]
mod tests {
    // 只有 Linux 那条测试用到它；Windows 上不带 cfg 会被算成未使用的 import。
    #[cfg(target_os = "linux")]
    use super::harden;

    #[cfg(target_os = "linux")]
    #[test]
    fn deny_dump_turns_the_flag_off() {
        // 测试进程自己会被改掉，所以先记原值，结束时尽量还原，
        // 免得同一个线程里后续测试依赖 dumpable 的行为。
        let before = harden::dumpable();
        harden::deny_dump();
        assert!(
            !harden::dumpable(),
            "PR_SET_DUMPABLE=0 之后 PR_GET_DUMPABLE 必须是 0"
        );
        if before {
            // SAFETY: 同 deny_dump，只是把值设回去。
            #[allow(unsafe_code)]
            unsafe {
                libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
            }
        }
    }
}
