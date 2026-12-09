// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 明确拒绝的未实现命令：`rekey` / `lease`。
//!
//! 规则 2：功能要么实现、要么明确拒绝，不静默降级。这两条命令**不碰镜像**，
//! 只打印"没实现"和"现在能做什么"，退出码 9（docs/ERRORS.md 的"未实现"）。

pub(crate) fn rekey() -> Result<(), u8> {
    eprintln!("rekey 要重写全部数据块（只在 write_ops 逼近 2^32 时才需要），本版本未实现");
    eprintln!("  能做的：doctor 看 write_ops；接近上限时另建新卷再拷数据");
    Err(9)
}

pub(crate) fn lease() -> Result<(), u8> {
    eprintln!("lease 子系统未实现：布局里预留了租约块，但没有 holder / 心跳 / 接管");
    eprintln!("  能做的：不要在两台机器上同时写同一个卷");
    Err(9)
}
