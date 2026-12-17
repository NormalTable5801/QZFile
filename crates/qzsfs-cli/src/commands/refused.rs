// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 明确拒绝的未实现命令：`rekey` / `lease`。
//!
//! 规则 2：功能要么实现、要么明确拒绝，不静默降级。这两条命令**不碰镜像**，
//! 只打印"没实现"和"现在能做什么"，退出码 9（docs/ERRORS.md 的"未实现"）。

use std::ffi::OsString;

/// 未实现命令的参数占位：接收并忽略尾部参数，保证调用到达明确拒绝（退出码 9）。
#[derive(clap::Args)]
pub(crate) struct RefusedArgs {
    #[arg(
        value_name = "ARG",
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    _args: Vec<OsString>,
}

pub(crate) fn rekey() -> Result<(), u8> {
    eprintln!(
        "rekey rewrites every data block (needed only when write_ops approaches 2^32); not implemented in this version"
    );
    eprintln!(
        "  what you can do: check write_ops with doctor; near the limit, create a new volume and copy the data"
    );
    Err(9)
}

pub(crate) fn lease() -> Result<(), u8> {
    eprintln!(
        "the lease subsystem is not implemented: the layout reserves lease blocks, but there is no holder, heartbeat, or takeover"
    );
    eprintln!("  what you can do: do not write the same volume from two machines at once");
    Err(9)
}
