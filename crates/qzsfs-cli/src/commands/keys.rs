// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `passwd` / `destroy`：动密钥槽。
//!
//! 两个都是"已经解锁才能做"的动作：DEK 在内存里，改密与销毁都只是重新封装它。

use std::path::Path;

use qzsfs_core::Volume;

use crate::args::{self, take_switch};
use crate::pass;

/// `qzsfs passwd <镜像> [--passphrase-file 旧] [--new-passphrase-file 新]`
pub(crate) fn passwd_cmd(args: &[String]) -> Result<(), u8> {
    let a = args::parse_common(args)?;
    let old = pass::require_pass(a.pass)?;
    let Some(new) = a.new_pass else {
        eprintln!("改密要新口令：--new-passphrase-file 或 QZSFS_NEW_PASSPHRASE");
        return Err(1);
    };
    passwd(&a.image, old, new)
}

/// `qzsfs destroy <镜像> --yes [--passphrase-file 文件]`
pub(crate) fn destroy_cmd(args: &[String]) -> Result<(), u8> {
    let (yes, rest) = take_switch(args, "--yes");
    if !yes {
        eprintln!("destroy 会清空全部密钥槽，数据不可恢复；确认后加 --yes 重跑");
        return Err(1);
    }
    let a = args::parse_common(&rest)?;
    destroy(&a.image, pass::require_pass(a.pass)?)
}

/// 改密。旧口令已经在本进程里完成解锁，新口令只用来重封槽。
fn passwd(image: &Path, old: Vec<u8>, new: Vec<u8>) -> Result<(), u8> {
    if new.is_empty() {
        eprintln!("新口令不能为空");
        return Err(1);
    }
    let mut vol = Volume::open_rw(image, &old).map_err(crate::exit_of)?;
    vol.change_passphrase(&new).map_err(crate::exit_of)?;
    println!("已改密 {}", image.display());
    println!("  只有命中的那个槽换成了新口令，其它槽保持原样");
    println!("  卷内数据没有重新加密：同一把 DEK，换的是包住它的口令");
    Ok(())
}

/// 销毁密钥。已经解锁才能调（DEK 在内存里，还要用它重封体）。
fn destroy(image: &Path, pass: Vec<u8>) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(crate::exit_of)?;
    let blocks = vol.body.total_blocks;
    vol.destroy_keys().map_err(crate::exit_of)?;
    println!("已销毁 {}", image.display());
    println!("  全部密钥槽已清零，DEK 不再存在于镜像中");
    println!("  数据区仍在（{blocks} 块），但没有任何口令能解锁");
    Ok(())
}
