// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `passwd` / `destroy`：动密钥槽。
//!
//! 两个都是"已经解锁才能做"的动作：DEK 在内存里，改密与销毁都只是重新封装它。

use std::path::Path;

use qzsfs_core::Volume;

use crate::args::Args;
use crate::pass;

/// `qzsfs passwd <镜像> [--passphrase-file 旧] [--new-passphrase-file 新]`
pub(crate) fn passwd_cmd(mut a: Args) -> Result<(), u8> {
    a.resolve()?;
    let old = pass::require_pass(a.pass)?;
    let Some(new) = a.new_pass else {
        eprintln!(
            "changing the passphrase needs the new one: --new-passphrase-file or QZSFS_NEW_PASSPHRASE"
        );
        return Err(1);
    };
    passwd(&a.image, old, new)
}

/// `destroy` 的参数：除通用参数外只多一个确认开关。
#[derive(clap::Args)]
pub(crate) struct DestroyArgs {
    /// 确认不可恢复地销毁所有密钥槽。
    #[arg(long)]
    yes: bool,
    #[command(flatten)]
    other: Args,
}

/// `qzsfs destroy <镜像> --yes [--passphrase-file 文件]`
pub(crate) fn destroy_cmd(mut a: DestroyArgs) -> Result<(), u8> {
    if !a.yes {
        eprintln!(
            "destroy wipes every key slot and the data cannot be recovered; add --yes and run it again to confirm"
        );
        return Err(1);
    }
    a.other.resolve()?;
    destroy(&a.other.image, pass::require_pass(a.other.pass)?)
}

/// 改密。旧口令已经在本进程里完成解锁，新口令只用来重封槽。
fn passwd(image: &Path, old: Vec<u8>, new: Vec<u8>) -> Result<(), u8> {
    if new.is_empty() {
        eprintln!("new passphrase must not be empty");
        return Err(1);
    }
    let mut vol = Volume::open_rw(image, &old).map_err(crate::exit_of)?;
    vol.change_passphrase(&new).map_err(crate::exit_of)?;
    println!("passphrase changed: {}", image.display());
    println!(
        "  only the matching slot now holds the new passphrase; the other slots are untouched"
    );
    println!(
        "  volume data was not re-encrypted: same DEK, only the passphrase wrapping it changed"
    );
    Ok(())
}

/// 销毁密钥。已经解锁才能调（DEK 在内存里，还要用它重封体）。
fn destroy(image: &Path, pass: Vec<u8>) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(crate::exit_of)?;
    let blocks = vol.body.total_blocks;
    vol.destroy_keys().map_err(crate::exit_of)?;
    println!("destroyed: {}", image.display());
    println!("  every key slot is zeroed; the DEK no longer exists in the image");
    println!("  the data area remains ({blocks} blocks), but no passphrase can unlock it");
    Ok(())
}
