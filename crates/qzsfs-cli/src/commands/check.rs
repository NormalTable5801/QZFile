// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `fsck` / `recover`：只读扫描与 journal 重放。
//!
//! 两个都不发明新判据：`fsck` 直接调 `Volume::fsck`，`recover` 直接调
//! `Volume::recover`，CLI 只决定打印哪些字段、退出码是什么。

use std::path::Path;

use qzsfs_core::Volume;

use crate::args::{self, take_switch};
use crate::pass;

/// `qzsfs fsck <镜像> [--passphrase-file 文件] [--porcelain]`
pub(crate) fn fsck_cmd(args: &[String]) -> Result<(), u8> {
    if args.iter().any(|x| x == "-y") {
        eprintln!(
            "this version has no fsck -y: the repair engine is not implemented, only a read-only scan"
        );
        eprintln!(
            "  what you can do: run `qzsfs fsck <image>` for details, then follow docs/ERRORS.md §4"
        );
        return Err(1);
    }
    let (porcelain, rest) = take_switch(args, "--porcelain");
    let a = args::parse_common(&rest)?;
    fsck(&a.image, pass::require_pass(a.pass)?, porcelain)
}

/// `qzsfs recover <镜像> [--passphrase-file 文件]`
pub(crate) fn recover_cmd(args: &[String]) -> Result<(), u8> {
    let a = args::parse_common(args)?;
    recover(&a.image, pass::require_pass(a.pass)?)
}

fn recover(image: &Path, pass: Vec<u8>) -> Result<(), u8> {
    let vol = Volume::recover(image, &pass).map_err(crate::exit_of)?;
    println!(
        "journal replayed: head = tail = {}, bitmap inodes {} / blocks {}",
        vol.body.journal_head, vol.body.inode_count, vol.body.total_blocks
    );
    Ok(())
}

fn fsck(image: &Path, pass: Vec<u8>, porcelain: bool) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(crate::exit_of)?;
    let report = vol.fsck().map_err(crate::exit_of)?;
    if porcelain {
        println!("clean={}", u8::from(report.is_clean()));
        println!("issues={}", report.issues.len());
        println!("inodes={}", report.inodes_live);
        println!("dirs={}", report.dirs);
        println!("files={}", report.files);
        println!("symlinks={}", report.symlinks);
        println!("data_blocks={}", report.data_blocks_owned);
    } else {
        println!(
            "inodes {} (dirs {} / files {} / symlinks {}), data blocks {}",
            report.inodes_live,
            report.dirs,
            report.files,
            report.symlinks,
            report.data_blocks_owned
        );
        println!(
            "bitmap: inodes {} set, blocks {} set",
            report.bitmap_inodes_set, report.bitmap_blocks_set
        );
    }
    if report.is_clean() {
        if !porcelain {
            println!("clean: 0 problems");
        }
        return Ok(());
    }
    for issue in &report.issues {
        eprintln!("[{}] {}", issue.code, issue.detail);
    }
    eprintln!("{} problems in total", report.issues.len());
    Err(6)
}
