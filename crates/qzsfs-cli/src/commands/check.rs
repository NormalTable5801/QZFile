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
    // `-y` 是 SPEC 里的修复档；修复引擎没有实现，就必须当场拒绝——
    // 静默按只读跑一遍、然后回一个 0，是最坏的一种"假装"。
    if args.iter().any(|x| x == "-y") {
        eprintln!("本版本没有 fsck -y：修复引擎未实现，只有只读扫描");
        eprintln!("  能做的：`qzsfs fsck <镜像>` 看明细，再按 docs/ERRORS.md §4 处置");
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
        "journal 已重放：head = tail = {}，位图 inode {} 个 / 块 {} 个",
        vol.body.journal_head, vol.body.inode_count, vol.body.total_blocks
    );
    Ok(())
}

fn fsck(image: &Path, pass: Vec<u8>, porcelain: bool) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(crate::exit_of)?;
    let report = vol.fsck().map_err(crate::exit_of)?;
    if porcelain {
        // 机器可读：只看 stdout。明细仍在 stderr，退出码语义不变（0 干净 / 6 有问题）。
        println!("clean={}", u8::from(report.is_clean()));
        println!("issues={}", report.issues.len());
        println!("inodes={}", report.inodes_live);
        println!("dirs={}", report.dirs);
        println!("files={}", report.files);
        println!("symlinks={}", report.symlinks);
        println!("data_blocks={}", report.data_blocks_owned);
    } else {
        println!(
            "inode {} 个（目录 {} / 文件 {} / 符号链接 {}），数据块 {} 个",
            report.inodes_live,
            report.dirs,
            report.files,
            report.symlinks,
            report.data_blocks_owned
        );
        println!(
            "位图：inode {} 置位、块 {} 置位",
            report.bitmap_inodes_set, report.bitmap_blocks_set
        );
    }
    if report.is_clean() {
        if !porcelain {
            println!("干净：0 项问题");
        }
        return Ok(());
    }
    for issue in &report.issues {
        eprintln!("[{}] {}", issue.code, issue.detail);
    }
    eprintln!("共 {} 项问题", report.issues.len());
    Err(6)
}
