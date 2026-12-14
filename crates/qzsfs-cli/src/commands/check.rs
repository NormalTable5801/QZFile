// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `fsck` / `recover`：只读扫描与 journal 重放。
//!
//! 两个都不发明新判据：`fsck` 直接调 `Volume::fsck`，`recover` 直接调
//! `Volume::recover`，CLI 只决定打印哪些字段、退出码是什么。

use std::path::Path;

use qzsfs_core::Volume;

use crate::args::{self, Args, take_switch};
use crate::pass;

/// `qzsfs fsck <镜像> [-y] [--passphrase-file 文件] [--porcelain]`
///
/// 不带 `-y` 是只读扫描；带 `-y` 走修复引擎（`Volume::repair`）：先重放 journal，
/// 只修"记账"和"命名空间"两类能确定的问题，遇到结构性损坏整体拒绝、一个字节不改。
pub(crate) fn fsck_cmd(args: &[String]) -> Result<(), u8> {
    let (repair, rest) = take_switch(args, "-y");
    let (porcelain, rest) = take_switch(&rest, "--porcelain");
    let a = args::parse_common(&rest)?;
    let pass = pass::require_pass(a.pass)?;
    if repair {
        repair_cmd(&a.image, pass, porcelain)
    } else {
        fsck(&a.image, pass, porcelain)
    }
}

#[derive(clap::Args)]
pub(crate) struct FsckArgs {

    #[arg(short = 'y')]
    repair: bool,

    #[arg(long)]
    porcelain: bool,

    #[command(flatten)]
    other: Args

}

pub(crate) fn new_fsck_cmd(mut a: FsckArgs) -> crate::FinalResult<()> {
    a.other.resolve()?;
    let pass = pass::require_pass(a.other.pass)?;
    if a.repair {
        repair_cmd(&a.other.image, pass, a.porcelain)
    } else {
        fsck(&a.other.image, pass, a.porcelain)
    }
}

/// 修复：打印每一条改动，再报"修完还剩几条"。
fn repair_cmd(image: &Path, pass: Vec<u8>, porcelain: bool) -> Result<(), u8> {
    // 用可写的打开方式（`recover` 那条路），干净卷上等价于普通打开。
    let mut vol = Volume::recover(image, &pass).map_err(crate::exit_of)?;
    let result = vol.repair().map_err(crate::exit_of)?;

    if let Some(why) = &result.refused {
        eprintln!("refused: {why}");
        eprintln!(
            "  this volume has structural damage: repairing the bitmap could free blocks that are still in use"
        );
        eprintln!("  copy the image aside and follow docs/ERRORS.md §4");
        return Err(6);
    }
    if porcelain {
        println!("fixed={}", result.fixes.len());
        println!("remaining={}", result.remaining.len());
    } else {
        for f in &result.fixes {
            println!("fixed[{}] {}", f.code, f.detail);
        }
        println!("{} fixes applied", result.fixes.len());
    }
    if result.remaining.is_empty() {
        if !porcelain {
            println!("clean: 0 problems after repair");
        }
        return Ok(());
    }
    for issue in &result.remaining {
        eprintln!("[{}] {}", issue.code, issue.detail);
    }
    eprintln!(
        "{} problems left (not repairable without guessing)",
        result.remaining.len()
    );
    Err(6)
}

/// `qzsfs recover <镜像> [--passphrase-file 文件]`
pub(crate) fn recover_cmd(args: &[String]) -> Result<(), u8> {
    let a = args::parse_common(args)?;
    recover(&a.image, pass::require_pass(a.pass)?)
}

pub(crate) fn new_recover_cmd(mut a: Args) -> crate::FinalResult<()> {
    a.resolve()?;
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
