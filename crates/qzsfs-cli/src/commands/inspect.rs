// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 只读的文件系统操作：`ls` / `cat` / `stat`。
//!
//! 三条都只开只读卷（`Volume::open`），不触发 journal，也不写超级块。

use std::io::Write;
use std::path::Path;

use qzsfs_core::Volume;

use crate::args::{self, Args, take_switch};
use crate::pass;

/// `qzsfs ls <镜像> [路径] [-l] [--passphrase-file 文件]`
pub(crate) fn ls_cmd(args: &[String]) -> Result<(), u8> {
    let (long, rest) = take_switch(args, "-l");
    let a = args::parse_common(&rest)?;
    let path = a.positional.first().map_or("/", String::as_str);
    ls(&a.image, pass::require_pass(a.pass)?, path, long)
}

#[derive(Clone, clap::Args)]
pub(crate) struct LsArgs {

    #[arg(short = 'l')]
    long: bool,

    #[command(flatten)]
    other: Args

}

pub(crate) fn new_ls_cmd(mut a: LsArgs) -> crate::FinalResult<()> {
    a.other.resolve()?;
    ls(&a.other.image, 
        pass::require_pass(a.other.pass)?, 
        a.other.positional.first().map_or("/", String::as_str), 
        a.long)
}

/// `qzsfs cat <镜像> <路径> [--passphrase-file 文件]`
pub(crate) fn cat_cmd(args: &[String]) -> Result<(), u8> {
    let a = args::parse_common(args)?;
    let Some(path) = a.positional.first() else {
        eprintln!("qzsfs cat needs a path");
        return Err(1);
    };
    cat(&a.image, pass::require_pass(a.pass)?, path)
}

pub(crate) fn new_cat_cmd(mut a: Args) -> crate::FinalResult<()> {
    a.resolve()?;
    let Some(path) = a.positional.first() else {
        eprintln!("qzsfs cat needs a path");
        return Err(1);
    };
    cat(&a.image, pass::require_pass(a.pass)?, path)
}

/// `qzsfs stat <镜像> <路径> [--passphrase-file 文件]`
pub(crate) fn stat_cmd(args: &[String]) -> Result<(), u8> {
    let a = args::parse_common(args)?;
    let Some(path) = a.positional.first() else {
        eprintln!("qzsfs stat needs a path");
        return Err(1);
    };
    stat(&a.image, pass::require_pass(a.pass)?, path)
}

pub(crate) fn new_stat_cmd(mut a: Args) -> crate::FinalResult<()> {
    a.resolve()?;
    let Some(path) = a.positional.first() else {
        eprintln!("qzsfs stat needs a path");
        return Err(1);
    };
    stat(&a.image, pass::require_pass(a.pass)?, path)
}

fn ls(image: &Path, pass: Vec<u8>, path: &str, long: bool) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(crate::exit_of)?;
    let ino = vol.resolve(path).map_err(crate::exit_of)?;
    let node = vol.read_inode(ino).map_err(crate::exit_of)?;
    if !node.is_dir() {
        eprintln!("{path} is not a directory");
        return Err(1);
    }
    for e in vol.read_dir(ino).map_err(crate::exit_of)? {
        let name = String::from_utf8_lossy(&e.name).into_owned();
        if long {
            let node = vol.read_inode(e.inode).map_err(crate::exit_of)?;
            let kind = if node.is_dir() {
                'd'
            } else if node.is_symlink() {
                'l'
            } else {
                '-'
            };
            println!(
                "{kind}{:03o} {:>10} {:>10} {}",
                node.mode & 0o777,
                node.size,
                e.inode,
                name
            );
        } else {
            println!("{}\t{}", e.inode, name);
        }
    }
    Ok(())
}

fn cat(image: &Path, pass: Vec<u8>, path: &str) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(crate::exit_of)?;
    let ino = vol.resolve(path).map_err(crate::exit_of)?;
    let data = vol.read_file(ino).map_err(crate::exit_of)?;
    let mut out = std::io::stdout().lock();
    out.write_all(&data).map_err(|e| {
        eprintln!("writing to stdout failed: {e}");
        2
    })?;
    out.flush().ok();
    Ok(())
}

fn stat(image: &Path, pass: Vec<u8>, path: &str) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(crate::exit_of)?;
    let ino = vol.resolve(path).map_err(crate::exit_of)?;
    let node = vol.read_inode(ino).map_err(crate::exit_of)?;
    println!("inode      {ino}");
    println!("mode       0o{:o}", node.mode);
    println!("nlink      {}", node.nlink);
    println!("size       {}", node.size);
    println!("blocks     {}", node.blocks);
    println!("generation {}", node.generation);
    let extents = vol.collect_extents(&node).map_err(crate::exit_of)?;
    println!("extents    {}", extents.len());
    for e in extents {
        println!("  logic {} → phys {} × {}", e.logic, e.phys, e.len);
    }
    Ok(())
}
