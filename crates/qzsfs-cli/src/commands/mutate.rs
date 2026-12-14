// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 改名字空间的命令：`mkdir` / `rm` / `rmdir` / `mv` / `truncate` / `put`。
//!
//! 共同点：都要开读写卷（`Volume::open_rw`），都要把卷内路径拆成"父目录 + 名字"
//! 再交给 `qzsfs-core`。这里只做拆分、校验与打印。

use std::fs::File;
use std::path::Path;

use qzsfs_core::Volume;

use crate::args;
use crate::args::Args;
use crate::pass;

/// `qzsfs mkdir <镜像> <路径> [--passphrase-file 文件]`
pub(crate) fn mkdir_cmd(args: &[String]) -> Result<(), u8> {
    let a = args::parse_common(args)?;
    let Some(path) = a.positional.first() else {
        eprintln!("qzsfs mkdir needs a path");
        return Err(1);
    };
    mkdir(&a.image, pass::require_pass(a.pass)?, path)
}

pub(crate) fn new_mkdir_cmd(mut a: Args) -> crate::FinalResult<()> {
    a.resolve()?;
    let Some(path) = a.positional.first() else {
        eprintln!("qzsfs mkdir needs a path");
        return Err(1);
    };
    mkdir(&a.image, pass::require_pass(a.pass)?, path)
}

/// `qzsfs rm|unlink <镜像> <路径> [--passphrase-file 文件]`
pub(crate) fn rm_cmd(args: &[String]) -> Result<(), u8> {
    let a = args::parse_common(args)?;
    let Some(path) = a.positional.first() else {
        eprintln!("qzsfs rm needs a path");
        return Err(1);
    };
    remove(&a.image, pass::require_pass(a.pass)?, path, false)
}

pub(crate) fn new_rm_cmd(mut a: Args) -> crate::FinalResult<()> {
    a.resolve()?;
    let Some(path) = a.positional.first() else {
        eprintln!("qzsfs rm needs a path");
        return Err(1);
    };
    remove(&a.image, pass::require_pass(a.pass)?, path, false)
}

/// `qzsfs rmdir <镜像> <路径> [--passphrase-file 文件]`
pub(crate) fn rmdir_cmd(args: &[String]) -> Result<(), u8> {
    let a = args::parse_common(args)?;
    let Some(path) = a.positional.first() else {
        eprintln!("qzsfs rmdir needs a path");
        return Err(1);
    };
    remove(&a.image, pass::require_pass(a.pass)?, path, true)
}

pub(crate) fn new_rmdir_cmd(mut a: Args) -> crate::FinalResult<()> {
    a.resolve()?;
    let Some(path) = a.positional.first() else {
        eprintln!("qzsfs rmdir needs a path");
        return Err(1);
    };
    remove(&a.image, pass::require_pass(a.pass)?, path, true)
}

/// `qzsfs mv <镜像> <源> <目标> [--passphrase-file 文件]`
pub(crate) fn mv_cmd(args: &[String]) -> Result<(), u8> {
    let a = args::parse_common(args)?;
    let (Some(from), Some(to)) = (a.positional.first(), a.positional.get(1)) else {
        eprintln!("qzsfs mv needs <source> <target>");
        return Err(1);
    };
    rename(&a.image, pass::require_pass(a.pass)?, from, to)
}

pub(crate) fn new_mv_cmd(mut a: Args) -> crate::FinalResult<()> {
    a.resolve()?;
    let (Some(from), Some(to)) = (a.positional.first(), a.positional.get(1)) else {
        eprintln!("qzsfs mv needs <source> <target>");
        return Err(1);
    };
    rename(&a.image, pass::require_pass(a.pass)?, from, to)
}

/// `qzsfs truncate <镜像> <路径> <字节数> [--passphrase-file 文件]`
pub(crate) fn truncate_cmd(args: &[String]) -> Result<(), u8> {
    let a = args::parse_common(args)?;
    let (Some(path), Some(size)) = (a.positional.first(), a.positional.get(1)) else {
        eprintln!("qzsfs truncate needs <path> <bytes>");
        return Err(1);
    };
    let Ok(size) = size.parse::<u64>() else {
        eprintln!("invalid byte count: {size}");
        return Err(1);
    };
    truncate(&a.image, pass::require_pass(a.pass)?, path, size)
}

pub(crate) fn new_truncate_cmd(mut a: Args) -> crate::FinalResult<()> {
    a.resolve()?;
    let (Some(path), Some(size)) = (a.positional.first(), a.positional.get(1)) else {
        eprintln!("qzsfs truncate needs <path> <bytes>");
        return Err(1);
    };
    let Ok(size) = size.parse::<u64>() else {
        eprintln!("invalid byte count: {size}");
        return Err(1);
    };
    truncate(&a.image, pass::require_pass(a.pass)?, path, size)
}

/// `qzsfs put <镜像> <卷内路径> <本地文件> [--passphrase-file 文件]`
pub(crate) fn put_cmd(args: &[String]) -> Result<(), u8> {
    let a = args::parse_common(args)?;
    let (Some(path), Some(local)) = (a.positional.first(), a.positional.get(1)) else {
        eprintln!("qzsfs put needs <path-in-volume> <local-file>");
        return Err(1);
    };
    put(
        &a.image,
        pass::require_pass(a.pass)?,
        path,
        Path::new(local),
    )
}

pub(crate) fn new_put_cmd(mut a: Args) -> crate::FinalResult<()> {
    a.resolve()?;
    let (Some(path), Some(local)) = (a.positional.first(), a.positional.get(1)) else {
        eprintln!("qzsfs put needs <path-in-volume> <local-file>");
        return Err(1);
    };
    put(
        &a.image,
        pass::require_pass(a.pass)?,
        path,
        Path::new(local),
    )
}

fn split_path(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((dir, name)) => (if dir.is_empty() { "/" } else { dir }, name),
        None => ("/", path),
    }
}

fn mkdir(image: &Path, pass: Vec<u8>, path: &str) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(crate::exit_of)?;
    let (parent_path, name) = split_path(path);
    if name.is_empty() {
        eprintln!("path in volume is missing the directory name");
        return Err(1);
    }
    let parent = vol.resolve(parent_path).map_err(crate::exit_of)?;
    let ino = vol.mkdir(parent, name).map_err(crate::exit_of)?;
    println!("created directory {path} (inode {ino})");
    Ok(())
}

fn remove(image: &Path, pass: Vec<u8>, path: &str, dir: bool) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(crate::exit_of)?;
    let (parent_path, name) = split_path(path);
    if name.is_empty() {
        eprintln!("cannot remove the root directory");
        return Err(1);
    }
    let parent = vol.resolve(parent_path).map_err(crate::exit_of)?;
    if dir {
        vol.rmdir(parent, name).map_err(crate::exit_of)?;
        println!("removed directory {path}");
    } else {
        vol.unlink(parent, name).map_err(crate::exit_of)?;
        println!("removed file {path}");
    }
    Ok(())
}

fn rename(image: &Path, pass: Vec<u8>, from: &str, to: &str) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(crate::exit_of)?;
    let (from_dir, from_name) = split_path(from);
    let (to_dir, to_name) = split_path(to);
    if from_name.is_empty() || to_name.is_empty() {
        eprintln!("source or target is missing a name");
        return Err(1);
    }
    let a = vol.resolve(from_dir).map_err(crate::exit_of)?;
    let b = vol.resolve(to_dir).map_err(crate::exit_of)?;
    vol.rename(a, from_name, b, to_name)
        .map_err(crate::exit_of)?;
    println!("moved {from} → {to}");
    Ok(())
}

fn truncate(image: &Path, pass: Vec<u8>, path: &str, size: u64) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(crate::exit_of)?;
    let ino = vol.resolve(path).map_err(crate::exit_of)?;
    vol.truncate(ino, size).map_err(crate::exit_of)?;
    println!("set {path} to {size} bytes");
    Ok(())
}

/// 建新文件。父目录必须是已存在的目录，名字已存在 → 退出码 7。
/// 建新文件，**流式**：一次只在内存里放 4 MiB。
///
/// 以前是 `fs::read` 整份读进来再 `put_file(&data)`：1 GiB 的文件就吃 1 GiB 常驻内存，
/// 这不是"慢一点"，是"小机器上直接 OOM"。命令行没有内核写回缓存可分块，
/// 所以这里自己切：先建空文件，再按 4 MiB 偏移写。
fn put(image: &Path, pass: Vec<u8>, path: &str, local: &Path) -> Result<(), u8> {
    const STEP: usize = 4 * 1024 * 1024;

    let mut file = File::open(local).map_err(|e| {
        eprintln!("reading the local file failed: {e}");
        2
    })?;
    let declared = file.metadata().map(|m| m.len()).map_err(|e| {
        eprintln!("reading the local file failed: {e}");
        2
    })?;

    let mut vol = Volume::open_rw(image, &pass).map_err(crate::exit_of)?;
    let (parent_path, name) = split_path(path);
    if name.is_empty() {
        eprintln!("path in volume is missing the file name");
        return Err(1);
    }
    let parent = vol.resolve(parent_path).map_err(crate::exit_of)?;

    let ino = vol.put_file(parent, name, &[]).map_err(|e| {
        let code = e.exit_code();
        eprintln!("{e}");
        code
    })?;

    let mut buf = vec![0u8; STEP];
    let mut off = 0u64;
    let mut next_report = 256u64 << 20;
    loop {
        let n = read_full(&mut file, &mut buf).map_err(|e| {
            eprintln!("reading the local file failed: {e}");
            2
        })?;
        if n == 0 {
            break;
        }
        if let Err(e) = vol.write_file_at(ino, off, &buf[..n]) {
            let _ = vol.unlink(parent, name);
            let code = e.exit_code();
            eprintln!("{e}");
            return Err(code);
        }
        off += n as u64;
        if off >= next_report {
            eprintln!("  wrote {} MiB / {} MiB", off >> 20, declared >> 20);
            next_report += 256 << 20;
        }
    }

    if off != declared {
        let _ = vol.unlink(parent, name);
        eprintln!(
            "the source file changed while it was being written (declared {declared} B, read {off} B)"
        );
        return Err(7);
    }

    println!("wrote {path} (inode {ino}, {off} bytes)");
    Ok(())
}

/// 读满一整个 `buf`（除文件尾），把"短读"当正常而不是错误。
fn read_full(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::io::Read;
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}
