//! `qzsfs`：`info` 不带口令也能跑，`ls` / `cat` / `stat` / `fsck` / `put` 要解锁。
//! M3 起有写命令 `put`（只建新文件，不覆盖）；没有 `rm`/`mkdir` 之前不假装有。
//!
//! 口令只从 `--passphrase-file` 或 `QZSFS_PASSPHRASE` 来，**不走 argv**：
//! argv 会进 `ps` 与 shell 历史（与 `qzsbox` 同一条纪律）。
//!
//! 退出码：0 成功、1 用法或路径不存在、2 I/O、3 认证失败、5 解锁失败、6 结构不合法。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use qzsfs_core::{MountError, Volume};
use qzsfs_format::PlainHeader;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

fn run(args: &[String]) -> Result<(), u8> {
    let Some(cmd) = args.first() else {
        usage();
        return Err(1);
    };
    match cmd.as_str() {
        "info" => {
            let a = parse_common(&args[1..])?;
            info(&a.image, a.pass.as_deref())
        }
        "ls" => {
            let long = args.iter().any(|x| x == "-l");
            let a = parse_common(
                &args[1..]
                    .iter()
                    .filter(|x| *x != "-l")
                    .cloned()
                    .collect::<Vec<_>>(),
            )?;
            let path = a.positional.first().map_or("/", String::as_str);
            ls(&a.image, require_pass(a.pass)?, path, long)
        }
        "cat" => {
            let a = parse_common(&args[1..])?;
            let Some(path) = a.positional.first() else {
                eprintln!("qzsfs cat 需要路径");
                return Err(1);
            };
            cat(&a.image, require_pass(a.pass)?, path)
        }
        "recover" => {
            let a = parse_common(&args[1..])?;
            recover(&a.image, require_pass(a.pass)?)
        }
        "fsck" => {
            let a = parse_common(&args[1..])?;
            fsck(&a.image, require_pass(a.pass)?)
        }
        "stat" => {
            let a = parse_common(&args[1..])?;
            let Some(path) = a.positional.first() else {
                eprintln!("qzsfs stat 需要路径");
                return Err(1);
            };
            stat(&a.image, require_pass(a.pass)?, path)
        }
        "mkdir" => {
            let a = parse_common(&args[1..])?;
            let Some(path) = a.positional.first() else {
                eprintln!("qzsfs mkdir 需要路径");
                return Err(1);
            };
            mkdir(&a.image, require_pass(a.pass)?, path)
        }
        "rm" | "unlink" => {
            let a = parse_common(&args[1..])?;
            let Some(path) = a.positional.first() else {
                eprintln!("qzsfs rm 需要路径");
                return Err(1);
            };
            remove(&a.image, require_pass(a.pass)?, path, false)
        }
        "rmdir" => {
            let a = parse_common(&args[1..])?;
            let Some(path) = a.positional.first() else {
                eprintln!("qzsfs rmdir 需要路径");
                return Err(1);
            };
            remove(&a.image, require_pass(a.pass)?, path, true)
        }
        "mv" => {
            let a = parse_common(&args[1..])?;
            let (Some(from), Some(to)) = (a.positional.first(), a.positional.get(1)) else {
                eprintln!("qzsfs mv 需要 <源> <目标>");
                return Err(1);
            };
            rename(&a.image, require_pass(a.pass)?, from, to)
        }
        "truncate" => {
            let a = parse_common(&args[1..])?;
            let (Some(path), Some(size)) = (a.positional.first(), a.positional.get(1)) else {
                eprintln!("qzsfs truncate 需要 <路径> <字节数>");
                return Err(1);
            };
            let Ok(size) = size.parse::<u64>() else {
                eprintln!("字节数不合法：{size}");
                return Err(1);
            };
            truncate(&a.image, require_pass(a.pass)?, path, size)
        }
        "put" => {
            let a = parse_common(&args[1..])?;
            let (Some(path), Some(local)) = (a.positional.first(), a.positional.get(1)) else {
                eprintln!("qzsfs put 需要 <卷内路径> <本地文件>");
                return Err(1);
            };
            put(&a.image, require_pass(a.pass)?, path, Path::new(local))
        }
        "version" | "--version" => {
            println!("qzsfs {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" | "--help" | "-h" => {
            usage();
            Ok(())
        }
        other => {
            eprintln!("未知命令 {other}");
            usage();
            Err(1)
        }
    }
}

fn usage() {
    println!(
        "用法：
  qzsfs info <镜像> [--passphrase-file 文件]
  qzsfs ls   <镜像> [路径] [-l] [--passphrase-file 文件]
  qzsfs cat  <镜像> <路径> [--passphrase-file 文件]
  qzsfs stat <镜像> <路径> [--passphrase-file 文件]
  qzsfs recover <镜像> [--passphrase-file 文件]  重放 journal（脏卷先跑这个）
  qzsfs fsck <镜像> [--passphrase-file 文件]     只读扫描，有问题退出码 6
  qzsfs put  <镜像> <卷内路径> <本地文件> [--passphrase-file 文件]   建新文件（不覆盖）
  qzsfs mkdir    <镜像> <路径> [--passphrase-file 文件]
  qzsfs rm       <镜像> <路径> [--passphrase-file 文件]             删文件
  qzsfs rmdir    <镜像> <路径> [--passphrase-file 文件]             删空目录
  qzsfs mv       <镜像> <源> <目标> [--passphrase-file 文件]         改名/移动文件
  qzsfs truncate <镜像> <路径> <字节数> [--passphrase-file 文件]
  qzsfs version | help

口令也可以放环境变量 QZSFS_PASSPHRASE（不设口令参数，免得进 ps 与历史）。"
    );
}

/// 一次解析的产物：镜像、口令、剩余位置参数。
struct Args {
    image: PathBuf,
    pass: Option<Vec<u8>>,
    positional: Vec<String>,
}

/// 抽出 `--passphrase-file` 与非选项参数。第一个非选项是镜像，其余按顺序给命令用。
fn parse_common(args: &[String]) -> Result<Args, u8> {
    let mut positional: Vec<String> = Vec::new();
    let mut pass: Option<Vec<u8>> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--passphrase-file" => {
                let Some(f) = args.get(i + 1) else {
                    eprintln!("--passphrase-file 缺值");
                    return Err(1);
                };
                match std::fs::read(f) {
                    Ok(mut raw) => {
                        while raw.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
                            raw.pop();
                        }
                        pass = Some(raw);
                    }
                    Err(e) => {
                        eprintln!("读口令文件失败：{e}");
                        return Err(2);
                    }
                }
                i += 2;
            }
            other if other.starts_with("--") => {
                eprintln!("未知参数 {other}");
                return Err(1);
            }
            other => {
                positional.push(other.to_string());
                i += 1;
            }
        }
    }
    if let Some(env) = std::env::var_os("QZSFS_PASSPHRASE")
        && pass.is_none()
    {
        pass = Some(env.to_string_lossy().into_owned().into_bytes());
    }
    let Some(image) = positional.first().map(PathBuf::from) else {
        usage();
        return Err(1);
    };
    positional.remove(0);
    Ok(Args {
        image,
        pass,
        positional,
    })
}

fn require_pass(pass: Option<Vec<u8>>) -> Result<Vec<u8>, u8> {
    pass.ok_or_else(|| {
        eprintln!("这条命令要解锁：给 --passphrase-file 或设 QZSFS_PASSPHRASE");
        1
    })
}

fn map_err(e: MountError) -> u8 {
    eprintln!("{e}");
    e.exit_code()
}

fn info(image: &Path, pass: Option<&[u8]>) -> Result<(), u8> {
    use std::io::Read;
    let mut f = std::fs::File::open(image).map_err(|e| {
        eprintln!("打开镜像失败：{e}");
        2
    })?;
    let mut block = [0u8; 4096];
    f.read_exact(&mut block).map_err(|e| {
        eprintln!("读超级块失败：{e}");
        2
    })?;
    let header = PlainHeader::parse(&block).map_err(|e| {
        eprintln!("明文头不合法：{e}");
        6
    })?;
    header.validate().map_err(|e| {
        eprintln!("明文头不合法：{e}");
        6
    })?;

    println!("magic          QZSFSBIN");
    println!("format_ver     {}", header.format_ver());
    println!("block_size     {}", header.block_size());
    println!("image_uuid     {}", hex(&header.image_uuid()));
    println!("feature_flags  0x{:016x}", header.feature_flags());
    println!(
        "标称容量       {} 块 = {} B",
        header.total_blocks(),
        header.total_blocks() * 4096
    );

    let mut used_slots = 0;
    for i in 0..qzsfs_format::KEY_SLOTS {
        if let Some(slot) = header.slot(i)
            && slot[0] == 0
            && slot[1] == 0
            && slot[16..48].iter().any(|b| *b != 0)
        {
            used_slots += 1;
        }
    }
    println!(
        "密钥槽         已用 {used_slots} / {}",
        qzsfs_format::KEY_SLOTS
    );

    if let Some(pass) = pass {
        let vol = Volume::open(image, pass).map_err(map_err)?;
        println!("卷标           {}", vol.body.volume_label);
        println!("超级块 seq     {}", vol.seq);
        println!("epoch          {}", vol.body.epoch);
        println!(
            "inode 数       {}（空闲 {}）",
            vol.body.inode_count, vol.body.free_inodes
        );
        println!(
            "数据块         已用 {} / {}",
            vol.body.total_blocks - vol.body.free_blocks,
            vol.body.total_blocks
        );
        println!(
            "journal        {} 帧（{} 块）",
            vol.body.journal_frames, vol.body.journal_blocks
        );
        println!("write_ops      {}", vol.body.write_ops);
        let fs = vol.statfs();
        println!(
            "可用空间       {} B / {} B（{} 空闲块）",
            fs.free_bytes(),
            fs.total_bytes(),
            fs.blocks_free
        );
    }
    Ok(())
}

fn ls(image: &Path, pass: Vec<u8>, path: &str, long: bool) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(map_err)?;
    let ino = vol.resolve(path).map_err(map_err)?;
    let node = vol.read_inode(ino).map_err(map_err)?;
    if !node.is_dir() {
        eprintln!("{path} 不是目录");
        return Err(1);
    }
    for e in vol.read_dir(ino).map_err(map_err)? {
        let name = String::from_utf8_lossy(&e.name).into_owned();
        if long {
            let node = vol.read_inode(e.inode).map_err(map_err)?;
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
    let mut vol = Volume::open(image, &pass).map_err(map_err)?;
    let ino = vol.resolve(path).map_err(map_err)?;
    let data = vol.read_file(ino).map_err(map_err)?;
    let mut out = std::io::stdout().lock();
    out.write_all(&data).map_err(|e| {
        eprintln!("写标准输出失败：{e}");
        2
    })?;
    out.flush().ok();
    Ok(())
}

fn recover(image: &Path, pass: Vec<u8>) -> Result<(), u8> {
    let vol = Volume::recover(image, &pass).map_err(map_err)?;
    println!(
        "journal 已重放：head = tail = {}，位图 inode {} 个 / 块 {} 个",
        vol.body.journal_head, vol.body.inode_count, vol.body.total_blocks
    );
    Ok(())
}

fn fsck(image: &Path, pass: Vec<u8>) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(map_err)?;
    let report = vol.fsck().map_err(map_err)?;
    println!(
        "inode {} 个（目录 {} / 文件 {} / 符号链接 {}），数据块 {} 个",
        report.inodes_live, report.dirs, report.files, report.symlinks, report.data_blocks_owned
    );
    println!(
        "位图：inode {} 置位、块 {} 置位",
        report.bitmap_inodes_set, report.bitmap_blocks_set
    );
    if report.is_clean() {
        println!("干净：0 项问题");
        return Ok(());
    }
    for issue in &report.issues {
        eprintln!("[{}] {}", issue.code, issue.detail);
    }
    eprintln!("共 {} 项问题", report.issues.len());
    Err(6)
}

fn stat(image: &Path, pass: Vec<u8>, path: &str) -> Result<(), u8> {
    let mut vol = Volume::open(image, &pass).map_err(map_err)?;
    let ino = vol.resolve(path).map_err(map_err)?;
    let node = vol.read_inode(ino).map_err(map_err)?;
    println!("inode      {ino}");
    println!("mode       0o{:o}", node.mode);
    println!("nlink      {}", node.nlink);
    println!("size       {}", node.size);
    println!("blocks     {}", node.blocks);
    println!("generation {}", node.generation);
    let extents = vol.collect_extents(&node).map_err(map_err)?;
    println!("extents    {}", extents.len());
    for e in extents {
        println!("  logic {} → phys {} × {}", e.logic, e.phys, e.len);
    }
    Ok(())
}

/// 把卷内路径拆成 (父路径, 名字)。
fn split_path(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((dir, name)) => (if dir.is_empty() { "/" } else { dir }, name),
        None => ("/", path),
    }
}

fn fail(e: MountError) -> u8 {
    eprintln!("{e}");
    e.exit_code()
}

fn mkdir(image: &Path, pass: Vec<u8>, path: &str) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(map_err)?;
    let (parent_path, name) = split_path(path);
    if name.is_empty() {
        eprintln!("卷内路径缺少目录名");
        return Err(1);
    }
    let parent = vol.resolve(parent_path).map_err(map_err)?;
    let ino = vol.mkdir(parent, name).map_err(fail)?;
    println!("已建目录 {path}（inode {ino}）");
    Ok(())
}

fn remove(image: &Path, pass: Vec<u8>, path: &str, dir: bool) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(map_err)?;
    let (parent_path, name) = split_path(path);
    if name.is_empty() {
        eprintln!("不能删除根目录");
        return Err(1);
    }
    let parent = vol.resolve(parent_path).map_err(map_err)?;
    if dir {
        vol.rmdir(parent, name).map_err(fail)?;
        println!("已删目录 {path}");
    } else {
        vol.unlink(parent, name).map_err(fail)?;
        println!("已删文件 {path}");
    }
    Ok(())
}

fn rename(image: &Path, pass: Vec<u8>, from: &str, to: &str) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(map_err)?;
    let (from_dir, from_name) = split_path(from);
    let (to_dir, to_name) = split_path(to);
    if from_name.is_empty() || to_name.is_empty() {
        eprintln!("源或目标缺少名字");
        return Err(1);
    }
    let a = vol.resolve(from_dir).map_err(map_err)?;
    let b = vol.resolve(to_dir).map_err(map_err)?;
    vol.rename(a, from_name, b, to_name).map_err(fail)?;
    println!("已移动 {from} → {to}");
    Ok(())
}

fn truncate(image: &Path, pass: Vec<u8>, path: &str, size: u64) -> Result<(), u8> {
    let mut vol = Volume::open_rw(image, &pass).map_err(map_err)?;
    let ino = vol.resolve(path).map_err(map_err)?;
    vol.truncate(ino, size).map_err(fail)?;
    println!("已把 {path} 设为 {size} 字节");
    Ok(())
}

/// 建新文件。父目录必须是已存在的目录，名字已存在 → 退出码 7。
fn put(image: &Path, pass: Vec<u8>, path: &str, local: &Path) -> Result<(), u8> {
    let data = std::fs::read(local).map_err(|e| {
        eprintln!("读本地文件失败：{e}");
        2
    })?;
    let mut vol = Volume::open_rw(image, &pass).map_err(map_err)?;
    let (parent_path, name) = match path.rsplit_once('/') {
        Some((dir, name)) => (if dir.is_empty() { "/" } else { dir }, name),
        None => ("/", path),
    };
    if name.is_empty() {
        eprintln!("卷内路径缺少文件名");
        return Err(1);
    }
    let parent = vol.resolve(parent_path).map_err(map_err)?;
    let ino = vol.put_file(parent, name, &data).map_err(|e| {
        let code = e.exit_code();
        eprintln!("{e}");
        code
    })?;
    println!("已写入 {path}（inode {ino}，{} 字节）", data.len());
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
