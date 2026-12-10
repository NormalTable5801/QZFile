// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs create`：建空卷。
//!
//! 只有一条建卷路径：`qzsfs-mkfs::create_image`（与 golden 共用布局代码）。
//! 这里只做三件事：算容量、拒绝覆盖、把口令从文件 / fd（H4 管道）/ 环境变量拿进来。

use std::path::PathBuf;

use qzsfs_format::Layout;

use crate::args::{parse_fd, take_value};
use crate::pass;
use crate::render::{hex, human};
use crate::usage;

pub(crate) fn cmd(args: &[String]) -> Result<(), u8> {
    let a = parse(args)?;

    let layout = Layout::from_size_bytes(a.size).map_err(|e| {
        eprintln!("容量不合法：{e}");
        eprintln!("--size 取值 64M–16T，1024 进制（K/M/G/T），必须 4 KiB 对齐");
        1
    })?;

    let Some(pass) = a.pass else {
        eprintln!("建卷要口令：给 --passphrase-file 或设 QZSFS_PASSPHRASE");
        return Err(1);
    };
    if pass.is_empty() {
        eprintln!("口令不能为空");
        return Err(1);
    }

    if a.image.exists() && !a.force {
        eprintln!("目标已存在：{}（要覆盖加 --force）", a.image.display());
        return Err(7);
    }

    let report = qzsfs_mkfs::create_image(
        &a.image,
        &qzsfs_mkfs::CreateOptions {
            total_blocks: layout.total_blocks,
            passphrase: pass,
            label: a.label.clone(),
        },
    )
    .map_err(|e| {
        eprintln!("{e}");
        match e {
            qzsfs_mkfs::MkfsError::Io(_) | qzsfs_mkfs::MkfsError::Entropy => 2,
            qzsfs_mkfs::MkfsError::LabelTooLong => 1,
            qzsfs_mkfs::MkfsError::Layout(_) | qzsfs_mkfs::MkfsError::Crypto(_) => 6,
        }
    })?;

    println!("已建卷 {}", a.image.display());
    println!(
        "  标称容量   {}（{} 块 × 4 KiB）",
        human(layout.nominal_bytes()),
        layout.total_blocks
    );
    // 逻辑长度是格式的一部分；物理占用才是宿主真正付出的一块。
    // 两者在稀疏生效时差几十倍，在 SMB / exFAT / 旧版建出来的镜像上会一比一——
    // 用户有权在自己终端里看到这个差别，而不是事后去资源管理器里发现。
    let alloc = std::fs::File::open(&a.image).map_or(qzsfs_device::fs::Alloc::Unsupported, |f| {
        qzsfs_device::fs::allocated_bytes(&f)
    });

    // 逻辑长度 = 标称容量 + 固定开销（inode 表、journal、备份布局各占一块地），
    // 不是"等于标称容量"：8 GiB 卷的差值约 53 606 块 ≈ 209 MiB，说错会让人对着
    // 资源管理器怀疑自己建错了卷。
    println!(
        "  镜像长度   {}（标称 {} + 固定开销 {}）",
        human(report.image_bytes),
        human(report.layout.nominal_bytes()),
        human(
            report
                .image_bytes
                .saturating_sub(report.layout.nominal_bytes())
        )
    );
    match alloc {
        qzsfs_device::fs::Alloc::Known(bytes) => println!(
            "  物理占用   {}（落盘 {} 块）",
            human(bytes),
            report.blocks_written
        ),
        qzsfs_device::fs::Alloc::Unsupported => {
            println!("  物理占用   读不到（本平台不报已分配量）")
        }
    }
    // 判据是实测（`effective_sparse`），不是"我们调了 mark_sparse"。
    // 网盘 / SMB / exFAT 上 mark_sparse 会成功、空洞却留不住，
    // 这里如果按调用结果报"已生效"，就等于把几十 GB 的坑藏起来。
    if report.effective_sparse {
        println!("  稀疏       ✓ 生效（{}）", report.sparse.describe());
    } else {
        eprintln!(
            "  稀疏       ⚠ 没生效：宿主不保留空洞，这个卷会按镜像长度（约 {}）占用磁盘。",
            human(report.image_bytes)
        );
        eprintln!("             卷本身可用。想省盘就把镜像放到本地 NTFS / ext4 卷上重建；");
        eprintln!(
            "             宿主返回的是「{}」。",
            report.sparse.describe()
        );
    }
    println!("  卷标       {}", a.label);
    println!("  image_uuid {}", hex(&report.image_uuid));
    println!(
        "  密钥槽     1 / {}（口令槽，Argon2id 256 MiB / 3 轮 / 4 道）",
        qzsfs_format::KEY_SLOTS
    );
    println!("  write_ops  {}", report.write_ops);
    Ok(())
}

/// `create` 的参数。单独解析：它有三个自己的选项，而且**不需要**已有镜像。
struct CreateArgs {
    image: PathBuf,
    /// 标称容量（字节），默认 8 GiB。
    size: u64,
    label: String,
    force: bool,
    pass: Option<Vec<u8>>,
}

/// `qzsfs create <镜像> [--size 8G] [--label 名字] [--force] [--passphrase-file 文件 | --passphrase-fd N]`
fn parse(args: &[String]) -> Result<CreateArgs, u8> {
    let mut positional: Vec<String> = Vec::new();
    let mut size: Option<u64> = None;
    let mut label: Option<String> = None;
    let mut force = false;
    let mut pass: Option<Vec<u8>> = None;
    // H4：GUI 递过来的管道编号。建卷也要接，否则 GUI 的"新建卷"必失败。
    let mut pass_fd: Option<i32> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--size" => {
                let v = take_value(args, &mut i, arg)?;
                size = Some(qzsfs_format::parse_size(v).map_err(|e| {
                    eprintln!("--size 解析不了：{v}（{e}；例：8G / 512M）");
                    1
                })?);
            }
            "--label" => {
                label = Some(take_value(args, &mut i, arg)?.to_string());
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--passphrase-fd" => {
                let raw = take_value(args, &mut i, arg)?;
                pass_fd = Some(parse_fd(raw, arg, "一个非负整数", true)?);
            }
            other if other.starts_with("--passphrase-fd=") => {
                let raw = &other["--passphrase-fd=".len()..];
                pass_fd = Some(parse_fd(raw, "--passphrase-fd", "一个非负整数", true)?);
                i += 1;
            }
            "--passphrase-file" => {
                let f = take_value(args, &mut i, arg)?;
                pass = Some(pass::read_pass_file(f)?);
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
    // 口令来源三条，与 `parse_common` 同一顺序：文件 / fd（H4 管道） / 环境变量。
    // 建卷也要走 `--passphrase-fd`：GUI 触发的每一次带口令动作都是这条通道，
    // 少了它，GUI 的"新建卷"会在 KDF 之前就被 CLI 判成"未知参数"退出。
    if pass.is_none()
        && let Some(fd) = pass_fd
    {
        pass = Some(pass::read_pass_fd(fd)?);
    }
    if let Some(env) = std::env::var_os("QZSFS_PASSPHRASE")
        && pass.is_none()
    {
        pass = Some(env.to_string_lossy().into_owned().into_bytes());
    }

    if positional.len() > 1 {
        eprintln!("create 只收一个镜像路径，多给了：{}", positional[1]);
        return Err(1);
    }
    let Some(image) = positional.first().map(PathBuf::from) else {
        eprintln!("create 需要镜像路径");
        usage::print();
        return Err(1);
    };
    Ok(CreateArgs {
        image,
        size: size.unwrap_or(8 << 30),
        label: label.unwrap_or_else(|| "QZSFS".to_string()),
        force,
        pass,
    })
}
