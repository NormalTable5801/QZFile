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
        eprintln!("invalid capacity: {e}");
        eprintln!("--size ranges from 64M to 16T, base 1024 (K/M/G/T), and must be 4 KiB aligned");
        1
    })?;

    let Some(pass) = a.pass else {
        eprintln!(
            "creating an image needs a passphrase: pass --passphrase-file or set QZSFS_PASSPHRASE"
        );
        return Err(1);
    };
    if pass.is_empty() {
        eprintln!("passphrase must not be empty");
        return Err(1);
    }

    if a.image.exists() && !a.force {
        eprintln!(
            "target exists: {} (add --force to overwrite)",
            a.image.display()
        );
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

    println!("image created: {}", a.image.display());
    println!(
        "  nominal    {} ({} blocks × 4 KiB)",
        human(layout.nominal_bytes()),
        layout.total_blocks
    );
    let alloc = std::fs::File::open(&a.image).map_or(qzsfs_device::fs::Alloc::Unsupported, |f| {
        qzsfs_device::fs::allocated_bytes(&f)
    });

    println!(
        "  image size {} (nominal {} + fixed overhead {})",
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
            "  physical   {} ({} blocks on disk)",
            human(bytes),
            report.blocks_written
        ),
        qzsfs_device::fs::Alloc::Unsupported => {
            println!("  physical   unreadable (this platform does not report allocation)")
        }
    }
    if report.effective_sparse {
        println!("  sparse     ✓ active ({})", report.sparse.describe());
    } else {
        eprintln!(
            "  sparse     ⚠ not active: the host does not keep holes, so this image takes its full size (about {}).",
            human(report.image_bytes)
        );
        eprintln!(
            "             The volume still works. To save disk, put the image on a local NTFS / ext4 volume and create it again;"
        );
        eprintln!(
            "             the host reports \"{}\".",
            report.sparse.describe()
        );
    }
    println!("  label      {}", a.label);
    println!("  image_uuid {}", hex(&report.image_uuid));
    println!(
        "  key slots  1 / {} (passphrase slot, Argon2id 256 MiB / 3 passes / 4 lanes)",
        qzsfs_format::KEY_SLOTS
    );
    println!("  write_ops  {}", report.write_ops);
    Ok(())
}

pub(crate) fn new_cmd(mut a: CreateArgs) -> crate::FinalResult<()> {
    if a.pass.is_none() {
        a.pass = match (&a.pass_file, a.pass_fd) {
            (Some(f), _) => Some(pass::read_pass_file(&f.to_string_lossy())?),
            (None, Some(fd)) => Some(pass::read_pass_fd(fd)?),
            (None, None) => std::env::var_os("QZSFS_PASSPHRASE")
                .map(|e| e.to_string_lossy().into_owned().into_bytes()),
        };
    }

    let layout = Layout::from_size_bytes(a.size).map_err(|e| {
        eprintln!("invalid capacity: {e}");
        eprintln!("--size ranges from 64M to 16T, base 1024 (K/M/G/T), and must be 4 KiB aligned");
        1
    })?;

    let Some(pass) = a.pass else {
        eprintln!(
            "creating an image needs a passphrase: pass --passphrase-file or set QZSFS_PASSPHRASE"
        );
        return Err(1);
    };
    if pass.is_empty() {
        eprintln!("passphrase must not be empty");
        return Err(1);
    }

    if a.image.exists() && !a.force {
        eprintln!(
            "target exists: {} (add --force to overwrite)",
            a.image.display()
        );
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

    println!("image created: {}", a.image.display());
    println!(
        "  nominal    {} ({} blocks × 4 KiB)",
        human(layout.nominal_bytes()),
        layout.total_blocks
    );
    let alloc = std::fs::File::open(&a.image).map_or(qzsfs_device::fs::Alloc::Unsupported, |f| {
        qzsfs_device::fs::allocated_bytes(&f)
    });

    println!(
        "  image size {} (nominal {} + fixed overhead {})",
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
            "  physical   {} ({} blocks on disk)",
            human(bytes),
            report.blocks_written
        ),
        qzsfs_device::fs::Alloc::Unsupported => {
            println!("  physical   unreadable (this platform does not report allocation)")
        }
    }
    if report.effective_sparse {
        println!("  sparse     ✓ active ({})", report.sparse.describe());
    } else {
        eprintln!(
            "  sparse     ⚠ not active: the host does not keep holes, so this image takes its full size (about {}).",
            human(report.image_bytes)
        );
        eprintln!(
            "             The volume still works. To save disk, put the image on a local NTFS / ext4 volume and create it again;"
        );
        eprintln!(
            "             the host reports \"{}\".",
            report.sparse.describe()
        );
    }
    println!("  label      {}", a.label);
    println!("  image_uuid {}", hex(&report.image_uuid));
    println!(
        "  key slots  1 / {} (passphrase slot, Argon2id 256 MiB / 3 passes / 4 lanes)",
        qzsfs_format::KEY_SLOTS
    );
    println!("  write_ops  {}", report.write_ops);
    Ok(())
}

/// `create` 的参数。单独解析：它有三个自己的选项，而且**不需要**已有镜像。
#[derive(Clone, clap::Args)]
pub(crate) struct CreateArgs {
    image: PathBuf,
    /// 标称容量（字节），默认 8 GiB。
    #[arg(long, default_value = "8G", value_parser = qzsfs_format::parse_size)]
    size: u64,
    #[arg(long, default_value = "QZSFS")]
    label: String,
    #[arg(long)]
    force: bool,
    #[arg(skip)]
    pass: Option<Vec<u8>>,
    #[arg(long = "passphrase-file", value_name = "FILE")]
    pass_file: Option<PathBuf>,
    #[arg(
        long = "passphrase-fd",
        value_name = "N",
        value_parser = clap::value_parser!(i32).range(0..)
    )]
    pass_fd: Option<i32>,
}

/// `qzsfs create <镜像> [--size 8G] [--label 名字] [--force] [--passphrase-file 文件 | --passphrase-fd N]`
fn parse(args: &[String]) -> Result<CreateArgs, u8> {
    let mut positional: Vec<String> = Vec::new();
    let mut size: Option<u64> = None;
    let mut label: Option<String> = None;
    let mut force = false;
    let mut pass: Option<Vec<u8>> = None;
    let mut pass_fd: Option<i32> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--size" => {
                let v = take_value(args, &mut i, arg)?;
                size = Some(qzsfs_format::parse_size(v).map_err(|e| {
                    eprintln!("cannot parse --size: {v} ({e}; examples: 8G / 512M)");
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
                pass_fd = Some(parse_fd(raw, arg, "a non-negative integer", true)?);
            }
            other if other.starts_with("--passphrase-fd=") => {
                let raw = &other["--passphrase-fd=".len()..];
                pass_fd = Some(parse_fd(
                    raw,
                    "--passphrase-fd",
                    "a non-negative integer",
                    true,
                )?);
                i += 1;
            }
            "--passphrase-file" => {
                let f = take_value(args, &mut i, arg)?;
                pass = Some(pass::read_pass_file(f)?);
            }
            other if other.starts_with("--") => {
                eprintln!("unknown argument {other}");
                return Err(1);
            }
            other => {
                positional.push(other.to_string());
                i += 1;
            }
        }
    }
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
        eprintln!("create takes one image path; got more: {}", positional[1]);
        return Err(1);
    }
    let Some(image) = positional.first().map(PathBuf::from) else {
        eprintln!("create needs an image path");
        usage::print();
        return Err(1);
    };
    Ok(CreateArgs {
        image,
        size: size.unwrap_or(8 << 30),
        label: label.unwrap_or_else(|| "QZSFS".to_string()),
        force,
        pass,
        pass_file: None,
        pass_fd: None,
    })
}
