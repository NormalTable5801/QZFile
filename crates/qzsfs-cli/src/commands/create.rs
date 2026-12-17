// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs create`：建空卷。
//!
//! 只有一条建卷路径：`qzsfs-mkfs::create_image`（与 golden 共用布局代码）。
//! 这里只做三件事：算容量、拒绝覆盖、把口令从文件 / fd（H4 管道）/ 环境变量拿进来。

use std::path::PathBuf;

use qzsfs_format::Layout;

use crate::pass;
use crate::render::{hex, human};

/// `create` 的参数：它有自己的选项，而且**不需要**已有镜像。
#[derive(clap::Args)]
pub(crate) struct CreateArgs {
    /// Image file to create.
    image: PathBuf,
    /// Nominal capacity (bytes), default 8 GiB; 64M-16T, base 1024, 4 KiB aligned.
    #[arg(long, value_name = "SIZE", default_value = "8G", value_parser = qzsfs_format::parse_size)]
    size: u64,
    /// Volume label.
    #[arg(long, value_name = "NAME", default_value = "QZSFS")]
    label: String,
    /// Overwrite the target if it already exists.
    #[arg(long)]
    force: bool,
    /// Read the passphrase from a file.
    #[arg(long = "passphrase-file", value_name = "FILE")]
    pass_file: Option<PathBuf>,
    /// Read one passphrase frame from an inherited fd.
    #[arg(
        long = "passphrase-fd",
        value_name = "N",
        value_parser = clap::value_parser!(i32).range(0..)
    )]
    pass_fd: Option<i32>,
}

/// `qzsfs create <镜像> [--size 8G] [--label 名字] [--force] [--passphrase-file 文件 | --passphrase-fd N]`
pub(crate) fn cmd(a: CreateArgs) -> Result<(), u8> {
    let pass = match (&a.pass_file, a.pass_fd) {
        (Some(f), _) => Some(pass::read_pass_file(&f.to_string_lossy())?),
        (None, Some(fd)) => Some(pass::read_pass_fd(fd)?),
        (None, None) => std::env::var_os("QZSFS_PASSPHRASE")
            .map(|e| e.to_string_lossy().into_owned().into_bytes()),
    };

    let layout = Layout::from_size_bytes(a.size).map_err(|e| {
        eprintln!("invalid capacity: {e}");
        eprintln!("--size ranges from 64M to 16T, base 1024 (K/M/G/T), and must be 4 KiB aligned");
        1
    })?;

    let Some(pass) = pass else {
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
