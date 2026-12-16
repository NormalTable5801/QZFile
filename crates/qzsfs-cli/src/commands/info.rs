// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs info`：明文头一定要读；给了口令再读卷内摘要。
//!
//! `--porcelain` 输出 `key=value` 行（每个键只出现一次），给 GUI / 脚本用；
//! 这是 G0 的 JSON 之前的最小机器可读契约，**键名改动等于协议改动**，要同步文档。

use std::path::Path;

use qzsfs_core::Volume;
use qzsfs_device::fs::{Alloc, allocated_bytes};
use qzsfs_format::PlainHeader;

use crate::args::{self, Args, take_switch};
use crate::render::hex;

pub(crate) fn cmd(args: &[String]) -> Result<(), u8> {
    let (porcelain, rest) = take_switch(args, "--porcelain");
    let a = args::parse_common(&rest)?;
    info(&a.image, a.pass.as_deref(), porcelain)
}

#[derive(Clone, clap::Args)]
pub(crate) struct InfoArgs {

    #[arg(long)]
    porcelain: bool,

    #[command(flatten)]
    other: Args
}

pub(crate) fn new_cmd(mut a: InfoArgs) -> crate::FinalResult<()> {
    a.other.resolve()?;
    info(&a.other.image, a.other.pass.as_deref(), a.porcelain)
}

/// 只读第一个块。比块还短的镜像在这里就报 2。
fn read_block(image: &Path) -> Result<[u8; 4096], u8> {
    use std::io::Read;
    let mut f = std::fs::File::open(image).map_err(|e| {
        eprintln!("opening the image failed: {e}");
        2
    })?;
    let mut block = [0u8; 4096];
    f.read_exact(&mut block).map_err(|e| {
        eprintln!("reading the superblock failed: {e}");
        2
    })?;
    Ok(block)
}

/// 宿主文件的两个尺寸。
///
/// 逻辑长度由建卷时的 `set_len` 决定，永远等于标称容量加固定开销；
/// 物理占用才是真吃掉的磁盘。**两者差得远，说明稀疏生效；差不多，说明没生效**
/// —— 磁盘占用是不是真的只随写入增长，看的就是它。
fn image_sizes(image: &Path) -> (u64, Alloc) {
    // 长度走 core 的口径：块设备的 `st_size` 是 0，直接读 metadata 会把一个
    // 完好的裸分区印成 0 B。
    match std::fs::File::open(image) {
        Ok(f) => {
            let len = qzsfs_core::image_len(&f).unwrap_or(0);
            (len, allocated_bytes(&f))
        }
        Err(_) => (0, Alloc::Unsupported),
    }
}

/// 数一遍用掉的密钥槽：标识区清零、盐区非零，才算一个槽。
fn count_slots(header: &PlainHeader<'_>) -> usize {
    let mut used = 0;
    for i in 0..qzsfs_format::KEY_SLOTS {
        if let Some(slot) = header.slot(i)
            && slot[0] == 0
            && slot[1] == 0
            && slot[16..48].iter().any(|b| *b != 0)
        {
            used += 1;
        }
    }
    used
}

/// 明文头能给出的键，顺序即输出顺序。
fn header_kv(
    header: &PlainHeader<'_>,
    used_slots: usize,
    image_len: u64,
    alloc: &Alloc,
) -> Vec<(&'static str, String)> {
    vec![
        ("format_ver", header.format_ver().to_string()),
        ("block_size", header.block_size().to_string()),
        ("total_blocks", header.total_blocks().to_string()),
        ("nominal_bytes", (header.total_blocks() * 4096).to_string()),
        ("image_uuid", hex(&header.image_uuid())),
        (
            "feature_flags",
            format!("0x{:016x}", header.feature_flags()),
        ),
        ("slots_used", used_slots.to_string()),
        ("image_bytes", image_len.to_string()),
        (
            "allocated_bytes",
            match alloc {
                Alloc::Known(b) => b.to_string(),
                Alloc::Unsupported => "unknown".to_string(),
            },
        ),
        (
            "sparse",
            if is_sparse(image_len, alloc) {
                "yes"
            } else {
                "no"
            }
            .to_string(),
        ),
    ]
}

/// 判定口径与 `qzsfs doctor` 一致：物理占用不到逻辑的一半才算稀疏。
/// 元数据区实测约 1.6%，正常镜像离这条线很远；踩线就是洞没留住。
fn is_sparse(image_len: u64, alloc: &Alloc) -> bool {
    match alloc {
        Alloc::Known(b) => b.saturating_mul(2) < image_len,
        Alloc::Unsupported => false,
    }
}

/// 卷内摘要的键，接在 [`header_kv`] 后面。
fn body_kv(vol: &Volume) -> Vec<(&'static str, String)> {
    let fs = vol.statfs();
    let used_blocks = vol.body.total_blocks - vol.body.free_blocks;
    vec![
        ("seq", vol.seq.to_string()),
        ("label", vol.body.volume_label.clone()),
        ("epoch", vol.body.epoch.to_string()),
        ("inodes", vol.body.inode_count.to_string()),
        ("free_inodes", vol.body.free_inodes.to_string()),
        ("used_blocks", used_blocks.to_string()),
        ("body_total_blocks", vol.body.total_blocks.to_string()),
        ("free_blocks", vol.body.free_blocks.to_string()),
        ("free_bytes", fs.free_bytes().to_string()),
        (
            "journal",
            if vol.body.journal_head == vol.body.journal_tail {
                "clean".to_string()
            } else {
                "pending".to_string()
            },
        ),
        ("write_ops", vol.body.write_ops.to_string()),
        ("journal_frames", vol.body.journal_frames.to_string()),
        ("journal_blocks", vol.body.journal_blocks.to_string()),
        // 结构起始块：故障注入（TEST-PLAN §8 第 4 级）与外部工具要按块定位，
        // 又不该在脚本里重算一遍布局公式（layout.rs 是唯一实现）。
        ("journal_start", vol.body.journal_start.to_string()),
        (
            "inode_bitmap_start",
            vol.body.inode_bitmap_start.to_string(),
        ),
        (
            "block_bitmap_start",
            vol.body.block_bitmap_start.to_string(),
        ),
        ("inode_table_start", vol.body.inode_table_start.to_string()),
        ("data_start", vol.body.data_start.to_string()),
    ]
}

/// 人读的明文头部分。magic 是编译期常量，所以直接印。
fn print_header(header: &PlainHeader<'_>, used_slots: usize, image_len: u64, alloc: &Alloc) {
    println!("magic          QZSFSBIN");
    println!("format_ver     {}", header.format_ver());
    println!("block_size     {}", header.block_size());
    println!("image_uuid     {}", hex(&header.image_uuid()));
    println!("feature_flags  0x{:016x}", header.feature_flags());
    println!(
        "nominal        {} blocks = {} B",
        header.total_blocks(),
        header.total_blocks() * 4096
    );
    println!(
        "key slots      used {used_slots} / {}",
        qzsfs_format::KEY_SLOTS
    );
    match alloc {
        Alloc::Known(bytes) => {
            println!(
                "image file     logical {} B / physical {} B ({})",
                image_len,
                bytes,
                if is_sparse(image_len, alloc) {
                    "sparse"
                } else {
                    "not sparse: disk usage equals the logical size"
                }
            );
            println!(
                "               physical is {:.2}% of logical",
                (*bytes as f64) * 100.0 / (image_len.max(1) as f64)
            );
        }
        Alloc::Unsupported => println!(
            "image file     logical {} B / physical unreadable (this platform does not report allocation)",
            image_len
        ),
    }
}

/// 人读的卷内部分。
fn print_body(vol: &Volume) {
    let fs = vol.statfs();
    let used_blocks = vol.body.total_blocks - vol.body.free_blocks;
    println!("label          {}", vol.body.volume_label);
    println!("superblock seq {}", vol.seq);
    println!("epoch          {}", vol.body.epoch);
    println!(
        "inodes         {} ({} free)",
        vol.body.inode_count, vol.body.free_inodes
    );
    println!(
        "data blocks    used {used_blocks} / {}",
        vol.body.total_blocks
    );
    println!(
        "journal        {} frames ({} blocks)",
        vol.body.journal_frames, vol.body.journal_blocks
    );
    println!("write_ops      {}", vol.body.write_ops);
    println!(
        "free space     {} B / {} B ({} free blocks)",
        fs.free_bytes(),
        fs.total_bytes(),
        fs.blocks_free
    );
}

fn info(image: &Path, pass: Option<&[u8]>, porcelain: bool) -> Result<(), u8> {
    let block = read_block(image)?;
    let header = PlainHeader::parse(&block).map_err(|e| {
        eprintln!("invalid plain header: {e}");
        6
    })?;
    header.validate().map_err(|e| {
        eprintln!("invalid plain header: {e}");
        6
    })?;

    let used_slots = count_slots(&header);
    let (image_len, alloc) = image_sizes(image);
    let mut kv = header_kv(&header, used_slots, image_len, &alloc);
    let vol = match pass {
        Some(pass) => Some(Volume::open(image, pass).map_err(crate::exit_of)?),
        None => None,
    };
    if let Some(vol) = &vol {
        kv.extend(body_kv(vol));
    }

    if porcelain {
        for (k, v) in &kv {
            println!("{k}={v}");
        }
        return Ok(());
    }

    print_header(&header, used_slots, image_len, &alloc);
    match &vol {
        Some(vol) => print_body(vol),
        None => println!("(no passphrase: volume summary skipped)"),
    }
    Ok(())
}
