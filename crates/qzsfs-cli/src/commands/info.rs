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

use crate::args::{self, take_switch};
use crate::render::hex;

pub(crate) fn cmd(args: &[String]) -> Result<(), u8> {
    let (porcelain, rest) = take_switch(args, "--porcelain");
    let a = args::parse_common(&rest)?;
    info(&a.image, a.pass.as_deref(), porcelain)
}

/// 只读第一个块。比块还短的镜像在这里就报 2。
fn read_block(image: &Path) -> Result<[u8; 4096], u8> {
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
    Ok(block)
}

/// 宿主文件的两个尺寸。
///
/// 逻辑长度由建卷时的 `set_len` 决定，永远等于标称容量加固定开销；
/// 物理占用才是真吃掉的磁盘。**两者差得远，说明稀疏生效；差不多，说明没生效**
/// —— 这是 `docs/DISK-USAGE.md` 那几十 GB 事故的直接判据。
fn image_sizes(image: &Path) -> (u64, Alloc) {
    let len = std::fs::metadata(image).map(|m| m.len()).unwrap_or(0);
    let alloc = match std::fs::File::open(image) {
        Ok(f) => allocated_bytes(&f),
        Err(_) => Alloc::Unsupported,
    };
    (len, alloc)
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
        // 下面三个是新增键（只加不改，老的解析方不受影响）。
        // `allocated_bytes` 在平台读不到分配量时给 unknown，不假装成 0。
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
        // 事务粒度由 journal 容量决定（`txn_blocks()`），脚本要按它判"已提交部分"的边界，
        // 不能再把 128 块那个上限常量当粒度硬编码。
        ("journal_frames", vol.body.journal_frames.to_string()),
        ("journal_blocks", vol.body.journal_blocks.to_string()),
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
        "标称容量       {} 块 = {} B",
        header.total_blocks(),
        header.total_blocks() * 4096
    );
    println!(
        "密钥槽         已用 {used_slots} / {}",
        qzsfs_format::KEY_SLOTS
    );
    // 这一行是给"磁盘怎么突然满了"这个问题准备的第一现场：
    // 标称容量和物理占用必须摆在一起，否则用户永远只看得到那个大的数。
    match alloc {
        Alloc::Known(bytes) => {
            println!(
                "镜像文件       逻辑 {} B / 物理 {} B（{}）",
                image_len,
                bytes,
                if is_sparse(image_len, alloc) {
                    "稀疏生效"
                } else {
                    "未稀疏：磁盘按逻辑长度占用"
                }
            );
            println!(
                "               物理占逻辑的 {:.2}%",
                (*bytes as f64) * 100.0 / (image_len.max(1) as f64)
            );
        }
        Alloc::Unsupported => println!(
            "镜像文件       逻辑 {} B / 物理 读不到（本平台不报已分配量）",
            image_len
        ),
    }
}

/// 人读的卷内部分。
fn print_body(vol: &Volume) {
    let fs = vol.statfs();
    let used_blocks = vol.body.total_blocks - vol.body.free_blocks;
    println!("卷标           {}", vol.body.volume_label);
    println!("超级块 seq     {}", vol.seq);
    println!("epoch          {}", vol.body.epoch);
    println!(
        "inode 数       {}（空闲 {}）",
        vol.body.inode_count, vol.body.free_inodes
    );
    println!(
        "数据块         已用 {used_blocks} / {}",
        vol.body.total_blocks
    );
    println!(
        "journal        {} 帧（{} 块）",
        vol.body.journal_frames, vol.body.journal_blocks
    );
    println!("write_ops      {}", vol.body.write_ops);
    println!(
        "可用空间       {} B / {} B（{} 空闲块）",
        fs.free_bytes(),
        fs.total_bytes(),
        fs.blocks_free
    );
}

fn info(image: &Path, pass: Option<&[u8]>, porcelain: bool) -> Result<(), u8> {
    let block = read_block(image)?;
    let header = PlainHeader::parse(&block).map_err(|e| {
        eprintln!("明文头不合法：{e}");
        6
    })?;
    header.validate().map_err(|e| {
        eprintln!("明文头不合法：{e}");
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
        None => println!("（没给口令：卷内摘要跳过）"),
    }
    Ok(())
}
