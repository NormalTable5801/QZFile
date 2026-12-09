// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs info`：明文头一定要读；给了口令再读卷内摘要。
//!
//! `--porcelain` 输出 `key=value` 行（每个键只出现一次），给 GUI / 脚本用；
//! 这是 G0 的 JSON 之前的最小机器可读契约，**键名改动等于协议改动**，要同步文档。

use std::path::Path;

use qzsfs_core::Volume;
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
fn header_kv(header: &PlainHeader<'_>, used_slots: usize) -> Vec<(&'static str, String)> {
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
    ]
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
fn print_header(header: &PlainHeader<'_>, used_slots: usize) {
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
    let mut kv = header_kv(&header, used_slots);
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

    print_header(&header, used_slots);
    match &vol {
        Some(vol) => print_body(vol),
        None => println!("（没给口令：卷内摘要跳过）"),
    }
    Ok(())
}
