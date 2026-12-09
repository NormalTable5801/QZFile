// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `mini-mkfs` 命令行：`mini-mkfs --size 8GiB --out /path/img [--seed hex] [--label 文本]`。
//!
//! 只打印摘要与整镜像 BLAKE3，不提供任何"改卷"动作：它是生成器，不是工具。

use std::path::PathBuf;
use std::process::ExitCode;

use qzsfs_mkfs::{ImageSpec, build, image_hash};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("mini-mkfs: {msg}");
            ExitCode::from(6)
        }
    }
}

fn run() -> Result<(), String> {
    let mut size = "8GiB".to_string();
    let mut out: Option<PathBuf> = None;
    let mut seed_hex: Option<String> = None;
    let mut label = "qzsfs-test".to_string();

    let mut args = qz_cli_support::args().into_iter();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--size" => size = args.next().ok_or("--size 缺值")?,
            "--out" => out = Some(PathBuf::from(args.next().ok_or("--out 缺值")?)),
            "--seed" => seed_hex = Some(args.next().ok_or("--seed 缺值")?),
            "--label" => label = args.next().ok_or("--label 缺值")?,
            "--help" | "-h" => {
                println!("用法：mini-mkfs --size 8GiB --out 镜像 [--seed 64位hex] [--label 文本]");
                return Ok(());
            }
            other => return Err(format!("未知参数 {other}")),
        }
    }

    let out = out.ok_or("缺 --out")?;
    let bytes = parse_size(&size)?;
    let mut spec = ImageSpec::empty_8gib();
    spec.total_blocks = bytes / 4096;
    spec.label = label;
    if let Some(h) = seed_hex {
        let raw = hex_decode(&h)?;
        spec.seed = raw
            .as_slice()
            .try_into()
            .map_err(|_| "--seed 必须是 32 B（64 个 hex）")?;
    }

    let report = build(&out, &spec).map_err(|e| e.to_string())?;
    let hash = image_hash(&out).map_err(|e| e.to_string())?;

    println!("镜像        {}", out.display());
    println!(
        "逻辑长度    {} B（{:.3} GiB）",
        report.image_bytes,
        report.image_bytes as f64 / (1u64 << 30) as f64
    );
    println!(
        "数据区      {} 块 = {:.3} GiB",
        report.layout.total_blocks,
        report.layout.nominal_bytes() as f64 / (1u64 << 30) as f64
    );
    println!("固定开销    {} B", report.layout.overhead_bytes());
    println!("落盘块数    {}", report.blocks_written);
    println!("write_ops   {}", report.write_ops);
    println!("image_uuid  {}", hex_encode(&report.image_uuid));
    println!("BLAKE3      {}", hex_encode(&hash));
    Ok(())
}

/// `8GiB` / `64MiB` / 纯字节数。
fn parse_size(s: &str) -> Result<u64, String> {
    let (num, mul) = if let Some(v) = s.strip_suffix("GiB") {
        (v, 1u64 << 30)
    } else if let Some(v) = s.strip_suffix("MiB") {
        (v, 1u64 << 20)
    } else if let Some(v) = s.strip_suffix("KiB") {
        (v, 1u64 << 10)
    } else {
        (s, 1)
    };
    let n: u64 = num.parse().map_err(|_| format!("看不懂容量 {s}"))?;
    n.checked_mul(mul).ok_or_else(|| "容量溢出".to_string())
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("hex 长度必须是偶数".to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or("非法 hex")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("非法 hex")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn hex_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}
