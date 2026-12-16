// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs bench`：三组基准（顺序、随机 4K、元数据），在**自己的临时卷**上跑。
//!
//! 与 SPEC §10 示例的差别只有一处：
//! SPEC 写的是 `qzsfs bench qzsfs.bin --size 1G`，即在给定镜像上跑。本实现改成
//! "自己建一个临时卷、跑完删掉"：在用户的真卷里写 1 GiB 基准数据，
//! 轻则占满容量，重则把 `write_ops` 打掉一半。
//!
//! 数字只对自己有意义：同一台机器、同一份命令才能对比。

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use qzsfs_core::Volume;
use qzsfs_mkfs::{CreateOptions, create_image};

/// 一次基准的规模。默认值刻意小：跑完要分钟级以内才有用。
pub(crate) struct Plan {
    /// 卷标称容量（字节）。
    pub(crate) volume_bytes: u64,
    /// 顺序写/读的文件大小（字节）。
    pub(crate) file_bytes: u64,
    /// 随机 4 KiB 写次数。
    pub(crate) random_ops: u64,
    /// 元数据操作次数（建 4 KiB 文件 + 删）。
    pub(crate) meta_ops: u64,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            // Lro-Steven-aq suggest do not use `<<` or `>>`.
            // they are not easy to read.
            volume_bytes: 256 << 20,
            file_bytes: 32 << 20,
            random_ops: 200,
            meta_ops: 200,
        }
    }
}

/// `qzsfs bench [--size 卷] [--file 数据量] [--ops 次数] [--dir 目录]`
///
/// 没有镜像参数：bench 自己建临时卷（理由见模块注释）。
pub(crate) fn cmd(args: &[String]) -> Result<(), u8> {
    use crate::args::take_value;

    let mut plan = Plan::default();
    let mut dir = std::env::temp_dir();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--size" => {
                let v = take_value(args, &mut i, arg)?;
                plan.volume_bytes = qzsfs_format::parse_size(v).map_err(|e| {
                    eprintln!("cannot parse --size: {v} ({e})");
                    1
                })?;
            }
            "--file" => {
                let v = take_value(args, &mut i, arg)?;
                plan.file_bytes = qzsfs_format::parse_size(v).map_err(|e| {
                    eprintln!("cannot parse --file: {v} ({e})");
                    1
                })?;
            }
            "--ops" => {
                let v = take_value(args, &mut i, arg)?;
                plan.random_ops = v.parse().map_err(|_| {
                    eprintln!("--ops expects an integer: {v}");
                    1
                })?;
                plan.meta_ops = plan.random_ops;
            }
            "--dir" => {
                dir = std::path::PathBuf::from(take_value(args, &mut i, arg)?);
            }
            other => {
                eprintln!("unknown argument {other}");
                return Err(1);
            }
        }
    }
    run(&plan, &dir)
}

/// Temp struct for parse arguments.
/// #### Author: Lro-Steven-aq
#[derive(clap::Args, Clone)]
pub(super) struct BenchArguments {

    #[arg(long, value_name = "SIZE", default_value = "256M", value_parser = parse_size_arg)]
    size: u64,

    #[arg(long, value_name = "SIZE", default_value = "32M", value_parser = parse_size_arg)]
    file: u64,

    #[arg(long, value_name = "N", default_value_t = 200)]
    ops: u64,

    #[arg(long, value_name = "DIR")]
    dir: Option<PathBuf>,
}

#[inline]
fn parse_size_arg(raw: &str) -> Result<u64, String> {
    qzsfs_format::parse_size(raw).map_err(|e| format!("{raw}: {e} (examples: 256M / 1G)"))
}


pub(crate) fn new_cmd(a: BenchArguments) -> crate::FinalResult<()> {
    let plan = Plan {
        volume_bytes: a.size,
        file_bytes: a.file,
        random_ops: a.ops,
        meta_ops: a.ops,
    };
    let dir = a.dir.unwrap_or_else(std::env::temp_dir);
    run(&plan, &dir)
}

struct Measured {
    mkfs: Duration,
    seq_write: Duration,
    seq_read: Duration,
    rand_write: Duration,
    meta: Duration,
    fsck: Duration,
    clean: bool,
    blocks_written: u64,
    write_ops: u64,
}

pub(crate) fn run(plan: &Plan, dir: &Path) -> Result<(), u8> {
    let image = dir.join(format!("qzsfs-bench-{}.img", std::process::id()));
    let pass = random_passphrase();

    println!("qzsfs bench");
    println!(
        "  volume {} / sequential file {} / random 4K × {} / metadata × {}",
        human(plan.volume_bytes),
        human(plan.file_bytes),
        plan.random_ops,
        plan.meta_ops
    );
    println!("  scratch image {}", image.display());

    let total = Instant::now();

    let t = Instant::now();
    let report = create_image(
        &image,
        &CreateOptions {
            total_blocks: plan.volume_bytes / 4096,
            passphrase: pass.clone(),
            label: "qzsfs-bench".to_string(),
        },
    )
    .map_err(|e| {
        eprintln!("creating the image failed: {e}");
        2
    })?;
    let mkfs = t.elapsed();

    let mut vol = Volume::open_rw(&image, &pass).map_err(|e| {
        eprintln!("opening the volume failed: {e}");
        e.exit_code()
    })?;
    let root = vol.resolve("/").map_err(|e| {
        eprintln!("resolving the root directory failed: {e}");
        1
    })?;

    let (ino, seq_write) = write_seq(&mut vol, root, plan.file_bytes)?;
    let seq_read = read_seq(&mut vol, ino, plan.file_bytes)?;
    let rand_write = write_random(&mut vol, ino, plan.file_bytes, plan.random_ops)?;
    let meta = churn_meta(&mut vol, root, plan.meta_ops)?;

    let fsck_t = Instant::now();
    let clean = vol.fsck().map(|r| r.is_clean()).unwrap_or(false);
    let fsck = fsck_t.elapsed();
    drop(vol);

    let _ = std::fs::remove_file(&image);

    let m = Measured {
        mkfs,
        seq_write,
        seq_read,
        rand_write,
        meta,
        fsck,
        clean,
        blocks_written: report.blocks_written,
        write_ops: report.write_ops,
    };
    print_report(plan, &m, total.elapsed());
    Ok(())
}

/// 顺序写：一个文件，走分块事务。
fn write_seq(vol: &mut Volume, root: u64, bytes: u64) -> Result<(u64, Duration), u8> {
    let payload = vec![0xa5u8; bytes as usize];
    let t = Instant::now();
    let ino = vol.put_file(root, "bench.bin", &payload).map_err(|e| {
        eprintln!("sequential write failed: {e}");
        e.exit_code()
    })?;
    Ok((ino, t.elapsed()))
}

/// 顺序读：128 KiB 一段，和 FUSE 预读窗口同粒度。
fn read_seq(vol: &mut Volume, ino: u64, bytes: u64) -> Result<Duration, u8> {
    let t = Instant::now();
    let mut off = 0u64;
    let mut sum = 0u64;
    while off < bytes {
        let want = (bytes - off).min(128 << 10);
        let chunk = vol.read_file_range(ino, off, want as usize).map_err(|e| {
            eprintln!("sequential read failed: {e}");
            e.exit_code()
        })?;
        sum += chunk.len() as u64;
        off += want;
    }
    assert_eq!(sum, bytes);
    Ok(t.elapsed())
}

/// 随机 4 KiB 写：LCG 生成偏移，不引入 rand 依赖。
fn write_random(vol: &mut Volume, ino: u64, bytes: u64, ops: u64) -> Result<Duration, u8> {
    let t = Instant::now();
    let mut seed = 0x5a5a_1234_9e37_79b9u64;
    let blocks = bytes / 4096;
    for _ in 0..ops {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let blk = seed % blocks.max(1);
        vol.write_file_at(ino, blk * 4096, &[0x3cu8; 4096])
            .map_err(|e| {
                eprintln!("random write failed: {e}");
                e.exit_code()
            })?;
    }
    Ok(t.elapsed())
}

/// 元数据：建 N 个 4 KiB 文件，再全删。
fn churn_meta(vol: &mut Volume, root: u64, ops: u64) -> Result<Duration, u8> {
    let t = Instant::now();
    for i in 0..ops {
        let name = format!("m{i:05}.bin");
        vol.put_file(root, &name, &[0x11u8; 4096]).map_err(|e| {
            eprintln!("metadata create failed: {e}");
            e.exit_code()
        })?;
    }
    for i in 0..ops {
        let name = format!("m{i:05}.bin");
        vol.unlink(root, &name).map_err(|e| {
            eprintln!("metadata unlink failed: {e}");
            e.exit_code()
        })?;
    }
    Ok(t.elapsed())
}

fn print_report(plan: &Plan, m: &Measured, total: Duration) {
    println!();
    println!(
        "  mkfs      {}   {} ({} blocks written)",
        dur(m.mkfs),
        human(plan.volume_bytes),
        m.blocks_written
    );
    println!(
        "  seq write {}   {}/s",
        dur(m.seq_write),
        mib_s(plan.file_bytes, m.seq_write)
    );
    println!(
        "  seq read  {}   {}/s (128 KiB runs)",
        dur(m.seq_read),
        mib_s(plan.file_bytes, m.seq_read)
    );
    println!(
        "  rand 4K   {} ops  {}   {} ops/s",
        plan.random_ops,
        dur(m.rand_write),
        per_s(plan.random_ops, m.rand_write)
    );
    println!(
        "  metadata  {} create + {} unlink  {}   {} ops/s",
        plan.meta_ops,
        plan.meta_ops,
        dur(m.meta),
        per_s(plan.meta_ops * 2, m.meta)
    );
    println!(
        "  fsck     {}  {}",
        dur(m.fsck),
        if m.clean { "clean" } else { "problems" }
    );
    println!("  total     {}", dur(total));

    if m.blocks_written > 0 {
        println!("  write_ops {} (when the image was created)", m.write_ops);
    }
}

fn random_passphrase() -> Vec<u8> {
    let mut b = [0u8; 16];
    if getrandom::fill(&mut b).is_err() {
        b = [0u8; 16];
    }
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<String>()
        .into_bytes()
}

fn dur(d: std::time::Duration) -> String {
    let ms = d.as_millis();
    if ms < 1000 {
        format!("{ms} ms")
    } else {
        format!("{}.{} s", ms / 1000, (ms % 1000) / 100)
    }
}

fn mib_s(bytes: u64, d: std::time::Duration) -> String {
    let secs = d.as_secs_f64().max(0.000_001);
    format!("{:.1} MiB", (bytes as f64 / (1 << 20) as f64) / secs)
}

fn per_s(n: u64, d: std::time::Duration) -> String {
    let secs = d.as_secs_f64().max(0.000_001);
    format!("{:.0}", n as f64 / secs)
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut unit = 0usize;
    let mut denom = 1u64;
    while unit + 1 < UNITS.len() && bytes >= denom * 1024 {
        denom *= 1024;
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes} B");
    }
    format!(
        "{}.{} {}",
        bytes / denom,
        (bytes % denom) * 10 / denom,
        UNITS[unit]
    )
}
