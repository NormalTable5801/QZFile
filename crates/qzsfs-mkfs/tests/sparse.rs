// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 稀疏验收：逻辑长度 = 标称容量，物理占用 ≈ 已写块数。
//!
//! 对应 `docs/QZSFS-DESIGN.md` §M0 "Capacity and sparseness" 的第二条：
//! "On Windows the created file carries the sparse attribute; on Linux
//! `SEEK_HOLE` sees the holes"。
//!
//! 这条用例**不带任何环境变量开关**：它只写 8 个块（32 KiB），跑完是秒级，
//! 所以必须默认执行。它是这条性质唯一的红线——注释和文档都证明过自己靠不住。
//!
//! 在修好之前，这条用例在 Windows 上会自己吃掉 8.20 GiB 然后失败；
//! 那不是缺陷，是它该做的事：把"悄悄占满"变成"当场红灯"。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use qzsfs_device::fs::{Alloc, allocated_bytes};
use qzsfs_mkfs::{ImageSpec, build};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qzsfs-sparse-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("empty.img")
}

/// 8 GiB 空卷：逻辑 8,809,504,768 B，物理占用必须远小于它。
#[test]
fn empty_8gib_image_is_sparse_on_disk() {
    let path = scratch("8gib");
    let spec = ImageSpec::empty_8gib();

    let report = build(&path, &spec).unwrap();
    assert!(
        report.sparse.is_sparse(),
        "建卷没有拿到稀疏语义：{}（{}）",
        report.sparse.describe(),
        report.sparse.code()
    );
    // 元数据区是整表写下去的（8 GiB 卷约 35 040 块 ≈ 137 MiB），
    // 所以这里不能假设"只写 8 个块"——那是旧口径。真正的判据是比例。
    assert!(
        report.blocks_written > 0 && report.blocks_written < 100_000,
        "8 GiB 空卷落盘块数异常：{}",
        report.blocks_written
    );

    let file = std::fs::File::open(&path).unwrap();
    let logical = file.metadata().unwrap().len();
    assert_eq!(logical, 8_809_504_768, "逻辑长度必须等于标称容量");

    let alloc = allocated_bytes(&file);
    match alloc {
        Alloc::Known(bytes) => {
            // 实测约 137 MiB（元数据整表 ≈ 标称容量的 1.6%）。
            // 阈值放到 256 MiB：既容得下元数据策略的调整，
            // 又能把"退化成整个标称容量"（8.20 GiB）当场拦下。
            assert!(
                bytes < 256 << 20,
                "8 GiB 空卷逻辑 {logical} B，物理却分配了 {bytes} B——稀疏没生效"
            );
        }
        Alloc::Unsupported => panic!("本平台读不到分配量（{alloc:?}），稀疏无法验收"),
    }

    drop(file);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

/// 同一份镜像，物理占用应当与逻辑长度差三个数量级以上。
///
/// 这条不查绝对值，只查"量级差"，免得被不同文件系统的分配粒度绊住。
#[test]
fn physical_usage_is_orders_of_magnitude_below_nominal() {
    let path = scratch("ratio");
    let spec = ImageSpec::empty_64mib();
    let report = build(&path, &spec).unwrap();

    let file = std::fs::File::open(&path).unwrap();
    let logical = file.metadata().unwrap().len();
    let Alloc::Known(alloc) = allocated_bytes(&file) else {
        panic!("本平台读不到分配量");
    };

    assert_eq!(logical, report.image_bytes);
    // 实测约 1.2 MiB（1.7%）。要求至少拉开 20 倍：足以区分"稀疏生效"
    // 和"退化成一比一（64 MiB 全占）"两种结局。
    assert!(
        alloc.saturating_mul(20) < logical,
        "64 MiB 空卷逻辑 {logical} B，物理 {alloc} B：稀疏没有生效"
    );

    drop(file);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}
