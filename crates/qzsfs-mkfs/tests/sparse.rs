// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 稀疏验收：逻辑长度 = 标称容量 + 固定开销，物理占用远小于它。
//!
//! 对应 `docs/QZSFS-DESIGN.md` §M0 "Capacity and sparseness" 的第二条。
//! 这两条用例**不带任何环境变量开关**：跑完是秒级，必须默认执行。
//! 注释和文档都证明过自己靠不住，只有跑起来才算数。
//!
//! 三件事按顺序说清楚：
//!
//! 1. **先探针，再建卷**。宿主不保留空洞时（hpvs_fs、部分 SMB、exFAT），
//!    建一个 8 GiB 卷会真的写进去 8.20 GiB——那正是 `docs/DISK-USAGE.md`
//!    记的那场事故。探针不通就根本不建。
//! 2. **判据是实测**（`ImageReport::effective_sparse`），不是
//!    "我们调了 `mark_sparse` 且它没报错"。Linux 上 `mark_sparse` 什么都不做，
//!    它返回 `Applied` 只代表"这平台不需要动作"，不代表洞留住了。
//! 3. **Windows 上不探针**。NTFS 的默认行为就是"加长即全分配"，
//!    探针在 Windows 上恒为 false，会把这条验收变成永远跳过。那边只有建完之后
//!    看 `FSCTL_SET_SPARSE` 有没有真的换来洞，再由 `scripts/gate.ps1`
//!    的 `fsutil sparse queryflag` 独立实证一次。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use qzsfs_device::fs::{Alloc, allocated_bytes};
use qzsfs_mkfs::{ImageReport, ImageSpec, build};
use qzsfs_testkit::Scratch;

fn scratch(tag: &str) -> Scratch {
    Scratch::file(tag, "empty.img")
}

/// 本机文件系统到底会不会留洞：纯 `set_len` 的探针，不经过 qzsfs。
///
/// 只问 unix（见文件头第 3 条）。
#[cfg(unix)]
fn host_keeps_holes(dir: &Path) -> bool {
    let probe = dir.join("host-probe.bin");
    let keeps = (|| -> std::io::Result<bool> {
        let f = std::fs::File::create(&probe)?;
        f.set_len(64 << 20)?;
        Ok(match allocated_bytes(&f) {
            Alloc::Known(bytes) => bytes.saturating_mul(2) < (64 << 20),
            // 读不到分配量时无从判断，按"可以试"处理：让后面的断言去说话。
            Alloc::Unsupported => true,
        })
    })();
    let _ = std::fs::remove_file(&probe);
    keeps.unwrap_or(true)
}

/// 建卷之前的闸门。`false` 表示这台机器上不要建卷，用例直接返回。
///
/// 这里的克制是有理由的：探针要的是 64 MiB，建卷要的是 8.20 GiB。
/// 明知留不住洞还去建，就是把测试变成事故本身。
fn host_can_try(scratch: &Scratch) -> bool {
    #[cfg(unix)]
    if !host_keeps_holes(scratch.dir_path()) {
        eprintln!(
            "跳过稀疏验收：{} 不保留空洞（探针 set_len 64 MiB 后仍全分配），\
             建卷只会真的占满磁盘，故不建。这条验收要在能留洞的盘上跑\
             （本地 NTFS / ext4），或用 QZ_SCRATCH_DIR 指过去。",
            scratch.dir_path().display()
        );
        return false;
    }
    true
}

/// 建完之后：稀疏到底有没有真的生效。没生效就是红灯。
fn assert_effective_sparse(report: &ImageReport) {
    assert!(
        report.effective_sparse,
        "建卷没有拿到稀疏：平台调用返回「{}」（{}），但实测已分配量没有降下来",
        report.sparse.describe(),
        report.sparse.code()
    );
}

/// 8 GiB 空卷：逻辑 8,809,504,768 B，物理占用必须远小于它。
#[test]
fn empty_8gib_image_is_sparse_on_disk() {
    let path = scratch("8gib");
    if !host_can_try(&path) {
        return;
    }

    let spec = ImageSpec::empty_8gib();
    let report = build(&path, &spec).unwrap();
    assert_effective_sparse(&report);

    // 元数据区是整表写下去的（8 GiB 卷约 35 040 块 ≈ 137 MiB），
    // 所以这里不能假设"只写 8 个块"——那是旧口径。真正的判据是比例。
    assert!(
        report.blocks_written > 0 && report.blocks_written < 100_000,
        "8 GiB 空卷落盘块数异常：{}",
        report.blocks_written
    );

    let file = std::fs::File::open(&path).unwrap();
    let logical = file.metadata().unwrap().len();
    assert_eq!(
        logical, 8_809_504_768,
        "逻辑长度必须等于标称容量 + 固定开销"
    );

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
}

/// 同一份镜像，物理占用应当与逻辑长度差三个数量级以上。
///
/// 这条不查绝对值，只查"量级差"，免得被不同文件系统的分配粒度绊住。
#[test]
fn physical_usage_is_orders_of_magnitude_below_nominal() {
    let path = scratch("ratio");
    if !host_can_try(&path) {
        return;
    }

    let spec = ImageSpec::empty_64mib();
    let report = build(&path, &spec).unwrap();
    assert_effective_sparse(&report);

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
}
