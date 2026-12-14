// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs doctor`：只读体检。回答一个问题：**这个卷现在敢不敢用来存东西**。
//!
//! 分两段：不带口令只用明文头（结构层），带口令再往下一层（开卷、journal、fsck）。
//! 不带口令时**不猜**使用率，直接写"跳过：需要口令"（ERRORS §4.4 的同一条口径）。
//!
//! 判据全部来自已有代码，不另立标准：`PlainHeader::validate`、`Volume::open`
//! （内部已经逐字段比对布局与镜像长度）、`Volume::fsck`。doctor 只负责汇总与呈现。

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use qzsfs_core::Volume;
use qzsfs_crypto::{SlotParams, slot_params};
use qzsfs_format::{BLOCK_SIZE, KEY_SLOTS, Layout, PlainHeader};

use crate::args::Args;

/// 体检报告：只数"✗"的条数，退出码由它决定（有 ✗ → 6）。
#[derive(Default)]
struct Report {
    fails: usize,
}

impl Report {
    fn ok(&self, label: &str, detail: impl AsRef<str>) {
        println!("  ✓ {label}  {}", detail.as_ref());
    }

    fn bad(&mut self, label: &str, detail: impl AsRef<str>) {
        self.fails += 1;
        println!("  ✗ {label}  {}", detail.as_ref());
    }

    fn skip(&self, label: &str, why: &str) {
        println!("  - {label}  skipped: {why}");
    }

    /// 不判红：卷是可用的，只是费盘。但必须被看见。
    fn warn(&self, label: &str, detail: impl AsRef<str>) {
        println!("  ⚠ {label}  {}", detail.as_ref());
    }
}

/// `qzsfs doctor <镜像> [--passphrase-file 文件]`
///
/// 口令可选：不给就只查明文头那一层（结构），给了再往卷内走。参数解析交给
/// [`crate::args::parse_common`]，doctor 没有自己的选项。
pub(crate) fn cmd(args: &[String]) -> Result<(), u8> {
    let a = crate::args::parse_common(args)?;
    run(&a.image, a.pass)
}

pub(crate) fn new_cmd(mut a: Args) -> crate::FinalResult<()> {
    a.resolve()?;
    run(&a.image, a.pass)
}

pub(crate) fn run(image: &Path, pass: Option<Vec<u8>>) -> Result<(), u8> {
    println!("qzsfs doctor {}", image.display());
    let mut r = Report::default();

    harden(&mut r);

    let (sb_a, sb_b) = match read_superblocks(image) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("reading the superblock failed: {e}");
            return Err(2);
        }
    };
    headers(&mut r, &sb_a, &sb_b);
    sparseness(&mut r, image, &sb_a, &sb_b);

    println!("[volume]");
    let Some(pass) = pass else {
        r.skip(
            "open volume",
            "passphrase required (--passphrase-file or QZSFS_PASSPHRASE)",
        );
        r.skip("journal state", "passphrase required");
        r.skip("fsck", "passphrase required");
        r.skip("write_ops", "passphrase required");
        return finish(r);
    };

    let Some(mut vol) = open_volume(&mut r, image, &pass) else {
        return finish(r);
    };
    journal(&mut r, &vol);
    capacity(&mut r, &vol);
    ops_headroom(&mut r, &vol);
    scan(&mut r, &mut vol);

    finish(r)
}

/// 宿主文件的稀疏体检：逻辑长度是标称容量，物理占用只该是元数据区那一块。
///
/// 不判红（SMB / exFAT / 旧版建出来的镜像都长这样，卷仍然能用），但必须报：
/// 8 GiB 的卷占掉 8.20 GiB 磁盘，是用户该知道的事实，不是内部细节。
fn sparseness(
    r: &mut Report,
    image: &Path,
    sb_a: &[u8; BLOCK_SIZE as usize],
    sb_b: &[u8; BLOCK_SIZE as usize],
) {
    let header = [sb_a, sb_b].iter().find_map(|raw| {
        PlainHeader::parse(*raw)
            .ok()
            .filter(|h| h.validate().is_ok())
    });
    let Some(header) = header else {
        r.skip("sparse", "plain header unusable; nominal capacity unknown");
        return;
    };
    let Ok(layout) = Layout::from_total_blocks(header.total_blocks()) else {
        r.skip("sparse", "total_blocks does not imply a layout");
        return;
    };
    let Ok(file) = std::fs::File::open(image) else {
        r.skip("sparse", "cannot open the image");
        return;
    };
    match qzsfs_device::fs::allocated_bytes(&file) {
        qzsfs_device::fs::Alloc::Known(bytes) => {
            let nominal = layout.nominal_bytes();
            if bytes.saturating_mul(2) > nominal {
                r.warn(
                    "sparse",
                    format!(
                        "physical {} ≈ nominal {}: the image is not sparse (SMB / exFAT / created by an older version), so the disk will fill up",
                        human(bytes),
                        human(nominal)
                    ),
                );
            } else {
                r.ok(
                    "sparse",
                    format!(
                        "physical {} / nominal {} ({:.1}%)",
                        human(bytes),
                        human(nominal),
                        (bytes as f64) * 100.0 / (nominal as f64)
                    ),
                );
            }
        }
        qzsfs_device::fs::Alloc::Unsupported => {
            r.skip("sparse", "allocation is unreadable on this platform")
        }
    }
}

/// 第零段：运行时加固（平台能力，不是这个卷的属性）。
fn harden(r: &mut Report) {
    println!("[hardening]");
    let h3 = qzsfs_device::harden::deny_dump();
    match h3 {
        qzsfs_device::Harden::Applied => {
            r.ok("H3 dump suppression", "applied（PR_SET_DUMPABLE=0）")
        }
        qzsfs_device::Harden::Mitigated => r.ok(
            "H3 dump suppression",
            "mitigated (process DACL tightened; administrators can still dump)",
        ),
        qzsfs_device::Harden::Unsupported => r.skip(
            "H3 dump suppression",
            "no equivalent on this platform (see THREAT-MODEL)",
        ),
        qzsfs_device::Harden::Failed(why) => r.bad("H3 dump suppression", format!("failed：{why}")),
    }
    if let Some(allowed) = qzsfs_device::harden::dumpable() {
        r.ok(
            "dumpable",
            if allowed {
                "still 1 (hardening did not take effect)"
            } else {
                "0 (blocked by the kernel)"
            },
        );
    }
}

/// 第一段：明文头（零密码学）。两块都读到了才比 uuid，只有一块也继续查槽。
fn headers(r: &mut Report, sb_a: &[u8; BLOCK_SIZE as usize], sb_b: &[u8; BLOCK_SIZE as usize]) {
    println!("[structure]");
    let ha = check_header(r, "A", sb_a);
    let hb = check_header(r, "B", sb_b);
    match (ha, hb) {
        (Some(a), Some(b)) => {
            if a.image_uuid() == b.image_uuid() {
                r.ok("A/B uuid match", hex(&a.image_uuid()));
            } else {
                r.bad(
                    "A/B uuid differ",
                    "the two headers point to different volumes",
                );
            }
            check_slots(r, sb_a);
        }
        (Some(_a), None) => {
            r.bad(
                "B unusable",
                "A is still valid, but the two-copy redundancy is nominal",
            );
            check_slots(r, sb_a);
        }
        (None, Some(_b)) => {
            r.bad(
                "A unusable",
                "B is still valid, but the two-copy redundancy is nominal",
            );
            check_slots(r, sb_b);
        }
        (None, None) => {
            r.bad(
                "both A and B unusable",
                "not a QZSFS volume, or both headers were modified",
            );
        }
    }
}

/// 开卷失败不返回错误码，记一条 ✗ 交给 [`finish`] 定退出码。
fn open_volume(r: &mut Report, image: &Path, pass: &[u8]) -> Option<Volume> {
    match Volume::open(image, pass) {
        Ok(v) => {
            r.ok(
                "open volume",
                "unlocked; layout matches field by field; image length is sufficient",
            );
            Some(v)
        }
        Err(e) => {
            r.bad("open volume", e.to_string());
            None
        }
    }
}

/// 干净判定与 `Volume::open` 同一口径，这里再报一次是为了让人看见。
fn journal(r: &mut Report, vol: &Volume) {
    if vol.body.journal_head == vol.body.journal_tail {
        r.ok(
            "journal clean",
            format!("head = tail = {}", vol.body.journal_head),
        );
    } else {
        r.bad(
            "journal not empty",
            format!(
                "head = {} / tail = {}; run recover first",
                vol.body.journal_head, vol.body.journal_tail
            ),
        );
    }
}

/// 容量口径（D2）：标称、镜像逻辑长度、实际可用。
fn capacity(r: &mut Report, vol: &Volume) {
    let layout = Layout::from_total_blocks(vol.body.total_blocks).ok();
    if let Some(l) = layout {
        let fs = vol.statfs();
        r.ok(
            "capacity",
            format!(
                "nominal {} / image {} / free {}",
                human(l.nominal_bytes()),
                human(l.image_bytes()),
                human(fs.free_bytes())
            ),
        );
    } else {
        r.bad("capacity", "total_blocks does not imply a layout");
    }
}

/// write_ops 阈值（SPEC §4.3）：过半告警、到顶拒绝写。
fn ops_headroom(r: &mut Report, vol: &Volume) {
    let ops = vol.body.write_ops;
    if ops >= 1u64 << 32 {
        r.bad(
            "write_ops",
            format!("{ops} has reached the limit; rekey is required before writing"),
        );
    } else if ops >= 1u64 << 31 {
        r.bad("write_ops", format!("{ops} is past halfway; rekey soon"));
    } else {
        r.ok("write_ops", format!("{ops} (limit 2^32)"));
    }
}

/// fsck：只读扫描，和 `qzsfs fsck` 同一份判据。
fn scan(r: &mut Report, vol: &mut Volume) {
    match vol.fsck() {
        Ok(rep) if rep.is_clean() => r.ok(
            "fsck",
            format!(
                "0 problems (inodes {} / dirs {} / files {} / blocks {})",
                rep.inodes_live, rep.dirs, rep.files, rep.data_blocks_owned
            ),
        ),
        Ok(rep) => r.bad(
            "fsck",
            format!(
                "{} problems; run `qzsfs fsck` for details",
                rep.issues.len()
            ),
        ),
        Err(e) => r.bad("fsck", e.to_string()),
    }
}

fn finish(r: Report) -> Result<(), u8> {
    if r.fails == 0 {
        println!("verdict: healthy (0 blockers)");
        Ok(())
    } else {
        eprintln!("verdict: {} blockers; fix them before mounting", r.fails);
        Err(6)
    }
}

fn read_superblocks(
    image: &Path,
) -> std::io::Result<([u8; BLOCK_SIZE as usize], [u8; BLOCK_SIZE as usize])> {
    let mut f = File::open(image)?;
    let mut a = [0u8; BLOCK_SIZE as usize];
    let mut b = [0u8; BLOCK_SIZE as usize];
    f.read_exact(&mut a)?;
    f.seek(SeekFrom::Start(BLOCK_SIZE))?;
    f.read_exact(&mut b)?;
    Ok((a, b))
}

/// 校验一块明文头。返回可用的头，否则记 ✗ 并返回 None。
fn check_header<'a>(
    r: &mut Report,
    which: &str,
    raw: &'a [u8; BLOCK_SIZE as usize],
) -> Option<PlainHeader<'a>> {
    let header = match PlainHeader::parse(raw) {
        Ok(h) => h,
        Err(e) => {
            r.bad(
                &format!("plain header {which}"),
                format!("parse failed: {e}"),
            );
            return None;
        }
    };
    if let Err(e) = header.validate() {
        r.bad(
            &format!("plain header {which}"),
            format!("validation failed: {e}"),
        );
        return None;
    }
    r.ok(
        &format!("plain header {which}"),
        format!(
            "ver {} / block {} B / nominal {} blocks / seq {}",
            header.format_ver(),
            header.block_size(),
            header.total_blocks(),
            header.sb_seq()
        ),
    );
    Some(header)
}

fn check_slots(r: &mut Report, raw: &[u8; BLOCK_SIZE as usize]) {
    let Ok(header) = PlainHeader::parse(raw) else {
        return;
    };
    let mut used = 0usize;
    let mut details = Vec::new();
    for i in 0..KEY_SLOTS {
        let Some(slot) = header.slot(i) else { continue };
        if slot.iter().all(|b| *b == 0) {
            continue;
        }
        used += 1;
        let arr: &[u8; qzsfs_crypto::SLOT_LEN] = match slot.try_into() {
            Ok(a) => a,
            Err(_) => {
                r.bad("key slots", format!("slot {i} length is not 128 B"));
                continue;
            }
        };
        match slot_params(arr) {
            Ok(p) if p == SlotParams::V1 => details.push(format!("#{i} passphrase slot v1")),
            Ok(p) => details.push(format!(
                "#{i} passphrase slot, custom parameters {} MiB / {} passes / {} lanes",
                p.m_cost / 1024,
                p.t_cost,
                p.p_cost
            )),
            Err(_) => r.bad(
                "key slots",
                format!("slot {i} has an invalid kdf_id / type"),
            ),
        }
    }
    if used == 0 {
        r.bad(
            "key slots",
            "none in use: nothing can unlock this volume (unless it was just destroyed)",
        );
    } else {
        r.ok(
            "key slots",
            format!("used {used} / {KEY_SLOTS}: {}", details.join("；")),
        );
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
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
