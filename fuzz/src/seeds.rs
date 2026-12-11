// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 生成种子语料。
//!
//! 裸跑模糊测试器时每个目标都从空语料开始，随机字节连 magic 都撞不上，
//! 覆盖率会停在「长度检查」那一行——看起来跑了几百万次，实际只测了一个 `if`。
//! 所以先按格式各造一份**合法**样本塞进语料目录，让变异从结构内部开始。
//!
//! 用法：`cargo +nightly run --bin seeds -- <语料目录>`（`scripts/fuzz.sh` 会调）。

use std::fs;
use std::path::PathBuf;

use qzsfs_crypto::Key;
use qzsfs_format::{HeaderDraft, SuperblockBody};
use qzsfs_journal::{Frame, FRAME_LEN};
use qzsbox_format::HeaderDraft as QbDraft;

/// 与 `fuzz_targets/qzsfs_frame.rs` 保持一致：目标侧固定用这把密钥。
const SEED_KEY: [u8; 32] = [0x5a; 32];

fn write(dir: &PathBuf, target: &str, name: &str, bytes: &[u8]) {
    let d = dir.join(target);
    fs::create_dir_all(&d).expect("建语料目录");
    fs::write(d.join(name), bytes).expect("写种子");
    println!("{target}/{name}  {} B", bytes.len());
}

fn main() {
    let dir: PathBuf = std::env::args()
        .nth(1)
        .expect("用法：seeds <语料目录>")
        .into();

    // 明文头：空卷草稿就是一份合法的 4 KiB 头。
    let header = HeaderDraft::blank([0x11; 16], 16_384).encode();
    write(&dir, "qzsfs_header", "seed-blank", &header);

    // 超级块体：按 64 MiB 卷的布局填一遍，字段之间自洽。
    let body = SuperblockBody {
        inode_count: 2048,
        inode_bitmap_start: 2,
        inode_bitmap_blocks: 1,
        block_bitmap_start: 3,
        block_bitmap_blocks: 2,
        inode_table_start: 5,
        inode_table_blocks: 128,
        journal_start: 133,
        journal_blocks: 264,
        journal_frames: 256,
        nonce_area_start: 397,
        nonce_area_blocks: 1,
        tag_area_start: 398,
        tag_area_blocks: 1,
        data_start: 400,
        total_blocks: 15_984,
        free_blocks: 15_000,
        free_inodes: 2000,
        root_inode: 1,
        epoch: 3,
        state: 0,
        journal_head: 9,
        journal_tail: 9,
        last_seq: 7,
        write_ops: 42,
        created_at: 0,
        last_mounted_at: 0,
        mount_count: 2,
        volume_label: "seed".to_string(),
    };
    write(&dir, "qzsfs_body", "seed-64mib", &body.encode());

    // 日志帧：commit 与 desc 各一份，覆盖两种 payload 形态。
    let k = Key::from_bytes(SEED_KEY);
    write(&dir, "qzsfs_frame", "seed-commit", &Frame::commit(7).encode(&k));
    let desc = Frame::desc(7, &[3, 9, 27]).expect("3 个目标在容量内");
    let raw = desc.encode(&k);
    assert_eq!(raw.len(), FRAME_LEN);
    write(&dir, "qzsfs_frame", "seed-desc", &raw);

    // 信封头：64 B，合法但槽位全 0。
    let qb = QbDraft {
        plaintext_len: 1024,
        meta_len: 0,
    };
    write(&dir, "qzsbox_header", "seed-header", &qb.encode());
}
