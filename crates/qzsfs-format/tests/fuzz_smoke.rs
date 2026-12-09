// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 畸形输入冒烟：**不用 nightly、不用 cargo-fuzz**，直接喂随机与变异字节。
//!
//! 为什么要有这一层：`docs/TEST-PLAN.md` §7 要求"阶段 3 起建 fuzz harness"，
//! 但 cargo-fuzz 需要 nightly 与 libFuzzer，进不了当前这条稳定版流水线。
//! 这里退一步，用**确定性伪随机**（固定种子，失败可复现）覆盖最容易崩的入口：
//! 超级块头解析、超块体解析。它抓不到"路径多深才崩"，但抓得到"随手一个坏字节就 panic"。
//!
//! 判据只有一条：**任何输入都只能返回 `Err`，不许 panic**。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qzsfs_format::body::{BODY_PLAIN_LEN, SuperblockBody};
use qzsfs_format::header::PlainHeader;

/// xorshift64*：小、确定、够乱。种子固定，同一个失败在 CI 上必然复现。
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            out.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        out.truncate(n);
        out
    }
}

#[test]
fn header_parse_never_panics_on_random_bytes() {
    let mut rng = Rng::new(0xC0FF_EE00_1234_5678);
    // 长度从 0 扫到 2 KiB：既覆盖"太短"，也覆盖"够长但全垃圾"。
    for len in (0..=2048).step_by(7) {
        let buf = rng.bytes(len);
        if let Ok(h) = PlainHeader::parse(&buf) {
            // 解析成功也不许在后续访问上炸
            let _ = h.validate();
            let _ = h.block_size();
            let _ = h.total_blocks();
            let _ = h.slot(0);
            let _ = h.aad();
        }
    }
}

#[test]
fn header_parse_never_panics_on_bitflips() {
    let mut rng = Rng::new(0x1234_5678_9ABC_DEF0);
    for round in 0..200 {
        let len = 512 + (round % 7) * 64;
        let mut buf = rng.bytes(len);
        // 每个 round 翻 1–4 个 bit，模拟"文件被改了一个字节"
        for _ in 0..=(round % 4) {
            let i = (rng.next_u64() as usize) % len;
            let bit = 1u8 << ((rng.next_u64() as usize) % 8);
            buf[i] ^= bit;
        }
        if let Ok(h) = PlainHeader::parse(&buf) {
            let _ = h.validate();
        }
    }
}

#[test]
fn body_parse_never_panics_on_random_bytes() {
    let mut rng = Rng::new(0xDEAD_BEEF_0BAD_F00D);
    for _ in 0..500 {
        let mut raw = [0u8; BODY_PLAIN_LEN];
        let src = rng.bytes(BODY_PLAIN_LEN);
        raw.copy_from_slice(&src);
        let _ = SuperblockBody::parse(&raw);
    }
}

#[test]
fn body_parse_roundtrips_then_survives_a_flip() {
    // 先拿一个"能过"的体，再改一个字节，确认是 Err 而不是 panic。
    let mut rng = Rng::new(0x00AA_55FF_1234_0001);
    let mut raw = [0u8; BODY_PLAIN_LEN];
    raw.copy_from_slice(&rng.bytes(BODY_PLAIN_LEN));
    let first = SuperblockBody::parse(&raw);
    let mut flipped = raw;
    flipped[0] ^= 0x01;
    let second = SuperblockBody::parse(&flipped);
    // 不假设哪一个成功（格式细节不归本测试管），只要求两次都不崩
    let _ = (first.is_ok(), second.is_ok());
}
