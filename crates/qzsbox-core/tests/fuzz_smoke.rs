// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 胶囊头冒烟：随机前缀 + 随机声明长度，`inspect` 只许返回 `Err`，不许 panic。
//!
//! 与 `qzsfs-format/tests/fuzz_smoke.rs` 同一套思路：固定种子、确定性、失败可复现。
//! 胶囊是**别人发给你的文件**，畸形输入是常态（截断、改长度、灌垃圾），
//! 这条路径在开打之前就要扛住。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qzsbox_core::inspect;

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
fn inspect_never_panics_on_random_prefix() {
    let mut rng = Rng::new(0x5EED_0000_C0DE_0001);
    for len in (0..=1536).step_by(11) {
        let prefix = rng.bytes(len);
        // actual_len 故意与 prefix 不一致：截断、谎报、超大三种都出现
        for delta in [0u64, 1, 7, 4096, u64::MAX / 2] {
            let actual = (len as u64).saturating_add(delta);
            let _ = inspect(&prefix, actual);
        }
    }
}

#[test]
fn inspect_accepts_and_rejects_consistently() {
    let mut rng = Rng::new(0x5EED_0000_C0DE_0002);
    let mut ok = 0usize;
    let mut err = 0usize;
    for _ in 0..400 {
        let len = (rng.next_u64() as usize) % 512;
        let prefix = rng.bytes(len);
        let actual = rng.next_u64() % 4096;
        match inspect(&prefix, actual) {
            Ok(info) => {
                ok += 1;
                // 成功时字段访问也不能崩
                let _ = info.plaintext_len;
                let _ = info.n_chunks;
                let _ = info.total_len;
            }
            Err(_) => err += 1,
        }
    }
    // 随机字节几乎不可能被认成合法胶囊；这条断言防"校验被写没了"
    assert!(
        err > ok,
        "随机输入竟有一半被当成合法胶囊（ok={ok}, err={err}）"
    );
}
