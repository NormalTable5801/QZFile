// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! Journal 帧（SPEC §8）：4224 B 一条，`desc → data... → commit` 构成一个事务。
//!
//! 这一层只管**帧的编解码与校验**，不管环形缓冲怎么滚、谁该 commit——
//! 那些属于写路径（M3），放在 `qzsfs-core` 里，免得把"格式"和"策略"搅在一起。
//!
//! 帧里装的是**已经加密好的最终块**（`ct(4096) ‖ tag(16)`），重放时直接写回 home，
//! 恢复路径不碰明文。

#![deny(unsafe_code)]

use hmac::{Hmac, Mac};
use qzsfs_crypto::Key;
use sha2::Sha256;
use std::fmt;

/// 一条帧的长度。
pub const FRAME_LEN: usize = 4224;
/// payload 长度：`ct(4096) ‖ block_tag(16)`。
pub const PAYLOAD_LEN: usize = 4124;
/// 一个 desc 帧最多列多少个目标块。
pub const MAX_DESC_TARGETS: usize = PAYLOAD_LEN / 8;

const OFF_SEQ: usize = 0;
const OFF_TYPE: usize = 8;
const OFF_RESERVED: usize = 9;
const OFF_TARGET: usize = 12;
const OFF_LEN: usize = 20;
const OFF_NONCE: usize = 24;
const OFF_RESERVED2: usize = 36;
const OFF_PAYLOAD: usize = 40;
const OFF_HMAC: usize = 4164;
const OFF_PAD: usize = 4180;

/// 帧的三种类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    /// 事务头：列出本事务要写的块。
    Desc = 1,
    /// 一个块的密文。
    Data = 2,
    /// 事务尾：只有它把前面的帧"定型"。
    Commit = 3,
}

impl FrameKind {
    fn from_u8(v: u8) -> Result<Self, JournalError> {
        match v {
            1 => Ok(Self::Desc),
            2 => Ok(Self::Data),
            3 => Ok(Self::Commit),
            _ => Err(JournalError::Format("unknown frame type")),
        }
    }
}

/// 一条帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// 单调递增，跨事务连续。
    pub seq: u64,
    /// 类型。
    pub kind: FrameKind,
    /// 目标块（绝对块号）。
    pub target: u64,
    /// payload 有效长度。
    pub len: u32,
    /// 该块密文的 nonce。
    pub nonce: [u8; 12],
    /// `ct(4096) ‖ tag(16)`，或 desc 的目标列表。
    pub payload: [u8; PAYLOAD_LEN],
}

/// 帧层失败。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalError {
    /// HMAC 不符：被改过，或密钥不对。
    Auth,
    /// 结构不合法。
    Format(&'static str),
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auth => write!(f, "journal frame failed authentication"),
            Self::Format(m) => write!(f, "journal frame structure is invalid: {m}"),
        }
    }
}

impl std::error::Error for JournalError {}

impl Frame {
    /// desc 帧：`targets` 是要写的块，按升序写进去。
    pub fn desc(seq: u64, targets: &[u64]) -> Result<Self, JournalError> {
        if targets.len() > MAX_DESC_TARGETS {
            return Err(JournalError::Format("desc has too many targets"));
        }
        let mut payload = [0u8; PAYLOAD_LEN];
        for (i, t) in targets.iter().enumerate() {
            payload[i * 8..i * 8 + 8].copy_from_slice(&t.to_le_bytes());
        }
        Ok(Self {
            seq,
            kind: FrameKind::Desc,
            target: 0,
            len: u32::try_from(targets.len() * 8)
                .map_err(|_| JournalError::Format("desc is too long"))?,
            nonce: [0u8; 12],
            payload,
        })
    }

    /// data 帧：一块已加密的最终字节。
    #[must_use]
    pub fn data(seq: u64, target: u64, nonce: [u8; 12], sealed: &[u8; PAYLOAD_LEN]) -> Self {
        Self {
            seq,
            kind: FrameKind::Data,
            target,
            len: PAYLOAD_LEN as u32,
            nonce,
            payload: *sealed,
        }
    }

    /// commit 帧。
    #[must_use]
    pub fn commit(seq: u64) -> Self {
        Self {
            seq,
            kind: FrameKind::Commit,
            target: 0,
            len: 0,
            nonce: [0u8; 12],
            payload: [0u8; PAYLOAD_LEN],
        }
    }

    /// 编码成 4224 B，尾部 HMAC 覆盖前 4164 B。
    #[must_use]
    pub fn encode(&self, k_mac: &Key) -> [u8; FRAME_LEN] {
        let mut out = [0u8; FRAME_LEN];
        out[OFF_SEQ..OFF_SEQ + 8].copy_from_slice(&self.seq.to_le_bytes());
        out[OFF_TYPE] = self.kind as u8;
        out[OFF_TARGET..OFF_TARGET + 8].copy_from_slice(&self.target.to_le_bytes());
        out[OFF_LEN..OFF_LEN + 4].copy_from_slice(&self.len.to_le_bytes());
        out[OFF_NONCE..OFF_NONCE + 12].copy_from_slice(&self.nonce);
        out[OFF_PAYLOAD..OFF_PAYLOAD + PAYLOAD_LEN].copy_from_slice(&self.payload);
        let tag = frame_mac(k_mac, &out[..OFF_HMAC]);
        out[OFF_HMAC..OFF_HMAC + 16].copy_from_slice(&tag);
        out
    }

    /// 从 4224 B 解出。HMAC 先验，再谈结构：顺序不能反。
    pub fn decode(buf: &[u8; FRAME_LEN], k_mac: &Key) -> Result<Self, JournalError> {
        let want = frame_mac(k_mac, &buf[..OFF_HMAC]);
        if !qzsfs_crypto::ct_eq(&want, &buf[OFF_HMAC..OFF_HMAC + 16]) {
            return Err(JournalError::Auth);
        }
        if buf[OFF_RESERVED..OFF_RESERVED + 3] != [0, 0, 0]
            || buf[OFF_RESERVED2..OFF_RESERVED2 + 4] != [0, 0, 0, 0]
        {
            return Err(JournalError::Format("reserved field is non-zero"));
        }
        if buf[OFF_PAD..].iter().any(|b| *b != 0) {
            return Err(JournalError::Format("frame trailing padding is non-zero"));
        }
        let kind = FrameKind::from_u8(buf[OFF_TYPE])?;
        let len = u32::from_le_bytes([
            buf[OFF_LEN],
            buf[OFF_LEN + 1],
            buf[OFF_LEN + 2],
            buf[OFF_LEN + 3],
        ]);
        let len = usize::try_from(len).map_err(|_| JournalError::Format("len out of range"))?;
        match kind {
            FrameKind::Desc => {
                if len % 8 != 0 || len > PAYLOAD_LEN {
                    return Err(JournalError::Format(
                        "desc len is not a multiple of 8, or out of range",
                    ));
                }
            }
            FrameKind::Data => {
                if len != PAYLOAD_LEN {
                    return Err(JournalError::Format("data len must be 4124"));
                }
            }
            FrameKind::Commit => {
                if len != 0 {
                    return Err(JournalError::Format("commit len must be 0"));
                }
            }
        }
        let mut seq = [0u8; 8];
        seq.copy_from_slice(&buf[OFF_SEQ..OFF_SEQ + 8]);
        let mut target = [0u8; 8];
        target.copy_from_slice(&buf[OFF_TARGET..OFF_TARGET + 8]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&buf[OFF_NONCE..OFF_NONCE + 12]);
        let mut payload = [0u8; PAYLOAD_LEN];
        payload.copy_from_slice(&buf[OFF_PAYLOAD..OFF_PAYLOAD + PAYLOAD_LEN]);
        Ok(Self {
            seq: u64::from_le_bytes(seq),
            kind,
            target: u64::from_le_bytes(target),
            len: u32::try_from(len).map_err(|_| JournalError::Format("len out of range"))?,
            nonce,
            payload,
        })
    }

    /// desc 帧里的目标块列表。
    #[must_use]
    pub fn targets(&self) -> Vec<u64> {
        if self.kind != FrameKind::Desc {
            return Vec::new();
        }
        let n = self.len as usize / 8;
        (0..n)
            .map(|i| {
                let mut b = [0u8; 8];
                b.copy_from_slice(&self.payload[i * 8..i * 8 + 8]);
                u64::from_le_bytes(b)
            })
            .collect()
    }
}

fn frame_mac(k_mac: &Key, msg: &[u8]) -> [u8; 16] {
    let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(k_mac.as_bytes()) else {
        return [0u8; 16];
    };
    mac.update(msg);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag[..16]);
    out
}

/// 一次重放要写回 home 的块。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Write {
    /// 绝对块号。
    pub target: u64,
    /// 该块密文的 nonce。
    pub nonce: [u8; 12],
    /// `ct(4096) ‖ tag(16)`。
    pub sealed: [u8; PAYLOAD_LEN],
}

/// 帧在 journal 区里的字节偏移：帧按 4224 B 紧排，`seq` 对帧数取模就是槽位。
#[must_use]
pub fn frame_offset(journal_start: u64, frames: u64, seq: u64) -> u64 {
    journal_start * 4096 + (seq % frames) * FRAME_LEN as u64
}

/// 只挑"有 commit 且 `seq` 连续"的事务，按顺序摊平成块写。
///
/// 尾部残缺（没有 commit）一律丢弃。这是崩溃时最常见的样子：
/// 数据帧写了一半、commit 还没落盘，重放不能把它当成已提交。
#[must_use]
pub fn committed_writes(frames: &[Frame]) -> Vec<Write> {
    let mut out = Vec::new();
    let mut pending: Vec<Write> = Vec::new();
    let mut expect_seq: Option<u64> = None;
    let mut in_txn = false;

    for f in frames {
        if let Some(want) = expect_seq
            && f.seq != want
        {
            pending.clear();
            in_txn = false;
        }
        match f.kind {
            FrameKind::Desc => {
                pending.clear();
                in_txn = true;
            }
            FrameKind::Data => {
                if in_txn {
                    pending.push(Write {
                        target: f.target,
                        nonce: f.nonce,
                        sealed: f.payload,
                    });
                }
            }
            FrameKind::Commit => {
                if in_txn {
                    out.append(&mut pending);
                }
                in_txn = false;
                pending.clear();
            }
        }
        expect_seq = Some(f.seq.wrapping_add(1));
    }
    out
}
