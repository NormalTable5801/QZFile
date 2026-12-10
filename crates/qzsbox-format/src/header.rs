// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! Header（64 B）与 Slot（112 B）的明文部分（QZSBOX-SPEC §3 / §4）
//!
//! 只处理"解任何东西之前"必须读到的 176 B 前缀：校验格式、暴露字段。
//! Slot 的 `wrapped_file_key` 是密文，这里只按偏移取，不解释。

use std::fmt;

use crate::{
    AEAD_ID_XCHACHA20_POLY1305, CAPSULE_TYPE_PLAIN, CAPSULE_TYPE_SIGNED, CHUNK_SIZE, FORMAT_VER,
    HEADER_LEN, KDF_ID_HKDF_SHA256, MAGIC, META_MAX, PREFIX_LEN, SLOT_COUNT_V1, SLOT_LEN,
};

/// Header 各字段的偏移。改这里必须同步 SPEC §3 与 §12 的自检。
pub mod off {
    pub const MAGIC: usize = 0;
    pub const FORMAT_VER: usize = 8;
    pub const CAPSULE_TYPE: usize = 9;
    pub const AEAD_ID: usize = 10;
    pub const KDF_ID: usize = 11;
    pub const CHUNK_SIZE: usize = 12;
    pub const PLAINTEXT_LEN: usize = 16;
    pub const SLOT_COUNT: usize = 24;
    pub const META_LEN: usize = 26;
    pub const RESERVED: usize = 28;
    pub const RESERVED_LEN: usize = 36;
}

/// Slot 内各字段的偏移（相对 slot 起点）。
pub mod slot_off {
    pub const RECIPIENT_TAG: usize = 0;
    pub const EPHEMERAL_PUB: usize = 8;
    pub const WRAP_NONCE: usize = 40;
    pub const WRAPPED_FILE_KEY: usize = 64;
}

const _: () = assert!(off::RESERVED + off::RESERVED_LEN == HEADER_LEN);
const _: () = assert!(slot_off::WRAPPED_FILE_KEY + 48 == SLOT_LEN);

/// 胶囊类型。v1 只产出 `Plain`；`Signed` 在解析阶段就被拒绝，不留"再判断"的口子。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsuleType {
    /// 匿名信封（v1 唯一产出）
    Plain,
    /// 签名信封（v1 不支持：读到即拒绝）
    Signed,
}

/// 前缀校验失败的原因。每一项都对应一个退出码，文案见 ERRORS §1。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QbError {
    /// 不足 176 B：连头 + 槽都不完整
    Truncated,
    /// magic 不匹配
    BadMagic,
    /// 未知格式版本
    UnsupportedVersion,
    /// 未知胶囊类型（含 v1 不支持的 type=2）
    UnsupportedCapsuleType,
    /// 未知 AEAD 套件
    UnknownAead,
    /// 未知 KDF 套件
    UnknownKdf,
    /// chunk_size 不是 65536
    BadChunkSize,
    /// slot_count 不是 1
    BadSlotCount,
    /// meta_len 超过 1024
    MetaTooLong,
    /// 保留位非 0
    NonZeroReserved,
    /// 文件实际长度与 header 算出的期望长度不符（截断 / 追加）
    LengthMismatch,
}

impl QbError {
    /// 家族退出码（ERRORS §1）：6 = 格式不支持，3 = 认证失败 / 长度不符。
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::LengthMismatch => 3,
            _ => 6,
        }
    }
}

impl fmt::Display for QbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(
                f,
                "file is shorter than 176 bytes: header and slot are incomplete"
            ),
            Self::BadMagic => write!(f, "magic mismatch: not a QZSBOX capsule"),
            Self::UnsupportedVersion => write!(f, "unknown format version"),
            Self::UnsupportedCapsuleType => {
                write!(f, "this version does not support signed envelopes")
            }
            Self::UnknownAead => write!(f, "unknown AEAD suite"),
            Self::UnknownKdf => write!(f, "unknown KDF suite"),
            Self::BadChunkSize => write!(f, "chunk length is not 65536"),
            Self::BadSlotCount => write!(f, "slot count is not 1"),
            Self::MetaTooLong => write!(f, "meta length exceeds 1024"),
            Self::NonZeroReserved => write!(f, "reserved bits are non-zero"),
            Self::LengthMismatch => write!(f, "file length does not match the header"),
        }
    }
}

impl std::error::Error for QbError {}

/// 胶囊前缀的只读视图：构造即保证 176 B 可读。
#[derive(Debug, Clone, Copy)]
pub struct Header<'a> {
    buf: &'a [u8],
}

impl<'a> Header<'a> {
    /// 要求整段前缀（176 B）：比这更短的文件不是"头有点问题"，而是不完整。
    pub fn parse(buf: &'a [u8]) -> Result<Self, QbError> {
        if buf.len() < PREFIX_LEN {
            return Err(QbError::Truncated);
        }
        Ok(Self { buf })
    }

    fn u16_at(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.buf[at], self.buf[at + 1]])
    }

    fn u32_at(&self, at: usize) -> u32 {
        u32::from_le_bytes([
            self.buf[at],
            self.buf[at + 1],
            self.buf[at + 2],
            self.buf[at + 3],
        ])
    }

    fn u64_at(&self, at: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.buf[at..at + 8]);
        u64::from_le_bytes(b)
    }

    pub fn magic(&self) -> [u8; 8] {
        let mut m = [0u8; 8];
        m.copy_from_slice(&self.buf[off::MAGIC..off::MAGIC + 8]);
        m
    }

    pub fn format_ver(&self) -> u8 {
        self.buf[off::FORMAT_VER]
    }

    /// 原始类型字节。未识别时由 `capsule_type()` 报错，不在这里猜。
    pub fn capsule_type_raw(&self) -> u8 {
        self.buf[off::CAPSULE_TYPE]
    }

    pub fn capsule_type(&self) -> Result<CapsuleType, QbError> {
        match self.capsule_type_raw() {
            CAPSULE_TYPE_PLAIN => Ok(CapsuleType::Plain),
            CAPSULE_TYPE_SIGNED => Ok(CapsuleType::Signed),
            _ => Err(QbError::UnsupportedCapsuleType),
        }
    }

    pub fn aead_id(&self) -> u8 {
        self.buf[off::AEAD_ID]
    }

    pub fn kdf_id(&self) -> u8 {
        self.buf[off::KDF_ID]
    }

    pub fn chunk_size(&self) -> u32 {
        self.u32_at(off::CHUNK_SIZE)
    }

    pub fn plaintext_len(&self) -> u64 {
        self.u64_at(off::PLAINTEXT_LEN)
    }

    pub fn slot_count(&self) -> u16 {
        self.u16_at(off::SLOT_COUNT)
    }

    pub fn meta_len(&self) -> u16 {
        self.u16_at(off::META_LEN)
    }

    pub fn reserved(&self) -> &'a [u8] {
        &self.buf[off::RESERVED..off::RESERVED + off::RESERVED_LEN]
    }

    /// 整段 Slot 原始 112 B。
    pub fn slot(&self) -> &'a [u8] {
        &self.buf[HEADER_LEN..PREFIX_LEN]
    }

    /// 收件人指纹：`inspect` 不碰私钥就能说"这是不是给你的"（码 4 与码 3 的分工靠它）。
    pub fn recipient_tag(&self) -> [u8; 8] {
        let s = self.slot();
        let mut t = [0u8; 8];
        t.copy_from_slice(&s[slot_off::RECIPIENT_TAG..slot_off::RECIPIENT_TAG + 8]);
        t
    }

    /// 发送方现生成的 X25519 公钥。
    pub fn ephemeral_pub(&self) -> [u8; 32] {
        let s = self.slot();
        let mut p = [0u8; 32];
        p.copy_from_slice(&s[slot_off::EPHEMERAL_PUB..slot_off::EPHEMERAL_PUB + 32]);
        p
    }

    /// 封 `file_key` 用的 nonce。
    pub fn wrap_nonce(&self) -> [u8; 24] {
        let s = self.slot();
        let mut n = [0u8; 24];
        n.copy_from_slice(&s[slot_off::WRAP_NONCE..slot_off::WRAP_NONCE + 24]);
        n
    }

    /// `wrapped_file_key` 的 48 B（32 密文 + 16 tag），解释权在 `qzsbox-core::crypto`。
    pub fn wrapped_file_key(&self) -> &'a [u8] {
        let s = self.slot();
        &s[slot_off::WRAPPED_FILE_KEY..slot_off::WRAPPED_FILE_KEY + 48]
    }

    /// 明文前缀（176 B）：Meta 与 Body 的 AAD 都以它开头。
    pub fn prefix(&self) -> &'a [u8] {
        &self.buf[..PREFIX_LEN]
    }

    /// 结构自检：只判"是不是本格式、本版本、本套件"，不判内容对错。
    ///
    /// 顺序即 SPEC §9 第 2–4 步，**不可交换**：先 magic，再版本，再类型。
    /// `type=2` 在这里就被挡掉，绝不留给后面的解密流程。
    pub fn validate(&self) -> Result<CapsuleType, QbError> {
        if self.magic() != MAGIC {
            return Err(QbError::BadMagic);
        }
        if self.format_ver() != FORMAT_VER {
            return Err(QbError::UnsupportedVersion);
        }
        let ty = self.capsule_type()?;
        if ty != CapsuleType::Plain {
            return Err(QbError::UnsupportedCapsuleType);
        }
        if self.aead_id() != AEAD_ID_XCHACHA20_POLY1305 {
            return Err(QbError::UnknownAead);
        }
        if self.kdf_id() != KDF_ID_HKDF_SHA256 {
            return Err(QbError::UnknownKdf);
        }
        if self.chunk_size() != CHUNK_SIZE {
            return Err(QbError::BadChunkSize);
        }
        if self.slot_count() != SLOT_COUNT_V1 {
            return Err(QbError::BadSlotCount);
        }
        if self.meta_len() > META_MAX {
            return Err(QbError::MetaTooLong);
        }
        if self.reserved().iter().any(|&b| b != 0) {
            return Err(QbError::NonZeroReserved);
        }
        Ok(ty)
    }
}

/// 建胶囊时的明文头草稿（确定性写入）。
///
/// 只写 0..64；Slot 与正文由 `SlotDraft` / crypto 负责。
/// 同样的输入必须产出逐字节相同的 64 B（golden 与跨平台比对的前提）。
#[derive(Debug, Clone, Copy)]
pub struct HeaderDraft {
    /// 原始字节数。
    pub plaintext_len: u64,
    /// Meta 密文长度；0 表示没有 meta。
    pub meta_len: u16,
}

impl HeaderDraft {
    /// 写出一整段 64 B Header。
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[off::MAGIC..off::MAGIC + 8].copy_from_slice(&MAGIC);
        out[off::FORMAT_VER] = FORMAT_VER;
        out[off::CAPSULE_TYPE] = CAPSULE_TYPE_PLAIN;
        out[off::AEAD_ID] = AEAD_ID_XCHACHA20_POLY1305;
        out[off::KDF_ID] = KDF_ID_HKDF_SHA256;
        out[off::CHUNK_SIZE..off::CHUNK_SIZE + 4].copy_from_slice(&CHUNK_SIZE.to_le_bytes());
        out[off::PLAINTEXT_LEN..off::PLAINTEXT_LEN + 8]
            .copy_from_slice(&self.plaintext_len.to_le_bytes());
        out[off::SLOT_COUNT..off::SLOT_COUNT + 2].copy_from_slice(&SLOT_COUNT_V1.to_le_bytes());
        out[off::META_LEN..off::META_LEN + 2].copy_from_slice(&self.meta_len.to_le_bytes());
        out
    }
}

/// 建胶囊时的 Slot 明文草稿：指纹、ephemeral 公钥、nonce 都是公开值。
///
/// `wrapped_file_key` 留 0，由 `qzsbox-core::crypto` 在算完 `k_wrap` 后就位。
#[derive(Debug, Clone, Copy)]
pub struct SlotDraft {
    /// 收件人的 `identity_tag`。
    pub recipient_tag: [u8; 8],
    /// 本次现生成的 X25519 公钥。
    pub ephemeral_pub: [u8; 32],
    /// 封 `file_key` 用的随机 nonce。
    pub wrap_nonce: [u8; 24],
}

impl SlotDraft {
    /// 写出一整段 112 B Slot，`wrapped_file_key` 为全 0。
    #[must_use]
    pub fn encode(&self) -> [u8; SLOT_LEN] {
        let mut out = [0u8; SLOT_LEN];
        out[slot_off::RECIPIENT_TAG..slot_off::RECIPIENT_TAG + 8]
            .copy_from_slice(&self.recipient_tag);
        out[slot_off::EPHEMERAL_PUB..slot_off::EPHEMERAL_PUB + 32]
            .copy_from_slice(&self.ephemeral_pub);
        out[slot_off::WRAP_NONCE..slot_off::WRAP_NONCE + 24].copy_from_slice(&self.wrap_nonce);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> HeaderDraft {
        HeaderDraft {
            plaintext_len: 1_048_576,
            meta_len: 96,
        }
    }

    fn slot_draft() -> SlotDraft {
        SlotDraft {
            recipient_tag: [0xA4; 8],
            ephemeral_pub: [0x5B; 32],
            wrap_nonce: [0xC3; 24],
        }
    }

    /// 头 + 槽拼成 176 B 前缀，供 parse 使用。
    fn prefix() -> Vec<u8> {
        let mut p = Vec::with_capacity(PREFIX_LEN);
        p.extend_from_slice(&draft().encode());
        p.extend_from_slice(&slot_draft().encode());
        p
    }

    #[test]
    fn parses_a_good_prefix() {
        let p = prefix();
        let h = Header::parse(&p).unwrap();
        assert_eq!(h.validate().unwrap(), CapsuleType::Plain);
        assert_eq!(h.plaintext_len(), 1_048_576);
        assert_eq!(h.meta_len(), 96);
        assert_eq!(h.chunk_size(), CHUNK_SIZE);
        assert_eq!(h.slot_count(), 1);
        assert_eq!(h.recipient_tag(), [0xA4; 8]);
        assert_eq!(h.ephemeral_pub(), [0x5B; 32]);
        assert_eq!(h.wrap_nonce(), [0xC3; 24]);
        assert_eq!(h.wrapped_file_key().len(), 48);
        assert_eq!(h.prefix().len(), PREFIX_LEN);
    }

    #[test]
    fn rejects_short_buffer() {
        let p = vec![0u8; PREFIX_LEN - 1];
        assert_eq!(Header::parse(&p).unwrap_err(), QbError::Truncated);
    }

    /// 每一处独立可改的字段，都必须有且只有一个对应的拒绝理由。
    #[test]
    fn rejects_each_kind_of_tamper() {
        let cases: [(usize, u8, QbError); 7] = [
            (off::MAGIC, b'X', QbError::BadMagic),
            (off::FORMAT_VER, 2, QbError::UnsupportedVersion),
            (off::AEAD_ID, 2, QbError::UnknownAead),
            (off::KDF_ID, 2, QbError::UnknownKdf),
            (off::SLOT_COUNT, 2, QbError::BadSlotCount),
            (off::RESERVED, 1, QbError::NonZeroReserved),
            (off::CHUNK_SIZE + 2, 2, QbError::BadChunkSize),
        ];
        for (at, val, want) in cases {
            let mut p = prefix();
            p[at] = val;
            let h = Header::parse(&p).unwrap();
            assert_eq!(h.validate().unwrap_err(), want, "offset {at}");
        }
    }

    /// v1 的核心负向用例：type=2 必须在**解析阶段**就被拒绝，
    /// 而不是"先解出来，再决定要不要相信签名"。
    #[test]
    fn rejects_signed_capsule_outright() {
        let mut p = prefix();
        p[off::CAPSULE_TYPE] = CAPSULE_TYPE_SIGNED;
        let h = Header::parse(&p).unwrap();
        assert_eq!(h.capsule_type().unwrap(), CapsuleType::Signed);
        assert_eq!(h.validate().unwrap_err(), QbError::UnsupportedCapsuleType);
        assert_eq!(QbError::UnsupportedCapsuleType.exit_code(), 6);
    }

    #[test]
    fn rejects_unknown_type_byte() {
        let mut p = prefix();
        p[off::CAPSULE_TYPE] = 7;
        assert_eq!(
            Header::parse(&p).unwrap().validate().unwrap_err(),
            QbError::UnsupportedCapsuleType
        );
    }

    #[test]
    fn rejects_oversized_meta() {
        let mut p = prefix();
        p[off::META_LEN..off::META_LEN + 2].copy_from_slice(&(META_MAX + 1).to_le_bytes());
        assert_eq!(
            Header::parse(&p).unwrap().validate().unwrap_err(),
            QbError::MetaTooLong
        );
    }

    /// 头与槽的写入/读取必须互逆。
    #[test]
    fn encode_roundtrips_through_parse() {
        let d = draft();
        let s = slot_draft();
        let mut p = d.encode().to_vec();
        p.extend_from_slice(&s.encode());
        let h = Header::parse(&p).unwrap();
        h.validate().unwrap();
        assert_eq!(h.plaintext_len(), d.plaintext_len);
        assert_eq!(h.meta_len(), d.meta_len);
        assert_eq!(h.recipient_tag(), s.recipient_tag);
    }

    /// `wrapped_file_key` 留给 crypto：写入端多写一个字节都算越界。
    #[test]
    fn slot_draft_leaves_wrapped_key_zero() {
        let s = slot_draft().encode();
        assert!(s[slot_off::WRAPPED_FILE_KEY..].iter().all(|&b| b == 0));
    }

    /// 长度不符归码 3（数据不对），格式不符归码 6（版本不支持）：两者用户处置不同。
    #[test]
    fn exit_codes_follow_errors_table() {
        assert_eq!(QbError::LengthMismatch.exit_code(), 3);
        assert_eq!(QbError::BadMagic.exit_code(), 6);
        assert_eq!(QbError::Truncated.exit_code(), 6);
    }
}
