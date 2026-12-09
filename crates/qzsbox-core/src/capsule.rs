// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 胶囊的流式 seal / open / inspect（docs/QZSBOX-SPEC.md §2–§9）。
//!
//! 内存占用与文件大小无关：只有 `CHUNK_SIZE` 的读缓冲与一条记录的输出缓冲，
//! 100 GB 的明文同样只占 64 KiB。
//!
//! 三处"不许省"的地方：
//!
//! 1. **长度先算后读**：`n_chunks` 与总长都从 `plaintext_len` 推出，不扫描文件；
//!    截断与尾部追加必然让实际长度对不上，在碰密码学之前就拒绝（码 3）。
//! 2. **末块标记进 AAD**：`final` 位是防截断的落点，删掉尾部若干块后新的末块
//!    带 0 去验 tag 会失败（SPEC §8 / B2）。
//! 3. **空文件也有认证**：`plaintext_len = 0` 时 `n_chunks = 1`、`len_0 = 0`，
//!    写出 16 B 的 tag，因此最小胶囊是 176 + 16 = 192 B。

use std::io::{Read, Write};

use qzsbox_crypto::{
    CryptoRngCore, Key, chunk_aad, chunk_nonce, derive_chunk_key, derive_meta_key, derive_wrap_key,
    x25519_shared,
};
use qzsbox_format::header::slot_off;
use qzsbox_format::{CHUNK_SIZE, HEADER_LEN, Header, HeaderDraft, META_MAX, PREFIX_LEN, SlotDraft};

use crate::BoxError;
use crate::meta::Meta;

/// 正文里一条记录的额外开销（Poly1305 tag）。
const TAG: u64 = 16;

/// 收件人公开信息：公钥 + 指纹。
#[derive(Debug, Clone, Copy)]
pub struct Recipient {
    /// 收件人的 X25519 公钥。
    pub enc_public: [u8; 32],
    /// 收件人的 `identity_tag`（§11）。
    pub tag: [u8; 8],
}

/// 本机身份：解封需要私钥，算指纹还需要两把公钥。
#[derive(Debug, Clone)]
pub struct Identity {
    /// X25519 私钥。
    pub enc_secret: [u8; 32],
    /// X25519 公钥。
    pub enc_public: [u8; 32],
    /// Ed25519 公钥（v1 不验签，但指纹要绑它，见 SPEC §10 末段）。
    pub sign_public: [u8; 32],
}

impl Identity {
    /// `identity_tag = BLAKE3("qzsbox-id-v1" ‖ enc_pub ‖ sign_pub)[0..8]`（SPEC §11）。
    #[must_use]
    pub fn tag(&self) -> [u8; 8] {
        identity_tag(&self.enc_public, &self.sign_public)
    }

    /// 转成发送端用的 [`Recipient`]。
    #[must_use]
    pub fn recipient(&self) -> Recipient {
        Recipient {
            enc_public: self.enc_public,
            tag: self.tag(),
        }
    }
}

/// 指纹：`BLAKE3("qzsbox-id-v1" ‖ enc_pub ‖ sign_pub)[0..8]`。
#[must_use]
pub fn identity_tag(enc_public: &[u8; 32], sign_public: &[u8; 32]) -> [u8; 8] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"qzsbox-id-v1");
    hasher.update(enc_public);
    hasher.update(sign_public);
    let digest = hasher.finalize();
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest.as_bytes()[..8]);
    tag
}

/// 建胶囊时用到的三个秘密。
///
/// 生产路径用 [`SealSecrets::random`]；golden 测试用固定值，
/// 这样 192 B 的空胶囊才能逐字节复现（SPEC §12）。
#[derive(Debug)]
pub struct SealSecrets {
    /// 本胶囊独有的文件密钥（32 B，CSPRNG）。
    pub file_key: Key,
    /// 一次性 X25519 私钥。
    pub ephemeral_secret: [u8; 32],
    /// 封 `file_key` 用的 nonce（24 B，CSPRNG）。
    pub wrap_nonce: [u8; 24],
}

impl SealSecrets {
    /// 抽三个新随机的秘密。
    pub fn random(rng: &mut impl CryptoRngCore) -> Self {
        let mut ephemeral_secret = [0u8; 32];
        let mut wrap_nonce = [0u8; 24];
        rng.fill_bytes(&mut ephemeral_secret);
        rng.fill_bytes(&mut wrap_nonce);
        Self {
            file_key: Key::random(rng),
            ephemeral_secret,
            wrap_nonce,
        }
    }
}

/// `inspect` 能看到的东西。
///
/// 全部来自明文头与槽，不含任何文件名、时间、发送者——这是结构保证，不是文案克制。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsuleInfo {
    /// 原始字节数。
    pub plaintext_len: u64,
    /// 元数据密文长度（0 表示没有 meta 段）。
    pub meta_len: u16,
    /// 收件人指纹。
    pub recipient_tag: [u8; 8],
    /// 一次性公钥。
    pub ephemeral_pub: [u8; 32],
    /// 块数。
    pub n_chunks: u64,
    /// 期望的胶囊总长。
    pub total_len: u64,
}

/// 解封结果摘要。
#[derive(Debug, Clone)]
pub struct OpenSummary {
    /// 明文长度。
    pub plaintext_len: u64,
    /// 解出来的元数据（没有 meta 段则为 `None`）。
    pub meta: Option<Meta>,
}

/// 块数：`max(1, ceil(len / CHUNK_SIZE))`。
#[must_use]
pub const fn chunk_count(plaintext_len: u64) -> u64 {
    let chunk = CHUNK_SIZE as u64;
    let n = plaintext_len.div_ceil(chunk);
    if n == 0 { 1 } else { n }
}

/// 第 `index` 块的明文长度。
#[must_use]
pub const fn chunk_len(plaintext_len: u64, index: u64) -> usize {
    let chunk = CHUNK_SIZE as u64;
    if index + 1 < chunk_count(plaintext_len) {
        CHUNK_SIZE as usize
    } else {
        (plaintext_len - index * chunk) as usize
    }
}

/// 期望的胶囊总长（SPEC §2）。
pub fn total_len(plaintext_len: u64, meta_len: u16) -> Result<u64, BoxError> {
    let meta = u64::from(meta_len);
    let body = plaintext_len
        .checked_add(chunk_count(plaintext_len).saturating_mul(TAG))
        .ok_or(BoxError::Auth)?;
    PREFIX_LEN
        .try_into()
        .ok()
        .and_then(|prefix: u64| prefix.checked_add(meta)?.checked_add(body))
        .ok_or(BoxError::Auth)
}

/// 写出一个胶囊。
///
/// `plaintext_len` 必须是**已知的**（来自文件元数据）：头要先写，不能边读边猜。
/// 读完声明长度后再探一个字节，源变长了就报 [`BoxError::SourceChanged`]。
///
/// 出错时可能已经写出了半个胶囊，调用方负责删临时文件。
pub fn seal<R: Read, W: Write>(
    source: &mut R,
    sink: &mut W,
    recipient: &Recipient,
    plaintext_len: u64,
    meta: Option<&Meta>,
    secrets: &SealSecrets,
) -> Result<(), BoxError> {
    seal_with_progress(
        source,
        sink,
        recipient,
        plaintext_len,
        meta,
        secrets,
        |_, _| {},
    )
}

/// 同 [`seal`]，但每写完一块回报 `(已写, 总数)`。
///
/// 回调是"纯通知"：抛不出去、也不影响结果；GUI 用它画进度条。
/// 只在**块边界**回调，所以 1 GiB 只有 256 次（CHUNK_SIZE = 4 MiB）。
pub fn seal_with_progress<R: Read, W: Write, F: FnMut(u64, u64)>(
    source: &mut R,
    sink: &mut W,
    recipient: &Recipient,
    plaintext_len: u64,
    meta: Option<&Meta>,
    secrets: &SealSecrets,
    mut progress: F,
) -> Result<(), BoxError> {
    // ── 1. meta 段：先算长度，因为它要进头
    let meta_bytes = meta.map(|m| m.to_json().into_bytes());
    let meta_plain_len = meta_bytes.as_ref().map_or(0usize, Vec::len);
    // 头里的 meta_len 是**区段长度**（JSON 密文 + 16 B tag），不是 JSON 长度：
    // 只有这样才能与 SPEC §2 的总长公式 `176 + meta_len + body` 自洽（参见 §13 B5）。
    let meta_len = if meta_plain_len == 0 {
        0
    } else {
        meta_plain_len + TAG as usize
    };
    if meta_len > META_MAX as usize {
        return Err(qzsbox_format::QbError::MetaTooLong.into());
    }
    let meta_len_u16 = u16::try_from(meta_len).map_err(|_| BoxError::BadMeta)?;

    // ── 2. 明文前缀：header + slot（176 B）
    let header = HeaderDraft {
        plaintext_len,
        meta_len: meta_len_u16,
    }
    .encode();
    let ephemeral_pub =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secrets.ephemeral_secret))
            .to_bytes();
    let mut prefix = [0u8; PREFIX_LEN];
    prefix[..HEADER_LEN].copy_from_slice(&header);
    prefix[HEADER_LEN..].copy_from_slice(
        &SlotDraft {
            recipient_tag: recipient.tag,
            ephemeral_pub,
            wrap_nonce: secrets.wrap_nonce,
        }
        .encode(),
    );

    // ── 3. 封 file_key：AAD = header(64) ‖ recipient_tag(8) ‖ eph_pub(32) = 104 B
    let shared = x25519_shared(&secrets.ephemeral_secret, &recipient.enc_public)?;
    let k_wrap = derive_wrap_key(&shared, &recipient.enc_public, &ephemeral_pub);
    let mut wrap_aad = [0u8; 104];
    wrap_aad[..HEADER_LEN].copy_from_slice(&header);
    wrap_aad[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&recipient.tag);
    wrap_aad[HEADER_LEN + 8..].copy_from_slice(&ephemeral_pub);
    let wrapped = qzsbox_crypto::seal(
        &k_wrap,
        &secrets.wrap_nonce,
        &wrap_aad,
        secrets.file_key.as_bytes(),
    )?;
    let slot_start = HEADER_LEN + slot_off::WRAPPED_FILE_KEY;
    prefix[slot_start..slot_start + wrapped.len()].copy_from_slice(&wrapped);

    sink.write_all(&prefix)?;

    // ── 4. meta 段：AAD = header ‖ slot（176 B），nonce = 0^24
    if let Some(bytes) = meta_bytes {
        let k_meta = derive_meta_key(&secrets.file_key);
        let sealed = qzsbox_crypto::seal(&k_meta, &[0u8; 24], &prefix, &bytes)?;
        sink.write_all(&sealed)?;
    }

    // ── 5. 正文：逐块，末块带 final=1
    let k_chunk = derive_chunk_key(&secrets.file_key);
    let n_chunks = chunk_count(plaintext_len);
    let mut buf = vec![0u8; CHUNK_SIZE as usize];
    let mut written = 0u64;

    for index in 0..n_chunks {
        let len = chunk_len(plaintext_len, index);
        source.read_exact(&mut buf[..len])?;
        written += len as u64;

        let aad = chunk_aad(&prefix, index, index + 1 == n_chunks);
        let sealed = qzsbox_crypto::seal(&k_chunk, &chunk_nonce(index), &aad, &buf[..len])?;
        sink.write_all(&sealed)?;
        progress(written, plaintext_len);
    }

    // 声明长度必须与实读一致；源更长说明文件在过程中被追加过
    if written != plaintext_len {
        return Err(BoxError::SourceChanged);
    }
    let mut probe = [0u8; 1];
    if source.read(&mut probe)? != 0 {
        return Err(BoxError::SourceChanged);
    }

    sink.flush()?;
    Ok(())
}

/// 只读明文前缀的检查，不碰密码学（SPEC §9 第 1–5 步）。
///
/// `actual_len` 是胶囊的真实字节数，用来做"长度必须由头算出"的核对。
pub fn inspect(prefix: &[u8], actual_len: u64) -> Result<CapsuleInfo, BoxError> {
    if prefix.len() < PREFIX_LEN {
        return Err(qzsbox_format::QbError::Truncated.into());
    }
    let header = Header::parse(prefix)?;
    header.validate()?;

    let expected = total_len(header.plaintext_len(), header.meta_len())?;
    if actual_len != expected {
        return Err(qzsbox_format::QbError::LengthMismatch.into());
    }

    Ok(CapsuleInfo {
        plaintext_len: header.plaintext_len(),
        meta_len: header.meta_len(),
        recipient_tag: header.recipient_tag(),
        ephemeral_pub: header.ephemeral_pub(),
        n_chunks: chunk_count(header.plaintext_len()),
        total_len: expected,
    })
}

/// 解开一个胶囊，明文写进 `sink`。
///
/// 认证失败一律 [`BoxError::Auth`]（码 3），不区分"密钥不对"与"密文坏了"。
/// 调用方应当写临时文件，成功后再原子改名——本函数**不**负责落盘策略。
pub fn open<R: Read, W: Write>(
    source: &mut R,
    sealed_len: u64,
    sink: &mut W,
    identity: &Identity,
) -> Result<OpenSummary, BoxError> {
    open_with_progress(source, sealed_len, sink, identity, |_, _| {})
}

/// 同 [`open`]，但每解完一块回报 `(已写, 总数)`。总数来自头里的明文长度。
pub fn open_with_progress<R: Read, W: Write, F: FnMut(u64, u64)>(
    source: &mut R,
    sealed_len: u64,
    sink: &mut W,
    identity: &Identity,
    mut progress: F,
) -> Result<OpenSummary, BoxError> {
    // ── 第 1–5 步：明文前缀 + 长度核对（不碰密码学）
    if sealed_len < PREFIX_LEN as u64 {
        return Err(qzsbox_format::QbError::Truncated.into());
    }
    let mut prefix = [0u8; PREFIX_LEN];
    source.read_exact(&mut prefix)?;

    let header_bytes = &prefix[..HEADER_LEN];
    let header = Header::parse(&prefix)?;
    header.validate()?;

    let expected = total_len(header.plaintext_len(), header.meta_len())?;
    if sealed_len != expected {
        return Err(qzsbox_format::QbError::LengthMismatch.into());
    }

    // ── 第 6 步：这封是不是给我的
    if header.recipient_tag() != identity.tag() {
        return Err(BoxError::RecipientMismatch);
    }

    // ── 第 8 步：解 k_wrap → 解 file_key
    let ephemeral_pub = header.ephemeral_pub();
    let shared = x25519_shared(&identity.enc_secret, &ephemeral_pub)?;
    let k_wrap = derive_wrap_key(&shared, &identity.enc_public, &ephemeral_pub);

    let mut wrap_aad = [0u8; 104];
    wrap_aad[..HEADER_LEN].copy_from_slice(header_bytes);
    wrap_aad[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&header.recipient_tag());
    wrap_aad[HEADER_LEN + 8..].copy_from_slice(&ephemeral_pub);

    let file_key_bytes = qzsbox_crypto::open(
        &k_wrap,
        &header.wrap_nonce(),
        &wrap_aad,
        header.wrapped_file_key(),
    )?;
    let file_key = Key::from_bytes(
        file_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| BoxError::Auth)?,
    );

    // ── meta 段
    let meta = if header.meta_len() > 0 {
        let meta_len = header.meta_len() as usize;
        let mut sealed = vec![0u8; meta_len];
        source.read_exact(&mut sealed)?;
        let k_meta = derive_meta_key(&file_key);
        let plain = qzsbox_crypto::open(&k_meta, &[0u8; 24], &prefix, &sealed)?;
        let text = String::from_utf8(plain).map_err(|_| BoxError::BadMeta)?;
        Some(Meta::parse(&text)?)
    } else {
        None
    };

    // ── 第 9 步：逐块解
    let k_chunk = derive_chunk_key(&file_key);
    let n_chunks = chunk_count(header.plaintext_len());
    let plaintext_len = header.plaintext_len();
    let mut remaining = plaintext_len;
    progress(0, plaintext_len);

    for index in 0..n_chunks {
        let len = chunk_len(plaintext_len, index);
        let mut record = vec![0u8; len + TAG as usize];
        source.read_exact(&mut record)?;

        let aad = chunk_aad(&prefix, index, index + 1 == n_chunks);
        let plain = qzsbox_crypto::open(&k_chunk, &chunk_nonce(index), &aad, &record)?;
        if plain.len() != len {
            return Err(BoxError::Auth);
        }
        sink.write_all(&plain)?;
        remaining -= len as u64;
        progress(plaintext_len - remaining, plaintext_len);
    }

    if remaining != 0 {
        return Err(BoxError::Auth);
    }
    sink.flush()?;

    Ok(OpenSummary {
        plaintext_len,
        meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const SECRET: [u8; 32] = [0x22; 32];
    const SIGN: [u8; 32] = [0x44; 32];

    fn identity() -> Identity {
        Identity {
            enc_secret: SECRET,
            enc_public: x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(SECRET))
                .to_bytes(),
            sign_public: SIGN,
        }
    }

    fn secrets() -> SealSecrets {
        SealSecrets {
            file_key: Key::from_bytes([0x11; 32]),
            ephemeral_secret: [0x33; 32],
            wrap_nonce: [0x55; 24],
        }
    }

    fn seal_bytes(plain: &[u8], meta: Option<&Meta>) -> Vec<u8> {
        let me = identity();
        let mut out = Vec::new();
        seal(
            &mut Cursor::new(plain.to_vec()),
            &mut out,
            &me.recipient(),
            plain.len() as u64,
            meta,
            &secrets(),
        )
        .unwrap();
        out
    }

    #[test]
    fn chunk_arithmetic() {
        assert_eq!(chunk_count(0), 1);
        assert_eq!(chunk_count(1), 1);
        assert_eq!(chunk_count(65_536), 1);
        assert_eq!(chunk_count(65_537), 2);
        assert_eq!(chunk_count(65_536 * 2), 2);
        assert_eq!(chunk_count(65_536 * 2 + 1), 3);

        assert_eq!(chunk_len(0, 0), 0);
        assert_eq!(chunk_len(1, 0), 1);
        assert_eq!(chunk_len(65_536, 0), 65_536);
        assert_eq!(chunk_len(65_537, 0), 65_536);
        assert_eq!(chunk_len(65_537, 1), 1);
        assert_eq!(chunk_len(65_536 * 2 + 5, 2), 5);
    }

    #[test]
    fn total_len_formula() {
        assert_eq!(total_len(0, 0).unwrap(), 192);
        assert_eq!(total_len(1000, 0).unwrap(), 176 + 1000 + 16);
        assert_eq!(total_len(65_536, 96).unwrap(), 176 + 96 + 65_536 + 16);
        assert_eq!(total_len(65_537, 0).unwrap(), 176 + 65_537 + 32);
    }

    /// SPEC §12 的最小胶囊：空文件 + 无 meta = 192 B。
    #[test]
    fn empty_capsule_is_192_bytes() {
        let bytes = seal_bytes(b"", None);
        assert_eq!(bytes.len(), 192);
    }

    #[test]
    fn roundtrip_small() {
        let plain = b"hello qzsbox".to_vec();
        let bytes = seal_bytes(&plain, None);

        let mut out = Vec::new();
        let summary = open(
            &mut Cursor::new(&bytes),
            bytes.len() as u64,
            &mut out,
            &identity(),
        )
        .unwrap();
        assert_eq!(out, plain);
        assert_eq!(summary.plaintext_len, plain.len() as u64);
        assert!(summary.meta.is_none());
    }

    #[test]
    fn roundtrip_multi_chunk_with_meta() {
        let plain: Vec<u8> = (0..(65_536 * 2 + 5)).map(|i| (i % 251) as u8).collect();
        let meta = Meta {
            name: "年度汇总.bin".into(),
            mtime: 1_767_225_600,
            mode: 420,
            note: "含\n换行".into(),
            sender_hint: "li".into(),
        };
        let bytes = seal_bytes(&plain, Some(&meta));

        let mut out = Vec::new();
        let summary = open(
            &mut Cursor::new(&bytes),
            bytes.len() as u64,
            &mut out,
            &identity(),
        )
        .unwrap();
        assert_eq!(out, plain);
        assert_eq!(summary.meta.unwrap(), meta);
    }

    #[test]
    fn inspect_reports_without_key() {
        let bytes = seal_bytes(&vec![0xAB; 70_000], None);
        let info = inspect(&bytes[..PREFIX_LEN], bytes.len() as u64).unwrap();
        assert_eq!(info.plaintext_len, 70_000);
        assert_eq!(info.meta_len, 0);
        assert_eq!(info.n_chunks, 2);
        assert_eq!(info.total_len, bytes.len() as u64);
        assert_eq!(info.recipient_tag, identity().tag());
    }

    #[test]
    fn truncation_is_length_mismatch() {
        let bytes = seal_bytes(&vec![0u8; 200_000], None);
        let short = &bytes[..bytes.len() - 1];
        let err = open(
            &mut Cursor::new(short),
            short.len() as u64,
            &mut Vec::new(),
            &identity(),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(matches!(
            err,
            BoxError::Format(qzsbox_format::QbError::LengthMismatch)
        ));
    }

    #[test]
    fn trailing_garbage_is_rejected() {
        let mut bytes = seal_bytes(b"abc", None);
        bytes.push(0);
        let err = open(
            &mut Cursor::new(&bytes),
            bytes.len() as u64,
            &mut Vec::new(),
            &identity(),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
    }

    #[test]
    fn body_bit_flip_fails_auth() {
        let mut bytes = seal_bytes(&vec![0u8; 1000], None);
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let err = open(
            &mut Cursor::new(&bytes),
            bytes.len() as u64,
            &mut Vec::new(),
            &identity(),
        )
        .unwrap_err();
        assert_eq!(err, BoxError::Auth);
    }

    /// 改动明文头里的 `plaintext_len` 会同时破坏"长度核对"和 `k_wrap` 的 AAD，
    /// 两处任一先命中都行，出口必须是 3。
    #[test]
    fn header_tamper_fails() {
        let mut bytes = seal_bytes(&vec![0u8; 1000], None);
        bytes[16] ^= 0x01; // plaintext_len
        let err = open(
            &mut Cursor::new(&bytes),
            bytes.len() as u64,
            &mut Vec::new(),
            &identity(),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
    }

    #[test]
    fn wrong_identity_is_code_4() {
        let bytes = seal_bytes(b"abc", None);
        let other = Identity {
            enc_secret: [0x99; 32],
            enc_public: x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(
                [0x99u8; 32],
            ))
            .to_bytes(),
            sign_public: [0x88; 32],
        };
        let err = open(
            &mut Cursor::new(&bytes),
            bytes.len() as u64,
            &mut Vec::new(),
            &other,
        )
        .unwrap_err();
        assert_eq!(err, BoxError::RecipientMismatch);
        assert_eq!(err.exit_code(), 4);
    }

    #[test]
    fn empty_meta_section_is_not_allowed() {
        // meta_len = 0 时不存在 meta 段；把 meta_len 改成 1 会同时破坏长度与 AAD
        let mut bytes = seal_bytes(b"abc", None);
        bytes[26] = 1;
        let err = open(
            &mut Cursor::new(&bytes),
            bytes.len() as u64,
            &mut Vec::new(),
            &identity(),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
    }

    #[test]
    fn seal_rejects_oversized_meta() {
        let meta = Meta {
            name: "x".repeat(2000),
            ..Meta::default()
        };
        let err = seal(
            &mut Cursor::new(Vec::new()),
            &mut Vec::new(),
            &identity().recipient(),
            0,
            Some(&meta),
            &secrets(),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 6);
    }

    #[test]
    fn seal_detects_source_longer_than_declared() {
        let mut out = Vec::new();
        let err = seal(
            &mut Cursor::new(b"0123456789".to_vec()),
            &mut out,
            &identity().recipient(),
            5,
            None,
            &secrets(),
        )
        .unwrap_err();
        assert_eq!(err, BoxError::SourceChanged);
    }

    #[test]
    fn identity_tag_follows_spec_definition() {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"qzsbox-id-v1");
        hasher.update(&identity().enc_public);
        hasher.update(&SIGN);
        let digest = hasher.finalize();
        assert_eq!(identity().tag(), &digest.as_bytes()[..8]);
    }
}
