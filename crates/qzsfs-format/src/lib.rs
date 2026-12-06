//! 磁盘结构定义、序列化、带边界检查的访问器、偏移自检、版本升级
//!
//! 见 docs/QZSFS-方案设计.md 与 docs/QZSBOX-方案设计.md 的 §9（工程结构），
//! 字节级定义见 docs/SPEC.md。
//!
//! 本 crate 是"格式的唯一事实来源"：常量、偏移、布局算术、明文头校验都在这里，
//! core / crypto / journal 只引用它，不自己复制数字。任何一处偏移改动都必须
//! 在这里同时改常量与下面的 `const` 断言，编不过就是硬错误。
//!
//! 不做的事：不持有密钥、不做 AEAD、不读磁盘。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod body;
pub mod header;
pub mod layout;

pub use body::{BODY_PLAIN_LEN, BodyError, SuperblockBody};
pub use header::{HeaderDraft, PlainHeader, SbError};
pub use layout::{Layout, LayoutError};

/// 逻辑块长度。整卷唯一，不存在第二块长（Strict Profile）。
pub const BLOCK_SIZE: u64 = 4096;

/// 物理扇区长度，用于对齐检查与 NVMe LBA 换算。
pub const SECTOR_SIZE: u64 = 512;

/// 载体 magic，恰好 8 字节，无 NUL 填充。
pub const MAGIC: [u8; 8] = *b"QZSFSBIN";

/// 当前格式版本。未知版本一律拒绝，不猜测。
pub const FORMAT_VER: u32 = 1;

/// AEAD nonce 长度（AES-256-GCM 固定 96 bit）。
pub const NONCE_LEN: usize = 12;

/// AEAD tag 长度。
pub const TAG_LEN: usize = 16;

/// 一个 nonce 页容纳的块数：341 × 12 = 4092 ≤ 4096，余 4 字节恒为 0。
pub const NONCES_PER_PAGE: u64 = 341;

/// 一个 tag 页容纳的块数：256 × 16 = 4096，正好占满一页。
pub const TAGS_PER_PAGE: u64 = 256;

/// 密钥槽个数。多槽是多凭证，不是多用户。
pub const KEY_SLOTS: usize = 8;

/// 单个密钥槽长度。
pub const SLOT_LEN: usize = 128;

/// 明文头（含密钥槽、不含 tag）长度，同时是超级块加密体的 AAD 长度。
pub const SB_HEADER_LEN: usize = 1096;

/// 超级块加密体长度（含尾部 16 B tag）。
pub const SB_BODY_LEN: usize = 2984;

// 下面几条是布局的"硬边界"：编译期自检，任何一处手抖都在这里编不过。
const _: () = assert!(SB_HEADER_LEN + TAG_LEN + SB_BODY_LEN == BLOCK_SIZE as usize);
const _: () = assert!(72 + KEY_SLOTS * SLOT_LEN == SB_HEADER_LEN);
const _: () = assert!(NONCES_PER_PAGE * NONCE_LEN as u64 <= BLOCK_SIZE);
const _: () = assert!(TAGS_PER_PAGE * TAG_LEN as u64 == BLOCK_SIZE);
