// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 从种子派生密钥、nonce、密钥槽，以及 `write_ops` 的定值。

use qzsfs_crypto::{ImageKeys, Key, seal_slot};

use crate::error::MkfsError;
use crate::spec::ImageSpec;

/// 派生：`BLAKE3("qzsfs:mkfs:v1:" ‖ label ‖ seed)`。
pub(crate) fn derive(seed: &[u8; 32], label: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"qzsfs:mkfs:v1:");
    h.update(label.as_bytes());
    h.update(seed);
    *h.finalize().as_bytes()
}

pub(crate) fn derive_nonce(seed: &[u8; 32], label: &str) -> [u8; 12] {
    let full = derive(seed, label);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

/// 建卷要用的密钥材料：全部从 seed 派生（测试专用；真实建卷走 CSPRNG）。
pub(crate) struct Material {
    pub(crate) keys: ImageKeys,
    pub(crate) image_uuid: [u8; 16],
    pub(crate) slot: [u8; qzsfs_crypto::SLOT_LEN],
}

pub(crate) fn derive_material(spec: &ImageSpec) -> Result<Material, MkfsError> {
    let dek = Key::from_bytes(derive(&spec.seed, "dek"));
    let salt = derive(&spec.seed, "salt");
    let uuid_full = derive(&spec.seed, "uuid");
    let mut image_uuid = [0u8; 16];
    image_uuid.copy_from_slice(&uuid_full[..16]);
    let keys = ImageKeys::derive(&dek, &image_uuid);
    let slot = seal_slot(&dek, &spec.passphrase, &salt, spec.slot_params)?;
    Ok(Material {
        keys,
        image_uuid,
        slot,
    })
}

/// 整个建卷过程会发生的加密次数，要作为定值写进两份超级块。
pub(crate) fn count_write_ops(inodes_used: u64, used_data_blocks: u64) -> u64 {
    let inode_table_pages = inodes_used.div_ceil(15);
    let inode_bitmap_pages = inodes_used.div_ceil(4068 * 8);
    let block_bitmap_pages = used_data_blocks.div_ceil(4068 * 8);
    1 // 租约
        + inode_bitmap_pages
        + block_bitmap_pages
        + inode_table_pages
        + used_data_blocks
        + 1 // 备份布局
        + 2 // 两份超级块
}
