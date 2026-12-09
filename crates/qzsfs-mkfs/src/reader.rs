// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 从已落盘的镜像里读回内容（`qzsfs info` 与自检用）。

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use qzsfs_crypto::{BlockAad, BlockClass, ImageKeys, Key};
use qzsfs_format::{BLOCK_SIZE, Layout};

use crate::error::MkfsError;
use crate::material::derive;
use crate::spec::ImageSpec;
use crate::{ROOT_DIR_GENERATION, ROOT_INODE};

/// 流式计算整镜像的 BLAKE3（8 GiB 也只要几秒）。
pub fn image_hash(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// 从镜像里解出根目录的两条名字，给测试与 `qzsfs info` 的自检用。
pub fn read_root_names(path: &Path, spec: &ImageSpec) -> Result<Vec<Vec<u8>>, MkfsError> {
    let layout = Layout::from_total_blocks(spec.total_blocks).map_err(MkfsError::Layout)?;
    let dek = Key::from_bytes(derive(&spec.seed, "dek"));
    let uuid_full = derive(&spec.seed, "uuid");
    let mut image_uuid = [0u8; 16];
    image_uuid.copy_from_slice(&uuid_full[..16]);
    let keys = ImageKeys::derive(&dek, &image_uuid);

    let mut f = File::open(path)?;
    let mut block = [0u8; BLOCK_SIZE as usize];
    f.seek(SeekFrom::Start(layout.data_start * BLOCK_SIZE))?;
    f.read_exact(&mut block)?;

    let (nb, no) = layout.nonce_slot(0);
    let mut nonce = [0u8; 12];
    f.seek(SeekFrom::Start(nb * BLOCK_SIZE + no * 12))?;
    f.read_exact(&mut nonce)?;
    let (tb, to) = layout.tag_slot(0);
    let mut tag = [0u8; 16];
    f.seek(SeekFrom::Start(tb * BLOCK_SIZE + to * 16))?;
    f.read_exact(&mut tag)?;

    let plain = qzsfs_crypto::open_data(
        &keys.k_data,
        &nonce,
        BlockAad {
            block_id: 0,
            class: BlockClass::Data,
        },
        &block,
        &tag,
    )?;

    let mut aad = [0u8; 12];
    aad[..8].copy_from_slice(&ROOT_INODE.to_le_bytes());
    aad[8..].copy_from_slice(&ROOT_DIR_GENERATION.to_le_bytes());
    let count = u32::from_le_bytes(plain[4..8].try_into().unwrap_or([0; 4]));
    let mut cursor = 24;
    let mut names = Vec::new();
    for _ in 0..count {
        let name_len = plain[cursor + 24] as usize;
        let ct_len = name_len.max(16) + 16;
        let padded = ct_len.div_ceil(16) * 16;
        let ct = &plain[cursor + 28..cursor + 28 + ct_len];
        names.push(qzsfs_crypto::open_name(&keys.k_name, &aad, ct, name_len)?);
        cursor += 28 + padded;
    }
    Ok(names)
}
