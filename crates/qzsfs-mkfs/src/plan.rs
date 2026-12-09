// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 落盘前的算术规划：inode 号、目录页、数据区落点。

use qzsfs_crypto::ImageKeys;
use qzsfs_format::{BLOCK_SIZE, Layout};

use crate::encode::{dir_row, pack_dir};
use crate::error::MkfsError;
use crate::spec::ImageSpec;
use crate::{DirPages, Page, ROOT_INODE};

/// 多目录卷的建卷路径。
/// inode 编号：0 根，1..=D 目录，其后按目录顺序铺文件。
pub(crate) struct InodePlan {
    pub(crate) dir_inos: Vec<u64>,
    pub(crate) file_inos: Vec<Vec<u64>>,
    pub(crate) inodes_used: u64,
}

/// 数据区排布，单位都是数据区序号，不是绝对块号。
pub(crate) struct DataPlan {
    pub(crate) root_phys: u64,
    /// 根目录超过 4 块时 extent 叶节点占的序号；否则 0。
    pub(crate) root_node: u64,
    pub(crate) dir_phys: Vec<u64>,
    pub(crate) dir_nodes: Vec<u64>,
    /// 空文件记 0，不占块。
    pub(crate) file_phys: Vec<Vec<u64>>,
    pub(crate) used_data_blocks: u64,
}

pub(crate) fn plan_inodes(spec: &ImageSpec, layout: &Layout) -> Result<InodePlan, MkfsError> {
    let dir_count = spec.dirs.len() as u64;
    let file_count: u64 = spec.dirs.iter().map(|d| d.files.len() as u64).sum();
    let inodes_used = 1 + dir_count + file_count;
    if inodes_used > layout.inode_count {
        return Err(MkfsError::Layout(qzsfs_format::LayoutError::Overflow));
    }
    let mut next_ino = 1u64;
    let dir_inos: Vec<u64> = (0..dir_count)
        .map(|_| {
            let i = next_ino;
            next_ino += 1;
            i
        })
        .collect();
    let file_inos: Vec<Vec<u64>> = spec
        .dirs
        .iter()
        .map(|d| {
            (0..d.files.len() as u64)
                .map(|_| {
                    let i = next_ino;
                    next_ino += 1;
                    i
                })
                .collect()
        })
        .collect();
    Ok(InodePlan {
        dir_inos,
        file_inos,
        inodes_used,
    })
}

/// 把根目录与各子目录打成 4 KiB 页：每页一个目录页，页内不跨目录。
pub(crate) fn pack_directories(
    keys: &ImageKeys,
    spec: &ImageSpec,
    plan: &InodePlan,
) -> Result<(DirPages, Vec<DirPages>), MkfsError> {
    let generation = 0u32;
    let mut root_rows = vec![
        dir_row(&keys.k_name, ROOT_INODE, generation, ".", ROOT_INODE)?,
        dir_row(&keys.k_name, ROOT_INODE, generation, "..", ROOT_INODE)?,
    ];
    for (d, dir) in spec.dirs.iter().enumerate() {
        root_rows.push(dir_row(
            &keys.k_name,
            ROOT_INODE,
            generation,
            &dir.name,
            plan.dir_inos[d],
        )?);
    }
    let root_blocks = pack_dir(ROOT_INODE, generation, root_rows)?;

    let mut dir_blocks: Vec<DirPages> = Vec::new();
    for (d, dir) in spec.dirs.iter().enumerate() {
        let ino = plan.dir_inos[d];
        let mut rows = vec![
            dir_row(&keys.k_name, ino, generation, ".", ino)?,
            dir_row(&keys.k_name, ino, generation, "..", ROOT_INODE)?,
        ];
        for (f, file) in dir.files.iter().enumerate() {
            rows.push(dir_row(
                &keys.k_name,
                ino,
                generation,
                &file.name,
                plan.file_inos[d][f],
            )?);
        }
        dir_blocks.push(pack_dir(ino, generation, rows)?);
    }
    Ok((root_blocks, dir_blocks))
}

/// 排数据区：根目录块 → 根 extent 节点 → 各目录块 → 目录 extent 节点 → 文件块。
///
/// extent 节点只在块数超过 4 时才占一个序号；inline 与根同时非空会让读端算两遍。
pub(crate) fn place_data(
    spec: &ImageSpec,
    root_blocks: &[Page],
    dir_blocks: &[DirPages],
    limit: u64,
) -> Result<DataPlan, MkfsError> {
    let mut cursor = 0u64;
    let root_phys = cursor;
    cursor += root_blocks.len() as u64;
    let root_node = if root_blocks.len() > 4 {
        let n = cursor;
        cursor += 1;
        n
    } else {
        0
    };
    let dir_phys: Vec<u64> = dir_blocks
        .iter()
        .map(|b| {
            let p = cursor;
            cursor += b.len() as u64;
            p
        })
        .collect();
    let dir_nodes: Vec<u64> = dir_blocks
        .iter()
        .map(|b| {
            if b.len() > 4 {
                let n = cursor;
                cursor += 1;
                n
            } else {
                0
            }
        })
        .collect();

    let mut file_phys: Vec<Vec<u64>> = Vec::new();
    for dir in &spec.dirs {
        let mut v = Vec::new();
        for f in &dir.files {
            if f.data.is_empty() {
                v.push(0);
            } else {
                let p = cursor;
                cursor += (f.data.len() as u64).div_ceil(BLOCK_SIZE);
                v.push(p);
            }
        }
        file_phys.push(v);
    }
    if cursor > limit {
        return Err(MkfsError::Layout(qzsfs_format::LayoutError::Overflow));
    }
    Ok(DataPlan {
        root_phys,
        root_node,
        dir_phys,
        dir_nodes,
        file_phys,
        used_data_blocks: cursor,
    })
}
