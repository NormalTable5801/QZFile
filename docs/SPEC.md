# QZSFS 字节级规范（SPEC v0.1）

> 范围：把《QZSFS-方案设计 v0.8》的 §4 / §5 / §6 展开为可实现的字节级定义，并并入《开工计划》§4 的 D1–D8 结论。
> 与方案设计冲突处，**以本文件为准**；本文件里的每个数字都由 `crates/qzsfs-format` 的测试固定，改数字必须同时改测试，否则 CI 红。
> 所有整数**小端**；所有偏移单位为**字节**、自 0 起，标注"块"者单位 4096 字节。
> 未定义的版本、算法位、保留位：**一律拒绝**，不猜测、不宽容读（Strict Profile）。

---

## 1. 常量

| 名称 | 值 | 说明 |
|---|---|---|
| `BLOCK_SIZE` | 4096 | 逻辑块。整卷唯一，不存在第二块长 |
| `SECTOR_SIZE` | 512 | NVMe LBA，仅用于对齐检查 |
| `MAGIC` | `"QZSFSBIN"` | 8 字节，无 NUL |
| `FORMAT_VER` | 1 | 未知即拒绝 |
| `NONCE_LEN` / `TAG_LEN` | 12 / 16 | AES-256-GCM |
| `NONCES_PER_PAGE` | 341 | 341 × 12 = 4092 ≤ 4096，余 4 B 恒 0 |
| `TAGS_PER_PAGE` | 256 | 256 × 16 = 4096，正好一页 |
| `KEY_SLOTS` / `SLOT_LEN` | 8 / 128 | 多槽是多凭证，不是多用户 |
| `SB_HEADER_LEN` | 1096 | 明文头，同时是加密体的 AAD 长度 |
| `SB_BODY_LEN` | 2984 | 含尾部 16 B tag |
| `META_PAYLOAD` | 4068 | 元数据块明文 = 4096 − 12 − 16 |
| `INODES_PER_META_BLOCK` | 15 | 15 × 256 = 3840 ≤ 4068，inode 绝不跨块 |
| `JOURNAL_FRAME_LEN` | 4224 | 4096 帧 = 4224 块 = 16.5 MiB，无零头 |

块长 4096 与 `SB_HEADER_LEN + TAG_LEN + SB_BODY_LEN = 4096` 由 `lib.rs` 的 `const assert` 保证。

---

## 2. 全局布局

**D1 的结论**：数据区严格 4096 步长，nonce 与 tag 各自独立成区（"分离区"）。理由是让**一次块写 = 一次页写**：块独占一页，撕裂写退化成"这块是新的还是旧的"，双超级块也各自独占一页。

| 块号 | 区域 | 大小 | 加密方式 |
|---|---|---|---|
| 0 | Superblock A | 1 块 | 明文头 + 加密体（块内 nonce/tag） |
| 1 | Superblock B | 1 块 | 同上，`sb_seq` 较大者生效 |
| 2 | Lease | 1 块 | 块内封装 `nonce12 ‖ ct4068 ‖ tag16` |
| 3 … | Journal | `journal_blocks` | 帧 4224 B，帧内 nonce/tag |
| … | Inode bitmap | `inode_bitmap_blocks` | 块内封装，明文 4068 |
| … | Block bitmap | `block_bitmap_blocks` | 同上 |
| … | Inode table | `inode_table_blocks` | 同上，每块 15 个 inode |
| … | Nonce area | `nonce_area_blocks` | **不加密**：它是密文的索引表 |
| … | Tag area | `tag_area_blocks` | 同上 |
| … | Data | `total_blocks` | **分离区**：密文 4096 独占一块 |
| 末 1 块 | Backup layout | 1 块 | 块内封装 |

区域大小（`crates/qzsfs-format/src/layout.rs` 是唯一实现）：

```
inode_count          = total_blocks >> 2                 // 每 16 KiB 一个 inode
inode_bitmap_blocks  = ceil(inode_count / (4068 × 8))
block_bitmap_blocks  = ceil(total_blocks / (4068 × 8))
inode_table_blocks   = ceil(inode_count / 15)
journal_frames       = clamp(total_blocks / 64, 256, 4096)
journal_blocks       = ceil(journal_frames × 4224 / 4096)
nonce_area_blocks    = ceil(total_blocks / 341)
tag_area_blocks      = ceil(total_blocks / 256)
```

**8 GiB 实例（默认值，测试固定）**：

| 区域 | 起始块 | 块数 |
|---|---|---|
| Superblock A / B | 0 / 1 | 1 / 1 |
| Lease | 2 | 1 |
| Journal | 3 | 4 224 |
| Inode bitmap | 4 227 | 17 |
| Block bitmap | 4 244 | 65 |
| Inode table | 4 309 | 34 953 |
| Nonce area | 39 262 | 6 151 |
| Tag area | 45 413 | 8 192 |
| Data | 53 605 | 2 097 152 |
| Backup layout | 2 150 757 | 1 |
| **镜像合计** | — | **2 150 758 块** |

- 标称容量 = 2 097 152 × 4096 = **8 589 934 592 B（8 GiB）**
- 镜像逻辑长度 = 2 150 758 × 4096 = **8 809 504 768 B（8.20 GiB）**
- 固定开销 = **219 570 176 B（209.4 MiB，2.56%）**，其中 inode 表 136.5 MiB 是大头

64 MiB 下界：`total_blocks = 16 384`，journal 256 帧 = 264 块，镜像 17 041 块 = 69 799 936 B（4.0% 开销）。journal 帧数按 `total_blocks/64` 缩放，就是为了让小卷不背 16.5 MiB 的固定包袱。

---

## 3. 超级块（1 块）

### 3.1 明文头（0 … 1096，AAD 覆盖整段）

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0 | 8 | `magic` | `"QZSFSBIN"` |
| 8 | 4 | `format_ver` | = 1 |
| 12 | 4 | `block_size` | = 4096 |
| 16 | 16 | `image_uuid` | 建卷时随机，用作 HKDF salt，也是回滚记录的文件名 |
| 32 | 8 | `feature_flags` | bit0 `casefold=ascii` **必须为 1**；集合外的位即拒绝 |
| 40 | 8 | `total_blocks` | **D3**：容量进明文，`info` 不带口令也能报 |
| 48 | 2 | `header_len` | = 1096 |
| 50 | 2 | `reserved` | = 0 |
| 52 | 8 | `sb_seq` | A/B 选择依据；每次 checkpoint 递增 |
| 60 | 12 | `sb_nonce` | 加密体的 AES-GCM nonce |
| 72 | 1024 | `key_slots[8]` | 见 §4 |
| 1096 | 16 | `sb_tag` | 加密体的 GCM tag |
| 1112 | 2984 | `body` | 密文 2968 + 尾部 tag 16 |

`header_len` 恒为 1096，它描述的是**AAD 长度**（tag 之前的一切）。把 `total_blocks`、`image_uuid`、`sb_seq`、`sb_nonce` 全部绑进 AAD，意味着"把容量悄悄改小"在密码学上做不到。

### 3.2 加密体字段（body 相对偏移，明文 2968 B）

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 8 | `inode_count` |
| 8 | 8 | `inode_bitmap_start` |
| 16 | 8 | `inode_bitmap_blocks` |
| 24 | 8 | `block_bitmap_start` |
| 32 | 8 | `block_bitmap_blocks` |
| 40 | 8 | `inode_table_start` |
| 48 | 8 | `inode_table_blocks` |
| 56 | 8 | `journal_start` |
| 64 | 8 | `journal_blocks` |
| 72 | 8 | `journal_frames` |
| 80 | 8 | `nonce_area_start` |
| 88 | 8 | `nonce_area_blocks` |
| 96 | 8 | `tag_area_start` |
| 104 | 8 | `tag_area_blocks` |
| 112 | 8 | `data_start` |
| 120 | 8 | `total_blocks` |
| 128 | 8 | `free_blocks` |
| 136 | 8 | `free_inodes` |
| 144 | 8 | `root_inode` |
| 152 | 4 | `epoch`，每次**读写**挂载 +1 |
| 156 | 4 | `state`：bit0 `dirty`、bit1 `needs_recovery`，其余位必须为 0 |
| 160 | 8 | `journal_head`（帧序号） |
| 168 | 8 | `journal_tail` |
| 176 | 8 | `last_seq` |
| 184 | 8 | `write_ops`，**D2**：累计加密次数，非块数 |
| 192 | 8 | `created_at`（100 ns since 1601） |
| 200 | 8 | `last_mounted_at` |
| 208 | 8 | `mount_count` |
| 216 | 64 | `volume_label`，UTF-8，不足补 0 |
| 280 | 2688 | `reserved`，全 0 |

### 3.3 选副本的顺序（D4）

`sb_seq` 在加密体内 ⇒ **必须先解锁**才能比大小。固定顺序：

1. 读块 0 与块 1，各自用 `PlainHeader::validate()` 过一遍（不进密码学）
2. 解锁得到 DEK（§4），派生 `k_meta`
3. 分别试解 A、B 的加密体：tag 通过者进入候选
4. 候选中取 `sb_seq` 最大者；只有一个候选就用它；零个候选 → 拒绝挂载，退出码 3
5. 用胜出者的 `body` 做布局比对（§10 第 6 步）

A 与 B 分处块 0 与块 1，即不同的 4 KiB 页——这是 D1 选 b 的直接收益：一次掉电不可能同时毁掉两份。

---

## 4. 密钥槽（每个 128 B）

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0 | 1 | `type` | 0 = 口令（Argon2id）、1 = 密钥文件；≥2 拒绝 |
| 1 | 1 | `kdf_id` | 0 = Argon2id、1 = HKDF-SHA256；其它拒绝 |
| 2 | 2 | `reserved` | 0 |
| 4 | 4 | `m_cost` | KiB，默认 262144 |
| 8 | 4 | `t_cost` | 默认 3 |
| 12 | 4 | `p_cost` | 默认 4 |
| 16 | 32 | `salt` | 随机；同时充当包裹用的 nonce 前 12 字节 |
| 48 | 48 | `wrapped_dek` | AES-256-GCM(DEK 32) + tag 16 |
| 96 | 8 | `kcv` | SHA-256(DEK)[0..8] |
| 104 | 16 | `slot_hmac` | HMAC-SHA256(k_slot_mac, slot[0..104])[0..16] |
| 120 | 8 | `reserved2` | 0 |

### 4.1 派生串（全部写死，不给实现留解释空间）

```
KEK        = Argon2id(passphrase, salt, m_cost, t_cost, p_cost) → 32 B
k_wrap     = HKDF-SHA256(ikm=KEK, salt=salt, info="qzsfs:v1:slot-wrap", L=32)
k_slot_mac = HKDF-SHA256(ikm=KEK, salt=salt, info="qzsfs:v1:slot-mac", L=32)
wrap_nonce = salt[0..12]
wrapped_dek= AES-256-GCM-Seal(k_wrap, wrap_nonce, aad=slot[0..48], DEK)   // 32+16
kcv        = SHA-256(DEK)[0..8]
slot_hmac  = HMAC-SHA256(k_slot_mac, slot[0..104])[0..16]

k_data = HKDF-SHA256(ikm=DEK, salt=image_uuid, info="qzsfs:v1:data", L=32)
k_meta = HKDF-SHA256(ikm=DEK, salt=image_uuid, info="qzsfs:v1:meta", L=32)
k_name = HKDF-SHA256(ikm=DEK, salt=image_uuid, info="qzsfs:v1:name", L=32)
k_mac  = HKDF-SHA256(ikm=DEK, salt=image_uuid, info="qzsfs:v1:mac",  L=32)
```

用 `image_uuid` 作 HKDF salt：同一个口令在两份镜像上派生的密钥不同，避免"同口令跨卷比对"。

密钥文件槽（`type=1`）：`ikm = BLAKE3(文件全部字节)`，其余同上，`info` 换成 `"qzsfs:v1:keyfile"`。

### 4.2 两种失败必须同一句话

口令错与槽被篡改，在密码学上都表现为 `slot_hmac` 不符或 GCM 解不开。**对外只报"解锁失败"（退出码 5）**，不区分，否则成为一个 oracle。`kcv` 只用于解锁后的自检，不参与判定顺序。

---

## 5. 块层

### 5.1 数据块（分离区）

数据块 `i`（`0 ≤ i < total_blocks`）的三个位置：

```
密文     : block (data_start + i)，长 4096
nonce    : block (nonce_area_start + i / 341)，页内偏移 (i % 341) × 12，长 12
tag      : block (tag_area_start  + i / 256)，页内偏移 (i % 256) × 16，长 16
```

- 算法固定 **AES-256-GCM**，密钥 `k_data`，无套件可选。
- nonce 每写一次重新随机生成并写回 nonce 区；**不复用、不由块号派生**。
- AAD 固定 16 B：

```
block_id u64 LE ‖ block_class u8 ‖ 0u8 × 7
```

`block_id` 用**数据区序号 i**（不是镜像绝对块号），这样布局参数变化不会让全盘失效；`block_class`：1 = 数据、2 = 元数据、3 = journal 载荷、4 = lease、5 = 超级块体。

**`epoch` 不在块 AAD 里**（v1.1 修订，2026-12-05）。原文本把 `epoch` 写进 AAD，与 §10 第 10 步"读写挂载 `epoch += 1`"直接冲突：两者同时成立，每次读写挂载都会让上一代写下的块全部解不开，`fsck` 会对一个刚正常卸载的卷报满屏认证失败。定案取"`epoch` 退回超级块字段、只用于宿主记录比对"，理由与取舍见 `docs/开工计划.md` §4 的 D7。

### 5.2 元数据块（块内封装）

位图、inode 表、backup layout、lease 一律：

```
nonce12 ‖ ciphertext(4068) ‖ tag16 = 4096
```

理由是它们整块读写、天然一页，分离区只对"随机写单个 4096 字节"有收益。这是**两种对象两种固定布局**，不是运行期可切换的模式。

### 5.3 零块与稀疏

明文全 0 的块**不落盘**：不写密文、不写 nonce、不写 tag、不增加 `write_ops`。读到时返回零页并跳过解密。代价是泄露"该区域为空"，这是 §5.2 已声明的固定行为，无开关。

### 5.4 累计加密次数（D2 的修正）

随机 nonce 的安全边界约束的是**加密次数**，不是块数：同一块反复改写会持续消耗 nonce 预算。

- `write_ops` 每次成功加密一个块 +1，随 checkpoint 落盘
- `≥ 2³¹`（50%）：`info` 与日志给出 `rekey-soon` 警告，不阻塞挂载
- `≥ 2³²`：拒绝写入，转只读挂载并提示 `qzsfs rekey`；**不静默继续**

---

## 6. Inode（256 B）

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0 | 2 | `mode` | 权限位；单用户卷，属主固定 |
| 2 | 2 | `nlink` | 硬链接计数 |
| 4 | 4 | `uid` | 单用户卷，属主固定为建卷者 |
| 8 | 4 | `gid` | 同上 |
| 12 | 8 | `size` | 字节 |
| 20 | 8 | `blocks` | 已分配块数（口径：512 B 单位，与 `stat` 一致） |
| 28 | 8 | `atime` | 100 ns since 1601 |
| 36 | 8 | `mtime` | 同上 |
| 44 | 8 | `ctime` | 同上 |
| 52 | 8 | `crtime` | 同上，独立存储 |
| 60 | 4 | `flags` | 目前必须为 0，未定义位即拒绝 |
| 64 | 4 | `generation` | 防 ABA / 旧句柄误指新文件 |
| 68 | 48 | `inline_extent[4]` | 每个 12 B：`logic u32 ‖ phys u32 ‖ len u32` |
| 116 | 8 | `extent_root` | 溢出 extent 树根（数据区块号），0 表无 |
| 124 | 8 | `reserved` | 原 xattr 指针位，恒 0 |
| 132 | 60 | `symlink_inline` | ≤ 60 B 的符号链接直接内联 |
| 192 | 4 | `acl_hint` | 恒 0（Strict Profile 不用 ACL） |
| 196 | 60 | `reserved2` | 恒 0 |

- 小文件（≤ 16 KiB 连续）全部内联在 `inline_extent`，零额外元数据。
- 时间戳统一 100 ns（FILETIME 兼容），Linux 端同样按 100 ns 存取，不做微秒截断。

---

## 7. 目录与 extent

### 7.1 目录块（4096 明文）

目录块是数据块，走 §5.1。块首 24 B 头：

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 1 | `level`（0 = 叶） |
| 4 | 4 | `count` |
| 8 | 4 | `used` |
| 12 | 8 | `parent_inode` |
| 20 | 4 | `dir_generation` |

条目从 24 起，按 `key` 升序，二分查找：

| 长度 | 字段 |
|---|---|
| 16 | `key = BLAKE3(SIV(fold(name)))[0..16]` |
| 8 | `inode` |
| 1 | `name_len`（原名长度） |
| 3 | 保留 0 |
| 16·⌈(name_len+16)/16⌉ | `name_ct = SIV(name)`，SIV 输出 n+16，再补 0 到 16 的倍数 |

- `fold` 只折叠 A–Z，`A` 与 `a` 因此命中同一条目 → 大小写不敏感就落在这里，冲突返回 `EEXIST`。
- `name_ct` 存**原名**，大小写原样保留，用于显示。
- AAD 统一 `parent_inode u64 ‖ dir_generation u32`；**折叠后的那次 SIV 只用于算 key，绝不入盘**。
- `readdir` 返回密文序（即 `key` 序），两端一致；这是加密 FS 的固有代价。

### 7.2 extent 节点

`extent_root` 指向数据区的一个块（走 §5.1 的分离区），块内：

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 1 | `level`（0 = 叶） |
| 2 | 2 | `count` |
| 4 | 4 | 保留 0 |
| 8 | 8 | `next_leaf`（叶链，仅叶有效） |
| 16 | 4080 | 条目区，每项 16 B，最多 255 项 |

- 叶条目：`logic u32 ‖ phys u32 ‖ len u32 ‖ 保留 u32`，`len` 单位块。
- 内部条目：`key u32 ‖ child u64 ‖ 保留 u32`，`key` 为子树最小逻辑块。
- 32 位逻辑块号足够覆盖 2³² 块（16 TiB）上限。

---

## 8. Journal 帧（4224 B）

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0 | 8 | `seq` | 单调递增，跨事务连续 |
| 8 | 1 | `type` | 1 = desc、2 = data、3 = commit |
| 9 | 3 | `reserved` | 0 |
| 12 | 8 | `target` | 数据块序号 i |
| 20 | 4 | `len` | payload 有效长度：data 帧 = 4124，desc = 8·n，commit = 0 |
| 24 | 12 | `block_nonce` | 该块密文的 nonce |
| 36 | 4 | `reserved2` | 0 |
| 40 | 4124 | `payload` | `ct(4096) ‖ block_tag(16)` |
| 4164 | 16 | `hmac` | HMAC-SHA256(k_mac, frame[0..4164])[0..16] |
| 4180 | 44 | `pad` | 0 |

- payload 里存的是**已加密的最终块**，重放时直接写回 home 位置，恢复路径不碰明文。
- 事务 = `desc（涉及块列表）→ 每块一条 data → commit`；只有带 commit 且 `seq` 连续的事务被重放，尾部残缺丢弃。
- 水位：已用帧 ≥ 75% 触发 checkpoint；`journal_head == journal_tail` 表示干净。
- 4096 帧 × 4224 B = 4224 块 = 16.5 MiB；64 MiB 小卷按 `total_blocks/64` 缩到 256 帧。

---

## 9. 容量、稀疏与 `info`（D2 / D3）

| 概念 | 定义 | `info` 何时显示 |
|---|---|---|
| 标称容量 | `total_blocks × 4096` | 总是（明文头可读） |
| 镜像逻辑长度 | `image_blocks × 4096` | 总是 |
| 固定开销 | 两者之差 | 总是 |
| 宿主物理占用 | `du` / `GetCompressedFileSize` | 总是（不需口令） |
| 已用空间 / 已用 inode | `free_blocks` / `free_inodes` | **需要 `-k`** |
| 卷标、挂载史、`write_ops` | 加密体内 | **需要 `-k`** |

写死两句，避免以后争论：

1. `--size 8G` 说的是**能装多少数据**，不是文件多大。8 GiB 卷的 `.bin` 是 8.20 GiB。
2. 16 TiB = 2³² 块 = 单密钥累计加密次数上限，**允许创建**；写满即到边界，此后必须 `rekey` 才能继续写。

---

## 10. 挂载顺序（固定 10 步，顺序不可交换）

1. 打开镜像，读块 0 与块 1
2. `PlainHeader::validate()`：magic / 版本 / 块长 / header_len / 保留位 / feature 位，任一不符即拒绝（退出码 6）
3. 校验文件逻辑长度 ≥ 布局所需 `image_bytes`（稀疏允许更大，不允许更小，否则退出码 2）
4. 解锁：槽 0→7 依次试，`type`/`kdf_id` 未知者跳过；得 DEK 后过 `kcv` 自检（全失败 → 退出码 5）
5. 派生 `k_meta`，试解 A/B 加密体，取 `sb_seq` 最大者（§3.3）
6. 用 body 里的布局字段与 `Layout::from_total_blocks(total_blocks)` 逐字段比对，任一不符 → 退出码 7（防止"改布局骗过 fsck"）
7. 读 lease 块：存在他人有效租约（末次心跳 < 30 s）→ 拒绝（退出码 7）
8. 若 `state.dirty` 或 `journal_head != journal_tail` → 先离线 `recover`，再继续（这是恢复，不是降级）
9. 回滚比对：本机记录存在且可解析时，镜像 `epoch` 更旧 → 拒绝（退出码 8）；记录不存在 → 允许并警告；记录存在但不可解析 → 拒绝（退出码 9）
10. 写 lease 心跳；读写挂载时 `epoch += 1`、`mount_count += 1`，checkpoint 写回超级块。`epoch` **只用于宿主回滚记录的比对，不参与任何块的加解密**（见 §5.1 的修订与开工计划 §4 的 D7）

**拒绝清单**（任一条命中即拒绝，不提供"忽略继续"开关）：magic 不符、版本未知、块长非 4096、`header_len` 非 1096、保留位非 0、feature 位越界、A/B 都解不开、布局字段与算术不一致、他人持有效租约、回滚记录损坏、回滚检测命中。

---

## 11. 与其他文档的关系

| 本文 | 展开自 | 备注 |
|---|---|---|
| §2 / §9 | 方案设计 §4.1 | 替换原 STRIDE 4124 表；journal 16.25 MiB 改为 16.5 MiB（帧 4224） |
| §3 / §4 | 方案设计 §4.2 / §4.3 / §5.1 | 补 AAD 边界、副本选择顺序、全部派生串 |
| §5 | 方案设计 §5.2 | D1 选 b；新增 `write_ops` |
| §6 / §7 | 方案设计 §4.4 / §4.5 | 补齐 inode 偏移与 extent 节点 |
| §8 | 方案设计 §4.6 | 帧长与容量自洽 |
| §10 | 方案设计 §6 / §7.4.3 | 加入 D7 回滚记录与退出码 |

待展开（阶段 5–6，不阻塞 QZSBOX）：分配器块组划分、`fsck` 阶段细节、`statfs` 字段映射、lease 块内部字段。
