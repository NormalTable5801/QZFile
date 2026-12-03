# QZSFS（QZSafeFileSystem）设计方案（v0.7 待评审）

> 目标：一个以单个 `.bin` 镜像为载体的**加密文件系统**，具备标准文件系统的完整功能，在 **Windows（挂盘符）** 与 **Linux（FUSE 挂载点；Arch 为参考平台，Ubuntu 22.04+ 同源）** 上由普通程序直接读写。
> 本文只做规划与决策冻结，不含实现。评审通过后按第 11 节里程碑开工。
> v0.7 变更：容量口径落定——标称容量默认 **8 GiB**，`create --size` 可选 **64 MiB–16 TiB**（4 KiB 对齐）；镜像改为稀疏文件，逻辑长度=标称容量、物理占用随写入增长；容量上限创建时固定，v1 不做在线扩容；`info` 分离标称容量与物理占用。
> v0.6 变更：按评审修复内部矛盾——密钥槽补 `reserved2(8)` 凑足 128 B；新增逻辑块 2 的加密 lease 区（原 7.4.8 只有机制没有布局）；crate 前缀统一为 `qzsfs-*`；setuid/setgid/sticky 明确为"位保留、执行语义不生效"（不再计入 `ENOTSUP`）；删除 `--no-sparse`；回滚改为本机 best-effort 检测；补 Ubuntu 22.04+ 基线与 CLI 命令面（status/unmount/cancel/rekey）。
> v0.5 变更：全部标识统一为 `qzsfs`（CLI、crate、fstab、示例路径）；magic 定为 8 字节 `"QZSFSBIN"`，修正此前字段长度越界。
> v0.4 变更：项目定名 **QZSFS**，全文标识、crate、magic、挂载参数同步改名。
> v0.3 变更：兼容性收敛为 **Strict Profile 单一模式**——语义零降级、无开关。26 项差异中 19 项靠约束/统一上限消除，4 项移出功能集，1 项改为一致失效（setuid 位保留但不生效），1 项转为挂载前置条件，1 项不可消除（锁的强制性）；与之对应的降级代码全部删除（7.4.7）。

---

## 1. 结论摘要

| 决策项 | 结论 | 理由 |
|---|---|---|
| 语言 | **Rust（单 workspace，双后端）** | 解析磁盘结构要处理大量不可信偏移/长度，内存安全直接消除一整类漏洞；RustCrypto 生态有审计过的 AEAD/Argon2；`fuser` 与 `winfsp` 双绑定成熟；同一份 core 编译到两个平台 |
| 镜像 | 单文件 `.bin`，标称容量默认 **8 GiB**（创建时可选 64 MiB–16 TiB，4 KiB 对齐）；稀疏存储，物理占用随写入增长，容量上限创建时固定 | 便于拷贝/备份/放网盘；不必预先占满磁盘；扩容需新建镜像迁移 |
| 块与布局 | 逻辑块 4 KiB，ext4 风格超级块 + 位图 + inode 表 + extent 树 | 结构可对照教材，同时足以支撑大文件与低碎片 |
| 加密粒度 | **每块独立 AEAD**（固定 AES-256-GCM），随机 nonce 随块存储 | 支持随机读写、天然并行；单块损坏不影响其它块；镜像静态时明文零残留 |
| 密钥 | Argon2id 派生 KEK → 包裹随机 DEK；**多密钥槽** | 改密码只重写密钥槽，不重加密全盘；支持密码 + 密钥文件双因子 |
| 一致性 | 块级 redo journal（WAL，自身加密）+ 双超级块 + 离线 fsck | 掉电/强杀进程后自动恢复；journal 不泄露明文 |
| Windows | **WinFsp**（用户态文件系统，挂 `Z:` 或目录） | Windows 无原生 FUSE，WinFsp 是事实标准，Explorer 与任意程序透明访问 |
| Linux | **FUSE3**（`fuser`），挂 `~/qzsfs` 或 `/mnt/qzsfs`，可写 fstab/systemd；Arch 为参考平台，Ubuntu 22.04+ 用同一后端 | 免 root 日常使用，语义最接近 POSIX |
| 兼容性 | **Strict Profile 单一模式：语义零降级、无开关**（唯一例外见 7.4.6） | 功能集取两平台交集，交集外两端一致拒绝；代码中不存在"平台不支持则降级"的分支（7.4） |
| 定位 | 自研教学/可控型加密卷，不是 VeraCrypt 替代品 | 见附录 A 对比 |

**一句话架构**：`qzsfs-core`（无 OS 依赖的 FS 内核 + 加密层）向上暴露 POSIX 语义接口，向下经 `BlockDevice` trait 读写 `.bin`；两个薄适配层（WinFsp / FUSE3）**只做协议翻译，不做语义修正**（Strict Profile 的直接结果）。

---

## 2. 需求拆解与安全边界

### 2.1 功能需求（对应"所有功能"）

1. 文件：创建、打开、读写、追加、截断、稀疏、`fallocate`、`SEEK_DATA/HOLE`、64 位大小、`fsync`、文件锁。
2. 目录：多级、`readdir(plus)`、原子 `rename`（含跨目录）、`.`/`..` 正确语义、大目录索引。
3. 链接：硬链接（链接计数）、符号链接（≤ 60 B 内联，超出走数据块）。
4. 元数据：`stat/statfs`、权限位（位保留，执行语义不启用）、属主（单用户卷固定）、**100 ns** 时间戳 + 创建时间、卷标。
5. 一致性：写时日志、崩溃恢复、离线 `fsck`（只检 / 自动修）、只读挂载。
6. 加密：口令/密钥文件解锁、改密、密钥槽增删、全盘擦除（快速销毁密钥）。
7. 运维与生命周期：`create / mount / status / unmount / info / doctor / passwd / fsck / bench / recover / rekey / lease break / destroy / cancel`（权威命令表见第 10 节）。

### 2.2 明确不做（写进文档，避免"功能缺失"争议）

设备节点、FIFO/socket 文件（两端一致 `EPERM`）；**扩展属性 xattr、备用数据流 ADS、immutable/append-only 标志**（三项两端一致 `ENOTSUP`，理由见 7.4.4）；**强制锁**（core 不实现；Windows 驱动层字节锁不可关闭，见 7.4.6）；**setuid/setgid/sticky 位保留、执行语义两端一致不生效**（Linux 固定 `nosuid,nodev`，见 7.4.2，不返回 `ENOTSUP`）；以及 SELinux/AppArmor 标签、完整 POSIX ACL、配额、快照/CoW、在线压缩、TRIM 透传（映射为 punch-hole）。

### 2.3 威胁模型（必须写清，这是加密项目的生命线）

**防护目标**：镜像文件被拷走、被网盘同步、笔记本丢失、磁盘被离线读取时，攻击者得不到文件名、目录结构、文件内容、文件大小（近似）。

**不防护**：已挂载且解锁状态下的运行时攻击（内存抓取、键盘记录、恶意进程）、管理员/root 权限、侧信道（功耗、缓存计时）、镜像被整体回滚到旧版本（只在本机做 best-effort 检测，换机或删除本机状态记录即失效，不提供跨机/硬件级抗回滚）、流量分析级的大小/访问模式推断。

**关键约束**：密钥只在解锁后存在于内存，`zeroize` + 禁止 core dump；页面文件泄漏列入风险表（Windows 可选 `SeLockMemoryPrivilege`，Linux 用 `mlock`）。

---

## 3. 总体架构

```
应用（Explorer / cp / vim / git …）
        │  文件 API
┌───────┴─────────────┐        ┌──────────────────────┐
│ qzsfs-winfsp          │        │ qzsfs-fuse             │
│ 盘符 Z: / 目录挂载   │        │ /mnt/qzsfs           │
│ 协议翻译（无语义修正）│        │ 协议翻译（无语义修正）│
└───────┬─────────────┘        └──────────┬───────────┘
        └──────────────┬──────────────────┘
                       ▼
        ┌──────────────────────────────┐
        │ qzsfs-core（100% 平台无关）     │
        │ 路径解析 / inode / 目录树     │
        │ extent 分配 / 块缓存 / 事务   │
        │ 权限检查 / 锁表 / statfs      │
        └───────┬──────────────┬───────┘
                ▼              ▼
        ┌──────────────┐  ┌──────────────┐
        │ qzsfs-crypto   │  │ qzsfs-journal  │
        │ KDF/AEAD/SIV │  │ WAL + 恢复   │
        │ 密钥槽/擦除   │  │ 重放/检查点   │
        └───────┬──────┘  └──────┬───────┘
                └────────┬───────┘
                         ▼
              ┌────────────────────┐
              │ qzsfs-device         │
              │ 文件镜像 pread/pwrite│
              │ （可替换：内存/裸分区）│
              └────────────────────┘
```

设计原则：
- **core 不认识 Windows 也不认识 Linux**，只认 `BlockDevice` + `Clock` + `Rng` 三个 trait，因此可以在内存设备上跑全量单测，不需要真挂载。
- 所有磁盘结构访问经过 `qzsfs-format` 的带边界检查的访问器（`read_u32_at` 等返回 `Result`），**禁止 `unsafe` 裸指针转型**；fuzz 目标就是这些访问器。
- 加密在 core 之下的块层完成：core 看到的是"4 KiB 明文块号"，落盘时透明加密。这样 journal、位图、inode 表、目录块全部自动受保护，不需要在每个结构里单独处理密码学。
- **两个适配层只做协议翻译，不做语义修正**。这是 Strict Profile 的结构性结果：所有语义判定只有 core 一条路径，适配层没有"平台能力探测 + 分支"（唯一例外是 WinFsp 驱动层的字节锁，见 7.4.6）。

---

## 4. 磁盘格式（on-disk layout）

### 4.1 全局布局

逻辑块 4 KiB；物理步长 `STRIDE = 4 KiB + 12 B nonce + 16 B tag = 4124 B`（开销 0.68%，换取"随机 nonce、无重用风险"这个简单可靠的假设）。

```
偏移(块)        区域                大小(默认)      说明
0               Superblock A        1 块            主超级块（含密钥槽）
1               Superblock B        1 块            备份，seq 更大者生效
2               Lease               1 块            跨机租约（AEAD 加密，见 7.4.8）
3               Journal             16 MiB (4096 块) 环形 redo 日志（加密）
3+4096          Inode bitmap        N/8 字节         每 inode 1 bit
...             Block bitmap        M/8 字节         每物理块 1 bit
...             Inode table         256 B × inode 数  固定表，创建时按比例分配
...             Extent 溢出区        动态             大文件 extent 树节点
...             Data region         剩余             文件与目录内容
末尾 1 块        Backup layout       1 块             布局参数冗余副本
```

- inode 密度 1 : 16384（每 16 KiB 数据一个 inode），可在 `create` 时调，format 后固定；`--size` 决定 `total_blocks` 与 inode 数，创建后容量上限不再改变，v1 不做在线扩容（避免为未实现的 grow 预留格式位）。
- 末尾 1 块 Backup layout 只存布局参数（total_blocks / inode_count / 各区域起点与长度 / STRIDE / format_ver），AEAD(k_meta) 加密、AAD 绑定块号；仅在主备超级块的布局字段不一致或损坏、但密钥槽仍可用时供人工恢复，正常挂载不依赖它。
- 逻辑块固定 4 KiB；物理偏移按 `blk * 4124`（STRIDE）计算，**不要求 4 KiB 对齐**——4 KiB 指块长度，不是物理对齐。extent 用"起始物理块号 + 长度"描述，长度单位为块。
- 镜像文件是宿主文件系统上的稀疏文件：逻辑长度 = `total_blocks × 4124 B`，创建时不预分配；全零块（含未使用的 inode 表块）不落盘，物理占用随写入增长。Windows 创建时设置 `FILE_ATTRIBUTE_SPARSE_FILE`，Linux 用 `ftruncate`；两端都不调用 `fallocate` / `SetFileValidData`。
- 拷贝/备份镜像时保留稀疏（Linux `cp --sparse=always`，Windows 用支持稀疏的镜像工具）；不保留只会让物理文件膨胀到标称容量，不改变格式与内容。
- 卷内 `statfs` 以 `total_blocks`（标称容量）为分母；宿主文件的实际物理占用用 `qzsfs info` 或 `du` 查看，两者不是一回事。

### 4.2 超级块（4 KiB）

```
明文头（可被识别，便于工具判断类型与版本）
  0    magic         8 B   "QZSFSBIN"（恰好 8 字节，无 NUL 填充）
  8    format_ver    4 B
  12   block_size    4 B   4096
  16   image_uuid   16 B
  32   feature_flags 8 B   位标记（仅定义 casefold=ascii，该位恒为 1、只作格式自描述；置 0 或出现未定义位即拒绝挂载）
  40   header_len    4 B
  44   reserved      4 B
  48   key_slots     8 × 128 B = 1024 B   （见 4.3）
  1072 reserved
加密体（用 DEK 解密，AAD 绑定上面明文头）
  fs_params: total_blocks, inode_count, inode_table_start, bitmap_start,
             journal_start/len, lease_start/len, data_start, free_blocks, free_inodes
  root_inode, epoch(32b), journal_head, journal_tail, last_seq(64b)
  volume_label[64], created_at, last_mounted_at, mount_count
  尾部 checksum：HMAC-SHA256(k_mac, 以上全部明文)  32 B
```

双副本 + `seq` 单调递增：挂载时取校验通过且 `seq` 最大者；每次 checkpoint 交替写 A/B，保证任一时刻有一份完整。

### 4.3 密钥槽（每个 128 B）

```
type(1) | kdf_id(1) | reserved(2) | kdf_params(12, m/t/p) | salt(32)
| wrapped_dek(32+16=48) | kcv(8, DEK 的校验值) | slot_hmac(16) | reserved2(8)
共 128 B；所有 reserved 字段全 0，非 0 即拒绝。
```
- `type`：0 = 口令（Argon2id），1 = 密钥文件（HKDF-SHA256 + 文件哈希）；2 及以上未定义，读到即拒绝（不对未实现的语义做预留，避免被误读为已支持）。
- `slot_hmac` 必须能在不持有 DEK 的前提下校验：标签密钥从该槽 KEK 派生，用于先校验槽头与 `wrapped_dek`，再解包 DEK；不得依赖 DEK，否则解锁前无法判断槽完整性。
- 8 个槽：可同时存在"主密码 + 应急密钥文件 + 同一属主的第二个口令"。多槽是**多凭证**，不是多用户——单用户卷属主固定为建卷者（2.1 / 7.2），任何槽解开后 uid 相同。改密 = 用旧密钥解开 DEK，用新 KEK 重新包裹，写一个新槽，旧槽置空并整块覆写。
- 快速销毁：把所有槽覆写后丢弃 DEK 引用，加密数据即刻不可恢复（无需擦全盘）。

### 4.4 Inode（256 B）

```
mode(2) nlink(2) uid(4) gid(4) size(8) blocks(8)
atime/mtime/ctime/crtime (各 8 B, 100 ns ticks since 1601, FILETIME 兼容)
flags(4) generation(4)  # generation 防 ABA / 硬链接误复用
inline_extent[4] × 12 B  # 逻辑块号(4) + 物理块号(4) + 长度(4)
extent_root(8)           # 溢出 extent B+tree 根
reserved(8)              # 原 xattr 指针位，Strict Profile 不使用
symlink_inline[60]       # 短符号链接直接内联
acl_hint(4)              # 固定 0（Strict Profile 不使用 ACL）
reserved2(60)            # 全 0；字段合计 256 B
```

- 小文件（≤ 16 KiB 连续）完全内联，零额外元数据开销。
- extent 树按逻辑块号 B+tree，单文件上限受 64 位 size 与 extent 格式约束，设计上限 16 TiB。

### 4.5 目录（B+tree 块）

```
dir block: header{level, count, used, parent_inode, dir_generation}
entries: key(16 B = BLAKE3(SIV(fold(name)))[0..16]) | inode(8) | name_len(1) | name_ct(变长, SIV(原名))
```
- 按 `key` 排序，二分；目录超过 1 块自动分裂成 B+tree。10 万文件目录 `lookup` 仍为 O(log n)。
- 文件名用 **AES-256-SIV 确定性加密**：查找键**先做 ASCII 折叠再加密**，所以 `A` 与 `a` 命中同一条目——Strict Profile 的大小写不敏感就落在这里，创建/改名时冲突返回 `EEXIST`。
- `name_ct` 保存**原名**的 SIV 密文用于显示，大小写原样保留；AAD = `parent_inode || dir_generation`，防止条目被搬到别的目录。
- `readdir` 顺序为密文序（非字典序）——这是加密 FS 的固有代价，两端一致。
- 名字长度填充到 16 B 倍数，抑制长度泄露；`..` 不存名字，只存父 inode 号。

### 4.6 Journal 记录

```
record = { seq(8) | type(1: desc/data/commit) | target_block(8) | len(4)
           | payload(加密块, 4124 B 对齐) | tag(16) }
```
事务：`desc(涉及块列表) → data(新密文块) → commit`。恢复时只重放"有 commit 且 seq 连续"的事务，尾部残缺事务丢弃。

---

## 5. 加密设计（核心章节）

### 5.1 密钥层级

```
用户口令 ──Argon2id(m=256MiB, t=3, p=4, salt=32B)──► KEK (32 B, 仅内存)
                                                        │ AES-KeyWrap
随机 DEK (32 B, CSPRNG) ◄───────────────────────────────┘  存入密钥槽
        │ HKDF-SHA256(info="qzsfs:v1")
        ├─ k_data  数据块 AEAD
        ├─ k_meta  元数据块 AEAD
        ├─ k_name  文件名 SIV
        └─ k_mac   超级块/journal 提交 HMAC
```
- Argon2id 参数存于槽内，可随硬件升级；默认解锁耗时 ~0.6–1.0 s（内存 256 MiB），对暴力破解成本足够。
- KEK 用完即 `zeroize`；DEK 生命周期 = 挂载期，卸载即擦除。

### 5.2 块加密

- 算法：**固定 AES-256-GCM**，不提供套件选择。无 AES-NI 时由软件实现，速度下降但密文格式与解密结果完全一致——这是性能差异，不构成兼容性差异。
- nonce：每块 12 B **随机**，随块存储（不用块号派生，规避块重分配导致的 nonce 重用）。
- AAD：`physical_block_id(8) || epoch(4) || block_class(1)` → 块被搬到别处、被跨版本重放、被当作别的类型解读，都会认证失败。`block_class` 固定枚举：data / meta / journal / lease / super。
- 每密钥最多 2³² 块（16 TiB）；超过则触发 rekey（重写 DEK 并重加密，命令 `qzsfs rekey`，非默认路径）。
- **卷内稀疏**：全零块不落盘（稀疏），读取时返回零页并跳过解密——代价是泄露"该区域为空"，可接受。这是**固定行为，不提供关闭开关**：增加 `--no-sparse` 等于引入第二种落盘模式，违反零降级（7.4.2）。

### 5.3 文件名与元数据

| 对象 | 方案 | 泄露面 |
|---|---|---|
| 文件名 | AES-256-SIV，AAD=父目录 inode+generation | 长度（已填充到 16 B 倍数）、同目录是否同名 |
| 目录结构 | 目录块整体 AEAD | 目录数量、近似条目数（块数） |
| inode 表 | 每块 AEAD，AAD 含 inode 块号 | 已用 inode 数量 |
| 位图 | 每块 AEAD | 已用空间比例（不可避免） |
| 宿主镜像文件 | 宿主文件系统稀疏文件 | 实际物理占用（近似已用空间；与位图泄露同级，可接受） |
| 超级块 | 明文头 + 加密体 + HMAC | 镜像标称容量、格式版本、已用密钥槽数与各槽 KDF 参数（明文头，可接受且便于识别） |
| Journal | 记录即密文块，外加 AEAD | 无 |
| Lease | 每块 AEAD(k_meta)，AAD 绑定 block_class=lease | 无（位置固定，不暴露额外信息） |

### 5.4 完整性、重放与回滚

- 单块篡改 → tag 校验失败 → 返回 `EIO`，并在 `dmesg`/事件日志报"块 N 认证失败"，不返回垃圾数据。
- 整目录/整块替换攻击 → AAD 绑定位置与 epoch，失败。
- 整体回滚到旧镜像 → 镜像内 `epoch` / `last_seq` 单调只能防"帧级"重放；整镜像回滚需要镜像外记录：本机在 `$XDG_STATE_HOME/qzsfs/<image_uuid>.json`（Windows `%LOCALAPPDATA%\qzsfs\`）保存见过的最大 `epoch/last_seq` 与上次挂载时间，下次挂载若发现镜像更旧则**拒绝挂载**并给恢复指引。该记录不参与格式、可被删除或换机绕过，因此是**本机 best-effort 检测**，不提供跨机/硬件级抗回滚；无容忍开关。
- 元数据与数据交叉引用完整性由 journal + `fsck` 的引用计数校验兜底。

### 5.5 密码学实现约束

- 只用审计过的 crate：`aes-gcm`、`chacha20poly1305`、`aes-siv`、`argon2`、`hkdf`、`sha2`、`blake3`、`zeroize`、`subtle`、`rand_chacha`。**不自己实现任何密码原语**。
- 常量时间比较用 `subtle`；口令比较、KCV 校验全部走它。
- 测试向量：NIST GCM（含 96-bit IV 与空 AAD 用例）、RFC 5297 SIV、RFC 9106 Argon2id，全部进 CI。
- 每次提交跑 `cargo deny`（许可证/漏洞）与 `cargo audit`。

---

## 6. 一致性与恢复

1. **写路径**：core 修改块 → 新密文块写 journal（`data`）→ 写 `commit` → `fdatasync` → 后台 checkpoint 写回 home 位置 → 更新超级块 `journal_head` 与 `seq`。
2. **同步档固定为 `ordered`**（元数据先持久、数据随后），不提供 `--sync` 开关：允许用户把耐久性调低，等于给"崩溃损坏"开了一个旁路，与 Strict Profile 的单一模式冲突。
3. **恢复**：挂载前扫 journal 尾，重放已提交事务；`--recover` 子命令可离线执行并打印报告。
4. **fsck**：阶段 1 校验所有 magic/AEAD/超级块双副本；阶段 2 遍历 inode 与 extent 建"应然位图"，与磁盘位图比对；阶段 3 校验链接计数、目录树可达性、孤儿 inode → 移入 `lost+found`；阶段 4 重写位图与计数。`-n` 只检，`-y` 自动修。
5. **崩溃测试**：QEMU 虚机内 `kill -9` + 直接断电（`virsh destroy`）各 200 次，每次重启后 `fsck` 必须零错误、抽样文件哈希必须一致。

---

## 7. 功能矩阵与平台语义

### 7.1 POSIX 语义（Linux 侧为基准实现）

| 能力 | 实现要点 |
|---|---|
| `rename` 原子性 | 同目录：B+tree 单事务替换；跨目录：两目录 + 两个 inode 的链接计数同一事务提交 |
| 硬链接 | `nlink` 计数；目录不允许硬链接；`generation` 防旧句柄误指新文件 |
| 稀疏文件 | hole 不分配物理块；`SEEK_HOLE/DATA` 基于 extent 树 |
| `O_DIRECT` | 两端一致忽略该标志（不承诺绕过缓存），IO 仍走加密层 |
| 文件锁 | core 维护 `(inode, owner, range, type)` 锁表，支持 POSIX 建议锁与 `flock`；不做强制锁 |
| `xattr` | 不提供，两端返回 `ENOTSUP`（7.4.4） |
| 时间戳 | **100 ns 粒度**（与 FILETIME 对齐）；`crtime` 单独存；`relatime` 由 core 实现，不交给操作系统 |
| 权限 | core 统一检查 mode 位；单用户卷属主固定；**root 不绕过**（与 Windows 端同一规则） |

### 7.2 Windows 适配（WinFsp 层）

| 问题 | 处理 |
|---|---|
| 无 uid/gid | 单用户卷，属主固定；不做 SID 映射、不做 `chmod` 投影；mode 位由 core 统一判定（与 Linux 端同一路径） |
| 大小写 | 固定"保留大小写 + ASCII 不敏感"，与 Linux 端同一规则，不存在模式不匹配分支 |
| 缓存不一致 | `FileInfoTimeout` 短超时 + `FlushAndPurgeOnCleanup`；外部修改后 Explorer 刷新可见 |
| 删除语义 | 不实现回收站（删除即 unlink）；允许删除/改名已打开文件（统一 POSIX 语义） |
| 共享模式 | **忽略 Windows 共享模式**，打开语义统一为 POSIX，不做 `EBUSY` 分支 |
| 文件名限制 | 由 core 统一拒绝（Linux 端同样拒绝），后端不做二次过滤；保留名直接拒绝，不加后缀规避 |
| 锁 | 驱动层字节锁（强制）+ core 建议锁表；这是唯一不可消除的非等价点（7.4.6） |
| 长路径 | 支持 `\\?\Z:\`；路径上限由 core 统一限制为 4096 字节（7.4.2） |

### 7.3 Linux 适配（FUSE3 层，Arch 为参考平台）

- `fuser` 多线程；`-o allow_other`、`auto_unmount`；**不用 `default_permissions`**——权限检查放在 core，避免内核的 root 绕过语义，保证与 Windows 端一致。
- 固定挂载 `nosuid,nodev`，使 setuid/setgid 位在两端一致地不生效。
- `fstab` 一行：`/home/u/qzsfs.bin /mnt/qzsfs fuse.qzsfs user,noauto 0 0`；附 systemd user unit。
- 打包 `PKGBUILD`，依赖 `fuse3`、`rust`（构建期）。
- Ubuntu 22.04+（glibc ≥ 2.35）使用同一 `qzsfs-fuse` 与同一套挂载参数，只多一个 deb 包；不引入第二套后端。

### 7.4 Strict Profile：单一模式，零降级

#### 7.4.1 "零降级"的可判定定义

> 同一个 `.bin`，在 Windows 与 Linux（Arch / Ubuntu）上，**可执行的操作集合完全相同，每个操作的结果（返回码、元数据、字节内容）完全相同**。只要存在"在 A 能做、在 B 做不到"的操作，即为降级，不允许存在。唯一例外是 WinFsp 驱动层字节锁的强制性（7.4.6）：它不改变格式、数据与返回码，只影响"不守规矩的并发写"是否被内核拦下。

推论：差异不靠运行时协商解决，而靠**能力取交集**。交集内的功能两端完整实现；交集外的功能**两端一致地不提供**。因此代码里不存在"平台不支持 → 降级"的分支。

#### 7.4.2 建卷的唯一模式（没有可调参数）

建卷命令只有 `qzsfs create <file> --size <n>`，**不存在** `--portable`、`--case-sensitive`、`--cipher` 这类开关。

| 规则 | 固定值 | 怎么做到两端一致 |
|---|---|---|
| 命名 | portable 字符集：禁 Windows 保留字符、控制符、结尾点与空格、保留设备名 | 建卷与运行期同一套检查，Linux 端同样拒绝 |
| 大小写 | 保留大小写 + ASCII 不敏感（`A`≡`a`），非 ASCII 精确匹配 | 唯一同时被 Explorer 与 Linux 工具接受的规则；折叠表只含 A–Z |
| 名字长度 | ≤ 255 UTF-16 code unit | 按 UTF-16 计数，避免两端口径不同 |
| 路径长度 | ≤ 4096 字节，组件 ≤ 255 | 取 Linux `PATH_MAX` 与 WinFsp 长路径的交集 |
| 时间戳 | **100 ns 粒度** | 与 FILETIME 对齐，Linux 端同样按 100 ns 存取 |
| 权限 | 单用户卷：属主固定为建卷者；`chmod` 的 mode 由 core 统一判定 | 判定逻辑只在 core，宿主只做展示 |
| 打开语义 | 纯 POSIX：忽略 Windows 共享模式；允许删除/改名已打开文件 | 后端不做 `EBUSY` 分支 |
| 锁 | 建议锁，core 统一锁表 | 见 7.4.6 |
| 符号链接 | 启用；Windows 要求开发者模式 | 作为挂载前置条件，不满足则拒绝挂载 |
| 扩展属性 xattr | **不提供**，两端 `ENOTSUP` | 见 7.4.4 |
| immutable / append-only | **不提供**，两端 `ENOTSUP` | Windows 无法表达 |
| setuid / setgid / sticky | 位保留，执行语义两端都不生效（Linux 固定 `nosuid,nodev`） | 一致失效，而非一端生效 |
| 加密 | 固定 AES-256-GCM，无套件可选 | 无硬件加速时走软件实现，只有速度差别 |
| 稀疏文件 | 支持，两端一致；**无关闭开关**（稀疏是唯一落盘行为） | |
| `O_DIRECT` | 两端一致忽略 | 不承诺绕过缓存 |
| `mmap` | 支持；映射期间 `truncate` 返回 `EBUSY`，两端一致 | |

#### 7.4.3 26 项差异的处置结果

| 处置方式 | 项数 | 代表项 |
|---|---|---|
| 靠建卷/运行约束直接消除 | 14 | 非法名、保留名、结尾点空格、名字/路径长度、大小写、目录顺序、多级目录表达 |
| 靠统一上限消除 | 5 | 时间戳精度、atime、statfs、mmap、`O_DIRECT` |
| 移出 profile（两端一致拒绝） | 4 | xattr、ADS、immutable/append-only、设备与 FIFO（socket 文件同 `EPERM`） |
| 一致失效（位保留、执行语义不生效） | 1 | setuid / setgid / sticky（`nosuid,nodev`） |
| 转为挂载前置条件 | 1 | 符号链接创建权限 |
| 不可消除，仅剩展示层/更严格 | 1 | 锁的强制性（7.4.6） |

结论：**运行时零降级分支**（锁的强制性是唯一例外，见 7.4.6，且不影响格式与数据）。

#### 7.4.4 为什么 xattr 直接砍掉，而不是映射 ADS

看起来可以把 `user.foo` 映射为 NTFS 流 `foo`，实际无法无损：

1. NTFS 流名**大小写不敏感**，`user.Foo` 与 `user.foo` 会被合并，而 Linux 端这是两个不同的 xattr；
2. 流名有自己的非法字符集，与 xattr 名不重合，必须转义；
3. 一旦转义（如 base32），只有自家工具认得，第三方程序用不了，xattr 就失去了意义。

半可用比不提供更糟。所以移出 profile：两端 `setxattr` 返回 `ENOTSUP`。确实需要随文件携带额外元数据的场景，用卷内普通文件承载（例如约定的 `.qzsfsmeta/` 目录），这是显式的、两端一致的。

#### 7.4.5 挂载前置条件（一次判定：通过即全功能，不通过即拒绝）

| 条件 | 不满足时 |
|---|---|
| WinFsp ≥ 2.x 已安装（仅 Windows） | 拒绝挂载，输出安装指引 |
| 已开启开发者模式（仅 Windows，符号链接） | 拒绝挂载，输出开启路径 |
| 可用内存满足所选密钥槽的 KDF 需求（默认口令槽按 512 MiB 预留，Argon2 需 256 MiB） | 拒绝，提示改用密钥文件槽；确需低配口令槽时显式新建，并由 `info` 标 `weak-slot` |
| 镜像完整、租约可用 | 拒绝 |
| 存在未完成 journal | 自动 `recover` 后再挂载（这是恢复，不是降级） |

#### 7.4.6 唯一残余：锁的强制性

WinFsp 的字节区间锁在**驱动层**强制执行，文件系统侧关不掉；Linux FUSE 只能提供建议锁。于是：违反锁的并发 IO 在 Windows 被内核拒绝，在 Linux 放行。

- 影响面：不改变磁盘格式与数据，只影响"不守规矩的并发写"是否被拦。
- 另有纯展示层差异：资源管理器不显示 uid/gid/mode、不显示硬链接数。只影响肉眼观察，不影响任何 API 行为，不计入降级。
- 处置：不写适配代码（无法适配），在文档与 `info` 中标注为已知唯一非等价点。
- M5 验证：确认 WinFsp 是否提供完全关闭字节锁的参数。若有，此项也消除，残余归零。

#### 7.4.7 连带删除的降级逻辑

| 原设计 | 处置 |
|---|---|
| `--no-portable`、`--case-sensitive`、`--cipher` 建卷开关 | 删除，改为固定值 |
| 大小写不匹配 → 只读挂载 | 删除（模式唯一，不存在不匹配） |
| 非 portable 卷在 Windows 只读 + 列冲突项 | 删除 |
| xattr → ADS 映射（命名空间、转义、过滤） | 删除 |
| `chown` 仅 Windows 返回 `EPERM` | 改为两端都 `EPERM`（单用户卷） |
| `chmod` 在 Windows 投影为只读属性 | 删除，mode 统一由 core 判定 |
| `--allow-rollback` 回滚容忍 | 删除；仅在本机 best-effort 检测命中时拒绝并给恢复指引（无跨机抗回滚） |
| 挂载 `--force` 抢占租约 | 删除，改为独立子命令 `qzsfs lease break`（打印证据 + 二次确认） |
| `info --compat` 降级清单 | 删除，`info` 固定输出 profile 摘要 |
| `doctor --target windows\|linux` | 删除，`doctor` 只判定合规/违规 |
| `fallocate` 不支持时写零 | 删除，两端都实现 punch-hole |
| 删除已打开文件返回 `EBUSY` 的分支 | 删除，统一 POSIX 语义 |
| AES / ChaCha 运行时选套件 | 删除，固定 AES-256-GCM |
| 未知 feature 位 → 只读 | 改为拒绝挂载 |
| Windows 共享模式冲突处理 | 删除，打开语义统一为 POSIX |

净效果：适配层只剩**协议翻译**，不再有"平台能力探测 + 分支"；`qzsfs-core` 里每个语义只有一条实现路径。

#### 7.4.8 并发与租约（保留机制，去掉逃生参数）

- 单写者独占：Windows 以 `dwShareMode=FILE_SHARE_READ` 打开镜像；Linux 用 `flock(LOCK_EX|LOCK_NB)`。
- 跨机租约：逻辑块 2 的 lease 块（AEAD(k_meta) 加密，AAD 绑定 `block_class=lease`），内容为 `holder_hash=SHA256(hostname‖boot_id)`、pid、mount_id、心跳时间戳；每 5 s 心跳。检测到他人租约且末次心跳 < 30 s → 拒绝挂载。lease 不落明文，镜像被拷走不额外泄露主机信息。
- 只读挂载与写挂载互斥；只读也读 lease，若存在有效写者租约则拒绝；只读不写心跳，且要求 journal 干净。
- 接管只能走 `qzsfs lease break`：先打印对方主机哈希、pid、最后心跳时间，要求输入确认串，且接管前强制 `recover`。**它是独立子命令，不是挂载参数，不能顺手打开。**

---

## 8. 性能设计

### 8.1 目标（NVMe，单线程，4 KiB 块）

| 指标 | 目标 | 说明 |
|---|---|---|
| 顺序读 | ≥ 700 MB/s | 加密不应成为瓶颈（AES-NI 单核 >1.5 GB/s） |
| 顺序写 | ≥ 500 MB/s | 受 journal 与 checkpoint 影响 |
| 4K 随机读 | ≥ 20k IOPS | 块缓存命中时更高 |
| 4K 随机写 | ≥ 10k IOPS | ordered 模式 |
| `create`+`stat` | ≥ 15k ops/s | 目录 B+tree |
| 10 万文件 `readdir` | < 300 ms | |
| 挂载 8 GiB 镜像耗时 | < 200 ms（不含解锁） | 解锁另计 ~1 s |

### 8.2 手段

1. **块缓存**：LRU，默认 256 MiB（可配），缓存明文块；脏块聚合成连续写。
2. **预读**：每文件顺序检测，起始 128 KiB，命中后翻倍至 4 MiB；随机模式回落。
3. **并行加密**：大 IO 按块切分到 `rayon` 线程池，单次请求上限 1 MiB（FUSE 最大 128 KiB/请求，WinFsp 可更大）。
4. **写入聚合**：把同一事务内的小块写合并成 journal 顺序写，减少 `fsync` 次数。
5. **分配器**：按"块组"局部性分配（类似 ext4 flex_bg），降低碎片；顺序写优先追加到上次 extent 尾部。
6. **零拷贝**：`BlockDevice` 直接对 `Vec<u8>` 缓冲做 `pread/pwrite`，避免多次拷贝；Windows 用 `ReadFile` 重叠 IO。
7. **基准**：`fio`（Linux）、`diskspd`（Windows）、自带 `qzsfs bench`（跨平台一致口径）。

### 8.3 已知性能代价（要提前说清）

- 用户态 FS 每次 IO 有 1–2 次上下文切换，4K 随机小 IO 相比原生 NTFS/ext4 会有 20–40% 损失，这是 WinFsp/FUSE 的固有成本，不是实现问题。
- 加密使 CPU 占用上升，低功耗机器上顺序吞吐会先撞 CPU 再撞磁盘。
- 目录 `readdir` 为密文序，某些按名排序的工具会看到"乱序"。

---

## 9. 工程结构

```
qzsfs/
├─ Cargo.toml                 # workspace
├─ crates/
│  ├─ qzsfs-format/             # 磁盘结构定义、序列化、边界检查访问器、版本升级
│  ├─ qzsfs-crypto/             # KDF、AEAD、SIV、HKDF、密钥槽、zeroize
│  ├─ qzsfs-device/             # BlockDevice trait；文件镜像 / 内存 / 只读包装
│  ├─ qzsfs-journal/            # WAL 写入、提交、重放、checkpoint
│  ├─ qzsfs-core/               # 路径解析、inode、目录 B+tree、extent、分配器、
│  │                          #   块缓存、权限、锁表、statfs、fsck 引擎
│  ├─ qzsfs-fuse/               # Linux FUSE3 后端（cfg(target_os="linux")）
│  ├─ qzsfs-winfsp/             # Windows 后端（cfg(windows)）
│  ├─ qzsfs-cli/                # qzsfs 可执行：create/mount/status/unmount/info/doctor/passwd/fsck/bench/recover/rekey/lease break/destroy
│  └─ qzsfs-tests/              # 集成、属性、模糊、崩溃注入、跨平台 golden 镜像
├─ docs/
│  ├─ SPEC.md                 # 字节级格式规范（本文第 4 节展开为正式规范）
│  ├─ THREAT-MODEL.md
│  └─ PERF.md
└─ packaging/
   ├─ windows/                # WinFsp 前置检测 + zip/MSI
   ├─ arch/PKGBUILD
   └─ deb/                    # Ubuntu 22.04 基线
```

特性开关：`--features fuse` / `winfsp`，默认只编 core + CLI（CI 在 Linux 上跑全量测试，Windows runner 跑 core + winfsp 编译与冒烟）。

---

## 10. 命令行形态

```bash
# 创建：标称容量默认 8 GiB；--size 可选 64 MiB–16 TiB，必须 4 KiB 对齐
# 单位按 1024 进制（K/M/G/T = KiB/MiB/GiB/TiB）
qzsfs create qzsfs.bin                  # 默认 8 GiB
qzsfs create qzsfs.bin --size 64G       # 显式选择标称容量
# 稀疏创建：逻辑长度=标称容量，不预分配；宿主盘不足在写入时 ENOSPC

# 挂载（控制面参数不改变磁盘格式与语义，不是兼容性开关）
qzsfs mount qzsfs.bin Z:                      # Windows：自动找空闲盘符，也可 --mountpoint C:\qzsfs
qzsfs mount qzsfs.bin /mnt/qzsfs --allow-other # Linux
qzsfs mount qzsfs.bin /mnt/qzsfs --control=socket --detach   # 守护会话（stdin 空闲）
qzsfs mount qzsfs.bin /mnt/qzsfs --events=jsonl              # 脚本/CI 事件流
qzsfs mount qzsfs.bin /mnt/qzsfs --passphrase-fd=3          # POSIX：GUI/脚本从继承 fd 读口令首帧
# Windows 对应参数：--passphrase-handle=<hex>（只传句柄编号，不传口令字节）

# 会话与运维
qzsfs status [--json] [--watch] # 查询已挂载会话（经控制通道）
qzsfs unmount <target>          # 卸载；--force 需二次确认
qzsfs cancel <task>             # 取消 fsck/rekey 等长任务
qzsfs info qzsfs.bin            # 标称容量、物理占用、使用率、密钥槽、加密套件、profile 摘要
qzsfs doctor qzsfs.bin          # 合规体检：是否满足 Strict Profile（无目标平台参数）
qzsfs passwd qzsfs.bin          # 改密 / 增删密钥槽 / 添加密钥文件
qzsfs fsck qzsfs.bin -n         # 只检；-y 自动修
qzsfs bench qzsfs.bin --size 1G # 顺序/随机/元数据三组
qzsfs recover qzsfs.bin         # 离线重放 journal
qzsfs rekey qzsfs.bin           # 超过 2³² 块时重写 DEK 并重加密（非默认路径）
qzsfs lease break qzsfs.bin     # 抢占租约：打印证据 + 二次确认（不是挂载参数）
qzsfs destroy qzsfs.bin         # 擦除全部密钥槽（数据不可恢复）
```

---

## 11. 里程碑（单人，按每天 4–6 小时投入）

| 阶段 | 范围 | 交付物 | 验收标准 | 工期 |
|---|---|---|---|---|
| **M0 规格冻结** | Strict Profile 冻结、字节级 SPEC、容量与稀疏创建规则、威胁模型、错误码表、测试计划 | `docs/SPEC.md` 可评审 | 结构体大小/偏移自检通过；7.4 每条规则都有对应测试用例；CLI 中不存在任何兼容性开关（`--control` / `--events` 等控制面参数不改变格式与语义） | 3 天 |
| **M1 加密层** | Argon2id、AEAD、SIV、密钥槽、zeroize | `qzsfs-crypto` + 测试向量 | 全部 RFC/NIST 向量通过；改密后旧口令失效；篡改任意字节必失败 | 4 天 |
| **M2 只读 FS** | 格式解析、inode、目录、extent、块缓存、FUSE 只读挂载 | 可 `ls/cat` 的只读卷 | 能读由 `mkfs` 生成的 10 万文件卷；`fsck -n` 零错误 | 8 天 |
| **M3 全功能写路径** | 创建/写/截断/rename/链接/权限/锁/statfs | 读写版 FUSE 后端 | POSIX 测试集（`pjdfstest` 子集 + 自研 120 用例）全绿；8 GiB 镜像创建后物理占用远小于标称容量，写入 1 GiB 后按块增长 | 10 天 |
| **M4 一致性** | journal、checkpoint、崩溃恢复、fsck 修复 | `qzsfs-journal` + `fsck` | 断电 200 次零数据丢失；`fsck` 能从注入损坏中恢复 | 6 天 |
| **M5 Windows 挂载** | WinFsp 后端、盘符、POSIX 打开语义、前置条件检查、缓存刷新 | `Z:` 盘可用 | Explorer 复制 1 GiB 不卡死；VS Code/git 正常；缺开发者模式时拒绝挂载并给指引；两端行为逐字节一致 | 8 天 |
| **M6 性能** | 预读、写聚合、并行加密、分配器调优、基准 | 性能报告 | 达到 8.1 表 80% 以上指标 | 6 天 |
| **M7 打磨交付** | 打包、文档、示例、跨平台互操作验证 | zip/PKGBUILD/deb + 用户手册 | 同一 `.bin` 在 Windows 写、Arch/Ubuntu 读，内容与元数据逐字节一致 | 5 天 |

合计 ≈ 50 个工作日（约 10 周）。**M2 结束（约第 3 周）就有可演示的只读挂载**，M3 结束有完整读写卷，可提前给你验收。

---

## 12. 测试与验收清单

**加密**
- [ ] 镜像二进制中 `grep` 不到任何已知明文字符串（含文件名）
- [ ] 随机翻转 1000 个位置的单字节 → 100% 被检出，无静默错误数据
- [ ] 错误口令 100 次 → 全部拒绝，无信息泄露（错误信息统一）
- [ ] 改密 → 旧口令失败、新口令成功、数据哈希不变
- [ ] `destroy` 后镜像无法用任何槽解锁

**容量与稀疏**
- [ ] `create` 省略 `--size` 为 8 GiB；小于 64 MiB 或大于 16 TiB 拒绝；非 4 KiB 对齐拒绝
- [ ] 新镜像 `du` 远小于标称容量；写入 N 块后物理占用增加约 `N × 4124 B`；`info` 同时显示标称容量与物理占用
- [ ] Windows 创建后文件带 sparse 属性；Linux `SEEK_HOLE` 能看到空洞
- [ ] 宿主盘不足时写入返回 `ENOSPC`，不产生"半写"可见文件

**一致性**
- [ ] 断电 200 次 + `kill -9` 200 次，`fsck` 零错误
- [ ] 并发 8 进程随机读写 1 小时，最终文件哈希与预期一致
- [ ] 满盘（`ENOSPC`）时不损坏已有数据

**功能**
- [ ] 120 条自研语义用例（rename 跨目录、硬链接计数、符号链接、稀疏、锁、100 ns 时间戳）
- [ ] `pjdfstest` 通过率 ≥ 90%，不适用项（xattr/ACL/强制锁/setuid 执行）列入白名单并逐条说明原因
- [ ] git clone / npm install / 解压 10 万小文件 在卷上成功

**跨平台（Strict Profile：必须逐项零差异）**
- [ ] 同一镜像 Windows 写 → Arch/Ubuntu 读，内容、mode 位、100 ns 时间戳逐字节一致
- [ ] Linux 端创建 `a:b`、`CON`、`name.`、结尾空格 全部 `EPERM`（与 Windows 一致）
- [ ] `A` 与 `a` 在两端都冲突 `EEXIST`；`info` 固定显示 `casefold=ascii`
- [ ] 路径 4097 字节、名字 256 个 UTF-16 unit，两端都 `ENAMETOOLONG`
- [ ] 时间戳 100 ns 往返精确（构造非整微秒值验证）
- [ ] 删除/改名已打开文件，两端都成功（无 `EBUSY`）
- [ ] xattr、immutable/append-only、ADS：两端都 `ENOTSUP`
- [ ] setuid 位两端都不生效（Linux 侧确认挂载参数含 `nosuid`）
- [ ] 符号链接：Linux 建 → Windows 跟随；Windows 缺开发者模式时**拒绝挂载**
- [ ] 双端/双机：第二个写者被拒；`lease break` 打印证据并二次确认
- [ ] 同一台机器上回滚到旧镜像 → 拒绝挂载并给恢复指引；删除/换机导致本机记录缺失时不检测（已知限制，不得声称"抗回滚"）
- [ ] CLI 冒烟：`create/mount/info/doctor` 不存在任何兼容性参数（`--help` 与基线全文比对）

**性能**：第 8.1 节表格逐项达标 ≥ 80%，输出 `PERF.md` 报告。

---

## 13. 风险登记

| 风险 | 影响 | 对策 |
|---|---|---|
| WinFsp 安装需管理员（当前会话非管理员） | 阻塞 M5 | 安装时弹一次 UAC；失败则临时用目录挂载或 CLI，不阻塞前四个阶段 |
| 加密 + journal 叠加导致复杂度爆炸 | 高 | journal 只存"已加密的最终块"，恢复逻辑与加密完全解耦（重放即写块，不碰明文） |
| Strict Profile 砍掉 xattr/ADS/immutable/setuid/强制锁，部分工具不兼容 | 中高 | 功能集是两平台交集，无法两全；文档列出受影响软件清单，M0 前用你的实际工具链做一次兼容性摸底 |
| 统一上限改变 Linux 侧习惯（`:` 不可用、100 ns 精度、路径 4096） | 中 | 这是零差异的代价且两端一致；`create` 完成时打印 profile 摘要 |
| 双端/多机并发写同一镜像导致损坏 | **极高** | 独占锁 + 镜像内租约心跳 + 只读挂载互斥；SMB 上锁不可靠时以租约为准 |
| 大小写 ASCII 折叠的边界（非 ASCII 精确匹配）被误用 | 低 | 只折叠 A–Z；`info` 固定显示 `casefold=ascii`；文档举例说明 |
| 锁的强制性强于 Linux（WinFsp 驱动层） | 中 | 唯一不可消除项；记日志 + 文档标注；M5 验证能否关闭 |
| 低内存机器 Argon2 解锁失败 | 中 | 默认槽不降参；改用密钥文件槽解锁；确需低配槽时必须显式新建，并由 `info` 标记为 `weak-slot`（不视为默认路径） |
| 用户态 FS 小 IO 性能不足 | 中 | 大请求聚合、块缓存、预读；明确给出与原生 FS 的差距预期 |
| 密钥进入页面文件/core dump | 高 | `zeroize`+`mlock`/`VirtualLock`，启动即禁用 dump；文档告知 |
| GCM 随机 nonce 在超 16 TiB 后风险 | 低 | 硬上限 + rekey 工具 + 挂载时检查块数 |
| 自研 FS 的数据丢失 | 高 | 默认 ordered 同步、双超级块、fsck、崩溃测试前置到 M4 而非最后 |
| 工作量估计偏乐观 | 中 | M2/M3 为硬门槛，先交付可演示版本；已移出 profile 的功能（xattr/ADS/immutable/setuid）不做，不占工期 |

---

## 14. 依赖与环境

| 项 | Windows | Linux（Arch / Ubuntu） |
|---|---|---|
| 运行时依赖 | WinFsp 2.x（MSI，需一次管理员安装） | `fuse3`（Arch：`pacman -S fuse3`；Ubuntu：`apt install fuse3 libfuse3-dev`，多数已预装） |
| 构建 | Rust stable（已装）、MSVC 或 GNU 工具链 | Rust stable（`rustup`） |
| 权限 | 安装驱动需管理员；日常挂载不需要 | 挂载不需要 root（`user_allow_other` 可选） |
| 系统设置 | **开发者模式**（符号链接前置条件，不满足则拒绝挂载） | 固定 `nosuid,nodev` |
| 最低版本 | Windows 11 22H2+（Win10 已 EOL，不作为验证目标） | glibc ≥ 2.35（Arch 当前 / Ubuntu 22.04+） |
| 测试工具 | `diskspd`、`fsutil` | `fio`、`pjdfstest` |

当前机器状态：`rustc/cargo` 可用，`gcc` 可用，**WinFsp 未安装**，当前非管理员 → M5 需要一次提权安装；同时需开启开发者模式。

---

## 15. 待你确认的两点（不阻塞 M0/M1）

> 已决：标称容量默认 **8 GiB**；`qzsfs create --size` 可在 **64 MiB–16 TiB** 间选择，必须 4 KiB 对齐。镜像以稀疏文件存储，逻辑长度 = 标称容量，**物理占用随写入增长**；容量上限在创建时固定，v1 不做在线扩容（不预留未实现的 grow 语义）。GUI 的创建对话框只采集容量，校验与创建都调用 CLI/core。

1. **是否需要"隐藏卷"（deniable）**：即第二个口令解出一个隐藏分区，外观上不可证明其存在。实现成本约 +1 周，且会显著增加格式复杂度。我建议**一期不做，也不预留未实现的格式位**——预留位会被误读为"已支持"，将来要做就按格式版本升级并附迁移。
2. **确认功能裁剪清单**：Strict Profile 会砍掉 xattr、ADS、immutable/append-only、setuid 执行语义（位保留但不生效）、强制锁，并且 Linux 端也不能用 `:` 之类字符。如果你现在的工具链依赖其中任何一项（例如某些备份/同步软件用 xattr、SQLite 依赖 fcntl 锁），现在告诉我，我评估替代方案；否则按零差异执行，不再提供开关。

---

## 附录 A：与现成方案对比（说明为什么自研）

| 方案 | 加密 | 跨平台 | 可改造 | 结论 |
|---|---|---|---|---|
| BitLocker / LUKS | 强（块设备级） | 各自平台 | 否 | 需要分区/管理员，不是单文件 |
| VeraCrypt 文件容器 | 强 | 是（需装驱动） | 否 | 最接近的成熟品；但不可定制格式、不可嵌入自有逻辑 |
| gocryptfs / Cryptomator | 强（文件级） | 是（FUSE/WebDAV） | 部分 | 依赖宿主 FS，无自有磁盘结构，不是"文件系统" |
| **QZSFS（本项目）** | 块级 AEAD + 文件名 SIV | WinFsp + FUSE3 | 完全 | 教学透明度 + 完全可控，代价是自担正确性风险 |

## 附录 B：参考资料

- RFC 9106 — Argon2（Argon2id 参数与安全建议）
- RFC 5297 — AES-SIV（确定性认证加密，用于文件名）
- NIST SP 800-38D — GCM 规范与 IV 唯一性要求
- WinFsp 官方文档（`winfsp.dev`）：FSP 回调语义、缓存与 `FileInfoTimeout`
- libfuse 3 文档：`fuse_operations` 语义、`default_permissions`
- ext4 磁盘布局（kernel docs）：超级块/位图/inode/extent 的工程取舍参考
