# 测试镜像吃满磁盘（%TEMP% 几十 GB）

这是一次真实事故的现场记录。2026-12 中，Windows 开发机上 `%TEMP%` 被占了几十 GB，
删了又来。根因不是"测试写得脏"，是三个缺陷叠在一起：**建卷不设稀疏**、
**测试删不掉自己的镜像**、**工具不报物理占用**，再乘上"每次都用新目录"。

本文记四件事：为什么涨、涨多少、修了哪几处、以后怎么自己查。

---

## 1. 为什么涨

### 缺陷 1：建卷没有设稀疏属性（产品级，最要命）

建卷时对镜像做了一次 `set_len(逻辑长度)`，但**全仓没有任何一处设置
`FILE_ATTRIBUTE_SPARSE_FILE` / 调用 `FSCTL_SET_SPARSE`**。

两个平台的语义完全不同：

- Linux：`ftruncate` 是"逻辑加长 + 留洞"，物理占用仍是 0。
- NTFS：`SetEndOfFile` **按整个逻辑长度分配簇**。一个 8 GiB 卷在建卷的那一瞬间
  就真实占用 8.20 GiB，一个字节都没写进去。

`docs/QZSFS-DESIGN.md` 一直写着 "On Windows creation sets `FILE_ATTRIBUTE_SPARSE_FILE`"，
但代码里没有。**文档承诺了，实现没做**，而且没人发现，因为：

### 缺陷 2：测试删不掉自己的镜像（所以残骸一直留着）

测试收尾写的是 `std::fs::remove_dir_all(...).ok()`。但 `Volume` 结构体长期持有一个
`std::fs::File`，而 Rust 的 `File::open` 在 Windows 上打开时**不带 `FILE_SHARE_DELETE`**。
带这种句柄的文件在 Windows 上删不掉——`remove_dir_all` 必然报
`ERROR_SHARING_VIOLATION (32)`，然后被 `.ok()` 吞掉。

结果：**测试全绿，目录一个不少**。目录名里带 PID，每次跑都是新目录，于是单调增长。

### 缺陷 3：工具只报逻辑长度（所以察觉不到）

`info` / `create` 只打印 `metadata().len()`，那个数永远等于标称容量，看起来很正常。
真正吃盘的物理占用一个字都不提。用户只能去资源管理器里发现。

### 缺陷 4：建卷失败不清理半成品

`build()` 中途失败时，已经 `set_len` 过、已经写了一部分的镜像留在盘上。

---

## 2. 涨多少（实测，不是估算）

| 场景 | 逻辑长度 | 物理占用 | 放大 |
|---|---|---|---|
| 空 8 GiB 卷（本仓当前版本） | 8,809,504,768 B | **137 MiB** | ×61 |
| 空 64 MiB 卷（本仓当前版本） | 69,799,936 B | **1.1 MiB** | ×63 |
| 空 8 GiB 卷（无稀疏的文件系统，如 exFAT / 部分 SMB） | 8,809,504,768 B | **8.20 GiB** | ×1 |

第三行才是事故现场。前两行说明：**即使有稀疏，也还有 61 倍的放大**——
这份放大来自元数据区（8 GiB 卷的 inode 表约 34,953 块 ≈ 137 MiB）。
在 Windows 上，一次 `cargo test --workspace` 会建若干个 8 GiB 卷；
只要稀疏没生效，那就是每次几十 GB。

> 早期有一个错误口径流传："只写 8 个块 = 36 KiB、放大 26.8 万倍"。
> 那是按旧版建卷代码推算的，实测是 137 MiB / 61 倍。以本文表格为准。

---

## 3. 修了哪几处

按"从产生源头到发现"四条线一起堵，任何一条单独修都不够。

### 3.1 建卷先置稀疏，再设长度（`crates/qzsfs-mkfs/src/writer.rs`）

顺序是硬性的：`open → mark_sparse → set_len`。
反过来（先 `set_len` 再置位）在 NTFS 上不会归还已经分配的簇，等于白做。

`mark_sparse` 在 `crates/qzsfs-device/src/fs.rs`，三态返回：

- `Applied`：Windows 走 `FSCTL_SET_SPARSE`；Linux 直接返回（`ftruncate` 天然留洞）。
- `Unsupported`：宿主不认（exFAT、部分 SMB 共享、`ERROR_INVALID_FUNCTION` / `ERROR_NOT_SUPPORTED`）。
- `Failed(kind)`：其它错误。

**失败不阻断建卷**：卷是可用的，只是费盘。但 `create` 会立刻把物理占用打在终端上，
`doctor` 会把"物理占用 ≈ 标称容量"标成 `⚠`。

### 3.2 测试残骸不再落 `%TEMP%`（`crates/qzsfs-testkit`）

所有测试夹具改成从 `qzsfs-testkit::Scratch` 拿目录：

```
QZ_SCRATCH_DIR  >  CARGO_TARGET_DIR/scratch  >  <workspace>/target/scratch
```

默认落在仓库的 `target/` 里，跟着 `cargo clean` 一起消失，**不进 `%TEMP%`**。
`Scratch` 在 `Drop` 时删自己的目录，删除失败按 0 / 50 / 200 / 500 ms 重试，
四次都失败只 `eprintln` 一行、不 panic——清理动作不该把一个已经通过的用例判红。

`QZ_KEEP_SCRATCH=1` 保留现场，出问题要查的时候用。

### 3.3 门禁自己管盘（`scripts/gate.ps1`）

- 先把 `TMP` / `TEMP` / `QZ_SCRATCH_DIR` 指到 `target\scratch`，兜住不认
  `QZ_SCRATCH_DIR` 的第三方 crate（`tempfile` 之类只看 `TMP`）。
- 带 `-WithGolden` / `-WithScale` 时检查空闲空间 ≥ 12 GiB，不够**直接退出 2** 并告诉你
  去跑清理脚本，而不是让它在跑到一半时以 `No space left on device` 的形式出现。
- `finally` 里恢复环境变量并清掉 6 小时前的残骸——门禁红的时候恰恰最容易留下大镜像。
- 新增一步 `fsutil sparse queryflag`：**建一个真的卷，问它是不是稀疏文件**。
  这是 M0 那条"Windows 建出来的镜像带稀疏属性"唯一的实证。

### 3.4 工具开始报物理占用（`create` / `info` / `doctor`）

```
$ qzsfs create D:\qzsfs-img\v.qzs --size 64M
  镜像长度   66.5 MiB（标称 64.0 MiB + 固定开销 2.5 MiB）
  物理占用   1.1 MiB（稀疏已生效；落盘 281 块）
```

```
$ qzsfs info v.qzs
   标称容量       16384 块 = 67108864 B
   镜像文件       逻辑 69799936 B / 物理 1163264 B（稀疏生效）
                  物理占逻辑的 1.67%
```

`--porcelain` 新增三个键（只加不改，老解析方不受影响）：
`image_bytes`、`allocated_bytes`（读不到时是 `unknown`，不假装成 0）、`sparse=yes|no`。

`doctor` 的 `[结构]` 段新增"稀疏"一项：物理占用超过标称一半就 `⚠` 并说明
"镜像没有稀疏（SMB / exFAT / 旧版建卷），磁盘会被占满"。

### 3.5 建卷失败不留下半成品

`writer.rs` 里加了 `CleanupOnDrop` 守卫：`build` / `build_tree` 返回错误时删掉
已经写了一半的镜像。成功路径 `defuse()` 解除守卫。

---

## 4. 自己怎么查

```powershell
# 现在到底占了多少（只统计 qzsfs-test-* 目录）
pwsh scripts/clean-scratch.ps1 -OlderThanHours 0

# 全清（确认没有别的测试在跑）
pwsh scripts/clean-scratch.ps1 -All

# 某个镜像到底吃不吃盘
qzsfs doctor D:\qzsfs-img\v.qzs      # 看 [结构] 段的"稀疏"
fsutil sparse queryflag v.qzs         # 直接问文件系统
```

Linux 上对应的是 `du -h --apparent-size`（逻辑）和 `du -h`（物理）两个数，
或者 `qzsfs info`。

---

## 5. 已知未修

- **inode 表零块仍然落盘**：`docs/QZSFS-DESIGN.md` 写 "all-zero blocks
  (including unused inode-table blocks) never hit disk"，实测不成立——
  8 GiB 卷建完就有约 137 MiB 的物理占用，几乎全部来自未使用的 inode 表块。
  要修得让元数据区按需写（或建卷后 `FSCTL_SET_ZERO_DATA` / `fallocate --punch-hole`
  把零区打洞）。**未做**，因为它不影响正确性，只影响"空卷占 137 MiB"这个体验；
  而 137 MiB 在稀疏生效后已经不是问题。
- **没有 `compact` 命令**：项目还没发布，旧镜像直接重建，不做在线压缩。

---

## 6. 一句话结论

> 磁盘被占满，不是测试脏，是**建卷在 NTFS 上把整个逻辑长度真的分配了**，
> 而测试又因为 Windows 的共享删除语义删不掉自己造出来的镜像，
> 工具还不显示物理占用——三件事互相掩护，谁都不报错。
