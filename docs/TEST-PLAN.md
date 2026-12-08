# QZFile 测试计划（v0.1）

> 范围：把散在各文档里的验收条目收成**一份可执行的顺序表**——哪一层、在哪台机器上跑、判据是什么、现在到哪一步。
> 来源：QZSFS §12、QZSBOX §12、UI §8、开工计划 §3、威胁模型 §4、ERRORS §4。
> **不新增验收标准**。数字（200 次、≥90%、80%、10 万文件、4097 B）全部来自上述文档，本文只负责把它们排进层与阶段。

---

## 1. 三条判定原则

1. **能失败的用例才算存在**。每条负向用例必须写明"它失败时是哪一码、哪句话"；只写"应当拒绝"的，评审当它不存在（纪律 1.3）。
2. **以退出码与文案为准**，不以"看起来对"为准。退出码只有 ERRORS §1 一张表，任何新码都要先改那张表。
3. **跨平台结论只能由两端各自产物得出**。一端跑完把结果抄给另一端，那不是比对，是复述（双系统开发 §8）。

---

## 2. 六层与运行位置

| 层 | 内容 | 在哪跑 | 触发 | 现在 |
|---|---|---|---|---|
| **L0** | 编译期偏移/尺寸自检（`const assert`） | 两端 | `cargo build` | ✅ 两类 crate 均已布 |
| **L1** | 单元测试（访问器、拒绝路径、长度算术、密码学） | 两端 + CI | `cargo test` | ✅ 79 条单测（qzsfs 16 + qzsbox-format 18 + qzsbox-crypto 14 + qzsbox-core 31）+ 8 条 CLI 黑盒 + 7 条向量 |
| **L2** | golden 向量（逐字节） | 两端 + CI | `cargo test` | ✅ 4 条（qzsfs 2 + qzsbox 明文前缀 1 + 空胶囊整段 1） |
| **L3** | 挂载语义（FUSE / WinFsp、POSIX、10 万文件） | Linux 真机 主 / Windows 真机 | 手动脚本 | ✅ Linux 已跑；WinFsp W1–W10 全部跑过（含 1 GiB），W4 的 VS Code 保存在 2026-12-08 人工通过（记录见 `docs/WINFSP.md` §5.4） |
| **L4** | 崩溃与故障注入（`kill -9`、断电） | Linux 主 / Windows 仅进程内 | 手动 | ⬜ 阶段 8 |
| **L5** | 性能基准（fio / 自研） | Linux NVMe | 手动 | ⬜ 阶段 8 |
| **L6** | 两端比对（哈希、`info --json`、`fsck -n`） | 两端 | 手动 | ◑ 哈希已登记，Windows 侧未跑 |

**顺序有意义**：L0/L1 最便宜，L5 最贵；每阶段开工先让 L0/L1 红一次，再往上走。

---

## 3. 向量清单（L1，全部进 CI）

| 组 | 来源 | 覆盖 | 状态 |
|---|---|---|---|
| X25519 | RFC 7748 §5.2 / §6.1 | 标量乘、低阶点（全零共享秘密必须拒绝） | ✅ §6.1 全对 + 低阶点拒绝单测（`kdf::tests`） |
| ChaCha20-Poly1305 | RFC 8439 §2.8.2 / 附录 A | tag 与密文 | ✅ §2.8.2（114 B 报文 + tag） |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha 附录 A | 24 B nonce 扩展 | ✅ A.3.1 全量密文 + tag |
| HKDF-SHA256 | RFC 5869 附录 A | 三轮 extract/expand | ✅ A.1（带盐）+ A.3（空盐，对应 `k_chunk`/`k_meta`） |
| Argon2id | RFC 9106 §5 | 固定参数（256 MiB / t=3 / p=4） | ⬜ 阶段 4 |
| AES-256-GCM | NIST SP 800-38D 用例 | 含 96-bit IV、空 AAD | ⬜ 阶段 4 |
| AES-256-SIV | RFC 5297 附录 A | 文件名双 SIV | ⬜ 阶段 4 |
| BLAKE3 | 官方 test vectors | 摘要、AAD 前缀 | ✅ 空输入摘要（`test_vectors.json` 第一条） |

**纪律**：向量由各 crate 自己的 `tests/`（`qzsbox-crypto/tests/vectors.rs`、`qzsfs-crypto/tests/vectors.rs`）引用实现跑，**不复制常量到实现里**；任何一条向量改动都要能回答"从哪一版规范来的"。

---

## 4. golden 登记表（L2）

四份文件都在 `tests/data/` 下，**文件自带输入参数**，重生成即比对。

| 文件 | 内容 | 长度 | SHA-256 | 判据 |
|---|---|---|---|---|
| `qzsfs-format/tests/data/empty-8gib.header.hex` | 空卷明文头 | 1096 B | `571a4364b5f369fac8d54098b36e5bc16f9eebdd43092d09c0d15181705724b3` | 两端重生成，文件不变 |
| `qzsfs-format/tests/data/empty-64mib.header.hex` | 同上，最小卷 | 1096 B | `300a2c8a646ca21076789a186831e740641dd86ee9533d26303a5b62bee85664` | 同上 |
| `qzsbox-format/tests/data/empty-capsule.prefix.hex` | 空胶囊 Header+Slot | 176 B | `3e7c720216798dfd78702b766117d948c45d58387270f98c412b63f56a586148` | 同上 |
| `qzsbox-core/tests/data/empty-capsule.192.hex` | **整段**空胶囊（含 16 B tag） | 192 B | `066a0276c358edc760f8f485e49cf7198dfe818179bddb09a28f921a1d40d1c0` | 固定 `file_key`/ephemeral/`wrap_nonce` 重生成，文件不变 |
| `qzsfs-mkfs/tests/data/empty-8gib.blake3` | **空卷 8 GiB 整镜像**（BLAKE3 全量哈希；`mini-mkfs` 支持测试文件后重新生成，nonce 派生标签带页号） | 8 809 504 768 B | BLAKE3 `00b2355ac1c22d270821f38c0ac3ae1a0b6b7542cbdf0220609b0d2c5b544e8f` | `QZ_GOLDEN_8GIB=1 cargo test --release -p qzsfs-mkfs` |

**QZSFS 整镜像 golden 已落地（阶段 4）**：`mini-mkfs` 用 `ImageSpec::empty_8gib()`（seed = 32 × `0x5a`、口令 `qzsfs-test`、卷标 `qzsfs-empty-8gib`）建 8 GiB 稀疏镜像，再对 8 GiB 全量求 BLAKE3。整条链路只写 8 块（两份超级块、租约、两张位图各一、inode 表首块、根目录数据块、备份布局），其余是全零洞——所以"同一 seed 同一字节"在 4 秒内可复核，而不是要拷 8 GiB。

**它钉住了什么**：布局算术（§2 的每一行）、超级块 AAD 与块内双 tag 写法、密钥槽的 Argon2id→HKDF→AES-GCM 包裹、根 inode 与根目录两条 SIV 名字、以及块层分离区的 nonce/tag 落位。任何一处偏移或派生串改动，这 64 位十六进制就变。

QZSBOX 的 192 B 整段已落地（阶段 3）：三件输入（`file_key`、ephemeral 私钥、`wrap_nonce`）写在 golden 文件的参数行里，重生成即比对；它同时钉住了 `k_wrap` 的 salt 构造与"空文件 = 一条 0 长度记录"这两条只靠文档说不清的事。

**为什么现在不生成**：这两条都要跑密码学；在没有向量校验之前钉下来的字节，锁住的是"当前实现的错误"，不是"格式"。

---

## 5. 负向矩阵（按阶段，来自开工计划 §3）

| 阶段 | 必须先失败的用例 | 判据 | 状态 |
|---|---|---|---|
| 3 QZSBOX | `capsule_type=2` | 码 6，**不得解密后忽略** | ✅ 解析层已实现（1 条单测）；端到端待阶段 3 |
| 3 | 改成 type=2 但不带 trailer | 拒绝，不是"当 type=1 过" | ✅ 同上（同一分支） |
| 3 | 同一 `file_key` 复用 | 断言触发（测试里故意复用） | ⬜ 阶段 3 |
| 3 | `open` 成功文案 | 不含"来自 / 发送者" | ⬜ 阶段 3（文案快照） |
| 4 QZSFS M1 | 翻转任意 1 字节 | 认证失败（码 3 / `EIO`） | ⬜ 阶段 4 |
| 4 | 错误口令 100 次 | 文案与码完全相同 | ⬜ 阶段 4 |
| 4 | 改密后旧口令 | 必失败 | ⬜ 阶段 4 |
| 5 M2 | 未知 `format_ver` / 未定义 feature 位 / 非 0 `reserved` | 一致拒绝 | ✅ 单测已覆盖头层 |
| 5 | 嗅到 `QZSFSBIN` 的 `qzsbox inspect` | 提示而非尝试解析 | ⬜ 阶段 5 |
| 6 M3 | `xattr` / ADS / immutable | `ENOTSUP` | ⬜ 阶段 6 |
| 6 | `a:b`、`CON`、`name.`、结尾空格 | `EPERM`（两端一致） | ⬜ 阶段 6 |
| 6 | `A` vs `a` | `EEXIST` | ⬜ 阶段 6 |
| 6 | 4097 B 路径 | `ENAMETOOLONG` | ⬜ 阶段 6 |
| 6 | 删除已打开文件 | 成功，无 `EBUSY` | ⬜ 阶段 6 |
| 7 M5 | 开发者模式关闭 + 卷内建链接 | 成功（D9 已删该前置条件） | ⬜ 阶段 7 |
| 7 | 提权启动 GUI | 拒绝挂载 | ⬜ 阶段 10 |
| 8 M4 | 断电 200 次后 `fsck` | 零错误 | ✅ `scripts/crash-200.sh` 200/200 通过（修掉提交点缺失 bug 之后） |
| 8 | Windows 侧断电冒烟（`scripts/crash-smoke.ps1`） | 强杀后 recover、fsck 干净、读回长度合法且全零 | ⬜ 脚本已写；2026-12-07 在本机被安全策略拦下（"建卷 + 强杀"被判定为高危，未执行），需人工跑一次 |
| 8 | 写回缓存：四次相邻小块写 | 只落一次盘、刷前 `attr` 就看得到新长度 | ✅ 单测 |
| 8 | 写回缓存：远距离 seek 写 | 自动分段，journal 不溢出 | ✅ 单测 |
| 8 | 分配器连续 / 洞复用 | 同文件 extent 连续、删后先填空 | ✅ 单测 |
| 8 | 按段读 + 预读窗口 | 与整文件读逐字节一致、洞为零 | ✅ 单测 |
| 8 | fsck：`..` 指错父 / 目录双父 / 重名条目 / 孤儿目录 | 各报一项、正常卷零问题 | ✅ 单测 |
| 8 | `ENOSPC` | 无"半写可见文件" | ✅ 单测 |
| 8 | 崩在 commit 与 home 之间 | `open_rw` 自动重放、内容完整、`fsck` 干净 | ✅ 单测 |
| 9 M7 | `--help` 全文比对 | 无任何兼容/降级/跳过验签开关 | ⬜ 阶段 9 |

---

**挂载冒烟（L3，需真 Linux + `/dev/fuse`）**：`scripts/mount-readonly-smoke.sh`（挂上去列目录、读文件、卸载后 `fsck`）、`scripts/mount-rw-smoke.sh`（`mkdir` / 重定向写 / `mv` / `rm` / `rmdir`，卸载后 `fsck`）。沙箱里两者都会主动跳过并退出 0，**跳过不等于通过**。

已在 QEMU 客户机里真跑通过（Ubuntu 22.04 cloud image、内核 5.15.0-203、`/dev/fuse` + `fuse3` 3.10.5）：两个脚本都是 `exit 0`，卸载后 `fsck` 干净。给脚本加 `QZSFS_BIN_DIR=<目录>` 就用编好的 `mini-mkfs` / `qzsfs` / `qzsfs-fuse`，客户机里不用装 cargo；完整复现步骤见 `docs/双系统开发.md` §8。

**换发行版一致性（L3，已跑）**：Arch rootfs + chroot、rustc 1.98.0 重编，64 MiB 整镜像 BLAKE3 与 Ubuntu 完全相同（`1f6aaabd…43c9`），8 GiB 空卷 golden 也通过。步骤见 `docs/双系统开发.md` §8.2。

**一致性扫描判据（L2，已跑）**：`fsck -n` 现在连 extent 表的**覆盖连续性**一起判——有洞、重叠、越过文件尾、覆盖不足、长度为 0、空文件挂 extent 记 `extent-coverage`；文件 `size` 与块数不匹配记 `size-blocks-mismatch`。短符号链接内联不占块，按 0 块算。

**崩溃恢复（L3，已跑）**：`scripts/crash-recovery-smoke.sh`（只用 CLI，不需要 `/dev/fuse`）。写入进程被 `kill -9` 后：`fsck` 必须干净、`open_rw` 重放 journal 后仍干净、目标文件长度是 512 KiB 的整数倍、内容全零。写路径按 128 块一次事务提交，所以"崩在中间"表现为"最后若干个 512 KiB 块没进去"，不允许出现半块或越界尾巴。

**Windows 挂载（L3，已真跑）**：`crates/qzsfs-winfsp` 实现了 `FileSystemContext`，`crates/qzsfs-winfsp/tests/mount_smoke.rs`（4 条 `#[ignore]` + 1 条普通用例）2026-12-06 在本机 WinFsp 2.x 上真挂载通过，2026-12-07 补跑 **1 GiB**：建目录、写 32 MiB 读回逐字节一致、**写 1 GiB（1.5 GiB 卷）读回逐 MiB 一致**、改名覆盖、删除打开中的文件（`set_delete` + `cleanup`）、git init/add/commit（无 `index.lock` 残留）、强杀挂载进程后 `open_rw` 自动重放 + `fsck` 干净、错口令不挂载。release 下 32 MiB 写 48 MiB/s、读 191 MiB/s；**1 GiB 写 10.05 s（约 102 MiB/s）、读 5.63 s（约 182 MiB/s）**——2026-12-07 复核，之前记的 0.44 MiB/s 未能复现，见 `docs/WINFSP.md` §7-4。第一次真挂载踩出两个坑并已修：手写安全描述符被 Windows 判 1338（改 SDDL 生成、owner 不能空）；`set_delete` 未实现导致错误 1（trait 默认返回 `STATUS_INVALID_DEVICE_REQUEST`）。**仍未跑**：W4（VS Code 保存）与 Explorer 复制 1 GiB 的人工观察，见 `docs/WINFSP.md` §5。

## 6. 篡改矩阵

**QZSFS**（阶段 4）：对 8 GiB 空卷逐字段翻转——超级块明文头、密钥槽、Meta、Body 各块、位图、inode 表、目录块、journal 帧。每处 1 bit，期望"认证失败"，不允许任何一次"看起来成功"。

**已经落成固定表的八行**（`crates/qzsfs-core/tests/tamper.rs`，L1，每次 `cargo test` 都跑）：

| 篡改位置 | 期望 | 备注 |
|---|---|---|
| 数据块 nonce 槽 1 B | `Auth`（3） | nonce 也参与认证链 |
| 数据块 tag 槽 1 B | `Auth`（3） | |
| 目录块正文 1 B | `Auth`（3） | 列出目录时炸，开卷不炸 |
| inode 表页 1 B | `Auth`（3） | 读 inode 时炸 |
| 块位图页 1 B | `Auth`（3） | `fsck` 不许把它报成"N 个问题" |
| 两份超级块密文体各 1 B | `Auth`（3） | 不许降级成空卷 |
| 两份明文头 magic 各 1 B | `Format`（6） | 零密码学就拒 |
| 镜像截断到 1 MiB | `Format`（6） | 开卷处一次拒；**这条是写这套用例时才补上的检查** |

**QZSBOX**（阶段 3）：

| 篡改 | 期望 |
|---|---|
| 随机翻转 1000 个位置 | 100% 检出 |
| 截断到任意位置（含末块中间） | 全部拒绝（码 3） |
| 尾部追加垃圾 | 拒绝（长度不符，码 3） |
| 换头（A 的头 + B 的 body） | 拒绝（AAD 绑 header） |
| 换槽（别人的 slot） | 拒绝（AAD 含 `recipient_tag ‖ eph_pub`） |
| 未知 `aead_id` / `kdf_id` / 非 0 `reserved` | 码 6，文案统一 |

长度类全部落在 `CapsuleLayout::check_actual_len` 一处，这是刻意的：**只有一条判据，就不会有两套说法**。

---

## 7. fuzz（阶段 3 起，不阻塞 M0）

| 目标 | 输入 | 退出条件 |
|---|---|---|
| `qzsfs-format` 访问器 | 随机块 + 截断块 | 不 panic、不越界、错误全是 `SbError` |
| `qzsbox-format` 前缀解析 | 随机字节流 | 同上，错误全是 `QbError` |
| `qzsbox inspect` | 随机文件 + 合法胶囊变异 | 不 panic、不 OOM、码 0–7 |

fuzz 语料要进仓库（`tests/corpus/`），失败样本必须转成回归用例——**不许只留一个 issue 就关掉**。

---

## 8. 崩溃与故障注入（阶段 8，三级）

| 级 | 手段 | 覆盖 | 何时做 |
|---|---|---|---|
| 1 | 进程内注入（`qzsfs-device` 包装器，第 N 次写 / `fsync` 返回 `EIO` 或丢弃） | 面积最大、可复现、进 CI | 阶段 4 起 |
| 2 | `dm-flakey`（Linux 块层丢弃写窗口） | 真实页缓存与回写顺序 | 阶段 8 |
| 3 | qemu + `virsh destroy` | 真实掉电、扇区半写 | 阶段 8 |

判据统一：**200 次中断后 `fsck` 零错误，且不出现"半写可见文件"**。三级都跑不到也不许降判据，只许把缺口写进 §12。

---

## 9. 语义一致性（阶段 6–7）

| 项 | 判据 | 在哪 |
|---|---|---|
| 自研语义用例 | 120 条全过 | 两端各跑 |
| `pjdfstest` | ≥90% 通过（非 UTF-8 名字的用例已知不适用，见下） | Linux（FUSE 挂载点） |
| 10 万文件卷 | `ls` / `cat` / `readdir` 正确；密文序 | Linux |
| Explorer 复制 1 GiB | 不卡死、无残留 | Windows |
| 两端结果比对 | 规范化后 `diff` 为空 | 两端 |

`EBUSY`、大小写、时间戳这三类差异最容易让"一端过、一端不过"，判据必须写在用例里，不能靠人记（双系统开发 §6）。

**非 UTF-8 名字：已知不适用，别算进分母。** 名字域两端统一为 UTF-8（`docs/THREAT-MODEL.md` §3 已登记）。Linux 侧 `qzsfs-fuse` 在 `lookup`、`create`、`mkdir`、`unlink`、`rmdir`、`rename`、`link`、`symlink` 八处用 `OsStr::to_str()` 挡非 UTF-8 名字并返回 `EINVAL`（`crates/qzsfs-fuse/src/lib.rs`，首个是 `lookup` 的 `reply.error(libc::EINVAL)`）；Windows 侧名字本来来自 UTF-16，天然合法。所以 `pjdfstest` 里造非 UTF-8 文件名的用例应记为"不适用"，从 90% 的分母里剔除，**并写明剔了哪几条**。不许为了让分数好看去放宽名字域——那会让同一份镜像在两个系统上解出不同的名字集合。

---

## 10. 性能（阶段 8）

按 QZSFS §8.1 的目标，**达到 80% 即通过**；低于 80% 要写归因（加密开销 / 用户态往返 / 分配器），不许直接改目标。产物是 `PERF.md`：机器、内核、镜像参数、`fio` 命令、三次取中位。

---

## 11. 文案快照（与 L1 同层，CI 执行）

| 基线 | 内容 |
|---|---|
| `--help` 全文 | 三份 CLI 各一份基线文件；新增任何"兼容/降级/宽松/跳过"字样即失败 |
| 退出码文案 | ERRORS §4 每条一句话，逐字比对 |
| `open` 成功文案 | 只允许"认证通过：内容完整、未被篡改"；出现"来自/发送者/已验证身份"即失败 |
| `type=2` 文案 | 只说"本版本不支持签名信封"，不提"可以忽略" |

---

## 12. 威胁覆盖矩阵（接 THREAT-MODEL §4）

| 威胁 | 覆盖它的用例 | 层 | 状态 |
|---|---|---|---|
| T1 单块篡改 | §6 QZSFS 篡改矩阵 | L1/L3 | ✅ 八行固定表（nonce/tag/目录/inode/位图/双超级块/magic/截断） |
| T2 整块替换 | 同上 + AAD 绑位置 | L1/L3 | ⬜ |
| T3 容量改小 | `capacity_agrees_with_layout` + 篡改矩阵 | L1 | ✅ 头层 |
| T4 未知版本/位 | `rejects_each_kind_of_tamper`（两 crate） | L1 | ✅ |
| T5 文件名泄露 | `strings` 扫描用例（§12 可用性） | L2 | ⬜ |
| T6 双超级块同页 | 断电后两份 SB 至少一份可用 | L4 | ⬜ |
| T7 整体回滚 | 旧镜像挂载 → 拒绝（码 3） | L3 | ⬜ |
| T8 胶囊翻转/截断/换头 | §6 QZSBOX 篡改矩阵 | L1 | ⬜ |
| T9 `type=2` | `rejects_signed_capsule_outright` | L1 | ✅ 解析层 |
| T10 跨机双写 | lease 心跳 30 s → 拒绝挂载 | L3 | ⬜ |
| T11 口令残留 | dump 检索 + `zeroize` 断言 | L1/L3 | ⬜ |
| T12 口令进 GUI/IME | I1–I3 审查 + 句柄表 | L3 | ⬜ |
| T13 冒名/替换/重放 | **无技术用例**；只验收文案与指纹核对提示 | L2 | ◑ 文案基线待建 |
| T14 私钥被盗 | 不可测；只验收"文档与文案明示" | — | ✅ 文档 |
| T15 并发写两端差异 | M5 实测是否有开关 | L3 | ⬜ |

**读法**：这张表里"⬜ 多于 ✅"是正常的——阶段 2 只到格式层。它存在的意义是每次交付能回答"这次多堵了哪一行"。

---

## 13. 当前欠账（按优先级）

1. **流式层有单测、没有跨实现证据**：分块顺序、末块标记、长度对账、截断/追加/翻位都有用例（`qzsbox-core` 31 条），但"另一端的实现也这么算"目前只有 192 B 空胶囊这一条 golden 作证——多块 + meta 的跨端比对要等 Windows 侧跑同一条。
2. **Windows 侧三个 golden 哈希未核**：L6 的"两端一致"目前只有 Linux 一侧的证据。
3. **QZSFS 整卷 golden 已生成，但只有 Linux 一侧**：`empty-8gib.blake3` 是本机 8 亿字节算出来的；Windows 侧尚未复核（与第 2 条同一个欠账）。
4. **fuzz 未建**：阶段 3 起建 harness，M0 不阻塞。
5. **Windows 挂载只剩一条没验**：W4（VS Code 保存）；W2 的 1 GiB 已于 2026-12-07 自动化通过
   （正确性），写吞吐退化单独立账（`docs/WINFSP.md` §7-4）。
6. **`scripts/crash-smoke.ps1` 未实跑**：同一条环境限制，本文 §5 记 ⬜，不能当已完成。
7. ~~**`winfsp` / `winfsp-sys` 的 GPL-3.0 例外待拍板**~~ **已定（2026-12-06），不再是欠账**：项目仅个人学习与自用，不对外分发、不发布二进制，因此例外长期接受；将来开源时 GPL-3.0 本就兼容。见 `docs/WINFSP.md` §6 与 `deny.toml`。
8. **Windows 写吞吐偏低**：release 3.7 MiB/s（Linux 26 MiB/s），差在每事务的 `FlushFileBuffers`，group commit / 并行加密未做。

---

## 14. 与既有文档的关系

| 本文 | 来源 | 关系 |
|---|---|---|
| §1 / §11 | 大纲 纪律 1.3 / 1.2；ERRORS §4 | 把"负向优先"落成可执行判据 |
| §2 / §8 | 开工计划 §5.1；双系统开发 §8 | 分层与三级注入照原文，补"现在到哪" |
| §3 | QZSFS §5.5、QZSBOX §3 | 向量来源逐条点名 |
| §4 | 开工计划 阶段 2 交付物 | 首次成表；哈希即当前仓库里的值 |
| §5 | 开工计划 §3 | 原文逐条，补状态列 |
| §6 | QZSFS §5.4、QZSBOX §12 | 合并成一张篡改矩阵 |
| §9 / §10 | QZSFS §12、§8.1 | 判据照原文，不改数字 |
| §12 | THREAT-MODEL §4 | 威胁编号一一对应 |
| §13 | — | **本文新增**：欠账清单，随阶段更新 |

**不覆盖**：具体命令与脚本（阶段 3 起随 crate 落地）、CI 的 YAML 结构（`.github/workflows/ci.yml`）、性能调优手段（QZSFS §8.2）。

## 14. M5 与 CLI 生命周期用例（2026-12-06 新增）

| 用例 | 位置 | 盯的是什么 |
|---|---|---|
| `create_image_differs_from_golden_only_in_three_inputs` | `qzsfs-mkfs/tests/mkfs.rs` | 两次建卷的 uuid 与字节必须不同；槽参数是 v1；`created_at > 0`；其余字段与 golden 同一份算术 |
| `change_passphrase_switches_slots_and_keeps_data` | `qzsfs-core/tests/slots.rs` | 旧口令 → 5、新口令可读、原文件还在、fsck 干净 |
| `change_passphrase_survives_later_writes` | 同上 | 改密后再写一笔、再开卷，新口令仍然有效（盯 `sb_raw` 没把旧槽写回去） |
| `destroy_clears_every_slot_and_keeps_format_valid` | 同上 | 槽区全零、任何口令都 5、明文头仍可解析 |
| `empty_new_passphrase_is_rejected` | 同上 | 空口令拒绝，且不留半个改完的槽 |
| `create_builds_a_volume_that_fsck_accepts` | `qzsfs-cli/tests/cli.rs` | 进程边界：建卷 → fsck 干净 → 已存在 7 → `--force` → 参数不合法一律不落盘 |
| `doctor_reports_healthy_and_refuses_garbage` | 同上 | 健康卷 0 且"结论：健康"；无口令只跑结构段；垃圾文件 6 |
| `passwd_switches_slots_through_cli` | 同上 | 旧口令 5；新口令能把原文件 `cat` 出来 |
| `destroy_needs_yes_and_makes_unlock_impossible` | 同上 | 无 `--yes` → 1；销毁后 → 5；`info` 仍可读 |
| `status_never_lies_about_mounts` | 同上 | 没有挂载就如实说没有，不编会话 |

两处只能手动，理由写在这里：`bench`（一次几十秒，进 CI 不划算）、`mount`（沙箱没有 `/dev/fuse`，只在 QEMU 客户机里验）。

## 15. GUI 用例（2026-12-06 新增，G1 第一个切片；2026-12-07 随 H4 重写）

| 用例 | 位置 | 盯的是什么 |
|---|---|---|
| `create_form_validation_comes_from_core` | `qzsfs-gui/tests/state.rs` | 8G → 2 097 152 块；非 4 KiB 对齐、低于 64 MiB、超 16 TiB、卷标 65 B、路径空、尺寸不可解析各自报错——**校验结论来自 core，不是 GUI 自己的正则** |
| `actions_echo_equivalent_cli` | 同上 | 每个动作都能回显 CLI：带空格路径加单引号、`--rw`、`destroy --yes`、口令走 `--passphrase-file` |
| `header_summary_reports_real_values_without_passphrase` | 同上 | 只读明文头就能拿 ver / 块数 / uuid / 槽数，且**不需要口令**；`unlocked` 必须为空 |
| `porcelain_info_fills_body_summary` | 同上 | 喂一段真实 `info --porcelain` 文本 → 体摘要（卷标 / inode / 已用块 / journal / write_ops）全对 |
| `porcelain_parsers_reject_garbage_instead_of_defaulting` | 同上 | 缺 `inodes`、值不是整数、fsck 缺键都必须报错，**不许默认 0**；解析失败不留半个摘要 |
| `app_collects_created_and_unlocked_views` | 同上 | 建卷与解锁的结果都能进 `App` 状态、日志带等价命令、成功提示是绿色 |
| `handshake_delivers_one_frame_between_helper_and_cli` | 同上 | 真起两个进程：helper 写一帧、`qzsfs info` 读一帧 → 输出含卷标；取消路径 → helper 3、CLI 非 0 |

口令相关的旧用例（`secret_filters_and_wipes`、`jobs_unlock_and_fsck_without_the_ui_thread`、`job_with_wrong_passphrase_reports_and_keeps_nothing`）随 `secret.rs` 一起删掉了：GUI 里已经不存在口令类型，也就不存在"它的过滤与擦除"。

手动（沙箱只能这样验）：

| 项 | 怎么验 | 结果 |
|---|---|---|
| 窗口能起、中文能显示 | `Xvfb :99` + `DISPLAY=:99.0 qzsfs-gui`，`import` 抓图 | ✅ 中文正常，无方框 |
| 建卷→进列表→看头 | GUI 里填 64M 路径，点"建卷"→ helper 小窗输口令 | ✅ 日志与顶栏都回显等价命令 |
| 解锁→体摘要→体检 | 点"解锁"→ helper 窗口敲口令（不点框，直接进）→ Enter | ✅ 卷标/inode/已用块正确，窗口自行关闭 |
| 撞车时 UI 不冻 | 解锁过程中看转圈计时 | ✅ 每帧刷新，可点"取消等待" |

**不能在沙箱验的**：真挂载（无 `/dev/fuse`）、HiDPI 缩放、Windows 侧 H3 与 `--passphrase-handle`（H2 已于 2026-12-07 在 Windows 真机验过：`GetWindowDisplayAffinity` 读回 `0x11`）。

## 16. H4 口令通道用例（2026-12-07 新增）

| 用例 | 位置 | 盯的是什么 |
|---|---|---|
| 帧往返 | `qzsfs-format/tests`（`pass_frame` 单测） | 空串、上限 1024 B、普通口令三种往返一致 |
| 超长拒写 | 同上 | 1025 B 直接 `TooLong`，**且一个字节都不写出去**（不留半帧） |
| EOF 与截断可区分 | 同上 | 空管道报 `Eof`；只写 3 字节报 `Truncated{want,got}`——两者对用户是两句话 |
| 长度前缀不可信 | 同上 | `u32::MAX` 前缀先判上限再分配，不预分配 4 GiB |
| helper → CLI 一帧 | `qzsfs-gui/tests/state.rs::handshake_delivers_one_frame_between_helper_and_cli` | 两个真进程、一根 socketpair；成功路 CLI 0 且 stdout 含卷标，取消路 helper 3 且 CLI 非 0 |
| CLI fd 路径 | 手动 | `printf 'demo-pass\n' \| qzsfs-unlock --fd=1 --from-stdin \| qzsfs info vol --porcelain --passphrase-fd=0` → 正确输出；空 stdin → helper 3 / CLI 2；`999999` 长度前缀 → 拒绝退出 2 |
| fd 编号校验 | 手动 | `--passphrase-fd=-1` 退出 1；不存在的 fd → 退出 2 并打印路径 |
| GUI 零字节 | 代码结构 + `cargo tree` | `qzsfs-gui` 不再有 `Secret`、不再写管道；`qzsfs-unlock` 的依赖树里没有 `qzsfs-core` / `qzsfs-crypto` |

**已知未覆盖**：`mount` 这一路在沙箱只能验到"后端被正确调起并报缺 `/dev/fuse`"；Windows 的句柄继承（`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`）留到 G2。

---

## 17. 控制通道与 GUI 挂载用例（2026-12-07 新增）

| 用例 | 位置 | 盯的是什么 |
|---|---|---|
| 会话文件往返 + 清死会话 | `qzsfs-control` 单测 | 写入→读回字段一致；`/proc/<pid>` 不存在的会话被 `prune_stale` 清掉 |
| 未知事件必须报错 | 同上 | 未知 `ev` 不解码成"空事件"（否则将来加字段会静默丢语义） |
| 二次 bind 报占用 | 同上 | 同一 socket 路径第二次 `bind` 返回 `AddrInUse`，**不删**在用的那个；随后 ping/stat/unmount 全链路通 |
| 禁 dump | `qzsfs-device` 单测 | `deny_dump()` 后 `PR_GET_DUMPABLE` 为 0，测试自己还原 |
| GUI 客户端挂载/卸载链路 | `qzsfs-gui/tests/control.rs`（假后端） | 连上 → 收到 `stat`（`mounted`、`uptime_secs` 对得上）→ 发 `unmount` → 收 `bye` → `closed()` 为真 |
| 死 socket 拒连 | 同上 | 路径不存在时 `Attach::connect` 返回错误，而不是假装连上 |
| CLI 双线 status | 手动 | `--control-only` 后端在跑时 `status` 显示"控制会话 1 个…未挂载 只读"；`status --json` 的 `sessions[].reachable` 为真、`kernel[]` 为空 |
| cancel 回执 | 手动 | `qzsfs cancel <id>` 打印"取消已受理"，随后 `stat.cancel_requested=true`、后端退出、会话文件消失 |
| GUI 真点·开卷中 | Xvfb + xdotool | 点"挂载"→ helper 输口令 → 面板出现"会话 gui-… 开卷中 N s"+卸载/取消/关闭小窗 |
| GUI 真点·如实失败 | 同上 | 沙箱无 `/dev/fuse`：面板变"已结束"+「后端已退出（2）」+「清掉这条记录」，日志有 `挂载失败：No such file or directory` |
| GUI 真点·附加外部会话 | 同上 | CLI 起 `--control-only` → 左栏出现"外部"条目 → 点"附加" → 顶部卡片显示"会话就绪（未挂载）"+秒数；点"结束会话"后端退出、卡片自行撤掉、左栏条目消失 |
| GUI 真点·QZSBOX 检视 | 同上 | 输入 `.qzsbox` → 检视 → 字段表（格式/版本/类型/分段/明文长度/胶囊大小/收件人指纹…）；**界面上没有任何口令框** |

**已知未覆盖**：真挂载（无 `/dev/fuse`）、`/proc/<pid>/mem` 实际不可读的端到端验证（只有 `PR_GET_DUMPABLE` 单测）。Windows 命名管道已于 2026-12-07 用 G2b 补上（`control/src/lib.rs` 的 `named_pipe_roundtrip_carries_the_same_jsonl` + 真机 `control-only → status → cancel` 实测）。

---

## 18. QEMU 真内核用例（2026-12-07 新增，`scripts/qemu-smoke.sh`）

宿主沙箱没有 `CAP_SYS_ADMIN`，`/dev/fuse` 建得出来也挂不上；这一节把"真内核"这一格用虚拟机补上。
客户机是最小 initramfs + 宿主内核（TCG，无 KVM），**里面没有 `fusermount3`**——这一点本身就是要验的。

| 阶段 | 做什么 | 盯的是什么 |
|---|---|---|
| 1 | `qzsfs create --size 128M`，Argon2id 256 MiB×3 | 生产参数在客户机里能跑通（不是 `mini-mkfs` 的捷径） |
| 2 | `mount --rw` + `status` | `/proc/mounts` 有 `qzsfs /mnt fuse rw`；`status` 报"挂载中"；`mounted` 由内核状态决定 |
| 3 | 32 MiB 顺序写 + 200 个小文件 + 改名/删除 | 走内核路径的读写；`md5` 与读出比对 |
| 4 | `qzsfs unmount` | **判据是 `/proc/mounts`**：摘掉了才算成功；会话文件同时被清 |
| 5 | 卸载后 `fsck` → 重挂 → 读回 | 干净；重挂后 `md5` 一致（落盘不是缓存幻觉） |
| 6 | `kill -9` 后端 | `status` 仍列出"内核里 1 个"死挂载；读它报 `ENOTCONN`；`fsck` 干净（不脏） |
| 7 | `umount -l` 死挂载 → 重挂 | 崩溃后能恢复服务，内容 `md5` 仍一致 |
| 8 | `cancel --all` | 0.2 s 级摘掉挂载点（`t0 mounted → t1 gone`）；收尾 `fsck` 干净 |

**已知限制**：TCG 下 32 MiB 写约 31 s（≈1 MB/s），脚本不跑 1 GiB；`deny_dump`（H3）只有单测
（客户机里我们是 root + `CAP_SYS_PTRACE`，`dumpable=0` 挡不住 root，验不出差别）；Windows 全段留 G2。

---

## 19. QZSBOX 工作台用例（2026-12-07 新增）

| 用例 | 位置 | 盯的是什么 |
|---|---|---|
| 口令帧走 fd | 手动（`qzsbox keygen --passphrase-fd=0` + 管道喂帧） | 两种写法（`--passphrase-fd=0` / `--passphrase-fd 0`）都认，帧格式与 `qzsfs` 完全一致 |
| 动词不上错窗口 | 手动（GUI 真点） | 标题/按钮是「生成密钥 · gui2.key」而不是「解锁」 |
| GUI 真点·生成密钥对 | Xvfb + xdotool | 小窗输口令 → 私钥落盘 → 面板底部三行（路径 / 指纹 / 下一步命令） |
| GUI 真点·导出公钥 | 同上 | 公钥两行进只读框（带「复制」），"最近一次动作"给指纹；**公钥来自 stdout、指纹来自 stderr**，两者不混 |
| GUI 真点·封装 | 同上 | 不弹小窗（只要收件人公钥）：填公钥/明文/输出 → 提示"已生成胶囊：…（339 B，明文 55 B）" |
| GUI 真点·开封 | 同上 | 弹小窗 → 输口令 → "认证通过 · 内容完整, 未做修改 (55 B)"；`cmp` 与原文**逐字节一致** |
| GUI 真点·检视 | 同上 | 字段表：格式/版本/分段/明文长度/胶囊大小/收件人指纹/临时公钥/来源 |
| GUI 真点·目标已存在 | 同上 | 不勾「覆盖」→ 状态栏红字拦下、**不弹小窗**（否则 CLI 先退，窗口成孤儿） |
| GUI 真点·源文件不存在 | 同上 | `export-pub` 指向不存在的私钥 → 状态栏拦下，不弹窗 |
| 口令零接触 | 代码审阅 + `cargo tree -p qzsfs-unlock` | `ui.rs` 里没有口令类型的变量；helper 不链 `qzsfs-core` / `qzsbox-crypto` |

| 进度条·封装 | Xvfb 真点（24 MiB） | 面板顶 `◔ 封装 3.9 s [13.8 MiB / 24.0 MiB]` 随块前进；跑着时四个动作按钮全灰 |
| 进度条·开封 | 同上 | `开封 21.7 s [4.4 MiB / 24.0 MiB]`；**KDF 段没有百分比**，只显示"进行中"（Argon2id 不可分） |
| 大文件往返 | `cmp` | 24 MiB：`seal` → `open` → `cmp` 逐字节一致（md5 `ac63c2f9…`） |
| 拖拽落点分类 | `qzsfs-gui` 单测（`drop_tests`） | `.qzsbox`/`.bin`→胶囊、`.pub`→收件人、① 空时其余→私钥、否则→明文 |

**已知未覆盖**：拖拽的自动化真拖（要一个真的 XDND 源，目前只有分类函数单测）、
> 1 GiB 胶囊的界面流畅度、Windows（G2）。

---

## 20. 1 GiB 写路径与打包用例（2026-12-07 新增）

| 用例 | 位置 | 盯的是什么 |
|---|---|---|
| `put` 1 GiB 单文件 | `qzsfs put`（release，2 GiB 卷） | 19.0 s（≈56 MiB/s）；进程峰值 RSS 258 MiB（不是"文件多大就吃多少内存"） |
| `cat` 1 GiB 回读 | `qzsfs cat` | 4.4 s，md5 与源文件一致 |
| `fsck` 1 GiB 卷 | `qzsfs fsck` | 0.7 s，262146 块、0 项问题 |
| 大文件进度 | `qzsfs put` stderr | 每 256 MiB 一行 `已写 N MiB / M MiB`，不再黑屏 |
| `seal/open --progress=jsonl` | `qzsbox` | 每块一行 `t=progress`、`done`、`total`；末条必是 100% |
| GUI 进度条 | Xvfb + xdotool（200 MB 封装） | 状态栏出现 `10.9 MiB / 190.7 MiB` → `33.2 MiB / 190.7 MiB` → "封装 完成" |
| 拖拽路由 | `cargo test -p qzsfs-gui` | 3 条：`.qzsbox` → 胶囊、`.pub` → 公钥、其余按"① 是否为空"分流 |
| 拖拽窗口级 | —（**决定不做自动化**） | 合成 XDND 源（python-xlib）目标能读 `XdndAware=5`，但 winit 不回 `XdndStatus`；再往下要么改 winit 内部、要么写一个真 Wayland 拖放源，成本远超收益。改为**人工验收一次**并留截图，代码路径由 `classify_drop` 单测兜底 |
| deb 打包 | `scripts/package-deb.sh --release` | 产物 37 MB；`dpkg-deb -x` 解包后 `qzsfs version` / `qzsbox version` 正常；`ldd` 只依赖 libc/libm/libgcc；`Depends: libc6 (>= 2.35), fuse3`（下限按 `objdump -T` 实测：qzsfs 2.34 / gui 2.35） |
| deb 拦截桩 | 同上 | GUI 二进制若是"没有 GUI"的桩，脚本直接失败 |
| AppImage 打包 | `scripts/package-appimage.sh --out …` | 产物 `QZFile-0.1.0-x86_64.AppImage`（50 MB）；AppRun/desktop/图标/六个二进制齐全，`ldd` 只到 libc/libgcc/libm |
| AppImage 实跑 | `APPIMAGE_EXTRACT_AND_RUN=1 ./QZFile-…AppImage` | 沙箱无 `/dev/fuse`，靠 runtime 的"解包再 exec"跑通；Xvfb :98 上起 `QZSFS 管理台` 全量界面 |
| AppImage 缺工具 | 把 `appimagetool` 移出 PATH | 脚本**明确失败**并给装法，不产空壳 |
| PKGBUILD 语法 | `bash -n packaging/PKGBUILD` | 通过 |
| PKGBUILD `package()` | `scripts/check-pkgbuild.sh` | 假 `$pkgdir` 里调一遍：六二进制全在且 755、README 在、GUI 不是桩、无 libfuse/libssl 误链 |
| makepkg 真跑 | —（未做） | 机器非 Arch；这一格只能留给 Arch 环境 |

**已知未覆盖**：真机 FUSE 的 1 GiB 吞吐、`makepkg -f` 真跑、Windows（G2）；窗口级拖放改为人工验收，不再列自动化待办。

---

## 21. 安全面 / 红线 / 契约用例（2026-12-07 新增，第六刀）

这些用例的共同点：**判据在脚本里，不在人眼里**。命令都能直接跑，输出以 `== PASS` 收尾。

| 用例 | 位置 | 盯的是什么 |
|---|---|---|
| 会话目录权限 | `scripts/security-check.sh` §2 | 0700；socket 0600 |
| 同用户可连（对照） | 同上 §3 | `ping` → `ready`，证明下一节不是"谁连都拒" |
| 跨用户拒绝 | 同上 §4 | `sudo -u nobody` → `DENIED 13`；逐层 `chmod 711` 后仍拒，排除"路径不可达"这个替代解释 |
| H3 禁 dump | 同上 §5 | 同机 `sleep` 的 maps 可读、后端的被拒 |
| 响应字段白名单 | 同上 §6 | `info` 体里无 `key/kek/dek/passphrase/secret/master` |
| 收尾不残留 | 同上 §7 | `cancel --all` 后后端退出、socket 消失 |
| GUI 依赖红线 | `scripts/policy-check.sh` §1 | 无 `reqwest/hyper/ureq/curl/isahc/attohttpc/self_update/rfd/webbrowser/tinyfiledialogs`；`image` 只许由 eframe 带入 |
| 小窗依赖红线 | 同上 §2 | `qzsfs-unlock` 不链 core/crypto/egui 插件 |
| 文件名规则唯一 | 同上 §3 | GUI 源码无 `Regex` |
| 无 URL 字面量 | 同上 §4 | 三个二进制里搜不到 `http(s)://` |
| 真 GUI 二进制 | 同上 §5 | `target/debug/qzsfs-gui` 不是桩（防被 `--workspace` 覆盖） |
| 命令/事件 golden | `cargo test -p qzsfs-control --test contract` | 逐字节；改格式不改测试就红 |
| 分帧与残帧 | 同上 | 半包重组、粘包拆分、残帧报错、坏 JSON 报错、未知事件报错、EOF → `None` |
| 行长度上限 | 同上 | >64 KiB 一行 → `InvalidData`（对端不发换行也喂不满后端） |
| porcelain 键集 | `cargo test -p qzsfs-cli --test cli info_porcelain` | 恰好 18 个键、无重复、无空值 |
| porcelain 无密钥字样 | 同上 | 输出里无 `passphrase/kek/dek/secret/master_key/slot_key` |
| QEMU 64 MiB 往返 | `scripts/qemu-smoke.sh` | 192 MiB 卷、64 MiB 文件，真内核读写 + 重挂 md5 一致 |
| QEMU 偏移写 | 同上 §3b | 往 24–31 MiB 写 8 MiB 随机数据、读回比对一致，整份 md5 再供重挂比对 |
| QEMU 全流程耗时 | 同上 | 8 阶段 99 s（TCG，无 KVM） |

## 20a. 会话/桌面环境实测（2026-12）

无 GPU 的沙箱里逐个换合成器跑同一份 `target/debug/qzsfs-gui`，判据是"界面完整出现 + 中文字形正常 + 持续出帧无错"。

| 环境 | 起法 | 结果 |
|---|---|---|
| X11（Xvfb + openbox） | `Xvfb :98` + `openbox`，`DISPLAY=:98` | ✅ 1080×720，解锁、改口令、QZSBOX 面板全流程真点通过 |
| Wayland / sway | `WLR_BACKENDS=headless WLR_RENDERER=pixman sway --unsupported-gpu`，`1280×800` 虚拟输出；客户端 `WINIT_UNIX_BACKEND=wayland LIBGL_ALWAYS_SOFTWARE=1` | ✅ `grim` 截图，界面与 X11 一致（中文正常、布局无错位） |
| GNOME（mutter 42） | `dbus-run-session mutter --headless --wayland --no-x11 --virtual-monitor 1280x800 --wayland-display wayland-mutter` | ✅ 客户端存活 12 s，`WAYLAND_DEBUG=1` 里 `wl_surface@N.attach(wl_buffer)+commit` 连续出帧，无 error/panic |
| KDE（KWin virtual） | `kwin_wayland --virtual`（Plasma 5.24 virtual 后端） | ⚠️ 本沙箱跑不了，原因与本项目无关：容器禁止执行带 capability 的二进制（`cap_sys_resource=ep`），execve 直接 `Operation not permitted`；去掉 cap 后 Qt 私有 QPA 插件初始化失败 |

**说明两件事**：
- mutter 42 没有 `wlr-screencopy`（GNOME 46 才加），所以 GNOME 那格拿不到截图，只能靠协议帧日志证明"真的在渲染"，不靠"进程没崩"。
- 这四个环境走的是**同一条** EGL/GLES 客户端路径（eframe+glow，无 GTK/Qt 依赖），差异只在窗口装饰与缩放策略；所以"能不能跑"对 DE 不敏感，对"有没有 GL 和 XDG-Shell"敏感。

**已知未覆盖**：XDND 窗口级真拖（合成源仍让 winit 不回 `XdndStatus`）、cargo-fuzz 覆盖引导（现为确定性畸形输入烟测）、Windows 全段。

**已关闭的一条**："三种 transport 跑同一套契约测试"不再成立——v1 只有一个 transport：
Linux 走 AF_UNIX socket（已验），Windows 走命名管道（2026-12-07 G2b 已验：命名管道往返单测 + 真机 `control-only → status → cancel → unmount`），stdio 被裁掉。
理由与口径见 [控制通道 v1](控制通道-v1.md) §1。

