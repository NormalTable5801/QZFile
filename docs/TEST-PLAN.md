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
| **L3** | 挂载语义（FUSE / WinFsp、POSIX、10 万文件） | Linux 真机 主 / Windows 真机 | 手动脚本 | ◐ Linux 已跑；WinFsp W1–W10 已跑 9 条（含 1 GiB），只剩 W4（`docs/WINFSP.md` §5） |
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

**纪律**：向量由 `qzsbox-tests` / `qzsfs-tests` 引用实现跑，**不复制常量到实现里**；任何一条向量改动都要能回答"从哪一版规范来的"。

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

**Windows 挂载（L3，已真跑）**：`crates/qzsfs-winfsp` 实现了 `FileSystemContext`，`crates/qzsfs-winfsp/tests/mount_smoke.rs`（3 条 `#[ignore]` + 1 条普通用例）2026-12-06 在本机 WinFsp 2.x 上真挂载通过，2026-12-07 补跑 **1 GiB**：建目录、写 32 MiB 读回逐字节一致、**写 1 GiB（1.5 GiB 卷）读回逐 MiB 一致**、改名覆盖、删除打开中的文件（`set_delete` + `cleanup`）、git init/add/commit（无 `index.lock` 残留）、强杀挂载进程后 `open_rw` 自动重放 + `fsck` 干净、错口令不挂载。release 下 32 MiB 写 3.8 MiB/s、读 181 MiB/s；**1 GiB 写 2317.7 s（0.44 MiB/s）、读 5.6 s**——写吞吐随体积严重退化，已记到 `docs/WINFSP.md` §7-4，本轮不修。第一次真挂载踩出两个坑并已修：手写安全描述符被 Windows 判 1338（改 SDDL 生成、owner 不能空）；`set_delete` 未实现导致错误 1（trait 默认返回 `STATUS_INVALID_DEVICE_REQUEST`）。**仍未跑**：W4（VS Code 保存）与 Explorer 复制 1 GiB 的人工观察，见 `docs/WINFSP.md` §5。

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
| `pjdfstest` | ≥90% 通过 | Linux（FUSE 挂载点） |
| 10 万文件卷 | `ls` / `cat` / `readdir` 正确；密文序 | Linux |
| Explorer 复制 1 GiB | 不卡死、无残留 | Windows |
| 两端结果比对 | 规范化后 `diff` 为空 | 两端 |

`EBUSY`、大小写、时间戳这三类差异最容易让"一端过、一端不过"，判据必须写在用例里，不能靠人记（双系统开发 §6）。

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
