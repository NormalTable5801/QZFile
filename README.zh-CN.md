# QZFile

[![ci](https://github.com/NormalTable5801/QZFile/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NormalTable5801/QZFile/actions/workflows/ci.yml)
[![license: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![rust 1.98](https://img.shields.io/badge/rust-1.98-orange.svg?logo=rust)](rust-toolchain.toml)
[![platform: Windows 11 | Linux](https://img.shields.io/badge/platform-Windows%2011%20%7C%20Linux%20FUSE3-lightgrey.svg)](#平台)
[![version 0.1.0](https://img.shields.io/badge/version-0.1.0-blue.svg)](CHANGELOG.md)

[English](README.md) | **简体中文**

> [!CAUTION]
> **未经安全审计，不适用于生产环境。** 尚无独立第三方审计。不要存放无法承受丢失的数据，也不要把它作为唯一副本。

本地加密存储工具集：把数据装进一个文件，用口令或密钥打开，Windows 与 Linux 各有原生实现。我们写的代码不联网、不驻留、不依赖云端；我们加载的第三方组件不在这个承诺范围内。

> 由对计算机有浓厚兴趣的强迫症患者开发。计算机的世界做不到绝对安全，但在通往安全的路上，就足够了。


## 目录

- [这是什么](#这是什么)
- [现状](#现状)
- [安全边界](#安全边界)
- [平台](#平台)
- [构建](#构建)
- [快速开始](#快速开始)
- [仓库结构](#仓库结构)
- [文档](#文档)
- [开发与验收](#开发与验收)
- [许可](#许可)
- [参与](#参与)

## 这是什么

两个独立工具，共用一套密码学纪律，**不共享磁盘格式**——一个是可挂载的卷，一个是一次性拆的信封。

| 成员 | 干什么 | 载体（靠 magic 区分） |
|---|---|---|
| **QZSFS** — QZSafeFileSystem | 把目录装进单个加密卷，挂载后按普通文件系统读写 | `.bin` / `QZSFSBIN` |
| **QZSBOX** | 把单个文件封成信封，只有收件人私钥能开 | `.bin` / `QZSBOX01` |

共用的是四条硬纪律：单一 profile（无兼容开关）、语义零降级、未知即拒绝、不自行实现任何密码原语。设计只保留一个方向：为了干净可以砍功能，不为生态做妥协。

![QZSFS 块级结构：沿镜像块地址轴依次是超级块、Journal、inode 表、Nonce 区、Tag 区与 Data 区；一个数据块的密文、nonce、tag 落在三处；文件按 目录项 → inode → extent → 数据块 找到自己的块](src/QZSFS-Block-Level-Layout-CN.png)

*8 GiB 镜像的块级结构。一个数据块的密文、nonce、tag 落在三个不同的区，文件靠 目录项 → inode → extent → 数据块 这条链找到自己的块；字节级规则见 [QZSFS SPEC](docs/SPEC.md)。*

## 现状

版本 `0.1.0`，以 **GPL-3.0-or-later** 开源（[LICENSE](LICENSE)）。设计已冻结（QZSFS v0.8 / QZSBOX v0.6 / 两份字节级 SPEC v0.1），实现按 [开工计划](docs/KICKOFF-PLAN.md) 推进。

| 成员 | 状态 | 可用命令 |
|---|---|---|
| QZSBOX | **可用** | `keygen` `export-pub` `seal` `open` `inspect` |
| QZSFS | **可用** | `create` `passwd` `info` `ls` `cat` `stat` `put` `mkdir` `rm` `rmdir` `mv` `truncate` `recover` `fsck` `doctor` `bench` `mount` `unmount` `status` `cancel` `destroy` |
| GUI | **可用**（`--features gui`） | 建卷 / 挂载 / 体检 / 改密 / QZSBOX 工作台 / 拖放导入 |

双挂载后端都在真机上验收过：Windows WinFsp（盘符 + 1 GiB 读写）、Linux FUSE3（挂载点，另用 QEMU 真内核补跑过一轮冒烟）。`cargo test --workspace` 在 Windows 上 242 条通过、4 条忽略（需真机挂载的 `#[ignore]` 用例）。

**已知未实现**，会明确拒绝或直接报错，不假装支持：

- `rekey`、`lease break`、`fsck -y`
- 整镜像回滚检测（格式里留了 `epoch` / `mount_count` 字段，宿主侧比对没写）
- 跨机写的租约（布局里留了租约块，holder / 心跳 / 接管没有）
- 单目录多级 B+tree——现状是单层多块，一个目录最多 255 块（≈ 1 MiB 目录项）
- `mlock` / `SeLockMemoryPrivilege` 内存页锁定

每次真跑的判据与数字不单独存档，看 `git log`。

## 安全边界

**承诺**：内容机密性 + 完整性。

- 数据：AES-256-GCM 块层；文件名用 AES-256-SIV 确定性加密，查找键先做 ASCII 折叠再加密（大小写不敏感落在这里）
- 位置绑定：块 AAD = `block_id ‖ class`，目录项额外绑 `parent_inode ‖ dir_generation`——换块号、换类别、把条目搬到别的目录都解不开
- 拒绝口径：未知版本、未定义 feature 位、非零保留位、`capsule_type=2`，一律拒绝，没有"宽容读"分支
- 口令：不写成命令行参数（会进 `ps` 与 shell 历史），只走 `--passphrase-fd` / `--passphrase-file` / 环境变量；GUI 里没有口令输入框，一律 spawn 独立 `qzsfs-unlock`，两个子进程之间只连一根管道

**不承诺**：

- **来源认证**。QZSBOX v1 只做机密性，**不签名**：能打开只说明内容完整、未被篡改，不说明是谁发的。冒名投递、公钥被换，技术上没有对策，只能带外核对指纹
- **抗回滚**。整镜像被换成旧副本，目前检测不到
- **抗勒索 / 抗删除**。没有第二份副本；`destroy` 清空密钥槽后数据不可恢复
- **隐藏卷**（deniable）。一期不做，也不预留格式位
- **平台等价**。防截屏只在 Windows 且只挡口令小窗；禁 dump 在 Linux 是 `Applied`，Windows 只到 `Mitigated`

14 条威胁的对策、落点、当前状态见 [威胁模型](docs/THREAT-MODEL.md)。

## 平台

| 平台 | 挂载后端 | 形态 | 验收 |
|---|---|---|---|
| Windows 11 22H2+ | WinFsp 2.x | 盘符（如 `Q:`） | 真机 W1–W10 |
| Ubuntu 22.04+ | FUSE3 | 挂载点 | 真机 + QEMU 真内核 |
| Arch / KDE Plasma 6 | FUSE3 | 挂载点 | 参考平台，同源 |

GUI 是 egui/eframe + OpenGL（无 GPU 时靠 llvmpipe 软渲染），X11 / Wayland 都编进去了。**中文字体不内嵌**（省 20 MB），运行时按 `NotoSansCJK` → `wqy-microhei` → `DejaVuSans` 找；都没有仍能开窗，但中文显示成方框，日志里留痕。

## 构建

前置：Rust **1.98**（`rust-toolchain.toml` 固定，edition 2024）。

Windows 另需 **msvc 三元组 + WinFsp 运行时**。三元组要敲两条，少一条会在仓库外炸：

```powershell
rustup set default-host x86_64-pc-windows-msvc   # 影响将来安装的工具链
rustup default 1.98.0                            # 影响当前默认工具链
```

Linux 需 `fuse3`（`libfuse3-dev`）；跑 GUI 再加中文字体：`fonts-noto-cjk`（Debian 系）/ `noto-fonts-cjk`（Arch）。

```bash
cargo build --release -p qzsfs-cli -p qzsbox-cli -p qzsfs-mkfs
cargo build --release -p qzsfs-gui --features gui    # GUI 必须带 feature
```

两条顺序上的坑：

- **先测试，最后编 GUI**。`cargo test --workspace` 会构建不带 `gui` 的 bin target，把上一步的 exe 覆盖成约 129 KB 的桩（桩双击会弹框说"没有编译 GUI"，不静默闪退）
- 换行与编码转换由 `.gitattributes` 全局禁止（`* -text`），别改 `core.autocrlf`

打包：`scripts/package-zip.ps1`（Windows）、`scripts/package-deb.sh`、`scripts/package-appimage.sh`、`packaging/PKGBUILD`（Arch）。这几个脚本把本地构建打成 zip / deb / AppImage / Arch 包；转给别人时须按[许可](#许可)同时提供对应源码。

项目不发布二进制，也不发布到 crates.io（workspace 全部 `publish = false`）：从源码构建，或用上面这几个脚本打成 deb / PKGBUILD / zip 再装。

## 快速开始

QZSFS——建卷、挂载、体检：

```bash
qzsfs create  vault.bin --size 8G          # 默认 8 GiB；64 MiB–16 TiB，4 KiB 对齐
qzsfs mount   vault.bin --rw               # 不写挂载点：挂到临时目录，卸载后自清
qzsfs mount   vault.bin /mnt/vault --rw    # Linux：指定路径（不存在会替你建）
qzsfs mount   vault.bin Q: --rw            # Windows：指定盘符（不写则自动挑一个空闲的）
qzsfs status                               # 当前挂着的卷（含控制会话）
qzsfs unmount /mnt/vault                   # 或 Q:；Ctrl-C 同样走这条收尾路径，别用 kill
qzsfs fsck    vault.bin                    # 只读一致性扫描，有问题退出码 6
```

QZSBOX——两把钥匙，一个信封：

```bash
qzsbox keygen     --out me.key                      # 生成身份（X25519 + Ed25519）
qzsbox export-pub --key me.key                      # 把公钥交给对方
qzsbox seal       --to peer.pub --in secret.zip --out secret.bin
qzsbox open       --key me.key --in secret.bin --out secret.zip
qzsbox inspect    secret.bin                        # 不解密看头：收件人指纹、大小、块数
```

口令三种给法，**不接受命令行明文**：`--passphrase-fd <n>`（读一帧 `[u32 LE len][bytes]`）、`--passphrase-file <文件>`（取首行）、环境变量 `QZSFS_PASSPHRASE` / `QZSBOX_PASSPHRASE`。完整命令面见 `qzsfs help` / `qzsbox help`；退出码 0–9 与 errno 映射见 [错误码表](docs/ERRORS.md)。

## 仓库结构

```
crates/
  qzsfs-format/    磁盘结构、序列化、边界检查访问器、版本升级
  qzsfs-crypto/    KDF、AEAD、SIV、HKDF、密钥槽、zeroize
  qzsfs-device/    BlockDevice trait：文件镜像 / 内存 / 只读包装
  qzsfs-journal/   WAL 写入、提交、重放、checkpoint
  qzsfs-core/      路径解析、inode、目录块、extent、分配器、缓存、fsck
  qzsfs-fuse/      Linux FUSE3 后端（cfg(unix)）
  qzsfs-winfsp/    Windows WinFsp 后端（cfg(windows)）
  qzsfs-control/   控制通道：AF_UNIX / 命名管道
  qzsfs-cli/       qzsfs 命令行
  qzsfs-mkfs/      确定性建卷（测试与 golden 专用）
  qzsfs-testkit/   测试用的临时卷夹具（仅开发，不分发）
  qzsfs-gui/       egui 前端（--features gui）
  qzsfs-unlock/    独立口令小窗（GUI 唯一的口令入口）
  qz-cli-support/  argv 公共外壳（全仓唯一一处读进程参数）
  qzsbox-format/   qzsbox-core/   qzsbox-cli/
docs/              设计文档（16 份，见下）
scripts/           门禁、验收、打包、冒烟
packaging/         PKGBUILD
src/               README 插图（块级结构，中英各一份）
```

17 个 crate，按 [QZSFS §9](docs/QZSFS-DESIGN.md) / [QZSBOX §9](docs/QZSBOX-DESIGN.md) 的边界划分：core 不认识操作系统，两个后端只做协议翻译。

## 文档

| 文件 | 内容 |
|---|---|
| [项目大纲](docs/PROJECT-OUTLINE.md) | 定位、精神、家族结构、边界账 |
| [QZSFS 方案设计](docs/QZSFS-DESIGN.md) | 磁盘格式、密钥层级、Strict Profile、里程碑与验收 |
| [QZSBOX 方案设计](docs/QZSBOX-DESIGN.md) | 胶囊格式、加密流程、v1 不做签名的能力边界 |
| [QZSFS 字节级 SPEC](docs/SPEC.md) | 常量、布局、超级块、密钥槽、块层、inode、journal、挂载顺序 |
| [QZSBOX 字节级 SPEC](docs/QZSBOX-SPEC.md) | 胶囊布局、头与槽、Meta/Body、密钥派生、解析顺序 |
| [威胁模型](docs/THREAT-MODEL.md) | 攻击者模型、四张账、泄露面、威胁 → 落点 → 状态 |
| [错误码表](docs/ERRORS.md) | 家族退出码 0–9、errno 映射、控制协议、文案规则 |
| [测试计划](docs/TEST-PLAN.md) | 六层与运行位置、向量与 golden 登记、篡改矩阵、欠账 |
| [开工计划](docs/KICKOFF-PLAN.md) | 阶段顺序与理由、待决项、负向验收 |
| [UI 技术选型评估](docs/UI-ASSESSMENT.md) | 运行形态、安全不变量 I1–I6、控制协议 |
| [控制通道 v1](docs/CONTROL-CHANNEL-V1.md) | 一行一条 JSON 的协议、会话目录、状态机 |
| [双系统开发](docs/DUAL-PLATFORM.md) | 每阶段在哪边做、代码怎么流、日常命令、六个坑 |
| [依赖与环境清单](docs/DEPENDENCIES.md) | 工具链、系统依赖、crate 白名单、协作规则 |
| [WINFSP](docs/WINFSP.md) | Windows 后端实现、W1–W10 验收记录、许可结构 |
| [性能](docs/PERF.md) | 基准口径与实测数字 |
| [用语表](docs/GLOSSARY.md) | `docs/` 使用的英文用词，以及两条行文规则 |

社区与合规文件：`CONTRIBUTING.md`（贡献流程与门禁）、`SECURITY.md`（漏洞披露与不在范围内的威胁）、`CHANGELOG.md`（版本记录）、`THIRD-PARTY-NOTICES.md` + `LICENSES/`（第三方许可）。

## 开发与验收

```bash
scripts/gate.sh                                # Linux：fmt + clippy + test + deny
pwsh scripts/gate.ps1                          # Windows：同一条命令，CI 也调它
scripts/gate.sh --with-golden --with-scale     # 再加 8 GiB 整镜像 golden + 10 万文件规模
```

测试分六层：单元 / golden 向量 / 真挂载语义 / 崩溃注入 / 性能 / 威胁覆盖。每层跑在哪台机器、判据是什么，见 [测试计划](docs/TEST-PLAN.md)。

还有几条不可用 `cargo test` 替代的人工验收，脚本在 `scripts/`：`mount-readonly-smoke.sh`、`mount-rw-smoke.sh`（Linux 真挂载）、`qemu-smoke.sh`（QEMU 真内核，补 `/dev/fuse`）、`crash-200.sh` / `crash-smoke.ps1`（进程强杀 200 次）、`scripts/powercut/`（QEMU 整机 `kill -9` 200 轮：`prepare.sh` + `run.py`）、`security-check.sh` / `.ps1`、`policy-check.sh`、`bench.sh`。

一条纪律：**CI 绿 ≠ 两端一致**。跨平台结论只能由两端各跑一遍再比对得出，见 [双系统开发](docs/DUAL-PLATFORM.md)。

## 许可

**GPL-3.0-or-later**：全文在 [LICENSE](LICENSE)，源码文件逐个带 SPDX 头（`GPL-3.0-or-later`）。可以自由使用、修改、再分发，商用也不受限；分发时须以同一许可提供对应源码，且不得附加额外限制。

有一处必须说清的区别：**Windows 构建产物作为一个整体落在 GPL-3.0（v3）**。原因不是 WinFsp 本体——那是运行时前置依赖，不随包分发，本体是 GPLv3 + FLOSS 例外；而是 `winfsp` / `winfsp-sys` 两个 Rust 绑定本身是 GPL-3.0，被静态链进 exe。所以把 Windows 构建产物交给别人时，同一 commit 的源码归档要一并提供。Linux / Arch 构建产物不含这两个 crate，就是纯 or-later。

- 第三方组件清单、GPL 义务的落点、Windows 构建产物为什么是 v3：[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
- 内置字体的许可原文（Hack / Noto Emoji / Ubuntu Light / emoji-icon-font）：[LICENSES/](LICENSES/)，随二进制分发时须一并保留
- 安全策略与漏洞披露渠道：[SECURITY.md](SECURITY.md)

**没有担保，也未经过第三方安全审计。** 格式与测试做得再细，"没人攻破过"也不等于"被密码学者审过"——别把丢了就回不来的数据放进去。

## 参与

仓库在 [NormalTable5801/QZFile](https://github.com/NormalTable5801/QZFile)。欢迎 issue 与 PR，也欢迎只来挑设计文档的错。开工前请读 [CONTRIBUTING.md](CONTRIBUTING.md)：

- 纪律不谈判：单一 profile、语义零降级、未知即拒绝、不自行实现密码原语
- `unsafe_code = "deny"` 与 clippy 的 `unwrap_used` / `expect_used` / `panic` 是基线，需要 `unsafe` 的改动先开 issue
- 门禁只有一条命令：`scripts/gate.sh`（Windows 是 `pwsh scripts/gate.ps1`），CI 跑的就是它
- 分支：`dev` 是集成线（日常开发都落这里，通常领先 `main`，不保证稳定），`main` 是稳定线（只放发版与热修）；**PR 请对 `dev` 提**
- 新增依赖 = 一次 review，要同时改 `docs/DEPENDENCIES.md` §3、`deny.toml`、`THIRD-PARTY-NOTICES.md`

安全问题是例外：**不要**开公开 issue，按 [SECURITY.md](SECURITY.md) 走私密渠道。版本变化见 [CHANGELOG.md](CHANGELOG.md)。

v0.1.0 的设计、实现与验收由作者完成。此后由维护者维护与决策，外部贡献走同一套门禁，不因为是外部来的而放宽或收紧。
