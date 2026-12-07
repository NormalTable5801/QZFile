# QZFile

> 本项目由对计算机有浓厚兴趣的强迫症患者（**真**）开发，计算机的世界虽然做不到绝对安全，但是在通往安全的路上，就足够了。

个人开发组的安全存储项目。编制是一个人，标准是一个组：不追求生态与兼容，宁可为了干净砍功能。

整个项目只回答一个问题：**数据离开你的控制之后，还剩下什么可以被利用？**

## 成员

| 成员 | 是什么 | 载体（靠 magic 区分） |
|---|---|---|
| **QZSFS** — QZSafeFileSystem | 可挂载的加密文件系统，单文件镜像 | `.bin` / `QZSFSBIN` |
| **QZSBOX** | 公钥信封，熟人之间的机密传输 | `.bin` / `QZSBOX01` |

## 状态

**设计冻结完成；QZSBOX 一侧已经能用了。** 五份设计文档已定稿；先做什么、为什么是这个顺序，见 [开工计划](docs/开工计划.md)。

- 已完成：阶段 0–2——workspace 骨架（15 个 crate）、两平台 CI、lint 基线；QZSFS 与 QZSBOX 两份字节级 SPEC、威胁模型、测试计划；格式层三条 golden 向量
- 已完成：阶段 3 QZSBOX（M1–M3）——密码层（X25519 / HKDF / XChaCha20-Poly1305 / Argon2id）、流式 `seal/open/inspect`、`qzsbox` 命令行（keygen / export-pub / seal / open / inspect）；7 条 RFC 向量 + 192 B 整段 golden
- 已完成：阶段 4 M1——QZSFS 加密层（Argon2id 密钥槽、AES-256-GCM 块层、AES-SIV 文件名、超级块封装）与 `mini-mkfs` 确定性建卷；空卷 8 GiB 整镜像 golden 落地，四条 golden 齐了；`cargo test --workspace` 117 条全绿
- 已完成：阶段 5 M2 只读路径——`qzsfs-core` 开卷（A/B 超级块选择、8 槽解锁、布局比对、脏卷拒挂）、inode / 目录 / extent / 文件读取、`fsck -n` 只读一致性扫描（含 extent 覆盖连续性、`size`/块数一致性）、`statfs`；`qzsfs` 命令行 `info/ls/cat/stat/fsck`（`ls -l` 长格式：类型+权限/大小/inode/名字）、写命令 `put/mkdir/rm/rmdir/mv/truncate`（大文件按 512 KiB 分块事务写入）（`mv` 支持整棵目录，目录支持到 255 块）；`qzsfs-fuse` 前端（只读与 `--rw` 可写；`Tree` 翻译层已测，真实挂载已用 QEMU 客户机内核 5.15 + `fuse3` 跑通两个冒烟脚本，`QZSFS_BIN_DIR` 可指向预编二进制）；10 万文件卷建卷/列目录/读文件/`fsck` 全绿；`cargo test --workspace` 188 条全绿
- 已完成：M3 第一步 `qzsfs-journal` 帧层（4224 B 编解码、HMAC 先验、只重放已提交事务）
- 已完成：**M3 写路径**——连续块分配器 + 写事务（journal → home → 超级块，三段各自 fsync）、`put_file`（inline / extent 叶两种布局）、`recover` 重放已提交事务、脏卷拒挂；`qzsfs put`；`epoch` 定为"不进块 AAD"（SPEC §5.1 已改），8 GiB golden 重算
- 进行中：真实挂载验收（需有 `/dev/fuse` 的 Linux 主机跑两个冒烟脚本）；目录 extent 树、目录 rename、块级增量写与缓存层（M4）
- 语言与构建：Rust 单 workspace，双挂载后端（WinFsp / FUSE3），GUI 为 egui
- 平台：Windows 11 22H2+ / Ubuntu Desktop 22.04+ / KDE Plasma 6（Arch），三条平等实现
- 纪律：单一 profile、语义零降级、未知即拒绝、不自行实现任何密码原语

## 文档

| 文件 | 内容 |
|---|---|
| [项目大纲](docs/项目大纲.md) | 定位、精神、家族结构、边界账、待确认项 |
| [QZSFS 方案设计](docs/QZSFS-方案设计.md) | 磁盘格式、密钥层级、Strict Profile、里程碑与验收 |
| [QZSBOX 方案设计](docs/QZSBOX-方案设计.md) | 胶囊格式、加密流程、v1 不做签名的能力边界 |
| [UI 技术选型评估](docs/UI-技术选型评估.md) | 运行形态、安全不变量 I1–I6、控制协议 |
| [依赖与环境清单](docs/依赖与环境清单.md) | 工具链、系统依赖、crate 白名单、双系统协作规则 |
| [开工计划](docs/开工计划.md) | 阶段顺序与理由、M0 待决 8 项、环境现状、第一周日程、负向验收 |
| [QZSFS 字节级 SPEC](docs/SPEC.md) | 常量、布局、超级块、密钥槽、块层、inode、journal、挂载顺序 |
| [QZSBOX 字节级 SPEC](docs/QZSBOX-SPEC.md) | 胶囊布局、头与槽、Meta/Body、密钥派生、私钥文件、解析顺序 |
| [威胁模型](docs/THREAT-MODEL.md) | 攻击者模型、四张账、泄露面总表、威胁→落点→状态、QZSBOX 来源认证全文 |
| [错误码表](docs/ERRORS.md) | 家族退出码 0–9、errno 映射、控制协议、文案规则 |
| [双系统开发手册](docs/双系统开发.md) | 每阶段在哪边做、代码怎么流、日常命令、六个坑、Linux 首次五步 |
| [测试计划](docs/TEST-PLAN.md) | 六层与运行位置、向量与 golden 登记、负向矩阵、篡改矩阵、威胁覆盖、欠账 |

## 开始

环境准备见 [依赖与环境清单](docs/依赖与环境清单.md)。门禁一条命令：

```bash
scripts/gate.sh --with-golden --with-scale   # fmt / clippy / test / deny + 8 GiB golden + 10 万文件规模
```

两处容易踩的：

- Windows 侧 `winfsp-sys` 只接受 `msvc` / `gnullvm` 三元组，classic `windows-gnu` 会在 build 时 panic
- 仓库不写死三元组（`rust-toolchain.toml` 只写 `channel`），所以 Windows 侧要执行 **两条**，少一条都会在仓库外炸：
  ```powershell
  rustup set default-host x86_64-pc-windows-msvc   # 影响将来安装的工具链
  rustup default 1.98.0                            # 影响当前默认工具链（只做上一条不够）
  ```
  只做第一条时，`rustc -vV` 仍报 `host: x86_64-pc-windows-gnu`——因为默认工具链是 `stable-x86_64-pc-windows-gnu`，`set default-host` 不会改它。仓库内有 `rust-toolchain.toml` 所以 `cargo build` 正常，但任何仓库外的工程（含 CI 探针、剪贴板里的临时项目）都会 panic。
- 换行与文本模式转换由 `.gitattributes` 全局禁止，勿改 `core.autocrlf`

## 目录

```
docs/                     # 设计文档（两份字节级 SPEC、威胁模型、测试计划）
crates/                   # 15 个 crate，按 QZSFS §9 / QZSBOX §9 划分（含测试专用 qzsfs-mkfs）
.github/workflows/ci.yml  # 两平台空跑：ubuntu-22.04 + windows-2022
```

## 公开范围与许可

**本项目仅个人学习与自用：不对外分发、不公开源码、不发布任何二进制**（不发 zip / MSI / PKGBUILD / deb / 安装包）。
实现代码暂不公开；格式 SPEC 与测试向量可按 QZSBOX §1 对外发布，用于审计与互操作——**公开规范不等于开源实现**。

将来若要开源，再单独讨论；届时 GPL-3.0 依赖（`winfsp` / `winfsp-sys`）本就兼容，补 LICENSE 与第三方许可声明即可。
在此之前唯一要守的：**不发二进制、不上架、不随包分发**。

Windows 侧的许可结构（两层，别混）：

- 对 **WinFsp 本体**是间接调用——只在运行时 delay-load 它提供的 DLL，不链接、不随包分发；本体 GPLv3 + FLOSS 例外不传染本项目代码；
- **`winfsp` / `winfsp-sys` 两个 Rust 绑定是 GPL-3.0**，静态链进 Windows 产物。因此"只在 Windows 上间接调用 WinFsp"并不等于绕开 GPL——只是不发布，就不需要处理。细节见 `docs/WINFSP.md` §6。
