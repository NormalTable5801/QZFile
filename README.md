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

- 已完成：**GUI 逻辑整改（2026-12-08）**——先把界面按"用户会怎么用"过了一遍，22 条问题里挑出会真出事的那批改掉：一个窗口只盯一个挂载会话（别的卷还挂着时「挂载」灰掉并写明是谁占着——以前会直接用新记录覆盖旧的，盘还挂着、GUI 却没了卸载入口）；体检结论跟着卷走（记路径不记"当前选中"，切卷不串台），卷挂着时禁点体检并说明"先卸载"；解锁只管看体摘要，体检 / 改口令不再藏在"已解锁"后面要人输两遍口令；改口令成功只在没挂载时才退回"未解锁"，挂着就明说"当前挂载仍在用旧口令"（以前无条件置灰，左栏说"已挂载"、详情说"未解锁"）；开封补上"输出已存在"的前置拦截（不然小窗先要口令、输完才报冲突）；拖入按文件头 8 字节 magic 分流——`QZSFSBIN` 进左栏当卷打开、`QZSBOX01` 进开封与检视，`D:\vault.bin` 这种建卷提示自己的后缀不再被当胶囊；同一个镜像重复打开只选中原来那一行；路径一律先 `canonicalize` 再比，相对路径不再把挂着的卷说成"未解锁"、也不再把本窗口的会话说成"外部"；公钥只对导出它的那把私钥显示、检视字段表只对刚读的那个文件显示；换卷重置挂载点与"读写"（不再沿用上一个卷的 `Q:`）；顶栏提示 4 s（成功）/ 12 s（失败）自己撤掉；日志只留最近 500 条。门禁：`cargo fmt --all --check`、`cargo clippy -p qzsfs-gui --features gui --all-targets`、`cargo test -p qzsfs-gui --features gui`（13 条）全绿；窗口级真点没重跑
- 已完成：**GUI 文案整改（2026-12-08）**——egui 没有样式层，字得自己承担信息，于是把 `qzsfs-gui` 的界面文字按"每行只服务当前操作"重写了一遍：删掉顶栏那条里程碑串（`G1：建卷 / 看头 / …（控制通道 v1）`）、QZSBOX 面板里与顶栏重复的进度行、`①②③④` 折叠头的编号与括号里的实现说明；"GUI 不接触口令字节"这类实现解释从 5 处悬停收敛成一句"弹小窗输口令"；未挂载时那个"关闭小窗"正名为"中止"（它收的是子进程，没有窗可关）；`已解锁只是看过体摘要` 改成 `挂载要再输一次口令`。铁律 3 的等价命令回显一条没动，`--force` 只是从勾选框标签挪进悬停。口径写进 [UI §6.2](docs/UI-技术选型评估.md)。门禁：`cargo fmt --all --check`、`cargo clippy -p qzsfs-gui --features gui --all-targets`、`cargo test -p qzsfs-gui --features gui` 全绿；本轮只动文案与结构，窗口级真点没重跑
- 已完成：阶段 0–2——workspace 骨架（当时 15 个 crate，现 16 个：2026-12-08 删掉从未填充的 `qzsfs-tests` / `qzsbox-tests` 两个空壳）、两平台 CI、lint 基线；QZSFS 与 QZSBOX 两份字节级 SPEC、威胁模型、测试计划；格式层三条 golden 向量
- 已完成：阶段 3 QZSBOX（M1–M3）——密码层（X25519 / HKDF / XChaCha20-Poly1305 / Argon2id）、流式 `seal/open/inspect`、`qzsbox` 命令行（keygen / export-pub / seal / open / inspect）；7 条 RFC 向量 + 192 B 整段 golden
- 已完成：阶段 4 M1——QZSFS 加密层（Argon2id 密钥槽、AES-256-GCM 块层、AES-SIV 文件名、超级块封装）与 `mini-mkfs` 确定性建卷；空卷 8 GiB 整镜像 golden 落地，四条 golden 齐了；`cargo test --workspace` 117 条全绿
- 已完成：阶段 5 M2 只读路径——`qzsfs-core` 开卷（A/B 超级块选择、8 槽解锁、布局比对、脏卷拒挂）、inode / 目录 / extent / 文件读取、`fsck -n` 只读一致性扫描（含 extent 覆盖连续性、`size`/块数一致性）、`statfs`；`qzsfs` 命令行 `info/ls/cat/stat/fsck`（`ls -l` 长格式：类型+权限/大小/inode/名字）、写命令 `put/mkdir/rm/rmdir/mv/truncate`（大文件按 512 KiB 分块事务写入）（`mv` 支持整棵目录，目录支持到 255 块）；`qzsfs-fuse` 前端（只读与 `--rw` 可写；`Tree` 翻译层已测，真实挂载已用 QEMU 客户机内核 5.15 + `fuse3` 跑通两个冒烟脚本，`QZSFS_BIN_DIR` 可指向预编二进制）；10 万文件卷建卷/列目录/读文件/`fsck` 全绿；`cargo test --workspace` 188 条全绿
- 已完成：M3 第一步 `qzsfs-journal` 帧层（4224 B 编解码、HMAC 先验、只重放已提交事务）
- 已完成：**M3 写路径**——连续块分配器 + 写事务（journal → home → 超级块，三段各自 fsync）、`put_file`（inline / extent 叶两种布局）、`recover` 重放已提交事务、脏卷拒挂；`qzsfs put`；`epoch` 定为"不进块 AAD"（SPEC §5.1 已改），8 GiB golden 重算
- 已完成：**G2a = 口令通道跨平台（2026-12-07，第七刀）**——H4 的"只递句柄、不写字节"从 Unix 专属的 `UnixStream::pair()` 换成**匿名管道**（`os_pipe`：Unix 走 `pipe(2)`，Windows 走 `CreatePipe` 且句柄可继承），两个平台同一套代码，**下游三个二进制一行没改**：GUI 把管道读端塞成 CLI 的 stdin（`--passphrase-fd=0`）、写端塞成 `qzsfs-unlock` 的 stdout（`--fd=1`）。CLI 的 `open_pass_fd`、`qzsbox` 的 `passphrase`、helper 的 `write_to_fd` 全部去掉"只在 POSIX"的分支——Windows 上 fd 0 就是 stdin，也就是那条管道；`qzsfs-winfsp` 新增 `--passphrase-fd=0`（读一帧，优先级高于位置参数与环境变量），`qzsfs mount` 的编号转发在 Windows 上因此真正生效；`qzsfs-unlock` 补 Windows 中文字体（`simhei.ttf` / `msyh.ttc`），否则小窗中文全变方块。**Windows 侧实测**：`handshake_delivers_one_frame_between_helper_and_cli` 真跑通（helper 写一帧 → CLI 读一帧 → 解开卷 → `label=gui-test-vol`）；`qzsfs.exe mount --passphrase-fd=0` → winfsp 真挂上 `S:` → 写文件/建目录/写子文件 → 卸载 → `fsck` 0 问题（3 目录 4 文件）。同一天又做了 **G2b = 控制通道的命名管道**（见下一条）与 **H2 防截屏**（`qzsfs-unlock` 调 `SetWindowDisplayAffinity`，真机读回 `0x11`）。
- 已完成：**G2b = 控制通道的命名管道（2026-12-07，第八刀）**——控制通道的后端侧（`Shared`/`Session`/`serve`/`describe`）从 `qzsfs-fuse` 搬到 `qzsfs-control::session`：**那段逻辑一行不碰 FUSE**，两个后端共用，协议不会漂移。载体仍按平台分叉：Linux 保持 AF_UNIX（`security-check` 钉的 0700/0600 一个字没动），Windows 新写命名管道（`interprocess 2.4.11`，`\\.\pipe\qzsfs-<会话号>`；同名已存在即 `AddrInUse`，等于 Unix 的"先探活不抢"）。`qzsfs-winfsp` 接受 `--control[=目录] / --session-id / --events=jsonl / --control-only`，挂载成功后起会话，主循环等 `unmount`/`cancel`，**先把盘符摘掉再回 `bye`**（Windows 上 `is_mounted` 的判据是"盘符还能打开"，那边没有 `/proc/self/mountinfo`）；CLI 的 `mount` 去掉 `cfg!(unix)`，`status`/`cancel`/`unmount` 合成单份实现，兜底从 `fusermount3 -u` 换成 `net use X: /delete`；GUI 的 `MountJob::poll` 不再探测 socket 文件（Windows 上那只是管道名、`Path::exists()` 恒假），改成**读会话文件**再连——不改这一处，Windows 的 GUI 会永远停在"开卷中"。真机实测：`--control-only` → `status` 列出会话 → `cancel Q:` 收尾；`mount S:` → `status` 显示"挂载中" → `unmount S:` 盘符消失、进程退出；`mount_smoke --ignored` 四条全过（git 工作区 / 1 GiB / 32 MiB 往返 / 强杀恢复），**1 GiB 写 10.05 s（≈102 MiB/s）、读 5.63 s（≈182 MiB/s），之前记的 0.44 MiB/s 没有复现**。
- 已完成：**M4/M5**——FUSE 写回缓存与预读、分配器 hint、提交点修复（`crash-200` 连跑 200 次全绿）；Windows WinFsp 后端 + `Q:` 真挂载验收（W1–W3、W5–W10 已过，W2 的 1 GiB 写 ≈102 / 读 ≈182 MiB/s；只剩 W4 的 VS Code 保存要人手点一次，步骤见 [WINFSP §5.1](docs/WINFSP.md)）
- 已完成：**G0 控制通道 + GUI 真挂载（2026-12-07，第三刀）**——新 crate `qzsfs-control`（协议 v1 = 一行一条 JSON；会话目录 0700 / socket 0600，bind 冲突先探活不抢别人的）；`qzsfs-fuse` 增 `--control[=目录] / --control-only / --session-id / --events=jsonl`，`cancel`/`unmount` 会真去 `fusermount3 -u`，开卷前调 `harden::deny_dump()`（`prctl` 禁 dump，口令在堆上时不进 core）；`qzsfs status [--json]` 合并"控制会话"与 `/proc/self/mountinfo` 两条线，`qzsfs cancel` 有回执，`qzsfs unmount` 先请会话自己退；GUI 侧 `Attach`（500 ms ping + 200 ms 读超时）把挂载面板做成三分支（本窗口挂着 / 附加外部会话 / 没会话），左栏加"挂载会话"列表，中央加"QZSBOX 胶囊 · 检视"（只读，字段表）。窗口级真点验证：开卷中 → 沙箱无 `/dev/fuse` → 如实显示"后端已退出（2）"；CLI 起 `--control-only` → GUI"附加" → "结束会话" → 后端退出、条目自行消失。**真挂载用 QEMU 客户机补验**：`scripts/qemu-smoke.sh` 跑完建卷 → 可写挂载 → 32 MiB 写 + 200 小文件 → 控制通道卸载 → `fsck` → 重挂 md5 一致 → `kill -9`（死挂载看得见、读不了、卷不脏）→ 懒卸载 → 重挂 → `cancel`，输出 `== PASS`；这一步抓出并修掉了 4 个只有真内核才暴露的问题（`status` 只认 `fuse.qzsfs`、`mounted` 永不翻真、卸载回 `bye` 太早、`status | head` 撞 SIGPIPE panic）。协议细节见 [控制通道 v1](docs/控制通道-v1.md)。仍未做：H2 防截屏（1 GiB 单文件写已在 Windows 真机上补齐，见 G2b 那条）
- 已完成：**把验收变成脚本（2026-12-07，第六刀）**——三条以前靠人盯的判据现在能一键跑：`scripts/security-check.sh`（7 节：会话目录 0700 / socket 0600、同用户可连作对照、`sudo -u nobody` 得 `DENIED 13` 且逐层 `chmod 711` 排除路径因素、H3 禁止 dump 后端内存、`info` 无密钥字样、`cancel` 后不残留）、`scripts/policy-check.sh`（5 节依赖红线：GUI 无联网/自动更新/文件对话框、`image` 只许由 eframe 带入、小窗不链 core/crypto、源码无 `Regex`、二进制无 URL 字面量、`target/debug/qzsfs-gui` 不是桩）、`scripts/check-pkgbuild.sh`（给 PKGBUILD 一个假 `$pkgdir` 调 `package()`，核清单/权限/非桩/无 libfuse 误链）。控制通道加 11 条契约/golden 测试与 64 KiB 行上限；`info --porcelain` 加"键集恰好 18 个"的白名单测试。打包补齐：**AppImage 真跑**（50 MB，`APPIMAGE_EXTRACT_AND_RUN=1` 在无 FUSE 的沙箱里起完整界面）；QEMU 冒烟从 32 MiB 升到 64 MiB 并加**偏移写**（往 24–31 MiB 写 8 MiB 再读回比对），8 阶段 99 s 全过
- 已完成：**1 GiB 验收 + 进度条 + 拖拽 + 打包（2026-12-07，第五刀）**——G1 的 1 GiB 单文件在 CLI 写路径上跑通：**写 19.0 s（≈56 MiB/s）、读 4.4 s（≈244 MB/s）、md5 一致、`fsck` 0.7 s 干净**。这一格先暴露了两个真 bug：`put` 把整个文件读进内存（峰值 1 GiB，改成 4 MiB 流式后 258 MiB）、`phys_of` 对每个逻辑块都重读整棵 extent 树（1 GiB 时 25 分钟写不完，改成读一次平铺 + `map_block` 二分）。`qzsbox seal/open --progress=jsonl` 让 GUI 能画字节进度条（200 MB 封装实测 `10.9 → 33.2 MiB / 190.7 MiB`），文件也能直接拖进窗口（`.qzsbox`/`.bin` → 开封与检视、`.pub` → 收件人、其余当明文，路由有单测）。打包：`scripts/package-deb.sh` 产出 37 MB 的 deb（解包实跑过，`Depends: libc6 (>= 2.35), fuse3`，下限来自 `objdump -T` 的 GLIBC 符号，挡 Debian 11 那种装得上跑不动）、`packaging/PKGBUILD`、`scripts/package-appimage.sh`（缺 `appimagetool` 时明确失败）
- 已完成：**QZSBOX 工作台（2026-12-07，第四刀）**——GUI 里 QZSBOX 从"只能检视"变成"能干活"：① 生成密钥对 / 导出公钥（只读公钥框 + 复制）② 封装（不需要口令，只要收件人公钥）③ 开封 ④ 检视。要口令的三个动作一律弹 `qzsfs-unlock` 小窗，GUI 依旧没有口令输入框，也拿不到一个字节；`qzsbox` 增 `--passphrase-fd <n>`（与 `qzsfs` **同一条**帧、同一个 helper），helper 增 `--action` 让窗口标题与按钮说对动词（"生成密钥"不再写成"解锁"）。目标已存在且没勾「覆盖」时前置拦下、不弹窗（否则 CLI 先撞冲突退出，小窗就成了没人要口令的孤儿）。窗口级真点走通：生成密钥 → 导出公钥 → 封装 339 B 胶囊 → 开封 → `cmp` 明文完全一致 → 检视字段表；面板内常驻一行进度（`◔ 封装 3.9 s [13.8 MiB / 24.0 MiB]`，没有中间点的动作只说"进行中"，不画假条），跑着时四个动作按钮全灰
- 已完成：**GUI G1 第二刀 = H4 口令不进 GUI（2026-12-07）**——新增独立最小二进制 `qzsfs-unlock`（只依赖 `eframe` + `qzsfs-format` + `zeroize`）：GUI 里现在**没有口令输入框、也没有任何口令类型**，建卷/解锁/体检一律 spawn 它，两个子进程之间只连一根 socketpair（CLI 读 fd 0、helper 写 fd 1），GUI 全程只递编号、不写一个字节；帧格式 `[u32 LE len][bytes]`（上限 1024 B）下沉到 `qzsfs-format`，CLI/helper/FUSE 共用；CLI 新增 `--passphrase-fd=<n>`（`/proc/self/fd` 重开，不用 `from_raw_fd`），`mount` 只转发编号；`info/fsck --porcelain` 供 GUI 解析，缺键即报错不默认 0。窗口级真点验证：未解锁 → 点解锁 → `解锁 · demo.qzs` 小窗 → 直接敲口令 → Enter → 主窗显示「已解锁（只读查看，未挂载）」。G1 还差：H2 防截屏 / H3 禁 dump / G0 控制通道（百分比进度、真取消、真实挂载态）/ Windows `--passphrase-handle`（**已改主意**：G2a 最终没引 handle 参数，直接用匿名管道 + `--passphrase-fd=0`，见上一条）
- 已完成：**CLI 生命周期命令（2026-12-06）**——`create / passwd / destroy / doctor / bench / mount / unmount / status` 补齐；`rekey / lease break / fsck -y / cancel` 明确拒绝（码 1/9）而不是静默降级；`cargo test --workspace` 206 条全绿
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

GUI 的**中文字体不内嵌**（省 20 MB），运行时按顺序找系统字体：
`NotoSansCJK` → `wqy-microhei` → `DejaVuSans`。三个都没有时界面仍然能开，
但中文会显示成方框（日志里留痕，不静默）。所以最小安装要先装字体：

```bash
sudo apt install fonts-noto-cjk        # Ubuntu / Debian
sudo pacman -S noto-fonts-cjk          # Arch
```

GUI 渲染走 OpenGL（eframe + glow），没有 GPU 的机器（虚拟机、远程桌面）靠
llvmpipe 软渲染也能跑，只是帧率低。X11 与 Wayland 两个后端都编进去了。

**GUI 必须带 feature 构建**，而且它会被 `cargo test --workspace` 覆盖：

```powershell
cargo build --release -p qzsfs-gui --features gui   # 7.4 MB，真界面
```

`cargo test --workspace` 会构建 bin target（不带 `gui`），把上一步的 exe 覆盖成
约 129 KB 的**桩**——桩双击时在 Windows 上会弹框说"没有编译 GUI"，不会静默闪退。
所以顺序是：**先测试，最后再编 GUI**。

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
crates/                   # 16 个 crate，按 QZSFS §9 / QZSBOX §9 划分（含测试专用 qzsfs-mkfs）
.github/workflows/ci.yml  # 两平台空跑：ubuntu-22.04 + windows-2022
```

## 公开范围与许可

**本项目仅个人学习与自用：不对外分发、不公开源码、不发布任何二进制。**
仓库里的 `scripts/package-deb.sh`、`packaging/PKGBUILD`、`scripts/package-appimage.sh` 只为
**往自己的机器上装**（省得每次手拷二进制）——产物不外发、不上架、不进任何仓库或镜像。
实现代码暂不公开；格式 SPEC 与测试向量可按 QZSBOX §1 对外发布，用于审计与互操作——**公开规范不等于开源实现**。

将来若要开源，再单独讨论；届时 GPL-3.0 依赖（`winfsp` / `winfsp-sys`）本就兼容，补 LICENSE 与第三方许可声明即可。
在此之前唯一要守的：**不发二进制、不上架、不随包分发**。

Windows 侧的许可结构（两层，别混）：

- 对 **WinFsp 本体**是间接调用——只在运行时 delay-load 它提供的 DLL，不链接、不随包分发；本体 GPLv3 + FLOSS 例外不传染本项目代码；
- **`winfsp` / `winfsp-sys` 两个 Rust 绑定是 GPL-3.0**，静态链进 Windows 产物。因此"只在 Windows 上间接调用 WinFsp"并不等于绕开 GPL——只是不发布，就不需要处理。细节见 `docs/WINFSP.md` §6。
