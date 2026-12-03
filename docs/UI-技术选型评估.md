# UI 技术选型与架构评估（v1.6 待评审）

> 范围：QZSFS 管理台与 QZSBOX 桌面前的 **UI 层**选型、运行形态、进程模型与控制协议。不改变 QZSFS / QZSBOX 的磁盘格式、密码学选型与 Strict Profile。
> 四条硬约束（已冻结，按优先级）：**① 不影响安全性 ② 必须能跑在 KDE / Ubuntu Desktop / Windows ③ 受众是开发者 ④ 观感最后**。
> 进程模型（已冻结）：**A —— GUI 只是控制面，挂载跑在独立子进程**。
> v1.1 变更：① KDE / Ubuntu Desktop 澄清为**桌面环境（DE）**，Arch 是发行版目标之一，平台改为"DE × 发行版"两轴（§5）；② 新增 **§6 运行形态**，确立 CLI 为第一公民；③ 控制通道抽象为 **stdio / Unix socket / 命名管道** 三种实现共用一套 JSONL 协议（§7）；④ 孤儿会话接管从 v2 提前到 v1。
> v1.2 变更：评审原则确定为**安全第一**——新增 §1.1 安全边界不变量（I1–I6），据此重判全部候选；**TUI 明确不做**；最低版本上移到 Ubuntu 22.04 / Windows 11 22H2+（§5.5）；新增 §9.1 口令入口加固（H1–H4）；依赖裁剪与"不做自动更新"写入 §8。
> v1.3 变更：**H4 采纳为必做**。口令路径重写为三条（§6.4），GUI 只传句柄、不传字节；I1 加强为"GUI 全程不接触口令"；新增 `qzsfs-unlock` 最小二进制的设计约束、失败矩阵与平台管道细节；工期 +2 天。
> v1.4 变更：**剔除 `sealer.html`**（QZSBOX 原方案 §11 M5 的"零安装发送端"）。它不是一个 WebUI，但对本项目无存在理由，裁决见 §13.1；QZSBOX 文档同步标记为否决。
> v1.6 变更：创建对话框增加标称容量输入（默认 8 GiB，64 MiB–16 TiB，4 KiB 对齐），校验与创建均调用 `qzsfs create --size`；GUI 不复制容量规则。
> v1.5 变更：工期按阶段表校正为 22–28 天；字体策略统一为不内嵌、仅 ASCII 兜底；控制通道跨用户参数改名以避免与 FUSE `allow-other` 混淆；`sealer.html` 状态与 QZSBOX 同步为已否决。

---

## 0. 结论摘要

| 决策项 | 结论 | 理由 |
|---|---|---|
| GUI 框架 | **egui（eframe）0.38 系列** | 唯一同时满足"无 WebView / 单 `cargo` 工具链 / 三平台同一套渲染"的选项 |
| 前端技术 | 纯 Rust，**不引入 HTML/CSS/JS 与 npm** | 后者会把口令与 DEK 送进你控制不到的进程，见 §4.1 |
| 运行形态 | **CLI 第一公民**；GUI 与守护进程是它的前端；**TUI 明确不做**（§6.1） | 开发者受众 + 服务器/SSH 场景；GUI 可编译掉；TUI 会新增终端转义注入面而无净收益 |
| 安全边界 | **GUI 全程不接触口令字节；DEK/KEK 只存在于 mount 进程**（§1.1 的 I1–I6，落地见 §6.4） | "安全第一"不等于少做功能：先把不变量写死并可验证，再在边界外做取舍 |
| 进程模型 | **A：GUI（控制面） + `qzsfs mount`（数据面，独立进程）** | GUI 崩溃不掉卷；DEK 生命周期与 UI 解耦 |
| 控制通道 | **`ControlTransport` 三实现**：stdio（默认）/ Unix socket / 命名管道；同一 JSONL 协议 | 只做 stdio 就无法让 `qzsfs status` 查询、也无法重连孤儿会话 |
| 口令传递 | **只走 stdio 首帧（长度前缀 + 字节）**，不走 argv / 环境变量 / 临时文件 / socket | argv 对 `ps` 与任务管理器可见；socket 上不得出现任何密钥材料 |
| 长任务取消 | core 增加 **`CancellationToken`**（`fsck` / `seal` / checkpoint） | 杀进程会留脏 journal / `.part` |
| 分发形态 | Windows MSI/NSIS、Ubuntu **deb**、Arch **PKGBUILD**、通用 **AppImage**；**不做 snap / Flatpak** | 严格沙箱拿不到 `/dev/fuse`；AppImage 兜底其余发行版 |
| 构建基线 | **Ubuntu 22.04 容器**（glibc 2.35） | 向上兼容 Ubuntu 24.04 与 Arch（glibc 2.4x） |
| 工期 | G0–G4 合计 **22–28 天**（H1–H4 全部含在内） | 与 M4/M5 并行，不占 CLI 主线 |

**一句话**：`qzsfs-gui` 是 `qzsfs-cli` 的平级兄弟，不是新内核；它只做"把 core 的状态画出来 + 把用户意图转成命令"，所有判定仍只有 core 一条路径。

---

## 1. 四条约束如何变成判据

| 约束 | 转化为可判定条件 | 违反的后果 |
|---|---|---|
| ① 不影响安全性 | 密钥材料不得进入"无法 `zeroize`、无法禁 dump"的进程；GUI 不得扩大持钥进程的可利用攻击面 | 与 2.3 / 5.1 的威胁模型直接冲突，属**否决级** |
| ② KDE / Ubuntu / Windows | 一套代码、一套构建；**不引入发行版版本矩阵**，DE 差异只允许落在包装与集成点 | 单人无法维护组合爆炸 |
| ③ 开发者受众 | 键盘优先、信息密度、可复制、可回显等价 CLI、可 headless | 做成"消费级卡片 UI"是投错资源 |
| ④ 观感最后 | 排版/美观不作为加分项；"像工具"不扣分 | 直接改变 Slint 与 Tauri 的相对位次 |

判据不是偏好，是**否决顺序**：任一项触发 ①，其余三项再好也不采用。

### 1.1 安全第一 ≠ 攻击面最小：先把边界画死

**UI 不属于安全边界。** 安全边界是 `qzsfs-core` + `qzsfs mount` 进程；UI 只是边界外的一个客户端。因此"安全第一"的正确做法不是"尽量不做 UI"，而是：**先把不变量写死并做可验证，再在边界外按成本取舍。** 否则会退化成"因为不确定所以什么都别做"。

| 编号 | 不变量 | 验证方式 |
|---|---|---|
| **I1** | GUI 进程在整个生命周期内**不持有 DEK / KEK，也不接触口令字节**（H4）；口令只经过 `qzsfs-unlock` 与 mount 两个进程 | 内存 dump 检索 + 句柄表审查（GUI 只允许持有管道 fd/handle 的**编号**）+ 代码审查（GUI crate 不得 link `qzsfs-crypto` 的密钥类型） |
| **I2** | 口令只存在于两个进程的内存里，且用后立即 `zeroize`；不落磁盘、不进 argv/env、不上 socket、不进剪贴板 | dump 检索 + 抽查 `ps` / `/proc/*/cmdline` |
| **I3** | 任何 UI 都不得让密钥材料进入"你调度不到的进程"（WebView 渲染进程、IME 服务、系统崩溃上报器） | 依赖树审查：GUI 进程内不得存在解析任意 HTML/JS 的组件 |
| **I4** | UI 不参与任何安全判定：命名、路径、权限、返回码全部来自 core | 铁律 1 + CI 静态检查 |
| **I5** | 破坏性动作（`destroy`、`lease break`、force unmount）在任何 UI 上都不能单次点击完成 | 每个 UI 入口各一条负向用例 |
| **I6** | 交付物**不含自动更新与网络栈**；升级由用户手动下载并校验签名 | 依赖树 + 二进制符号表检查 |

**用不变量重判：**

| 候选 | 违反 | 结论 |
|---|---|---|
| Tauri | I2（JS 字符串无法擦除）、I3（HTML/JS 引擎 + 无法禁 dump 的子进程）、I6（updater 默认存在） | **出局** |
| GTK4 / Qt / Electron / Flutter | I3（部分）、约束 ② 的成本 | 出局 |
| **egui** | 无 | **合格** |
| TUI | 无（但见下） | 合格，零收益 |
| 纯 CLI | 无 | 合格，是基线 |

**TUI 为什么不做**：它不违反 I1–I6，但**新增一类风险**——把卷内任意文件名渲染到终端，会引入 ANSI/OSC 转义注入（OSC 52 可写剪贴板、`\e]8;;` 可伪造链接、`\e[2J` 清屏）。要规避就得对所有输出做控制字符转义，等于**为一个 `status --json` 已经覆盖的功能，新增一条注入防线**。安全第一 → 砍掉。

这条也说明了原则的用法：不是"TUI 不安全的所以不做"，而是"它带来的新风险没有对应的收益"。

---

## 2. 选型空间：只有三族

Rust 生态不存在"跨平台 + 原生控件 + 纯 Rust"的组合。所有候选必然落在：

| 族 | 原理 | 成员 | 固有代价 |
|---|---|---|---|
| **A 系统 WebView** | 复用宿主浏览器内核 | Tauri、Wry、Dioxus-desktop、Electron | 两平台内核不同（Chromium vs WebKitGTK）、需 JS 工具链、密钥过不可擦除层 |
| **B 自带渲染器** | 自己向 GPU 绘制 | egui、Iced、Slint、Makepad、Xilem | 控件与排版自建、字体与 IME 自理、观感偏工具 |
| **C 绑定原生工具包** | 调用宿主控件库 | GTK4+relm4、Qt+cxx-qt、Avalonia、Flutter | 破坏单工具链：多一门语言 + 一套构建/部署 |

约束 ① 先砍掉 A 族；约束 ② 砍掉 C 族（GTK 在 Win32 后端默认走 Cairo 软渲染，Qt 引入 C++ 工具链）。剩下的是 B 族内部比较。

---

## 3. 一票否决清单

| 候选 | 否决理由 |
|---|---|
| **Tauri** | 违反约束 ①（口令与 DEK 跨越到不受控的 WebView 子进程），详见 §4.1 |
| **GTK4 + relm4** | Win32 后端 GL/Vulkan 渲染器需 opt-in DComp，实际退化为 Cairo；随包需 MSYS2 运行时。目标一半是 Windows，出局 |
| **Qt（QML / cxx-qt）** | 技术力最强，但引入 C++ 工具链、CMake、`windeployqt`（+60~90 MB）与 LGPL 部署义务。教学透明性项目多背一门语言，不值 |
| **Electron** | 100 MB+、双份内存；唯一"像素级双平台一致"的方案，但与 8.1 性能叙事冲突 |
| **Flutter** | 渲染一致性是其优点，但 Dart + `flutter_rust_bridge` + Linux embedding 质量一般，等于为 UI 再开一个工程 |
| **Avalonia / .NET** | 语言不对 |
| **Makepad / Xilem / Dioxus 原生渲染** | 成熟度不足，无法承担 6 个月交付 |
| **snap / Flatpak 打包** | 见 §5.3，不是框架问题而是沙箱与 FUSE 的硬冲突 |

---

## 4. 决赛圈：为什么是 egui

### 4.1 Tauri 在约束 ① 下的四个具体机制

| 机制 | 后果 |
|---|---|
| **进程边界** | WebView2 拉起 `msedgewebview2.exe`（浏览器/渲染/GPU 子进程）；WebKitGTK 拉起 `WebKitWebProcess` / `NetworkProcess`。这些进程不受宿主 Rust 代码管理，"禁 core dump / 禁崩溃上报"施加不到 |
| **口令必须存在于 JS** | `input.value` 是不可变 JS 字符串，由 GC 搬移，无法 `zeroize`。egui 中口令是 `String`，用完即擦 |
| **攻击面紧邻密钥** | 数百万行 C++ 的 HTML/CSS/JS 引擎与持钥进程经 IPC 相连，等于自开一层可利用面 |
| **供应链换轨** | 前端引入 npm 依赖树（数百包），`Cargo.lock` + `cargo deny` 建立的边界管不到它 |

结论：**持有 DEK 的进程必须能把口令擦干净，且其崩溃产物不能落盘。WebView 结构上做不到。**

### 4.2 平台矩阵重算

| 维度 | Tauri | egui / Iced / Slint |
|---|---|---|
| Linux 显示栈 | 需匹配各发行版 WebKitGTK 版本矩阵（官方建议用最老基线构建） | 只需 GL/Vulkan + winit，一层 |
| NVIDIA | DMA-BUF 渲染器白屏（2026-10 仍在报，webkit2gtk 2.54 仍受影响） | 与其无关，无此问题 |
| 发行版覆盖 | 受 WebKitGTK 4.1 是否存在约束 | 只有 glibc 基线约束 |
| 三平台一致性 | Chromium vs WebKitGTK，视觉与 IME 都可能不同 | 同一渲染器，同一套输出 |

### 4.3 加权打分（权重按四条约束重设）

权重：安全 30 / 平台覆盖 20 / 开发者可用性 20 / 开发成本 20 / 观感 10。

| 维度（权重） | Tauri | **egui** | Iced | Slint |
|---|:--:|:--:|:--:|:--:|
| 安全性：密钥不经不可擦除层、攻击面可控（30） | 2 | **5** | **5** | 4.5 |
| 平台覆盖：KDE / GNOME / Windows 一致可交付（20） | 3 | **5** | **5** | **5** |
| 开发者可用性：键盘、密度、日志、脚本化（20） | 3 | **5** | 4 | 4 |
| 开发与回归成本（20） | 4 | **5** | 3.5 | 3.5 |
| 观感（10） | **5** | 3 | 3.5 | 4 |
| **加权总分** | 62 | **96** | 87 | 85 |

**敏感性**：即便把观感权重从 10 拉到 40、安全从 30 压到 10，egui 仍领先（Tauri 84 vs egui 94）。因为 Tauri 输的三项，恰好是排序最前的那三项。

**Iced 为什么是次选**：安全与平台同分，但 Elm 式 `Message` 枚举会让"8 个密钥槽 + 挂载状态 + 进度流"写得啰嗦；表格、托盘、图表需第三方拼装，0.x 破坏性改动频繁。
**Slint 为什么不出线**：唯一独有优势是"看起来设计过"；观感权重压到 10 后，只剩第二门 DSL + 小社区 + 许可三分歧的净成本。

---

## 5. 平台：两条轴，别混为一谈

### 5.1 把 DE 与发行版拆开

| 关注点 | 由 **DE** 决定（KDE / GNOME） | 由 **发行版** 决定（Arch / Ubuntu / …） |
|---|---|---|
| 显示栈 | 默认 Wayland、分数缩放策略、CSD 风格 | — |
| 文件对话框 | XDG portal 实现（`xdg-desktop-portal-kde` / `-gtk`） | 包名 |
| 托盘 | GNOME 需扩展、KDE 需在系统托盘放行 | `libayatana-appindicator` 等包名 |
| 字体 | 主题字体族 | `noto-fonts-cjk` / `fonts-noto-cjk` |
| 打包 | — | MSI / deb / PKGBUILD / AppImage |
| 运行时依赖 | — | `fuse3`（构建期 `libfuse3-dev` / `fuse3`） |
| 二进制兼容 | — | glibc 基线、WebKitGTK 版本（仅 Tauri 受影响） |

**关键推论**：框架选型只受"Wayland + 是否存在系统 WebView"影响，**与 DE 无关**。DE 的差异全部落在包装与几个集成点（portal、托盘、字体），因此 §4 的结论不需要因为 KDE/Ubuntu 的澄清而修改。

### 5.2 最终支持矩阵

| 项 | Windows 11 22H2+（Win10 已 EOL，见 §5.5） | Ubuntu Desktop（GNOME, 22.04+） | KDE Plasma 6（Arch / 任意发行版） |
|---|---|---|---|
| 渲染 | D3D11/12 或 GL | Vulkan/GL（mesa） | Vulkan/GL（mesa；NVIDIA 单列验证） |
| 系统依赖 | 无（**不需要 WebView2**） | `libgl1`、`libxkbcommon`、`fonts-noto-cjk` | 同左，包名不同 |
| 打包 | MSI / NSIS | deb（22.04 基线）+ AppImage | PKGBUILD（AUR）+ AppImage |
| 托盘 | 可用 | **默认不显示**（靠预装扩展） | 需放行 |
| 提权 | 安装 WinFsp 需一次 UAC；**挂载进程禁止提权** | 无需 root | 无需 root |

构建基线固定在 **Ubuntu 22.04 容器**（glibc 2.35）：向上兼容 24.04 与 Arch，反向不成立。
若需支持 Ubuntu 20.04（glibc 2.31），基线要下移到 20.04，代价是工具链陈旧——建议不支持，见 §13。

### 5.3 不能做 snap / Flatpak（硬冲突）

QZSFS 是**挂载型**应用：严格沙箱内拿不到 `/dev/fuse`，也不允许执行任意挂载。`--classic` 能绕开，但那已失去 snap 的意义。

- 结论：**只发 deb / PKGBUILD / AppImage**，README 单列一节解释"为什么不是 snap"，避免反复 issue。
- 容器的场景同样明确不支持（需要 `--device /dev/fuse --cap-add SYS_ADMIN`，不列入受支持矩阵）。

### 5.4 托盘不能承载必要动作

GNOME 默认不显示托盘图标，KDE 需用户放行。因此：

- 托盘项只能是"显示主窗口 / 快捷挂载"这类**非必要**入口；
- "卸载 / 退出"必须是主窗口里的真实按钮，外加 `qzsfs status` / `qzsfs unmount` 作为无 GUI 路径。

### 5.5 最低版本（按 I 系列不变量裁决）

| 平台 | 下限 | 理由 |
|---|---|---|
| Ubuntu | **22.04**（glibc 2.35） | 20.04 的 5 年标准支持已于 2025-04 结束；为它下移构建基线，等于把 EOL 系统带进威胁模型 |
| Windows | **11 22H2+** | Windows 10 已于 **2025-10-14 结束支持**，不再提供安全更新（[Microsoft 生命周期文档](https://learn.microsoft.com/en-us/windows/release-health/release-information)）。Win10 上仍可运行，但不作为验证目标，README 明确标注 |
| KDE / 其他发行版 | glibc ≥ 2.35 | 与构建基线一致；不需要为旧发行版降基线 |

**取舍说明**：这一条会让一部分 Win10 用户装不上。安全第一的判断是——一个以"镜像被拷走也读不出内容"为卖点的工具，不应该把宿主系统的安全更新缺失列为可用性优势。

---

## 6. 运行形态：CLI 是第一公民

### 6.1 形态矩阵

| 形态 | 入口 | 控制通道 | 典型场景 | 依赖 |
|---|---|---|---|---|
| 前台 CLI | `qzsfs mount img /mnt/x` | stdio（人类可读） | 手工、演示 | 无 |
| 脚本 / 自动化 | `qzsfs mount … --events=jsonl` | stdio JSONL | CI、部署脚本 | 无 |
| 守护 | `qzsfs mount … --detach --control=socket` | socket | 桌面常驻、无终端 | 无 |
| 查询 | `qzsfs status [--json] [--watch]` | 连 socket | 监控、GUI 重连 | socket 存在 |
| 操作 | `qzsfs unmount` / `qzsfs cancel` | 连 socket | 脚本收尾 | 同上 |
| ~~TUI~~ | ~~`qzsfs tui`~~ | — | **明确不做**，理由见 §1.1 | — |
| GUI（可选） | `qzsfs-gui` | stdio 或 socket | 桌面 | GL/Vulkan |

### 6.2 对等性规则（可 CI 验证）

> **GUI 用到的每一个事件，必须能通过 `--events=jsonl` 拿到；GUI 能做的每一个动作，必须存在对应的 CLI 子命令。**

验证方式：从 §7.2 的事件表与 §7.3 的命令表生成对照清单，CI 断言"GUI 代码引用的 type 集合 ⊆ 事件表"、"GUI 调用的命令集合 ⊆ 命令表"。这条比人工 review 可靠。

创建流程同样走 CLI：GUI 只提供"标称容量"输入（默认 8 GiB，64 MiB–16 TiB，4 KiB 对齐），最终调用 `qzsfs create --size`；范围与对齐校验由 `qzsfs-core` 完成，GUI 不复制规则。

### 6.3 结构

```
        ┌──────────────────────────────┐
        │ qzsfs-gui（egui/eframe）      │ 控制面：只画状态、只发意图
        │ 全程不接触口令字节（H4）       │ 可编译掉（--features gui）
        └───┬──────────────────┬───────┘
            │ ① 控制通道         │ ② 只传两个句柄编号
            │ socket / stdio    │ （不传字节）
            ▼                   ▼
   ┌────────────────┐   ┌──────────────────────┐
   │ qzsfs mount    │◄──┤ 匿名管道（内核缓冲）    │
   │ 数据面：持有 DEK │   └──────────▲───────────┘
   │ FUSE / WinFsp  │              │ 首帧 [len][口令]
   └────────────────┘   ┌──────────┴───────────┐
                        │ qzsfs-unlock（短命）  │
                        │ 输入窗口 → 写 → 退出  │
                        └──────────────────────┘
```

### 6.4 口令传递（H4：GUI 只传句柄，不传字节）

三条路径，按干净程度排序：

| 路径 | 场景 | 口令经过的进程 | 结论 |
|---|---|---|---|
| **P1 终端直读** | CLI 前台 `qzsfs mount` | 仅 mount（`/dev/tty` 无回显） | 最干净，无任何中间件 |
| **P2 解锁子进程** | GUI 挂载（**H4**） | 仅 `qzsfs-unlock` + mount | GUI 全程零接触 |
| **P3 首帧管道** | 脚本 / CI | mount + 调用方 | 调用方自负擦除责任 |

**P2 的握手（H4 的核心）**

```
1. GUI 建匿名管道 (r, w)，两端可继承
2. GUI spawn mount：--passphrase-fd=<r>（POSIX）/ --passphrase-handle=<hex>（Windows）
   控制通道用 --control=socket（stdin 空闲，不承担控制流）
3. GUI spawn qzsfs-unlock：--fd=<w> / --handle=<hex>，带窗口标题与提示语
4. GUI 立刻关闭自己持有的 r 与 w —— 否则 EOF 永远不到达
5. 用户输入 → helper 写 [u32 LE len][UTF-8 bytes] → zeroize → 退出
6. mount 读首帧 → zeroize → 派生 KEK/DEK → 关闭 fd → 回 ready
```

关键点：**GUI 只持有两个整数（fd / handle 编号），从头到尾没有向管道写过一次字节。**"编号不是秘密"正是它能走命令行参数的原因。

**为什么 helper 必须是独立的最小二进制**

若用 `qzsfs-gui --unlock-helper` 自调用，二进制里仍链着整棵 GUI 依赖树（表格、图表、`rfd`、`single-instance`），只是没被调用——H4 的意义会被削掉一半。`qzsfs-unlock` 只依赖 `eframe` + 最小 egui，不含 `egui_extras` / `egui_plot` / `rfd`，更不含任何 `qzsfs-crypto`。

**平台细节**

| 项 | Linux | Windows |
|---|---|---|
| 传句柄 | `--passphrase-fd=<n>`，spawn 前 `dup2` 到固定 fd | `--passphrase-handle=<hex>`，句柄置为可继承 |
| 限制继承范围 | `CLOEXEC` 默认 + 显式放行 | `STARTUPINFOEX` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`，只放行这一个句柄 |
| EOF 语义 | 父进程关闭写端即 EOF | 同上，父进程必须 `CloseHandle` |

**失败矩阵（H4 的真正成本在这里）**

| 场景 | 行为 |
|---|---|
| 用户取消输入 | helper 退出码 3；管道 EOF；mount 不挂载，退出码 5，无半成品 |
| helper 崩溃 | 同上（EOF 兜底）；GUI 显示"解锁窗口异常退出" |
| mount 先崩 | helper 写管道得 `EPIPE`，立即退出，**不显示"成功"** |
| 用户迟迟不输入 | mount 在 `--passphrase-timeout`（默认 120 s）后退出；GUI 可重试 |
| 重复点击解锁 | GUI 状态机保证同一会话只挂一个 helper，重复点击被吞掉 |

**不变的红线**

- 口令**不进 argv**（`ps` / 任务管理器可见）、**不进环境变量**、**不落临时文件**、**不经过 socket**；
- 管道内容位于内核缓冲，不在用户态 dump 范围内；
- mount 读完首帧立即 `zeroize`；KEK 派生 DEK 后擦除 KEK；
- `--control=socket` **永不接受** `--passphrase-stdin`：socket 上不存在任何密钥材料通道。

### 6.5 会话与控制通道

| 平台 | 路径 | 权限 |
|---|---|---|
| Linux | `$XDG_RUNTIME_DIR/qzsfs/<uuid>.sock` | 目录 `0700`，socket `0600`，连接时 `SO_PEERCRED` 校验同 uid |
| Windows | `\\.\pipe\qzsfs-<uuid>` | DACL 仅当前用户 SID，`PIPE_REJECT_REMOTE_CLIENTS` |

同目录写 `session.json`：`{uuid, pid, image_path, mounted_at, rw}`。**只含定位信息，不含任何密钥材料。**

### 6.6 孤儿会话与重连（v1 即支持）

| 场景 | 行为 |
|---|---|
| GUI 正常退出 | 弹"保持挂载 / 卸载后退出"，**默认保持**，必须显式选择 |
| GUI 崩溃 | 卷保持挂载（正确行为，避免写坏）；重启后扫描会话目录，连 socket 取 `info`，显示为"外部会话（PID / 路径）" |
| GUI 重启接管 | v1 支持：连接后可执行 `unmount` / `cancel` / `info`，但**不重新持有口令** |
| mount 崩溃 | GUI 收到 `unmounted{clean:false}`，提示运行 `qzsfs fsck -n` |

Windows 侧若不希望子进程随 GUI 结束，需在 Job Object 上显式设置不随句柄关闭终止——**G2 验收项**。

### 6.7 为什么不选 B（GUI 内部跑挂载）

- 退出即卸载语义干净，但 GUI 崩溃 = 卷消失，正在写的块可能停在 journal 中；
- DEK 与 UI 共用同一进程生命周期，UI 层任何 bug 都升级为密钥层风险；
- 与"GUI 可编译掉、CLI 仍完整"的纪律冲突。

---

## 7. 控制协议 v1（G0 交付物）

### 7.1 传输抽象

```rust
trait ControlTransport {
    fn read_frame(&mut self)  -> Result<Frame>;
    fn write_frame(&mut self, f: &Frame) -> Result<()>;
}
// 实现：Stdio | UnixSocket | NamedPipe
```

三种传输承载**完全相同的 JSONL 字节流**，协议层不感知载体。stdin/stdout 用 `\n` 分帧；socket 同样分帧，避免半包歧义。stderr 保留给人类可读告警，前端不解析。禁止文本模式与换行转换（Windows 必须二进制语义）。

### 7.2 事件（单调 `seq`）

`{"v":1,"seq":<u64>,"ts":<u64 ms>,"type":"…", …}`

| type | 关键字段 | 用途 |
|---|---|---|
| `ready` | `pid`, `image_uuid`, `profile`, `rw`, `transport` | 前置条件通过 |
| `unlocked` | `slots[]`, `unlock_ms` | Argon2 完成 |
| `mounted` | `target`, `fstype` | 实际挂载点 |
| `progress` | `task`, `done`, `total`, `unit`, `eta_ms` | 长任务 |
| `log` | `level`, `code`, `errno`, `msg` | 块认证失败等 |
| `lease` | `holder_tag`, `pid`, `last_hb`, `can_break` | 租约状态 |
| `error` | `code`, `errno`, `msg`, `hint` | 统一错误出口 |
| `unmounted` | `clean`, `reason` | 会话结束 |

### 7.3 命令

`{"cmd":"ping"}` / `{"cmd":"info"}` / `{"cmd":"cancel","task":"fsck"}` / `{"cmd":"unmount","force":false}`

命令集刻意极小：**只包含 UI/脚本有、core 里没有的东西**（取状态、取消、退出）。core 已有的判断不重复暴露。

### 7.4 安全约束

1. 控制通道**不得传输**口令、KEK、DEK、密钥槽明文；`info` 返回字段走白名单（`uuid/pid/target/rw/profile/lease`）。
2. 只允许同 uid（Linux）/ 同 SID（Windows）连接；跨用户一律拒绝，**控制通道不提供任何跨用户放行参数**（勿与 FUSE 挂载的 `-o allow_other` 混淆）。
3. 本地连接**不等于可信进程**。因此把 socket 的攻击面设计为**只影响可用性**：`cancel` / `unmount` 最坏结果是提前卸载（journal 兜底，不丢数据）；而 `lease break` 这类破坏性动作**即使来自 socket 也必须输入确认串**。
4. socket 路径与 `session.json` 不含密钥材料，可安全地被 `ls`。

### 7.5 版本与未知项

| 情况 | 处理 | 理由 |
|---|---|---|
| 未知 `v` | **拒绝**，退出码 6 | 版本是硬边界 |
| 未知 `type` / 未知字段 | **忽略并记录** | 控制协议不是持久化格式，不参与数据正确性；这是全项目唯一允许"宽容读"的地方，须在文档中标注为例外 |
| `seq` 跳号 | 告警，不重放 | 无状态；需要全量时发 `info` |

### 7.6 退出码

复用 CLI 错误码表。QZSFS 的错误码表由 **M0 统一制定**（`QZSFS-方案设计.md` §11 M0 交付物）；GUI 只做 `code` → 文案映射，不自定义码值。

---

## 8. 技术栈

```
eframe / egui 0.38        窗口与 UI
egui_extras               TableBuilder（密钥槽、租约、块统计）
egui_plot                 bench 图表
rfd                       原生文件/目录对话框（Linux 走 XDG portal）
single-instance           防两个 GUI 抢同一镜像
tray-icon（可选）          锦上添花，不作为必要路径
tracing + 内存日志层       日志面板与文件日志同源
egui_kittest（dev）        交互 + 截图快照回归，纯 Rust、CI 确定性执行
qzsfs-unlock（独立 bin）   仅口令窗口；不链 egui_extras/plot/rfd/qzsfs-crypto
```

字体**不内嵌**：运行时从系统加载（Windows `msyh.ttc`、Ubuntu/KDE `noto-cjk`），缺失则提示安装并回退内置 ASCII。省 20 MB 体积。

**依赖裁剪（I3 / I6 的落地）**：`eframe` 与 `egui` 一律 `default-features = false`，显式只开需要的能力——**关闭 `image`（不解析任意图片）、`links` / `webbrowser`（不发 URL、不拉起浏览器）、`persistence`（不自动落盘 UI 状态）**。GUI 二进制中不得链接任何 HTTP 客户端；升级靠用户手动下载并校验签名，**不做自动更新**。

---

## 9. 五条 GUI 铁律

1. **GUI 不实现任何规则。** 命名、大小写、长度、保留名、权限判定、容量范围与 4 KiB 对齐全部调用 `qzsfs-core` 导出的校验函数；前端代码不得出现任何以此为目的的正则。
2. **口令不走 argv、不走环境变量、不落文件、不上 socket。** GUI 路径由 `qzsfs-unlock` 写入 mount 的继承管道（§6.4），CLI 路径由 mount 直接读终端；两条路径都在用后立即 `zeroize`。
3. **每个动作必须回显等价 CLI 命令。** GUI 不得提供 CLI 做不到的能力——这是 7.4.2"建卷无兼容性开关"在 UI 层的延伸。
4. **高危动作不提供单次点击路径。** `destroy`、`lease break` 沿用"打印证据 + 输入确认串"，确认串必须键入而非勾选。
5. **GUI 可被编译掉。** `--features gui`，默认不编；无 GUI 时 `create/mount/info/fsck/recover/status` 全部可用。

### 9.1 口令入口加固（H1–H4）

| 编号 | 措施 | 必要性 | 工期 |
|---|---|---|---|
| **H1** | 口令框**强制直通输入**：忽略 IME 组合事件、只接受 ASCII 可见字符、缓冲 `with_capacity` 复用、自定义 `TextBuffer` 在 drop 时 `zeroize` | 必做 | 0.5 天 |
| **H2** | Windows 上口令窗口调用 `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` 阻止截图/录屏；Linux 无等价能力，列为已知限制 | 必做 | 0.5 天 |
| **H3** | 进程启动即抑制转储：Linux `prctl(PR_SET_DUMPABLE, 0)`；Windows 关闭 WER UI 与 LocalDumps；文档声明"无法完全禁止系统级 dump" | 必做 | 0.5 天 |
| **H4** | 口令不进长驻 GUI：`qzsfs-unlock` 作为**独立最小二进制**持有输入窗口，把口令写入 mount 继承的管道句柄，写完即退出 | **必做**（设计见 §6.4） | 2 天 |

**H1 的理由值得单说**：Linux 下若走 fcitx5 组合输入，口令的每一次按键都会经过第三方 IME 进程——这等于在口令链路上插了一个你调度不到、也无法擦除内存的部件，破了 I3 的精神。所以口令框必须**绕开 IME**，而不是"能输入就行"。

**H4 已完成 I1 的结构性证明**：长驻 GUI（200+ 依赖、GPU 驱动）在整条路径上没有一次 `write` 到管道，口令只经过短命的 `qzsfs-unlock` 与 mount。代价也已量化：一个独立二进制、两种平台各一套句柄传递、一张失败矩阵（§6.4）。这不是"再加一层防护"，而是把"口令是否可能残留在 GUI 里"从**概率问题**变成**结构上不可能**。

---

## 10. 里程碑（与 CLI 主线并行）

| 阶段 | 范围 | 验收标准 | 工期 |
|---|---|---|---|
| **G0** | `ControlTransport`（stdio/socket/pipe）、`--events=jsonl`、口令首帧、会话目录、`CancellationToken`、错误码表 | 三种传输跑同一份契约测试；`qzsfs status --json` 能查到守护会话；`cancel` 后 `fsck` 1 s 内停且无脏状态 | 3–4 天 |
| **G1** | egui 管理台：建卷、挂载、密钥槽、`info`、日志面板、进度/取消；**含 H4 解锁子进程与管道握手** | 完成"建卷（默认 8 GiB，可改标称容量）→ 挂载 → 写 1 GiB → 卸载"；容量范围/对齐校验由 core 返回，GUI 不自定义；GUI 与 CLI 走同一份 core；GUI 进程 dump 中口令命中数为 0 | 10–12 天 |
| **G2** | Windows 侧：WinFsp 检测、盘符、非提权校验、150% DPI、Job Object 语义 | 提权时拒绝挂载并给指引；Explorer 可见盘符；GUI 崩溃后卷仍可访问 | 3–4 天 |
| **G3** | 打包：NSIS/MSI、deb（22.04 基线）、PKGBUILD、AppImage、`--features gui` | 各平台干净机器安装即用；README 含"为什么不是 snap" | 3–4 天 |
| **G4** | QZSBOX 小窗：拖入 `.bin` → 进度 → 完成；`inspect` 卡片 | 拖入 1 GiB 胶囊全程无卡顿；失败不留半成品 | 3–4 天 |

**合计 22–28 天**，插入点在 M3 之后（语义冻结）与 M4/M5 并行。H1–H4 全部含在内。

**已剔除**：QZSBOX 的 `sealer.html`（原方案 §11 M5"零安装发送端"）不在本项目范围内，理由见 §13.1。

---

## 11. 测试与验收

**安全**
- [ ] mount 进程 dump 中搜不到口令与 KEK；DEK 仅在其生命周期内存在
- [ ] socket 会话期间，`info` 返回体不含任何密钥字段（契约测试断言字段白名单）
- [ ] 另一用户（`sudo -u` / 另一个 Windows 账户）连接 socket → 被拒
- [ ] GUI 崩溃（`kill -9`）后卷仍可读写，`fsck -n` 零错误
- [ ] 提权状态下启动 GUI → 拒绝挂载并给出指引
- [ ] GUI 前端代码中不存在**任何**用于校验文件名的正则（CI 静态检查）
- [ ] 开启 fcitx5 后在口令框输入中文 → 字符被拒绝、无组合事件、IME 进程未收到口令内容（H1）
- [ ] GUI 依赖树中不存在 `image` / `webbrowser` / 任何 HTTP 客户端（`cargo tree` 断言）
- [ ] 二进制中不存在自动更新机制与网络连接（符号表 + 运行时抓包抽查）
- [ ] 长驻 GUI 进程 dump 中口令命中数为 **0**（H4 的结构性验收）
- [ ] GUI 可见句柄表里只有管道编号，管道内容从未出现在 GUI 进程内存
- [ ] helper 崩溃 / 用户取消 / mount 先崩 三条路径：无残留进程、无半成品、mount 退出码稳定为 5
- [ ] `qzsfs-unlock` 依赖树不含 `egui_extras` / `egui_plot` / `rfd` / `qzsfs-crypto`（`cargo tree` 断言）

**对等性**
- [ ] §6.2 的集合包含断言在 CI 中通过
- [ ] 关闭 GUI feature 时，`cargo build` 的依赖树与产物体积不变

**平台矩阵冒烟**

| 用例 | Windows 11 | Ubuntu 24.04 (GNOME) | Arch + KDE Plasma 6 |
|---|---|---|---|
| 建卷 → 挂载 → 读写 1 GiB → 卸载 | | | |
| 150% 缩放界面不糊 | | | |
| fcitx5 / 微软拼音 在口令框与卷名框 | | | |
| 从文件管理器拖入 `.bin` | | | |
| 托盘图标出现（GNOME 允许缺失） | | | |
| `qzsfs status --json` 在 GUI 运行时可查 | | | |
| 常驻 8 小时内存曲线平稳 | | | |

**回归**
- [ ] `egui_kittest` 快照覆盖：挂载列表、密钥槽表、错误提示、进度态
- [ ] 控制协议 golden 事件流逐字节比对
- [ ] 三种 transport 跑同一套契约测试

---

## 12. 风险登记

| 风险 | 影响 | 对策 |
|---|---|---|
| **WinFsp 提权导致盘符对普通 Explorer 不可见** | 高（"挂载成功但看不到盘"） | 安装走独立 UAC；GUI 检测自身 elevated 即拒绝挂载；G2 首要验收项 |
| **GUI 与 core 语义漂移**（GUI 自己实现规则） | 高 | 铁律 1 + review checklist + 静态检查禁用文件名正则 |
| socket 暴露面被同类进程滥用（同 uid） | 中 | 攻击面限定为可用性；破坏性动作仍需确认串；不传密钥 |
| Wayland 分数缩放模糊/错位 | 中 | spike 验证；`pixels_per_point` 校准；125/150% 单独截图基线 |
| winit 系 Wayland IME 候选框定位异常 | 低 | 口令为 ASCII，卷名极少中文；提示"卷名建议 ASCII" |
| 系统缺 CJK 字体（Ubuntu 最小安装） | 中 | 启动检测 → 提示安装 `fonts-noto-cjk`；**不内嵌字体**，仅回退内置 ASCII（与 §8 一致，省 20 MB） |
| GNOME/KDE 托盘不可见 | 中 | 托盘可关；主窗口 + `qzsfs status` 兜底 |
| 用户期望 snap / Flatpak | 中 | README 专章说明 FUSE 与沙箱冲突 |
| egui 0.x 破坏性升级 | 中 | 锁版本；升级单列任务 |
| 控制协议变更破坏前端 | 中 | v1 冻结；未知字段忽略；版本不符拒绝 |
| 构建基线漂移（在 24.04 上出包） | 中 | CI 固定 22.04 容器；产物 `ldd` 检查符号版本 |
| **口令经 IME 进程泄露（Linux）** | 中高 | H1 强制直通输入；负向测试见 §11 |
| 系统级转储捕获口令 | 低（H4 后仅限短命 helper 的 120 s 窗口） | H3 + H4；helper 自身 `PR_SET_DUMPABLE=0`，且不落日志 |
| GUI 依赖树引入图片/URL 解析面 | 低 | §8 依赖裁剪 + `cargo tree` 断言 |
| Win10 用户无法安装（最低版本上调） | 中 | README 明确写"需要 Win11 22H2+"，不提供"忽略检查"开关 |

---

## 13. 裁决与待确认

### 13.1 按"安全第一"已裁决

| 议题 | 裁决 | 依据 |
|---|---|---|
| 框架 | **egui**；Tauri 与 GTK/Qt/Electron/Flutter 全部出局 | 违反 I2 / I3 / I6，见 §1.1 |
| 口令路径 | **H4 必做**：GUI 只传句柄、不传字节；helper 为独立最小二进制 | I1 的结构性实现，§6.4 |
| TUI | **不做** | 新增终端转义注入面，收益被 `status --json` 覆盖 |
| 最低版本 | Ubuntu 22.04 / Windows 11 22H2+ | EOL 系统不进威胁模型，§5.5 |
| GUI 默认不编 | **是** | 最小化"被默认启动"的表面 |
| 自动更新 | **不做** | I6，§8 |
| QZSBOX 同壳 | **是**，同一二进制两个页面 | 共用一套已审计的 GUI 依赖，不新增第二套依赖树 |
| `sealer.html` | **不做**（已结，QZSBOX 文档已标为否决） | ① 受众是开发者，`qzsbox` CLI 已足够；② 明文会进入无法 `zeroize`、无法禁 dump 的浏览器进程；③ 需长期维护 JS/WASM 与 Rust 的逐字节对齐（依赖 VECTORS 冻结） |

### 13.2 仍需你确认

1. **QZSFS 错误码表**由 M0 统一制定，GUI 只做映射；M0 前 GUI 按 errno 直出，不新增码值。

---

## 附录 A：参考资料

- Tauri 发行与 Linux 基线要求：https://tauri.app/distribute/debian/
- WebKitGTK + NVIDIA DMA-BUF 白屏（2026-10 仍在跟踪）：https://bugs.webkit.org/show_bug.cgi?id=280210
- GTK Win32 后端 GL/Vulkan 需 opt-in DComp：https://discourse.gnome.org/t/gtk-win32-gl-and-vulkan-renderers-are-never-used-by-default-because-they-require-dcomp-which-is-opt-in/39588
- egui 测试框架 `egui_kittest`：https://docs.rs/egui_kittest/latest/egui_kittest/
- Slint 许可：https://slint.dev/faqs
- WinFsp 许可（GPLv3 + FLOSS 例外）：https://winfsp.dev/com/
- 本仓库：`QZSFS-方案设计.md` §7.4（Strict Profile）、§2.3/§5.1（密钥生命周期）、§8.1（性能目标）

## 附录 B：与 Strict Profile 的关系

**UI 不在 Strict Profile 的等价性承诺范围内。** 7.4 的判定对象是"同一个 `.bin` 在两个平台上可执行的操作集合与结果"，UI 只是这些操作的展示层：

- 布局、字体、控件样式本就可以不同，不影响任何返回码与字节内容；
- 但只要 GUI 参与**决策**（校验文件名、决定挂载参数、改写返回码），它就不再是展示层，必须回归 core；
- 因此铁律 1 不是风格建议，而是 Strict Profile 在 UI 层的延伸——**GUI 里每多一条规则，7.4 的"单一模式"就多一个破口。**

判据一句话：**删掉 GUI，同一份 core 的行为必须完全不变。**
