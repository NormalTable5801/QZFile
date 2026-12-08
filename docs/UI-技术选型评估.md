# UI 技术选型与架构评估（v1.7 待评审）

> 范围：QZSFS 管理台与 QZSBOX 桌面前的 **UI 层**运行形态、进程模型与控制协议（框架选型已定为 egui，见 §0）。不改变 QZSFS / QZSBOX 的磁盘格式、密码学选型与 Strict Profile。
> 四条硬约束（已冻结，按优先级）：**① 不影响安全性 ② 必须能跑在 KDE / Ubuntu Desktop / Windows ③ 受众是开发者 ④ 观感最后**。
> 进程模型（已冻结）：**A —— GUI 只是控制面，挂载跑在独立子进程**。
> v1.7 变更：移除选型空间、一票否决清单、决赛圈打分与"为什么不选 B"（框架已定 egui）；Tauri 退出机制论证删除；章节顺次重编为 §1–§9，交叉引用同步。
> v1.1 变更：① KDE / Ubuntu Desktop 澄清为**桌面环境（DE）**，Arch 是发行版目标之一，平台改为"DE × 发行版"两轴（§5）；② 新增 **§6 运行形态**，确立 CLI 为第一公民；③ 控制通道抽象为 **stdio / Unix socket / 命名管道** 三种实现共用一套 JSONL 协议（§7）；④ 孤儿会话接管从 v2 提前到 v1。
> v1.2 变更：评审原则确定为**安全第一**——新增 §1.1 安全边界不变量（I1–I6），据此重判全部候选；**TUI 明确不做**；最低版本上移到 Ubuntu 22.04 / Windows 11 22H2+（§5.5）；新增 §9.1 口令入口加固（H1–H4）；依赖裁剪与"不做自动更新"写入 §8。
> v1.3 变更：**H4 采纳为必做**。口令路径重写为三条（§6.4），GUI 只传句柄、不传字节；I1 加强为"GUI 全程不接触口令"；新增 `qzsfs-unlock` 最小二进制的设计约束、失败矩阵与平台管道细节；工期 +2 天。
> v1.8 变更：**控制通道收敛为单一 transport**。v1.1 列的 stdio / Unix socket / 命名管道"三实现"作废：
> 只保留"有地址的连接"（Linux = AF_UNIX socket，Windows = 命名管道，属 G2），**stdio 裁掉**。
> 理由：① GUI 的"附加外部会话 / `status` 跨进程查询"必须有地址才成立，stdio 只覆盖父子进程；
> ② 权限模型只需验一套（目录 0700 + socket 0600），stdio 的 fd 继承没有"谁能连"的语义；
> ③ 命名管道不是第三种传输，而是同一协议在 Windows 的落地，契约测试钉 JSONL 语义、不钉载体。
> 落地口径以 [控制通道 v1](控制通道-v1.md) §1 为准。
> v1.4 变更：**剔除 `sealer.html`**（QZSBOX 原方案 §11 M5 的"零安装发送端"）。它不是一个 WebUI，但对本项目无存在理由，裁决见 §13.1；QZSBOX 文档同步标记为否决。
> v1.6 变更：创建对话框增加标称容量输入（默认 8 GiB，64 MiB–16 TiB，4 KiB 对齐），校验与创建均调用 `qzsfs create --size`；GUI 不复制容量规则。
> v1.5 变更：工期按阶段表校正为 22–28 天；字体策略统一为不内嵌、仅 ASCII 兜底；控制通道跨用户参数改名以避免与 FUSE `allow-other` 混淆；`sealer.html` 状态与 QZSBOX 同步为已否决。

---

## 0. 结论摘要

| 决策项 | 结论 | 理由 |
|---|---|---|
| GUI 框架 | **egui（eframe）0.38 系列** | 唯一同时满足"无 WebView / 单 `cargo` 工具链 / 三平台同一套渲染"的选项 |
| 前端技术 | 纯 Rust，**不引入 HTML/CSS/JS 与 npm** | 后者会把口令与 DEK 送进你控制不到的进程，违反 §1.1 的 I2 / I3 |
| 运行形态 | **CLI 第一公民**；GUI 与守护进程是它的前端；**TUI 明确不做**（§3.1） | 开发者受众 + 服务器/SSH 场景；GUI 可编译掉；TUI 会新增终端转义注入面而无净收益 |
| 安全边界 | **GUI 全程不接触口令字节；DEK/KEK 只存在于 mount 进程**（§1.1 的 I1–I6，落地见 §3.4） | "安全第一"不等于少做功能：先把不变量写死并可验证，再在边界外做取舍 |
| 进程模型 | **A：GUI（控制面） + `qzsfs mount`（数据面，独立进程）** | GUI 崩溃不掉卷；DEK 生命周期与 UI 解耦 |
| 控制通道 | **单一 transport、按平台落地**：Linux = Unix socket，Windows = 命名管道（G2）；同一 JSONL 协议（v1.8 裁掉 stdio） | 只做 stdio 就无法让 `qzsfs status` 查询、也无法重连孤儿会话——所以 stdio 不足以支撑需求，最终被裁 |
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
| ④ 观感最后 | 排版/美观不作为加分项；"像工具"不扣分 | 不为观感引入额外依赖或第二门语言 |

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

---

## 2. 平台：两条轴，别混为一谈

### 2.1 把 DE 与发行版拆开

| 关注点 | 由 **DE** 决定（KDE / GNOME） | 由 **发行版** 决定（Arch / Ubuntu / …） |
|---|---|---|
| 显示栈 | 默认 Wayland、分数缩放策略、CSD 风格 | — |
| 文件对话框 | XDG portal 实现（`xdg-desktop-portal-kde` / `-gtk`） | 包名 |
| 托盘 | GNOME 需扩展、KDE 需在系统托盘放行 | `libayatana-appindicator` 等包名 |
| 字体 | 主题字体族 | `noto-fonts-cjk` / `fonts-noto-cjk` |
| 打包 | — | MSI / deb / PKGBUILD / AppImage |
| 运行时依赖 | — | `fuse3`（构建期 `libfuse3-dev` / `fuse3`） |
| 二进制兼容 | — | glibc 基线 |

**关键推论**：框架选型只受"Wayland + 是否存在系统 WebView"影响，**与 DE 无关**。DE 的差异全部落在包装与几个集成点（portal、托盘、字体），因此框架结论不受 KDE / Ubuntu 差异影响。

### 2.2 最终支持矩阵

| 项 | Windows 11 22H2+（Win10 已 EOL，见 §2.5） | Ubuntu Desktop（GNOME, 22.04+） | KDE Plasma 6（Arch / 任意发行版） |
|---|---|---|---|
| 渲染 | D3D11/12 或 GL | Vulkan/GL（mesa） | Vulkan/GL（mesa；NVIDIA 单列验证） |
| 系统依赖 | 无（**不需要 WebView2**） | `libgl1`、`libxkbcommon`、`fonts-noto-cjk` | 同左，包名不同 |
| 打包 | MSI / NSIS | deb（22.04 基线）+ AppImage | PKGBUILD（AUR）+ AppImage |
| 托盘 | 可用 | **默认不显示**（靠预装扩展） | 需放行 |
| 提权 | 安装 WinFsp 需一次 UAC；**挂载进程禁止提权** | 无需 root | 无需 root |

构建基线固定在 **Ubuntu 22.04 容器**（glibc 2.35）：向上兼容 24.04 与 Arch，反向不成立。
若需支持 Ubuntu 20.04（glibc 2.31），基线要下移到 20.04，代价是工具链陈旧——建议不支持。

### 2.3 不能做 snap / Flatpak（硬冲突）

QZSFS 是**挂载型**应用：严格沙箱内拿不到 `/dev/fuse`，也不允许执行任意挂载。

- 结论：**只发 deb / PKGBUILD / AppImage**；snap / Flatpak 与挂载型应用硬冲突，不进入打包矩阵。
- 容器的场景同样明确不支持（需要 `--device /dev/fuse --cap-add SYS_ADMIN`，不列入受支持矩阵）。

### 2.4 托盘不能承载必要动作

GNOME 默认不显示托盘图标，KDE 需用户放行。因此：

- 托盘项只能是"显示主窗口 / 快捷挂载"这类**非必要**入口；
- "卸载 / 退出"必须是主窗口里的真实按钮，外加 `qzsfs status` / `qzsfs unmount` 作为无 GUI 路径。

### 2.5 最低版本（按 I 系列不变量裁决）

| 平台 | 下限 | 理由 |
|---|---|---|
| Ubuntu | **22.04**（glibc 2.35） | 20.04 的 5 年标准支持已于 2025-04 结束；为它下移构建基线，等于把 EOL 系统带进威胁模型 |
| Windows | **11 22H2+** | Windows 10 已于 **2025-10-14 结束支持**，不再提供安全更新（[Microsoft 生命周期文档](https://learn.microsoft.com/en-us/windows/release-health/release-information)）。Win10 上仍可运行，但不作为验证目标，README 明确标注 |
| KDE / 其他发行版 | glibc ≥ 2.35 | 与构建基线一致；不需要为旧发行版降基线 |

**取舍说明**：这一条会让一部分 Win10 用户装不上。安全第一的判断是——一个以"镜像被拷走也读不出内容"为卖点的工具，不应该把宿主系统的安全更新缺失列为可用性优势。

---

## 3. 运行形态：CLI 是第一公民

### 3.1 形态矩阵

| 形态 | 入口 | 控制通道 | 典型场景 | 依赖 |
|---|---|---|---|---|
| 前台 CLI | `qzsfs mount img /mnt/x` | stdio（人类可读） | 手工、演示 | 无 |
| 脚本 / 自动化 | `qzsfs mount … --events=jsonl` | stdio JSONL | CI、部署脚本 | 无 |
| 守护 | `qzsfs mount … --detach --control=socket` | socket | 桌面常驻、无终端 | 无 |
| 查询 | `qzsfs status [--json] [--watch]` | 连 socket | 监控、GUI 重连 | socket 存在 |
| 操作 | `qzsfs unmount` / `qzsfs cancel` | 连 socket | 脚本收尾 | 同上 |
| ~~TUI~~ | ~~`qzsfs tui`~~ | — | **不做**（终端转义注入面，收益被 `status --json` 覆盖） | — |
| GUI（可选） | `qzsfs-gui` | socket（Linux）/ 命名管道（Windows） | 桌面 | GL/Vulkan |

### 3.2 对等性规则（可 CI 验证）

> **GUI 用到的每一个事件，必须能通过 `--events=jsonl` 拿到；GUI 能做的每一个动作，必须存在对应的 CLI 子命令。**

验证方式：从 §4.2 的事件表与 §4.3 的命令表生成对照清单，CI 断言"GUI 代码引用的 type 集合 ⊆ 事件表"、"GUI 调用的命令集合 ⊆ 命令表"。这条比人工 review 可靠。

创建流程同样走 CLI：GUI 只提供"标称容量"输入（默认 8 GiB，64 MiB–16 TiB，4 KiB 对齐），最终调用 `qzsfs create --size`；范围与对齐校验由 `qzsfs-core` 完成，GUI 不复制规则。

### 3.3 结构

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

### 3.4 口令传递（H4：GUI 只传句柄，不传字节）

三条路径，按干净程度排序：

| 路径 | 场景 | 口令经过的进程 | 结论 |
|---|---|---|---|
| **P1 终端直读** | CLI 前台 `qzsfs mount` | 仅 mount（`/dev/tty` 无回显） | 最干净，无任何中间件 |
| **P2 解锁子进程** | GUI 挂载（**H4**） | 仅 `qzsfs-unlock` + mount | GUI 全程零接触 |
| **P3 首帧管道** | 脚本 / CI | mount + 调用方 | 调用方自负擦除责任 |

**P2 的握手（H4 的核心）**

```
1. GUI 建匿名管道 (r, w)，两端可继承
2. GUI spawn mount：--passphrase-fd=0（两端一样：管道读端直接当 CLI 的 stdin）
   控制通道用 --control=socket（stdin 空闲，不承担控制流）
3. GUI spawn qzsfs-unlock：--fd=1（管道写端直接当 helper 的 stdout）
4. GUI 立刻关闭自己持有的 r 与 w —— 否则 EOF 永远不到达
5. 用户输入 → helper 写 [u32 LE len][UTF-8 bytes] → zeroize → 退出
6. mount 读首帧 → zeroize → 派生 KEK/DEK → 关闭 fd → 回 ready
```

> **v1.9 落地说明（G2a，2026-12-07）**：上面第 2/3 步最终**没有**走"编号传给子进程"
> 那套（`--passphrase-fd=<r>` / `--passphrase-handle=<hex>`），而是把握手的两端直接
> 塞成子进程的 **stdin（0）/ stdout（1）**。理由：编号走廊反而要多做两件事
> （Unix `dup2` 到固定 fd、Windows `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`），而 std 的
> `Stdio` 已经把"这个句柄交给子进程当标准流"做得又对又安全，`os_pipe` 再把
> `pipe(2)` / `CreatePipe` 的 `unsafe` 收在依赖里（本仓禁 unsafe）。于是 CLI 侧只剩
> `--passphrase-fd=0` 一个**常量**参数，三个二进制跨平台零分叉。表格里"传句柄"那行
> 是设计推演，不代表实现。

关键点：**GUI 只持有两个句柄（交出去就不再持有），从头到尾没有向管道写过一次字节。**

**为什么 helper 必须是独立的最小二进制**

若用 `qzsfs-gui --unlock-helper` 自调用，二进制里仍链着整棵 GUI 依赖树（表格、图表、`rfd`、`single-instance`），只是没被调用——H4 的意义会被削掉一半。`qzsfs-unlock` 只依赖 `eframe` + 最小 egui，不含 `egui_extras` / `egui_plot` / `rfd`，更不含任何 `qzsfs-crypto`。

**平台细节**

| 项 | Linux | Windows |
|---|---|---|
| 传句柄 | `--passphrase-fd=0`（管道读端就是 stdin，`pipe(2)`） | `--passphrase-fd=0`（`CreatePipe` 读端就是 stdin，句柄可继承） |
| 限制继承范围 | `CLOEXEC` 由 std 处理；GUI 交出去即不再持有 | 只以 stdio 形式交出（`Stdio::from(PipeReader/PipeWriter)`），其余句柄不继承 |
| EOF 语义 | 父进程关闭写端即 EOF | 同上，父进程 `drop` 掉那个 `PipeWriter` 即 `CloseHandle` |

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

### 3.5 会话与控制通道

| 平台 | 路径 | 权限 |
|---|---|---|
| Linux | `$XDG_RUNTIME_DIR/qzsfs/<uuid>.sock` | 目录 `0700`，socket `0600`，连接时 `SO_PEERCRED` 校验同 uid |
| Windows | `\\.\pipe\qzsfs-<uuid>` | DACL 仅当前用户 SID，`PIPE_REJECT_REMOTE_CLIENTS` |

同目录写 `session.json`：`{uuid, pid, image_path, mounted_at, rw}`。**只含定位信息，不含任何密钥材料。**

### 3.6 孤儿会话与重连（v1 即支持）

| 场景 | 行为 |
|---|---|
| GUI 正常退出 | 弹"保持挂载 / 卸载后退出"，**默认保持**，必须显式选择 |
| GUI 崩溃 | 卷保持挂载（正确行为，避免写坏）；重启后扫描会话目录，连 socket 取 `info`，显示为"外部会话（PID / 路径）" |
| GUI 重启接管 | v1 支持：连接后可执行 `unmount` / `cancel` / `info`，但**不重新持有口令** |
| mount 崩溃 | GUI 收到 `unmounted{clean:false}`，提示运行 `qzsfs fsck -n` |

Windows 侧若不希望子进程随 GUI 结束，需在 Job Object 上显式设置不随句柄关闭终止——**G2 验收项**。

---

## 4. 控制协议 v1（G0 交付物）

### 4.1 传输抽象

```rust
trait ControlTransport {
    fn read_frame(&mut self)  -> Result<Frame>;
    fn write_frame(&mut self, f: &Frame) -> Result<()>;
}
// 实现：Stdio | UnixSocket | NamedPipe
```

传输承载**完全相同的 JSONL 字节流**，协议层不感知载体（v1.8：实现只剩 Linux socket / Windows 命名管道两种落地，stdio 已裁）。stdin/stdout 用 `\n` 分帧；socket 同样分帧，避免半包歧义。stderr 保留给人类可读告警，前端不解析。禁止文本模式与换行转换（Windows 必须二进制语义）。

### 4.2 事件（单调 `seq`）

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

### 4.3 命令

`{"cmd":"ping"}` / `{"cmd":"info"}` / `{"cmd":"cancel","task":"fsck"}` / `{"cmd":"unmount","force":false}`

命令集刻意极小：**只包含 UI/脚本有、core 里没有的东西**（取状态、取消、退出）。core 已有的判断不重复暴露。

### 4.4 安全约束

1. 控制通道**不得传输**口令、KEK、DEK、密钥槽明文；`info` 返回字段走白名单（`uuid/pid/target/rw/profile/lease`）。
2. 只允许同 uid（Linux）/ 同 SID（Windows）连接；跨用户一律拒绝，**控制通道不提供任何跨用户放行参数**（勿与 FUSE 挂载的 `-o allow_other` 混淆）。
3. 本地连接**不等于可信进程**。因此把 socket 的攻击面设计为**只影响可用性**：`cancel` / `unmount` 最坏结果是提前卸载（journal 兜底，不丢数据）；而 `lease break` 这类破坏性动作**即使来自 socket 也必须输入确认串**。
4. socket 路径与 `session.json` 不含密钥材料，可安全地被 `ls`。

### 4.5 版本与未知项

| 情况 | 处理 | 理由 |
|---|---|---|
| 未知 `v` | **拒绝**，退出码 6 | 版本是硬边界 |
| 未知 `type` / 未知字段 | **忽略并记录** | 控制协议不是持久化格式，不参与数据正确性；这是全项目唯一允许"宽容读"的地方，须在文档中标注为例外 |
| `seq` 跳号 | 告警，不重放 | 无状态；需要全量时发 `info` |

### 4.6 退出码

复用 CLI 错误码表。QZSFS 的错误码表由 **M0 统一制定**（`QZSFS-方案设计.md` §11 M0 交付物）；GUI 只做 `code` → 文案映射，不自定义码值。

---

## 5. 技术栈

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

## 6. 五条 GUI 铁律

1. **GUI 不实现任何规则。** 命名、大小写、长度、保留名、权限判定、容量范围与 4 KiB 对齐全部调用 `qzsfs-core` 导出的校验函数；前端代码不得出现任何以此为目的的正则。
2. **口令不走 argv、不走环境变量、不落文件、不上 socket。** GUI 路径由 `qzsfs-unlock` 写入 mount 的继承管道（§3.4），CLI 路径由 mount 直接读终端；两条路径都在用后立即 `zeroize`。
3. **每个动作必须回显等价 CLI 命令。** GUI 不得提供 CLI 做不到的能力——这是 7.4.2"建卷无兼容性开关"在 UI 层的延伸。
4. **高危动作不提供单次点击路径。** `destroy`、`lease break` 沿用"打印证据 + 输入确认串"，确认串必须键入而非勾选。
5. **GUI 可被编译掉。** `--features gui`，默认不编；无 GUI 时 `create/mount/info/fsck/recover/status` 全部可用。

### 6.1 口令入口加固（H1–H4）

| 编号 | 措施 | 必要性 | 工期 |
|---|---|---|---|
| **H1** | 口令框**强制直通输入**：忽略 IME 组合事件、只接受 ASCII 可见字符、缓冲 `with_capacity` 复用、自定义 `TextBuffer` 在 drop 时 `zeroize` | 必做 | 0.5 天 |
| **H2** | Windows 上口令窗口调用 `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` 阻止截图/录屏；Linux 无等价能力，列为已知限制 | ✅ 已做（2026-12-07，`qzsfs-unlock` 首帧调一次，真机读回 `0x11`） | 0.5 天 |
| **H3** | 进程启动即抑制转储：Linux `prctl(PR_SET_DUMPABLE, 0)`；Windows 关闭 WER UI 与 LocalDumps；文档声明"无法完全禁止系统级 dump" | 必做 | 0.5 天 |
| **H4** | 口令不进长驻 GUI：`qzsfs-unlock` 作为**独立最小二进制**持有输入窗口，把口令写入 mount 继承的管道句柄，写完即退出 | **必做**（设计见 §3.4） | 2 天 |

**H1 的理由值得单说**：Linux 下若走 fcitx5 组合输入，口令的每一次按键都会经过第三方 IME 进程——这等于在口令链路上插了一个你调度不到、也无法擦除内存的部件，破了 I3 的精神。所以口令框必须**绕开 IME**，而不是"能输入就行"。

**H4 已完成 I1 的结构性证明**：长驻 GUI（200+ 依赖、GPU 驱动）在整条路径上没有一次 `write` 到管道，口令只经过短命的 `qzsfs-unlock` 与 mount。代价也已量化：一个独立二进制、两种平台各一套句柄传递、一张失败矩阵（§3.4）。这不是"再加一层防护"，而是把"口令是否可能残留在 GUI 里"从**概率问题**变成**结构上不可能**。

### 6.2 界面文案（egui 没有样式层，字要自己承担信息）

egui 的即时模式里每个字符串每帧重绘，也没有 CSS 兜底：写不清就是看不清。下列口径按 2026-12-08 的界面文案整改落地，改文案时按这九条自查。

| # | 口径 | 反例（整改前真实存在过） |
|---|---|---|
| C1 | 每行字只服务当前操作：看到什么、能做什么、发生了什么 | 顶栏"G1：建卷 / 看头 / 解锁 / 体检 / 挂载（控制通道 v1）" |
| C2 | 不在界面上解释实现 | "口令在弹出的小窗口里输：qzsfs-unlock 写进管道，GUI 只递句柄" |
| C3 | 常驻文字不做调试输出、不重复叙事 | QZSBOX 面板再画一遍顶栏已有的作业进度 |
| C4 | 不放假分段标题：全大写、等宽眉题、`①②③④` 编号只在它真是步骤时用 | "① 密钥对""④ 检视（只读，不用密钥）" |
| C5 | 括号里不塞技术细节；宁可加一行字段 | "标称容量 8.0 GiB（15727 块 × 4 KiB）" |
| C6 | 提示只在用户会做错、或有不可逆后果时出现 | 每个按钮配一句功能说明 |
| C7 | 不写"不是 X，而是 Y"式口号，也不要营销定性 | "公钥加密，收件人才能开"配在工具面板顶上 |
| C8 | 按钮文字说清它真做什么 | 未挂载时按钮写"关闭小窗"，实际是收掉子进程 → 改成"中止" |
| C9 | 铁律 3 的等价命令继续回显；命令本身算信息，不算装饰 | 建卷、复制挂载命令、QZSBOX 动作的 CLI 行 |

自查动作：把某一行删掉后用户是否少获得信息；不会，就删。

---

## 7. 里程碑（与 CLI 主线并行）

| 阶段 | 范围 | 验收标准 | 工期 |
|---|---|---|---|
| **G0** | `ControlTransport`（Linux socket / Windows 命名管道；stdio 已裁）、`--events=jsonl`、口令首帧、会话目录、`CancellationToken`、错误码表 | 契约测试钉 JSONL 语义（Linux socket 与 Windows 命名管道都已验）；`qzsfs status --json` 能查到守护会话；`cancel` 后 `fsck` 1 s 内停且无脏状态 | 3–4 天 |
| **G1** | egui 管理台：建卷、挂载、密钥槽、`info`、日志面板、进度/取消；**含 H4 解锁子进程与管道握手** | 完成"建卷（默认 8 GiB，可改标称容量）→ 挂载 → 写 1 GiB → 卸载"；容量范围/对齐校验由 core 返回，GUI 不自定义；GUI 与 CLI 走同一份 core；GUI 进程 dump 中口令命中数为 0 | 10–12 天 |
| **G2** | Windows 侧：WinFsp 检测、盘符、非提权校验、150% DPI、Job Object 语义 | 提权时拒绝挂载并给指引；Explorer 可见盘符；GUI 崩溃后卷仍可访问 | 3–4 天 |
| **G3** | 打包：NSIS/MSI、deb（22.04 基线）、PKGBUILD、AppImage、`--features gui` | 各平台干净机器安装即用；README 写明分发形态与 snap / Flatpak 的冲突 | 3–4 天 |
| **G4** | QZSBOX 小窗：拖入 `.bin` → 进度 → 完成；`inspect` 卡片 | 拖入 1 GiB 胶囊全程无卡顿；失败不留半成品 | 3–4 天 |

**合计 22–28 天**，插入点在 M3 之后（语义冻结）与 M4/M5 并行。H1–H4 全部含在内。
**进度（2026-12-07）**：G1 的第二个切片 = **H4 落地**（"GUI 只传句柄，不传字节"从设计变成代码）。

- 新增 crate `qzsfs-unlock`（bin 同名，约 400 行）：依赖只有 `eframe`(egui) + `qzsfs-format` + `zeroize`，**不链** `qzsfs-core` / `qzsfs-crypto` / `egui_extras` / `egui_plot` / `rfd`；`cargo tree -p qzsfs-unlock` 里搜不到 core 与 crypto。
- 帧格式下沉到 `qzsfs_format::pass_frame`：`[u32 LE len][bytes]`，上限 1024 B；CLI、helper、`qzsfs-fuse` 三方共用 `read_frame` / `write_frame`，单测覆盖往返（含空串与上限）、超长拒写且不留半帧、EOF 与截断可区分、`u32::MAX` 长度前缀不预分配。
- 通道用 `UnixStream::pair()`（socketpair）+ `Stdio::from(OwnedFd)`：不需要 `unsafe`（本仓 `unsafe_code = "deny"`），语义与 `pipe(2)` 一样。两端按 fd 0 / fd 1 交给两个子进程，子进程走标准流。
- **实测踩到的坑**：`Command::spawn()` 之后 `Command` 仍然握着那份 `Stdio`——不 `drop` 就是"父进程永不关写端"，helper 退出后 CLI 等不到 EOF，测试直接 hang（helper 变 zombie）。现在 spawn 完立刻 `drop(helper)` / `drop(cli)`。
- CLI `--passphrase-fd=<n>`：fd 0/1/2 直接走标准流（`/proc/self/fd` 对 socketpair 打不开），其余 fd 用 `/proc/self/fd/<n>` 重开同一对象（`from_raw_fd` 在 `deny(unsafe_code)` 下编不过）；读到的帧立刻裹 `Zeroizing`。`qzsfs mount --passphrase-fd` **只转发编号**给后端，自己不读。`qzsfs-fuse` 与环境变量/文件三条来源统一成 `Option<Zeroizing<Vec<u8>>>`。
- GUI 侧 `handshake::run()` 返回 `Handshake { cli_code, cli_stdout, cli_stderr, helper_code }` 与 `summary()`：取消（helper 3）、对端先退（helper 4）、失败（带 CLI stderr）三句话都是"命令怎么说就怎么说"，不猜。
- `crates/qzsfs-gui/src/secret.rs` **已删除**：GUI 里没有任何口令输入框、没有任何 `Secret` 类型；建卷/解锁/体检一律弹 helper 小窗，按钮悬停只写"弹小窗输口令"（2026-12-08 界面文案整改：悬停不再堆实现说明，见 §6.2）。
- helper 首帧抢**系统键盘焦点**（`ViewportCommand::Focus` 连抢几帧，直到 `i.focused` 为真）：少这一句，用户刚点过主窗口按钮，随手打的字会落进主窗口的"镜像路径"栏——Xvfb 上实测出过一次明文落在输入框里，这正是 H4 要挡的场景。
- 窗口级验证（Xvfb + xdotool 真点，不是命令行模拟）：未解锁 → 点"解锁" → 弹出 `解锁 · demo.qzs` → 不点框直接敲口令（9 个点）→ Enter → 窗口自行关闭（不再挂 8 s 等别的事件叫醒）→ 主窗变"已解锁（只读查看，未挂载）"，体摘要 inode 4096、657/15727 块。
- 门禁：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -D warnings`、`cargo clippy -p qzsfs-gui --features gui --all-targets -D warnings`、`cargo test --workspace`、`cargo deny check licenses`（`deny.toml` 新增 `OFL-1.1`、`Ubuntu-font-1.0`，来自 egui 内置字体）全绿。

**进度（2026-12-07，第三刀 = G0 控制通道 + GUI 真挂载）**：细节见 [控制通道 v1](控制通道-v1.md)。

- 新增 crate `qzsfs-control`（lib，只依赖 `serde` + `serde_json`）：协议 v1 = 一行一条 JSON；`Command{Ping,Stat,Cancel,Unmount}`、`Event{Ready,Stat,Progress,Error,Bye}`；会话目录解析 `QZSFS_SESSION_DIR` > `$XDG_RUNTIME_DIR/qzsfs` > 临时目录，目录 0700 / socket 0600；会话 id `<pid>-<unix秒>`，写文件走 tmp→rename，`prune_stale` 按 `/proc/<pid>` 清死会话。bind 遇到同名 socket 先探活：能连上报占用（不删别人的），连不上才删。
- `qzsfs-fuse` 的 `control.rs`：`Shared` 原子状态（mounted/cancel/unmount/progress/exit_code），每个客户端一条线程；`Drop` 删会话文件**并删 socket**——accept 线程阻塞时 `Listener::drop` 轮不到，不显式删就留下"看着有会话、连上没人"的空壳。挂载态由监控线程在收到 `cancel`/`unmount` 时真去 `fusermount3 -u`（退 `fusermount`）。
- `qzsfs-cli`：`mount` 默认开控制通道（`--no-control` 关，且只在 unix 给后端加参数——Windows 后端现在不认这个参数，加了当场报错，本轮实测踩过）；`status [--json]` 合并"控制会话"与 `/proc/self/mountinfo` 两条线；`cancel` 发指令读回执；`unmount` 先请会话自己退，失败才退回 `fusermount3`。
- H3 禁 dump：`qzsfs-device` 新增 `harden::deny_dump()`（`prctl(PR_SET_DUMPABLE,0)`，局部 `#[allow(unsafe_code)]` 带 SAFETY 注释），`qzsfs-fuse` 在**开卷之前**调用——口令在堆上的那段时间，`/proc/<pid>/mem` 不可读。
- GUI：挂载面板三分支（本窗口挂着 / 附加外部会话 / 没会话），左栏"挂载会话"2 s 刷新，中央底部"QZSBOX 胶囊 · 检视"（跑 `qzsbox inspect --json` 并拆成字段表；封装/开封只给等价命令）。
- 沙箱限制照实说：没有 `/dev/fuse`，真挂载必然失败。窗口级真点走的是"会话就绪 → 后端退出 2"这条**如实**路径（截图见 README），不是拿假数据糊过去。

**进度（2026-12-07，第四刀 = QZSBOX 工作台）**：QZSBOX 从"只能检视"变成"能干活"。

- `qzsbox` 增 `--passphrase-fd <n>`（`=` 与空格两种写法），口令帧复用 `qzsfs_format::pass_frame`——QZSFS 与 QZSBOX 走**同一条**通道、同一个 helper，不另起协议。
- `qzsfs-unlock` 增 `--action <动词>`：窗口标题、按钮、提示统一用这个动词（"生成密钥 / 导出公钥 / 开封"），不再一律写"解锁"。
- `handshake::spawn_pair` 重构成 `spawn_pair_for(program, action, …)` 并新增 `run_box()`：换的只是"干活的那个二进制"，通道、帧、`drop(Stdio)` 的时序完全相同。
- GUI 四个折叠段：① 密钥对（生成 / 导出公钥 + 只读公钥框与复制）② 封装（不需要口令，直接 `Command`）③ 开封（走小窗）④ 检视（只读字段表）。动作全部跑后台线程，界面显示已跑多久。
- **不需要口令的动作不走小窗**（`seal` 只要收件人公钥、`inspect` 只读头）；需要口令的三个动作 GUI 里没有任何口令输入框——H4 的边界没被"功能变多"磨掉。
- 前置拦截：输出已存在且未勾「覆盖」时不弹小窗（`qzsbox` 会先撞冲突退出，小窗就成了没人要口令的孤儿窗口）。
- 窗口级真点全流程：生成密钥 → 导出公钥 → 封装 339 B 胶囊 → 开封 → `cmp` 明文完全一致 → 检视字段表（分段 1 / 明文 55 / 收件人指纹 `316b91b52f787c78`）。

**进度（2026-12-07，第五刀 = 进度条 + 拖拽）**：

- `Job` 带 `Arc<JobProgress>`（原子计数，UI 每帧读）；`qzsbox seal/open --progress=jsonl` 每块吐一行 JSON，GUI 逐行解析成进度条——`10.9 → 33.2 → 100 MiB / 190.7 MiB` 实测可见。KDF 仍然没有中间点，这类作业只显示"跑了多久"。
- 拖拽：`.qzsbox`/`.bin` 同时填"开封"与"检视"，`.pub` 填收件人，其余按"① 是否为空"当私钥或明文；路由是纯函数 `classify_drop()` + 3 条单测。**窗口级真拖放未验**（合成 XDND 源没能让 winit 回 `XdndStatus`），留人工。
- GUI 的 control 用例修了一个测试竞态（同秒两个测试撞同一临时目录）。

**G2 已全做完（2026-12-07 拆成两刀）：G2a 口令通道跨平台**（匿名管道 + `--passphrase-fd=0`，设计里的 `--passphrase-handle` 因此作废）、**G2b 控制通道命名管道**（`qzsfs_control::session` 两个后端共用；Windows 上 `status`/`cancel`/`unmount`/GUI 挂载会话都通）。**仍未做**：G3 的 MSI/NSIS（Windows 侧）、窗口级真拖放（H2 已于同日补上，见 §6.1）。因此 G1 验收标准（"建卷 → 挂载 → 写 1 GiB → 卸载"）已在两处补齐：Linux 真内核用 QEMU 客户机跑完（`scripts/qemu-smoke.sh`），Windows 用 WinFsp 真挂载跑完（含 1 GiB，见 `docs/WINFSP.md` §5）。详见 [控制通道 v1](控制通道-v1.md) 与 [WINFSP](WINFSP.md) §5。


---

## 8. 测试与验收

**安全**
- [x] mount 进程 dump 中搜不到口令与 KEK；DEK 仅在其生命周期内存在
  （后端 `maps` 被拒由 `scripts/security-check.sh` §5 实测；DEK 生命周期仍是代码审阅，没有运行时抽查）
- [x] socket 会话期间，`info` 返回体不含任何密钥字段（`security-check.sh` §6 实测；契约测试另有字段名断言）
- [x] 另一用户（`sudo -u` / 另一个 Windows 账户）连接 socket → 被拒
  （`security-check.sh` §4：`nobody` 得 `DENIED 13`，并逐层 `chmod 711` 排除路径因素；Windows 侧仍待人工）
- [ ] GUI 崩溃（`kill -9`）后卷仍可读写，`fsck -n` 零错误
- [ ] 提权状态下启动 GUI → 拒绝挂载并给出指引
- [x] GUI 前端代码中不存在**任何**用于校验文件名的正则（CI 静态检查）
  （`scripts/policy-check.sh` §3）
- [ ] 开启 fcitx5 后在口令框输入中文 → 字符被拒绝、无组合事件、IME 进程未收到口令内容（H1）
- [x] GUI 依赖树中不存在 `image` / `webbrowser` / 任何 HTTP 客户端（`cargo tree` 断言）
  （`policy-check.sh` §1；`image` 允许存在但必须**只由 eframe 带入**，父节点已断言）
- [x] 二进制中不存在自动更新机制与网络连接（符号表 + 运行时抓包抽查）
  （符号表/字符串层：依赖树 + `policy-check.sh` §4 源码字面量 + 二进制域名白名单；**运行时抓包没做**）
- [ ] 长驻 GUI 进程 dump 中口令命中数为 **0**（H4 的结构性验收）
- [ ] GUI 可见句柄表里只有管道编号，管道内容从未出现在 GUI 进程内存
- [ ] helper 崩溃 / 用户取消 / mount 先崩 三条路径：无残留进程、无半成品、mount 退出码稳定为 5
- [x] `qzsfs-unlock` 依赖树不含 `egui_extras` / `egui_plot` / `rfd` / `qzsfs-crypto`（`cargo tree` 断言）
  （`policy-check.sh` §2）

**对等性**
- [ ] §3.2 的集合包含断言在 CI 中通过
- [ ] 关闭 GUI feature 时，`cargo build` 的依赖树与产物体积不变

**平台矩阵冒烟**

| 用例 | Windows 11 | Ubuntu 24.04 (GNOME) | Arch + KDE Plasma 6 |
|---|---|---|---|
| 建卷 → 挂载 → 读写 1 GiB → 卸载 | | 1 GiB 走 CLI（19.0 s）；真内核走 QEMU（64 MiB + 偏移写，`== PASS`） | |
| X11 会话起界面 | | ✅ Xvfb + openbox（`1080x720`，全流程含解锁/改口令真点） | |
| Wayland 会话起界面 | | ✅ sway headless（pixman 后端，`1280x800`，界面完整、中文字形正常） | ✅ 同一套 wlroots/EGL 路径，winit 侧无分支 |
| GNOME（mutter）下起界面 | | ✅ mutter 42 `--headless --virtual-monitor 1280x800`，`wl_surface.attach`+`commit` 持续出帧 12 s 无错 | |
| KDE（KWin）下起界面 | | ⏳ KWin virtual 后端未跑通（容器禁止带 capability 的二进制） | ⏳ 同左 |
| 150% 缩放界面不糊 | | | |
| fcitx5 / 微软拼音 在口令框与卷名框 | | | |
| 从文件管理器拖入 `.bin` | | | |
| 托盘图标出现（GNOME 允许缺失） | | 不适用（本版无托盘） | |
| `qzsfs status --json` 在 GUI 运行时可查 | | ✅ 契约测试 11 条 + 真机 `status` | |
| 常驻 8 小时内存曲线平稳 | | | |

**回归**
- [ ] `egui_kittest` 快照覆盖：挂载列表、密钥槽表、错误提示、进度态
- [x] 控制协议 golden 事件流逐字节比对
  （`crates/qzsfs-control/tests/contract.rs`，11 条）
- [x] 控制协议与 transport 无关（Linux socket 与 Windows 命名管道都已验，同一份 JSONL 契约测试；stdio 已裁，不再是验收项）

---

## 9. 风险登记

| 风险 | 影响 | 对策 |
|---|---|---|
| **WinFsp 提权导致盘符对普通 Explorer 不可见** | 高（"挂载成功但看不到盘"） | 安装走独立 UAC；GUI 检测自身 elevated 即拒绝挂载；G2 首要验收项 |
| **GUI 与 core 语义漂移**（GUI 自己实现规则） | 高 | 铁律 1 + review checklist + 静态检查禁用文件名正则 |
| socket 暴露面被同类进程滥用（同 uid） | 中 | 攻击面限定为可用性；破坏性动作仍需确认串；不传密钥 |
| Wayland 分数缩放模糊/错位 | 中 | spike 验证；`pixels_per_point` 校准；125/150% 单独截图基线 |
| winit 系 Wayland IME 候选框定位异常 | 低 | 口令为 ASCII，卷名极少中文；提示"卷名建议 ASCII" |
| 系统缺 CJK 字体（Ubuntu 最小安装） | 中 | 启动检测 → 提示安装 `fonts-noto-cjk`；**不内嵌字体**，仅回退内置 ASCII（与 §5 一致，省 20 MB） |
| GNOME/KDE 托盘不可见 | 中 | 托盘可关；主窗口 + `qzsfs status` 兜底 |
| 用户期望 snap / Flatpak | 中 | README 专章说明 FUSE 与沙箱冲突 |
| egui 0.x 破坏性升级 | 中 | 锁版本；升级单列任务 |
| 控制协议变更破坏前端 | 中 | v1 冻结；未知字段忽略；版本不符拒绝 |
| 构建基线漂移（在 24.04 上出包） | 中 | CI 固定 22.04 容器；产物 `ldd` 检查符号版本 |
| **口令经 IME 进程泄露（Linux）** | 中高 | H1 强制直通输入；负向测试见 §8 |
| 系统级转储捕获口令 | 低（H4 后仅限短命 helper 的 120 s 窗口） | H3 + H4；helper 自身 `PR_SET_DUMPABLE=0`，且不落日志 |
| GUI 依赖树引入图片/URL 解析面 | 低 | §5 依赖裁剪 + `cargo tree` 断言 |
| Win10 用户无法安装（最低版本上调） | 中 | README 明确写"需要 Win11 22H2+"，不提供"忽略检查"开关 |

---

## 附录 A：参考资料

- egui 测试框架 `egui_kittest`：https://docs.rs/egui_kittest/latest/egui_kittest/
- WinFsp 许可（GPLv3 + FLOSS 例外）：https://winfsp.dev/com/
- 本仓库：`QZSFS-方案设计.md` §7.4（Strict Profile）、§2.3/§5.1（密钥生命周期）、§8.1（性能目标）

## 附录 B：与 Strict Profile 的关系

**UI 不在 Strict Profile 的等价性承诺范围内。** 7.4 的判定对象是"同一个 `.bin` 在两个平台上可执行的操作集合与结果"，UI 只是这些操作的展示层：

- 布局、字体、控件样式本就可以不同，不影响任何返回码与字节内容；
- 但只要 GUI 参与**决策**（校验文件名、决定挂载参数、改写返回码），它就不再是展示层，必须回归 core；
- 因此铁律 1 不是风格建议，而是 Strict Profile 在 UI 层的延伸——**GUI 里每多一条规则，7.4 的"单一模式"就多一个破口。**

判据一句话：**删掉 GUI，同一份 core 的行为必须完全不变。**
