# Windows 挂载后端（M5 / WinFsp）

> 状态：**代码完成、真机挂载跑通**（2026-12-06 首轮，2026-12-07 补 1 GiB）。
> 建目录 / 写 32 MiB / **写 1 GiB** / 读回 / 改名覆盖 / 删除打开中的文件 / 卸载后 `fsck` 全过；
> 只剩 W4（VS Code 保存）要人点一次，见 §5。
> 1 GiB 那条 2026-12-07 复核**没有退化**：写 10.05 s（约 102 MiB/s）、读 5.63 s（约 182 MiB/s），
> 见 §7-4。
> 三平台是**平等实现**：Windows 不是"抽检平台"，缺口照样记在 `TEST-PLAN.md` 欠账里。

---

## 1. 它在哪、怎么长出来的

| 层 | 文件 | 职责 |
|---|---|---|
| 协议适配 | `crates/qzsfs-winfsp/src/fs.rs` | 实现 `FileSystemContext`：路径 ↔ inode、句柄、目录项打包、NTSTATUS 映射 |
| 写回缓存 | 同上（`Cache`） | 按 inode 攒脏区间（上限 1 MiB）+ 128 KiB 预读窗口，和 fuse 侧同一套策略 |
| 挂载入口 | `crates/qzsfs-winfsp/src/lib.rs` | `mount()`：开卷（脏卷自动重放）、建 `FileSystemHost`、`start()` |
| 命令行 | `crates/qzsfs-winfsp/src/bin/qzsfs-winfsp.rs` | `qzsfs-winfsp [--ro\|--rw] <镜像> <挂载点> [口令]` |

语义一行都不在这里：所有读写、目录、改名、截断都转给 `qzsfs-core::Volume`，
和 `qzsfs-fuse` 是同一条路。这里只做"WinFsp 要什么形状，就翻成什么形状"。

**为什么必须有写回缓存**：没有它时 WinFsp 的一次 8 MiB `write` 会按 4 KiB 落
事务，32 MiB 写了 4 分钟（debug）/ 也远慢于 fuse 侧。现在按 inode 合并，
同一段数据一次事务写下去。

依赖：`winfsp 0.13`（GPL-3.0，见 §6）+ `winfsp-sys 0.12`（只为拿
`FILE_ACCESS_RIGHTS` / `FILE_FLAGS_AND_ATTRIBUTES` 两个 newtype）。
构建脚本调用 `winfsp_link_delayload()`，所以**编译期不要求 WinFsp 在场，运行时才解析 DLL**；
运行时装了 WinFsp 的机器一般已把 `bin` 加进 PATH，没加就手动 `set PATH=%PATH%;D:\Program Files (x86)\WinFsp\bin`。

---

## 2. 翻译表

### 2.1 路径

WinFsp 给的是 `\dir\file` 的 UTF-16 名字，core 认 `/dir/file`：

| WinFsp | core |
|---|---|
| `\` | `/` |
| `\a\b` | `/a/b` |
| `/a/b`（有些调用方直接给斜杠） | `/a/b` |

`split_path` 负责"父路径 + 末级名字"，目录带尾分隔符（`\a\`）也认。
根没有父，`create`/`rename` 碰到根直接 `STATUS_INVALID_PARAMETER`。

### 2.2 错误码

| `MountError` | NTSTATUS |
|---|---|
| `NotFound` | `STATUS_OBJECT_NAME_NOT_FOUND` |
| `Exists` | `STATUS_OBJECT_NAME_COLLISION` |
| `NoSpace` | `STATUS_DISK_FULL` |
| `ReadOnly` | `STATUS_MEDIA_WRITE_PROTECTED` |
| `NotEmpty` | `STATUS_DIRECTORY_NOT_EMPTY` |
| `Auth` / `Unlock` | `STATUS_ACCESS_DENIED` |
| `Format` / `Layout` / `Io` | `STATUS_FILE_CORRUPT_ERROR` |

注意 `Auth` 映射成"拒绝访问"而不是"文件损坏"：口令错了应该在打开时就失败，
不会走到挂载后的每个请求上。

### 2.3 时间与属性

- Windows `FILETIME` = Unix 秒先加 `11644473600` 再乘 `10^7`；反向整除回去。
- 目录给 `FILE_ATTRIBUTE_DIRECTORY`，普通文件给 `FILE_ATTRIBUTE_NORMAL`。
- **没有创建时间**：core 的 `Inode.crtime` 在 `utimes` 里不可写，`set_basic_info`
  收到 `creation_time` 时忽略——这是已知缺口，不是 bug。
- 安全描述符由 SDDL `O:BAG:BAD:(A;;FA;;;WD)` 经 `ConvertStringSecurityDescriptorToSecurityDescriptorW`
  生成（Everyone 全权、属主/属组 Administrators），**不手搓字节**。手写 SID/DACL 的自相对偏移
  错一位，Windows 就在 `CreateFile` 阶段报 `ERROR_INVALID_SECURITY_DESCR`（1338）——第一次真挂载
  就踩到了这条；另外 owner 为空的 SD 同样报 1338，所以 SDDL 里显式给了 `O:`/`G:`。
  卷里的 `mode/uid/gid` 不映射到 Windows ACL（`persistent_acls = false`）。

### 2.4 句柄

`FileContext` 内联存放（`UmFileContextIsUserContext2 = 1`），所以必须小且可位拷贝：

```rust
struct Handle { ino: u64, is_dir: bool }   // 16 B
```

`cleanup` 只在 `flags & FSP_CLEANUP_DELETE` 时真的删——WinFsp 的"关闭"和"删除"
是两条通知，不能在 `close` 里删。

---

## 3. 支持的操作

| 操作 | 实现 | 备注 |
|---|---|---|
| 查安全描述符 | ✅ | 固定 SD，见 §2.3 |
| 打开 / 创建（文件、目录） | ✅ | `FILE_DIRECTORY_FILE` 分派到 `mkdir` |
| 读 / 写 | ✅ | `read_file_range` / `write_file_at`，支持 `write_to_eof` |
| 写回缓存 | ✅ | 按 inode 合并脏区间（1 MiB 上限）+ 128 KiB 预读；`read`/`flush`/`close`/截断/删除/改名/卸载前落盘 |
| 截断 / 覆盖 | ✅ | `truncate`；`overwrite` = 截到 0 |
| 列目录 | ✅ | 用 `marker` 跳过已返回项，直接填 WinFsp 的缓冲区 |
| 改名（含覆盖） | ✅ | 先删目标再 `rename` |
| 设时间 / 刷盘 | ✅ | `utimes`；`flush` 每个事务本来就同步落盘，只回填 `FileInfo` |
| 卷信息 | ✅ | `statfs` → 总容量 / 剩余；卷标 `QZSFS` |
| 符号链接 | ⚠️ 按普通文件呈现 | 真做要 reparse point，M5 不做 |
| 硬链接 | ❌ | `VolumeParams` 默认 `HardLinks=0` |
| 命名流 / EA | ❌ | 未声明 |

---

## 4. 怎么跑

前置：WinFsp 2.x 已安装（本机在 `D:\Program Files (x86)\WinFsp`）。

```powershell
# 1. 让 winfsp-sys 找到头文件和库
$env:WINFSP_ROOT = 'D:\Program Files (x86)\WinFsp'

# 2. 编译（debug 就行；release 只是快）
cargo build -p qzsfs-winfsp

# 3. 准备一个卷（用仓库里的 CLI；此处不写具体参数，见 qzsfs --help）
#    口令走环境变量，避免进命令行历史
$env:QZSFS_PASSPHRASE = '...'

# 4. 挂载
.\target\debug\qzsfs-winfsp.exe --rw D:\vault.qzs Q:

# 5. 卸载：资源管理器里"断开"，或
net use Q: /delete
# 也可以让后端自己收尾（推荐；会把写回缓存刷完再摘盘符）
qzsfs unmount Q:
```

**Ctrl-C 与 Linux 侧同一语义**（`docs/跨平台整改计划.md` §2 F14 C）：后端装了
`SetConsoleCtrlHandler`，handler 里**只置位**（`CTRL_CLOSE_EVENT` 只有 5 s 窗口，
不能在回调里刷缓存），主循环看到之后按 `unmount` 的路径 `drop(host)` 摘盘符、
回 `bye`、退出码 0。父进程 `qzsfs mount` 忽略 Ctrl-C，只等这个退出码。

在此之前两端都是"直接终止进程"：写回缓存来不及刷，日志一个字都没有——下一节 W9
只覆盖了"被 kill 之后能恢复"，不覆盖"看起来正常退出、其实是硬杀"。

> 只读挂载用 `--ro`：脏卷也能打开（不重放），适合"先看看里面有什么"。
> 读写挂载会自动重放 journal，和 Linux 侧 `open_rw` 行为一致。

**GUI 要单独用 feature 编**（铁律 5：默认不编 GUI）：

```powershell
cargo build --release -p qzsfs-gui --features gui
```

这条容易踩：`cargo build --workspace` / `cargo test --workspace` 会构建
`qzsfs-gui` 的 **bin target**，把 `target\release\qzsfs-gui.exe` 覆盖成 128 KB 的
桩——双击后弹「这个二进制没有编译 GUI」。所以**门禁跑完、要给人点之前，最后再编一次
GUI**；看 `qzsfs-gui.exe` 大小就知道：真窗口 7 MB 上下，桩 128 KB。

---

## 5. 验收清单（L3）

按 `QA.md` 的规矩，**跳过不等于通过**。自动化部分在
`crates/qzsfs-winfsp/tests/mount_smoke.rs`（`#[ignore]`，手动触发）：

```text
set WINFSP_ROOT=D:\Program Files (x86)\WinFsp
set PATH=%PATH%;D:\Program Files (x86)\WinFsp\bin
cargo test --release -p qzsfs-winfsp --test mount_smoke -- --ignored --nocapture
```

它会建一个 64 MiB 卷、挂到 `Q:`（被占用就往后找）、跑完再卸载并 `fsck`。

| # | 用例 | 判据 | 状态 |
|---|---|---|---|
| W1 | 挂载空卷、建目录/文件 | 出现盘符，`mkdir` / 写文件 / 读回都成功 | ✅ 自动化（2026-12-06） |
| W2 | 顺序写大文件 | 32 MiB 写入 + 读回一致；release 下写 **0.64 s（约 48 MiB/s）**、读 **0.20 s（约 191 MiB/s）**。**1 GiB**（1.5 GiB 卷）读回逐 MiB 校验通过：写 **10.05 s（约 102 MiB/s）**、读 **5.63 s（约 182 MiB/s）**（2026-12-07 复核，见 §7-4） | ✅ 32 MiB 与 1 GiB 都自动化通过 |
| W3 | 从盘里读出来逐字节比对 | 32 MiB 内容完全一致 | ✅ 自动化 |
| W4 | VS Code 打开目录、改文件保存 | 保存成功、重新打开内容正确；卸载后 `fsck` 0 项问题 | ✅ 人工（2026-12-08，见 §5.1） |
| W5 | `git init && git add && git commit` 在盘里 | 提交成功、`status` 正常、不留 `index.lock` | ✅ 自动化（2026-12-06） |
| W6 | 删除正在被打开的文件 | `set_delete` 登记、`cleanup(DELETE)` 才删；老句柄仍能读 | ✅ 自动化 |
| W7 | 改名覆盖同名文件 | 目标被替换、内容正确 | ✅ 自动化 |
| W8 | 卸载后 `fsck` | 0 问题 | ✅ 自动化 |
| W9 | 挂载时强杀进程 | 重新 `--rw` 挂载自动重放、`fsck` 干净 | ✅ 自动化（起子进程挂载 → 写 2 MiB → kill → `open_rw` + `fsck`） |
| W10 | 错误口令挂载 | 立即失败、不出现盘符、退出码非 0 | ✅ 自动化（`wrong_passphrase_never_mounts`） |

**第一次真挂载踩出来的两个坑**（都修了，写下来免得重犯）：

1. **安全描述符**：手写的自相对 SD 被 Windows 判 `ERROR_INVALID_SECURITY_DESCR`（1338）；
   换成 SDDL 生成，并且 owner 不能为空。
2. **`set_delete` 必须实现**：trait 默认实现返回 `STATUS_INVALID_DEVICE_REQUEST`，
   Windows 翻成"函数不正确"（错误 1），现象就是文件删不掉。

**容量口径**：64 MiB 卷的可用数据区约 61 MiB，**装不下 64 MiB 的文件**（写满会
`STATUS_DISK_FULL`）。大文件验收要用 512 MiB 及以上的卷。

### 5.1 W4 人手一格：VS Code 保存（Windows）

W4 是清单里唯一只能人点的：判据是"编辑器自己认为保存成功"，脚本替不了。
用一个 **≥512 MiB** 的卷（下面按 1 GiB 写），二进制用 release。

终端 1（挂载，会一直占着；结束时按 `Ctrl-C`——它会先按 `unmount` 的路径收尾，再退出）：

```powershell
$env:WINFSP_ROOT = "D:\Program Files (x86)\WinFsp"
$env:PATH += ";D:\Program Files (x86)\WinFsp\bin"   # 可选：后端自己会从注册表找，这里只是保险
cargo build --release -p qzsfs-cli -p qzsfs-winfsp

New-Item -ItemType Directory -Force D:\qzsfs-w4 | Out-Null
Set-Content -Encoding ascii D:\qzsfs-w4\pass.txt w4-pass
.\target\release\qzsfs.exe create D:\qzsfs-w4\w4.qzs --size 1G --label w4 `
    --passphrase-file D:\qzsfs-w4\pass.txt
.\target\release\qzsfs.exe mount D:\qzsfs-w4\w4.qzs Q: --rw `
    --passphrase-file D:\qzsfs-w4\pass.txt
```

终端 2（文件管理器里也一样，这里用 VS Code 的口径）：

```powershell
code Q:\
```

1. 在 `Q:\` 里新建 `hello.txt`，写几行中文 → `Ctrl+S` 保存；
2. 关掉标签页，重新打开 `Q:\hello.txt`，内容与刚写的一致；
3. 再 `code Q:\hello.txt` 直接从命令行开一次，编辑器里改一行再保存；
4. 可选加一条更接近日常的：在 `Q:\` 里 `git init`、提交一次——W5 已自动化，
   但 VS Code 的保存与 git 的写入不是同一条路径，顺手看一眼更稳。

收尾（终端 3）：

```powershell
.\target\release\qzsfs.exe unmount Q:
.\target\release\qzsfs.exe fsck D:\qzsfs-w4\w4.qzs --passphrase-file D:\qzsfs-w4\pass.txt
```

**通过判据**：保存不弹"无法保存"、重新打开内容逐字正确、卸载后 `fsck` 0 问题。
**记录**：§5 表的 W4 行改成 `✅ 人工（YYYY-MM-DD）`，并同步 README 的现状表。
**失败先看三处**：`Q:` 被占用（换 `R:`）、`WINFSP_ROOT` 指错（进程起不来、没有盘符）、
卷太小（写满返回 `STATUS_DISK_FULL`）。

### 5.2 第一次真点 W4 撞出来的三个坑（都已修）

这三个都不是"环境不对"，是代码或文档的账；写下来是因为它们的**表象都会骗人**。

1. **`--passphrase-file` 在 Windows 后端不被识别**（2026-12-08）。CLI 把
   `--passphrase-file D:\...\pass.txt` 原样转发，后端不认识这个开关，就把它当成了
   **第三个位置参数（临时口令）**——于是拿"文件路径"这串字去开卷，认证失败，
   而 `MountError::Auth` 映射成 `STATUS_ACCESS_DENIED`。现象：
   `挂载失败: NTRESULT (NTSTATUS(-1073741790))`，看着像权限问题，其实是口令错了。
   修法：后端支持 `--passphrase-file 文件` / `--passphrase-file=文件`；并且
   **未知的 `-` / `--` 参数一律拒绝**（拼错的开关不许再变成口令）。5 条解析测试钉住。
2. **时间戳单位换算错了**（同一天）。core 的 `atime/mtime/ctime/crtime` 本来就是
   FILETIME（100 ns since 1601），后端又按"Unix 秒"乘了一次 `1e7`，饱和成
   `u64::MAX`。现象：`Test-Path Q:\sub` 报 `Not a valid Win32 FileTime`，
   资源管理器/VS Code 读时间戳同样会炸。修法：原样搬，不再换算（反向的
   `set_basic_info` 同样直传）；单测钉住"FILETIME 进 = FILETIME 出"。
3. **WinFsp 的 DLL 不在 PATH 上时，进程直接死**。`winfsp-x64.dll` 是 delay-load，
   缺了会在第一次调用时以 `0xC06D007E` 退出，Rust 侧一句话都印不出来（看起来像
   "挂载后秘制崩溃"）。原来只是挂载前警告一句"该把哪个目录加进 PATH"——这不够，
   因为**从资源管理器起的 GUI 没有你的终端环境**（见 §5.3）。现在后端自己在第一次
   FFI 之前把 DLL 加载进来：先 `LoadLibraryW("winfsp-x64.dll")` 让 Windows 按默认
   顺序找（exe 同目录 / PATH），失败再读注册表
   `HKLM\SOFTWARE\WOW6432Node\WinFsp`（32 位安装器写的那份，2.x 就是）
   或 `HKLM\SOFTWARE\WinFsp` 的 `InstallDir`，按 `InstallDir\bin\winfsp-x64.dll`
   的绝对路径加载；两条都不行才报错退出。§5.1 里那行 `$env:PATH += ...` 因此变成
   **可选的保险**，不再是前置条件。

实测（2026-12-08，本机）：`qzsfs mount ... --passphrase-file` → `Q:` 出现 →
写 `hello.txt`（中文两行）读回一致 → `mkdir Q:\sub` → `Get-Item` 时间正常
（`2026-12-08 17:09:18`）→ `qzsfs unmount Q:` 收尾 → `fsck` 0 问题。

### 5.3 GUI 挂载"后端已退出（2）"就是上面第 3 条

GUI 面板上的退出码不是它自己编的，是 CLI 的返回值：CLI 等后端，后端被信号/异常
终止时 `qzsfs` 返回 **2**。而 `0xC06D007E`（DLL 找不到）正是"进程一句话没说就没了"
的典型——于是 GUI 只有一个 `2`，日志是空的（GUI 起的后端 `stderr` 是继承，从资源
管理器启动时没有地方可看）。

为什么"以前一直好好的"：之前挂载都是在**已经设过 PATH 的终端**里跑的（`cargo run`
也好、手敲 `qzsfs mount` 也好），进程从 shell 继承了那条 PATH；双击起的 GUI 没有。
所以这不是哪次提交改坏的——`git log` 里 `--control/--session-id` 那条链路自
`e28e76a` 合入后没动过挂载方式，坏的一直是"DLL 靠 PATH 找"这个前提。

复现与验证（不需要 GUI）：在**剥掉 WinFsp 的 PATH** 后再走一遍 GUI 的调用形状。

```powershell
$env:PATH = (($env:PATH -split ';' | Where-Object { $_ -notlike '*WinFsp*' }) -join ';')
.\target\release\qzsfs.exe mount D:\qzsfs-w4\w4.qzs Q: --rw `
    --passphrase-file D:\qzsfs-w4\pass.txt
```

修之前这条命令的结局是 `后端被信号终止` + 退出码 2（= GUI 面板上的样子）；
修之后 `Q:` 正常出现，`err` 里也没有那句警告的升级版。

### 5.4 W4 实测记录（2026-12-08，本机）

GUI 挂 `tmp\smoke.qzs`（口令 `qzsfs-test`）→ VS Code 里写中文、`Ctrl+S`、关掉重开内容一致
→ 卸载 → `fsck`：

```text
inode 8 个（目录 3 / 文件 5 / 符号链接 0），数据块 8 个
位图：inode 8 置位、块 8 置位
干净：0 项问题
```

**W4 通过。** 但顺手发现老卷里两个 12-07 留下的文件（`a.txt`、`d\y.txt`）登记大小是
4096，内容只有几十字节，其余是 `\0`。当前构建**不能复现**：新建 5 字节、`OpenOrCreate`
+`SetLength`、先占位 4096 再缩到 5、5000→10 收缩、中文 26 字节，报的大小都精确等于
字节数（同一卷上现场写的 `from-vscode-now.txt` 是 23 字节）。判断为写回缓存那次
（`f42f1b9`）之前的旧构建留下的历史垃圾，不是现存缺陷；两个文件是否删除由用户定。

排查口径：`qzsfs cat <镜像> <路径>` 取出、数 NUL；`qzsfs ls -l` 看登记大小；两者
对不上且尾巴全是 0，就是这类"块级补齐"的产物。

---

## 6. 许可（已定，不是待议项）

先把两层关系分开，容易混的正是这里：

```text
qzsfs-core ──► winfsp crate（GPL-3.0，静态链进我们的 .exe）
                    │  运行期 delay-load
                    ▼
              WinFsp DLL（GPLv3 + FLOSS 例外，由用户自己装的 WinFsp 提供）
```

- **对 WinFsp 本体是间接调用**：我们不链接它、不随包分发它的二进制，只在运行时经
  `winfsp_link_delayload()` 解析 DLL；WinFsp 的 FLOSS 例外覆盖"非自由软件通过文档化接口使用它"，不传染本项目代码。
- **但 `winfsp` / `winfsp-sys` 两个 Rust 绑定是货真价实的 GPL-3.0**，静态链进 Windows 产物。
  间接调用解决的是上面那一层，**不改变这一层的传染性**——真要对外发二进制，整个 exe 就按 GPL-3.0 走。

**结论（2026-12-06 定）**：本项目定位是**个人学习与自用**，不对外分发、不公开源码、不发布任何二进制。
因此这条 GPL-3.0 例外**长期接受**，不换 crate、不自写 FFI；项目里不存在"闭源分发"路径，也就没有触发传染的场景。
将来若要开源，GPL-3.0 本就兼容，补一份 LICENSE 与第三方许可声明即可。

`deny.toml` 里保留两条 `licenses.exceptions`（`winfsp` / `winfsp-sys`），注释与本节同口径。
在此之前的唯一约束：**不发二进制、不上架、不随包分发**（含 WinFsp MSI 也不随包分发）。

---

## 7. 已知缺口（同步到 TEST-PLAN §13）

1. W4（VS Code 保存）已于 **2026-12-08 人工通过**（GUI 挂 `tmp\smoke.qzs` → VS Code 写中文
   保存 → 重开一致 → 卸载后 `fsck` 0 项问题）；W2 的 1 GiB 已于 2026-12-07 自动化跑过
   （正确性过、吞吐见条目 4）。
2. 符号链接、硬链接、命名流未支持。
3. `creation_time` 不可写；ACL 不映射。
4. ~~**写吞吐随体积退化**~~ —— **2026-12-07 复核：release 全量 `--ignored` 重跑，1 GiB 写 10.05 s
   （约 102 MiB/s）、读 5.63 s（约 182 MiB/s），32 MiB 写 48 MiB/s。之前的 0.44 MiB/s 未能复现**
   （最可能是当时那次跑在 debug 构建 / 旧二进制上，或 1.5 GiB 卷在磁盘尾部撞上了碎片）。
   1 GiB 用例现在稳定通过（逐 MiB 校验），`WRITE_BACK_CAP` 逻辑保持不变；
   若再出现退化，按原判断查"块数 × extent 数"那条路径。
5. 调试开关：`QZSFS_WINFSP_DEBUG=1` 会在卸载时打印 write/flush 调用计数与缓存落盘次数。
6. 断电只验到"进程被 kill"（W9）；真拔盘/断电的扇区级撕裂仍只有 Linux 的
   `crash-200.sh` 覆盖。

## 8. GUI 口令通道（G2a，2026-12-07）

`qzsfs-gui` 不再"Windows 上不支持带口令的动作"。实现是**匿名管道**，不是句柄编号：

```text
qzsfs-gui ── 管道读端 → qzsfs.exe mount 的 stdin      --passphrase-fd=0
          └─ 管道写端 → qzsfs-unlock 的 stdout        --fd=1
```

- `os_pipe` 在 Unix 走 `pipe(2)`、Windows 走 `CreatePipe`，两端句柄可继承；GUI 用
  `Stdio::from()` 交出去之后自己不再持有任何一端（`drop(command)` 就是 `CloseHandle`）。
- `qzsfs-winfsp` 新增 `--passphrase-fd=0`，优先级 **管道 > 位置参数 > `QZSFS_PASSPHRASE`**。
  读帧之后它**不再碰 stdin**：那根管道已经 EOF，再 `read_line` 会立刻返回、进程当场退出、
  挂载一闪而过。改为常驻，由 GUI 结束进程或 `net use X: /delete` 卸载。
- 实测（2026-12-07）：`qzsfs.exe mount ... --passphrase-fd=0` → winfsp 挂上 `S:` →
  写 `from-cli.txt`、建目录、写子文件 → 卸载 → `fsck` 0 问题（3 目录 4 文件）；
  GUI 那条 `handshake_delivers_one_frame_between_helper_and_cli` 在 Windows 上真跑通。

**一个实测坑（不是本项目的问题）**：用 `cmd /c "echo pass | qzsfs-unlock ... | qzsfs mount ..."`
这种 shell 管道串联，WinFsp 挂载返回 `0xC0000022 (ACCESS_DENIED)`；同样的参数从
`Process.Start`（stdin 重定向成管道）或 GUI 启动就正常。判断是 cmd 所在 Job Object /
窗口站限制。写自动化脚本时别用 cmd 的 `|` 去串挂载，直接 `Process.Start` + 写帧。
