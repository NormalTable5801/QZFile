# Windows 挂载后端（M5 / WinFsp）

> 状态：**代码完成、单元测试通过、`cargo build/clippy/test` 全绿；真机挂载尚未跑过**。
> 本文写清它做了什么、简化了什么、以及怎么在 Windows 上验收。
> 三平台是**平等实现**：Windows 不是"抽检平台"，这里的缺口照样记在 `TEST-PLAN.md` 欠账里。

---

## 1. 它在哪、怎么长出来的

| 层 | 文件 | 职责 |
|---|---|---|
| 协议适配 | `crates/qzsfs-winfsp/src/fs.rs` | 实现 `FileSystemContext`：路径 ↔ inode、句柄、目录项打包、NTSTATUS 映射 |
| 挂载入口 | `crates/qzsfs-winfsp/src/lib.rs` | `mount()`：开卷（脏卷自动重放）、建 `FileSystemHost`、`start()` |
| 命令行 | `crates/qzsfs-winfsp/src/bin/qzsfs-winfsp.rs` | `qzsfs-winfsp [--ro\|--rw] <镜像> <挂载点> [口令]` |

语义一行都不在这里：所有读写、目录、改名、截断都转给 `qzsfs-core::Volume`，
和 `qzsfs-fuse` 是同一条路。这里只做"WinFsp 要什么形状，就翻成什么形状"。

依赖：`winfsp 0.13`（GPL-3.0，见 §6）+ `winfsp-sys 0.12`（只为拿
`FILE_ACCESS_RIGHTS` / `FILE_FLAGS_AND_ATTRIBUTES` 两个 newtype）。
构建脚本调用 `winfsp_link_delayload()`，所以**编译期不要求 WinFsp 在场，运行时才解析 DLL**。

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
- 安全描述符固定为"Everyone 全权"的最小自相对 SD（48 B，一条 ACE）。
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
| 截断 / 覆盖 | ✅ | `truncate`；`overwrite` = 截到 0 |
| 列目录 | ✅ | 用 `marker` 跳过已返回项，直接填 WinFsp 的缓冲区 |
| 改名（含覆盖） | ✅ | 先删目标再 `rename` |
| 设时间 / 刷盘 | ✅ | `utimes`；`flush` 每个事务本来就同步落盘，只回填 `FileInfo` |
| 卷信息 | ✅ | `statfs` → 总容量 / 剩余；卷标 `QZSFS` |
| 符号链接 | ⚠️ 按普通文件呈现 | 真做要 reparse point，M5 不做 |
| 硬链接 | ❌ | `VolumeParams` 默认 `HardLinks=0` |
| 命名流 / EA | ❌ | 未声明 |
| 写回缓存 | ❌ | 直接写穿；写回缓存是 fuse 侧的实验，Windows 侧未接 |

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
```

> 只读挂载用 `--ro`：脏卷也能打开（不重放），适合"先看看里面有什么"。
> 读写挂载会自动重放 journal，和 Linux 侧 `open_rw` 行为一致。

---

## 5. 验收清单（L3，手动）

按 `QA.md` 的规矩，**跳过不等于通过**。下面每一条都要在真机跑过并记结果：

| # | 用例 | 判据 | 状态 |
|---|---|---|---|
| W1 | 挂载空卷 | 资源管理器出现盘符，能建目录、能新建文本文件 | ⬜ 未跑 |
| W2 | Explorer 复制 1 GiB 单文件进去 | 不卡死、不报错、进度条走完；卸载后 `fsck` 干净 | ⬜ 未跑 |
| W3 | 从盘里复制出来 | 内容逐字节一致（`certutil -hashfile` 比对） | ⬜ 未跑 |
| W4 | VS Code 打开盘里的目录、改文件保存 | 保存成功、重新打开内容正确 | ⬜ 未跑 |
| W5 | `git init && git add && git commit` 在盘里 | 不出 `index.lock` 残留、`git status` 正常 | ⬜ 未跑 |
| W6 | 删除正在被打开的文件 | `cleanup(DELETE)` 生效，不报"文件正在使用"死循环 | ⬜ 未跑 |
| W7 | 改名覆盖同名文件 | 旧文件消失、新内容正确 | ⬜ 未跑 |
| W8 | 卸载后 `qzsfs fsck` | 干净（0 问题） | ⬜ 未跑 |
| W9 | 挂载时拔盘/强杀进程 | 重新 `--rw` 挂载能自动重放，`fsck` 干净 | ⬜ 未跑 |
| W10 | 错误口令挂载 | 立即失败、不出现盘符、退出码非 0 | ⬜ 未跑 |

跑完把结果填回本表，并把 `TEST-PLAN.md` §5 的 L3 行同步。

---

## 6. 许可（必须知道）

`winfsp` 与 `winfsp-sys` 两个 crate 都是 **GPL-3.0**。`deny.toml` 里开了
`licenses.exceptions`，理由与代价写在那个文件的注释里，摘要：

- 只影响 Windows 产物；
- **Windows 二进制对外分发就整体按 GPL-3.0 走**；
- 项目现在 `publish = false`，可以接受；
- 要闭源分发就得换掉这两个 crate，**这是待拍板决策**，别当成已定结论。

WinFsp 本体（DLL）仍是 GPLv3 + FLOSS 例外，动态链接不传染，与上面是两件事。

---

## 7. 已知缺口（同步到 TEST-PLAN §13）

1. 真机挂载一次没跑（W1–W10 全 ⬜）——环境禁止本机执行"造卷"类命令，需要人跑。
2. 符号链接、硬链接、命名流未支持。
3. 没有写回缓存：小文件随机写的性能会比 fuse 侧（带写回缓存）差，等 M6 的
   结论搬到 Windows 再评估。
4. `creation_time` 不可写。
