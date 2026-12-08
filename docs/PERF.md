# QZSFS 性能基线（M6 第一版）

> 目的不是刷分，是给后面的优化留一把尺子：知道现在慢在哪、每次改动有没有变好。
> 所有数字都是 `scripts/bench.sh` 跑出来的，命令与参数固定，换机器只需重跑。

## 环境

| 项 | 值 |
| --- | --- |
| CPU / 内存 | 沙箱容器，x86_64，2 vCPU |
| 文件系统 | `/home/user` 独立挂载（支持稀疏文件），`/tmp` 为 overlay |
| 构建 | `cargo build --release`（opt-level 3） |
| 卷 | 512 MiB，`journal_frames = 2048`，块 4096 B |
| 版本 | 2026-12-06，M4 收尾（写回缓存 + 分配器 hint + 预读 + 提交点） |

## 结果

`QZSFS_BIN_DIR=target/release scripts/bench.sh`：

| 场景 | 耗时（中位数） | 吞吐 |
| --- | --- | --- |
| `mkfs` 512 MiB | 408 ms | — |
| `put` 64 MiB（单文件） | 2464 ms | **26.0 MiB/s** |
| `cat` 64 MiB | 201 ms | **318 MiB/s** |
| 200 × `put` 4 KiB | 3390 ms | 59 文件/s |
| 200 × `cat` 4 KiB | 3375 ms | 59 文件/s |
| `fsck` 512 MiB / 202 文件 | 54 ms | — |

同一轮里 `qzsfs info` 报 `write_ops = 19091`，与"64 MiB 数据块 16384 + 元数据约 2700"对得上。

## 这次改了什么、值多少

1. **事务大小从固定 128 块改成按 journal 容量算**（上限 384 块，受 desc 帧 515 个目标限制）。
   512 MiB 卷一个事务从 512 KiB 变成 1.5 MiB，fsync 次数降到 1/3。
   实测 64 MiB 写 **10.1 → 26.0 MiB/s**（2.6×）。64 MiB 小卷仍是 128 块，行为不变。
2. **分配器 hint**：顺序写在盘上连续，不再每块从 0 扫；`write_ops` 从 19686 降到 19091，
   省的是重复写位图页的零头。卷越大收益越明显（8 GiB 卷的 O(n²) 扫描被消掉）。
3. **写回缓存（fuse + WinFsp 共用 `qzsfs_core::WriteCache`，2026-12-08 起）**：4 KiB 小块写合并到 1 MiB 再提交，随机小写不再"一次 write 一次事务"。
   这一项只在挂载路径上体现，CLI 基准测不到；QEMU 客户机里 128×512 B 写一次提交
   （`stat` 立刻看到 64 KiB）已验证功能正确，吞吐数字留给有 `/dev/fuse` 的 CI。
   Windows 侧同策略的实测是 32 MiB 写 14.1 s / 读 4.1 s（`mount_smoke`，debug 构建），
   **只作"能用"的证据，不作性能结论**——两端对等表还没做，见 `docs/跨平台整改计划.md` §8.4。
4. **按段读 + 128 KiB 预读**：`cat` 64 MiB 从整文件读改成按段读，FUSE 顺序读每 128 KiB
   只解一次 extent；CLI 的 `cat` 本身是一次整读，所以这里只体现"318 MiB/s 不是瓶颈"。

## 1 GiB 单文件（2026-12-07，G1 验收口径）

G1 的验收标准写的是"建卷 → 挂载 → 写 1 GiB → 卸载"。沙箱没有 `/dev/fuse`，
所以这一格先用 **CLI 写路径**（同一条 `write_file_at`）量，挂载态那一段由 QEMU 客户机覆盖。

| 项 | 结果 |
| --- | --- |
| 卷 | 2 GiB，`journal_frames` 默认 |
| `qzsfs put` 1 GiB | **19.0 s（≈56 MiB/s）**，峰值 RSS **258 MiB** |
| `qzsfs cat` 1 GiB | 4.4 s（≈244 MiB/s），md5 与源文件一致 |
| `qzsfs fsck` | 0.7 s，262146 块、0 项问题 |

同一台机器上，**修之前**这一格跑 25 分钟还没写完。两个原因，都是真 bug：

1. **`put` 把整个文件读进内存**：`fs::read` 之后才 `put_file(&data)`，1 GiB 的文件就要
   1 GiB 常驻。改成先建空文件、再按 4 MiB 偏移 `write_file_at`，峰值 RSS 从 1 GiB 降到
   258 MiB（含 rayon 线程池与 extent 树缓存）。
2. **`phys_of` 是 O(n × extent 树)**：它对每个逻辑块调一次 `map_block`，而 `map_block`
   每次都 `collect_extents()`——把整棵 extent 树从磁盘读出来再排序。写 1 GiB 就是
   26 万次 × 1024 个叶节点。改成**整棵树只读一次**、按 extent 顺序平铺展开；
   `map_block` 顺手从线性扫改成 `partition_point` 二分。这一项贡献了 19 s 里的绝大部分。

顺带：`put` 现在每 256 MiB 往 stderr 打一行进度（`已写 512 MiB / 1024 MiB`），
1 GiB 这种量级不再是"黑屏几分钟"。

> 说明：19 s 是 **CLI 写路径**的数。挂载态经 FUSE 还有内核往返与写回缓存，数字会不同；
> QEMU 客户机里 TCG 太慢（≈1 MB/s），不做 1 GiB，留真机。

## 挂载态 1 GiB（真机，待补）

上面那张 1 GiB 表是 **CLI 写路径**。经 FUSE 挂载还多一层内核往返与写回缓存，
两者不能互相替代；沙箱没有 `/dev/fuse`，QEMU 客户机 TCG 只有 ≈1 MB/s，
所以这一格只能在真机（Linux，`/dev/fuse` 可用）跑。**两行待填**：

| 项 | 卷 | 结果 |
| --- | --- | --- |
| 挂载写 1 GiB（`cp` 进挂载点） | 2 GiB | 待测 |
| 挂载读 1 GiB（`cp` 出来） | 同上 | 待测 |

命令（三个终端，`/tmp/pass` 里放口令）：

```sh
cargo build --release -p qzsfs-cli
./target/release/qzsfs create /data/perf1g.qzs --size 2G --passphrase-file /tmp/pass

# 终端 2：前台挂载，Ctrl-C 结束
./target/release/qzsfs mount /data/perf1g.qzs /mnt/q --rw --passphrase-file /tmp/pass

# 终端 3：写 → sync → 读回 → 比对
dd if=/dev/urandom of=/tmp/src1g.bin bs=1M count=1024
/usr/bin/time -f '写 1 GiB：%e s' cp /tmp/src1g.bin /mnt/q/big.bin
sync
/usr/bin/time -f '读 1 GiB：%e s' cp /mnt/q/big.bin /tmp/back1g.bin
cmp /tmp/src1g.bin /tmp/back1g.bin && echo 一致
```

卸载与体检：`qzsfs unmount /mnt/q`、`qzsfs fsck /data/perf1g.qzs --passphrase-file /tmp/pass`。
吞吐 = 1024 MiB ÷ 秒数；`dd … bs=1M count=1024` 就是为了让源文件正好 1 GiB，
读写都用 `cp`（普通 `read`/`write`，与 FUSE 实际走的路径一致）。
填完把数字写进上表，并划掉 `docs/开工计划.md` §6.13「没做完」里的这一条。

## 已知瓶颈（下一步）

- **写路径仍受事务提交次数限制**：每个事务 4 次 fsync（journal、提交点超级块、home、收尾超级块）。
  1.5 MiB/事务时 64 MiB 要 43 次提交。要么把提交点超级块省掉（需要 journal 里自带"已提交"标记
  且重放能扫环），要么让多个事务共用一次 fsync（group commit，得先做并发）。
- **单个 4 KiB 文件写入约 17 ms**，其中大半是 CLI 进程启动与 Argon2 解卷，不是写路径本身；
  FUSE 常驻进程下这个数字才有意义。
- **fsck 只做块级归属检查**，54 ms 属于"还没开始扫目录内容"的量级，随文件数增长会变慢。
- **没有并行加密**：seal 单线程；多核机器上按块并行能再快一截，但要先解决事务内块序。

## 复现

```sh
cargo build --release -p qzsfs-cli -p qzsfs-mkfs
QZSFS_BIN_DIR=target/release scripts/bench.sh /tmp/bench
```

FUSE 路径（需要真 Linux + `/dev/fuse`）：

```sh
QZSFS_BIN_DIR=target/release scripts/mount-rw-smoke.sh
```
