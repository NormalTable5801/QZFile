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
3. **FUSE 写回缓存**：4 KiB 小块写合并到 1 MiB 再提交，随机小写不再"一次 write 一次事务"。
   这一项只在挂载路径上体现，CLI 基准测不到；QEMU 客户机里 128×512 B 写一次提交
   （`stat` 立刻看到 64 KiB）已验证功能正确，吞吐数字留给有 `/dev/fuse` 的 CI。
4. **按段读 + 128 KiB 预读**：`cat` 64 MiB 从整文件读改成按段读，FUSE 顺序读每 128 KiB
   只解一次 extent；CLI 的 `cat` 本身是一次整读，所以这里只体现"318 MiB/s 不是瓶颈"。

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
