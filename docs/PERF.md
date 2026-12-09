# QZSFS Performance Baseline (first M6 version)

> The goal is not a high score but a baseline for later optimization: know where it is slow now, and whether each change helped.
> Every number comes from `scripts/bench.sh` with fixed commands and parameters; changing machines only requires a rerun.

## Environment

| Item | Value |
| --- | --- |
| CPU / memory | sandbox container, x86_64, 2 vCPU |
| File system | `/home/user` is a separate mount (sparse files supported); `/tmp` is overlay |
| Build | `cargo build --release` (opt-level 3) |
| Volume | 512 MiB, `journal_frames = 2048`, block 4096 B |
| Version | 2026-12-06, end of M4 (write-back cache + allocator hint + read-ahead + commit points) |

## Results

`QZSFS_BIN_DIR=target/release scripts/bench.sh`:

| Scenario | Time (median) | Throughput |
| --- | --- | --- |
| `mkfs` 512 MiB | 408 ms | — |
| `put` 64 MiB (single file) | 2464 ms | **26.0 MiB/s** |
| `cat` 64 MiB | 201 ms | **318 MiB/s** |
| 200 × `put` 4 KiB | 3390 ms | 59 files/s |
| 200 × `cat` 4 KiB | 3375 ms | 59 files/s |
| `fsck` 512 MiB / 202 files | 54 ms | — |

In the same run `qzsfs info` reports `write_ops = 19091`, consistent with "16384 data blocks for 64 MiB plus about 2700 metadata blocks".

## What changed this round, and what it is worth

1. **Transaction size changed from a fixed 128 blocks to a function of journal capacity** (upper bound 384 blocks, limited by the 515 targets of a desc frame).
   On a 512 MiB volume one transaction grew from 512 KiB to 1.5 MiB, cutting fsyncs to a third.
   Measured 64 MiB write **10.1 → 26.0 MiB/s** (2.6×). After the change a 64 MiB volume uses **240 blocks (960 KiB)** —
   its journal has only 256 frames, and after the 16-frame metadata margin exactly 240 remain; it is not "still 128 blocks".
2. **Allocator hint**: sequential writes land contiguously on disk instead of scanning from 0 for every block; `write_ops` fell from 19686 to 19091,
   saving the change from repeatedly rewriting bitmap pages. The larger the volume, the bigger the gain (the O(n²) scan disappears on 8 GiB volumes).
3. **Write-back cache (shared by fuse + WinFsp via `qzsfs_core::WriteCache`, since 2026-12-08)**: 4 KiB small writes are merged into 1 MiB before commit, so random small writes are no longer "one transaction per write".
   This shows up only on the mount path and is invisible to CLI benchmarks; in the QEMU guest, 128×512 B writes produce one commit
   (`stat` sees 64 KiB immediately), which verifies correctness — throughput numbers wait for CI with `/dev/fuse`.
   The Windows side under the same policy measured 32 MiB write in 14.1 s / read in 4.1 s (`mount_smoke`, debug build),
   **evidence of "it works" only, not a performance conclusion** — the two-sided parity table is still missing (`docs/CROSS-PLATFORM-REMEDIATION.md` F11).
4. **Segmented reads + 128 KiB read-ahead**: `cat` 64 MiB changed from reading the whole file to segmented reads, and FUSE sequential reads resolve each extent only once per 128 KiB;
   the CLI `cat` is a single whole-file read anyway, so this only shows that "318 MiB/s is not the bottleneck".

## 1 GiB single file (2026-12-07, G1 acceptance basis)

G1's acceptance criterion reads "create volume → mount → write 1 GiB → unmount". The sandbox has no `/dev/fuse`,
so this cell is measured first through the **CLI write path** (the same `write_file_at`), and the mounted case is covered by the QEMU guest.

| Item | Result |
| --- | --- |
| Volume | 2 GiB, default `journal_frames` |
| `qzsfs put` 1 GiB | **19.0 s (≈56 MiB/s)**, peak RSS **258 MiB** |
| `qzsfs cat` 1 GiB | 4.4 s (≈244 MiB/s), md5 matches the source file |
| `qzsfs fsck` | 0.7 s, 262146 blocks, 0 issues |

On the same machine, **before the fix** this cell ran 25 minutes without finishing. Two causes, both real bugs:

1. **`put` read the whole file into memory**: `fs::read` followed by `put_file(&data)` kept 1 GiB resident for a 1 GiB file. Changed to create an empty file first and then `write_file_at` in 4 MiB offsets; peak RSS fell from 1 GiB to
   258 MiB (including the rayon thread pool and extent-tree caches).
2. **`phys_of` was O(n × extent tree)**: it called `map_block` for every logical block, and `map_block` called `collect_extents()` every time — reading the entire extent tree from disk and sorting it. Writing 1 GiB meant
   260k calls × 1024 leaf nodes. Changed to **read the tree once** and flatten it in extent order;
   `map_block` also switched from a linear scan to a `partition_point` binary search. This item accounts for most of the 19 s.

Incidentally: `put` now prints a progress line to stderr every 256 MiB (the CLI prints it in Chinese, e.g. `已写 512 MiB / 1024 MiB`), so a 1 GiB run is no longer "a black screen for minutes".

> Note: 19 s is the **CLI write path**. The mounted path adds kernel round trips and the write-back cache through FUSE, so numbers will differ;
> TCG in the QEMU guest is too slow (≈1 MB/s), so no 1 GiB run there — that waits for a real machine.

## Mounted 1 GiB (real machine, to be filled)

The 1 GiB table above is the **CLI write path**. A FUSE mount adds one layer of kernel round trips and the write-back cache,
and the two cannot substitute for each other; the sandbox has no `/dev/fuse` and the QEMU guest under TCG reaches only ≈1 MB/s,
so this cell can only run on a real machine (Linux with `/dev/fuse`). **Two rows to fill**:

| Item | Volume | Result |
| --- | --- | --- |
| Mounted write 1 GiB (`cp` into the mount point) | 2 GiB | to be measured |
| Mounted read 1 GiB (`cp` out) | same | to be measured |

Commands (three terminals, passphrase in `/tmp/pass`):

```sh
cargo build --release -p qzsfs-cli
./target/release/qzsfs create /data/perf1g.qzs --size 2G --passphrase-file /tmp/pass

# terminal 2: foreground mount, end with Ctrl-C
./target/release/qzsfs mount /data/perf1g.qzs /mnt/q --rw --passphrase-file /tmp/pass

# terminal 3: write → sync → read back → compare
dd if=/dev/urandom of=/tmp/src1g.bin bs=1M count=1024
/usr/bin/time -f '写 1 GiB：%e s' cp /tmp/src1g.bin /mnt/q/big.bin
sync
/usr/bin/time -f '读 1 GiB：%e s' cp /mnt/q/big.bin /tmp/back1g.bin
cmp /tmp/src1g.bin /tmp/back1g.bin && echo 一致
```

Unmount and check: `qzsfs unmount /mnt/q`, `qzsfs fsck /data/perf1g.qzs --passphrase-file /tmp/pass`.
Throughput = 1024 MiB ÷ seconds; `dd … bs=1M count=1024` makes the source exactly 1 GiB,
and `cp` is used for both directions (ordinary `read`/`write`, the same path FUSE takes).
Write the numbers into the table above once measured.

## Known bottlenecks (next steps)

- **The write path is still limited by transaction commits**: 4 fsyncs per transaction (journal, commit-point superblock, home, closing superblock).
  At 1.5 MiB per transaction, 64 MiB needs 43 commits. Either drop the commit-point superblock (requires a "committed" marker inside the journal and replay that can scan the ring), or share one fsync across transactions (group commit, which needs concurrency first).
- **A single 4 KiB file write takes about 17 ms**, most of it CLI process startup and Argon2 volume unlock rather than the write path itself;
  this number only becomes meaningful with a resident FUSE process.
- **fsck performs only block-ownership checks**; 54 ms is the magnitude of "directory contents not yet scanned" and will slow down as file counts grow.
- **No parallel encryption**: seal is single-threaded; per-block parallelism on multi-core machines could gain more, but block ordering within a transaction must be solved first.

## Reproduction

```sh
cargo build --release -p qzsfs-cli -p qzsfs-mkfs
QZSFS_BIN_DIR=target/release scripts/bench.sh /tmp/bench
```

FUSE path (requires real Linux with `/dev/fuse`):

```sh
QZSFS_BIN_DIR=target/release scripts/mount-rw-smoke.sh
```
