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
   **evidence of "it works" only, not a performance conclusion** — the two-sided parity table is still missing (`docs/TEST-PLAN.md` §13.1 F11).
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

> Note: 19 s is the **CLI write path**. The mounted path adds kernel round trips and the write-back cache through FUSE, so numbers will differ.
> A mounted 1 GiB cell needs a real machine with `/dev/fuse`; it is tracked as outstanding work in `TEST-PLAN.md` §13,
> not published here as an empty table.

## Windows relative baseline (2026-12-10)

`qzsfs put` against the same disk's raw sequential write, so encryption and journal cost separate from device speed. First run, one machine:

| Item | Value |
|---|---|
| Machine | workstation, E: (NTFS), scratch directory **not** excluded from real-time AV scanning |
| Volume | 4 GiB nominal, `journal_frames` 4096 (4224 blocks) |
| File | one 1 GiB `put`; source and image on the same disk |
| Raw baseline | 1 GiB sequential write, 1 MiB buffer, `FlushFileBuffers` at the end: median 1.13 s → **906 MiB/s** (runs 1239 / 906 / 419, noisy) |
| `qzsfs put` | median 28.28 s → **36.2 MiB/s**, of which 0.45 s is Argon2 unlock |
| Ratio | **4.1 %** |

The magnitude matches the cause already listed below — four `fsync`s per transaction at 1.5 MiB per transaction works out to roughly 40 ms of flush per MiB written, which a raw copy never pays.

Two caveats: the scratch directory was not excluded from AV scanning, and both numbers come from one machine. A rerun in an excluded directory separates "our flush discipline" from "a scanner watching 262144 block writes".

## Linux relative baseline (2026-12-11)

Second run, this time on the Linux sandbox, after the commit path stopped paying four `fsync`s per transaction.
`QZSFS_BIN_DIR=target/release scripts/p2-bench.sh` (median of three, source and image on the same mount):

| Item | Value |
|---|---|
| Machine | sandbox container, 2 vCPU, kernel 6.6.95 (`/home/user` is a separate 10T mount, not overlay) |
| Volume | 4 GiB, `journal_frames` 4096 (4224 blocks), block 4096 B |
| Raw baseline | 1 GiB sequential write, 1 MiB blocks, `conv=fsync`: 9759 / 10680 / 10671 ms → median **10671 ms = 96.0 MiB/s** |
| `qzsfs put` | 47029 / 47006 / 47009 ms → median **47009 ms = 21.8 MiB/s** |
| Ratio | **22.7 %** |
| Read-back | 1 GiB, byte-identical to the source (`cmp`) |

**Attribution: this is I/O, not crypto.** One 1 GiB `put` takes 46.9 s wall, of which user CPU 7.5 s and sys CPU 5.2 s — 27 %.
The wall time is spent in flushes, so the ceiling is set by how many bytes the write path sends to the device:

- every transaction writes its data blocks **twice** — once into the journal, once into home — so one logical MiB costs about 2 MiB of device traffic;
- that caps the design at 96.0 / 2 = **48 MiB/s**, i.e. 50 % of the raw baseline;
- measured 21.8 MiB/s logical = 43.6 MiB/s of device traffic = **91 % of that ceiling** (the rest is per-commit latency, 683 commits × 2 `fsync`s).

As long as data blocks are journaled, half the bandwidth is structural. Two ways out, both real changes rather than tuning:

1. **Metadata-only journaling (ordered mode)**: write data blocks straight into home *before* the metadata transaction commits,
   journal only desc/commit + metadata blocks. The old state stays valid because the freed-block reuse rules already forbid
   handing out a block that a live inode references, so a half-written new block is unreachable until the metadata that
   publishes it lands. That halves device traffic and is what ext4 does; it costs the current "data is either old or new,
   never half-written" guarantee for *in-place* rewrites, so the tear matrix would have to re-state its promise.
2. **Group commit with concurrent writers**: one `fsync` shared by many transactions. It helps the many-small-files case
   (FUSE writeback, dozens of clients) but does nothing for one big sequential `put`, which is exactly the case measured above.

Neither is done here.

### What did change: `fsync`s per transaction, 4 → 2 (P3)

`commit` used to write and flush four times: journal frames, a commit-point superblock, home blocks, a closing superblock.
The commit-point superblock only carried `journal_head` — `journal_tail` never moved, and recovery scans from `tail` and
replays whatever ends with a commit frame — so it was pure overhead. It is now folded into the same flush as the journal frames:

1. write journal frames + the "dirty" superblock into the page cache, **one** `fsync` — this is the commit point;
2. apply home blocks + closing superblock, **one** `fsync`.

Counted with `strace -e trace=fsync` on a CLI `put` of one 4 KiB file (two transactions: create, then data): **4 `fsync` calls**,
i.e. 2 per transaction. Read-only commands (`cat`, `info`) call `fsync` **zero** times.

## Known bottlenecks (next steps)

- **The write path is limited by writing data twice, not by `fsync` count any more**: 2 `fsync`s per transaction since 2026-12-11
  (journal + dirty superblock in one flush, home + closing superblock in the other). The structural cap is the journal data copy:
  50 % of the raw device throughput, of which the measured 22.7 % is 91 %. Metadata-only journaling is the only change that
  moves it, and it trades away part of the crash guarantee — see the Linux baseline above.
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
