#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 QZFile contributors
"""在一个进程的可读写内存里数某个字节串出现了几次。

给 H4 的 dump 判据用：把口令当针，扫 GUI / helper 的地址空间。扫的是 `/proc/<pid>/maps`
里标了 `rw` 的区间，逐段读 `/proc/<pid>/mem`——只读段与文件映射不读，因为口令要能被
"用"就必须落在可写内存里。

用法：scripts/dump-scan.py --pid 1234 --needle 'QZ-dump-marker' [--max-region-mib 512]
输出：`hits=<n> regions=<n> bytes=<n>`；退出码 0 表示扫描完成（不管命中几次）。
"""

import argparse
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--needle", required=True)
    ap.add_argument("--max-region-mib", type=int, default=512)
    args = ap.parse_args()

    needle = args.needle.encode()
    limit = args.max_region_mib * 1024 * 1024

    try:
        with open(f"/proc/{args.pid}/maps", "r", encoding="utf-8") as f:
            maps = f.readlines()
    except OSError as e:
        print(f"cannot read maps: {e}", file=sys.stderr)
        return 2

    hits = 0
    regions = 0
    total = 0
    try:
        mem = open(f"/proc/{args.pid}/mem", "rb", 0)
    except OSError as e:
        print(f"cannot open mem: {e}", file=sys.stderr)
        return 2

    with mem:
        for line in maps:
            parts = line.split()
            if len(parts) < 2 or "r" not in parts[1] or "w" not in parts[1]:
                continue
            start_s, end_s = parts[0].split("-")
            start, end = int(start_s, 16), int(end_s, 16)
            size = end - start
            if size <= 0 or size > limit:
                continue
            try:
                mem.seek(start)
                data = mem.read(size)
            except OSError:
                continue
            regions += 1
            total += len(data)
            hits += data.count(needle)

    print(f"hits={hits} regions={regions} bytes={total}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
