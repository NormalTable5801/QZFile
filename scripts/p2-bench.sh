#!/bin/sh
# 吞吐量对照（TEST-PLAN §10 不再设比值门槛，这里只记录数）：同一块盘上 `qzsfs put` 1 GiB 对裸顺序写 1 GiB。
#
#   QZSFS_BIN_DIR=target/release scripts/p2-bench.sh [工作目录]
#
# 三次取中位数，输出一张 Markdown 表。基线用 `dd conv=fsync`：结束时把数据真正
# 刷到盘上，和 qzsfs 每事务 fsync 的口径对齐（不然比的是一个不落盘的写）。
set -eu
WORK=${1:-$(mktemp -d)}
BIN=${QZSFS_BIN_DIR:?需要 QZSFS_BIN_DIR=target/release}
export QZSFS_PASSPHRASE=qzsfs-test
mkdir -p "$WORK"
SRC="$WORK/src1g.bin"
[ -f "$SRC" ] || dd if=/dev/urandom of="$SRC" bs=1M count=1024 status=none
IMG="$WORK/p2.img"
OUT="$WORK/p2.out"

now() { date +%s%N; }
mib_s() { awk -v ms="$1" 'BEGIN{printf "%.1f", 1024*1000/ms}'; }
median3() { printf '%s\n' "$1" "$2" "$3" | sort -n | sed -n 2p; }

raw_ms() {
  rm -f "$WORK/raw.bin"
  t1=$(now); dd if="$SRC" of="$WORK/raw.bin" bs=1M conv=fsync status=none; t2=$(now)
  echo $(((t2 - t1) / 1000000))
}
put_ms() {
  rm -f "$IMG"
  "$BIN/mini-mkfs" --size 4GiB --out "$IMG" >/dev/null
  t1=$(now); "$BIN/qzsfs" put "$IMG" /big.bin "$SRC" >/dev/null; t2=$(now)
  echo $(((t2 - t1) / 1000000))
}

r1=$(raw_ms); r2=$(raw_ms); r3=$(raw_ms)
p1=$(put_ms); p2=$(put_ms); p3=$(put_ms)
R=$(median3 "$r1" "$r2" "$r3")
P=$(median3 "$p1" "$p2" "$p3")

# 读回校验：数字再好看，内容不对就没意义
"$BIN/qzsfs" cat "$IMG" /big.bin >"$OUT"
[ "$(wc -c <"$OUT")" -eq 1073741824 ] || { echo "读回长度不对" >&2; exit 1; }
cmp -s "$SRC" "$OUT" || { echo "读回内容不一致" >&2; exit 1; }

cat <<TABLE
| Item | Value |
|---|---|
| Raw baseline (dd 1 MiB blocks, conv=fsync) | ${r1} / ${r2} / ${r3} ms → median ${R} ms = $(mib_s "$R") MiB/s |
| \`qzsfs put\` 1 GiB | ${p1} / ${p2} / ${p3} ms → median ${P} ms = $(mib_s "$P") MiB/s |
| Ratio | $(awk -v p="$P" -v r="$R" 'BEGIN{printf "%.1f", 100*r/p}') % |
| Read-back | 1 GiB, byte-identical to the source |
TABLE
rm -f "$IMG" "$OUT" "$WORK/raw.bin"
