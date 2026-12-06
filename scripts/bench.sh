#!/bin/sh
# 基准：CLI 路径（与 FUSE 无关），给 docs/PERF.md 填数。
#   QZSFS_BIN_DIR=target/release scripts/bench.sh [工作目录]
# 输出 Markdown 表格行，直接贴进 PERF.md。
set -eu

WORK=${1:-$(mktemp -d)}
if [ -n "${QZSFS_BIN_DIR:-}" ]; then
  RUN_MKFS="$QZSFS_BIN_DIR/mini-mkfs"
  RUN_CLI="$QZSFS_BIN_DIR/qzsfs"
else
  RUN_MKFS="cargo run -q --release -p qzsfs-mkfs --bin mini-mkfs --"
  RUN_CLI="cargo run -q --release -p qzsfs-cli --bin qzsfs --"
fi
export QZSFS_PASSPHRASE=qzsfs-test

mkdir -p "$WORK"
IMG="$WORK/bench.img"
BIG="$WORK/big.bin"
SMALL="$WORK/small.bin"
OUT="$WORK/out.bin"

now() { date +%s%N; }
ms() { echo $((($2 - $1) / 1000000)); }

dd if=/dev/urandom of="$BIG" bs=1M count=64 status=none
dd if=/dev/urandom of="$SMALL" bs=4K count=1 status=none

# 3 次取中位数
run3() {
  label=$1
  shift
  t1=$(now); "$@" >/dev/null 2>&1; t2=$(now)
  t3=$(now); "$@" >/dev/null 2>&1; t4=$(now)
  t5=$(now); "$@" >/dev/null 2>&1; t6=$(now)
  a=$(( (t2 - t1) / 1000000 )); b=$(( (t4 - t3) / 1000000 )); c=$(( (t6 - t5) / 1000000 ))
  echo "$label $a $b $c"
}

rm -f "$IMG"
t1=$(now); $RUN_MKFS --size 512MiB --out "$IMG" >/dev/null; t2=$(now)
echo "| mkfs 512 MiB | $(ms "$t1" "$t2") ms | — |"

t1=$(now); $RUN_CLI put "$IMG" /big.bin "$BIG" >/dev/null; t2=$(now)
wt=$(ms "$t1" "$t2")
t1=$(now); $RUN_CLI cat "$IMG" /big.bin >"$OUT"; t2=$(now)
rt=$(ms "$t1" "$t2")
[ "$(wc -c <"$OUT")" -eq 67108864 ] || { echo "大文件读回长度不对"; exit 1; }
echo "| put 64 MiB（一次大事务链） | $wt ms | $(awk -v m="$wt" 'BEGIN{printf "%.1f", 64*1000/m}') MiB/s |"
echo "| cat 64 MiB | $rt ms | $(awk -v m="$rt" 'BEGIN{printf "%.1f", 64*1000/m}') MiB/s |"

# 200 个 4 KiB 小文件（每次 put 一个事务）
t1=$(now)
i=1
while [ "$i" -le 200 ]; do
  $RUN_CLI put "$IMG" "/s$i.bin" "$SMALL" >/dev/null
  i=$((i + 1))
done
t2=$(now)
st=$(ms "$t1" "$t2")
echo "| 200 × put 4 KiB | $st ms | $(awk -v m="$st" 'BEGIN{printf "%.1f", 200*1000/m}') 文件/s |"

# 随机读 200 次（每次 4 KiB，走 cat 的整文件读，文件都很小）
t1=$(now)
i=1
while [ "$i" -le 200 ]; do
  $RUN_CLI cat "$IMG" "/s$i.bin" >/dev/null
  i=$((i + 1))
done
t2=$(now)
gt=$(ms "$t1" "$t2")
echo "| 200 × cat 4 KiB | $gt ms | $(awk -v m="$gt" 'BEGIN{printf "%.1f", 200*1000/m}') 文件/s |"

t1=$(now); $RUN_CLI fsck "$IMG" >/dev/null; t2=$(now)
echo "| fsck 512 MiB / 202 文件 | $(ms "$t1" "$t2") ms | — |"

$RUN_CLI info "$IMG" | grep -E "write_ops|free_blocks" || true
rm -f "$IMG" "$BIG" "$SMALL" "$OUT"
