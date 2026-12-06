#!/bin/sh
# 断电 200 次验收（M4 第 1 条）：每次都是"建卷 → 后台写 → 随机时刻 kill -9 → 扫描/恢复/再扫描"。
#
#   QZSFS_BIN_DIR=target/debug scripts/crash-200.sh [次数] [工作目录]
# 没有 QZSFS_BIN_DIR 时退回 cargo run（慢，不建议跑 200 次）。
set -eu

ITERS=${1:-200}
WORK=${2:-$(mktemp -d)}
export QZSFS_PASSPHRASE=qzsfs-test

if [ -n "${QZSFS_BIN_DIR:-}" ]; then
  RUN_MKFS="$QZSFS_BIN_DIR/mini-mkfs"
  RUN_CLI="$QZSFS_BIN_DIR/qzsfs"
else
  RUN_MKFS="cargo run -q -p qzsfs-mkfs --bin mini-mkfs --"
  RUN_CLI="cargo run -q -p qzsfs-cli --bin qzsfs --"
fi

mkdir -p "$WORK"
IMG="$WORK/c.img"
SRC="$WORK/src.bin"
OUT="$WORK/out.bin"
dd if=/dev/zero of="$SRC" bs=1M count=8 status=none

i=1
while [ "$i" -le "$ITERS" ]; do
  rm -f "$IMG" "$OUT"
  $RUN_MKFS --size 64MiB --out "$IMG" >/dev/null

  $RUN_CLI put "$IMG" /big.bin "$SRC" >/dev/null 2>&1 &
  PID=$!
  # 0–300 ms 之间随机切，覆盖"还没写 / 写到一半 / 刚提交完"三种现场
  delay=$(awk 'BEGIN { srand(); printf "%.3f", rand() * 0.3 }')
  sleep "$delay"
  kill -9 "$PID" 2>/dev/null || true
  wait "$PID" 2>/dev/null || true

  # 1) 崩溃后先重放 journal，再必须自洽
  if ! $RUN_CLI recover "$IMG" >"$WORK/rec.log" 2>&1; then
    echo "第 $i 次：recover 失败（delay=$delay）"
    cat "$WORK/rec.log"
    exit 1
  fi
  if ! $RUN_CLI fsck "$IMG" >"$WORK/fsck1.log" 2>&1; then
    echo "第 $i 次：崩溃后 fsck 不干净（delay=$delay）"
    cat "$WORK/fsck1.log"
    exit 1
  fi

  # 2) 写探针触发 journal 重放，重放后还得自洽
  echo probe >"$WORK/probe.txt"
  $RUN_CLI put "$IMG" /probe.txt "$WORK/probe.txt" >/dev/null
  if ! $RUN_CLI fsck "$IMG" >"$WORK/fsck2.log" 2>&1; then
    echo "第 $i 次：重放后 fsck 不干净（delay=$delay）"
    cat "$WORK/fsck2.log"
    exit 1
  fi

  # 3) 已提交的部分只能是 512 KiB 整数倍、内容是零、不超过源文件
  $RUN_CLI cat "$IMG" /big.bin >"$OUT" 2>/dev/null || true
  got=$(wc -c <"$OUT" 2>/dev/null || echo 0)
  if [ "$got" -gt 8388608 ]; then
    echo "第 $i 次：读回 $got 字节，比源文件还大"
    exit 1
  fi
  if [ $((got % 524288)) -ne 0 ]; then
    echo "第 $i 次：读回 $got 字节，不是 512 KiB 整数倍"
    exit 1
  fi
  nz=$(tr -d '\0' <"$OUT" | wc -c)
  if [ "$nz" -ne 0 ]; then
    echo "第 $i 次：读回有 $nz 个非零字节"
    exit 1
  fi

  i=$((i + 1))
done

rm -f "$IMG" "$SRC" "$OUT" "$WORK/probe.txt" "$WORK/fsck1.log" "$WORK/fsck2.log"
echo "断电 $ITERS 次：每次 fsck 都干净、恢复后干净、已提交长度合法"
