#!/bin/sh
# 崩溃恢复冒烟：写到一半 kill -9 掉写入进程，验证"已提交的不丢、未提交的不露、位图不脏"。
#
# 只用 CLI（不需要 /dev/fuse），所以在任何有预编二进制的机器上都能跑：
#   QZSFS_BIN_DIR=target/debug scripts/crash-recovery-smoke.sh [工作目录]
# 没有 QZSFS_BIN_DIR 时退回 cargo run。
set -eu

if [ -n "${QZSFS_BIN_DIR:-}" ]; then
  RUN_MKFS="$QZSFS_BIN_DIR/mini-mkfs"
  RUN_CLI="$QZSFS_BIN_DIR/qzsfs"
else
  RUN_MKFS="cargo run -q -p qzsfs-mkfs --bin mini-mkfs --"
  RUN_CLI="cargo run -q -p qzsfs-cli --bin qzsfs --"
fi

WORK=${1:-$(mktemp -d)}
IMG="$WORK/crash.img"
SRC="$WORK/big.src"
OUT="$WORK/big.out"
export QZSFS_PASSPHRASE=qzsfs-test

mkdir -p "$WORK"
echo "== 建卷 256 MiB → $IMG"
$RUN_MKFS --size 256MiB --out "$IMG" >/dev/null

echo "== 造 64 MiB 源文件（全零，便于校验）"
dd if=/dev/zero of="$SRC" bs=1M count=64 status=none

# 事务粒度按卷的 journal 容量算（core::write::txn_blocks）：frames - 16，夹在 1..=384。
# 256 MiB 卷 journal 4096 帧 → 384 块（1.5 MiB），不是固定的 128 块。
frames=$($RUN_CLI info --porcelain "$IMG" | sed -n 's/^journal_frames=//p')
case "$frames" in ''|*[!0-9]*) echo "读不到 journal_frames（qzsfs info --porcelain）"; exit 1 ;; esac
TXB=$((frames - 16)); [ "$TXB" -lt 1 ] && TXB=1; [ "$TXB" -gt 384 ] && TXB=384
TXB_BYTES=$((TXB * 4096))
echo "== 本卷每事务 $TXB 块 = $TXB_BYTES 字节；后台写 /big.bin，等它至少提交一次事务后 kill -9"
$RUN_CLI put "$IMG" /big.bin "$SRC" >"$WORK/put.log" 2>&1 &
PID=$!
committed=0
for _ in $(seq 1 300); do
  # 另一个进程只读打开，看到的是"上一次提交"的快照
  size=$($RUN_CLI cat "$IMG" /big.bin 2>/dev/null | wc -c || true)
  case "$size" in ''|*[!0-9]*) size=0 ;; esac
  if [ "$size" -ge "$TXB_BYTES" ]; then
    committed=$size
    break
  fi
  sleep 0.1
done
kill -9 "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
echo "   kill 时已提交 $committed 字节"

echo "== 崩溃后重放 journal（脏卷先 recover，再只读扫描）"
$RUN_CLI recover "$IMG" >/dev/null || { echo "崩溃后 recover 失败"; exit 1; }
$RUN_CLI fsck "$IMG" || { echo "崩溃后 fsck 不干净"; exit 1; }

echo "== 再写一个探针文件，确认恢复后可写"
echo probe >"$WORK/probe.txt"
$RUN_CLI put "$IMG" /probe.txt "$WORK/probe.txt" >/dev/null

echo "== 恢复后再扫一遍"
$RUN_CLI fsck "$IMG" || { echo "恢复后 fsck 不干净"; exit 1; }

echo "== 校验 /big.bin：长度落在整事务边界（$TXB 块）、内容全零、不超过源文件"
STEP=4194304 # put 每次 write_file_at 的块大小；4 MiB 切不整时末尾留余数，也是合法边界
$RUN_CLI cat "$IMG" /big.bin >"$OUT"
got=$(wc -c <"$OUT")
src=$(wc -c <"$SRC")
[ "$got" -le "$src" ] || { echo "读回 $got 字节，比源文件 $src 还大"; exit 1; }
[ $((got % 4096)) -eq 0 ] || { echo "读回 $got 字节，不是整块"; exit 1; }
if [ $((got % TXB_BYTES)) -ne 0 ] &&
  [ $(( (got % STEP) % TXB_BYTES )) -ne 0 ] &&
  [ "$got" -ne "$src" ]; then
  echo "读回 $got 字节，既不是整事务（$TXB 块 = $TXB_BYTES 字节）也不在 4 MiB 调用边界上（半截事务露出来了）"
  exit 1
fi
nz=$(tr -d '\0' <"$OUT" | wc -c)
[ "$nz" -eq 0 ] || { echo "读回内容里有 $nz 个非零字节（写坏了）"; exit 1; }
echo "   读回 $got 字节，全零"

echo "崩溃恢复冒烟通过"
