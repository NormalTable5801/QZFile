#!/bin/sh
# 模糊测试：每个格式入口一个目标，先灌种子再跑。
#
# 用法：scripts/fuzz.sh [每个目标的秒数，默认 60]
#   FUZZ_TARGETS="qzsfs_inode" scripts/fuzz.sh 300   # 只跑一个
#
# 前置：rustup toolchain install nightly --profile minimal
#       apt install clang        （libfuzzer 需要 clang 的 sanitizer 运行时）
#       cargo +nightly install cargo-fuzz --locked
#
# 退出码：任一目标发现崩溃 → 1（现场留在 fuzz/artifacts/<target>/）。
set -eu

SECS=${1:-60}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

TARGETS=${FUZZ_TARGETS:-"qzsfs_header qzsfs_body qzsfs_inode qzsfs_frame qzsbox_header"}

echo "== 生成种子语料"
cargo +nightly run -q --manifest-path fuzz/Cargo.toml --bin seeds -- fuzz/corpus

FAILED=""
for t in $TARGETS; do
  echo
  echo "== $t（${SECS}s）"
  if cargo +nightly fuzz run "$t" -- \
      -max_total_time="$SECS" \
      -max_len=8192 \
      -rss_limit_mb=1200 \
      -print_final_stats=1 2>&1 | tail -12; then
    :
  else
    FAILED="$FAILED $t"
  fi
done

echo
if [ -n "$FAILED" ]; then
  echo "FAIL：这些目标发现了崩溃：$FAILED（现场见 fuzz/artifacts/）" >&2
  exit 1
fi
echo "PASS：全部目标 $SECS 秒内无崩溃"
