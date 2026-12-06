#!/usr/bin/env bash
# 全量门禁：本机一条命令跑完 M2 的全部硬指标。
# 用法：scripts/gate.sh [--with-golden] [--with-scale]
#       QZ_ROOT=/tmp/qzcheck scripts/gate.sh   # 门禁别的克隆
set -euo pipefail
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
cd "${QZ_ROOT:-$(dirname "$0")/..}"   # QZ_ROOT 可指向别的克隆

GOLDEN=0
SCALE=0
for a in "$@"; do
  case "$a" in
    --with-golden) GOLDEN=1 ;;
    --with-scale) SCALE=1 ;;
    *) echo "未知参数：$a" >&2; exit 2 ;;
  esac
done

run() { echo "== $*"; "$@"; }

run cargo fmt --all --check
run cargo clippy --workspace --all-targets -- -D warnings
run cargo test --workspace
run cargo deny check
[ "$GOLDEN" = 1 ] && run env QZ_GOLDEN_8GIB=1 cargo test --release -p qzsfs-mkfs golden
[ "$SCALE" = 1 ] && run env QZ_SCALE_100K=1 cargo test --release -p qzsfs-core --test scale -- --nocapture
echo "全部门禁通过"
