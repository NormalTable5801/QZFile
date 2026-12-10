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

# 0) 索引里的执行位（最便宜，先跑）
#    在 Windows 上新建 .sh，索引里默认是 100644；而那边 core.filemode=false，
#    工作区 chmod +x 改不进索引，只有 git update-index --chmod=+x 算数。
#    挡在这里，免得等到有人直接 ./scripts/xxx.sh 才 Permission denied。
if [ -e .git ]; then
  echo "== .sh 索引执行位（必须 100755）"
  bad=$(git ls-files -s -- '*.sh' | awk '$1 == "100644" { print "  " $4 }')
  if [ -n "$bad" ]; then
    echo "以下 .sh 在索引里不是可执行（100644）：" >&2
    echo "$bad" >&2
    echo "修：git update-index --chmod=+x <上面这些>" >&2
    exit 1
  fi
else
  echo "== .sh 索引执行位（跳过：不是 git 工作树）"
fi

run cargo fmt --all --check
run cargo clippy --workspace --all-targets -- -D warnings
# GUI 是 feature，`--workspace` 编的是不带窗口的桩，所以窗口那半边代码
# 从来没进过门禁：2026-12-10 就是这样让 9 个编译错误躺在 dev 分支上
# （ui 模块拆分搬了代码没接线）。这一条把它接进来。
# 从零约 100 秒，有缓存后是秒级；deny.toml 早已收了 egui 字体的
# OFL-1.1 / Ubuntu-font-1.0，不需要额外许可 review。
run cargo clippy -p qzsfs-gui --features gui --all-targets -- -D warnings
run cargo test --workspace
# 带窗口的 GUI 也要真跑一遍用例：上面那条只保证编得过、lint 干净。
run cargo test -p qzsfs-gui --features gui
run cargo deny check
[ "$GOLDEN" = 1 ] && run env QZ_GOLDEN_8GIB=1 cargo test --release -p qzsfs-mkfs golden
[ "$SCALE" = 1 ] && run env QZ_SCALE_100K=1 cargo test --release -p qzsfs-core --test scale -- --nocapture
echo "全部门禁通过"
