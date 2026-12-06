#!/usr/bin/env bash
# 在一个干净的克隆里按给定顺序应用补丁（顺序即参数顺序，不能靠文件名排序）。
# 用法：scripts/apply-patches.sh <目标目录> <补丁1> [补丁2 ...]
set -euo pipefail
if [ $# -lt 2 ]; then
  echo "用法：$0 <目标目录> <补丁1> [补丁2 ...]" >&2
  exit 2
fi
dst="$1"
shift
root="$(cd "$(dirname "$0")/.." && pwd)"
git clone -q "$root" "$dst"
cd "$dst"
for p in "$@"; do
  echo "== apply $(basename "$p")"
  git apply --index "$p"
  git -c user.email=gate@local -c user.name=gate commit -qm "$(basename "$p" .patch)"
done
echo "== 工作区应为空："
git status --porcelain
