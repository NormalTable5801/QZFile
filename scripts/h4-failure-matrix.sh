#!/bin/sh
# H4 的失败矩阵：口令过不去的时候，三个进程各自怎么收场。
#
# 这几条不需要 FUSE：口令帧在挂载前就位，读不出来时进程压根走不到内核那一步。
# 所以它们在容器里也能跑，且跑的是真二进制、真管道、真 EPIPE。
#
#   用例                     预期
#   mount 读帧遇 EOF         mount 退出 5，不建挂载点、不留会话
#   helper 被取消             helper 退出 3，一个字节都不写
#   helper 写时读端已走       helper 退出 4，且不打印"成功"
#
# 用完还要看现场：没有残留进程、没有新增会话目录项、挂载点是空的。
#
# 用法：scripts/h4-failure-matrix.sh
# 退出码 0 = 全部符合预期；1 = 有用例不符（逐条打出来）。
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${QZ_BIN_DIR:-$ROOT/target/release}
OUT=${OUT:-$ROOT/target/h4-matrix}
WORK=$(mktemp -d)
PASS=${QZSFS_PASSPHRASE:-qzsfs-test}

mkdir -p "$OUT" "$WORK/mnt"
trap 'rm -rf "$WORK"' EXIT

[ -x "$BIN/qzsfs" ] || { echo "missing $BIN/qzsfs (cargo build --release --workspace)"; exit 2; }
[ -x "$BIN/qzsfs-fuse" ] || { echo "missing $BIN/qzsfs-fuse"; exit 2; }
[ -x "$BIN/qzsfs-unlock" ] || { echo "missing $BIN/qzsfs-unlock"; exit 2; }

printf '%s' "$PASS" >"$WORK/pw"
"$BIN/qzsfs" create "$WORK/vol.bin" --size 64M --passphrase-file "$WORK/pw" >"$OUT/create.log" 2>&1

fail=0
check() {
    name=$1 want=$2 got=$3
    if [ "$got" = "$want" ]; then
        printf '✓ %-18s exit %s\n' "$name" "$got"
    else
        printf '✗ %-18s exit %s (want %s)\n' "$name" "$got" "$want"
        fail=1
    fi
}

# 会话目录另起一个空的，跑完看它是不是还空着。
export QZSFS_SESSION_DIR="$WORK/sessions"
mkdir -p "$QZSFS_SESSION_DIR"

# 1) mount 起手就读不到口令帧：EOF 等于"用户取消或 helper 死了"，退出 5。
set +e
"$BIN/qzsfs" mount "$WORK/vol.bin" "$WORK/mnt" --passphrase-fd=0 </dev/null >"$OUT/mount-eof.log" 2>&1
rc=$?
set -e
check mount-eof 5 "$rc"

# 2) helper 自己遇到 EOF：不写帧，退出 3。
set +e
"$BIN/qzsfs-unlock" --fd=1 --from-stdin </dev/null >"$WORK/b.frame" 2>"$OUT/helper-cancel.log"
rc=$?
set -e
check helper-cancel 3 "$rc"
if [ -s "$WORK/b.frame" ]; then
    echo "✗ helper 取消时仍然写了 $(wc -c <"$WORK/b.frame") 字节"; fail=1
else
    echo "✓ helper 取消时帧为 0 字节"
fi

# 3) 读端已经走了：helper 的写要报 EPIPE、退出 4，且不能出现成功文案。
# 用 python 起管道：要的就是"读端已关闭"这个确切状态。shell 管道拿不到 helper
# 自己的退出码（`$?` 是管道最后一个命令的）。
rc=$(python3 - "$BIN/qzsfs-unlock" "$OUT/helper-epipe.log" "$PASS" <<'PYEPIPE'
import os
import subprocess
import sys

bin_path, log_path, password = sys.argv[1], sys.argv[2], sys.argv[3].encode()
read_end, write_end = os.pipe()
os.close(read_end)          # 读端当场关掉，之后任何写入都是 EPIPE
with open(log_path, "wb") as log:
    p = subprocess.run(
        [bin_path, "--fd=1", "--from-stdin"],
        input=password,
        stdout=write_end,
        stderr=log,
    )
os.close(write_end)
print(p.returncode)
PYEPIPE
)
check helper-epipe 4 "$rc"
if grep -qi "written\|success" "$OUT/helper-epipe.log"; then
    echo "✗ 写失败后仍然打印了成功"; fail=1
else
    echo "✓ 写失败后没有成功文案"
fi

# 4) 现场：没有残留进程、没有会话项、挂载点还空着。
left=$(pgrep -fc "qzsfs-fuse|qzsfs-unlock" || true)
[ "$left" = 0 ] && echo "✓ 无残留进程" || { echo "✗ 残留 $left 个进程"; fail=1; }
n=$(find "$QZSFS_SESSION_DIR" -name '*.json' | wc -l)
[ "$n" = 0 ] && echo "✓ 会话目录为空" || { echo "✗ 会话目录有 $n 个 json"; fail=1; }
n=$(find "$WORK/mnt" -mindepth 1 | wc -l)
[ "$n" = 0 ] && echo "✓ 挂载点为空" || { echo "✗ 挂载点留下 $n 项"; fail=1; }

exit "$fail"
