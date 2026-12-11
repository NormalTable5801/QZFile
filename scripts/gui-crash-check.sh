#!/bin/sh
# GUI 被 kill -9 之后，卷本身有没有被弄脏。
#
# 只判卷的证据：sha256 与 `qzsfs fsck -n` 的结论。窗口、退出码、日志都是旁证——
# GUI 崩了不会有人收尾，能证明"没坏"的只有镜像本身。
#
# 这里覆盖的是"GUI 开着卷、被硬杀"这一层。挂载中崩溃（内核里还有挂载点、后端
# 还持着句柄）要在有 FUSE 的机器上验，见 docs/TEST-PLAN.md §9.1 的客户机做法。
#
# 用法：scripts/gui-crash-check.sh [轮数]
# 退出码 0 = 每一轮卷都没变、fsck 都干净；1 = 有一轮不符。
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${QZ_BIN_DIR:-$ROOT/target/release}
GUI=${QZSFS_GUI:-$BIN/qzsfs-gui}
DISPLAY_NUM=${DISPLAY_NUM:-:94}
OUT=${OUT:-$ROOT/target/gui-crash}
ROUNDS=${1:-5}
PASS=${QZSFS_PASSPHRASE:-qzsfs-test}

mkdir -p "$OUT"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

[ -x "$GUI" ] || { echo "missing $GUI (cargo build --release -p qzsfs-gui --features gui)"; exit 2; }

printf '%s' "$PASS" >"$WORK/pw"
"$BIN/qzsfs" create "$WORK/vol.bin" --size 64M --passphrase-file "$WORK/pw" >"$OUT/create.log" 2>&1

before=$(sha256sum "$WORK/vol.bin" | cut -d' ' -f1)
"$BIN/qzsfs" fsck "$WORK/vol.bin" --passphrase-file "$WORK/pw" -n >"$OUT/fsck-before.log" 2>&1

started_xvfb=0
if ! xdpyinfo -display "$DISPLAY_NUM" >/dev/null 2>&1; then
    Xvfb "$DISPLAY_NUM" -screen 0 1280x800x24 >"$OUT/xvfb.log" 2>&1 &
    started_xvfb=$!
    sleep 2
fi
wm_pid=""
if command -v openbox >/dev/null 2>&1; then
    DISPLAY=$DISPLAY_NUM openbox >"$OUT/openbox.log" 2>&1 &
    wm_pid=$!
    sleep 1
fi
export QZSFS_SESSION_DIR="$WORK/sessions"
mkdir -p "$QZSFS_SESSION_DIR"

cleanup() {
    [ -n "${gui_pid:-}" ] && kill -9 "$gui_pid" 2>/dev/null || true
    [ -n "$wm_pid" ] && kill "$wm_pid" 2>/dev/null || true
    [ "$started_xvfb" != 0 ] && kill "$started_xvfb" 2>/dev/null || true
}
trap cleanup EXIT

fail=0
i=1
while [ "$i" -le "$ROUNDS" ]; do
    DISPLAY=$DISPLAY_NUM "$GUI" "$WORK/vol.bin" >"$OUT/round-$i.log" 2>&1 &
    gui_pid=$!
    sleep 3
    kill -0 "$gui_pid" 2>/dev/null || { echo "✗ 第 $i 轮：GUI 自己先退了"; fail=1; }
    DISPLAY=$DISPLAY_NUM import -window root "$OUT/round-$i.png" 2>/dev/null || true
    kill -9 "$gui_pid" 2>/dev/null || true
    wait "$gui_pid" 2>/dev/null || true
    sleep 1

    now=$(sha256sum "$WORK/vol.bin" | cut -d' ' -f1)
    [ "$now" = "$before" ] || { echo "✗ 第 $i 轮：镜像字节变了"; fail=1; }
    if ! "$BIN/qzsfs" fsck "$WORK/vol.bin" --passphrase-file "$WORK/pw" -n >"$OUT/fsck-$i.log" 2>&1; then
        echo "✗ 第 $i 轮：fsck -n 报了问题"; fail=1
    fi
    echo "· 第 $i 轮：字节未变，fsck 干净"
    i=$((i + 1))
done

left=$(pgrep -fc "qzsfs-fuse|qzsfs mount" || true)
[ "$left" = 0 ] && echo "✓ 无挂载后端残留" || { echo "✗ 残留 $left 个后端进程"; fail=1; }
n=$(find "$QZSFS_SESSION_DIR" -name '*.json' | wc -l)
[ "$n" = 0 ] && echo "✓ 会话目录为空" || { echo "✗ 会话目录有 $n 个 json"; fail=1; }

exit "$fail"
