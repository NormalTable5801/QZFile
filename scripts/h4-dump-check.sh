#!/bin/sh
# H4 的结构性判据：GUI 的地址空间里不该有口令，管道内容也不该进它的内存。
#
# 做法是拿一个一次性的标记当口令，跑一遍真实的交接（mount 读管道、helper 写管道），
# 然后在 GUI 跑着的时候扫它的可写内存。同一把扫描器先在"确实持有标记"的进程上
# 找出命中，证明扫描器不是瞎的——否则"0 命中"什么都说明不了。
#
# 同时记一条句柄事实：GUI 不长期持有卷镜像的文件描述符，helper 只持有那根管道。
#
# 用法：scripts/h4-dump-check.sh
# 退出码 0 = 扫描器有效且 GUI 零命中；1 = 命中或扫描器失灵。
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${QZ_BIN_DIR:-$ROOT/target/release}
GUI=${QZSFS_GUI:-$BIN/qzsfs-gui}
DISPLAY_NUM=${DISPLAY_NUM:-:93}
OUT=${OUT:-$ROOT/target/h4-dump}
MARKER="QZ-dump-marker-$(od -An -tx1 -N8 /dev/urandom | tr -d ' \n')"

mkdir -p "$OUT"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

printf '%s' "$MARKER" >"$WORK/pw"

started_xvfb=0
if ! xdpyinfo -display "$DISPLAY_NUM" >/dev/null 2>&1; then
    Xvfb "$DISPLAY_NUM" -screen 0 1280x800x24 >"$OUT/xvfb.log" 2>&1 &
    started_xvfb=$!
    sleep 2
fi
cleanup() {
    [ -n "${gui_pid:-}" ] && kill -9 "$gui_pid" 2>/dev/null || true
    [ -n "${ctrl_pid:-}" ] && kill -9 "$ctrl_pid" 2>/dev/null || true
    [ "$started_xvfb" != 0 ] && kill "$started_xvfb" 2>/dev/null || true
}
trap cleanup EXIT

scan() { python3 "$ROOT/scripts/dump-scan.py" --pid "$1" --needle "$MARKER"; }

echo "marker: $MARKER"

# 1) 扫描器自检：这个进程确实把标记放在可写内存里。
python3 -c "import time,sys; s=sys.argv[1]; t=time.time()
while time.time()-t < 30: time.sleep(0.2)" "$MARKER" &
ctrl_pid=$!
sleep 1
ctrl=$(scan "$ctrl_pid")
echo "control: $ctrl"
ctrl_hits=$(printf '%s' "$ctrl" | sed -n 's/.*hits=\([0-9]*\).*/\1/p')
[ "${ctrl_hits:-0}" -gt 0 ] || { echo "✗ 扫描器在自检里就没扫到，后面的 0 命中不算数"; exit 1; }
kill -9 "$ctrl_pid" 2>/dev/null || true
wait "$ctrl_pid" 2>/dev/null || true

# 2) 造一个卷，把 GUI 拉起来并让它打开这个卷。
"$BIN/qzsfs" create "$WORK/vol.bin" --size 64M --passphrase-file "$WORK/pw" >"$OUT/create.log" 2>&1
DISPLAY=$DISPLAY_NUM "$GUI" "$WORK/vol.bin" >"$OUT/gui.log" 2>&1 &
gui_pid=$!
sleep 4
kill -0 "$gui_pid" 2>/dev/null || { echo "✗ GUI 没起来"; exit 1; }

# 3) 跑一遍真实交接：mount 从管道读口令，helper 往管道写同一个标记。
#    mount 在这里走不到内核（容器没有 /dev/fuse），但口令帧已经读进去又擦掉了。
python3 - "$BIN/qzsfs" "$BIN/qzsfs-unlock" "$WORK/vol.bin" "$WORK/mnt" "$MARKER" <<'PY'
import os
import subprocess
import sys

qzsfs, unlock, image, mnt, marker = sys.argv[1:6]
os.makedirs(mnt, exist_ok=True)
r, w = os.pipe()
mount = subprocess.Popen(
    [qzsfs, "mount", image, mnt, "--passphrase-fd=0"],
    stdin=r,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
os.close(r)
subprocess.run([unlock, "--fd=1", "--from-stdin"], input=marker.encode(), stdout=w,
               stderr=subprocess.DEVNULL)
os.close(w)
mount.wait(timeout=60)
PY

# 4) 判据：GUI 的可写内存里不该出现标记。
gui=$(scan "$gui_pid")
echo "gui:     $gui"
gui_hits=$(printf '%s' "$gui" | sed -n 's/.*hits=\([0-9]*\).*/\1/p')
regions=$(printf '%s' "$gui" | sed -n 's/.*regions=\([0-9]*\).*/\1/p')

# 5) 句柄：GUI 不该长期开着卷镜像；它只该有管道、socket、事件轮询这类。
echo "-- GUI 打开的文件 --"
ls -l "/proc/$gui_pid/fd" 2>/dev/null | awk '{print $9, $10, $11}' | sed 's/^/  /'
if ls -l "/proc/$gui_pid/fd" 2>/dev/null | grep -q "vol.bin"; then
    echo "✗ GUI 还持有卷镜像的 fd"; exit 1
fi
echo "✓ GUI 不持有卷镜像 fd"

if [ "${gui_hits:-1}" = 0 ]; then
    echo "✓ GUI 内存零命中（扫了 $regions 段）"
    exit 0
fi
echo "✗ GUI 内存命中 $gui_hits 次"
exit 1
