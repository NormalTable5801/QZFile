#!/bin/sh
# 150% 缩放是不是"糊"——宿主能给的那一半答案。
#
# 真正的判据在 Windows 上（系统 DPI 150% + 微软的位图缩放）和 Wayland 分数缩放上；
# 这里能验的是同一件事在 X11 下的机制：窗口按物理像素放大 1.5 倍、字形按 1.5 倍
# 重新栅格化而不是把 100% 的画面拉大。三条都用数字说话：
#   1) 窗口物理尺寸比 ≈1.5；
#   2) 文字边缘的梯度能量显著高于"100% 画面放大 1.5 倍"的参照——后者就是模糊；
#   3) 把 150% 的画面缩回 100% 尺寸后与 100% 画面比，差异小到说明布局没走形。
#
# 用法：scripts/gui-hidpi-check.sh
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${QZ_BIN_DIR:-${CARGO_TARGET_DIR:-$ROOT/target}/release}
GUI=${QZSFS_GUI:-$BIN/qzsfs-gui}
DISPLAY_NUM=${DISPLAY_NUM:-:92}
OUT=${OUT:-$ROOT/target/hidpi}

mkdir -p "$OUT"
WORK=$(mktemp -d)
started_xvfb=0

cleanup() {
    [ -n "${gui_pid:-}" ] && kill -9 "$gui_pid" 2>/dev/null || true
    [ "$started_xvfb" != 0 ] && kill "$started_xvfb" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

if ! xdpyinfo -display "$DISPLAY_NUM" >/dev/null 2>&1; then
    Xvfb "$DISPLAY_NUM" -screen 0 2400x1800x24 >"$OUT/xvfb.log" 2>&1 &
    started_xvfb=$!
    sleep 2
fi
DISPLAY=$DISPLAY_NUM openbox >"$OUT/openbox.log" 2>&1 &
sleep 1

printf 'qzsfs-test\n' >"$WORK/pw"
"$BIN/qzsfs" create "$WORK/vol.bin" --size 64M --passphrase-file "$WORK/pw" >"$OUT/create.log" 2>&1

shoot() {
    scale=$1
    tag=$2
    DISPLAY=$DISPLAY_NUM WINIT_X11_SCALE_FACTOR=$scale "$GUI" "$WORK/vol.bin" \
        >"$OUT/gui-$tag.log" 2>&1 &
    gui_pid=$!
    sleep 5
    kill -0 "$gui_pid" 2>/dev/null || { echo "✗ $tag：GUI 没起来" >&2; exit 1; }
    wid=$(DISPLAY=$DISPLAY_NUM xdotool search --pid "$gui_pid" --onlyvisible 2>/dev/null | head -1)
    [ -n "$wid" ] || { echo "✗ $tag：找不到窗口" >&2; exit 1; }
    DISPLAY=$DISPLAY_NUM xdotool getwindowgeometry --shell "$wid" >"$OUT/geom-$tag.txt"
    sleep 1
    DISPLAY=$DISPLAY_NUM import -window "$wid" "$OUT/$tag.png"
    kill -9 "$gui_pid" 2>/dev/null || true
    wait "$gui_pid" 2>/dev/null || true
    gui_pid=
}

shoot 1.0 s100
shoot 1.5 s150

echo "== 结论"
python3 "$ROOT/scripts/hidpi-compare.py" "$OUT/s100.png" "$OUT/s150.png" "$OUT/geom-s100.txt" "$OUT/geom-s150.txt"
