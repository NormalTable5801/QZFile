#!/bin/sh
# H1：口令小窗在输入法活着的时候只往管道里放 ASCII。
#
# 判据只有一条：`qzsfs-unlock` 写进管道的那一帧字节。窗口里看见什么只是旁证，
# 帧才是 `qzsfs mount` 拿去派生密钥的东西。
#
# 这个脚本同时记录一件比"滤掉了"更要紧的事：这台机器上根本没有组合输入这条路。
# fcitx5 载入的 addon 里没有 xim 前端，运行期间不出现任何 client 连接；winit 的
# X11 后端也不注册 XIM 客户端。两件事都落成证据，而不是写成一句断言。
#
# 用法：scripts/gui-ime-check.sh
# 依赖：Xvfb、openbox、fcitx5、xdotool、dbus-launch、ImageMagick 的 import。
# 退出码 0 = 帧里只有 ASCII；1 = 出现了不该有的字节。
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${QZSFS_UNLOCK:-$ROOT/target/release/qzsfs-unlock}
DISPLAY_NUM=${DISPLAY_NUM:-:98}
OUT=${OUT:-$ROOT/target/ime-check}

mkdir -p "$OUT"
rm -f "$OUT/frame.bin" "$OUT/unlock.log" "$OUT/fcitx5.log"

[ -x "$BIN" ] || { echo "missing $BIN (build with: cargo build --release -p qzsfs-unlock)"; exit 2; }

started_xvfb=0
if ! xdpyinfo -display "$DISPLAY_NUM" >/dev/null 2>&1; then
    Xvfb "$DISPLAY_NUM" -screen 0 1280x720x24 >"$OUT/xvfb.log" 2>&1 &
    started_xvfb=$!
    sleep 2
fi

# 没有窗口管理器时 `windowactivate` 会直接报错（_NET_ACTIVE_WINDOW 无人应答）。
wm_pid=""
if command -v openbox >/dev/null 2>&1; then
    DISPLAY=$DISPLAY_NUM openbox >"$OUT/openbox.log" 2>&1 &
    wm_pid=$!
    sleep 1
fi

cleanup() {
    [ -n "${ime_pid:-}" ] && kill "$ime_pid" 2>/dev/null || true
    [ -n "${gui_pid:-}" ] && kill "$gui_pid" 2>/dev/null || true
    [ -n "$wm_pid" ] && kill "$wm_pid" 2>/dev/null || true
    [ -n "${dbus_pid:-}" ] && kill "$dbus_pid" 2>/dev/null || true
    [ "$started_xvfb" != 0 ] && kill "$started_xvfb" 2>/dev/null || true
    rm -f "$OUT/dbus.env"
}
trap cleanup EXIT

dbus-launch --sh-syntax >"$OUT/dbus.env"
# shellcheck disable=SC1091
. "$OUT/dbus.env"
dbus_pid=$DBUS_SESSION_BUS_PID
export DBUS_SESSION_BUS_ADDRESS DBUS_SESSION_BUS_PID
export XMODIFIERS=@im=fcitx GTK_IM_MODULE=fcitx QT_IM_MODULE=fcitx DISPLAY=$DISPLAY_NUM

fcitx5 -D >"$OUT/fcitx5.log" 2>&1 &
ime_pid=$!
sleep 3
echo "fcitx5 processes: $(pgrep -c -f 'fcitx5 -D' || true)"

# 起一个小窗，等它出现并拿到焦点，返回窗口 id。
open_window() {
    window_out=$1
    "$BIN" --fd=1 --title "Unlock" --prompt "Passphrase (ASCII)" >"$window_out" 2>"$OUT/unlock.log" &
    gui_pid=$!
    wid=""
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        wid=$(xdotool search --onlyvisible --name "^Unlock$" 2>/dev/null | head -1 || true)
        [ -n "$wid" ] && break
        sleep 1
    done
    [ -n "$wid" ] || { echo "unlock window never appeared"; sed -n '1,20p' "$OUT/unlock.log"; exit 2; }
    xdotool windowfocus --sync "$wid" 2>/dev/null || xdotool windowactivate --sync "$wid" || true
    sleep 1
}

# 第一趟只探输入法：拼音打进去，看它有没有组合态。这一趟的帧丢掉——它测的是
# "输入法在这台机器上能不能工作"，不是口令框收什么。
open_window "$OUT/probe-frame.bin"
import -window root "$OUT/01-ready.png" 2>/dev/null || true
fcitx5-remote -o >/dev/null 2>&1 || true
sleep 1
xdotool type --delay 90 "mima"
sleep 1
import -window root "$OUT/02-after-pinyin.png" 2>/dev/null || true
xdotool key space
sleep 1
kill "$gui_pid" 2>/dev/null || true
wait "$gui_pid" 2>/dev/null || true
sleep 1

# 第二趟是判据本身：先送 CJK，再送 ASCII，回车提交。
open_window "$OUT/frame.bin"
xdotool type --delay 120 "密码"
sleep 1
import -window root "$OUT/03-after-cjk.png" 2>/dev/null || true
xdotool type --delay 60 "abc"
sleep 1
import -window root "$OUT/04-ascii.png" 2>/dev/null || true
xdotool key Return

wait "$gui_pid" || true
rc=$?

echo "-- fcitx5 frontend addons --"
grep -o "Loaded addon [a-z0-9]*" "$OUT/fcitx5.log" | sort -u | tr '\n' ' ' || true
echo
echo "-- fcitx5 client connections --"
grep -ic client "$OUT/fcitx5.log" || true

python3 - "$OUT/frame.bin" "$OUT/verdict.txt" "$rc" "$OUT/fcitx5.log" <<'PY'
import struct
import sys

frame_path, verdict_path, rc, ime_log = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
blob = open(frame_path, "rb").read()
if len(blob) < 4:
    body = b""
    verdict = f"frame too short: {len(blob)} B, exit={rc}\n"
else:
    n = struct.unpack("<I", blob[:4])[0]
    body = blob[4:4 + n]
    verdict = f"len_prefix={n} body={body!r} extra={len(blob) - 4 - n} B exit={rc}\n"

log = open(ime_log, "r", errors="replace").read()
clients = sum(1 for line in log.splitlines() if "client" in line.lower())
verdict += f"fcitx5 client 连接数={clients}\n"
ok = body == b"abc" and rc == 0
verdict += "PASS：帧里只有 ASCII\n" if ok else "FAIL：帧里出现了不该有的字节\n"
open(verdict_path, "w").write(verdict)
print(verdict, end="")
sys.exit(0 if ok else 1)
PY
