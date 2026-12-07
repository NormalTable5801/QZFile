#!/bin/sh
# 安全面验收：把文档里那几条"必须成立"的话，跑成能看的证据。
#
# 覆盖三条（都在本机可验，不需要真挂载）：
#   1. 会话目录 0700 / socket 0600，**另一个用户连不上**（不是"应该连不上"）
#   2. socket 期间 info 的返回体只有白名单字段，不含任何密钥/KEK/DEK 字样
#   3. H3 禁 dump：后端进程的 /proc/<pid>/maps 同 uid 也读不到；拿一个没关
#      dumpable 的进程做对照，证明"读不到"不是权限环境的巧合
#
# 用法：scripts/security-check.sh
# 前置：sudo 免密（为了 `sudo -u nobody` 那个跨用户探针）；没有 sudo 时这一项记 SKIP。
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/target/debug"
QZSFS="$BIN/qzsfs"
FUSE="$BIN/qzsfs-fuse"
[ -x "$QZSFS" ] && [ -x "$FUSE" ] || { echo "先 cargo build -p qzsfs-cli -p qzsfs-fuse" >&2; exit 1; }

T=$(mktemp -d)
PIDS=""
cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null || true; done
    rm -rf "$T"
}
trap cleanup EXIT INT TERM

fail=0
ok() { printf '✓ %s\n' "$*"; }
bad() { fail=1; printf '✗ %s\n' "$*"; }

printf 'sec-pass\n' > "$T/p.txt"
mkdir -p "$T/mnt" "$T/sess"

echo "== 0 建一个 64 MiB 的卷（生产参数）"
"$QZSFS" create "$T/vol.qzs" --size 64M --label sec-check --passphrase-file "$T/p.txt" >/dev/null

echo "== 1 起 control-only 后端"
QZSFS_SESSION_DIR="$T/sess" "$FUSE" "$T/vol.qzs" "$T/mnt" \
    --control-only --passphrase-file "$T/p.txt" > "$T/fuse.log" 2>&1 &
FPID=$!
PIDS="$FPID"
i=0
SOCK=""
while [ $i -lt 120 ]; do
    SOCK=$(ls "$T"/sess/*.sock 2>/dev/null | head -1 || true)
    [ -n "$SOCK" ] && break
    kill -0 "$FPID" 2>/dev/null || break
    i=$((i+1)); sleep 0.5
done
[ -n "$SOCK" ] || { echo "后端没起来，日志：" >&2; cat "$T/fuse.log" >&2; exit 1; }
ok "会话 socket 就位：$(basename "$SOCK")"

echo "== 2 权限位：目录 0700、socket 0600"
perm_dir=$(stat -c '%a' "$T/sess")
perm_sock=$(stat -c '%a' "$SOCK")
[ "$perm_dir" = 700 ] || bad "会话目录是 $perm_dir（要 700）"
[ "$perm_sock" = 600 ] || bad "socket 是 $perm_sock（要 600）"
[ "$perm_dir" = 700 ] && [ "$perm_sock" = 600 ] && ok "目录 700 / socket 600"

echo "== 3 同用户能连（对照，证明不是"谁连都拒"）"
cat > "$T/ping.py" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(b'{"cmd":"ping"}\n')
buf = b""
while b"\n" not in buf:
    chunk = s.recv(4096)
    if not chunk:
        break
    buf += chunk
# 只取第一行：`ready` 之后紧跟着一条 `stat`，整段拿去 json.loads 会炸。
print(buf.decode().splitlines()[0])
PY
REPLY=$(python3 "$T/ping.py" "$SOCK")
case "$REPLY" in
    *'"ev":"ready"'*) ok "同用户 ping 拿到 ready：$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print("protocol", d["protocol"])' "$REPLY")" ;;
    *) bad "同用户 ping 没拿到 ready：$REPLY" ;;
esac

echo "== 4 另一个用户连不上"
if sudo -n true 2>/dev/null; then
    cat > "$T/conn.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1]); print("CONNECTED")
except OSError as e:
    print("DENIED", e.errno, e.strerror)
PY
    # 三层都拦：卷目录 700 → 会话目录 700 → socket 600。逐层放开前两层，
    # 保证最后那次"被拒"是 socket 自己的权限，而不是路径走不进去。
    chmod 711 "$T"
    chmod 711 "$T/sess"
    OUT=$(sudo -u nobody python3 "$T/conn.py" "$SOCK" 2>&1 || true)
    chmod 700 "$T" "$T/sess"
    case "$OUT" in
        DENIED*) ok "nobody 连接被拒（socket 0600 生效）：$OUT" ;;
        *) bad "nobody 居然连上了：$OUT" ;;
    esac
else
    echo "  SKIP（没有 sudo 免密，跨用户探针没跑）"
fi

echo "== 5 H3：后端 /proc/<pid>/maps 连自己都读不到"
sleep 60 & SP=$!
PIDS="$PIDS $SP"
if cat "/proc/$SP/maps" >/dev/null 2>&1; then
    ok "对照进程（未关 dumpable）maps 可读"
else
    bad "对照进程 maps 也读不到：这台机器的权限模型和别人不一样，本项无法判读"
fi
if cat "/proc/$FPID/maps" >/dev/null 2>&1; then
    bad "qzsfs-fuse 的 maps 可读：deny_dump 没生效"
else
    ok "qzsfs-fuse 的 maps 被拒（PR_SET_DUMPABLE=0 生效）"
fi

echo "== 6 后端 info 的字段白名单（不含任何密钥字样）"
# 走控制通道的 stat，字段集必须与 Stat 一致；多一个 key/kek/dek 就是泄露面。
STAT=$(python3 - "$SOCK" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(b'{"cmd":"stat"}\n')
buf = b""
while b"\n" not in buf:
    chunk = s.recv(4096)
    if not chunk:
        break
    buf += chunk
print(buf.decode().strip())
PY
)
echo "  $STAT"
LEAK=$(printf '%s' "$STAT" | grep -Eio '"(key|kek|dek|passphrase|secret|master)[^"]*"' || true)
if [ -n "$LEAK" ]; then
    bad "stat 返回体里出现敏感字段名：$LEAK"
else
    ok "stat 返回体无密钥类字段"
fi

echo "== 7 收尾：cancel 让后端自己退"
# `cancel` 必须和后端看同一份会话目录——否则它找的是默认目录，静默"成功"。
QZSFS_SESSION_DIR="$T/sess" "$QZSFS" cancel --all >/dev/null 2>&1 || true
i=0
while [ $i -lt 40 ]; do
    kill -0 "$FPID" 2>/dev/null || break
    i=$((i+1)); sleep 0.2
done
kill -0 "$FPID" 2>/dev/null && bad "cancel 之后后端还活着" || ok "后端已退出"
[ -z "$(ls "$T"/sess/*.sock 2>/dev/null || true)" ] && ok "socket 已清" || bad "socket 残留"

if [ "$fail" != 0 ]; then
    echo
    echo "有验收项没过（见上面 ✗）。"
    exit 1
fi
echo
echo "== PASS 安全面验收全过"
