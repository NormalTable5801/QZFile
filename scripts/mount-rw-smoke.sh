#!/bin/sh
# 可写挂载冒烟：需要在**真 Linux 主机**上跑（要有 /dev/fuse 与 fusermount3）。
# 沙箱/容器里没有这两样，脚本会早退（退出码 0），不会留下挂着的挂载点。
#
# 用法：scripts/mount-rw-smoke.sh [工作目录]
set -eu

WORK=${1:-$(mktemp -d)}
IMG="$WORK/rw.img"
MNT="$WORK/mnt"
PASS=qzsfs-test

if [ ! -e /dev/fuse ]; then
  echo "跳过：没有 /dev/fuse（容器/沙箱里跑不了挂载）" >&2
  exit 0
fi
if ! command -v fusermount3 >/dev/null 2>&1; then
  echo "跳过：没有 fusermount3（apt install fuse3）" >&2
  exit 0
fi

echo "== 建卷 64 MiB → $IMG"
cargo run -q -p qzsfs-mkfs --bin mini-mkfs -- --size 64MiB --out "$IMG"
mkdir -p "$MNT"

echo "== 可写挂载"
QZSFS_PASSPHRASE=$PASS cargo run -q -p qzsfs-fuse --bin qzsfs-fuse -- --rw "$IMG" "$MNT" &
PID=$!
trap 'kill $PID 2>/dev/null || true; fusermount3 -u "$MNT" 2>/dev/null || true' EXIT INT TERM

for _ in $(seq 1 50); do
  mountpoint -q "$MNT" && break
  sleep 0.1
done
mountpoint -q "$MNT" || { echo "挂载没成功" >&2; exit 1; }

echo "== 在挂载点上建目录 / 写文件 / 改名 / 删"
mkdir "$MNT/dir"
printf 'written through the kernel\n' > "$MNT/dir/a.txt"
cat "$MNT/dir/a.txt"
mv "$MNT/dir/a.txt" "$MNT/dir/b.txt"
test -f "$MNT/dir/b.txt"
rm "$MNT/dir/b.txt"
rmdir "$MNT/dir"
test ! -e "$MNT/dir"

echo "== 卸载后 fsck"
fusermount3 -u "$MNT"
QZSFS_PASSPHRASE=$PASS cargo run -q -p qzsfs-cli --bin qzsfs -- fsck "$IMG"

echo "可写挂载冒烟通过"
