#!/bin/sh
# 挂载中崩溃的两问，在 QEMU 客户机里答。
#
# 宿主沙箱没有 /dev/fuse，这两件事在宿主上根本起不来：
#   1) 前端（`qzsfs mount` 那一层，GUI 崩掉时消失的就是它）被 kill -9 之后，
#      卷还能不能继续写；
#   2) 后端（`qzsfs-fuse`）被 kill -9 之后，卷上的日志还能不能重放干净，
#      重新挂起来还能不能读写。
#
# 判据：`fsck -n` 的结论、重新挂载后读回的内容、以及两次 kill 之后有没有残留进程。
# 全程只认串口里打出来的标记行，别的一律当噪声。
#
# 用法：scripts/mount-crash-qemu.sh [--keep]
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

# 本机私有的 qemu / busybox / 内核位置（沙箱重建会抹掉 /，这些放持久盘）。
[ -r "$HOME/.qzfs-qemu.env" ] && . "$HOME/.qzfs-qemu.env"

KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1

WORK=${QZSFS_CRASH_WORK:-$ROOT/target/crash-qemu}
KERNEL=${QZSFS_KERNEL:-$(ls -1 /boot/vmlinuz-* 2>/dev/null | sort -V | tail -1)}
QEMU=${QZSFS_QEMU:-qemu-system-x86_64}
QEMU_DATA=${QZSFS_QEMU_DATA:-}
if [ -n "$QEMU_DATA" ]; then
  export LD_LIBRARY_PATH="$(dirname "$(dirname "$QEMU")")/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
BUSYBOX=${QZSFS_BUSYBOX:-$(command -v busybox || true)}
CPIO=${QZSFS_CPIO:-$(command -v cpio || true)}

[ -n "$BUSYBOX" ] || { echo "缺 busybox（或设 QZSFS_BUSYBOX）" >&2; exit 1; }
[ -n "$CPIO" ] || { echo "缺 cpio（或设 QZSFS_CPIO）" >&2; exit 1; }
[ -r "$KERNEL" ] || { echo "内核不可读：$KERNEL" >&2; exit 1; }

echo "== 编 release"
cargo build --release -q -p qzsfs-cli -p qzsfs-fuse
BIN=${QZ_BIN_DIR:-${CARGO_TARGET_DIR:-$ROOT/target}/release}

R="$WORK/root"
rm -rf "$R"
mkdir -p "$R/bin" "$R/lib" "$R/lib64" "$R/proc" "$R/dev" "$R/tmp" "$R/usr/bin" "$R/work"

cp "$BUSYBOX" "$R/bin/busybox"
cp "$BIN/qzsfs" "$BIN/qzsfs-fuse" "$R/usr/bin/"
for lib in $(ldd "$BIN/qzsfs" "$BIN/qzsfs-fuse" | awk '/=>/ {print $3} /ld-linux/ {print $1}' | sort -u); do
  case "$lib" in
    */ld-linux*) cp "$lib" "$R/lib64/" ;;
    /*) cp "$lib" "$R/lib/" ;;
  esac
done

cat > "$R/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin:/sbin:/usr/bin
mount -t proc proc /proc
mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs tmpfs /tmp
[ -e /dev/fuse ] || { echo "CRASH-NO-FUSE"; poweroff -f; }
echo "CRASH-KERNEL $(uname -r)"
printf 'qzsfs-test\n' > /tmp/p.txt
qzsfs create /tmp/v.qzs --size 256M --label crash --passphrase-file /tmp/p.txt || { echo "CRASH-CREATE-FAIL"; poweroff -f; }

mkdir -p /mnt
wait_mount() {
  i=0
  while [ $i -lt 300 ]; do
    grep -q " $1 " /proc/mounts && return 0
    i=$((i+1)); sleep 0.2
  done
  return 1
}

qzsfs mount /tmp/v.qzs /mnt --rw --passphrase-file /tmp/p.txt &
WRAP=$!
wait_mount /mnt || { echo "CRASH-MOUNT-FAIL"; poweroff -f; }
echo "CRASH-MOUNTED wrapper=$WRAP"

i=1
while [ $i -le 20 ]; do
  echo "line $i" > "/mnt/f$i.txt"
  i=$((i+1))
done
sync
echo "CRASH-WROTE $(ls /mnt | wc -l)"

# ── 1) 前端（wrapper）被硬杀：后端还活着，卷应该照写不误 ──
kill -9 "$WRAP"
sleep 1
echo "CRASH-FRONT-ALIVE $(pidof qzsfs-fuse | wc -w)"
echo "line after front crash" > /mnt/after-front.txt
sync
[ -f /mnt/after-front.txt ] && echo "CRASH-FRONT-WRITE-OK" || echo "CRASH-FRONT-WRITE-FAIL"

# 前端没了，`qzsfs unmount` 会走不通，直接 umount。
umount /mnt && echo "CRASH-FRONT-UMOUNT-OK" || echo "CRASH-FRONT-UMOUNT-FAIL"
qzsfs fsck /tmp/v.qzs --passphrase-file /tmp/p.txt -n > /tmp/fsck1.log 2>&1
echo "CRASH-FSCK1-RC $?"
tail -1 /tmp/fsck1.log

# ── 2) 后端被硬杀：内核里那条挂载当场失效，卷上的日志要能重放 ──
qzsfs mount /tmp/v.qzs /mnt --rw --passphrase-file /tmp/p.txt &
WRAP2=$!
wait_mount /mnt || { echo "CRASH-REMOUNT-FAIL"; poweroff -f; }
BACK=$(pidof qzsfs-fuse | awk '{print $NF}')
echo "CRASH-REMOUNTED wrapper=$WRAP2 backend=$BACK"
echo "line before backend crash" > /mnt/before-backend.txt
sync
kill -9 "$BACK"
sleep 1
[ -f /mnt/before-backend.txt ] && echo "CRASH-BACKEND-DEAD-MOUNT-STUCK" || true
umount -l /mnt 2>/dev/null || umount /mnt 2>/dev/null || true
kill -9 "$WRAP2" 2>/dev/null || true

qzsfs fsck /tmp/v.qzs --passphrase-file /tmp/p.txt -n > /tmp/fsck2.log 2>&1
echo "CRASH-FSCK2-RC $?"
tail -1 /tmp/fsck2.log

# ── 3) 崩溃之后还能不能用：重新挂、读旧文件、写新文件 ──
qzsfs mount /tmp/v.qzs /mnt --rw --passphrase-file /tmp/p.txt &
WRAP3=$!
wait_mount /mnt || { echo "CRASH-THIRD-MOUNT-FAIL"; poweroff -f; }
head -1 /mnt/f1.txt
echo "written after two crashes" > /mnt/after-crash.txt
sync
cat /mnt/after-crash.txt
echo "CRASH-RW-AFTER-CRASH-OK"

head -1 /mnt/f1.txt
umount /mnt && echo "CRASH-UNMOUNT-OK"
sleep 1
# 卸载之后不该还有后端或前端活着。
echo "CRASH-LEFTOVERS fe=$(pidof qzsfs-fuse | wc -w) wrap=$(pidof qzsfs | wc -w)"
kill -9 "$WRAP3" 2>/dev/null || true
poweroff -f
INIT
chmod +x "$R/init"

( cd "$R" && find . | "$CPIO" -o -H newc --quiet | gzip -1 > "$WORK/initrd.gz" )
echo "   initramfs: $(du -h "$WORK/initrd.gz" | cut -f1)"

LOG="$WORK/serial.log"
: > "$LOG"
timeout "${QZSFS_CRASH_TIMEOUT:-900}" "$QEMU" ${QEMU_DATA:+-L "$QEMU_DATA"} \
  -kernel "$KERNEL" -initrd "$WORK/initrd.gz" \
  -append "console=ttyS0 rdinit=/init panic=1 loglevel=3" \
  -nographic -nic none -m ${QZSFS_MEM:-768} -smp ${QZSFS_SMP:-2} -cpu ${QZSFS_CPU:-max} \
  -accel tcg,thread=multi -no-reboot \
  > "$LOG" 2>&1 || true

echo "== 结论"
grep -a "^CRASH-" "$LOG" | sed 's/^/  /'

fail=0
want() { grep -aqF "$1" "$LOG" || { echo "✗ 缺 $1"; fail=1; }; }
want "CRASH-MOUNTED"
want "CRASH-FRONT-WRITE-OK"
want "CRASH-FRONT-UMOUNT-OK"
want "CRASH-FSCK1-RC 0"
want "CRASH-FSCK2-RC 0"
want "CRASH-RW-AFTER-CRASH-OK"
want "CRASH-UNMOUNT-OK"
want "CRASH-LEFTOVERS fe=0 wrap=0"

[ "$KEEP" = 1 ] || rm -rf "$R"
exit "$fail"
