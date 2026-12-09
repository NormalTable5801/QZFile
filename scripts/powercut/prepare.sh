#!/bin/sh
# 断电档一次性准备：编 release、打 initramfs、建数据盘、首次启动建卷。
#
#   KERNEL=/boot/vmlinuz-$(uname -r) sh scripts/powercut/prepare.sh
#
# 依赖：qemu-system-x86_64、cpio、gzip、busybox、mkfs.ext4，以及一台能跑 QEMU 的 Linux。
# 本机（云沙箱）没有 CAP_SYS_ADMIN，所以 qemu/busybox 来自 10T 盘上的私有 sysroot，
# 由外面的 env.sh 带进 PATH；仓库里不假定这些路径。
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
WORK=$HERE/work
KERNEL=${KERNEL:-/boot/vmlinuz-$(uname -r)}
BUSYBOX=${BUSYBOX:-$(command -v busybox)}

[ -r "$KERNEL" ] || { echo "找不到内核 $KERNEL（用 KERNEL=... 指定）" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null || { echo "缺 qemu-system-x86_64" >&2; exit 1; }

echo "== 编 release"
(cd "$REPO" && cargo build --release -q -p qzsfs-cli -p qzsfs-fuse -p qzsfs-mkfs -p qzsbox-cli)

echo "== 打 initramfs"
R="$WORK/root"
rm -rf "$R"
mkdir -p "$R/bin" "$R/lib" "$R/lib64" "$R/dev" "$R/proc" "$R/work" "$R/tmp" "$R/mnt" "$R/usr/bin"
cp "$BUSYBOX" "$R/bin/busybox"
for b in qzsfs qzsfs-fuse mini-mkfs qzsbox; do cp "$REPO/target/release/$b" "$R/usr/bin/$b"; done
for lib in $(ldd "$REPO/target/release/qzsfs" | awk '/=>/ {print $3} /ld-linux/ {print $1}'); do
  case "$lib" in
    */ld-linux*) cp "$lib" "$R/lib64/" ;;
    /*) cp "$lib" "$R/lib/" ;;
  esac
done
cat > "$R/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin:/sbin:/usr/bin
exec /pc-init.sh
INIT
chmod +x "$R/init"
cp "$HERE/pc-init.sh" "$R/pc-init.sh"
chmod +x "$R/pc-init.sh"
(cd "$R" && find . | cpio -o -H newc --quiet | gzip -1 > "$WORK/initrd.gz")

echo "== 建 320 MiB ext4 数据盘（客户机里放 64 MiB 的卷文件）"
rm -f "$WORK/disk.img"
truncate -s 320M "$WORK/disk.img"
mkfs.ext4 -q -F "$WORK/disk.img"

echo "== 首次启动：建卷 + 造 4 MiB 图案文件"
timeout "${QZSFS_VM_TIMEOUT:-900}" qemu-system-x86_64 \
  -kernel "$KERNEL" -initrd "$WORK/initrd.gz" \
  -append "console=ttyS0 rdinit=/init panic=1 loglevel=3 qmode=prep" \
  -nographic -m 1536 -smp 2 -cpu max -accel tcg,thread=multi -no-reboot \
  -drive "file=$WORK/disk.img,if=ide,format=raw,cache=none,file.locking=off" \
  > "$WORK/logs-prep.log" 2>&1 || true
grep -q '== PREP DONE' "$WORK/logs-prep.log" || { tail -20 "$WORK/logs-prep.log" >&2; exit 1; }
grep '== PREP DONE' "$WORK/logs-prep.log"
echo "== 就绪：KERNEL=$KERNEL python3 scripts/powercut/run.py 200"
