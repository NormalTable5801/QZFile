#!/bin/sh
# QEMU 真内核冒烟：把"宿主沙箱没有 /dev/fuse"这一格补上。
#
# 做法：用宿主的 vmlinuz + 一个自制 initramfs 起客户机（不需要 KVM，TCG 也能跑），
# 里面只放 busybox 与四个 release 二进制，跑完挂载/读写/卸载/体检/崩溃恢复，
# 全程输出走串口，宿主机按标记判 PASS/FAIL。
#
# 前置（Ubuntu）：qemu-system-x86 qemu-utils cpio busybox-static linux-image-virtual
# 用法：scripts/qemu-smoke.sh [--kernel /boot/vmlinuz-x] [--keep]
#
# 为什么不用 cloud image：那要 600 MB 下载 + cloud-init + SSH，一套流程十几次失败点；
# initramfs 版从零到出结论约 4 分钟，而且**客户机里一个 fusermount 都没有**——
# 正好把"只靠 fusermount3 卸载"的假设打掉（第一次跑就是这么发现 bug 的）。
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
KERNEL=""
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --kernel) KERNEL=${2:?--kernel 缺值}; shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) echo "未知参数 $1" >&2; exit 1 ;;
  esac
done

WORK=${QZSFS_VM_WORK:-$(mktemp -d)}
echo "== 工作目录 $WORK"

if [ -z "$KERNEL" ]; then
  KERNEL=$(ls -1 /boot/vmlinuz-* 2>/dev/null | sort -V | tail -1)
fi
[ -r "$KERNEL" ] || { echo "找不到可读的内核镜像（用 --kernel 指定）" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null || { echo "缺 qemu-system-x86_64" >&2; exit 1; }
command -v cpio >/dev/null || { echo "缺 cpio" >&2; exit 1; }
BUSYBOX=$(command -v busybox || true)
[ -n "$BUSYBOX" ] || { echo "缺 busybox（apt install busybox-static）" >&2; exit 1; }

echo "== 编 release 二进制（客户机里跑得动 KDF）"
( cd "$ROOT" && cargo build --release -q -p qzsfs-cli -p qzsfs-fuse -p qzsfs-mkfs -p qzsbox-cli )

R="$WORK/root"
rm -rf "$R"
mkdir -p "$R/bin" "$R/lib" "$R/lib64" "$R/proc" "$R/dev" "$R/tmp" "$R/work" "$R/usr/bin"
cp "$BUSYBOX" "$R/bin/busybox"
for b in qzsfs qzsfs-fuse mini-mkfs qzsbox; do
  cp "$ROOT/target/release/$b" "$R/usr/bin/$b"
done
# release 二进制是动态链接的：把 ldd 闭包一起搬进去（宿主与客户机同一条 glibc 线）。
for lib in $(ldd "$ROOT/target/release/qzsfs" | awk '/=>/ {print $3} /ld-linux/ {print $1}'); do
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
mount -t tmpfs tmpfs /work
mkdir -p /mnt /work/sess
sh /smoke.sh
poweroff -f
INIT
chmod +x "$R/init"

cat > "$R/smoke.sh" <<'SMOKE'
#!/bin/busybox sh
# 客户机侧验收。一步一步 echo 标记，宿主按标记判读。
fail() { echo "FAIL: $*"; poweroff -f; }
export PATH=/usr/bin:/bin
export QZSFS_SESSION_DIR=/work/sess
printf 'demo-pass\n' > /work/p.txt

echo "== 0 环境"
uname -r
[ -e /dev/fuse ] || fail "客户机没有 /dev/fuse"
command -v fusermount3 >/dev/null && echo "有 fusermount3" || echo "没有 fusermount3（正好验兜底卸载）"

echo "== 1 建卷 192 MiB"
qzsfs create /work/demo.qzs --size 192M --label qemu-demo --passphrase-file /work/p.txt \
  || fail "create"

echo "== 2 可写挂载"
qzsfs mount /work/demo.qzs /mnt --rw --passphrase-file /work/p.txt &
i=0; while [ $i -lt 400 ]; do grep -q ' /mnt ' /proc/mounts && break; i=$((i+1)); sleep 0.5; done
grep -q ' /mnt ' /proc/mounts || fail "没挂上"
qzsfs status | grep -q '挂载中' || fail "status 没报挂载中"

echo "== 3 走内核读写"
dd if=/dev/zero of=/mnt/a64.bin bs=1M count=64 2>/dev/null || fail "写 64 MiB"
SUM1=$(dd if=/mnt/a64.bin bs=1M count=64 2>/dev/null | md5sum | cut -d' ' -f1)

# 3b 偏移写：只改中段 8 MiB，首尾不许被牵连。
# 这条路走的是"已有 extent 中间再改"的分支，整份覆盖测不出来。
dd if=/dev/urandom of=/work/chunk bs=1M count=8 2>/dev/null || fail "造 chunk"
CSUM=$(md5sum /work/chunk | cut -d' ' -f1)
dd if=/work/chunk of=/mnt/a64.bin bs=1M seek=24 conv=notrunc 2>/dev/null || fail "偏移写"
RSUM=$(dd if=/mnt/a64.bin bs=1M skip=24 count=8 2>/dev/null | md5sum | cut -d' ' -f1)
[ "$CSUM" = "$RSUM" ] || fail "偏移写读回不一致（$CSUM vs $RSUM）"
SUM1=$(dd if=/mnt/a64.bin bs=1M count=64 2>/dev/null | md5sum | cut -d' ' -f1)
echo "偏移写 24–31 MiB OK，整份 md5=$SUM1"

mkdir /mnt/dir
echo hello > /mnt/dir/hi.txt
i=0; while [ $i -lt 200 ]; do echo $i > /mnt/f$i.txt; i=$((i+1)); done
rm -f /mnt/f*.txt
[ "$(cat /mnt/dir/hi.txt)" = hello ] || fail "小文件内容"
echo "md5=$SUM1"

echo "== 4 控制通道卸载（判据是内核里没了）"
qzsfs unmount /mnt || fail "unmount 返回非 0"
grep -q ' /mnt ' /proc/mounts && fail "unmount 之后还挂着"
[ -z "$(ls /work/sess)" ] || fail "会话文件没清"

echo "== 5 卸载后体检 + 重挂读回"
qzsfs fsck /work/demo.qzs --passphrase-file /work/p.txt | grep -q '干净' || fail "fsck"
qzsfs mount /work/demo.qzs /mnt --rw --passphrase-file /work/p.txt &
i=0; while [ $i -lt 400 ]; do grep -q ' /mnt ' /proc/mounts && break; i=$((i+1)); sleep 0.5; done
SUM2=$(dd if=/mnt/a64.bin bs=1M count=64 2>/dev/null | md5sum | cut -d' ' -f1)
[ "$SUM1" = "$SUM2" ] || fail "重挂后内容不一致"

echo "== 6 kill -9 后端：死挂载要看得见，不能骗人"
P=$(ps | grep qzsfs-fuse | grep -v grep | awk '{print $1}' | head -1)
kill -9 "$P"
sleep 1
qzsfs status | grep -q '内核里 1 个' || fail "死挂载没被 status 报出来"
cat /mnt/a64.bin >/dev/null 2>&1 && fail "死挂载居然还能读" || echo "死挂载读不了（符合预期）"
qzsfs fsck /work/demo.qzs --passphrase-file /work/p.txt | grep -q '干净' || fail "崩溃后 fsck"

echo "== 7 懒卸载死挂载 → 重挂 → 再体检"
umount -l /mnt 2>/dev/null || umount /mnt 2>/dev/null || true
sleep 1
qzsfs mount /work/demo.qzs /mnt --rw --passphrase-file /work/p.txt &
i=0; while [ $i -lt 400 ]; do grep -q ' /mnt ' /proc/mounts && break; i=$((i+1)); sleep 0.5; done
SUM3=$(dd if=/mnt/a64.bin bs=1M count=64 2>/dev/null | md5sum | cut -d' ' -f1)
[ "$SUM1" = "$SUM3" ] || fail "崩溃后重挂内容不一致"

echo "== 8 cancel 让它自己停"
qzsfs cancel --all
i=0; while [ $i -lt 100 ]; do grep -q ' /mnt ' /proc/mounts || break; i=$((i+1)); sleep 0.2; done
grep -q ' /mnt ' /proc/mounts && fail "cancel 之后还挂着"
qzsfs fsck /work/demo.qzs --passphrase-file /work/p.txt | grep -q '干净' || fail "收尾 fsck"

echo "== PASS 全部通过"
SMOKE
chmod +x "$R/smoke.sh"

echo "== 打 initramfs"
( cd "$R" && find . | cpio -o -H newc --quiet | gzip -1 > "$WORK/initrd.gz" )

echo "== 起客户机（TCG，无 KVM）"
set +e
timeout "${QZSFS_VM_TIMEOUT:-900}" qemu-system-x86_64 \
  -kernel "$KERNEL" -initrd "$WORK/initrd.gz" \
  -append "console=ttyS0 rdinit=/init panic=1 loglevel=4" \
  -nographic -m 1536 -smp 2 -cpu max -accel tcg,thread=multi -no-reboot \
  > "$WORK/serial.log" 2>&1
RC=$?
set -e

if grep -q '^== PASS' "$WORK/serial.log"; then
  echo "PASS（日志 $WORK/serial.log）"
  [ "$KEEP" = 1 ] || rm -rf "$WORK"
  exit 0
fi
echo "FAIL（qemu 退出码 $RC，日志 $WORK/serial.log）" >&2
grep -E '^(== |FAIL)' "$WORK/serial.log" | tail -20 >&2
exit 1
