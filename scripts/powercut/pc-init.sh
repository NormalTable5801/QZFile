#!/bin/busybox sh
# 断电档客户机脚本：qmode=prep|write|verify，qround=N。
# 盘是 virtio/IDE 裸盘上的 ext4，卷是里面的普通文件——和 TEST-PLAN §5.1 的形态一致。
export PATH=/usr/bin:/bin:/sbin
mount -t proc proc /proc 2>/dev/null || true
mount -t devtmpfs dev /dev 2>/dev/null || true
R=$(sed -n 's/.*qround=\([0-9]*\).*/\1/p' /proc/cmdline)
M=$(sed -n 's/.*qmode=\([a-z]*\).*/\1/p' /proc/cmdline)
D=$(sed -n 's/.*qdouble=\([0-9]*\).*/\1/p' /proc/cmdline)
Q=/work/vault.qzs
PASS=/work/p.txt

fail() { echo "FAIL $*"; poweroff -f; }

mkdir -p /work /mnt/q /tmp

mount -t ext4 /dev/sda /work 2>/tmp/ext4.err || { cat /tmp/ext4.err; fail "ext4-mount"; }
printf 'pc-pass\n' >"$PASS"
echo "== ${M} round=${R}"

case "$M" in
prep)
  qzsfs create "$Q" --size 64M --label pc --passphrase-file "$PASS" || fail create
  yes "QZSFS-PATTERN-0123456789-ABCDEFG" | tr -d '\n' | head -c 4194304 >/work/pat.bin
  echo "== PREP DONE pat=$(wc -c </work/pat.bin)"
  ;;
write)
  # 上一轮是被 kill -9 打断的：先重放 journal，再挂（open 会拒绝带脏 journal 的卷）
  qzsfs recover "$Q" --passphrase-file "$PASS" >/tmp/pre.log 2>&1 || true
  qzsfs mount "$Q" /mnt/q --rw --passphrase-file "$PASS" >/tmp/m.log 2>&1 &
  i=0
  while [ $i -lt 300 ]; do grep -q " /mnt/q " /proc/mounts && break; i=$((i+1)); sleep 0.1; done
  grep -q " /mnt/q " /proc/mounts || { cat /tmp/m.log; fail mount; }
  # 先写一个必须活下来的标记，fsync 之后再开始灌数据：这条是"已 fsync 的不丢"
  rm -f /mnt/q/marker.txt
  echo "round-$R" >/mnt/q/marker.txt
  sync
  echo "SYNCED $R"
  rm -f /mnt/q/vault.bin
  n=0
  while [ $n -lt 10 ]; do
    dd if=/work/pat.bin of=/mnt/q/vault.bin bs=1M seek="$n" count=1 conv=notrunc 2>/dev/null || break
    n=$((n+1))
    echo "W $((n * 4))MiB"
  done
  echo "== WRITE DONE"
  ;;
verify)
  qzsfs recover "$Q" --passphrase-file "$PASS" >/tmp/r1.log 2>&1 && echo "OK recover1" || { cat /tmp/r1.log; fail recover1; }
  qzsfs fsck "$Q" --passphrase-file "$PASS" >/dev/null 2>&1 && echo "OK fsck1" || fail fsck1
  if [ "$D" = 1 ]; then
    qzsfs recover "$Q" --passphrase-file "$PASS" >/tmp/r2.log 2>&1 || { cat /tmp/r2.log; fail recover2; }
    qzsfs fsck "$Q" --passphrase-file "$PASS" >/dev/null 2>&1 || fail fsck2
    echo "OK idem"
  fi
  if [ "$(qzsfs cat "$Q" /marker.txt --passphrase-file "$PASS" 2>/dev/null)" = "round-$R" ]; then
    echo "OK marker"
  else
    echo "BAD marker"
  fi
  qzsfs cat "$Q" /vault.bin --passphrase-file "$PASS" >/work/last-out.bin 2>/dev/null || true
  SZ=$(wc -c </work/last-out.bin)
  echo "RESULT size=$SZ"
  ;;
*)
  fail "unknown qmode"
  ;;
esac

sync
poweroff -f
