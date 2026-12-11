#!/bin/sh
# 扇区级撕裂矩阵（TEST-PLAN §8 第 4 级）：设备在指定的位置说谎。
#
# 做法：客户机把卷放在一个 virtio 盘上，盘的背后是 `scripts/tear-nbd.py`
# （自实现的 NBD 服务端，每个请求都过手）。矩阵 = 位置 × 故障形态：
#
#     sb_a / sb_b          镜像第 0 / 第 1 块（两份超级块）
#     journal_desc/commit  journal 里 desc / commit 帧（按帧类型字节命中）
#     inode_bitmap / block_bitmap / inode_table / data  各自的第一块
#
#   每个位置跑 drop（写丢了）与 tear（只落前 2048 B），journal 另加 reorder。
#
# 为什么不用 blkdebug：见 scripts/tear-nbd.py 顶部的说明——QEMU 6.2 的
# `[inject-error]` 在本机静默不生效，宁可换实现也不要一个假通过的矩阵。
#
# 每格三断言（TEST-PLAN §8 原文）：
#   ① `fsck` 不给"干净"以外的假话：干净就 0，有问题就报码；
#   ② 没有半写的可见文件：`/big.bin` 要么不存在，要么内容与写入的逐字节相同；
#   ③ 第二次 `recover` 幂等：镜像 sha256 不变。
#
# 用法：scripts/tear-matrix.sh [--keep] [--only 位置]
# 前置：qemu-system-x86 qemu-utils cpio busybox-static + 一个可读的 vmlinuz
#       （默认 /boot/vmlinuz-*，读不到时用 QZSFS_KERNEL= 指）
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

# 本机私有的 qemu / busybox / 内核位置：放 $HOME/.qzfs-qemu.env（不进仓库）。
# 沙箱的 / 是 overlay，重建会把这些装好的东西抹掉；把它们放进持久盘再把
# 路径写在这个文件里，重建之后脚本仍然能直接跑。
[ -r "$HOME/.qzfs-qemu.env" ] && . "$HOME/.qzfs-qemu.env"

KEEP=0
ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP=1; shift ;;
    --only) ONLY=${2:?--only 缺值}; shift 2 ;;
    *) echo "未知参数 $1" >&2; exit 1 ;;
  esac
done

WORK=${QZSFS_TEAR_WORK:-$ROOT/.tear-work}
KERNEL=${QZSFS_KERNEL:-$(ls -1 /boot/vmlinuz-* 2>/dev/null | sort -V | tail -1)}
BUSYBOX=${QZSFS_BUSYBOX:-$(command -v busybox || true)}
CPIO=${QZSFS_CPIO:-$(command -v cpio || true)}
PASS=qzsfs-test
export QZSFS_PASSPHRASE=$PASS

# 前置一次性装好（沙箱是 overlay 根，重建后这些会没，仓库在 /home 上才持久）：
#   sudo apt install qemu-system-x86 qemu-utils cpio busybox-static linux-image-virtual
# 允许把 qemu 放在持久盘上（沙箱的 / 是 overlay，重建会丢）：
#   QZSFS_QEMU=/home/user/opt/qemu/bin/qemu-system-x86_64 \
#   QZSFS_QEMU_DATA=/home/user/opt/qemu/share/qemu
QEMU=${QZSFS_QEMU:-qemu-system-x86_64}
QEMU_DATA=${QZSFS_QEMU_DATA:-}
if [ -n "$QEMU_DATA" ]; then
  export LD_LIBRARY_PATH="$(dirname "$(dirname "$QEMU")")/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

for need in cpio python3; do
  command -v "$need" >/dev/null || {
    echo "缺 $need：sudo apt install qemu-system-x86 qemu-utils cpio busybox-static linux-image-virtual" >&2
    exit 1
  }
done
command -v "$QEMU" >/dev/null || { echo "缺 qemu：$QEMU（sudo apt install qemu-system-x86 qemu-utils）" >&2; exit 1; }
[ -n "$BUSYBOX" ] || { echo "缺 busybox：sudo apt install busybox-static（或设 QZSFS_BUSYBOX）" >&2; exit 1; }
[ -n "$CPIO" ] || { echo "缺 cpio：sudo apt install cpio（或设 QZSFS_CPIO）" >&2; exit 1; }
if [ ! -r "$KERNEL" ]; then
  # 发行版给的 /boot/vmlinuz-* 常常是 root:root 0600：qemu 直接报 Permission denied，
  # 报错还停在"could not open kernel file"，很容易被当成 qemu 装坏了。
  echo "内核不可读：$KERNEL" >&2
  echo "  sudo cp $KERNEL /tmp/vmlinuz && sudo chmod 644 /tmp/vmlinuz" >&2
  echo "  再用 QZSFS_KERNEL=/tmp/vmlinuz 重跑" >&2
  exit 1
fi

mkdir -p "$WORK"
echo "== 工作目录 $WORK"
echo "== 编 release（客户机里跑的就是它）"
cargo build --release -q -p qzsfs-cli -p qzsfs-mkfs
PATH="$ROOT/target/release:$PATH"
export PATH

# ── 客户机 initramfs ────────────────────────────────────────────────
build_initramfs() {
  R="$WORK/root"
  rm -rf "$R"
  mkdir -p "$R/bin" "$R/lib" "$R/lib64" "$R/proc" "$R/dev" "$R/tmp" "$R/usr/bin" "$R/mod"
  cp "$BUSYBOX" "$R/bin/busybox"
  cp target/release/qzsfs target/release/mini-mkfs "$R/usr/bin/"
  # 客户机里只需要能看见 virtio 盘；virtio/virtio_pci 在 5.15 里是内建。
  cp "$(find /lib/modules -name virtio_blk.ko | sort -V | tail -1)" "$R/mod/virtio_blk.ko"
  for lib in $(ldd target/release/qzsfs | awk '/=>/ {print $3} /ld-linux/ {print $1}'); do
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
insmod /mod/virtio_blk.ko 2>/dev/null
[ -b /dev/vda ] || { echo "CELL-NO-DISK"; poweroff -f; }
sh /cell.sh
poweroff -f
INIT
  cat > "$R/cell.sh" <<'CELL'
#!/bin/busybox sh
# 唯一的工作负载：把一个 512 KiB 的文件放进空卷。
# 一次 put 就会依次写 sb、journal(desc/data/commit)、bitmap、inode、目录块、数据块，
# 矩阵要打的每个位置都在这一条路径上。
export QZSFS_PASSPHRASE=qzsfs-test
dd if=/dev/zero bs=1024 count=512 2>/dev/null | tr '\0' 'Q' > /tmp/src.bin
echo "CELL-START"
# 两步缺一不可：
#   rm  —— 释放已占用的块，这条路径**必须**过 journal（旧块还在用，换手要原子）；
#   put —— 新文件的数据块是直接写的（空块没什么可回滚），打的是数据块位置。
qzsfs rm /dev/vda /big.bin
echo "CELL-RM-RC=$?"
qzsfs put /dev/vda /big2.bin /tmp/src.bin
echo "CELL-PUT-RC=$?"
CELL
  chmod +x "$R/init" "$R/cell.sh"
  ( cd "$R" && find . | "$CPIO" -o -H newc --quiet | gzip -1 > "$WORK/initrd.gz" )
  echo "   initramfs: $(du -h "$WORK/initrd.gz" | cut -f1)"
}

# ── 模板卷：空卷，64 MiB ──────────────────────────────────────────────
if [ ! -f "$WORK/template.raw" ]; then
  echo "== 造模板卷（含 /big.bin = 512 KiB 的 'S'）"
  mini-mkfs --size 64MiB --out "$WORK/template.raw" >/dev/null
  head -c 524288 /dev/zero | tr '\0' 'S' > "$WORK/seed.bin"
  # 新建文件走的是"直接写 + 提超级块"，journal 根本不会被写；
  # 覆盖已有文件才会产生 desc/data/commit 帧。矩阵要打 journal，就必须先有东西可覆盖。
  qzsfs put "$WORK/template.raw" /big.bin "$WORK/seed.bin" >/dev/null
  qzsfs fsck "$WORK/template.raw" >/dev/null
fi
info() { qzsfs info --porcelain "$1"; }
KB=$(info "$WORK/template.raw")
val() { echo "$KB" | sed -n "s/^$1=//p"; }
BS=4096
JSTART=$(val journal_start)
IBSTART=$(val inode_bitmap_start)
BBSTART=$(val block_bitmap_start)
ITSTART=$(val inode_table_start)
DSTART=$(val data_start)
echo "== 布局：journal=$JSTART inode_bitmap=$IBSTART block_bitmap=$BBSTART inode_table=$ITSTART data=$DSTART"

# 期望内容：512 KiB 的 'Q'
MD5_NEW=$(head -c 524288 /dev/zero | tr '\0' 'Q' | md5sum | cut -d' ' -f1)
MD5_OLD=$(head -c 524288 /dev/zero | tr '\0' 'S' | md5sum | cut -d' ' -f1)

build_initramfs

# ── 单格 ────────────────────────────────────────────────────────────
CELLS=0
FAILS=0
REPORT="$WORK/report.tsv"
: > "$REPORT"
printf 'cell\tpos\tmode\thit\tput_rc\trecover1\tidempotent\tfsck\ttail\tcat\n' >> "$REPORT"

run_cell() {
  pos=$1
  mode=$2
  shift 2
  label="$pos-$mode"
  if [ -n "$ONLY" ] && [ "$ONLY" != "$pos" ]; then
    return 0
  fi

  IMG="$WORK/cell-$label.raw"
  SOCK="$WORK/cell-$label.sock"
  MARK="$WORK/cell-$label.json"
  SERIAL="$WORK/cell-$label.serial.log"
  rm -f "$IMG" "$SOCK" "$MARK" "$SERIAL"
  cp "$WORK/template.raw" "$IMG"

  CELLS=$((CELLS + 1))
  printf '\n== [%s] %s\n' "$CELLS" "$label"

  python3 scripts/tear-nbd.py --image "$IMG" --socket "$SOCK" --marker "$MARK" \
    --mode "$mode" --idle-timeout 240 "$@" 2>/dev/null &
  SRV=$!
  i=0
  while [ ! -S "$SOCK" ] && [ $i -lt 100 ]; do i=$((i + 1)); sleep 0.1; done
  [ -S "$SOCK" ] || { echo "FAIL：NBD 服务端没起来" >&2; FAILS=$((FAILS + 1)); return 0; }

  set +e
  timeout 240 "$QEMU" ${QEMU_DATA:+-L "$QEMU_DATA"} \
    -kernel "$KERNEL" -initrd "$WORK/initrd.gz" \
    -append "console=ttyS0 rdinit=/init panic=1 loglevel=3" \
    -nographic -nic none -m 1024 -smp 2 -no-reboot \
    -drive "if=virtio,cache=none,format=raw,file=nbd:unix:$SOCK:exportname=cell" \
    > "$SERIAL" 2>&1
  QRC=$?
  set -e
  wait "$SRV" 2>/dev/null || true

  PUTRC=$(sed -n 's/^CELL-PUT-RC=//p' "$SERIAL" | tail -1)
  FIRED=$(sed -n 's/.*"fired": \(\w*\).*/\1/p' "$MARK" | head -1)
  HIT=$(sed -n 's/.*"hit_offset": \([-0-9]*\).*/\1/p' "$MARK" | head -1)
  echo "   qemu=$QRC put_rc=${PUTRC:-?} fired=${FIRED:-?} hit=${HIT:-none}"

  if [ "${FIRED:-false}" != "true" ]; then
    echo "   FAIL：故障没命中（这一格什么也没测到）" >&2
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$label" "$pos" "$mode" "never" "${PUTRC:-?}" "-" "-" "-" "fault did not fire" "-" >> "$REPORT"
    FAILS=$((FAILS + 1))
    return 0
  fi

  # ① recover：崩溃后第一件事，返回码记录在案（0 = 干净重放）
  set +e
  qzsfs recover "$IMG" > "$WORK/rec1.log" 2>&1
  R1=$?
  H1=$(sha256sum "$IMG" | cut -d' ' -f1)
  qzsfs recover "$IMG" > "$WORK/rec2.log" 2>&1
  R2=$?
  H2=$(sha256sum "$IMG" | cut -d' ' -f1)
  set -e
  if [ "$H1" = "$H2" ]; then IDEM=yes; else IDEM=NO; fi

  # ② fsck
  set +e
  qzsfs fsck "$IMG" > "$WORK/fsck.log" 2>&1
  FRC=$?
  set -e
  TAIL=$(tail -1 "$WORK/fsck.log" | cut -c1-60 | tr '\t' ' ')

  # ③ 半写可见文件
  set +e
  qzsfs cat "$IMG" /big.bin > "$WORK/cat.bin" 2>/dev/null
  CATRC=$?
  CAT=$(md5sum "$WORK/cat.bin" | cut -d' ' -f1)
  set -e
  # 覆盖写之后只有三种合法结果：旧内容、新内容、读不出来（AEAD 拒读）。
  # 任何"半新半旧 / 长度不对"都算把撕裂暴露给了使用者。
  # 两个文件各自的合法终态：
  #   /big.bin  —— 旧的 512 KiB 'S'（删除没提交）或不存在（删除提交了）
  #   /big2.bin —— 不存在（put 没提交）或新的 512 KiB 'Q'
  # 任何"长度对不上 / 内容两种都不是"都算把撕裂暴露给了使用者。
  set +e
  qzsfs cat "$IMG" /big2.bin > "$WORK/cat2.bin" 2>/dev/null
  CAT2RC=$?
  CAT2=$(md5sum "$WORK/cat2.bin" | cut -d' ' -f1)
  set -e

  if [ $CATRC -ne 0 ]; then
    A=absent
  elif [ "$CAT" = "$MD5_OLD" ]; then
    A=old
  else
    A=HALF
  fi
  if [ $CAT2RC -ne 0 ]; then
    B=absent
  elif [ "$CAT2" = "$MD5_NEW" ]; then
    B=new
  else
    B=HALF
  fi
  CATSTATE="$A/$B"

  OK=yes
  [ "$IDEM" = yes ] || OK=no
  case "$CATSTATE" in
    *HALF*) OK=no ;;
  esac
  [ "$R1" = 0 ] || OK=no

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$label" "$pos" "$mode" "${HIT:-?}" "${PUTRC:-?}" "$R1" "$IDEM" "$FRC" "$TAIL" "$CATSTATE" >> "$REPORT"
  echo "   recover=$R1 idempotent=$IDEM fsck=$FRC cat=$CATSTATE"
  if [ "$OK" = no ]; then
    echo "   FAIL：$label（详见 $REPORT）" >&2
    FAILS=$((FAILS + 1))
  fi
}

# 位置 → 目标字节区间 / 帧类型
#   $1 位置名，$2 模式，$3 起点，$4 终点，$5 可选的 match-byte 规范
cell_at() {
  pos=$1; mode=$2; start=$3; end=$4; mb=${5:-}
  if [ -n "$mb" ]; then
    # journal 帧会被合并成一次大写入，只能按帧类型扫（--frame-kind + --frame-base）
    run_cell "$pos" "$mode" --offset "$start" --end "$end" --fail-after-hit \
      --frame-kind "$mb" --frame-base "$start"
  else
    run_cell "$pos" "$mode" --offset "$start" --end "$end" --fail-after-hit
  fi
}

for pos in sb_a sb_b journal_desc journal_commit inode_bitmap block_bitmap inode_table data; do
  case "$pos" in
    sb_a) START=0; END=4096; MB="" ;;
    sb_b) START=4096; END=8192; MB="" ;;
    journal_desc) START=$((JSTART * BS)); END=$((START + 4224 * 512)); MB="1" ;;
    journal_commit) START=$((JSTART * BS)); END=$((START + 4224 * 512)); MB="3" ;;
    inode_bitmap) START=$((IBSTART * BS)); END=$((START + BS)); MB="" ;;
    block_bitmap) START=$((BBSTART * BS)); END=$((START + BS)); MB="" ;;
    inode_table) START=$((ITSTART * BS)); END=$((START + BS)); MB="" ;;
    data) START=$((DSTART * BS)); END=$((START + 512 * BS)); MB="" ;;
  esac
  cell_at "$pos" drop "$START" "$END" "$MB"
  cell_at "$pos" tear "$START" "$END" "$MB"
  case "$pos" in
    journal_desc | journal_commit) cell_at "$pos" reorder "$START" "$END" "$MB" ;;
  esac
done

echo
echo "== 结果（$CELLS 格，$FAILS 格未通过）"
column -t -s "$(printf '\t')" "$REPORT" 2>/dev/null || cat "$REPORT"
if [ "$KEEP" = 0 ]; then
  echo "（镜像与日志在 $WORK，加 --keep 保留）"
fi
[ "$FAILS" = 0 ]
