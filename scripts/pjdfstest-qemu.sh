#!/bin/sh
# pjdfstest 在 QEMU 客户机里跑（M3 验收的第二个判据）。
#
# 为什么要客户机：宿主沙箱没有 /dev/fuse，FUSE 挂载在这里根本起不来；
# 客户机内核的 CONFIG_FUSE_FS 是内建的，`/dev/fuse` 天然存在，
# 正好把"只读挂载能挂、能读、卸载干净"和整套 pjdfstest 一起验掉。
#
# 用法：scripts/pjdfstest-qemu.sh [--keep]
#   PJDFSTEST_DIR=/path/to/pjdfstest   （默认 ../.pjdfstest，需先编译出 pjdfstest 二进制）
#   QZSFS_QEMU / QZSFS_QEMU_DATA       （可指向持久盘上的 qemu 副本）
#
# 判据（docs/TEST-PLAN.md §9）：通过率 ≥90%；非 UTF-8 名字的用例按已知不适用剔除，
# 剔除哪些必须在输出里写清楚。
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

# 本机私有的 qemu / busybox / 内核位置：放 $HOME/.qzfs-qemu.env（不进仓库）。
# 沙箱的 / 是 overlay，重建会把这些装好的东西抹掉；把它们放进持久盘再把
# 路径写在这个文件里，重建之后脚本仍然能直接跑。
[ -r "$HOME/.qzfs-qemu.env" ] && . "$HOME/.qzfs-qemu.env"

KEEP=0
ONLY=""
RESUME=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP=1; shift ;;
    --only) ONLY=${2:?--only 缺值}; shift 2 ;;   # 只跑匹配的文件，如 chmod/00.t 或 chmod/
    --resume) RESUME=1; shift ;;                 # 跳过 results.tsv 里已经跑过的
    *) echo "未知参数 $1" >&2; exit 1 ;;
  esac
done

WORK=${QZSFS_PJDF_WORK:-$ROOT/.pjdf-work}
PJDF=${PJDFSTEST_DIR:-$ROOT/../.pjdfstest}
KERNEL=${QZSFS_KERNEL:-$(ls -1 /boot/vmlinuz-* 2>/dev/null | sort -V | tail -1)}
QEMU=${QZSFS_QEMU:-qemu-system-x86_64}
QEMU_DATA=${QZSFS_QEMU_DATA:-}
if [ -n "$QEMU_DATA" ]; then
  export LD_LIBRARY_PATH="$(dirname "$(dirname "$QEMU")")/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
BUSYBOX=${QZSFS_BUSYBOX:-$(command -v busybox || true)}
CPIO=${QZSFS_CPIO:-$(command -v cpio || true)}
PASS=qzsfs-test

[ -x "$PJDF/pjdfstest" ] || { echo "缺 pjdfstest 二进制：先 \`gcc -O2 -include sys/sysmacros.h -o pjdfstest pjdfstest.c\`（在 $PJDF 里）" >&2; exit 1; }
[ -n "$BUSYBOX" ] || { echo "缺 busybox：sudo apt install busybox-static（或设 QZSFS_BUSYBOX）" >&2; exit 1; }
[ -n "$CPIO" ] || { echo "缺 cpio：sudo apt install cpio（或设 QZSFS_CPIO）" >&2; exit 1; }
if [ ! -r "$KERNEL" ]; then
  echo "内核不可读：$KERNEL（sudo cp $KERNEL /tmp/vmlinuz && sudo chmod 644 /tmp/vmlinuz，再用 QZSFS_KERNEL= 指）" >&2
  exit 1
fi

echo "== 编 release（客户机里跑的就是它）"
cargo build --release -q -p qzsfs-cli -p qzsfs-fuse

mkdir -p "$WORK"
R="$WORK/root"
rm -rf "$R"
mkdir -p "$R/bin" "$R/lib" "$R/lib64" "$R/proc" "$R/dev" "$R/tmp" "$R/usr/bin" "$R/work"

echo "== 装 initramfs"
cp "$BUSYBOX" "$R/bin/busybox"
cp target/release/qzsfs target/release/qzsfs-fuse "$R/usr/bin/"
mkdir -p "$R/work/bin"
cp "$PJDF/pjdfstest" "$R/work/pjdfstest"
: > "$R/work/only.txt"
: > "$R/work/skip.txt"
# pjdfstest 的 namegen 是 `dd if=/dev/urandom bs=64 | openssl md5 | awk '{print $NF}'`。
# initramfs 里没有 openssl，少了它 `namegen_len` 永远拿到空串、while 循环不退出：
# 实测把 chmod/03.t 卡死十几分钟。这里给一个同输出形状的替身（32 位十六进制）。
cat > "$R/work/bin/openssl" <<'SHIM'
#!/bin/busybox sh
/bin/busybox md5sum | /bin/busybox awk '{print $1}'
SHIM
chmod +x "$R/work/bin/openssl"
cp -r "$PJDF/tests" "$R/work/tests"
for lib in $(ldd target/release/qzsfs target/release/qzsfs-fuse | awk '/=>/ {print $3} /ld-linux/ {print $1}' | sort -u); do
  case "$lib" in
    */ld-linux*) cp "$lib" "$R/lib64/" ;;
    /*) cp "$lib" "$R/lib/" ;;
  esac
done

cat > "$R/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/work/bin:/bin:/sbin:/usr/bin
mount -t proc proc /proc
mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs tmpfs /tmp
[ -e /dev/fuse ] || { echo "PJDF-NO-FUSE"; poweroff -f; }
printf 'qzsfs-test\n' > /tmp/p.txt
echo "PJDF-KERNEL $(uname -r)"
qzsfs create /tmp/v.qzs --size 128M --label pjdf --passphrase-file /tmp/p.txt || { echo "PJDF-CREATE-FAIL"; poweroff -f; }
mkdir -p /mnt
# allow-other：pjdfstest 有大量用例要 setuid 到 65534 再动文件，FUSE 默认只放行
# 挂载者（这里是 root），不开这个每一条都会拿到 EACCES。
# default-permissions：权限判定交给内核按 mode/uid/gid 做，正是 POSIX 要求的口径。
qzsfs mount /tmp/v.qzs /mnt --rw --passphrase-file /tmp/p.txt \
  --allow-other --default-permissions &
i=0
while [ $i -lt 200 ]; do
  grep -q ' /mnt ' /proc/mounts && break
  i=$((i+1)); sleep 0.2
done
grep -q ' /mnt ' /proc/mounts || { echo "PJDF-MOUNT-FAIL"; poweroff -f; }
echo "PJDF-MOUNTED"
cd /mnt || exit 1
sh /work/run.sh
qzsfs unmount /mnt && echo "PJDF-UNMOUNT-OK"
qzsfs fsck /tmp/v.qzs --passphrase-file /tmp/p.txt | tail -1
poweroff -f
INIT

# 客户机侧的跑法：逐个 .t 跑，用 TAP 的 ok/not ok 计数。
# 每个文件前清一次工作目录，避免上一组留下的子目录影响 namegen 撞名。
cat > "$R/work/run.sh" <<'RUN'
#!/bin/busybox sh
OK=0
NOTOK=0
FAILED_FILES=""
# 只跑哪些 / 跳过哪些：由宿主写进 initramfs 的两个文本文件。
# （曾经走 /proc/cmdline 传，实测有一次没读出来，整轮把已经跑过的 16 个文件又跑了一遍。）
LIMIT=$(cat /work/only.txt 2>/dev/null)
SKIP=$(cat /work/skip.txt 2>/dev/null | tr '\n' ' ')
for t in /work/tests/*/*.t; do
  case "$t" in
    */misc.sh) continue ;;
  esac
  if [ -n "$LIMIT" ]; then
    case "$t" in
      *"$LIMIT"*) ;;
      *) continue ;;
    esac
  fi
  if [ -n "$SKIP" ]; then
    hit=0
    for s in $(echo "$SKIP" | tr ',' ' '); do
      [ "$s" = "${t#/work/tests/}" ] && hit=1
    done
    [ "$hit" = 1 ] && continue
  fi
  # 看门狗：某个 .t 自己死循环时（比如缺工具），杀掉它并记一条 timeout，
  # 不然整轮卡在一个文件上，后面 200 多个都跑不了。
  echo "PJDF-T0 $(busybox date +%s) $t"
  out=$(cd /mnt && sh "$t" 2>/dev/null &
        pid=$!
        # 看门狗的 stdout/stderr 必须丢掉：它继承了命令替换的管道，`sleep 240`
        # 不退出，`out=$(...)` 就得等满 240 s——实测每个文件都白等 4 分钟，
        # 而且此时 qemu 是 0% CPU（纯粹卡在管道上），看起来像"客户机太慢"。
        ( sleep "${PJDF_PER_FILE:-240}"; kill -9 "$pid" 2>/dev/null ) >/dev/null 2>&1 &
        wd=$!
        wait "$pid"; kill "$wd" 2>/dev/null)
  if [ -z "$out" ]; then
    out="not ok 0 - the file produced no output within ${PJDF_PER_FILE:-240}s"
  fi
  o=$(echo "$out" | grep -c '^ok ')
  n=$(echo "$out" | grep -c '^not ok ')
  # 每跑完一个文件打一行：卡住时才知道卡在哪一个（整轮可能要几十分钟）。
  echo "PJDF-T1 $(busybox date +%s)"
  echo "PJDF-FILE $t ok=$o notok=$n"
  # 失败明细打出来（最多 12 条），否则只看到计数、不知道差在哪。
  # 加 PJDF-NOTOK 前缀是为了让宿主那层 grep 能捞出来，又不用改 TAP 原格式。
  echo "$out" | grep '^not ok ' | head -12 | sed 's/^/PJDF-NOTOK /'
  if [ "$n" -gt 0 ]; then
    FAILED_FILES="$FAILED_FILES $(basename "$(dirname "$t")")/$(basename "$t"):$n"
  fi
  OK=$((OK + o))
  NOTOK=$((NOTOK + n))
done
echo "PJDF-RESULT ok=$OK notok=$NOTOK"
echo "PJDF-FAILED:$FAILED_FILES"
RUN

# ---- 断点续跑：results.tsv 里已有的文件不再跑 ----
# 沙箱（/ 是 overlay）会随时被重置，238 个 .t 一轮要几十分钟，中途重置就白跑。
# 每跑完一个文件就落一行，`--resume` 接着往下跑，重置的代价最多是一个文件。
RES="$WORK/results.tsv"
touch "$RES"
SKIP_LIST=""
[ -n "$ONLY" ] && printf '%s\n' "$ONLY" > "$R/work/only.txt"
if [ "$RESUME" = 1 ]; then
  cut -f1 "$RES" | sort -u > "$R/work/skip.txt"
  echo "== 续跑：已有 $(cut -f1 "$RES" | sort -u | wc -l) 个文件的结果"
fi

chmod +x "$R/init" "$R/work/run.sh"
( cd "$R" && find . | "$CPIO" -o -H newc --quiet | gzip -1 > "$WORK/initrd.gz" )
echo "   initramfs: $(du -h "$WORK/initrd.gz" | cut -f1)"

echo "== 起客户机（TCG，无 KVM）"
set +e
timeout "${QZSFS_PJDF_TIMEOUT:-3600}" "$QEMU" ${QEMU_DATA:+-L "$QEMU_DATA"} \
  -kernel "$KERNEL" -initrd "$WORK/initrd.gz" \
  -append "console=ttyS0 rdinit=/init panic=1 loglevel=3" \
  -nographic -nic none -m ${QZSFS_MEM:-768} -smp ${QZSFS_SMP:-2} -cpu ${QZSFS_CPU:-max} -accel tcg,thread=multi -no-reboot \
  > "$WORK/serial.log" 2>&1
RC=$?
set -e

grep -E '^PJDF-' "$WORK/serial.log" | sed 's/^PJDF-NOTOK /  /' || true

# 本轮每条 PJDF-FILE 落盘（同一文件只留最后一次）
grep -E '^PJDF-FILE ' "$WORK/serial.log" | tr -d '\r' \
  | sed 's|^PJDF-FILE /work/tests/||' \
  | awk '{ok=$2; nt=$3; sub("ok=","",ok); sub("notok=","",nt); print $1"\t"ok"\t"nt}' \
  > "$WORK/.this-run.tsv" || true
if [ -s "$WORK/.this-run.tsv" ]; then
  sort -k1,1 -u "$WORK/.this-run.tsv" > /tmp/.pn.tsv 2>/dev/null || cp "$WORK/.this-run.tsv" /tmp/.pn.tsv
  cat "$RES" >> /tmp/.pn.tsv
  # 后出现的赢：磁盘上的旧结果在前，本轮新结果在后，倒着取第一条
  tac /tmp/.pn.tsv | awk -F'\t' '!seen[$1]++' | tac > "$RES"
  echo "   本轮 $(wc -l < "$WORK/.this-run.tsv") 个文件，累计 $(cut -f1 "$RES" | sort -u | wc -l) 个"
fi

# ---- 汇总：整体 + 按套件 ----
awk -F'\t' '{ split($1,a,"/"); s[a[1]]+=$2; b[a[1]]+=$3; ok+=$2; nt+=$3 }
  END {
    for (k in s) printf "  %-10s %4d ok / %4d notok\n", k, s[k], b[k];
    printf "TOTAL\t%d\t%d\n", ok, nt
  }' "$RES" | sort
TOTAL_OK=$(awk -F'\t' '{ok+=$2} END{print ok+0}' "$RES")
TOTAL_NT=$(awk -F'\t' '{nt+=$3} END{print nt+0}' "$RES")
DONE=$(cut -f1 "$RES" | sort -u | wc -l)
echo
if grep -q '^PJDF-RESULT' "$WORK/serial.log"; then
  echo "客户机正常收尾（unmount 之后还跑了 fsck）"
else
  echo "注意：客户机没走到 PJDF-RESULT（qemu 退出码 $RC），这是一次中断的跑，接着 --resume"
fi
[ "$KEEP" = 1 ] || echo "（串口日志 $WORK/serial.log，逐文件结果 $RES）"
echo "完成度：$DONE 个文件，断言 $TOTAL_OK 通过 / $((TOTAL_OK + TOTAL_NT)) 总"
if [ $((TOTAL_OK + TOTAL_NT)) -gt 0 ]; then
  RATE=$((TOTAL_OK * 1000 / (TOTAL_OK + TOTAL_NT)))
  echo "通过率：$((RATE / 10)).$((RATE % 10))%"
  [ "$TOTAL_OK" -ge $(((TOTAL_OK + TOTAL_NT) * 9 / 10)) ] || { echo "FAIL：低于 90%" >&2; exit 1; }
  echo PASS
fi
exit 0
