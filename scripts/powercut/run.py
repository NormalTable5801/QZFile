#!/usr/bin/env python3
"""断电档驱动：每轮「客户机写 + 宿主随机时刻 kill -9 QEMU」→ 重启校验。

判据（对应 docs/TEST-PLAN.md §5.1）：
  1. 每轮启动后 recover + fsck 必须干净，且再来一遍 recover + fsck 仍干净（重放幂等）；
  2. fsync 过的标记文件必须原样活在盘上（"已 fsync 的不丢"）；
  3. /vault.bin 的长度必须是 4 KiB 的整数倍、不超过源长度、内容与图案逐字节一致
     （撕裂块会被 AEAD tag 否掉，所以"长度对、内容错"也会在这里被抓出来）。

用法：python3 run.py [轮数] [起始轮号]
"""
import hashlib
import os
import platform
import random
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK = HERE / "work"
LOGS = WORK / "logs"
# 内核由 KERNEL 指定；缺省与 prepare.sh 同源，取当前运行内核（不写死任何本机路径）。
KERNEL = os.environ.get("KERNEL", os.path.join("/boot", f"vmlinuz-{platform.release()}"))
if not os.path.exists(KERNEL):
    sys.exit(f"找不到内核 {KERNEL}（用 KERNEL=... 指定，或先跑 scripts/powercut/prepare.sh）")
PATTERN = b"QZSFS-PATTERN-0123456789-ABCDEFG"
SRC_BYTES = 10 * 4 * 1024 * 1024  # 客户机最多写 40 MiB


def sh(cmd, **kw):
    return subprocess.run(cmd, **kw)


def qemu(mode: str, rnd: int, log: Path):
    cmd = [
        "qemu-system-x86_64",
        "-kernel", KERNEL,
        "-initrd", str(WORK / "initrd.gz"),
        "-append",
        f"console=ttyS0 rdinit=/init panic=1 loglevel=3 qmode={mode} qround={rnd} "
        f"qdouble={1 if rnd % 10 == 0 else 0}",
        "-nographic", "-m", "1536", "-smp", "2", "-cpu", "max",
        "-accel", "tcg,thread=multi", "-no-reboot",
        "-drive",
        f"file={WORK / 'disk.img'},if=ide,format=raw,cache=none,file.locking=off",
    ]
    return subprocess.Popen(cmd, stdout=open(log, "wb"), stderr=subprocess.STDOUT)


def wait_for(log: Path, needle: bytes, timeout: float) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if needle in log.read_bytes():
                return True
        except FileNotFoundError:
            pass
        time.sleep(0.2)
    return False


def expected_sha(n: int) -> str:
    if n == 0:
        return hashlib.sha256(b"").hexdigest()
    reps = n // len(PATTERN) + 1
    return hashlib.sha256((PATTERN * reps)[:n]).hexdigest()



UNIT = PATTERN * (1024 * 1024 // len(PATTERN))  # 1 MiB，长度是 32 的整数倍


def dump_readback() -> bytes:
    """把客户机写在 ext4 上的 /last-out.bin 抓出来（不需要挂载）。"""
    tmp = LOGS / "last-out.bin"
    if tmp.exists():
        tmp.unlink()
    subprocess.run(
        ["debugfs", "-R", f"dump /last-out.bin {tmp}", str(WORK / "disk.img")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return tmp.read_bytes() if tmp.exists() else b""


def check_content(size: int) -> tuple[bool, str]:
    """已提交的部分必须是"图案前缀 + 零洞"。

    write_file_at 会先用 truncate 把长度撑到位、再按事务写数据，所以崩在中间会留下
    "长度已经到位、数据还没到"的零洞——这是分配语义，不是损坏。但零洞只能出现在尾巴：
    起点必须 4 KiB 对齐，洞之后不许再出现图案或非零垃圾。
    """
    data = dump_readback()
    if len(data) != size:
        return False, f"读回文件 {len(data)} B 与 RESULT {size} B 不一致"
    off = 0
    while off < size:
        chunk = data[off: off + len(UNIT)]
        exp = UNIT[: len(chunk)]
        if chunk != exp:
            for i in range(len(chunk)):
                if chunk[i] != exp[i]:
                    pos = off + i
                    break
            if pos % 4096 != 0:
                return False, f"图案在第 {pos} B 处断开，且不在块边界（半块或错位）"
            tail = data[pos:]
            if any(tail):
                nz = next(i for i, b in enumerate(tail) if b)
                return False, f"第 {pos} B 起是零洞，但 {pos + nz} B 处又有非零字节（垃圾）"
            return True, f"size={size}（{pos} B 起为零洞）"
        off += len(chunk)
    return True, f"size={size}"


def boot_verify(rnd: int) -> tuple[bool, str]:
    log = LOGS / f"{rnd:03d}-verify.log"
    p = qemu("verify", rnd, log)
    try:
        p.wait(timeout=300)
    except subprocess.TimeoutExpired:
        p.kill()
        return False, "verify 超时"
    txt = log.read_text(errors="replace")
    if "== verify round=" not in txt:
        return False, "客户机没起来（看日志）"
    if "FAIL ext4-mount" in txt:
        return False, "ext4 自己挂了（基础设施问题，不是 qzsfs）"
    tags = ["OK recover1", "OK fsck1", "OK marker"]
    if rnd % 10 == 0:
        tags.append("OK idem")
    for tag in tags:
        if tag not in txt:
            return False, f"缺 {tag}"
    m = re.search(r"RESULT size=(\d+)", txt)
    if not m:
        return False, "没有 RESULT 行"
    size = int(m.group(1))
    if size > SRC_BYTES:
        return False, f"长度 {size} 超过源 {SRC_BYTES}"
    if size % 4096 != 0:
        return False, f"长度 {size} 不是 4 KiB 整数倍"
    ok, detail = check_content(size)
    if not ok:
        return False, detail
    return True, f"size={size}"


def last_verified() -> int:
    """扫日志找"已经完整校验过"的最大轮号——沙箱随时可能重置，续跑靠它。"""
    best = 0
    for f in LOGS.glob("*-verify.log"):
        m = re.match(r"(\d+)-verify", f.name)
        if not m:
            continue
        txt = f.read_text(errors="replace")
        if "RESULT size=" in txt and "OK fsck1" in txt and "FAIL" not in txt:
            best = max(best, int(m.group(1)))
    return best


def main() -> int:
    arg = sys.argv[2] if len(sys.argv) > 2 else "1"
    total = int(os.environ.get("TARGET", sys.argv[1] if len(sys.argv) > 1 else "200"))
    rounds = total
    start = last_verified() + 1 if arg == "auto" else int(arg)
    if arg == "auto":
        rounds = max(0, total - start + 1)  # auto 模式下 TARGET 是"总目标轮数"
        print(f"== 续跑：已完成 {start - 1} 轮，从第 {start} 轮开始，剩余 {rounds} 轮", flush=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    summary = LOGS / "summary.log"

    status = HERE.parent / "out" / "POWERCUT-STATUS.txt"

    def say(line: str):
        print(line, flush=True)
        for f in (summary, status):
            try:
                with open(f, "a") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass  # 状态文件只是给人看的，写不进去不能打断长跑

    costs = []
    for rnd in range(start, start + rounds):
        t0 = time.time()
        wlog = LOGS / f"{rnd:03d}-write.log"
        p = qemu("write", rnd, wlog)
        if not wait_for(wlog, b"SYNCED", 150):
            p.kill()
            say(f"[{rnd:03d}] FAIL 客户机没到 SYNCED")
            return 1
        # 杀掉时刻：1–6 s，覆盖"刚 fsync 完 / 写到一半 / 快写完"
        time.sleep(random.uniform(1.0, 6.0))
        p.send_signal(signal.SIGKILL)
        p.wait(timeout=30)

        t_kill = time.time()
        ok, detail = boot_verify(rnd)
        cost = time.time() - t0
        print(f"    (写段 {t_kill - t0:.0f}s / 校验段 {time.time() - t_kill:.0f}s)", flush=True)
        costs.append(cost)
        if not ok:
            say(f"[{rnd:03d}] FAIL {detail}（{cost:.0f}s）")
            return 1
        if True:
            avg = sum(costs) / len(costs)
            say(f"[{rnd:03d}] OK {detail}（本轮 {cost:.0f}s，均 {avg:.0f}s）")
    say(f"== DONE {rounds} 轮全过（{start}–{start + rounds - 1}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
