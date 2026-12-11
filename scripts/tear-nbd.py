#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 QZFile contributors
"""会说谎的块设备：NBD 服务端 + 定点故障注入。

为什么不是 blkdebug：Ubuntu 22.04 带的 QEMU 6.2 里，`blkdebug`
的 `[inject-error]` 规则在本机**静默不生效**——`qemu-io` 与 `qemu-system`
两条路都试过（任意 event、任意 sector、带不带 `once`，写入一律成功），
`qemu-img convert` 读到的字节也一个没变。故障注入"看起来配上了、其实没注入"
比不做更糟，所以这里换成自己实现的 NBD 设备：每一个请求都过手，命中与否
有标记文件可查。

故障形态（都在 512 B 边界上，和真设备断电后的残留一致）：

  drop     收到的写请求不落盘，仍然回成功  → 写丢了
  tear     只落前 N×512 B，仍然回成功      → 半个扇区是新值、半个是旧值
  reorder  先把请求挂起，等下一个写请求之后再落盘 → 顺序被打乱
  eio      回 EIO，不落盘                  → 设备报错（对照组）

用法：
  tear-nbd.py --image vol.img --socket /tmp/nbd.sock --marker /tmp/fired \\
              --mode tear --offset 4096 --trigger 1 [--tear-at 2048]
"""

import argparse
import json
import os
import socket
import struct
import sys
import time

# NBD 协议常量（newstyle fixed handshake）
NBDMAGIC = b"NBDMAGIC"
IHAVEOPT = 0x49484156454F5054
REPLY_MAGIC = 0x3E889045565A9  # NBD_REP_MAGIC
REQUEST_MAGIC = 0x25609513
SIMPLE_REPLY_MAGIC = 0x67446698

NBD_OPT_EXPORT_NAME = 1
NBD_OPT_ABORT = 2
NBD_OPT_LIST = 3

NBD_FLAG_FIXED_NEWSTYLE = 1 << 0
NBD_FLAG_NO_ZEROES = 1 << 1

NBD_FLAG_HAS_FLAGS = 1 << 0
NBD_FLAG_SEND_FLUSH = 1 << 2
NBD_FLAG_SEND_TRIM = 1 << 5

CMD_READ = 0
CMD_WRITE = 1
CMD_DISC = 2
CMD_FLUSH = 3
CMD_TRIM = 4
CMD_WRITE_ZEROES = 6

REP_ERR_UNSUP = 0x80000001
REP_ACK = 1

FRAME_LEN = 4224  # journal 帧长度（qzsfs-journal::FRAME_LEN）


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("client closed")
        buf += chunk
    return buf


def send_reply(conn, error, handle, data=None):
    conn.sendall(struct.pack(">IIQ", SIMPLE_REPLY_MAGIC, error, handle))
    if data:
        conn.sendall(data)


class FaultDevice:
    """直接读写镜像文件，按规则让某些写请求"说谎"。"""

    def __init__(self, image, rule, marker):
        self.fd = os.open(image, os.O_RDWR)
        self.size = os.fstat(self.fd).st_size
        self.rule = rule
        self.marker = marker
        self.matched = 0          # 命中的候选请求数（按 offset 覆盖算）
        self.fired = False
        self.pending = None       # reorder 挂起的写
        self.writes = 0
        self.bytes_written = 0
        self.last_hit = {}        # 命中现场的最后一笔，写进标记文件
        self.hit_done = False     # 命中过一次之后（配合 --fail-after-hit）拔电源
        self.trace = []           # 前若干笔写的（偏移, 长度, 头 12 B），排查用
        self.dump = None

    def log(self, **kw):
        with open(self.marker, "w") as f:
            json.dump({"fired": self.fired, "writes": self.writes,
                       "bytes_written": self.bytes_written,
                       "trace": self.trace,
                       **self.last_hit, **kw}, f)

    def find_hit(self, off, data):
        """返回 (命中区在本次请求内的相对偏移, 长度)，没命中返回 None。

        两种定位方式：
          * 字节区间：请求与 [offset, end) 相交，取相交段；
          * 帧类型：journal 帧会被合并成一次大写入（一次 100+ KiB 很常见），
            所以按 4224 对齐扫请求里的每一帧，看第 8 字节（帧类型）是否等于目标。
            不扫就没法只打 desc 或只打 commit——它们都藏在同一笔写里。
        """
        r = self.rule
        kind = r.get("frame_kind")
        if kind is not None:
            base = r["frame_base"]
            rel = 0
            while rel + 9 <= len(data):
                abs_off = off + rel
                if abs_off >= base and (abs_off - base) % FRAME_LEN == 0 and data[rel + 8] == kind:
                    return rel, min(FRAME_LEN, len(data) - rel)
                rel += 1
            return None
        start = r["offset"]
        end = r.get("end", start + 1)
        if off >= end or off + len(data) <= start:
            return None
        rel = max(0, start - off)
        return rel, min(len(data) - rel, end - start)

    def on_write(self, off, data):
        if self.hit_done and self.rule.get("fail_after_hit"):
            # 故障已经发生过了，这块盘现在"拔了"：后续写一律 EIO，
            # 让 qzsfs 在事务中途失败退出——这样 recover 面对的才是**脏**卷，
            # 而不是一个已经干净收尾、故障被悄悄盖住的卷。
            return 5
        self.writes += 1
        self.bytes_written += len(data)
        if len(self.trace) < 40:
            self.trace.append([off, len(data), data[:12].hex()])
        if self.pending is not None:
            # reorder 挂起的帧现在才落盘：正好比后面的提交晚一步。
            p_off, p_data = self.pending
            self.pending = None
            os.pwrite(self.fd, p_data, p_off)

        hit = self.find_hit(off, data)
        if hit is None:
            os.pwrite(self.fd, data, off)
            return 0

        self.matched += 1
        rel, hlen = hit
        if self.matched != self.rule.get("trigger", 1):
            os.pwrite(self.fd, data, off)
            return 0

        self.fired = True
        self.hit_done = True
        self.last_hit = {"hit_offset": off + rel, "hit_len": hlen}
        mode = self.rule["mode"]
        if mode == "drop":
            # 命中区不落盘，其余照写：等价于"这一笔写丢了"。
            if rel:
                os.pwrite(self.fd, data[:rel], off)
            if rel + hlen < len(data):
                os.pwrite(self.fd, data[rel + hlen:], off + rel + hlen)
            self.log(mode=mode)
            return 0
        if mode == "tear":
            # 先全写，再把命中区的前半恢复成**旧值**：设备回了成功，但只落了半个扇区。
            old = os.pread(self.fd, hlen, off + rel)
            os.pwrite(self.fd, data, off)
            keep = self.rule.get("tear_at", (hlen // 2) // 512 * 512)
            if keep:
                os.pwrite(self.fd, old[:keep], off + rel)
            self.log(mode=mode, kept=keep)
            return 0
        if mode == "reorder":
            # 先落新值、再把旧值放回去、把新值挂到下一次写之后再落。
            old = os.pread(self.fd, hlen, off + rel)
            os.pwrite(self.fd, data, off)
            os.pwrite(self.fd, old, off + rel)
            self.pending = (off + rel, data[rel:rel + hlen])
            self.log(mode=mode)
            return 0
        if mode == "eio":
            self.log(mode=mode)
            return 5  # EIO
        raise SystemExit(f"未知模式 {mode}")

    def on_flush(self):
        if self.hit_done and self.rule.get("fail_after_hit"):
            return 5
        if self.pending is not None:
            p_off, p_data = self.pending
            self.pending = None
            os.pwrite(self.fd, p_data, p_off)
        os.fsync(self.fd)
        return 0

    def close(self):
        # 挂起的写随断电一起消失：不落盘、不 fsync，正是"没来得及落"的样子。
        os.close(self.fd)


def handshake(conn, dev):
    conn.sendall(NBDMAGIC + struct.pack(">QH", IHAVEOPT,
                                        NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES))
    cflags = struct.unpack(">I", recv_exact(conn, 4))[0]
    no_zeroes = bool(cflags & NBD_FLAG_NO_ZEROES)

    while True:
        magic, opt, length = struct.unpack(">QII", recv_exact(conn, 16))
        if magic != IHAVEOPT:
            raise SystemExit("握手阶段的 magic 不对")
        payload = recv_exact(conn, length) if length else b""
        if opt == NBD_OPT_EXPORT_NAME:
            reply = struct.pack(">QH", dev.size, NBD_FLAG_HAS_FLAGS | NBD_FLAG_SEND_FLUSH)
            if not no_zeroes:
                reply += b"\0" * 124
            conn.sendall(reply)
            return
        if opt == NBD_OPT_ABORT:
            conn.sendall(struct.pack(">QIII", REPLY_MAGIC, opt, REP_ACK, 0))
            raise EOFError("client aborted")
        # LIST / INFO / GO 一律不支持：客户端会退回 EXPORT_NAME。
        conn.sendall(struct.pack(">QIII", REPLY_MAGIC, opt, REP_ERR_UNSUP, 0))


def transmission(conn, dev):
    while True:
        header = recv_exact(conn, 28)
        magic, flags, cmd, handle, off, length = struct.unpack(">IHHQQI", header)
        if magic != REQUEST_MAGIC:
            raise SystemExit("传输阶段的 magic 不对")
        if cmd == CMD_WRITE:
            data = recv_exact(conn, length)
            err = dev.on_write(off, data)
            send_reply(conn, err, handle)
        elif cmd == CMD_READ:
            send_reply(conn, 0, handle, os.pread(dev.fd, length, off))
        elif cmd == CMD_FLUSH:
            send_reply(conn, dev.on_flush(), handle)
        elif cmd == CMD_TRIM:
            send_reply(conn, 0, handle)
        elif cmd == CMD_WRITE_ZEROES:
            os.pwrite(dev.fd, b"\0" * length, off)
            send_reply(conn, 0, handle)
        elif cmd == CMD_DISC:
            return
        else:
            send_reply(conn, 22, handle)  # EINVAL


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--socket", required=True)
    ap.add_argument("--marker", required=True)
    ap.add_argument("--mode", required=True, choices=["drop", "tear", "reorder", "eio"])
    ap.add_argument("--offset", type=int, required=True)
    ap.add_argument("--end", type=int, default=None)
    ap.add_argument("--frame-kind", type=int, default=None,
                    help="按 journal 帧类型命中：1=desc 2=data 3=commit")
    ap.add_argument("--fail-after-hit", action="store_true",
                    help="命中之后所有写/刷盘都回 EIO（模拟盘被拔掉，留下一个脏卷）")
    ap.add_argument("--frame-base", type=int, default=None,
                    help="journal 区起始字节（帧按 4224 B 从这里排）")
    ap.add_argument("--trigger", type=int, default=1)
    ap.add_argument("--tear-at", type=int, default=None)
    ap.add_argument("--idle-timeout", type=float, default=300.0)
    ap.add_argument("--dump", default=None, help="把每一笔写的原始字节存到 <dump>.wN，排查用")
    args = ap.parse_args()

    rule = {"mode": args.mode, "offset": args.offset, "trigger": args.trigger}
    if args.tear_at:
        rule["tear_at"] = args.tear_at
    if args.end is not None:
        rule["end"] = args.end
    if args.fail_after_hit:
        rule["fail_after_hit"] = True
    if args.frame_kind is not None:
        rule["frame_kind"] = args.frame_kind
        rule["frame_base"] = args.frame_base if args.frame_base is not None else 0
    dev = FaultDevice(args.image, rule, args.marker)
    dev.dump = args.dump
    dev.log(mode=args.mode, offset=args.offset, trigger=args.trigger)

    if os.path.exists(args.socket):
        os.unlink(args.socket)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(args.socket)
    srv.listen(1)
    srv.settimeout(args.idle_timeout)
    sys.stderr.write("ready\n")
    sys.stderr.flush()

    try:
        conn, _ = srv.accept()
        conn.settimeout(args.idle_timeout)
        try:
            handshake(conn, dev)
            transmission(conn, dev)
        except (EOFError, ConnectionResetError, socket.timeout):
            pass
        finally:
            conn.close()
    finally:
        dev.log(mode=args.mode, offset=args.offset, trigger=args.trigger,
                matched=dev.matched)
        dev.close()
        srv.close()
        if os.path.exists(args.socket):
            os.unlink(args.socket)


if __name__ == "__main__":
    main()
