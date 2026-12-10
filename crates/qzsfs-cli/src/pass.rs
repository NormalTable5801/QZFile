// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 口令通道：文件、环境变量、继承来的 fd。
//!
//! 字节只在需要解锁的那一刻存在于本进程；从 fd 读到的每一帧立刻裹进 `Zeroizing`。
//! argv 一律不碰口令（会进 `ps` 与 shell 历史）。

/// 读一个口令文件：去掉行尾的 CR/LF。`passwd` 的旧、新口令都走这里。
pub(crate) fn read_pass_file(f: &str) -> Result<Vec<u8>, u8> {
    match std::fs::read(f) {
        Ok(mut raw) => {
            while raw.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
                raw.pop();
            }
            Ok(raw)
        }
        Err(e) => {
            eprintln!("reading the passphrase file failed: {e}");
            Err(2)
        }
    }
}

/// 从继承来的 fd 读一帧口令。读完立刻把缓冲区裹进 `Zeroizing`。
///
/// 这个 fd 是 `qzsfs-unlock` 的写端：GUI 只传编号，字节不经过 GUI。
/// 不用 `from_raw_fd`（要 unsafe，本仓禁用）：`/proc/self/fd/<n>` 重新打开同一个
/// 管道对象，语义相同、所有权清楚：关掉返回的 `File` 不会动原 fd。
///
/// **但普通文件不能这样做**：`open("/proc/self/fd/3")` 对普通文件是"按路径重新打开"，
/// 偏移从 0 起，读第二帧会又读到第一帧（实测过：改密后"新口令"其实等于旧口令）。
/// 所以两帧同 fd 时必须**只打开一次**，用同一个句柄连续读，见 [`read_two_frames`]。
///
/// 跨平台（G2）：`fd == 0` 两个平台都走标准流：GUI 把匿名管道的读端塞成子进程的
/// stdin，Unix 的 `pipe(2)` 与 Windows 的 `CreatePipe` 在这条路上没有差别。
/// Windows 没有 `/proc/self/fd`，所以 v1 只认 0；需要更多编号时再走 handle 传递。
pub(crate) fn open_pass_fd(fd: i32) -> Result<Box<dyn std::io::Read>, u8> {
    if fd < 0 {
        eprintln!("--passphrase-fd must not be negative: {fd}");
        return Err(1);
    }
    if fd == 0 {
        return Ok(Box::new(std::io::stdin()));
    }
    #[cfg(unix)]
    {
        let path = format!("/proc/self/fd/{fd}");
        match std::fs::File::open(&path) {
            Ok(f) => Ok(Box::new(f)),
            Err(e) => {
                eprintln!("cannot open --passphrase-fd={fd} ({path}): {e}");
                Err(2)
            }
        }
    }
    #[cfg(windows)]
    {
        eprintln!(
            "--passphrase-fd={fd}: only 0 (stdin) is supported on Windows, which is the pipe the GUI passes in"
        );
        Err(2)
    }
}

pub(crate) fn read_one_frame(fd: i32, r: &mut dyn std::io::Read) -> Result<Vec<u8>, u8> {
    match qzsfs_format::pass_frame::read_frame(&mut *r) {
        Ok(buf) => {
            let kept = zeroize::Zeroizing::new(buf);
            Ok(kept.to_vec())
        }
        Err(e) => {
            eprintln!("reading the passphrase from fd {fd} failed: {e}");
            Err(2)
        }
    }
}

pub(crate) fn read_pass_fd(fd: i32) -> Result<Vec<u8>, u8> {
    let mut r = open_pass_fd(fd)?;
    read_one_frame(fd, &mut *r)
}

/// 同一个 fd 上读两帧：旧口令、新口令。只打开一次，避免普通文件偏移被重置。
pub(crate) fn read_two_frames(fd: i32) -> Result<(Vec<u8>, Vec<u8>), u8> {
    let mut r = open_pass_fd(fd)?;
    let old = read_one_frame(fd, &mut *r)?;
    let new = read_one_frame(fd, &mut *r)?;
    Ok((old, new))
}

/// 这条命令必须解锁：没有口令就报同一条消息（`tests/cli.rs` 断言"要解锁"）。
pub(crate) fn require_pass(pass: Option<Vec<u8>>) -> Result<Vec<u8>, u8> {
    pass.ok_or_else(|| {
        eprintln!(
            "this command needs the passphrase: pass --passphrase-file or set QZSFS_PASSPHRASE"
        );
        1
    })
}
