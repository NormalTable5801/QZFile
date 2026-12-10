// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! H4 的口令帧：`[u32 LE 长度][口令字节]`，写一次、读一次、两端都关。
//!
//! 为什么要有帧而不是裸字节：管道是流，读到 EOF 才知道结束；帧让**读方**能
//! 在 `--passphrase-timeout` 之内判断"对端是不是已经写完"，也让长度上界
//! （[`MAX_PASSPHRASE_LEN`]）成为协议的一部分而不是"看对方心情"。
//!
//! 这一层只管字节布局，不碰 KDF、不碰擦除：缓冲区归调用方，擦除也在调用方
//! （CLI 用 `zeroize::Zeroizing`，GUI 侧的 helper 用 `Secret`）。

use std::fmt;
use std::io::{self, Read, Write};

/// 口令长度上界。QZSFS 的口令没有下限约定，但有"长度上限"才能拒绝坏帧。
pub const MAX_PASSPHRASE_LEN: usize = 1024;

/// 帧的读失败。每一种都对应一句能直接给用户看的话。
#[derive(Debug)]
pub enum FrameError {
    /// 读到一半对端关了：`sshfs` 式的"用户取消输入"落在这里。
    Eof,
    /// 长度前缀超过 [`MAX_PASSPHRASE_LEN`]：要么对端不是我们的 helper，要么被喂了垃圾。
    TooLong(u32),
    /// 长度说 8 字节，实际只来 3 字节。
    Truncated { want: usize, got: usize },
    /// 底层 IO 错误（`EPIPE`、`EINTR` 之外的东西）。
    Io(io::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => write!(
                f,
                "the pipe closed before the peer wrote anything (user cancelled, or the helper died)"
            ),
            Self::TooLong(n) => write!(
                f,
                "passphrase frame is {n} B, over the {MAX_PASSPHRASE_LEN} B limit: the peer is probably not qzsfs-unlock"
            ),
            Self::Truncated { want, got } => {
                write!(
                    f,
                    "passphrase frame truncated: expected {want} B, read {got} B"
                )
            }
            Self::Io(e) => write!(f, "reading the pipe failed: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// 写一帧。长度用 `u32` 小端：两边都是本机进程，但固定字节序省掉"平台差异"这句话。
pub fn write_frame<W: Write>(w: &mut W, pass: &[u8]) -> Result<(), FrameError> {
    if pass.len() > MAX_PASSPHRASE_LEN {
        return Err(FrameError::TooLong(pass.len() as u32));
    }
    let len = u32::try_from(pass.len()).map_err(|_| FrameError::TooLong(u32::MAX))?;
    w.write_all(&len.to_le_bytes()).map_err(FrameError::Io)?;
    w.write_all(pass).map_err(FrameError::Io)?;
    w.flush().map_err(FrameError::Io)?;
    Ok(())
}

/// 读一帧。返回的口令缓冲区**由调用方负责擦除**。
pub fn read_frame<R: Read + ?Sized>(r: &mut R) -> Result<Vec<u8>, FrameError> {
    let mut head = [0u8; 4];
    match r.read_exact(&mut head) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(FrameError::Eof),
        Err(e) => return Err(FrameError::Io(e)),
    }
    let len = u32::from_le_bytes(head);
    let want = usize::try_from(len).map_err(|_| FrameError::TooLong(len))?;
    if want > MAX_PASSPHRASE_LEN {
        return Err(FrameError::TooLong(len));
    }
    let mut buf = vec![0u8; want];
    let mut got = 0;
    while got < want {
        match r.read(&mut buf[got..]) {
            Ok(0) => return Err(FrameError::Truncated { want, got }),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_including_empty_and_max() {
        for pass in [b"".as_slice(), b"pw", &[b'x'; MAX_PASSPHRASE_LEN]] {
            let mut buf = Vec::new();
            write_frame(&mut buf, pass).unwrap();
            assert_eq!(buf.len(), 4 + pass.len());
            assert_eq!(&buf[..4], &(pass.len() as u32).to_le_bytes());
            let mut cur = buf.as_slice();
            assert_eq!(read_frame(&mut cur).unwrap(), pass);
        }
    }

    #[test]
    fn oversize_is_refused_before_writing() {
        let mut buf = Vec::new();
        let big = vec![b'a'; MAX_PASSPHRASE_LEN + 1];
        assert!(matches!(
            write_frame(&mut buf, &big),
            Err(FrameError::TooLong(_))
        ));
        assert!(buf.is_empty(), "拒绝时不能写出半个长度前缀");
    }

    #[test]
    fn eof_before_prefix_and_truncated_body_are_distinguished() {
        let mut empty: &[u8] = b"";
        assert!(matches!(read_frame(&mut empty), Err(FrameError::Eof)));

        let mut half: &[u8] = &[5, 0, 0, 0, b'a', b'b'];
        match read_frame(&mut half) {
            Err(FrameError::Truncated { want: 5, got: 2 }) => {}
            other => panic!("应当报截断：{other:?}"),
        }
    }

    #[test]
    fn absurd_length_prefix_is_rejected_not_allocated() {
        let mut evil: &[u8] = &u32::MAX.to_le_bytes();
        match read_frame(&mut evil) {
            Err(FrameError::TooLong(n)) => assert_eq!(n, u32::MAX),
            other => panic!("应当拒绝超长前缀：{other:?}"),
        }
    }
}
