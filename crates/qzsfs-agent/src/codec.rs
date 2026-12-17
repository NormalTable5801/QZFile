// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 与 MCP 文本内容配套的 base64（标准字母表，带 `=` 填充）。

use crate::policy::DenyReason;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(ALPHABET[((n >> 18) & 63) as usize]));
        out.push(char::from(ALPHABET[((n >> 12) & 63) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(ALPHABET[((n >> 6) & 63) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(ALPHABET[(n & 63) as usize])
        } else {
            '='
        });
    }
    out
}

pub fn decode(text: &str) -> Result<Vec<u8>, DenyReason> {
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err(DenyReason::InvalidRequest);
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = i == bytes.len() / 4 - 1;
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err(DenyReason::InvalidRequest);
        }
        let a = val(chunk[0]).ok_or(DenyReason::InvalidRequest)?;
        let b = val(chunk[1]).ok_or(DenyReason::InvalidRequest)?;
        let c = if pad >= 2 {
            0
        } else {
            val(chunk[2]).ok_or(DenyReason::InvalidRequest)?
        };
        let d = if pad >= 1 {
            0
        } else {
            val(chunk[3]).ok_or(DenyReason::InvalidRequest)?
        };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips() {
        for sample in [
            &b""[..],
            b"f",
            b"fo",
            b"foo",
            b"hello world",
            &[0u8, 255, 1, 2, 3],
        ] {
            let decoded = decode(&encode(sample));
            assert!(decoded.is_ok());
            if let Ok(d) = decoded {
                assert_eq!(d, sample);
            }
        }
        assert_eq!(encode(b"foo"), "Zm9v");
        assert_eq!(encode(b"fo"), "Zm8=");
        assert_eq!(encode(b"f"), "Zg==");
        assert!(decode("A").is_err());
        assert!(decode("Zm9v!").is_err());
    }
}
