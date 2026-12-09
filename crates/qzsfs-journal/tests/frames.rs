// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 帧层：编解码往返、四类篡改、类型约束。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qzsfs_crypto::Key;
use qzsfs_journal::{FRAME_LEN, Frame, FrameKind, JournalError, MAX_DESC_TARGETS, PAYLOAD_LEN};

fn key(b: u8) -> Key {
    Key::from_bytes([b; 32])
}

#[test]
fn desc_roundtrip_keeps_targets_in_order() {
    let k = key(0x11);
    let targets = [656u64, 657, 1000, 4095];
    let frame = Frame::desc(7, &targets).unwrap();
    let bytes = frame.encode(&k);
    assert_eq!(bytes.len(), FRAME_LEN);
    let back = Frame::decode(&bytes, &k).unwrap();
    assert_eq!(back.seq, 7);
    assert_eq!(back.kind, FrameKind::Desc);
    assert_eq!(back.targets(), targets);
    assert_eq!(back.len, 32);
    assert_eq!(back.nonce, [0u8; 12]);
}

#[test]
fn data_roundtrip_carries_sealed_bytes_and_nonce() {
    let k = key(0x22);
    let mut sealed = [0u8; PAYLOAD_LEN];
    for (i, b) in sealed.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let nonce = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let frame = Frame::data(9, 656, nonce, &sealed);
    let back = Frame::decode(&frame.encode(&k), &k).unwrap();
    assert_eq!(back.kind, FrameKind::Data);
    assert_eq!(back.target, 656);
    assert_eq!(back.nonce, nonce);
    assert_eq!(back.payload, sealed);
    assert_eq!(back.len as usize, PAYLOAD_LEN);
}

#[test]
fn commit_roundtrip_has_empty_payload() {
    let k = key(0x33);
    let back = Frame::decode(&Frame::commit(11).encode(&k), &k).unwrap();
    assert_eq!(back.kind, FrameKind::Commit);
    assert_eq!(back.len, 0);
    assert_eq!(back.seq, 11);
    assert!(back.targets().is_empty());
}

#[test]
fn any_single_byte_change_fails_authentication() {
    let k = key(0x44);
    let bytes = Frame::data(3, 700, [7u8; 12], &[0x5a; PAYLOAD_LEN]).encode(&k);
    // HMAC 覆盖前 4164 B：这一段的任何一字节都必须报 Auth
    for at in [0usize, 8, 12, 20, 24, 40, 4163] {
        let mut bad = bytes;
        bad[at] ^= 0x01;
        assert!(
            matches!(Frame::decode(&bad, &k), Err(JournalError::Auth)),
            "偏移 {at} 改一字节之后仍被接受"
        );
    }
    // tag 本身被改
    let mut bad = bytes;
    bad[4164] ^= 0x01;
    assert!(matches!(Frame::decode(&bad, &k), Err(JournalError::Auth)));
    // 尾部 pad 不在 HMAC 覆盖内，但必须由结构检查挡住
    let mut bad = bytes;
    bad[4180] ^= 0x01;
    assert!(
        matches!(
            Frame::decode(&bad, &k),
            Err(JournalError::Format("帧尾补齐非 0"))
        ),
        "pad 被改之后应报结构错"
    );
}

#[test]
fn wrong_key_is_auth_not_format() {
    let bytes = Frame::commit(1).encode(&key(0x01));
    assert_eq!(
        Frame::decode(&bytes, &key(0x02)),
        Err(JournalError::Auth),
        "换密钥必须报认证失败，不能报结构错"
    );
}

#[test]
fn desc_target_limit_is_enforced_at_construction() {
    assert!(Frame::desc(1, &vec![0u64; MAX_DESC_TARGETS]).is_ok());
    assert!(matches!(
        Frame::desc(1, &vec![0u64; MAX_DESC_TARGETS + 1]),
        Err(JournalError::Format(_))
    ));
}

#[test]
fn type_and_length_must_agree() {
    let k = key(0x55);
    // 合法签名下把 commit 的 len 写成 4124：过得了认证，但结构检查必须挡住。
    let mut f = Frame::commit(2);
    f.len = PAYLOAD_LEN as u32;
    let bytes = f.encode(&k);
    assert_eq!(
        Frame::decode(&bytes, &k),
        Err(JournalError::Format("commit 的 len 必须是 0"))
    );

    // data 帧把 len 改小同样要挡。
    let mut f = Frame::data(4, 10, [0u8; 12], &[9u8; PAYLOAD_LEN]);
    f.len = 100;
    assert_eq!(
        Frame::decode(&f.encode(&k), &k),
        Err(JournalError::Format("data 的 len 必须是 4124"))
    );

    // desc 的 len 必须是 8 的倍数。
    let mut f = Frame::desc(5, &[1, 2]).unwrap();
    f.len = 9;
    assert_eq!(
        Frame::decode(&f.encode(&k), &k),
        Err(JournalError::Format("desc 的 len 不是 8 的倍数或越界"))
    );
}

#[test]
fn replay_applies_only_committed_transactions() {
    use qzsfs_journal::{PAYLOAD_LEN, Write, committed_writes};

    let sealed = |b: u8| {
        let mut s = [0u8; PAYLOAD_LEN];
        s[0] = b;
        s
    };
    let frames = vec![
        Frame::desc(1, &[10]).unwrap(),
        Frame::data(2, 10, [1u8; 12], &sealed(0xaa)),
        Frame::commit(3),
        // 第二个事务没有 commit：整体丢弃
        Frame::desc(4, &[11]).unwrap(),
        Frame::data(5, 11, [2u8; 12], &sealed(0xbb)),
    ];
    let writes = committed_writes(&frames);
    assert_eq!(
        writes,
        vec![Write {
            target: 10,
            nonce: [1u8; 12],
            sealed: sealed(0xaa)
        }]
    );
}

#[test]
fn sequence_gap_resets_grouping() {
    use qzsfs_journal::committed_writes;

    let frames = vec![
        Frame::desc(1, &[10]).unwrap(),
        Frame::data(2, 10, [0u8; 12], &[1u8; PAYLOAD_LEN]),
        // 缺了 seq 3，下面这条 commit 不能把上面那组"补定型"
        Frame::commit(4),
    ];
    assert!(committed_writes(&frames).is_empty());
}

#[test]
fn data_without_desc_is_ignored() {
    use qzsfs_journal::{FrameKind, committed_writes};

    let frames = vec![
        Frame::data(1, 10, [0u8; 12], &[1u8; PAYLOAD_LEN]),
        Frame::commit(2),
    ];
    assert!(committed_writes(&frames).is_empty());
    assert_eq!(Frame::commit(2).kind, FrameKind::Commit);
}

#[test]
fn frame_offset_wraps_by_slot_count() {
    use qzsfs_journal::{FRAME_LEN, frame_offset};

    // journal 从块 3 开始，256 帧的环
    assert_eq!(frame_offset(3, 256, 0), 3 * 4096);
    assert_eq!(frame_offset(3, 256, 1), 3 * 4096 + FRAME_LEN as u64);
    assert_eq!(frame_offset(3, 256, 256), 3 * 4096, "第 256 帧回到 0 号槽");
    assert_eq!(
        frame_offset(3, 256, 257),
        3 * 4096 + FRAME_LEN as u64,
        "环形回绕后仍按槽位算"
    );
}
