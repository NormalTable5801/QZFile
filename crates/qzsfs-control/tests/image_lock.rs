// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 按镜像互斥锁：同一镜像第二次取锁被拒，drop 后可再取；不同路径别名落到同一把锁。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::ErrorKind;

use qzsfs_control::ImageLock;
use qzsfs_testkit::Scratch;

#[test]
fn second_holder_is_refused_until_first_drops() {
    let scratch = Scratch::dir("image-lock");
    let base = scratch.dir_path();
    let sessions = base.join("sessions");
    let image = base.join("vol.img");
    let other = base.join("other.img");
    fs::write(&image, b"image").unwrap();
    fs::write(&other, b"other").unwrap();

    let first = ImageLock::acquire_in(&sessions, &image).unwrap();
    // 相对写法经 canonicalize 落到同一把锁。
    let alias = sessions.join("..").join("vol.img");
    let err = ImageLock::acquire_in(&sessions, &alias).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WouldBlock);
    assert!(err.to_string().contains("already held"), "{err}");

    // 别的镜像不受影响。
    let second_image = ImageLock::acquire_in(&sessions, &other).unwrap();
    drop(second_image);

    drop(first);
    let again = ImageLock::acquire_in(&sessions, &image).unwrap();
    assert!(again.path().exists());
    drop(again);
}
