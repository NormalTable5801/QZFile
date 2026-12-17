// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 子密钥派生：同卷同 info 稳定，不同 info 与不同卷互不相同。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qzsfs_core::Volume;
use qzsfs_mkfs::{ImageSpec, build};
use qzsfs_testkit::Scratch;

fn image(tag: &str, seed: u8) -> Scratch {
    let path = Scratch::file(tag, "vol.img");
    let spec = ImageSpec {
        passphrase: b"subkey-pass".to_vec(),
        seed: [seed; 32],
        ..ImageSpec::empty_64mib()
    };
    build(&path, &spec).unwrap();
    path
}

#[test]
fn subkey_is_stable_and_domain_separated() {
    let path = image("subkey", 0x11);
    let vol = Volume::open(&path, b"subkey-pass").unwrap();
    let a1 = vol.subkey(b"qzsfs:v1:agent-policy");
    let a2 = vol.subkey(b"qzsfs:v1:agent-policy");
    let b = vol.subkey(b"qzsfs:v1:agent-audit");
    assert_eq!(a1, a2);
    assert_ne!(a1, b);
    drop(vol);

    let vol = Volume::open(&path, b"subkey-pass").unwrap();
    assert_eq!(a1, vol.subkey(b"qzsfs:v1:agent-policy"));
    drop(vol);

    let other = image("subkey-other", 0x22);
    let vol = Volume::open(&other, b"subkey-pass").unwrap();
    assert_ne!(a1, vol.subkey(b"qzsfs:v1:agent-policy"));
}
