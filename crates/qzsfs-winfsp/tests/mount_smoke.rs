// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! WinFsp 真机挂载冒烟（L3，`#[ignore]`，需要 WinFsp 服务 + 一个空闲盘符）。
//!
//! 跑法：
//!
//! ```text
//! set WINFSP_ROOT=D:\Program Files (x86)\WinFsp
//! set PATH=%PATH%;D:\Program Files (x86)\WinFsp\bin
//! cargo test -p qzsfs-winfsp --test mount_smoke -- --ignored --nocapture
//! ```
//!
//! `PATH` 那一行不能省：`winfsp-x64.dll` 是延迟加载的，缺了它进程会在第一次
//! `mount()` 时直接以 `0xC06D007E`（DLL 找不到）死掉，报告里只看到"崩溃"，
//! 看不出是环境问题。同理 `WINFSP_ROOT` 给 `build.rs` 找头文件/库用。
//!
//! 判据（对应 `docs/WINFSP.md` §5 的 W1/W2/W3/W7/W8）：
//! 建卷 → 挂载 → 目录/文件/改名/删除都走内核 → 卸载 → 重新开卷 `fsck` 干净。

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Mutex;

use qzsfs_core::Volume;
use qzsfs_mkfs::{ImageSpec, build};

/// 两个用例并行跑会抢同一个盘符（`free_drive` 会同时看到空位），串行化。
static MOUNT_LOCK: Mutex<()> = Mutex::new(());

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qzsfs-winfsp-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("vol.qzs")
}

/// 找一个没被占用的盘符（`Q:` 起往后试）。
fn free_drive() -> String {
    for letter in b'Q'..=b'Z' {
        let cand = format!("{}:", letter as char);
        let probe = format!("{}\\", cand);
        if !std::path::Path::new(&probe).exists() {
            return cand;
        }
    }
    panic!("Q:..Z: 全被占用，腾一个盘符再跑");
}

#[test]
#[ignore = "需要 WinFsp 服务与空闲盘符；手动跑，见文件头"]
fn mount_git_worktree() {
    let _guard = MOUNT_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    // W5：git 在挂载卷里 init/add/commit，最容易暴露 rename、锁文件、时间戳问题。
    let image = scratch("git");
    let spec = ImageSpec::empty_64mib();
    build(&image, &spec).unwrap();

    let drive = free_drive();
    let host = qzsfs_winfsp::mount(&image, &spec.passphrase, drive.as_ref(), false)
        .unwrap_or_else(|e| panic!("挂载 {drive} 失败: {e}"));
    let root = PathBuf::from(format!("{drive}\\"));

    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&root)
            .output()
            .unwrap_or_else(|e| panic!("跑 git {args:?} 失败: {e}"));
        assert!(
            out.status.success(),
            "git {args:?} 失败:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run(&["init", "--quiet"]);
    std::fs::write(root.join("a.txt"), b"hello qzsfs\n").unwrap();
    run(&["add", "a.txt"]);
    run(&[
        "-c",
        "user.name=QZSFS Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--quiet",
        "-m",
        "first",
    ]);
    run(&["status", "--porcelain"]);
    assert!(
        !root.join(".git").join("index.lock").exists(),
        "不许留下 index.lock"
    );

    drop(host);
    let mut vol = Volume::open(&image, &spec.passphrase).unwrap();
    let report = vol.fsck().unwrap();
    assert!(
        report.is_clean(),
        "git 用例卸载后 fsck 必须干净: {report:?}"
    );
    let _ = std::fs::remove_dir_all(image.parent().unwrap());
}

#[test]
#[ignore = "1 GiB 写入约 5 分钟；手动跑，见文件头"]
fn mount_one_gib_file() {
    // W2 的完整版：1 GiB 顺序写 + 分块读回校验。卷要 1.5 GiB 才装得下。
    let _guard = MOUNT_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let image = scratch("one-gib");
    let spec = ImageSpec {
        total_blocks: 393_216, // 1.5 GiB
        ..ImageSpec::empty_64mib()
    };
    build(&image, &spec).unwrap();

    let drive = free_drive();
    let host = qzsfs_winfsp::mount(&image, &spec.passphrase, drive.as_ref(), false)
        .unwrap_or_else(|e| panic!("挂载 {drive} 失败: {e}"));
    let root = PathBuf::from(format!("{drive}\\"));

    const BLOCK: usize = 1 << 20; // 1 MiB 一块
    const BLOCKS: usize = 1024; // 1 GiB
    let t0 = std::time::Instant::now();
    {
        use std::io::Write as _;
        let file = std::fs::File::create(root.join("big1g.bin")).unwrap();
        let mut out = std::io::BufWriter::with_capacity(1 << 20, file);
        let mut buf = vec![0u8; BLOCK];
        for i in 0..BLOCKS {
            buf.fill((i % 251) as u8);
            out.write_all(&buf).unwrap();
        }
        out.flush().unwrap();
    }
    eprintln!("写 1 GiB: {:?}", t0.elapsed());

    let t1 = std::time::Instant::now();
    {
        use std::io::Read as _;
        let mut file = std::fs::File::open(root.join("big1g.bin")).unwrap();
        let mut buf = vec![0u8; BLOCK];
        for i in 0..BLOCKS {
            file.read_exact(&mut buf).unwrap();
            assert!(
                buf.iter().all(|b| *b == (i % 251) as u8),
                "第 {i} MiB 内容不对"
            );
        }
    }
    eprintln!("读 1 GiB: {:?}", t1.elapsed());
    assert_eq!(
        std::fs::metadata(root.join("big1g.bin")).unwrap().len(),
        1 << 30,
        "文件长度必须是 1 GiB"
    );

    std::fs::remove_file(root.join("big1g.bin")).unwrap();
    drop(host);
    let mut vol = Volume::open(&image, &spec.passphrase).unwrap();
    let report = vol.fsck().unwrap();
    assert!(
        report.is_clean(),
        "1 GiB 用例卸载后 fsck 必须干净: {report:?}"
    );
    let _ = std::fs::remove_dir_all(image.parent().unwrap());
}

#[test]
fn wrong_passphrase_never_mounts() {
    // W10：错口令必须在开卷阶段失败，不能挂出盘符。
    let image = scratch("badpass");
    let spec = ImageSpec::empty_64mib();
    build(&image, &spec).unwrap();
    let drive = free_drive();
    let err = qzsfs_winfsp::mount(&image, b"wrong-passphrase", drive.as_ref(), false)
        .err()
        .expect("错口令必须失败");
    let msg = format!("{err}");
    assert!(
        msg.contains("ACCESS_DENIED") || msg.contains("NTRESULT"),
        "期望认证失败，实际: {msg}"
    );
    assert!(
        !std::path::Path::new(&format!("{drive}\\")).exists(),
        "失败后不该留下盘符"
    );
    let _ = std::fs::remove_dir_all(image.parent().unwrap());
}

#[test]
#[ignore = "需要 WinFsp 服务与空闲盘符；手动跑，见文件头"]
fn crash_kill_mid_write_recovers() {
    // W9：挂载进程被强杀后，重新 open_rw 要能重放，fsck 干净。
    let _guard = MOUNT_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let image = scratch("crash");
    let spec = ImageSpec::empty_64mib();
    build(&image, &spec).unwrap();

    let drive = free_drive();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_qzsfs-winfsp"))
        .arg("--rw")
        .arg(&image)
        .arg(&drive)
        .env(
            "QZSFS_PASSPHRASE",
            String::from_utf8_lossy(&spec.passphrase).into_owned(),
        )
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("起挂载子进程");

    let root = PathBuf::from(format!("{drive}\\"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while !root.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "15 s 内没挂上 {drive}"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let payload = vec![0x5Au8; 2 * 1024 * 1024];
    std::fs::write(root.join("inflight.bin"), &payload).expect("写 2 MiB");

    // 模拟断电：直接杀进程，缓存里的脏数据不会落盘。
    child.kill().expect("kill");
    let _ = child.wait();

    // 卷必须能重新打开（自动重放）且 fsck 干净——丢数据可以，坏卷不行。
    let mut vol = Volume::open_rw(&image, &spec.passphrase).expect("重开脏卷");
    let report = vol.fsck().expect("fsck");
    assert!(report.is_clean(), "强杀后 fsck 必须干净: {report:?}");
    let _ = std::fs::remove_dir_all(image.parent().unwrap());
}

#[test]
#[ignore = "需要 WinFsp 服务与空闲盘符；手动跑，见文件头"]
fn mount_rw_roundtrip() {
    let _guard = MOUNT_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let image = scratch("mount");
    let spec = ImageSpec::empty_64mib();
    build(&image, &spec).unwrap();

    let drive = free_drive();
    let host = qzsfs_winfsp::mount(&image, &spec.passphrase, drive.as_ref(), false)
        .unwrap_or_else(|e| panic!("挂载 {drive} 失败: {e}"));

    // 内核视角：建目录、写文件、读回、改名、删。
    let root = PathBuf::from(format!("{drive}\\"));
    std::fs::create_dir(root.join("dir")).unwrap();
    let payload: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(root.join("dir").join("a.bin"), &payload).unwrap();
    let back = std::fs::read(root.join("dir").join("a.bin")).unwrap();
    assert_eq!(back, payload, "读回内容必须逐字节一致");

    std::fs::rename(root.join("dir").join("a.bin"), root.join("b.bin")).unwrap();
    let listing: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        listing.contains(&"b.bin".to_string()),
        "改名后根目录应有 b.bin"
    );
    assert!(listing.contains(&"dir".to_string()));

    // W7：改名覆盖同名文件
    std::fs::write(root.join("c.bin"), b"old").unwrap();
    std::fs::rename(root.join("b.bin"), root.join("c.bin")).unwrap();
    assert_eq!(std::fs::read(root.join("c.bin")).unwrap(), payload);
    assert!(
        !std::fs::read_dir(&root)
            .unwrap()
            .any(|e| e.unwrap().file_name() == "b.bin")
    );

    // W6：删掉正在被打开的文件——删除要挂起，老句柄还能读
    {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let path = root.join("held.bin");
        std::fs::write(&path, b"still-here").unwrap();
        let mut held = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let mut buf = [0u8; 10];
        held.seek(SeekFrom::Start(0)).unwrap();
        held.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"still-here", "删除挂起期间老句柄仍要能读");
    }
    assert!(
        !std::fs::read_dir(&root)
            .unwrap()
            .any(|e| e.unwrap().file_name() == "held.bin")
    );

    // W2 的缩小版：32 MiB 顺序写 + 读回（64 MiB 卷装不下 64 MiB 文件；1 GiB 留给人工）
    let big: Vec<u8> = (0..32 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let t0 = std::time::Instant::now();
    std::fs::write(root.join("big.bin"), &big).unwrap();
    eprintln!("写 32 MiB: {:?}", t0.elapsed());
    let t1 = std::time::Instant::now();
    let back_big = std::fs::read(root.join("big.bin")).unwrap();
    eprintln!("读 32 MiB: {:?}", t1.elapsed());
    assert_eq!(back_big.len(), big.len(), "32 MiB 读回长度");
    assert_eq!(back_big, big, "32 MiB 读回内容");

    std::fs::remove_file(root.join("c.bin")).unwrap();
    std::fs::remove_file(root.join("big.bin")).unwrap();
    std::fs::remove_dir(root.join("dir")).unwrap();

    // 卸载：先停 dispatcher 再解挂。
    drop(host);

    let mut vol = Volume::open(&image, &spec.passphrase).unwrap();
    let report = vol.fsck().unwrap();
    assert!(report.is_clean(), "卸载后 fsck 必须干净: {report:?}");

    let _ = std::fs::remove_dir_all(image.parent().unwrap());
}
