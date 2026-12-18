// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! M2 验收：策略矩阵、路径检查、符号链接、覆盖开关、配额、TTL、锁冲突、
//! 审计链/锚点、封存策略，以及 `serve` / `tree` / `audit verify` 的端到端冒烟。

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use qzsfs_agent::broker::{Broker, Limits, Reply, ToolCall, WireRequest, WireResponse};
use qzsfs_agent::policy::{
    DenyReason, Granularity, Op, Policy, Target, normalize_path, split_parent,
};
use qzsfs_agent::{AgentError, audit, store};
use qzsfs_core::Volume;
use qzsfs_mkfs::{ImageSpec, TestFile, build};
use qzsfs_testkit::Scratch;

const PASS: &[u8] = b"agent-pass";

struct Fixture {
    _keep: Scratch,
    image: PathBuf,
    dir: PathBuf,
}

fn fixture(tag: &str) -> Fixture {
    #[cfg(unix)]
    let keep = Scratch::short_dir(tag);
    #[cfg(not(unix))]
    let keep = Scratch::dir(tag);
    let image = keep.dir_path().join("vol.img");
    let dir = keep.dir_path().join("agent");
    let spec = ImageSpec {
        passphrase: PASS.to_vec(),
        files: vec![TestFile::new("hello.txt", b"hello agent\n".to_vec())],
        ..ImageSpec::empty_64mib()
    };
    build(&image, &spec).unwrap();
    {
        let mut vol = Volume::open_rw(&image, PASS).unwrap();
        let root = vol.resolve("/").unwrap();
        for (dir, file, content) in [
            ("ro", "a.txt", &b"read only\n"[..]),
            ("wo", "keep.txt", &b"old\n"[..]),
            ("rw", "a.txt", &b"rw\n"[..]),
        ] {
            let d = vol.mkdir(root, dir).unwrap();
            vol.put_file(d, file, content).unwrap();
        }
    }
    std::fs::create_dir_all(&dir).unwrap();
    Fixture {
        _keep: keep,
        image,
        dir,
    }
}

fn save_policy(f: &Fixture, policy: &Policy) {
    let vol = Volume::open(&f.image, PASS).unwrap();
    policy.save(&vol, &f.dir).unwrap();
}

fn open_broker(f: &Fixture, limits: Limits, ttl: Duration) -> Result<Broker, AgentError> {
    Broker::open(&f.image, PASS, &f.dir, limits, ttl, "test-session")
}

fn default_policy() -> Policy {
    let mut p = Policy::new();
    p.set_rule("/", Granularity::Read, false).unwrap();
    p.set_rule("/wo", Granularity::WriteOnly, false).unwrap();
    p.set_rule("/rw", Granularity::Rw, false).unwrap();
    p.set_rule("/ro", Granularity::Read, false).unwrap();
    p
}

fn write_call(path: &str, content: &str) -> ToolCall {
    ToolCall::Write {
        path: path.to_string(),
        content: content.to_string(),
        encoding: "text".to_string(),
    }
}

fn reason_of(err: qzsfs_agent::broker::ToolError) -> DenyReason {
    err.reason
}

#[test]
fn policy_matrix_authorizes_granularity_times_operation() {
    let mut p = Policy::new();
    p.set_rule("/ro", Granularity::Read, false).unwrap();
    p.set_rule("/wo", Granularity::WriteOnly, false).unwrap();
    p.set_rule("/rw", Granularity::Rw, false).unwrap();

    let file = Target {
        exists: true,
        is_dir: false,
    };
    let fresh = Target {
        exists: false,
        is_dir: false,
    };

    // read：list/stat/read 可以，write 拒绝只读。
    assert_eq!(
        p.authorize(
            "/ro/a.txt",
            Op::List,
            Target {
                exists: true,
                is_dir: true
            }
        ),
        Ok(())
    );
    assert_eq!(p.authorize("/ro/a.txt", Op::Stat, file), Ok(()));
    assert_eq!(p.authorize("/ro/a.txt", Op::Read, file), Ok(()));
    assert_eq!(
        p.authorize("/ro/a.txt", Op::Write, file),
        Err(DenyReason::ReadOnly)
    );

    // write-only：只能写目录下的新文件；目录自身可 stat，其余读取全拒。
    assert_eq!(
        p.authorize(
            "/wo",
            Op::List,
            Target {
                exists: true,
                is_dir: true
            }
        ),
        Err(DenyReason::WriteOnly)
    );
    assert_eq!(
        p.authorize(
            "/wo",
            Op::Stat,
            Target {
                exists: true,
                is_dir: true
            }
        ),
        Ok(())
    );
    assert_eq!(
        p.authorize("/wo/a.txt", Op::Stat, file),
        Err(DenyReason::WriteOnly)
    );
    assert_eq!(
        p.authorize("/wo/a.txt", Op::Read, file),
        Err(DenyReason::WriteOnly)
    );
    assert_eq!(p.authorize("/wo/new.txt", Op::Write, fresh), Ok(()));
    assert_eq!(
        p.authorize("/wo/keep.txt", Op::Write, file),
        Err(DenyReason::OverwriteDenied)
    );
    assert_eq!(p.authorize("/wo/sub/x.txt", Op::Write, fresh), Ok(()));
    assert_eq!(
        p.authorize(
            "/wo",
            Op::Write,
            Target {
                exists: true,
                is_dir: true
            }
        ),
        Err(DenyReason::WriteOnly)
    );

    // rw：全开，目录不可被写覆盖。
    assert_eq!(
        p.authorize(
            "/rw",
            Op::List,
            Target {
                exists: true,
                is_dir: true
            }
        ),
        Ok(())
    );
    assert_eq!(p.authorize("/rw/a.txt", Op::Stat, file), Ok(()));
    assert_eq!(p.authorize("/rw/a.txt", Op::Read, file), Ok(()));
    assert_eq!(p.authorize("/rw/a.txt", Op::Write, file), Ok(()));
    assert_eq!(p.authorize("/rw/new.txt", Op::Write, fresh), Ok(()));
    assert_eq!(
        p.authorize(
            "/rw",
            Op::Write,
            Target {
                exists: true,
                is_dir: true
            }
        ),
        Err(DenyReason::IsDirectory)
    );

    // 未开放：默认拒绝，且不是 WriteOnly/ReadOnly 这类具体码。
    assert_eq!(
        p.authorize("/secret/a.txt", Op::Stat, file),
        Err(DenyReason::NotOpen)
    );
    assert_eq!(
        p.authorize("/secret/a.txt", Op::Read, file),
        Err(DenyReason::NotOpen)
    );
    assert_eq!(
        p.authorize("/secret/a.txt", Op::Write, fresh),
        Err(DenyReason::NotOpen)
    );
    assert_eq!(
        p.authorize(
            "/",
            Op::List,
            Target {
                exists: true,
                is_dir: true
            }
        ),
        Err(DenyReason::NotOpen)
    );
    assert_eq!(p.granularity_at("/secret/a.txt"), None);
    assert_eq!(p.granularity_at("/ro/a.txt"), Some(Granularity::Read));
}

#[test]
fn overwrite_switch_only_widens_write_only() {
    let mut p = Policy::new();
    p.set_rule("/wo", Granularity::WriteOnly, true).unwrap();
    let file = Target {
        exists: true,
        is_dir: false,
    };
    assert_eq!(p.authorize("/wo/keep.txt", Op::Write, file), Ok(()));
    assert_eq!(
        p.authorize(
            "/wo",
            Op::Write,
            Target {
                exists: true,
                is_dir: true
            }
        ),
        Err(DenyReason::WriteOnly)
    );
}

#[test]
fn normalize_rejects_traversal_and_odd_forms() {
    assert_eq!(normalize_path("/A/B.txt"), Ok("/a/b.txt".to_string()));
    assert_eq!(normalize_path("/"), Ok("/".to_string()));
    for bad in [
        "", "relative", "/a/../b", "/a/./b", "/a//b", "/a/", "/a\\b", "/a\0b", "//", "/..",
    ] {
        assert_eq!(normalize_path(bad), Err(DenyReason::PathInvalid), "{bad:?}");
    }
    let long_seg = format!("/{}", "x".repeat(256));
    assert_eq!(normalize_path(&long_seg), Err(DenyReason::PathInvalid));
    let long_path = format!("/{}", "a/".repeat(2049));
    assert_eq!(normalize_path(&long_path), Err(DenyReason::PathInvalid));

    assert_eq!(
        split_parent("/a/b.txt"),
        ("/a".to_string(), "b.txt".to_string())
    );
    assert_eq!(
        split_parent("/B.txt"),
        ("/".to_string(), "B.txt".to_string())
    );
}

#[test]
fn sealed_policy_roundtrips_and_rejects_tamper_and_wrong_key() {
    let f = fixture("agent-policy-sealed");
    let mut p = default_policy();
    p.set_rule("/rw", Granularity::Rw, true).unwrap();
    save_policy(&f, &p);

    let vol = Volume::open(&f.image, PASS).unwrap();
    assert_eq!(Policy::load(&vol, &f.dir).unwrap(), p);

    // 密文里不应出现明文路径。
    let path = store::policy_path(&f.dir, &vol.image_uuid);
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(b"/ro".len()).any(|w| w == b"/ro"));
    assert!(!raw.windows(b"read".len()).any(|w| w == b"read"));

    // 篡改一字节 -> 解密失败。
    let mut tampered = raw.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    std::fs::write(&path, &tampered).unwrap();
    assert!(matches!(
        Policy::load(&vol, &f.dir),
        Err(AgentError::Crypto(_))
    ));

    // 另一把 DEK 的镜像读同一份策略密文 -> 失败。
    let keep_b = Scratch::dir("agent-policy-other");
    let image_b = keep_b.dir_path().join("vol.img");
    let spec_b = ImageSpec {
        seed: [0x77u8; 32],
        passphrase: PASS.to_vec(),
        ..ImageSpec::empty_64mib()
    };
    build(&image_b, &spec_b).unwrap();
    let vol_b = Volume::open(&image_b, PASS).unwrap();
    let copied = store::policy_path(keep_b.dir_path(), &vol_b.image_uuid);
    std::fs::write(&copied, &raw).unwrap();
    assert!(matches!(
        Policy::load(&vol_b, keep_b.dir_path()),
        Err(AgentError::Crypto(_))
    ));

    // 策略文件缺失 -> Invalid，而不是空策略开闸。
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(
        Policy::load(&vol, &f.dir),
        Err(AgentError::Invalid(_))
    ));
}

#[test]
fn broker_enforces_policy_and_filters_listing() {
    let f = fixture("agent-broker-policy");
    save_policy(&f, &default_policy());
    let mut b = open_broker(&f, Limits::default(), Duration::from_secs(60)).unwrap();

    // 根目录可读，但只写目录 /wo 不出现在列表里。
    let reply = b
        .handle(&ToolCall::List {
            path: "/".to_string(),
        })
        .unwrap();
    let Reply::List { entries, .. } = reply else {
        panic!("expected list reply");
    };
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"hello.txt"));
    assert!(names.contains(&"ro"));
    assert!(names.contains(&"rw"));
    assert!(
        !names.contains(&"wo"),
        "write-only entries must be hidden: {names:?}"
    );

    // 读开放路径。
    let reply = b
        .handle(&ToolCall::Read {
            path: "/ro/a.txt".to_string(),
            offset: 0,
            limit: None,
        })
        .unwrap();
    let Reply::Read {
        content,
        encoding,
        eof,
        ..
    } = reply
    else {
        panic!("expected read reply");
    };
    assert_eq!(encoding, "utf8");
    assert_eq!(content, "read only\n");
    assert!(eof);

    // 只写目录：stat 自身可以，读/列/覆盖被拒；新文件可写。
    assert!(
        b.handle(&ToolCall::Stat {
            path: "/wo".to_string()
        })
        .is_ok()
    );
    assert_eq!(
        reason_of(
            b.handle(&ToolCall::Stat {
                path: "/wo/keep.txt".to_string()
            })
            .unwrap_err()
        ),
        DenyReason::WriteOnly
    );
    assert_eq!(
        reason_of(
            b.handle(&ToolCall::List {
                path: "/wo".to_string()
            })
            .unwrap_err()
        ),
        DenyReason::WriteOnly
    );
    assert_eq!(
        reason_of(
            b.handle(&ToolCall::Read {
                path: "/wo/keep.txt".to_string(),
                offset: 0,
                limit: None,
            })
            .unwrap_err()
        ),
        DenyReason::WriteOnly
    );
    assert_eq!(
        reason_of(b.handle(&write_call("/wo/keep.txt", "new\n")).unwrap_err()),
        DenyReason::OverwriteDenied
    );
    let reply = b.handle(&write_call("/wo/new.txt", "fresh\n")).unwrap();
    let Reply::Write { created, bytes, .. } = reply else {
        panic!("expected write reply");
    };
    assert!(created);
    assert_eq!(bytes, 6);

    // rw：覆盖并读回。
    let reply = b.handle(&write_call("/RW/A.txt", "changed\n")).unwrap();
    let Reply::Write { created, path, .. } = reply else {
        panic!("expected write reply");
    };
    assert!(!created);
    assert_eq!(path, "/rw/a.txt");
    let reply = b
        .handle(&ToolCall::Read {
            path: "/rw/a.txt".to_string(),
            offset: 0,
            limit: None,
        })
        .unwrap();
    let Reply::Read { content, .. } = reply else {
        panic!("expected read reply");
    };
    assert_eq!(content, "changed\n");

    // 只读目录：写拒绝（新建和覆盖都拒）。
    assert_eq!(
        reason_of(b.handle(&write_call("/ro/x.txt", "x")).unwrap_err()),
        DenyReason::ReadOnly
    );
    assert_eq!(
        reason_of(b.handle(&write_call("/ro/a.txt", "x")).unwrap_err()),
        DenyReason::ReadOnly
    );

    // 非法路径一律 PathInvalid。
    for bad in ["/a/../b", "relative", "/a//b", "/rw/"] {
        assert_eq!(
            reason_of(
                b.handle(&ToolCall::Stat {
                    path: bad.to_string()
                })
                .unwrap_err()
            ),
            DenyReason::PathInvalid,
            "{bad:?}"
        );
    }

    b.stop("user").unwrap();
    drop(b);
    let vol = Volume::open(&f.image, PASS).unwrap();
    let report = audit::verify(&vol, &f.dir).unwrap();
    assert_eq!(report.events, report.last_seq);
    assert!(report.events >= 10);
}

#[test]
fn overwrite_allowed_under_write_only_updates_content() {
    let f = fixture("agent-overwrite");
    let mut p = Policy::new();
    p.set_rule("/wo", Granularity::WriteOnly, true).unwrap();
    save_policy(&f, &p);
    {
        let mut b = open_broker(&f, Limits::default(), Duration::from_secs(60)).unwrap();
        let reply = b.handle(&write_call("/wo/keep.txt", "updated\n")).unwrap();
        let Reply::Write { created, bytes, .. } = reply else {
            panic!("expected write reply");
        };
        assert!(!created);
        assert_eq!(bytes, 8);
        b.stop("user").unwrap();
    }
    let mut vol = Volume::open(&f.image, PASS).unwrap();
    let ino = vol.resolve("/wo/keep.txt").unwrap();
    assert_eq!(vol.read_file(ino).unwrap(), b"updated\n");
}

#[test]
fn symlinks_are_refused_and_hidden() {
    let f = fixture("agent-symlink");
    {
        let mut vol = Volume::open_rw(&f.image, PASS).unwrap();
        let root = vol.resolve("/").unwrap();
        vol.symlink(root, "link", "hello.txt").unwrap();
    }
    let mut p = Policy::new();
    p.set_rule("/", Granularity::Rw, false).unwrap();
    save_policy(&f, &p);
    let mut b = open_broker(&f, Limits::default(), Duration::from_secs(60)).unwrap();

    let reply = b
        .handle(&ToolCall::List {
            path: "/".to_string(),
        })
        .unwrap();
    let Reply::List { entries, .. } = reply else {
        panic!("expected list reply");
    };
    assert!(entries.iter().all(|e| e.name != "link"));

    assert_eq!(
        reason_of(
            b.handle(&ToolCall::Stat {
                path: "/link".to_string()
            })
            .unwrap_err()
        ),
        DenyReason::Symlink
    );
    assert_eq!(
        reason_of(
            b.handle(&ToolCall::Read {
                path: "/link".to_string(),
                offset: 0,
                limit: None,
            })
            .unwrap_err()
        ),
        DenyReason::Symlink
    );
    assert_eq!(
        reason_of(b.handle(&write_call("/link", "overwrite")).unwrap_err()),
        DenyReason::Symlink
    );
}

#[test]
fn quotas_and_request_validation() {
    let f = fixture("agent-quota");
    save_policy(&f, &default_policy());
    let limits = Limits {
        max_read_chunk: 8,
        max_read_session: 10,
        max_write: 16,
    };
    let mut b = open_broker(&f, limits, Duration::from_secs(60)).unwrap();

    // 单次读上限。
    assert_eq!(
        reason_of(
            b.handle(&ToolCall::Read {
                path: "/hello.txt".to_string(),
                offset: 0,
                limit: Some(9),
            })
            .unwrap_err()
        ),
        DenyReason::TooLarge
    );

    // 分页读：第一次 8 字节，第二次 4 字节会超过会话累计 10。
    let reply = b
        .handle(&ToolCall::Read {
            path: "/hello.txt".to_string(),
            offset: 0,
            limit: Some(8),
        })
        .unwrap();
    let Reply::Read {
        bytes,
        eof,
        content,
        ..
    } = reply
    else {
        panic!("expected read reply");
    };
    assert_eq!(bytes, 8);
    assert!(!eof);
    assert_eq!(content, "hello ag");

    assert_eq!(
        reason_of(
            b.handle(&ToolCall::Read {
                path: "/hello.txt".to_string(),
                offset: 8,
                limit: Some(8),
            })
            .unwrap_err()
        ),
        DenyReason::QuotaExceeded
    );

    // 越过文件尾不算配额。
    let reply = b
        .handle(&ToolCall::Read {
            path: "/hello.txt".to_string(),
            offset: 100,
            limit: Some(0),
        })
        .unwrap();
    let Reply::Read { bytes, eof, .. } = reply else {
        panic!("expected read reply");
    };
    assert_eq!(bytes, 0);
    assert!(eof);

    // 写上限与编码校验。
    assert_eq!(
        reason_of(
            b.handle(&write_call("/rw/big.txt", &"x".repeat(17)))
                .unwrap_err()
        ),
        DenyReason::TooLarge
    );
    let reply = b
        .handle(&ToolCall::Write {
            path: "/rw/bin".to_string(),
            content: "aGk=".to_string(),
            encoding: "base64".to_string(),
        })
        .unwrap();
    let Reply::Write { bytes, .. } = reply else {
        panic!("expected write reply");
    };
    assert_eq!(bytes, 2);
    assert_eq!(
        reason_of(
            b.handle(&ToolCall::Write {
                path: "/rw/bad".to_string(),
                content: "!!!".to_string(),
                encoding: "base64".to_string(),
            })
            .unwrap_err()
        ),
        DenyReason::InvalidRequest
    );
    assert_eq!(
        reason_of(
            b.handle(&ToolCall::Write {
                path: "/rw/bad".to_string(),
                content: "abc".to_string(),
                encoding: "utf16".to_string(),
            })
            .unwrap_err()
        ),
        DenyReason::InvalidRequest
    );
    assert_eq!(
        reason_of(b.handle(&write_call("/", "x")).unwrap_err()),
        DenyReason::IsDirectory
    );
    assert_eq!(
        reason_of(b.handle(&write_call("/wo/missing/x", "x")).unwrap_err()),
        DenyReason::NotFound
    );

    // 读回 base64 写出的文件，内容按 utf8 返回。
    let reply = b
        .handle(&ToolCall::Read {
            path: "/rw/bin".to_string(),
            offset: 0,
            limit: Some(2),
        })
        .unwrap();
    let Reply::Read { content, .. } = reply else {
        panic!("expected read reply");
    };
    assert_eq!(content, "hi");
}

#[test]
fn ttl_expiry_denies_and_logs() {
    let f = fixture("agent-ttl");
    save_policy(&f, &default_policy());
    let mut b = open_broker(&f, Limits::default(), Duration::from_millis(5)).unwrap();
    assert!(!b.is_expired());
    std::thread::sleep(Duration::from_millis(20));
    assert!(b.is_expired());
    assert_eq!(
        reason_of(
            b.handle(&ToolCall::Stat {
                path: "/hello.txt".to_string()
            })
            .unwrap_err()
        ),
        DenyReason::Expired
    );
    b.stop("expired").unwrap();
    drop(b);
    let vol = Volume::open(&f.image, PASS).unwrap();
    let report = audit::verify(&vol, &f.dir).unwrap();
    assert_eq!(report.events, 3);
    let text = std::fs::read_to_string(store::audit_path(&f.dir, &vol.image_uuid)).unwrap();
    assert!(text.contains("\"reason\":\"expired\""));
    assert!(text.contains("\"reason\":\"session_end\"") || text.contains("session_end"));
}

#[test]
fn same_image_is_locked_to_one_broker() {
    let f = fixture("agent-lock");
    save_policy(&f, &default_policy());
    let mut first = open_broker(&f, Limits::default(), Duration::from_secs(60)).unwrap();
    match open_broker(&f, Limits::default(), Duration::from_secs(60)) {
        Err(AgentError::Locked(_)) => {}
        Err(other) => panic!("expected Locked, got {other:?}"),
        Ok(_) => panic!("second broker on the same image must be refused"),
    }
    first.stop("user").unwrap();
    drop(first);
    let mut again = open_broker(&f, Limits::default(), Duration::from_secs(60)).unwrap();
    again.stop("user").unwrap();
}

#[test]
fn audit_detects_tamper_truncation_and_missing_anchor() {
    let f = fixture("agent-audit");
    save_policy(&f, &default_policy());
    {
        let mut b = open_broker(&f, Limits::default(), Duration::from_secs(60)).unwrap();
        b.handle(&ToolCall::Stat {
            path: "/hello.txt".to_string(),
        })
        .unwrap();
        b.handle(&write_call("/ro/x.txt", "no")).unwrap_err();
        b.stop("user").unwrap();
    }
    let vol = Volume::open(&f.image, PASS).unwrap();
    let log_path = store::audit_path(&f.dir, &vol.image_uuid);
    let anchor_path = store::anchor_path(&f.dir, &vol.image_uuid);
    let original = std::fs::read_to_string(&log_path).unwrap();

    let report = audit::verify(&vol, &f.dir).unwrap();
    assert_eq!(report.events, 4);
    assert_eq!(report.last_seq, 4);

    // 改一行里的字节数 -> MAC 校验失败。
    let tampered = original.replacen("\"bytes\":0", "\"bytes\":1", 1);
    assert_ne!(tampered, original);
    std::fs::write(&log_path, tampered).unwrap();
    assert!(matches!(
        audit::verify(&vol, &f.dir),
        Err(AgentError::Audit(_))
    ));

    // 删掉最后一行 -> 链本身自洽，但锚点对不上。
    let lines: Vec<&str> = original.lines().collect();
    let truncated: String = lines[..lines.len() - 1]
        .iter()
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&log_path, &truncated).unwrap();
    assert!(matches!(
        audit::verify(&vol, &f.dir),
        Err(AgentError::Audit(_))
    ));

    // 恢复日志、删锚点 -> 拒绝。
    std::fs::write(&log_path, &original).unwrap();
    assert!(audit::verify(&vol, &f.dir).is_ok());
    std::fs::remove_file(&anchor_path).unwrap();
    assert!(matches!(
        audit::verify(&vol, &f.dir),
        Err(AgentError::Audit(_))
    ));

    // 锚点在、日志没了 -> 拒绝。
    std::fs::write(&anchor_path, b"x").unwrap();
    std::fs::remove_file(&log_path).unwrap();
    assert!(matches!(
        audit::verify(&vol, &f.dir),
        Err(AgentError::Invalid(_))
    ));
}

struct ChildGuard(Option<std::process::Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[test]
fn cli_tree_and_serve_roundtrip() {
    let f = fixture("agent-cli");
    save_policy(&f, &default_policy());
    let pass_file = f.dir.parent().unwrap().join("pass.txt");
    std::fs::write(&pass_file, PASS).unwrap();
    let bin = env!("CARGO_BIN_EXE_qzsfs-agent");

    // tree
    let out = Command::new(bin)
        .arg("tree")
        .arg(&f.image)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .env("QZFILE_AGENT_DIR", &f.dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tree: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(tree["policy"]["rules"]["/rw"]["granularity"], "rw");
    let entries = tree["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["path"] == "/hello.txt"));
    assert!(entries.iter().any(|e| e["path"] == "/wo/keep.txt"));

    // serve
    let sessions = f.dir.parent().unwrap().join("sessions");
    let mut child = Command::new(bin)
        .arg("serve")
        .arg(&f.image)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .arg("--ttl-minutes")
        .arg("1")
        .env("QZFILE_AGENT_DIR", &f.dir)
        .env("QZSFS_SESSION_DIR", &sessions)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let ready: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(ready["ev"], "ready");
    let socket = ready["socket"].as_str().unwrap().to_string();
    let mut guard = ChildGuard(Some(child));

    let info = qzsfs_control::SessionInfo {
        protocol: qzsfs_control::PROTOCOL,
        session: ready["session"].as_str().unwrap().to_string(),
        image: f.image.display().to_string(),
        mountpoint: String::new(),
        rw: true,
        pid: ready["pid"].as_u64().unwrap() as u32,
        socket,
        started_at: 0,
    };
    let call = |req: &WireRequest| -> WireResponse {
        let mut conn = qzsfs_control::connect(&info).unwrap();
        conn.send_json(req).unwrap();
        conn.recv_json().unwrap().unwrap()
    };

    let resp = call(&WireRequest::Ping);
    assert!(resp.ok);

    let resp = call(&WireRequest::List {
        path: "/".to_string(),
    });
    assert!(resp.ok);
    let Some(Reply::List { entries, .. }) = resp.reply else {
        panic!("expected list reply");
    };
    assert!(entries.iter().any(|e| e.name == "hello.txt"));
    assert!(entries.iter().all(|e| e.name != "wo"));

    let resp = call(&WireRequest::Write {
        path: "/ro/denied.txt".to_string(),
        content: "no".to_string(),
        encoding: "text".to_string(),
    });
    assert!(!resp.ok);
    assert_eq!(resp.reason.as_deref(), Some("read_only"));

    let stop = |bin: &str, session: &str| -> std::process::Output {
        Command::new(bin)
            .arg("stop")
            .arg("--session")
            .arg(session)
            .env("QZSFS_SESSION_DIR", &sessions)
            .output()
            .unwrap()
    };
    let out = stop(bin, ready["session"].as_str().unwrap());
    assert!(
        out.status.success(),
        "stop failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut child = guard.0.take().unwrap();
    let status = child.wait().unwrap();
    assert!(status.success());

    // audit verify
    let out = Command::new(bin)
        .arg("audit")
        .arg("verify")
        .arg(&f.image)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .env("QZFILE_AGENT_DIR", &f.dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "audit verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("audit ok: 4 events"), "{text}");
}

#[test]
fn cli_policy_show_and_set_roundtrip() {
    let f = fixture("agent-cli-policy");
    let pass_file = f.dir.parent().unwrap().join("pass.txt");
    std::fs::write(&pass_file, PASS).unwrap();
    let bin = env!("CARGO_BIN_EXE_qzsfs-agent");

    // 还没有策略：show 返回空策略，而不是报错。
    let out = Command::new(bin)
        .args(["policy", "show"])
        .arg(&f.image)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .env("QZFILE_AGENT_DIR", &f.dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let empty: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(empty["rules"], serde_json::json!({}));

    // set 写入封存策略，show 读回。
    let policy_file = f.dir.parent().unwrap().join("policy.json");
    std::fs::write(
        &policy_file,
        br#"{"version":1,"rules":{"/docs":{"granularity":"read","allow_overwrite":false},"/outbox":{"granularity":"write_only","allow_overwrite":true}}}"#,
    )
    .unwrap();
    let out = Command::new(bin)
        .args(["policy", "set"])
        .arg(&f.image)
        .arg("--policy-file")
        .arg(&policy_file)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .env("QZFILE_AGENT_DIR", &f.dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin)
        .args(["policy", "show"])
        .arg(&f.image)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .env("QZFILE_AGENT_DIR", &f.dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    let got: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(got["rules"]["/docs"]["granularity"], "read");
    assert_eq!(got["rules"]["/outbox"]["granularity"], "write_only");
    assert_eq!(got["rules"]["/outbox"]["allow_overwrite"], true);

    // 文件里不是明文路径。
    let vol = Volume::open(&f.image, PASS).unwrap();
    let raw = std::fs::read(store::policy_path(&f.dir, &vol.image_uuid)).unwrap();
    assert!(!raw.windows(b"/docs".len()).any(|w| w == b"/docs"));

    // 坏策略文件被拒且不覆盖旧策略。
    let bad_file = f.dir.parent().unwrap().join("bad-policy.json");
    std::fs::write(
        &bad_file,
        b"{\"rules\":{\"no-slash\":{\"granularity\":\"read\"}}}",
    )
    .unwrap();
    let out = Command::new(bin)
        .args(["policy", "set"])
        .arg(&f.image)
        .arg("--policy-file")
        .arg(&bad_file)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .env("QZFILE_AGENT_DIR", &f.dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let vol = Volume::open(&f.image, PASS).unwrap();
    assert_eq!(
        qzsfs_agent::policy::Policy::load(&vol, &f.dir)
            .unwrap()
            .rules
            .len(),
        2
    );
}

#[test]
fn cli_missing_policy_reports_clear_error() {
    let f = fixture("agent-cli-nopolicy");
    let pass_file = f.dir.parent().unwrap().join("pass.txt");
    std::fs::write(&pass_file, PASS).unwrap();
    let bin = env!("CARGO_BIN_EXE_qzsfs-agent");
    let out = Command::new(bin)
        .arg("serve")
        .arg(&f.image)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .env("QZFILE_AGENT_DIR", &f.dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("configure agent access"), "{err}");
}
