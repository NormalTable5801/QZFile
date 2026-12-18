// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! M3 验收：假 MCP 客户端经 stdio 桥跑通 initialize / tools/list / tools/call、
//! 读文档、写 outbox、未开放路径被拒，以及 broker 不在时的错误映射。

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};

use qzsfs_agent::policy::{Granularity, Policy};
use qzsfs_agent::{audit, session, store};
use qzsfs_core::Volume;
use qzsfs_mkfs::{ImageSpec, TestFile, build};
use qzsfs_testkit::Scratch;
use serde_json::{Value, json};

const PASS: &[u8] = b"agent-pass";
const DOC_TEXT: &str = "hello from docs\n";

struct Fixture {
    _keep: Scratch,
    image: PathBuf,
    agent_dir: PathBuf,
    sessions: PathBuf,
    pass_file: PathBuf,
}

fn fixture(tag: &str) -> Fixture {
    #[cfg(unix)]
    let keep = Scratch::short_dir(tag);
    #[cfg(not(unix))]
    let keep = Scratch::dir(tag);
    let root = keep.dir_path().to_path_buf();
    let image = root.join("vol.img");
    let agent_dir = root.join("agent");
    let sessions = root.join("sessions");
    let pass_file = root.join("pass.txt");
    let spec = ImageSpec {
        passphrase: PASS.to_vec(),
        files: vec![TestFile::new("hello.txt", b"hi\n".to_vec())],
        ..ImageSpec::empty_64mib()
    };
    build(&image, &spec).unwrap();
    {
        let mut vol = Volume::open_rw(&image, PASS).unwrap();
        let root_ino = vol.resolve("/").unwrap();
        for d in ["docs", "outbox", "secret"] {
            vol.mkdir(root_ino, d).unwrap();
        }
        let docs = vol.resolve("/docs").unwrap();
        vol.put_file(docs, "readme.txt", DOC_TEXT.as_bytes())
            .unwrap();
        let secret = vol.resolve("/secret").unwrap();
        vol.put_file(secret, "plan.txt", b"top secret\n").unwrap();
    }
    let mut policy = Policy::new();
    policy.set_rule("/docs", Granularity::Read, false).unwrap();
    policy
        .set_rule("/outbox", Granularity::WriteOnly, false)
        .unwrap();
    let vol = Volume::open(&image, PASS).unwrap();
    policy.save(&vol, &agent_dir).unwrap();
    std::fs::write(&pass_file, PASS).unwrap();
    std::fs::create_dir_all(&agent_dir).unwrap();
    Fixture {
        _keep: keep,
        image,
        agent_dir,
        sessions,
        pass_file,
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

struct McpClient {
    child: ChildGuard,
    stdin: Option<ChildStdin>,
    lines: BufReader<std::process::ChildStdout>,
}

impl McpClient {
    fn spawn(sessions: &std::path::Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_qzsfs-agent"))
            .arg("mcp")
            .env("QZSFS_SESSION_DIR", sessions)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        Self {
            child: ChildGuard(Some(child)),
            stdin,
            lines: BufReader::new(stdout),
        }
    }

    fn send_raw(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    fn send(&mut self, msg: &Value) {
        self.send_raw(&serde_json::to_string(msg).unwrap());
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        self.lines.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "bridge closed stdout unexpectedly");
        serde_json::from_str(line.trim()).unwrap()
    }
}

fn tool_text(resp: &Value) -> (String, bool) {
    let result = &resp["result"];
    assert!(result.is_object(), "expected a tool result: {resp}");
    let is_error = result["isError"].as_bool().unwrap();
    let text = result["content"][0]["text"].as_str().unwrap().to_string();
    (text, is_error)
}

fn call(mcp: &mut McpClient, id: u64, name: &str, arguments: Value) -> (String, bool) {
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    }));
    let resp = mcp.recv();
    assert_eq!(resp["id"], id);
    tool_text(&resp)
}

#[test]
fn mcp_stdio_bridges_to_running_broker() {
    let f = fixture("agent-mcp-e2e");
    let bin = env!("CARGO_BIN_EXE_qzsfs-agent");

    let mut serve = Command::new(bin)
        .arg("serve")
        .arg(&f.image)
        .arg("--passphrase-file")
        .arg(&f.pass_file)
        .arg("--ttl-minutes")
        .arg("1")
        .env("QZFILE_AGENT_DIR", &f.agent_dir)
        .env("QZSFS_SESSION_DIR", &f.sessions)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut serve_out = BufReader::new(serve.stdout.take().unwrap());
    let mut ready_line = String::new();
    serve_out.read_line(&mut ready_line).unwrap();
    let ready: Value = serde_json::from_str(ready_line.trim()).unwrap();
    assert_eq!(ready["ev"], "ready");
    let ready_socket = ready["socket"].as_str().unwrap().to_string();
    let serve_session = ready["session"].as_str().unwrap().to_string();
    let mut serve_guard = ChildGuard(Some(serve));

    // 会话登记可被发现。
    let found = session::discover(&f.sessions, None);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].session, serve_session);
    assert_eq!(found[0].socket, ready_socket);
    assert_eq!(session::discover(&f.sessions, Some("no-such")).len(), 0);

    let mut mcp = McpClient::spawn(&f.sessions);

    // initialize
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "fake-client", "version": "0" }
        }
    }));
    let resp = mcp.recv();
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(resp["result"]["serverInfo"]["name"], "qzsfs-agent");
    assert!(resp["result"]["capabilities"]["tools"].is_object());

    // initialized 通知不回包；紧接着的 ping 是第一帧响应。
    mcp.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    mcp.send(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }));
    let resp = mcp.recv();
    assert_eq!(resp["id"], 2);
    assert_eq!(resp["result"], json!({}));

    // tools/list：四个固定工具名。
    mcp.send(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }));
    let resp = mcp.recv();
    let names: Vec<&str> = resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["vault_list", "vault_stat", "vault_read", "vault_write"]
    );
    for tool in resp["result"]["tools"].as_array().unwrap() {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert!(tool["inputSchema"]["properties"]["path"].is_object());
    }

    // 读目录
    let (text, is_error) = call(&mut mcp, 4, "vault_list", json!({ "path": "/docs" }));
    assert!(!is_error, "{text}");
    let list: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(list["reply"], "list");
    assert_eq!(list["entries"].as_array().unwrap().len(), 1);
    assert_eq!(list["entries"][0]["name"], "readme.txt");

    // 读文档
    let (text, is_error) = call(
        &mut mcp,
        5,
        "vault_read",
        json!({ "path": "/docs/readme.txt" }),
    );
    assert!(!is_error, "{text}");
    let read: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(read["reply"], "read");
    assert_eq!(read["encoding"], "utf8");
    assert_eq!(read["content"], DOC_TEXT);
    assert_eq!(read["eof"], true);

    // stat
    let (text, is_error) = call(
        &mut mcp,
        6,
        "vault_stat",
        json!({ "path": "/docs/readme.txt" }),
    );
    assert!(!is_error, "{text}");
    let stat: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(stat["kind"], "file");
    assert_eq!(stat["size"], DOC_TEXT.len());

    // 写 outbox（新建）
    let note = "written by mcp\n";
    let (text, is_error) = call(
        &mut mcp,
        7,
        "vault_write",
        json!({ "path": "/outbox/note.txt", "content": note }),
    );
    assert!(!is_error, "{text}");
    let write: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(write["reply"], "write");
    assert_eq!(write["created"], true);
    assert_eq!(write["bytes"], note.len());

    // 写 outbox（覆盖被拒：默认只写不覆盖）
    let (text, is_error) = call(
        &mut mcp,
        8,
        "vault_write",
        json!({ "path": "/outbox/note.txt", "content": "again" }),
    );
    assert!(is_error);
    assert!(text.contains("overwrite_denied"), "{text}");

    // base64 写入
    let (text, is_error) = call(
        &mut mcp,
        9,
        "vault_write",
        json!({ "path": "/outbox/bin.dat", "content": "aGk=", "encoding": "base64" }),
    );
    assert!(!is_error, "{text}");
    let write: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(write["bytes"], 2);

    // 只写目录不可读
    let (text, is_error) = call(
        &mut mcp,
        10,
        "vault_read",
        json!({ "path": "/outbox/note.txt" }),
    );
    assert!(is_error);
    assert!(text.contains("write_only"), "{text}");

    // 未开放路径被拒（根没有规则，/secret 无规则）
    let (text, is_error) = call(
        &mut mcp,
        11,
        "vault_read",
        json!({ "path": "/secret/plan.txt" }),
    );
    assert!(is_error);
    assert!(text.contains("not_open"), "{text}");
    assert!(!text.contains("top secret"), "{text}");
    let (text, is_error) = call(&mut mcp, 12, "vault_stat", json!({ "path": "/secret" }));
    assert!(is_error);
    assert!(text.contains("not_open"), "{text}");

    // 参数/工具错误 -> result.isError=true
    let (text, is_error) = call(&mut mcp, 13, "no_such_tool", json!({}));
    assert!(is_error);
    assert!(text.contains("invalid_request"), "{text}");
    let (text, is_error) = call(&mut mcp, 14, "vault_read", json!({}));
    assert!(is_error);
    assert!(text.contains("invalid_request"), "{text}");
    let (text, is_error) = call(
        &mut mcp,
        15,
        "vault_read",
        json!({ "path": "/docs/readme.txt", "offset": -1 }),
    );
    assert!(is_error);
    assert!(text.contains("invalid_request"), "{text}");

    // 未知 method -> JSON-RPC error
    mcp.send(&json!({ "jsonrpc": "2.0", "id": 16, "method": "no/such_method" }));
    let resp = mcp.recv();
    assert_eq!(resp["error"]["code"], -32601);
    assert_eq!(resp["id"], 16);

    // 坏 JSON -> JSON-RPC error，id null
    mcp.send_raw("{not json");
    let resp = mcp.recv();
    assert_eq!(resp["error"]["code"], -32700);
    assert!(resp["id"].is_null());

    // 停掉 broker：桥的下一次调用返回 session_ended。
    let info = qzsfs_control::SessionInfo {
        protocol: qzsfs_control::PROTOCOL,
        session: serve_session.clone(),
        image: f.image.display().to_string(),
        mountpoint: String::new(),
        rw: true,
        pid: ready["pid"].as_u64().unwrap() as u32,
        socket: ready_socket.clone(),
        started_at: 0,
    };
    let mut conn = qzsfs_control::connect(&info).unwrap();
    conn.send_json(&qzsfs_agent::broker::WireRequest::Stop)
        .unwrap();
    let stop_resp: qzsfs_agent::broker::WireResponse = conn.recv_json().unwrap().unwrap();
    assert!(stop_resp.ok);
    drop(conn);
    let status = serve_guard.0.take().unwrap().wait().unwrap();
    assert!(status.success());

    let (text, is_error) = call(&mut mcp, 17, "vault_list", json!({ "path": "/docs" }));
    assert!(is_error);
    assert!(text.contains("session_ended"), "{text}");

    // 关掉桥的 stdin，进程应干净退出。
    drop(mcp.stdin.take());
    let status = mcp.child.0.take().unwrap().wait().unwrap();
    assert!(status.success());

    // 会话登记与 socket 文件已清理。
    assert!(session::discover(&f.sessions, None).is_empty());

    // 数据真的落盘了，审计链也能独立校验。
    let mut vol = Volume::open(&f.image, PASS).unwrap();
    let ino = vol.resolve("/outbox/note.txt").unwrap();
    assert_eq!(vol.read_file(ino).unwrap(), note.as_bytes());
    let ino = vol.resolve("/outbox/bin.dat").unwrap();
    assert_eq!(vol.read_file(ino).unwrap(), b"hi");
    let report = audit::verify(&vol, &f.agent_dir).unwrap();
    assert_eq!(report.events, report.last_seq);
    assert_eq!(report.events, 11);
    let log = std::fs::read_to_string(store::audit_path(&f.agent_dir, &vol.image_uuid)).unwrap();
    assert!(log.contains("\"op\":\"session_start\""));
    assert!(log.contains("\"op\":\"session_end\""));
    assert!(log.contains("\"reason\":\"not_open\""));
    assert!(log.contains("\"path\":\"/secret/plan.txt\""));
}

#[test]
fn mcp_without_broker_reports_session_ended() {
    let keep = Scratch::dir("agent-mcp-nobroker");
    let sessions = keep.dir_path().join("empty-sessions");
    let mut mcp = McpClient::spawn(&sessions);

    mcp.send(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }));
    let resp = mcp.recv();
    assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(resp["result"]["serverInfo"]["name"], "qzsfs-agent");

    mcp.send(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }));
    let resp = mcp.recv();
    assert_eq!(resp["result"]["tools"].as_array().unwrap().len(), 4);

    let (text, is_error) = call(&mut mcp, 3, "vault_list", json!({ "path": "/" }));
    assert!(is_error);
    assert!(text.contains("session_ended"), "{text}");
    assert!(text.contains("not running"), "{text}");

    drop(mcp.stdin.take());
    let status = mcp.child.0.take().unwrap().wait().unwrap();
    assert!(status.success());
}

#[test]
fn session_discovery_orders_newest_first_and_skips_bad_files() {
    let keep = Scratch::dir("agent-mcp-discover");
    let dir = keep.dir_path();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("broken.agent.json"), b"{not json").unwrap();
    std::fs::write(dir.join("mount.json"), b"{\"protocol\":1}").unwrap();
    for (name, started, pid) in [("old", 10, 1), ("new", 30, 2), ("mid", 20, 3)] {
        session::write_session(
            dir,
            &session::AgentSession {
                session: name.to_string(),
                socket: format!("/tmp/{name}.sock"),
                pid,
                image_uuid: "00".to_string(),
                started_at: started,
            },
        )
        .unwrap();
    }
    let all = session::discover(dir, None);
    let names: Vec<&str> = all.iter().map(|s| s.session.as_str()).collect();
    assert_eq!(names, vec!["new", "mid", "old"]);
    assert_eq!(session::discover(dir, Some("mid")).len(), 1);
    session::remove_session(dir, "mid");
    assert_eq!(session::discover(dir, None).len(), 2);
    // 不误伤控制通道的挂载会话文件。
    assert!(dir.join("mount.json").exists());
}
