// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs-agent` 命令行：`serve`（broker 常驻）、`tree`（策略编辑用的目录树）、
//! `audit verify`（校验审计链）。

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use qzsfs_agent::broker::{Broker, Limits, WireRequest, WireResponse};
use qzsfs_agent::policy::DenyReason;
use qzsfs_agent::session::{self as agent_session, AgentSession};
use qzsfs_agent::{AgentError, audit, mcp, store};
use qzsfs_control::Listener;
use qzsfs_core::Volume;
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "qzsfs-agent",
    version,
    about = "QZFS agent broker: policy, audit, and tools"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the policy-enforcing broker until stop, TTL expiry, or termination.
    Serve(ServeArgs),
    /// Stop the running broker cleanly and lock the vault.
    Stop(StopArgs),
    /// Run the MCP stdio bridge that forwards tool calls to the broker.
    Mcp(McpArgs),
    /// Print the volume tree as JSON for policy editing.
    Tree(TreeArgs),
    /// Verify the audit log against its MAC chain and anchor.
    Audit {
        #[command(subcommand)]
        command: AuditCmd,
    },
    /// Show or replace the sealed per-path access policy.
    Policy {
        #[command(subcommand)]
        command: PolicyCmd,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Print the policy as JSON (an empty policy if none is saved yet).
    Show(PassArgs),
    /// Replace the policy with the JSON in --policy-file.
    Set(PolicySetArgs),
}

#[derive(clap::Args)]
struct PolicySetArgs {
    #[command(flatten)]
    pass: PassArgs,
    /// JSON file with {"version":1,"rules":{...}}.
    #[arg(long = "policy-file", value_name = "FILE")]
    policy_file: PathBuf,
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Check every audit line and the sealed anchor.
    Verify(PassArgs),
}

#[derive(clap::Args, Clone)]
struct PassArgs {
    /// Image file path.
    image: PathBuf,
    /// Read the passphrase from a file (trailing CR/LF stripped).
    #[arg(long = "passphrase-file", value_name = "FILE")]
    pass_file: Option<PathBuf>,
    /// Read one passphrase frame from an inherited fd (0 is stdin, the GUI pipe).
    #[arg(long = "passphrase-fd", value_name = "N")]
    pass_fd: Option<i32>,
}

#[derive(clap::Args)]
struct ServeArgs {
    #[command(flatten)]
    pass: PassArgs,
    /// Session lifetime in minutes.
    #[arg(long = "ttl-minutes", value_name = "MINUTES", default_value_t = 30)]
    ttl_minutes: u64,
    /// Session-wide read budget in bytes.
    #[arg(long = "max-read-bytes", value_name = "BYTES", default_value_t = qzsfs_agent::broker::DEFAULT_MAX_READ_SESSION)]
    max_read_bytes: u64,
    /// Per-call read cap in bytes.
    #[arg(long = "max-read-chunk", value_name = "BYTES", default_value_t = qzsfs_agent::broker::DEFAULT_MAX_READ_CHUNK)]
    max_read_chunk: u64,
    /// Per-call write cap in bytes.
    #[arg(long = "max-write-bytes", value_name = "BYTES", default_value_t = qzsfs_agent::broker::DEFAULT_MAX_WRITE)]
    max_write_bytes: u64,
}

#[derive(clap::Args)]
struct McpArgs {
    /// Explicit broker socket/pipe path (default: discover the running session).
    #[arg(long, value_name = "PATH")]
    socket: Option<String>,
    /// Only talk to the broker session with this id.
    #[arg(long, value_name = "ID")]
    session: Option<String>,
}

#[derive(clap::Args)]
struct StopArgs {
    /// Explicit broker socket/pipe path (default: discover the running session).
    #[arg(long, value_name = "PATH")]
    socket: Option<String>,
    /// Only stop the broker session with this id.
    #[arg(long, value_name = "ID")]
    session: Option<String>,
}

#[derive(clap::Args)]
struct TreeArgs {
    #[command(flatten)]
    pass: PassArgs,
    /// Maximum entries to list.
    #[arg(long, default_value_t = 20_000)]
    limit: usize,
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let code = match cli.command {
        Cmd::Serve(a) => serve_cmd(a),
        Cmd::Stop(a) => stop_cmd(a),
        Cmd::Mcp(a) => mcp_cmd(a),
        Cmd::Tree(a) => tree_cmd(a),
        Cmd::Audit {
            command: AuditCmd::Verify(a),
        } => verify_cmd(a),
        Cmd::Policy { command } => policy_cmd(command),
    };
    std::process::ExitCode::from(code)
}

fn exit_for(e: &AgentError) -> u8 {
    match e {
        AgentError::Locked(_) => 7,
        AgentError::Invalid(_) => 1,
        AgentError::Io(_) => 2,
        AgentError::Core(m) => m.exit_code(),
        AgentError::Crypto(_) | AgentError::Audit(_) => 3,
    }
}

fn read_pass(a: &PassArgs) -> Result<Vec<u8>, u8> {
    if let Some(path) = &a.pass_file {
        let mut raw = std::fs::read(path).map_err(|e| {
            eprintln!("reading the passphrase file failed: {e}");
            2u8
        })?;
        while raw.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            raw.pop();
        }
        return Ok(raw);
    }
    if let Some(fd) = a.pass_fd {
        if fd < 0 {
            eprintln!("--passphrase-fd must not be negative: {fd}");
            return Err(1);
        }
        if fd == 0 {
            return qzsfs_format::pass_frame::read_frame(&mut std::io::stdin()).map_err(|e| {
                eprintln!("reading the passphrase from stdin failed: {e}");
                2
            });
        }
        #[cfg(unix)]
        {
            let path = format!("/proc/self/fd/{fd}");
            let mut f = std::fs::File::open(&path).map_err(|e| {
                eprintln!("cannot open --passphrase-fd={fd} ({path}): {e}");
                2u8
            })?;
            return qzsfs_format::pass_frame::read_frame(&mut f).map_err(|e| {
                eprintln!("reading the passphrase from fd {fd} failed: {e}");
                2
            });
        }
        #[cfg(windows)]
        {
            eprintln!("--passphrase-fd={fd}: only 0 (stdin) is supported on Windows");
            return Err(2);
        }
    }
    match std::env::var_os("QZSFS_PASSPHRASE") {
        Some(p) => Ok(p.to_string_lossy().into_owned().into_bytes()),
        None => {
            eprintln!(
                "this command needs the passphrase: pass --passphrase-file, --passphrase-fd=0, or set QZSFS_PASSPHRASE"
            );
            Err(1)
        }
    }
}

fn serve_cmd(a: ServeArgs) -> u8 {
    let pass = match read_pass(&a.pass) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let dir = match store::agent_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return exit_for(&e);
        }
    };
    let session = format!("agent-{}-{}", std::process::id(), qzsfs_control::now_secs());
    let limits = Limits {
        max_read_chunk: a.max_read_chunk,
        max_read_session: a.max_read_bytes,
        max_write: a.max_write_bytes,
    };
    let ttl = Duration::from_secs(a.ttl_minutes.saturating_mul(60));
    let mut broker = match Broker::open(&a.pass.image, &pass, &dir, limits, ttl, &session) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{e}");
            return exit_for(&e);
        }
    };
    drop(pass);

    let sessions_dir = qzsfs_control::session_dir();
    let _ = qzsfs_control::ensure_dir(&sessions_dir);
    let sock = sessions_dir.join(format!("{session}.sock"));
    let listener = match Listener::bind(&sock) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind agent socket {}: {e}", sock.display());
            let _ = broker.stop("error");
            return 2;
        }
    };
    let ready_socket = listener.path().to_string_lossy().into_owned();
    let info = AgentSession {
        session: session.clone(),
        socket: ready_socket.clone(),
        pid: std::process::id(),
        image_uuid: broker.image_uuid_hex(),
        started_at: qzsfs_control::now_secs(),
    };
    if let Err(e) = agent_session::write_session(&sessions_dir, &info) {
        eprintln!("cannot register the agent session: {e}");
        let _ = broker.stop("error");
        return 2;
    }
    let guard = EndpointGuard {
        dir: sessions_dir,
        session: session.clone(),
        #[cfg(unix)]
        sock_path: sock,
    };
    println!(
        "{}",
        serde_json::json!({
            "ev": "ready",
            "session": session,
            "socket": ready_socket,
            "pid": info.pid,
        })
    );
    let _ = std::io::stdout().flush();

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        loop {
            match listener.accept() {
                Ok(conn) => {
                    if tx.send(conn).is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    });

    let code = loop {
        if broker.is_expired() {
            let _ = broker.stop("expired");
            break 0u8;
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(conn) => {
                if handle_conn(&mut broker, conn) {
                    break 0u8;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break 2u8,
        }
    };
    // 先清钥（drop broker），再删会话登记与 IPC 端点。
    drop(broker);
    drop(guard);
    code
}

/// broker 退出时清掉会话登记与 Unix socket 文件（Windows 管道随句柄消失）。
struct EndpointGuard {
    dir: PathBuf,
    session: String,
    #[cfg(unix)]
    sock_path: PathBuf,
}

impl Drop for EndpointGuard {
    fn drop(&mut self) {
        agent_session::remove_session(&self.dir, &self.session);
        #[cfg(unix)]
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

fn stop_cmd(a: StopArgs) -> u8 {
    let targets: Vec<(String, String)> = if let Some(socket) = a.socket {
        vec![(a.session.unwrap_or_default(), socket)]
    } else {
        let dir = qzsfs_control::session_dir();
        let sessions = agent_session::discover(&dir, a.session.as_deref());
        if sessions.is_empty() {
            eprintln!("agent session is not running");
            return 2;
        }
        sessions
            .into_iter()
            .map(|s| (s.session, s.socket))
            .collect()
    };
    let mut last = String::new();
    for (session, socket) in targets {
        let info = qzsfs_control::SessionInfo {
            protocol: qzsfs_control::PROTOCOL,
            session: session.clone(),
            image: String::new(),
            mountpoint: String::new(),
            rw: false,
            pid: 0,
            socket,
            started_at: 0,
        };
        let mut conn = match qzsfs_control::connect(&info) {
            Ok(conn) => conn,
            Err(e) => {
                last = format!("cannot connect ({e})");
                continue;
            }
        };
        let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
        if conn.send_json(&WireRequest::Stop).is_err() {
            last = "session ended while sending the request".to_string();
            continue;
        }
        match conn.recv_json::<WireResponse>() {
            Ok(Some(resp)) if resp.ok => {
                if session.is_empty() {
                    println!("stopped agent session");
                } else {
                    println!("stopped agent session {session}");
                }
                return 0;
            }
            Ok(Some(resp)) => {
                last = format!(
                    "broker refused to stop: {}",
                    resp.message.or(resp.reason).unwrap_or_default()
                );
            }
            Ok(None) => last = "session ended before the broker replied".to_string(),
            Err(e) => last = format!("session ended while reading the reply ({e})"),
        }
    }
    eprintln!("agent session is not running ({last})");
    2
}

fn mcp_cmd(a: McpArgs) -> u8 {
    let bridge = mcp::Bridge::new(a.socket, a.session);
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    match mcp::run_stdio(&bridge, stdin.lock(), &mut out) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("mcp bridge stopped: {e}");
            2
        }
    }
}

/// Handle one request on a connection; returns `true` when it asked to Stop.
fn handle_conn(broker: &mut Broker, mut conn: qzsfs_control::Conn) -> bool {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
    let req = match conn.recv_json::<WireRequest>() {
        Ok(Some(req)) => req,
        Ok(None) => return false,
        Err(e) => {
            let _ = conn.send_json(&WireResponse::err(
                DenyReason::InvalidRequest,
                format!("bad request: {e}"),
            ));
            return false;
        }
    };
    let (response, stop) = match &req {
        WireRequest::Ping => (WireResponse::ok(), false),
        WireRequest::Stop => {
            let _ = broker.stop("user");
            (WireResponse::ok(), true)
        }
        other => match other.as_tool_call() {
            Some(call) => {
                let response = match broker.handle(&call) {
                    Ok(reply) => WireResponse::reply(reply),
                    Err(e) => WireResponse::from_tool_error(&e),
                };
                (response, false)
            }
            None => (
                WireResponse::err(DenyReason::InvalidRequest, "unknown request"),
                false,
            ),
        },
    };
    let _ = conn.send_json(&response);
    stop
}

#[derive(Serialize)]
struct TreeOut {
    version: u32,
    image_uuid: String,
    entries: Vec<TreeEntry>,
    truncated: bool,
    policy: qzsfs_agent::policy::Policy,
}

#[derive(Serialize)]
struct TreeEntry {
    path: String,
    kind: &'static str,
    size: u64,
}

const MAX_DEPTH: usize = 64;

fn walk(
    vol: &mut Volume,
    dir_ino: u64,
    dir_path: &str,
    depth: usize,
    limit: usize,
    out: &mut Vec<TreeEntry>,
    truncated: &mut bool,
) {
    if depth > MAX_DEPTH {
        *truncated = true;
        return;
    }
    let Ok(entries) = vol.read_dir(dir_ino) else {
        return;
    };
    for e in entries {
        let name = String::from_utf8_lossy(&e.name).into_owned();
        if name == "." || name == ".." {
            continue;
        }
        if out.len() >= limit {
            *truncated = true;
            return;
        }
        let path = if dir_path == "/" {
            format!("/{name}")
        } else {
            format!("{dir_path}/{name}")
        };
        let Ok(node) = vol.read_inode(e.inode) else {
            continue;
        };
        if node.is_symlink() {
            out.push(TreeEntry {
                path,
                kind: "symlink",
                size: node.size,
            });
        } else if node.is_dir() {
            out.push(TreeEntry {
                path: path.clone(),
                kind: "dir",
                size: 0,
            });
            walk(vol, e.inode, &path, depth + 1, limit, out, truncated);
        } else {
            out.push(TreeEntry {
                path,
                kind: "file",
                size: node.size,
            });
        }
    }
}

fn tree_cmd(a: TreeArgs) -> u8 {
    let pass = match read_pass(&a.pass) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let mut vol = match Volume::open(&a.pass.image, &pass) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return e.exit_code();
        }
    };
    let root = match vol.resolve("/") {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{e}");
            return e.exit_code();
        }
    };
    let mut entries = Vec::new();
    let mut truncated = false;
    walk(
        &mut vol,
        root,
        "/",
        0,
        a.limit,
        &mut entries,
        &mut truncated,
    );
    let dir = match store::agent_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return exit_for(&e);
        }
    };
    let policy = match qzsfs_agent::policy::Policy::load_or_default(&vol, &dir) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return exit_for(&e);
        }
    };
    let out = TreeOut {
        version: 1,
        image_uuid: store::hex(&vol.image_uuid),
        entries,
        truncated,
        policy,
    };
    match serde_json::to_string_pretty(&out) {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(e) => {
            eprintln!("serializing the tree failed: {e}");
            2
        }
    }
}

fn policy_cmd(cmd: PolicyCmd) -> u8 {
    match cmd {
        PolicyCmd::Show(pass_args) => {
            let pass = match read_pass(&pass_args) {
                Ok(p) => p,
                Err(code) => return code,
            };
            let vol = match Volume::open(&pass_args.image, &pass) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    return e.exit_code();
                }
            };
            let dir = match store::agent_dir() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("{e}");
                    return exit_for(&e);
                }
            };
            match qzsfs_agent::policy::Policy::load_or_default(&vol, &dir) {
                Ok(policy) => match serde_json::to_string_pretty(&policy) {
                    Ok(text) => {
                        println!("{text}");
                        0
                    }
                    Err(e) => {
                        eprintln!("serializing the policy failed: {e}");
                        2
                    }
                },
                Err(e) => {
                    eprintln!("{e}");
                    exit_for(&e)
                }
            }
        }
        PolicyCmd::Set(set_args) => {
            let pass = match read_pass(&set_args.pass) {
                Ok(p) => p,
                Err(code) => return code,
            };
            let raw = match std::fs::read(&set_args.policy_file) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!(
                        "cannot read policy file {}: {e}",
                        set_args.policy_file.display()
                    );
                    return 2;
                }
            };
            let policy: qzsfs_agent::policy::Policy = match serde_json::from_slice(&raw) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("policy file is not valid policy JSON: {e}");
                    return 1;
                }
            };
            let vol = match Volume::open(&set_args.pass.image, &pass) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    return e.exit_code();
                }
            };
            let dir = match store::agent_dir() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("{e}");
                    return exit_for(&e);
                }
            };
            match policy.save(&vol, &dir) {
                Ok(()) => {
                    println!("policy saved");
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    exit_for(&e)
                }
            }
        }
    }
}

fn verify_cmd(a: PassArgs) -> u8 {
    let pass = match read_pass(&a) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let vol = match Volume::open(&a.image, &pass) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return e.exit_code();
        }
    };
    let dir = match store::agent_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return exit_for(&e);
        }
    };
    match audit::verify(&vol, &dir) {
        Ok(report) => {
            println!(
                "audit ok: {} events, last seq {}",
                report.events, report.last_seq
            );
            0
        }
        Err(e) => {
            eprintln!("audit verification failed: {e}");
            exit_for(&e)
        }
    }
}
