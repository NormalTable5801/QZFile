// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! MCP stdio 桥：只做 JSON-RPC ↔ broker IPC 的转发，不碰卷与密钥。
//!
//! 协议面：`initialize`、`notifications/initialized`、`ping`、`tools/list`、
//! `tools/call`。stdio 每行一条 JSON，日志走 stderr。策略拒绝和参数错误用
//! `result.isError=true` 加原因文本；未知 method、坏 JSON 用 JSON-RPC error。

use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

use crate::broker::{WireRequest, WireResponse};
use crate::session;

/// 客户端没报版本时回退的 MCP 协议版本。
pub const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

pub const TOOL_NAMES: [&str; 4] = ["vault_list", "vault_stat", "vault_read", "vault_write"];

/// 桥的配置：显式 socket，或按会话目录发现正在运行的 broker。
#[derive(Debug, Clone, Default)]
pub struct Bridge {
    /// 显式 broker 地址（`Listener::path()` 的字符串）。
    pub socket: Option<String>,
    /// 只在发现时匹配这个会话 id。
    pub session: Option<String>,
}

impl Bridge {
    #[must_use]
    pub fn new(socket: Option<String>, session: Option<String>) -> Self {
        Self { socket, session }
    }

    fn call(&self, req: &WireRequest) -> Result<WireResponse, String> {
        if let Some(socket) = &self.socket {
            return try_socket(socket, req);
        }
        let dir = qzsfs_control::session_dir();
        let candidates = session::discover(&dir, self.session.as_deref());
        if candidates.is_empty() {
            return Err("agent session is not running; start a vault session in QZFile".into());
        }
        let mut last = String::new();
        for s in candidates {
            match try_socket(&s.socket, req) {
                Ok(resp) => return Ok(resp),
                Err(e) => last = e,
            }
        }
        Err(format!("agent session is not running ({last})"))
    }
}

fn try_socket(socket: &str, req: &WireRequest) -> Result<WireResponse, String> {
    let info = qzsfs_control::SessionInfo {
        protocol: qzsfs_control::PROTOCOL,
        session: String::new(),
        image: String::new(),
        mountpoint: String::new(),
        rw: false,
        pid: 0,
        socket: socket.to_string(),
        started_at: 0,
    };
    let mut conn = qzsfs_control::connect(&info)
        .map_err(|e| format!("agent session is not running: cannot connect ({e})"))?;
    conn.send_json(req)
        .map_err(|e| format!("session ended while sending the request ({e})"))?;
    match conn.recv_json::<WireResponse>() {
        Ok(Some(resp)) => Ok(resp),
        Ok(None) => Err("session ended before the broker replied".into()),
        Err(e) => Err(format!("session ended while reading the reply ({e})")),
    }
}

/// 跑 stdio 主循环：读到 EOF 或 I/O 错误结束。
pub fn run_stdio(
    bridge: &Bridge,
    mut input: impl BufRead,
    output: &mut impl Write,
) -> io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }
        if let Some(resp) = handle_line(bridge, &line) {
            serde_json::to_writer(&mut *output, &resp).map_err(io::Error::other)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}

/// 处理一行：返回要写回的响应；通知与空行返回 `None`。
#[must_use]
pub fn handle_line(bridge: &Bridge, line: &str) -> Option<Value> {
    let msg: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(error_response(
                Value::Null,
                -32700,
                &format!("parse error: {e}"),
            ));
        }
    };
    handle_message(bridge, &msg)
}

/// 处理一条已解析的 JSON-RPC 消息。
#[must_use]
pub fn handle_message(bridge: &Bridge, msg: &Value) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(error_response(Value::Null, -32600, "invalid request"));
    };
    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return has_id.then(|| error_response(id, -32600, "missing method"));
    };
    // 通知（没有 id）不回包；`notifications/initialized` 走到这里就够了。
    if !has_id {
        return None;
    }
    let params = obj.get("params").unwrap_or(&Value::Null);
    match method {
        "initialize" => Some(ok_response(id, initialize_result(params))),
        "ping" => Some(ok_response(id, json!({}))),
        "tools/list" => Some(ok_response(id, json!({ "tools": tool_definitions() }))),
        "tools/call" => Some(ok_response(id, call_tool(bridge, params))),
        other => Some(error_response(
            id,
            -32601,
            &format!("method not found: {other}"),
        )),
    }
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn initialize_result(params: &Value) -> Value {
    let version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "qzsfs-agent", "version": env!("CARGO_PKG_VERSION") }
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "vault_list",
            "description": "List a vault directory. Entries that are not open to the agent, or are symlinks, are omitted.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Absolute path inside the vault, e.g. /docs" }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vault_stat",
            "description": "Return type, size and modification time of a path inside the vault.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Absolute path inside the vault" }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vault_read",
            "description": "Read a file inside the vault. UTF-8 content is returned as text; other content as base64 with encoding noted. Reads are paged; check eof/total_size.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Absolute path inside the vault" },
                    "offset": { "type": "integer", "minimum": 0, "description": "Byte offset to start reading from" },
                    "limit": { "type": "integer", "minimum": 0, "description": "Maximum bytes to read (per-call cap applies)" }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        },
        {
            "name": "vault_write",
            "description": "Create or overwrite a file inside an open directory. Creates no parent directories.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Absolute path inside the vault" },
                    "content": { "type": "string", "description": "File content" },
                    "encoding": {
                        "type": "string",
                        "enum": ["text", "base64"],
                        "description": "Content encoding; defaults to text"
                    }
                },
                "required": ["path", "content"],
                "additionalProperties": false
            }
        }
    ])
}

fn tool_text(text: impl Into<String>, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text.into() }],
        "isError": is_error
    })
}

fn tool_error(reason: &str, message: &str) -> Value {
    tool_text(format!("{reason}: {message}"), true)
}

fn call_tool(bridge: &Bridge, params: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return tool_error("invalid_request", "missing tool name");
    };
    let empty = json!({});
    let args = match params.get("arguments") {
        None | Some(Value::Null) => &empty,
        Some(v) if v.is_object() => v,
        Some(_) => return tool_error("invalid_request", "arguments must be an object"),
    };
    let req = match build_request(name, args) {
        Ok(r) => r,
        Err(msg) => return tool_error("invalid_request", &msg),
    };
    match bridge.call(&req) {
        Ok(resp) if resp.ok => {
            let text = match &resp.reply {
                Some(reply) => serde_json::to_string_pretty(reply).unwrap_or_else(|_| "{}".into()),
                None => "{}".to_string(),
            };
            tool_text(text, false)
        }
        Ok(resp) => tool_error(
            resp.reason.as_deref().unwrap_or("error"),
            resp.message.as_deref().unwrap_or("request was rejected"),
        ),
        Err(msg) => tool_error("session_ended", &msg),
    }
}

fn build_request(name: &str, args: &Value) -> Result<WireRequest, String> {
    match name {
        "vault_list" => Ok(WireRequest::List {
            path: arg_str(args, "path")?,
        }),
        "vault_stat" => Ok(WireRequest::Stat {
            path: arg_str(args, "path")?,
        }),
        "vault_read" => Ok(WireRequest::Read {
            path: arg_str(args, "path")?,
            offset: arg_opt_u64(args, "offset")?.unwrap_or(0),
            limit: arg_opt_u64(args, "limit")?,
        }),
        "vault_write" => Ok(WireRequest::Write {
            path: arg_str(args, "path")?,
            content: arg_str(args, "content")?,
            encoding: match args.get("encoding") {
                None | Some(Value::Null) => "text".to_string(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => return Err("argument \"encoding\" must be a string".into()),
            },
        }),
        other => Err(format!("unknown tool: {other}")),
    }
}

fn arg_str(args: &Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("missing or non-string argument \"{key}\""))
}

fn arg_opt_u64(args: &Value, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("argument \"{key}\" must be a non-negative integer")),
    }
}
