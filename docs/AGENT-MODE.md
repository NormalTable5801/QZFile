# Agent Mode: Three-State Vault and MCP Broker

> Scope: the `qzsfs-agent` broker, the GUI **AI access granularity** panel, and the
> recovery-passphrase flow. This document describes the process model, policy
> semantics, audit format, and the limits of what Agent mode promises.

---

## 1. Three states

A volume is always in exactly one of three states:

| State | Meaning | Who holds the key |
|---|---|---|
| **Locked** | No session is running. Only the plaintext header is readable. | Nobody |
| **Human mode** | `qzsfs mount` exposes the decrypted filesystem at a mount point. | `qzsfs mount` |
| **Agent mode** | `qzsfs-agent serve` unlocks the image through `qzsfs-core` and exposes only the MCP tools. | `qzsfs-agent` broker |

One image can have only one session at a time. The per-image lock lives in the
session directory (`image-<16hex>.lock`); a second `mount` or `serve` on the same
image fails with exit code 7 (`Locked`). Stopping the session drops the `Volume`
(key material is wiped by `ZeroizeOnDrop`), removes the IPC endpoint and the
session registry file, and appends `session_end` to the audit log.

The GUI never links `qzsfs-core` or `qzsfs-crypto` for unlocking and never sees a
passphrase byte. It starts `qzsfs-agent serve` and `qzsfs-unlock` as a pair joined
by an anonymous pipe: the helper writes one framed passphrase to fd 1, the agent
reads it from fd 0. The GUI only handles the public JSON result (`ready` line,
policy, tree, and audit views).

---

## 2. Processes and IPC

```
GUI ──spawn──> qzsfs-agent serve <image> --ttl-minutes N
 │                    ▲
 └──spawn──> qzsfs-unlock ──passphrase frame──┘ (anonymous pipe)

MCP client (Claude Desktop / Cursor) ──stdio──> qzsfs-agent mcp
                                                   │ discovers <session>.agent.json
                                                   ▼
                                           local socket / named pipe
                                           {"cmd":"list|stat|read|write|stop"}
```

- The broker listens on a local endpoint only (Unix socket in the session
  directory, or a Windows named pipe). No network capability exists.
- `qzsfs-agent mcp` is a thin stdio JSON-RPC bridge. It scans the session
  directory for `<session>.agent.json` registrations, tries the newest first,
  and forwards each `tools/call` to the broker. When the broker is gone it answers
  tool calls with `session_ended: ...`.
- `qzsfs-agent serve` prints one `ready` JSON line on stdout
  (`{"ev":"ready","session":...,"socket":...,"image_uuid":...}`).
- The policy is loaded when the session starts and frozen for its lifetime. Saving
  a new policy from the GUI affects the next agent session.

### CLI surface

| Command | Purpose |
|---|---|
| `qzsfs-agent serve <image> --ttl-minutes N` | Start the broker for one image |
| `qzsfs-agent mcp [--socket PATH] [--session ID]` | MCP stdio bridge |
| `qzsfs-agent tree <image>` | Print `{version,image_uuid,entries,truncated,policy}` |
| `qzsfs-agent policy show <image>` | Print the decrypted policy JSON (empty policy if absent) |
| `qzsfs-agent policy set <image> --policy-file <json>` | Validate, then seal the policy |
| `qzsfs-agent audit verify <image>` | Verify the audit HMAC chain and tail anchor |
| `qzsfs slot-add <image>` | Add a recovery passphrase slot (old + new frame) |

All commands that open the image accept `--passphrase-fd`, `--passphrase-file`,
or the environment variable used by the other tools; passphrases are never taken
from a positional argument.

---

## 3. Policy semantics

The policy is a JSON document:

```json
{
  "version": 1,
  "rules": {
    "/contracts": { "granularity": "read", "allow_overwrite": false },
    "/outbox": { "granularity": "write_only", "allow_overwrite": false },
    "/project": { "granularity": "rw", "allow_overwrite": false }
  }
}
```

| Granularity | Allowed operations | Notes |
|---|---|---|
| *(no rule)* | none | Default for every path; `list`/`stat`/`read`/`write` are denied |
| `read` | list, stat, read | Write is denied |
| `write_only` | list (not shown), stat, write | Only valid for directories. Existing content cannot be listed or read; overwriting an existing file requires `allow_overwrite: true` |
| `rw` | list, stat, read, write | Overwrite is allowed |

Rules are inherited from the nearest ancestor; an explicit rule on a child is an
override and the GUI marks it **overrides parent**. Paths are normalized to
lowercase absolute paths; `..` traversal, NUL bytes, and symlinks are refused
(not followed, and symlinks are hidden from listings).

Default limits per session:

| Limit | Default |
|---|---|
| Single read | 256 KiB |
| Cumulative read per session | 8 MiB |
| Single write | 16 MiB |
| Session TTL | 15 / 30 / 60 minutes (GUI default 30) |

When the TTL expires, further tool calls are denied and the broker exits. Every
allowed or denied tool call is audited.

The policy file lives next to the audit log in the host data directory:

- Windows: `%APPDATA%\QZFile\agent\<image_uuid>.policy`
- Linux: `$XDG_DATA_HOME/qzfile/agent/<image_uuid>.policy` or
  `~/.local/share/qzfile/agent/<image_uuid>.policy`
- Override: `QZFILE_AGENT_DIR`

It is encrypted with a key derived from the volume DEK:
`K_policy = HKDF-SHA256(DEK, image_uuid, "qzsfs:v1:agent-policy")`, sealed with
AES-256-GCM.

---

## 4. MCP tools

The bridge exposes four fixed tools:

| Tool | Parameters | Result |
|---|---|---|
| `vault_list` | `path` (default `/`) | Entries visible under the policy |
| `vault_stat` | `path` | Size, kind, existence |
| `vault_read` | `path`, `offset` (default 0), `limit` (capped per call) | UTF-8 content as text, other content as base64 with `encoding` noted; paged with `eof`/`total_size` |
| `vault_write` | `path`, `content`, `encoding` (`text` or `base64`, default `text`) | Bytes written; obeys overwrite rules |

Policy denials and invalid arguments are returned as MCP tool results with
`isError: true` and a `reason: message` text, so the model sees why the call
failed without crashing the JSON-RPC session. Malformed JSON gets `-32700`;
unknown methods get `-32601`.

The GUI shows a ready-to-copy MCP client snippet:

```json
{
  "mcpServers": {
    "qzfile": {
      "command": "<path to qzsfs-agent>",
      "args": ["mcp"]
    }
  }
}
```

---

## 5. Audit log

The audit log is an append-only JSONL file in the same host directory:

- `<image_uuid>.audit.jsonl`
- `<image_uuid>.audit.anchor`

Each line records:

`seq`, `ts` (Unix seconds), `session`, `op` (`list`/`stat`/`read`/`write`/`deny`,
plus `session_start`/`session_end`), `path`, `bytes`, `result` (`allow`/`deny`),
`reason` (optional), `prev_mac`, `mac`.

`mac` is HMAC-SHA256 over the line prefix and `prev_mac`, keyed with
`K_audit = HKDF-SHA256(DEK, image_uuid, "qzsfs:v1:agent-audit")`. The anchor is
sealed under the same key and stores the last `seq` and `mac`, so deleting or
truncating the tail is detectable. `qzsfs-agent audit verify` checks every line
and the anchor; the GUI timeline reads the same file and filters by denied,
writes, or directory. Denied events are highlighted in red.

Audit records cover broker tool calls only. They do not observe what an agent does
outside the vault, nor what a cloud model provider does with content it was
allowed to read.

---

## 6. Recovery passphrase and backup

A volume has eight key slots. `qzsfs slot-add <image>` (or **Add recovery
passphrase** in the GUI key-slot section) takes two frames on the same pipe: the
current passphrase and a new recovery passphrase. It writes the new slot and
reseals both superblocks; either passphrase unlocks the volume independently.

- The GUI disables adding a recovery passphrase while the volume is mounted or an
  agent session is running.
- Back up the image and store the passphrase and recovery passphrase separately.
  There is no recovery if every passphrase is lost.
- The GUI shows the backup reminder after volume creation, in the key-slot area,
  and after adding a recovery passphrase.

---

## 7. Security boundaries

Agent mode is a **policy broker on top of the vault**, not an OS sandbox:

- It controls which paths the MCP tools may list/read/write and records calls.
- It does not protect against a compromised host, administrator/root, memory
  scraping of an unlocked process, or keyloggers.
- Content the agent is allowed to read can leave the machine through the MCP
  client to a model provider; QZFile controls what is open, not what the provider
  retains.
- Human-mode mounts and agent sessions are mutually exclusive by the per-image
  lock. Do not expose the mount point to the same agent while in human mode.
- The policy file and audit log themselves are stored on the host; when the volume
  is locked their contents are encrypted/authenticated with DEK-derived subkeys,
  but their existence and sizes remain observable.

---

## 8. Acceptance demo

The product acceptance walkthrough (see the product document §7) in the GUI:

1. **Create** a volume in the GUI and add files `contract.docx`, `project/`,
   `outbox/`, and `secrets/prod.env`.
2. In **AI access granularity**, set `contract.docx` to read-only, `project/` to
   read-write, `outbox/` to write-only (directory only), leave `secrets/` not
   open, choose 30 minutes and start the AI session.
3. Configure an MCP client with the copied snippet. The agent reads the contract
   and edits code, then writes the final report to `outbox/` with `vault_write`.
4. The agent tries to read `secrets/prod.env` or a `../` path; the broker denies
   it and the audit timeline shows a red denied event with the reason. Reading the
   raw `vault.bin` only yields ciphertext.
5. Click **Stop and lock**, then mount the volume in human mode and see all files
   as in a normal drive.

CLI equivalents for the broker portion (used by the automated tests):

```bash
qzsfs-agent tree vault.bin
qzsfs-agent policy set vault.bin --policy-file policy.json
qzsfs-agent serve vault.bin --ttl-minutes 30
qzsfs-agent mcp            # in the MCP client
qzsfs-agent audit verify vault.bin
```

The automated coverage lives in `crates/qzsfs-agent/tests/agent.rs` and
`crates/qzsfs-agent/tests/mcp.rs` (policy matrix, quotas, TTL, audit tamper,
MCP end-to-end read/write/deny). Interactive MCP-client connectivity (Claude
Desktop / Cursor) and the GUI walkthrough are manual acceptance steps because they
need a desktop session and a third-party client.