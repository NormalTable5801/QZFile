# QZSFS Agent Mode: Three-State Vault and MCP Broker

This document describes agent mode, one of the three states of a QZSFS volume
(locked / human mode / agent mode), together with the `qzsfs-agent` broker, the
GUI AI access granularity panel, and the recovery passphrase flow. Human mode and
agent mode are peer access states over the same `.bin`: human mode mounts the
volume through WinFsp or FUSE3, while agent mode serves a policy-scoped subset over
MCP without a mount. Details of human mode are in "QZSFS-DESIGN.md".

## 1. Three states

A volume is in one of three states:

| State | Meaning | Key holder |
|---|---|---|
| Locked | No session is running. Only the plaintext header is readable. | None |
| Human mode | `qzsfs mount` exposes the decrypted filesystem at a mount point. | `qzsfs mount` |
| Agent mode | `qzsfs-agent serve` unlocks the image through `qzsfs-core` and exposes the MCP tools. | `qzsfs-agent` broker |

The two access states are peers and mutually exclusive per image: a volume is used
either by its owner through a mount or by an agent through the broker, never both.

One image allows one session at a time. The per-image lock lives in the session
directory as image-<16hex>.lock. A second mount or serve on the same image exits
with code 7 (Locked). Stopping a session drops the Volume so key material is wiped
on drop, removes the IPC endpoint and the session registry file, and appends
session_end to the audit log.

The GUI does not link qzsfs-core or qzsfs-crypto for unlocking and does not handle
passphrase bytes. It starts qzsfs-agent serve and qzsfs-unlock as a pair joined by
an anonymous pipe: the helper writes one framed passphrase to fd 1 and the agent
reads it from fd 0. The GUI works only with the public JSON results (ready line,
policy, tree, audit views).

## 2. Processes and IPC

```
GUI spawns qzsfs-agent serve <image> --ttl-minutes N
 |                  ^
 +-- spawns qzsfs-unlock -- passphrase frame --+
                    (anonymous pipe)

MCP client --stdio--> qzsfs-agent mcp
                                                    | discovers <session>.agent.json
                                                    v
                                           local socket / named pipe
                                           {"cmd":"list|stat|read|write|stop"}
```

The broker listens only on a local endpoint: a Unix socket in the session
directory or a Windows named pipe. The MCP bridge works over stdio and forwards
each tools/call to the broker. It scans the session directory for
<session>.agent.json registrations and tries the newest first. When no broker is
reachable it answers tool calls with session_ended text.

qzsfs-agent serve prints one ready JSON line on stdout with the event name, session
id, endpoint and image UUID. The policy is loaded at session start and frozen for
that session; saving a policy from the GUI applies to the next session.

### CLI surface

| Command | Purpose |
|---|---|
| qzsfs-agent serve <image> --ttl-minutes N | Start the broker for one image |
| qzsfs-agent stop [--session ID] [--socket PATH] | Stop the running broker cleanly and lock the vault |
| qzsfs-agent mcp [--socket PATH] [--session ID] | MCP stdio bridge |
| qzsfs-agent tree <image> | Print the directory tree, truncation flag and current policy |
| qzsfs-agent policy show <image> | Print the decrypted policy JSON; an absent file yields an empty policy |
| qzsfs-agent policy set <image> --policy-file <json> | Validate and seal the policy |
| qzsfs-agent audit verify <image> | Verify the audit HMAC chain and tail anchor |
| qzsfs slot-add <image> | Add a recovery passphrase slot (old and new frame) |

Commands that open the image accept --passphrase-fd, --passphrase-file, or the
same environment variables as the other tools.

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
| No rule | None | Default for every path: list, stat, read and write are denied |
| read | list, stat, read | Write is denied |
| write_only | stat (directory itself), write | Directory only. Contents cannot be listed or read. Overwriting an existing file requires allow_overwrite: true |
| rw | list, stat, read, write | Overwrite is allowed |

Rules inherit from the nearest ancestor. An explicit rule on a child overrides the
inherited one, and the GUI marks it "overrides parent". Paths are normalized to
lowercase absolute paths. Traversal with .. and symlinks are refused; symlinks are
also hidden from listings.

Default limits per session:

| Limit | Default |
|---|---|
| Single read | 256 KiB |
| Cumulative read per session | 8 MiB |
| Single write | 16 MiB |
| Session TTL | 15, 30 or 60 minutes (GUI default 30) |

After TTL expiry, tool calls are denied and the broker exits. Every allowed or
denied tool call is audited.

Host data files:

- Windows: %APPDATA%\QZFile\agent\<image_uuid>.policy
- Linux: $XDG_DATA_HOME/qzfile/agent/<image_uuid>.policy or
  ~/.local/share/qzfile/agent/<image_uuid>.policy
- Override directory: QZFILE_AGENT_DIR

The broker seals the policy with AES-256-GCM under
K_policy = HKDF-SHA256(DEK, image_uuid, "qzsfs:v1:agent-policy").

## 4. MCP tools

| Tool | Parameters | Result |
|---|---|---|
| vault_list | path (default /) | Entries visible under the policy |
| vault_stat | path | Size, kind, existence |
| vault_read | path, offset (default 0), limit | UTF-8 content as text, other bytes as base64 with encoding noted; paged with eof and total_size |
| vault_write | path, content, encoding (text or base64, default text) | Bytes written; obeys overwrite rules |

Policy denials and invalid arguments return MCP tool results with isError: true
and a "reason: message" text. Malformed JSON returns -32700; unknown methods
return -32601.

The GUI provides a copyable MCP client snippet:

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

## 5. Audit log

Audit files sit next to the policy file:

- <image_uuid>.audit.jsonl
- <image_uuid>.audit.anchor

Each JSON line has these fields: seq, ts (Unix seconds), session, op (list, stat,
read, write, deny, session_start, session_end), path, bytes, result (allow or
deny), reason (optional), prev_mac, mac.

The mac field is HMAC-SHA256 over the line prefix and prev_mac, keyed with
K_audit = HKDF-SHA256(DEK, image_uuid, "qzsfs:v1:agent-audit"). The anchor is
sealed under the same key and stores the last seq and mac, which makes tail
deletion and truncation detectable. qzsfs-agent audit verify checks every line and
the anchor. The GUI timeline reads the same file and filters by denied, writes, or
directory; denied events are highlighted in red.

Audit records cover broker tool calls. An agent's activity outside the vault and a
model provider's handling of allowed content are outside this log.

## 6. Recovery passphrase and backup

A volume has eight key slots. qzsfs slot-add <image>, or "Add recovery passphrase"
in the GUI key-slot section, takes two frames on one pipe: the current passphrase
and a new recovery passphrase. It writes the new slot and reseals both superblocks.
Either passphrase unlocks the volume independently.

The GUI disables adding a recovery passphrase while the volume is mounted or an
agent session is running. Back up the image and keep the passphrase and recovery
passphrase separately; lost passphrases cannot be recovered. The GUI shows the
backup reminder after volume creation, in the key-slot area, and after adding a
recovery passphrase.

## 7. Security boundaries

Agent mode applies path policy at the broker boundary on top of the vault.

Its guarantees cover MCP tool calls made through the broker: which paths may be
listed, read or written, how much data may be moved, session lifetime, mutual
exclusion with human mounts, and audit records of those calls. The broker does not
protect against a compromised host, administrator or root, memory scraping of an
unlocked process, or keyloggers.

Content the agent is allowed to read can leave the machine through the MCP client
to a model provider. QZFile controls which paths are open, not what the provider
retains. Human-mode mounts and agent sessions are mutually exclusive by the
per-image lock; avoid exposing the mount point to the same agent during human mode.

The host directory stores policy and audit files. When the volume is locked their
contents are encrypted or authenticated with DEK-derived subkeys, while their
existence and sizes remain observable.

## 8. Example walkthrough

1. Create a volume in the GUI and add contract.docx, project/, outbox/ and
   secrets/prod.env.
2. In AI access granularity set contract.docx to read-only, project/ to
   read-write, outbox/ to write-only (directory only), leave secrets/ closed,
   choose 30 minutes and start the AI session.
3. Configure an MCP client with the copied snippet. Have the agent read the
   contract, edit code, and write the final report to outbox/ with vault_write.
4. The agent tries to read secrets/prod.env or a ../ path. The broker denies the
   call and the audit timeline shows a red denied event with its reason. Reading
   vault.bin directly yields ciphertext.
5. Click "Stop and lock", then mount the volume in human mode and inspect all files
   as a normal drive.

CLI equivalents for the broker flow:

```bash
qzsfs-agent tree vault.bin
qzsfs-agent policy set vault.bin --policy-file policy.json
qzsfs-agent serve vault.bin --ttl-minutes 30
qzsfs-agent mcp
qzsfs-agent audit verify vault.bin
```

Automated coverage is in crates/qzsfs-agent/tests/agent.rs and
crates/qzsfs-agent/tests/mcp.rs. Interactive MCP client connectivity and the GUI
walkthrough require a desktop session and remain manual checks.