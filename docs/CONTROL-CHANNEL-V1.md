# Control Channel v1 (G0 deliverable)

> One goal only: let **another process** ask "how is this mount session doing" and ask it
> to stop itself — instead of relying on `kill`, guessing from `/proc`, or gambling with `fusermount3 -u`.
>
> [UI technology assessment](UI-ASSESSMENT.md) §4 explains why the channel exists and which
> constraints it must respect. This document is the **implementation contract**: field names,
> rejection conditions, and the failure matrix follow this text; where code disagrees, the code
> is wrong.

## 0. Boundary

The control channel **carries status and commands only, never keys**. It is a local AF_UNIX
byte stream that any process of the same user can connect to — so the protocol deliberately
has no fields like "passphrase", "key", or "handle", and `--control` is mutually exclusive
with `--passphrase-stdin` to the point of "giving both exits 1".

## 1. Transport and session directory

| Item | Value |
|---|---|
| Transport | Linux: AF_UNIX `SOCK_STREAM`; Windows: named pipe `\\.\pipe\qzsfs-<session>`. The same JSONL protocol |
| Socket file | `<session dir>/<session>.sock`, mode `0600` (Unix only; on Windows the "address" is the pipe name) |
| Session file | `<session dir>/<session>.json` (`SessionInfo`), mode `0600`; directory `0700` (written on both platforms) |
| Session directory resolution | `QZSFS_SESSION_DIR` → `$XDG_RUNTIME_DIR/qzsfs` → `<temp dir>/qzsfs-sessions` |
| Session id | Given explicitly via `--session-id=` (the GUI uses `gui-<pid>-<unix seconds>`), otherwise the backend generates `<pid>-<unix seconds>` |
| Encoding | One JSON object per line (terminated by `\n`), UTF-8, snake_case field names |

> **Two platforms, one protocol, two transports**: AF_UNIX sockets on Linux, named pipes on Windows (G2b is done).
> **stdio was cut** from the early design — the GUI's "attach to an external session / cross-process `status`" requires
> an address, and stdio only covers parent and child; its permission model would also need a separate review (today
> `security-check.sh` verifies the socket's "directory 0700 + file 0600", while fd inheritance in stdio has no notion
> of "who may connect"). A named pipe is **not a third transport** but the same protocol implemented on Windows: the
> protocol layer is unaware of the transport, and the contract test pins JSONL semantics, not sockets.

Session files are written as "write `*.json.tmp` first, then `rename`" to avoid reading half a file.
`list_sessions()` also prunes: if `/proc/<pid>` is gone, both the `.json` and the `.sock` are
deleted (leftovers from `kill -9` do not linger in `status` forever).

`Listener::bind` **probes** an existing socket with the same name first: if it accepts a
connection, report `AddrInUse` (never delete someone else's); only a failed probe permits
deletion — the only safe behavior when two backends race for the same session id.

## 2. Frames: Command and Event

Both directions are "one line of JSON"; no length prefix, no binary; read line by line, and an
over-long line is an error.

### 2.1 Command (client → backend)

```json
{"cmd":"ping"}
{"cmd":"stat"}
{"cmd":"cancel","reason":"user clicked cancel"}
{"cmd":"unmount"}
```

| Command | Meaning | Backend must answer |
|---|---|---|
| `ping` | Liveness probe | `stat` |
| `stat` | Request a snapshot | `stat` |
| `cancel` | Request a stop (opening = abort; mounted = unmount first, then exit) | Eventually `bye` after acceptance |
| `unmount` | Request exit (if mounted, have the kernel detach first) | `bye` only after detachment; if it cannot detach within 2 s, `error{code:9}` and stay alive |

An unknown `cmd` is not silently ignored: reply `error{code:"bad-command"}` and keep the connection.

### 2.2 Event (backend → client)

```json
{"ev":"ready","protocol":1,"session":"gui-1234-1796600000","image":"/v/demo.qzs",
 "mountpoint":"/mnt/qzsfs","rw":false,"pid":1234,"backend":"fuse"}
{"ev":"stat","stat":{"session":"…","image":"…","mountpoint":"…","rw":false,"pid":1234,
 "uptime_secs":42,"mounted":true,"cancel_requested":false}}
{"ev":"progress","op":"open","done":1,"total":3}
{"ev":"error","code":"mount","msg":"No such file or directory (os error 2)"}
{"ev":"bye","code":0}
```

Field table (`Stat`):

| Field | Meaning | Notes |
|---|---|---|
| `session` | Session id | Same origin as the file name and socket name |
| `image` / `mountpoint` | Image and mount point | Raw strings, not normalized |
| `rw` | Whether mounted read-write | Matches `mount --rw` |
| `pid` | Backend process id | The client **does not** signal it, only displays it |
| `uptime_secs` | Seconds the session has lived | Counted from socket creation |
| `mounted` | Whether the kernel really has it mounted | **`/proc/self/mountinfo` is authoritative**, reconciled every 100 ms (`mount2` returns only on unmount, so it cannot be the criterion); always false under `--control-only` |
| `cancel_requested` | Cancellation accepted, exit not finished | Gives the user "clicked, waiting for it to stop" feedback |

`progress` is **reserved for percentage progress**: v1 emits it only for the `open` phase
(KDF → verify → mount), and `done/total` counts steps, not bytes. No pretending to have
fine-grained progress — the `Argon2id` block measured in the sandbox is an indivisible
40–60 s black box, and a fake progress bar would only deceive.

## 3. State machine

```
  [process starts] ──passphrase──> [opening] ──success──> [ready (not mounted)] ──mount2 ok──> [mounted]
                                       │                     │                          │
                                  fail/cancel           cancel/unmount             unmount
                                       ↓                     ↓                          ↓
                                 [ended bye≠0]          [ended bye=0]            [ended bye=0]
```

- The socket is bound **before opening** and `ready` is sent first: so "KDF is running" is
  visible to the client, instead of waiting on a path that cannot be connected.
- `ready.backend` is `"fuse"` today and will be `"winfsp"` once the Windows backend is wired in.
- `bye` means "I no longer occupy this mount point": the server **waits for the kernel to
  detach** (at most 2 s); if it cannot, it replies `error{code:9}` and stays alive (it can try
  again, or the future can read logs), and never reports success early. The client also
  **does not treat `bye` as the only criterion**: `qzsfs unmount` takes `/proc/self/mountinfo`
  as authoritative (5 s window).
- After `bye` the backend deletes the session file and socket (done in `Session::drop`;
  **never** rely on the accept thread exiting to clean up — while it blocks in `accept`, the
  `Listener` is never dropped).

## 4. Failure matrix

| Situation | Backend | What the client sees |
|---|---|---|
| Only `fusermount3` available (desktop) | Unmount through the helper | `bye{0}`, kernel entry disappears |
| No `fusermount` at all (initramfs/CI) | Fall back to `umount2(MNT_DETACH)` (needs root) | Same as above; this is how the QEMU guest gets through |
| No sessions at all | — | `status` prints "no mounted QZSFS volume and no control session"; exit 0 |
| Session file present, socket unreachable | Dead | `reachable:false` in `status --json`; `prune_stale` clears it next round |
| Wrong passphrase | `bye{code:2}` | The same sentence as the CLI (`qzsfs: unlock failed…`) |
| No `/dev/fuse` | `bye{code:2}` + `error{code:"mount"}` | "mount failed: No such file or directory (requires /dev/fuse and fusermount3)" |
| `--control` and `--passphrase-stdin` together | Exit 1, no socket created | The raw argument error |
| A live session already uses the session id | `AddrInUse`, exit 1 | No overwrite, no takeover |
| Client disconnects midway | Ignored, the session keeps running | Reconnecting finds it unchanged |

CLI exit codes follow the global table: `0` success / `1` usage / `2` I/O or runtime failure /
`3` authentication / `4` key mismatch / `5` unlock / `6` format / `7` state conflict.

## 5. CLI surface

```bash
qzsfs mount <image> [mountpoint] [--rw] [--passphrase-file F | --passphrase-fd N]
          [--control[=dir]] [--session-id=ID] [--no-control]
qzsfs status [--json]
qzsfs cancel <session id | prefix | mountpoint | --all>
qzsfs unmount <mountpoint>
```

- The mount point has been optional since v0.4 (`docs/TEST-PLAN.md` §13.1 F14): without one it
  mounts at `$XDG_RUNTIME_DIR/qzsfs/mnt/<volume name>-<6-digit fingerprint>` (falling back to
  `$TMPDIR/qzsfs-<uid>/mnt/`, then `~/.local/share/qzsfs/mnt/`); with a path it runs
  `mkdir -p` for the user. Session files stay in `…/qzsfs/` while mount points live in the
  `…/qzsfs/mnt/` sublevel — the two never mix.

- `mount` **enables** the control channel by default but only passes the argument to the
  backend under `cfg!(unix)` — the Windows backend does not yet recognize `--control` and
  fails with an unknown-argument error if it is added (hit in this round's testing).
- `status` merges two lines of evidence: control sessions (live) and `fuse.qzsfs` entries in
  `/proc/self/mountinfo` (really mounted). The two **do not substitute for each other**:
  `--control-only` has sessions without mounts, and mounts started by an older CLI have kernel
  entries without sessions.
- `status --json` top level: `protocol`, `session_dir`, `sessions[]` (each with
  `reachable`/`mounted`/`uptime_secs`/`cancel_requested`), `kernel[]`.
- `cancel` sends `cancel` and reads the receipt (accepted only after `bye`); `--all` goes one by
  one and exits non-zero if any fails.
- `unmount` first finds the session by mount point and asks it to exit (success on `bye`); only
  when no session is found does it fall back to `fusermount3 -u` → `fusermount` → `umount`.
  The order must not be reversed: unmounting ahead of the session makes the backend observe an
  unmount it did not perform, and the log fills with noise.

## 6. GUI side (`qzsfs-gui/src/control.rs`)

`Attach` runs a background thread holding a `Conn`:

- Read timeout 200 ms (`set_read_timeout`); no data is not an error — so the thread can be
  interrupted by "close" without `shutdown()` poking an fd that someone else may be using.
- A self-initiated `ping` every 500 ms: a dead backend is noticed within half a second and
  `closed()` becomes true.
- Events go back to the UI thread over `mpsc`, drained by `drain()`; the UI only moves results
  each frame and does no I/O.
- On `bye` or a read error → `closed() == true`. The UI then removes the "attached" card and
  writes "session X ended" to the log — it **does not guess** the reason; `bye.code` states it.

## 7. Deliberately not done

| Not done | Why |
|---|---|
| Authentication / tokens | No defenses between same-user local processes is the default semantics of local IPC; the real boundary is "no keys in the protocol" |
| Event sequence `seq` / replay | State is an idempotent snapshot (`stat` can be asked again at any time); reconnecting suffices, no history needed |
| Fine-grained byte progress | KDF and `mount2` are both indivisible; faking it would deceive (see §2.2) |
| Remote (TCP) | No. Cross-machine access wants an SSH tunnel, not exposing this to the network |

> **Windows named pipes: done (G2b, 2026-12-07)**. `qzsfs-control` hosts both transports: AF_UNIX on
> Unix (directory 0700 / socket 0600, pinned by `security-check`), named pipes on Windows
> (`interprocess`, name `\\.\pipe\qzsfs-<session>`). The session logic above (`Shared`/`Session`/`serve`)
> exists once, in `qzsfs_control::session`, shared by both backends (`qzsfs-fuse` / `qzsfs-winfsp`).
> On Windows, `qzsfs status` / `cancel` / `unmount` and the GUI's "mount session" all work, and the
> `unmount` fallback switches from `fusermount -u` to `net use X: /delete`.
> **Known simplifications**: named pipes use the `interprocess` default security descriptor (current
> user + SYSTEM + Administrators) without tightening the ACL as on Unix; `pid_alive()` is always true
> on Windows, so `prune_stale` does not clear dead sessions (they disappear when the session file is
> dropped as the process exits).
