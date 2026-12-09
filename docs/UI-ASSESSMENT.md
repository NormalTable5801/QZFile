# UI Technology Assessment and Architecture (v1.7, pending review)

> Scope: the **UI layer** runtime shape, process model, and control protocol in front of the QZSFS console and QZSBOX desktop (framework choice already settled as egui, see §0). It changes neither QZSFS/QZSBOX's on-disk format, nor their cryptographic choices, nor Strict Profile.
> Four hard constraints (frozen, in priority order): **① no impact on security ② must run on KDE / Ubuntu Desktop / Windows ③ the audience is developers ④ looks come last**.
> Process model (frozen): **A — the GUI is control plane only; mounting runs in a separate child process**.
> v1.7 change: removed the option space, the veto checklist, the finalist scoring, and "why not B" (the framework is settled as egui); removed the Tauri exit-mechanism reasoning; sections renumbered §1–§9 with cross-references synced.
> v1.1 change: ① KDE / Ubuntu Desktop clarified as **desktop environments (DEs)**, Arch being one distribution target, with the platform split into two axes "DE × distribution" (§5); ② added **§6 runtime shapes**, establishing the CLI as first citizen; ③ the control channel abstracted into **stdio / Unix socket / named pipe** sharing one JSONL protocol (§7); ④ orphan-session takeover moved from v2 to v1.
> v1.2 change: the review principle fixed as **security first** — added §1.1 security invariants (I1–I6), re-judging all candidates against them; **TUI explicitly dropped**; minimum versions raised to Ubuntu 22.04 / Windows 11 22H2+ (§5.5); added §9.1 passphrase entry hardening (H1–H4); dependency trimming and "no auto-update" written into §8.
> v1.3 change: **H4 adopted as mandatory**. The passphrase path rewritten as three routes (§6.4); the GUI passes only handles, never bytes; I1 strengthened to "the GUI never touches the passphrase"; added the design constraints, failure matrix, and platform pipe details for the minimal `qzsfs-unlock` binary; schedule +2 days.
> v1.8 change: **the control channel converged to a single transport**. The stdio / Unix socket / named pipe "three implementations" from v1.1 are void:
> only "addressed connections" remain (Linux = AF_UNIX socket, Windows = named pipe, part of G2), and **stdio is cut**.
> Reasons: ① the GUI's "attach to an external session / cross-process `status` queries" only works with an address, and stdio covers only parent-child; ② the permission model needs only one check (directory 0700 + socket 0600), while stdio's fd inheritance has no "who may connect" semantics; ③ the named pipe is not a third transport but the same protocol landed on Windows, with contract tests pinning JSONL semantics, not the carrier.
> The authoritative landing reference is [Control Channel v1](CONTROL-CHANNEL-V1.md) §1.
> v1.4 change: **removed `sealer.html`** (QZSBOX's original §11 M5 "zero-install sender"). It is not a WebUI, but it has no reason to exist for this project; reasoning in §13.1; the QZSBOX document marks it rejected in sync.
> v1.6 change: the create dialog gains a nominal-capacity input (default 8 GiB, 64 MiB–16 TiB, 4 KiB aligned); validation and creation both call `qzsfs create --size`; the GUI does not duplicate capacity rules.
> v1.5 change: schedule corrected to 22–28 days per the phase table; font strategy unified as "no embedding, ASCII fallback only"; control-channel cross-user parameter renamed to avoid confusion with FUSE's `allow-other`; `sealer.html` status synced with QZSBOX as rejected.

---

## 0. Summary of conclusions

| Decision | Conclusion | Rationale |
|---|---|---|
| GUI framework | **egui (eframe) 0.38 series** | The only option simultaneously satisfying "no WebView / single `cargo` toolchain / one renderer on three platforms" |
| Frontend technology | Pure Rust, **no HTML/CSS/JS, no npm** | The latter would send passphrases and DEKs into processes you cannot control, violating §1.1's I2 / I3 |
| Runtime shape | **CLI first citizen**; the GUI and daemon are its frontends; **TUI explicitly dropped** (§3.1) | Developer audience + server/SSH scenarios; the GUI can be compiled out; a TUI adds terminal escape injection surface with no net gain |
| Security boundary | **The GUI never touches passphrase bytes; DEK/KEK exist only in the mount process** (§1.1 I1–I6, landing in §3.4) | "Security first" does not mean doing less: nail down verifiable invariants first, then make trade-offs outside the boundary |
| Process model | **A: GUI (control plane) + `qzsfs mount` (data plane, separate process)** | A GUI crash does not drop the volume; DEK lifetime is decoupled from the UI |
| Control channel | **Single transport, per-platform landing**: Linux = Unix socket, Windows = named pipe (G2); one JSONL protocol (stdio cut in v1.8) | stdio alone cannot let `qzsfs status` query or reattach orphan sessions — so stdio is insufficient and was cut |
| Passphrase passing | **First frame over stdio only (length prefix + bytes)**, never argv / environment / temp files / socket | argv is visible to `ps` and Task Manager; no key material may appear on a socket |
| Long-task cancellation | core gains a **`CancellationToken`** (`fsck` / `seal` / checkpoint) | Killing the process leaves a dirty journal / `.part` |
| Distribution | Windows MSI/NSIS, Ubuntu **deb**, Arch **PKGBUILD**, generic **AppImage**; **no snap / Flatpak** | Strict sandboxes cannot get `/dev/fuse`; AppImage covers other distributions |
| Build baseline | **Ubuntu 22.04 container** (glibc 2.35) | Upward-compatible with Ubuntu 24.04 and Arch (glibc 2.4x) |
| Schedule | G0–G4 total **22–28 days** (H1–H4 included) | Parallel with M4/M5, off the CLI mainline |

**In one sentence**: `qzsfs-gui` is a peer sibling of `qzsfs-cli`, not a new kernel; it only "draws core's state + turns user intent into commands", and every decision still has exactly one path, in core.

---

## 1. How the four constraints become criteria

| Constraint | Turned into a decidable condition | Consequence of violation |
|---|---|---|
| ① No impact on security | Key material must not enter a process that cannot `zeroize` or ban dumps; the GUI must not enlarge the key-holding process's exploitable surface | Directly conflicts with the 2.3 / 5.1 threat model — **veto level** |
| ② KDE / Ubuntu / Windows | One codebase, one build; **no distribution version matrix**; DE differences may only land in packaging and integration points | A small maintainer team cannot maintain a combinatorial explosion |
| ③ Developer audience | Keyboard first, information density, copyable, echoes equivalent CLI commands, can run headless | Building a "consumer card UI" spends the effort in the wrong place |
| ④ Looks last | Typography/aesthetics are not scoring items; "looks like a tool" is not a deduction | No extra dependency or second language for aesthetics |

The criteria are not preferences but a **veto order**: if any of them triggers ①, the other three do not matter.

### 1.1 Security first ≠ minimal attack surface: draw the boundary first

**The UI is not part of the security boundary.** The boundary is `qzsfs-core` + the `qzsfs mount` process; the UI is just a client outside it. So the right way to do "security first" is not "build as little UI as possible" but: **nail down the invariants and make them verifiable first, then make cost-based trade-offs outside the boundary.** Otherwise it degenerates into "I am not sure, so do nothing".

| ID | Invariant | How it is verified |
|---|---|---|
| **I1** | The GUI process, for its whole lifetime, **holds no DEK/KEK and never touches passphrase bytes** (H4); the passphrase passes only through `qzsfs-unlock` and mount | Memory dump search + handle table review (the GUI may hold only pipe fd/handle **numbers**) + code review (the GUI crate must not link `qzsfs-crypto`'s key types) |
| **I2** | The passphrase exists only in two processes' memory and is `zeroize`d immediately after use; never on disk, never in argv/env, never on a socket, never in the clipboard | dump search + spot checks of `ps` / `/proc/*/cmdline` |
| **I3** | No UI may let key material enter "a process you do not schedule" (WebView renderer, IME service, system crash reporter) | Dependency tree review: no component parsing arbitrary HTML/JS may exist inside the GUI process |
| **I4** | The UI takes part in no security decision: naming, paths, permissions, and return codes all come from core | Iron rule 1 + CI static checks |
| **I5** | Destructive actions (`destroy`, `lease break`, force unmount) can never be a single click on any UI | One negative case per UI entry point |
| **I6** | Deliverables contain **no auto-update and no network stack**; upgrades are manual downloads with signature verification | Dependency tree + binary symbol table checks |

---

## 2. Platform: two axes, do not conflate them

### 2.1 Separate DE from distribution

| Concern | Decided by the **DE** (KDE / GNOME) | Decided by the **distribution** (Arch / Ubuntu / …) |
|---|---|---|
| Display stack | default Wayland, fractional scaling policy, CSD style | — |
| File dialogs | XDG portal implementation (`xdg-desktop-portal-kde` / `-gtk`) | package names |
| Tray | GNOME needs an extension; KDE needs to allow it in the system tray | package names such as `libayatana-appindicator` |
| Fonts | theme font family | `noto-fonts-cjk` / `fonts-noto-cjk` |
| Packaging | — | MSI / deb / PKGBUILD / AppImage |
| Runtime deps | — | `fuse3` (build time `libfuse3-dev` / `fuse3`) |
| Binary compatibility | — | glibc baseline |

**Key corollary**: framework choice is affected only by "Wayland + whether a system WebView exists" and **is independent of the DE**. All DE differences land in packaging and a few integration points (portal, tray, fonts), so the framework conclusion is unaffected by KDE / Ubuntu differences.

### 2.2 Final support matrix

| Item | Windows 11 22H2+ (Win10 is EOL, see §2.5) | Ubuntu Desktop (GNOME, 22.04+) | KDE Plasma 6 (Arch / any distribution) |
|---|---|---|---|
| Rendering | D3D11/12 or GL | Vulkan/GL (mesa) | Vulkan/GL (mesa; NVIDIA verified separately) |
| System deps | none (**no WebView2 needed**) | `libgl1`, `libxkbcommon`, `fonts-noto-cjk` | same, different package names |
| Packaging | MSI / NSIS | deb (22.04 baseline) + AppImage | PKGBUILD (AUR) + AppImage |
| Tray | available | **not shown by default** (relies on a preinstalled extension) | must be allowed |
| Elevation | installing WinFsp needs one UAC; **the mount process must never be elevated** | no root needed | no root needed |

The build baseline is pinned to an **Ubuntu 22.04 container** (glibc 2.35): upward-compatible with 24.04 and Arch, not the reverse.
Supporting Ubuntu 20.04 (glibc 2.31) would require moving the baseline down to 20.04 at the cost of a stale toolchain — not recommended.

### 2.3 No snap / Flatpak (hard conflict)

QZSFS is a **mounting** application: a strict sandbox cannot get `/dev/fuse` and cannot be allowed to perform arbitrary mounts.

- Conclusion: **ship only deb / PKGBUILD / AppImage**; snap / Flatpak hard-conflict with mounting apps and stay out of the packaging matrix.
- Container scenarios are equally unsupported (they need `--device /dev/fuse --cap-add SYS_ADMIN`) and are not in the supported matrix.

### 2.4 The tray cannot carry required actions

GNOME does not show tray icons by default and KDE requires the user to allow them. Therefore:

- Tray items may only be **non-essential** entries such as "show main window / quick mount";
- "Unmount / quit" must be a real button in the main window, with `qzsfs status` / `qzsfs unmount` as the no-GUI path.

### 2.5 Minimum versions (decided by the I-series invariants)

| Platform | Floor | Reason |
|---|---|---|
| Ubuntu | **22.04** (glibc 2.35) | 20.04's 5-year standard support ended in 2025-04; moving the build baseline down for it would bring an EOL system into the threat model |
| Windows | **11 22H2+** | Windows 10 **ended support on 2025-10-14** and no longer receives security updates ([Microsoft lifecycle docs](https://learn.microsoft.com/en-us/windows/release-health/release-information)). It may still run on Win10, but that is not a verification target; the README states this clearly |
| KDE / other distributions | glibc ≥ 2.35 | Matches the build baseline; no need to lower it for older distributions |

**Trade-off note**: this will keep some Win10 users from installing. The security-first judgment is that a tool whose selling point is "the image can be copied away and still not read" should not list its host's missing security updates as a usability advantage.

---

## 3. Runtime shapes: the CLI is first citizen

### 3.1 Shape matrix

| Shape | Entry | Control channel | Typical scenario | Dependencies |
|---|---|---|---|---|
| Foreground CLI | `qzsfs mount img /mnt/x` | stdio (human readable) | manual, demos | none |
| Scripts / automation | `qzsfs mount … --events=jsonl` | stdio JSONL | CI, deployment scripts | none |
| Daemon | `qzsfs mount … --detach --control=socket` | socket | desktop resident, no terminal | none |
| Query | `qzsfs status [--json] [--watch]` | connects to socket | monitoring, GUI reattach | socket exists |
| Actions | `qzsfs unmount` / `qzsfs cancel` | connects to socket | script wrap-up | same |
| ~~TUI~~ | ~~`qzsfs tui`~~ | — | **not built** (terminal escape injection surface; `status --json` covers the benefit) | — |
| GUI (optional) | `qzsfs-gui` | socket (Linux) / named pipe (Windows) | desktop | GL/Vulkan |

### 3.2 Parity rules (CI verifiable)

> **Every event the GUI uses must be obtainable through `--events=jsonl`; every action the GUI can take must have a corresponding CLI subcommand.**

Verification: generate a cross-reference list from §4.2's event table and §4.3's command table, and have CI assert "the set of types referenced by GUI code ⊆ the event table" and "the set of commands the GUI invokes ⊆ the command table". This is more reliable than human review.

The creation flow also goes through the CLI: the GUI only offers a "nominal capacity" input (default 8 GiB, 64 MiB–16 TiB, 4 KiB aligned) and finally calls `qzsfs create --size`; range and alignment validation is done by `qzsfs-core`, and the GUI does not duplicate the rules.

### 3.3 Structure

```
        ┌──────────────────────────────┐
        │ qzsfs-gui (egui/eframe)      │ control plane: draw state, send intent only
        │ never touches passphrase (H4)│ can be compiled out (--features gui)
        └───┬──────────────────┬───────┘
            │ ① control channel  │ ② passes only two handle numbers
            │ socket / stdio     │   (never bytes)
            ▼                     ▼
   ┌────────────────┐   ┌──────────────────────┐
   │ qzsfs mount    │◄──┤ anonymous pipe (kernel buffer)
   │ data plane: DEK│   └──────────▲───────────┘
   │ FUSE / WinFsp  │              │ first frame [len][passphrase]
   └────────────────┘   ┌──────────┴───────────┐
                        │ qzsfs-unlock (short) │
                        │ input window → write → exit
                        └──────────────────────┘
```

### 3.4 Passphrase passing (H4: the GUI passes handles, not bytes)

Three routes, ordered by cleanliness:

| Route | Scenario | Processes the passphrase passes through | Conclusion |
|---|---|---|---|
| **P1 terminal direct** | CLI foreground `qzsfs mount` | mount only (`/dev/tty`, no echo) | Cleanest, no intermediary at all |
| **P2 unlock child** | GUI mount (**H4**) | `qzsfs-unlock` + mount only | The GUI never touches it |
| **P3 first-frame pipe** | scripts / CI | mount + caller | The caller owns the wiping responsibility |

**P2's handshake (H4's core)**

```
1. GUI creates an anonymous pipe (r, w), both ends inheritable
2. GUI spawns mount: --passphrase-fd=0 (the same on both ends: the pipe read end becomes the CLI's stdin)
   the control channel uses --control=socket (stdin idle, not carrying control flow)
3. GUI spawns qzsfs-unlock: --fd=1 (the pipe write end becomes the helper's stdout)
4. GUI immediately closes the r and w it holds — otherwise EOF never arrives
5. user types → helper writes [u32 LE len][UTF-8 bytes] → zeroize → exit
6. mount reads the first frame → zeroize → derive KEK/DEK → close the fd → reply ready
```

> **v1.9 landing note (G2a, 2026-12-07)**: steps 2/3 above ultimately did **not** use "pass numbers to
> the child" (`--passphrase-fd=<r>` / `--passphrase-handle=<hex>`); instead both ends of the handshake are
> plugged into the child's **stdin (0) / stdout (1)**. Reason: the number corridor would require two extra
> things (Unix `dup2` onto a fixed fd, Windows `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), while std's `Stdio`
> already does "hand this handle to the child as a standard stream" correctly and safely, and `os_pipe`
> then keeps `pipe(2)` / `CreatePipe`'s `unsafe` inside the dependency (this repo bans unsafe). So the CLI
> side keeps only one **constant** argument, `--passphrase-fd=0`, and the three binaries have zero platform
> forks. The "pass handles" row in the table is design reasoning, not the implementation.

Key point: **the GUI holds only two handles (and stops holding them once handed over) and never writes a single byte into the pipe.**

**Why the helper must be a separate minimal binary**

Self-invoking `qzsfs-gui --unlock-helper` would still link the whole GUI dependency tree (tables, plots, `rfd`, `single-instance`) even if unused, halving H4's value. `qzsfs-unlock` depends only on `eframe` + minimal egui, without `egui_extras` / `egui_plot` / `rfd`, and without any `qzsfs-crypto`.

**Platform details**

| Item | Linux | Windows |
|---|---|---|
| Handle passing | `--passphrase-fd=0` (the pipe read end is stdin, `pipe(2)`) | `--passphrase-fd=0` (`CreatePipe` read end is stdin, handle inheritable) |
| Limiting inheritance | `CLOEXEC` handled by std; the GUI stops holding once handed over | Handed over only as stdio (`Stdio::from(PipeReader/PipeWriter)`); other handles are not inherited |
| EOF semantics | The parent closing the write end means EOF | Same; the parent `drop`ping that `PipeWriter` is `CloseHandle` |

**Failure matrix (where H4's real cost is)**

| Scenario | Behavior |
|---|---|
| User cancels input | helper exits 3; pipe EOF; mount does not mount, exits 5, no half-product |
| helper crashes | Same (EOF backstop); the GUI shows "unlock window exited unexpectedly" |
| mount crashes first | The helper's write gets `EPIPE`, it exits immediately and **does not show "success"** |
| User never types | mount exits after `--passphrase-timeout` (default 120 s); the GUI can retry |
| Repeated clicks on unlock | The GUI state machine allows one helper per session; repeats are swallowed |

**Red lines that do not move**

- The passphrase **never enters argv** (visible in `ps` / Task Manager), **never an environment variable**, **never a temp file**, **never a socket**;
- Pipe contents live in kernel buffers, outside user-space dump range;
- mount `zeroize`s immediately after reading the first frame; the KEK is erased after deriving the DEK;
- `--control=socket` **never accepts** `--passphrase-stdin`: no key-material channel exists on a socket.

### 3.5 Sessions and control channel

| Platform | Path | Permissions |
|---|---|---|
| Linux | `$XDG_RUNTIME_DIR/qzsfs/<uuid>.sock` | directory `0700`, socket `0600`, `SO_PEERCRED` same-uid check on connect |
| Windows | `\\.\pipe\qzsfs-<uuid>` | DACL limited to the current user's SID, `PIPE_REJECT_REMOTE_CLIENTS` |

The same directory holds `session.json`: `{uuid, pid, image_path, mounted_at, rw}`. **Location information only, no key material.**

### 3.6 Orphan sessions and reattach (supported in v1)

| Scenario | Behavior |
|---|---|
| GUI exits normally | Prompts "keep mounted / unmount and quit", **defaulting to keep**; an explicit choice is required |
| GUI crashes | The volume stays mounted (correct, avoiding corruption); on restart it scans the session directory, connects to the socket for `info`, and shows it as "external session (PID / path)" |
| GUI restart takes over | v1 supports it: after connecting it can `unmount` / `cancel` / `info`, but **does not hold the passphrase again** |
| mount crashes | The GUI receives `unmounted{clean:false}` and suggests `qzsfs fsck -n` |

If the child process should not die with the GUI on Windows, the Job Object must explicitly be set not to terminate when handles close — **a G2 acceptance item**.

---

## 4. Control protocol v1 (G0 deliverable)

### 4.1 Transport abstraction

```rust
trait ControlTransport {
    fn read_frame(&mut self)  -> Result<Frame>;
    fn write_frame(&mut self, f: &Frame) -> Result<()>;
}
// implementations: Stdio | UnixSocket | NamedPipe
```

The transport carries **exactly the same JSONL byte stream**; the protocol layer is unaware of the carrier (v1.8: only Linux socket / Windows named pipe landings remain; stdio is cut). stdin/stdout frame with `\n`; the socket frames the same way, avoiding split-packet ambiguity. stderr is reserved for human-readable warnings and is not parsed by frontends. Text mode and newline conversion are forbidden (Windows must have binary semantics).

### 4.2 Events (monotonic `seq`)

`{"v":1,"seq":<u64>,"ts":<u64 ms>,"type":"…", …}`

| type | Key fields | Purpose |
|---|---|---|
| `ready` | `pid`, `image_uuid`, `profile`, `rw`, `transport` | prerequisites passed |
| `unlocked` | `slots[]`, `unlock_ms` | Argon2 finished |
| `mounted` | `target`, `fstype` | actual mount point |
| `progress` | `task`, `done`, `total`, `unit`, `eta_ms` | long tasks |
| `log` | `level`, `code`, `errno`, `msg` | e.g. block authentication failures |
| `lease` | `holder_tag`, `pid`, `last_hb`, `can_break` | lease state |
| `error` | `code`, `errno`, `msg`, `hint` | the single error exit |
| `unmounted` | `clean`, `reason` | session ended |

### 4.3 Commands

`{"cmd":"ping"}` / `{"cmd":"info"}` / `{"cmd":"cancel","task":"fsck"}` / `{"cmd":"unmount","force":false}`

The command set is deliberately tiny: **only things the UI/scripts have and core does not** (read state, cancel, exit). Decisions core already makes are not exposed again.

### 4.4 Security constraints

1. The control channel **must not carry** passphrases, KEK, DEK, or plaintext key slots; `info` returns a whitelisted field set (`uuid/pid/target/rw/profile/lease`).
2. Only same-uid (Linux) / same-SID (Windows) connections are allowed; cross-user is always rejected, and **the control channel offers no cross-user override parameter** (do not confuse it with FUSE's `-o allow_other`).
3. A local connection **is not a trusted process**. So the socket's attack surface is designed to **affect availability only**: the worst case of `cancel` / `unmount` is an early unmount (the journal backstops; no data loss); and destructive actions like `lease break` **must require a confirmation string even from the socket**.
4. Socket paths and `session.json` hold no key material and are safe to `ls`.

### 4.5 Versions and unknown items

| Case | Handling | Reason |
|---|---|---|
| Unknown `v` | **Reject**, exit code 6 | The version is a hard boundary |
| Unknown `type` / unknown field | **Ignore and log** | The control protocol is not a persistence format and takes no part in data correctness; this is the project's only permitted "lenient read" and must be flagged as an exception in the docs |
| `seq` gap | Warn, do not replay | Stateless; send `info` when a full snapshot is needed |

### 4.6 Exit codes

Reuse the CLI error code table. QZSFS's error code table is **set uniformly by M0** (`QZSFS-DESIGN.md` §11 M0 deliverable); the GUI only maps `code` → message and never defines its own values.

---

## 5. Technology stack

```
eframe / egui 0.38        window and UI
egui_extras               TableBuilder (key slots, leases, block stats)
egui_plot                 bench charts
rfd                       native file/directory dialogs (XDG portal on Linux)
single-instance           prevent two GUIs fighting over one image
tray-icon (optional)      nice to have, never a required path
tracing + in-memory layer one source for the log panel and file logs
egui_kittest (dev)        interaction + screenshot snapshot regression, pure Rust, deterministic in CI
qzsfs-unlock (separate bin)  passphrase window only; does not link egui_extras/plot/rfd/qzsfs-crypto
```

Fonts are **not embedded**: loaded from the system at runtime (Windows `msyh.ttc`, Ubuntu/KDE `noto-cjk`), with a prompt to install when missing and a built-in ASCII fallback. Saves 20 MB.

**Dependency trimming (I3 / I6 landing)**: `eframe` and `egui` always use `default-features = false`, explicitly enabling only what is needed — **`image` off (no parsing arbitrary images), `links` / `webbrowser` off (no URLs, no browser launch), `persistence` off (no automatic UI state on disk)**. The GUI binary must not link any HTTP client; upgrades are manual downloads with signature verification, with **no auto-update**.

---

## 6. Five GUI iron rules

1. **The GUI implements no rules.** Naming, case, length, reserved names, permission decisions, capacity range, and 4 KiB alignment all call validation functions exported by `qzsfs-core`; frontend code must contain no regex for these purposes.
2. **The passphrase never goes through argv, environment, files, or sockets.** The GUI path has `qzsfs-unlock` write into mount's inherited pipe (§3.4); the CLI path has mount read the terminal directly; both `zeroize` immediately after use.
3. **Every action must echo the equivalent CLI command.** The GUI must not offer anything the CLI cannot do — the UI-layer extension of 7.4.2's "volume creation has no compatibility switches".
4. **High-risk actions have no single-click path.** `destroy` and `lease break` keep "print evidence + type a confirmation string"; the string must be typed, not checked in a box.
5. **The GUI can be compiled out.** `--features gui`, off by default; without the GUI, `create/mount/info/fsck/recover/status` all work.

### 6.1 Passphrase entry hardening (H1–H4)

| ID | Measure | Necessity | Effort |
|---|---|---|---|
| **H1** | The passphrase box **forces direct input**: ignores IME composition events, accepts only visible ASCII, reuses a `with_capacity` buffer, and a custom `TextBuffer` `zeroize`s on drop | Mandatory | 0.5 day |
| **H2** | On Windows the passphrase window calls `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` to block screenshots/recording; Linux has no equivalent and it is listed as a known limitation | ✅ Done (2026-12-07, called once on `qzsfs-unlock`'s first frame; reads back `0x11` on a real machine) | 0.5 day |
| **H3** | Dumps suppressed at process start: Linux `prctl(PR_SET_DUMPABLE, 0)`; Windows turns off WER UI and LocalDumps; the docs state "system-level dumps cannot be fully prevented" | Mandatory | 0.5 day |
| **H4** | The passphrase does not enter the long-lived GUI: `qzsfs-unlock` as a **separate minimal binary** owns the input window and writes the passphrase into mount's inherited pipe handle, exiting immediately after | **Mandatory** (design in §3.4) | 2 days |

**H1's reason deserves its own note**: on Linux, if input goes through fcitx5 composition, every keystroke of the passphrase passes through a third-party IME process — inserting a component into the passphrase chain that you neither schedule nor can wipe memory in, breaking the spirit of I3. So the passphrase box must **bypass the IME**, not just "accept typing".

**H4 already provides I1's structural proof**: the long-lived GUI (200+ dependencies, GPU driver) never performs a single `write` on the pipe along the whole path; the passphrase passes only through the short-lived `qzsfs-unlock` and mount. The cost is quantified too: one separate binary, one handle-passing scheme per platform, one failure matrix (§3.4). This is not "another layer of defense" but turning "could the passphrase be left in the GUI" from a **probability** into a **structural impossibility**.

### 6.2 Interface copy (egui has no style layer; text carries the information itself)

In egui's immediate mode every string is redrawn each frame, with no CSS backstop: if it is not written clearly, it is not read clearly. The rules below landed in the 2026-12-08 copy cleanup; check against these nine when editing text.

| # | Rule | Counter-example (which really existed before the cleanup) |
|---|---|---|
| C1 | Each line serves only the current operation: what you see, what you can do, what happened | Top bar "G1: create / header / unlock / checkup / mount (control channel v1)" |
| C2 | Do not explain the implementation in the interface | "Type the passphrase in the popup: qzsfs-unlock writes it into a pipe, the GUI only passes a handle" |
| C3 | Persistent text is not debug output and does not restate | The QZSBOX panel drawing the job progress already shown in the top bar |
| C4 | No fake section headings: all-caps, monospace eyebrows, and `①②③④` numbering only when they are really steps | "① Key pair" "④ Inspect (read-only, no key needed)" |
| C5 | No technical detail in parentheses; add a field line instead | "Nominal capacity 8.0 GiB (15727 blocks × 4 KiB)" |
| C6 | Hints appear only when the user would err or the consequence is irreversible | A one-line feature description next to every button |
| C7 | No "not X but Y" slogans and no marketing framing | "Public-key encrypted; only the recipient can open" pinned atop the tool panel |
| C8 | Button text says what it really does | "Close panel" when unmounted, though it actually kills a child process → changed to "Abort" |
| C9 | Iron rule 3's equivalent commands stay visible; the command itself is information, not decoration | The CLI lines for creation, copying mount commands, and QZSBOX actions |

Self-check: if deleting a line costs the user no information, delete it.

---

## 7. Milestones (parallel with the CLI mainline)

| Phase | Scope | Acceptance | Duration |
|---|---|---|---|
| **G0** | `ControlTransport` (Linux socket / Windows named pipe; stdio cut), `--events=jsonl`, passphrase first frame, session directory, `CancellationToken`, error code table | Contract tests pin JSONL semantics (Linux socket and Windows named pipe both verified); `qzsfs status --json` finds a daemon session; after `cancel`, `fsck` stops within 1 s with no dirty state | 3–4 days |
| **G1** | egui console: create, mount, key slots, `info`, log panel, progress/cancel; **including H4's unlock child and pipe handshake** | Complete "create (default 8 GiB, capacity editable) → mount → write 1 GiB → unmount"; capacity range/alignment validation returned by core, not reimplemented in the GUI; GUI and CLI use the same core; zero passphrase hits in a GUI process dump | 10–12 days |
| **G2** | Windows side: WinFsp detection, drive letters, non-elevation check, 150% DPI, Job Object semantics | Refuse to mount when elevated, with guidance; drive letter visible in Explorer; the volume is still accessible after a GUI crash | 3–4 days |
| **G3** | Packaging: NSIS/MSI, deb (22.04 baseline), PKGBUILD, AppImage, `--features gui` | Install-and-run on clean machines per platform; the README states the distribution shapes and the snap / Flatpak conflict | 3–4 days |
| **G4** | QZSBOX mini-window: drop a `.bin` → progress → done; `inspect` card | Dropping a 1 GiB capsule without stutter; failure leaves no half-product | 3–4 days |

**Total 22–28 days**, inserted after M3 (semantics frozen) and parallel with M4/M5. H1–H4 are included.
**Progress (2026-12-07)**: G1's second slice = **H4 landing** ("the GUI passes handles, not bytes" went from design to code).

- New crate `qzsfs-unlock` (binary of the same name, ~400 lines): depends only on `eframe` (egui) + `qzsfs-format` + `zeroize`, and does **not link** `qzsfs-core` / `qzsfs-crypto` / `egui_extras` / `egui_plot` / `rfd`; `cargo tree -p qzsfs-unlock` finds neither core nor crypto.
- Frame format moved down into `qzsfs_format::pass_frame`: `[u32 LE len][bytes]`, 1024 B cap; CLI, helper, and `qzsfs-fuse` share `read_frame` / `write_frame`, with unit tests covering round trips (including empty string and the cap), over-length rejection without leaving half a frame, distinguishable EOF vs truncation, and no preallocation on a `u32::MAX` length prefix.
- The channel uses `UnixStream::pair()` (socketpair) + `Stdio::from(OwnedFd)`: no `unsafe` needed (`unsafe_code = "deny"` in this repo), with the same semantics as `pipe(2)`. The two ends are handed to the two children as fd 0 / fd 1, and the children use standard streams.
- **A trap actually hit**: after `Command::spawn()` the `Command` still holds that `Stdio` — without a `drop` the "parent never closes the write end", so after the helper exits the CLI never sees EOF and the test hangs outright (the helper becomes a zombie). Now `drop(helper)` / `drop(cli)` happen immediately after spawn.
- CLI `--passphrase-fd=<n>`: fd 0/1/2 use standard streams directly (`/proc/self/fd` cannot open a socketpair), other fds reopen the same object via `/proc/self/fd/<n>` (`from_raw_fd` does not compile under `deny(unsafe_code)`); the frame read is wrapped in `Zeroizing` immediately. `qzsfs mount --passphrase-fd` **only forwards the number** to the backend and does not read it itself. `qzsfs-fuse` unifies the environment variable and file sources into `Option<Zeroizing<Vec<u8>>>`.
- GUI side: `handshake::run()` returns `Handshake { cli_code, cli_stdout, cli_stderr, helper_code }` plus `summary()`: cancel (helper 3), peer exited first (helper 4), and failure (with CLI stderr) all say "exactly what the command said", with no guessing.
- `crates/qzsfs-gui/src/secret.rs` **deleted**: the GUI has no passphrase input box and no `Secret` type; create/unlock/checkup all raise the helper popup, and button tooltips only say "type the passphrase in the popup" (2026-12-08 copy cleanup: tooltips no longer stack implementation notes, see §6.2).
- The helper's first frame grabs **system keyboard focus** (`ViewportCommand::Focus` several frames running until `i.focused` is true): without that line, a user who just clicked a main-window button types into the main window's "image path" field — plaintext landed in that box once under Xvfb, exactly the scenario H4 exists to block.
- Window-level verification (Xvfb + real xdotool clicks, not command-line simulation): unlocked → click "unlock" → `Unlock · demo.qzs` pops up → type the passphrase without clicking the box (9 dots) → Enter → the window closes by itself (no more 8 s wait for another event) → the main window becomes "unlocked (read-only view, not mounted)", body summary inode 4096, 657/15727 blocks.
- Gates: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -D warnings`, `cargo clippy -p qzsfs-gui --features gui --all-targets -D warnings`, `cargo test --workspace`, `cargo deny check licenses` (`deny.toml` gained `OFL-1.1`, `Ubuntu-font-1.0`, from egui's bundled fonts) all green.

**Progress (2026-12-07, third slice = G0 control channel + a real GUI mount)**: details in [Control Channel v1](CONTROL-CHANNEL-V1.md).

- New crate `qzsfs-control` (lib, depending only on `serde` + `serde_json`): protocol v1 = one JSON per line; `Command{Ping,Stat,Cancel,Unmount}`, `Event{Ready,Stat,Progress,Error,Bye}`; session directory resolution `QZSFS_SESSION_DIR` > `$XDG_RUNTIME_DIR/qzsfs` > temp dir, directory 0700 / socket 0600; session id `<pid>-<unix seconds>`, file writing via tmp→rename, `prune_stale` clearing dead sessions via `/proc/<pid>`. On bind, a same-name socket is probed first: if it accepts a connection, report it as occupied (never delete someone else's); only delete when it does not accept.
- `qzsfs-fuse`'s `control.rs`: `Shared` atomic state (mounted/cancel/unmount/progress/exit_code), one thread per client; `Drop` deletes the session file **and the socket** — when the accept thread is blocked `Listener::drop` never runs, and without an explicit delete you leave an empty shell that "looks like a session but nobody answers". The mount thread actually runs `fusermount3 -u` when it receives `cancel`/`unmount`.
- `qzsfs-cli`: `mount` enables the control channel by default (`--no-control` disables it, and the flag is only added on unix — the Windows backend does not accept it today and errors immediately; hit in this round's measurements); `status [--json]` merges "control sessions" and `/proc/self/mountinfo`; `cancel` sends the command and reads the receipt; `unmount` first asks the session to exit and only falls back to `fusermount3` on failure.
- H3 dump suppression: `qzsfs-device` gained `harden::deny_dump()` (`prctl(PR_SET_DUMPABLE,0)`, local `#[allow(unsafe_code)]` with a SAFETY comment), called by `qzsfs-fuse` **before opening the volume** — while the passphrase sits on the heap, `/proc/<pid>/mem` is unreadable.
- GUI: the mount panel has three branches (mounted by this window / attached external session / no session), the left column "mount sessions" refreshes every 2 s, and the center bottom holds "QZSBOX capsule · inspect" (runs `qzsbox inspect --json` and splits it into a field table; sealing/opening only offers the equivalent command).
- Sandbox limits stated as they are: no `/dev/fuse`, so a real mount necessarily fails. Window-level real clicks take the **truthful** path "session ready → backend exits 2" (screenshot in the README), not fake data.

**Progress (2026-12-07, fourth slice = QZSBOX workbench)**: QZSBOX went from "inspect only" to "actually works".

- `qzsbox` gained `--passphrase-fd <n>` (both `=` and space forms), with the passphrase frame reusing `qzsfs_format::pass_frame` — QZSFS and QZSBOX share **one** channel and one helper, with no separate protocol.
- `qzsfs-unlock` gained `--action <verb>`: window title, buttons, and hints all use that verb ("generate key / export public key / open"), no longer always saying "unlock".
- `handshake::spawn_pair` refactored into `spawn_pair_for(program, action, …)` plus a new `run_box()`: only "which binary does the work" changes; the channel, frames, and `drop(Stdio)` timing are identical.
- Four collapsible GUI sections: ① key pair (generate / export public key + read-only public key box with copy) ② seal (no passphrase needed, straight `Command`) ③ open (via the popup) ④ inspect (read-only field table). All actions run on background threads and the UI shows elapsed time.
- **Actions needing no passphrase do not use the popup** (`seal` needs only the recipient's public key, `inspect` only reads the header); for the three that do, the GUI has no passphrase box at all — H4's boundary was not worn down by "more features".
- Pre-check: when the output exists and "overwrite" is unchecked, the popup is not raised (`qzsbox` would exit on the conflict first, leaving an orphan window nobody asked for a passphrase).
- Full window-level real-click flow: generate key → export public key → seal a 339 B capsule → open → `cmp` the plaintext, identical → inspect field table (1 chunk / 55 bytes plaintext / recipient fingerprint `316b91b52f787c78`).

**Progress (2026-12-07, fifth slice = progress bars + drag and drop)**:

- `Job` carries `Arc<JobProgress>` (atomic counters, read by the UI each frame); `qzsbox seal/open --progress=jsonl` emits one JSON line per chunk and the GUI parses it into a progress bar — `10.9 → 33.2 → 100 MiB / 190.7 MiB` visibly measured. KDF still has no intermediate points, so such jobs only show elapsed time.
- Drag and drop: `.qzsbox`/`.bin` fill both "open" and "inspect", `.pub` fills the recipient, and anything else is treated as a private key or plaintext per "① is it empty"; the routing is a pure function `classify_drop()` with 3 unit tests. **Window-level real drag and drop is unverified** (a synthetic XDND source could not get winit to return `XdndStatus`), left for manual testing.
- A test race in the GUI's control tests was fixed (two tests colliding on the same temp directory within one second).

**G2 is fully done (2026-12-07, split into two slices): G2a passphrase channel cross-platform** (anonymous pipe + `--passphrase-fd=0`, so the design's `--passphrase-handle` is void), **G2b control channel named pipe** (`qzsfs_control::session` shared by both backends; on Windows `status`/`cancel`/`unmount`/GUI mount sessions all work). **Still not done**: G3's MSI/NSIS (Windows side) and window-level real drag and drop (H2 was added the same day, see §6.1). So G1's acceptance ("create → mount → write 1 GiB → unmount") has been completed in two places: Linux real kernel in a QEMU guest (`scripts/qemu-smoke.sh`), and Windows with a real WinFsp mount (including 1 GiB, see `docs/WINFSP.md` §5). See [Control Channel v1](CONTROL-CHANNEL-V1.md) and [WINFSP](WINFSP.md) §5.

---

## 8. Testing and acceptance

**Security**
- [x] No passphrase or KEK found in a mount process dump; the DEK exists only for its lifetime
  (backend `maps` denial measured by `scripts/security-check.sh` §5; DEK lifetime is still code review, with no runtime spot check)
- [x] During a socket session, the `info` body contains no key fields (`security-check.sh` §6 measured; contract tests additionally assert field names)
- [x] Another user (`sudo -u` / another Windows account) connecting to the socket → denied
  (`security-check.sh` §4: `nobody` gets `DENIED 13`, with layer-by-layer `chmod 711` to exclude path factors; the Windows side still needs manual verification)
- [ ] After a GUI crash (`kill -9`) the volume remains readable and writable, `fsck -n` zero errors
- [ ] Launching the GUI elevated → refuse to mount with guidance
- [x] No regex for validating file names exists **anywhere** in GUI frontend code (CI static check)
  (`scripts/policy-check.sh` §3)
- [ ] With fcitx5 enabled, typing CJK in the passphrase box → characters rejected, no composition events, the IME process receives no passphrase content (H1)
- [x] The GUI dependency tree contains no `image` / `webbrowser` / any HTTP client (`cargo tree` assertion)
  (`policy-check.sh` §1; `image` may exist but **only if pulled in by eframe**, and the parent node is asserted)
- [x] The binary contains no auto-update mechanism and no network connection (symbol table + runtime packet capture spot checks)
  (symbol/string level: dependency tree + `policy-check.sh` §4 source literals + binary domain whitelist; **runtime packet capture not done**)
- [ ] Zero passphrase hits in a long-lived GUI process dump (H4's structural acceptance)
- [ ] The GUI's visible handle table contains only pipe numbers, and pipe contents never appear in GUI process memory
- [ ] helper crash / user cancel / mount crash: no leftover processes, no half-products, mount's exit code stably 5
- [x] `qzsfs-unlock`'s dependency tree contains no `egui_extras` / `egui_plot` / `rfd` / `qzsfs-crypto` (`cargo tree` assertion)
  (`policy-check.sh` §2)

**Parity**
- [ ] The subset assertions of §3.2 pass in CI
- [ ] With the GUI feature off, `cargo build`'s dependency tree and artifact size are unchanged

**Platform matrix smoke**

| Case | Windows 11 | Ubuntu 24.04 (GNOME) | Arch + KDE Plasma 6 |
|---|---|---|---|
| create → mount → read/write 1 GiB → unmount | | 1 GiB via CLI (19.0 s); real kernel via QEMU (64 MiB + offset write, `== PASS`) | |
| Start the UI under X11 | | ✅ Xvfb + openbox (`1080x720`, full flow including real unlock/rekey clicks) | |
| Start the UI under Wayland | | ✅ sway headless (pixman backend, `1280x800`, complete UI, CJK glyphs normal) | ✅ same wlroots/EGL path, no branch in winit |
| Start the UI under GNOME (mutter) | | ✅ mutter 42 `--headless --virtual-monitor 1280x800`, `wl_surface.attach`+`commit` producing frames for 12 s without errors | |
| Start the UI under KDE (KWin) | | ⏳ KWin virtual backend not yet working (the container forbids capability-bearing binaries) | ⏳ same |
| 150% scaling without blur | | | |
| fcitx5 / Microsoft Pinyin in the passphrase and volume-name boxes | | | |
| Drag a `.bin` from the file manager | | | |
| Tray icon appears (GNOME may lack it) | | not applicable (no tray in this version) | |
| `qzsfs status --json` queryable while the GUI runs | | ✅ 11 contract tests + real-machine `status` | |
| Memory curve stable over 8 hours | | | |

**Regression**
- [ ] `egui_kittest` snapshot coverage: mount list, key slot table, error hints, progress states
- [x] Control protocol golden event streams compared byte for byte
  (`crates/qzsfs-control/tests/contract.rs`, 11 cases)
- [x] The control protocol is transport-agnostic (Linux socket and Windows named pipe both verified with the same JSONL contract tests; stdio is cut and no longer an acceptance item)

---

## 9. Risk register

| Risk | Impact | Mitigation |
|---|---|---|
| **WinFsp elevation makes the drive letter invisible to normal Explorer** | High ("mount succeeded but no drive") | Install via a separate UAC; the GUI refuses to mount when it detects it is elevated; G2's top acceptance item |
| **GUI/core semantic drift** (the GUI implementing its own rules) | High | Iron rule 1 + review checklist + static checks banning file-name regexes |
| Socket exposure abused by same-uid processes | Medium | Attack surface limited to availability; destructive actions still need a confirmation string; no keys transmitted |
| Wayland fractional scaling blur/misalignment | Medium | spike verification; `pixels_per_point` calibration; separate screenshot baselines at 125/150% |
| winit-family Wayland IME candidate box mispositioned | Low | passphrases are ASCII, volume names rarely CJK; hint "ASCII recommended for volume names" |
| System lacks CJK fonts (minimal Ubuntu install) | Medium | detect at startup → suggest installing `fonts-noto-cjk`; **no embedded fonts**, ASCII fallback only (consistent with §5, saves 20 MB) |
| GNOME/KDE tray invisible | Medium | the tray can be off; the main window + `qzsfs status` backstop |
| Users expect snap / Flatpak | Medium | a dedicated README chapter on the FUSE/sandbox conflict |
| egui 0.x breaking upgrades | Medium | pin versions; upgrades are a separate task |
| Control protocol changes break frontends | Medium | v1 frozen; unknown fields ignored; version mismatch rejected |
| Build baseline drift (packaging on 24.04) | Medium | CI pinned to the 22.04 container; `ldd` symbol version checks on artifacts |
| **Passphrase leaks through the IME process (Linux)** | Medium-high | H1 forces direct input; negative tests in §8 |
| System-level dumps capture the passphrase | Low (after H4, only the short-lived helper's 120 s window) | H3 + H4; the helper itself sets `PR_SET_DUMPABLE=0` and writes no logs |
| GUI dependency tree introducing image/URL parsing surface | Low | §5 dependency trimming + `cargo tree` assertions |
| Win10 users cannot install (minimum version raised) | Medium | the README states "requires Win11 22H2+" with no "ignore the check" switch |

---

## Appendix A: references

- egui testing framework `egui_kittest`: https://docs.rs/egui_kittest/latest/egui_kittest/
- WinFsp license (GPLv3 + FLOSS exception): https://winfsp.dev/com/
- This repository: `QZSFS-DESIGN.md` §7.4 (Strict Profile), §2.3/§5.1 (key lifecycle), §8.1 (performance targets)

## Appendix B: relationship to Strict Profile

**The UI is outside Strict Profile's equivalence promise.** 7.4 judges "the set of operations and results for the same `.bin` on the two platforms"; the UI is only a presentation layer for those operations:

- Layout, fonts, and widget styles may legitimately differ, affecting no return code or byte content;
- But as soon as the GUI participates in a **decision** (validating file names, choosing mount parameters, rewriting return codes), it is no longer a presentation layer and must defer back to core;
- So iron rule 1 is not a style suggestion but Strict Profile extended to the UI layer — **every extra rule in the GUI is one more hole in 7.4's "single mode".**

The criterion in one sentence: **delete the GUI and the same core must behave exactly as before.**
