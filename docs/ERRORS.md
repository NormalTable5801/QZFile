# Family Error Code Table (ERRORS v0.1)

> One table governs three CLIs (`qzsfs` / `qzsbox` / `qzsfs-unlock`) and two mount backends. This is the conclusion of D8.
> QZSBOX's original 0–7 are all kept and never renumbered; QZSFS adds 8 and 9 on top. The GUI only maps `code → message` and **never defines its own code values** (UI §4.6).
> Hard rule: **code values are stable, messages may change, meanings must never drift**. Changing one requires a review and a matching update to the message snapshots in §4.

---

## 1. Exit codes

| Code | Meaning | QZSFS | QZSBOX | The user's next step |
|---|---|---|---|---|
| 0 | Success | ✅ | ✅ | — |
| 1 | Usage error | ✅ | ✅ | Check `--help`; missing or mutually exclusive arguments |
| 2 | I/O error | ✅ | ✅ | Source missing, disk full, permissions, image too short |
| 3 | Authentication failure | ✅ | ✅ | Data is damaged (tampering/truncation/wrong key): resend, or run `fsck` |
| 4 | Key mismatch | ✅ | ✅ | Not a problem with this key: switch slot or key file |
| 5 | Unlock failure | ✅ | ✅ | Wrong passphrase or changed Argon2 parameters: retype, do not retry forever |
| 6 | Unsupported format | ✅ | ✅ | Unknown magic/version/algorithm bits/reserved bits; or v1 meeting `capsule_type=2` |
| 7 | State conflict | ✅ | ✅ | Target exists, already mounted, or layout fields contradict each other |
| 8 | Rollback rejected | ✅ | — | The image is older than this machine's record: verify the source, then use `lease break`/recovery |
| 9 | Manual intervention required | ✅ | — | `write_ops` exhausted and `rekey` needed, self-check invariant failed, rollback record corrupted |

**Codes 3 / 4 / 5 must stay distinct from one another, but 3 must stay uniform inside**: a wrong key and corrupted ciphertext produce the same outward message (the original requirement in the QZSBOX appendix), otherwise it becomes a padding oracle. In QZSFS, a failed block tag maps to 3, failing to unwrap a key slot maps to 5, and no match among all eight slots maps to 4.

`qzsfs-agent` reuses the same family codes: 1 usage / invalid policy, 2 I/O, 3 crypto or audit failure, and 7 state conflict (image locked by another session, session already ended). Policy denials inside an MCP session are **not** process exit codes; they are tool results with `isError: true` and a `reason: message` text (see `docs/AGENT-MODE.md`).

---

## 2. errno mapping (used by mount backends)

core produces only family error codes; the backend translates them into POSIX errno. **The same operation must yield the same errno on both ends** (Strict Profile).

| Scenario | errno | Source |
|---|---|---|
| Block AEAD failure, unrecoverable journal | `EIO` | 3 |
| Unknown/unsupported capability (xattr, ADS, immutable) | `ENOTSUP` | 6 |
| Illegal file name (reserved characters, reserved device names, trailing dot/space) | `EPERM` | 6 |
| Name over 255 UTF-16 units, path over 4096 B | `ENAMETOOLONG` | 6 |
| Duplicate name after case folding | `EEXIST` | 7 |
| Target already exists (`open --force` omitted) | `EEXIST` | 7 |
| `truncate` while `mmap`ped | `EBUSY` | 7 |
| Read-only mount / `write_ops` exhausted | `EROFS` | 9 |
| Out of capacity (nominal capacity or host disk) | `ENOSPC` | 2 |
| Permission bits do not match | `EACCES` | — |
| Not found | `ENOENT` | — |

Three branches that must never appear: `EBUSY` for "deleting/renaming an open file" (uniform POSIX: succeeds), `ENOTSUP` for setuid execution (bits preserved, semantics inert, no error), and any "platform unsupported → downgrade" branch.

---

## 3. Control protocol (JSONL)

| Situation | Handling |
|---|---|
| Unknown `v` | Reject, exit code 6 (the version is a hard boundary) |
| Unknown `type` / unknown field | Ignore and log — **the only place in the project where lenient reading is allowed**, because the control protocol does not participate in data correctness |
| `seq` gap | Warn, do not replay; request `info` when a full snapshot is needed |

The `code` of an `error` event can only be 0–9 from §1; `msg` is for humans, `hint` is the next action.

---

## 4. Message rules (baseline for snapshot tests)

> Every message below is the literal text the CLI prints. CLI text is English (see `CONTRIBUTING.md` §User-visible strings);
> `docs/` quotes it verbatim, so a change to the wording is a change to this section.

1. A successful `qzsbox open` says only "**authentication passed: content intact, untampered**" (followed by the plaintext size in parentheses), and **must not** contain "from/sender/verified identity".
2. `qzsbox inspect` always prints "anonymous delivery: origin cannot be verified" for `type=1`.
3. Output for 100 wrong passphrases must be word-for-word identical (exit code 5), with no "getting closer/try again".
4. When `qzsfs info` runs without `-k`, the usage column prints "passphrase required" rather than guessing a number.
5. Any "we guarantee…" message must have a matching SPEC section, or it is deleted (rule 1.2).

---

## 5. Relationship to existing documents

| This document | Source |
|---|---|
| §1 codes 0–7 | QZSBOX appendix (kept verbatim) |
| §1 codes 8, 9 | New |
| §2 | Capability boundaries of QZSFS §7.4.2 / §2.2 |
| §3 | UI §4.5 |
| §4 | QZSBOX §7.3, QZSFS §12, rule 1.2 |
