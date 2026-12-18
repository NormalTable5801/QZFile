# Contributing to QZFile

Thanks for looking. The short list of rules below.

Read this file before opening a pull request. If a rule below blocks what you want to do, open an issue before
writing code.

## Maintainers

QZFile is maintained by [@NormalTable5801](https://github.com/NormalTable5801) and the project's collaborators.
Maintainers decide what enters the codebase; where a decision follows from the design, it is explained by citing the
doc. This section is updated in the same commit that grants someone commit access.

## Ground rules

The five rules come from the design:

1. **Single profile.** No compatibility switches, no "lenient read" path, no version negotiation.
2. **No semantic downgrade.** A feature is either implemented or explicitly refused; nothing silently degrades.
3. **Unknown means reject.** Unknown version, undefined feature bit, non-zero reserved field, unexpected magic: error out.
4. **No home-grown cryptography.** Only the crates listed in `docs/DEPENDENCIES.md` §3 and `deny.toml`; no new primitive,
   no new mode, no "temporary" workaround in the crypto layer.
5. **Format layers stay dependency-free.** `qzsfs-format` and `qzsbox-format` keep an empty `[dependencies]`. They are the
   one implementation the writing side and the mounting side share, so they must stay auditable and fuzzable on their own.
   Their error types are hand-written (`Display` + `impl std::error::Error`) for that reason. Adding any crate there —
   `thiserror` included — gives the property up and needs a review.

Two more that are enforced by the build: `unsafe_code = "deny"` (workspace lints) and `clippy::unwrap_used` /
`expect_used` / `panic` as warnings. A PR that needs `unsafe` must be discussed in an issue first.

## Building

Prerequisites: **Rust 1.98** (`rust-toolchain.toml` pins it; edition 2024).

Linux: `libfuse3-dev`; for the GUI also a CJK font (`fonts-noto-cjk` or `noto-fonts-cjk`).

Windows: the **msvc** toolchain plus the WinFsp runtime. Two commands, both needed:

```powershell
rustup set default-host x86_64-pc-windows-msvc
rustup default 1.98.0
```

```bash
cargo build --release -p qzsfs-cli -p qzsbox-cli -p qzsfs-mkfs
cargo build --release -p qzsfs-gui --features gui   # GUI needs the feature
```

Build the GUI **last**: `cargo test --workspace` builds the bin target without `gui` and overwrites the GUI exe with a
~129 KB stub that opens a dialog instead of a window.

## Gate

CI runs the same command a human runs; do not invent a second path.

```bash
scripts/gate.sh                                # Linux: fmt + clippy + test + deny
pwsh scripts/gate.ps1                          # Windows: same gate
scripts/gate.sh --with-golden --with-scale     # plus 8 GiB golden image and 100k-file scale run
```

A PR is expected to pass `gate` on at least the platform it touches. State in the PR which platforms you ran; CI
passing is not the same as both sides behaving the same.

## Tests

`cargo test --workspace` is the baseline. The tests marked `#[ignore]` need a real mount (FUSE3 or WinFsp) and
are run by hand:

```bash
cargo test --workspace -- --ignored           # needs libfuse3-dev, /dev/fuse, root or fusermount3
scripts/mount-readonly-smoke.sh
scripts/mount-rw-smoke.sh
```

If your change touches the on-disk format, the golden vectors in `crates/*/tests/data/*.hex` and the 8 GiB image check are
part of the review. A format change is a version bump, a doc change, and a vector regeneration in one commit — not three.

## Branches

Two long-lived branches. Feature branches are optional and can be named however you like; what matters is where they
merge.

- **`dev`** — integration. This is where work lands. It is expected to stay green (`gate` passes), but the CLI surface
  and the docs may still move between releases; treat it as the unstable line.
- **`main`** — stable. This is what a user should clone and what gets tagged. It only moves on a release (a merge from
  `dev`) or on a hotfix, and a hotfix is merged back into `dev` in the same breath.

`dev` is normally **ahead of** `main`, sometimes by many commits. `main` ahead of `dev` means a hotfix that has not
been merged back yet.

**Open pull requests against `dev`.** A PR against `main` will be asked to retarget unless it is a hotfix for a released
bug.

## Commits

- One logical change per commit; English commit message, imperative mood, first line under 72 characters.
- Prefix the subject with one of `fix:`, `feat:`, `docs:`, `refactor:`, `chore:`; a scope in parentheses is fine
  (`docs(winfsp): ...`). `refactor:` is for restructuring code without changing behaviour.
- Contributions come in under the project license, GPL-3.0-or-later, outbound.
- Reference the issue in the body (`Refs #12`) when there is one.

## Documentation

- `docs/` and `README.md` are English. `README.zh-CN.md` is the Simplified Chinese twin; a user-visible change updates
  both, or the PR is incomplete.
- Design docs are the specification: if behaviour and `docs/SPEC.md` disagree, that is a bug in one of them, and the PR
  must say which one it fixed.
- New dependencies: update `docs/DEPENDENCIES.md` §3, `deny.toml`, and `THIRD-PARTY-NOTICES.md` in the same commit.

### Writing rules

The words below were carried over from the design discussions and read wrongly in English. This is a style rule, not a
design decision: nothing here changes a conclusion in any document.

| Do not write | Write | Why |
|---|---|---|
| discipline (for the project's rules) | rule, the rules | "Cryptographic discipline" reads as the academic field, not as a set of rules this project follows. Use "rule 1.3", not "discipline 1.3". |
| iron rule | hard rule | Same meaning, ordinary English. |
| red line | hard limit | "Red line" is policy jargon; the documents mean a limit that ends the procedure. |
| land, lands, landed, landing | the actual verb: implemented, shipped, appears, is recorded in, done | Used as a name for a place, write what the place is: "enforcement point" (which layer guarantees it), "defined in" (which document pins it). |
| member, member document | component, design document | "Member" suggests a person or an organisation. |
| carrier | container (the `.bin` on disk), transport (a socket or pipe) | One word for two unrelated things is what caused the confusion. |
| leak surface | what it leaks, exposure | A table header reads "What it leaks". |
| trap | pitfall | "Trap" suggests something planted on purpose. |
| ruler | baseline | A measurement to compare later work against. |
| "In one sentence:" (as a lead-in) | nothing — write the sentence | The label announces brevity instead of being brief, and it invites a compressed sentence that then needs a second pass to unpack. |

One bold span per paragraph is emphasis; three is decoration. A document's version history belongs at the end of the
document, under `## Revision history`; the top says what the document is. Prefer the concrete verb — if a sentence
needs a metaphor to work ("lands", "lives", "carries"), check whether the literal verb says it better.

```bash
grep -nE '\b(discipline|iron rule|red line|land(s|ed|ing)?|member document|leak surface|carrier|traps?|ruler)\b' \
  docs/*.md README.md | grep -v 'work lands'
```

Some hits are ordinary English (`work lands in `dev``, `sequential writes land contiguously`). Read each one; the rule
is about the calque, not the spelling.

### User-visible strings

- Every string a user reads from a command is English,
  written to be pasted into a bug report. Machine-readable keys (`info`/`stat`/`fsck --porcelain`, `--progress=jsonl`,
  the control channel) are lower-case English and never change for style reasons.
- The GUI (`qzsfs-gui`) has two languages. Static labels, buttons, hover text, and status words live in
  `crates/qzsfs-gui/src/i18n.rs`, keyed by their Chinese text; a new label goes in that table in the same commit, and
  `i18n::tests::every_key_is_translated` fails when one is missing. Text produced by an action — command output, error
  text, log lines, the equivalent CLI line — stays English in both languages, so the log can be compared with a
  terminal. The language preference is stored in the platform config directory (`settings.json`), not with the volume.

## Reporting bugs and asking questions

Use the issue templates. For anything that looks like a security problem, stop and read [SECURITY.md](SECURITY.md) —
do not open a public issue with details.

For something big, open an issue with the design sketch first.
