# Contributing to QZFile

Thanks for looking. This is a small project that has just been opened up, so the process is deliberately small:
decisions are made by the maintainers together, there is no CLA and no bot bureaucracy — but a few disciplines are
non-negotiable because they are the product.

Read this file before opening a PR. If something here blocks a change you want to make, open an issue first; it is
cheaper than a rejected patch.

## Ground rules

The five disciplines come from the design and are not up for negotiation in a PR:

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
`expect_used` / `panic` as warnings. A PR that needs `unsafe` must be discussed in an issue first — that rule protects the
project more than any single feature is worth.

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

A PR is expected to pass `gate` on at least the platform it touches. Say in the PR which platforms you actually ran —
"CI is green" is not the same statement as "both ends behave the same" (see `docs/DUAL-PLATFORM.md`).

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

So `dev` is normally **ahead of** `main`, sometimes by many commits. `main` being ahead means a hotfix that has not been
merged back yet.

**Open pull requests against `dev`.** A PR against `main` will be asked to retarget unless it is a hotfix for a released
bug.

## Commits and sign-off

- One logical change per commit; English commit message, imperative mood, first line under 72 characters.
- Prefix the subject with one of `fix:`, `feat:`, `docs:`, `refactor:`, `chore:`; a scope in parentheses is fine
  (`docs(winfsp): ...`). `refactor:` is the one for restructuring code without changing behaviour. A few older
  commits carry a `Normal:` prefix by mistake — that is a name, not a type; do not copy it.
- **DCO**: every commit must be signed off (`git commit -s`), certifying you wrote it or have the right to submit it
  (https://developercertificate.org). Sign with **your own** git identity — never a project-wide placeholder, a borrowed
  name, or someone else's address, and an agent must never sign on a human's behalf. There is no CLA: contributions come
  in under the project license, GPL-3.0-or-later, outbound.
- Reference the issue in the body (`Refs #12`) when there is one.

## Documentation

- `docs/` is English. `README.md` is Chinese, `README.EN.md` is its English twin — a user-visible change updates **both**,
  or the PR is incomplete.
- Design docs are the specification: if behaviour and `docs/SPEC.md` disagree, that is a bug in one of them, and the PR
  must say which one it fixed.
- New dependencies: update `docs/DEPENDENCIES.md` §3, `deny.toml`, and `THIRD-PARTY-NOTICES.md` in the same commit.

## Reporting bugs and asking questions

Use the issue templates. For anything that looks like a security problem, stop and read [SECURITY.md](SECURITY.md) —
do not open a public issue with details.

Small, focused PRs get reviewed faster than large ones. If you are planning something big, open an issue with the design
sketch first; the project would rather decline a feature early than reject a finished patch.
