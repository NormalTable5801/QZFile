# Third-party notices

QZFile is licensed under **GPL-3.0-or-later** (see [LICENSE](LICENSE)).
This file records every third-party component whose code, binaries, or data end up inside QZFile artifacts, and the
obligations that follow. It is generated from `Cargo.lock` and refreshed on every dependency change.

- Project copyright: `Copyright (C) 2026 QZFile contributors`
- Inventory snapshot: 2026-12-17, `Cargo.lock` as committed at `pr/lro-steven-aq`, **423 registry crates** (the per-license counts in §2 were last recomputed on 2026-12-09 at 401 crates; PR #8 adds 13 × `MIT OR Apache-2.0`, 1 × `Apache-2.0 OR MIT` (`utf8parse`) and 1 × `MIT` (`strsim`) — all already in the allow-list, no new license category)

## 1. Components that carry obligations

| Component | Version | License | Where it is used |
|---|---|---|---|
| `winfsp` | 0.13.2+winfsp-2.1 | **GPL-3.0** (only) | Rust bindings, statically linked into Windows binaries |
| `winfsp-sys` | 0.12.1+winfsp-2.1 | **GPL-3.0** (only) | Raw FFI layer, same |
| `epaint_default_fonts` | 0.38.0 | MIT OR Apache-2.0 **AND** OFL-1.1 **AND** Ubuntu-font-1.0 | Font data embedded in the GUI binary |
| `self_cell` | 1.3.0 | Apache-2.0 OR GPL-2.0-only | Build-time only; Apache-2.0 branch taken |
| `r-efi` | 5.3.0 / 6.0.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | Windows UEFI dependency chain; MIT branch taken |

### 1.1 The Windows binary is effectively GPL-3.0

`winfsp` and `winfsp-sys` are licensed **GPL-3.0** (version 3 only, no "or later"). They are statically linked into
`qzsfs-winfsp.exe` and `qzsfs-gui.exe`. A combined work carrying GPL-3.0-only code cannot be offered under "or later"
terms, so:

- the **repository source** is offered as `GPL-3.0-or-later` (all code written for this project);
- a **Windows binary** distributed from this repository is, as a whole, under **GPL-3.0 (v3)**, and distributing it
  obliges you to convey the Corresponding Source — for a release that means pointing at the exact tag it was built from
  and shipping source alongside the download.

Linux and Arch artifacts do not link either crate and carry no such obligation; they are plain `GPL-3.0-or-later`.

### 1.2 WinFsp itself is not bundled

The WinFsp runtime (`winfsp-x64.dll`) is a **prerequisite the user installs**, resolved at runtime via
`winfsp_link_delayload()`. It is not linked, not shipped, not placed in any package produced by `scripts/`.
WinFsp is `GPLv3 + FLOSS exception`; that exception covers use of WinFsp through its documented interfaces, and it does
not reach the `winfsp` / `winfsp-sys` crates above — those are separate works by a different author.

### 1.3 Embedded fonts

The GUI enables egui's `default_fonts` feature, which embeds four font files. Their licenses require the texts to travel
with the data, so they are kept in [LICENSES/](LICENSES/) and must stay in any binary distribution:

| Font | License | Text |
|---|---|---|
| Hack Regular | MIT (with DejaVu public-domain heritage) | [LICENSES/MIT-Hack.txt](LICENSES/MIT-Hack.txt) |
| Noto Emoji Regular | SIL OFL 1.1 | [LICENSES/OFL-1.1.txt](LICENSES/OFL-1.1.txt) |
| Ubuntu Light | Ubuntu Font License 1.0 | [LICENSES/Ubuntu-font-1.0.txt](LICENSES/Ubuntu-font-1.0.txt) |
| emoji-icon-font subset (`egui-icons.ttf`) | MIT | [LICENSES/MIT-emoji-icon-font.txt](LICENSES/MIT-emoji-icon-font.txt) |

No CJK font is embedded; Chinese text is rendered through a system font found at runtime (see README "Platforms").

## 2. Everything else

The remaining 397 crates are permissive and are used under one of these, in descending frequency:

| License expression | Crates |
|---|---|
| `MIT OR Apache-2.0` | 188 |
| `MIT` | 78 |
| `Apache-2.0 OR MIT` / `MIT/Apache-2.0` / `MIT / Apache-2.0` | 59 |
| `Apache-2.0` (alone or with LLVM exception) | 19 |
| `Zlib` variants | 14 |
| `BSD-3-Clause` variants | 9 |
| `Unlicense` variants | 6 |
| `Unicode-3.0` | 6 |
| `BSL-1.0` | 2 |
| `0BSD` variants | 4 |
| `ISC` | 1 |
| `CC0-1.0` variants | 2 |

All of them sit inside the allow-list in [deny.toml](deny.toml), which `cargo deny check licenses` enforces in CI. No
crate is used under a copyleft term other than the two `winfsp` ones listed above.

## 3. Regenerating this inventory

```bash
cargo deny check licenses          # fails on anything outside deny.toml's allow-list
cargo metadata --format-version 1  # the resolved graph this file is built from
```

The per-crate license fields come straight from each package's `Cargo.toml` in the registry cache, so the table above can
be rebuilt from `Cargo.lock` without network access. When adding a dependency: update this file, `deny.toml`, and
`docs/DEPENDENCIES.md` §3 in the same commit — the project's rule is one new dependency = one review.

## 4. Written offer

For any artifact distributed from this repository, the Corresponding Source is the repository itself at the release tag;
where a binary is offered for download, the source archive of the same tag is offered next to it.
