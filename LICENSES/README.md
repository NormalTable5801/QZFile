# License texts bundled with QZFile

The project itself is `GPL-3.0-or-later`; the full text is [../LICENSE](../LICENSE). Files here cover third-party
components that are shipped inside QZFile artifacts and whose licenses require the text to travel with the data or code.

| File | Covers | Why it is here |
|---|---|---|
| `OFL-1.1.txt` | Noto Emoji Regular | OFL requires the license text with the font data |
| `Ubuntu-font-1.0.txt` | Ubuntu Light | Same requirement in the Ubuntu Font License |
| `MIT-Hack.txt` | Hack Regular (and its DejaVu public-domain heritage) | MIT requires the notice with copies |
| `MIT-emoji-icon-font.txt` | `egui-icons.ttf`, a subset of emoji-icon-font | MIT requires the notice with copies |

Two components are **not** in this directory because their obligations are discharged differently:

- `winfsp` / `winfsp-sys` are GPL-3.0 and are covered by [../LICENSE](../LICENSE) — the same license, applied to the
  combined work. See [../THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md) §1.1.
- The WinFsp runtime DLL is not distributed by this project at all; the user installs it.

If you redistribute a QZFile binary, keep this directory with it.
