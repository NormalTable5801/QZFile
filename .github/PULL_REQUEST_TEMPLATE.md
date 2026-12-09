## What this changes

<!-- One paragraph. If it fixes an issue: Refs #NN. -->

## Why

<!-- The argument, not the announcement. If behaviour and a design doc disagree, say which one this fixes. -->

## Checklist

- [ ] Commits are signed off with my own identity (`git commit -s`) — DCO, no CLA
- [ ] `scripts/gate.sh` (or `scripts/gate.ps1` on Windows) passes on the platform I touched
- [ ] Tested on: <!-- Linux FUSE3 / Windows WinFsp / unit tests only -->
- [ ] No new `unsafe` (or: discussed in an issue first, linked here)
- [ ] No new dependency (or: `docs/DEPENDENCIES.md` §3, `deny.toml`, and `THIRD-PARTY-NOTICES.md` updated in this PR)
- [ ] Format change? Then SPEC version, both SPEC docs, and golden vectors are updated together
- [ ] User-visible change: `README.md` and `README.EN.md` both updated
- [ ] Not a security issue (those do not go through a PR — see `SECURITY.md`)
