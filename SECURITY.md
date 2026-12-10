# Security policy

QZFile stores data in a single encrypted volume (QZSFS) or a public-key envelope (QZSBOX). Bugs here mean lost
confidentiality or lost data. Read the scope first: much of what a storage tool is expected to defend against is
**out of scope by design**.

## Not audited

**This project has not been through an independent security audit.** The format is frozen and the tests are thorough,
but "no known break" is not "reviewed by cryptographers". Do not put data you cannot lose into it, and do not deploy it
where a failure is somebody else's incident.

## Reporting a vulnerability

Use **GitHub private vulnerability reporting** (repository → Security → Report a vulnerability). Do not open a public
issue, and do not attach a working exploit to a public thread.

If you cannot use GitHub, open a minimal public issue saying only "security contact needed" — no details — and a channel
will be arranged.

Please include:

- version (`qzsfs version` / `qzsbox version`) and the commit or tag,
- platform and mount backend (Linux FUSE3 / Windows WinFsp),
- a reproduction: exact commands, volume size, and, for QZSFS, whether the volume was created by `qzsfs mkfs`/`create`
  at that size,
- what you expected versus what happened, and why you think it is a security issue rather than a bug.

Never send real passphrases, real keys, or real user data. A truncated or synthetic image that still reproduces the issue
is more useful than a full one.

## What to expect

This is a volunteer-maintained project with no paid on-call:

| Stage | Target |
|---|---|
| Acknowledgement | within 7 days |
| Initial assessment (in scope or not, severity) | within 30 days |
| Fix or documented mitigation | best effort; security fixes take priority over features |

There is no bug bounty. Credit is given in `CHANGELOG.md` unless you ask otherwise.

After the fix, a GitHub security advisory and a `CHANGELOG.md` entry go out with the release that carries it. You are
shown the advisory text before it is published, and can ask for publication to wait until you have upgraded.

## Supported versions

`0.1.x` is the only release line, and only the newest tag in it gets fixes. `main` is the stable line; `dev` runs ahead
of it and carries no support. There is no backport branch: an older tag is fixed by moving to the next one, and a flaw
in the on-disk format is a new SPEC version with fresh volumes rather than a patch applied to existing images.

## In scope

- Cryptographic core: AES-256-GCM block layer, AES-256-SIV name encryption, Argon2id KDF, key slots, HKDF-SHA256
  derivation, QZSBOX X25519 + XChaCha20-Poly1305 sealing.
- Format parsing: header, superblock, key slots, capsule header — anything that should be rejected but is accepted
  (unknown version, undefined feature bit, non-zero reserved field, `capsule_type=2`).
- Position binding / tamper detection: AAD binding of `block_id ‖ class` and directory entries to
  `parent_inode ‖ dir_generation`; block swapping, relocation, truncation, replay within a mounted volume.
- Plaintext leakage: any path where plaintext or key material reaches disk, swap, logs, argv, or the environment
  unexpectedly.
- Passphrase channel: `--passphrase-fd` frame parsing, the `qzsfs-unlock` helper, and the GUI never holding a passphrase.
- Control channel: `AF_UNIX` socket / named pipe authentication, session directory permissions, command injection between
  a mount and its clients.
- Privilege and filesystem issues on the mount path that lead to data disclosure beyond the mount point.
- Design flaws: anything in [docs/SPEC.md](docs/SPEC.md), [docs/QZSBOX-SPEC.md](docs/QZSBOX-SPEC.md) or the
  [threat model](docs/THREAT-MODEL.md) that is wrong, and any guarantee the documents make that the code does not keep.
- Dependencies: an advisory against a crate in the `deny.toml` allowlist that our code reaches. The crate's own bug is
  fixed upstream; tell us anyway, because the fix decides what we ship.

## Out of scope by design

These are documented non-goals, not bugs. See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for the reasoning.

- **Source authentication for QZSBOX.** v1 provides confidentiality and integrity, not signatures. "I could open it" does
  not mean "the sender is who they claim". Substituted public keys have no technical countermeasure — verify fingerprints
  out of band.
- **Whole-image rollback.** An older copy of the volume swapped in wholesale is not detected in v0.1.0 (`epoch` and
  `mount_count` exist in the format; the host-side comparison is not implemented).
- **Ransomware / deletion resistance.** There is no second copy; `destroy` clears the key slots and the data is gone.
- **Deniable / hidden volumes.** Not implemented, no format bits reserved.
- **Platform equivalence of hardening.** Anti-screen-capture is Windows-only and only covers the passphrase window;
  dump suppression is `Applied` on Linux but only `Mitigated` on Windows.
- **Bugs in WinFsp or the kernel FUSE layer** — report those upstream. Do tell us if QZFile misuses their API.
- **Attacks requiring the passphrase or an unlocked mount**, unless they escape the stated model (for example: writing
  outside the volume, or reading another volume's data).
- Missing features listed in the README ("known gaps"), such as `rekey`, `lease break`, `fsck -y`, memory locking.

## Safe harbour

Good-faith research on your own data, or on data you are authorised to test, will not be pursued. Keep testing local:
do not probe other people's volumes, and do not run destructive tests against shared machines.
