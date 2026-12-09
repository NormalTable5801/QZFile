# QZSBOX Byte-Level SPEC (v0.1)

> Basis: `docs/QZSBOX-DESIGN.md` §3–§6 (v0.6). This document specifies "what a capsule looks like" in enough detail to implement directly: constants, offsets, fields, validation order, rejection codes.
> Same discipline as the QZSFS SPEC: **fixed-length regions first, no scanning for boundaries, deterministic parsing, reject anything unknown**.
> Design conclusions are unchanged. Where the original left a point open and the implementation must choose one of two options, the choices are collected in §13, each marked "added by this document"; reviewers only need that section.

---

## 1. Constants

| Name | Value | Notes |
|---|---|---|
| `MAGIC` | `"QZSBOX01"` | 8 B, no NUL |
| `FORMAT_VER` | 1 | Unknown versions rejected |
| `CAPSULE_TYPE_PLAIN` | 1 | The only output of v1 |
| `CAPSULE_TYPE_SIGNED` | 2 | **Rejected by the v1 reader**; never produced by the writer |
| `AEAD_ID_XCHACHA20_POLY1305` | 1 | Other values rejected |
| `KDF_ID_HKDF_SHA256` | 1 | Other values rejected |
| `CHUNK_SIZE` | 65536 | Fixed; other values rejected |
| `HEADER_LEN` | 64 | |
| `SLOT_LEN` | 112 | `slot_count` is always 1 in v1 |
| `SLOT_COUNT_V1` | 1 | Other values rejected |
| `META_MAX` | 1024 | `meta_len ∈ 0..=1024` |
| `TAG_LEN` | 16 | Poly1305 |
| `NONCE_LEN` | 24 | XChaCha20 |
| `FILE_KEY_LEN` | 32 | |
| `TRAILER_HDR_LEN` | 4 | type=2 only |
| `SIG_ENTRY_LEN` | 72 | 8-byte fingerprint + 64-byte signature, type=2 only |

All integers are **little-endian**. All lengths are in bytes unless stated as "blocks".

---

## 2. Global layout

```
offset          region    length
0               Header    64 B        plaintext
64              Slot      112 B       plaintext (contains the 8 B recipient fingerprint)
176             Meta      meta_len B  AEAD ciphertext; meta_len=0 means no meta
176+meta_len    Body      Σ(len_i+16) one record per chunk
[end]          Trailer   4+72n B     type=2 only; the v1 reader rejects type=2 outright
```

- Total length = `176 + meta_len + plaintext_len + n_chunks × 16 + (type=2 ? trailer : 0)`
- `n_chunks = max(1, ceil(plaintext_len / 65536))`
- Smallest capsule (empty file, no meta) = **192 B** (64 + 112 + 16, the tag of one zero-length record)
- All lengths are **computed** from `plaintext_len` / `meta_len`, never discovered by scanning: truncation and trailing garbage inevitably break the length equation → reject (code 3)

---

## 3. Header (0..64)

| Offset | Length | Field | Value / rule |
|---|---|---|---|
| 0 | 8 | `magic` | `QZSBOX01` |
| 8 | 1 | `format_ver` | 1; otherwise → code 6 |
| 9 | 1 | `capsule_type` | 1; **2 → code 6 (stop decrypting)**; otherwise → code 6 |
| 10 | 1 | `aead_id` | 1; otherwise → code 6 |
| 11 | 1 | `kdf_id` | 1; otherwise → code 6 |
| 12 | 4 | `chunk_size` | 65536; otherwise → code 6 |
| 16 | 8 | `plaintext_len` | u64, raw byte count |
| 24 | 2 | `slot_count` | 1; any other value (including 0, 2–65535) → code 6 |
| 26 | 2 | `meta_len` | 0–1024; >1024 → code 6 |
| 28 | 36 | `reserved` | All zero; non-zero → code 6 |

**The plaintext header carries no creation time, no file name, no sender.** Without a passphrase, `inspect` can report only: type, fingerprint, `plaintext_len`, `meta_len`. This is the structural guarantee behind §12 "a keyless inspect cannot infer content", not mere restraint in wording.

---

## 4. Slot (64..176)

| Offset | Length | Field |
|---|---|---|
| 0 | 8 | `recipient_tag` = the recipient's `identity_tag` |
| 8 | 32 | `ephemeral_pub` |
| 40 | 24 | `wrap_nonce` |
| 64 | 48 | `wrapped_file_key` = 32 B ciphertext + 16 B tag |

`recipient_tag` exposes in plaintext "who this is for" (threat model §2.2, unprotected item 4), in exchange for letting `inspect` decide "is this for me" without touching the private key (the 4-versus-3 split depends on it).

---

## 5. Meta (176..176+meta_len)

- The plaintext is JSON, key `k_meta`, nonce = `0^24`, AAD = `header[0..64] ‖ slot[0..112]` (176 B total)
- `meta_len = 0` → the region does not exist at all (no tag, no ciphertext), not "empty ciphertext"
- `meta_len ≠ 0` → must be `AEAD(json) ‖ tag`, length = len(json) + 16
- The original file name lives only here; no plaintext name may appear anywhere on disk

Fields (key order fixed, see §13.4):

```json
{"name":"quarterly-report.pdf","mtime":1767225600,"mode":420,"note":"","sender_hint":"zhang"}
```

`mode` holds POSIX permission bits (e.g. 420 = 0o644), taken from the source file by `seal`; `sender_hint`
is **self-declared** and the UI must mark it untrusted.

`mode` restoration semantics (the `open` side; both ends must agree):

| Platform | `open` behavior | Criterion |
|---|---|---|
| Unix | `set_permissions(mode & 0o777)`, restored verbatim | `stat -c %a out` matches the value in the capsule |
| Windows | Read-only attribute only: `mode & 0o444 == 0` (all three read bits clear) → set read-only; everything else **explicitly ignored** | `(Get-Item out).IsReadOnly` |

This is a **deliberate trade-off**, not "not done yet": Windows has no POSIX permission bits, and inventing a
mapping (say, turning `0o755` into "executable") would make the same capsule yield different visible attributes
on the two systems. Restoration happens **before the rename** (set on the temporary file, then `rename`), so there
is no window where "the file lands first and permissions follow". An earlier version recorded `mode` in `seal` but
did not read it in `open` — "recorded but unused" is worse than not recording, and it now follows the table above.

---

## 6. Body

```
record_i  = ciphertext_i ‖ tag(16)
len_i     = CHUNK_SIZE, last chunk = plaintext_len mod CHUNK_SIZE
n_chunks  = max(1, ceil(plaintext_len / CHUNK_SIZE))
nonce_i   = 0^16 ‖ BE64(i)                    // 24 B, high 16 B always zero
aad_i     = BLAKE3(header ‖ slot) ‖ BE64(i) ‖ final
final     = 1 (this is the last chunk) / 0 (otherwise)   // 1 B
```

- `plaintext_len = 0` → `n_chunks = 1`, `len_0 = 0`: even an empty file is fully authenticated
- `len_i` for chunk i is determined by `plaintext_len` and **must never be inferred from the actual file length**
- `0^16 ‖ BE64(i)` is a nonce, not counter state: `i` starts at 0, up to `2^64` chunks per capsule, never reused

---

## 7. Trailer (type=2 only)

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | `sig_count` n (1 when written by v2, 1–8 when read) |
| 1 | 3 | `reserved` all zero; non-zero → code 6 |
| 4 | 72n | n × { `signer_tag`(8) ‖ `sig`(64) } |

**v1 has exactly one behavior**: on reading `capsule_type = 2` it returns code 6 at step 3 of §9 and **parses no trailer and decrypts nothing**. The reason is not "not implemented yet" but "decrypting while ignoring a signature is more dangerous than not supporting signatures" (design §7.3 item 1).

---

## 8. Key derivation

| Name | Derivation | Length | Purpose |
|---|---|---|---|
| `ss` | `X25519(eph_sk, recipient_pub)` | 32 | Shared secret; **an all-zero result is rejected** (low-order point) |
| `k_wrap` | `HKDF-SHA256(ss, salt=SHA256(recipient_pub ‖ eph_pub), info="qzsbox:v1:wrap")` | 32 | Wraps `file_key` |
| `file_key` | `CSPRNG(32)`, unique per capsule | 32 | One new key per capsule; reuse trips an assertion |
| `k_chunk` | `HKDF-SHA256(file_key, salt=0^32, info="qzsbox:v1:chunk")` | 32 | Per chunk of the Body |
| `k_meta` | `HKDF-SHA256(file_key, salt=0^32, info="qzsbox:v1:meta")` | 32 | Meta |

The AAD of `wrapped_file_key` = `header[0..64] ‖ recipient_tag ‖ eph_pub` (104 B): swapping the header, the slot, or the ephemeral public key all make unwrapping fail.

---

## 9. Parse order (fixed, non-interchangeable)

The reader makes a single pass and returns the corresponding code at the first unmet condition:

1. Length ≥ 176 → otherwise code 6 (not even a full header; this is not "a broken file")
2. `magic` → code 6; `format_ver` → code 6
3. **`capsule_type` ≠ 1 → code 6** (including =2)
4. `aead_id` / `kdf_id` / `chunk_size` / `slot_count` / `meta_len` / `reserved` → code 6
5. Compute the expected total length from `meta_len` + `plaintext_len`; a mismatch with the actual file length → code 3
6. Select the private key by `recipient_tag`; no match → code 4
7. Unlock the private key (passphrase) → failure code 5
8. All-zero `X25519` output → code 3; failure to unwrap `file_key` → code 3 (**the same message as "wrong key", to avoid an oracle**)
9. Decrypt the Body chunk by chunk; any failure → code 3, delete the temporary file
10. `fsync` → atomic rename; target exists → code 7

Steps 1–5 **touch no cryptography**, so `inspect` can stop after step 5.

---

## 10. Private key file (`QZSKEY01`)

| Offset | Length | Field | Value |
|---|---|---|---|
| 0 | 8 | magic | `QZSKEY01` |
| 8 | 1 | version | 1 |
| 9 | 1 | kdf_id | 1 = Argon2id |
| 10 | 1 | aead_id | 1 = XChaCha20-Poly1305 |
| 11 | 1 | reserved | 0 |
| 12 | 4 | `m_cost` (KiB) | 262144 |
| 16 | 4 | `t_cost` | 3 |
| 20 | 4 | `p_cost` | 4 |
| 24 | 32 | `salt` | |
| 56 | 24 | `nonce` | |
| 80 | … | `wrapped_blob` | plaintext + 16 B tag |

`wrapped_blob` plaintext = `ver(1) ‖ enc_sk(32) ‖ enc_pub(32) ‖ sign_sk(32) ‖ sign_pub(32) ‖ created(8) ‖ name_len(1) ‖ name`, minimum 138 B; total = 80 + 138 + n + 16.

AAD = header `0..80`: KDF parameters, salt, and nonce are bound into authentication, so lowering `m_cost` cannot lower the cost — it only makes the file undecryptable.

**v1 generates `sign_*` but does not use them** (design §7.7: `identity_tag` binds both enc and sign; if v1 generated only enc, every already-verified fingerprint would be invalidated).

---

## 11. Public keys and fingerprints

| Item | Form |
|---|---|
| enc public key | bech32, HRP `qzsbox`, 32 B → 65 characters total |
| sign public key | bech32, HRP `qzsboxsign`, 69 characters total |
| `identity_tag` | `BLAKE3("qzsbox-id-v1" ‖ enc_pub ‖ sign_pub)[0..8]` |
| Fingerprint display | 16 hex digits of `identity_tag`, grouped 4-4-4-4 (`19A4 32B0 40EB 3324`) |

One identity always shows two lines; never only half of one.

---

## 12. Byte-level self-checks (mandatory in the implementation)

```
const _: () = assert!(HEADER_LEN == 64);
const _: () = assert!(SLOT_LEN == 112);
const _: () = assert!(SLOT_LEN == 8 + 32 + 24 + 48);
const _: () = assert!(176 == HEADER_LEN + SLOT_LEN);
const _: () = assert!(CHUNK_SIZE == 65536);
```

golden: an empty capsule = `header(64) ‖ slot(112) ‖ tag(16)` = 192 B. The first 176 B are deterministic plaintext and go into the golden file; the last 16 B are the AEAD tag, generated with a fixed key and pinned alongside (landed in phase 3).
An empty capsule has `plaintext_len = 0`, `meta_len = 0`, `n_chunks = 1`, `len_0 = 0` — all four must hold at once; without any one of them it is not 192 B.

---

## 13. Five points the original left open, closed here

> Common to all five: without fixing them, byte-identical goldens on both ends are impossible. Reviewers only need to vote on this table.

| # | Item | Original state | Value here | What happens if disagreed |
|---|---|---|---|---|
| B1 | `info` strings and salt for `k_chunk` / `k_meta` | Design §5.1 writes only `info="...:chunk"` / `"...:meta"` | `"qzsbox:v1:chunk"` / `"qzsbox:v1:meta"`, salt = `0^32` (the RFC 5869 default) | Two implementations by the same person are incompatible; vectors cannot align |
| B2 | The value of the `final` byte in `aad_i` | Only "`final` (1 byte)" is written | 1 for the last chunk, 0 otherwise | The last chunk can be disguised as a middle chunk (truncation attack) |
| B3 | Unit of the private key's `created` | Only "8 B" is written | Unix seconds, u64 LE | Times display off by a billion |
| B4 | Canonicalization of the Meta JSON | Examples only; no key order or whitespace specified | Fixed key order `name, mtime, mode, note, sender_hint`, no spaces, no newlines, UTF-8 verbatim (no `\uXXXX`), unknown keys rejected | Sealing the same file on two ends yields different bytes and the golden is void |
| B5 | Whether `meta_len` in the header counts plaintext or the whole region | §2 gives the total as `176 + meta_len + body`, while §5 says "region = len(json) + 16"; both can hold only under one reading | **Region length**: `meta_len` = `len(json) + 16` (when meta exists), so the JSON limit is 1008 B | The two readings differ by 16 B: a capsule written with one is always "length mismatch" (code 3) on the other |

Rationale for B5: the total-length formula in §2 is the **sole basis for length accounting** (`inspect` must produce `total_len` already at step 5), while §5 describes the region's content. Making `meta_len` equal the region length means both formulas are "add the numbers you read", with no extra "+16" to remember during accounting — one less place to get wrong.

B2 deserves a separate note: `final` is the **anti-truncation** bit. Only the last chunk may call itself last; without it, cutting a 3-chunk capsule down to 2 chunks and marking chunk 2 as final yields a valid shorter file — `plaintext_len` is reduced as well, and the length arithmetic in the AAD cannot catch it.

---

## 14. Relationship to existing documents

| This document | Source | Relationship |
|---|---|---|
| §1–§7 | Design §4.1–§4.6 | Copied verbatim; validation order and rejection codes added |
| §8 | Design §5.1 / §5.2 | The two `info` strings completed (§13 B1) |
| §9 | Design §5.2 | The 10 steps rewritten as "which code is returned when unmet" |
| §10–§11 | Design §6.2 / §6.3 / §7.6 | Copied verbatim |
| §12 | Design §4.1 / §12 | New: self-check assertions and the shape of the empty-capsule golden |
| §13 | — | **New here**, five points to review; B5 is a formula conflict found while implementing phase 3, not a new design |
| Exit codes | `docs/ERRORS.md` §1 | Codes 0–7 and message ownership are not repeated here |

**Not covered**: the CLI command surface (design §8), bech32 implementation details (see BIP-173), performance targets (design §10), the v2 signature format (design §7.6, not implemented in v1).
