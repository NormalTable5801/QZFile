# QZSBOX 字节级 SPEC（v0.1）

> 依据：`docs/QZSBOX-方案设计.md` §3–§6（v0.6）。本文把"胶囊长什么样"写到能照着实现：常量、偏移、字段、校验顺序、拒绝码。
> 与 QZSFS 的 SPEC 同一条纪律：**定长区先行、无扫描找边界、解析确定性、未知一律拒绝**。
> 设计结论不改。原文没写死、实现必须二选一的地方，集中放在 §13，逐条标注"本文补齐"，评审时只看那一节。

---

## 1. 常量

| 名称 | 值 | 说明 |
|---|---|---|
| `MAGIC` | `"QZSBOX01"` | 8 B，无 NUL |
| `FORMAT_VER` | 1 | 未知版本拒绝 |
| `CAPSULE_TYPE_PLAIN` | 1 | v1 唯一产出 |
| `CAPSULE_TYPE_SIGNED` | 2 | v1 **读端拒绝**，写端不产生 |
| `AEAD_ID_XCHACHA20_POLY1305` | 1 | 其他值拒绝 |
| `KDF_ID_HKDF_SHA256` | 1 | 其他值拒绝 |
| `CHUNK_SIZE` | 65536 | 固定；其他值拒绝 |
| `HEADER_LEN` | 64 | |
| `SLOT_LEN` | 112 | v1 `slot_count` 恒为 1 |
| `SLOT_COUNT_V1` | 1 | 其他值拒绝 |
| `META_MAX` | 1024 | `meta_len ∈ 0..=1024` |
| `TAG_LEN` | 16 | Poly1305 |
| `NONCE_LEN` | 24 | XChaCha20 |
| `FILE_KEY_LEN` | 32 | |
| `TRAILER_HDR_LEN` | 4 | 仅 type=2 |
| `SIG_ENTRY_LEN` | 72 | 8 指纹 + 64 签名，仅 type=2 |

所有整数**小端**。所有长度单位是字节，除非写明"块"。

---

## 2. 全局布局

```
偏移            区段      长度
0               Header    64 B        明文
64              Slot      112 B       明文（含 8 B 收件人指纹）
176             Meta      meta_len B  AEAD 密文；meta_len=0 表示没有 meta
176+meta_len    Body      Σ(len_i+16) 每块一条记录
[末尾]          Trailer   4+72n B     仅 type=2；v1 读端看到 type=2 直接拒绝
```

- 总长 = `176 + meta_len + plaintext_len + n_chunks × 16 + (type=2 ? trailer : 0)`
- `n_chunks = max(1, ceil(plaintext_len / 65536))`
- 空文件 + 无 meta 的最小胶囊 = **192 B**（64 + 112 + 16，一条 0 长度记录的 tag）
- 长度全部由 `plaintext_len` / `meta_len` **算出**，不靠扫描：截断与尾随垃圾必然导致长度不符 → 拒绝（码 3）

---

## 3. Header（0..64）

| 偏移 | 长度 | 字段 | 值 / 规则 |
|---|---|---|---|
| 0 | 8 | `magic` | `QZSBOX01` |
| 8 | 1 | `format_ver` | 1；其他 → 码 6 |
| 9 | 1 | `capsule_type` | 1；**2 → 码 6（不继续解密）**；其他 → 码 6 |
| 10 | 1 | `aead_id` | 1；其他 → 码 6 |
| 11 | 1 | `kdf_id` | 1；其他 → 码 6 |
| 12 | 4 | `chunk_size` | 65536；其他 → 码 6 |
| 16 | 8 | `plaintext_len` | u64，原始字节数 |
| 24 | 2 | `slot_count` | 1；其他（含 0、2–65535）→ 码 6 |
| 26 | 2 | `meta_len` | 0–1024；>1024 → 码 6 |
| 28 | 36 | `reserved` | 全 0；非 0 → 码 6 |

**明文头里没有创建时间、没有文件名、没有发送者**。`inspect` 不带口令只能报：类型、指纹、`plaintext_len`、`meta_len`。这条是 §12"无密钥的 inspect 不足以推断内容"的结构保证，不是文案克制。

---

## 4. Slot（64..176）

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 8 | `recipient_tag` = 收件人 `identity_tag` |
| 8 | 32 | `ephemeral_pub` |
| 40 | 24 | `wrap_nonce` |
| 64 | 48 | `wrapped_file_key` = 32 B 密文 + 16 B tag |

`recipient_tag` 明文暴露"发给谁"（威胁模型 §2.2 不防第 4 条），换来 `inspect` 不碰私钥就能判断"这是不是给我的"（码 4 与码 3 的分工靠它）。

---

## 5. Meta（176..176+meta_len）

- 明文是 JSON，密钥 `k_meta`，nonce = `0^24`，AAD = `header[0..64] ‖ slot[0..112]`（共 176 B）
- `meta_len = 0` → 整段不存在（无 tag、无密文），不是"空密文"
- `meta_len ≠ 0` → 必须是 `AEAD(json) ‖ tag`，长度 = len(json) + 16
- 原始文件名只存在这里；磁盘上任何位置不得出现明文名

字段（键序固定，见 §13.4）：

```json
{"name":"季度报告.pdf","mtime":1767225600,"mode":420,"note":"","sender_hint":"zhang"}
```

`mode` 是 POSIX 权限位（例 420 = 0o644），`seal` 从源文件的权限位取；`sender_hint`
是**自称**，界面必须标注不可信。

`mode` 的还原语义（`open` 这一侧，两端都要能对上）：

| 平台 | `open` 的行为 | 判据 |
|---|---|---|
| Unix | `set_permissions(mode & 0o777)`，原样还原 | `stat -c %a out` 与胶囊里的值一致 |
| Windows | 只有只读属性：`mode & 0o444 == 0`（三个读位全关）→ 置只读；其余**明确忽略** | `(Get-Item out).IsReadOnly` |

这条是**有意的取舍**，不是"还没做"：Windows 没有 POSIX 权限位，硬造一个映射
（例如把 `0o755` 变成"可执行"）只会让同一份胶囊在两个系统上解出不同的可见属性。
还原发生在**改名之前**（临时文件上设好再 `rename`），所以不会出现"文件先落地、
权限后补"的窗口。早期版本 `seal` 记了 `mode` 但 `open` 不读——那种"记而不用"
比不记更坏，现已按上表落地。

---

## 6. Body

```
record_i  = ciphertext_i ‖ tag(16)
len_i     = CHUNK_SIZE，末块为 plaintext_len mod CHUNK_SIZE
n_chunks  = max(1, ceil(plaintext_len / CHUNK_SIZE))
nonce_i   = 0^16 ‖ BE64(i)                    // 24 B，高 16 B 恒 0
aad_i     = BLAKE3(header ‖ slot) ‖ BE64(i) ‖ final
final     = 1（本条是最后一块）/ 0（否则）      // 1 B
```

- `plaintext_len = 0` → `n_chunks = 1`、`len_0 = 0`：空文件也有完整认证
- 第 i 块的 `len_i` 由 `plaintext_len` 决定，**不允许从文件实际长度反推**
- `0^16 ‖ BE64(i)` 是 nonce 而不是 counter 状态：`i` 从 0 起，单胶囊最大 `2^64` 块，不重用

---

## 7. Trailer（仅 type=2）

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 1 | `sig_count` n（v2 写端 1，读端 1–8） |
| 1 | 3 | `reserved` 全 0；非 0 → 码 6 |
| 4 | 72n | n × { `signer_tag`(8) ‖ `sig`(64) } |

**v1 的行为只有一条**：读到 `capsule_type = 2` 就在 §9 第 3 步返回码 6，**不解析 trailer、不解密**。原因不是"还没实现"，而是"忽略签名的解密比不支持签名更危险"（设计 §7.3 第 1 条）。

---

## 8. 密钥派生

| 名称 | 派生 | 长度 | 用途 |
|---|---|---|---|
| `ss` | `X25519(eph_sk, recipient_pub)` | 32 | 共享秘密；**全零即拒绝**（低阶点） |
| `k_wrap` | `HKDF-SHA256(ss, salt=SHA256(recipient_pub ‖ eph_pub), info="qzsbox:v1:wrap")` | 32 | 封 `file_key` |
| `file_key` | `CSPRNG(32)`，每胶囊唯一 | 32 | 每胶囊一个新 key，复用即断言触发 |
| `k_chunk` | `HKDF-SHA256(file_key, salt=0^32, info="qzsbox:v1:chunk")` | 32 | Body 每块 |
| `k_meta` | `HKDF-SHA256(file_key, salt=0^32, info="qzsbox:v1:meta")` | 32 | Meta |

`wrapped_file_key` 的 AAD = `header[0..64] ‖ recipient_tag ‖ eph_pub`（104 B）：换头、换槽、换 ephemeral 公钥都会让解封失败。

---

## 9. 解析顺序（固定，不可交换）

读端只做一遍，遇到第一个不满足就返回对应码：

1. 长度 ≥ 176 → 否则码 6（连头都不完整，不是"文件坏了"）
2. `magic` → 码 6；`format_ver` → 码 6
3. **`capsule_type` ≠ 1 → 码 6**（含 =2）
4. `aead_id` / `kdf_id` / `chunk_size` / `slot_count` / `meta_len` / `reserved` → 码 6
5. 按 `meta_len` + `plaintext_len` 算期望总长；与实际文件长度不等 → 码 3
6. 按 `recipient_tag` 选私钥；无匹配 → 码 4
7. 解锁私钥（口令）→ 失败码 5
8. `X25519` 全零 → 码 3；解封 `file_key` 失败 → 码 3（**与"密钥不对"同一句话，避免 oracle**）
9. 逐块解 Body；任一块失败 → 码 3，删除临时文件
10. `fsync` → 原子改名；目标存在 → 码 7

第 1–5 步全部**不碰密码学**，所以 `inspect` 可以只跑到第 5 步。

---

## 10. 私钥文件（`QZSKEY01`）

| 偏移 | 长度 | 字段 | 值 |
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
| 80 | … | `wrapped_blob` | 明文 + 16 B tag |

`wrapped_blob` 明文 = `ver(1) ‖ enc_sk(32) ‖ enc_pub(32) ‖ sign_sk(32) ‖ sign_pub(32) ‖ created(8) ‖ name_len(1) ‖ name`，最短 138 B；总长 = 80 + 138 + n + 16。

AAD = 头部 `0..80`：把 KDF 参数、salt、nonce 绑进认证，改低 `m_cost` 降不了成本，只会解不开。

**v1 也生成 `sign_*`，但不用**（设计 §7.7：`identity_tag` 同时绑 enc 与 sign，v1 只生成 enc 会让已核过的指纹全部作废）。

---

## 11. 公钥与指纹

| 项 | 形式 |
|---|---|
| enc 公钥 | bech32，HRP `qzsbox`，32 B → 整串 65 字符 |
| sign 公钥 | bech32，HRP `qzsboxsign`，整串 69 字符 |
| `identity_tag` | `BLAKE3("qzsbox-id-v1" ‖ enc_pub ‖ sign_pub)[0..8]` |
| 指纹展示 | `identity_tag` 的 16 位十六进制，4-4-4-4 分组（`19A4 32B0 40EB 3324`） |

一个身份固定两行，永不同时只给一半。

---

## 12. 字节级自检（实现必须带）

```
const _: () = assert!(HEADER_LEN == 64);
const _: () = assert!(SLOT_LEN == 112);
const _: () = assert!(SLOT_LEN == 8 + 32 + 24 + 48);
const _: () = assert!(176 == HEADER_LEN + SLOT_LEN);
const _: () = assert!(CHUNK_SIZE == 65536);
```

golden：空胶囊 = `header(64) ‖ slot(112) ‖ tag(16)` = 192 B。前 176 B 是确定性明文，进 golden 文件；末 16 B 是 AEAD tag，由 fixed key 生成后一并钉住（阶段 3 落地）。
空胶囊的 `plaintext_len = 0`、`meta_len = 0`、`n_chunks = 1`、`len_0 = 0` —— 这四个值必须同时成立，少一个就不是 192 B。

---

## 13. 原文没写死、本文补齐的五处

> 这五处的共同点：不写死，两端 golden 就不可能逐字节一致。评审只需对这张表投票。

| # | 项 | 原文状态 | 本文取值 | 若不同意会怎样 |
|---|---|---|---|---|
| B1 | `k_chunk` / `k_meta` 的 `info` 串与 salt | 设计 §5.1 只写 `info="...:chunk"` / `"...:meta"` | `"qzsbox:v1:chunk"` / `"qzsbox:v1:meta"`，salt = `0^32`（RFC 5869 缺省） | 同一个人两次实现不兼容；向量无法对齐 |
| B2 | `aad_i` 里 `final` 字节的取值 | 只写 `final(1 字节)` | 最后一块 = 1，其余 = 0 | 末块可被伪装成中间块（截断攻击） |
| B3 | 私钥 `created` 的单位 | 只写 8 B | Unix 秒，u64 LE | 时间显示差 10 亿倍 |
| B4 | Meta JSON 的规范化 | 举例，未规定键序/空白 | 键序固定为 `name, mtime, mode, note, sender_hint`，无空格、无换行、UTF-8 原样（不转 `\uXXXX`），未知键拒绝 | 两端封装同一文件产出不同字节，golden 作废 |
| B5 | 头里 `meta_len` 计的是明文还是区段 | §2 写总长 `176 + meta_len + body`，§5 又写"区段 = len(json) + 16"，两式只能同时成立于一种读法 | **区段长度**：`meta_len` = `len(json) + 16`（有 meta 时），因此 JSON 上限是 1008 B | 两种读法差 16 B：一端写的胶囊另一端必然判"长度不符"（码 3） |

B5 的取舍理由：§2 的总长公式是**长度核算的唯一依据**（`inspect` 只跑到第 5 步就要给出 `total_len`），而 §5 描述的是区段内容。让 `meta_len` 直接等于区段长度，两处公式才都是"读出来的数直接相加"，不用在核算时额外记住"+16"这个偏移——少一个能被写错的地方。

B2 值得单独说：`final` 是**防截断**的那一位。只有"最后一块才能自称最后"，去掉它之后，把 3 块的胶囊砍成 2 块、并把第 2 块标成末块，就成了一份合法的短文件——`plaintext_len` 也被改小，AAD 里只有长度算式兜不住。

---

## 14. 与既有文档的关系

| 本文 | 来源 | 关系 |
|---|---|---|
| §1–§7 | 设计 §4.1–§4.6 | 原文照搬，补校验顺序与拒绝码 |
| §8 | 设计 §5.1 / §5.2 | 补全两处 `info` 串（§13 B1） |
| §9 | 设计 §5.2 | 把 10 步写成"不满足即返回哪一码" |
| §10–§11 | 设计 §6.2 / §6.3 / §7.6 | 原文照搬 |
| §12 | 设计 §4.1 / §12 | 新增：自检断言与空胶囊 golden 的形状 |
| §13 | — | **本文新增**，五处待评审；B5 是阶段 3 实现时发现的公式冲突，不是新设计 |
| 退出码 | `docs/ERRORS.md` §1 | 码 0–7 与文案归属不在此重复 |

**不覆盖**：CLI 命令面（设计 §8）、bech32 的实现细节（引用 BIP-173）、性能目标（设计 §10）、v2 签名格式（设计 §7.6，v1 不实现）。
