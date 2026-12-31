# Kleion 格式与密码学规范（V1）

- 文档版本：1.0
- 格式版本：`format_version = 1`
- 密码套件：`suite_id = 1`
- 本文档为实现 `kleion-crypto`、`kleion-vault`、`kleion-factor` 的权威规范；所有跨语言/跨版本实现必须逐字节一致。

---

## 1. 约定与常量

### 1.1 基础约定
- **字节序**：所有显式整数编码采用大端（Big-Endian，`u16_be`、`u32_be`、`u64_be`）。
- **UUID 编码**：UUIDv4（RFC 4122），在二进制字段、HKDF 盐和 CBOR 字节串中一律使用 **16 字节原始字节**（非 ASCII 连字符文本）。
- **随机数**：所有密钥、盐、nonce、挑战值必须来自操作系统 CSPRNG（如 Rust `getrandom` / `OsRng`）。
- **常数时间比较**：所有 MAC、`commit` 及认证标签比对必须使用常数时间函数（如 `subtle::ConstantTimeEq`）。
- **确定性 CBOR（dCBOR）**：严格遵守 **RFC 8949 Section 4.2（Core Deterministic Encoding）**：
  - 整数采用最短编码；
  - 不使用不定长数组/映射/字节串；
  - Map 键按 RFC 8949 §4.2.1 规范排序（先按编码字节长度升序，长度相同按逐字节字典序升序）；
  - 不允许重复键。

### 1.2 固定常量表

| 常量 | 值 | 说明 |
|---|---|---|
| SQLite `application_id` | `0x4B4C4F4E`（ASCII `"KLON"`） | 快速识别 `.kleion` 文件 |
| SQLite `user_version` | `1` | 对应 `format_version = 1` |
| `HEADER_MAGIC` | `43 56 41 55 4C 54 00 01`（`b"KLEION\x00\x01"`） | 8 字节文件头魔数 |
| `KEYFILE_MAGIC` | `43 56 4B 45 59 00 01 00`（`b"KLKEY\x00\x01\x00"`） | 8 字节密钥文件魔数 |
| `RECOVERY_HRP` | `"klrec"` | 恢复码 Bech32m 人类可读前缀 |
| `BLOB_CHUNK_SIZE` | `65536`（64 KiB） | 附件明文分块上限 |
| `ITEM_PAD_ALIGNMENT` | `256` 字节 | 条目明文定长帧对齐粒度 |
| `WRAPPED_KEY_LEN` | `72` 字节 | `nonce[24] \|\| ciphertext[32] \|\| tag[16]` |
| `COMMIT_LEN` | `16` 字节 | 密钥承诺长度（128 位） |

### 1.3 枚举定义

**解锁档位 `tier`（`u8`）**：
- `1`：第一档（仅主密码）
- `2`：第二档（主密码 + 至少一个第二因子）
- `3`：第三档（预留：主密码 + 服务端分片）

**槽位类型 `slot_type`（`u8`）**：
- `1`：`password`（密码槽，每库恰好 1 个）
- `2`：`fido2-hmac-secret`（第二档硬件槽，首选）
- `3`：`yubikey-hmac-sha1`（第二档硬件槽）
- `4`：`keyfile`（第二档密钥文件槽）
- `5`：`recovery`（可选恢复槽，最多 1 个）
- `6`：`server-share`（预留，第三档）
- `7`：`pubkey-hpke`（预留，第二版多用户共享）

**条目类型 `item_type`（`u16`）**：
- `1` = Login（登录）
- `2` = TOTP
- `3` = Passkey
- `4` = SSH Key
- `5` = API Token
- `6` = Payment Card（银行卡）
- `7` = Secure Note（安全笔记）
- `65535` = Custom（自定义）

---

## 2. 密码套件（`suite_id = 1`）

| 原语 | 规范 |
|---|---|
| **Argon2id** | RFC 9106，版本 `0x13`（v1.3），输出 32 字节，盐 32 字节。PC 默认：`m_cost = 262144`（256 MiB）、`t_cost = 3`、`p_cost = 4`。硬下限：`m_cost >= 32768`（32 MiB）、`t_cost >= 1`、`p_cost >= 1`。未认证默认防 DoS 上限：`m_cost <= 1048576`（1 GiB）、`t_cost <= 20`、`p_cost <= 16`（超限默认拒绝，除非用户显式确认）。 |
| **HKDF-SHA256** | RFC 5869，`HKDF-Extract(salt, IKM)` + `HKDF-Expand(PRK, info, L)`。 |
| **XChaCha20-Poly1305** | `draft-irtf-cfrg-xchacha`，256 位密钥，24 字节纯随机 nonce，16 字节 Poly1305 标签。 |
| **HMAC-SHA256** | RFC 2104 + FIPS 180-4，32 字节输出。 |
| **SHA-256** | FIPS 180-4，32 字节输出。 |

### 2.1 标准密钥包裹原语（`WrapKey` / `UnwrapKey`）

用于包裹 32 字节密钥（`M`、`VK`、`DEK`），输出固定 **72 字节**：

```text
WrapKey(K[32], AAD, P_key[32]) -> wrapped[72]:
  N = CSPRNG(24)
  (C[32], T[16]) = XChaCha20-Poly1305.Seal(K, N, AAD, P_key)
  return N || C || T

UnwrapKey(K[32], AAD, wrapped[72]) -> Result<P_key[32]>:
  require len(wrapped) == 72
  N = wrapped[0..24], C_T = wrapped[24..72]
  return XChaCha20-Poly1305.Open(K, N, AAD, C_T)
```

### 2.2 带密钥承诺的加密原语（`CommitSeal` / `CommitOpen`）

用于条目密文与附件分块密文，采用 Encrypt-then-Commit 组合 `HKDF-SHA256`、`XChaCha20-Poly1305` 与 `HMAC-SHA256`，实现 256 位（128 位抗碰撞）完整 CMT-4 密钥承诺（同时绑定 `key`、`nonce`、`AAD` 与 `ciphertext/plaintext`）：

```text
CommitSeal(key[32], domain_info, base_aad_map, plaintext) -> (nonce[24], commit[32], ciphertext_and_tag):
  N     = CSPRNG(24)
  PRK   = HKDF-Extract(salt = N, IKM = key)
  OKM   = HKDF-Expand(PRK, info = domain_info, L = 64)
  K_enc = OKM[0..32]
  K_cmt = OKM[32..64]
  AAD   = dCBOR(base_aad_map)
  CT    = XChaCha20-Poly1305.Seal(K_enc, N, AAD, plaintext)
  Cmt   = HMAC-SHA256(K_cmt, domain_info || 0x00 || N || u64_be(len(AAD)) || AAD || u64_be(len(CT)) || CT)
  return (N, Cmt, CT)

CommitOpen(key[32], domain_info, base_aad_map, nonce[24], commit[32], ciphertext_and_tag) -> Result<plaintext>:
  PRK   = HKDF-Extract(salt = nonce, IKM = key)
  OKM   = HKDF-Expand(PRK, info = domain_info, L = 64)
  K_enc = OKM[0..32]
  K_cmt = OKM[32..64]
  AAD   = dCBOR(base_aad_map)
  Cmt_check = HMAC-SHA256(K_cmt, domain_info || 0x00 || nonce || u64_be(len(AAD)) || AAD || u64_be(len(ciphertext_and_tag)) || ciphertext_and_tag)
  require ConstantTimeEq(Cmt_check, commit)
  return XChaCha20-Poly1305.Open(K_enc, nonce, AAD, ciphertext_and_tag)
```

- 条目加密：`domain_info = b"kleion/v1/item-aead"`
- 附件分块加密：`domain_info = b"kleion/v1/blob-aead"`

---

## 3. 密钥派生与域分离

所有库级派生均使用 `salt = vault_uuid[16]`：

| 目标密钥 | 输入 `IKM` | HKDF `info`（UTF-8 / 原始字节拼接） | 长度 |
|---|---|---|---|
| `K1` | `Argon2id(password_utf8, slot.salt[32], kdf_params)` | — | 32B |
| `K2` | `raw_factor_output`（FIDO2 32B / YubiKey 20B / Keyfile SHA-256 32B） | `b"kleion/v1/k2/" \|\| [slot_type: u8] \|\| slot_id[16]` | 32B |
| `KEK`（Tier 1） | `K1[32]` | `b"kleion/v1/kek-tier1"` | 32B |
| `KEK`（Tier 2） | `K1[32] \|\| M[32]` | `b"kleion/v1/kek-tier2"` | 32B |
| `K_rec` | `recovery_key[32]` | `b"kleion/v1/k-recovery"` | 32B |
| `K_item` | `VK[32]` | `b"kleion/v1/k-item"` | 32B |
| `K_meta` | `VK[32]` | `b"kleion/v1/k-meta"` | 32B |
| `K_mac` | `VK[32]` | `b"kleion/v1/k-mac"` | 32B |

### 3.1 密钥文件格式（`.klkey`）

固定 **48 字节**二进制文件（禁止接受任意非格式文件）：
- `[0..8]`：`KEYFILE_MAGIC`（`43 56 4B 45 59 00 01 00`）
- `[8..40]`：`payload`（32 字节 OS CSPRNG 随机字节）
- `[40..48]`：`checksum = SHA-256(bytes[0..40])[0..8]`

加载时必须校验长度等于 48、魔数匹配、校验和匹配；通过后令 `raw_factor_output = SHA-256(payload)`。

### 3.2 恢复码格式

- 原始值：`recovery_key`（32 字节随机）。
- 文本编码：**Bech32m（BIP-350）**，HRP = `"klrec"`（将 32 字节转为 5-bit 组后编码，附 6 字符 Bech32m 校验和）。
- 展示格式：去掉 HRP 前缀后的载荷部分可按 4 字符加 `-` 分组打印；解析时忽略空白与连字符、转小写并校验 Bech32m 校验和。

---

## 4. AAD 精确结构（dCBOR Map）

所有 AAD 均为 dCBOR 编码的 Map，字段类型严格锁定：

1. **包裹 `M`（`AAD_m`）**：
   ```text
   {
     "ctx":        tstr("kleion/v1/wrap-m"),
     "vault_uuid": bstr(16),
     "slot_id":    bstr(16),
     "slot_type":  uint(u8),
     "challenge":  bstr(32)   // keyfile 槽位为 32 字节全零
   }
   ```
2. **密码槽包裹 `VK`（`AAD_pw`）**：
   ```text
   {
     "ctx":        tstr("kleion/v1/wrap-vk-pw"),
     "vault_uuid": bstr(16),
     "tier":       uint(u8),
     "slot_id":    bstr(16),
     "salt":       bstr(32),
     "kdf_m":      uint(u32),
     "kdf_t":      uint(u32),
     "kdf_p":      uint(u32)
   }
   ```
3. **恢复槽包裹 `VK`（`AAD_rec`）**：
   ```text
   {
     "ctx":        tstr("kleion/v1/wrap-vk-rec"),
     "vault_uuid": bstr(16),
     "slot_id":    bstr(16)
   }
   ```
4. **包裹条目 `DEK`（`AAD_ik`）**：
   ```text
   {
     "ctx":               tstr("kleion/v1/wrap-dek"),
     "vault_uuid":        bstr(16),
     "origin_vault_uuid": bstr(16),
     "item_uuid":         bstr(16),
     "revision":          uint(u64),
     "table":             tstr("items" | "history")
   }
   ```
5. **条目密文（`base_aad_map` + `"cmt"`）**：
   ```text
   {
     "ctx":               tstr("kleion/v1/item"),
     "origin_vault_uuid": bstr(16),
     "item_uuid":         bstr(16),
     "revision":          uint(u64),
     "item_type":         uint(u16),
     "is_deleted":        bool,
     "cmt":               bstr(16)
   }
   ```
6. **库级元数据 `meta`**：
   ```text
   {
     "ctx":        tstr("kleion/v1/meta"),
     "vault_uuid": bstr(16),
     "revision":   uint(u64)
   }
   ```
7. **附件分块 `blobs`（`base_aad_map` + `"cmt"`）**：
   ```text
   {
     "ctx":         tstr("kleion/v1/blob-chunk"),
     "vault_uuid":  bstr(16),
     "blob_uuid":   bstr(16),
     "chunk_index": uint(u32),
     "is_final":    bool,
     "cmt":         bstr(16)
   }
   ```

---

## 5. 条目明文定长帧与 CBOR 模型

### 5.1 256 字节定长帧

```text
PlainFrame = u32_be(len(cbor_bytes)) || cbor_bytes || 0x00 * pad_len
```
- 要求 `total_len = 4 + len(cbor_bytes) + pad_len` 满足 `total_len >= 256` 且 `total_len % 256 == 0`，`0 <= pad_len < 256`。
- 解密后必须严格校验：
  1. `len(frame) >= 256` 且 `len(frame) % 256 == 0`；
  2. `declared_len = u32_be(frame[0..4])`，且 `4 + declared_len <= len(frame)`；
  3. `frame[4 + declared_len ..]` 中每个字节必须全为 `0x00`（否则报格式篡改错误）。

### 5.2 条目 CBOR 载荷结构

顶层为 CBOR Map，解析时**未知字段必须原样保留**以支持向前兼容：
```text
{
  "schema":      uint(1),               // 条目模式版本
  "type":        uint(item_type),       // 与外层 item_type 一致
  "title":       tstr,
  "folder_id":   bstr(16) | null,
  "tags":        [tstr, ...],
  "created_at":  uint(u64),             // Unix 毫秒时间戳
  "updated_at":  uint(u64),
  "fields":      { ... },               // 按类型定义的标准字段
  "custom":      [ { "name": tstr, "kind": tstr, "value": tstr | bstr }, ... ],
  "attachments": [ {
      "blob_uuid":        bstr(16),
      "filename":         tstr,
      "mime_type":        tstr,
      "total_size":       uint(u64),
      "chunk_count":      uint(u32),
      "plaintext_sha256": bstr(32),
      "blob_key":         bstr(32)      // 独立附件密钥 B_key
  }, ... ]
}
```
- 逻辑删除墓碑（`is_deleted = true`）时，载荷可仅保留 `{"schema": 1, "type": item_type, "deleted_at": u64}`，清除原敏感内容与附件引用。

---

## 6. SQLite 表结构（`.kleion`）

### 6.1 必需 PRAGMA
打开和创建 `.kleion` 时必须执行：
```sql
PRAGMA application_id = 1129729108; -- 0x4B4C4F4E ("KLON")
PRAGMA user_version = 1;
PRAGMA journal_mode = DELETE;       -- 强制单文件，禁止 -wal/-shm 伴生文件
PRAGMA secure_delete = ON;          -- 释放页覆写清零
PRAGMA foreign_keys = ON;
```

### 6.2 表定义

```sql
CREATE TABLE header (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    magic          BLOB    NOT NULL, -- 8B: KLEION\x00\x01
    format_version INTEGER NOT NULL, -- 1
    suite_id       INTEGER NOT NULL, -- 1
    vault_uuid     BLOB    NOT NULL, -- 16B UUIDv4
    tier           INTEGER NOT NULL, -- 1 | 2 | 3
    header_mac     BLOB    NOT NULL  -- 32B HMAC-SHA256
);

CREATE TABLE keyslots (
    slot_id        BLOB    PRIMARY KEY, -- 16B UUIDv4
    slot_type      INTEGER NOT NULL,    -- 1..7
    label          TEXT    NOT NULL DEFAULT '',
    salt           BLOB,                -- 32B (仅 password 槽)
    kdf_m          INTEGER,             -- KiB (仅 password 槽)
    kdf_t          INTEGER,             -- 轮数 (仅 password 槽)
    kdf_p          INTEGER,             -- 并行度 (仅 password 槽)
    credential_id  BLOB,                -- 仅 fido2-hmac-secret
    rp_id          TEXT,                -- 仅 fido2-hmac-secret
    challenge      BLOB,                -- 32B (仅第二档硬件槽，日常保存不轮换)
    wrapped_key    BLOB    NOT NULL     -- 72B (wrapped_vk 或 wrapped_m)
);

CREATE TABLE meta (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    revision       INTEGER NOT NULL,
    nonce          BLOB    NOT NULL, -- 24B
    ciphertext     BLOB    NOT NULL, -- AEAD 密文+16B tag
    row_digest     BLOB    NOT NULL  -- 32B SHA-256
);

CREATE TABLE items (
    item_uuid         BLOB    PRIMARY KEY, -- 16B
    origin_vault_uuid BLOB    NOT NULL,    -- 16B (单条共享归属源库)
    revision          INTEGER NOT NULL,    -- 单调递增修订号 (>= 1)
    base_revision     INTEGER NOT NULL DEFAULT 0, -- 预留乐观锁同步基线
    item_type         INTEGER NOT NULL,
    is_deleted        INTEGER NOT NULL DEFAULT 0 CHECK (is_deleted IN (0, 1)),
    wrapped_item_key  BLOB    NOT NULL,    -- 72B
    nonce             BLOB    NOT NULL,    -- 24B
    commit_tag        BLOB    NOT NULL,    -- 16B 密钥承诺
    ciphertext        BLOB    NOT NULL,    -- AEAD 密文+16B tag
    row_digest        BLOB    NOT NULL     -- 32B SHA-256
);

CREATE TABLE history (
    item_uuid         BLOB    NOT NULL,
    revision          INTEGER NOT NULL,
    origin_vault_uuid BLOB    NOT NULL,
    item_type         INTEGER NOT NULL,
    is_deleted        INTEGER NOT NULL CHECK (is_deleted IN (0, 1)),
    wrapped_item_key  BLOB    NOT NULL,    -- 72B
    nonce             BLOB    NOT NULL,    -- 24B
    commit_tag        BLOB    NOT NULL,    -- 16B
    ciphertext        BLOB    NOT NULL,
    row_digest        BLOB    NOT NULL,    -- 32B
    PRIMARY KEY (item_uuid, revision)
);

CREATE TABLE blobs (
    blob_uuid      BLOB    NOT NULL, -- 16B
    chunk_index    INTEGER NOT NULL, -- 0, 1, 2...
    is_final       INTEGER NOT NULL CHECK (is_final IN (0, 1)),
    nonce          BLOB    NOT NULL, -- 24B
    commit_tag     BLOB    NOT NULL, -- 16B
    ciphertext     BLOB    NOT NULL, -- AEAD 密文+16B tag
    row_digest     BLOB    NOT NULL, -- 32B
    PRIMARY KEY (blob_uuid, chunk_index)
);

CREATE TABLE manifest (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    version_counter INTEGER NOT NULL, -- 每次写入事务严格 +1
    item_count      INTEGER NOT NULL, -- items 表总行数（含墓碑）
    root_hash       BLOB    NOT NULL, -- 32B 分表域根哈希
    manifest_mac    BLOB    NOT NULL  -- 32B HMAC-SHA256
);

-- 本机同步状态表：不纳入 manifest 根哈希，不随加密导出
CREATE TABLE local_sync_state (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
);
```

---

## 7. 完整性算法（`header_mac`、`row_digest` 与 `manifest_mac`）

### 7.1 `header_mac`
```text
header_mac = HMAC-SHA256(K_mac, dCBOR({
  "ctx":            tstr("kleion/v1/header-mac"),
  "magic":          bstr(header.magic),
  "format_version": uint(header.format_version),
  "suite_id":       uint(header.suite_id),
  "vault_uuid":     bstr(header.vault_uuid),
  "tier":           uint(header.tier),
  "keyslots":       [
    // 按 slot_id 原始字节升序排列所有行
    {
      "slot_id":       bstr(16),
      "slot_type":     uint(u8),
      "label":         tstr,
      "salt":          bstr(32) | null,
      "kdf_m":         uint | null,
      "kdf_t":         uint | null,
      "kdf_p":         uint | null,
      "credential_id": bstr | null,
      "rp_id":         tstr | null,
      "challenge":     bstr(32) | null,
      "wrapped_key":   bstr(72)
    }, ...
  ]
}))
```
- 覆盖 `wrapped_key` 与所有槽位字段，确保任何增删槽、篡改 KDF 参数、篡改 `tier` 或替换槽位密文都会立即被检测。

### 7.2 单行摘要 `row_digest`
每张表的每一行均计算 32 字节 `row_digest = SHA-256(domain || dCBOR(row_map))`：
- `meta`：`domain = b"kleion/v1/row/meta"`，`row_map` 含 `revision, nonce, ciphertext`。
- `items`：`domain = b"kleion/v1/row/item"`，`row_map` 含 `item_uuid, origin_vault_uuid, revision, base_revision, item_type, is_deleted, wrapped_item_key, nonce, commit_tag, ciphertext`。
- `history`：`domain = b"kleion/v1/row/history"`，`row_map` 含 `item_uuid, revision, origin_vault_uuid, item_type, is_deleted, wrapped_item_key, nonce, commit_tag, ciphertext`。
- `blobs`：`domain = b"kleion/v1/row/blob"`，`row_map` 含 `blob_uuid, chunk_index, is_final, nonce, commit_tag, ciphertext`。

### 7.3 分表域根哈希与 `manifest_mac`
```text
h_items   = SHA-256(b"kleion/v1/root/items"   || concat(items.row_digest   ORDER BY item_uuid ASC))
h_history = SHA-256(b"kleion/v1/root/history" || concat(history.row_digest ORDER BY item_uuid ASC, revision ASC))
h_blobs   = SHA-256(b"kleion/v1/root/blobs"   || concat(blobs.row_digest   ORDER BY blob_uuid ASC, chunk_index ASC))
h_meta    = SHA-256(b"kleion/v1/root/meta"    || meta.row_digest)

root_hash = SHA-256(b"kleion/v1/root" || h_items || h_history || h_blobs || h_meta)

manifest_mac = HMAC-SHA256(K_mac, dCBOR({
  "ctx":             tstr("kleion/v1/manifest-mac"),
  "vault_uuid":      bstr(header.vault_uuid),
  "version_counter": uint(manifest.version_counter),
  "item_count":      uint(manifest.item_count),
  "root_hash":       bstr(root_hash)
}))
```
- 校验 `manifest` 时，除验证 `manifest_mac` 外，客户端在全量校验模式（或读取某行时）必须验证行的实际内容与存储的 `row_digest` 一致，防止攻击者篡改列内容而保留旧 `row_digest`。

---

## 8. 状态机：解锁、写入与轮换

### 8.1 严格解锁顺序
1. 打开 SQLite，校验 `application_id == 0x4B4C4F4E`、`user_version == 1`，设置 `journal_mode = DELETE`、`secure_delete = ON`。
2. 读取 `header` 与 `keyslots`，校验 `magic`、`format_version == 1`、`suite_id == 1`、`tier ∈ {1, 2}`。
3. 若走密码路径：校验 `kdf_m / kdf_t / kdf_p` 在硬下限与防 DoS 上限内，计算 `K1`；若 `tier == 2`，先获取匹配因子槽的高熵输出算 `K2` 并解包 `M`，派生 `KEK` 解包 `VK`。若走恢复码路径：派生 `K_rec` 解包 `VK`。
4. 立即派生 `K_item`、`K_meta`、`K_mac`，**常数时间验证 `header_mac` 与 `manifest_mac`**（并校验 `manifest.root_hash` 与各表 `row_digest` 汇总一致）。任一校验失败则立即 `zeroize(VK)` 并返回错误，**禁止暴露任何条目或元数据**。
5. 校验通过后，立即 `zeroize(K1, K2, KEK, K_rec, M)`，仅在会话中持有 `VK`（及派生子密钥）。

### 8.2 条目写入事务
1. 在单个 SQLite 事务内执行：
   - 更新已有条目时，先将当前 `items` 行移入 `history`（使用新 `table="history"` 重新包裹其 `DEK`，或若超历史上限则裁减最旧行）；
   - 为新版本生成**全新 32 字节随机 `DEK`**，`revision = old_revision + 1`，计算新密文、`commit_tag`、`wrapped_item_key` 和 `row_digest`；
   - 写入 `items`，重算 `root_hash`，`manifest.version_counter += 1`，更新 `manifest_mac`。
2. 删除条目默认写逻辑墓碑（`is_deleted = 1`，`revision += 1`，清敏感载荷）；物理清空后必须更新 `manifest` 并执行 `VACUUM`。

### 8.3 `VK` 轮换（升档 / 吊销硬件密钥 / 恢复后）
在单个 SQLite 事务内执行：
1. 生成新 `VK_new[32]`，派生 `K_item_new`、`K_meta_new`、`K_mac_new`；
2. 若为吊销硬件密钥，同时生成新 `M_new[32]` 并为所有保留的因子槽重新包裹 `M_new`（同时允许更新其 `challenge`）；
3. 遍历 `items` 与 `history`，用旧 `K_item` 解出每行的 `DEK` 再用 `K_item_new` 重新包裹（**不解密、不重写条目密文与 `blobs`**），更新各行 `row_digest`；
4. 用 `K_meta_new` 重新加密 `meta`；
5. 用新策略重新包裹 `VK_new` 写入密码槽（及恢复槽），重算 `header_mac` 与 `manifest_mac`；
6. 事务提交后执行 `VACUUM` 清除 SQLite 空闲页中的旧密钥槽与旧 `wrapped_key` 残留。
