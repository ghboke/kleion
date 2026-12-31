# Kleion 测试向量规范（V1）

- 文档版本：1.0
- 对应规范：[format.md](format.md)（`format_version = 1`、`suite_id = 1`）
- 目的：为 `kleion-crypto`、`kleion-vault`、`kleion-factor` 及未来跨语言实现提供确定性、可复现的密码学与格式回归测试锚点。

---

## 1. 测试向量组织方式

测试向量文件存放在 `spec/vectors/` 目录（在第 1~3 步实现 `kleion-crypto` / `kleion-vault` 时同步生成并固化，**禁止在未同步更新规范的情况下随意修改已有向量期望值**）：

```text
spec/vectors/
  01-kdf-and-hkdf.json       # Argon2id、HKDF 全部域标签（K1/K2/KEK/K_rec/K_item/K_meta/K_mac）
  02-key-wrap-and-slots.json # WrapKey/UnwrapKey、AAD_m/AAD_pw/AAD_rec、第一档与第二档完整解包链
  03-item-commit-aead.json   # 256B 定长帧、CommitSeal/CommitOpen、条目与附件分块密文
  04-manifest-and-mac.json   # dCBOR 规范化、header_mac、row_digest、分表域 root_hash、manifest_mac
  05-keyfile-and-recovery.json # 48B .klkey 编码校验、Bech32m 恢复码编码与容错/拒错
  06-negative-cases.json     # 全部防篡改、防降级、防 DoS、防重排/截断负例测试
```

---

## 2. 确定性编码格式（JSON 约定）

- 所有二进制字节串在 JSON 向量中统一使用**小写十六进制字符串**（`hex`），例如 `"000102..."`。
- 所有确定性测试向量显式给出**固定随机数输入**（`salt`、`nonce`、`vault_uuid`、`slot_id`、`M`、`VK`、`DEK`、`challenge`），避免实现依赖随机源。
- 为保证单元测试在 CI 下毫秒级执行，`01-kdf-and-hkdf.json` 中拆分为：
  - **快速 Argon2id 向量**：使用硬下限 `m_cost = 32768` (32 MiB), `t_cost = 1`, `p_cost = 1`（用于日常高频单测）；
  - **标准默认 Argon2id 向量**：使用 PC 默认 `m_cost = 262144` (256 MiB), `t_cost = 3`, `p_cost = 4`（标记为 `slow` / 集成校验）。

### 2.1 向量 JSON 通用结构示例

```json
{
  "spec_version": 1,
  "suite_id": 1,
  "description": "HKDF domain separation and key hierarchy",
  "cases": [
    {
      "name": "tier2-full-derivation",
      "input": {
        "vault_uuid": "0102030405060708090a0b0c0d0e0f10",
        "slot_id": "1112131415161718191a1b1c1d1e1f20",
        "slot_type": 2,
        "k1": "...",
        "raw_factor": "...",
        "m": "...",
        "vk": "..."
      },
      "expected": {
        "k2": "...",
        "kek_tier2": "...",
        "k_item": "...",
        "k_meta": "...",
        "k_mac": "..."
      }
    }
  ]
}
```

---

## 3. 必须覆盖的正例测试清单

### 3.1 `kleion-crypto`（第 1~2 步）
1. **Argon2id**：32 MiB 最低合规参数向量、256 MiB 默认参数向量、空密码与 UTF-8 多字节密码（含中文与 Emoji，不做隐式 NFC 归一化篡改）。
2. **HKDF 域分离**：相同 `IKM` 与 `vault_uuid` 下，验证 `kek-tier1` ≠ `kek-tier2`、`k-item` ≠ `k-meta` ≠ `k-mac` ≠ `k-recovery`；相同 `raw_factor` 不同 `slot_id` 或 `slot_type` 产生不同 `K2`。
3. **dCBOR 规范化**：验证 Map 键按长度优先+字典序排序输出的精确字节流与规范一致（特别覆盖长度不同的键，如 `"ctx"`(3) 排在 `"tier"`(4) 之前、`"kdf_m"`(5) 排在 `"salt"`(4) 之后）。
4. **`WrapKey` / `UnwrapKey`**：72 字节输出长度校验，覆盖 `AAD_m`、`AAD_pw`、`AAD_rec`、`AAD_ik`。
5. **256 字节定长帧**：边界长度全覆盖——`0` 字节 CBOR（256B 帧）、`252` 字节 CBOR（恰好 256B，0 字节填充）、`253` 字节 CBOR（512B 帧，255 字节填充）、`508` 字节 CBOR（512B 帧，0 字节填充）。
6. **`CommitSeal` / `CommitOpen`**：条目密文与附件分块密文的 `K_enc`、`K_cmt`、`commit_tag`（32B 完整 CMT-4）和最终密文逐字节比对。
7. **密钥文件与恢复码**：
   - 合法 48 字节 `.klkey` 解析与 `SHA-256(payload)` 一致性；
   - 256 位恢复码 Bech32m 编码、带连字符/大写/空格的容错解码与往返一致性。
8. **密钥槽完整解包**：第一档密码解锁、第二档（密码 + keyfile / FIDO2 / YubiKey 模拟输出）解锁、恢复槽解锁。

### 3.2 `kleion-vault`（第 3 步）
1. **SQLite 约束验证**：新库文件头偏移 68 处 `application_id == 0x4B4C4F4E`、`journal_mode == "delete"`、`secure_delete == 1`，事务提交后目录中无 `-wal` / `-shm` 文件。
2. **完整性验证**：空库、单条、多条 + 历史 + 多分块附件（含正好 64 KiB 整数倍与非整数倍大小）下的 `header_mac`、`row_digest`、分表域 `root_hash` 与 `manifest_mac` 精确匹配。
3. **逻辑删除与轮换**：
   - 删除条目生成 `is_deleted = 1` 墓碑并递增 `revision` 与 `version_counter`；
   - 第一档升第二档及吊销因子槽后，确认 `VK` 已更换、所有 `items` 与 `history` 仍可正常解密、旧 `VK` 无法解开新 `wrapped_item_key`，且密文主体字节未发生无谓重写。

---

## 4. 必须覆盖的负例（攻击模拟）测试清单

每项负例必须返回明确的安全错误且**绝不返回任何部分明文**：

| 编号 | 攻击/异常场景 | 预期行为 |
|---|---|---|
| **N-01** | `kdf_m < 32768` 或 `kdf_t == 0` 或 `kdf_p == 0` | 在调用 Argon2id 前直接拒绝（参数低于下限） |
| **N-02** | `kdf_m > 1048576`（如伪造 16 GiB）或 `kdf_t > 20` | 在调用 Argon2id 前直接拒绝（防 DoS 上限拦截） |
| **N-03** | 篡改 `header.tier`（将第二档改为第一档） | 解包 `VK` 失败或 `header_mac` 失败，拒绝解锁 |
| **N-04** | 静默删除或篡改 `keyslots` 中的某个备用因子槽或恢复槽 | `header_mac` 校验失败，立即擦除 `VK` 并拒绝解锁 |
| **N-05** | 篡改 `wrapped_vk` 对应的 `kdf_params` 或 `salt` | `AAD_pw` 不匹配且 `header_mac` 失败 |
| **N-06** | 将任意普通文本文件/图片或被改坏 1 字节的 `.klkey` 当密钥文件 | 魔数或校验和检查失败，直接拒绝 |
| **N-07** | 恢复码抄错 1 字符或相邻字符互换 | Bech32m 校验和失败，直接提示校验错误 |
| **N-08** | 将 `items` 的某条密文复制到另一条目的 `item_uuid` 或替换 `revision` | `AAD_ik` / `AAD_item` 校验失败且 `manifest` 失败 |
| **N-09** | 仅翻转条目密文的 `commit_tag` 1 比特 | `CommitOpen` 常数时间比对立即失败 |
| **N-10** | 构造定长帧尾部含非零填充字节或 `declared_len` 越界 | 帧解析严格拒绝 |
| **N-11** | 调换 `blobs` 两个分块的 `chunk_index`、删除中间块、或截断末尾 `is_final=1` 块 | 分块 AAD / 终结块校验 / 条目内 `chunk_count` 与 `plaintext_sha256` 校验失败 |
| **N-12** | 从 SQLite 直接物理删除 `history` 或 `blobs` 中的一行 | `manifest` 根哈希与 `manifest_mac` 校验失败 |
| **N-13** | 修改某行未加密列（如 `base_revision`）而不更新 `row_digest` | 读取/全量校验时 `row_digest` 不匹配，拒绝数据 |
| **N-14** | 篡改 `manifest.version_counter` 或 `item_count` | `manifest_mac` 校验失败 |

---

## 5. 交叉验证要求

- 第一版生成向量后，至少通过一套**独立脚本**（如 Python 使用 `cryptography` / `argon2-cffi` / `cbor2`）对 `01`~`05` 向量执行独立复算并比对一致，防止 Rust 侧自己实现、自己生成、自己验证导致的循环自证盲区。
