# Kleion 安全与架构白皮书

> **版本**：1.0（对应核心格式 `format_version = 1`、密码套件 `suite_id = 1`）  
> **状态**：V1 核心已实现并经独立测试向量验证  
> **语言版本**：简体中文 | [English](whitepaper-en.md)  
> **权威底层规范**：[威胁模型](../spec/threat-model.md) · [逐字节格式规范](../spec/format.md) · [测试向量与负例矩阵](../spec/test-vectors.md)

---

## 目录

1. [执行摘要](#1-执行摘要)
2. [行业痛点与设计哲学](#2-行业痛点与设计哲学)
3. [威胁模型与诚实安全边界](#3-威胁模型与诚实安全边界)
4. [Suite 1 密码学架构](#4-suite-1-密码学架构)
5. [分档解锁、硬件第二因子与密钥轮换](#5-分档解锁硬件第二因子与密钥轮换)
6. [单文件防篡改容器与全表完整性](#6-单文件防篡改容器与全表完整性)
7. [工程安全纪律与独立可验证性](#7-工程安全纪律与独立可验证性)
8. [开放互操作与无锁定迁移](#8-开放互操作与无锁定迁移)
9. [V2/V3 协议与生态演进路线图](#9-v2v3-协议与生态演进路线图)
10. [开源许可与安全审计承诺](#10-开源许可与安全审计承诺)

---

## 1. 执行摘要

现代数字身份高度集中于登录凭证、TOTP 密钥、Passkey、SSH 私钥、API 令牌与恢复密钥。然而，现有密码管理工具长期在两条彼此割裂的路径间妥协：

- **云托管型密码管理器** 提供顺畅的多端同步，但把用户密钥元数据与服务可用性深度绑定在封闭商业云中，并带来厂商锁定与集中式数据泄露面；
- **传统本地文件型密码库（如 KDBX）** 将主权交还用户，却在架构上沿用“整库单一密文流”模型——每次修改都需全量重写、难以做单条目细粒度同步与多端无冲突合并、缺乏条目级密钥隔离与密码学意义上的密钥承诺，且跨版本扩展与防篡改能力薄弱。

**Kleion** 旨在消除这一二元对立。它是一款**本地优先（Local-First）、零知识、单文件容器化**的现代密码库，核心密码学与存储引擎以 **Apache-2.0** 协议完全开源，面向个人隐私极客、研发工程师与企业安全团队提供可公开审计的信任底座：

- **现代密码套件（Suite 1）**：采用 `Argon2id` + `HKDF-SHA256` 严格域分离 + `XChaCha20-Poly1305` + Encrypt-then-Commit **256 位完整 CMT-4 密钥承诺**（128 位抗碰撞，同时绑定密钥、nonce、AAD 与密文/明文）+ `HMAC-SHA256` + RFC 8949 确定性 CBOR（`dCBOR`）。
- **每条目独立随机密钥**：每条记录与每次历史修订均拥有独立的 256 位随机 `DEK`，支持毫秒级轻量化库密钥（`VK`）轮换（修改主密码、升档、吊销因子时默认触发），天然适配下一代单条目增量同步与单条共享。
- **密码学强制第二因子**：第二档解锁将 48 字节高熵 `.klkey`、YubiKey `HMAC-SHA1` 或 FIDO2 `hmac-secret` 输出**直接注入 `KEK` 派生链**，并由 `header_mac` 锁死策略，杜绝 UI 级绕过或静默降级（注：若启用了应急恢复码，恢复码作为单独高熵应急凭据与“主密码 + 第二因子”等价，须离线妥善保管）。
- **单文件防篡改 SQLite 容器（`.kleion`）**：通过 `application_id = 0x4B4C4F4E`、`journal_mode = DELETE`、`secure_delete = ON`、`locking_mode = EXCLUSIVE`、`trusted_schema = OFF` 与 `sqlite_master` 白名单保持单文件防篡改与尽力而为的磁盘清理，并借由逐行 `row_digest` + 分表域 `root_hash` + `manifest_mac`（以及每次写事务前复核）检测任何静默删除、替换、重排或截断。
- **可独立复算的安全承诺**：全部开源核心 crate（`kleion-crypto`、`kleion-vault`、`kleion-factor`、`kleion-kdbx`、`kleion-cli`）启用 `#![forbid(unsafe_code)]`（桌面端 `kleion-desktop` 仅在隔离的 Win32 窗口/剪贴板 FFI 模块允许受审计的 `unsafe`），配套确定性 JSON 黄金测试向量与零第三方依赖的独立 Python 复算脚本，消除循环自证盲区。

---

## 2. 行业痛点与设计哲学

### 2.1 现有方案的结构性对比

| 维度 | 传统云端密码管理器 | 传统整文件加密库（KDBX） | **Kleion（V1 / V2 架构）** |
|---|---|---|---|
| **数据主权与离线可用** | 强依赖商业云账户 | 完全本地离线 | **完全本地离线，V2 支持零知识自托管同步** |
| **加密粒度** | 通常为库级或条目级 | 整库单密文流（单钥全解） | **每条目 / 每历史修订独立随机 256 位 `DEK`** |
| **密文篡改与静默删改** | 依赖服务端完整性与客户端校验 | 整文件 HMAC（难以局部校验与局部同步） | **逐行 `row_digest` + 分表域 `root_hash` + `manifest_mac`** |
| **密钥承诺（防多密钥碰撞）** | 多数未实现 | 未实现 | **Encrypt-then-Commit 256 位完整 CMT-4（32B `commit_tag`，128 位抗碰撞）** |
| **硬件第二因子** | 多为登录态 2FA（服务端验证） | 依赖第三方插件或挑战响应 | **原生统一 `FactorProvider`，密码学强制参与 `KEK` 派生** |
| **密钥轮换成本** | 往往需要重加密全部密文 | 整文件重写 | **仅重包 32B `DEK` 与 `meta`，无需重写正文与大附件** |
| **明文长度侧信道** | 常见暴露精确密文字节长度 | 整库压缩（存在压缩侧信道隐患） | **禁用压缩，256 字节定长帧零填充对齐** |
| **防厂商锁定与迁移** | 导出常丢自定义字段、附件或 Passkey | 生态广但缺乏现代强类型语义 | **原生 KDBX3/KDBX4 双向互操作 + 显式不可表达差异报告** |

### 2.2 五项核心设计原则

1. **安全边界高于便利性，绝不伪装安全**：对密码学无法防御的场景（如已沦陷的操作系统、静态 SQLite 行数可见性、纯离线整文件回滚）作诚实书面披露，不制造虚假安全感。
2. **协议规范先于代码**：所有字节序、域分离标签、dCBOR 键排序、AAD 结构与错误状态机先固化在 `spec/` 文档与黄金向量中，代码严格服从规范。
3. **密码学极简与正交演进**：V1 仅使用经过长期同行评审的 IETF/RFC 标准原语，并通过 `format_version` 与 `suite_id` 预留无痛升级槽位（含未来后量子混合套件）。
4. **开放协议、独立可审计**：密码学、存储容器、硬件因子协议、KDBX 迁移引擎与参考 CLI 全部以 Apache-2.0 开源并公开规范；任何上层集成应用只需调用核心公开 API，无需也不应自行拼装密码逻辑。
5. **零锁定退出权**：用户任何时候都可以用开源 CLI 或 KDBX4 导出工具完整带走数据，并在导出时明确知晓任何格式语义差异。

---

## 3. 威胁模型与诚实安全边界

### 3.1 信任边界划分

```mermaid
flowchart TB
    subgraph OS["操作系统与运行设备（解锁期间信任内核、CSPRNG 与硬件驱动）"]
        subgraph PROC["宿主应用进程（如 kleion-cli 或任意集成 Kleion 核心的应用）"]
            APP["调用层（仅在解锁期持有明文，绝不自实现加密）"]
            subgraph CORE["Apache-2.0 开源核心边界（外部安全审计覆盖范围）"]
                CRYPTO["kleion-crypto: Argon2id / HKDF / WrapKey / CommitAEAD / dCBOR"]
                VAULT["kleion-vault: .kleion 容器 / Manifest 全量校验 / DEK 轮换"]
                FACTOR["kleion-factor: Keyfile / YubiKey HID / FIDO2 抽象"]
                KDBX["kleion-kdbx: KDBX3 & KDBX4 互操作"]
            end
            APP --> CORE
        end
    end

    subgraph UNTRUSTED["不可信存储与传输边界"]
        DISK["本地磁盘 .kleion / U 盘 / 网盘副本"]
        SERVER["V2 不可信自托管同步服务端（仅见密文与签名链）"]
    end

    CORE -->|"仅写入已认证密文、承诺标签与 MAC"| DISK
    CORE -.->|"V2 端到端加密变更流"| SERVER
```

### 3.2 攻击者模型与防御矩阵

Kleion V1 明确面向以下五类攻击者建模（详参见 [spec/threat-model.md](../spec/threat-model.md)）：

| 编号 | 攻击者画像 | 核心威胁 | Kleion 防御机制 |
|---|---|---|---|
| **A1** | **静态文件窃取者**（拥有大规模离线 GPU/ASIC 算力） | 离线暴力破解主密码、窥探密文长度特征 | 每库 32B 随机盐 + `Argon2id`（PC 默认 256 MiB / 3 轮 / 4 线程）；条目明文 256B 定长帧零填充；禁止低熵普通文件作为密钥文件。 |
| **A2** | **单因子泄露攻击者**（针对第二档：仅得主密码 **或** 仅得第二因子） | 绕过第二因子、降级为第一档、旧密钥继续解密未来条目 | `KEK = HKDF(K1 \|\| M)` 密码学强制绑定；`header_mac` 锁死 `tier` 与全部 `keyslots`；改主密码、升档、吊销或恢复后强制轮换 `VK` 并 `VACUUM`。（注：若启用了应急恢复码，恢复码单独等价于完整解锁权限，详见 §3.3。） |
| **A3** | **主动文件篡改者**（MITM / 不可信网盘 / 恶意构造文件） | 删改单条记录或历史、跨条调包密文、重排/截断附件块、伪造超大 KDF 触发 OOM DoS、多密钥碰撞攻击 | 解包前强制校验 `kdf_m ∈ [32 MiB, 1 GiB]` 防 DoS；`CommitSeal` 实现 256 位完整 CMT-4；打开与每次写事务前校验 `header_mac` + `manifest_mac` + `sqlite_master` 白名单 + `EXCLUSIVE` 独占锁。 |
| **A4** | **本地残留取证者** | 锁定或删除后从磁盘空闲页、`-wal` 日志或内存中恢复明文/旧密钥 | 强制 `journal_mode = DELETE` + `secure_delete = ON` + `VACUUM`（尽力而为，见 §3.3 对 rollback journal 与 SSD 磨损均衡的披露）；解包校验后立即 `zeroize(K1, K2, KEK, K_rec, M)`；核心密钥结构体全量 `ZeroizeOnDrop`。 |
| **A5** | **不可信同步服务端（V2）** | 窥探明文、伪造写入、静默插入共享成员或删除条目 | 端到端加密单条变更流、不可信服务端零密钥持有、成员公钥签名链与 `origin_vault_uuid` 跨库绑定。 |

### 3.3 明确的非目标与已知边界（诚实声明）

安全白皮书的价值不仅在于说明“能防什么”，更在于诚实界定“不能防什么”：

1. **SQLite 结构元数据可见性**：为了实现条目级独立加密与未来单条流增量同步，`.kleion` 静态文件持有者可观察到条目总数、历史版本数、附件块数、256B 填充桶大小以及明文 `keyslots.label` 与 FIDO2 `rp_id`。**用户切勿在槽位标签中填写敏感信息。**
2. **纯离线整文件回滚**：若攻击者将整个 `.kleion` 静默替换为一周前的合法旧副本，单靠文件自身无法感知时间倒流。缓解建议：客户端将最新 `(vault_uuid, version_counter)` 持久化于操作系统密钥库，解锁时若发现计数器回退则触发强告警。
3. **历史已暴露明文无法事后撤回**：轮换 `VK` 或吊销硬件因子可彻底阻断旧凭证解密**未来新增或修改**的数据，但无法收回攻击者此前已成功解密的历史密码；事后根治仍需轮换受影响站点的账号密码。
4. **已沦陷操作系统边界**：当设备处于已解锁状态且本机存在同权限恶意进程、内核 Rootkit 或硬件键盘记录器时，纯密码学无法阻止内存读取。核心库通过最小密钥持有窗口与即时 `zeroize` 缩小暴露面，上层应用可结合超时自动锁库与剪贴板清零做纵深缓解，但不改变此基础边界。
5. **YubiKey `HMAC-SHA1` 熵说明**：YubiKey 挑战-响应输出为 20 字节（160 位熵），在可预见算力下仍具极强抗离线爆破能力，但低于 FIDO2 `hmac-secret`（256 位熵）；条件满足时优先推荐 FIDO2 `hmac-secret` 或 48B 高熵 `.klkey`。
6. **应急恢复码等价边界**：恢复码设计为脱离主密码与第二因子的独立应急解救手段（直接包裹 `VK`），因此在第二档库中，若用户选择启用恢复码，**恢复码本身单独等价于“主密码 + 第二因子”**；务必将其离线打印或存放于与 `.kleion` 完全分离的物理介质，切勿与 `.kleion` 放在同一云盘目录。
7. **磁盘取证与 SSD 物理边界**：`PRAGMA secure_delete = ON` 与 `VACUUM` 属于尽力而为的应用层清理——在 `journal_mode = DELETE` 下，事务提交期间 SQLite 会将旧页写入临时 `-journal` 后删除（而非覆写），且现代 SSD 的磨损均衡（Wear Leveling）和文件系统日志均可能保留历史物理扇区。对有高强度本地物理取证防护需求的用户，强烈建议同时开启操作系统全盘加密（BitLocker / FileVault / LUKS）；同时修改主密码默认轮换 `VK`，使残留的旧密码槽无法解密改密后的新数据。
8. **逻辑删除与历史修订留存**：删除条目时，主表 `items` 写入已清空敏感载荷的逻辑墓碑，但此前修订的加密记录仍保留在 `history` 表中以支持回收站恢复与审计回溯，直至用户显式执行 `purge_deleted`（或“清空回收站”）+ `VACUUM` 才从库内物理清除。

---

## 4. Suite 1 密码学架构

### 4.1 标准化密码原语选择

`suite_id = 1` 严格限定为以下经过广泛密码学分析的标准原语，所有随机值均来自操作系统 CSPRNG（`OsRng` / `getrandom`），所有 MAC 与标签比较均使用常数时间实现（`subtle::ConstantTimeEq`）：

| 组件 | 选用算法与标准 | 关键参数与工程边界 |
|---|---|---|
| 密码派生（KDF） | **Argon2id**（RFC 9106, v1.3 `0x13`） | 输出 32B，盐 32B。PC 默认 `m=256 MiB, t=3, p=4`；硬下限 `m ≥ 32 MiB, t ≥ 1, p ≥ 1`（兼容 iOS AutoFill 30–60 MiB 内存限制）；未认证防 DoS 上限 `m ≤ 1 GiB, t ≤ 20, p ≤ 16`。 |
| 密钥派生与域分离 | **HKDF-SHA256**（RFC 5869） | 库级派生统一以 16B `vault_uuid` 为盐，严格使用 `kleion/v1/...` 域标签隔离用途。 |
| 认证加密（AEAD） | **XChaCha20-Poly1305**（`draft-irtf-cfrg-xchacha`） | 256 位密钥、24B 纯随机 nonce（彻底规避随机 nonce 碰撞风险）、16B Poly1305 标签。 |
| 密钥承诺封装 | **Encrypt-then-Commit (CMT-4)** | 由 `(key, nonce, domain_info)` 派生 32B `K_enc` + 32B `K_cmt`，以 `HMAC-SHA256(K_cmt, domain_info \|\| 0x00 \|\| nonce \|\| len(AAD) \|\| AAD \|\| len(CT) \|\| CT)` 产出 32B `commit_tag`，实现 128 位抗碰撞完整 CMT-4。 |
| 完整性认证 | **HMAC-SHA256** & **SHA-256** | 用于 `header_mac`、`manifest_mac`、逐行 `row_digest` 与附件明文完整哈希。 |
| 确定性序列化 | **dCBOR**（RFC 8949 §4.2） | 最短整数编码、禁止不定长结构、Map 键按长度升序+字典序严格规范排序，最大嵌套深度上限 `32`。 |

### 4.2 分层密钥体系与域分离

```mermaid
flowchart TD
    PW["主密码 (UTF-8)"] -->|"Argon2id(pw, slot.salt[32], kdf_params)"| K1["K1 (32B)"]
    F2["第二因子原始输出<br/>(Keyfile SHA-256 / YubiKey 20B / FIDO2 32B)"] -->|"HKDF(salt=vault_uuid,<br/>info='kleion/v1/k2/' || slot_type || slot_id)"| K2["K2 (32B)"]

    K2 -->|"UnwrapKey(AAD_m) 解包因子槽"| M["库因子主秘密 M (32B)"]

    K1 -->|"Tier 1: HKDF(info='kleion/v1/kek-tier1')"| KEK1["KEK_tier1 (32B)"]
    K1 -->|"Tier 2: K1 || M"| KEK_IN["拼接 IKM (64B)"]
    M --> KEK_IN
    KEK_IN -->|"HKDF(info='kleion/v1/kek-tier2')"| KEK2["KEK_tier2 (32B)"]

    REC["Bech32m 恢复码 klrec1-... (256-bit)"] -->|"HKDF(info='kleion/v1/k-recovery')"| KREC["K_rec (32B)"]

    KEK1 -->|"UnwrapKey(AAD_pw)"| VK["库根密钥 VK (32B)"]
    KEK2 -->|"UnwrapKey(AAD_pw)"| VK
    KREC -->|"UnwrapKey(AAD_rec)"| VK

    VK -->|"HKDF('kleion/v1/k-item')"| KITEM["K_item (32B)"]
    VK -->|"HKDF('kleion/v1/k-meta')"| KMETA["K_meta (32B)"]
    VK -->|"HKDF('kleion/v1/k-mac')"| KMAC["K_mac (32B)"]

    KITEM -->|"WrapKey/UnwrapKey(AAD_ik, 72B)"| DEK["每条目/修订独立随机 DEK (32B)"]
    DEK -->|"CommitSeal('kleion/v1/item-aead')"| ITEMCT["256B 定长帧条目密文 + commit_tag"]
    ITEMCT -.->|"明文内含独立 B_key (32B)"| BKEY["附件密钥 B_key (32B)"]
    BKEY -->|"CommitSeal('kleion/v1/blob-aead')"| BLOBCT["64 KiB 分块附件密文 + commit_tag"]

    KMETA -->|"XChaCha20-Poly1305(AAD_meta)"| META["加密库元数据 (目录树/设置)"]
    KMAC -->|"HMAC-SHA256"| HMAC["header_mac & manifest_mac"]
```

这一分层架构带来三项关键工程收益：

- **解锁后立即抹除上游密钥**：一旦解包 `VK` 并通过 `header_mac` 与 `manifest_mac` 校验，系统立即 `zeroize(K1, K2, KEK, K_rec, M)`，运行时仅保留工作会话所需的最小密钥集合。
- **修改主密码或增删因子无需重加密条目**：修改主密码时默认原子轮换库根密钥 `VK`（仅重包每条记录的 72 字节 `wrapped_item_key` 与 `meta`，完全不触碰条目密文正文与动辄数百 MB 的附件分块），同时自动刷新恢复槽并使旧备份中的旧密码槽无法解密改密后新增或修改的条目。
- **天然适配单条共享（V2）**：`DEK` 绑定 `origin_vault_uuid` 而非单一库根密钥，使未来跨库单条共享无需重建条目密文与历史。

### 4.3 `WrapKey` 与 `CommitSeal`（256 位完整 CMT-4 密钥承诺）

标准 AEAD（如 AES-GCM、ChaCha20-Poly1305）并不保证**密钥承诺（Key Commitment）**——恶意构造者可利用 *Invisible Salamanders* 攻击制造一份密文，使其在两把不同密钥下均能合法解密出不同明文（在多方共享或恶意同步场景下尤为危险）。

Kleion 在条目与附件分块加密中采用 Encrypt-then-Commit `CommitSeal` 原语，提供 256 位（128 位抗碰撞）完整 **CMT-4** 承诺（同时绑定 `key`、`nonce`、`AAD` 与 `ciphertext/plaintext`）：

```text
CommitSeal(key[32], domain_info, base_aad_map, plaintext):
  N     = CSPRNG(24)
  PRK   = HKDF-Extract(salt = N, IKM = key)
  OKM   = HKDF-Expand(PRK, info = domain_info, L = 64)
  K_enc = OKM[0..32]
  K_cmt = OKM[32..64]
  AAD   = dCBOR(base_aad_map)
  CT    = XChaCha20-Poly1305.Seal(K_enc, N, AAD, plaintext)
  Cmt   = HMAC-SHA256(K_cmt, domain_info || 0x00 || N || u64_be(len(AAD)) || AAD || u64_be(len(CT)) || CT)  // 256-bit CMT-4
  return (N, Cmt, CT)
```

解密时（`CommitOpen`）必须先以**常数时间**校验重新派生的 `Cmt_check == commit`，再将 `commit` 拼入 `AAD` 校验 AEAD 标签。任何 1 比特篡改或跨密钥混淆均会立即被拒。

### 4.4 256 字节定长帧填充

为避免密文字节长度直接暴露密码长度（如区分 8 位弱口令与 64 位 API Key），条目 CBOR 载荷在加密前必须封装为 **256 字节整数倍**的定长帧：

```text
PlainFrame = u32_be(len(cbor_bytes)) || cbor_bytes || 0x00 * pad_len
```

其中 `total_len >= 256` 且 `total_len % 256 == 0`。解密时除验证长度不越界外，还强制检查末尾所有填充字节必须全为 `0x00`，防止隐蔽通道或填充篡改。

---

## 5. 分档解锁、硬件第二因子与密钥轮换

### 5.1 分档安全策略（Tier 1 / Tier 2 / 预留 Tier 3）

Kleion 允许用户在“极简离线便携”与“强抗窃库双因子”之间按需选择，并支持无损在线升级：

- **第一档（Tier 1 — 仅主密码）**：`KEK = HKDF(K1, "kleion/v1/kek-tier1")`。适用于纯离线个人轻量使用；客户端在创建时明确提示“文件与主密码同时泄露即整体泄露”的风险，并支持随时一键升级至第二档。
- **第二档（Tier 2 — 主密码 + 至少一个密码学第二因子）**：密码槽需要 `K1` 与库级因子秘密 `M` 共同派生 `KEK = HKDF(K1 || M, "kleion/v1/kek-tier2")`。支持在同一密码库上注册**多个备份因子槽**（例如：主用 YubiKey + 备用 48B `.klkey`），任意一个合法第二因子槽均可解出同一 `M`；即使丢失一把硬件密钥，也可由备用因子解锁并吊销遗失槽位。
- **第三档（Tier 3 — 预留）**：在协议枚举中预留 `slot_type = 6 (server-share)`，用于 V2 企业/高敏场景下的服务端协同分片解锁。

### 5.2 支持的第二因子与平台务实策略

`kleion-factor` 定义了 UI 无关的 `FactorProvider` 抽象（支持 `Send + Sync`、基于 `AtomicBool` 的安全取消、以及触碰提示等 `FactorEvent` 回调），当前覆盖三类高熵因子：

1. **48 字节高熵密钥文件（`.klkey`，`slot_type = 4`）**：
   - 结构严格固定：`KEYFILE_MAGIC (8B: "KLKEY\x00\x01\x00") || OS CSPRNG payload (32B) || SHA-256 checksum (8B)`；
   - 拒绝接受任意图片、文档等低熵普通文件，防止攻击者绕过 Argon2id 对弱因子离线爆破 `wrapped_m`。
2. **YubiKey `HMAC-SHA1` 挑战-响应（`slot_type = 3`）**：
   - 原生实现 70 字节 USB HID 协议与 CRC-16 FCS 校验（通过可选 `yubikey-hid` 特性直连 USB HID，无需管理员权限与 WinUSB 驱动），支持触碰等待与超时取消。
3. **FIDO2 `hmac-secret`（`slot_type = 2`）**：
   - 提供跨平台协议抽象与 Windows WebAuthn API 版本门控（经实机探测：Windows 10 LTSC 2021 的 `webauthn.dll` 为 API v2，尚未支持 `hmac-secret` 输出，需 Windows 11 22H2+ / API v3+；在旧版 Windows 上明确降级引导使用 YubiKey HID 或 48B `.klkey`）。

### 5.3 BIP-350 Bech32m 应急恢复码

用户创建库时可选择启用恢复槽（`slot_type = 5`）：

- 系统生成 256 位随机 `recovery_key`，以 **BIP-350 Bech32m**（人类可读前缀 `klrec`）编码为分组纸质恢复码（如 `klrec1-xxxx-xxxx-...`），附带 6 字符强校验和，可 100% 检出单字符抄错或相邻字符互换。
- 恢复码独立包裹 `VK`，可在忘记主密码或全部第二因子遗失时离线应急解救密码库；恢复成功后系统强制引导重设凭据并轮换 `VK`。

### 5.4 轻量化 `VK` 轮换（不重写密文与大附件）

当发生 **第一档升第二档**、**吊销遗失硬件密钥** 或 **使用应急恢复码** 时，Kleion 在单个 SQLite 事务内执行原子 `VK` 轮换：

1. 生成全新 32B `VK_new`（吊销硬件因子时同步生成新 `M_new` 并为所有保留因子槽重包 `M_new`）；
2. 遍历 `items` 与 `history`，用旧 `K_item` 解出每条记录的 32B `DEK`，并用新 `K_item_new` 重新包裹（**完全不解密、不重写条目密文与 `blobs` 附件分块**）；
3. 用 `K_meta_new` 重加密 `meta`，重算 `header_mac` 与 `manifest_mac`；
4. 事务提交后执行 `VACUUM`，尽力清理 SQLite 空闲页中的旧槽位与旧包裹密钥残留（磁盘/SSD 物理取证边界见 §3.3）。

---

## 6. 单文件防篡改容器与全表完整性

### 6.1 单文件 SQLite 安全配置

`.kleion` 采用单一 SQLite 数据库文件，打开与创建时强制执行以下 PRAGMA 纪律：

```sql
PRAGMA application_id = 1129729108; -- 0x4B4C4F4E ("KLON")
PRAGMA user_version   = 1;          -- format_version = 1
PRAGMA journal_mode   = DELETE;     -- 强制绝对单文件，禁止生成 -wal/-shm 伴生文件
PRAGMA secure_delete  = ON;         -- 释放页自动覆写清零
PRAGMA foreign_keys   = ON;
```

容器包含 8 张职责清晰的表：`header`、`keyslots`、`meta`、`items`、`history`、`blobs`、`manifest`，以及不纳入 `manifest` 哈希、专供本机同步游标使用的 `local_sync_state`。

### 6.2 全表两层完整性保护（防删、防改、防替换）

传统单行 AEAD 只能检测“被修改的行”，却无法发现攻击者把整行 `items`、某条 `history` 或某个 `blobs` 分块直接从 SQLite 中 `DELETE`。Kleion 为此设计了严格的**全表完整性链**：

```mermaid
flowchart LR
    H["header + 排序后全部 keyslots"] -->|"dCBOR + HMAC-SHA256(K_mac)"| HMAC["header_mac (32B)"]

    I["items 每行"] -->|"SHA-256('row/item' || dCBOR)"| RI["items.row_digest"]
    HI["history 每行"] -->|"SHA-256('row/history' || dCBOR)"| RHI["history.row_digest"]
    B["blobs 每块"] -->|"SHA-256('row/blob' || dCBOR)"| RB["blobs.row_digest"]
    M["meta 单行"] -->|"SHA-256('row/meta' || dCBOR)"| RM["meta.row_digest"]

    RI -->|"按 item_uuid 升序拼接 + 域哈希"| H1["h_items"]
    RHI -->|"按 (item_uuid, revision) 升序"| H2["h_history"]
    RB -->|"按 (blob_uuid, chunk_index) 升序"| H3["h_blobs"]
    RM -->|"单行域哈希"| H4["h_meta"]

    H1 & H2 & H3 & H4 -->|"SHA-256('kleion/v1/root' || h_items || h_history || h_blobs || h_meta)"| ROOT["root_hash (32B)"]
    ROOT -->|"dCBOR(vault_uuid, version_counter, item_count, root_hash)<br/>+ HMAC-SHA256(K_mac)"| MMAC["manifest_mac (32B)"]
```

- **严格解锁门禁**：任何解锁路径在解出 `VK` 后、**向调用方暴露任何一条元数据或密码之前**，必须以常数时间通过 `header_mac` 与 `manifest_mac` 双重校验；任一失败立即 `zeroize(VK)` 并中止。
- **64 KiB 分块加密附件**：每个附件拥有独立的 32B 随机 `B_key`（加密存于引用它的条目密文内），按 64 KiB 分块使用 `CommitSeal` 加密，每块 AAD 绑定 `(vault_uuid, blob_uuid, chunk_index, is_final)`，条目内同步记录 `total_size`、`chunk_count` 与 `plaintext_sha256`，彻底杜绝分块重排、删块与尾部截断；同时提供 `gc_orphaned_blobs()` 清理孤立块。
- **逻辑墓碑与修订隔离**：更新条目时自动将旧行迁移至 `history`（并用 `table = "history"` AAD 重新包裹其 `DEK`，防跨表回放），为新修订签发全新随机 `DEK`；删除默认在 `items` 表写入已清空敏感载荷的逻辑墓碑（`is_deleted = 1`），同时将删除前修订归档于 `history` 以支持恢复，执行 `purge_deleted` + `VACUUM` 后才会从库内清除全部历史与墓碑。
- **未知字段前向保留**：条目 dCBOR 解析保留未知扩展键（同时拦截系统保留键碰撞），使旧版客户端在打开新版写入的条目时不会静默丢弃新字段。

---

## 7. 工程安全纪律与独立可验证性

### 7.1 Rust 内存安全与零 `unsafe` 边界

- **开源核心零 `unsafe` 纪律**：全部开源核心 crate（`kleion-crypto`、`kleion-vault`、`kleion-factor`、`kleion-kdbx`、`kleion-cli`）顶层启用 `#![forbid(unsafe_code)]`；原生桌面端 `kleion-desktop` 启用 `#![deny(unsafe_code)]`，仅在隔离的平台适配文件 `win_frameless.rs`（Win32 无边框窗口与隐私剪贴板 FFI）局部放行并接受独立审查。
- **核心密钥内存自动擦除**：所有密码学密钥材料（`K1`、`K2`、`M`、`KEK`、`VK`、`DEK`、`B_key`、恢复密钥）及核心库条目敏感字段值（`SecretFieldValue`）均由 `zeroize::Zeroizing<T>` / `ZeroizeOnDrop` 托管，在作用域退出或锁库时自动覆写清零。（注：条目非密元数据如标题/标签及桌面端 UI 渲染层的普通 `String` 状态不保证逐字节 `zeroize`，锁库时由客户端立即清空全部视图状态与输入框。）
- **防深度嵌套 CBOR 栈溢出**：dCBOR 编解码器强制执行 `MAX_CBOR_DEPTH = 32` 深度护栏，阻断恶意畸形载荷引发的递归栈耗尽。
- **命令行安全防误操作**：`kleion-cli` 强制交互隐藏回显输入主密码与敏感字段（避免经命令行参数进入 Shell 历史与进程列表），对高危参数输出明确告警。

### 7.2 黄金测试向量与零依赖独立复算

为了防止单语言实现陷入“自己生成期望值、自己验证通过”的盲区，Kleion 在 `spec/vectors/` 中固化了 Suite 1 确定性黄金测试向量，并配套**零第三方依赖纯 Python 复算脚本** [scripts/verify_vectors.py](../scripts/verify_vectors.py)：

- `01-kdf-and-hkdf.json`：HKDF-SHA256 全域分离派生链交叉核验；
- `03-item-commit-aead.json`：256B 定长帧与 `CommitSeal` / `CommitOpen` 逐字节核验；
- `05-keyfile-and-recovery.json`：48B `.klkey` 与 BIP-350 Bech32m 恢复码核验；
- `06-negative-cases.json`：全部篡改、降级、越界与损坏负例锚点。

### 7.3 14 项攻击模拟负例矩阵（`N-01`–`N-14`）

自动化测试套件（全工作区 56 项测试 + Clippy `-D warnings` 零警告）已逐项覆盖以下 14 类安全负例，确保任何异常均返回明确错误且**零明文泄露**：

| 编号 | 模拟攻击场景 | 实测防线 |
|---|---|---|
| `N-01` / `N-02` | KDF 参数低于 32 MiB 下限或伪造 16 GiB 触发 OOM DoS | 调用 Argon2id 前直接拦截拒绝 |
| `N-03` / `N-04` | 将 `header.tier` 从 Tier 2 静默降级为 Tier 1，或静默删除备用槽/恢复槽 | `AAD_pw` 或 `header_mac` 失败，立即擦除 `VK` |
| `N-05` | 篡改密码槽 `salt` 或 `kdf_params` | `AAD_pw` 不匹配且 `header_mac` 校验失败 |
| `N-06` / `N-07` | 用普通文件/改坏 1B 的 `.klkey`，或抄错/互换恢复码 1 字符 | 魔数/校验和或 Bech32m 校验直接拦截 |
| `N-08` / `N-09` | 跨条目复制密文替换 `item_uuid`/`revision`，或翻转 `commit_tag` 1 比特 | `AAD_ik`/`AAD_item` 及 `CommitOpen` 常数时间拒绝 |
| `N-10` | 256B 定长帧尾部注入非零字节或声明长度越界 | 帧解码器严格拒绝 |
| `N-11` | 调换附件分块 `chunk_index`、删除中间块或截断 `is_final=1` 尾块 | 分块 AAD、`chunk_count` 与 `plaintext_sha256` 多重拦截 |
| `N-12` / `N-13` / `N-14` | 物理删除 `history`/`blobs` 行、篡改未加密列不改 `row_digest`、篡改 `manifest` 计数 | `row_digest` 与 `manifest_mac` 全表校验拒绝 |

---

## 8. 开放互操作与无锁定迁移

Kleion 认为“容易迁入、更要透明迁出”是建立用户信任的基石。`kleion-kdbx` 模块原生支持 KeePass `KDBX3` / `KDBX4` 双向互操作：

- **无损导入（KDBX3 / KDBX4 → `.kleion`）**：
  - 单事务批量写入（`create_items_batch`），保留完整嵌套目录树；
  - 默认自动跳过 KeePass 回收站（可由 `ImportOptions` 配置）；
  - 未映射字段完整存入 `custom`，遇到与标准字段同名的自定义键时自动安全重命名为 `custom_<name>`，零静默覆盖。
- **诚实导出（`.kleion` → KDBX4）**：
  - 导出同时返回结构化 **`ExportReport`（不可表达差异报告）**，明确列出因 KDBX4 语义限制而无法完整表达的条目与属性（例如：逻辑删除墓碑、Passkey 强类型降级、历史修订与分块附件差异），绝不让用户在不知情下丢失信息。

---

## 9. V2/V3 协议与生态演进路线图

```mermaid
flowchart LR
    V1["V1（核心已完成）<br/>• Suite 1 密码学与黄金向量<br/>• 单文件 .kleion + Manifest<br/>• Tier 1/2 + Keyfile/YubiKey<br/>• KDBX3/4 互操作 + kleion-cli"] --> V2["V2（零知识单条流同步）<br/>• 单条目加密变更流同步<br/>• 乐观锁冲突检测 (base_revision)<br/>• Device Secret Key 防远程离线爆破<br/>• 多用户单条共享 (pubkey-hpke)<br/>• 自托管开源同步协议与参考服务端"]
    V2 --> V3["V3（前向抗量子与多语言生态）<br/>• Suite 2 后量子混合 KEM/签名升级<br/>• 跨语言兼容实现与标准一致性测试<br/>• 移动端 AutoFill 兼容 (32 MiB 基线)<br/>• 第三方独立密码学安全审计报告"]
```

- **V2 设备密钥（Device Secret Key）定位**：V1 聚焦本地离线库，不强制引入额外云端设备密钥以降低离线心智负担；进入 V2 远程/自托管同步阶段后，将引入高熵设备密钥参与远程密文保护，即使在较弱主密码下也能显著提高离线爆破门槛。
- **低内存环境前瞻兼容**：V1 将 Argon2id 硬下限设定为 `32 MiB`（而非仅面向高配环境的 `256 MiB`），正是为了确保同一个 `.kleion` 密码库未来在内存受限环境（如 iOS AutoFill Extension 的 30–60 MiB 限制）下依然能够直接解锁。

---

## 10. 开源许可与安全审计承诺

### 10.1 开源范围与许可

Kleion 核心协议、测试向量与参考实现全部采用 **Apache-2.0** 协议永久开源：

| 模块 | 许可协议 | 说明 |
|---|---|---|
| **协议规范与测试向量**（`spec/`、`scripts/verify_vectors.py`） | **Apache-2.0** | 任何人可依据规范编写兼容实现、解析器或独立审计工具 |
| **核心库与参考 CLI**（`kleion-crypto`、`kleion-vault`、`kleion-factor`、`kleion-kdbx`、`kleion-cli`） | **Apache-2.0** | 全部加密、格式、完整性、硬件因子与 KDBX 迁移代码公开可审计 |

### 10.2 安全审计与可复现验证

- **可复现验证**：任何安全研究者只需运行以下三条命令，即可在本地完整验证 Kleion 核心密码学实现、全部 56 项工作区测试（含 `N-01`–`N-14` 攻击模拟）与独立 Python 黄金向量：

```bash
cargo test -j 8 --workspace
cargo clippy -j 8 --workspace --all-targets -- -D warnings
python scripts/verify_vectors.py
```

- **前向安全演进**：`header.suite_id` 与 `header.format_version` 为密码套件升级保留了明确的版本协商机制。当后量子密码标准或新一代认证加密原语成熟普及后，Kleion 可通过新增 `suite_id` 实现平滑迁移而不破坏既有格式契约。

---

*本文档随 Kleion 核心版本同步维护。若发现本文档描述与 `spec/format.md` 或源码实现存在任何细微偏差，以 `spec/format.md` 与 `spec/vectors/` 确定性向量为准，并欢迎提交安全审阅反馈。*
