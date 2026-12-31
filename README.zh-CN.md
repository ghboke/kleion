# Kleion Core & CLI (`kleion` / `kl`)

[![CI](https://github.com/ghboke/kleion/actions/workflows/ci.yml/badge.svg)](https://github.com/ghboke/kleion/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

Kleion 是一套基于现代密码学原语构建的开源离线密码库核心与命令行工具（支持完整命令 `kleion` 与简写 `kl`），采用单文件 SQLite 容器（`.kl`），原生支持条目级独立密钥、分档离线双因子解锁、64 KiB 分块加密附件以及 KeePass KDBX3/KDBX4 双向互操作。

- **官方网站**：[https://kleion.app](https://kleion.app)
- **开源许可**：[Apache-2.0](LICENSE)
- **安全与架构白皮书**：[中文白皮书](docs/whitepaper.md) · [English Whitepaper](docs/whitepaper-en.md)
- **底层工程规范**：[spec/threat-model.md](spec/threat-model.md) · [spec/format.md](spec/format.md) · [spec/test-vectors.md](spec/test-vectors.md)
- **安全说明**：详见 [SECURITY.md](SECURITY.md)（⚠️ v0.1.0 尚未经过独立第三方密码学审计）

---

## 核心特性（v0.1.0）

- **Suite 1 密码套件**：Argon2id（默认 256 MiB / `t=3` / `p=4`，硬下限 32 MiB，防 DoS 上限 1 GiB）+ HKDF-SHA256 严格域分离 + XChaCha20-Poly1305（OS CSPRNG 24B 随机 nonce）+ Encrypt-then-Commit **256 位 CMT-4 密钥承诺**（32B `commit_tag`）+ HMAC-SHA256 + RFC 8949 确定性 CBOR（dCBOR）。
- **分档离线解锁**：
  - **Tier 1**：主密码解锁；
  - **Tier 2**：主密码 + 密码学第二因子（48 字节高熵 `.klkey` 密钥文件，核心抽象同时支持 YubiKey `HMAC-SHA1` 与 FIDO2 `hmac-secret`）；
  - **可选恢复槽**：256 位 BIP-350 Bech32m（`klrec1-...`）恢复码。
- **高效密钥轮换**：改密、升级第二档、吊销因子或使用恢复码后自动原子轮换库密钥 `VK`，仅重包各条 `DEK` 与 `meta`（不重写条目密文与大附件）并自动 `VACUUM`。
- **单文件 SQLite 完整性容器**：强制 `application_id = 0x4B4C4F4E`、`journal_mode = DELETE`、`secure_delete = ON`、`locking_mode = EXCLUSIVE`、`trusted_schema = OFF`、`sqlite_master` 白名单，以及 `header_mac` + 逐行 `row_digest` + 分表 `root_hash` + `manifest_mac`。
- **内存安全纪律**：全部 5 个 crate 强制启用 `#![forbid(unsafe_code)]`，密钥与核心敏感字段使用 `zeroize` / `ZeroizeOnDrop` 擦除；CLI 绝不通过命令行参数明文接收密码，默认对敏感字段脱敏输出。
- **KDBX3 / KDBX4 互操作**：支持无损导入与带显式差异报告（loss report）的 KDBX4 导出，支持去重与回收站策略选项。

---

## 仓库结构

```text
docs/
  whitepaper.md           Kleion 安全与架构白皮书（中文版）
  whitepaper-en.md        Kleion Security & Architecture Whitepaper (English)
  design-v1.md            第一版架构设计与工程实测记录
spec/
  threat-model.md         威胁模型与安全边界声明
  format.md               逐字节容器格式与密码学规范
  test-vectors.md         黄金测试向量规范与 N-01..N-14 负例矩阵
  vectors/                Suite 1 确定性黄金测试向量 JSON
scripts/
  verify_vectors.py       零第三方依赖纯 Python 独立复算脚本
crates/
  kleion-crypto           KDF、HKDF 域分离、dCBOR、密钥包裹、密钥槽、承诺 AEAD
  kleion-vault            SQLite 容器、manifest 全量校验、条目 CRUD/历史、分块附件、VK 轮换
  kleion-factor           第二因子抽象（Keyfile、YubiKey HID、FIDO2 门控）
  kleion-kdbx             KDBX3/KDBX4 导入导出与差异报告
  kleion-cli              命令行工具 `kleion` / `kl`
```

---

## 安装与构建

需要 **Rust 1.85+**（2024 edition）：

```bash
# 从源码本地同时安装 `kleion` 与简写命令 `kl`
cargo install --path crates/kleion-cli

# 或从本仓库编译发布版可执行文件
cargo build --release -p kleion-cli
# 生成文件位于 target/release/kleion 与 target/release/kl（Windows 为 .exe）
```

---

## CLI 快速上手（`kleion` / `kl`）

> 以下所有示例中的 `kleion` 均可直接替换为简写命令 `kl`（如 `kl init personal.kl`）。

```bash
# 1. 创建第一档库（附恢复码；低内存或自动化测试可加 --fast-kdf）
kleion init personal.kl --name "Personal" --recovery

# 2. 新增条目（交互隐藏回显输入密码，或配合 --password-stdin 从标准输入读取）
kleion add personal.kl --title "GitHub" --username alice --prompt-secret

# 3. 列出与查看（默认隐藏敏感字段，传 --show-secrets 显式显示）
kleion list personal.kl
kleion get personal.kl <ITEM_UUID> --show-secrets

# 4. 更新条目、查看历史版本、加密分块附件与导出附件
kleion update personal.kl <ITEM_UUID> --notes "rotated" --prompt-secret
kleion history personal.kl <ITEM_UUID>
kleion attach personal.kl <ITEM_UUID> ./cert.pem
kleion export-blob personal.kl <ITEM_UUID> cert.pem ./cert_out.pem

# 5. 升级到第二档（生成 48B .klkey 密钥文件并轮换 VK）
kleion upgrade personal.kl --keyfile my.klkey --recovery

# 6. KDBX 导入导出与全量容器完整性校验
kleion import-kdbx personal.kl old.kdbx --keyfile my.klkey --skip-duplicates
kleion export-kdbx personal.kl backup.kdbx --keyfile my.klkey
kleion verify personal.kl --keyfile my.klkey
```

---

## 测试与向量复核

```bash
# 运行全部核心 crate 与 CLI 端到端测试
cargo test -j 8 --workspace

# 严格静态检查（零警告）
cargo clippy -j 8 --workspace --all-targets -- -D warnings

# 独立 Python 测试向量交叉验证（无需任何第三方 pip 依赖）
python scripts/verify_vectors.py

# 可选：检查硬件 YubiKey USB HID 后端编译
cargo check -j 8 -p kleion-factor --features yubikey-hid
```
