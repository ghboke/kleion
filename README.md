# Kleion Core & CLI (`kleion` / `kl`)

[![CI](https://github.com/ghboke/kleion/actions/workflows/ci.yml/badge.svg)](https://github.com/ghboke/kleion/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

Kleion is a local-first, zero-knowledge, open-source offline password vault engine and command-line interface (available as both `kleion` and short alias `kl`). Built on a single-file tamper-evident SQLite container (`.kl`), it provides per-item independent encryption keys, cryptographically enforced tiered offline second-factor unlock, 64 KiB chunked encrypted attachments, and bidirectional KeePass KDBX3/KDBX4 interoperability.

- **Website**: [https://kleion.app](https://kleion.app)
- **License**: [Apache-2.0](LICENSE)
- **Security & Architecture Whitepaper**: [English](docs/whitepaper-en.md) · [简体中文](docs/whitepaper.md)
- **Normative Specifications**: [spec/threat-model.md](spec/threat-model.md) · [spec/format.md](spec/format.md) · [spec/test-vectors.md](spec/test-vectors.md)
- **Security Notice**: See [SECURITY.md](SECURITY.md) (⚠️ `v0.1.0` has not yet undergone an independent third-party cryptographic audit)

---

## Key Features (`v0.1.0`)

- **Suite 1 Cryptography**: Argon2id (default 256 MiB / `t=3` / `p=4`; hard minimum 32 MiB; DoS upper bound 1 GiB) + strictly domain-separated HKDF-SHA256 + XChaCha20-Poly1305 (24B OS CSPRNG nonces) + Encrypt-then-Commit **256-bit CMT-4 key commitment** (32B `commit_tag`) + HMAC-SHA256 + RFC 8949 Deterministic CBOR (dCBOR).
- **Tiered Offline Unlock**:
  - **Tier 1**: Master password unlock.
  - **Tier 2**: Master password + cryptographically enforced second factor (48-byte high-entropy `.klkey` keyfile; core provider abstraction also supports YubiKey `HMAC-SHA1` and FIDO2 `hmac-secret`).
  - **Optional Recovery Slot**: 256-bit BIP-350 Bech32m (`klrec1-...`) emergency recovery key.
- **Fast Vault Key Rotation**: Changing the master password, upgrading to Tier 2, revoking a factor, or recovering automatically rotates the Vault Key (`VK`) atomically—rewrapping only per-item `DEK`s and metadata without re-encrypting item ciphertexts or large blobs, followed by `VACUUM`.
- **Tamper-Evident Single-File SQLite Container (`.kl`)**: Enforces `application_id = 0x4B4C4F4E`, `journal_mode = DELETE`, `secure_delete = ON`, `locking_mode = EXCLUSIVE`, `trusted_schema = OFF`, a `sqlite_master` allowlist, plus `header_mac`, per-row `row_digest`, per-table domain `root_hash`, and `manifest_mac`.
- **Memory & Type Safety**: All 5 workspace crates enforce `#![forbid(unsafe_code)]`; key material and sensitive buffers are wiped via `zeroize` / `ZeroizeOnDrop`. The CLI never accepts plaintext passwords via command-line arguments and masks secrets by default.
- **KDBX3 / KDBX4 Interoperability**: Lossless KDBX3/KDBX4 import and KDBX4 export with an explicit feature loss report, plus deduplication and recycle-bin options.

---

## Repository Layout

```text
docs/
  whitepaper-en.md        Kleion Security & Architecture Whitepaper (English)
  whitepaper.md           Kleion 安全与架构白皮书（简体中文）
  design-v1.md            V1 architecture design & engineering notes
spec/
  threat-model.md         Threat model and explicit security boundaries
  format.md               Byte-level container format & cryptographic specification
  test-vectors.md         Golden test vector specification & N-01..N-14 negative matrix
  vectors/                Deterministic Suite 1 golden test vector JSON files
scripts/
  verify_vectors.py       Zero-dependency Python stdlib independent vector verifier
crates/
  kleion-crypto           KDF, HKDF domain separation, dCBOR, key wrapping, keyslots, committing AEAD
  kleion-vault            SQLite container, manifest integrity, item CRUD/history, chunked blobs, VK rotation
  kleion-factor           Second-factor abstractions (Keyfile, YubiKey HID, FIDO2 gating)
  kleion-kdbx             KDBX3/KDBX4 import/export with explicit loss reporting
  kleion-cli              Command-line interface (`kleion` / `kl`)
```

---

## Installation & Build

Requires **Rust 1.85+** (Rust 2024 edition):

```bash
# Install both `kleion` and short alias `kl` from source
cargo install --path crates/kleion-cli

# Or build release binaries locally
cargo build --release -p kleion-cli
# Output: target/release/kleion and target/release/kl (.exe on Windows)
```

---

## CLI Quick Start (`kleion` / `kl`)

> Every `kleion` command below can be invoked with the short alias `kl` (e.g., `kl init personal.kl`).

```bash
# 1. Create a Tier 1 vault with an optional recovery key (add --fast-kdf for low-memory tests)
kleion init personal.kl --name "Personal" --recovery

# 2. Add an item (hidden TTY password prompt, or combine with --password-stdin)
kleion add personal.kl --title "GitHub" --username alice --prompt-secret

# 3. List and inspect items (secrets masked by default; pass --show-secrets to reveal)
kleion list personal.kl
kleion get personal.kl <ITEM_UUID> --show-secrets

# 4. Update an item, view revision history, attach & export encrypted chunked blobs
kleion update personal.kl <ITEM_UUID> --notes "rotated" --prompt-secret
kleion history personal.kl <ITEM_UUID>
kleion attach personal.kl <ITEM_UUID> ./cert.pem
kleion export-blob personal.kl <ITEM_UUID> cert.pem ./cert_out.pem

# 5. Upgrade to Tier 2 (generates a 48B .klkey keyfile and rotates VK)
kleion upgrade personal.kl --keyfile my.klkey --recovery

# 6. KDBX import/export and full-container integrity verification
kleion import-kdbx personal.kl old.kdbx --keyfile my.klkey --skip-duplicates
kleion export-kdbx personal.kl backup.kdbx --keyfile my.klkey
kleion verify personal.kl --keyfile my.klkey
```

---

## Testing & Vector Verification

```bash
# Run all core crate and CLI E2E tests
cargo test -j 8 --workspace

# Strict linting (zero warnings allowed)
cargo clippy -j 8 --workspace --all-targets -- -D warnings

# Independent Python stdlib golden vector verification (zero third-party deps)
python3 scripts/verify_vectors.py

# Optional: check hardware YubiKey USB HID backend compilation
cargo check -j 8 -p kleion-factor --features yubikey-hid
```
