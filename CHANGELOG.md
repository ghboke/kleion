# Changelog

All notable changes to Kleion CLI and core crates will be documented in this file.

## [0.1.0] - 2026-12-13

### Added
- **`kleion-crypto`**: Suite 1 cryptography (Argon2id, HKDF-SHA256 domain separation, deterministic CBOR, XChaCha20-Poly1305 with 256-bit CMT-4 key commitment, key slots, BIP-350 Bech32m recovery keys).
- **`kleion-vault`**: Single-file SQLite container (`0x4B4C4F4E`), full-table `row_digest` + `root_hash` + `manifest_mac` verification, item CRUD with history revisions and fresh per-revision DEKs, 64 KiB chunked encrypted blob storage, and atomic `VK` rotation + `VACUUM`.
- **`kleion-factor`**: Pluggable second-factor abstractions, 48-byte `.klkey` keyfile generation/verification, YubiKey `HMAC-SHA1` challenge-response protocol, and FIDO2 `hmac-secret` support/gating.
- **`kleion-kdbx`**: KeePass KDBX3/KDBX4 import (with `--include-recycle-bin` and `--skip-duplicates` options) and KDBX4 export with explicit feature loss reporting.
- **`kleion-cli` (`kleion`)**: Full CLI supporting `init`, `keyfile-gen`, `info`, `verify`, `add`, `list`, `get`, `update`, `history`, `attach`, `export-blob`, `import-kdbx`, `export-kdbx`, `delete`, `purge`, `passwd`, and `upgrade`.
- **Specifications & Vectors**: Whitepapers (ZH/EN), threat model, byte-level container spec, Suite 1 JSON test vectors, and zero-dependency `scripts/verify_vectors.py`.
