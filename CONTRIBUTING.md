# Contributing to Kleion CLI

Thank you for your interest in contributing to Kleion!

## Prerequisites

- **Rust**: `1.85` or newer (Rust 2024 edition)
- **Python 3**: standard library only (for running `scripts/verify_vectors.py`)

## Development Workflow

Before opening a pull request, please ensure all checks pass locally:

```bash
# Run all unit, vector, container hardening, and CLI E2E tests
cargo test -j 8 --workspace

# Zero compiler or clippy warnings allowed
cargo clippy -j 8 --workspace --all-targets -- -D warnings

# Format check
cargo fmt --all -- --check

# Independent Python golden vector & negative-case verification
python scripts/verify_vectors.py

# Optional hardware YubiKey HID feature check
cargo check -j 8 -p kleion-factor --features yubikey-hid
```

## Engineering & Security Standards

- **Zero `unsafe` code**: All workspace crates enforce `#![forbid(unsafe_code)]`.
- **No secret leakage**:
  - Never pass secrets via command-line arguments in `kleion-cli`; use hidden TTY prompts or `--password-stdin`.
  - Sensitive buffers must use `zeroize::Zeroizing` or `ZeroizeOnDrop`.
- **Format / Crypto changes**: Any change affecting `.kleion` container layout, KDF/AEAD domain separation, or manifest MACs must update [spec/format.md](spec/format.md), [spec/test-vectors.md](spec/test-vectors.md), and `scripts/verify_vectors.py` accordingly.

## Licensing

By submitting a contribution, you agree that your work will be licensed under the **Apache License 2.0** (see [LICENSE](LICENSE)).
