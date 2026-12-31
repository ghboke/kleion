# Security Policy

## Audit Status

> **Important**: Kleion (`v0.1.0`) has **not yet undergone an independent third-party cryptographic audit**. While all cryptographic primitives come from established RustCrypto crates and cross-verified test vectors (`scripts/verify_vectors.py`), please evaluate your own risk before storing high-value secrets in production.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Threat Model & Scope

Kleion's security guarantees, adversary capabilities, and explicit non-goals (such as compromised host memory / active keyloggers) are documented in [spec/threat-model.md](spec/threat-model.md).

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues or pull requests.**

Instead, please report suspected vulnerabilities privately via one of the following channels:

1. **GitHub Security Advisories** (recommended once hosted on GitHub): use the **"Report a vulnerability"** button under the repository's **Security** tab.
2. Include as much detail as possible:
   - Affected crate/command (`kleion-crypto`, `kleion-vault`, `kleion-factor`, `kleion-kdbx`, `kleion-cli`) and version/commit
   - Minimal reproduction steps or proof-of-concept test vector
   - Impact assessment against [spec/threat-model.md](spec/threat-model.md)

We aim to acknowledge reports within **72 hours** and coordinate a fix before public disclosure.
