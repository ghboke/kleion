# Kleion Security & Architecture Whitepaper

> **Version**: 1.0 (Core format `format_version = 1`, cipher suite `suite_id = 1`)  
> **Status**: V1 Core Implemented & Independently Vector-Verified  
> **Languages**: [简体中文](whitepaper.md) | English  
> **Normative Specifications**: [Threat Model](../spec/threat-model.md) · [Byte-Level Format Spec](../spec/format.md) · [Test Vectors & Negative Matrix](../spec/test-vectors.md)

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Problem Statement & Design Philosophy](#2-problem-statement--design-philosophy)
3. [Threat Model & Honest Security Boundaries](#3-threat-model--honest-security-boundaries)
4. [Suite 1 Cryptographic Architecture](#4-suite-1-cryptographic-architecture)
5. [Tiered Unlock, Hardware Second Factors & Key Rotation](#5-tiered-unlock-hardware-second-factors--key-rotation)
6. [Single-File Tamper-Evident Container & Full-Vault Integrity](#6-single-file-tamper-evident-container--full-vault-integrity)
7. [Engineering Security Discipline & Independent Verifiability](#7-engineering-security-discipline--independent-verifiability)
8. [Open Interoperability & Zero Vendor Lock-In](#8-open-interoperability--zero-vendor-lock-in)
9. [Protocol & Ecosystem Roadmap (V2/V3)](#9-protocol--ecosystem-roadmap-v2v3)
10. [Open-Source Licensing & Auditability](#10-open-source-licensing--auditability)

---

## 1. Executive Summary

Modern digital identity is concentrated inside passwords, TOTP seeds, Passkeys, SSH private keys, API tokens, and recovery secrets. Yet password managers have historically forced users into an uncomfortable binary choice:

- **Cloud-hosted password managers** deliver seamless multi-device sync, but concentrate vault metadata, availability, and lock-in inside proprietary cloud infrastructure.
- **Traditional local encrypted files (such as KDBX)** preserve local sovereignty, but inherit a monolithic whole-file ciphertext model—every small edit requires rewriting the entire file, item-level synchronization and conflict-free merging are brittle, individual records lack cryptographic key isolation and key commitment, and silent truncation or structural tampering is difficult to localize.

**Kleion** bridges this divide. It is a **local-first, zero-knowledge, single-file** modern password vault whose cryptographic and storage engine is permanently open source under **Apache-2.0**, providing an auditable trust foundation for privacy-focused individuals, engineers, and enterprise security teams:

- **Modern Cipher Suite (Suite 1)**: `Argon2id` + strictly domain-separated `HKDF-SHA256` + `XChaCha20-Poly1305` + Encrypt-then-Commit **256-bit full CMT-4 key commitment** (128-bit collision resistance binding key, nonce, AAD, and ciphertext/plaintext) + `HMAC-SHA256` + RFC 8949 Deterministic CBOR (`dCBOR`).
- **Per-Item Independent Random Keys**: Every item and every historical revision receives its own fresh 256-bit random `DEK`, enabling fast lightweight Vault Key (`VK`) rotation (triggered by default on password change, upgrade, and factor revocation) and paving the way for item-granular sync and per-item sharing.
- **Cryptographically Enforced Second Factor**: Tier 2 unlock mathematically binds a 48-byte high-entropy `.klkey`, YubiKey `HMAC-SHA1`, or FIDO2 `hmac-secret` output directly into `KEK` derivation, while `header_mac` locks the policy against silent downgrade or UI bypass (note: when an emergency recovery key is enabled, it acts as a standalone high-entropy credential equivalent to password + second factor and must be stored offline separately).
- **Tamper-Evident Single-File SQLite Container (`.kleion`)**: Enforces `application_id = 0x4B4C4F4E`, `journal_mode = DELETE`, `secure_delete = ON`, `locking_mode = EXCLUSIVE`, `trusted_schema = OFF`, and a `sqlite_master` allowlist, backed by per-row `row_digest`, per-table domain `root_hash`, and `manifest_mac` (re-verified before every write transaction) to detect silent deletion, swapping, reordering, or truncation.
- **Independently Verifiable Security**: `#![forbid(unsafe_code)]` across all open-source core crates (`kleion-crypto`, `kleion-vault`, `kleion-factor`, `kleion-kdbx`, `kleion-cli`; `kleion-desktop` uses `#![deny(unsafe_code)]` with an isolated audited Win32 FFI module), deterministic JSON golden test vectors, and a zero-dependency standalone Python verifier.

---

## 2. Problem Statement & Design Philosophy

### 2.1 Architectural Comparison

| Dimension | Cloud-Hosted Managers | Traditional Monolithic Vaults (KDBX) | **Kleion (V1 / V2 Architecture)** |
|---|---|---|---|
| **Data Sovereignty & Offline Use** | Tied to proprietary cloud | Fully offline | **Fully offline; V2 adds zero-knowledge self-hosted sync** |
| **Encryption Granularity** | Vault-level or item-level | Whole-file stream (single key) | **Fresh random 256-bit `DEK` per item & per revision** |
| **Tamper & Deletion Detection** | Server + client dependent | Whole-file HMAC (coarse-grained) | **Per-row `row_digest` + table-domain `root_hash` + `manifest_mac`** |
| **Key Commitment** | Rarely implemented | Not implemented | **Encrypt-then-Commit 256-bit full CMT-4 (32B `commit_tag`, 128-bit collision resistance)** |
| **Hardware Second Factor** | Usually server-side login 2FA | Plugin-dependent | **Native `FactorProvider` cryptographically bound to `KEK`** |
| **Key Rotation Cost** | Often re-encrypts all payloads | Full file rewrite | **Re-wraps 32B `DEK`s & `meta` only; payloads/blobs untouched** |
| **Plaintext Length Leakage** | Exact ciphertext length often exposed | Compression side-channel risk | **No compression; 256-byte zero-padded fixed frames** |
| **Exit Freedom / Migration** | Exports often drop custom fields/Passkeys | Broad ecosystem, legacy schema | **Lossless KDBX3/4 import & KDBX4 export with explicit Loss Report** |

### 2.2 Five Guiding Design Principles

1. **Honest Boundaries Over Security Theater**: Limitations that cryptography alone cannot solve (compromised host OS, SQLite row-count metadata visibility, offline whole-file rollback) are stated plainly up front.
2. **Specification Before Implementation**: Byte ordering, domain strings, deterministic CBOR key ordering, AAD maps, and state machines are frozen in `spec/` and golden vectors before code is written.
3. **Cryptographic Conservatism with Forward Agility**: Suite 1 exclusively uses peer-reviewed IETF/RFC primitives, while `format_version` and `suite_id` provide clean upgrade paths (including future post-quantum hybrid suites).
4. **Open Protocol, Independent Auditability**: All cryptography, container formatting, hardware factor protocols, KDBX migration, and the reference CLI are permanently Apache-2.0 open source; any integrating host application calls only the public core APIs rather than re-implementing cryptography.
5. **Unconditional User Exit Rights**: Users can always export their vault via the open-source CLI or KDBX4 exporter, accompanied by an explicit report of any format semantics that cannot be represented in the target format.

---

## 3. Threat Model & Honest Security Boundaries

### 3.1 Trust Boundaries

```mermaid
flowchart TB
    subgraph OS["Operating System & Host Device (Trusted while unlocked: kernel, CSPRNG, HID/WebAuthn drivers)"]
        subgraph PROC["Host Application Process (e.g., kleion-cli or any integrating application)"]
            APP["Caller Layer (holds decrypted data only while unlocked; zero custom crypto)"]
            subgraph CORE["Apache-2.0 Open-Source Core Boundary (External Audit Scope)"]
                CRYPTO["kleion-crypto: Argon2id / HKDF / WrapKey / CommitAEAD / dCBOR"]
                VAULT["kleion-vault: .kleion Container / Full Manifest Verification / VK Rotation"]
                FACTOR["kleion-factor: Keyfile / YubiKey HID / FIDO2 Abstraction"]
                KDBX["kleion-kdbx: KDBX3 & KDBX4 Interop"]
            end
            APP --> CORE
        end
    end

    subgraph UNTRUSTED["Untrusted Storage & Transport Boundary"]
        DISK["Local Disk .kleion / USB Drives / Cloud Drive Copies"]
        SERVER["V2 Untrusted Self-Hosted Sync Server (Ciphertext & Signature Chain Only)"]
    end

    CORE -->|"Authenticated ciphertexts, commitments & MACs only"| DISK
    CORE -.->|"V2 E2EE item change stream"| SERVER
```

### 3.2 Adversary Model & Mitigations

Kleion V1 defends against five adversary classes (see [spec/threat-model.md](../spec/threat-model.md)):

| ID | Adversary Profile | Primary Threat | Kleion Defense |
|---|---|---|---|
| **A1** | **Offline File Thief** (large-scale GPU/ASIC cracking rigs) | Offline master-password brute force, plaintext length inference | Per-vault 32B random salt + `Argon2id` (PC default 256 MiB / 3 iter / 4 lanes); 256B padded item frames; rejects arbitrary low-entropy files as keyfiles. |
| **A2** | **Single-Factor Compromise** (Tier 2: password **OR** second factor only) | Bypassing second factor, downgrading Tier 2 → Tier 1, decrypting future items after password change/revocation | `KEK = HKDF(K1 \|\| M)` cryptographic binding; `header_mac` locks `tier` & all `keyslots`; default `VK` rotation + `VACUUM` on password change, upgrade, revocation, or recovery. (Note: an enabled recovery key is a standalone equivalent credential; see §3.3.) |
| **A3** | **Active File Tamperer** (MITM / untrusted cloud drive / malicious `.kleion`) | Deleting/modifying rows or history, cross-item ciphertext swapping, blob reordering/truncation, forged KDF OOM DoS, SQLite trigger injection, multi-key collisions | Pre-KDF bounds check (`kdf_m ∈ [32 MiB, 1 GiB]`); `CommitSeal` (256-bit full CMT-4); `sqlite_master` allowlist + `EXCLUSIVE` lock; `header_mac` + `manifest_mac` verified on open and before every write transaction. |
| **A4** | **Local Forensic Recovery** | Recovering deleted secrets or old keys from SQLite freelist pages, WAL logs, or memory | Enforced `journal_mode = DELETE` + `secure_delete = ON` + `VACUUM` (best-effort; see §3.3 for rollback journal & SSD wear-leveling limits); immediate `zeroize(K1, K2, KEK, K_rec, M)` after unlock; `ZeroizeOnDrop` on core keys and `SecretFieldValue`. |
| **A5** | **Untrusted Sync Server (V2)** | Inspecting plaintext, forging writes, silently injecting members, dropping records | End-to-end encrypted single-item change stream, zero server key knowledge, signed membership chain, and `origin_vault_uuid` binding. |

### 3.3 Explicit Non-Goals & Known Limitations

1. **SQLite Structural Metadata Visibility**: To support per-item encryption and single-item change-stream sync, a holder of the `.kleion` file can observe total item count, history count, attachment chunk counts, 256-byte padded bucket sizes, and plaintext `keyslots.label` / FIDO2 `rp_id`. **Users must not store sensitive data in slot labels.**
2. **Offline Whole-File Rollback**: If an attacker replaces the entire `.kleion` file with a legitimate backup from last week, the file alone cannot detect rollback. Recommended mitigation: clients persist the latest `(vault_uuid, version_counter)` in the OS keychain and raise a high-severity warning on counter regression.
3. **No Retroactive Recall of Previously Exposed Secrets**: Rotating `VK` or revoking a compromised hardware key prevents decryption of **future** additions and edits, but cannot undo disclosure of secrets an attacker already decrypted from an earlier copy; rotating affected account passwords remains essential.
4. **Compromised Host OS**: While a vault is unlocked on a machine infected with same-privilege malware, kernel rootkits, or hardware keyloggers, cryptography cannot protect in-memory plaintext. The core minimizes exposure through immediate key zeroization, and host applications can add defense-in-depth (short unlock windows, idle auto-lock, clipboard hygiene) without altering this fundamental boundary.
5. **YubiKey `HMAC-SHA1` Entropy**: YubiKey challenge-response outputs 20 bytes (160 bits of entropy)—still overwhelmingly resistant to offline brute force, though lower than FIDO2 `hmac-secret` (256 bits). FIDO2 `hmac-secret` or a 48B `.klkey` is recommended where supported.
6. **Recovery Key Equivalence**: An optional Bech32m recovery key directly wraps `VK` so a vault can be rescued offline without master password or second factors. In Tier 2 vaults, **the recovery key alone is equivalent to password + second factor** and must be stored offline separately from `.kleion` and `.klkey`.
7. **Forensic & SSD Physical Limits**: `PRAGMA secure_delete = ON` and `VACUUM` are best-effort application-level mitigations—under `journal_mode = DELETE`, SQLite writes pre-image pages to a temporary `-journal` file and unlinks it without overwriting, and modern SSD wear leveling can retain old physical sectors. Pair with OS full-disk encryption (BitLocker / FileVault / LUKS) when physical disk forensics are in scope.
8. **Logical Deletion & History Retention**: Deleting an item writes a scrubbed tombstone in `items` while preserving the pre-delete encrypted revision in `history` for trash recovery until the user explicitly runs `purge_deleted` + `VACUUM`.

---

## 4. Suite 1 Cryptographic Architecture

### 4.1 Standardized Primitives

`suite_id = 1` uses exclusively well-studied IETF/RFC cryptographic primitives. All keys, salts, nonces, and challenges originate from the OS CSPRNG (`OsRng` / `getrandom`), and all MAC/commitment comparisons run in constant time (`subtle::ConstantTimeEq`):

| Role | Primitive & Standard | Parameters & Hard Guardrails |
|---|---|---|
| Password KDF | **Argon2id** (RFC 9106, v1.3 `0x13`) | 32B output, 32B salt. PC default `m=256 MiB, t=3, p=4`; hard minimum `m ≥ 32 MiB, t ≥ 1, p ≥ 1` (compatible with iOS AutoFill 30–60 MiB cap); unauthenticated anti-DoS cap `m ≤ 1 GiB, t ≤ 20, p ≤ 16`. |
| Key Derivation | **HKDF-SHA256** (RFC 5869) | Vault-level derivations use 16B `vault_uuid` as salt with explicit `kleion/v1/...` domain tags. |
| AEAD | **XChaCha20-Poly1305** (`draft-irtf-cfrg-xchacha`) | 256-bit key, 24B random nonce (eliminates random-nonce collision risk), 16B Poly1305 tag. |
| Key Commitment | **Encrypt-then-Commit (CMT-4)** | Derives 32B `K_enc` + 32B `K_cmt` via HKDF-SHA256, computes 32B `HMAC-SHA256(K_cmt, domain_info \|\| 0x00 \|\| N \|\| len(AAD) \|\| AAD \|\| len(CT) \|\| CT)` for 128-bit collision-resistant full CMT-4. |
| Integrity / Digests | **HMAC-SHA256** & **SHA-256** | Protects `header_mac`, `manifest_mac`, per-row `row_digest`, and attachment plaintext hashes. |
| Canonical Encoding | **dCBOR** (RFC 8949 §4.2) | Shortest integers, no indefinite lengths, canonical map key ordering (length-first then lexicographic), `MAX_CBOR_DEPTH = 32`. |

### 4.2 Layered Key Hierarchy & Domain Separation

```mermaid
flowchart TD
    PW["Master Password (UTF-8)"] -->|"Argon2id(pw, slot.salt[32], kdf_params)"| K1["K1 (32B)"]
    F2["Second Factor Output<br/>(Keyfile SHA-256 / YubiKey 20B / FIDO2 32B)"] -->|"HKDF(salt=vault_uuid,<br/>info='kleion/v1/k2/' || slot_type || slot_id)"| K2["K2 (32B)"]

    K2 -->|"UnwrapKey(AAD_m) on Factor Slot"| M["Vault Factor Secret M (32B)"]

    K1 -->|"Tier 1: HKDF(info='kleion/v1/kek-tier1')"| KEK1["KEK_tier1 (32B)"]
    K1 -->|"Tier 2: K1 || M"| KEK_IN["Concatenated IKM (64B)"]
    M --> KEK_IN
    KEK_IN -->|"HKDF(info='kleion/v1/kek-tier2')"| KEK2["KEK_tier2 (32B)"]

    REC["Bech32m Recovery Key klrec1-... (256-bit)"] -->|"HKDF(info='kleion/v1/k-recovery')"| KREC["K_rec (32B)"]

    KEK1 -->|"UnwrapKey(AAD_pw)"| VK["Vault Root Key VK (32B)"]
    KEK2 -->|"UnwrapKey(AAD_pw)"| VK
    KREC -->|"UnwrapKey(AAD_rec)"| VK

    VK -->|"HKDF('kleion/v1/k-item')"| KITEM["K_item (32B)"]
    VK -->|"HKDF('kleion/v1/k-meta')"| KMETA["K_meta (32B)"]
    VK -->|"HKDF('kleion/v1/k-mac')"| KMAC["K_mac (32B)"]

    KITEM -->|"WrapKey/UnwrapKey(AAD_ik, 72B)"| DEK["Per-Item / Per-Revision Random DEK (32B)"]
    DEK -->|"CommitSeal('kleion/v1/item-aead')"| ITEMCT["256B Padded Item Ciphertext + commit_tag"]
    ITEMCT -.->|"Plaintext embeds independent B_key (32B)"| BKEY["Attachment Key B_key (32B)"]
    BKEY -->|"CommitSeal('kleion/v1/blob-aead')"| BLOBCT["64 KiB Chunked Blob Ciphertext + commit_tag"]

    KMETA -->|"XChaCha20-Poly1305(AAD_meta)"| META["Encrypted Vault Metadata (Folders/Settings)"]
    KMAC -->|"HMAC-SHA256"| HMAC["header_mac & manifest_mac"]
```

Key architectural benefits:

- **Minimal Session Key Footprint**: Immediately after unwrapping `VK` and passing both `header_mac` and `manifest_mac` checks, Kleion zeroes `K1, K2, KEK, K_rec, M`.
- **O(items) Metadata-Only Rotation**: Master password changes rotate `VK` by default (re-wrapping only the 72-byte `wrapped_item_key` per row and `meta` without decrypting or rewriting item bodies or large attachments), ensuring old vault copies + old passwords cannot decrypt newly written items.
- **Built for Item Sharing (V2)**: Binding item ciphertexts to `origin_vault_uuid` and independent `DEK`s allows future cross-vault sharing without re-encrypting items or history.

### 4.3 `WrapKey` & `CommitSeal` (256-Bit Full CMT-4)

Standard AEAD schemes (AES-GCM, ChaCha20-Poly1305) are not key-committing and remain vulnerable to *Invisible Salamanders* multi-key collision attacks. Kleion wraps all item and attachment chunk ciphertexts with Encrypt-then-Commit `CommitSeal` providing 256-bit (128-bit collision-resistant) full **CMT-4** security:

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

Decryption (`CommitOpen`) verifies `ConstantTimeEq(Cmt_check, commit)` before validating the AEAD tag over the commitment-bound AAD.

### 4.4 256-Byte Fixed-Alignment Framing

To obscure fine-grained secret lengths, every item's dCBOR payload is framed to a **256-byte multiple** prior to encryption:

```text
PlainFrame = u32_be(len(cbor_bytes)) || cbor_bytes || 0x00 * pad_len
```

Decryption strictly validates `total_len >= 256`, `total_len % 256 == 0`, bounds on `declared_len`, and that every trailing padding byte is `0x00`.

---

## 5. Tiered Unlock, Hardware Second Factors & Key Rotation

### 5.1 Unlock Tiers

- **Tier 1 (Master Password Only)**: `KEK = HKDF(K1, "kleion/v1/kek-tier1")`. Designed for lightweight offline use with explicit risk disclosure and one-step online upgrade to Tier 2.
- **Tier 2 (Master Password + Cryptographic Second Factor)**: `KEK = HKDF(K1 || M, "kleion/v1/kek-tier2")`. Multiple backup factor slots (e.g., primary YubiKey + backup `.klkey`) can wrap the same `M`, enabling resilient recovery and revocation of lost devices without losing vault access.
- **Tier 3 (Reserved)**: Protocol slot `slot_type = 6 (server-share)` is reserved for future server-assisted threshold unlock.

### 5.2 Factor Providers & Practical Platform Support

`kleion-factor` exposes a UI-agnostic `FactorProvider` trait (`Send + Sync`, `AtomicBool` cancellation, and `FactorEvent` touch/status callbacks):

1. **48-Byte High-Entropy `.klkey` (`slot_type = 4`)**: Strictly validated binary layout (`"KLKEY\x00\x01\x00"` 8B magic + 32B CSPRNG payload + 8B SHA-256 checksum). Arbitrary low-entropy files are rejected to prevent offline brute force against `wrapped_m`.
2. **YubiKey `HMAC-SHA1` Challenge-Response (`slot_type = 3`)**: Native 70-byte USB HID framing with CRC-16 FCS verification (optional `yubikey-hid` feature; works without admin rights or WinUSB drivers).
3. **FIDO2 `hmac-secret` (`slot_type = 2`)**: Cross-platform abstraction with Windows WebAuthn API version gating (verified on Windows 10 LTSC 2021 where `webauthn.dll` exposes API v2 and lacks `hmac-secret` outputs; API v3+ / Windows 11 22H2+ is required, with clear fallback guidance to YubiKey HID or `.klkey`).

### 5.3 BIP-350 Bech32m Offline Recovery Key

An optional recovery slot (`slot_type = 5`) wraps `VK` under a 256-bit random `recovery_key` encoded via **BIP-350 Bech32m** (`klrec1-...`) with a 6-character error-detecting checksum. Whitespace and hyphens are ignored during entry, while single-character typos or adjacent transpositions are deterministically rejected.

### 5.4 Fast `VK` Rotation Without Payload Rewrites

Upgrading Tier 1 → Tier 2, revoking a lost hardware factor, or unlocking via recovery triggers atomic single-transaction `VK` rotation:

1. Generate `VK_new` (and `M_new` on factor revocation, re-wrapping `M_new` for surviving factor slots).
2. Re-wrap only the 32B `DEK` in each `items` and `history` row using `K_item_new` (**item ciphertexts and `blobs` chunks are never decrypted or rewritten**).
3. Re-encrypt `meta`, recompute `header_mac` and `manifest_mac`, commit, and run `VACUUM` to scrub freelist pages.

---

## 6. Single-File Tamper-Evident Container & Full-Vault Integrity

### 6.1 Single-File SQLite Discipline

Every `.kleion` open/create enforces:

```sql
PRAGMA application_id = 1129729108; -- 0x4B4C4F4E ("KLON")
PRAGMA user_version   = 1;          -- format_version = 1
PRAGMA journal_mode   = DELETE;     -- Strict single file; no -wal/-shm sidecars
PRAGMA secure_delete  = ON;         -- Overwrite freed pages with zeroes
PRAGMA foreign_keys   = ON;
```

The schema comprises 8 tables: `header`, `keyslots`, `meta`, `items`, `history`, `blobs`, `manifest`, plus `local_sync_state` (explicitly excluded from `manifest` hashing for device-local sync cursors).

### 6.2 Two-Layer Full-Table Integrity

Individual row AEAD cannot detect an attacker who simply executes `DELETE FROM history` or deletes a row from `items` or `blobs`. Kleion binds every column of every table into an authenticated manifest:

```mermaid
flowchart LR
    H["header + sorted keyslots"] -->|"dCBOR + HMAC-SHA256(K_mac)"| HMAC["header_mac (32B)"]

    I["items rows"] -->|"SHA-256('row/item' || dCBOR)"| RI["items.row_digest"]
    HI["history rows"] -->|"SHA-256('row/history' || dCBOR)"| RHI["history.row_digest"]
    B["blobs chunks"] -->|"SHA-256('row/blob' || dCBOR)"| RB["blobs.row_digest"]
    M["meta row"] -->|"SHA-256('row/meta' || dCBOR)"| RM["meta.row_digest"]

    RI -->|"ORDER BY item_uuid ASC"| H1["h_items"]
    RHI -->|"ORDER BY item_uuid, revision ASC"| H2["h_history"]
    RB -->|"ORDER BY blob_uuid, chunk_index ASC"| H3["h_blobs"]
    RM -->|"single-row domain hash"| H4["h_meta"]

    H1 & H2 & H3 & H4 -->|"SHA-256('kleion/v1/root' || h_items || h_history || h_blobs || h_meta)"| ROOT["root_hash (32B)"]
    ROOT -->|"dCBOR(vault_uuid, version_counter, item_count, root_hash)<br/>+ HMAC-SHA256(K_mac)"| MMAC["manifest_mac (32B)"]
```

- **Fail-Closed Unlock**: Both `header_mac` and `manifest_mac` are verified in constant time **before** any metadata or secret is exposed; any mismatch zeroes `VK` immediately.
- **64 KiB Chunked Attachments**: Each attachment uses an independent 32B `B_key` (stored inside the encrypted referencing item) and `CommitSeal` chunks whose AAD binds `(vault_uuid, blob_uuid, chunk_index, is_final)`, cross-checked against `total_size`, `chunk_count`, and `plaintext_sha256`. Orphaned blobs can be reclaimed via `gc_orphaned_blobs()`.
- **Tombstones, History Isolation & Forward Compatibility**: Updates archive prior versions into `history` (re-wrapping their `DEK` under `table="history"` AAD) and allocate a fresh `DEK`; deletions write scrubbed logical tombstones (`is_deleted = 1`) in `items` while retaining prior encrypted revisions in `history` for recovery until `purge_deleted` + `VACUUM` is executed. Unknown dCBOR fields are preserved verbatim while protecting reserved keys from collision.

---

## 7. Engineering Security Discipline & Independent Verifiability

### 7.1 Memory Safety & Zero-`unsafe` Core

- **Zero-`unsafe` Core Crates**: All open-source core crates (`kleion-crypto`, `kleion-vault`, `kleion-factor`, `kleion-kdbx`, `kleion-cli`) enforce `#![forbid(unsafe_code)]`; `kleion-desktop` enforces `#![deny(unsafe_code)]` with audited platform FFI isolated strictly in `win_frameless.rs`.
- **Automatic Memory Scrubbing**: All cryptographic keys and core secret field values (`SecretFieldValue`) use `zeroize::Zeroizing<T>` / `ZeroizeOnDrop`. (Non-secret metadata such as titles/tags and desktop UI display strings are cleared on lock rather than individually zeroized.)
- **Parser DoS Hardening**: `MAX_CBOR_DEPTH = 32` blocks deeply nested malformed CBOR stack exhaustion.
- **Safe CLI Hygiene**: `kleion-cli` enforces hidden interactive secret prompts rather than shell-history-leaking flags, warning explicitly on sensitive flag misuse.

### 7.2 Golden Vectors & Zero-Dependency Independent Verifier

To eliminate circular self-verification, Suite 1 publishes deterministic JSON test vectors in `spec/vectors/` paired with a **zero-dependency pure Python verifier** ([scripts/verify_vectors.py](../scripts/verify_vectors.py)):

- `01-kdf-and-hkdf.json` — Full HKDF-SHA256 domain separation chain;
- `03-item-commit-aead.json` — 256B framing and `CommitSeal` / `CommitOpen` byte-exact verification;
- `05-keyfile-and-recovery.json` — 48B `.klkey` and BIP-350 Bech32m recovery key checks;
- `06-negative-cases.json` — Tampering, downgrade, and corruption anchors.

### 7.3 Negative Security Matrix (`N-01`–`N-14`)

All 14 adversarial test cases are covered by automated workspace tests (56/56 passing, zero Clippy `-D warnings`), guaranteeing explicit rejection with zero plaintext leakage:

| ID | Adversarial Scenario | Enforced Defense |
|---|---|---|
| `N-01` / `N-02` | `kdf_m < 32 MiB` or forged `16 GiB` OOM DoS parameter | Rejected prior to invoking Argon2id |
| `N-03` / `N-04` | Downgrading `header.tier` (Tier 2 → 1) or silently deleting backup/recovery slots | `AAD_pw` / `header_mac` mismatch; immediate `VK` zeroization |
| `N-05` | Mutating password slot `salt` or `kdf_params` | `AAD_pw` and `header_mac` rejection |
| `N-06` / `N-07` | Arbitrary file / 1-byte-corrupted `.klkey`, or 1-char typo / swap in recovery key | Magic/checksum or Bech32m checksum rejection |
| `N-08` / `N-09` | Swapping ciphertext across `item_uuid`/`revision`, or flipping 1 bit of `commit_tag` | `AAD_ik`/`AAD_item` & constant-time `CommitOpen` failure |
| `N-10` | Non-zero padding byte or out-of-bounds `declared_len` in 256B frame | Strict frame parser rejection |
| `N-11` | Reordering blob `chunk_index`, dropping middle chunk, or truncating `is_final=1` | Chunk AAD, `chunk_count`, and `plaintext_sha256` rejection |
| `N-12` / `N-13` / `N-14` | Physically deleting `history`/`blobs` rows, mutating unencrypted columns, or altering `manifest` counters | `row_digest` and `manifest_mac` full-table rejection |

---

## 8. Open Interoperability & Zero Vendor Lock-In

`kleion-kdbx` delivers transparent bidirectional interoperability with KeePass `KDBX3` and `KDBX4`:

- **Lossless Import (KDBX3 / KDBX4 → `.kleion`)**: Single-transaction batch creation (`create_items_batch`), full nested folder preservation, default Recycle Bin skipping (`ImportOptions`), and collision-safe custom field mapping (`custom_<name>`).
- **Transparent Export (`.kleion` → KDBX4)**: Produces a structured **`ExportReport`** explicitly enumerating every unrepresentable construct (logical tombstones, strongly-typed Passkey downgrade, history/attachment nuances) so users never experience silent data loss.

---

## 9. Protocol & Ecosystem Roadmap (V2/V3)

```mermaid
flowchart LR
    V1["V1 (Core Complete)<br/>• Suite 1 Crypto & Golden Vectors<br/>• Single-File .kleion + Manifest<br/>• Tier 1/2 + Keyfile / YubiKey<br/>• KDBX3/4 Interop + kleion-cli"] --> V2["V2 (Zero-Knowledge Change-Stream Sync)<br/>• Item-Level Encrypted Change Stream<br/>• Optimistic Locking (base_revision)<br/>• Device Secret Key Hardening<br/>• Multi-User Item Sharing (pubkey-hpke)<br/>• Open Sync Protocol & Reference Server"]
    V2 --> V3["V3 (Post-Quantum & Multi-Language Ecosystem)<br/>• Suite 2 Post-Quantum Hybrid KEM/Sig<br/>• Cross-Language Conformance Implementations<br/>• Mobile AutoFill Readiness (32 MiB Baseline)<br/>• Independent Third-Party Security Audit"]
```

- **Device Secret Key in V2**: Intentionally omitted from V1 offline vaults to keep offline recovery simple; introduced in V2 remote/self-hosted sync to harden remote ciphertexts against offline cracking even under weak master passwords.
- **Constrained-Memory Readiness**: Setting the V1 Argon2id lower bound to `32 MiB` ensures the exact same `.kleion` container remains directly unlockable inside memory-constrained environments such as iOS AutoFill Extensions (30–60 MiB cap).

---

## 10. Open-Source Licensing & Auditability

### 10.1 Open-Source Scope & License

The Kleion protocol specification, golden test vectors, and reference implementation are permanently open source under **Apache-2.0**:

| Component | License | Purpose |
|---|---|---|
| **Protocol Specs & Test Vectors** (`spec/`, `scripts/verify_vectors.py`) | **Apache-2.0** | Enables independent implementations, decoders, and third-party audits |
| **Core Crates & Reference CLI** (`kleion-crypto`, `kleion-vault`, `kleion-factor`, `kleion-kdbx`, `kleion-cli`) | **Apache-2.0** | Full transparency over all cryptography, storage, integrity, factor, and KDBX migration logic |

### 10.2 Reproducible Independent Verification

Any security auditor or engineer can independently verify the entire core test suite, strict static checks, and cross-language golden vectors locally with three commands:

```bash
cargo test -j 8 --workspace
cargo clippy -j 8 --workspace --all-targets -- -D warnings
python scripts/verify_vectors.py
```

Versioned `header.suite_id` and `header.format_version` fields ensure Kleion can adopt post-quantum hybrid schemes or future IETF AEAD standards cleanly without breaking existing vaults.

---

*This whitepaper is maintained alongside the Kleion core repository. In the event of any discrepancy between this overview and the normative specification, `spec/format.md` and `spec/vectors/` take precedence.*
