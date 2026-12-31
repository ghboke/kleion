#![forbid(unsafe_code)]

//! Kleion cryptographic primitives (Suite 1).
//!
//! Implements the key hierarchy, Argon2id/HKDF-SHA256 derivation, deterministic CBOR
//! encoding, XChaCha20-Poly1305 key wrapping, 256-byte padded frames, and
//! Commit-then-Encrypt AEAD as specified in `spec/format.md`.

pub mod aead;
pub mod keyslot;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Format version for `.kleion` v1.
pub const FORMAT_VERSION: u16 = 1;
/// Cipher suite identifier for Suite 1.
pub const SUITE_ID: u16 = 1;
/// SQLite `PRAGMA application_id` (`"KLON"`).
pub const SQLITE_APPLICATION_ID: i32 = 0x4B4C_4F4E;
/// 8-byte header magic (`b"KLEION\x00\x01"`).
pub const HEADER_MAGIC: [u8; 8] = *b"KLEION\x00\x01";
/// 8-byte keyfile magic (`b"KLKEY\x00\x01\x00"`).
pub const KEYFILE_MAGIC: [u8; 8] = *b"KLKEY\x00\x01\x00";
/// Bech32m human-readable prefix for recovery keys.
pub const RECOVERY_HRP: &str = "klrec";

/// Length of symmetric keys (256-bit).
pub const KEY_LEN: usize = 32;
/// Length of XChaCha20-Poly1305 nonce (192-bit).
pub const NONCE_LEN: usize = 24;
/// Length of Poly1305 authentication tag (128-bit).
pub const TAG_LEN: usize = 16;
/// Length of wrapped 32-byte key (`nonce || ciphertext || tag`).
pub const WRAPPED_KEY_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;
/// Length of CMT-4 commitment tag (256-bit, 128-bit collision resistance).
pub const COMMIT_LEN: usize = 32;
/// Length of Argon2id salt (256-bit).
pub const SALT_LEN: usize = 32;
/// Length of UUIDv4 raw bytes (128-bit).
pub const UUID_LEN: usize = 16;
/// Length of SHA-256 / HMAC-SHA256 output.
pub const HASH_LEN: usize = 32;
/// Alignment for padded item plaintext frames (bytes).
pub const ITEM_PAD_ALIGNMENT: usize = 256;
/// Maximum plaintext chunk size for blob encryption (64 KiB).
pub const BLOB_CHUNK_SIZE: usize = 65_536;

/// Default PC Argon2id memory cost in KiB (256 MiB).
pub const KDF_DEFAULT_M_COST: u32 = 262_144;
/// Default PC Argon2id time cost (iterations).
pub const KDF_DEFAULT_T_COST: u32 = 3;
/// Default PC Argon2id parallelism (lanes).
pub const KDF_DEFAULT_P_COST: u32 = 4;

/// Hard minimum Argon2id memory cost in KiB (32 MiB).
pub const KDF_MIN_M_COST: u32 = 32_768;
/// Hard minimum Argon2id time cost.
pub const KDF_MIN_T_COST: u32 = 1;
/// Hard minimum Argon2id parallelism.
pub const KDF_MIN_P_COST: u32 = 1;

/// Default DoS-protection upper bound for Argon2id memory cost in KiB (1 GiB).
pub const KDF_MAX_M_COST: u32 = 1_048_576;
/// Default DoS-protection upper bound for Argon2id time cost.
pub const KDF_MAX_T_COST: u32 = 20;
/// Default DoS-protection upper bound for Argon2id parallelism.
pub const KDF_MAX_P_COST: u32 = 16;

// HKDF domain separation labels (spec/format.md §3).
const INFO_K2_PREFIX: &[u8] = b"kleion/v1/k2/";
const INFO_KEK_TIER1: &[u8] = b"kleion/v1/kek-tier1";
const INFO_KEK_TIER2: &[u8] = b"kleion/v1/kek-tier2";
const INFO_K_RECOVERY: &[u8] = b"kleion/v1/k-recovery";
const INFO_K_ITEM: &[u8] = b"kleion/v1/k-item";
const INFO_K_META: &[u8] = b"kleion/v1/k-meta";
const INFO_K_MAC: &[u8] = b"kleion/v1/k-mac";
const INFO_APP_SECRET_PREFIX: &[u8] = b"kleion/v1/app-secret/";

/// 16-byte raw UUIDv4 identifying a vault.
pub type VaultUuid = [u8; UUID_LEN];
/// 16-byte raw UUIDv4 identifying a keyslot.
pub type SlotId = [u8; UUID_LEN];
/// 16-byte raw UUIDv4 identifying an item.
pub type ItemUuid = [u8; UUID_LEN];
/// 16-byte raw UUIDv4 identifying a blob.
pub type BlobUuid = [u8; UUID_LEN];
/// 32-byte secret key material automatically zeroized on drop.
pub type SecretKey = Zeroizing<[u8; KEY_LEN]>;
/// 24-byte XChaCha20-Poly1305 nonce.
pub type Nonce = [u8; NONCE_LEN];
/// 16-byte key commitment tag.
pub type CommitTag = [u8; COMMIT_LEN];

/// Errors returned by `kleion-crypto`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("CSPRNG failure")]
    RandomFailed,

    #[error("KDF parameter below hard minimum: {0}")]
    KdfParamTooWeak(&'static str),

    #[error("KDF parameter exceeds safety limit (possible DoS): {0}")]
    KdfParamExceedsLimit(&'static str),

    #[error("Argon2id derivation failed")]
    Argon2Failed,

    #[error("invalid slot type for operation: {0}")]
    InvalidSlotType(u8),

    #[error("invalid factor output length: expected {expected} bytes, got {actual}")]
    InvalidFactorLength { expected: usize, actual: usize },

    #[error("invalid unlock tier: {0}")]
    InvalidTier(u8),

    #[error("invalid wrapped key length: expected {WRAPPED_KEY_LEN}, got {0}")]
    InvalidWrappedKeyLength(usize),

    #[error("AEAD encryption failed")]
    EncryptionFailed,

    #[error("AEAD authentication or decryption failed")]
    DecryptionFailed,

    #[error("key commitment mismatch")]
    CommitmentMismatch,

    #[error("HMAC verification failed")]
    MacMismatch,

    #[error("deterministic CBOR encoding failed: {0}")]
    CanonicalCbor(&'static str),

    #[error("invalid padded item frame: {0}")]
    InvalidFrame(&'static str),

    #[error("invalid keyfile: {0}")]
    InvalidKeyfile(&'static str),

    #[error("invalid recovery key: {0}")]
    InvalidRecoveryKey(&'static str),

    #[error("invalid vault header: {0}")]
    InvalidHeader(&'static str),

    #[error("invalid keyslot configuration: {0}")]
    InvalidKeyslot(&'static str),

    #[error("keyslot not found")]
    SlotNotFound,
}

pub type Result<T> = core::result::Result<T, CryptoError>;

/// Unlock security tier (`spec/format.md §1.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Tier {
    /// Tier 1: master password only.
    Tier1 = 1,
    /// Tier 2: master password + cryptographic second factor.
    Tier2 = 2,
    /// Tier 3 (reserved): master password + server-assisted share.
    Tier3 = 3,
}

impl TryFrom<u8> for Tier {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Tier1),
            2 => Ok(Self::Tier2),
            3 => Ok(Self::Tier3),
            other => Err(CryptoError::InvalidTier(other)),
        }
    }
}

/// Keyslot type enumeration (`spec/format.md §1.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SlotType {
    Password = 1,
    Fido2HmacSecret = 2,
    YubiKeyHmacSha1 = 3,
    Keyfile = 4,
    Recovery = 5,
    ServerShare = 6,
    PubkeyHpke = 7,
}

impl TryFrom<u8> for SlotType {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Password),
            2 => Ok(Self::Fido2HmacSecret),
            3 => Ok(Self::YubiKeyHmacSha1),
            4 => Ok(Self::Keyfile),
            5 => Ok(Self::Recovery),
            6 => Ok(Self::ServerShare),
            7 => Ok(Self::PubkeyHpke),
            other => Err(CryptoError::InvalidSlotType(other)),
        }
    }
}

/// Argon2id parameters stored in the password slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Iteration count.
    pub t_cost: u32,
    /// Parallelism (lanes).
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost: KDF_DEFAULT_M_COST,
            t_cost: KDF_DEFAULT_T_COST,
            p_cost: KDF_DEFAULT_P_COST,
        }
    }
}

impl KdfParams {
    /// Minimum compliant parameters (32 MiB, 1 iteration, 1 lane).
    pub const fn minimum() -> Self {
        Self {
            m_cost: KDF_MIN_M_COST,
            t_cost: KDF_MIN_T_COST,
            p_cost: KDF_MIN_P_COST,
        }
    }

    /// Validate parameters against hard lower bounds and default DoS upper bounds.
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limits(KDF_MAX_M_COST, KDF_MAX_T_COST, KDF_MAX_P_COST)
    }

    /// Validate parameters against hard lower bounds and custom upper bounds.
    pub fn validate_with_limits(&self, max_m: u32, max_t: u32, max_p: u32) -> Result<()> {
        if self.m_cost < KDF_MIN_M_COST {
            return Err(CryptoError::KdfParamTooWeak("m_cost < 32768 KiB"));
        }
        if self.t_cost < KDF_MIN_T_COST {
            return Err(CryptoError::KdfParamTooWeak("t_cost < 1"));
        }
        if self.p_cost < KDF_MIN_P_COST {
            return Err(CryptoError::KdfParamTooWeak("p_cost < 1"));
        }
        if self.m_cost > max_m {
            return Err(CryptoError::KdfParamExceedsLimit("m_cost exceeds limit"));
        }
        if self.t_cost > max_t {
            return Err(CryptoError::KdfParamExceedsLimit("t_cost exceeds limit"));
        }
        if self.p_cost > max_p {
            return Err(CryptoError::KdfParamExceedsLimit("p_cost exceeds limit"));
        }
        if self.m_cost < 8u32.saturating_mul(self.p_cost) {
            return Err(CryptoError::KdfParamTooWeak("m_cost < 8 * p_cost"));
        }
        Ok(())
    }
}

/// Vault subkeys derived from the 256-bit vault key `VK`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultSubkeys {
    pub k_item: SecretKey,
    pub k_meta: SecretKey,
    pub k_mac: SecretKey,
}

/// Fill a fixed-size buffer with bytes from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|_| CryptoError::RandomFailed)?;
    Ok(buf)
}

/// Generate a random 32-byte secret key wrapped in `Zeroizing`.
pub fn random_secret_key() -> Result<SecretKey> {
    let mut key = SecretKey::new([0u8; KEY_LEN]);
    getrandom::getrandom(key.as_mut()).map_err(|_| CryptoError::RandomFailed)?;
    Ok(key)
}

/// Compute SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; HASH_LEN] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Compute HMAC-SHA256 over `data` using `key`.
pub fn hmac_sha256(key: &SecretKey, data: &[u8]) -> [u8; HASH_LEN] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref())
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&result);
    out
}

/// Constant-time HMAC-SHA256 verification.
pub fn verify_hmac_sha256(key: &SecretKey, data: &[u8], expected: &[u8; HASH_LEN]) -> Result<()> {
    let actual = hmac_sha256(key, data);
    if bool::from(actual.ct_eq(expected)) {
        Ok(())
    } else {
        Err(CryptoError::MacMismatch)
    }
}

/// Derive `K1` from master password, 32-byte salt, and validated Argon2id parameters.
///
/// Validates `params` against hard lower bounds and default DoS upper bounds before
/// allocating memory.
pub fn derive_k1(password: &[u8], salt: &[u8; SALT_LEN], params: KdfParams) -> Result<SecretKey> {
    params.validate()?;
    derive_k1_unchecked_limits(password, salt, params)
}

/// Derive `K1` with explicit custom DoS upper bounds (e.g., after user confirmation).
/// Hard lower bounds are always enforced.
pub fn derive_k1_with_limits(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
    max_m: u32,
    max_t: u32,
    max_p: u32,
) -> Result<SecretKey> {
    params.validate_with_limits(max_m, max_t, max_p)?;
    derive_k1_unchecked_limits(password, salt, params)
}

fn derive_k1_unchecked_limits(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<SecretKey> {
    let argon2_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|_| CryptoError::Argon2Failed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut out = SecretKey::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|_| CryptoError::Argon2Failed)?;
    Ok(out)
}

/// HKDF-SHA256 helper expanding 32 bytes with `salt` and `info`.
fn hkdf_expand_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> SecretKey {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = SecretKey::new([0u8; KEY_LEN]);
    hk.expand(info, out.as_mut())
        .expect("32-byte HKDF-SHA256 output is always valid");
    out
}

/// Derive Tier 2 factor wrapping key `K2` (`spec/format.md §3`).
///
/// Enforces exact raw output length per factor type:
/// - `Fido2HmacSecret`: 32 bytes (256-bit)
/// - `YubiKeyHmacSha1`: 20 bytes (160-bit)
/// - `Keyfile`: 32 bytes (`SHA-256(payload)`)
pub fn derive_k2(
    vault_uuid: &VaultUuid,
    slot_type: SlotType,
    slot_id: &SlotId,
    raw_factor_output: &[u8],
) -> Result<SecretKey> {
    let expected_len = match slot_type {
        SlotType::Fido2HmacSecret | SlotType::Keyfile => 32,
        SlotType::YubiKeyHmacSha1 => 20,
        other => return Err(CryptoError::InvalidSlotType(other as u8)),
    };
    if raw_factor_output.len() != expected_len {
        return Err(CryptoError::InvalidFactorLength {
            expected: expected_len,
            actual: raw_factor_output.len(),
        });
    }

    let mut info = Vec::with_capacity(INFO_K2_PREFIX.len() + 1 + UUID_LEN);
    info.extend_from_slice(INFO_K2_PREFIX);
    info.push(slot_type as u8);
    info.extend_from_slice(slot_id);

    Ok(hkdf_expand_32(vault_uuid, raw_factor_output, &info))
}

/// Derive Tier 1 Key Encryption Key `KEK = HKDF(vault_uuid, K1, "kleion/v1/kek-tier1")`.
pub fn derive_kek_tier1(vault_uuid: &VaultUuid, k1: &SecretKey) -> SecretKey {
    hkdf_expand_32(vault_uuid, k1.as_ref(), INFO_KEK_TIER1)
}

/// Derive Tier 2 Key Encryption Key `KEK = HKDF(vault_uuid, K1 || M, "kleion/v1/kek-tier2")`.
pub fn derive_kek_tier2(vault_uuid: &VaultUuid, k1: &SecretKey, m: &SecretKey) -> SecretKey {
    let mut ikm = Zeroizing::new([0u8; KEY_LEN * 2]);
    ikm[..KEY_LEN].copy_from_slice(k1.as_ref());
    ikm[KEY_LEN..].copy_from_slice(m.as_ref());
    hkdf_expand_32(vault_uuid, ikm.as_ref(), INFO_KEK_TIER2)
}

/// Derive recovery wrapping key `K_rec = HKDF(vault_uuid, recovery_key, "kleion/v1/k-recovery")`.
pub fn derive_k_recovery(vault_uuid: &VaultUuid, recovery_key: &SecretKey) -> SecretKey {
    hkdf_expand_32(vault_uuid, recovery_key.as_ref(), INFO_K_RECOVERY)
}

/// Derive all vault subkeys (`K_item`, `K_meta`, `K_mac`) from `VK`.
pub fn derive_vault_subkeys(vault_uuid: &VaultUuid, vk: &SecretKey) -> VaultSubkeys {
    VaultSubkeys {
        k_item: hkdf_expand_32(vault_uuid, vk.as_ref(), INFO_K_ITEM),
        k_meta: hkdf_expand_32(vault_uuid, vk.as_ref(), INFO_K_META),
        k_mac: hkdf_expand_32(vault_uuid, vk.as_ref(), INFO_K_MAC),
    }
}

/// Derive a domain-separated 256-bit application subkey from `VK` for encrypting
/// auxiliary local client secrets (e.g. WebDAV sync credentials in `config.json`).
pub fn derive_app_subkey(vault_uuid: &VaultUuid, vk: &SecretKey, domain: &[u8]) -> SecretKey {
    let mut info = Vec::with_capacity(INFO_APP_SECRET_PREFIX.len() + domain.len());
    info.extend_from_slice(INFO_APP_SECRET_PREFIX);
    info.extend_from_slice(domain);
    hkdf_expand_32(vault_uuid, vk.as_ref(), &info)
}
