#![forbid(unsafe_code)]

//! Kleion SQLite vault container (`kleion-vault`).
//!
//! Manages `.kleion` single-file SQLite databases, keyslot persistence, vault metadata,
//! manifest integrity verification, and local sync state (`spec/format.md`).

pub mod blob;
pub mod item;
pub mod manifest;
pub mod rotation;
pub mod schema;

use std::path::Path;

use kleion_crypto::{
    CryptoError, HASH_LEN, KdfParams, NONCE_LEN, SALT_LEN, SecretKey, SlotId, SlotType, TAG_LEN,
    Tier, VaultUuid, WRAPPED_KEY_LEN,
    aead::{aad_meta, aead_open, aead_seal},
    derive_app_subkey, derive_vault_subkeys,
    keyslot::{
        HeaderMeta, KEYFILE_LEN, KeyslotRecord, UnlockedVaultKey, compute_header_mac,
        create_factor_slot, create_password_slot_tier1, create_password_slot_tier2,
        create_recovery_slot, encode_recovery_key, generate_keyfile, generate_recovery_key,
        parse_keyfile, unlock_recovery, unlock_tier1, unlock_tier1_with_limits, unlock_tier2,
    },
    random_bytes, random_secret_key,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::manifest::{
    ManifestInfo, compute_meta_row_digest, verify_manifest_full, write_manifest,
};

/// Errors returned by `kleion-vault`.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("invalid vault format: {0}")]
    InvalidFormat(&'static str),

    #[error("integrity verification failed: {0}")]
    IntegrityMismatch(&'static str),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("vault file already exists")]
    AlreadyExists,

    #[error("record not found")]
    NotFound,

    #[error("invalid vault operation: {0}")]
    InvalidOperation(&'static str),
}

pub type Result<T> = core::result::Result<T, VaultError>;

/// Encrypted vault-level metadata stored in the `meta` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMeta {
    pub schema: u32,
    pub name: String,
    pub created_at: u64,
    pub updated_at: u64,
    #[serde(default)]
    pub folders: Vec<FolderMeta>,
}

/// Folder metadata inside `VaultMeta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderMeta {
    pub folder_id: [u8; 16],
    pub name: String,
    pub parent_id: Option<[u8; 16]>,
}

impl VaultMeta {
    /// Construct initial v1 metadata for a new vault.
    pub fn new(name: impl Into<String>, now_ms: u64) -> Self {
        Self {
            schema: 1,
            name: name.into(),
            created_at: now_ms,
            updated_at: now_ms,
            folders: Vec::new(),
        }
    }
}

/// Specification for an initial Tier 2 second-factor slot when creating a vault.
pub struct InitialFactor<'a> {
    pub slot_type: SlotType,
    pub label: String,
    pub credential_id: Option<Vec<u8>>,
    pub rp_id: Option<String>,
    pub challenge: Option<[u8; 32]>,
    pub raw_factor_output: &'a [u8],
}

/// Result returned by [`Vault::create_tier2_with_keyfile`].
pub struct CreatedTier2KeyfileVault {
    pub vault: Vault,
    pub keyfile: Zeroizing<[u8; KEYFILE_LEN]>,
    pub recovery_key: Option<Zeroizing<String>>,
}

/// Public, non-secret metadata of a keyslot returned by [`Vault::inspect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyslotSummary {
    pub slot_id: SlotId,
    pub slot_type: SlotType,
    pub label: String,
    pub kdf_params: Option<KdfParams>,
}

/// Read-only pre-unlock summary of a `.kleion` file's header and keyslots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeaderSummary {
    pub header: HeaderMeta,
    pub keyslots: Vec<KeyslotSummary>,
}

impl VaultHeaderSummary {
    /// Whether the vault has at least one `.keyfile` second-factor slot.
    pub fn has_keyfile_slot(&self) -> bool {
        self.keyslots
            .iter()
            .any(|s| s.slot_type == SlotType::Keyfile)
    }

    /// Whether the vault has at least one hardware token (FIDO2 / YubiKey) slot.
    pub fn has_hardware_slot(&self) -> bool {
        self.keyslots.iter().any(|s| {
            matches!(
                s.slot_type,
                SlotType::Fido2HmacSecret | SlotType::YubiKeyHmacSha1
            )
        })
    }

    /// Whether the vault has a Bech32m recovery key slot.
    pub fn has_recovery_slot(&self) -> bool {
        self.keyslots
            .iter()
            .any(|s| s.slot_type == SlotType::Recovery)
    }
}

/// An unlocked `.kleion` SQLite vault handle.
///
/// Holds `UnlockedVaultKey` (`VK` + subkeys), which is automatically zeroized on drop.
pub struct Vault {
    conn: Connection,
    header: HeaderMeta,
    unlocked: UnlockedVaultKey,
    version_counter: u64,
    last_root_hash: [u8; HASH_LEN],
}

impl Vault {
    /// Create a new Tier 1 (master password only) `.kleion` file.
    ///
    /// Fails with [`VaultError::AlreadyExists`] if `path` already exists.
    /// Returns the unlocked [`Vault`] and, if `with_recovery` is true, the grouped
    /// Bech32m recovery key string.
    pub fn create_tier1(
        path: impl AsRef<Path>,
        password: &[u8],
        params: KdfParams,
        meta: &VaultMeta,
        with_recovery: bool,
    ) -> Result<(Self, Option<Zeroizing<String>>)> {
        let path = path.as_ref();
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }

        let vault_uuid = random_bytes::<16>()?;
        let vk = random_secret_key()?;
        let header = HeaderMeta::new(vault_uuid, Tier::Tier1);

        let pw_slot_id = random_bytes::<16>()?;
        let pw_slot = create_password_slot_tier1(&vault_uuid, pw_slot_id, password, params, &vk)?;
        let mut slots = vec![pw_slot];

        let recovery_str = if with_recovery {
            let rec_key = generate_recovery_key()?;
            let rec_slot_id = random_bytes::<16>()?;
            slots.push(create_recovery_slot(
                &vault_uuid,
                rec_slot_id,
                "recovery",
                &rec_key,
                &vk,
            )?);
            Some(encode_recovery_key(&rec_key)?)
        } else {
            None
        };

        let vault = Self::initialize_file(path, header, vk, &slots, meta)?;
        Ok((vault, recovery_str))
    }

    /// Create a new Tier 2 vault with a freshly generated 48-byte `.keyfile`.
    pub fn create_tier2_with_keyfile(
        path: impl AsRef<Path>,
        password: &[u8],
        params: KdfParams,
        meta: &VaultMeta,
        keyfile_label: impl Into<String>,
        with_recovery: bool,
    ) -> Result<CreatedTier2KeyfileVault> {
        let keyfile = generate_keyfile()?;
        let raw_factor = parse_keyfile(keyfile.as_ref())?;
        let factor = InitialFactor {
            slot_type: SlotType::Keyfile,
            label: keyfile_label.into(),
            credential_id: None,
            rp_id: None,
            challenge: None,
            raw_factor_output: raw_factor.as_ref(),
        };
        let (vault, recovery_key) =
            Self::create_tier2(path, password, params, meta, &[factor], with_recovery)?;
        Ok(CreatedTier2KeyfileVault {
            vault,
            keyfile,
            recovery_key,
        })
    }

    /// Create a new Tier 2 vault with one or more initial second-factor slots.
    pub fn create_tier2(
        path: impl AsRef<Path>,
        password: &[u8],
        params: KdfParams,
        meta: &VaultMeta,
        factors: &[InitialFactor<'_>],
        with_recovery: bool,
    ) -> Result<(Self, Option<Zeroizing<String>>)> {
        let path = path.as_ref();
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        if factors.is_empty() {
            return Err(VaultError::Crypto(CryptoError::InvalidKeyslot(
                "tier 2 vault requires at least one second factor",
            )));
        }

        let vault_uuid = random_bytes::<16>()?;
        let vk = random_secret_key()?;
        let m = random_secret_key()?;
        let header = HeaderMeta::new(vault_uuid, Tier::Tier2);

        let pw_slot_id = random_bytes::<16>()?;
        let pw_slot =
            create_password_slot_tier2(&vault_uuid, pw_slot_id, password, params, &m, &vk)?;
        let mut slots = vec![pw_slot];

        for factor in factors {
            let slot_id = random_bytes::<16>()?;
            slots.push(create_factor_slot(
                &vault_uuid,
                slot_id,
                factor.slot_type,
                factor.label.clone(),
                factor.credential_id.clone(),
                factor.rp_id.clone(),
                factor.challenge,
                factor.raw_factor_output,
                &m,
            )?);
        }

        let recovery_str = if with_recovery {
            let rec_key = generate_recovery_key()?;
            let rec_slot_id = random_bytes::<16>()?;
            slots.push(create_recovery_slot(
                &vault_uuid,
                rec_slot_id,
                "recovery",
                &rec_key,
                &vk,
            )?);
            Some(encode_recovery_key(&rec_key)?)
        } else {
            None
        };

        // `m` is automatically zeroized when this function returns.
        let vault = Self::initialize_file(path, header, vk, &slots, meta)?;
        Ok((vault, recovery_str))
    }

    fn initialize_file(
        path: &Path,
        header: HeaderMeta,
        vk: SecretKey,
        slots: &[KeyslotRecord],
        meta: &VaultMeta,
    ) -> Result<Self> {
        let mut conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        schema::init_new_database(&conn)?;

        let subkeys = derive_vault_subkeys(&header.vault_uuid, &vk);
        let header_mac = compute_header_mac(&subkeys.k_mac, &header, slots)?;

        let tx = conn.transaction()?;
        insert_header(&tx, &header, &header_mac)?;
        for slot in slots {
            insert_keyslot(&tx, slot)?;
        }
        write_encrypted_meta(&tx, &header.vault_uuid, &subkeys.k_meta, 1, meta)?;
        let manifest = write_manifest(&tx, &subkeys.k_mac, &header.vault_uuid, 1)?;
        tx.commit()?;

        Ok(Self {
            conn,
            header,
            unlocked: UnlockedVaultKey { vk, subkeys },
            version_counter: manifest.version_counter,
            last_root_hash: manifest.root_hash,
        })
    }

    /// Inspect an existing `.kleion` file in read-only mode without unlocking it.
    ///
    /// Verifies Kleion's SQLite `application_id` and `user_version` and returns the
    /// unencrypted header and keyslot descriptors so callers know which unlock factors
    /// are required.
    pub fn inspect(path: impl AsRef<Path>) -> Result<VaultHeaderSummary> {
        let conn = open_readonly_connection(path.as_ref())?;
        let (header, _header_mac) = read_header(&conn)?;
        let slots = read_keyslots(&conn)?;
        Ok(VaultHeaderSummary {
            header,
            keyslots: slots
                .into_iter()
                .map(|s| KeyslotSummary {
                    slot_id: s.slot_id,
                    slot_type: s.slot_type,
                    label: s.label,
                    kdf_params: s.kdf_params,
                })
                .collect(),
        })
    }

    /// Open and unlock a Tier 1 vault with master password, performing full `header_mac`
    /// and `manifest` verification before returning.
    pub fn open_tier1(path: impl AsRef<Path>, password: &[u8]) -> Result<Self> {
        let conn = open_existing_connection(path.as_ref())?;
        let (header, header_mac) = read_header(&conn)?;
        let keyslots = read_keyslots(&conn)?;

        let unlocked = unlock_tier1(&header, &keyslots, &header_mac, password)?;
        let manifest = verify_manifest_full(&conn, &unlocked.subkeys.k_mac, &header.vault_uuid)?;

        Ok(Self {
            conn,
            header,
            unlocked,
            version_counter: manifest.version_counter,
            last_root_hash: manifest.root_hash,
        })
    }

    /// Open and unlock a Tier 1 vault with explicit custom KDF DoS upper bounds.
    pub fn open_tier1_with_limits(
        path: impl AsRef<Path>,
        password: &[u8],
        max_m: u32,
        max_t: u32,
        max_p: u32,
    ) -> Result<Self> {
        let conn = open_existing_connection(path.as_ref())?;
        let (header, header_mac) = read_header(&conn)?;
        let keyslots = read_keyslots(&conn)?;

        let unlocked = unlock_tier1_with_limits(
            &header,
            &keyslots,
            &header_mac,
            password,
            max_m,
            max_t,
            max_p,
        )?;
        let manifest = verify_manifest_full(&conn, &unlocked.subkeys.k_mac, &header.vault_uuid)?;

        Ok(Self {
            conn,
            header,
            unlocked,
            version_counter: manifest.version_counter,
            last_root_hash: manifest.root_hash,
        })
    }

    /// Open a Tier 1 vault in SQLite read-only mode (suitable for read-only backup media),
    /// still performing full `header_mac` and `manifest` verification.
    pub fn open_tier1_readonly(path: impl AsRef<Path>, password: &[u8]) -> Result<Self> {
        let conn = open_readonly_connection(path.as_ref())?;
        let (header, header_mac) = read_header(&conn)?;
        let keyslots = read_keyslots(&conn)?;

        let unlocked = unlock_tier1(&header, &keyslots, &header_mac, password)?;
        let manifest = verify_manifest_full(&conn, &unlocked.subkeys.k_mac, &header.vault_uuid)?;

        Ok(Self {
            conn,
            header,
            unlocked,
            version_counter: manifest.version_counter,
            last_root_hash: manifest.root_hash,
        })
    }

    /// Open a vault via recovery key in SQLite read-only mode.
    pub fn open_recovery_readonly(path: impl AsRef<Path>, recovery_key_str: &str) -> Result<Self> {
        let conn = open_readonly_connection(path.as_ref())?;
        let (header, header_mac) = read_header(&conn)?;
        let keyslots = read_keyslots(&conn)?;

        let unlocked = unlock_recovery(&header, &keyslots, &header_mac, recovery_key_str)?;
        let manifest = verify_manifest_full(&conn, &unlocked.subkeys.k_mac, &header.vault_uuid)?;

        Ok(Self {
            conn,
            header,
            unlocked,
            version_counter: manifest.version_counter,
            last_root_hash: manifest.root_hash,
        })
    }

    /// Open and unlock a Tier 2 vault with master password + an explicit factor slot.
    pub fn open_tier2(
        path: impl AsRef<Path>,
        password: &[u8],
        factor_slot_id: &SlotId,
        raw_factor_output: &[u8],
    ) -> Result<Self> {
        let conn = open_existing_connection(path.as_ref())?;
        let (header, header_mac) = read_header(&conn)?;
        let keyslots = read_keyslots(&conn)?;

        let unlocked = unlock_tier2(
            &header,
            &keyslots,
            &header_mac,
            password,
            factor_slot_id,
            raw_factor_output,
        )?;
        let manifest = verify_manifest_full(&conn, &unlocked.subkeys.k_mac, &header.vault_uuid)?;

        Ok(Self {
            conn,
            header,
            unlocked,
            version_counter: manifest.version_counter,
            last_root_hash: manifest.root_hash,
        })
    }

    /// Open and unlock a Tier 2 vault using master password + 48-byte `.keyfile` bytes,
    /// automatically trying all registered `Keyfile` slots.
    pub fn open_tier2_with_keyfile(
        path: impl AsRef<Path>,
        password: &[u8],
        keyfile_bytes: &[u8],
    ) -> Result<Self> {
        let raw_factor = parse_keyfile(keyfile_bytes)?;
        let conn = open_existing_connection(path.as_ref())?;
        let (header, header_mac) = read_header(&conn)?;
        let keyslots = read_keyslots(&conn)?;

        let keyfile_slots: Vec<SlotId> = keyslots
            .iter()
            .filter(|s| s.slot_type == SlotType::Keyfile)
            .map(|s| s.slot_id)
            .collect();
        if keyfile_slots.is_empty() {
            return Err(VaultError::Crypto(CryptoError::SlotNotFound));
        }

        let mut last_err = CryptoError::DecryptionFailed;
        for slot_id in keyfile_slots {
            match unlock_tier2(
                &header,
                &keyslots,
                &header_mac,
                password,
                &slot_id,
                raw_factor.as_ref(),
            ) {
                Ok(unlocked) => {
                    let manifest =
                        verify_manifest_full(&conn, &unlocked.subkeys.k_mac, &header.vault_uuid)?;
                    return Ok(Self {
                        conn,
                        header,
                        unlocked,
                        version_counter: manifest.version_counter,
                        last_root_hash: manifest.root_hash,
                    });
                }
                Err(CryptoError::MacMismatch) => {
                    return Err(VaultError::Crypto(CryptoError::MacMismatch));
                }
                Err(e) => last_err = e,
            }
        }
        Err(VaultError::Crypto(last_err))
    }

    /// Open and unlock a vault using its Bech32m recovery key string.
    pub fn open_recovery(path: impl AsRef<Path>, recovery_key_str: &str) -> Result<Self> {
        let conn = open_existing_connection(path.as_ref())?;
        let (header, header_mac) = read_header(&conn)?;
        let keyslots = read_keyslots(&conn)?;

        let unlocked = unlock_recovery(&header, &keyslots, &header_mac, recovery_key_str)?;
        let manifest = verify_manifest_full(&conn, &unlocked.subkeys.k_mac, &header.vault_uuid)?;

        Ok(Self {
            conn,
            header,
            unlocked,
            version_counter: manifest.version_counter,
            last_root_hash: manifest.root_hash,
        })
    }

    /// Return immutable vault header metadata.
    pub fn header(&self) -> &HeaderMeta {
        &self.header
    }

    /// Seal an auxiliary client secret (e.g. WebDAV sync password) with a
    /// domain-separated HKDF-SHA256 subkey derived from `VK` using XChaCha20-Poly1305.
    ///
    /// Output format: `nonce (24B) || ciphertext || poly1305_tag (16B)`.
    pub fn seal_app_secret(&self, domain: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let key = derive_app_subkey(&self.header.vault_uuid, &self.unlocked.vk, domain);
        let mut aad = Vec::with_capacity(17 + self.header.vault_uuid.len() + 1 + domain.len());
        aad.extend_from_slice(b"cv/app-secret/v1|");
        aad.extend_from_slice(&self.header.vault_uuid);
        aad.push(b'|');
        aad.extend_from_slice(domain);
        let (nonce, ct) = aead_seal(&key, &aad, plaintext)?;
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Open an auxiliary client secret previously sealed with [`Vault::seal_app_secret`].
    pub fn open_app_secret(&self, domain: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(VaultError::Crypto(CryptoError::DecryptionFailed));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&sealed[..NONCE_LEN]);
        let ct = &sealed[NONCE_LEN..];
        let key = derive_app_subkey(&self.header.vault_uuid, &self.unlocked.vk, domain);
        let mut aad = Vec::with_capacity(17 + self.header.vault_uuid.len() + 1 + domain.len());
        aad.extend_from_slice(b"cv/app-secret/v1|");
        aad.extend_from_slice(&self.header.vault_uuid);
        aad.push(b'|');
        aad.extend_from_slice(domain);
        Ok(aead_open(&key, &nonce, &aad, ct)?)
    }

    /// Return current manifest version counter.
    pub fn version_counter(&self) -> u64 {
        self.version_counter
    }

    /// Return all keyslot metadata rows currently stored in this vault.
    pub fn keyslots(&self) -> Result<Vec<KeyslotRecord>> {
        read_keyslots(&self.conn)
    }

    /// Re-run full end-to-end integrity verification over `header_mac`, every row's
    /// `row_digest`, `root_hash`, and `manifest_mac`.
    pub fn verify_integrity(&self) -> Result<ManifestInfo> {
        let (header, header_mac) = read_header(&self.conn)?;
        let keyslots = read_keyslots(&self.conn)?;
        kleion_crypto::keyslot::verify_header_mac(
            &self.unlocked.subkeys.k_mac,
            &header,
            &keyslots,
            &header_mac,
        )?;
        verify_manifest_full(
            &self.conn,
            &self.unlocked.subkeys.k_mac,
            &self.header.vault_uuid,
        )
    }

    /// Decrypt and decode vault-level metadata from the `meta` table.
    pub fn read_meta(&self) -> Result<VaultMeta> {
        let (rev_i64, nonce_vec, ct): (i64, Vec<u8>, Vec<u8>) = self.conn.query_row(
            "SELECT revision, nonce, ciphertext FROM meta WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let revision = u64::try_from(rev_i64)
            .map_err(|_| VaultError::InvalidFormat("negative meta revision"))?;
        let nonce: [u8; NONCE_LEN] = nonce_vec
            .try_into()
            .map_err(|_| VaultError::InvalidFormat("invalid meta nonce length"))?;
        let aad = aad_meta(&self.header.vault_uuid, revision)?;
        let plaintext = aead_open(&self.unlocked.subkeys.k_meta, &nonce, &aad, &ct)?;
        let meta: VaultMeta = ciborium::from_reader(plaintext.as_slice())
            .map_err(|e| VaultError::Serialization(e.to_string()))?;
        Ok(meta)
    }

    /// Encrypt and update vault-level metadata, advancing both `meta.revision` and
    /// `manifest.version_counter` atomically.
    pub fn update_meta(&mut self, meta: &VaultMeta) -> Result<()> {
        let next_ver = self.next_version_counter()?;
        self.verify_pre_write_integrity()?;
        let tx = self.conn.transaction()?;
        let old_rev: i64 =
            tx.query_row("SELECT revision FROM meta WHERE id = 1", [], |r| r.get(0))?;
        let new_rev = u64::try_from(old_rev)
            .map_err(|_| VaultError::InvalidFormat("negative meta revision"))?
            .checked_add(1)
            .ok_or(VaultError::InvalidFormat("meta revision overflow"))?;

        write_encrypted_meta(
            &tx,
            &self.header.vault_uuid,
            &self.unlocked.subkeys.k_meta,
            new_rev,
            meta,
        )?;
        let manifest = write_manifest(
            &tx,
            &self.unlocked.subkeys.k_mac,
            &self.header.vault_uuid,
            next_ver,
        )?;
        tx.commit()?;
        self.record_manifest(&manifest);
        Ok(())
    }

    /// Store a local-only sync state key/value (excluded from `manifest` root hash).
    pub fn set_local_sync_state(&self, key: &str, value: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO local_sync_state (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![key, value],
        )?;
        Ok(())
    }

    /// Read a local-only sync state value.
    pub fn get_local_sync_state(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let val = self
            .conn
            .query_row(
                "SELECT value FROM local_sync_state WHERE key = ?1",
                rusqlite::params![key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val)
    }

    pub(crate) fn next_version_counter(&self) -> Result<u64> {
        self.version_counter
            .checked_add(1)
            .ok_or(VaultError::InvalidFormat("version_counter overflow"))
    }

    /// Re-verify full `header_mac` and `manifest` integrity (matching our last verified
    /// `version_counter` and `root_hash`) before starting any write transaction, preventing
    /// in-session tampering from being re-signed ("integrity laundering", C2).
    pub(crate) fn verify_pre_write_integrity(&self) -> Result<()> {
        let current = self.verify_integrity()?;
        if current.version_counter != self.version_counter
            || current.root_hash != self.last_root_hash
        {
            return Err(VaultError::IntegrityMismatch(
                "vault state changed externally since last verified transaction",
            ));
        }
        Ok(())
    }

    pub(crate) fn record_manifest(&mut self, manifest: &ManifestInfo) {
        self.version_counter = manifest.version_counter;
        self.last_root_hash = manifest.root_hash;
    }
}

// ---------------------------------------------------------------------------
// Internal SQLite helpers
// ---------------------------------------------------------------------------

fn open_existing_connection(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    schema::verify_and_configure_database(&conn)?;
    Ok(conn)
}

fn open_readonly_connection(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    schema::verify_readonly_database(&conn)?;
    Ok(conn)
}

fn insert_header(
    tx: &Transaction<'_>,
    header: &HeaderMeta,
    header_mac: &[u8; HASH_LEN],
) -> Result<()> {
    tx.execute(
        "INSERT INTO header (id, magic, format_version, suite_id, vault_uuid, tier, header_mac)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            header.magic.as_slice(),
            i64::from(header.format_version),
            i64::from(header.suite_id),
            header.vault_uuid.as_slice(),
            i64::from(header.tier as u8),
            header_mac.as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_keyslot(tx: &Transaction<'_>, slot: &KeyslotRecord) -> Result<()> {
    let (kdf_m, kdf_t, kdf_p) = match slot.kdf_params {
        Some(p) => (
            Some(i64::from(p.m_cost)),
            Some(i64::from(p.t_cost)),
            Some(i64::from(p.p_cost)),
        ),
        None => (None, None, None),
    };
    tx.execute(
        "INSERT INTO keyslots
         (slot_id, slot_type, label, salt, kdf_m, kdf_t, kdf_p, credential_id, rp_id, challenge, wrapped_key)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        rusqlite::params![
            slot.slot_id.as_slice(),
            i64::from(slot.slot_type as u8),
            slot.label.as_str(),
            slot.salt.as_ref().map(|s| s.as_slice()),
            kdf_m,
            kdf_t,
            kdf_p,
            slot.credential_id.as_deref(),
            slot.rp_id.as_deref(),
            slot.challenge.as_ref().map(|c| c.as_slice()),
            slot.wrapped_key.as_slice(),
        ],
    )?;
    Ok(())
}

fn read_header(conn: &Connection) -> Result<(HeaderMeta, [u8; HASH_LEN])> {
    let (magic_v, fmt_v, suite_v, uuid_v, tier_v, mac_v): (
        Vec<u8>,
        i64,
        i64,
        Vec<u8>,
        i64,
        Vec<u8>,
    ) = conn
        .query_row(
            "SELECT magic, format_version, suite_id, vault_uuid, tier, header_mac FROM header WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .map_err(|_| VaultError::InvalidFormat("header row missing"))?;

    let magic: [u8; 8] = magic_v
        .try_into()
        .map_err(|_| VaultError::InvalidFormat("invalid header magic length"))?;
    let format_version =
        u16::try_from(fmt_v).map_err(|_| VaultError::InvalidFormat("invalid format_version"))?;
    let suite_id =
        u16::try_from(suite_v).map_err(|_| VaultError::InvalidFormat("invalid suite_id"))?;
    let vault_uuid: VaultUuid = uuid_v
        .try_into()
        .map_err(|_| VaultError::InvalidFormat("invalid vault_uuid length"))?;
    let tier_u8 = u8::try_from(tier_v).map_err(|_| VaultError::InvalidFormat("invalid tier"))?;
    let tier = Tier::try_from(tier_u8)?;
    let header_mac: [u8; HASH_LEN] = mac_v
        .try_into()
        .map_err(|_| VaultError::InvalidFormat("invalid header_mac length"))?;

    Ok((
        HeaderMeta {
            magic,
            format_version,
            suite_id,
            vault_uuid,
            tier,
        },
        header_mac,
    ))
}

fn read_keyslots(conn: &Connection) -> Result<Vec<KeyslotRecord>> {
    let mut stmt = conn.prepare(
        "SELECT slot_id, slot_type, label, salt, kdf_m, kdf_t, kdf_p,
                credential_id, rp_id, challenge, wrapped_key
         FROM keyslots ORDER BY slot_id ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut slots = Vec::new();

    while let Some(row) = rows.next()? {
        let slot_id: SlotId = row
            .get::<_, Vec<u8>>(0)?
            .try_into()
            .map_err(|_| VaultError::InvalidFormat("invalid slot_id length"))?;
        let slot_type_u8 = u8::try_from(row.get::<_, i64>(1)?)
            .map_err(|_| VaultError::InvalidFormat("invalid slot_type"))?;
        let slot_type = SlotType::try_from(slot_type_u8)?;
        let label: String = row.get(2)?;

        let salt: Option<[u8; SALT_LEN]> = match row.get::<_, Option<Vec<u8>>>(3)? {
            Some(v) => Some(
                v.try_into()
                    .map_err(|_| VaultError::InvalidFormat("invalid salt length"))?,
            ),
            None => None,
        };

        let kdf_m: Option<i64> = row.get(4)?;
        let kdf_t: Option<i64> = row.get(5)?;
        let kdf_p: Option<i64> = row.get(6)?;
        let kdf_params = match (kdf_m, kdf_t, kdf_p) {
            (Some(m), Some(t), Some(p)) => Some(KdfParams {
                m_cost: u32::try_from(m).map_err(|_| VaultError::InvalidFormat("invalid kdf_m"))?,
                t_cost: u32::try_from(t).map_err(|_| VaultError::InvalidFormat("invalid kdf_t"))?,
                p_cost: u32::try_from(p).map_err(|_| VaultError::InvalidFormat("invalid kdf_p"))?,
            }),
            (None, None, None) => None,
            _ => return Err(VaultError::InvalidFormat("incomplete kdf_params columns")),
        };

        let credential_id: Option<Vec<u8>> = row.get(7)?;
        let rp_id: Option<String> = row.get(8)?;
        let challenge: Option<[u8; 32]> = match row.get::<_, Option<Vec<u8>>>(9)? {
            Some(v) => Some(
                v.try_into()
                    .map_err(|_| VaultError::InvalidFormat("invalid challenge length"))?,
            ),
            None => None,
        };
        let wrapped_key: [u8; WRAPPED_KEY_LEN] = row
            .get::<_, Vec<u8>>(10)?
            .try_into()
            .map_err(|_| VaultError::InvalidFormat("invalid wrapped_key length"))?;

        slots.push(KeyslotRecord {
            slot_id,
            slot_type,
            label,
            salt,
            kdf_params,
            credential_id,
            rp_id,
            challenge,
            wrapped_key,
        });
    }

    Ok(slots)
}

fn write_encrypted_meta(
    tx: &Transaction<'_>,
    vault_uuid: &VaultUuid,
    k_meta: &SecretKey,
    revision: u64,
    meta: &VaultMeta,
) -> Result<()> {
    let mut cbor_buf = Zeroizing::new(Vec::new());
    ciborium::into_writer(meta, &mut *cbor_buf)
        .map_err(|e| VaultError::Serialization(e.to_string()))?;

    let aad = aad_meta(vault_uuid, revision)?;
    let (nonce, ciphertext) = aead_seal(k_meta, &aad, &cbor_buf)?;
    let row_digest = compute_meta_row_digest(revision, &nonce, &ciphertext)?;

    tx.execute(
        "INSERT INTO meta (id, revision, nonce, ciphertext, row_digest)
         VALUES (1, ?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET
           revision   = excluded.revision,
           nonce      = excluded.nonce,
           ciphertext = excluded.ciphertext,
           row_digest = excluded.row_digest",
        rusqlite::params![
            i64::try_from(revision)
                .map_err(|_| VaultError::InvalidFormat("meta revision overflow"))?,
            nonce.as_slice(),
            ciphertext.as_slice(),
            row_digest.as_slice(),
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kleion_crypto::SQLITE_APPLICATION_ID;
    use tempfile::tempdir;

    #[test]
    fn tier1_create_reopen_meta_and_single_file_pragmas() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("personal.kleion");
        let meta = VaultMeta::new("Personal", 1_700_000_000_000);

        let (mut vault, recovery) =
            Vault::create_tier1(&path, b"master-pass", KdfParams::minimum(), &meta, true).unwrap();
        let rec_str = recovery.expect("recovery key should be returned");
        assert_eq!(vault.version_counter(), 1);
        assert_eq!(vault.read_meta().unwrap(), meta);

        // Creating again at same path fails
        assert!(matches!(
            Vault::create_tier1(&path, b"master-pass", KdfParams::minimum(), &meta, false),
            Err(VaultError::AlreadyExists)
        ));

        // Update meta advances version_counter
        let mut updated = meta.clone();
        updated.name = "Personal Updated".into();
        updated.updated_at = 1_700_000_123_456;
        vault.update_meta(&updated).unwrap();
        assert_eq!(vault.version_counter(), 2);

        // Local sync state must NOT disturb manifest integrity
        vault
            .set_local_sync_state("last_pulled_seq", b"42")
            .unwrap();
        assert_eq!(
            vault
                .get_local_sync_state("last_pulled_seq")
                .unwrap()
                .as_deref(),
            Some(b"42".as_slice())
        );
        vault.verify_integrity().unwrap();
        drop(vault);

        // Verify single-file constraints: no -wal or -shm files, correct application_id
        assert!(!dir.path().join("personal.kleion-wal").exists());
        assert!(!dir.path().join("personal.kleion-shm").exists());
        let raw_conn = Connection::open(&path).unwrap();
        let app_id: i32 = raw_conn
            .pragma_query_value(None, "application_id", |r| r.get(0))
            .unwrap();
        assert_eq!(app_id, SQLITE_APPLICATION_ID);
        let jmode: String = raw_conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert_eq!(jmode.to_lowercase(), "delete");
        drop(raw_conn);

        // Reopen with password & recovery key
        let reopened = Vault::open_tier1(&path, b"master-pass").unwrap();
        assert_eq!(reopened.read_meta().unwrap(), updated);
        assert_eq!(reopened.version_counter(), 2);
        drop(reopened);

        let via_rec = Vault::open_recovery(&path, &rec_str).unwrap();
        assert_eq!(via_rec.read_meta().unwrap(), updated);
    }

    #[test]
    fn tier2_keyfile_create_and_reopen() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tier2.kleion");
        let meta = VaultMeta::new("Work", 1_700_000_000_000);

        let created = Vault::create_tier2_with_keyfile(
            &path,
            b"strong-pw",
            KdfParams::minimum(),
            &meta,
            "usb-1",
            true,
        )
        .unwrap();
        let keyfile = created.keyfile;
        let rec = created.recovery_key;
        assert_eq!(created.vault.header().tier, Tier::Tier2);
        assert_eq!(created.vault.keyslots().unwrap().len(), 3);
        drop(created.vault);

        // Open with password + keyfile
        let opened = Vault::open_tier2_with_keyfile(&path, b"strong-pw", keyfile.as_ref()).unwrap();
        assert_eq!(opened.read_meta().unwrap(), meta);
        drop(opened);

        // Wrong keyfile rejected
        let other_kf = generate_keyfile().unwrap();
        assert!(matches!(
            Vault::open_tier2_with_keyfile(&path, b"strong-pw", other_kf.as_ref()),
            Err(VaultError::Crypto(CryptoError::DecryptionFailed))
        ));

        // Open via recovery key
        let recovered = Vault::open_recovery(&path, rec.as_deref().unwrap()).unwrap();
        assert_eq!(recovered.read_meta().unwrap(), meta);
    }

    #[test]
    fn n03_n04_n13_n14_sqlite_tampering_rejected_on_open() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tamper.kleion");
        let meta = VaultMeta::new("TamperTest", 1_700_000_000_000);
        let created =
            Vault::create_tier2_with_keyfile(&path, b"pw", KdfParams::minimum(), &meta, "kf", true)
                .unwrap();
        let rec_str = created.recovery_key.unwrap();
        drop(created.vault);

        // N-14: tampering manifest.version_counter rejected
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute("UPDATE manifest SET version_counter = 99 WHERE id = 1", [])
                .unwrap();
        }
        assert!(matches!(
            Vault::open_recovery(&path, &rec_str),
            Err(VaultError::Crypto(CryptoError::MacMismatch))
        ));
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute("UPDATE manifest SET version_counter = 1 WHERE id = 1", [])
                .unwrap();
        }

        // N-13: tampering meta.revision without updating row_digest rejected
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute("UPDATE meta SET revision = 2 WHERE id = 1", [])
                .unwrap();
        }
        assert!(matches!(
            Vault::open_recovery(&path, &rec_str),
            Err(VaultError::IntegrityMismatch(_))
        ));
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute("UPDATE meta SET revision = 1 WHERE id = 1", [])
                .unwrap();
        }

        // N-04: silently deleting keyfile slot triggers header_mac failure
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute("DELETE FROM keyslots WHERE slot_type = 4", [])
                .unwrap();
        }
        assert!(matches!(
            Vault::open_recovery(&path, &rec_str),
            Err(VaultError::Crypto(CryptoError::MacMismatch))
        ));
    }

    #[test]
    fn inspect_reports_tier_keyslots_and_rejects_non_vault() {
        let dir = tempdir().unwrap();

        // Tier 1 without recovery
        let t1_path = dir.path().join("t1.kleion");
        let meta = VaultMeta::new("T1", 1_700_000_000_000);
        let (v1, _) =
            Vault::create_tier1(&t1_path, b"pw", KdfParams::minimum(), &meta, false).unwrap();
        drop(v1);

        let info1 = Vault::inspect(&t1_path).unwrap();
        assert_eq!(info1.header.tier, Tier::Tier1);
        assert!(!info1.has_keyfile_slot());
        assert!(!info1.has_hardware_slot());
        assert!(!info1.has_recovery_slot());
        assert_eq!(info1.keyslots.len(), 1);

        // Tier 2 with keyfile + recovery
        let t2_path = dir.path().join("t2.kleion");
        let created = Vault::create_tier2_with_keyfile(
            &t2_path,
            b"pw",
            KdfParams::minimum(),
            &meta,
            "my-keyfile",
            true,
        )
        .unwrap();
        drop(created.vault);

        let info2 = Vault::inspect(&t2_path).unwrap();
        assert_eq!(info2.header.tier, Tier::Tier2);
        assert!(info2.has_keyfile_slot());
        assert!(!info2.has_hardware_slot());
        assert!(info2.has_recovery_slot());
        assert_eq!(info2.keyslots.len(), 3);

        // Arbitrary non-Kleion SQLite database is rejected
        let fake_path = dir.path().join("not-a-vault.db");
        let fake_conn = Connection::open(&fake_path).unwrap();
        fake_conn.execute_batch("CREATE TABLE t(x INT);").unwrap();
        drop(fake_conn);
        assert!(matches!(
            Vault::inspect(&fake_path),
            Err(VaultError::InvalidFormat(_))
        ));
    }

    #[test]
    fn c2_in_session_tampering_cannot_be_laundered_and_c8_rejects_injected_triggers() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("c2_c8.kleion");
        let meta = VaultMeta::new("Hardened", 1_700_000_000_000);

        let (mut vault, _) =
            Vault::create_tier1(&path, b"pw", KdfParams::minimum(), &meta, false).unwrap();

        // C2: Exclusive lock must be active on open read-write vault.
        let lock_mode: String = vault
            .conn
            .pragma_query_value(None, "locking_mode", |r| r.get(0))
            .unwrap();
        assert!(lock_mode.eq_ignore_ascii_case("exclusive"));

        let item1 = crate::item::ItemPayload::new("First", 1_700_000_000_001);
        let id1 = vault.create_item(&item1).unwrap();

        // Simulate in-session tampering (attacker deletes row directly on DB).
        vault
            .conn
            .execute("DELETE FROM items WHERE item_uuid = ?1", [id1.as_slice()])
            .unwrap();

        // Any subsequent write MUST fail instead of re-signing ("laundering") the tampered state.
        let item2 = crate::item::ItemPayload::new("Second", 1_700_000_000_002);
        let res = vault.create_item(&item2);
        assert!(matches!(res, Err(VaultError::IntegrityMismatch(_))));
        drop(vault);

        // C8: Injecting a trigger into a valid vault file must be rejected on inspect & open.
        let path2 = dir.path().join("c8_trigger.kleion");
        let (v2, _) =
            Vault::create_tier1(&path2, b"pw", KdfParams::minimum(), &meta, false).unwrap();
        drop(v2);

        let raw = Connection::open(&path2).unwrap();
        raw.execute_batch("CREATE TRIGGER evil_trig AFTER INSERT ON items BEGIN SELECT 1; END;")
            .unwrap();
        drop(raw);

        assert!(matches!(
            Vault::inspect(&path2),
            Err(VaultError::IntegrityMismatch(_))
        ));
        assert!(matches!(
            Vault::open_tier1(&path2, b"pw"),
            Err(VaultError::IntegrityMismatch(_))
        ));
    }

    #[test]
    fn app_secret_seal_open_roundtrip_and_domain_isolation() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("app_secret.kleion");
        let meta = VaultMeta::new("AppSecret", 1_700_000_000_000);
        let (vault, _) =
            Vault::create_tier1(&path, b"pw", KdfParams::minimum(), &meta, false).unwrap();

        let domain = b"desktop/webdav-password/v1";
        let sealed = vault.seal_app_secret(domain, b"cvdav2026").unwrap();
        assert_ne!(sealed.as_slice(), b"cvdav2026");

        let opened = vault.open_app_secret(domain, &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"cvdav2026");

        // Wrong domain must fail authentication.
        assert!(vault.open_app_secret(b"other/domain", &sealed).is_err());

        // Tampered ciphertext must fail authentication.
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(vault.open_app_secret(domain, &tampered).is_err());
    }
}
