//! Keyslot management, 48-byte `.keyfile` encoding, Bech32m recovery keys,
//! `header_mac` computation, and Tier 1 / Tier 2 / Recovery unlock flows
//! (`spec/format.md §3.1, §3.2, §6.2, §7.1, §8.1`).

use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};
use ciborium::Value;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    CryptoError, FORMAT_VERSION, HASH_LEN, HEADER_MAGIC, KDF_MAX_M_COST, KDF_MAX_P_COST,
    KDF_MAX_T_COST, KEY_LEN, KEYFILE_MAGIC, KdfParams, RECOVERY_HRP, Result, SALT_LEN, SUITE_ID,
    SecretKey, SlotId, SlotType, Tier, VaultSubkeys, VaultUuid, WRAPPED_KEY_LEN,
    aead::{aad_wrap_m, aad_wrap_vk_pw, aad_wrap_vk_rec, encode_dcbor_map, unwrap_key, wrap_key},
    derive_k_recovery, derive_k1_with_limits, derive_k2, derive_kek_tier1, derive_kek_tier2,
    derive_vault_subkeys, hmac_sha256, random_bytes, random_secret_key, sha256,
};

/// Fixed length of a Kleion `.keyfile` in bytes (`8B magic + 32B payload + 8B checksum`).
pub const KEYFILE_LEN: usize = 48;

/// Vault header metadata protected by `header_mac` (`spec/format.md §6.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderMeta {
    pub magic: [u8; 8],
    pub format_version: u16,
    pub suite_id: u16,
    pub vault_uuid: VaultUuid,
    pub tier: Tier,
}

impl HeaderMeta {
    /// Construct a valid v1 Suite 1 header metadata record.
    pub fn new(vault_uuid: VaultUuid, tier: Tier) -> Self {
        Self {
            magic: HEADER_MAGIC,
            format_version: FORMAT_VERSION,
            suite_id: SUITE_ID,
            vault_uuid,
            tier,
        }
    }

    /// Validate magic, version, cipher suite, and v1-supported tier.
    pub fn validate(&self) -> Result<()> {
        if self.magic != HEADER_MAGIC {
            return Err(CryptoError::InvalidHeader("magic mismatch"));
        }
        if self.format_version != FORMAT_VERSION {
            return Err(CryptoError::InvalidHeader("unsupported format_version"));
        }
        if self.suite_id != SUITE_ID {
            return Err(CryptoError::InvalidHeader("unsupported suite_id"));
        }
        if self.tier == Tier::Tier3 {
            return Err(CryptoError::InvalidHeader(
                "tier 3 is reserved and unsupported in v1",
            ));
        }
        Ok(())
    }
}

/// Representation of a single row in the `keyslots` table (`spec/format.md §6.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyslotRecord {
    pub slot_id: SlotId,
    pub slot_type: SlotType,
    pub label: String,
    pub salt: Option<[u8; SALT_LEN]>,
    pub kdf_params: Option<KdfParams>,
    pub credential_id: Option<Vec<u8>>,
    pub rp_id: Option<String>,
    pub challenge: Option<[u8; 32]>,
    pub wrapped_key: [u8; WRAPPED_KEY_LEN],
}

/// Vault key and derived subkeys held in memory after successful unlock and
/// `header_mac` verification. Zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UnlockedVaultKey {
    pub vk: SecretKey,
    pub subkeys: VaultSubkeys,
}

// ---------------------------------------------------------------------------
// 48-byte .keyfile encoding & parsing (`spec/format.md §3.1`)
// ---------------------------------------------------------------------------

/// Generate a fresh 48-byte `.keyfile` with OS CSPRNG 32-byte payload and 8-byte checksum.
pub fn generate_keyfile() -> Result<Zeroizing<[u8; KEYFILE_LEN]>> {
    let payload = random_secret_key()?;
    Ok(encode_keyfile_from_payload(&payload))
}

/// Deterministically encode a 48-byte `.keyfile` from a 32-byte payload.
pub fn encode_keyfile_from_payload(payload: &SecretKey) -> Zeroizing<[u8; KEYFILE_LEN]> {
    let mut out = Zeroizing::new([0u8; KEYFILE_LEN]);
    out[..8].copy_from_slice(&KEYFILE_MAGIC);
    out[8..40].copy_from_slice(payload.as_ref());
    let checksum = sha256(&out[..40]);
    out[40..48].copy_from_slice(&checksum[..8]);
    out
}

/// Validate a 48-byte `.keyfile` and return `raw_factor_output = SHA-256(payload)`.
///
/// Rejects arbitrary files, wrong lengths, wrong magic bytes, or corrupted checksums.
pub fn parse_keyfile(bytes: &[u8]) -> Result<SecretKey> {
    if bytes.len() != KEYFILE_LEN {
        return Err(CryptoError::InvalidKeyfile(
            "keyfile must be exactly 48 bytes",
        ));
    }
    if bytes[..8] != KEYFILE_MAGIC {
        return Err(CryptoError::InvalidKeyfile("keyfile magic mismatch"));
    }
    let expected_checksum = sha256(&bytes[..40]);
    if !bool::from(expected_checksum[..8].ct_eq(&bytes[40..48])) {
        return Err(CryptoError::InvalidKeyfile("keyfile checksum mismatch"));
    }
    Ok(SecretKey::new(sha256(&bytes[8..40])))
}

// ---------------------------------------------------------------------------
// Bech32m recovery key encoding & parsing (`spec/format.md §3.2`)
// ---------------------------------------------------------------------------

/// Generate a random 256-bit recovery key.
pub fn generate_recovery_key() -> Result<SecretKey> {
    random_secret_key()
}

/// Encode a 256-bit recovery key as a human-readable grouped Bech32m string
/// (`klrec1-xxxx-xxxx-...`).
pub fn encode_recovery_key(key: &SecretKey) -> Result<Zeroizing<String>> {
    let hrp = Hrp::parse(RECOVERY_HRP)
        .map_err(|_| CryptoError::InvalidRecoveryKey("invalid HRP constant"))?;
    let raw = Zeroizing::new(
        bech32::encode::<Bech32m>(hrp, key.as_ref())
            .map_err(|_| CryptoError::InvalidRecoveryKey("bech32m encoding failed"))?,
    );

    // Format as `klrec1-xxxx-xxxx-...` for easier transcription.
    let prefix_len = RECOVERY_HRP.len() + 1; // "klrec1"
    let (prefix, data_part) = raw.split_at(prefix_len);
    let mut grouped = Zeroizing::new(String::with_capacity(raw.len() + data_part.len() / 4 + 2));
    grouped.push_str(prefix);
    for chunk in data_part.as_bytes().chunks(4) {
        grouped.push('-');
        let s = core::str::from_utf8(chunk)
            .map_err(|_| CryptoError::InvalidRecoveryKey("non-ASCII bech32m output"))?;
        grouped.push_str(s);
    }
    Ok(grouped)
}

/// Parse and verify a Bech32m recovery key string (ignoring whitespace and hyphens).
///
/// Rejects wrong HRP, mixed case, wrong Bech32 (non-Bech32m) checksum, transcription
/// errors, or payloads != 32 bytes.
pub fn decode_recovery_key(input: &str) -> Result<SecretKey> {
    let cleaned: Zeroizing<String> = Zeroizing::new(
        input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect(),
    );
    if cleaned.is_empty() {
        return Err(CryptoError::InvalidRecoveryKey("empty recovery key"));
    }

    let checked = CheckedHrpstring::new::<Bech32m>(&cleaned)
        .map_err(|_| CryptoError::InvalidRecoveryKey("bech32m checksum or syntax invalid"))?;
    if !checked.hrp().as_str().eq_ignore_ascii_case(RECOVERY_HRP) {
        return Err(CryptoError::InvalidRecoveryKey(
            "unexpected recovery key HRP",
        ));
    }

    let decoded = Zeroizing::new(checked.byte_iter().collect::<Vec<u8>>());
    if decoded.len() != KEY_LEN {
        return Err(CryptoError::InvalidRecoveryKey(
            "recovery key must decode to 32 bytes",
        ));
    }

    let mut key = SecretKey::new([0u8; KEY_LEN]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

// ---------------------------------------------------------------------------
// header_mac computation & verification (`spec/format.md §7.1`)
// ---------------------------------------------------------------------------

fn opt_bytes(opt: Option<&[u8]>) -> Value {
    match opt {
        Some(b) => Value::Bytes(b.to_vec()),
        None => Value::Null,
    }
}

fn opt_text(opt: Option<&str>) -> Value {
    match opt {
        Some(s) => Value::Text(s.to_owned()),
        None => Value::Null,
    }
}

fn opt_u32(opt: Option<u32>) -> Value {
    match opt {
        Some(v) => Value::Integer(v.into()),
        None => Value::Null,
    }
}

/// Compute `header_mac = HMAC-SHA256(K_mac, dCBOR(header || sorted keyslots))`.
pub fn compute_header_mac(
    k_mac: &SecretKey,
    header: &HeaderMeta,
    keyslots: &[KeyslotRecord],
) -> Result<[u8; HASH_LEN]> {
    let mut sorted_refs: Vec<&KeyslotRecord> = keyslots.iter().collect();
    sorted_refs.sort_by_key(|a| a.slot_id);

    for pair in sorted_refs.windows(2) {
        if pair[0].slot_id == pair[1].slot_id {
            return Err(CryptoError::InvalidKeyslot("duplicate slot_id"));
        }
    }

    let mut slots_cbor = Vec::with_capacity(sorted_refs.len());
    for slot in sorted_refs {
        let (kdf_m, kdf_t, kdf_p) = match slot.kdf_params {
            Some(p) => (Some(p.m_cost), Some(p.t_cost), Some(p.p_cost)),
            None => (None, None, None),
        };
        let entry = Value::Map(vec![
            (
                Value::Text("slot_id".into()),
                Value::Bytes(slot.slot_id.to_vec()),
            ),
            (
                Value::Text("slot_type".into()),
                Value::Integer((slot.slot_type as u8).into()),
            ),
            (Value::Text("label".into()), Value::Text(slot.label.clone())),
            (
                Value::Text("salt".into()),
                opt_bytes(slot.salt.as_ref().map(|s| s.as_slice())),
            ),
            (Value::Text("kdf_m".into()), opt_u32(kdf_m)),
            (Value::Text("kdf_t".into()), opt_u32(kdf_t)),
            (Value::Text("kdf_p".into()), opt_u32(kdf_p)),
            (
                Value::Text("credential_id".into()),
                opt_bytes(slot.credential_id.as_deref()),
            ),
            (Value::Text("rp_id".into()), opt_text(slot.rp_id.as_deref())),
            (
                Value::Text("challenge".into()),
                opt_bytes(slot.challenge.as_ref().map(|c| c.as_slice())),
            ),
            (
                Value::Text("wrapped_key".into()),
                Value::Bytes(slot.wrapped_key.to_vec()),
            ),
        ]);
        slots_cbor.push(entry);
    }

    let encoded = encode_dcbor_map(vec![
        ("ctx", Value::Text("kleion/v1/header-mac".into())),
        ("magic", Value::Bytes(header.magic.to_vec())),
        (
            "format_version",
            Value::Integer(header.format_version.into()),
        ),
        ("suite_id", Value::Integer(header.suite_id.into())),
        ("vault_uuid", Value::Bytes(header.vault_uuid.to_vec())),
        ("tier", Value::Integer((header.tier as u8).into())),
        ("keyslots", Value::Array(slots_cbor)),
    ])?;

    Ok(hmac_sha256(k_mac, &encoded))
}

/// Constant-time verification of `header_mac`.
pub fn verify_header_mac(
    k_mac: &SecretKey,
    header: &HeaderMeta,
    keyslots: &[KeyslotRecord],
    expected_mac: &[u8; HASH_LEN],
) -> Result<()> {
    let actual = compute_header_mac(k_mac, header, keyslots)?;
    if bool::from(actual.ct_eq(expected_mac)) {
        Ok(())
    } else {
        Err(CryptoError::MacMismatch)
    }
}

// ---------------------------------------------------------------------------
// Keyslot creation helpers
// ---------------------------------------------------------------------------

/// Create a Tier 1 password slot wrapping `VK` with `KEK = HKDF(K1)`.
pub fn create_password_slot_tier1(
    vault_uuid: &VaultUuid,
    slot_id: SlotId,
    password: &[u8],
    params: KdfParams,
    vk: &SecretKey,
) -> Result<KeyslotRecord> {
    let salt = random_bytes::<SALT_LEN>()?;
    let k1 = crate::derive_k1(password, &salt, params)?;
    let kek = derive_kek_tier1(vault_uuid, &k1);
    let aad = aad_wrap_vk_pw(vault_uuid, Tier::Tier1, &slot_id, &salt, params)?;
    let wrapped_key = wrap_key(&kek, &aad, vk)?;

    Ok(KeyslotRecord {
        slot_id,
        slot_type: SlotType::Password,
        label: String::new(),
        salt: Some(salt),
        kdf_params: Some(params),
        credential_id: None,
        rp_id: None,
        challenge: None,
        wrapped_key,
    })
}

/// Create a Tier 2 password slot wrapping `VK` with `KEK = HKDF(K1 || M)`.
pub fn create_password_slot_tier2(
    vault_uuid: &VaultUuid,
    slot_id: SlotId,
    password: &[u8],
    params: KdfParams,
    m: &SecretKey,
    vk: &SecretKey,
) -> Result<KeyslotRecord> {
    let salt = random_bytes::<SALT_LEN>()?;
    let k1 = crate::derive_k1(password, &salt, params)?;
    let kek = derive_kek_tier2(vault_uuid, &k1, m);
    let aad = aad_wrap_vk_pw(vault_uuid, Tier::Tier2, &slot_id, &salt, params)?;
    let wrapped_key = wrap_key(&kek, &aad, vk)?;

    Ok(KeyslotRecord {
        slot_id,
        slot_type: SlotType::Password,
        label: String::new(),
        salt: Some(salt),
        kdf_params: Some(params),
        credential_id: None,
        rp_id: None,
        challenge: None,
        wrapped_key,
    })
}

/// Create a Tier 2 second-factor slot (`fido2-hmac-secret`, `yubikey-hmac-sha1`, or `keyfile`)
/// wrapping intermediate key `M`.
#[allow(clippy::too_many_arguments)]
pub fn create_factor_slot(
    vault_uuid: &VaultUuid,
    slot_id: SlotId,
    slot_type: SlotType,
    label: impl Into<String>,
    credential_id: Option<Vec<u8>>,
    rp_id: Option<String>,
    challenge: Option<[u8; 32]>,
    raw_factor_output: &[u8],
    m: &SecretKey,
) -> Result<KeyslotRecord> {
    let aad_challenge = match slot_type {
        SlotType::Keyfile => {
            if challenge.is_some() {
                return Err(CryptoError::InvalidKeyslot(
                    "keyfile slot must not carry a challenge",
                ));
            }
            [0u8; 32]
        }
        SlotType::Fido2HmacSecret => {
            if credential_id.as_deref().is_none_or(|c| c.is_empty())
                || rp_id.as_deref().is_none_or(|r| r.is_empty())
            {
                return Err(CryptoError::InvalidKeyslot(
                    "FIDO2 slot requires non-empty credential_id and rp_id",
                ));
            }
            challenge.ok_or(CryptoError::InvalidKeyslot(
                "FIDO2 slot requires 32-byte challenge",
            ))?
        }
        SlotType::YubiKeyHmacSha1 => challenge.ok_or(CryptoError::InvalidKeyslot(
            "YubiKey slot requires 32-byte challenge",
        ))?,
        other => return Err(CryptoError::InvalidSlotType(other as u8)),
    };

    let k2 = derive_k2(vault_uuid, slot_type, &slot_id, raw_factor_output)?;
    let aad = aad_wrap_m(vault_uuid, &slot_id, slot_type, &aad_challenge)?;
    let wrapped_key = wrap_key(&k2, &aad, m)?;

    Ok(KeyslotRecord {
        slot_id,
        slot_type,
        label: label.into(),
        salt: None,
        kdf_params: None,
        credential_id,
        rp_id,
        challenge,
        wrapped_key,
    })
}

/// Create an optional recovery slot wrapping `VK` using a 256-bit recovery key.
pub fn create_recovery_slot(
    vault_uuid: &VaultUuid,
    slot_id: SlotId,
    label: impl Into<String>,
    recovery_key: &SecretKey,
    vk: &SecretKey,
) -> Result<KeyslotRecord> {
    let k_rec = derive_k_recovery(vault_uuid, recovery_key);
    let aad = aad_wrap_vk_rec(vault_uuid, &slot_id)?;
    let wrapped_key = wrap_key(&k_rec, &aad, vk)?;

    Ok(KeyslotRecord {
        slot_id,
        slot_type: SlotType::Recovery,
        label: label.into(),
        salt: None,
        kdf_params: None,
        credential_id: None,
        rp_id: None,
        challenge: None,
        wrapped_key,
    })
}

// ---------------------------------------------------------------------------
// Unlock flows with mandatory header_mac verification (`spec/format.md §8.1`)
// ---------------------------------------------------------------------------

fn find_unique_slot(keyslots: &[KeyslotRecord], target: SlotType) -> Result<&KeyslotRecord> {
    let mut found: Option<&KeyslotRecord> = None;
    for slot in keyslots {
        if slot.slot_type == target {
            if found.is_some() {
                return Err(CryptoError::InvalidKeyslot("duplicate singleton slot type"));
            }
            found = Some(slot);
        }
    }
    found.ok_or(CryptoError::SlotNotFound)
}

/// Unwrap intermediate key `M` from a Tier 2 factor slot.
pub fn unwrap_factor_slot(
    vault_uuid: &VaultUuid,
    slot: &KeyslotRecord,
    raw_factor_output: &[u8],
) -> Result<SecretKey> {
    let aad_challenge = match slot.slot_type {
        SlotType::Keyfile => [0u8; 32],
        SlotType::Fido2HmacSecret | SlotType::YubiKeyHmacSha1 => slot.challenge.ok_or(
            CryptoError::InvalidKeyslot("hardware slot missing challenge"),
        )?,
        other => return Err(CryptoError::InvalidSlotType(other as u8)),
    };
    let k2 = derive_k2(vault_uuid, slot.slot_type, &slot.slot_id, raw_factor_output)?;
    let aad = aad_wrap_m(vault_uuid, &slot.slot_id, slot.slot_type, &aad_challenge)?;
    unwrap_key(&k2, &aad, &slot.wrapped_key)
}

/// Unlock a Tier 1 vault with master password and verify `header_mac` before returning `VK`.
pub fn unlock_tier1(
    header: &HeaderMeta,
    keyslots: &[KeyslotRecord],
    header_mac: &[u8; HASH_LEN],
    password: &[u8],
) -> Result<UnlockedVaultKey> {
    unlock_tier1_with_limits(
        header,
        keyslots,
        header_mac,
        password,
        KDF_MAX_M_COST,
        KDF_MAX_T_COST,
        KDF_MAX_P_COST,
    )
}

/// Unlock a Tier 1 vault with explicit custom KDF DoS upper bounds (hard lower bounds
/// remain strictly enforced).
pub fn unlock_tier1_with_limits(
    header: &HeaderMeta,
    keyslots: &[KeyslotRecord],
    header_mac: &[u8; HASH_LEN],
    password: &[u8],
    max_m: u32,
    max_t: u32,
    max_p: u32,
) -> Result<UnlockedVaultKey> {
    header.validate()?;
    if header.tier != Tier::Tier1 {
        return Err(CryptoError::InvalidHeader("expected tier 1 vault"));
    }

    let pw_slot = find_unique_slot(keyslots, SlotType::Password)?;
    let salt = pw_slot
        .salt
        .ok_or(CryptoError::InvalidKeyslot("password slot missing salt"))?;
    let params = pw_slot.kdf_params.ok_or(CryptoError::InvalidKeyslot(
        "password slot missing kdf_params",
    ))?;

    let k1 = derive_k1_with_limits(password, &salt, params, max_m, max_t, max_p)?;
    let kek = derive_kek_tier1(&header.vault_uuid, &k1);
    let aad = aad_wrap_vk_pw(
        &header.vault_uuid,
        Tier::Tier1,
        &pw_slot.slot_id,
        &salt,
        params,
    )?;
    let vk = unwrap_key(&kek, &aad, &pw_slot.wrapped_key)?;

    finalize_unlock(header, keyslots, header_mac, vk)
}

/// Unlock a Tier 2 vault with master password + a matching second factor, verifying
/// `header_mac` before returning `VK`. Intermediate keys (`K1`, `K2`, `M`, `KEK`) are
/// zeroized automatically before returning.
pub fn unlock_tier2(
    header: &HeaderMeta,
    keyslots: &[KeyslotRecord],
    header_mac: &[u8; HASH_LEN],
    password: &[u8],
    factor_slot_id: &SlotId,
    raw_factor_output: &[u8],
) -> Result<UnlockedVaultKey> {
    unlock_tier2_with_limits(
        header,
        keyslots,
        header_mac,
        password,
        factor_slot_id,
        raw_factor_output,
        KDF_MAX_M_COST,
        KDF_MAX_T_COST,
        KDF_MAX_P_COST,
    )
}

/// Unlock a Tier 2 vault with explicit custom KDF DoS upper bounds (hard lower bounds
/// remain strictly enforced).
#[allow(clippy::too_many_arguments)]
pub fn unlock_tier2_with_limits(
    header: &HeaderMeta,
    keyslots: &[KeyslotRecord],
    header_mac: &[u8; HASH_LEN],
    password: &[u8],
    factor_slot_id: &SlotId,
    raw_factor_output: &[u8],
    max_m: u32,
    max_t: u32,
    max_p: u32,
) -> Result<UnlockedVaultKey> {
    header.validate()?;
    if header.tier != Tier::Tier2 {
        return Err(CryptoError::InvalidHeader("expected tier 2 vault"));
    }

    let factor_slot = keyslots
        .iter()
        .find(|s| &s.slot_id == factor_slot_id)
        .ok_or(CryptoError::SlotNotFound)?;
    let m = unwrap_factor_slot(&header.vault_uuid, factor_slot, raw_factor_output)?;

    let pw_slot = find_unique_slot(keyslots, SlotType::Password)?;
    let salt = pw_slot
        .salt
        .ok_or(CryptoError::InvalidKeyslot("password slot missing salt"))?;
    let params = pw_slot.kdf_params.ok_or(CryptoError::InvalidKeyslot(
        "password slot missing kdf_params",
    ))?;

    let k1 = derive_k1_with_limits(password, &salt, params, max_m, max_t, max_p)?;
    let kek = derive_kek_tier2(&header.vault_uuid, &k1, &m);
    let aad = aad_wrap_vk_pw(
        &header.vault_uuid,
        Tier::Tier2,
        &pw_slot.slot_id,
        &salt,
        params,
    )?;
    let vk = unwrap_key(&kek, &aad, &pw_slot.wrapped_key)?;

    finalize_unlock(header, keyslots, header_mac, vk)
}

/// Unlock a Tier 1 or Tier 2 vault using the Bech32m recovery key string and verify
/// `header_mac` before returning `VK`.
pub fn unlock_recovery(
    header: &HeaderMeta,
    keyslots: &[KeyslotRecord],
    header_mac: &[u8; HASH_LEN],
    recovery_key_str: &str,
) -> Result<UnlockedVaultKey> {
    header.validate()?;
    let recovery_key = decode_recovery_key(recovery_key_str)?;
    let rec_slot = find_unique_slot(keyslots, SlotType::Recovery)?;
    let k_rec = derive_k_recovery(&header.vault_uuid, &recovery_key);
    let aad = aad_wrap_vk_rec(&header.vault_uuid, &rec_slot.slot_id)?;
    let vk = unwrap_key(&k_rec, &aad, &rec_slot.wrapped_key)?;

    finalize_unlock(header, keyslots, header_mac, vk)
}

fn finalize_unlock(
    header: &HeaderMeta,
    keyslots: &[KeyslotRecord],
    header_mac: &[u8; HASH_LEN],
    vk: SecretKey,
) -> Result<UnlockedVaultKey> {
    let subkeys = derive_vault_subkeys(&header.vault_uuid, &vk);
    verify_header_mac(&subkeys.k_mac, header, keyslots, header_mac)?;
    Ok(UnlockedVaultKey { vk, subkeys })
}
