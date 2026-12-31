//! Deterministic CBOR encoding, key wrapping, 256-byte padded frames, and
//! Commit-then-Encrypt AEAD (`spec/format.md §2, §4, §5`).

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use ciborium::Value;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    BlobUuid, COMMIT_LEN, CommitTag, CryptoError, ITEM_PAD_ALIGNMENT, ItemUuid, KEY_LEN, KdfParams,
    NONCE_LEN, Nonce, Result, SALT_LEN, SecretKey, SlotId, SlotType, Tier, VaultUuid,
    WRAPPED_KEY_LEN, random_bytes,
};

/// Domain info for item Commit-then-Encrypt (`spec/format.md §2.2`).
pub const INFO_ITEM_AEAD: &[u8] = b"kleion/v1/item-aead";
/// Domain info for blob chunk Commit-then-Encrypt (`spec/format.md §2.2`).
pub const INFO_BLOB_AEAD: &[u8] = b"kleion/v1/blob-aead";
/// Maximum permitted nesting depth for deterministic CBOR security structures.
pub const MAX_CBOR_DEPTH: usize = 32;

/// Encode a `ciborium::Value` using RFC 8949 Section 4.2 Core Deterministic Encoding.
///
/// - Map keys are recursively sorted by encoded byte length ascending, then
///   lexicographically ascending.
/// - Duplicate map keys, floating-point values, and structures nested deeper than
///   [`MAX_CBOR_DEPTH`] are rejected.
pub fn encode_dcbor(value: &Value) -> Result<Vec<u8>> {
    let canonical = canonicalize_value(value, 0)?;
    let mut out = Vec::new();
    ciborium::into_writer(&canonical, &mut out)
        .map_err(|_| CryptoError::CanonicalCbor("ciborium serialization failed"))?;
    Ok(out)
}

/// Convenience helper to encode a string-keyed map as deterministic CBOR.
pub fn encode_dcbor_map(entries: Vec<(&str, Value)>) -> Result<Vec<u8>> {
    let map = entries
        .into_iter()
        .map(|(k, v)| (Value::Text(k.to_owned()), v))
        .collect();
    encode_dcbor(&Value::Map(map))
}

fn canonicalize_value(value: &Value, depth: usize) -> Result<Value> {
    if depth > MAX_CBOR_DEPTH {
        return Err(CryptoError::CanonicalCbor("nesting depth exceeds limit"));
    }
    match value {
        Value::Float(_) => Err(CryptoError::CanonicalCbor(
            "floats are forbidden in deterministic security structures",
        )),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            let mut keyed = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = canonicalize_value(k, depth + 1)?;
                let cv = canonicalize_value(v, depth + 1)?;
                let mut key_bytes = Vec::new();
                ciborium::into_writer(&ck, &mut key_bytes)
                    .map_err(|_| CryptoError::CanonicalCbor("key serialization failed"))?;
                keyed.push((key_bytes, ck, cv));
            }
            // RFC 8949 §4.2.1: sort by encoded byte length, then bytewise lexicographic order.
            keyed.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

            for pair in keyed.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(CryptoError::CanonicalCbor("duplicate map key"));
                }
            }

            let sorted = keyed.into_iter().map(|(_, k, v)| (k, v)).collect();
            Ok(Value::Map(sorted))
        }
        Value::Tag(tag, inner) => Ok(Value::Tag(
            *tag,
            Box::new(canonicalize_value(inner, depth + 1)?),
        )),
        other => Ok(other.clone()),
    }
}

/// Wrap a 32-byte key using XChaCha20-Poly1305 with a fresh OS CSPRNG nonce.
///
/// Output format is fixed 72 bytes: `nonce[24] || ciphertext[32] || tag[16]`.
pub fn wrap_key(
    kek: &SecretKey,
    aad: &[u8],
    plaintext_key: &SecretKey,
) -> Result<[u8; WRAPPED_KEY_LEN]> {
    let nonce = random_bytes::<NONCE_LEN>()?;
    wrap_key_with_nonce(kek, &nonce, aad, plaintext_key)
}

/// Deterministic variant of [`wrap_key`] accepting an explicit 24-byte nonce.
///
/// Intended for deterministic test vector verification; production callers
/// should always use [`wrap_key`].
pub fn wrap_key_with_nonce(
    kek: &SecretKey,
    nonce: &Nonce,
    aad: &[u8],
    plaintext_key: &SecretKey,
) -> Result<[u8; WRAPPED_KEY_LEN]> {
    let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext_key.as_ref(),
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;
    debug_assert_eq!(ct.len(), KEY_LEN + crate::TAG_LEN);

    let mut out = [0u8; WRAPPED_KEY_LEN];
    out[..NONCE_LEN].copy_from_slice(nonce);
    out[NONCE_LEN..].copy_from_slice(&ct);
    Ok(out)
}

/// Unwrap a 72-byte wrapped key using XChaCha20-Poly1305.
pub fn unwrap_key(kek: &SecretKey, aad: &[u8], wrapped: &[u8]) -> Result<SecretKey> {
    if wrapped.len() != WRAPPED_KEY_LEN {
        return Err(CryptoError::InvalidWrappedKeyLength(wrapped.len()));
    }
    let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
    let nonce = XNonce::from_slice(&wrapped[..NONCE_LEN]);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &wrapped[NONCE_LEN..],
                    aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    if pt.len() != KEY_LEN {
        return Err(CryptoError::DecryptionFailed);
    }
    let mut key = SecretKey::new([0u8; KEY_LEN]);
    key.copy_from_slice(&pt);
    Ok(key)
}

/// Encrypt arbitrary plaintext with XChaCha20-Poly1305 using a fresh random nonce
/// (used for `meta` table encryption).
pub fn aead_seal(key: &SecretKey, aad: &[u8], plaintext: &[u8]) -> Result<(Nonce, Vec<u8>)> {
    let nonce = random_bytes::<NONCE_LEN>()?;
    let ct = aead_seal_with_nonce(key, &nonce, aad, plaintext)?;
    Ok((nonce, ct))
}

/// Deterministic variant of [`aead_seal`] with an explicit 24-byte nonce.
pub fn aead_seal_with_nonce(
    key: &SecretKey,
    nonce: &Nonce,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)
}

/// Decrypt arbitrary ciphertext with XChaCha20-Poly1305, returning zeroizing plaintext.
pub fn aead_open(
    key: &SecretKey,
    nonce: &Nonce,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(pt))
}

/// Pad item CBOR payload into a 256-byte-aligned fixed frame (`spec/format.md §5.1`):
/// `u32_be(len) || cbor_bytes || 0x00 * pad_len`.
pub fn pad_item_frame(cbor: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let len_u32 = u32::try_from(cbor.len())
        .map_err(|_| CryptoError::InvalidFrame("payload exceeds u32::MAX"))?;
    let unpadded = 4usize
        .checked_add(cbor.len())
        .ok_or(CryptoError::InvalidFrame("frame length overflow"))?;
    let rem = unpadded % ITEM_PAD_ALIGNMENT;
    let total = if rem == 0 {
        unpadded.max(ITEM_PAD_ALIGNMENT)
    } else {
        unpadded
            .checked_add(ITEM_PAD_ALIGNMENT - rem)
            .ok_or(CryptoError::InvalidFrame("padded frame length overflow"))?
    };

    let mut frame = Zeroizing::new(vec![0u8; total]);
    frame[..4].copy_from_slice(&len_u32.to_be_bytes());
    frame[4..4 + cbor.len()].copy_from_slice(cbor);
    Ok(frame)
}

/// Validate and unpad a 256-byte-aligned item plaintext frame (`spec/format.md §5.1`).
///
/// Rejects frames that are not 256-byte multiples, have out-of-bounds declared lengths,
/// or contain any non-zero trailing padding byte.
pub fn unpad_item_frame(frame: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if frame.len() < ITEM_PAD_ALIGNMENT || frame.len() % ITEM_PAD_ALIGNMENT != 0 {
        return Err(CryptoError::InvalidFrame(
            "frame size not aligned to 256 bytes",
        ));
    }
    let declared_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    let payload_end = 4usize
        .checked_add(declared_len)
        .ok_or(CryptoError::InvalidFrame("declared length overflow"))?;
    if payload_end > frame.len() {
        return Err(CryptoError::InvalidFrame(
            "declared length exceeds frame size",
        ));
    }
    // Check all padding bytes without early exit to avoid leaking padding structure.
    let mut non_zero_acc = 0u8;
    for &b in &frame[payload_end..] {
        non_zero_acc |= b;
    }
    if non_zero_acc != 0 {
        return Err(CryptoError::InvalidFrame("non-zero padding byte detected"));
    }

    Ok(Zeroizing::new(frame[4..payload_end].to_vec()))
}

/// Output of [`commit_seal`] / [`commit_seal_with_nonce`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedCiphertext {
    pub nonce: Nonce,
    pub commit: CommitTag,
    pub ciphertext: Vec<u8>,
}

/// Derive independent 32-byte encryption (`K_enc`) and 32-byte commitment (`K_cmt`)
/// subkeys from `(key, nonce, domain_info)` via HKDF-SHA256.
fn derive_commit_subkeys(
    key: &SecretKey,
    nonce: &Nonce,
    domain_info: &[u8],
) -> (SecretKey, SecretKey) {
    let hk = Hkdf::<Sha256>::new(Some(nonce), key.as_ref());
    let mut okm = Zeroizing::new([0u8; KEY_LEN * 2]);
    hk.expand(domain_info, okm.as_mut())
        .expect("64-byte HKDF-SHA256 output is always valid");

    let mut k_enc = SecretKey::new([0u8; KEY_LEN]);
    k_enc.copy_from_slice(&okm[..KEY_LEN]);
    let mut k_cmt = SecretKey::new([0u8; KEY_LEN]);
    k_cmt.copy_from_slice(&okm[KEY_LEN..]);
    (k_enc, k_cmt)
}

/// Compute 256-bit full CMT-4 commitment tag over `(K_cmt, domain_info, nonce, aad, ciphertext)`
/// using length-delimited HMAC-SHA256 (128-bit birthday collision resistance, binding K, N, AAD, M).
fn compute_cmt4_tag(
    k_cmt: &SecretKey,
    domain_info: &[u8],
    nonce: &Nonce,
    aad: &[u8],
    ciphertext: &[u8],
) -> CommitTag {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(k_cmt.as_ref())
        .expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(domain_info);
    mac.update(&[0x00]);
    mac.update(nonce);
    mac.update(&(aad.len() as u64).to_be_bytes());
    mac.update(aad);
    mac.update(&(ciphertext.len() as u64).to_be_bytes());
    mac.update(ciphertext);
    let mut out = [0u8; COMMIT_LEN];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// Encrypt-then-Commit full CMT-4 AEAD with a fresh random 24-byte nonce (`spec/format.md §2.2`).
pub fn commit_seal(
    key: &SecretKey,
    domain_info: &[u8],
    base_aad_entries: Vec<(&str, Value)>,
    plaintext: &[u8],
) -> Result<CommittedCiphertext> {
    let nonce = random_bytes::<NONCE_LEN>()?;
    commit_seal_with_nonce(key, &nonce, domain_info, base_aad_entries, plaintext)
}

/// Deterministic variant of [`commit_seal`] with an explicit 24-byte nonce.
pub fn commit_seal_with_nonce(
    key: &SecretKey,
    nonce: &Nonce,
    domain_info: &[u8],
    base_aad_entries: Vec<(&str, Value)>,
    plaintext: &[u8],
) -> Result<CommittedCiphertext> {
    if base_aad_entries.iter().any(|(k, _)| *k == "cmt") {
        return Err(CryptoError::CanonicalCbor("duplicate map key"));
    }
    let (k_enc, k_cmt) = derive_commit_subkeys(key, nonce, domain_info);
    let aad = encode_dcbor_map(base_aad_entries)?;

    let ciphertext = aead_seal_with_nonce(&k_enc, nonce, &aad, plaintext)?;
    let commit = compute_cmt4_tag(&k_cmt, domain_info, nonce, &aad, &ciphertext);
    Ok(CommittedCiphertext {
        nonce: *nonce,
        commit,
        ciphertext,
    })
}

/// Verify 256-bit CMT-4 commitment in constant time and decrypt (`spec/format.md §2.2`).
pub fn commit_open(
    key: &SecretKey,
    domain_info: &[u8],
    base_aad_entries: Vec<(&str, Value)>,
    nonce: &Nonce,
    commit: &CommitTag,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if base_aad_entries.iter().any(|(k, _)| *k == "cmt") {
        return Err(CryptoError::CanonicalCbor("duplicate map key"));
    }
    let (k_enc, k_cmt) = derive_commit_subkeys(key, nonce, domain_info);
    let aad = encode_dcbor_map(base_aad_entries)?;
    let expected_commit = compute_cmt4_tag(&k_cmt, domain_info, nonce, &aad, ciphertext);
    if !bool::from(expected_commit.ct_eq(commit)) {
        return Err(CryptoError::CommitmentMismatch);
    }

    aead_open(&k_enc, nonce, &aad, ciphertext)
}

// ---------------------------------------------------------------------------
// Standard AAD constructors (`spec/format.md §4`)
// ---------------------------------------------------------------------------

/// Build `AAD_m` for wrapping intermediate key `M` in a Tier 2 factor slot.
pub fn aad_wrap_m(
    vault_uuid: &VaultUuid,
    slot_id: &SlotId,
    slot_type: SlotType,
    challenge: &[u8; 32],
) -> Result<Vec<u8>> {
    encode_dcbor_map(vec![
        ("ctx", Value::Text("kleion/v1/wrap-m".into())),
        ("vault_uuid", Value::Bytes(vault_uuid.to_vec())),
        ("slot_id", Value::Bytes(slot_id.to_vec())),
        ("slot_type", Value::Integer((slot_type as u8).into())),
        ("challenge", Value::Bytes(challenge.to_vec())),
    ])
}

/// Build `AAD_pw` for wrapping `VK` in the password slot.
pub fn aad_wrap_vk_pw(
    vault_uuid: &VaultUuid,
    tier: Tier,
    slot_id: &SlotId,
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Vec<u8>> {
    encode_dcbor_map(vec![
        ("ctx", Value::Text("kleion/v1/wrap-vk-pw".into())),
        ("vault_uuid", Value::Bytes(vault_uuid.to_vec())),
        ("tier", Value::Integer((tier as u8).into())),
        ("slot_id", Value::Bytes(slot_id.to_vec())),
        ("salt", Value::Bytes(salt.to_vec())),
        ("kdf_m", Value::Integer(params.m_cost.into())),
        ("kdf_t", Value::Integer(params.t_cost.into())),
        ("kdf_p", Value::Integer(params.p_cost.into())),
    ])
}

/// Build `AAD_rec` for wrapping `VK` in the optional recovery slot.
pub fn aad_wrap_vk_rec(vault_uuid: &VaultUuid, slot_id: &SlotId) -> Result<Vec<u8>> {
    encode_dcbor_map(vec![
        ("ctx", Value::Text("kleion/v1/wrap-vk-rec".into())),
        ("vault_uuid", Value::Bytes(vault_uuid.to_vec())),
        ("slot_id", Value::Bytes(slot_id.to_vec())),
    ])
}

/// Build `AAD_ik` for wrapping an item's random `DEK`.
pub fn aad_wrap_dek(
    vault_uuid: &VaultUuid,
    origin_vault_uuid: &VaultUuid,
    item_uuid: &ItemUuid,
    revision: u64,
    table: &str,
) -> Result<Vec<u8>> {
    encode_dcbor_map(vec![
        ("ctx", Value::Text("kleion/v1/wrap-dek".into())),
        ("vault_uuid", Value::Bytes(vault_uuid.to_vec())),
        (
            "origin_vault_uuid",
            Value::Bytes(origin_vault_uuid.to_vec()),
        ),
        ("item_uuid", Value::Bytes(item_uuid.to_vec())),
        ("revision", Value::Integer(revision.into())),
        ("table", Value::Text(table.into())),
    ])
}

/// Build base AAD entries (before `"cmt"`) for an item ciphertext.
pub fn aad_item_base(
    origin_vault_uuid: &VaultUuid,
    item_uuid: &ItemUuid,
    revision: u64,
    item_type: u16,
    is_deleted: bool,
) -> Vec<(&'static str, Value)> {
    vec![
        ("ctx", Value::Text("kleion/v1/item".into())),
        (
            "origin_vault_uuid",
            Value::Bytes(origin_vault_uuid.to_vec()),
        ),
        ("item_uuid", Value::Bytes(item_uuid.to_vec())),
        ("revision", Value::Integer(revision.into())),
        ("item_type", Value::Integer(item_type.into())),
        ("is_deleted", Value::Bool(is_deleted)),
    ]
}

/// Build AAD for vault `meta` table encryption.
pub fn aad_meta(vault_uuid: &VaultUuid, revision: u64) -> Result<Vec<u8>> {
    encode_dcbor_map(vec![
        ("ctx", Value::Text("kleion/v1/meta".into())),
        ("vault_uuid", Value::Bytes(vault_uuid.to_vec())),
        ("revision", Value::Integer(revision.into())),
    ])
}

/// Build base AAD entries (before `"cmt"`) for a 64 KiB blob chunk.
pub fn aad_blob_chunk_base(
    vault_uuid: &VaultUuid,
    blob_uuid: &BlobUuid,
    chunk_index: u32,
    is_final: bool,
) -> Vec<(&'static str, Value)> {
    vec![
        ("ctx", Value::Text("kleion/v1/blob-chunk".into())),
        ("vault_uuid", Value::Bytes(vault_uuid.to_vec())),
        ("blob_uuid", Value::Bytes(blob_uuid.to_vec())),
        ("chunk_index", Value::Integer(chunk_index.into())),
        ("is_final", Value::Bool(is_final)),
    ]
}
