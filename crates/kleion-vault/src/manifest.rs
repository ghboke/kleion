//! Per-row digests, per-table domain root hashes, and `manifest_mac` computation &
//! full integrity verification (`spec/format.md §7.2, §7.3`).

use ciborium::Value;
use kleion_crypto::{
    BlobUuid, COMMIT_LEN, CommitTag, HASH_LEN, ItemUuid, NONCE_LEN, Nonce, SecretKey, VaultUuid,
    WRAPPED_KEY_LEN, aead::encode_dcbor_map, hmac_sha256, verify_hmac_sha256,
};
use rusqlite::{Connection, Transaction};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{Result, VaultError};

const ROW_DOMAIN_META: &[u8] = b"kleion/v1/row/meta";
const ROW_DOMAIN_ITEM: &[u8] = b"kleion/v1/row/item";
const ROW_DOMAIN_HISTORY: &[u8] = b"kleion/v1/row/history";
const ROW_DOMAIN_BLOB: &[u8] = b"kleion/v1/row/blob";

const ROOT_DOMAIN_ITEMS: &[u8] = b"kleion/v1/root/items";
const ROOT_DOMAIN_HISTORY: &[u8] = b"kleion/v1/root/history";
const ROOT_DOMAIN_BLOBS: &[u8] = b"kleion/v1/root/blobs";
const ROOT_DOMAIN_META: &[u8] = b"kleion/v1/root/meta";
const ROOT_DOMAIN_TOP: &[u8] = b"kleion/v1/root";

/// Verified manifest snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestInfo {
    pub version_counter: u64,
    pub item_count: u64,
    pub root_hash: [u8; HASH_LEN],
}

fn hash_domain_cbor(domain: &[u8], cbor: &[u8]) -> [u8; HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(cbor);
    let digest = hasher.finalize();
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Compute 32-byte `row_digest` for the `meta` table row.
pub fn compute_meta_row_digest(
    revision: u64,
    nonce: &Nonce,
    ciphertext: &[u8],
) -> Result<[u8; HASH_LEN]> {
    let cbor = encode_dcbor_map(vec![
        ("revision", Value::Integer(revision.into())),
        ("nonce", Value::Bytes(nonce.to_vec())),
        ("ciphertext", Value::Bytes(ciphertext.to_vec())),
    ])?;
    Ok(hash_domain_cbor(ROW_DOMAIN_META, &cbor))
}

/// Fields needed to compute an `items` row digest.
pub struct ItemRowFields<'a> {
    pub item_uuid: &'a ItemUuid,
    pub origin_vault_uuid: &'a VaultUuid,
    pub revision: u64,
    pub base_revision: u64,
    pub item_type: u16,
    pub is_deleted: bool,
    pub wrapped_item_key: &'a [u8; WRAPPED_KEY_LEN],
    pub nonce: &'a Nonce,
    pub commit_tag: &'a CommitTag,
    pub ciphertext: &'a [u8],
}

/// Compute 32-byte `row_digest` for an `items` table row.
pub fn compute_item_row_digest(fields: &ItemRowFields<'_>) -> Result<[u8; HASH_LEN]> {
    let cbor = encode_dcbor_map(vec![
        ("item_uuid", Value::Bytes(fields.item_uuid.to_vec())),
        (
            "origin_vault_uuid",
            Value::Bytes(fields.origin_vault_uuid.to_vec()),
        ),
        ("revision", Value::Integer(fields.revision.into())),
        ("base_revision", Value::Integer(fields.base_revision.into())),
        ("item_type", Value::Integer(fields.item_type.into())),
        ("is_deleted", Value::Bool(fields.is_deleted)),
        (
            "wrapped_item_key",
            Value::Bytes(fields.wrapped_item_key.to_vec()),
        ),
        ("nonce", Value::Bytes(fields.nonce.to_vec())),
        ("commit_tag", Value::Bytes(fields.commit_tag.to_vec())),
        ("ciphertext", Value::Bytes(fields.ciphertext.to_vec())),
    ])?;
    Ok(hash_domain_cbor(ROW_DOMAIN_ITEM, &cbor))
}

/// Fields needed to compute a `history` row digest.
pub struct HistoryRowFields<'a> {
    pub item_uuid: &'a ItemUuid,
    pub revision: u64,
    pub origin_vault_uuid: &'a VaultUuid,
    pub item_type: u16,
    pub is_deleted: bool,
    pub wrapped_item_key: &'a [u8; WRAPPED_KEY_LEN],
    pub nonce: &'a Nonce,
    pub commit_tag: &'a CommitTag,
    pub ciphertext: &'a [u8],
}

/// Compute 32-byte `row_digest` for a `history` table row.
pub fn compute_history_row_digest(fields: &HistoryRowFields<'_>) -> Result<[u8; HASH_LEN]> {
    let cbor = encode_dcbor_map(vec![
        ("item_uuid", Value::Bytes(fields.item_uuid.to_vec())),
        ("revision", Value::Integer(fields.revision.into())),
        (
            "origin_vault_uuid",
            Value::Bytes(fields.origin_vault_uuid.to_vec()),
        ),
        ("item_type", Value::Integer(fields.item_type.into())),
        ("is_deleted", Value::Bool(fields.is_deleted)),
        (
            "wrapped_item_key",
            Value::Bytes(fields.wrapped_item_key.to_vec()),
        ),
        ("nonce", Value::Bytes(fields.nonce.to_vec())),
        ("commit_tag", Value::Bytes(fields.commit_tag.to_vec())),
        ("ciphertext", Value::Bytes(fields.ciphertext.to_vec())),
    ])?;
    Ok(hash_domain_cbor(ROW_DOMAIN_HISTORY, &cbor))
}

/// Fields needed to compute a `blobs` chunk row digest.
pub struct BlobRowFields<'a> {
    pub blob_uuid: &'a BlobUuid,
    pub chunk_index: u32,
    pub is_final: bool,
    pub nonce: &'a Nonce,
    pub commit_tag: &'a CommitTag,
    pub ciphertext: &'a [u8],
}

/// Compute 32-byte `row_digest` for a `blobs` table row.
pub fn compute_blob_row_digest(fields: &BlobRowFields<'_>) -> Result<[u8; HASH_LEN]> {
    let cbor = encode_dcbor_map(vec![
        ("blob_uuid", Value::Bytes(fields.blob_uuid.to_vec())),
        ("chunk_index", Value::Integer(fields.chunk_index.into())),
        ("is_final", Value::Bool(fields.is_final)),
        ("nonce", Value::Bytes(fields.nonce.to_vec())),
        ("commit_tag", Value::Bytes(fields.commit_tag.to_vec())),
        ("ciphertext", Value::Bytes(fields.ciphertext.to_vec())),
    ])?;
    Ok(hash_domain_cbor(ROW_DOMAIN_BLOB, &cbor))
}

fn manifest_mac_payload(
    vault_uuid: &VaultUuid,
    version_counter: u64,
    item_count: u64,
    root_hash: &[u8; HASH_LEN],
) -> Result<Vec<u8>> {
    Ok(encode_dcbor_map(vec![
        ("ctx", Value::Text("kleion/v1/manifest-mac".into())),
        ("vault_uuid", Value::Bytes(vault_uuid.to_vec())),
        ("version_counter", Value::Integer(version_counter.into())),
        ("item_count", Value::Integer(item_count.into())),
        ("root_hash", Value::Bytes(root_hash.to_vec())),
    ])?)
}

/// Compute `manifest_mac = HMAC-SHA256(K_mac, dCBOR(manifest))`.
pub fn compute_manifest_mac(
    k_mac: &SecretKey,
    vault_uuid: &VaultUuid,
    version_counter: u64,
    item_count: u64,
    root_hash: &[u8; HASH_LEN],
) -> Result<[u8; HASH_LEN]> {
    let payload = manifest_mac_payload(vault_uuid, version_counter, item_count, root_hash)?;
    Ok(hmac_sha256(k_mac, &payload))
}

fn finalize_root_hash(
    h_items: [u8; HASH_LEN],
    h_history: [u8; HASH_LEN],
    h_blobs: [u8; HASH_LEN],
    h_meta: [u8; HASH_LEN],
) -> [u8; HASH_LEN] {
    let mut top = Sha256::new();
    top.update(ROOT_DOMAIN_TOP);
    top.update(h_items);
    top.update(h_history);
    top.update(h_blobs);
    top.update(h_meta);
    let digest = top.finalize();
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

fn digest_table_column(
    conn: &Connection,
    domain: &[u8],
    sql: &str,
) -> Result<(u64, [u8; HASH_LEN])> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    let mut hasher = Sha256::new();
    hasher.update(domain);
    let mut count = 0u64;
    while let Some(row) = rows.next()? {
        let digest_blob: Vec<u8> = row.get(0)?;
        if digest_blob.len() != HASH_LEN {
            return Err(VaultError::IntegrityMismatch(
                "invalid stored row_digest length",
            ));
        }
        hasher.update(&digest_blob);
        count += 1;
    }
    let finalized = hasher.finalize();
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&finalized);
    Ok((count, out))
}

/// Check whether the stored `manifest.root_hash` matches the recomputed root hash
/// from all four tables' `row_digest` columns, without requiring the master key.
pub(crate) fn verify_manifest_root_hash_unauthenticated(conn: &Connection) -> Result<bool> {
    let stored_root_vec: Vec<u8> = conn
        .query_row("SELECT root_hash FROM manifest WHERE id = 1", [], |r| {
            r.get(0)
        })
        .map_err(|_| VaultError::IntegrityMismatch("manifest row missing"))?;
    let stored_root = to_fixed::<HASH_LEN>(&stored_root_vec, "invalid manifest root_hash length")?;

    let (_, h_items) = digest_table_column(
        conn,
        ROOT_DOMAIN_ITEMS,
        "SELECT row_digest FROM items ORDER BY item_uuid ASC",
    )?;
    let (_, h_history) = digest_table_column(
        conn,
        ROOT_DOMAIN_HISTORY,
        "SELECT row_digest FROM history ORDER BY item_uuid ASC, revision ASC",
    )?;
    let (_, h_blobs) = digest_table_column(
        conn,
        ROOT_DOMAIN_BLOBS,
        "SELECT row_digest FROM blobs ORDER BY blob_uuid ASC, chunk_index ASC",
    )?;
    let (meta_count, h_meta) = digest_table_column(
        conn,
        ROOT_DOMAIN_META,
        "SELECT row_digest FROM meta WHERE id = 1",
    )?;
    if meta_count != 1 {
        return Err(VaultError::IntegrityMismatch("meta row missing"));
    }

    let computed = finalize_root_hash(h_items, h_history, h_blobs, h_meta);
    Ok(bool::from(computed.ct_eq(&stored_root)))
}

/// Fast root hash recomputation using cached `row_digest` columns (used on write transactions).
pub(crate) fn write_manifest(
    tx: &Transaction<'_>,
    k_mac: &SecretKey,
    vault_uuid: &VaultUuid,
    version_counter: u64,
) -> Result<ManifestInfo> {
    let (item_count, h_items) = digest_table_column(
        tx,
        ROOT_DOMAIN_ITEMS,
        "SELECT row_digest FROM items ORDER BY item_uuid ASC",
    )?;
    let (_, h_history) = digest_table_column(
        tx,
        ROOT_DOMAIN_HISTORY,
        "SELECT row_digest FROM history ORDER BY item_uuid ASC, revision ASC",
    )?;
    let (_, h_blobs) = digest_table_column(
        tx,
        ROOT_DOMAIN_BLOBS,
        "SELECT row_digest FROM blobs ORDER BY blob_uuid ASC, chunk_index ASC",
    )?;
    let (meta_count, h_meta) = digest_table_column(
        tx,
        ROOT_DOMAIN_META,
        "SELECT row_digest FROM meta WHERE id = 1",
    )?;
    if meta_count != 1 {
        return Err(VaultError::IntegrityMismatch("meta row missing"));
    }

    let root_hash = finalize_root_hash(h_items, h_history, h_blobs, h_meta);
    let mac = compute_manifest_mac(k_mac, vault_uuid, version_counter, item_count, &root_hash)?;

    tx.execute(
        "INSERT INTO manifest (id, version_counter, item_count, root_hash, manifest_mac)
         VALUES (1, ?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET
           version_counter = excluded.version_counter,
           item_count      = excluded.item_count,
           root_hash       = excluded.root_hash,
           manifest_mac    = excluded.manifest_mac",
        rusqlite::params![
            i64::try_from(version_counter)
                .map_err(|_| VaultError::InvalidFormat("version_counter overflow"))?,
            i64::try_from(item_count)
                .map_err(|_| VaultError::InvalidFormat("item_count overflow"))?,
            root_hash.as_slice(),
            mac.as_slice(),
        ],
    )?;

    Ok(ManifestInfo {
        version_counter,
        item_count,
        root_hash,
    })
}

fn to_fixed<const N: usize>(bytes: &[u8], label: &'static str) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| VaultError::IntegrityMismatch(label))
}

fn i64_to_u64(v: i64, label: &'static str) -> Result<u64> {
    u64::try_from(v).map_err(|_| VaultError::IntegrityMismatch(label))
}

fn i64_to_bool(v: i64, label: &'static str) -> Result<bool> {
    match v {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(VaultError::IntegrityMismatch(label)),
    }
}

/// Full end-to-end manifest verification (`spec/format.md §7.3, §8.1`):
///
/// Recomputes every row's `row_digest` from actual table columns (detecting tampering of
/// unencrypted columns even if stored `row_digest` was left untouched), checks per-table
/// domain hashes, `item_count`, `root_hash`, and `manifest_mac` in constant time.
pub(crate) fn verify_manifest_full(
    conn: &Connection,
    k_mac: &SecretKey,
    vault_uuid: &VaultUuid,
) -> Result<ManifestInfo> {
    // 1. Read stored manifest row
    let (version_counter_i64, item_count_i64, stored_root_vec, stored_mac_vec): (
        i64,
        i64,
        Vec<u8>,
        Vec<u8>,
    ) = conn
        .query_row(
            "SELECT version_counter, item_count, root_hash, manifest_mac FROM manifest WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(|_| VaultError::IntegrityMismatch("manifest row missing"))?;

    let version_counter = i64_to_u64(version_counter_i64, "negative version_counter")?;
    let stored_item_count = i64_to_u64(item_count_i64, "negative item_count")?;
    let stored_root = to_fixed::<HASH_LEN>(&stored_root_vec, "invalid manifest root_hash length")?;
    let stored_mac = to_fixed::<HASH_LEN>(&stored_mac_vec, "invalid manifest_mac length")?;

    // 2. Verify manifest_mac over stored manifest fields first
    let mac_payload =
        manifest_mac_payload(vault_uuid, version_counter, stored_item_count, &stored_root)?;
    verify_hmac_sha256(k_mac, &mac_payload, &stored_mac)?;

    // 3. Recompute and verify every row in `items`
    let mut items_hasher = Sha256::new();
    items_hasher.update(ROOT_DOMAIN_ITEMS);
    let mut actual_item_count = 0u64;
    {
        let mut stmt = conn.prepare(
            "SELECT item_uuid, origin_vault_uuid, revision, base_revision, item_type,
                    is_deleted, wrapped_item_key, nonce, commit_tag, ciphertext, row_digest
             FROM items ORDER BY item_uuid ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let item_uuid = to_fixed::<16>(&row.get::<_, Vec<u8>>(0)?, "item_uuid length")?;
            let origin_uuid =
                to_fixed::<16>(&row.get::<_, Vec<u8>>(1)?, "origin_vault_uuid length")?;
            let revision = i64_to_u64(row.get(2)?, "item revision")?;
            let base_revision = i64_to_u64(row.get(3)?, "item base_revision")?;
            let item_type = u16::try_from(row.get::<_, i64>(4)?)
                .map_err(|_| VaultError::IntegrityMismatch("item_type range"))?;
            let is_deleted = i64_to_bool(row.get(5)?, "item is_deleted")?;
            let wrapped_ik =
                to_fixed::<WRAPPED_KEY_LEN>(&row.get::<_, Vec<u8>>(6)?, "wrapped_item_key length")?;
            let nonce = to_fixed::<NONCE_LEN>(&row.get::<_, Vec<u8>>(7)?, "item nonce length")?;
            let commit_tag =
                to_fixed::<COMMIT_LEN>(&row.get::<_, Vec<u8>>(8)?, "item commit_tag length")?;
            let ciphertext: Vec<u8> = row.get(9)?;
            let stored_digest =
                to_fixed::<HASH_LEN>(&row.get::<_, Vec<u8>>(10)?, "item row_digest length")?;

            let computed = compute_item_row_digest(&ItemRowFields {
                item_uuid: &item_uuid,
                origin_vault_uuid: &origin_uuid,
                revision,
                base_revision,
                item_type,
                is_deleted,
                wrapped_item_key: &wrapped_ik,
                nonce: &nonce,
                commit_tag: &commit_tag,
                ciphertext: &ciphertext,
            })?;
            if !bool::from(computed.ct_eq(&stored_digest)) {
                return Err(VaultError::IntegrityMismatch("item row_digest mismatch"));
            }
            items_hasher.update(computed);
            actual_item_count += 1;
        }
    }
    let h_items: [u8; HASH_LEN] = items_hasher.finalize().into();

    // 4. Recompute and verify every row in `history`
    let mut history_hasher = Sha256::new();
    history_hasher.update(ROOT_DOMAIN_HISTORY);
    {
        let mut stmt = conn.prepare(
            "SELECT item_uuid, revision, origin_vault_uuid, item_type, is_deleted,
                    wrapped_item_key, nonce, commit_tag, ciphertext, row_digest
             FROM history ORDER BY item_uuid ASC, revision ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let item_uuid = to_fixed::<16>(&row.get::<_, Vec<u8>>(0)?, "history item_uuid length")?;
            let revision = i64_to_u64(row.get(1)?, "history revision")?;
            let origin_uuid = to_fixed::<16>(
                &row.get::<_, Vec<u8>>(2)?,
                "history origin_vault_uuid length",
            )?;
            let item_type = u16::try_from(row.get::<_, i64>(3)?)
                .map_err(|_| VaultError::IntegrityMismatch("history item_type range"))?;
            let is_deleted = i64_to_bool(row.get(4)?, "history is_deleted")?;
            let wrapped_ik = to_fixed::<WRAPPED_KEY_LEN>(
                &row.get::<_, Vec<u8>>(5)?,
                "history wrapped_item_key",
            )?;
            let nonce = to_fixed::<NONCE_LEN>(&row.get::<_, Vec<u8>>(6)?, "history nonce")?;
            let commit_tag =
                to_fixed::<COMMIT_LEN>(&row.get::<_, Vec<u8>>(7)?, "history commit_tag")?;
            let ciphertext: Vec<u8> = row.get(8)?;
            let stored_digest =
                to_fixed::<HASH_LEN>(&row.get::<_, Vec<u8>>(9)?, "history row_digest")?;

            let computed = compute_history_row_digest(&HistoryRowFields {
                item_uuid: &item_uuid,
                revision,
                origin_vault_uuid: &origin_uuid,
                item_type,
                is_deleted,
                wrapped_item_key: &wrapped_ik,
                nonce: &nonce,
                commit_tag: &commit_tag,
                ciphertext: &ciphertext,
            })?;
            if !bool::from(computed.ct_eq(&stored_digest)) {
                return Err(VaultError::IntegrityMismatch("history row_digest mismatch"));
            }
            history_hasher.update(computed);
        }
    }
    let h_history: [u8; HASH_LEN] = history_hasher.finalize().into();

    // 5. Recompute and verify every row in `blobs`
    let mut blobs_hasher = Sha256::new();
    blobs_hasher.update(ROOT_DOMAIN_BLOBS);
    {
        let mut stmt = conn.prepare(
            "SELECT blob_uuid, chunk_index, is_final, nonce, commit_tag, ciphertext, row_digest
             FROM blobs ORDER BY blob_uuid ASC, chunk_index ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let blob_uuid = to_fixed::<16>(&row.get::<_, Vec<u8>>(0)?, "blob_uuid length")?;
            let chunk_index = u32::try_from(row.get::<_, i64>(1)?)
                .map_err(|_| VaultError::IntegrityMismatch("blob chunk_index range"))?;
            let is_final = i64_to_bool(row.get(2)?, "blob is_final")?;
            let nonce = to_fixed::<NONCE_LEN>(&row.get::<_, Vec<u8>>(3)?, "blob nonce")?;
            let commit_tag = to_fixed::<COMMIT_LEN>(&row.get::<_, Vec<u8>>(4)?, "blob commit_tag")?;
            let ciphertext: Vec<u8> = row.get(5)?;
            let stored_digest =
                to_fixed::<HASH_LEN>(&row.get::<_, Vec<u8>>(6)?, "blob row_digest")?;

            let computed = compute_blob_row_digest(&BlobRowFields {
                blob_uuid: &blob_uuid,
                chunk_index,
                is_final,
                nonce: &nonce,
                commit_tag: &commit_tag,
                ciphertext: &ciphertext,
            })?;
            if !bool::from(computed.ct_eq(&stored_digest)) {
                return Err(VaultError::IntegrityMismatch("blob row_digest mismatch"));
            }
            blobs_hasher.update(computed);
        }
    }
    let h_blobs: [u8; HASH_LEN] = blobs_hasher.finalize().into();

    // 6. Recompute and verify `meta`
    let (meta_rev_i64, meta_nonce_vec, meta_ct, meta_stored_vec): (i64, Vec<u8>, Vec<u8>, Vec<u8>) =
        conn.query_row(
            "SELECT revision, nonce, ciphertext, row_digest FROM meta WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(|_| VaultError::IntegrityMismatch("meta row missing"))?;
    let meta_rev = i64_to_u64(meta_rev_i64, "meta revision")?;
    let meta_nonce = to_fixed::<NONCE_LEN>(&meta_nonce_vec, "meta nonce length")?;
    let meta_stored = to_fixed::<HASH_LEN>(&meta_stored_vec, "meta row_digest length")?;
    let meta_computed = compute_meta_row_digest(meta_rev, &meta_nonce, &meta_ct)?;
    if !bool::from(meta_computed.ct_eq(&meta_stored)) {
        return Err(VaultError::IntegrityMismatch("meta row_digest mismatch"));
    }
    let mut meta_hasher = Sha256::new();
    meta_hasher.update(ROOT_DOMAIN_META);
    meta_hasher.update(meta_computed);
    let h_meta: [u8; HASH_LEN] = meta_hasher.finalize().into();

    // 7. Compare item_count and combined root_hash
    if actual_item_count != stored_item_count {
        return Err(VaultError::IntegrityMismatch(
            "manifest item_count mismatch",
        ));
    }
    let computed_root = finalize_root_hash(h_items, h_history, h_blobs, h_meta);
    if !bool::from(computed_root.ct_eq(&stored_root)) {
        return Err(VaultError::IntegrityMismatch("manifest root_hash mismatch"));
    }

    Ok(ManifestInfo {
        version_counter,
        item_count: actual_item_count,
        root_hash: computed_root,
    })
}
