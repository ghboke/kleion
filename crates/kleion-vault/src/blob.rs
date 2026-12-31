//! 64 KiB chunked attachment encryption with reordering/truncation protection
//! (`spec/format.md §4.7, §6.2`).

use std::collections::HashSet;
use std::path::Path;

use kleion_crypto::{
    BLOB_CHUNK_SIZE, BlobUuid, COMMIT_LEN, HASH_LEN, NONCE_LEN,
    aead::{INFO_BLOB_AEAD, aad_blob_chunk_base, commit_open, commit_seal},
    random_bytes, random_secret_key, sha256,
};
use rusqlite::{Connection, OpenFlags};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const CVBLOB_MAGIC: &[u8; 8] = b"CVBLOB01";

use crate::{
    Result, Vault, VaultError,
    item::AttachmentRef,
    manifest::{BlobRowFields, compute_blob_row_digest, write_manifest},
};

impl Vault {
    /// Encrypt and store an attachment as 64 KiB Commit-then-Encrypt chunks in `blobs`.
    ///
    /// Returns an [`AttachmentRef`] (containing the independent random `blob_key` and
    /// integrity metadata) to be embedded in the referencing item's encrypted payload.
    pub fn put_blob(
        &mut self,
        filename: impl Into<String>,
        mime_type: impl Into<String>,
        data: &[u8],
    ) -> Result<AttachmentRef> {
        let blob_uuid = random_bytes::<16>()?;
        let blob_key = random_secret_key()?;
        let plaintext_sha256 = sha256(data);
        let total_size = u64::try_from(data.len())
            .map_err(|_| VaultError::InvalidFormat("blob size exceeds u64"))?;

        // Always emit at least one chunk (empty attachment -> single final empty chunk).
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[][..]]
        } else {
            data.chunks(BLOB_CHUNK_SIZE).collect()
        };
        let chunk_count = u32::try_from(chunks.len())
            .map_err(|_| VaultError::InvalidFormat("blob chunk count exceeds u32"))?;

        let next_ver = self.next_version_counter()?;
        self.verify_pre_write_integrity()?;
        let tx = self.conn.transaction()?;
        for (idx, chunk) in chunks.iter().enumerate() {
            let chunk_index = u32::try_from(idx)
                .map_err(|_| VaultError::InvalidFormat("chunk_index overflow"))?;
            let is_final = chunk_index + 1 == chunk_count;

            let sealed = commit_seal(
                &blob_key,
                INFO_BLOB_AEAD,
                aad_blob_chunk_base(&self.header.vault_uuid, &blob_uuid, chunk_index, is_final),
                chunk,
            )?;
            let row_digest = compute_blob_row_digest(&BlobRowFields {
                blob_uuid: &blob_uuid,
                chunk_index,
                is_final,
                nonce: &sealed.nonce,
                commit_tag: &sealed.commit,
                ciphertext: &sealed.ciphertext,
            })?;

            tx.execute(
                "INSERT INTO blobs
                 (blob_uuid, chunk_index, is_final, nonce, commit_tag, ciphertext, row_digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    blob_uuid.as_slice(),
                    i64::from(chunk_index),
                    i64::from(u8::from(is_final)),
                    sealed.nonce.as_slice(),
                    sealed.commit.as_slice(),
                    sealed.ciphertext.as_slice(),
                    row_digest.as_slice(),
                ],
            )?;
        }

        let manifest = write_manifest(
            &tx,
            &self.unlocked.subkeys.k_mac,
            &self.header.vault_uuid,
            next_ver,
        )?;
        tx.commit()?;
        self.record_manifest(&manifest);

        Ok(AttachmentRef {
            blob_uuid,
            filename: filename.into(),
            mime_type: mime_type.into(),
            total_size,
            chunk_count,
            plaintext_sha256,
            blob_key,
        })
    }

    /// Read, verify per-chunk `row_digest` / `chunk_index` / `is_final` / `commit_tag`,
    /// decrypt, and verify `total_size` & `plaintext_sha256` against `attachment`.
    pub fn get_blob(&self, attachment: &AttachmentRef) -> Result<Zeroizing<Vec<u8>>> {
        let mut stmt = self.conn.prepare(
            "SELECT chunk_index, is_final, nonce, commit_tag, ciphertext, row_digest
             FROM blobs WHERE blob_uuid = ?1 ORDER BY chunk_index ASC",
        )?;
        let mut rows = stmt.query([attachment.blob_uuid.as_slice()])?;

        let cap = usize::try_from(attachment.total_size).unwrap_or(0);
        let mut plaintext = Zeroizing::new(Vec::with_capacity(cap));
        let mut expected_index = 0u32;
        let mut saw_final = false;

        while let Some(row) = rows.next()? {
            if saw_final {
                return Err(VaultError::IntegrityMismatch("extra chunk after is_final"));
            }
            let chunk_index = u32::try_from(row.get::<_, i64>(0)?)
                .map_err(|_| VaultError::IntegrityMismatch("blob chunk_index range"))?;
            if chunk_index != expected_index {
                return Err(VaultError::IntegrityMismatch(
                    "blob chunk_index gap or reorder",
                ));
            }
            let is_final = match row.get::<_, i64>(1)? {
                0 => false,
                1 => true,
                _ => return Err(VaultError::IntegrityMismatch("blob is_final value")),
            };
            let nonce: [u8; NONCE_LEN] = row
                .get::<_, Vec<u8>>(2)?
                .try_into()
                .map_err(|_| VaultError::IntegrityMismatch("blob nonce length"))?;
            let commit_tag: [u8; COMMIT_LEN] = row
                .get::<_, Vec<u8>>(3)?
                .try_into()
                .map_err(|_| VaultError::IntegrityMismatch("blob commit_tag length"))?;
            let ciphertext: Vec<u8> = row.get(4)?;
            let stored_digest: [u8; HASH_LEN] = row
                .get::<_, Vec<u8>>(5)?
                .try_into()
                .map_err(|_| VaultError::IntegrityMismatch("blob row_digest length"))?;

            let computed = compute_blob_row_digest(&BlobRowFields {
                blob_uuid: &attachment.blob_uuid,
                chunk_index,
                is_final,
                nonce: &nonce,
                commit_tag: &commit_tag,
                ciphertext: &ciphertext,
            })?;
            if !bool::from(computed.ct_eq(&stored_digest)) {
                return Err(VaultError::IntegrityMismatch("blob row_digest mismatch"));
            }

            let plain_chunk = commit_open(
                &attachment.blob_key,
                INFO_BLOB_AEAD,
                aad_blob_chunk_base(
                    &self.header.vault_uuid,
                    &attachment.blob_uuid,
                    chunk_index,
                    is_final,
                ),
                &nonce,
                &commit_tag,
                &ciphertext,
            )?;
            plaintext.extend_from_slice(&plain_chunk);

            if is_final {
                saw_final = true;
            }
            expected_index = expected_index
                .checked_add(1)
                .ok_or(VaultError::IntegrityMismatch("chunk_index overflow"))?;
        }

        if expected_index == 0 {
            return Err(VaultError::NotFound);
        }
        if !saw_final || expected_index != attachment.chunk_count {
            return Err(VaultError::IntegrityMismatch(
                "blob truncated or chunk_count mismatch",
            ));
        }
        if u64::try_from(plaintext.len()).ok() != Some(attachment.total_size) {
            return Err(VaultError::IntegrityMismatch("blob total_size mismatch"));
        }
        let actual_sha = sha256(&plaintext);
        if !bool::from(actual_sha.ct_eq(&attachment.plaintext_sha256)) {
            return Err(VaultError::IntegrityMismatch(
                "blob plaintext_sha256 mismatch",
            ));
        }

        Ok(plaintext)
    }

    /// Physically delete all chunks of `blob_uuid`, update `manifest`, and run `VACUUM`.
    pub fn delete_blob(&mut self, blob_uuid: &BlobUuid) -> Result<usize> {
        let next_ver = self.next_version_counter()?;
        self.verify_pre_write_integrity()?;
        let tx = self.conn.transaction()?;
        let deleted = tx.execute(
            "DELETE FROM blobs WHERE blob_uuid = ?1",
            [blob_uuid.as_slice()],
        )?;
        if deleted > 0 {
            let manifest = write_manifest(
                &tx,
                &self.unlocked.subkeys.k_mac,
                &self.header.vault_uuid,
                next_ver,
            )?;
            tx.commit()?;
            self.record_manifest(&manifest);
            self.conn.execute_batch("VACUUM;")?;
        } else {
            tx.commit()?;
        }
        Ok(deleted)
    }

    /// Garbage-collect unreferenced blobs (`blobs` whose `blob_uuid` is not referenced
    /// by any current item in `items` or any archived revision in `history`).
    ///
    /// Updates `manifest` and runs `VACUUM` if any orphaned blobs were removed.
    /// Returns the number of distinct orphaned blobs deleted.
    pub fn gc_orphaned_blobs(&mut self) -> Result<usize> {
        let mut referenced: HashSet<BlobUuid> = HashSet::new();

        // Collect attachments from all active items and all their archived history revisions
        let items = self.list_items(true)?;
        for item in &items {
            if let Some(payload) = &item.payload {
                for att in &payload.attachments {
                    referenced.insert(att.blob_uuid);
                }
            }
            let hist = self.get_item_history(&item.item_uuid)?;
            for h in hist {
                if let Some(payload) = h.payload {
                    for att in payload.attachments {
                        referenced.insert(att.blob_uuid);
                    }
                }
            }
        }

        // Also scan any history rows whose item_uuid might no longer exist in `items`
        let orphan_hist_uuids: Vec<[u8; 16]> = {
            let mut stmt = self.conn.prepare(
                "SELECT DISTINCT item_uuid FROM history
                 WHERE item_uuid NOT IN (SELECT item_uuid FROM items)",
            )?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let id: [u8; 16] = r
                    .get::<_, Vec<u8>>(0)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("history item_uuid length"))?;
                out.push(id);
            }
            out
        };
        for item_uuid in orphan_hist_uuids {
            for h in self.get_item_history(&item_uuid)? {
                if let Some(payload) = h.payload {
                    for att in payload.attachments {
                        referenced.insert(att.blob_uuid);
                    }
                }
            }
        }

        // Enumerate all stored blob_uuids and remove those not in `referenced`
        let stored_blobs: Vec<BlobUuid> = {
            let mut stmt = self.conn.prepare("SELECT DISTINCT blob_uuid FROM blobs")?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let id: BlobUuid = r
                    .get::<_, Vec<u8>>(0)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("blob_uuid length"))?;
                out.push(id);
            }
            out
        };

        let to_remove: Vec<BlobUuid> = stored_blobs
            .into_iter()
            .filter(|id| !referenced.contains(id))
            .collect();
        if to_remove.is_empty() {
            return Ok(0);
        }

        let next_ver = self.next_version_counter()?;
        self.verify_pre_write_integrity()?;
        let tx = self.conn.transaction()?;
        for blob_uuid in &to_remove {
            tx.execute(
                "DELETE FROM blobs WHERE blob_uuid = ?1",
                [blob_uuid.as_slice()],
            )?;
        }
        let manifest = write_manifest(
            &tx,
            &self.unlocked.subkeys.k_mac,
            &self.header.vault_uuid,
            next_ver,
        )?;
        tx.commit()?;
        self.record_manifest(&manifest);
        self.conn.execute_batch("VACUUM;")?;
        Ok(to_remove.len())
    }
}

struct TempFileGuard(std::path::PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Enumerate all distinct `blob_uuid`s present in a `.kleion` file's `blobs` table.
pub fn list_blob_uuids_from_file(path: &Path) -> Result<Vec<BlobUuid>> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn.prepare("SELECT DISTINCT blob_uuid FROM blobs ORDER BY blob_uuid ASC")?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let id: BlobUuid = r
            .get::<_, Vec<u8>>(0)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("blob_uuid length"))?;
        out.push(id);
    }
    Ok(out)
}

/// Deterministically serialize all already-encrypted chunks of `blob_uuid` from `path`
/// into a portable `CVBLOB01` binary package without re-encrypting.
pub fn export_blob_package_from_file(path: &Path, blob_uuid: &BlobUuid) -> Result<Vec<u8>> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn.prepare(
        "SELECT chunk_index, is_final, nonce, commit_tag, ciphertext, row_digest
         FROM blobs WHERE blob_uuid = ?1 ORDER BY chunk_index ASC",
    )?;
    let mut rows = stmt.query([blob_uuid.as_slice()])?;

    struct RawChunk {
        chunk_index: u32,
        is_final: u8,
        nonce: [u8; NONCE_LEN],
        commit_tag: [u8; COMMIT_LEN],
        row_digest: [u8; HASH_LEN],
        ciphertext: Vec<u8>,
    }

    let mut chunks = Vec::new();
    while let Some(r) = rows.next()? {
        let chunk_index = u32::try_from(r.get::<_, i64>(0)?)
            .map_err(|_| VaultError::IntegrityMismatch("blob chunk_index range"))?;
        let is_final = match r.get::<_, i64>(1)? {
            0 => 0u8,
            1 => 1u8,
            _ => return Err(VaultError::IntegrityMismatch("blob is_final value")),
        };
        let nonce: [u8; NONCE_LEN] = r
            .get::<_, Vec<u8>>(2)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("blob nonce length"))?;
        let commit_tag: [u8; COMMIT_LEN] = r
            .get::<_, Vec<u8>>(3)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("blob commit_tag length"))?;
        let ciphertext: Vec<u8> = r.get(4)?;
        let row_digest: [u8; HASH_LEN] = r
            .get::<_, Vec<u8>>(5)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("blob row_digest length"))?;
        chunks.push(RawChunk {
            chunk_index,
            is_final,
            nonce,
            commit_tag,
            row_digest,
            ciphertext,
        });
    }

    if chunks.is_empty() {
        return Err(VaultError::NotFound);
    }

    let count = u32::try_from(chunks.len())
        .map_err(|_| VaultError::InvalidFormat("blob chunk count exceeds u32"))?;
    let total_payload: usize = chunks
        .iter()
        .map(|c| 4 + 1 + NONCE_LEN + COMMIT_LEN + HASH_LEN + 4 + c.ciphertext.len())
        .sum();
    let mut out = Vec::with_capacity(8 + 16 + 4 + total_payload);
    out.extend_from_slice(CVBLOB_MAGIC);
    out.extend_from_slice(blob_uuid);
    out.extend_from_slice(&count.to_be_bytes());
    for c in chunks {
        out.extend_from_slice(&c.chunk_index.to_be_bytes());
        out.push(c.is_final);
        out.extend_from_slice(&c.nonce);
        out.extend_from_slice(&c.commit_tag);
        out.extend_from_slice(&c.row_digest);
        let ct_len = u32::try_from(c.ciphertext.len())
            .map_err(|_| VaultError::InvalidFormat("blob ciphertext exceeds u32"))?;
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(&c.ciphertext);
    }
    Ok(out)
}

/// Verify per-chunk `row_digest` integrity of a `CVBLOB01` package and insert its encrypted
/// chunks back into `path`'s `blobs` table.
pub fn import_blob_package_into_file(path: &Path, package: &[u8]) -> Result<BlobUuid> {
    if package.len() < 8 + 16 + 4 || &package[..8] != CVBLOB_MAGIC {
        return Err(VaultError::InvalidFormat("invalid cvblob magic"));
    }
    let mut blob_uuid = [0u8; 16];
    blob_uuid.copy_from_slice(&package[8..24]);
    let chunk_count = u32::from_be_bytes([package[24], package[25], package[26], package[27]]);

    let mut pos = 28usize;
    let mut parsed = Vec::with_capacity(chunk_count as usize);
    for _ in 0..chunk_count {
        let min_hdr = 4 + 1 + NONCE_LEN + COMMIT_LEN + HASH_LEN + 4;
        if pos + min_hdr > package.len() {
            return Err(VaultError::InvalidFormat("truncated cvblob chunk header"));
        }
        let chunk_index = u32::from_be_bytes([
            package[pos],
            package[pos + 1],
            package[pos + 2],
            package[pos + 3],
        ]);
        pos += 4;
        let is_final = match package[pos] {
            0 => false,
            1 => true,
            _ => return Err(VaultError::IntegrityMismatch("blob is_final value")),
        };
        pos += 1;
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&package[pos..pos + NONCE_LEN]);
        pos += NONCE_LEN;
        let mut commit_tag = [0u8; COMMIT_LEN];
        commit_tag.copy_from_slice(&package[pos..pos + COMMIT_LEN]);
        pos += COMMIT_LEN;
        let mut row_digest = [0u8; HASH_LEN];
        row_digest.copy_from_slice(&package[pos..pos + HASH_LEN]);
        pos += HASH_LEN;
        let ct_len = u32::from_be_bytes([
            package[pos],
            package[pos + 1],
            package[pos + 2],
            package[pos + 3],
        ]) as usize;
        pos += 4;
        if pos + ct_len > package.len() {
            return Err(VaultError::InvalidFormat("truncated cvblob ciphertext"));
        }
        let ciphertext = &package[pos..pos + ct_len];
        pos += ct_len;

        let computed = compute_blob_row_digest(&BlobRowFields {
            blob_uuid: &blob_uuid,
            chunk_index,
            is_final,
            nonce: &nonce,
            commit_tag: &commit_tag,
            ciphertext,
        })?;
        if !bool::from(computed.ct_eq(&row_digest)) {
            return Err(VaultError::IntegrityMismatch(
                "blob package row_digest mismatch",
            ));
        }
        parsed.push((
            chunk_index,
            is_final,
            nonce,
            commit_tag,
            ciphertext,
            row_digest,
        ));
    }
    if pos != package.len() {
        return Err(VaultError::InvalidFormat(
            "trailing bytes in cvblob package",
        ));
    }

    let mut conn = Connection::open(path)?;
    let tx = conn.transaction()?;
    for (chunk_index, is_final, nonce, commit_tag, ciphertext, row_digest) in parsed {
        tx.execute(
            "INSERT OR IGNORE INTO blobs
             (blob_uuid, chunk_index, is_final, nonce, commit_tag, ciphertext, row_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                blob_uuid.as_slice(),
                i64::from(chunk_index),
                i64::from(u8::from(is_final)),
                nonce.as_slice(),
                commit_tag.as_slice(),
                ciphertext,
                row_digest.as_slice(),
            ],
        )?;
    }
    tx.commit()?;
    Ok(blob_uuid)
}

/// Produce a lightweight copy of `path` with the `blobs` table emptied and `VACUUM`ed
/// for split-blobs cloud upload, leaving the local `.kleion` file untouched.
pub fn build_stripped_vault_bytes(path: &Path) -> Result<Vec<u8>> {
    if list_blob_uuids_from_file(path)?.is_empty() {
        return std::fs::read(path)
            .map_err(|_| VaultError::InvalidFormat("failed to read local vault file"));
    }
    let rand_suffix = random_bytes::<8>()?;
    let hex_suffix: String = rand_suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = std::env::temp_dir().join(format!(
        "kleion-strip-{}-{hex_suffix}.kleion",
        std::process::id()
    ));
    let _guard = TempFileGuard(tmp_path.clone());
    std::fs::copy(path, &tmp_path)
        .map_err(|_| VaultError::InvalidFormat("failed to copy vault for stripping"))?;
    {
        let conn = Connection::open(&tmp_path)?;
        conn.execute_batch("DELETE FROM blobs; VACUUM;")?;
    }
    std::fs::read(&tmp_path)
        .map_err(|_| VaultError::InvalidFormat("failed to read stripped vault copy"))
}

/// Check whether a `.kleion` file's current `items`/`history`/`blobs`/`meta` rows
/// already match its stored `manifest.root_hash` (without needing the master password).
///
/// Used during cloud pull to avoid probing/importing split `.cvblob` files when the
/// pulled `.kleion` is already self-contained.
pub fn file_manifest_root_matches(path: &Path) -> Result<bool> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    crate::manifest::verify_manifest_root_hash_unauthenticated(&conn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VaultMeta;
    use crate::item::ItemPayload;
    use kleion_crypto::KdfParams;

    #[test]
    fn split_blob_package_is_deterministic_and_stripped_vault_rehydrates_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("split.kleion");
        let meta = VaultMeta::new("Split Vault", 1_700_000_000_000);
        let (mut vault, _) =
            Vault::create_tier1(&path, b"pw", KdfParams::minimum(), &meta, false).unwrap();

        let big_payload = vec![0xA5u8; 180 * 1024];
        let att_ref = vault
            .put_blob("passport.png", "image/png", &big_payload)
            .unwrap();
        let mut item = ItemPayload::new("Passport", 1_700_000_000_000);
        item.attachments.push(att_ref.clone());
        vault.create_item(&item).unwrap();
        drop(vault);

        let uuids = list_blob_uuids_from_file(&path).unwrap();
        assert_eq!(uuids, vec![att_ref.blob_uuid]);

        // Deterministic export: twice yields byte-identical CVBLOB01 packages.
        let pkg1 = export_blob_package_from_file(&path, &att_ref.blob_uuid).unwrap();
        let pkg2 = export_blob_package_from_file(&path, &att_ref.blob_uuid).unwrap();
        assert_eq!(pkg1, pkg2);
        assert!(pkg1.starts_with(CVBLOB_MAGIC));

        // Stripped vault bytes drop blob payload dramatically.
        let full_len = std::fs::metadata(&path).unwrap().len() as usize;
        let stripped = build_stripped_vault_bytes(&path).unwrap();
        assert!(
            stripped.len() < full_len / 2,
            "stripped ({}) should be much smaller than full ({})",
            stripped.len(),
            full_len
        );

        // Rehydrating stripped copy + importing CVBLOB01 restores full vault + manifest integrity.
        let restored_path = dir.path().join("restored.kleion");
        std::fs::write(&restored_path, &stripped).unwrap();
        assert!(file_manifest_root_matches(&path).unwrap());
        assert!(!file_manifest_root_matches(&restored_path).unwrap());
        let imported_uuid = import_blob_package_into_file(&restored_path, &pkg1).unwrap();
        assert_eq!(imported_uuid, att_ref.blob_uuid);
        assert!(file_manifest_root_matches(&restored_path).unwrap());

        let reopened = Vault::open_tier1(&restored_path, b"pw").unwrap();
        let decrypted = reopened.get_blob(&att_ref).unwrap();
        assert_eq!(decrypted.as_slice(), big_payload.as_slice());
    }
}
