//! Password changes, factor management, Tier 1 -> Tier 2 upgrade, and `VK` rotation
//! (`spec/format.md §8.3`).

use kleion_crypto::{
    COMMIT_LEN, CryptoError, KdfParams, NONCE_LEN, SecretKey, SlotId, SlotType, Tier,
    WRAPPED_KEY_LEN,
    aead::{aad_wrap_dek, unwrap_key, wrap_key},
    derive_vault_subkeys,
    keyslot::{
        HeaderMeta, KeyslotRecord, UnlockedVaultKey, compute_header_mac, create_factor_slot,
        create_password_slot_tier1, create_password_slot_tier2, create_recovery_slot,
        encode_recovery_key, generate_recovery_key, unwrap_factor_slot,
    },
    random_bytes, random_secret_key,
};
use rusqlite::Transaction;
use zeroize::Zeroizing;

use crate::{
    InitialFactor, Result, Vault, VaultError, VaultMeta, insert_keyslot,
    manifest::{
        HistoryRowFields, ItemRowFields, compute_history_row_digest, compute_item_row_digest,
        write_manifest,
    },
    read_keyslots, write_encrypted_meta,
};

/// Input for re-wrapping a retained Tier 2 factor slot during revocation / rotation.
pub struct RetainedFactor<'a> {
    pub slot_id: SlotId,
    /// Optional updated 32-byte challenge (for hardware slots; must be `None` for keyfiles).
    pub new_challenge: Option<[u8; 32]>,
    pub raw_factor_output: &'a [u8],
}

impl Vault {
    /// Change the master password of a Tier 1 vault AND rotate `VK` (re-wrapping all
    /// `DEK`s and `meta` in milliseconds without re-encrypting item payloads or blobs, C3).
    ///
    /// If the vault had a recovery slot, a fresh recovery key wrapping the new `VK` is
    /// generated and returned so the old recovery key is cleanly invalidated.
    pub fn change_password_tier1(
        &mut self,
        new_password: &[u8],
        new_params: KdfParams,
    ) -> Result<Option<Zeroizing<String>>> {
        if self.header.tier != Tier::Tier1 {
            return Err(VaultError::InvalidOperation(
                "change_password_tier1 requires a tier 1 vault",
            ));
        }

        let old_slots = read_keyslots(&self.conn)?;
        let had_recovery = old_slots.iter().any(|s| s.slot_type == SlotType::Recovery);
        let new_vk = random_secret_key()?;
        let pw_slot_id = random_bytes::<16>()?;
        let mut new_slots = vec![create_password_slot_tier1(
            &self.header.vault_uuid,
            pw_slot_id,
            new_password,
            new_params,
            &new_vk,
        )?];

        let new_rec = if had_recovery {
            let rec_key = generate_recovery_key()?;
            let rec_slot_id = random_bytes::<16>()?;
            new_slots.push(create_recovery_slot(
                &self.header.vault_uuid,
                rec_slot_id,
                "recovery",
                &rec_key,
                &new_vk,
            )?);
            Some(encode_recovery_key(&rec_key)?)
        } else {
            None
        };

        self.execute_vk_rotation(self.header.clone(), new_vk, &new_slots)?;
        Ok(new_rec)
    }

    /// Change the master password of a Tier 2 vault AND rotate `VK` (C3).
    ///
    /// Re-verifies an active second factor to unwrap `M`, keeps all existing second-factor
    /// slots intact, wraps a fresh `VK` under the new password + `M`, and re-wraps all
    /// item/history `DEK`s and `meta`. If a recovery slot existed, a fresh recovery key
    /// wrapping the new `VK` is generated and returned.
    pub fn change_password_tier2(
        &mut self,
        new_password: &[u8],
        new_params: KdfParams,
        factor_slot_id: &SlotId,
        raw_factor_output: &[u8],
    ) -> Result<Option<Zeroizing<String>>> {
        if self.header.tier != Tier::Tier2 {
            return Err(VaultError::InvalidOperation(
                "change_password_tier2 requires a tier 2 vault",
            ));
        }

        let old_slots = read_keyslots(&self.conn)?;
        let factor_slot = old_slots
            .iter()
            .find(|s| &s.slot_id == factor_slot_id)
            .ok_or(VaultError::Crypto(CryptoError::SlotNotFound))?;
        let m = unwrap_factor_slot(&self.header.vault_uuid, factor_slot, raw_factor_output)?;

        let had_recovery = old_slots.iter().any(|s| s.slot_type == SlotType::Recovery);
        let new_vk = random_secret_key()?;
        let pw_slot_id = random_bytes::<16>()?;
        let mut new_slots = vec![create_password_slot_tier2(
            &self.header.vault_uuid,
            pw_slot_id,
            new_password,
            new_params,
            &m,
            &new_vk,
        )?];
        // Retain all existing second-factor slots (they wrap `M`, which stays valid).
        for slot in old_slots {
            if matches!(
                slot.slot_type,
                SlotType::Keyfile | SlotType::Fido2HmacSecret | SlotType::YubiKeyHmacSha1
            ) {
                new_slots.push(slot);
            }
        }

        let new_rec = if had_recovery {
            let rec_key = generate_recovery_key()?;
            let rec_slot_id = random_bytes::<16>()?;
            new_slots.push(create_recovery_slot(
                &self.header.vault_uuid,
                rec_slot_id,
                "recovery",
                &rec_key,
                &new_vk,
            )?);
            Some(encode_recovery_key(&rec_key)?)
        } else {
            None
        };

        self.execute_vk_rotation(self.header.clone(), new_vk, &new_slots)?;
        Ok(new_rec)
    }

    /// Add a backup second-factor slot to a Tier 2 vault by verifying an existing factor
    /// to unwrap `M` and wrapping `M` for the new factor.
    pub fn add_factor_slot(
        &mut self,
        existing_slot_id: &SlotId,
        existing_raw_factor: &[u8],
        new_factor: &InitialFactor<'_>,
    ) -> Result<SlotId> {
        if self.header.tier != Tier::Tier2 {
            return Err(VaultError::InvalidOperation(
                "add_factor_slot requires a tier 2 vault",
            ));
        }

        let mut slots = read_keyslots(&self.conn)?;
        let existing = slots
            .iter()
            .find(|s| &s.slot_id == existing_slot_id)
            .ok_or(VaultError::Crypto(CryptoError::SlotNotFound))?;
        let m = unwrap_factor_slot(&self.header.vault_uuid, existing, existing_raw_factor)?;

        let new_slot_id = random_bytes::<16>()?;
        let new_slot = create_factor_slot(
            &self.header.vault_uuid,
            new_slot_id,
            new_factor.slot_type,
            new_factor.label.clone(),
            new_factor.credential_id.clone(),
            new_factor.rp_id.clone(),
            new_factor.challenge,
            new_factor.raw_factor_output,
            &m,
        )?;
        slots.push(new_slot);

        self.commit_header_and_slots(&self.header.clone(), &slots)?;
        Ok(new_slot_id)
    }

    /// Upgrade a Tier 1 vault to Tier 2 (`spec/format.md §8.3`):
    ///
    /// Generates a fresh `VK` and `M`, re-wraps every item/history `DEK` and `meta` without
    /// re-encrypting item ciphertexts or blobs, replaces keyslots, and runs `VACUUM`.
    pub fn upgrade_tier1_to_tier2(
        &mut self,
        password: &[u8],
        new_params: KdfParams,
        factors: &[InitialFactor<'_>],
        with_recovery: bool,
    ) -> Result<Option<Zeroizing<String>>> {
        if self.header.tier != Tier::Tier1 {
            return Err(VaultError::InvalidOperation(
                "upgrade_tier1_to_tier2 requires a tier 1 vault",
            ));
        }
        if factors.is_empty() {
            return Err(VaultError::Crypto(CryptoError::InvalidKeyslot(
                "tier 2 upgrade requires at least one second factor",
            )));
        }

        let new_vk = random_secret_key()?;
        let new_m = random_secret_key()?;
        let new_header = HeaderMeta::new(self.header.vault_uuid, Tier::Tier2);

        let pw_slot_id = random_bytes::<16>()?;
        let mut new_slots = vec![create_password_slot_tier2(
            &self.header.vault_uuid,
            pw_slot_id,
            password,
            new_params,
            &new_m,
            &new_vk,
        )?];

        for factor in factors {
            let slot_id = random_bytes::<16>()?;
            new_slots.push(create_factor_slot(
                &self.header.vault_uuid,
                slot_id,
                factor.slot_type,
                factor.label.clone(),
                factor.credential_id.clone(),
                factor.rp_id.clone(),
                factor.challenge,
                factor.raw_factor_output,
                &new_m,
            )?);
        }

        let rec_str = if with_recovery {
            let rec_key = generate_recovery_key()?;
            let rec_slot_id = random_bytes::<16>()?;
            new_slots.push(create_recovery_slot(
                &self.header.vault_uuid,
                rec_slot_id,
                "recovery",
                &rec_key,
                &new_vk,
            )?);
            Some(encode_recovery_key(&rec_key)?)
        } else {
            None
        };

        self.execute_vk_rotation(new_header, new_vk, &new_slots)?;
        Ok(rec_str)
    }

    /// Revoke a Tier 2 factor slot, generating fresh `M` and `VK`, re-wrapping all retained
    /// factor slots, password slot, optional recovery slot, and every item/history `DEK`,
    /// followed by `VACUUM`.
    pub fn revoke_factor_slot(
        &mut self,
        revoke_slot_id: &SlotId,
        password: &[u8],
        new_params: KdfParams,
        retained_factors: &[RetainedFactor<'_>],
        with_recovery: bool,
    ) -> Result<Option<Zeroizing<String>>> {
        if self.header.tier != Tier::Tier2 {
            return Err(VaultError::InvalidOperation(
                "revoke_factor_slot requires a tier 2 vault",
            ));
        }

        let existing_slots = read_keyslots(&self.conn)?;
        let target = existing_slots
            .iter()
            .find(|s| &s.slot_id == revoke_slot_id)
            .ok_or(VaultError::Crypto(CryptoError::SlotNotFound))?;
        if !matches!(
            target.slot_type,
            SlotType::Fido2HmacSecret | SlotType::YubiKeyHmacSha1 | SlotType::Keyfile
        ) {
            return Err(VaultError::InvalidOperation(
                "slot is not a second-factor slot",
            ));
        }

        let remaining_existing: Vec<&KeyslotRecord> = existing_slots
            .iter()
            .filter(|s| {
                &s.slot_id != revoke_slot_id
                    && matches!(
                        s.slot_type,
                        SlotType::Fido2HmacSecret | SlotType::YubiKeyHmacSha1 | SlotType::Keyfile
                    )
            })
            .collect();
        if remaining_existing.is_empty() {
            return Err(VaultError::InvalidOperation(
                "cannot revoke the last remaining second-factor slot",
            ));
        }
        if retained_factors.len() != remaining_existing.len() {
            return Err(VaultError::InvalidOperation(
                "must provide factor outputs for every retained second-factor slot",
            ));
        }

        let new_vk = random_secret_key()?;
        let new_m = random_secret_key()?;
        let pw_slot_id = random_bytes::<16>()?;
        let mut new_slots = vec![create_password_slot_tier2(
            &self.header.vault_uuid,
            pw_slot_id,
            password,
            new_params,
            &new_m,
            &new_vk,
        )?];

        for old_slot in remaining_existing {
            let supplied = retained_factors
                .iter()
                .find(|r| r.slot_id == old_slot.slot_id)
                .ok_or(VaultError::InvalidOperation(
                    "missing retained factor input for an active slot",
                ))?;
            // Verify retained factor output unwraps its existing slot before re-wrapping `new_m`,
            // preventing permanent lockout from a mismatched keyfile or hardware token (C5).
            if supplied.new_challenge.is_none() {
                unwrap_factor_slot(
                    &self.header.vault_uuid,
                    old_slot,
                    supplied.raw_factor_output,
                )?;
            }
            let challenge = match old_slot.slot_type {
                SlotType::Keyfile => {
                    if supplied.new_challenge.is_some() {
                        return Err(VaultError::Crypto(CryptoError::InvalidKeyslot(
                            "keyfile slot cannot set challenge",
                        )));
                    }
                    None
                }
                SlotType::Fido2HmacSecret | SlotType::YubiKeyHmacSha1 => {
                    supplied.new_challenge.or(old_slot.challenge)
                }
                _ => unreachable!(),
            };
            new_slots.push(create_factor_slot(
                &self.header.vault_uuid,
                old_slot.slot_id,
                old_slot.slot_type,
                old_slot.label.clone(),
                old_slot.credential_id.clone(),
                old_slot.rp_id.clone(),
                challenge,
                supplied.raw_factor_output,
                &new_m,
            )?);
        }

        let rec_str = if with_recovery {
            let rec_key = generate_recovery_key()?;
            let rec_slot_id = random_bytes::<16>()?;
            new_slots.push(create_recovery_slot(
                &self.header.vault_uuid,
                rec_slot_id,
                "recovery",
                &rec_key,
                &new_vk,
            )?);
            Some(encode_recovery_key(&rec_key)?)
        } else {
            None
        };

        self.execute_vk_rotation(self.header.clone(), new_vk, &new_slots)?;
        Ok(rec_str)
    }

    /// Rotate `VK` on a Tier 1 vault (e.g., after emergency recovery or suspected recovery
    /// key exposure), re-wrapping all `DEK`s and `meta` without re-encrypting item payloads.
    pub fn rotate_vault_key_tier1(
        &mut self,
        new_password: &[u8],
        new_params: KdfParams,
        with_recovery: bool,
    ) -> Result<Option<Zeroizing<String>>> {
        if self.header.tier != Tier::Tier1 {
            return Err(VaultError::InvalidOperation(
                "rotate_vault_key_tier1 requires a tier 1 vault",
            ));
        }

        let new_vk = random_secret_key()?;
        let pw_slot_id = random_bytes::<16>()?;
        let mut new_slots = vec![create_password_slot_tier1(
            &self.header.vault_uuid,
            pw_slot_id,
            new_password,
            new_params,
            &new_vk,
        )?];

        let rec_str = if with_recovery {
            let rec_key = generate_recovery_key()?;
            let rec_slot_id = random_bytes::<16>()?;
            new_slots.push(create_recovery_slot(
                &self.header.vault_uuid,
                rec_slot_id,
                "recovery",
                &rec_key,
                &new_vk,
            )?);
            Some(encode_recovery_key(&rec_key)?)
        } else {
            None
        };

        self.execute_vk_rotation(self.header.clone(), new_vk, &new_slots)?;
        Ok(rec_str)
    }

    fn commit_header_and_slots(
        &mut self,
        header: &HeaderMeta,
        slots: &[KeyslotRecord],
    ) -> Result<()> {
        let header_mac = compute_header_mac(&self.unlocked.subkeys.k_mac, header, slots)?;
        self.verify_pre_write_integrity()?;
        let tx = self.conn.transaction()?;
        replace_header_and_slots(&tx, header, &header_mac, slots)?;
        tx.commit()?;
        self.header = header.clone();
        Ok(())
    }

    fn execute_vk_rotation(
        &mut self,
        new_header: HeaderMeta,
        new_vk: SecretKey,
        new_slots: &[KeyslotRecord],
    ) -> Result<()> {
        let current_meta: VaultMeta = self.read_meta()?;
        let new_subkeys = derive_vault_subkeys(&new_header.vault_uuid, &new_vk);
        let new_header_mac = compute_header_mac(&new_subkeys.k_mac, &new_header, new_slots)?;
        let next_ver = self.next_version_counter()?;

        self.verify_pre_write_integrity()?;
        let tx = self.conn.transaction()?;

        // 1. Re-wrap every item DEK in `items` without touching ciphertext or blobs
        rewrap_items_table(
            &tx,
            &self.header.vault_uuid,
            &self.unlocked.subkeys.k_item,
            &new_subkeys.k_item,
        )?;

        // 2. Re-wrap every archived DEK in `history`
        rewrap_history_table(
            &tx,
            &self.header.vault_uuid,
            &self.unlocked.subkeys.k_item,
            &new_subkeys.k_item,
        )?;

        // 3. Re-encrypt `meta` under `K_meta_new`
        let old_meta_rev: i64 =
            tx.query_row("SELECT revision FROM meta WHERE id = 1", [], |r| r.get(0))?;
        let new_meta_rev = u64::try_from(old_meta_rev)
            .map_err(|_| VaultError::InvalidFormat("negative meta revision"))?
            .checked_add(1)
            .ok_or(VaultError::InvalidFormat("meta revision overflow"))?;
        write_encrypted_meta(
            &tx,
            &new_header.vault_uuid,
            &new_subkeys.k_meta,
            new_meta_rev,
            &current_meta,
        )?;

        // 4. Replace header & keyslots
        replace_header_and_slots(&tx, &new_header, &new_header_mac, new_slots)?;

        // 5. Recompute manifest under `K_mac_new`
        let manifest = write_manifest(&tx, &new_subkeys.k_mac, &new_header.vault_uuid, next_ver)?;
        tx.commit()?;

        // 6. Swap in-memory keys (old VK & subkeys drop and zeroize immediately)
        self.header = new_header;
        self.unlocked = UnlockedVaultKey {
            vk: new_vk,
            subkeys: new_subkeys,
        };
        self.record_manifest(&manifest);

        // 7. Scrub old slots and old wrapped DEKs from SQLite freelist
        self.conn.execute_batch("VACUUM;")?;
        Ok(())
    }
}

fn replace_header_and_slots(
    tx: &Transaction<'_>,
    header: &HeaderMeta,
    header_mac: &[u8; 32],
    slots: &[KeyslotRecord],
) -> Result<()> {
    tx.execute(
        "UPDATE header SET tier = ?1, header_mac = ?2 WHERE id = 1",
        rusqlite::params![i64::from(header.tier as u8), header_mac.as_slice()],
    )?;
    tx.execute("DELETE FROM keyslots", [])?;
    for slot in slots {
        insert_keyslot(tx, slot)?;
    }
    Ok(())
}

fn rewrap_items_table(
    tx: &Transaction<'_>,
    vault_uuid: &[u8; 16],
    old_k_item: &SecretKey,
    new_k_item: &SecretKey,
) -> Result<()> {
    struct ItemRewrapRow {
        item_uuid: [u8; 16],
        origin_vault_uuid: [u8; 16],
        revision: u64,
        base_revision: u64,
        item_type: u16,
        is_deleted: bool,
        wrapped_ik: [u8; WRAPPED_KEY_LEN],
        nonce: [u8; NONCE_LEN],
        commit_tag: [u8; COMMIT_LEN],
        ciphertext: Vec<u8>,
    }

    let mut rows_to_update = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT item_uuid, origin_vault_uuid, revision, base_revision, item_type,
                    is_deleted, wrapped_item_key, nonce, commit_tag, ciphertext
             FROM items",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            rows_to_update.push(ItemRewrapRow {
                item_uuid: r
                    .get::<_, Vec<u8>>(0)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("item_uuid"))?,
                origin_vault_uuid: r
                    .get::<_, Vec<u8>>(1)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("origin_vault_uuid"))?,
                revision: u64::try_from(r.get::<_, i64>(2)?)
                    .map_err(|_| VaultError::IntegrityMismatch("revision"))?,
                base_revision: u64::try_from(r.get::<_, i64>(3)?)
                    .map_err(|_| VaultError::IntegrityMismatch("base_revision"))?,
                item_type: u16::try_from(r.get::<_, i64>(4)?)
                    .map_err(|_| VaultError::IntegrityMismatch("item_type"))?,
                is_deleted: r.get::<_, i64>(5)? == 1,
                wrapped_ik: r
                    .get::<_, Vec<u8>>(6)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("wrapped_item_key"))?,
                nonce: r
                    .get::<_, Vec<u8>>(7)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("nonce"))?,
                commit_tag: r
                    .get::<_, Vec<u8>>(8)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("commit_tag"))?,
                ciphertext: r.get(9)?,
            });
        }
    }

    for row in rows_to_update {
        let aad = aad_wrap_dek(
            vault_uuid,
            &row.origin_vault_uuid,
            &row.item_uuid,
            row.revision,
            "items",
        )?;
        let dek = unwrap_key(old_k_item, &aad, &row.wrapped_ik)?;
        let new_wrapped = wrap_key(new_k_item, &aad, &dek)?;
        let new_digest = compute_item_row_digest(&ItemRowFields {
            item_uuid: &row.item_uuid,
            origin_vault_uuid: &row.origin_vault_uuid,
            revision: row.revision,
            base_revision: row.base_revision,
            item_type: row.item_type,
            is_deleted: row.is_deleted,
            wrapped_item_key: &new_wrapped,
            nonce: &row.nonce,
            commit_tag: &row.commit_tag,
            ciphertext: &row.ciphertext,
        })?;
        tx.execute(
            "UPDATE items SET wrapped_item_key = ?1, row_digest = ?2 WHERE item_uuid = ?3",
            rusqlite::params![
                new_wrapped.as_slice(),
                new_digest.as_slice(),
                row.item_uuid.as_slice(),
            ],
        )?;
    }

    Ok(())
}

fn rewrap_history_table(
    tx: &Transaction<'_>,
    vault_uuid: &[u8; 16],
    old_k_item: &SecretKey,
    new_k_item: &SecretKey,
) -> Result<()> {
    struct HistRewrapRow {
        item_uuid: [u8; 16],
        revision: u64,
        origin_vault_uuid: [u8; 16],
        item_type: u16,
        is_deleted: bool,
        wrapped_ik: [u8; WRAPPED_KEY_LEN],
        nonce: [u8; NONCE_LEN],
        commit_tag: [u8; COMMIT_LEN],
        ciphertext: Vec<u8>,
    }

    let mut rows_to_update = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT item_uuid, revision, origin_vault_uuid, item_type, is_deleted,
                    wrapped_item_key, nonce, commit_tag, ciphertext
             FROM history",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            rows_to_update.push(HistRewrapRow {
                item_uuid: r
                    .get::<_, Vec<u8>>(0)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("history item_uuid"))?,
                revision: u64::try_from(r.get::<_, i64>(1)?)
                    .map_err(|_| VaultError::IntegrityMismatch("history revision"))?,
                origin_vault_uuid: r
                    .get::<_, Vec<u8>>(2)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("history origin_vault_uuid"))?,
                item_type: u16::try_from(r.get::<_, i64>(3)?)
                    .map_err(|_| VaultError::IntegrityMismatch("history item_type"))?,
                is_deleted: r.get::<_, i64>(4)? == 1,
                wrapped_ik: r
                    .get::<_, Vec<u8>>(5)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("history wrapped_item_key"))?,
                nonce: r
                    .get::<_, Vec<u8>>(6)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("history nonce"))?,
                commit_tag: r
                    .get::<_, Vec<u8>>(7)?
                    .try_into()
                    .map_err(|_| VaultError::IntegrityMismatch("history commit_tag"))?,
                ciphertext: r.get(8)?,
            });
        }
    }

    for row in rows_to_update {
        let aad = aad_wrap_dek(
            vault_uuid,
            &row.origin_vault_uuid,
            &row.item_uuid,
            row.revision,
            "history",
        )?;
        let dek = unwrap_key(old_k_item, &aad, &row.wrapped_ik)?;
        let new_wrapped = wrap_key(new_k_item, &aad, &dek)?;
        let new_digest = compute_history_row_digest(&HistoryRowFields {
            item_uuid: &row.item_uuid,
            revision: row.revision,
            origin_vault_uuid: &row.origin_vault_uuid,
            item_type: row.item_type,
            is_deleted: row.is_deleted,
            wrapped_item_key: &new_wrapped,
            nonce: &row.nonce,
            commit_tag: &row.commit_tag,
            ciphertext: &row.ciphertext,
        })?;
        tx.execute(
            "UPDATE history SET wrapped_item_key = ?1, row_digest = ?2
             WHERE item_uuid = ?3 AND revision = ?4",
            rusqlite::params![
                new_wrapped.as_slice(),
                new_digest.as_slice(),
                row.item_uuid.as_slice(),
                i64::try_from(row.revision)
                    .map_err(|_| VaultError::InvalidFormat("history revision overflow"))?,
            ],
        )?;
    }

    Ok(())
}
