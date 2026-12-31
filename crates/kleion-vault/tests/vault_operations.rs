use ciborium::Value;
use kleion_crypto::{
    BLOB_CHUNK_SIZE, CryptoError, KdfParams, SlotType, Tier,
    keyslot::{generate_keyfile, parse_keyfile},
    random_bytes,
};
use kleion_vault::{
    InitialFactor, Vault, VaultError, VaultMeta,
    item::{CustomField, ItemPayload, SecretFieldValue},
    rotation::RetainedFactor,
};
use rusqlite::Connection;
use tempfile::tempdir;

#[test]
fn item_crud_unknown_fields_history_tombstone_and_purge() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("items.kleion");
    let meta = VaultMeta::new("ItemsTest", 1_700_000_000_000);
    let (mut vault, _) =
        Vault::create_tier1(&path, b"pw", KdfParams::minimum(), &meta, false).unwrap();

    // Create item with sensitive fields, custom fields, and unknown future CBOR fields
    let mut payload = ItemPayload::new("GitHub", 1_700_000_000_001);
    payload.tags = vec!["dev".into(), "work".into()];
    payload
        .fields
        .insert("username".into(), SecretFieldValue::text("applek"));
    payload
        .fields
        .insert("password".into(), SecretFieldValue::text("s3cr3t-v1"));
    payload.custom.push(CustomField {
        name: "recovery-pin".into(),
        kind: "hidden".into(),
        value: SecretFieldValue::text("948271"),
    });
    payload.unknown_fields.push((
        Value::Text("x_future_v2_flag".into()),
        Value::Array(vec![Value::Integer(42.into()), Value::Bool(true)]),
    ));

    let item_uuid = vault.create_item(&payload).unwrap();
    let got = vault.get_item(&item_uuid).unwrap();
    assert_eq!(got.revision, 1);
    assert!(!got.is_deleted);
    assert_eq!(got.payload.as_ref().unwrap(), &payload);

    // Update 3 times with max_history = 2
    for rev in 2u64..=4 {
        let mut p = payload.clone();
        p.updated_at = 1_700_000_000_000 + rev;
        p.fields.insert(
            "password".into(),
            SecretFieldValue::text(format!("s3cr3t-v{rev}")),
        );
        let new_rev = vault.update_item(&item_uuid, &p, Some(2)).unwrap();
        assert_eq!(new_rev, rev);
    }

    let latest = vault.get_item(&item_uuid).unwrap();
    assert_eq!(latest.revision, 4);
    assert_eq!(
        latest.payload.as_ref().unwrap().fields.get("password"),
        Some(&SecretFieldValue::text("s3cr3t-v4"))
    );
    // Unknown fields survived all updates
    assert_eq!(
        latest.payload.as_ref().unwrap().unknown_fields,
        payload.unknown_fields
    );

    // Only newest 2 archived revisions (3 and 2) kept
    let history = vault.get_item_history(&item_uuid).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].revision, 3);
    assert_eq!(history[1].revision, 2);
    assert_eq!(
        history[0].payload.as_ref().unwrap().fields.get("password"),
        Some(&SecretFieldValue::text("s3cr3t-v3"))
    );

    // Logical delete writes tombstone and archives revision 4
    let del_rev = vault
        .delete_item(&item_uuid, 1_700_000_999_000, Some(5))
        .unwrap();
    assert_eq!(del_rev, 5);
    assert_eq!(vault.list_items(false).unwrap().len(), 0);
    assert_eq!(vault.list_items(true).unwrap().len(), 1);

    let tomb = vault.get_item(&item_uuid).unwrap();
    assert!(tomb.is_deleted);
    assert!(tomb.payload.is_none());
    assert_eq!(tomb.deleted_at, Some(1_700_000_999_000));

    // Reopen verifies full manifest across items + history + tombstone
    drop(vault);
    let mut reopened = Vault::open_tier1(&path, b"pw").unwrap();
    assert_eq!(reopened.get_item_history(&item_uuid).unwrap().len(), 3);

    // Physical purge removes tombstone and its history
    assert_eq!(reopened.purge_deleted().unwrap(), 1);
    assert!(matches!(
        reopened.get_item(&item_uuid),
        Err(VaultError::NotFound)
    ));
    assert!(reopened.get_item_history(&item_uuid).unwrap().is_empty());
    reopened.verify_integrity().unwrap();
}

#[test]
fn blob_chunked_storage_boundaries_and_item_link() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("blobs.kleion");
    let meta = VaultMeta::new("BlobsTest", 1_700_000_000_000);
    let (mut vault, _) =
        Vault::create_tier1(&path, b"pw", KdfParams::minimum(), &meta, false).unwrap();

    // 0-byte, exact 64 KiB, and 150,000-byte (3 chunks) attachments
    let empty_ref = vault.put_blob("empty.txt", "text/plain", &[]).unwrap();
    assert_eq!(empty_ref.chunk_count, 1);
    assert_eq!(vault.get_blob(&empty_ref).unwrap().as_slice(), b"");

    let exact_data = vec![0x41u8; BLOB_CHUNK_SIZE];
    let exact_ref = vault
        .put_blob("exact64k.bin", "application/octet-stream", &exact_data)
        .unwrap();
    assert_eq!(exact_ref.chunk_count, 1);
    assert_eq!(
        vault.get_blob(&exact_ref).unwrap().as_slice(),
        exact_data.as_slice()
    );

    let multi_data: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
    let multi_ref = vault
        .put_blob("ssh-backup.tar", "application/x-tar", &multi_data)
        .unwrap();
    assert_eq!(multi_ref.chunk_count, 3);
    assert_eq!(
        vault.get_blob(&multi_ref).unwrap().as_slice(),
        multi_data.as_slice()
    );

    // Embed AttachmentRef into an item and reopen vault
    let mut item = ItemPayload::new("Prod Bastion", 1_700_000_000_001);
    item.attachments.push(multi_ref.clone());
    let item_id = vault.create_item(&item).unwrap();
    drop(vault);

    let mut reopened = Vault::open_tier1(&path, b"pw").unwrap();
    let loaded_item = reopened.get_item(&item_id).unwrap();
    let att = &loaded_item.payload.unwrap().attachments[0];
    assert_eq!(
        reopened.get_blob(att).unwrap().as_slice(),
        multi_data.as_slice()
    );

    // Delete blob updates manifest cleanly
    assert_eq!(reopened.delete_blob(&exact_ref.blob_uuid).unwrap(), 1);
    assert!(matches!(
        reopened.get_blob(&exact_ref),
        Err(VaultError::NotFound)
    ));
    reopened.verify_integrity().unwrap();
}

#[test]
fn upgrade_tier1_to_tier2_and_revoke_factor_rotates_vk_without_reencrypting_body() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("rotate.kleion");
    let meta = VaultMeta::new("RotationVault", 1_700_000_000_000);
    let (mut vault, _) =
        Vault::create_tier1(&path, b"pw1", KdfParams::minimum(), &meta, true).unwrap();

    // Populate item + history + blob before upgrade
    let blob_data = vec![0x77u8; 70_000];
    let blob_ref = vault
        .put_blob("cert.pem", "application/x-pem-file", &blob_data)
        .unwrap();
    let mut p1 = ItemPayload::new("Bank", 1_700_000_000_001);
    p1.fields
        .insert("password".into(), SecretFieldValue::text("bank-pass-1"));
    p1.attachments.push(blob_ref.clone());
    let item_id = vault.create_item(&p1).unwrap();

    let mut p2 = p1.clone();
    p2.fields
        .insert("password".into(), SecretFieldValue::text("bank-pass-2"));
    vault.update_item(&item_id, &p2, Some(5)).unwrap();

    // Snapshot raw ciphertext & wrapped_item_key before VK rotation (drop first due to EXCLUSIVE lock)
    drop(vault);
    let (ct_before, wrapped_before): (Vec<u8>, Vec<u8>) = {
        let raw = Connection::open(&path).unwrap();
        raw.query_row(
            "SELECT ciphertext, wrapped_item_key FROM items WHERE item_uuid = ?1",
            [item_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    let mut vault = Vault::open_tier1(&path, b"pw1").unwrap();

    // Upgrade Tier 1 -> Tier 2 with a keyfile
    let kf1_bytes = generate_keyfile().unwrap();
    let kf1_raw = parse_keyfile(kf1_bytes.as_ref()).unwrap();
    let f1 = InitialFactor {
        slot_type: SlotType::Keyfile,
        label: "usb-primary".into(),
        credential_id: None,
        rp_id: None,
        challenge: None,
        raw_factor_output: kf1_raw.as_ref(),
    };
    let rec_after_upgrade = vault
        .upgrade_tier1_to_tier2(b"pw2", KdfParams::minimum(), &[f1], true)
        .unwrap()
        .unwrap();
    assert_eq!(vault.header().tier, Tier::Tier2);

    // Verify ciphertext body was NOT rewritten while wrapped_item_key WAS rotated
    drop(vault);
    let (ct_after, wrapped_after): (Vec<u8>, Vec<u8>) = {
        let raw = Connection::open(&path).unwrap();
        raw.query_row(
            "SELECT ciphertext, wrapped_item_key FROM items WHERE item_uuid = ?1",
            [item_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    let mut vault = Vault::open_tier2_with_keyfile(&path, b"pw2", kf1_bytes.as_ref()).unwrap();
    assert_eq!(
        ct_before, ct_after,
        "item body ciphertext must stay untouched"
    );
    assert_ne!(
        wrapped_before, wrapped_after,
        "wrapped_item_key must rotate with new VK"
    );

    // Add a backup FIDO2 hardware slot, then change master password
    let kf1_slot_id = vault
        .keyslots()
        .unwrap()
        .into_iter()
        .find(|s| s.slot_type == SlotType::Keyfile)
        .unwrap()
        .slot_id;
    let hw_challenge = random_bytes::<32>().unwrap();
    let hw_raw = [0x91u8; 32];
    let hw_factor = InitialFactor {
        slot_type: SlotType::Fido2HmacSecret,
        label: "yubikey-backup".into(),
        credential_id: Some(vec![1, 2, 3, 4]),
        rp_id: Some("kleion.local".into()),
        challenge: Some(hw_challenge),
        raw_factor_output: &hw_raw,
    };
    let hw_slot_id = vault
        .add_factor_slot(&kf1_slot_id, kf1_raw.as_ref(), &hw_factor)
        .unwrap();

    let rec_after_pw_change = vault
        .change_password_tier2(b"pw3", KdfParams::minimum(), &kf1_slot_id, kf1_raw.as_ref())
        .unwrap();
    assert!(
        rec_after_pw_change.is_some(),
        "C3: changing password on a vault with recovery slot must rotate VK and issue a new recovery key"
    );
    assert_ne!(
        rec_after_pw_change.as_deref().map(String::as_str),
        Some(rec_after_upgrade.as_str())
    );

    // Revoke keyfile slot while retaining FIDO2 slot (rotates M and VK)
    let hw_new_challenge = random_bytes::<32>().unwrap();
    let hw_new_raw = [0x92u8; 32];
    vault
        .revoke_factor_slot(
            &kf1_slot_id,
            b"pw3",
            KdfParams::minimum(),
            &[RetainedFactor {
                slot_id: hw_slot_id,
                new_challenge: Some(hw_new_challenge),
                raw_factor_output: &hw_new_raw,
            }],
            false,
        )
        .unwrap();

    // Cannot revoke the last remaining factor slot
    assert!(matches!(
        vault.revoke_factor_slot(&hw_slot_id, b"pw3", KdfParams::minimum(), &[], false,),
        Err(VaultError::InvalidOperation(_))
    ));
    drop(vault);

    // Old Tier 1 unlock, revoked keyfile, and old recovery key all fail
    assert!(Vault::open_tier1(&path, b"pw1").is_err());
    assert!(Vault::open_tier2_with_keyfile(&path, b"pw3", kf1_bytes.as_ref()).is_err());
    assert!(Vault::open_recovery(&path, &rec_after_upgrade).is_err());

    // Retained FIDO2 slot unlocks and reads item + history + blob intact
    let reopened = Vault::open_tier2(&path, b"pw3", &hw_slot_id, &hw_new_raw).unwrap();
    let item = reopened.get_item(&item_id).unwrap();
    assert_eq!(
        item.payload.as_ref().unwrap().fields.get("password"),
        Some(&SecretFieldValue::text("bank-pass-2"))
    );
    let hist = reopened.get_item_history(&item_id).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(
        hist[0].payload.as_ref().unwrap().fields.get("password"),
        Some(&SecretFieldValue::text("bank-pass-1"))
    );
    assert_eq!(
        reopened.get_blob(&blob_ref).unwrap().as_slice(),
        blob_data.as_slice()
    );
}

#[test]
fn n11_n12_n13_attacks_and_invalid_files() {
    let dir = tempdir().unwrap();

    // Invalid KdfParams must NOT leave a stray file on disk
    let bad_kdf_path = dir.path().join("never_created.kleion");
    let weak = KdfParams {
        m_cost: 1024,
        t_cost: 1,
        p_cost: 1,
    };
    assert!(matches!(
        Vault::create_tier1(&bad_kdf_path, b"pw", weak, &VaultMeta::new("X", 1), false),
        Err(VaultError::Crypto(CryptoError::KdfParamTooWeak(_)))
    ));
    assert!(!bad_kdf_path.exists());

    // Plain SQLite database without Kleion application_id rejected
    let foreign_db = dir.path().join("foreign.sqlite");
    {
        let conn = Connection::open(&foreign_db).unwrap();
        conn.execute("CREATE TABLE t (id INTEGER)", []).unwrap();
    }
    assert!(matches!(
        Vault::open_tier1(&foreign_db, b"pw"),
        Err(VaultError::InvalidFormat(_))
    ));

    // Create populated vault for N-11, N-12, N-13 tampering
    let path = dir.path().join("attack.kleion");
    let (mut vault, _) = Vault::create_tier1(
        &path,
        b"pw",
        KdfParams::minimum(),
        &VaultMeta::new("A", 1),
        false,
    )
    .unwrap();
    let blob_ref = vault
        .put_blob(
            "doc.bin",
            "application/octet-stream",
            &vec![0x55u8; 140_000],
        )
        .unwrap();
    let p1 = ItemPayload::new("Note 1", 1);
    let item_id = vault.create_item(&p1).unwrap();
    let p2 = ItemPayload::new("Note 2", 2);
    vault.update_item(&item_id, &p2, Some(5)).unwrap();
    drop(vault);

    // N-13: tamper unencrypted column `items.base_revision` without updating row_digest
    let path_n13 = dir.path().join("attack_n13.kleion");
    std::fs::copy(&path, &path_n13).unwrap();
    {
        let conn = Connection::open(&path_n13).unwrap();
        conn.execute("UPDATE items SET base_revision = 999", [])
            .unwrap();
    }
    assert!(matches!(
        Vault::open_tier1(&path_n13, b"pw"),
        Err(VaultError::IntegrityMismatch(_))
    ));

    // N-12: physically delete history row -> open fails manifest root_hash check
    let path_n12_hist = dir.path().join("attack_n12_hist.kleion");
    std::fs::copy(&path, &path_n12_hist).unwrap();
    {
        let conn = Connection::open(&path_n12_hist).unwrap();
        conn.execute("DELETE FROM history", []).unwrap();
    }
    assert!(matches!(
        Vault::open_tier1(&path_n12_hist, b"pw"),
        Err(VaultError::IntegrityMismatch(_))
    ));

    // N-11 / N-12: while vault is open, EXCLUSIVE lock blocks external writes;
    // when closed and truncated offline, reopening rejects with IntegrityMismatch.
    let path_n11 = dir.path().join("attack_n11.kleion");
    std::fs::copy(&path, &path_n11).unwrap();
    let reopened = Vault::open_tier1(&path_n11, b"pw").unwrap();
    {
        let attacker = Connection::open(&path_n11).unwrap();
        let blocked = attacker.execute(
            "DELETE FROM blobs WHERE blob_uuid = ?1 AND chunk_index = 2",
            [blob_ref.blob_uuid.as_slice()],
        );
        assert!(
            blocked.is_err(),
            "EXCLUSIVE lock must block mid-session external writes"
        );
    }
    drop(reopened);
    {
        let attacker = Connection::open(&path_n11).unwrap();
        attacker
            .execute(
                "DELETE FROM blobs WHERE blob_uuid = ?1 AND chunk_index = 2",
                [blob_ref.blob_uuid.as_slice()],
            )
            .unwrap();
    }
    assert!(matches!(
        Vault::open_tier1(&path_n11, b"pw"),
        Err(VaultError::IntegrityMismatch(_))
    ));
}

#[test]
fn hardening_blob_gc_readonly_open_reserved_keys_and_cbor_depth() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("hardening.kleion");
    let (mut vault, rec) = Vault::create_tier1(
        &path,
        b"pw",
        KdfParams::minimum(),
        &VaultMeta::new("Hardening", 1),
        true,
    )
    .unwrap();
    let rec_str = rec.unwrap();

    // 1. Unknown field colliding with reserved top-level key ("title") must fail
    let mut bad_item = ItemPayload::new("Bad", 1);
    bad_item
        .unknown_fields
        .push((Value::Text("title".into()), Value::Text("dup".into())));
    assert!(matches!(
        vault.create_item(&bad_item),
        Err(VaultError::InvalidFormat(_))
    ));

    // 2. Orphaned blob GC preserves blobs referenced by current item OR history
    let active_blob = vault
        .put_blob("active.bin", "application/octet-stream", b"active")
        .unwrap();
    let hist_blob = vault
        .put_blob("hist.bin", "application/octet-stream", b"history")
        .unwrap();
    let orphan_blob = vault
        .put_blob("orphan.bin", "application/octet-stream", b"orphan")
        .unwrap();

    let mut item_v1 = ItemPayload::new("Doc", 1);
    item_v1.attachments.push(hist_blob.clone());
    let item_id = vault.create_item(&item_v1).unwrap();

    let mut item_v2 = ItemPayload::new("Doc v2", 2);
    item_v2.attachments.push(active_blob.clone());
    vault.update_item(&item_id, &item_v2, Some(5)).unwrap();

    // Only orphan_blob should be removed; active_blob and hist_blob must stay readable!
    assert_eq!(vault.gc_orphaned_blobs().unwrap(), 1);
    assert!(matches!(
        vault.get_blob(&orphan_blob),
        Err(VaultError::NotFound)
    ));
    assert_eq!(vault.get_blob(&active_blob).unwrap().as_slice(), b"active");
    assert_eq!(vault.get_blob(&hist_blob).unwrap().as_slice(), b"history");
    // Second GC pass finds 0 orphans
    assert_eq!(vault.gc_orphaned_blobs().unwrap(), 0);
    drop(vault);

    // 3. Read-only open works on read-only file and verifies full integrity
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&path, perms).unwrap();

    let ro = Vault::open_tier1_readonly(&path, b"pw").unwrap();
    assert_eq!(
        ro.get_item(&item_id).unwrap().payload.unwrap().title,
        "Doc v2"
    );
    assert_eq!(ro.get_blob(&active_blob).unwrap().as_slice(), b"active");
    drop(ro);

    let ro_rec = Vault::open_recovery_readonly(&path, &rec_str).unwrap();
    ro_rec.verify_integrity().unwrap();
    drop(ro_rec);

    // Restore write permission so tempdir cleanup succeeds on Windows
    let mut rw_perms = std::fs::metadata(&path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    rw_perms.set_readonly(false);
    std::fs::set_permissions(&path, rw_perms).unwrap();

    // 4. Custom KDF limits open succeeds with valid limits, rejects too-low max_m
    assert!(Vault::open_tier1_with_limits(&path, b"pw", 65_536, 5, 4).is_ok());
    assert!(matches!(
        Vault::open_tier1_with_limits(&path, b"pw", 16_384, 5, 4),
        Err(VaultError::Crypto(CryptoError::KdfParamExceedsLimit(_)))
    ));

    // 5. dCBOR nesting depth limit rejects overly deep structures
    let mut nested = Value::Integer(1.into());
    for _ in 0..40 {
        nested = Value::Array(vec![nested]);
    }
    assert!(matches!(
        kleion_crypto::aead::encode_dcbor(&nested),
        Err(CryptoError::CanonicalCbor(_))
    ));
}
