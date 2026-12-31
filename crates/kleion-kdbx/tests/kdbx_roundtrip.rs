use ciborium::Value;
use keepass::{
    Database, DatabaseKey,
    db::{Entry, Group, Value as KdbxValue},
};
use kleion_crypto::{KdfParams, random_bytes};
use kleion_kdbx::{
    ImportOptions, KdbxCredentials, KdbxError, export_kdbx_path, export_kdbx_writer,
    import_kdbx_path, import_kdbx_reader, import_kdbx_reader_with_options,
};
use kleion_vault::{
    FolderMeta, Vault, VaultMeta,
    item::{CustomField, ItemPayload, ItemType, SecretFieldValue},
};
use tempfile::tempdir;

#[test]
fn kdbx4_export_verify_and_lossless_reimport_roundtrip() {
    let dir = tempdir().unwrap();
    let src_path = dir.path().join("source.kleion");
    let dst_path = dir.path().join("reimported.kleion");
    let kdbx_path = dir.path().join("exported.kdbx");

    // 1. Build a rich source Kleion with nested folders, secrets, custom fields,
    //    Passkey, attachment, unknown CBOR field, history, and tombstone
    let work_id = random_bytes::<16>().unwrap();
    let infra_id = random_bytes::<16>().unwrap();
    let mut meta = VaultMeta::new("Kleion-中文库", 1_700_000_000_000);
    meta.folders.push(FolderMeta {
        folder_id: work_id,
        name: "Work".into(),
        parent_id: None,
    });
    meta.folders.push(FolderMeta {
        folder_id: infra_id,
        name: "Infra".into(),
        parent_id: Some(work_id),
    });

    let (mut src, _) =
        Vault::create_tier1(&src_path, b"src-pw", KdfParams::minimum(), &meta, false).unwrap();

    // Rich login in nested folder Work/Infra
    let blob_ref = src
        .put_blob("id_ed25519.pub", "text/plain", b"ssh-ed25519 AAAA...")
        .unwrap();
    let mut login = ItemPayload::new("生产服务器 🚀", 1_700_000_000_001);
    login.folder_id = Some(infra_id);
    login.tags = vec!["prod".into(), "linux".into()];
    login
        .fields
        .insert("username".into(), SecretFieldValue::text("admin"));
    login
        .fields
        .insert("password".into(), SecretFieldValue::text("P@ssw0rd!中文"));
    login.fields.insert(
        "url".into(),
        SecretFieldValue::text("https://prod.example.com"),
    );
    login
        .fields
        .insert("notes".into(), SecretFieldValue::text("Bastion host"));
    login.fields.insert(
        "totp_uri".into(),
        SecretFieldValue::text("otpauth://totp/Prod:admin?secret=JBSWY3DPEHPK3PXP"),
    );
    login.custom.push(CustomField {
        name: "PinCode".into(),
        kind: "hidden".into(),
        value: SecretFieldValue::text("654321"),
    });
    login.custom.push(CustomField {
        name: "PublicTag".into(),
        kind: "text".into(),
        value: SecretFieldValue::text("rack-04"),
    });
    login.attachments.push(blob_ref);
    login
        .unknown_fields
        .push((Value::Text("x_custom_v2".into()), Value::Integer(99.into())));

    let login_id = src.create_item(&login).unwrap();
    // Create one history revision
    let mut login_v2 = login.clone();
    login_v2
        .fields
        .insert("notes".into(), SecretFieldValue::text("Bastion host v2"));
    src.update_item(&login_id, &login_v2, Some(5)).unwrap();

    // Second entry with custom field
    let mut passkey = ItemPayload::new("GitHub Passkey", 1_700_000_000_002);
    passkey
        .fields
        .insert("rp_id".into(), SecretFieldValue::text("github.com"));
    src.create_item(&passkey).unwrap();

    // Tombstoned entry (skipped on export and reported)
    let dead = ItemPayload::new("Temp Note", 1_700_000_000_003);
    let dead_id = src.create_item(&dead).unwrap();
    src.delete_item(&dead_id, 1_700_000_000_010, Some(5))
        .unwrap();

    // 2. Export to KDBX4 file
    let kdbx_creds = KdbxCredentials::with_password("export-kdbx-pass");
    let export_report = export_kdbx_path(&src, &kdbx_path, &kdbx_creds, false).unwrap();

    assert_eq!(export_report.exported_items, 2);
    assert_eq!(export_report.exported_folders, 2);
    assert_eq!(export_report.skipped_tombstones, 1);

    // Every unrepresentable aspect must be explicitly reported
    let reasons: Vec<&str> = export_report
        .unrepresentable
        .iter()
        .map(|l| l.reason.as_str())
        .collect();
    assert!(reasons.iter().any(|r| r.contains("tombstone")));
    assert!(reasons.iter().any(|r| r.contains("historical revision")));
    assert!(reasons.iter().any(|r| r.contains("attachment")));
    assert!(reasons.iter().any(|r| r.contains("unknown CBOR")));

    // Refuses to overwrite existing file when overwrite = false
    assert!(matches!(
        export_kdbx_path(&src, &kdbx_path, &kdbx_creds, false),
        Err(KdbxError::Io(_))
    ));

    // 3. Independently verify KDBX4 with keepass crate directly
    {
        let mut f = std::fs::File::open(&kdbx_path).unwrap();
        let db =
            Database::open(&mut f, DatabaseKey::new().with_password("export-kdbx-pass")).unwrap();
        assert_eq!(db.meta.database_name.as_deref(), Some("Kleion-中文库"));
        let infra_group = db.root.group_by_path(&["Work", "Infra"]).unwrap();
        assert_eq!(infra_group.entries.len(), 1);
        assert_eq!(infra_group.entries[0].get_password(), Some("P@ssw0rd!中文"));
        assert_eq!(infra_group.entries[0].get("PinCode"), Some("654321"));
    }

    // 4. Import KDBX4 into a brand-new Kleion and verify lossless fields & folders
    let (mut dst, _) = Vault::create_tier1(
        &dst_path,
        b"dst-pw",
        KdfParams::minimum(),
        &VaultMeta::new("Fresh", 1_700_000_000_100),
        false,
    )
    .unwrap();

    // Wrong KDBX password fails cleanly without modifying dst
    assert!(matches!(
        import_kdbx_path(
            &mut dst,
            &kdbx_path,
            &KdbxCredentials::with_password("wrong")
        ),
        Err(KdbxError::Open(_))
    ));
    assert_eq!(dst.list_items(true).unwrap().len(), 0);

    let import_report = import_kdbx_path(&mut dst, &kdbx_path, &kdbx_creds).unwrap();
    assert_eq!(import_report.imported_items, 2);
    assert_eq!(import_report.imported_folders, 2);

    let dst_meta = dst.read_meta().unwrap();
    assert_eq!(dst_meta.folders.len(), 2);
    let dst_work = dst_meta.folders.iter().find(|f| f.name == "Work").unwrap();
    let dst_infra = dst_meta.folders.iter().find(|f| f.name == "Infra").unwrap();
    assert_eq!(dst_infra.parent_id, Some(dst_work.folder_id));

    let dst_items = dst.list_items(false).unwrap();
    assert_eq!(dst_items.len(), 2);

    let imported_login = dst_items
        .iter()
        .find_map(|i| i.payload.as_ref().filter(|p| p.title == "生产服务器 🚀"))
        .expect("imported login missing");
    assert_eq!(imported_login.folder_id, Some(dst_infra.folder_id));
    assert_eq!(
        imported_login.tags,
        vec!["prod".to_string(), "linux".to_string()]
    );
    assert_eq!(
        imported_login.fields.get("username"),
        Some(&SecretFieldValue::text("admin"))
    );
    assert_eq!(
        imported_login.fields.get("password"),
        Some(&SecretFieldValue::text("P@ssw0rd!中文"))
    );
    assert_eq!(
        imported_login.fields.get("notes"),
        Some(&SecretFieldValue::text("Bastion host v2"))
    );
    assert_eq!(
        imported_login.fields.get("totp_uri"),
        Some(&SecretFieldValue::text(
            "otpauth://totp/Prod:admin?secret=JBSWY3DPEHPK3PXP"
        ))
    );

    // Custom fields preserved verbatim (including hidden kind)
    let pin = imported_login
        .custom
        .iter()
        .find(|c| c.name == "PinCode")
        .unwrap();
    assert_eq!(pin.kind, "hidden");
    assert_eq!(pin.value, SecretFieldValue::text("654321"));

    let tag = imported_login
        .custom
        .iter()
        .find(|c| c.name == "PublicTag")
        .unwrap();
    assert_eq!(tag.kind, "text");
    assert_eq!(tag.value, SecretFieldValue::text("rack-04"));

    // Passkey's custom `rp_id` field survived roundtrip in custom fields
    let imported_pk = dst_items
        .iter()
        .find_map(|i| i.payload.as_ref().filter(|p| p.title == "GitHub Passkey"))
        .expect("imported passkey missing");
    assert!(
        imported_pk
            .custom
            .iter()
            .any(|c| c.name == "rp_id" && c.value == SecretFieldValue::text("github.com"))
    );

    dst.verify_integrity().unwrap();
}

#[test]
fn kdbx4_password_plus_keyfile_in_memory_roundtrip() {
    let dir = tempdir().unwrap();
    let src_path = dir.path().join("kf_src.kleion");
    let dst_path = dir.path().join("kf_dst.kleion");

    let (mut src, _) = Vault::create_tier1(
        &src_path,
        b"pw",
        KdfParams::minimum(),
        &VaultMeta::new("KFTest", 1),
        false,
    )
    .unwrap();
    let mut note = ItemPayload::new("Secret Note", 1);
    note.fields
        .insert("notes".into(), SecretFieldValue::text("classified"));
    src.create_item(&note).unwrap();

    let keyfile_bytes = vec![0x33u8; 32];
    let creds = KdbxCredentials::with_password_and_keyfile("kdbx-pw", keyfile_bytes.clone());

    let mut buf = Vec::new();
    let exp = export_kdbx_writer(&src, &mut buf, &creds).unwrap();
    assert_eq!(exp.exported_items, 1);

    let (mut dst, _) = Vault::create_tier1(
        &dst_path,
        b"pw",
        KdfParams::minimum(),
        &VaultMeta::new("Dst", 2),
        false,
    )
    .unwrap();
    let imp = import_kdbx_reader(&mut dst, &mut buf.as_slice(), &creds).unwrap();
    assert_eq!(imp.imported_items, 1);

    let items = dst.list_items(false).unwrap();
    let p = items[0].payload.as_ref().unwrap();
    assert_eq!(p.item_type, ItemType::Entry);
    assert_eq!(
        p.fields.get("notes"),
        Some(&SecretFieldValue::text("classified"))
    );
}

#[test]
fn kdbx_recycle_bin_skip_custom_collision_and_batch_import() {
    let dir = tempdir().unwrap();

    // 1. Verify custom field name collision ("Password") does not overwrite primary Password
    let col_path = dir.path().join("collision.kleion");
    let (mut src, _) = Vault::create_tier1(
        &col_path,
        b"pw",
        KdfParams::minimum(),
        &VaultMeta::new("Col", 1),
        false,
    )
    .unwrap();
    let mut item = ItemPayload::new("Portal", 1);
    item.fields
        .insert("password".into(), SecretFieldValue::text("real-primary-pw"));
    item.custom.push(CustomField {
        name: "Password".into(),
        kind: "hidden".into(),
        value: SecretFieldValue::text("secondary-custom-pw"),
    });
    src.create_item(&item).unwrap();

    let mut kdbx_buf = Vec::new();
    let creds = KdbxCredentials::with_password("kdbx-pw");
    let exp = export_kdbx_writer(&src, &mut kdbx_buf, &creds).unwrap();
    assert!(
        exp.unrepresentable
            .iter()
            .any(|l| l.reason.contains("renamed to \"custom_Password\""))
    );

    let db = Database::open(
        &mut kdbx_buf.as_slice(),
        DatabaseKey::new().with_password("kdbx-pw"),
    )
    .unwrap();
    assert_eq!(db.root.entries[0].get_password(), Some("real-primary-pw"));
    assert_eq!(
        db.root.entries[0].get("custom_Password"),
        Some("secondary-custom-pw")
    );

    // 2. Verify Recycle Bin skipping and 50-entry batch import in a single transaction
    let mut bulk_db = Database::new(Default::default());
    for i in 0..50usize {
        let mut e = Entry::new();
        e.fields
            .insert("Title".into(), KdbxValue::Unprotected(format!("Entry-{i}")));
        e.fields.insert(
            "Password".into(),
            KdbxValue::Protected(format!("pw-{i}").as_bytes().into()),
        );
        bulk_db.root.entries.push(e);
    }
    let mut trash = Group::new("Recycle Bin");
    let mut trashed = Entry::new();
    trashed
        .fields
        .insert("Title".into(), KdbxValue::Unprotected("Trashed".into()));
    trash.entries.push(trashed);
    bulk_db.meta.recyclebin_enabled = Some(true);
    bulk_db.meta.recyclebin_uuid = Some(trash.uuid);
    bulk_db.root.groups.push(trash);

    let mut bulk_bytes = Vec::new();
    bulk_db
        .save(&mut bulk_bytes, DatabaseKey::new().with_password("bulk"))
        .unwrap();

    let dst_skip_path = dir.path().join("bulk_skip.kleion");
    let (mut dst_skip, _) = Vault::create_tier1(
        &dst_skip_path,
        b"pw",
        KdfParams::minimum(),
        &VaultMeta::new("Bulk", 1),
        false,
    )
    .unwrap();
    let v_before = dst_skip.version_counter();
    let rep = import_kdbx_reader(
        &mut dst_skip,
        &mut bulk_bytes.as_slice(),
        &KdbxCredentials::with_password("bulk"),
    )
    .unwrap();
    assert_eq!(rep.imported_items, 50);
    assert_eq!(rep.skipped_recycle_bin_items, 1);
    // Single batch transaction bumped version_counter by exactly 1!
    assert_eq!(dst_skip.version_counter(), v_before + 1);
    dst_skip.verify_integrity().unwrap();

    // With skip_recycle_bin = false, all 51 entries are imported
    let dst_all_path = dir.path().join("bulk_all.kleion");
    let (mut dst_all, _) = Vault::create_tier1(
        &dst_all_path,
        b"pw",
        KdfParams::minimum(),
        &VaultMeta::new("BulkAll", 1),
        false,
    )
    .unwrap();
    let rep_all = import_kdbx_reader_with_options(
        &mut dst_all,
        &mut bulk_bytes.as_slice(),
        &KdbxCredentials::with_password("bulk"),
        ImportOptions {
            skip_recycle_bin: false,
            ..ImportOptions::default()
        },
    )
    .unwrap();
    assert_eq!(rep_all.imported_items, 51);
    assert_eq!(rep_all.skipped_recycle_bin_items, 0);
}
