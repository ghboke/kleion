//! Bidirectional mapping between KeePass (`keepass::Database`) and Kleion (`kleion-vault`).

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use keepass::db::{Database, Entry, Group, Value};
use kleion_vault::{
    FolderMeta, Vault,
    item::{CustomField, ItemPayload, SecretFieldValue},
};

use crate::{
    ExportLoss, ExportReport, ImportOptions, ImportReport, Result, StagedKdbxDatabase,
    StagedKdbxFolder, StagedKdbxItem,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn is_sensitive_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passphrase"
            | "secret"
            | "totp"
            | "totp_uri"
            | "totp_secret"
            | "private_key"
            | "token"
            | "api_key"
            | "cvv"
            | "pin"
            | "seed"
    ) || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
}

// ---------------------------------------------------------------------------
// Import: KDBX -> Kleion
// ---------------------------------------------------------------------------

pub(crate) fn import_database(
    vault: &mut Vault,
    db: &Database,
    options: ImportOptions,
) -> Result<ImportReport> {
    let mut report = ImportReport::default();
    let mut meta = vault.read_meta()?;
    let existing_folder_ids: HashMap<[u8; 16], ()> =
        meta.folders.iter().map(|f| (f.folder_id, ())).collect();

    let recycle_bin_uuid: Option<[u8; 16]> =
        if options.skip_recycle_bin && db.meta.recyclebin_enabled.unwrap_or(true) {
            db.meta.recyclebin_uuid.map(|u| *u.as_bytes())
        } else {
            None
        };

    let mut new_folders: Vec<FolderMeta> = Vec::new();
    let mut entries_to_import: Vec<(Option<[u8; 16]>, &Entry)> = Vec::new();

    // Collect direct root entries (no folder_id) and recursively walk child groups
    for entry in &db.root.entries {
        entries_to_import.push((None, entry));
    }
    for group in &db.root.groups {
        collect_group(
            group,
            None,
            recycle_bin_uuid,
            &existing_folder_ids,
            &mut new_folders,
            &mut entries_to_import,
            &mut report,
        );
    }

    if !new_folders.is_empty() {
        report.imported_folders = new_folders.len();
        meta.folders.extend(new_folders);
        meta.updated_at = now_ms();
        vault.update_meta(&meta)?;
    }

    let mut payloads: Vec<ItemPayload> = entries_to_import
        .into_iter()
        .map(|(folder_id, entry)| {
            kdbx_entry_to_payload(entry, folder_id, Some(&mut report.warnings)).0
        })
        .collect();
    if options.skip_duplicates {
        let mut seen: HashSet<(String, String, String)> = vault
            .list_items(false)?
            .into_iter()
            .filter_map(|r| r.payload.as_ref().map(payload_dedup_fingerprint))
            .collect();
        let before = payloads.len();
        payloads.retain(|p| seen.insert(payload_dedup_fingerprint(p)));
        report.skipped_duplicate_items = before.saturating_sub(payloads.len());
    }
    let imported = vault.create_items_batch(&payloads)?;
    report.imported_items = imported.len();

    Ok(report)
}

fn payload_dedup_fingerprint(p: &ItemPayload) -> (String, String, String) {
    let field = |k: &str| -> String {
        match p.fields.get(k) {
            Some(SecretFieldValue::Text(s)) => s.trim().to_ascii_lowercase(),
            _ => String::new(),
        }
    };
    (
        p.title.trim().to_ascii_lowercase(),
        field("username"),
        field("url"),
    )
}

fn count_entries_recursive(group: &Group) -> usize {
    group.entries.len()
        + group
            .groups
            .iter()
            .map(count_entries_recursive)
            .sum::<usize>()
}

fn collect_group<'a>(
    group: &'a Group,
    parent_id: Option<[u8; 16]>,
    recycle_bin_uuid: Option<[u8; 16]>,
    existing_ids: &HashMap<[u8; 16], ()>,
    new_folders: &mut Vec<FolderMeta>,
    entries_out: &mut Vec<(Option<[u8; 16]>, &'a Entry)>,
    report: &mut ImportReport,
) {
    let folder_id = *group.uuid.as_bytes();
    if recycle_bin_uuid == Some(folder_id) {
        let skipped = count_entries_recursive(group);
        report.skipped_recycle_bin_items += skipped;
        report.warnings.push(format!(
            "skipped KDBX Recycle Bin group {:?} ({skipped} entry/entries)",
            group.name
        ));
        return;
    }
    if !existing_ids.contains_key(&folder_id) {
        new_folders.push(FolderMeta {
            folder_id,
            name: group.name.clone(),
            parent_id,
        });
    }
    for entry in &group.entries {
        entries_out.push((Some(folder_id), entry));
    }
    for child in &group.groups {
        collect_group(
            child,
            Some(folder_id),
            recycle_bin_uuid,
            existing_ids,
            new_folders,
            entries_out,
            report,
        );
    }
}

fn kdbx_entry_to_payload(
    entry: &Entry,
    folder_id: Option<[u8; 16]>,
    warnings: Option<&mut Vec<String>>,
) -> (ItemPayload, usize) {
    let title = entry.get_title().unwrap_or("").to_owned();

    let created_ms = entry
        .times
        .get_creation()
        .and_then(|dt| u64::try_from(dt.and_utc().timestamp_millis()).ok())
        .unwrap_or_else(now_ms);
    let updated_ms = entry
        .times
        .get_last_modification()
        .and_then(|dt| u64::try_from(dt.and_utc().timestamp_millis()).ok())
        .unwrap_or(created_ms);

    let mut payload = ItemPayload::new(title.clone(), created_ms);
    payload.updated_at = updated_ms;
    payload.folder_id = folder_id;
    payload.tags = entry.tags.clone();

    // Sort field keys for deterministic conversion order
    let mut keys: Vec<&String> = entry.fields.keys().collect();
    keys.sort();

    for key in keys {
        let val = &entry.fields[key];
        match key.as_str() {
            "Title" => {}
            "UserName" => {
                if let Some(s) = value_as_str(val) {
                    payload
                        .fields
                        .insert("username".into(), SecretFieldValue::text(s));
                }
            }
            "Password" => {
                if let Some(s) = value_as_str(val) {
                    payload
                        .fields
                        .insert("password".into(), SecretFieldValue::text(s));
                }
            }
            "URL" => {
                if let Some(s) = value_as_str(val) {
                    payload
                        .fields
                        .insert("url".into(), SecretFieldValue::text(s));
                }
            }
            "Notes" => {
                if let Some(s) = value_as_str(val) {
                    payload
                        .fields
                        .insert("notes".into(), SecretFieldValue::text(s));
                }
            }
            "otp" => {
                if let Some(s) = value_as_str(val) {
                    payload
                        .fields
                        .insert("totp_uri".into(), SecretFieldValue::text(s));
                }
            }
            other => {
                let (kind, field_val) = match val {
                    Value::Unprotected(s) => ("text".to_owned(), SecretFieldValue::text(s.clone())),
                    Value::Protected(sec) => {
                        let s = String::from_utf8_lossy(sec.unsecure()).into_owned();
                        ("hidden".to_owned(), SecretFieldValue::text(s))
                    }
                    Value::Bytes(b) => ("bytes".to_owned(), SecretFieldValue::bytes(b.clone())),
                };
                payload.custom.push(CustomField {
                    name: other.to_owned(),
                    kind,
                    value: field_val,
                });
            }
        }
    }

    let hist_count = entry
        .history
        .as_ref()
        .map_or(0, |hist| hist.get_entries().len());
    if hist_count > 0
        && let Some(w) = warnings
    {
        w.push(format!(
            "entry {:?} had {hist_count} KDBX history revision(s) which were not expanded into Kleion revisions",
            title
        ));
    }

    (payload, hist_count)
}

pub(crate) fn stage_database(db: &Database) -> StagedKdbxDatabase {
    let mut staged = StagedKdbxDatabase::default();
    let recycle_bin_uuid: Option<[u8; 16]> = if db.meta.recyclebin_enabled.unwrap_or(true) {
        db.meta.recyclebin_uuid.map(|u| *u.as_bytes())
    } else {
        None
    };

    for entry in &db.root.entries {
        let (payload, skipped_history_revisions) = kdbx_entry_to_payload(entry, None, None);
        staged.items.push(StagedKdbxItem {
            payload,
            source_folder_id: None,
            in_recycle_bin: false,
            skipped_history_revisions,
        });
    }
    for group in &db.root.groups {
        collect_stage_group(group, None, recycle_bin_uuid, false, &mut staged);
    }
    staged
}

fn collect_stage_group(
    group: &Group,
    parent_id: Option<[u8; 16]>,
    recycle_bin_uuid: Option<[u8; 16]>,
    parent_in_recycle_bin: bool,
    out: &mut StagedKdbxDatabase,
) {
    let folder_id = *group.uuid.as_bytes();
    let in_recycle = parent_in_recycle_bin || recycle_bin_uuid == Some(folder_id);
    if !in_recycle {
        out.folders.push(StagedKdbxFolder {
            folder_id,
            parent_id,
            name: group.name.clone(),
        });
    }
    let eff_folder = if in_recycle { None } else { Some(folder_id) };
    for entry in &group.entries {
        let (payload, skipped_history_revisions) = kdbx_entry_to_payload(entry, eff_folder, None);
        out.items.push(StagedKdbxItem {
            payload,
            source_folder_id: eff_folder,
            in_recycle_bin: in_recycle,
            skipped_history_revisions,
        });
    }
    for child in &group.groups {
        collect_stage_group(child, Some(folder_id), recycle_bin_uuid, in_recycle, out);
    }
}

fn value_as_str(val: &Value) -> Option<String> {
    match val {
        Value::Unprotected(s) => Some(s.clone()),
        Value::Protected(sec) => Some(String::from_utf8_lossy(sec.unsecure()).into_owned()),
        Value::Bytes(_) => None,
    }
}

// ---------------------------------------------------------------------------
// Export: Kleion -> KDBX4 (with explicit loss report)
// ---------------------------------------------------------------------------

pub(crate) fn export_database(vault: &Vault) -> Result<(Database, ExportReport)> {
    // Use strong Argon2id KDF (64 MiB, 3 iterations, 4 lanes) instead of keepass-rs's
    // weak 1 MiB Argon2d default (C6).
    let mut config = keepass::config::DatabaseConfig::default();
    let version = match config.kdf_config {
        keepass::config::KdfConfig::Argon2 { version, .. }
        | keepass::config::KdfConfig::Argon2id { version, .. } => version,
        _ => unreachable!("keepass default KDF is Argon2"),
    };
    config.kdf_config = keepass::config::KdfConfig::Argon2id {
        iterations: 3,
        memory: 64 * 1024 * 1024,
        parallelism: 4,
        version,
    };
    let mut db = Database::new(config);
    let mut report = ExportReport::default();

    let meta = vault.read_meta()?;
    db.meta.database_name = Some(meta.name.clone());
    db.root.name = meta.name.clone();

    // Build folder map and group entries by folder_id
    let items = vault.list_items(true)?;
    let mut entries_by_folder: HashMap<Option<[u8; 16]>, Vec<Entry>> = HashMap::new();

    for item in items {
        let item_hex = hex::encode(item.item_uuid);
        if item.is_deleted {
            report.skipped_tombstones += 1;
            report.unrepresentable.push(ExportLoss {
                item_uuid: Some(item_hex),
                title: "<deleted>".into(),
                reason: "logical tombstone skipped (KDBX has no Kleion tombstone semantics)".into(),
            });
            continue;
        }

        let Some(payload) = item.payload else {
            continue;
        };

        // Report history revisions that KDBX export does not replicate as per-item DEK revisions
        let history = vault.get_item_history(&item.item_uuid)?;
        if !history.is_empty() {
            report.unrepresentable.push(ExportLoss {
                item_uuid: Some(item_hex.clone()),
                title: payload.title.clone(),
                reason: format!(
                    "{} historical revision(s) not exported to KDBX",
                    history.len()
                ),
            });
        }

        // Report attachments
        if !payload.attachments.is_empty() {
            let names: Vec<&str> = payload
                .attachments
                .iter()
                .map(|a| a.filename.as_str())
                .collect();
            report.unrepresentable.push(ExportLoss {
                item_uuid: Some(item_hex.clone()),
                title: payload.title.clone(),
                reason: format!(
                    "{} chunk-encrypted attachment(s) not embedded in KDBX: {}",
                    payload.attachments.len(),
                    names.join(", ")
                ),
            });
        }

        // Report unknown CBOR extension fields
        if !payload.unknown_fields.is_empty() {
            report.unrepresentable.push(ExportLoss {
                item_uuid: Some(item_hex.clone()),
                title: payload.title.clone(),
                reason: format!(
                    "{} unknown CBOR extension field(s) cannot be represented in KDBX",
                    payload.unknown_fields.len()
                ),
            });
        }

        let entry = payload_to_kdbx_entry(&payload, &item_hex, &mut report);
        entries_by_folder
            .entry(payload.folder_id)
            .or_default()
            .push(entry);
        report.exported_items += 1;
    }

    // Attach root-level entries
    if let Some(root_entries) = entries_by_folder.remove(&None) {
        db.root.entries.extend(root_entries);
    }

    // Build nested folder tree from FolderMeta
    let known_folder_ids: HashMap<[u8; 16], &FolderMeta> =
        meta.folders.iter().map(|f| (f.folder_id, f)).collect();
    let mut children_by_parent: HashMap<Option<[u8; 16]>, Vec<&FolderMeta>> = HashMap::new();
    for folder in &meta.folders {
        let effective_parent = folder
            .parent_id
            .filter(|pid| known_folder_ids.contains_key(pid) && *pid != folder.folder_id);
        children_by_parent
            .entry(effective_parent)
            .or_default()
            .push(folder);
    }

    if let Some(top_folders) = children_by_parent.get(&None) {
        for folder in top_folders {
            let group = build_kdbx_group(
                folder,
                &children_by_parent,
                &mut entries_by_folder,
                &mut report,
            );
            db.root.groups.push(group);
        }
    }

    // Any entries referencing an unknown/deleted folder_id fall back to root
    for (_, orphan_entries) in entries_by_folder {
        db.root.entries.extend(orphan_entries);
    }

    Ok((db, report))
}

fn build_kdbx_group(
    folder: &FolderMeta,
    children_by_parent: &HashMap<Option<[u8; 16]>, Vec<&FolderMeta>>,
    entries_by_folder: &mut HashMap<Option<[u8; 16]>, Vec<Entry>>,
    report: &mut ExportReport,
) -> Group {
    let mut group = Group::new(&folder.name);
    report.exported_folders += 1;

    if let Some(entries) = entries_by_folder.remove(&Some(folder.folder_id)) {
        group.entries.extend(entries);
    }
    if let Some(children) = children_by_parent.get(&Some(folder.folder_id)) {
        for child in children {
            group.groups.push(build_kdbx_group(
                child,
                children_by_parent,
                entries_by_folder,
                report,
            ));
        }
    }
    group
}

fn payload_to_kdbx_entry(
    payload: &ItemPayload,
    item_hex: &str,
    report: &mut ExportReport,
) -> Entry {
    let mut entry = Entry::new();
    entry
        .fields
        .insert("Title".into(), Value::Unprotected(payload.title.clone()));
    entry.tags = payload.tags.clone();

    for (key, val) in &payload.fields {
        let (kdbx_key, protect) = match key.as_str() {
            "username" => ("UserName", false),
            "password" => ("Password", true),
            "url" => ("URL", false),
            "notes" => ("Notes", false),
            "totp_uri" => ("otp", true),
            other => (other, is_sensitive_field_name(other)),
        };
        entry.fields.insert(
            kdbx_key.to_owned(),
            secret_field_to_kdbx_value(val, protect),
        );
    }

    for custom in &payload.custom {
        let protect = custom.kind.eq_ignore_ascii_case("hidden");
        let target_name = if entry.fields.contains_key(&custom.name)
            || matches!(
                custom.name.as_str(),
                "Title" | "UserName" | "Password" | "URL" | "Notes" | "otp"
            ) {
            let mut candidate = format!("custom_{}", custom.name);
            let mut suffix = 2usize;
            while entry.fields.contains_key(&candidate) {
                candidate = format!("custom_{}_{suffix}", custom.name);
                suffix += 1;
            }
            report.unrepresentable.push(ExportLoss {
                item_uuid: Some(item_hex.to_owned()),
                title: payload.title.clone(),
                reason: format!(
                    "custom field {:?} collided with existing KDBX key and was renamed to {:?}",
                    custom.name, candidate
                ),
            });
            candidate
        } else {
            custom.name.clone()
        };
        entry.fields.insert(
            target_name,
            secret_field_to_kdbx_value(&custom.value, protect),
        );
    }

    entry
}

fn secret_field_to_kdbx_value(val: &SecretFieldValue, protect: bool) -> Value {
    match val {
        SecretFieldValue::Text(s) => {
            if protect {
                Value::Protected(s.as_bytes().into())
            } else {
                Value::Unprotected((**s).clone())
            }
        }
        SecretFieldValue::Bytes(b) => Value::Bytes((**b).clone()),
    }
}
