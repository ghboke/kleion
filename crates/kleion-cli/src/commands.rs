//! Command implementations for `kleion`.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use kleion_crypto::{ItemUuid, KdfParams, SlotType, Tier};
use kleion_factor::{FactorError, keyfile::KeyfileProvider};
use kleion_kdbx::{
    ImportOptions, KdbxCredentials, KdbxError, export_kdbx_path, import_kdbx_path_with_options,
};
use kleion_vault::{
    InitialFactor, Vault, VaultError, VaultMeta,
    item::{ItemPayload, ItemRecord, SecretFieldValue},
};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::AuthArgs;

#[derive(Debug, Error)]
pub enum CliError {
    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error("crypto error: {0}")]
    Crypto(#[from] kleion_crypto::CryptoError),

    #[error("factor error: {0}")]
    Factor(#[from] FactorError),

    #[error("KDBX error: {0}")]
    Kdbx(#[from] KdbxError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("{0}")]
    Usage(String),
}

pub type Result<T> = core::result::Result<T, CliError>;

/// Stateful reader for secrets (TTY no-echo prompt or buffered stdin lines).
struct SecretReader {
    from_stdin: bool,
    stdin_buf: Option<BufReader<io::Stdin>>,
}

impl SecretReader {
    fn new(from_stdin: bool) -> Self {
        Self {
            from_stdin,
            stdin_buf: if from_stdin {
                Some(BufReader::new(io::stdin()))
            } else {
                None
            },
        }
    }

    fn read_secret(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        if self.from_stdin {
            let reader = self
                .stdin_buf
                .as_mut()
                .expect("stdin_buf initialized when from_stdin is true");
            let mut line = Zeroizing::new(String::new());
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                return Err(CliError::Usage(format!(
                    "unexpected EOF on stdin while reading {prompt}"
                )));
            }
            while line.ends_with('\n') || line.ends_with('\r') {
                line.pop();
            }
            Ok(line)
        } else {
            let pw = rpassword::prompt_password(prompt)?;
            Ok(Zeroizing::new(pw))
        }
    }

    fn read_new_password(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        let first = self.read_secret(prompt)?;
        if !self.from_stdin {
            let confirm = self.read_secret("Confirm password: ")?;
            if *first != *confirm {
                return Err(CliError::Usage("passwords do not match".into()));
            }
        }
        Ok(first)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn kdf_params(fast_kdf: bool) -> KdfParams {
    if fast_kdf {
        KdfParams::minimum()
    } else {
        KdfParams::default()
    }
}

fn load_or_create_keyfile_provider(path: &Path) -> Result<(KeyfileProvider, bool)> {
    if path.exists() {
        Ok((KeyfileProvider::from_path(path)?, false))
    } else {
        Ok((KeyfileProvider::generate_to_path(path)?, true))
    }
}

fn open_vault(path: &Path, auth: &AuthArgs, reader: &mut SecretReader) -> Result<Vault> {
    if auth.recovery {
        let rec = reader.read_secret("Recovery key: ")?;
        return Ok(Vault::open_recovery(path, &rec)?);
    }

    let password = reader.read_secret("Master password: ")?;
    if let Some(kf_path) = &auth.keyfile {
        let provider = KeyfileProvider::from_path(kf_path)?;
        // Also validate exact 48B keyfile via KeyfileProvider, then open vault
        let kf_bytes = Zeroizing::new(fs::read(kf_path)?);
        let _ = provider.raw_output();
        Ok(Vault::open_tier2_with_keyfile(
            path,
            password.as_bytes(),
            &kf_bytes,
        )?)
    } else {
        Ok(Vault::open_tier1(path, password.as_bytes())?)
    }
}

fn parse_uuid_hex(input: &str) -> Result<ItemUuid> {
    let cleaned: String = input.chars().filter(|c| *c != '-').collect();
    let bytes =
        hex::decode(&cleaned).map_err(|_| CliError::Usage(format!("invalid hex UUID: {input}")))?;
    bytes
        .try_into()
        .map_err(|_| CliError::Usage(format!("UUID must be 16 bytes (32 hex chars): {input}")))
}

fn is_sensitive_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passphrase"
            | "secret"
            | "totp"
            | "totp_secret"
            | "totp_uri"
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

fn slot_type_label(t: SlotType) -> &'static str {
    match t {
        SlotType::Password => "password",
        SlotType::Fido2HmacSecret => "fido2-hmac-secret",
        SlotType::YubiKeyHmacSha1 => "yubikey-hmac-sha1",
        SlotType::Keyfile => "keyfile",
        SlotType::Recovery => "recovery",
        SlotType::ServerShare => "server-share",
        SlotType::PubkeyHpke => "pubkey-hpke",
    }
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_init(
    vault_path: &Path,
    name: &str,
    tier: u8,
    keyfile_path: Option<&Path>,
    keyfile_label: &str,
    recovery: bool,
    fast_kdf: bool,
    password_stdin: bool,
) -> Result<()> {
    let mut reader = SecretReader::new(password_stdin);
    let password = reader.read_new_password("New master password: ")?;
    let params = kdf_params(fast_kdf);
    let meta = VaultMeta::new(name, now_ms());

    match tier {
        1 => {
            eprintln!(
                "Warning: Tier 1 vault is protected only by master password; leaking the vault file and password compromises all secrets."
            );
            let (vault, rec) =
                Vault::create_tier1(vault_path, password.as_bytes(), params, &meta, recovery)?;
            println!("Created Tier 1 vault: {}", vault_path.display());
            println!("Vault UUID: {}", hex::encode(vault.header().vault_uuid));
            if let Some(rec_str) = rec {
                println!("Recovery key (print and store offline): {}", &*rec_str);
            }
            Ok(())
        }
        2 => {
            let kf_path = keyfile_path
                .ok_or_else(|| CliError::Usage("--tier 2 requires --keyfile <PATH>".into()))?;
            let (provider, created_new) = load_or_create_keyfile_provider(kf_path)?;
            let factor = InitialFactor {
                slot_type: SlotType::Keyfile,
                label: keyfile_label.to_owned(),
                credential_id: None,
                rp_id: None,
                challenge: None,
                raw_factor_output: provider.raw_output(),
            };
            let (vault, rec) = Vault::create_tier2(
                vault_path,
                password.as_bytes(),
                params,
                &meta,
                &[factor],
                recovery,
            )?;
            println!("Created Tier 2 vault: {}", vault_path.display());
            println!("Vault UUID: {}", hex::encode(vault.header().vault_uuid));
            if created_new {
                println!("Generated keyfile: {}", kf_path.display());
            } else {
                println!("Bound existing keyfile: {}", kf_path.display());
            }
            if let Some(rec_str) = rec {
                println!("Recovery key (print and store offline): {}", &*rec_str);
            }
            Ok(())
        }
        other => Err(CliError::Usage(format!(
            "unsupported tier {other} (v1 supports 1 or 2)"
        ))),
    }
}

pub fn cmd_keyfile_gen(output: &Path) -> Result<()> {
    let _ = KeyfileProvider::generate_to_path(output)?;
    println!("Generated 48-byte keyfile: {}", output.display());
    Ok(())
}

pub fn cmd_info(vault_path: &Path, auth: &AuthArgs) -> Result<()> {
    let mut reader = SecretReader::new(auth.password_stdin);
    let vault = open_vault(vault_path, auth, &mut reader)?;
    let info = vault.verify_integrity()?;
    let meta = vault.read_meta()?;
    let slots = vault.keyslots()?;

    println!("Vault:           {}", meta.name);
    println!(
        "UUID:            {}",
        hex::encode(vault.header().vault_uuid)
    );
    println!("Tier:            {}", vault.header().tier as u8);
    println!("Version counter: {}", info.version_counter);
    println!("Items (total):   {}", info.item_count);
    println!("Root hash:       {}", hex::encode(info.root_hash));
    println!("Keyslots ({}):", slots.len());
    for s in slots {
        println!(
            "  - {} [{}] label={:?}",
            hex::encode(s.slot_id),
            slot_type_label(s.slot_type),
            s.label
        );
    }
    Ok(())
}

pub fn cmd_verify(vault_path: &Path, auth: &AuthArgs) -> Result<()> {
    let mut reader = SecretReader::new(auth.password_stdin);
    let vault = open_vault(vault_path, auth, &mut reader)?;
    let info = vault.verify_integrity()?;
    println!(
        "OK: header_mac, all row_digests, root_hash ({}) and manifest_mac verified (version={})",
        hex::encode(info.root_hash),
        info.version_counter
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_add(
    vault_path: &Path,
    auth: &AuthArgs,
    title: &str,
    username: Option<&str>,
    url: Option<&str>,
    notes: Option<&str>,
    fields: &[String],
    tags: &[String],
    prompt_secret: bool,
) -> Result<()> {
    let mut reader = SecretReader::new(auth.password_stdin);
    let mut vault = open_vault(vault_path, auth, &mut reader)?;

    let mut payload = ItemPayload::new(title, now_ms());
    payload.tags = tags.to_vec();
    if let Some(u) = username {
        payload
            .fields
            .insert("username".into(), SecretFieldValue::text(u));
    }
    if let Some(u) = url {
        payload
            .fields
            .insert("url".into(), SecretFieldValue::text(u));
    }
    if let Some(n) = notes {
        payload
            .fields
            .insert("notes".into(), SecretFieldValue::text(n));
    }
    for kv in fields {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| CliError::Usage(format!("--field must be KEY=VALUE, got: {kv}")))?;
        if is_sensitive_field(k) {
            eprintln!(
                "Warning: passing sensitive field {k:?} via --field exposes it in process arguments/shell history; prefer --prompt-secret."
            );
        }
        payload
            .fields
            .insert(k.to_owned(), SecretFieldValue::text(v));
    }
    if prompt_secret {
        let secret = reader.read_secret("Item secret (password): ")?;
        payload
            .fields
            .insert("password".into(), SecretFieldValue::Text(secret));
    }

    let uuid = vault.create_item(&payload)?;
    println!("{}", hex::encode(uuid));
    Ok(())
}

pub fn cmd_list(vault_path: &Path, auth: &AuthArgs, include_deleted: bool) -> Result<()> {
    let mut reader = SecretReader::new(auth.password_stdin);
    let vault = open_vault(vault_path, auth, &mut reader)?;
    let items = vault.list_items(include_deleted)?;

    for item in items {
        let title = item
            .payload
            .as_ref()
            .map(|p| p.title.as_str())
            .unwrap_or("<deleted>");
        let status = if item.is_deleted { " [DELETED]" } else { "" };
        println!(
            "{}  r{:<3}  {}{}",
            hex::encode(item.item_uuid),
            item.revision,
            title,
            status
        );
    }
    Ok(())
}

fn print_item_record(item: &ItemRecord, show_secrets: bool) {
    println!("UUID:     {}", hex::encode(item.item_uuid));
    println!("Revision: {}", item.revision);
    if item.is_deleted {
        println!("Status:   DELETED (at {:?})", item.deleted_at);
        return;
    }

    if let Some(payload) = &item.payload {
        println!("Title:    {}", payload.title);
        if !payload.tags.is_empty() {
            println!("Tags:     {}", payload.tags.join(", "));
        }
        for (k, v) in &payload.fields {
            if !show_secrets && is_sensitive_field(k) {
                println!("  {k}: [REDACTED]");
            } else {
                match v {
                    SecretFieldValue::Text(s) => println!("  {k}: {}", &**s),
                    SecretFieldValue::Bytes(b) => println!("  {k}: hex:{}", hex::encode(&**b)),
                }
            }
        }
        for c in &payload.custom {
            if !show_secrets && c.kind.eq_ignore_ascii_case("hidden") {
                println!("  custom.{}: [REDACTED]", c.name);
            } else {
                match &c.value {
                    SecretFieldValue::Text(s) => println!("  custom.{}: {}", c.name, &**s),
                    SecretFieldValue::Bytes(b) => {
                        println!("  custom.{}: hex:{}", c.name, hex::encode(&**b))
                    }
                }
            }
        }
        if !payload.attachments.is_empty() {
            println!("Attachments:");
            for a in &payload.attachments {
                println!(
                    "  - {} ({}, {} bytes, {} chunks)",
                    a.filename, a.mime_type, a.total_size, a.chunk_count
                );
            }
        }
    }
}

pub fn cmd_get(
    vault_path: &Path,
    item_uuid_hex: &str,
    auth: &AuthArgs,
    show_secrets: bool,
) -> Result<()> {
    let uuid = parse_uuid_hex(item_uuid_hex)?;
    let mut reader = SecretReader::new(auth.password_stdin);
    let vault = open_vault(vault_path, auth, &mut reader)?;
    let item = vault.get_item(&uuid)?;
    print_item_record(&item, show_secrets);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_update(
    vault_path: &Path,
    item_uuid_hex: &str,
    auth: &AuthArgs,
    title: Option<&str>,
    username: Option<&str>,
    url: Option<&str>,
    notes: Option<&str>,
    fields: &[String],
    tags: &[String],
    prompt_secret: bool,
    max_history: usize,
) -> Result<()> {
    let uuid = parse_uuid_hex(item_uuid_hex)?;
    let mut reader = SecretReader::new(auth.password_stdin);
    let mut vault = open_vault(vault_path, auth, &mut reader)?;
    let existing = vault.get_item(&uuid)?;
    let mut payload = existing
        .payload
        .ok_or_else(|| CliError::Usage("cannot update a deleted tombstone item".into()))?;

    if let Some(t) = title {
        payload.title = t.to_owned();
    }
    if !tags.is_empty() {
        payload.tags = tags.to_vec();
    }
    if let Some(u) = username {
        payload
            .fields
            .insert("username".into(), SecretFieldValue::text(u));
    }
    if let Some(u) = url {
        payload
            .fields
            .insert("url".into(), SecretFieldValue::text(u));
    }
    if let Some(n) = notes {
        payload
            .fields
            .insert("notes".into(), SecretFieldValue::text(n));
    }
    for kv in fields {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| CliError::Usage(format!("--field must be KEY=VALUE, got: {kv}")))?;
        if is_sensitive_field(k) {
            eprintln!(
                "Warning: passing sensitive field {k:?} via --field exposes it in process arguments/shell history; prefer --prompt-secret."
            );
        }
        payload
            .fields
            .insert(k.to_owned(), SecretFieldValue::text(v));
    }
    if prompt_secret {
        let secret = reader.read_secret("Updated item secret (password): ")?;
        payload
            .fields
            .insert("password".into(), SecretFieldValue::Text(secret));
    }
    payload.updated_at = now_ms();

    let new_rev = vault.update_item(&uuid, &payload, Some(max_history))?;
    println!("Updated {} (revision {})", hex::encode(uuid), new_rev);
    Ok(())
}

pub fn cmd_history(
    vault_path: &Path,
    item_uuid_hex: &str,
    auth: &AuthArgs,
    show_secrets: bool,
) -> Result<()> {
    let uuid = parse_uuid_hex(item_uuid_hex)?;
    let mut reader = SecretReader::new(auth.password_stdin);
    let vault = open_vault(vault_path, auth, &mut reader)?;
    let history = vault.get_item_history(&uuid)?;
    if history.is_empty() {
        println!("No history revisions for {}", hex::encode(uuid));
        return Ok(());
    }
    for (idx, rec) in history.iter().enumerate() {
        if idx > 0 {
            println!("---");
        }
        print_item_record(rec, show_secrets);
    }
    Ok(())
}

pub fn cmd_attach(
    vault_path: &Path,
    item_uuid_hex: &str,
    file_path: &Path,
    auth: &AuthArgs,
    mime_type: &str,
) -> Result<()> {
    let uuid = parse_uuid_hex(item_uuid_hex)?;
    let filename = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CliError::Usage("attachment path must have a valid UTF-8 filename".into()))?
        .to_owned();
    let data = Zeroizing::new(fs::read(file_path)?);

    let mut reader = SecretReader::new(auth.password_stdin);
    let mut vault = open_vault(vault_path, auth, &mut reader)?;
    let existing = vault.get_item(&uuid)?;
    let mut payload = existing
        .payload
        .ok_or_else(|| CliError::Usage("cannot attach file to a deleted tombstone item".into()))?;

    let att_ref = vault.put_blob(&filename, mime_type, &data)?;
    let size = att_ref.total_size;
    let chunks = att_ref.chunk_count;
    payload.attachments.push(att_ref);
    payload.updated_at = now_ms();

    let new_rev = vault.update_item(&uuid, &payload, Some(20))?;
    println!(
        "Attached {:?} ({size} bytes, {chunks} chunk(s)) to {} (revision {new_rev})",
        filename,
        hex::encode(uuid)
    );
    Ok(())
}

pub fn cmd_export_blob(
    vault_path: &Path,
    item_uuid_hex: &str,
    filename: &str,
    output_path: &Path,
    auth: &AuthArgs,
    overwrite: bool,
) -> Result<()> {
    let uuid = parse_uuid_hex(item_uuid_hex)?;
    let mut reader = SecretReader::new(auth.password_stdin);
    let vault = open_vault(vault_path, auth, &mut reader)?;
    let item = vault.get_item(&uuid)?;
    let payload = item
        .payload
        .ok_or_else(|| CliError::Usage("item is deleted".into()))?;
    let att = payload
        .attachments
        .iter()
        .find(|a| a.filename == filename)
        .ok_or_else(|| CliError::Usage(format!("attachment {filename:?} not found on item")))?;

    let plaintext = vault.get_blob(att)?;
    let mut opts = OpenOptions::new();
    opts.write(true);
    if overwrite {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut file = opts.open(output_path)?;
    file.write_all(&plaintext)?;
    file.sync_all()?;
    println!(
        "Exported {:?} ({} bytes) to {}",
        filename,
        plaintext.len(),
        output_path.display()
    );
    Ok(())
}

fn read_kdbx_credentials(
    reader: &mut SecretReader,
    kdbx_keyfile: Option<&Path>,
    prompt: &str,
) -> Result<KdbxCredentials> {
    let kdbx_pw = reader.read_secret(prompt)?;
    match kdbx_keyfile {
        Some(kf_path) => {
            let kf_bytes = fs::read(kf_path)?;
            if kdbx_pw.is_empty() {
                Ok(KdbxCredentials::with_keyfile_bytes(kf_bytes))
            } else {
                Ok(KdbxCredentials::with_password_and_keyfile(
                    (*kdbx_pw).clone(),
                    kf_bytes,
                ))
            }
        }
        None => Ok(KdbxCredentials::with_password((*kdbx_pw).clone())),
    }
}

pub fn cmd_import_kdbx(
    vault_path: &Path,
    kdbx_path: &Path,
    auth: &AuthArgs,
    kdbx_keyfile: Option<&Path>,
    include_recycle_bin: bool,
    skip_duplicates: bool,
) -> Result<()> {
    let mut reader = SecretReader::new(auth.password_stdin);
    let mut vault = open_vault(vault_path, auth, &mut reader)?;
    let creds = read_kdbx_credentials(&mut reader, kdbx_keyfile, "KDBX password: ")?;
    let report = import_kdbx_path_with_options(
        &mut vault,
        kdbx_path,
        &creds,
        ImportOptions {
            skip_recycle_bin: !include_recycle_bin,
            skip_duplicates,
        },
    )?;

    println!(
        "Imported {} item(s) and {} folder(s) from {}",
        report.imported_items,
        report.imported_folders,
        kdbx_path.display()
    );
    if report.skipped_recycle_bin_items > 0 {
        println!(
            "Skipped {} entry/entries in Recycle Bin.",
            report.skipped_recycle_bin_items
        );
    }
    if report.skipped_duplicate_items > 0 {
        println!(
            "Skipped {} duplicate entry/entries.",
            report.skipped_duplicate_items
        );
    }
    for warn in &report.warnings {
        eprintln!("Warning: {warn}");
    }
    Ok(())
}

pub fn cmd_export_kdbx(
    vault_path: &Path,
    output_path: &Path,
    auth: &AuthArgs,
    kdbx_keyfile: Option<&Path>,
    overwrite: bool,
) -> Result<()> {
    let mut reader = SecretReader::new(auth.password_stdin);
    let vault = open_vault(vault_path, auth, &mut reader)?;
    let creds = read_kdbx_credentials(&mut reader, kdbx_keyfile, "Output KDBX password: ")?;
    let report = export_kdbx_path(&vault, output_path, &creds, overwrite)?;

    println!(
        "Exported {} item(s) and {} folder(s) to {}",
        report.exported_items,
        report.exported_folders,
        output_path.display()
    );
    if !report.unrepresentable.is_empty() {
        println!(
            "Unrepresentable in KDBX ({} note(s)):",
            report.unrepresentable.len()
        );
        for loss in &report.unrepresentable {
            println!("  - [{}] {}", loss.title, loss.reason);
        }
    }
    Ok(())
}

pub fn cmd_delete(vault_path: &Path, item_uuid_hex: &str, auth: &AuthArgs) -> Result<()> {
    let uuid = parse_uuid_hex(item_uuid_hex)?;
    let mut reader = SecretReader::new(auth.password_stdin);
    let mut vault = open_vault(vault_path, auth, &mut reader)?;
    let new_rev = vault.delete_item(&uuid, now_ms(), Some(20))?;
    println!(
        "Deleted {} (tombstone revision {})",
        hex::encode(uuid),
        new_rev
    );
    Ok(())
}

pub fn cmd_purge(vault_path: &Path, auth: &AuthArgs) -> Result<()> {
    let mut reader = SecretReader::new(auth.password_stdin);
    let mut vault = open_vault(vault_path, auth, &mut reader)?;
    let count = vault.purge_deleted()?;
    println!("Purged {count} deleted item(s) and vacuumed vault.");
    Ok(())
}

pub fn cmd_passwd(vault_path: &Path, auth: &AuthArgs, fast_kdf: bool) -> Result<()> {
    let mut reader = SecretReader::new(auth.password_stdin);
    let mut vault = open_vault(vault_path, auth, &mut reader)?;
    let new_password = reader.read_new_password("New master password: ")?;
    let params = kdf_params(fast_kdf);

    let rotated_rec = match vault.header().tier {
        Tier::Tier1 => vault.change_password_tier1(new_password.as_bytes(), params)?,
        Tier::Tier2 => {
            let kf_path = auth.keyfile.as_ref().ok_or_else(|| {
                CliError::Usage("changing password on a Tier 2 vault requires --keyfile".into())
            })?;
            let provider = KeyfileProvider::from_path(kf_path)?;
            let slots = vault.keyslots()?;
            let mut result_rec = None;
            let mut changed = false;
            for slot in slots
                .into_iter()
                .filter(|s| s.slot_type == SlotType::Keyfile)
            {
                if let Ok(rec) = vault.change_password_tier2(
                    new_password.as_bytes(),
                    params,
                    &slot.slot_id,
                    provider.raw_output(),
                ) {
                    result_rec = rec;
                    changed = true;
                    break;
                }
            }
            if !changed {
                return Err(CliError::Usage(
                    "provided keyfile did not match any active keyfile slot".into(),
                ));
            }
            result_rec
        }
        Tier::Tier3 => {
            return Err(CliError::Usage("tier 3 is unsupported in v1".into()));
        }
    };

    if let Some(rec) = rotated_rec {
        println!(
            "Vault key rotated. New recovery key (old recovery key is now invalid): {}",
            &*rec
        );
    }

    println!("Master password updated.");
    Ok(())
}

pub fn cmd_upgrade(
    vault_path: &Path,
    keyfile_path: &Path,
    keyfile_label: &str,
    recovery: bool,
    fast_kdf: bool,
    change_password: bool,
    password_stdin: bool,
) -> Result<()> {
    let mut reader = SecretReader::new(password_stdin);
    let current_pw = reader.read_secret("Current master password: ")?;
    let mut vault = Vault::open_tier1(vault_path, current_pw.as_bytes())?;

    let target_pw = if change_password {
        reader.read_new_password("New master password: ")?
    } else {
        current_pw
    };

    let (provider, created_new) = load_or_create_keyfile_provider(keyfile_path)?;
    let factor = InitialFactor {
        slot_type: SlotType::Keyfile,
        label: keyfile_label.to_owned(),
        credential_id: None,
        rp_id: None,
        challenge: None,
        raw_factor_output: provider.raw_output(),
    };

    let rec = vault.upgrade_tier1_to_tier2(
        target_pw.as_bytes(),
        kdf_params(fast_kdf),
        &[factor],
        recovery,
    )?;

    println!(
        "Upgraded vault to Tier 2 (VK rotated): {}",
        vault_path.display()
    );
    if created_new {
        println!("Generated keyfile: {}", keyfile_path.display());
    }
    if let Some(rec_str) = rec {
        println!("New recovery key (print and store offline): {}", &*rec_str);
    }
    Ok(())
}
