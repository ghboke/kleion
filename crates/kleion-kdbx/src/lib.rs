#![forbid(unsafe_code)]

//! KDBX3/KDBX4 import and KDBX4 export for Kleion (`kleion-kdbx`).
//!
//! - Import preserves folder hierarchies, standard fields, tags, and stores all
//!   unmapped KDBX fields verbatim inside [`kleion_vault::item::ItemPayload::custom`].
//! - Export writes KDBX4 via `keepass` (`save_kdbx4`) and produces an explicit
//!   [`ExportReport`] listing every feature or record that KDBX cannot losslessly
//!   represent.

mod convert;

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use keepass::{Database, DatabaseKey};
use kleion_vault::{Vault, VaultError};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Errors returned by KDBX import/export operations.
#[derive(Debug, Error)]
pub enum KdbxError {
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),

    #[error("failed to open KDBX database: {0}")]
    Open(String),

    #[error("failed to save KDBX database: {0}")]
    Save(String),

    #[error("invalid KDBX credentials: {0}")]
    InvalidCredentials(&'static str),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

pub type Result<T> = core::result::Result<T, KdbxError>;

/// Credentials used to decrypt (import) or encrypt (export) a KDBX file.
///
/// Automatically zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KdbxCredentials {
    password: Option<Zeroizing<String>>,
    keyfile_bytes: Option<Zeroizing<Vec<u8>>>,
}

impl KdbxCredentials {
    /// Password-only KDBX credentials.
    pub fn with_password(password: impl Into<String>) -> Self {
        Self {
            password: Some(Zeroizing::new(password.into())),
            keyfile_bytes: None,
        }
    }

    /// Keyfile-only KDBX credentials.
    pub fn with_keyfile_bytes(keyfile_bytes: Vec<u8>) -> Self {
        Self {
            password: None,
            keyfile_bytes: Some(Zeroizing::new(keyfile_bytes)),
        }
    }

    /// Combine password and KDBX keyfile bytes.
    pub fn with_password_and_keyfile(password: impl Into<String>, keyfile_bytes: Vec<u8>) -> Self {
        Self {
            password: Some(Zeroizing::new(password.into())),
            keyfile_bytes: Some(Zeroizing::new(keyfile_bytes)),
        }
    }

    fn to_database_key(&self) -> Result<DatabaseKey> {
        if self.password.is_none() && self.keyfile_bytes.is_none() {
            return Err(KdbxError::InvalidCredentials(
                "at least a password or keyfile is required",
            ));
        }
        let mut key = DatabaseKey::new();
        if let Some(pw) = &self.password {
            key = key.with_password(pw);
        }
        if let Some(kf) = &self.keyfile_bytes {
            let mut slice = kf.as_slice();
            key = key
                .with_keyfile(&mut slice)
                .map_err(|e| KdbxError::Open(e.to_string()))?;
        }
        Ok(key)
    }
}

/// Options controlling KDBX import behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportOptions {
    /// Skip the KeePass Recycle Bin group (identified by `meta.recyclebin_uuid`).
    pub skip_recycle_bin: bool,
    /// Skip entries matching an existing active item's `(title, username, url)` fingerprint.
    pub skip_duplicates: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            skip_recycle_bin: true,
            skip_duplicates: false,
        }
    }
}

/// Summary returned after importing a KDBX database into a Kleion vault.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportReport {
    pub imported_items: usize,
    pub imported_folders: usize,
    pub skipped_recycle_bin_items: usize,
    pub skipped_duplicate_items: usize,
    pub warnings: Vec<String>,
}

/// Single item/feature loss entry recorded during KDBX4 export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportLoss {
    pub item_uuid: Option<String>,
    pub title: String,
    pub reason: String,
}

/// Summary returned after exporting a Kleion vault to KDBX4.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExportReport {
    pub exported_items: usize,
    pub exported_folders: usize,
    pub skipped_tombstones: usize,
    /// Explicit list of Kleion features/items that KDBX cannot losslessly represent.
    pub unrepresentable: Vec<ExportLoss>,
}

/// Folder metadata extracted during read-only KDBX staging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedKdbxFolder {
    pub folder_id: [u8; 16],
    pub parent_id: Option<[u8; 16]>,
    pub name: String,
}

/// Entry payload and source placement extracted during read-only KDBX staging.
#[derive(Debug, Clone)]
pub struct StagedKdbxItem {
    pub payload: kleion_vault::item::ItemPayload,
    pub source_folder_id: Option<[u8; 16]>,
    pub in_recycle_bin: bool,
    pub skipped_history_revisions: usize,
}

/// Read-only staging snapshot of a decoded KDBX database before any vault write.
#[derive(Debug, Default, Clone)]
pub struct StagedKdbxDatabase {
    pub folders: Vec<StagedKdbxFolder>,
    pub items: Vec<StagedKdbxItem>,
    pub warnings: Vec<String>,
}

/// Decode and stage a KDBX3/KDBX4 stream into memory without mutating any Kleion database.
pub fn stage_kdbx_reader(
    reader: &mut dyn Read,
    creds: &KdbxCredentials,
) -> Result<StagedKdbxDatabase> {
    let key = creds.to_database_key()?;
    let db = Database::open(reader, key).map_err(|e| KdbxError::Open(e.to_string()))?;
    Ok(convert::stage_database(&db))
}

/// Decode and stage a KDBX3/KDBX4 file from `kdbx_path` without mutating any Kleion database.
pub fn stage_kdbx_path(
    kdbx_path: impl AsRef<Path>,
    creds: &KdbxCredentials,
) -> Result<StagedKdbxDatabase> {
    let mut file = File::open(kdbx_path)?;
    stage_kdbx_reader(&mut file, creds)
}

/// Import a KDBX3/KDBX4 stream into an already-unlocked Kleion [`Vault`] using
/// default [`ImportOptions`].
pub fn import_kdbx_reader(
    vault: &mut Vault,
    reader: &mut dyn Read,
    creds: &KdbxCredentials,
) -> Result<ImportReport> {
    import_kdbx_reader_with_options(vault, reader, creds, ImportOptions::default())
}

/// Import a KDBX3/KDBX4 stream with explicit [`ImportOptions`].
pub fn import_kdbx_reader_with_options(
    vault: &mut Vault,
    reader: &mut dyn Read,
    creds: &KdbxCredentials,
    options: ImportOptions,
) -> Result<ImportReport> {
    let key = creds.to_database_key()?;
    let db = Database::open(reader, key).map_err(|e| KdbxError::Open(e.to_string()))?;
    convert::import_database(vault, &db, options)
}

/// Import a KDBX3/KDBX4 file from `kdbx_path` into an unlocked [`Vault`] using default
/// [`ImportOptions`].
pub fn import_kdbx_path(
    vault: &mut Vault,
    kdbx_path: impl AsRef<Path>,
    creds: &KdbxCredentials,
) -> Result<ImportReport> {
    import_kdbx_path_with_options(vault, kdbx_path, creds, ImportOptions::default())
}

/// Import a KDBX3/KDBX4 file with explicit [`ImportOptions`].
pub fn import_kdbx_path_with_options(
    vault: &mut Vault,
    kdbx_path: impl AsRef<Path>,
    creds: &KdbxCredentials,
    options: ImportOptions,
) -> Result<ImportReport> {
    let mut file = File::open(kdbx_path)?;
    import_kdbx_reader_with_options(vault, &mut file, creds, options)
}

/// Export an unlocked Kleion [`Vault`] to a KDBX4 writer and return an explicit
/// [`ExportReport`] detailing any unrepresentable features.
pub fn export_kdbx_writer(
    vault: &Vault,
    writer: &mut dyn Write,
    creds: &KdbxCredentials,
) -> Result<ExportReport> {
    let key = creds.to_database_key()?;
    let (db, report) = convert::export_database(vault)?;
    db.save(writer, key)
        .map_err(|e| KdbxError::Save(e.to_string()))?;
    Ok(report)
}

/// Export an unlocked Kleion [`Vault`] to a KDBX4 file at `output_path`.
///
/// When `overwrite` is `false`, atomically refuses to overwrite an existing file.
pub fn export_kdbx_path(
    vault: &Vault,
    output_path: impl AsRef<Path>,
    creds: &KdbxCredentials,
    overwrite: bool,
) -> Result<ExportReport> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    if overwrite {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut file = opts.open(output_path)?;
    let report = export_kdbx_writer(vault, &mut file, creds)?;
    file.sync_all()?;
    Ok(report)
}
