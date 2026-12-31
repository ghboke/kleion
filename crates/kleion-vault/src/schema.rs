//! SQLite container PRAGMAs and table DDL (`spec/format.md §6`).

use kleion_crypto::{FORMAT_VERSION, SQLITE_APPLICATION_ID};
use rusqlite::Connection;

use crate::{Result, VaultError};

const SCHEMA_DDL: &str = r#"
CREATE TABLE header (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    magic          BLOB    NOT NULL,
    format_version INTEGER NOT NULL,
    suite_id       INTEGER NOT NULL,
    vault_uuid     BLOB    NOT NULL,
    tier           INTEGER NOT NULL,
    header_mac     BLOB    NOT NULL
);

CREATE TABLE keyslots (
    slot_id        BLOB    PRIMARY KEY,
    slot_type      INTEGER NOT NULL,
    label          TEXT    NOT NULL DEFAULT '',
    salt           BLOB,
    kdf_m          INTEGER,
    kdf_t          INTEGER,
    kdf_p          INTEGER,
    credential_id  BLOB,
    rp_id          TEXT,
    challenge      BLOB,
    wrapped_key    BLOB    NOT NULL
);

CREATE TABLE meta (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    revision       INTEGER NOT NULL,
    nonce          BLOB    NOT NULL,
    ciphertext     BLOB    NOT NULL,
    row_digest     BLOB    NOT NULL
);

CREATE TABLE items (
    item_uuid         BLOB    PRIMARY KEY,
    origin_vault_uuid BLOB    NOT NULL,
    revision          INTEGER NOT NULL,
    base_revision     INTEGER NOT NULL DEFAULT 0,
    item_type         INTEGER NOT NULL,
    is_deleted        INTEGER NOT NULL DEFAULT 0 CHECK (is_deleted IN (0, 1)),
    wrapped_item_key  BLOB    NOT NULL,
    nonce             BLOB    NOT NULL,
    commit_tag        BLOB    NOT NULL,
    ciphertext        BLOB    NOT NULL,
    row_digest        BLOB    NOT NULL
);

CREATE TABLE history (
    item_uuid         BLOB    NOT NULL,
    revision          INTEGER NOT NULL,
    origin_vault_uuid BLOB    NOT NULL,
    item_type         INTEGER NOT NULL,
    is_deleted        INTEGER NOT NULL CHECK (is_deleted IN (0, 1)),
    wrapped_item_key  BLOB    NOT NULL,
    nonce             BLOB    NOT NULL,
    commit_tag        BLOB    NOT NULL,
    ciphertext        BLOB    NOT NULL,
    row_digest        BLOB    NOT NULL,
    PRIMARY KEY (item_uuid, revision)
);

CREATE TABLE blobs (
    blob_uuid      BLOB    NOT NULL,
    chunk_index    INTEGER NOT NULL,
    is_final       INTEGER NOT NULL CHECK (is_final IN (0, 1)),
    nonce          BLOB    NOT NULL,
    commit_tag     BLOB    NOT NULL,
    ciphertext     BLOB    NOT NULL,
    row_digest     BLOB    NOT NULL,
    PRIMARY KEY (blob_uuid, chunk_index)
);

CREATE TABLE manifest (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    version_counter INTEGER NOT NULL,
    item_count      INTEGER NOT NULL,
    root_hash       BLOB    NOT NULL,
    manifest_mac    BLOB    NOT NULL
);

CREATE TABLE local_sync_state (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
);
"#;

/// Allowed non-internal SQLite table names in v1 `.kleion` files.
const ALLOWED_TABLES: &[&str] = &[
    "header",
    "keyslots",
    "meta",
    "items",
    "history",
    "blobs",
    "manifest",
    "local_sync_state",
];

/// Configure mandatory security PRAGMAs and create all v1 tables on a fresh SQLite database.
pub(crate) fn init_new_database(conn: &Connection) -> Result<()> {
    apply_runtime_pragmas(conn, false)?;
    conn.pragma_update(None, "application_id", SQLITE_APPLICATION_ID)?;
    conn.pragma_update(None, "user_version", i32::from(FORMAT_VERSION))?;
    conn.execute_batch(SCHEMA_DDL)?;
    Ok(())
}

/// Verify SQLite header identifiers (`application_id`, `user_version`), schema allowlist
/// (rejecting any injected triggers, views, or unexpected tables/indexes), and enforce
/// mandatory runtime PRAGMAs (`journal_mode = DELETE`, `secure_delete = ON`,
/// `locking_mode = EXCLUSIVE`, `trusted_schema = OFF`, defensive mode).
pub(crate) fn verify_and_configure_database(conn: &Connection) -> Result<()> {
    verify_readonly_database(conn)?;
    apply_runtime_pragmas(conn, false)?;
    Ok(())
}

/// Verify an existing `.kleion` file opened in read-only mode (no write locks acquired).
pub(crate) fn verify_readonly_database(conn: &Connection) -> Result<()> {
    apply_defensive_pragmas(conn)?;

    let app_id: i32 = conn.pragma_query_value(None, "application_id", |r| r.get(0))?;
    if app_id != SQLITE_APPLICATION_ID {
        return Err(VaultError::InvalidFormat(
            "SQLite application_id does not match Kleion",
        ));
    }

    let user_ver: i32 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if user_ver != i32::from(FORMAT_VERSION) {
        return Err(VaultError::InvalidFormat("SQLite user_version unsupported"));
    }

    verify_schema_integrity(conn)?;
    Ok(())
}

/// Ensure `sqlite_master` contains ONLY the expected v1 tables — no triggers, views,
/// virtual tables, or injected indexes (C8).
fn verify_schema_integrity(conn: &Connection) -> Result<()> {
    let mut stmt =
        conn.prepare("SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let obj_type: String = row.get(0)?;
        let obj_name: String = row.get(1)?;
        if obj_type != "table" || !ALLOWED_TABLES.contains(&obj_name.as_str()) {
            return Err(VaultError::IntegrityMismatch(
                "unexpected SQLite schema object (trigger/view/table)",
            ));
        }
    }
    Ok(())
}

fn apply_defensive_pragmas(conn: &Connection) -> Result<()> {
    conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    Ok(())
}

fn apply_runtime_pragmas(conn: &Connection, read_only: bool) -> Result<()> {
    apply_defensive_pragmas(conn)?;
    if read_only {
        return Ok(());
    }
    let mode: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("delete") {
        let new_mode: String = conn.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))?;
        if !new_mode.eq_ignore_ascii_case("delete") && !new_mode.eq_ignore_ascii_case("memory") {
            return Err(VaultError::InvalidFormat(
                "failed to enforce SQLite journal_mode = DELETE",
            ));
        }
    }
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    // Exclusive lock prevents concurrent external processes / cloud sync clients from
    // modifying the file mid-session (C2).
    let lock_mode: String = conn.query_row("PRAGMA locking_mode = EXCLUSIVE", [], |r| r.get(0))?;
    if !lock_mode.eq_ignore_ascii_case("exclusive") {
        return Err(VaultError::InvalidFormat(
            "failed to enforce SQLite locking_mode = EXCLUSIVE",
        ));
    }
    Ok(())
}
