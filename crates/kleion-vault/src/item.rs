//! Item data model (CBOR with unknown-field preservation, `Zeroizing` secrets) and
//! encrypted CRUD / history / tombstone operations (`spec/format.md §5, §8.2`).

use std::collections::BTreeMap;

use ciborium::Value;
use kleion_crypto::{
    BlobUuid, COMMIT_LEN, HASH_LEN, ItemUuid, NONCE_LEN, SecretKey, VaultUuid, WRAPPED_KEY_LEN,
    aead::{
        INFO_ITEM_AEAD, aad_item_base, aad_wrap_dek, commit_open, commit_seal, pad_item_frame,
        unpad_item_frame, unwrap_key, wrap_key,
    },
    random_bytes, random_secret_key,
};
use rusqlite::{OptionalExtension, Transaction};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    Result, Vault, VaultError,
    manifest::{
        HistoryRowFields, ItemRowFields, compute_history_row_digest, compute_item_row_digest,
        write_manifest,
    },
};

/// Unified Kleion entry type (`1 = Entry`).
///
/// All items share a single extensible schema (`fields` + `custom` + `attachments`),
/// eliminating redundant per-category templates while keeping the binary row format intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u16)]
pub enum ItemType {
    #[default]
    Entry = 1,
}

impl TryFrom<u16> for ItemType {
    type Error = VaultError;

    fn try_from(value: u16) -> Result<Self> {
        match value {
            1 => Ok(Self::Entry),
            _ => Err(VaultError::InvalidFormat("unknown item_type")),
        }
    }
}

/// Sensitive field value automatically zeroized on drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretFieldValue {
    Text(Zeroizing<String>),
    Bytes(Zeroizing<Vec<u8>>),
}

impl SecretFieldValue {
    pub fn text(s: impl Into<String>) -> Self {
        Self::Text(Zeroizing::new(s.into()))
    }

    pub fn bytes(b: impl Into<Vec<u8>>) -> Self {
        Self::Bytes(Zeroizing::new(b.into()))
    }
}

/// User-defined custom field stored inside an item payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomField {
    pub name: String,
    pub kind: String,
    pub value: SecretFieldValue,
}

/// Encrypted attachment reference stored inside an item payload (`spec/format.md §5.2`).
#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentRef {
    pub blob_uuid: BlobUuid,
    pub filename: String,
    pub mime_type: String,
    pub total_size: u64,
    pub chunk_count: u32,
    pub plaintext_sha256: [u8; HASH_LEN],
    pub blob_key: SecretKey,
}

impl core::fmt::Debug for AttachmentRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AttachmentRef")
            .field("blob_uuid", &self.blob_uuid)
            .field("filename", &self.filename)
            .field("mime_type", &self.mime_type)
            .field("total_size", &self.total_size)
            .field("chunk_count", &self.chunk_count)
            .field("blob_key", &"[REDACTED]")
            .finish()
    }
}

/// Decrypted item CBOR payload preserving unknown top-level fields (`spec/format.md §5.2`).
#[derive(Debug, Clone, PartialEq)]
pub struct ItemPayload {
    pub schema: u32,
    pub item_type: ItemType,
    pub title: String,
    pub folder_id: Option<[u8; 16]>,
    pub tags: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
    pub fields: BTreeMap<String, SecretFieldValue>,
    pub custom: Vec<CustomField>,
    pub attachments: Vec<AttachmentRef>,
    /// Unknown top-level CBOR entries preserved verbatim on round-trip.
    pub unknown_fields: Vec<(Value, Value)>,
}

impl ItemPayload {
    /// Create a new v1 item payload with default empty collections.
    pub fn new(title: impl Into<String>, now_ms: u64) -> Self {
        Self {
            schema: 1,
            item_type: ItemType::Entry,
            title: title.into(),
            folder_id: None,
            tags: Vec::new(),
            created_at: now_ms,
            updated_at: now_ms,
            fields: BTreeMap::new(),
            custom: Vec::new(),
            attachments: Vec::new(),
            unknown_fields: Vec::new(),
        }
    }

    pub(crate) fn encode_cbor(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(10 + self.unknown_fields.len());
        entries.push((
            Value::Text("schema".into()),
            Value::Integer(self.schema.into()),
        ));
        entries.push((
            Value::Text("type".into()),
            Value::Integer((self.item_type as u16).into()),
        ));
        entries.push((Value::Text("title".into()), Value::Text(self.title.clone())));
        entries.push((
            Value::Text("folder_id".into()),
            match self.folder_id {
                Some(id) => Value::Bytes(id.to_vec()),
                None => Value::Null,
            },
        ));
        entries.push((
            Value::Text("tags".into()),
            Value::Array(self.tags.iter().map(|t| Value::Text(t.clone())).collect()),
        ));
        entries.push((
            Value::Text("created_at".into()),
            Value::Integer(self.created_at.into()),
        ));
        entries.push((
            Value::Text("updated_at".into()),
            Value::Integer(self.updated_at.into()),
        ));

        let fields_map = self
            .fields
            .iter()
            .map(|(k, v)| (Value::Text(k.clone()), encode_secret_field(v)))
            .collect();
        entries.push((Value::Text("fields".into()), Value::Map(fields_map)));

        let custom_arr = self
            .custom
            .iter()
            .map(|c| {
                Value::Map(vec![
                    (Value::Text("name".into()), Value::Text(c.name.clone())),
                    (Value::Text("kind".into()), Value::Text(c.kind.clone())),
                    (Value::Text("value".into()), encode_secret_field(&c.value)),
                ])
            })
            .collect();
        entries.push((Value::Text("custom".into()), Value::Array(custom_arr)));

        let att_arr = self
            .attachments
            .iter()
            .map(|a| {
                Value::Map(vec![
                    (
                        Value::Text("blob_uuid".into()),
                        Value::Bytes(a.blob_uuid.to_vec()),
                    ),
                    (
                        Value::Text("filename".into()),
                        Value::Text(a.filename.clone()),
                    ),
                    (
                        Value::Text("mime_type".into()),
                        Value::Text(a.mime_type.clone()),
                    ),
                    (
                        Value::Text("total_size".into()),
                        Value::Integer(a.total_size.into()),
                    ),
                    (
                        Value::Text("chunk_count".into()),
                        Value::Integer(a.chunk_count.into()),
                    ),
                    (
                        Value::Text("plaintext_sha256".into()),
                        Value::Bytes(a.plaintext_sha256.to_vec()),
                    ),
                    (
                        Value::Text("blob_key".into()),
                        Value::Bytes(a.blob_key.as_ref().to_vec()),
                    ),
                ])
            })
            .collect();
        entries.push((Value::Text("attachments".into()), Value::Array(att_arr)));

        for (k, v) in &self.unknown_fields {
            if let Value::Text(ref key_name) = *k
                && matches!(
                    key_name.as_str(),
                    "schema"
                        | "type"
                        | "title"
                        | "folder_id"
                        | "tags"
                        | "created_at"
                        | "updated_at"
                        | "fields"
                        | "custom"
                        | "attachments"
                )
            {
                return Err(VaultError::InvalidFormat(
                    "unknown_fields contains a reserved top-level item key",
                ));
            }
            entries.push((k.clone(), v.clone()));
        }

        let mut buf = Zeroizing::new(Vec::new());
        ciborium::into_writer(&Value::Map(entries), &mut *buf)
            .map_err(|e| VaultError::Serialization(e.to_string()))?;
        Ok(buf)
    }

    pub(crate) fn decode_cbor(bytes: &[u8]) -> Result<Self> {
        let val: Value =
            ciborium::from_reader(bytes).map_err(|e| VaultError::Serialization(e.to_string()))?;
        let map = match val {
            Value::Map(m) => m,
            _ => return Err(VaultError::InvalidFormat("item CBOR root must be a map")),
        };

        let mut schema: Option<u32> = None;
        let mut item_type: Option<ItemType> = None;
        let mut title: Option<String> = None;
        let mut folder_id: Option<[u8; 16]> = None;
        let mut tags = Vec::new();
        let mut created_at: Option<u64> = None;
        let mut updated_at: Option<u64> = None;
        let mut fields = BTreeMap::new();
        let mut custom = Vec::new();
        let mut attachments = Vec::new();
        let mut unknown_fields = Vec::new();

        for (k, v) in map {
            match k {
                Value::Text(ref key) => match key.as_str() {
                    "schema" => schema = Some(val_to_u32(&v, "schema")?),
                    "type" => item_type = Some(ItemType::try_from(val_to_u16(&v, "type")?)?),
                    "title" => title = Some(val_to_string(v, "title")?),
                    "folder_id" => {
                        folder_id = match v {
                            Value::Null => None,
                            Value::Bytes(b) => Some(
                                b.try_into()
                                    .map_err(|_| VaultError::InvalidFormat("folder_id length"))?,
                            ),
                            _ => return Err(VaultError::InvalidFormat("folder_id type")),
                        };
                    }
                    "tags" => {
                        let arr = match v {
                            Value::Array(a) => a,
                            _ => return Err(VaultError::InvalidFormat("tags must be array")),
                        };
                        for item in arr {
                            tags.push(val_to_string(item, "tag")?);
                        }
                    }
                    "created_at" => created_at = Some(val_to_u64(&v, "created_at")?),
                    "updated_at" => updated_at = Some(val_to_u64(&v, "updated_at")?),
                    "fields" => {
                        let fmap = match v {
                            Value::Map(m) => m,
                            _ => return Err(VaultError::InvalidFormat("fields must be map")),
                        };
                        for (fk, fv) in fmap {
                            let fname = val_to_string(fk, "field name")?;
                            fields.insert(fname, decode_secret_field(fv)?);
                        }
                    }
                    "custom" => {
                        let arr = match v {
                            Value::Array(a) => a,
                            _ => return Err(VaultError::InvalidFormat("custom must be array")),
                        };
                        for entry in arr {
                            custom.push(decode_custom_field(entry)?);
                        }
                    }
                    "attachments" => {
                        let arr = match v {
                            Value::Array(a) => a,
                            _ => {
                                return Err(VaultError::InvalidFormat("attachments must be array"));
                            }
                        };
                        for entry in arr {
                            attachments.push(decode_attachment_ref(entry)?);
                        }
                    }
                    _ => unknown_fields.push((k, v)),
                },
                _ => unknown_fields.push((k, v)),
            }
        }

        Ok(Self {
            schema: schema.ok_or(VaultError::InvalidFormat("item missing schema"))?,
            item_type: item_type.ok_or(VaultError::InvalidFormat("item missing type"))?,
            title: title.ok_or(VaultError::InvalidFormat("item missing title"))?,
            folder_id,
            tags,
            created_at: created_at.ok_or(VaultError::InvalidFormat("item missing created_at"))?,
            updated_at: updated_at.ok_or(VaultError::InvalidFormat("item missing updated_at"))?,
            fields,
            custom,
            attachments,
            unknown_fields,
        })
    }
}

/// Decrypted item view returned by [`Vault::get_item`], [`Vault::list_items`], and
/// [`Vault::get_item_history`].
#[derive(Debug, Clone, PartialEq)]
pub struct ItemRecord {
    pub item_uuid: ItemUuid,
    pub origin_vault_uuid: VaultUuid,
    pub revision: u64,
    pub base_revision: u64,
    pub item_type: ItemType,
    pub is_deleted: bool,
    pub payload: Option<ItemPayload>,
    pub deleted_at: Option<u64>,
}

fn encode_secret_field(val: &SecretFieldValue) -> Value {
    match val {
        SecretFieldValue::Text(s) => Value::Text((**s).clone()),
        SecretFieldValue::Bytes(b) => Value::Bytes((**b).clone()),
    }
}

fn decode_secret_field(val: Value) -> Result<SecretFieldValue> {
    match val {
        Value::Text(s) => Ok(SecretFieldValue::Text(Zeroizing::new(s))),
        Value::Bytes(b) => Ok(SecretFieldValue::Bytes(Zeroizing::new(b))),
        _ => Err(VaultError::InvalidFormat(
            "secret field must be text or bytes",
        )),
    }
}

fn decode_custom_field(val: Value) -> Result<CustomField> {
    let map = match val {
        Value::Map(m) => m,
        _ => return Err(VaultError::InvalidFormat("custom field entry must be map")),
    };
    let mut name = None;
    let mut kind = None;
    let mut value = None;
    for (k, v) in map {
        if let Value::Text(key) = k {
            match key.as_str() {
                "name" => name = Some(val_to_string(v, "custom.name")?),
                "kind" => kind = Some(val_to_string(v, "custom.kind")?),
                "value" => value = Some(decode_secret_field(v)?),
                _ => {}
            }
        }
    }
    Ok(CustomField {
        name: name.ok_or(VaultError::InvalidFormat("custom field missing name"))?,
        kind: kind.ok_or(VaultError::InvalidFormat("custom field missing kind"))?,
        value: value.ok_or(VaultError::InvalidFormat("custom field missing value"))?,
    })
}

fn decode_attachment_ref(val: Value) -> Result<AttachmentRef> {
    let map = match val {
        Value::Map(m) => m,
        _ => return Err(VaultError::InvalidFormat("attachment entry must be map")),
    };
    let mut blob_uuid = None;
    let mut filename = None;
    let mut mime_type = None;
    let mut total_size = None;
    let mut chunk_count = None;
    let mut plaintext_sha256 = None;
    let mut blob_key = None;

    for (k, v) in map {
        if let Value::Text(key) = k {
            match key.as_str() {
                "blob_uuid" => {
                    let b = val_to_bytes(v, "attachment.blob_uuid")?;
                    blob_uuid =
                        Some(b.try_into().map_err(|_| {
                            VaultError::InvalidFormat("attachment.blob_uuid length")
                        })?);
                }
                "filename" => filename = Some(val_to_string(v, "attachment.filename")?),
                "mime_type" => mime_type = Some(val_to_string(v, "attachment.mime_type")?),
                "total_size" => total_size = Some(val_to_u64(&v, "attachment.total_size")?),
                "chunk_count" => chunk_count = Some(val_to_u32(&v, "attachment.chunk_count")?),
                "plaintext_sha256" => {
                    let b = val_to_bytes(v, "attachment.plaintext_sha256")?;
                    plaintext_sha256 = Some(b.try_into().map_err(|_| {
                        VaultError::InvalidFormat("attachment.plaintext_sha256 length")
                    })?);
                }
                "blob_key" => {
                    let b = Zeroizing::new(val_to_bytes(v, "attachment.blob_key")?);
                    let arr: [u8; 32] = b
                        .as_slice()
                        .try_into()
                        .map_err(|_| VaultError::InvalidFormat("attachment.blob_key length"))?;
                    blob_key = Some(SecretKey::new(arr));
                }
                _ => {}
            }
        }
    }

    Ok(AttachmentRef {
        blob_uuid: blob_uuid.ok_or(VaultError::InvalidFormat("attachment missing blob_uuid"))?,
        filename: filename.ok_or(VaultError::InvalidFormat("attachment missing filename"))?,
        mime_type: mime_type.ok_or(VaultError::InvalidFormat("attachment missing mime_type"))?,
        total_size: total_size.ok_or(VaultError::InvalidFormat("attachment missing total_size"))?,
        chunk_count: chunk_count
            .ok_or(VaultError::InvalidFormat("attachment missing chunk_count"))?,
        plaintext_sha256: plaintext_sha256.ok_or(VaultError::InvalidFormat(
            "attachment missing plaintext_sha256",
        ))?,
        blob_key: blob_key.ok_or(VaultError::InvalidFormat("attachment missing blob_key"))?,
    })
}

fn val_to_string(v: Value, label: &'static str) -> Result<String> {
    match v {
        Value::Text(s) => Ok(s),
        _ => Err(VaultError::InvalidFormat(label)),
    }
}

fn val_to_bytes(v: Value, label: &'static str) -> Result<Vec<u8>> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(VaultError::InvalidFormat(label)),
    }
}

fn val_to_u64(v: &Value, label: &'static str) -> Result<u64> {
    match v {
        Value::Integer(i) => {
            let n: i128 = (*i).into();
            u64::try_from(n).map_err(|_| VaultError::InvalidFormat(label))
        }
        _ => Err(VaultError::InvalidFormat(label)),
    }
}

fn val_to_u32(v: &Value, label: &'static str) -> Result<u32> {
    let n = val_to_u64(v, label)?;
    u32::try_from(n).map_err(|_| VaultError::InvalidFormat(label))
}

fn val_to_u16(v: &Value, label: &'static str) -> Result<u16> {
    let n = val_to_u64(v, label)?;
    u16::try_from(n).map_err(|_| VaultError::InvalidFormat(label))
}

fn encode_tombstone_cbor(item_type: ItemType, deleted_at: u64) -> Result<Zeroizing<Vec<u8>>> {
    let map = Value::Map(vec![
        (Value::Text("schema".into()), Value::Integer(1u32.into())),
        (
            Value::Text("type".into()),
            Value::Integer((item_type as u16).into()),
        ),
        (
            Value::Text("deleted_at".into()),
            Value::Integer(deleted_at.into()),
        ),
    ]);
    let mut buf = Zeroizing::new(Vec::new());
    ciborium::into_writer(&map, &mut *buf).map_err(|e| VaultError::Serialization(e.to_string()))?;
    Ok(buf)
}

fn decode_tombstone_cbor(bytes: &[u8]) -> Result<u64> {
    let val: Value =
        ciborium::from_reader(bytes).map_err(|e| VaultError::Serialization(e.to_string()))?;
    let map = match val {
        Value::Map(m) => m,
        _ => return Err(VaultError::InvalidFormat("tombstone CBOR root must be map")),
    };
    for (k, v) in map {
        if let Value::Text(key) = k
            && key == "deleted_at"
        {
            return val_to_u64(&v, "deleted_at");
        }
    }
    Err(VaultError::InvalidFormat("tombstone missing deleted_at"))
}

struct StoredItemRow {
    item_uuid: ItemUuid,
    origin_vault_uuid: VaultUuid,
    revision: u64,
    base_revision: u64,
    item_type: u16,
    is_deleted: bool,
    wrapped_item_key: [u8; WRAPPED_KEY_LEN],
    nonce: [u8; NONCE_LEN],
    commit_tag: [u8; COMMIT_LEN],
    ciphertext: Vec<u8>,
    row_digest: [u8; HASH_LEN],
}

impl Vault {
    /// Create a new encrypted item with a fresh random `item_uuid` and `DEK`.
    pub fn create_item(&mut self, payload: &ItemPayload) -> Result<ItemUuid> {
        let item_uuid = random_bytes::<16>()?;
        let origin_vault_uuid = self.header.vault_uuid;
        let revision = 1u64;
        let base_revision = 0u64;
        let item_type_u16 = payload.item_type as u16;

        let cbor = payload.encode_cbor()?;
        let frame = pad_item_frame(&cbor)?;
        let dek = random_secret_key()?;

        let sealed = commit_seal(
            &dek,
            INFO_ITEM_AEAD,
            aad_item_base(
                &origin_vault_uuid,
                &item_uuid,
                revision,
                item_type_u16,
                false,
            ),
            &frame,
        )?;
        let aad_ik = aad_wrap_dek(
            &self.header.vault_uuid,
            &origin_vault_uuid,
            &item_uuid,
            revision,
            "items",
        )?;
        let wrapped_ik = wrap_key(&self.unlocked.subkeys.k_item, &aad_ik, &dek)?;
        let row_digest = compute_item_row_digest(&ItemRowFields {
            item_uuid: &item_uuid,
            origin_vault_uuid: &origin_vault_uuid,
            revision,
            base_revision,
            item_type: item_type_u16,
            is_deleted: false,
            wrapped_item_key: &wrapped_ik,
            nonce: &sealed.nonce,
            commit_tag: &sealed.commit,
            ciphertext: &sealed.ciphertext,
        })?;

        let next_ver = self.next_version_counter()?;
        self.verify_pre_write_integrity()?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO items
             (item_uuid, origin_vault_uuid, revision, base_revision, item_type, is_deleted,
              wrapped_item_key, nonce, commit_tag, ciphertext, row_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![
                item_uuid.as_slice(),
                origin_vault_uuid.as_slice(),
                1i64,
                0i64,
                i64::from(item_type_u16),
                wrapped_ik.as_slice(),
                sealed.nonce.as_slice(),
                sealed.commit.as_slice(),
                sealed.ciphertext.as_slice(),
                row_digest.as_slice(),
            ],
        )?;
        let manifest = write_manifest(
            &tx,
            &self.unlocked.subkeys.k_mac,
            &self.header.vault_uuid,
            next_ver,
        )?;
        tx.commit()?;
        self.record_manifest(&manifest);

        Ok(item_uuid)
    }

    /// Create multiple encrypted items in a single SQLite transaction, recomputing
    /// `manifest` only once at the end (significantly faster for bulk imports).
    pub fn create_items_batch(&mut self, payloads: &[ItemPayload]) -> Result<Vec<ItemUuid>> {
        if payloads.is_empty() {
            return Ok(Vec::new());
        }

        let origin_vault_uuid = self.header.vault_uuid;
        let next_ver = self.next_version_counter()?;

        // Encrypt all items before opening the write transaction to minimize lock duration.
        struct PreparedItem {
            item_uuid: ItemUuid,
            item_type_u16: u16,
            wrapped_ik: [u8; WRAPPED_KEY_LEN],
            nonce: [u8; NONCE_LEN],
            commit: [u8; COMMIT_LEN],
            ciphertext: Vec<u8>,
            row_digest: [u8; HASH_LEN],
        }

        let mut prepared = Vec::with_capacity(payloads.len());
        let mut uuids = Vec::with_capacity(payloads.len());

        for payload in payloads {
            let item_uuid = random_bytes::<16>()?;
            let item_type_u16 = payload.item_type as u16;
            let cbor = payload.encode_cbor()?;
            let frame = pad_item_frame(&cbor)?;
            let dek = random_secret_key()?;

            let sealed = commit_seal(
                &dek,
                INFO_ITEM_AEAD,
                aad_item_base(&origin_vault_uuid, &item_uuid, 1, item_type_u16, false),
                &frame,
            )?;
            let aad_ik = aad_wrap_dek(
                &self.header.vault_uuid,
                &origin_vault_uuid,
                &item_uuid,
                1,
                "items",
            )?;
            let wrapped_ik = wrap_key(&self.unlocked.subkeys.k_item, &aad_ik, &dek)?;
            let row_digest = compute_item_row_digest(&ItemRowFields {
                item_uuid: &item_uuid,
                origin_vault_uuid: &origin_vault_uuid,
                revision: 1,
                base_revision: 0,
                item_type: item_type_u16,
                is_deleted: false,
                wrapped_item_key: &wrapped_ik,
                nonce: &sealed.nonce,
                commit_tag: &sealed.commit,
                ciphertext: &sealed.ciphertext,
            })?;

            uuids.push(item_uuid);
            prepared.push(PreparedItem {
                item_uuid,
                item_type_u16,
                wrapped_ik,
                nonce: sealed.nonce,
                commit: sealed.commit,
                ciphertext: sealed.ciphertext,
                row_digest,
            });
        }

        self.verify_pre_write_integrity()?;
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO items
                 (item_uuid, origin_vault_uuid, revision, base_revision, item_type, is_deleted,
                  wrapped_item_key, nonce, commit_tag, ciphertext, row_digest)
                 VALUES (?1, ?2, 1, 0, ?3, 0, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for item in &prepared {
                stmt.execute(rusqlite::params![
                    item.item_uuid.as_slice(),
                    origin_vault_uuid.as_slice(),
                    i64::from(item.item_type_u16),
                    item.wrapped_ik.as_slice(),
                    item.nonce.as_slice(),
                    item.commit.as_slice(),
                    item.ciphertext.as_slice(),
                    item.row_digest.as_slice(),
                ])?;
            }
        }
        let manifest = write_manifest(
            &tx,
            &self.unlocked.subkeys.k_mac,
            &self.header.vault_uuid,
            next_ver,
        )?;
        tx.commit()?;
        self.record_manifest(&manifest);

        Ok(uuids)
    }

    /// Update an existing item with a fresh `DEK`, archiving the previous revision into
    /// `history` (re-wrapping its `DEK` under `table="history"`).
    ///
    /// Returns the new revision number.
    pub fn update_item(
        &mut self,
        item_uuid: &ItemUuid,
        payload: &ItemPayload,
        max_history: Option<usize>,
    ) -> Result<u64> {
        let next_ver = self.next_version_counter()?;
        self.verify_pre_write_integrity()?;
        let tx = self.conn.transaction()?;
        let old = load_item_row(&tx, item_uuid)?.ok_or(VaultError::NotFound)?;

        archive_item_to_history(
            &tx,
            &self.header.vault_uuid,
            &self.unlocked.subkeys.k_item,
            &old,
            max_history,
        )?;

        let new_rev = old
            .revision
            .checked_add(1)
            .ok_or(VaultError::InvalidFormat("item revision overflow"))?;
        let item_type_u16 = payload.item_type as u16;
        let cbor = payload.encode_cbor()?;
        let frame = pad_item_frame(&cbor)?;
        let new_dek = random_secret_key()?;

        let sealed = commit_seal(
            &new_dek,
            INFO_ITEM_AEAD,
            aad_item_base(
                &old.origin_vault_uuid,
                item_uuid,
                new_rev,
                item_type_u16,
                false,
            ),
            &frame,
        )?;
        let aad_ik = aad_wrap_dek(
            &self.header.vault_uuid,
            &old.origin_vault_uuid,
            item_uuid,
            new_rev,
            "items",
        )?;
        let wrapped_ik = wrap_key(&self.unlocked.subkeys.k_item, &aad_ik, &new_dek)?;
        let row_digest = compute_item_row_digest(&ItemRowFields {
            item_uuid,
            origin_vault_uuid: &old.origin_vault_uuid,
            revision: new_rev,
            base_revision: old.base_revision,
            item_type: item_type_u16,
            is_deleted: false,
            wrapped_item_key: &wrapped_ik,
            nonce: &sealed.nonce,
            commit_tag: &sealed.commit,
            ciphertext: &sealed.ciphertext,
        })?;

        tx.execute(
            "UPDATE items SET
                revision = ?1, item_type = ?2, is_deleted = 0,
                wrapped_item_key = ?3, nonce = ?4, commit_tag = ?5,
                ciphertext = ?6, row_digest = ?7
             WHERE item_uuid = ?8",
            rusqlite::params![
                i64::try_from(new_rev)
                    .map_err(|_| VaultError::InvalidFormat("revision overflow"))?,
                i64::from(item_type_u16),
                wrapped_ik.as_slice(),
                sealed.nonce.as_slice(),
                sealed.commit.as_slice(),
                sealed.ciphertext.as_slice(),
                row_digest.as_slice(),
                item_uuid.as_slice(),
            ],
        )?;

        let manifest = write_manifest(
            &tx,
            &self.unlocked.subkeys.k_mac,
            &self.header.vault_uuid,
            next_ver,
        )?;
        tx.commit()?;
        self.record_manifest(&manifest);

        Ok(new_rev)
    }

    /// Logically delete an item by archiving the previous revision to `history` and
    /// writing a minimal tombstone row (`is_deleted = 1`) with a fresh `DEK`.
    pub fn delete_item(
        &mut self,
        item_uuid: &ItemUuid,
        deleted_at_ms: u64,
        max_history: Option<usize>,
    ) -> Result<u64> {
        let next_ver = self.next_version_counter()?;
        self.verify_pre_write_integrity()?;
        let tx = self.conn.transaction()?;
        let old = load_item_row(&tx, item_uuid)?.ok_or(VaultError::NotFound)?;

        archive_item_to_history(
            &tx,
            &self.header.vault_uuid,
            &self.unlocked.subkeys.k_item,
            &old,
            max_history,
        )?;

        let new_rev = old
            .revision
            .checked_add(1)
            .ok_or(VaultError::InvalidFormat("item revision overflow"))?;
        let item_type = ItemType::try_from(old.item_type)?;
        let tombstone_cbor = encode_tombstone_cbor(item_type, deleted_at_ms)?;
        let frame = pad_item_frame(&tombstone_cbor)?;
        let new_dek = random_secret_key()?;

        let sealed = commit_seal(
            &new_dek,
            INFO_ITEM_AEAD,
            aad_item_base(
                &old.origin_vault_uuid,
                item_uuid,
                new_rev,
                old.item_type,
                true,
            ),
            &frame,
        )?;
        let aad_ik = aad_wrap_dek(
            &self.header.vault_uuid,
            &old.origin_vault_uuid,
            item_uuid,
            new_rev,
            "items",
        )?;
        let wrapped_ik = wrap_key(&self.unlocked.subkeys.k_item, &aad_ik, &new_dek)?;
        let row_digest = compute_item_row_digest(&ItemRowFields {
            item_uuid,
            origin_vault_uuid: &old.origin_vault_uuid,
            revision: new_rev,
            base_revision: old.base_revision,
            item_type: old.item_type,
            is_deleted: true,
            wrapped_item_key: &wrapped_ik,
            nonce: &sealed.nonce,
            commit_tag: &sealed.commit,
            ciphertext: &sealed.ciphertext,
        })?;

        tx.execute(
            "UPDATE items SET
                revision = ?1, is_deleted = 1,
                wrapped_item_key = ?2, nonce = ?3, commit_tag = ?4,
                ciphertext = ?5, row_digest = ?6
             WHERE item_uuid = ?7",
            rusqlite::params![
                i64::try_from(new_rev)
                    .map_err(|_| VaultError::InvalidFormat("revision overflow"))?,
                wrapped_ik.as_slice(),
                sealed.nonce.as_slice(),
                sealed.commit.as_slice(),
                sealed.ciphertext.as_slice(),
                row_digest.as_slice(),
                item_uuid.as_slice(),
            ],
        )?;

        let manifest = write_manifest(
            &tx,
            &self.unlocked.subkeys.k_mac,
            &self.header.vault_uuid,
            next_ver,
        )?;
        tx.commit()?;
        self.record_manifest(&manifest);

        Ok(new_rev)
    }

    /// Restore a logically deleted (`is_deleted = 1`) item from its latest non-deleted
    /// revision in `history`, writing a fresh active revision (`is_deleted = 0`) with a
    /// new independent `DEK` and updating `manifest`.
    pub fn restore_item(
        &mut self,
        item_uuid: &ItemUuid,
        restored_at_ms: u64,
        max_history: Option<usize>,
    ) -> Result<u64> {
        let current = self.get_item(item_uuid)?;
        if !current.is_deleted {
            return Err(VaultError::InvalidFormat("item is not deleted"));
        }
        let history = self.get_item_history(item_uuid)?;
        let mut payload = history
            .into_iter()
            .find_map(|rec| if !rec.is_deleted { rec.payload } else { None })
            .ok_or(VaultError::NotFound)?;
        payload.updated_at = restored_at_ms;
        self.update_item(item_uuid, &payload, max_history)
    }

    /// Physically remove all tombstoned (`is_deleted = 1`) items and their history rows,
    /// update `manifest`, and run `VACUUM` to scrub SQLite freelist pages.
    pub fn purge_deleted(&mut self) -> Result<usize> {
        let next_ver = self.next_version_counter()?;
        self.verify_pre_write_integrity()?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM history WHERE item_uuid IN (SELECT item_uuid FROM items WHERE is_deleted = 1)",
            [],
        )?;
        let purged = tx.execute("DELETE FROM items WHERE is_deleted = 1", [])?;
        if purged > 0 {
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
        Ok(purged)
    }

    /// Read, verify `row_digest`, and decrypt a single item from `items`.
    pub fn get_item(&self, item_uuid: &ItemUuid) -> Result<ItemRecord> {
        let row = load_item_row(&self.conn, item_uuid)?.ok_or(VaultError::NotFound)?;
        self.decrypt_item_row(&row, "items")
    }

    /// List and decrypt all items in `items` (optionally including tombstones).
    pub fn list_items(&self, include_deleted: bool) -> Result<Vec<ItemRecord>> {
        let sql = if include_deleted {
            "SELECT item_uuid, origin_vault_uuid, revision, base_revision, item_type, is_deleted,
                    wrapped_item_key, nonce, commit_tag, ciphertext, row_digest
             FROM items ORDER BY item_uuid ASC"
        } else {
            "SELECT item_uuid, origin_vault_uuid, revision, base_revision, item_type, is_deleted,
                    wrapped_item_key, nonce, commit_tag, ciphertext, row_digest
             FROM items WHERE is_deleted = 0 ORDER BY item_uuid ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let stored = parse_item_row(r)?;
            out.push(self.decrypt_item_row(&stored, "items")?);
        }
        Ok(out)
    }

    /// Read, verify `row_digest`, and decrypt all archived revisions of `item_uuid`
    /// ordered from newest to oldest.
    pub fn get_item_history(&self, item_uuid: &ItemUuid) -> Result<Vec<ItemRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT item_uuid, revision, origin_vault_uuid, item_type, is_deleted,
                    wrapped_item_key, nonce, commit_tag, ciphertext, row_digest
             FROM history WHERE item_uuid = ?1 ORDER BY revision DESC",
        )?;
        let mut rows = stmt.query([item_uuid.as_slice()])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let stored = parse_history_row(r)?;
            out.push(self.decrypt_item_row(&stored, "history")?);
        }
        Ok(out)
    }

    fn decrypt_item_row(&self, row: &StoredItemRow, table: &str) -> Result<ItemRecord> {
        // Verify stored row_digest before decrypting
        let computed = if table == "items" {
            compute_item_row_digest(&ItemRowFields {
                item_uuid: &row.item_uuid,
                origin_vault_uuid: &row.origin_vault_uuid,
                revision: row.revision,
                base_revision: row.base_revision,
                item_type: row.item_type,
                is_deleted: row.is_deleted,
                wrapped_item_key: &row.wrapped_item_key,
                nonce: &row.nonce,
                commit_tag: &row.commit_tag,
                ciphertext: &row.ciphertext,
            })?
        } else {
            compute_history_row_digest(&HistoryRowFields {
                item_uuid: &row.item_uuid,
                revision: row.revision,
                origin_vault_uuid: &row.origin_vault_uuid,
                item_type: row.item_type,
                is_deleted: row.is_deleted,
                wrapped_item_key: &row.wrapped_item_key,
                nonce: &row.nonce,
                commit_tag: &row.commit_tag,
                ciphertext: &row.ciphertext,
            })?
        };
        if !bool::from(computed.ct_eq(&row.row_digest)) {
            return Err(VaultError::IntegrityMismatch("item row_digest mismatch"));
        }

        let aad_ik = aad_wrap_dek(
            &self.header.vault_uuid,
            &row.origin_vault_uuid,
            &row.item_uuid,
            row.revision,
            table,
        )?;
        let dek = unwrap_key(
            &self.unlocked.subkeys.k_item,
            &aad_ik,
            &row.wrapped_item_key,
        )?;
        let frame = commit_open(
            &dek,
            INFO_ITEM_AEAD,
            aad_item_base(
                &row.origin_vault_uuid,
                &row.item_uuid,
                row.revision,
                row.item_type,
                row.is_deleted,
            ),
            &row.nonce,
            &row.commit_tag,
            &row.ciphertext,
        )?;
        let cbor = unpad_item_frame(&frame)?;
        let item_type = ItemType::try_from(row.item_type)?;

        let (payload, deleted_at) = if row.is_deleted {
            (None, Some(decode_tombstone_cbor(&cbor)?))
        } else {
            (Some(ItemPayload::decode_cbor(&cbor)?), None)
        };

        Ok(ItemRecord {
            item_uuid: row.item_uuid,
            origin_vault_uuid: row.origin_vault_uuid,
            revision: row.revision,
            base_revision: row.base_revision,
            item_type,
            is_deleted: row.is_deleted,
            payload,
            deleted_at,
        })
    }
}

fn load_item_row(
    conn: &rusqlite::Connection,
    item_uuid: &ItemUuid,
) -> Result<Option<StoredItemRow>> {
    conn.query_row(
        "SELECT item_uuid, origin_vault_uuid, revision, base_revision, item_type, is_deleted,
                wrapped_item_key, nonce, commit_tag, ciphertext, row_digest
         FROM items WHERE item_uuid = ?1",
        [item_uuid.as_slice()],
        parse_item_row_sql,
    )
    .optional()?
    .transpose()
}

fn parse_item_row_sql(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<StoredItemRow>> {
    Ok(parse_item_row(r))
}

fn parse_item_row(r: &rusqlite::Row<'_>) -> Result<StoredItemRow> {
    Ok(StoredItemRow {
        item_uuid: r
            .get::<_, Vec<u8>>(0)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("item_uuid length"))?,
        origin_vault_uuid: r
            .get::<_, Vec<u8>>(1)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("origin_vault_uuid length"))?,
        revision: u64::try_from(r.get::<_, i64>(2)?)
            .map_err(|_| VaultError::IntegrityMismatch("item revision"))?,
        base_revision: u64::try_from(r.get::<_, i64>(3)?)
            .map_err(|_| VaultError::IntegrityMismatch("item base_revision"))?,
        item_type: u16::try_from(r.get::<_, i64>(4)?)
            .map_err(|_| VaultError::IntegrityMismatch("item_type"))?,
        is_deleted: match r.get::<_, i64>(5)? {
            0 => false,
            1 => true,
            _ => return Err(VaultError::IntegrityMismatch("is_deleted")),
        },
        wrapped_item_key: r
            .get::<_, Vec<u8>>(6)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("wrapped_item_key length"))?,
        nonce: r
            .get::<_, Vec<u8>>(7)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("item nonce length"))?,
        commit_tag: r
            .get::<_, Vec<u8>>(8)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("item commit_tag length"))?,
        ciphertext: r.get(9)?,
        row_digest: r
            .get::<_, Vec<u8>>(10)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("item row_digest length"))?,
    })
}

fn parse_history_row(r: &rusqlite::Row<'_>) -> Result<StoredItemRow> {
    Ok(StoredItemRow {
        item_uuid: r
            .get::<_, Vec<u8>>(0)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("history item_uuid length"))?,
        revision: u64::try_from(r.get::<_, i64>(1)?)
            .map_err(|_| VaultError::IntegrityMismatch("history revision"))?,
        origin_vault_uuid: r
            .get::<_, Vec<u8>>(2)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("history origin_vault_uuid length"))?,
        base_revision: 0,
        item_type: u16::try_from(r.get::<_, i64>(3)?)
            .map_err(|_| VaultError::IntegrityMismatch("history item_type"))?,
        is_deleted: match r.get::<_, i64>(4)? {
            0 => false,
            1 => true,
            _ => return Err(VaultError::IntegrityMismatch("history is_deleted")),
        },
        wrapped_item_key: r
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
        row_digest: r
            .get::<_, Vec<u8>>(9)?
            .try_into()
            .map_err(|_| VaultError::IntegrityMismatch("history row_digest"))?,
    })
}

fn archive_item_to_history(
    tx: &Transaction<'_>,
    vault_uuid: &VaultUuid,
    k_item: &SecretKey,
    old: &StoredItemRow,
    max_history: Option<usize>,
) -> Result<()> {
    if max_history == Some(0) {
        return Ok(());
    }

    // Unwrap DEK under `items` AAD and re-wrap under `history` AAD (spec/format.md §8.2)
    let aad_old = aad_wrap_dek(
        vault_uuid,
        &old.origin_vault_uuid,
        &old.item_uuid,
        old.revision,
        "items",
    )?;
    let dek = unwrap_key(k_item, &aad_old, &old.wrapped_item_key)?;
    let aad_hist = aad_wrap_dek(
        vault_uuid,
        &old.origin_vault_uuid,
        &old.item_uuid,
        old.revision,
        "history",
    )?;
    let wrapped_hist_key = wrap_key(k_item, &aad_hist, &dek)?;
    let hist_digest = compute_history_row_digest(&HistoryRowFields {
        item_uuid: &old.item_uuid,
        revision: old.revision,
        origin_vault_uuid: &old.origin_vault_uuid,
        item_type: old.item_type,
        is_deleted: old.is_deleted,
        wrapped_item_key: &wrapped_hist_key,
        nonce: &old.nonce,
        commit_tag: &old.commit_tag,
        ciphertext: &old.ciphertext,
    })?;

    tx.execute(
        "INSERT INTO history
         (item_uuid, revision, origin_vault_uuid, item_type, is_deleted,
          wrapped_item_key, nonce, commit_tag, ciphertext, row_digest)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        rusqlite::params![
            old.item_uuid.as_slice(),
            i64::try_from(old.revision)
                .map_err(|_| VaultError::InvalidFormat("history revision overflow"))?,
            old.origin_vault_uuid.as_slice(),
            i64::from(old.item_type),
            i64::from(u8::from(old.is_deleted)),
            wrapped_hist_key.as_slice(),
            old.nonce.as_slice(),
            old.commit_tag.as_slice(),
            old.ciphertext.as_slice(),
            hist_digest.as_slice(),
        ],
    )?;

    if let Some(limit) = max_history {
        let limit_i64 =
            i64::try_from(limit).map_err(|_| VaultError::InvalidFormat("max_history overflow"))?;
        tx.execute(
            "DELETE FROM history
             WHERE item_uuid = ?1 AND revision NOT IN (
                 SELECT revision FROM history WHERE item_uuid = ?1
                 ORDER BY revision DESC LIMIT ?2
             )",
            rusqlite::params![old.item_uuid.as_slice(), limit_i64],
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use kleion_crypto::KdfParams;
    use tempfile::tempdir;

    use crate::{
        Vault, VaultError, VaultMeta,
        item::{ItemPayload, SecretFieldValue},
    };

    #[test]
    fn restore_deleted_item_recovers_payload_and_preserves_integrity() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("restore.kleion");
        let kdf = KdfParams {
            m_cost: 32 * 1024,
            t_cost: 2,
            p_cost: 1,
        };
        let (mut vault, _) = Vault::create_tier1(
            &path,
            b"master-pass",
            kdf,
            &VaultMeta::new("RestoreTest", 100),
            false,
        )
        .unwrap();

        let mut payload = ItemPayload::new("GitHub", 100);
        payload
            .fields
            .insert("username".into(), SecretFieldValue::text("octocat"));
        payload
            .fields
            .insert("password".into(), SecretFieldValue::text("s3cr3t-pw"));
        let uuid = vault.create_item(&payload).unwrap();

        // Active item cannot be restored
        assert!(matches!(
            vault.restore_item(&uuid, 200, Some(20)),
            Err(VaultError::InvalidFormat(_))
        ));

        // Soft-delete -> tombstone
        let del_rev = vault.delete_item(&uuid, 200, Some(20)).unwrap();
        assert_eq!(del_rev, 2);
        let tomb = vault.get_item(&uuid).unwrap();
        assert!(tomb.is_deleted);
        assert!(tomb.payload.is_none());

        // Restore -> active again with original fields and updated timestamp
        let res_rev = vault.restore_item(&uuid, 300, Some(20)).unwrap();
        assert_eq!(res_rev, 3);
        let restored = vault.get_item(&uuid).unwrap();
        assert!(!restored.is_deleted);
        let p = restored.payload.expect("restored payload");
        assert_eq!(p.title, "GitHub");
        assert_eq!(p.updated_at, 300);
        assert!(matches!(
            p.fields.get("password"),
            Some(SecretFieldValue::Text(s)) if s.as_str() == "s3cr3t-pw"
        ));

        // Full manifest / row_digest integrity must pass
        vault.verify_integrity().unwrap();
    }
}
