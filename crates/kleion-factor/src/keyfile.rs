//! High-entropy 48-byte `.keyfile` second-factor provider (`spec/format.md §3.1`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use kleion_crypto::{
    CryptoError, SecretKey, SlotType,
    keyslot::{KEYFILE_LEN, generate_keyfile, parse_keyfile},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    EnrolledFactor, FactorChallenge, FactorContext, FactorError, FactorEvent, FactorProvider,
    Result,
};

/// Tier 2 second-factor provider backed by a validated 48-byte Kleion `.keyfile`.
///
/// Only retains `SHA-256(payload)` in memory and zeroizes it on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyfileProvider {
    raw_output: SecretKey,
}

impl KeyfileProvider {
    /// Generate a fresh 48-byte `.keyfile` at `path` (atomically refusing to overwrite
    /// an existing file) and return a ready-to-use provider.
    pub fn generate_to_path(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let bytes = generate_keyfile()?;
        write_keyfile_exclusive(path, bytes.as_ref())?;
        Self::from_bytes(bytes.as_ref())
    }

    /// Load and validate a 48-byte `.keyfile` from disk.
    ///
    /// Checks file size before reading to avoid loading arbitrarily large non-keyfile
    /// files into memory.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let meta = fs::metadata(path)?;
        if meta.len() != u64::try_from(KEYFILE_LEN).unwrap_or(48) {
            return Err(FactorError::Crypto(CryptoError::InvalidKeyfile(
                "keyfile must be exactly 48 bytes",
            )));
        }
        let bytes = Zeroizing::new(fs::read(path)?);
        Self::from_bytes(&bytes)
    }

    /// Validate a 48-byte `.keyfile` buffer in memory.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw_output = parse_keyfile(bytes)?;
        Ok(Self { raw_output })
    }

    /// Return the 32-byte `SHA-256(payload)` output.
    pub fn raw_output(&self) -> &[u8; 32] {
        &self.raw_output
    }
}

impl FactorProvider for KeyfileProvider {
    fn slot_type(&self) -> SlotType {
        SlotType::Keyfile
    }

    fn enroll(&self, label: &str, ctx: &FactorContext<'_>) -> Result<EnrolledFactor> {
        ctx.check_cancelled()?;
        ctx.emit(FactorEvent::Completed);
        Ok(EnrolledFactor {
            slot_type: SlotType::Keyfile,
            label: label.to_owned(),
            credential_id: None,
            rp_id: None,
            challenge: None,
            raw_output: Zeroizing::new(self.raw_output.as_ref().to_vec()),
        })
    }

    fn evaluate(
        &self,
        request: &FactorChallenge<'_>,
        ctx: &FactorContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        ctx.check_cancelled()?;
        if request.slot_type != SlotType::Keyfile {
            return Err(FactorError::InvalidRequest(
                "KeyfileProvider can only evaluate SlotType::Keyfile",
            ));
        }
        if request.challenge.is_some() {
            return Err(FactorError::InvalidRequest(
                "keyfile challenge request must not specify a hardware challenge",
            ));
        }
        ctx.emit(FactorEvent::Completed);
        Ok(Zeroizing::new(self.raw_output.as_ref().to_vec()))
    }
}

fn write_keyfile_exclusive(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
