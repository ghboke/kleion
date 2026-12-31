#![forbid(unsafe_code)]

//! Unified second-factor provider abstraction (`kleion-factor`).
//!
//! Designed to be completely UI-agnostic, `Send + Sync`, and cancellable via
//! [`AtomicBool`], so both `kleion-cli` and future `gpui-fast` background executors can
//! run keyfile and hardware-token operations off the UI thread.

pub mod fido2;
pub mod keyfile;
pub mod yubikey;

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use kleion_crypto::{CryptoError, SlotType, keyslot::KeyslotRecord};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Errors returned by second-factor providers.
#[derive(Debug, Error)]
pub enum FactorError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("factor operation cancelled")]
    Cancelled,

    #[error("factor operation timed out")]
    Timeout,

    #[error("no compatible hardware security key found")]
    DeviceNotFound,

    #[error("hardware security key does not support required capability: {0}")]
    UnsupportedDevice(&'static str),

    #[error("hardware security key PIN required")]
    PinRequired,

    #[error("user verification or touch failed")]
    UserVerificationFailed,

    #[error("invalid factor request: {0}")]
    InvalidRequest(&'static str),
}

pub type Result<T> = core::result::Result<T, FactorError>;

/// UI-agnostic status events emitted while waiting on a second factor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactorEvent {
    WaitingForDevice,
    WaitingForTouch { label: String },
    WaitingForPin,
    Completed,
}

/// Execution context passed to [`FactorProvider`] calls for cooperative cancellation
/// and progress notifications.
pub struct FactorContext<'a> {
    cancel: &'a AtomicBool,
    on_event: Option<&'a (dyn Fn(FactorEvent) + Send + Sync)>,
}

impl<'a> FactorContext<'a> {
    /// Construct a context with a cancellation flag and optional event callback.
    pub fn new(
        cancel: &'a AtomicBool,
        on_event: Option<&'a (dyn Fn(FactorEvent) + Send + Sync)>,
    ) -> Self {
        Self { cancel, on_event }
    }

    /// Check whether cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// Return `Err(FactorError::Cancelled)` if cancellation has been requested.
    pub fn check_cancelled(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(FactorError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Emit a status event if a callback was registered.
    pub fn emit(&self, event: FactorEvent) {
        if let Some(cb) = self.on_event {
            cb(event);
        }
    }
}

/// Material produced when enrolling a new Tier 2 factor slot.
///
/// Automatically zeroizes `raw_output` on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EnrolledFactor {
    #[zeroize(skip)]
    pub slot_type: SlotType,
    #[zeroize(skip)]
    pub label: String,
    #[zeroize(skip)]
    pub credential_id: Option<Vec<u8>>,
    #[zeroize(skip)]
    pub rp_id: Option<String>,
    #[zeroize(skip)]
    pub challenge: Option<[u8; 32]>,
    pub raw_output: Zeroizing<Vec<u8>>,
}

/// Slot metadata needed to evaluate an existing Tier 2 factor slot.
#[derive(Debug, Clone, Copy)]
pub struct FactorChallenge<'a> {
    pub slot_type: SlotType,
    pub label: &'a str,
    pub credential_id: Option<&'a [u8]>,
    pub rp_id: Option<&'a str>,
    pub challenge: Option<&'a [u8; 32]>,
}

impl<'a> FactorChallenge<'a> {
    /// Build a challenge descriptor from a stored [`KeyslotRecord`].
    pub fn from_slot(slot: &'a KeyslotRecord) -> Self {
        Self {
            slot_type: slot.slot_type,
            label: &slot.label,
            credential_id: slot.credential_id.as_deref(),
            rp_id: slot.rp_id.as_deref(),
            challenge: slot.challenge.as_ref(),
        }
    }
}

/// Trait implemented by all Tier 2 second-factor backends (keyfile, FIDO2 `hmac-secret`,
/// YubiKey `HMAC-SHA1`).
pub trait FactorProvider: Send + Sync {
    /// The slot type produced and evaluated by this provider.
    fn slot_type(&self) -> SlotType;

    /// Enroll a new factor slot, generating any required credential or 32-byte challenge
    /// and computing its initial raw cryptographic output.
    fn enroll(&self, label: &str, ctx: &FactorContext<'_>) -> Result<EnrolledFactor>;

    /// Evaluate an enrolled factor slot against its stored challenge/credential metadata,
    /// returning the raw cryptographic output (`32B` for FIDO2/keyfile, `20B` for YubiKey).
    fn evaluate(
        &self,
        request: &FactorChallenge<'_>,
        ctx: &FactorContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>>;
}
