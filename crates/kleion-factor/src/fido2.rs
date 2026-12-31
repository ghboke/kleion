//! FIDO2 `hmac-secret` second-factor provider abstraction and Windows API v3 gating
//! (`spec/format.md §3`, `docs/design-v1.md §12`).

use kleion_crypto::{KEY_LEN, SlotType, random_bytes};
use zeroize::Zeroizing;

use crate::{
    EnrolledFactor, FactorChallenge, FactorContext, FactorError, FactorEvent, FactorProvider,
    Result,
};

/// Minimum Windows `webauthn.dll` API version that returns `hmac-secret` outputs
/// (`WEBAUTHN_API_VERSION_3`, Windows 11 22H2+).
pub const WINDOWS_MIN_WEBAUTHN_HMAC_SECRET_API: u32 = 3;

/// Default relying-party identifier for Kleion FIDO2 credentials.
pub const DEFAULT_FIDO2_RP_ID: &str = "kleion.local";

/// Capability probe result describing whether a platform WebAuthn stack can return
/// FIDO2 `hmac-secret` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebAuthnHmacSupport {
    /// Supported natively by the OS WebAuthn/CTAP2 stack.
    Supported { api_version: u32 },
    /// Unavailable on this OS version (e.g., Windows 10 LTSC 2021 `webauthn.dll` API v2).
    Unsupported {
        api_version: Option<u32>,
        reason: &'static str,
    },
}

impl WebAuthnHmacSupport {
    /// Evaluate a detected Windows `WebAuthNGetApiVersionNumber()` value.
    pub fn from_windows_api_version(version: Option<u32>) -> Self {
        match version {
            Some(v) if v >= WINDOWS_MIN_WEBAUTHN_HMAC_SECRET_API => {
                Self::Supported { api_version: v }
            }
            Some(v) => Self::Unsupported {
                api_version: Some(v),
                reason: "Windows WebAuthn API < v3 does not return hmac-secret output; requires Windows 11 22H2+ (API v3+) or YubiKey HMAC-SHA1",
            },
            None => Self::Unsupported {
                api_version: None,
                reason: "webauthn.dll not available on this Windows installation",
            },
        }
    }

    /// Return `Ok(())` if supported, or a descriptive [`FactorError::UnsupportedDevice`].
    pub fn require_supported(&self) -> Result<()> {
        match self {
            Self::Supported { .. } => Ok(()),
            Self::Unsupported { reason, .. } => Err(FactorError::UnsupportedDevice(reason)),
        }
    }
}

/// Platform-specific CTAP2 / WebAuthn backend capable of registering credentials with
/// the `hmac-secret` extension and evaluating 32-byte salts.
pub trait Fido2Backend: Send + Sync {
    /// Report platform `hmac-secret` capability before prompting the user.
    fn capability(&self) -> WebAuthnHmacSupport;

    /// Register a new credential with `hmac-secret` enabled on `rp_id`, returning its
    /// `credential_id`.
    fn make_hmac_secret_credential(
        &self,
        rp_id: &str,
        label: &str,
        ctx: &FactorContext<'_>,
    ) -> Result<Vec<u8>>;

    /// Evaluate the `hmac-secret` extension for `(rp_id, credential_id, salt)` and return
    /// the 32-byte authenticator output.
    fn get_hmac_secret(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8; 32],
        ctx: &FactorContext<'_>,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>>;
}

/// Tier 2 `FactorProvider` for FIDO2 `hmac-secret` (32-byte / 256-bit output).
pub struct Fido2HmacSecretProvider<B: Fido2Backend> {
    backend: B,
    rp_id: String,
}

impl<B: Fido2Backend> Fido2HmacSecretProvider<B> {
    /// Create a provider using `backend` and [`DEFAULT_FIDO2_RP_ID`].
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            rp_id: DEFAULT_FIDO2_RP_ID.to_owned(),
        }
    }

    /// Override the relying-party identifier (`rp_id`).
    pub fn with_rp_id(mut self, rp_id: impl Into<String>) -> Self {
        self.rp_id = rp_id.into();
        self
    }

    /// Query underlying platform support status.
    pub fn capability(&self) -> WebAuthnHmacSupport {
        self.backend.capability()
    }
}

impl<B: Fido2Backend> FactorProvider for Fido2HmacSecretProvider<B> {
    fn slot_type(&self) -> SlotType {
        SlotType::Fido2HmacSecret
    }

    fn enroll(&self, label: &str, ctx: &FactorContext<'_>) -> Result<EnrolledFactor> {
        self.backend.capability().require_supported()?;
        ctx.check_cancelled()?;
        ctx.emit(FactorEvent::WaitingForTouch {
            label: label.to_owned(),
        });

        let credential_id = self
            .backend
            .make_hmac_secret_credential(&self.rp_id, label, ctx)?;
        if credential_id.is_empty() {
            return Err(FactorError::InvalidRequest(
                "FIDO2 backend returned empty credential_id",
            ));
        }

        ctx.check_cancelled()?;
        let challenge = random_bytes::<32>()?;
        let secret = self
            .backend
            .get_hmac_secret(&self.rp_id, &credential_id, &challenge, ctx)?;
        ctx.emit(FactorEvent::Completed);

        Ok(EnrolledFactor {
            slot_type: SlotType::Fido2HmacSecret,
            label: label.to_owned(),
            credential_id: Some(credential_id),
            rp_id: Some(self.rp_id.clone()),
            challenge: Some(challenge),
            raw_output: Zeroizing::new(secret.to_vec()),
        })
    }

    fn evaluate(
        &self,
        request: &FactorChallenge<'_>,
        ctx: &FactorContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.backend.capability().require_supported()?;
        ctx.check_cancelled()?;

        if request.slot_type != SlotType::Fido2HmacSecret {
            return Err(FactorError::InvalidRequest(
                "Fido2HmacSecretProvider can only evaluate SlotType::Fido2HmacSecret",
            ));
        }
        let rp_id = request
            .rp_id
            .filter(|s| !s.is_empty())
            .ok_or(FactorError::InvalidRequest(
                "FIDO2 slot missing non-empty rp_id",
            ))?;
        let credential_id =
            request
                .credential_id
                .filter(|c| !c.is_empty())
                .ok_or(FactorError::InvalidRequest(
                    "FIDO2 slot missing non-empty credential_id",
                ))?;
        let challenge = request.challenge.ok_or(FactorError::InvalidRequest(
            "FIDO2 slot missing 32-byte challenge",
        ))?;

        ctx.emit(FactorEvent::WaitingForTouch {
            label: request.label.to_owned(),
        });
        let secret = self
            .backend
            .get_hmac_secret(rp_id, credential_id, challenge, ctx)?;
        ctx.emit(FactorEvent::Completed);

        Ok(Zeroizing::new(secret.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use kleion_crypto::{SecretKey, hmac_sha256};

    use super::*;

    struct FakeFido2Backend {
        win_api_version: Option<u32>,
        key: SecretKey,
    }

    impl Fido2Backend for FakeFido2Backend {
        fn capability(&self) -> WebAuthnHmacSupport {
            WebAuthnHmacSupport::from_windows_api_version(self.win_api_version)
        }

        fn make_hmac_secret_credential(
            &self,
            _rp_id: &str,
            _label: &str,
            ctx: &FactorContext<'_>,
        ) -> Result<Vec<u8>> {
            ctx.check_cancelled()?;
            Ok(vec![0x01, 0x02, 0x03, 0x04])
        }

        fn get_hmac_secret(
            &self,
            _rp_id: &str,
            _credential_id: &[u8],
            salt: &[u8; 32],
            ctx: &FactorContext<'_>,
        ) -> Result<Zeroizing<[u8; KEY_LEN]>> {
            ctx.check_cancelled()?;
            Ok(Zeroizing::new(hmac_sha256(&self.key, salt)))
        }
    }

    #[test]
    fn windows_10_ltsc_api_v2_is_cleanly_gated() {
        let backend = FakeFido2Backend {
            win_api_version: Some(2),
            key: SecretKey::new([0x11; 32]),
        };
        let provider = Fido2HmacSecretProvider::new(backend);
        assert!(matches!(
            provider.capability(),
            WebAuthnHmacSupport::Unsupported {
                api_version: Some(2),
                ..
            }
        ));

        let cancel = AtomicBool::new(false);
        let ctx = FactorContext::new(&cancel, None);
        assert!(matches!(
            provider.enroll("win10-key", &ctx),
            Err(FactorError::UnsupportedDevice(_))
        ));
    }

    #[test]
    fn api_v3_enroll_and_evaluate_roundtrip() {
        let backend = FakeFido2Backend {
            win_api_version: Some(3),
            key: SecretKey::new([0x22; 32]),
        };
        let provider = Fido2HmacSecretProvider::new(backend).with_rp_id("vault.example");
        let cancel = AtomicBool::new(false);
        let ctx = FactorContext::new(&cancel, None);

        let enrolled = provider.enroll("win11-key", &ctx).unwrap();
        assert_eq!(enrolled.raw_output.len(), 32);
        assert_eq!(enrolled.rp_id.as_deref(), Some("vault.example"));

        let req = FactorChallenge {
            slot_type: SlotType::Fido2HmacSecret,
            label: "win11-key",
            credential_id: enrolled.credential_id.as_deref(),
            rp_id: enrolled.rp_id.as_deref(),
            challenge: enrolled.challenge.as_ref(),
        };
        let eval = provider.evaluate(&req, &ctx).unwrap();
        assert_eq!(eval.as_slice(), enrolled.raw_output.as_slice());
    }
}
