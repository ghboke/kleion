use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use kleion_crypto::{KdfParams, SecretKey, SlotType, hmac_sha256, random_bytes};
use kleion_factor::{
    EnrolledFactor, FactorChallenge, FactorContext, FactorError, FactorEvent, FactorProvider,
    keyfile::KeyfileProvider,
};
use kleion_vault::{
    InitialFactor, Vault, VaultMeta,
    item::{ItemPayload, SecretFieldValue},
    rotation::RetainedFactor,
};
use tempfile::tempdir;
use zeroize::Zeroizing;

/// Deterministic mock hardware token simulating FIDO2 `hmac-secret` (32B) or
/// YubiKey `HMAC-SHA1` (20B) with touch event notifications and cooperative cancellation.
struct MockHardwareProvider {
    slot_type: SlotType,
    internal_secret: SecretKey,
    credential_id: Vec<u8>,
    rp_id: String,
}

impl MockHardwareProvider {
    fn fido2(secret_byte: u8) -> Self {
        Self {
            slot_type: SlotType::Fido2HmacSecret,
            internal_secret: SecretKey::new([secret_byte; 32]),
            credential_id: vec![0xde, 0xad, 0xbe, secret_byte],
            rp_id: "kleion.local".into(),
        }
    }

    fn yubikey(secret_byte: u8) -> Self {
        Self {
            slot_type: SlotType::YubiKeyHmacSha1,
            internal_secret: SecretKey::new([secret_byte; 32]),
            credential_id: Vec::new(),
            rp_id: String::new(),
        }
    }

    fn prf(&self, challenge: &[u8; 32]) -> Zeroizing<Vec<u8>> {
        let full = hmac_sha256(&self.internal_secret, challenge);
        match self.slot_type {
            SlotType::Fido2HmacSecret => Zeroizing::new(full.to_vec()),
            SlotType::YubiKeyHmacSha1 => Zeroizing::new(full[..20].to_vec()),
            _ => unreachable!(),
        }
    }
}

impl FactorProvider for MockHardwareProvider {
    fn slot_type(&self) -> SlotType {
        self.slot_type
    }

    fn enroll(
        &self,
        label: &str,
        ctx: &FactorContext<'_>,
    ) -> kleion_factor::Result<EnrolledFactor> {
        ctx.emit(FactorEvent::WaitingForTouch {
            label: label.to_owned(),
        });
        ctx.check_cancelled()?;
        let challenge = random_bytes::<32>()?;
        let raw_output = self.prf(&challenge);
        ctx.emit(FactorEvent::Completed);
        Ok(EnrolledFactor {
            slot_type: self.slot_type,
            label: label.to_owned(),
            credential_id: if self.slot_type == SlotType::Fido2HmacSecret {
                Some(self.credential_id.clone())
            } else {
                None
            },
            rp_id: if self.slot_type == SlotType::Fido2HmacSecret {
                Some(self.rp_id.clone())
            } else {
                None
            },
            challenge: Some(challenge),
            raw_output,
        })
    }

    fn evaluate(
        &self,
        request: &FactorChallenge<'_>,
        ctx: &FactorContext<'_>,
    ) -> kleion_factor::Result<Zeroizing<Vec<u8>>> {
        if request.slot_type != self.slot_type {
            return Err(FactorError::InvalidRequest("slot_type mismatch"));
        }
        let challenge = request.challenge.ok_or(FactorError::InvalidRequest(
            "hardware slot requires challenge",
        ))?;
        ctx.emit(FactorEvent::WaitingForTouch {
            label: request.label.to_owned(),
        });
        ctx.check_cancelled()?;
        let out = self.prf(challenge);
        ctx.emit(FactorEvent::Completed);
        Ok(out)
    }
}

#[test]
fn keyfile_provider_exclusive_create_reject_overwrite_and_bad_files() {
    let dir = tempdir().unwrap();
    let kf_path = dir.path().join("vault.keyfile");

    let provider = KeyfileProvider::generate_to_path(&kf_path).unwrap();
    let reloaded = KeyfileProvider::from_path(&kf_path).unwrap();
    assert_eq!(provider.raw_output(), reloaded.raw_output());

    // Generating to same path must fail (refuses overwrite)
    assert!(matches!(
        KeyfileProvider::generate_to_path(&kf_path),
        Err(FactorError::Io(_))
    ));

    // Ordinary text file rejected before/during validation
    let bad_path = dir.path().join("notes.txt");
    std::fs::write(&bad_path, b"this is not a keyfile").unwrap();
    assert!(matches!(
        KeyfileProvider::from_path(&bad_path),
        Err(FactorError::Crypto(_))
    ));

    // Pre-cancelled context aborts immediately
    let cancel = AtomicBool::new(true);
    let ctx = FactorContext::new(&cancel, None);
    assert!(matches!(
        provider.enroll("usb", &ctx),
        Err(FactorError::Cancelled)
    ));
}

#[test]
fn end_to_end_tier2_vault_with_keyfile_fido2_and_yubikey_providers() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("multi.kleion");
    let kf_path = dir.path().join("backup.keyfile");

    let kf = KeyfileProvider::generate_to_path(&kf_path).unwrap();
    let fido = MockHardwareProvider::fido2(0x11);
    let yubi = MockHardwareProvider::yubikey(0x22);

    let events = Arc::new(Mutex::new(Vec::<FactorEvent>::new()));
    let events_cb = Arc::clone(&events);
    let cb = move |ev: FactorEvent| {
        events_cb.lock().unwrap().push(ev);
    };
    let cancel = AtomicBool::new(false);
    let ctx = FactorContext::new(&cancel, Some(&cb));

    let e_kf = kf.enroll("usb-keyfile", &ctx).unwrap();
    let e_fido = fido.enroll("fido-primary", &ctx).unwrap();
    let e_yubi = yubi.enroll("yubi-spare", &ctx).unwrap();

    // Verify touch events were emitted for hardware providers
    {
        let log = events.lock().unwrap();
        assert!(log.contains(&FactorEvent::WaitingForTouch {
            label: "fido-primary".into()
        }));
        assert!(log.contains(&FactorEvent::WaitingForTouch {
            label: "yubi-spare".into()
        }));
    }

    let factors = [
        InitialFactor {
            slot_type: e_kf.slot_type,
            label: e_kf.label.clone(),
            credential_id: e_kf.credential_id.clone(),
            rp_id: e_kf.rp_id.clone(),
            challenge: e_kf.challenge,
            raw_factor_output: e_kf.raw_output.as_slice(),
        },
        InitialFactor {
            slot_type: e_fido.slot_type,
            label: e_fido.label.clone(),
            credential_id: e_fido.credential_id.clone(),
            rp_id: e_fido.rp_id.clone(),
            challenge: e_fido.challenge,
            raw_factor_output: e_fido.raw_output.as_slice(),
        },
        InitialFactor {
            slot_type: e_yubi.slot_type,
            label: e_yubi.label.clone(),
            credential_id: e_yubi.credential_id.clone(),
            rp_id: e_yubi.rp_id.clone(),
            challenge: e_yubi.challenge,
            raw_factor_output: e_yubi.raw_output.as_slice(),
        },
    ];

    let meta = VaultMeta::new("HardwareTest", 1_700_000_000_000);
    let (mut vault, _) = Vault::create_tier2(
        &vault_path,
        b"hw-master-pw",
        KdfParams::minimum(),
        &meta,
        &factors,
        false,
    )
    .unwrap();

    let mut login = ItemPayload::new("Server", 1_700_000_000_001);
    login
        .fields
        .insert("password".into(), SecretFieldValue::text("root-secret"));
    let item_id = vault.create_item(&login).unwrap();

    let slots = vault.keyslots().unwrap();
    let kf_slot = slots
        .iter()
        .find(|s| s.slot_type == SlotType::Keyfile)
        .unwrap()
        .clone();
    let fido_slot = slots
        .iter()
        .find(|s| s.slot_type == SlotType::Fido2HmacSecret)
        .unwrap()
        .clone();
    let yubi_slot = slots
        .iter()
        .find(|s| s.slot_type == SlotType::YubiKeyHmacSha1)
        .unwrap()
        .clone();
    drop(vault);

    // Unlock via each provider using FactorChallenge::from_slot
    for (slot, provider) in [
        (&kf_slot, &kf as &dyn FactorProvider),
        (&fido_slot, &fido as &dyn FactorProvider),
        (&yubi_slot, &yubi as &dyn FactorProvider),
    ] {
        let req = FactorChallenge::from_slot(slot);
        let raw = provider.evaluate(&req, &ctx).unwrap();
        let opened = Vault::open_tier2(&vault_path, b"hw-master-pw", &slot.slot_id, &raw).unwrap();
        assert_eq!(
            opened
                .get_item(&item_id)
                .unwrap()
                .payload
                .unwrap()
                .fields
                .get("password"),
            Some(&SecretFieldValue::text("root-secret"))
        );
    }

    // Revoke YubiKey slot while rotating FIDO2 challenge and keeping keyfile
    let fido_raw = fido
        .evaluate(&FactorChallenge::from_slot(&fido_slot), &ctx)
        .unwrap();
    let mut opened =
        Vault::open_tier2(&vault_path, b"hw-master-pw", &fido_slot.slot_id, &fido_raw).unwrap();

    let new_fido_challenge = random_bytes::<32>().unwrap();
    let fido_new_req = FactorChallenge {
        challenge: Some(&new_fido_challenge),
        ..FactorChallenge::from_slot(&fido_slot)
    };
    let fido_new_raw = fido.evaluate(&fido_new_req, &ctx).unwrap();
    let kf_raw = kf
        .evaluate(&FactorChallenge::from_slot(&kf_slot), &ctx)
        .unwrap();

    opened
        .revoke_factor_slot(
            &yubi_slot.slot_id,
            b"hw-master-pw",
            KdfParams::minimum(),
            &[
                RetainedFactor {
                    slot_id: fido_slot.slot_id,
                    new_challenge: Some(new_fido_challenge),
                    raw_factor_output: &fido_new_raw,
                },
                RetainedFactor {
                    slot_id: kf_slot.slot_id,
                    new_challenge: None,
                    raw_factor_output: &kf_raw,
                },
            ],
            false,
        )
        .unwrap();
    drop(opened);

    // Revoked YubiKey no longer unlocks; rotated FIDO2 unlocks
    let yubi_raw = yubi
        .evaluate(&FactorChallenge::from_slot(&yubi_slot), &ctx)
        .unwrap();
    assert!(
        Vault::open_tier2(&vault_path, b"hw-master-pw", &yubi_slot.slot_id, &yubi_raw).is_err()
    );

    let reopened = Vault::open_tier2(
        &vault_path,
        b"hw-master-pw",
        &fido_slot.slot_id,
        &fido_new_raw,
    )
    .unwrap();
    assert_eq!(
        reopened.get_item(&item_id).unwrap().payload.unwrap().title,
        "Server"
    );

    // Cooperative cancellation works on hardware evaluate
    cancel.store(true, Ordering::Relaxed);
    assert!(matches!(
        fido.evaluate(&FactorChallenge::from_slot(&fido_slot), &ctx),
        Err(FactorError::Cancelled)
    ));
}
