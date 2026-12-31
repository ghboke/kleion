use bech32::{Bech32, Hrp};
use ciborium::Value;
use kleion_crypto::{
    CryptoError, KEYFILE_MAGIC, KdfParams, RECOVERY_HRP, SecretKey, SlotType, Tier,
    aead::{INFO_ITEM_AEAD, aad_item_base, commit_seal},
    derive_vault_subkeys,
    keyslot::{
        HeaderMeta, KEYFILE_LEN, compute_header_mac, create_factor_slot,
        create_password_slot_tier1, create_password_slot_tier2, create_recovery_slot,
        decode_recovery_key, encode_keyfile_from_payload, encode_recovery_key, generate_keyfile,
        generate_recovery_key, parse_keyfile, unlock_recovery, unlock_tier1, unlock_tier2,
    },
    random_bytes, random_secret_key, sha256,
};

#[test]
fn tier1_create_unlock_and_recovery_roundtrip() {
    let vault_uuid = random_bytes::<16>().unwrap();
    let pw_slot_id = random_bytes::<16>().unwrap();
    let rec_slot_id = random_bytes::<16>().unwrap();
    let vk = random_secret_key().unwrap();
    let rec_key = generate_recovery_key().unwrap();
    let rec_str = encode_recovery_key(&rec_key).unwrap();

    let header = HeaderMeta::new(vault_uuid, Tier::Tier1);
    let pw_slot = create_password_slot_tier1(
        &vault_uuid,
        pw_slot_id,
        b"tier1-master-password",
        KdfParams::minimum(),
        &vk,
    )
    .unwrap();
    let rec_slot =
        create_recovery_slot(&vault_uuid, rec_slot_id, "paper-backup", &rec_key, &vk).unwrap();

    let slots = vec![pw_slot, rec_slot];
    let subkeys = derive_vault_subkeys(&vault_uuid, &vk);
    let header_mac = compute_header_mac(&subkeys.k_mac, &header, &slots).unwrap();

    // Unlock via password
    let unlocked = unlock_tier1(&header, &slots, &header_mac, b"tier1-master-password").unwrap();
    assert_eq!(unlocked.vk.as_ref(), vk.as_ref());

    // Wrong password rejected
    assert_eq!(
        unlock_tier1(&header, &slots, &header_mac, b"wrong-password").err(),
        Some(CryptoError::DecryptionFailed)
    );

    // Unlock via recovery key string
    let recovered = unlock_recovery(&header, &slots, &header_mac, &rec_str).unwrap();
    assert_eq!(recovered.vk.as_ref(), vk.as_ref());
}

#[test]
fn tier2_multi_factor_unlock_and_slot_validation() {
    let vault_uuid = random_bytes::<16>().unwrap();
    let pw_slot_id = [0x01; 16];
    let kf_slot_id = [0x02; 16];
    let fido_slot_id = [0x03; 16];
    let yubi_slot_id = [0x04; 16];
    let rec_slot_id = [0x05; 16];

    let vk = random_secret_key().unwrap();
    let m = random_secret_key().unwrap();
    let rec_key = generate_recovery_key().unwrap();

    // Prepare 3 distinct second factors
    let keyfile_bytes = generate_keyfile().unwrap();
    let raw_keyfile = parse_keyfile(keyfile_bytes.as_ref()).unwrap();
    let raw_fido = [0x55u8; 32];
    let raw_yubi = [0x66u8; 20];
    let challenge_fido = random_bytes::<32>().unwrap();
    let challenge_yubi = random_bytes::<32>().unwrap();

    let header = HeaderMeta::new(vault_uuid, Tier::Tier2);
    let pw_slot = create_password_slot_tier2(
        &vault_uuid,
        pw_slot_id,
        b"tier2-strong-password",
        KdfParams::minimum(),
        &m,
        &vk,
    )
    .unwrap();
    let kf_slot = create_factor_slot(
        &vault_uuid,
        kf_slot_id,
        SlotType::Keyfile,
        "usb-keyfile",
        None,
        None,
        None,
        raw_keyfile.as_ref(),
        &m,
    )
    .unwrap();
    let fido_slot = create_factor_slot(
        &vault_uuid,
        fido_slot_id,
        SlotType::Fido2HmacSecret,
        "primary-yubikey",
        Some(vec![0xaa, 0xbb, 0xcc]),
        Some("kleion.local".into()),
        Some(challenge_fido),
        &raw_fido,
        &m,
    )
    .unwrap();
    let yubi_slot = create_factor_slot(
        &vault_uuid,
        yubi_slot_id,
        SlotType::YubiKeyHmacSha1,
        "backup-yubikey",
        None,
        None,
        Some(challenge_yubi),
        &raw_yubi,
        &m,
    )
    .unwrap();
    let rec_slot =
        create_recovery_slot(&vault_uuid, rec_slot_id, "safe-box", &rec_key, &vk).unwrap();

    let slots = vec![pw_slot, kf_slot, fido_slot, yubi_slot, rec_slot];
    let subkeys = derive_vault_subkeys(&vault_uuid, &vk);
    let header_mac = compute_header_mac(&subkeys.k_mac, &header, &slots).unwrap();

    // Order independence of keyslots in header_mac
    let mut reversed_slots = slots.clone();
    reversed_slots.reverse();
    assert_eq!(
        compute_header_mac(&subkeys.k_mac, &header, &reversed_slots).unwrap(),
        header_mac
    );

    // Unlock using each of the 3 factors
    let u1 = unlock_tier2(
        &header,
        &slots,
        &header_mac,
        b"tier2-strong-password",
        &kf_slot_id,
        raw_keyfile.as_ref(),
    )
    .unwrap();
    let u2 = unlock_tier2(
        &header,
        &slots,
        &header_mac,
        b"tier2-strong-password",
        &fido_slot_id,
        &raw_fido,
    )
    .unwrap();
    let u3 = unlock_tier2(
        &header,
        &slots,
        &header_mac,
        b"tier2-strong-password",
        &yubi_slot_id,
        &raw_yubi,
    )
    .unwrap();
    assert_eq!(u1.vk.as_ref(), vk.as_ref());
    assert_eq!(u2.vk.as_ref(), vk.as_ref());
    assert_eq!(u3.vk.as_ref(), vk.as_ref());

    // Wrong factor fails before password step
    assert_eq!(
        unlock_tier2(
            &header,
            &slots,
            &header_mac,
            b"tier2-strong-password",
            &fido_slot_id,
            &[0x99u8; 32],
        )
        .err(),
        Some(CryptoError::DecryptionFailed)
    );

    // Wrong password with valid factor fails
    assert_eq!(
        unlock_tier2(
            &header,
            &slots,
            &header_mac,
            b"wrong-password",
            &fido_slot_id,
            &raw_fido,
        )
        .err(),
        Some(CryptoError::DecryptionFailed)
    );

    // Slot creation invariants enforced
    assert!(matches!(
        create_factor_slot(
            &vault_uuid,
            [0x10; 16],
            SlotType::Keyfile,
            "bad-kf",
            None,
            None,
            Some([0u8; 32]),
            raw_keyfile.as_ref(),
            &m,
        ),
        Err(CryptoError::InvalidKeyslot(_))
    ));
    assert!(matches!(
        create_factor_slot(
            &vault_uuid,
            [0x11; 16],
            SlotType::Fido2HmacSecret,
            "bad-fido",
            None,
            Some("kleion.local".into()),
            Some(challenge_fido),
            &raw_fido,
            &m,
        ),
        Err(CryptoError::InvalidKeyslot(_))
    ));
}

#[test]
fn n03_n04_downgrade_and_slot_tampering_rejected() {
    let vault_uuid = random_bytes::<16>().unwrap();
    let pw_slot_id = [0x01; 16];
    let kf_slot_id = [0x02; 16];
    let rec_slot_id = [0x03; 16];
    let vk = random_secret_key().unwrap();
    let m = random_secret_key().unwrap();
    let rec_key = generate_recovery_key().unwrap();
    let rec_str = encode_recovery_key(&rec_key).unwrap();
    let kf = parse_keyfile(generate_keyfile().unwrap().as_ref()).unwrap();

    let header = HeaderMeta::new(vault_uuid, Tier::Tier2);
    let pw_slot = create_password_slot_tier2(
        &vault_uuid,
        pw_slot_id,
        b"pw",
        KdfParams::minimum(),
        &m,
        &vk,
    )
    .unwrap();
    let kf_slot = create_factor_slot(
        &vault_uuid,
        kf_slot_id,
        SlotType::Keyfile,
        "kf",
        None,
        None,
        None,
        kf.as_ref(),
        &m,
    )
    .unwrap();
    let rec_slot = create_recovery_slot(&vault_uuid, rec_slot_id, "rec", &rec_key, &vk).unwrap();

    let slots = vec![pw_slot, kf_slot, rec_slot];
    let subkeys = derive_vault_subkeys(&vault_uuid, &vk);
    let header_mac = compute_header_mac(&subkeys.k_mac, &header, &slots).unwrap();

    // N-03: attacker downgrades header.tier from Tier2 -> Tier1
    let mut downgraded_header = header.clone();
    downgraded_header.tier = Tier::Tier1;
    assert_eq!(
        unlock_tier1(&downgraded_header, &slots, &header_mac, b"pw").err(),
        Some(CryptoError::DecryptionFailed)
    );
    // Even via recovery key, downgraded header triggers header_mac mismatch
    assert_eq!(
        unlock_recovery(&downgraded_header, &slots, &header_mac, &rec_str).err(),
        Some(CryptoError::MacMismatch)
    );

    // N-04: silently deleting a slot triggers header_mac mismatch
    let truncated_slots = vec![slots[0].clone(), slots[2].clone()];
    assert_eq!(
        unlock_recovery(&header, &truncated_slots, &header_mac, &rec_str).err(),
        Some(CryptoError::MacMismatch)
    );

    // N-04: modifying slot label triggers header_mac mismatch
    let mut edited_slots = slots.clone();
    edited_slots[1].label = "evil-label".into();
    assert_eq!(
        unlock_tier2(
            &header,
            &edited_slots,
            &header_mac,
            b"pw",
            &kf_slot_id,
            kf.as_ref()
        )
        .err(),
        Some(CryptoError::MacMismatch)
    );

    // Duplicate slot_id rejected
    let dup_slots = vec![slots[0].clone(), slots[0].clone()];
    assert!(matches!(
        compute_header_mac(&subkeys.k_mac, &header, &dup_slots),
        Err(CryptoError::InvalidKeyslot(_))
    ));
}

#[test]
fn n06_keyfile_format_and_corruption_checks() {
    let payload = SecretKey::new([0x42; 32]);
    let encoded = encode_keyfile_from_payload(&payload);
    assert_eq!(encoded.len(), KEYFILE_LEN);
    assert_eq!(&encoded[..8], &KEYFILE_MAGIC);

    let parsed = parse_keyfile(encoded.as_ref()).unwrap();
    assert_eq!(parsed.as_ref(), &sha256(payload.as_ref()));

    // Arbitrary plain text file rejected
    assert!(matches!(
        parse_keyfile(b"my-secret-password-in-a-text-file"),
        Err(CryptoError::InvalidKeyfile(_))
    ));

    // Wrong length (47 or 49 bytes) rejected
    assert!(matches!(
        parse_keyfile(&encoded[..47]),
        Err(CryptoError::InvalidKeyfile(_))
    ));
    let mut too_long = encoded.to_vec();
    too_long.push(0x00);
    assert!(matches!(
        parse_keyfile(&too_long),
        Err(CryptoError::InvalidKeyfile(_))
    ));

    // 1-bit flip in magic rejected
    let mut bad_magic = *encoded;
    bad_magic[0] ^= 0x01;
    assert!(matches!(
        parse_keyfile(&bad_magic),
        Err(CryptoError::InvalidKeyfile(_))
    ));

    // 1-bit flip in payload rejected by checksum
    let mut bad_payload = *encoded;
    bad_payload[20] ^= 0x80;
    assert!(matches!(
        parse_keyfile(&bad_payload),
        Err(CryptoError::InvalidKeyfile(_))
    ));

    // 1-bit flip in checksum rejected
    let mut bad_checksum = *encoded;
    bad_checksum[47] ^= 0x01;
    assert!(matches!(
        parse_keyfile(&bad_checksum),
        Err(CryptoError::InvalidKeyfile(_))
    ));
}

#[test]
fn n07_recovery_key_bech32m_roundtrip_and_typos() {
    let key = SecretKey::new([0xab; 32]);
    let formatted = encode_recovery_key(&key).unwrap();
    assert!(formatted.starts_with("klrec1-"));

    // Exact roundtrip
    assert_eq!(
        decode_recovery_key(&formatted).unwrap().as_ref(),
        key.as_ref()
    );

    // Tolerates uppercase, whitespace, newlines, and stripped hyphens
    let noisy = format!("  {}\n  ", formatted.to_uppercase().replace('-', " "));
    assert_eq!(decode_recovery_key(&noisy).unwrap().as_ref(), key.as_ref());

    // Rejects mixed case (per BIP-350)
    let mut mixed = formatted.to_string();
    mixed.replace_range(0..1, "C");
    assert!(matches!(
        decode_recovery_key(&mixed),
        Err(CryptoError::InvalidRecoveryKey(_))
    ));

    // N-07: single character typo rejected
    let raw = formatted.replace('-', "");
    let mut typo = raw.as_bytes().to_vec();
    let idx = 10;
    typo[idx] = if typo[idx] == b'q' { b'p' } else { b'q' };
    let typo_str = String::from_utf8(typo).unwrap();
    assert!(matches!(
        decode_recovery_key(&typo_str),
        Err(CryptoError::InvalidRecoveryKey(_))
    ));

    // N-07: adjacent character transposition rejected
    let mut swapped = raw.as_bytes().to_vec();
    // Pick two adjacent distinct characters in payload area
    let pos = (8..swapped.len() - 1)
        .find(|&i| swapped[i] != swapped[i + 1])
        .unwrap();
    swapped.swap(pos, pos + 1);
    let swapped_str = String::from_utf8(swapped).unwrap();
    assert!(matches!(
        decode_recovery_key(&swapped_str),
        Err(CryptoError::InvalidRecoveryKey(_))
    ));

    // Rejects legacy Bech32 (non-Bech32m) checksum even with same HRP & data
    let hrp = Hrp::parse(RECOVERY_HRP).unwrap();
    let legacy_bech32 = bech32::encode::<Bech32>(hrp, key.as_ref()).unwrap();
    assert!(matches!(
        decode_recovery_key(&legacy_bech32),
        Err(CryptoError::InvalidRecoveryKey(_))
    ));

    // Rejects wrong HRP
    let wrong_hrp = Hrp::parse("other").unwrap();
    let wrong_str = bech32::encode::<bech32::Bech32m>(wrong_hrp, key.as_ref()).unwrap();
    assert!(matches!(
        decode_recovery_key(&wrong_str),
        Err(CryptoError::InvalidRecoveryKey(_))
    ));
}

#[test]
fn commit_seal_rejects_duplicate_cmt_key_in_base_aad() {
    let dek = SecretKey::new([0x33; 32]);
    let mut aad = aad_item_base(&[1; 16], &[2; 16], 1, 1, false);
    aad.push(("cmt", Value::Bytes(vec![0u8; 16])));
    assert_eq!(
        commit_seal(&dek, INFO_ITEM_AEAD, aad, b"payload").unwrap_err(),
        CryptoError::CanonicalCbor("duplicate map key")
    );
}
