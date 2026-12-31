use ciborium::Value;
use kleion_crypto::{
    CryptoError, KDF_MAX_M_COST, KDF_MIN_M_COST, KdfParams, SecretKey, SlotType, Tier,
    WRAPPED_KEY_LEN,
    aead::{
        INFO_BLOB_AEAD, INFO_ITEM_AEAD, aad_blob_chunk_base, aad_item_base, aad_meta, aad_wrap_dek,
        aad_wrap_m, aad_wrap_vk_pw, aad_wrap_vk_rec, aead_open, aead_seal_with_nonce, commit_open,
        commit_seal_with_nonce, encode_dcbor, encode_dcbor_map, pad_item_frame, unpad_item_frame,
        unwrap_key, wrap_key, wrap_key_with_nonce,
    },
    derive_k_recovery, derive_k1, derive_k1_with_limits, derive_k2, derive_kek_tier1,
    derive_kek_tier2, derive_vault_subkeys, hmac_sha256, verify_hmac_sha256,
};

const VAULT_UUID: [u8; 16] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
];
const SLOT_ID: [u8; 16] = [
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
];
const ITEM_UUID: [u8; 16] = [
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
];
const BLOB_UUID: [u8; 16] = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
];
const SALT: [u8; 32] = [0xaa; 32];
const NONCE: [u8; 24] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
];
const CHALLENGE: [u8; 32] = [0xbb; 32];

fn key(fill: u8) -> SecretKey {
    SecretKey::new([fill; 32])
}

#[test]
fn n01_n02_kdf_params_bounds() {
    // Hard minimum compliant
    assert!(KdfParams::minimum().validate().is_ok());
    assert!(KdfParams::default().validate().is_ok());

    // N-01: below hard minimums rejected before allocating Argon2 memory
    let weak_m = KdfParams {
        m_cost: KDF_MIN_M_COST - 1,
        t_cost: 1,
        p_cost: 1,
    };
    assert!(matches!(
        derive_k1(b"pw", &SALT, weak_m),
        Err(CryptoError::KdfParamTooWeak(_))
    ));

    let weak_t = KdfParams {
        m_cost: KDF_MIN_M_COST,
        t_cost: 0,
        p_cost: 1,
    };
    assert!(matches!(
        weak_t.validate(),
        Err(CryptoError::KdfParamTooWeak(_))
    ));

    let weak_p = KdfParams {
        m_cost: KDF_MIN_M_COST,
        t_cost: 1,
        p_cost: 0,
    };
    assert!(matches!(
        weak_p.validate(),
        Err(CryptoError::KdfParamTooWeak(_))
    ));

    // N-02: DoS upper bounds rejected (e.g., forged 16 GiB)
    let dos_m = KdfParams {
        m_cost: 16 * 1024 * 1024,
        t_cost: 3,
        p_cost: 4,
    };
    assert!(matches!(
        derive_k1(b"pw", &SALT, dos_m),
        Err(CryptoError::KdfParamExceedsLimit(_))
    ));

    let dos_t = KdfParams {
        m_cost: KDF_MIN_M_COST,
        t_cost: 21,
        p_cost: 1,
    };
    assert!(matches!(
        dos_t.validate(),
        Err(CryptoError::KdfParamExceedsLimit(_))
    ));

    let dos_p = KdfParams {
        m_cost: KDF_MIN_M_COST,
        t_cost: 1,
        p_cost: 17,
    };
    assert!(matches!(
        dos_p.validate(),
        Err(CryptoError::KdfParamExceedsLimit(_))
    ));

    // Custom upper limit still enforces hard lower bound
    assert!(matches!(
        derive_k1_with_limits(b"pw", &SALT, weak_m, KDF_MAX_M_COST * 2, 30, 32),
        Err(CryptoError::KdfParamTooWeak(_))
    ));
}

#[test]
fn argon2id_deterministic_and_utf8_exact() {
    let params = KdfParams::minimum();
    let k1_a = derive_k1(b"correct horse battery staple", &SALT, params).unwrap();
    let k1_b = derive_k1(b"correct horse battery staple", &SALT, params).unwrap();
    assert_eq!(k1_a.as_ref(), k1_b.as_ref());

    // Exact byte handling for UTF-8 (including CJK and emoji) and empty password
    let k1_utf8 = derive_k1("密码库🔐".as_bytes(), &SALT, params).unwrap();
    let k1_empty = derive_k1(b"", &SALT, params).unwrap();
    assert_ne!(k1_a.as_ref(), k1_utf8.as_ref());
    assert_ne!(k1_a.as_ref(), k1_empty.as_ref());
    assert_ne!(k1_utf8.as_ref(), k1_empty.as_ref());
}

#[test]
fn hkdf_domain_separation_and_factor_length_checks() {
    let k1 = key(0x11);
    let m = key(0x22);
    let vk = key(0x33);

    // K2 factor validation
    let raw_32 = [0x44u8; 32];
    let raw_20 = [0x55u8; 20];

    let k2_fido = derive_k2(&VAULT_UUID, SlotType::Fido2HmacSecret, &SLOT_ID, &raw_32).unwrap();
    let k2_keyfile = derive_k2(&VAULT_UUID, SlotType::Keyfile, &SLOT_ID, &raw_32).unwrap();
    let k2_yubi = derive_k2(&VAULT_UUID, SlotType::YubiKeyHmacSha1, &SLOT_ID, &raw_20).unwrap();

    // Same raw bytes with different slot_type produce distinct K2
    assert_ne!(k2_fido.as_ref(), k2_keyfile.as_ref());
    assert_ne!(k2_fido.as_ref(), k2_yubi.as_ref());

    // Different slot_id produces distinct K2
    let mut other_slot = SLOT_ID;
    other_slot[15] ^= 0x01;
    let k2_other_slot =
        derive_k2(&VAULT_UUID, SlotType::Fido2HmacSecret, &other_slot, &raw_32).unwrap();
    assert_ne!(k2_fido.as_ref(), k2_other_slot.as_ref());

    // Invalid slot types and truncated lengths rejected
    assert_eq!(
        derive_k2(&VAULT_UUID, SlotType::Password, &SLOT_ID, &raw_32).unwrap_err(),
        CryptoError::InvalidSlotType(1)
    );
    assert_eq!(
        derive_k2(&VAULT_UUID, SlotType::Fido2HmacSecret, &SLOT_ID, &raw_20).unwrap_err(),
        CryptoError::InvalidFactorLength {
            expected: 32,
            actual: 20
        }
    );
    assert_eq!(
        derive_k2(&VAULT_UUID, SlotType::YubiKeyHmacSha1, &SLOT_ID, &raw_32).unwrap_err(),
        CryptoError::InvalidFactorLength {
            expected: 20,
            actual: 32
        }
    );

    // KEK tier isolation & vault subkey isolation
    let kek1 = derive_kek_tier1(&VAULT_UUID, &k1);
    let kek2 = derive_kek_tier2(&VAULT_UUID, &k1, &m);
    let k_rec = derive_k_recovery(&VAULT_UUID, &k1);
    assert_ne!(kek1.as_ref(), kek2.as_ref());
    assert_ne!(kek1.as_ref(), k_rec.as_ref());

    let subkeys = derive_vault_subkeys(&VAULT_UUID, &vk);
    assert_ne!(subkeys.k_item.as_ref(), subkeys.k_meta.as_ref());
    assert_ne!(subkeys.k_item.as_ref(), subkeys.k_mac.as_ref());
    assert_ne!(subkeys.k_meta.as_ref(), subkeys.k_mac.as_ref());

    // Cross-checked golden HKDF vectors (independently computed via Python stdlib hmac/hashlib)
    assert_eq!(
        hex::encode(k2_fido.as_ref()),
        "5549ef7dd62c56174f9e4bcb0dba76d2995f240da9f750aacbf638ac835a85a9"
    );
    assert_eq!(
        hex::encode(k2_yubi.as_ref()),
        "0efac93eb05276c9f218a64abd73d9ca37a6a1c4359a7509c80fc53022b81736"
    );
    assert_eq!(
        hex::encode(kek1.as_ref()),
        "16021dea976b5e221ddf646f15189373f265f3bd7d74e2f136e040d61d858562"
    );
    assert_eq!(
        hex::encode(kek2.as_ref()),
        "15ddf2ab68f10a4aaf83e80ddf37f0fa0b20b229dcbd53ae4897d6a133840045"
    );
    assert_eq!(
        hex::encode(subkeys.k_item.as_ref()),
        "7057a36b1f721d48a2b84648f71060738302cb3a0482bda576f8b6104589220c"
    );
    assert_eq!(
        hex::encode(subkeys.k_meta.as_ref()),
        "72c1e919a7bfff5213539974724aee9ef821f59030335edb8e58d7c97792cff2"
    );
    assert_eq!(
        hex::encode(subkeys.k_mac.as_ref()),
        "fe29e5a8f682f1f5eb8e1304f3553aca67ac5ec756a8f64eb4164315fdcd13eb"
    );
}

#[test]
fn dcbor_canonical_ordering_and_rejections() {
    // Insertion order intentionally scrambled; RFC 8949 §4.2.1 sorts by encoded key length then bytes:
    // "ctx" (3) < "salt" (4) < "tier" (4) < "kdf_m" (5)
    let enc_a = encode_dcbor_map(vec![
        ("kdf_m", Value::Integer(32768.into())),
        ("tier", Value::Integer(2.into())),
        ("ctx", Value::Text("v1".into())),
        ("salt", Value::Integer(1.into())),
    ])
    .unwrap();
    let enc_b = encode_dcbor_map(vec![
        ("ctx", Value::Text("v1".into())),
        ("salt", Value::Integer(1.into())),
        ("tier", Value::Integer(2.into())),
        ("kdf_m", Value::Integer(32768.into())),
    ])
    .unwrap();
    assert_eq!(enc_a, enc_b);

    // Verify exact RFC 8949 wire bytes:
    // a4 (map 4) 63 "ctx" 62 "v1" 64 "salt" 01 64 "tier" 02 65 "kdf_m" 19 8000
    assert_eq!(
        hex::encode(&enc_a),
        "a4636374786276316473616c7401647469657202656b64665f6d198000"
    );

    // Duplicate key rejected
    let dup = encode_dcbor_map(vec![
        ("a", Value::Integer(1.into())),
        ("a", Value::Integer(2.into())),
    ]);
    assert!(matches!(dup, Err(CryptoError::CanonicalCbor(_))));

    // Floats rejected in deterministic security structures
    let flt = encode_dcbor(&Value::Float(1.5));
    assert!(matches!(flt, Err(CryptoError::CanonicalCbor(_))));
}

#[test]
fn key_wrap_tier2_chain_and_n05_tamper() {
    let k1 = key(0x11);
    let m = key(0x22);
    let vk = key(0x33);
    let k2 = derive_k2(
        &VAULT_UUID,
        SlotType::Fido2HmacSecret,
        &SLOT_ID,
        &[0x44; 32],
    )
    .unwrap();

    // Wrap M with AAD_m
    let aad_m = aad_wrap_m(&VAULT_UUID, &SLOT_ID, SlotType::Fido2HmacSecret, &CHALLENGE).unwrap();
    let wrapped_m = wrap_key_with_nonce(&k2, &NONCE, &aad_m, &m).unwrap();
    assert_eq!(wrapped_m.len(), WRAPPED_KEY_LEN);
    let m_out = unwrap_key(&k2, &aad_m, &wrapped_m).unwrap();
    assert_eq!(m_out.as_ref(), m.as_ref());

    // Tampered challenge breaks AAD_m
    let mut bad_challenge = CHALLENGE;
    bad_challenge[0] ^= 0x80;
    let bad_aad_m = aad_wrap_m(
        &VAULT_UUID,
        &SLOT_ID,
        SlotType::Fido2HmacSecret,
        &bad_challenge,
    )
    .unwrap();
    assert_eq!(
        unwrap_key(&k2, &bad_aad_m, &wrapped_m).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Wrap VK with Tier 2 KEK and AAD_pw
    let params = KdfParams::minimum();
    let kek2 = derive_kek_tier2(&VAULT_UUID, &k1, &m_out);
    let aad_pw = aad_wrap_vk_pw(&VAULT_UUID, Tier::Tier2, &SLOT_ID, &SALT, params).unwrap();
    let wrapped_vk = wrap_key(&kek2, &aad_pw, &vk).unwrap();
    assert_eq!(wrapped_vk.len(), WRAPPED_KEY_LEN);
    let vk_out = unwrap_key(&kek2, &aad_pw, &wrapped_vk).unwrap();
    assert_eq!(vk_out.as_ref(), vk.as_ref());

    // N-05: tampering kdf_params or tier fails AAD_pw
    let tampered_params = KdfParams {
        m_cost: params.m_cost + 1,
        ..params
    };
    let bad_aad_pw =
        aad_wrap_vk_pw(&VAULT_UUID, Tier::Tier2, &SLOT_ID, &SALT, tampered_params).unwrap();
    assert_eq!(
        unwrap_key(&kek2, &bad_aad_pw, &wrapped_vk).unwrap_err(),
        CryptoError::DecryptionFailed
    );
    let downgrade_aad = aad_wrap_vk_pw(&VAULT_UUID, Tier::Tier1, &SLOT_ID, &SALT, params).unwrap();
    assert_eq!(
        unwrap_key(&kek2, &downgrade_aad, &wrapped_vk).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Recovery wrap/unwrap
    let rec_key = key(0x77);
    let k_rec = derive_k_recovery(&VAULT_UUID, &rec_key);
    let aad_rec = aad_wrap_vk_rec(&VAULT_UUID, &SLOT_ID).unwrap();
    let wrapped_rec = wrap_key(&k_rec, &aad_rec, &vk).unwrap();
    assert_eq!(
        unwrap_key(&k_rec, &aad_rec, &wrapped_rec).unwrap().as_ref(),
        vk.as_ref()
    );

    // DEK table binding (items vs history cannot be swapped)
    let subkeys = derive_vault_subkeys(&VAULT_UUID, &vk);
    let dek = key(0x88);
    let aad_items = aad_wrap_dek(&VAULT_UUID, &VAULT_UUID, &ITEM_UUID, 1, "items").unwrap();
    let aad_hist = aad_wrap_dek(&VAULT_UUID, &VAULT_UUID, &ITEM_UUID, 1, "history").unwrap();
    let wrapped_dek = wrap_key(&subkeys.k_item, &aad_items, &dek).unwrap();
    assert_eq!(
        unwrap_key(&subkeys.k_item, &aad_items, &wrapped_dek)
            .unwrap()
            .as_ref(),
        dek.as_ref()
    );
    assert_eq!(
        unwrap_key(&subkeys.k_item, &aad_hist, &wrapped_dek).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Invalid wrapped length rejected
    assert_eq!(
        unwrap_key(&kek2, &aad_pw, &[0u8; 71]).unwrap_err(),
        CryptoError::InvalidWrappedKeyLength(71)
    );
}

#[test]
fn padded_item_frame_boundaries_and_n10_tamper() {
    for (payload_len, expected_frame_len) in [
        (0usize, 256usize),
        (1, 256),
        (252, 256),
        (253, 512),
        (508, 512),
        (509, 768),
    ] {
        let payload = vec![0x5a; payload_len];
        let frame = pad_item_frame(&payload).unwrap();
        assert_eq!(frame.len(), expected_frame_len);
        let recovered = unpad_item_frame(&frame).unwrap();
        assert_eq!(recovered.as_slice(), payload.as_slice());
    }

    // N-10: non-zero padding byte rejected
    let mut bad_pad = pad_item_frame(b"hello").unwrap().to_vec();
    *bad_pad.last_mut().unwrap() = 0x01;
    assert!(matches!(
        unpad_item_frame(&bad_pad),
        Err(CryptoError::InvalidFrame(_))
    ));

    // N-10: unaligned length rejected
    assert!(matches!(
        unpad_item_frame(&[0u8; 128]),
        Err(CryptoError::InvalidFrame(_))
    ));

    // N-10: out-of-bounds declared length rejected
    let mut bad_len = vec![0u8; 256];
    bad_len[..4].copy_from_slice(&253u32.to_be_bytes());
    assert!(matches!(
        unpad_item_frame(&bad_len),
        Err(CryptoError::InvalidFrame(_))
    ));
}

#[test]
fn commit_aead_item_and_blob_n08_n09_n11() {
    let dek = key(0x99);
    let plain_frame = pad_item_frame(b"secret-cbor-payload").unwrap();

    let sealed = commit_seal_with_nonce(
        &dek,
        &NONCE,
        INFO_ITEM_AEAD,
        aad_item_base(&VAULT_UUID, &ITEM_UUID, 1, 1, false),
        &plain_frame,
    )
    .unwrap();
    // 256-bit full CMT-4 commitment tag (binds K, N, AAD, and ciphertext/plaintext)
    assert_eq!(sealed.commit.len(), 32);

    let opened = commit_open(
        &dek,
        INFO_ITEM_AEAD,
        aad_item_base(&VAULT_UUID, &ITEM_UUID, 1, 1, false),
        &sealed.nonce,
        &sealed.commit,
        &sealed.ciphertext,
    )
    .unwrap();
    assert_eq!(
        unpad_item_frame(&opened).unwrap().as_slice(),
        b"secret-cbor-payload"
    );

    // N-09: flipping 1 bit in commit_tag fails immediately with CommitmentMismatch
    let mut bad_commit = sealed.commit;
    bad_commit[0] ^= 0x01;
    assert_eq!(
        commit_open(
            &dek,
            INFO_ITEM_AEAD,
            aad_item_base(&VAULT_UUID, &ITEM_UUID, 1, 1, false),
            &sealed.nonce,
            &bad_commit,
            &sealed.ciphertext,
        )
        .unwrap_err(),
        CryptoError::CommitmentMismatch
    );

    // CMT-4: flipping 1 bit in ciphertext fails at commitment layer (CommitmentMismatch)
    let mut bad_ct = sealed.ciphertext.clone();
    bad_ct[0] ^= 0x01;
    assert_eq!(
        commit_open(
            &dek,
            INFO_ITEM_AEAD,
            aad_item_base(&VAULT_UUID, &ITEM_UUID, 1, 1, false),
            &sealed.nonce,
            &sealed.commit,
            &bad_ct,
        )
        .unwrap_err(),
        CryptoError::CommitmentMismatch
    );

    // N-08: swapping item_uuid or revision fails CMT-4 commitment verification
    let mut other_item = ITEM_UUID;
    other_item[0] ^= 0xff;
    assert_eq!(
        commit_open(
            &dek,
            INFO_ITEM_AEAD,
            aad_item_base(&VAULT_UUID, &other_item, 1, 1, false),
            &sealed.nonce,
            &sealed.commit,
            &sealed.ciphertext,
        )
        .unwrap_err(),
        CryptoError::CommitmentMismatch
    );
    assert_eq!(
        commit_open(
            &dek,
            INFO_ITEM_AEAD,
            aad_item_base(&VAULT_UUID, &ITEM_UUID, 2, 1, false),
            &sealed.nonce,
            &sealed.commit,
            &sealed.ciphertext,
        )
        .unwrap_err(),
        CryptoError::CommitmentMismatch
    );

    // N-11: blob chunk reordering or truncation flag tamper rejected at CMT-4 layer
    let b_key = key(0xcc);
    let chunk = commit_seal_with_nonce(
        &b_key,
        &NONCE,
        INFO_BLOB_AEAD,
        aad_blob_chunk_base(&VAULT_UUID, &BLOB_UUID, 0, true),
        b"attachment-bytes",
    )
    .unwrap();
    assert_eq!(
        commit_open(
            &b_key,
            INFO_BLOB_AEAD,
            aad_blob_chunk_base(&VAULT_UUID, &BLOB_UUID, 0, true),
            &chunk.nonce,
            &chunk.commit,
            &chunk.ciphertext,
        )
        .unwrap()
        .as_slice(),
        b"attachment-bytes"
    );
    // Changing chunk_index fails
    assert_eq!(
        commit_open(
            &b_key,
            INFO_BLOB_AEAD,
            aad_blob_chunk_base(&VAULT_UUID, &BLOB_UUID, 1, true),
            &chunk.nonce,
            &chunk.commit,
            &chunk.ciphertext,
        )
        .unwrap_err(),
        CryptoError::CommitmentMismatch
    );
    // Flipping is_final fails (truncation attack)
    assert_eq!(
        commit_open(
            &b_key,
            INFO_BLOB_AEAD,
            aad_blob_chunk_base(&VAULT_UUID, &BLOB_UUID, 0, false),
            &chunk.nonce,
            &chunk.commit,
            &chunk.ciphertext,
        )
        .unwrap_err(),
        CryptoError::CommitmentMismatch
    );

    // Meta AEAD roundtrip
    let subkeys = derive_vault_subkeys(&VAULT_UUID, &key(0x33));
    let meta_aad = aad_meta(&VAULT_UUID, 1).unwrap();
    let meta_ct = aead_seal_with_nonce(&subkeys.k_meta, &NONCE, &meta_aad, b"vault-meta").unwrap();
    assert_eq!(
        aead_open(&subkeys.k_meta, &NONCE, &meta_aad, &meta_ct)
            .unwrap()
            .as_slice(),
        b"vault-meta"
    );
}

#[test]
fn hmac_sha256_verify_and_tamper() {
    let subkeys = derive_vault_subkeys(&VAULT_UUID, &key(0x33));
    let mac = hmac_sha256(&subkeys.k_mac, b"header-or-manifest");
    assert!(verify_hmac_sha256(&subkeys.k_mac, b"header-or-manifest", &mac).is_ok());

    let mut bad_mac = mac;
    bad_mac[31] ^= 0x01;
    assert_eq!(
        verify_hmac_sha256(&subkeys.k_mac, b"header-or-manifest", &bad_mac).unwrap_err(),
        CryptoError::MacMismatch
    );
    assert_eq!(
        verify_hmac_sha256(&subkeys.k_mac, b"header-or-manifesT", &mac).unwrap_err(),
        CryptoError::MacMismatch
    );
}
