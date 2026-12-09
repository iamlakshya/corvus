#![forbid(unsafe_code)]

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use blob_cas::{KeyringVault, VaultError, parse_master_key_base64, parse_master_key_hex};
use secrecy::ExposeSecret;

fn test_key(fill: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    for (idx, byte) in k.iter_mut().enumerate() {
        *byte = fill.wrapping_add(idx as u8);
    }
    k
}

#[test]
fn vault_seal_open_roundtrip_and_envelope_format() {
    let vault =
        KeyringVault::from_raw_keys("k1", test_key(0x10), HashMap::new()).expect("construct vault");

    let secret = b"ya29.a0AfH6SMC_oauth_refresh_token_secret_payload";
    let env_a = vault
        .seal(secret, "acc_01J0001", "oauth.refresh_token")
        .expect("seal a");
    let env_b = vault
        .seal(secret, "acc_01J0001", "oauth.refresh_token")
        .expect("seal b");

    // Envelope must follow enc:v1:<key_id>:<base64url_nonce>:<base64url_ciphertext>.
    let parts: Vec<&str> = env_a.split(':').collect();
    assert_eq!(parts.len(), 5);
    assert_eq!(parts[0], "enc");
    assert_eq!(parts[1], "v1");
    assert_eq!(parts[2], "k1");
    assert_eq!(
        URL_SAFE_NO_PAD.decode(parts[3]).expect("nonce b64").len(),
        12
    );

    // Fresh random 96-bit nonces ensure distinct envelopes for identical plaintexts.
    assert_ne!(env_a, env_b);

    let opened_a = vault
        .open(&env_a, "acc_01J0001", "oauth.refresh_token")
        .expect("open a");
    let opened_b = vault
        .open(&env_b, "acc_01J0001", "oauth.refresh_token")
        .expect("open b");
    assert_eq!(opened_a.as_slice(), secret);
    assert_eq!(opened_b.as_slice(), secret);

    // Empty plaintext must also roundtrip cleanly.
    let empty_env = vault
        .seal(b"", "acc_01J0001", "empty.secret")
        .expect("seal empty");
    let opened_empty = vault
        .open(&empty_env, "acc_01J0001", "empty.secret")
        .expect("open empty");
    assert!(opened_empty.is_empty());
}

#[test]
fn vault_rejects_cross_account_row_transplant_aad() {
    let vault =
        KeyringVault::from_raw_keys("k1", test_key(0x20), HashMap::new()).expect("construct vault");

    let env = vault
        .seal(b"alice-refresh-token", "acc_alice", "oauth.refresh_token")
        .expect("seal");

    let err = vault
        .open(&env, "acc_bob", "oauth.refresh_token")
        .expect_err("must reject cross-account transplant");
    assert_eq!(err, VaultError::DecryptionFailed);
}

#[test]
fn vault_rejects_cross_purpose_aad_and_subkey_isolation() {
    let vault =
        KeyringVault::from_raw_keys("k1", test_key(0x30), HashMap::new()).expect("construct vault");

    let env = vault
        .seal(b"webhook-secret-xyz", "acc_alice", "webhook.signing_secret")
        .expect("seal");

    let err = vault
        .open(&env, "acc_alice", "oauth.refresh_token")
        .expect_err("must reject wrong purpose");
    assert_eq!(err, VaultError::DecryptionFailed);
}

#[test]
fn vault_rejects_corrupt_ciphertext_tag_and_nonce() {
    let vault =
        KeyringVault::from_raw_keys("k1", test_key(0x40), HashMap::new()).expect("construct vault");

    let env = vault
        .seal(b"sensitive-oauth-grant", "acc_01", "oauth.access_token")
        .expect("seal");
    let parts: Vec<&str> = env.split(':').collect();
    let nonce_bytes = URL_SAFE_NO_PAD.decode(parts[3]).expect("nonce");
    let ct_bytes = URL_SAFE_NO_PAD.decode(parts[4]).expect("ct");

    // 1. Flip a byte in the ciphertext body.
    let mut bad_ct = ct_bytes.clone();
    bad_ct[0] ^= 0x01;
    let env_bad_ct = format!("enc:v1:k1:{}:{}", parts[3], URL_SAFE_NO_PAD.encode(&bad_ct));
    assert_eq!(
        vault.open(&env_bad_ct, "acc_01", "oauth.access_token"),
        Err(VaultError::DecryptionFailed)
    );

    // 2. Flip a byte in the trailing 16-byte GCM authentication tag.
    let mut bad_tag = ct_bytes.clone();
    let last_idx = bad_tag.len() - 1;
    bad_tag[last_idx] ^= 0x80;
    let env_bad_tag = format!(
        "enc:v1:k1:{}:{}",
        parts[3],
        URL_SAFE_NO_PAD.encode(&bad_tag)
    );
    assert_eq!(
        vault.open(&env_bad_tag, "acc_01", "oauth.access_token"),
        Err(VaultError::DecryptionFailed)
    );

    // 3. Flip a byte in the nonce.
    let mut bad_nonce = nonce_bytes.clone();
    bad_nonce[5] ^= 0x40;
    let env_bad_nonce = format!(
        "enc:v1:k1:{}:{}",
        URL_SAFE_NO_PAD.encode(&bad_nonce),
        parts[4]
    );
    assert_eq!(
        vault.open(&env_bad_nonce, "acc_01", "oauth.access_token"),
        Err(VaultError::DecryptionFailed)
    );

    // 4. Truncate ciphertext below 16-byte GCM tag length.
    let short_ct = URL_SAFE_NO_PAD.encode(&ct_bytes[..8]);
    let env_short_ct = format!("enc:v1:k1:{}:{short_ct}", parts[3]);
    assert!(matches!(
        vault.open(&env_short_ct, "acc_01", "oauth.access_token"),
        Err(VaultError::MalformedEnvelope(_))
    ));
}

#[test]
fn vault_rejects_malformed_envelopes_and_unknown_key_id() {
    let vault =
        KeyringVault::from_raw_keys("k1", test_key(0x50), HashMap::new()).expect("construct vault");

    let valid_nonce = URL_SAFE_NO_PAD.encode([7u8; 12]);
    let valid_ct = URL_SAFE_NO_PAD.encode([9u8; 32]);

    let malformed = [
        "",
        "plain:text",
        &format!("raw:v1:k1:{valid_nonce}:{valid_ct}"),
        &format!("enc:v2:k1:{valid_nonce}:{valid_ct}"),
        &format!("enc:v1:k1:{valid_nonce}:{valid_ct}:extra"),
        &format!("enc:v1:k1:!!!bad_b64!!!:{valid_ct}"),
        &format!("enc:v1:k1:{}:{valid_ct}", URL_SAFE_NO_PAD.encode([1u8; 8])),
    ];

    for bad in malformed {
        assert!(
            matches!(
                vault.open(bad, "acc_1", "oauth.refresh_token"),
                Err(VaultError::MalformedEnvelope(_))
            ),
            "expected MalformedEnvelope for {bad:?}"
        );
        assert!(!vault.needs_reencrypt(bad));
    }

    let unknown_key_env = format!("enc:v1:k99:{valid_nonce}:{valid_ct}");
    assert_eq!(
        vault.open(&unknown_key_env, "acc_1", "oauth.refresh_token"),
        Err(VaultError::UnknownKeyId("k99".to_owned()))
    );
}

#[test]
fn vault_zero_downtime_key_rotation_k1_to_k2() {
    let key_k1 = test_key(0x61);
    let key_k2 = test_key(0x72);

    // Phase 1: Initial deployment with only k1 active.
    let vault_v1 = KeyringVault::from_raw_keys("k1", key_k1, HashMap::new()).expect("vault v1");
    let secret = b"google_refresh_token_1//04xyz";
    let env_k1 = vault_v1
        .seal(secret, "acc_prod_1", "oauth.refresh_token")
        .expect("seal k1");
    assert!(env_k1.starts_with("enc:v1:k1:"));
    assert!(!vault_v1.needs_reencrypt(&env_k1));

    // Phase 2: Dual-key deployment (active = k2, retired = { k1 }).
    let mut retired = HashMap::new();
    retired.insert("k1".to_owned(), key_k1);
    let vault_v2 = KeyringVault::from_raw_keys("k2", key_k2, retired).expect("vault v2");
    assert_eq!(vault_v2.active_key_id(), "k2");
    assert_eq!(vault_v2.retired_key_ids(), vec!["k1"]);

    // Existing k1 envelope decrypts seamlessly and flags needs_reencrypt = true.
    assert!(vault_v2.needs_reencrypt(&env_k1));
    let opened_old = vault_v2
        .open(&env_k1, "acc_prod_1", "oauth.refresh_token")
        .expect("open k1 on v2");
    assert_eq!(opened_old.as_slice(), secret);

    // Rotate k1 -> k2.
    let env_k2 = vault_v2
        .rotate_envelope(&env_k1, "acc_prod_1", "oauth.refresh_token")
        .expect("rotate k1 -> k2");
    assert!(env_k2.starts_with("enc:v1:k2:"));
    assert!(!vault_v2.needs_reencrypt(&env_k2));

    // Rotating an already-active envelope verifies authenticity and is idempotent.
    let env_k2_again = vault_v2
        .rotate_envelope(&env_k2, "acc_prod_1", "oauth.refresh_token")
        .expect("idempotent rotate");
    assert_eq!(env_k2_again, env_k2);

    // Phase 3: Retire k1 completely (only k2 loaded).
    let vault_v3 = KeyringVault::from_raw_keys("k2", key_k2, HashMap::new()).expect("vault v3");
    let opened_new = vault_v3
        .open(&env_k2, "acc_prod_1", "oauth.refresh_token")
        .expect("open k2 on v3");
    assert_eq!(opened_new.as_slice(), secret);

    assert_eq!(
        vault_v3.open(&env_k1, "acc_prod_1", "oauth.refresh_token"),
        Err(VaultError::UnknownKeyId("k1".to_owned()))
    );
}

#[test]
fn vault_rotate_envelope_rejects_wrong_aad_even_when_already_active() {
    let vault =
        KeyringVault::from_raw_keys("k2", test_key(0x88), HashMap::new()).expect("construct vault");

    let env = vault
        .seal(b"token", "acc_alice", "oauth.refresh_token")
        .expect("seal");
    assert!(!vault.needs_reencrypt(&env));

    assert_eq!(
        vault.rotate_envelope(&env, "acc_bob", "oauth.refresh_token"),
        Err(VaultError::DecryptionFailed)
    );
}

#[test]
fn vault_constructor_and_context_validation_and_debug_redaction() {
    let raw_key = test_key(0xAB);
    let key_hex = hex::encode(raw_key);

    assert!(matches!(
        KeyringVault::from_raw_keys("", raw_key, HashMap::new()),
        Err(VaultError::InvalidKeyId(_))
    ));
    assert!(matches!(
        KeyringVault::from_raw_keys("bad:key", raw_key, HashMap::new()),
        Err(VaultError::InvalidKeyId(_))
    ));

    let mut dup_retired = HashMap::new();
    dup_retired.insert("k1".to_owned(), test_key(0xCD));
    assert_eq!(
        KeyringVault::from_raw_keys("k1", raw_key, dup_retired).unwrap_err(),
        VaultError::DuplicateKeyId("k1".to_owned())
    );

    let vault = KeyringVault::from_raw_keys("k1", raw_key, HashMap::new()).expect("valid vault");
    let debug_str = format!("{vault:?}");
    assert!(debug_str.contains("k1"));
    assert!(!debug_str.contains(&key_hex));

    assert!(matches!(
        vault.seal(b"x", "", "oauth.refresh_token"),
        Err(VaultError::InvalidContext(_))
    ));
    assert!(matches!(
        vault.seal(b"x", "acc_1", ""),
        Err(VaultError::InvalidContext(_))
    ));
}

#[test]
fn vault_aad_domain_separation_prevents_delimiter_collisions() {
    let vault =
        KeyringVault::from_raw_keys("k1", test_key(0x91), HashMap::new()).expect("construct vault");

    // Length-prefixed AAD allows ':' safely while guaranteeing ("a:b", "c") != ("a", "b:c").
    let env_ab_c = vault.seal(b"secret-1", "a:b", "c").expect("seal (a:b, c)");
    assert_eq!(
        vault
            .open(&env_ab_c, "a:b", "c")
            .expect("open (a:b, c)")
            .as_slice(),
        b"secret-1"
    );
    assert_eq!(
        vault.open(&env_ab_c, "a", "b:c"),
        Err(VaultError::DecryptionFailed)
    );

    let env_a_bc = vault.seal(b"secret-2", "a", "b:c").expect("seal (a, b:c)");
    assert_eq!(
        vault
            .open(&env_a_bc, "a", "b:c")
            .expect("open (a, b:c)")
            .as_slice(),
        b"secret-2"
    );
    assert_eq!(
        vault.open(&env_a_bc, "a:b", "c"),
        Err(VaultError::DecryptionFailed)
    );

    // Adjacent boundary shift without delimiters must also fail authentication.
    let env_shift = vault.seal(b"secret-3", "ab", "c").expect("seal (ab, c)");
    assert_eq!(
        vault.open(&env_shift, "a", "bc"),
        Err(VaultError::DecryptionFailed)
    );
}

#[test]
fn vault_aad_authenticates_envelope_key_id_header() {
    // Even if two key IDs happen to carry identical key material, rewriting the header key_id
    // must fail AES-256-GCM AAD authentication.
    let shared_key = test_key(0x55);
    let mut retired = HashMap::new();
    retired.insert("k1".to_owned(), shared_key);
    let vault = KeyringVault::from_raw_keys("k2", shared_key, retired).expect("construct vault");

    let env_k2 = vault
        .seal(b"header-bound-secret", "acc_01", "oauth.refresh_token")
        .expect("seal k2");
    let forged_k1 = env_k2.replacen("enc:v1:k2:", "enc:v1:k1:", 1);
    assert_ne!(forged_k1, env_k2);

    assert_eq!(
        vault.open(&forged_k1, "acc_01", "oauth.refresh_token"),
        Err(VaultError::DecryptionFailed)
    );
}

#[test]
fn vault_master_key_parsers_hex_and_base64() {
    let expected = test_key(0xF1);
    let hex_str = hex::encode(expected);
    let parsed_hex = parse_master_key_hex(&hex_str).expect("parse hex");
    assert_eq!(parsed_hex.expose_secret(), &expected);

    let b64_std = STANDARD.encode(expected);
    let parsed_std = parse_master_key_base64(&b64_std).expect("parse std b64");
    assert_eq!(parsed_std.expose_secret(), &expected);

    let b64_url = URL_SAFE_NO_PAD.encode(expected);
    let parsed_url = parse_master_key_base64(&b64_url).expect("parse url b64");
    assert_eq!(parsed_url.expose_secret(), &expected);

    assert!(matches!(
        parse_master_key_hex("deadbeef"),
        Err(VaultError::InvalidMasterKey(_))
    ));
    assert!(matches!(
        parse_master_key_base64(&URL_SAFE_NO_PAD.encode([0u8; 16])),
        Err(VaultError::InvalidMasterKey(_))
    ));
}
