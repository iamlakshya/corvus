use bytes::Bytes;
use chrono::{Duration, Utc};
use core_model::AccountId;
use storage_core::{SecretAad, SecretPurpose, StorageBundle};

use crate::{must, must_some};

/// Exercises all [`storage_core::SecretVaultStore`] and [`storage_core::BlobCasStore`] contracts.
pub async fn run_cas_vault_suite(bundle: &StorageBundle) {
    test_secret_vault(bundle).await;
    test_blob_cas(bundle).await;
}

async fn test_secret_vault(bundle: &StorageBundle) {
    assert!(
        !bundle.vault.active_key_id().is_empty(),
        "active_key_id must be non-empty"
    );

    let acc1 = AccountId::new_v7();
    let acc2 = AccountId::new_v7();
    let aad1 = SecretAad {
        account_id: Some(acc1),
        purpose: SecretPurpose::OAuthToken,
        key_name: "refresh_token".to_owned(),
    };
    let secret_bytes = b"super-secret-oauth-refresh-token-v1";

    let sealed1 = must(bundle.vault.seal(&aad1, secret_bytes).await, "vault seal 1");
    let sealed2 = must(bundle.vault.seal(&aad1, secret_bytes).await, "vault seal 2");
    assert_eq!(sealed1.key_id, bundle.vault.active_key_id());
    assert_ne!(
        sealed1.ciphertext, sealed2.ciphertext,
        "fresh CSPRNG nonces must yield distinct ciphertexts"
    );

    let opened = must(
        bundle.vault.unseal(&aad1, &sealed1).await,
        "vault unseal valid",
    );
    assert_eq!(opened.as_slice(), secret_bytes);

    // Cross-account, cross-purpose, and cross-key_name AAD mismatch MUST fail
    let wrong_account = SecretAad {
        account_id: Some(acc2),
        ..aad1.clone()
    };
    assert!(bundle.vault.unseal(&wrong_account, &sealed1).await.is_err());

    let wrong_purpose = SecretAad {
        purpose: SecretPurpose::WebhookSecret,
        ..aad1.clone()
    };
    assert!(bundle.vault.unseal(&wrong_purpose, &sealed1).await.is_err());

    let wrong_key_name = SecretAad {
        key_name: "access_token".to_owned(),
        ..aad1.clone()
    };
    assert!(
        bundle
            .vault
            .unseal(&wrong_key_name, &sealed1)
            .await
            .is_err()
    );

    // Global (account_id = None) secret + rotate
    let global_aad = SecretAad {
        account_id: None,
        purpose: SecretPurpose::ApiKey,
        key_name: "openai".to_owned(),
    };
    let sealed_global = must(
        bundle.vault.seal(&global_aad, b"sk-test-123").await,
        "vault seal global",
    );
    let rotated = must(
        bundle.vault.rotate(&global_aad, &sealed_global).await,
        "vault rotate",
    );
    assert_eq!(rotated.key_id, bundle.vault.active_key_id());
    assert_eq!(
        must(
            bundle.vault.unseal(&global_aad, &rotated).await,
            "vault unseal rotated"
        ),
        b"sk-test-123"
    );
}

async fn test_blob_cas(bundle: &StorageBundle) {
    let payload = Bytes::from(format!("corvus-cas-payload-{}", uuid::Uuid::now_v7()));
    let meta1 = must(bundle.blobs.put_bytes(payload.clone()).await, "put_bytes 1");
    assert_eq!(meta1.sha256.len(), 64);
    assert_eq!(meta1.size_bytes, payload.len() as u64);
    assert_eq!(meta1.ref_count, 1);
    assert!(!meta1.pinned);

    // Deduplicated put increments ref_count and returns identical sha256
    let meta2 = must(bundle.blobs.put_bytes(payload.clone()).await, "put_bytes 2");
    assert_eq!(meta2.sha256, meta1.sha256);
    assert_eq!(meta2.ref_count, 2);

    let fetched = must_some(
        must(bundle.blobs.get_bytes(&meta1.sha256).await, "get_bytes"),
        "blob bytes exist",
    );
    assert_eq!(fetched, payload);

    let stat = must_some(
        must(bundle.blobs.stat(&meta1.sha256).await, "stat"),
        "blob meta exists",
    );
    assert_eq!(stat.ref_count, 2);

    assert_eq!(
        must(
            bundle.blobs.increment_ref(&meta1.sha256).await,
            "increment_ref"
        ),
        3
    );
    assert_eq!(
        must(
            bundle.blobs.decrement_ref(&meta1.sha256).await,
            "decrement_ref 1"
        ),
        2
    );
    assert_eq!(
        must(
            bundle.blobs.decrement_ref(&meta1.sha256).await,
            "decrement_ref 2"
        ),
        1
    );
    assert_eq!(
        must(
            bundle.blobs.decrement_ref(&meta1.sha256).await,
            "decrement_ref 3"
        ),
        0
    );
    // Saturating at 0
    assert_eq!(
        must(
            bundle.blobs.decrement_ref(&meta1.sha256).await,
            "decrement_ref saturating"
        ),
        0
    );

    // Pin protects unreferenced blob from GC sweep
    must(
        bundle.blobs.set_pinned(&meta1.sha256, true).await,
        "set_pinned true",
    );
    let future = Utc::now() + Duration::hours(1);
    let _ = must(
        bundle.blobs.sweep_unreferenced(future, 100).await,
        "sweep while pinned",
    );
    assert!(
        must(bundle.blobs.stat(&meta1.sha256).await, "stat while pinned").is_some(),
        "pinned blob must survive sweep_unreferenced"
    );

    // Unpin and sweep reclaims the blob
    must(
        bundle.blobs.set_pinned(&meta1.sha256, false).await,
        "set_pinned false",
    );
    let swept = must(
        bundle.blobs.sweep_unreferenced(future, 100).await,
        "sweep after unpin",
    );
    assert!(swept >= 1);
    assert_eq!(
        must(bundle.blobs.stat(&meta1.sha256).await, "stat after sweep"),
        None
    );
    assert_eq!(
        must(
            bundle.blobs.get_bytes(&meta1.sha256).await,
            "get_bytes after sweep"
        ),
        None
    );
}
