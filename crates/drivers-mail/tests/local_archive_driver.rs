#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use bytes::Bytes;
use core_model::{
    AccountId, Keyword, SearchExpr, SearchFilterField, SearchMode, SearchQueryAst,
    StandardContainerRole,
};
use drivers_mail::LocalArchiveDriver;
use engine::{
    ContainerCreateInput, ContainerUpdateInput, DriverError, MailDriver, MessageMutation,
    SentCopyPolicy,
};
use tokio::io::AsyncReadExt;

use crate::common::{InMemoryStorage, make_ctx, mint_verified_outbound, sample_raw_mime_payload};

fn multipart_raw_email() -> Bytes {
    let raw = concat!(
        "From: Finance Team <finance@acme.test>\r\n",
        "To: Alice <alice@example.com>\r\n",
        "Subject: Q4 Tax Archive\r\n",
        "Message-ID: <q4-tax@acme.test>\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"BOUND123\"\r\n",
        "\r\n",
        "--BOUND123\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "Attached is the Q4 tax receipt.\r\n",
        "--BOUND123\r\n",
        "Content-Type: text/plain; name=\"receipt.txt\"\r\n",
        "Content-Disposition: attachment; filename=\"receipt.txt\"\r\n",
        "\r\n",
        "RECEIPT-TOTAL-4200\r\n",
        "--BOUND123--\r\n"
    );
    Bytes::from_static(raw.as_bytes())
}

#[tokio::test]
async fn local_archive_driver_supports_offline_import_browse_search_mutate_and_purge() {
    let storage = InMemoryStorage::new().into_bundle();
    let account_id = AccountId::new_v7();
    let ctx = make_ctx(account_id);

    let driver = LocalArchiveDriver::new(
        account_id,
        Arc::clone(&storage.mail),
        Arc::clone(&storage.blobs),
    );

    assert_eq!(driver.capabilities().quirks.profile_name, "local_archive");
    assert!(driver.capabilities().supports_server_search);
    assert!(!driver.capabilities().supports_push);

    // 1. Bootstraps default Archive/Drafts/Trash containers
    let containers = driver.sync_containers(&ctx).await.unwrap();
    assert!(
        containers
            .iter()
            .any(|c| c.role == Some(StandardContainerRole::Archive))
    );
    assert!(
        containers
            .iter()
            .any(|c| c.role == Some(StandardContainerRole::Trash))
    );

    // 2. Container CRUD (create subfolder under Archive, rename, delete)
    let sub = driver
        .create_container(
            &ctx,
            &ContainerCreateInput {
                name: "Taxes".to_owned(),
                parent_remote_id: Some("Archive".to_owned()),
                role: None,
                color: Some("#228833".to_owned()),
            },
        )
        .await
        .unwrap();
    assert_eq!(sub.full_path, "Archive/Taxes");

    let renamed = driver
        .update_container(
            &ctx,
            "Archive/Taxes",
            &ContainerUpdateInput {
                name: Some("Taxes-2026".to_owned()),
                ..ContainerUpdateInput::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(renamed.full_path, "Archive/Taxes-2026");

    // 3. Append/import multipart message + attachment into CAS & MailStore
    let raw = multipart_raw_email();
    let remote_id = driver
        .append_raw_message(&ctx, "Archive/Taxes-2026", raw.clone(), &[Keyword::Flagged])
        .await
        .unwrap();
    assert!(remote_id.starts_with("local:msg_"));

    // 4. Fetch raw RFC 5322 bytes & stream attachment back out of BlobCasStore
    let fetched_raw = driver.fetch_raw_message(&ctx, &remote_id).await.unwrap();
    assert_eq!(fetched_raw, raw);

    let mut att_stream = driver
        .fetch_attachment_stream(&ctx, &remote_id, "receipt.txt")
        .await
        .unwrap();
    let mut att_bytes = Vec::new();
    att_stream.read_to_end(&mut att_bytes).await.unwrap();
    assert!(
        std::str::from_utf8(&att_bytes)
            .unwrap()
            .contains("RECEIPT-TOTAL-4200")
    );

    // 5. Mutate keywords + move container
    driver
        .mutate_message(
            &ctx,
            &remote_id,
            &MessageMutation {
                add_remote_containers: vec!["Archive".to_owned()],
                remove_remote_containers: vec!["Archive/Taxes-2026".to_owned()],
                add_keywords: vec![Keyword::Seen],
                remove_keywords: vec![Keyword::Flagged],
            },
        )
        .await
        .unwrap();

    // 6. Search offline archive via SearchQueryAst
    let hits = driver
        .server_search(
            &ctx,
            &SearchQueryAst {
                raw_query: String::new(),
                mode: SearchMode::Server,
                expr: Some(SearchExpr::And {
                    children: vec![
                        SearchExpr::Filter {
                            field: SearchFilterField::From,
                            value: "finance@acme.test".to_owned(),
                        },
                        SearchExpr::Filter {
                            field: SearchFilterField::HasAttachment,
                            value: "true".to_owned(),
                        },
                    ],
                }),
                account_ids: vec![account_id],
                profile_id: None,
                include_spam_trash: false,
                limit: 10,
                cursor: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(hits, vec![remote_id.clone()]);

    // 7. Local draft upsert & delete
    let draft = driver
        .upsert_draft(
            &ctx,
            None,
            Bytes::from_static(b"Subject: Offline Note\r\n\r\nDraft body"),
        )
        .await
        .unwrap();
    assert!(draft.remote_id.starts_with("local-draft:dft_"));
    driver.delete_draft(&ctx, &draft.remote_id).await.unwrap();

    // 8. Offline archive refuses outbound send_raw with NotSupported
    let witness = mint_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload("Offline send", "Nope", SentCopyPolicy::None),
    )
    .await;
    let send_err = driver.send_raw(&ctx, witness).await.unwrap_err();
    assert!(matches!(send_err, DriverError::NotSupported { .. }));

    // 9. Purge message & delete container
    driver.purge_message(&ctx, &remote_id).await.unwrap();
    assert!(matches!(
        driver.fetch_raw_message(&ctx, &remote_id).await,
        Err(DriverError::NotFound { .. })
    ));
    driver
        .delete_container(&ctx, "Archive/Taxes-2026")
        .await
        .unwrap();
}
