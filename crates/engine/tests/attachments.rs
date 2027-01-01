//! Who may read, add, and remove attachments.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;

use bytes::Bytes;
use chrono::Utc;
use core_model::{
    ActorKind, AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta,
    CorvusError, PermissionPreset, Principal, SendMode, ThreadId,
};
use engine::{DraftInput, MailDriverCapabilities, NewAttachment, ScopedMail};

use common::{TestHarness, build_harness, make_message, make_principal};

fn person(preset: PermissionPreset) -> Principal {
    make_principal("person", ActorKind::Human, preset, SendMode::Autonomous)
}

async fn mail_as(h: &TestHarness, principal: &Principal) -> ScopedMail {
    h.engine.scope(principal).mail(h.account.id).await.unwrap()
}

fn csv(filename: &str) -> NewAttachment {
    NewAttachment {
        filename: filename.to_owned(),
        mime_type: "text/csv".to_owned(),
        data: Bytes::from_static(b"a,b"),
    }
}

fn is_not_found<T>(result: Result<T, CorvusError>) -> bool {
    matches!(result, Err(CorvusError::NotFound { .. }))
}

#[tokio::test]
async fn attachment_is_hidden_along_with_its_message() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let message = make_message(
        h.account.id,
        ThreadId::new_v7(),
        vec![h.inbox_id],
        "maya@acme.dev",
        "Contract",
        None,
        vec![],
        vec![],
        Utc::now(),
    );
    let storage = h.engine.storage();
    storage.mail.upsert_message(&message).await.unwrap();
    let data = Bytes::from_static(b"signed");
    let blob = storage.blobs.put_bytes(data.clone()).await.unwrap();
    let meta = AttachmentMeta {
        id: AttachmentId::new_v7(),
        message_id: Some(message.id),
        draft_id: None,
        account_id: h.account.id,
        blob_sha256: Some(blob.sha256),
        filename: Some("contract.pdf".to_owned()),
        mime_type: "application/pdf".to_owned(),
        size_bytes: 6,
        disposition: "attachment".to_owned(),
        content_id: None,
        location: AttachmentLocation::StandaloneAttachment,
        is_likely_decorative: false,
        availability: AttachmentAvailability::Stored,
    };
    storage.mail.upsert_attachment_meta(&meta).await.unwrap();

    let reader = person(PermissionPreset::ReadOnly);
    let file = mail_as(&h, &reader).await.get_attachment(meta.id).await;
    assert_eq!(file.unwrap().data, data);

    let mut archive_only = person(PermissionPreset::ReadOnly);
    archive_only.scope.allowed_containers = Some(BTreeSet::from([h.archive_id]));
    let hidden = mail_as(&h, &archive_only).await;
    assert!(is_not_found(hidden.get_attachment(meta.id).await));
    assert!(is_not_found(hidden.get_message_content(message.id).await));
}

#[tokio::test]
async fn changing_draft_attachments_needs_permission_to_write_the_draft() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let author = mail_as(&h, &person(PermissionPreset::Standard)).await;
    let draft = author.create_draft(DraftInput::default()).await.unwrap();
    let attached = author.add_draft_attachment(draft.id, csv("a.csv")).await;
    let attached = attached.unwrap();

    let reader = mail_as(&h, &person(PermissionPreset::ReadOnly)).await;
    assert_eq!(
        reader.list_draft_attachments(draft.id).await.unwrap(),
        vec![attached.clone()]
    );
    let denied = [
        reader
            .add_draft_attachment(draft.id, csv("b.csv"))
            .await
            .map(drop),
        reader.remove_draft_attachment(draft.id, attached.id).await,
    ];
    for result in denied {
        assert!(matches!(result, Err(CorvusError::PolicyDenied { .. })));
    }

    let other = author.create_draft(DraftInput::default()).await.unwrap();
    assert!(is_not_found(
        author.remove_draft_attachment(other.id, attached.id).await
    ));
    author.delete_draft(draft.id).await.unwrap();
    assert!(is_not_found(author.get_attachment(attached.id).await));
}

#[tokio::test]
async fn attachment_needs_a_usable_name_and_type() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let author = mail_as(&h, &person(PermissionPreset::Standard)).await;
    let draft = author.create_draft(DraftInput::default()).await.unwrap();

    let bad_type = NewAttachment {
        mime_type: "text/csv\r\nBcc: eve@example.com".to_owned(),
        ..csv("a.csv")
    };
    for file in [csv(" \r\n"), bad_type] {
        let result = author.add_draft_attachment(draft.id, file).await;
        assert!(matches!(result, Err(CorvusError::Validation { .. })));
    }
}
