//! Keeps the lexical search index in step with stored message bodies.

use core_model::{Message, MessageBody};
use storage_core::{StorageBundle, StorageResult};

use crate::search::enrich::{extract_indexable_body, format_participants_text};

/// Stores the body of an already stored `message` and makes the message searchable.
///
/// Mail providers call this instead of writing the body themselves, so search finds mail from
/// any of them.
pub async fn store_message_body(
    storage: &StorageBundle,
    message: &Message,
    body: &MessageBody,
) -> StorageResult<()> {
    storage.mail.upsert_message_body(body).await?;
    index_message_text(storage, message, Some(body)).await
}

pub(super) async fn index_message_text(
    storage: &StorageBundle,
    message: &Message,
    body: Option<&MessageBody>,
) -> StorageResult<()> {
    storage
        .search
        .index_message_lexical(
            message.account_id,
            message.id,
            message.subject.as_deref().unwrap_or_default(),
            &extract_indexable_body(message, body),
            &format_participants_text(message),
        )
        .await
}
