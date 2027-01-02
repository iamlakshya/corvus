//! Recipient suggestions across the accounts a caller can read.

use chrono::Utc;
use core_model::{AccountId, CorvusError, PermissionSet};
use engine::ScopedWorkspace;

use crate::learned::{AutocompleteCandidate, rank_autocomplete_candidates};

/// Most contacts loaded per source before ranking.
const MAX_CANDIDATES: u32 = 500;

/// Suggests people whose name or address contains `query`, best match first.
///
/// People learned from mail need `mail:read`, like the mail itself. Saved contacts are included
/// for the accounts where the caller also has `contacts:read`.
pub async fn suggest_recipients(
    workspace: &ScopedWorkspace,
    query: &str,
    account_id: Option<AccountId>,
    limit: usize,
) -> Result<Vec<AutocompleteCandidate>, CorvusError> {
    let listed: Vec<AccountId> = account_id.into_iter().collect();
    let accounts = workspace
        .resolve_readable_accounts(&listed, None, "contacts.suggest")
        .await?;
    // Storage reads an empty list as every account, which the caller may not see.
    if accounts.is_empty() {
        return Ok(Vec::new());
    }
    let mut with_contacts = Vec::new();
    for &account_id in &accounts {
        let (_, effective) = workspace.resolve_account_permissions(account_id).await?;
        if effective.allows(PermissionSet::CONTACTS_READ) {
            with_contacts.push(account_id);
        }
    }

    let contacts = &workspace.storage().contacts;
    let learned = contacts
        .search_learned_contacts(&accounts, query, MAX_CANDIDATES)
        .await?;
    let saved = if with_contacts.is_empty() {
        Vec::new()
    } else {
        contacts
            .search_contacts(&with_contacts, query, MAX_CANDIDATES)
            .await?
    };
    Ok(rank_autocomplete_candidates(
        query,
        &saved,
        &learned,
        Utc::now(),
        limit,
    ))
}
