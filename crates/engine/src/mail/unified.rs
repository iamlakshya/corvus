//! Threads of several accounts in one list, such as a shared inbox.

use core_model::{
    AccountId, CorvusError, Page, PageCursor, ProfileId, StandardContainerRole, Thread,
};
use storage_core::{DEFAULT_PAGE_LIMIT, ThreadListFilter};

use crate::mail::ScopedMail;
use crate::workspace::ScopedWorkspace;

/// Which threads [`ScopedWorkspace::list_threads`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadQuery {
    /// Empty means every account the caller can read.
    pub account_ids: Vec<AccountId>,
    pub profile_id: Option<ProfileId>,
    /// Keeps threads in the folders with this role, such as every account's inbox.
    pub role: Option<StandardContainerRole>,
    pub unread_only: bool,
    pub limit: u32,
    pub cursor: Option<PageCursor>,
}

impl Default for ThreadQuery {
    fn default() -> Self {
        Self {
            account_ids: Vec::new(),
            profile_id: None,
            role: None,
            unread_only: false,
            limit: DEFAULT_PAGE_LIMIT,
            cursor: None,
        }
    }
}

impl ScopedWorkspace {
    /// Lists threads across accounts, newest first.
    pub async fn list_threads(&self, query: ThreadQuery) -> Result<Page<Thread>, CorvusError> {
        let account_ids = self
            .resolve_readable_accounts(&query.account_ids, query.profile_id, "mail.threads.list")
            .await?;
        let mut mailboxes: Vec<(ScopedMail, _)> = Vec::with_capacity(account_ids.len());
        let mut container_ids = Vec::new();
        for &account_id in &account_ids {
            let mail = self.mail(account_id).await?;
            if let Some(role) = query.role {
                let containers = mail.list_containers().await?;
                container_ids.extend(
                    containers
                        .iter()
                        .filter(|c| c.effective_role() == Some(role))
                        .map(|c| c.id),
                );
            }
            let virtual_ids = mail.virtual_container_ids().await?;
            mailboxes.push((mail, virtual_ids));
        }
        if mailboxes.is_empty() || (query.role.is_some() && container_ids.is_empty()) {
            return Ok(Page::empty());
        }

        let page = self
            .storage()
            .mail
            .list_threads(&ThreadListFilter {
                account_ids,
                container_ids,
                unread_only: query.unread_only,
                limit: query.limit,
                cursor: query.cursor,
            })
            .await?;
        let mut threads = Vec::with_capacity(page.items.len());
        for thread in page.items {
            let Some((mail, virtual_ids)) = mailboxes
                .iter()
                .find(|(mail, _)| mail.account.id == thread.account_id)
            else {
                continue;
            };
            if let Some(thread) = mail.visible_thread_summary(thread.id, virtual_ids).await?
                && (!query.unread_only || thread.unread_count > 0)
            {
                threads.push(thread);
            }
        }
        Ok(Page::new(threads, page.next_cursor, None))
    }
}
