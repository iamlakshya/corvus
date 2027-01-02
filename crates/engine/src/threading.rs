//! Cross-folder JWZ-Lite [`ThreadResolver`] and thread summary projection.
//!
//! - Honors native `server_thread_id` whenever the account's mail driver advertises
//!   `server_threading == true`.
//! - Otherwise links across Inbox, Sent, Archive, and custom containers using
//!   `Message-ID`, `In-Reply-To`, and `References` (handling out-of-order parent
//!   and sibling arrivals, self-references, cycles, and split-thread merging).
//! - Falls back to normalized subject matching within a 14-day window **only** when
//!   explicit reply/forward markers (`Re:`, `Aw:`, `Sv:`, `Fwd:`, etc.) are present
//!   and no external threading headers were supplied, refusing subject-only smearing
//!   of unrelated messages like `"Invoice"`.

use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use core_model::{
    AccountId, ContainerId, CorvusError, Draft, EmailAddress, Keyword, Message, Thread, ThreadId,
};
use storage_core::{LocatorKind, LocatorRecord, MailStore, MessageListFilter};

/// Maximum timestamp distance (in days) for reply-marked subject fallback threading.
pub const SUBJECT_FALLBACK_WINDOW_DAYS: i64 = 14;

/// Maximum existing account messages scanned in a single cross-folder JWZ-Lite pass.
const THREAD_SCAN_LIMIT: u32 = 2_000;

/// Messages loaded at a time by [`refresh_thread`].
const THREAD_REFRESH_PAGE_LIMIT: u32 = 500;

/// Input metadata used by [`ThreadResolver`] to assign a message to a [`ThreadId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadResolutionInput {
    pub account_id: AccountId,
    pub server_threading: bool,
    pub server_thread_id: Option<String>,
    pub rfc_message_id: Option<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub subject: Option<String>,
    pub timestamp: DateTime<Utc>,
}

/// Strategy that produced a [`ThreadResolution`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadMatchKind {
    ServerThreadId,
    ReferenceGraph,
    SubjectFallback,
    NewThread,
}

/// Result of resolving an incoming or outbound message's thread membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadResolution {
    pub thread_id: ThreadId,
    pub match_kind: ThreadMatchKind,
    pub normalized_subject: String,
    /// Additional existing threads that were bridged into `thread_id` by this message
    /// (e.g. a late-arriving parent linking previously independent sibling threads).
    pub merged_thread_ids: Vec<ThreadId>,
}

/// Normalizes an RFC 5322 `Message-ID` token by trimming whitespace, stripping outer
/// angle brackets (`<...>`), and lowercasing ASCII.
#[must_use]
pub fn normalize_rfc_message_id(raw: &str) -> Option<String> {
    let clean = raw
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_ascii_lowercase();
    (!clean.is_empty()).then_some(clean)
}

/// Normalizes a subject for threading and reports whether any reply/forward prefix
/// (`Re:`, `Fwd:`, `Fw:`, `Aw:`, `Sv:`, `Antw:`, `Antwort:`, `Re[N]:`, `Re(N):`) was stripped.
#[must_use]
pub fn normalize_thread_subject(subject: Option<&str>) -> (String, bool) {
    let Some(raw) = subject else {
        return (String::new(), false);
    };

    let collapsed: String = raw
        .replace(['\r', '\n', '\t'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    let mut cur = collapsed.as_str();
    let mut had_marker = false;

    while let Some(rest) = strip_single_prefix(cur, &cur.to_ascii_lowercase()) {
        had_marker = true;
        cur = rest.trim_start();
    }

    (cur.trim().to_ascii_lowercase(), had_marker)
}

fn strip_single_prefix<'a>(orig: &'a str, lower: &str) -> Option<&'a str> {
    for prefix in [
        "re:", "fwd:", "fw:", "aw:", "sv:", "antw:", "antwort:", "tr:", "rif:",
    ] {
        if lower.starts_with(prefix) {
            return Some(&orig[prefix.len()..]);
        }
    }
    for (open, close) in [("re[", "]:"), ("re(", "):")] {
        if let Some(after_open) = lower.strip_prefix(open)
            && let Some(end_idx) = after_open.find(close)
            && end_idx > 0
            && end_idx <= 4
            && after_open[..end_idx].bytes().all(|b| b.is_ascii_digit())
        {
            let prefix_len = open.len() + end_idx + close.len();
            return Some(&orig[prefix_len..]);
        }
    }
    None
}

/// Cross-folder JWZ-Lite thread resolver.
pub struct ThreadResolver;

impl ThreadResolver {
    /// Pure resolution against a slice of existing account messages and optional
    /// native server-thread mapping.
    #[must_use]
    pub fn resolve_in_memory(
        input: &ThreadResolutionInput,
        existing_messages: &[Message],
        server_thread_map: &HashMap<String, ThreadId>,
    ) -> ThreadResolution {
        let (normalized_subject, has_reply_marker) =
            normalize_thread_subject(input.subject.as_deref());

        if input.server_threading
            && let Some(stid) = input
                .server_thread_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let thread_id = server_thread_map
                .get(stid)
                .copied()
                .unwrap_or_else(ThreadId::new_v7);
            return ThreadResolution {
                thread_id,
                match_kind: ThreadMatchKind::ServerThreadId,
                normalized_subject,
                merged_thread_ids: Vec::new(),
            };
        }

        let (incoming_ids, has_external_refs) = collect_input_message_ids(input);
        if !incoming_ids.is_empty() {
            let mut matched_threads: HashMap<ThreadId, DateTime<Utc>> = HashMap::new();
            for msg in existing_messages {
                if !message_intersects_ids(msg, &incoming_ids) {
                    continue;
                }
                let ts = msg.sent_at.unwrap_or(msg.received_at);
                matched_threads
                    .entry(msg.thread_id)
                    .and_modify(|earliest| *earliest = (*earliest).min(ts))
                    .or_insert(ts);
            }

            if !matched_threads.is_empty() {
                let mut ordered: Vec<(ThreadId, DateTime<Utc>)> =
                    matched_threads.into_iter().collect();
                ordered.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

                let canonical = ordered[0].0;
                let merged_thread_ids = ordered.into_iter().skip(1).map(|(tid, _)| tid).collect();

                return ThreadResolution {
                    thread_id: canonical,
                    match_kind: ThreadMatchKind::ReferenceGraph,
                    normalized_subject,
                    merged_thread_ids,
                };
            }
        }

        // Strict 14-day subject fallback: ONLY when explicit reply/forward markers exist
        // AND the message carries no external threading headers (e.g. broken client).
        if has_reply_marker && !normalized_subject.is_empty() && !has_external_refs {
            let window = Duration::days(SUBJECT_FALLBACK_WINDOW_DAYS);
            let mut best: Option<(ThreadId, i64)> = None;

            for msg in existing_messages {
                let msg_norm = if msg.normalized_subject.is_empty() {
                    normalize_thread_subject(msg.subject.as_deref()).0
                } else {
                    msg.normalized_subject.clone()
                };
                if msg_norm != normalized_subject {
                    continue;
                }
                let msg_ts = msg.sent_at.unwrap_or(msg.received_at);
                let delta = (input.timestamp - msg_ts).abs();
                if delta > window {
                    continue;
                }
                let secs = delta.num_seconds();
                if best.is_none_or(|(best_tid, best_secs)| {
                    secs < best_secs || (secs == best_secs && msg.thread_id < best_tid)
                }) {
                    best = Some((msg.thread_id, secs));
                }
            }

            if let Some((thread_id, _)) = best {
                return ThreadResolution {
                    thread_id,
                    match_kind: ThreadMatchKind::SubjectFallback,
                    normalized_subject,
                    merged_thread_ids: Vec::new(),
                };
            }
        }

        ThreadResolution {
            thread_id: ThreadId::new_v7(),
            match_kind: ThreadMatchKind::NewThread,
            normalized_subject,
            merged_thread_ids: Vec::new(),
        }
    }

    /// Resolves `input` against persisted messages in `mail_store`, persisting any
    /// server-thread locator and re-parenting merged sibling threads automatically.
    pub async fn resolve_and_link(
        mail_store: &dyn MailStore,
        input: &ThreadResolutionInput,
    ) -> Result<ThreadResolution, CorvusError> {
        let (normalized_subject, _) = normalize_thread_subject(input.subject.as_deref());

        if input.server_threading
            && let Some(stid) = input
                .server_thread_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let remote_key = format!("server_thread:{stid}");
            if let Some(loc) = mail_store
                .resolve_entity_by_remote_locator(
                    input.account_id,
                    LocatorKind::Message,
                    &remote_key,
                    Some("thread"),
                )
                .await?
                && let Ok(existing_tid) = loc.entity_id.parse::<ThreadId>()
            {
                return Ok(ThreadResolution {
                    thread_id: existing_tid,
                    match_kind: ThreadMatchKind::ServerThreadId,
                    normalized_subject,
                    merged_thread_ids: Vec::new(),
                });
            }

            let new_tid = ThreadId::new_v7();
            mail_store
                .upsert_locator(&LocatorRecord {
                    account_id: input.account_id,
                    kind: LocatorKind::Message,
                    entity_id: new_tid.to_string(),
                    remote_id: remote_key,
                    secondary_key: Some("thread".to_owned()),
                    etag_or_modseq: None,
                    updated_at: Utc::now(),
                })
                .await?;
            return Ok(ThreadResolution {
                thread_id: new_tid,
                match_kind: ThreadMatchKind::ServerThreadId,
                normalized_subject,
                merged_thread_ids: Vec::new(),
            });
        }

        let page = mail_store
            .list_messages(&MessageListFilter {
                account_ids: vec![input.account_id],
                include_virtual: true,
                limit: THREAD_SCAN_LIMIT,
                ..MessageListFilter::default()
            })
            .await?;

        let resolution = Self::resolve_in_memory(input, &page.items, &HashMap::new());

        for &old_tid in &resolution.merged_thread_ids {
            let merged_page = mail_store
                .list_messages(&MessageListFilter {
                    account_ids: vec![input.account_id],
                    thread_id: Some(old_tid),
                    include_virtual: true,
                    limit: THREAD_SCAN_LIMIT,
                    ..MessageListFilter::default()
                })
                .await?;
            for mut msg in merged_page.items {
                msg.thread_id = resolution.thread_id;
                msg.version = msg.version.saturating_add(1);
                mail_store.upsert_message(&msg).await?;
            }
        }

        Ok(resolution)
    }

    /// Rebuilds a canonical [`Thread`] aggregate from its constituent messages and drafts.
    #[must_use]
    pub fn build_thread_summary(
        thread_id: ThreadId,
        account_id: AccountId,
        messages: &[Message],
        drafts: &[Draft],
    ) -> Option<Thread> {
        if messages.is_empty() && drafts.is_empty() {
            return None;
        }

        let mut sorted_msgs: Vec<&Message> = messages.iter().collect();
        sorted_msgs.sort_by(|a, b| {
            a.sent_at
                .unwrap_or(a.received_at)
                .cmp(&b.sent_at.unwrap_or(b.received_at))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut participants: Vec<EmailAddress> = Vec::new();
        let mut seen_addrs: HashSet<String> = HashSet::new();
        let mut container_set: BTreeSet<ContainerId> = BTreeSet::new();
        let mut keyword_set: BTreeSet<Keyword> = BTreeSet::new();
        let mut unread_count = 0u32;
        let mut has_attachments = false;

        for msg in &sorted_msgs {
            for addr in msg.from.iter().chain(&msg.to).chain(&msg.cc) {
                let key = addr.address.trim().to_ascii_lowercase();
                if !key.is_empty() && seen_addrs.insert(key) {
                    participants.push(addr.clone());
                }
            }
            container_set.extend(msg.container_ids.iter().copied());
            let is_seen = msg.keywords.contains(&Keyword::Seen);
            keyword_set.extend(msg.keywords.iter().cloned());
            if !is_seen {
                unread_count = unread_count.saturating_add(1);
            }
            has_attachments |= msg.has_attachments;
        }

        let now = Utc::now();
        let first_message_at = sorted_msgs
            .first()
            .map(|m| m.sent_at.unwrap_or(m.received_at))
            .or_else(|| drafts.iter().map(|d| d.created_at).min())
            .unwrap_or(now);
        let last_message_at = sorted_msgs
            .last()
            .map(|m| m.sent_at.unwrap_or(m.received_at))
            .or_else(|| drafts.iter().map(|d| d.updated_at).max())
            .unwrap_or(now);

        let subject = sorted_msgs
            .first()
            .and_then(|m| m.subject.clone())
            .or_else(|| drafts.first().map(|d| d.subject.clone()));
        let (normalized_subject, _) = normalize_thread_subject(subject.as_deref());
        let snippet = sorted_msgs.last().and_then(|m| m.snippet.clone());

        Some(Thread {
            id: thread_id,
            account_id,
            subject,
            normalized_subject,
            message_ids: sorted_msgs.iter().map(|m| m.id).collect(),
            draft_ids: drafts.iter().map(|d| d.id).collect(),
            participants,
            container_ids: container_set.into_iter().collect(),
            keywords: keyword_set.into_iter().collect(),
            snippet,
            message_count: u32::try_from(sorted_msgs.len()).unwrap_or(u32::MAX),
            unread_count,
            has_attachments,
            first_message_at,
            last_message_at,
        })
    }
}

/// Saves a changed message and refreshes its thread, so lists show the change right away.
pub(crate) async fn save_message(
    store: &dyn MailStore,
    message: &Message,
) -> Result<(), CorvusError> {
    store.upsert_message(message).await?;
    refresh_thread(store, message.account_id, message.thread_id).await
}

/// Rebuilds the stored summary of a thread from its messages, or deletes the summary once no
/// messages are left. Call it after changing any message of the thread.
pub async fn refresh_thread(
    store: &dyn MailStore,
    account_id: AccountId,
    thread_id: ThreadId,
) -> Result<(), CorvusError> {
    let mut messages = Vec::new();
    let mut filter = MessageListFilter {
        account_ids: vec![account_id],
        thread_id: Some(thread_id),
        include_virtual: true,
        limit: THREAD_REFRESH_PAGE_LIMIT,
        ..MessageListFilter::default()
    };
    loop {
        let page = store.list_messages(&filter).await?;
        messages.extend(page.items);
        if page.next_cursor.is_none() {
            break;
        }
        filter.cursor = page.next_cursor;
    }
    match ThreadResolver::build_thread_summary(thread_id, account_id, &messages, &[]) {
        Some(thread) => store.upsert_thread(&thread).await?,
        None => {
            store.delete_thread(thread_id).await?;
        }
    }
    Ok(())
}

fn collect_input_message_ids(input: &ThreadResolutionInput) -> (HashSet<String>, bool) {
    let mut ids = HashSet::new();
    let self_id = input
        .rfc_message_id
        .as_deref()
        .and_then(normalize_rfc_message_id);
    if let Some(ref norm) = self_id {
        ids.insert(norm.clone());
    }
    let mut has_external_refs = false;
    for raw in input.in_reply_to.iter().chain(&input.references) {
        for token in raw.split_whitespace() {
            if let Some(norm) = normalize_rfc_message_id(token) {
                if self_id.as_deref() != Some(norm.as_str()) {
                    has_external_refs = true;
                }
                ids.insert(norm);
            }
        }
    }
    (ids, has_external_refs)
}

fn message_intersects_ids(msg: &Message, target_ids: &HashSet<String>) -> bool {
    if let Some(mid) = msg.rfc_message_id.as_deref()
        && let Some(norm) = normalize_rfc_message_id(mid)
        && target_ids.contains(&norm)
    {
        return true;
    }
    msg.in_reply_to
        .iter()
        .chain(&msg.references)
        .flat_map(|raw| raw.split_whitespace())
        .filter_map(normalize_rfc_message_id)
        .any(|norm| target_ids.contains(&norm))
}
