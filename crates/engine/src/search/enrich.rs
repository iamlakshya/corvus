//! Internal candidate filtering, strict visibility & spam/trash enforcement,
//! index document formatting, and UTF-8-safe snippet/highlight enrichment.

use std::collections::{BTreeSet, HashMap, HashSet};

use core_model::{
    AccountId, Container, ContainerId, Keyword, Label, Message, MessageBody, ProfileId,
    StandardContainerRole,
};

use crate::search::embeddings::CorvusResult;
use crate::search::local_eval::all_participants;
use crate::search::parser::ParsedSearchQuery;
use crate::search::server_algebra::{
    LocalEvalContext, eval_rich_locally, eval_rich_structured_only,
};
use crate::search::{RawCandidate, SearchHit};
use crate::workspace::ScopedWorkspace;

const SNIPPET_WINDOW_CHARS: usize = 160;
const MAX_EMBEDDING_DOC_CHARS: usize = 16_000;

pub(super) struct AccountSearchContext {
    pub containers: Vec<Container>,
    pub labels: Vec<Label>,
    pub virtual_ids: BTreeSet<ContainerId>,
    pub spam_trash_ids: BTreeSet<ContainerId>,
    pub profile_ids: Vec<ProfileId>,
}

pub(super) async fn load_account_contexts(
    workspace: &ScopedWorkspace,
    account_ids: &[AccountId],
) -> CorvusResult<HashMap<AccountId, AccountSearchContext>> {
    let mut map = HashMap::with_capacity(account_ids.len());
    for &aid in account_ids {
        let containers = workspace.storage().mail.list_containers(aid).await?;
        let labels = workspace.storage().mail.list_labels(aid).await?;
        let profile_ids = workspace
            .storage()
            .accounts
            .get_account(aid)
            .await?
            .map(|a| a.profile_ids)
            .unwrap_or_default();

        let virtual_ids: BTreeSet<ContainerId> = containers
            .iter()
            .filter(|c| c.is_virtual())
            .map(|c| c.id)
            .collect();
        let spam_trash_ids: BTreeSet<ContainerId> = containers
            .iter()
            .filter(|c| {
                matches!(
                    c.effective_role(),
                    Some(StandardContainerRole::Trash | StandardContainerRole::Junk)
                )
            })
            .map(|c| c.id)
            .collect();

        map.insert(
            aid,
            AccountSearchContext {
                containers,
                labels,
                virtual_ids,
                spam_trash_ids,
                profile_ids,
            },
        );
    }
    Ok(map)
}

pub(super) async fn filter_and_enrich(
    workspace: &ScopedWorkspace,
    candidates: Vec<RawCandidate>,
    parsed: &ParsedSearchQuery,
    account_contexts: &HashMap<AccountId, AccountSearchContext>,
    include_spam_trash: bool,
    limit: usize,
) -> CorvusResult<Vec<SearchHit>> {
    let principal = workspace.principal();
    let mut hits = Vec::with_capacity(limit.min(candidates.len()));
    let mut seen = HashSet::new();

    for cand in candidates {
        if hits.len() >= limit {
            break;
        }
        if !seen.insert(cand.message_id) {
            continue;
        }
        let Some(acc_ctx) = account_contexts.get(&cand.account_id) else {
            continue;
        };
        let Some(message) = workspace
            .storage()
            .mail
            .get_message(cand.message_id)
            .await?
            .filter(|m| m.account_id == cand.account_id)
        else {
            continue;
        };

        if !principal
            .scope
            .is_message_visible(&message.container_ids, &acc_ctx.virtual_ids)
        {
            continue;
        }

        if !include_spam_trash && is_in_spam_or_trash(&message, &acc_ctx.spam_trash_ids) {
            continue;
        }

        let body = workspace
            .storage()
            .mail
            .get_message_body(message.id)
            .await?;
        let attachments = if message.has_attachments {
            workspace
                .storage()
                .mail
                .list_attachments_for_message(message.id)
                .await?
        } else {
            Vec::new()
        };

        if let Some(ref rich) = parsed.rich_expr {
            let eval_ctx = LocalEvalContext {
                containers: &acc_ctx.containers,
                labels: &acc_ctx.labels,
                attachments: &attachments,
                account_profile_ids: &acc_ctx.profile_ids,
            };
            let matched = if cand.semantic_only {
                eval_rich_structured_only(rich, &message, body.as_ref(), &eval_ctx)
            } else {
                eval_rich_locally(rich, &message, body.as_ref(), &eval_ctx)
            };
            if !matched {
                continue;
            }
        }

        let (snippet, highlights) =
            build_snippet_and_highlights(&message, body.as_ref(), &parsed.text_terms);

        hits.push(SearchHit {
            message_id: message.id,
            account_id: message.account_id,
            thread_id: message.thread_id,
            subject: message.subject,
            snippet,
            highlights,
            from: message.from,
            container_ids: message.container_ids,
            keywords: message.keywords,
            has_attachments: message.has_attachments,
            received_at: message.received_at,
            score: cand.score,
            lexical_rank: cand.lexical_rank,
            semantic_rank: cand.semantic_rank,
            matched_remotely: cand.matched_remotely,
        });
    }

    Ok(hits)
}

fn is_in_spam_or_trash(message: &Message, spam_trash_ids: &BTreeSet<ContainerId>) -> bool {
    message.keywords.contains(&Keyword::Junk)
        || message
            .container_ids
            .iter()
            .any(|cid| spam_trash_ids.contains(cid))
}

pub(super) fn extract_indexable_body(message: &Message, body: Option<&MessageBody>) -> String {
    if let Some(b) = body {
        if !b.latest_text.trim().is_empty() {
            return b.latest_text.clone();
        }
        if !b.latest_markdown.trim().is_empty() {
            return b.latest_markdown.clone();
        }
        if let Some(ref raw) = b.raw_text
            && !raw.trim().is_empty()
        {
            return raw.clone();
        }
    }
    message.snippet.clone().unwrap_or_default()
}

pub(super) fn format_participants_text(message: &Message) -> String {
    let mut parts = Vec::new();
    for addr in all_participants(message) {
        if let Some(ref name) = addr.name
            && !name.trim().is_empty()
        {
            parts.push(name.trim().to_owned());
        }
        if !addr.address.trim().is_empty() {
            parts.push(addr.address.trim().to_owned());
        }
    }
    parts.join(" ")
}

pub(super) fn build_embedding_document(
    subject: &str,
    participants: &str,
    body_text: &str,
) -> String {
    let mut sections = Vec::new();
    if !subject.trim().is_empty() {
        sections.push(subject.trim());
    }
    if !participants.trim().is_empty() {
        sections.push(participants.trim());
    }
    if !body_text.trim().is_empty() {
        sections.push(body_text.trim());
    }
    let joined = sections.join("\n");
    if joined.chars().count() <= MAX_EMBEDDING_DOC_CHARS {
        joined
    } else {
        joined.chars().take(MAX_EMBEDDING_DOC_CHARS).collect()
    }
}

fn build_snippet_and_highlights(
    message: &Message,
    body: Option<&MessageBody>,
    terms: &[String],
) -> (String, Vec<String>) {
    let source = extract_indexable_body(message, body);
    let subject = message.subject.as_deref().unwrap_or("");
    let lower_subject = subject.to_lowercase();
    let lower_source = source.to_lowercase();

    let mut highlights = Vec::new();
    for term in terms {
        let lower_term = term.to_lowercase();
        if lower_term.is_empty() {
            continue;
        }
        if lower_subject.contains(&lower_term) || lower_source.contains(&lower_term) {
            highlights.push(term.clone());
            if highlights.len() >= 8 {
                break;
            }
        }
    }

    let snippet_base = if source.trim().is_empty() {
        subject
    } else {
        source.as_str()
    };
    let snippet = extract_snippet_window(snippet_base, &highlights, SNIPPET_WINDOW_CHARS);
    (snippet, highlights)
}

fn extract_snippet_window(text: &str, highlights: &[String], max_chars: usize) -> String {
    let clean: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() <= max_chars {
        return clean;
    }

    let lower_clean = clean.to_lowercase();
    let match_char_idx = highlights
        .iter()
        .filter_map(|h| {
            let byte_idx = lower_clean.find(&h.to_lowercase())?;
            Some(lower_clean[..byte_idx].chars().count())
        })
        .min()
        .unwrap_or(0);

    let half = max_chars / 2;
    let start = match_char_idx
        .saturating_sub(half)
        .min(chars.len().saturating_sub(max_chars));
    let end = (start + max_chars).min(chars.len());

    let mut out = String::new();
    if start > 0 {
        out.push_str("...");
    }
    out.extend(&chars[start..end]);
    if end < chars.len() {
        out.push_str("...");
    }
    out
}
