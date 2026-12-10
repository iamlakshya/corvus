//! Exact local AST post-filter evaluator verifying remote and indexed search
//! candidates against [`core_model::Message`], [`core_model::MessageBody`],
//! container/label metadata, and attachment filenames.

use chrono::{DateTime, NaiveDate, Utc};
use core_model::{
    AttachmentMeta, Container, EmailAddress, Keyword, Label, Message, MessageBody, MessageCategory,
    ProfileId, SearchExpr, StandardContainerRole,
};

use crate::search::parser::{MAX_DEPTH, RichFilterField, RichSearchExpr, parse_byte_size};
use crate::threading::normalize_rfc_message_id;

/// Optional account-level context enriching local AST evaluation for container
/// names/roles, labels, attachment filenames, and profile memberships.
#[derive(Debug, Default)]
pub struct LocalEvalContext<'a> {
    pub containers: &'a [Container],
    pub labels: &'a [Label],
    pub attachments: &'a [AttachmentMeta],
    pub account_profile_ids: &'a [ProfileId],
}

/// Evaluates a canonical [`SearchExpr`] exactly against a local [`Message`] and
/// optional [`MessageBody`] without requiring external lookup tables.
#[must_use]
pub fn eval_ast_locally(expr: &SearchExpr, message: &Message, body: Option<&MessageBody>) -> bool {
    let ctx = LocalEvalContext::default();
    eval_ast_locally_with_context(expr, message, body, &ctx)
}

/// Evaluates a canonical [`SearchExpr`] exactly with container, label, attachment,
/// and profile metadata context.
#[must_use]
pub fn eval_ast_locally_with_context(
    expr: &SearchExpr,
    message: &Message,
    body: Option<&MessageBody>,
    ctx: &LocalEvalContext<'_>,
) -> bool {
    let rich = RichSearchExpr::from_core_expr(expr);
    eval_rich_locally(&rich, message, body, ctx)
}

/// Evaluates a [`RichSearchExpr`] (including `bcc:`, `is:important`, and
/// `rfc822msgid:`) exactly against a local [`Message`] and optional [`MessageBody`].
#[must_use]
pub fn eval_rich_locally(
    expr: &RichSearchExpr,
    message: &Message,
    body: Option<&MessageBody>,
    ctx: &LocalEvalContext<'_>,
) -> bool {
    eval_rich_polarity(expr, message, body, ctx, false, false, 0)
}

/// Evaluates only structured predicates (treating positive `Term`/`Phrase` nodes
/// as satisfied while keeping negated text exclusions active via polarity-aware
/// De Morgan pushdown) so semantic-only vector hits in `Hybrid` / `Semantic`
/// modes are still filtered strictly by `from:`, `after:`, `has:attachment`,
/// `is:unread`, and `-excluded_term`.
#[must_use]
pub fn eval_rich_structured_only(
    expr: &RichSearchExpr,
    message: &Message,
    body: Option<&MessageBody>,
    ctx: &LocalEvalContext<'_>,
) -> bool {
    eval_rich_polarity(expr, message, body, ctx, true, false, 0)
}

fn eval_rich_polarity(
    expr: &RichSearchExpr,
    message: &Message,
    body: Option<&MessageBody>,
    ctx: &LocalEvalContext<'_>,
    structured_only: bool,
    negated: bool,
    depth: usize,
) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match expr {
        RichSearchExpr::Not { child } => eval_rich_polarity(
            child,
            message,
            body,
            ctx,
            structured_only,
            !negated,
            depth + 1,
        ),
        RichSearchExpr::And { children } => {
            if negated {
                children.iter().any(|c| {
                    eval_rich_polarity(c, message, body, ctx, structured_only, true, depth + 1)
                })
            } else {
                children.iter().all(|c| {
                    eval_rich_polarity(c, message, body, ctx, structured_only, false, depth + 1)
                })
            }
        }
        RichSearchExpr::Or { children } => {
            if negated {
                children.iter().all(|c| {
                    eval_rich_polarity(c, message, body, ctx, structured_only, true, depth + 1)
                })
            } else {
                children.iter().any(|c| {
                    eval_rich_polarity(c, message, body, ctx, structured_only, false, depth + 1)
                })
            }
        }
        RichSearchExpr::Term { value } => {
            if structured_only && !negated {
                true
            } else {
                matches_free_text(value, message, body) ^ negated
            }
        }
        RichSearchExpr::Phrase { value } => {
            if structured_only && !negated {
                true
            } else {
                matches_phrase(value, message, body) ^ negated
            }
        }
        RichSearchExpr::Filter { field, value } => {
            eval_filter(*field, value, message, ctx) ^ negated
        }
    }
}

fn eval_filter(
    field: RichFilterField,
    value: &str,
    message: &Message,
    ctx: &LocalEvalContext<'_>,
) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    match field {
        RichFilterField::From => matches_address_list(&message.from, trimmed),
        RichFilterField::To => matches_address_list(&message.to, trimmed),
        RichFilterField::Cc => matches_address_list(&message.cc, trimmed),
        RichFilterField::Bcc => matches_address_list(&message.bcc, trimmed),
        RichFilterField::Subject => message
            .subject
            .as_deref()
            .is_some_and(|s| contains_case_insensitive(s, trimmed)),
        RichFilterField::HasAttachment => message.has_attachments == parse_bool_str(trimmed),
        RichFilterField::IsUnread => {
            let is_unread = !message.keywords.contains(&Keyword::Seen);
            is_unread == parse_bool_str(trimmed)
        }
        RichFilterField::IsStarred => {
            let is_starred = message.keywords.contains(&Keyword::Flagged);
            is_starred == parse_bool_str(trimmed)
        }
        RichFilterField::IsImportant => {
            let is_imp = is_message_important(message, ctx);
            is_imp == parse_bool_str(trimmed)
        }
        RichFilterField::Before => {
            parse_filter_timestamp(trimmed).is_some_and(|ts| message.received_at < ts)
        }
        RichFilterField::After => {
            parse_filter_timestamp(trimmed).is_some_and(|ts| message.received_at >= ts)
        }
        RichFilterField::LargerThan => {
            parse_byte_size(trimmed).is_some_and(|bytes| message.size_bytes > bytes)
        }
        RichFilterField::SmallerThan => {
            parse_byte_size(trimmed).is_some_and(|bytes| message.size_bytes < bytes)
        }
        RichFilterField::RfcMessageId => {
            let target =
                normalize_rfc_message_id(trimmed).unwrap_or_else(|| trimmed.to_ascii_lowercase());
            message.rfc_message_id.as_deref().is_some_and(|raw| {
                normalize_rfc_message_id(raw).unwrap_or_else(|| raw.to_ascii_lowercase()) == target
            })
        }
        RichFilterField::Container => matches_container(message, ctx, trimmed),
        RichFilterField::Label => matches_label(message, ctx, trimmed),
        RichFilterField::Filename => matches_filename(message, ctx, trimmed),
        RichFilterField::Category => {
            category_name(message.signals.category).eq_ignore_ascii_case(trimmed)
        }
        RichFilterField::Account => message.account_id.to_string().eq_ignore_ascii_case(trimmed),
        RichFilterField::Profile => ctx
            .account_profile_ids
            .iter()
            .any(|pid| pid.to_string().eq_ignore_ascii_case(trimmed)),
    }
}

fn is_message_important(message: &Message, ctx: &LocalEvalContext<'_>) -> bool {
    if message.keywords.iter().any(|kw| match kw {
        Keyword::Custom(tag) => {
            tag.eq_ignore_ascii_case("$important") || tag.eq_ignore_ascii_case("important")
        }
        _ => false,
    }) {
        return true;
    }
    ctx.containers.iter().any(|c| {
        message.container_ids.contains(&c.id)
            && c.effective_role() == Some(StandardContainerRole::Important)
    })
}

fn matches_container(message: &Message, ctx: &LocalEvalContext<'_>, needle: &str) -> bool {
    if message
        .container_ids
        .iter()
        .any(|cid| cid.to_string().eq_ignore_ascii_case(needle))
    {
        return true;
    }
    let lower = needle.to_ascii_lowercase();
    ctx.containers.iter().any(|c| {
        message.container_ids.contains(&c.id)
            && (c.name.eq_ignore_ascii_case(needle)
                || c.full_path.eq_ignore_ascii_case(needle)
                || c.effective_role()
                    .is_some_and(|role| role_matches_alias(role, &lower)))
    })
}

fn role_matches_alias(role: StandardContainerRole, lower: &str) -> bool {
    match role {
        StandardContainerRole::Inbox => lower == "inbox",
        StandardContainerRole::Archive => lower == "archive",
        StandardContainerRole::Drafts => lower == "drafts" || lower == "draft",
        StandardContainerRole::Sent => lower == "sent",
        StandardContainerRole::Trash => lower == "trash" || lower == "bin",
        StandardContainerRole::Junk => lower == "junk" || lower == "spam",
        StandardContainerRole::Important => lower == "important",
        StandardContainerRole::Flagged => lower == "flagged" || lower == "starred",
        StandardContainerRole::All => lower == "all" || lower == "all_mail" || lower == "anywhere",
        StandardContainerRole::CategoryPrimary => lower == "primary" || lower == "category_primary",
        StandardContainerRole::CategorySocial => lower == "social" || lower == "category_social",
        StandardContainerRole::CategoryPromotions => {
            lower == "promotions" || lower == "category_promotions"
        }
        StandardContainerRole::CategoryUpdates => lower == "updates" || lower == "category_updates",
        StandardContainerRole::CategoryForums => lower == "forums" || lower == "category_forums",
    }
}

fn matches_label(message: &Message, ctx: &LocalEvalContext<'_>, needle: &str) -> bool {
    if needle.eq_ignore_ascii_case("important") && is_message_important(message, ctx) {
        return true;
    }
    if message.keywords.iter().any(|kw| {
        kw.as_str().eq_ignore_ascii_case(needle)
            || kw
                .as_str()
                .strip_prefix('$')
                .is_some_and(|stripped| stripped.eq_ignore_ascii_case(needle))
    }) {
        return true;
    }
    ctx.labels.iter().any(|lbl| {
        lbl.name.eq_ignore_ascii_case(needle)
            && lbl
                .container_id
                .is_some_and(|cid| message.container_ids.contains(&cid))
    }) || matches_container(message, ctx, needle)
}

fn matches_filename(message: &Message, ctx: &LocalEvalContext<'_>, needle: &str) -> bool {
    if !ctx.attachments.is_empty() {
        return ctx.attachments.iter().any(|att| {
            att.message_id.is_none_or(|mid| mid == message.id)
                && att
                    .filename
                    .as_deref()
                    .is_some_and(|name| contains_case_insensitive(name, needle))
        });
    }
    if !message.has_attachments {
        return false;
    }
    // Without loaded attachment metadata, check snippet as fallback only if exact filename present.
    message
        .snippet
        .as_deref()
        .is_some_and(|s| contains_case_insensitive(s, needle))
}

fn matches_free_text(needle: &str, message: &Message, body: Option<&MessageBody>) -> bool {
    if message
        .subject
        .as_deref()
        .is_some_and(|s| contains_case_insensitive(s, needle))
    {
        return true;
    }
    if message
        .snippet
        .as_deref()
        .is_some_and(|s| contains_case_insensitive(s, needle))
    {
        return true;
    }
    if all_participants(message).any(|addr| matches_email(addr, needle)) {
        return true;
    }
    if let Some(b) = body
        && (contains_case_insensitive(&b.latest_text, needle)
            || contains_case_insensitive(&b.latest_markdown, needle)
            || b.raw_text
                .as_deref()
                .is_some_and(|raw| contains_case_insensitive(raw, needle)))
    {
        return true;
    }
    false
}

fn matches_phrase(phrase: &str, message: &Message, body: Option<&MessageBody>) -> bool {
    let normalized_phrase = normalize_whitespace_lower(phrase);
    if normalized_phrase.is_empty() {
        return true;
    }
    let check = |haystack: &str| normalize_whitespace_lower(haystack).contains(&normalized_phrase);

    if message.subject.as_deref().is_some_and(check) {
        return true;
    }
    if message.snippet.as_deref().is_some_and(check) {
        return true;
    }
    if all_participants(message)
        .any(|addr| check(&addr.address) || addr.name.as_deref().is_some_and(check))
    {
        return true;
    }
    if let Some(b) = body
        && (check(&b.latest_text)
            || check(&b.latest_markdown)
            || b.raw_text.as_deref().is_some_and(check))
    {
        return true;
    }
    false
}

fn all_participants(message: &Message) -> impl Iterator<Item = &EmailAddress> {
    message
        .from
        .iter()
        .chain(message.sender.iter())
        .chain(message.to.iter())
        .chain(message.cc.iter())
        .chain(message.bcc.iter())
}

fn normalize_whitespace_lower(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_ws = true;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn matches_address_list(list: &[EmailAddress], needle: &str) -> bool {
    list.iter().any(|addr| matches_email(addr, needle))
}

fn matches_email(addr: &EmailAddress, needle: &str) -> bool {
    contains_case_insensitive(&addr.address, needle)
        || addr
            .name
            .as_deref()
            .is_some_and(|n| contains_case_insensitive(n, needle))
}

pub(crate) fn contains_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

pub(crate) fn parse_bool_str(val: &str) -> bool {
    !matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

pub(crate) fn parse_filter_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in ["%Y-%m-%d", "%Y/%m/%d"] {
        if let Ok(date) = NaiveDate::parse_from_str(trimmed, fmt)
            && let Some(naive_dt) = date.and_hms_opt(0, 0, 0)
        {
            return Some(DateTime::<Utc>::from_naive_utc_and_offset(naive_dt, Utc));
        }
    }
    None
}

fn category_name(cat: MessageCategory) -> &'static str {
    match cat {
        MessageCategory::PersonalOrDirect => "personal_or_direct",
        MessageCategory::MailingList => "mailing_list",
        MessageCategory::BulkMarketing => "bulk_marketing",
        MessageCategory::TransactionalNotification => "transactional_notification",
        MessageCategory::AutoReplyVacation => "auto_reply_vacation",
        MessageCategory::BounceDsn => "bounce_dsn",
        MessageCategory::ReadReceiptMdn => "read_receipt_mdn",
        MessageCategory::AbuseFeedbackReport => "abuse_feedback_report",
    }
}
