//! Prospective Learned Mail Contacts & Unified Directory Autocomplete Ranking.
//!
//! - Ingests outgoing and incoming [`EmailAddress`] interactions into `ContactsStore`
//!   without mutating any authoritative [`core_model::AddressBook`].
//! - Filters automated/no-reply/bounce/daemon senders (`noreply@`, `mailer-daemon@`,
//!   VERP/SRS bounces, `notifications@`, etc.).
//! - Computes frequency + exponential recency decay affinity scores.
//! - Provides fast prefix/substring autocomplete ranking merging saved contacts
//!   (with priority boost) and learned contacts, plus one-click promotion from
//!   learned contact to authoritative [`SavedContact`].

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBookId, ContactId, ContactValueKind, ContactValueLine, CorvusError,
    EmailAddress, LearnedContact, LearnedContactId, SavedContact,
};
use serde::{Deserialize, Serialize};
use storage_core::ContactsStore;
use uuid::Uuid;

/// Default half-life in days for exponential recency decay on learned contacts.
pub const DEFAULT_AFFINITY_HALF_LIFE_DAYS: f64 = 30.0;

/// Origin of an autocomplete directory suggestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutocompleteSource {
    Saved,
    Learned,
}

/// Ranked recipient/directory suggestion merging saved and learned contacts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutocompleteCandidate {
    pub source: AutocompleteSource,
    pub account_id: AccountId,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_contact_id: Option<ContactId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub learned_contact_id: Option<LearnedContactId>,
    pub send_count: u64,
    pub recv_count: u64,
    pub rank_score: f64,
}

/// Local-part exact names always treated as automated/non-human addresses.
const IGNORED_EXACT_LOCAL_PARTS: &[&str] = &[
    "noreply",
    "no-reply",
    "no_reply",
    "no.reply",
    "donotreply",
    "do-not-reply",
    "do_not_reply",
    "mailer-daemon",
    "mailer_daemon",
    "mailerdaemon",
    "postmaster",
    "bounce",
    "bounces",
    "auto-reply",
    "autoreply",
    "auto_reply",
    "autoresponder",
    "notifications",
    "notification",
    "notify",
    "daemon",
    "devnull",
    "null",
    "unsubscribe",
    "automated",
    "robot",
    "bot",
    "bounced",
    "return",
];

/// Local-part prefixes indicating automated or bounce/VERP/SRS traffic.
const IGNORED_LOCAL_PREFIXES: &[&str] = &[
    "noreply+",
    "noreply-",
    "noreply.",
    "no-reply+",
    "no-reply-",
    "donotreply+",
    "do-not-reply+",
    "bounce+",
    "bounce-",
    "bounces+",
    "bounces-",
    "mailer-daemon+",
    "srs0=",
    "srs1=",
    "prvs=",
    "msprvs1=",
    "btv1=",
    "return-",
    "verp-",
];

/// Local-part suffixes indicating automated or bounce traffic.
const IGNORED_LOCAL_SUFFIXES: &[&str] =
    &["-noreply", "-no-reply", "-bounces", "-bounce", "-daemon"];

/// Normalizes an email address (trimmed + ASCII lowercased) and validates basic `local@domain` structure.
#[must_use]
pub fn normalize_email(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_ascii_lowercase();
    let (local, domain) = cleaned.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || cleaned.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some(cleaned)
}

/// Returns `true` when `email` belongs to an automated, `noreply`, `mailer-daemon`,
/// or bounce/VERP address that must never pollute learned mail contacts.
#[must_use]
pub fn is_ignored_automated_address(email: &str) -> bool {
    let Some(norm) = normalize_email(email) else {
        return true;
    };
    let Some((local, domain)) = norm.split_once('@') else {
        return true;
    };

    if IGNORED_EXACT_LOCAL_PARTS.contains(&local) {
        return true;
    }
    if IGNORED_LOCAL_PREFIXES.iter().any(|p| local.starts_with(p)) {
        return true;
    }
    if IGNORED_LOCAL_SUFFIXES.iter().any(|s| local.ends_with(s)) {
        return true;
    }
    if domain.starts_with("bounce.")
        || domain.starts_with("bounces.")
        || domain.contains(".bounces.")
        || domain.starts_with("noreply.")
    {
        return true;
    }

    false
}

/// Ingests outgoing or incoming [`EmailAddress`] interactions into `store`,
/// automatically skipping invalid or automated/bounce addresses.
pub async fn ingest_mail_interactions(
    store: &dyn ContactsStore,
    account_id: AccountId,
    addresses: &[EmailAddress],
    is_outbound_send: bool,
    seen_at: DateTime<Utc>,
) -> Result<Vec<LearnedContact>, CorvusError> {
    let mut recorded = Vec::new();
    for addr in addresses {
        let Some(norm_email) = normalize_email(&addr.address) else {
            continue;
        };
        if is_ignored_automated_address(&norm_email) {
            continue;
        }
        let clean_name = addr
            .name
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty() && !n.eq_ignore_ascii_case(&norm_email));

        let learned = store
            .record_learned_interaction(
                account_id,
                &norm_email,
                clean_name,
                is_outbound_send,
                seen_at,
            )
            .await?;
        recorded.push(learned);
    }
    Ok(recorded)
}

/// Computes frequency + exponential recency-decay affinity score for a [`LearnedContact`].
///
/// Base weight uses [`LearnedContact::score`] (`send_count * 3 + recv_count`),
/// attenuated by `0.5 ^ (age_days / half_life_days)`.
#[must_use]
pub fn compute_decayed_affinity(
    contact: &LearnedContact,
    now: DateTime<Utc>,
    half_life_days: f64,
) -> f64 {
    let base = contact.score() as f64;
    if base <= 0.0 {
        return 0.0;
    }
    let hl = if half_life_days > 0.0 {
        half_life_days
    } else {
        DEFAULT_AFFINITY_HALF_LIFE_DAYS
    };
    let age_secs = now
        .signed_duration_since(contact.last_seen_at)
        .num_seconds()
        .max(0) as f64;
    let age_days = age_secs / 86_400.0;
    let decay = 0.5_f64.powf(age_days / hl);
    base * decay
}

/// Ranks and merges saved contacts (priority boost) and prospective learned contacts
/// for fast prefix/substring recipient autocomplete.
///
/// Deduplicates by canonical email address: when an email appears in both saved and
/// learned records, the saved contact wins and inherits the learned interaction bonus.
#[must_use]
pub fn rank_autocomplete_candidates(
    query: &str,
    saved: &[SavedContact],
    learned: &[LearnedContact],
    now: DateTime<Utc>,
    limit: usize,
) -> Vec<AutocompleteCandidate> {
    if limit == 0 {
        return Vec::new();
    }
    let q = query.trim().to_ascii_lowercase();

    // Index learned contacts by canonical email for both standalone ranking and saved boost.
    let mut learned_by_email: HashMap<String, &LearnedContact> = HashMap::new();
    for lc in learned {
        if let Some(norm) = normalize_email(&lc.email) {
            if is_ignored_automated_address(&norm) {
                continue;
            }
            learned_by_email
                .entry(norm)
                .and_modify(|existing| {
                    if compute_decayed_affinity(lc, now, DEFAULT_AFFINITY_HALF_LIFE_DAYS)
                        > compute_decayed_affinity(existing, now, DEFAULT_AFFINITY_HALF_LIFE_DAYS)
                    {
                        *existing = lc;
                    }
                })
                .or_insert(lc);
        }
    }

    let mut by_email: HashMap<String, AutocompleteCandidate> = HashMap::new();

    // 1. Saved contacts (receive a strong priority boost over learned-only contacts).
    const SAVED_PRIORITY_BOOST: f64 = 100.0;
    for sc in saved {
        let emails: Vec<&ContactValueLine> = sc
            .values
            .iter()
            .filter(|v| v.kind == ContactValueKind::Email)
            .collect();
        for email_line in emails {
            let Some(norm_email) = normalize_email(&email_line.value) else {
                continue;
            };
            let Some(match_score) = compute_match_score(&q, &norm_email, Some(&sc.full_name))
            else {
                continue;
            };

            let learned_match = learned_by_email.get(&norm_email).copied();
            let affinity_bonus = learned_match.map_or(0.0, |lc| {
                (compute_decayed_affinity(lc, now, DEFAULT_AFFINITY_HALF_LIFE_DAYS) + 1.0).ln()
                    * 10.0
            });
            let primary_bonus = if email_line.is_primary { 8.0 } else { 0.0 };
            let score = SAVED_PRIORITY_BOOST + match_score + affinity_bonus + primary_bonus;

            let candidate = AutocompleteCandidate {
                source: AutocompleteSource::Saved,
                account_id: sc.account_id,
                email: norm_email.clone(),
                display_name: (!sc.full_name.trim().is_empty()).then(|| sc.full_name.clone()),
                saved_contact_id: Some(sc.id),
                learned_contact_id: learned_match.map(|l| l.id),
                send_count: learned_match.map_or(0, |l| l.send_count),
                recv_count: learned_match.map_or(0, |l| l.recv_count),
                rank_score: score,
            };

            by_email
                .entry(norm_email)
                .and_modify(|existing| {
                    if candidate.rank_score > existing.rank_score {
                        *existing = candidate.clone();
                    }
                })
                .or_insert(candidate);
        }
    }

    // 2. Prospective learned contacts (only added when not already covered by a saved contact).
    for (norm_email, lc) in &learned_by_email {
        if by_email.contains_key(norm_email) {
            continue;
        }
        let Some(match_score) = compute_match_score(&q, norm_email, lc.display_name.as_deref())
        else {
            continue;
        };
        let decayed = compute_decayed_affinity(lc, now, DEFAULT_AFFINITY_HALF_LIFE_DAYS);
        let affinity_score = (decayed + 1.0).ln() * 15.0 + decayed.min(50.0) * 0.5;
        let score = match_score + affinity_score;

        by_email.insert(
            norm_email.clone(),
            AutocompleteCandidate {
                source: AutocompleteSource::Learned,
                account_id: lc.account_id,
                email: norm_email.clone(),
                display_name: lc.display_name.clone(),
                saved_contact_id: None,
                learned_contact_id: Some(lc.id),
                send_count: lc.send_count,
                recv_count: lc.recv_count,
                rank_score: score,
            },
        );
    }

    let mut ranked: Vec<AutocompleteCandidate> = by_email.into_values().collect();
    ranked.sort_by(|a, b| {
        b.rank_score
            .total_cmp(&a.rank_score)
            .then_with(|| a.email.cmp(&b.email))
    });
    ranked.truncate(limit);
    ranked
}

/// Promotes a prospective [`LearnedContact`] into a new authoritative [`SavedContact`]
/// inside `address_book_id`.
#[must_use]
pub fn promote_learned_to_saved(
    learned: &LearnedContact,
    address_book_id: AddressBookId,
    now: DateTime<Utc>,
) -> SavedContact {
    let full_name = learned
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| learned.email.clone(), ToOwned::to_owned);

    let (given_name, family_name) = split_display_name(&full_name, &learned.email);

    SavedContact {
        id: ContactId::new_v7(),
        address_book_id,
        account_id: learned.account_id,
        uid: Uuid::now_v7().to_string(),
        full_name,
        given_name,
        family_name,
        nickname: None,
        organization: None,
        title: None,
        notes: None,
        values: vec![ContactValueLine {
            kind: ContactValueKind::Email,
            label: Some("work".to_owned()),
            value: learned.email.clone(),
            is_primary: true,
        }],
        groups: Vec::new(),
        photo_blob_sha256: None,
        etag: None,
        has_conflict: false,
        created_at: now,
        updated_at: now,
    }
}

fn split_display_name(full_name: &str, email: &str) -> (Option<String>, Option<String>) {
    if full_name.eq_ignore_ascii_case(email) || full_name.contains('@') {
        return (None, None);
    }
    let parts: Vec<&str> = full_name.split_whitespace().collect();
    match parts.as_slice() {
        [] => (None, None),
        [single] => (Some((*single).to_owned()), None),
        [first, rest @ ..] => (Some((*first).to_owned()), Some(rest.join(" "))),
    }
}

/// Computes lexical relevance score for query `q` (already lowercased) against
/// `email` (already lowercased) and optional `display_name`. Returns `None` if no match.
fn compute_match_score(q: &str, email: &str, display_name: Option<&str>) -> Option<f64> {
    if q.is_empty() {
        return Some(10.0);
    }
    let name_lower = display_name.map(str::to_ascii_lowercase);

    // Exact match on email or display name.
    if email == q || name_lower.as_deref() == Some(q) {
        return Some(60.0);
    }
    // Prefix match on email or display name.
    if email.starts_with(q) || name_lower.as_deref().is_some_and(|n| n.starts_with(q)) {
        return Some(45.0);
    }
    // Word-boundary prefix match on display name (e.g. searching last name "lovelace" in "Ada Lovelace").
    if name_lower.as_deref().is_some_and(|n| {
        n.split(|c: char| !c.is_alphanumeric())
            .any(|word| !word.is_empty() && word.starts_with(q))
    }) {
        return Some(35.0);
    }
    // Substring match anywhere in email or display name.
    if email.contains(q) || name_lower.as_deref().is_some_and(|n| n.contains(q)) {
        return Some(20.0);
    }
    None
}
