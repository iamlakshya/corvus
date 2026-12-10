//! Condition evaluation for [`RuleExpr`] boolean trees and canonical [`RuleCondition`]s.

use core_model::{
    EmailAddress, MailRule, MessageCategory, RuleCondition, RuleField, RuleMatchMode, RuleOp,
    TrustVerdict,
};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

use crate::sorter::{MAX_EXPR_DEPTH, SortError, SortMessageContext};

/// Maximum compiled regex memory budget (1 MiB) to guard against ReDoS.
const REGEX_SIZE_LIMIT: usize = 1024 * 1024;
/// Maximum raw regex pattern length (8 KiB) to prevent parser CPU exhaustion.
const MAX_REGEX_PATTERN_BYTES: usize = 8 * 1024;
/// Maximum regex AST nesting depth.
const REGEX_NEST_LIMIT: u32 = 64;

/// Text comparison predicate used inside [`RuleExpr`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextPredicate {
    pub op: RuleOp,
    pub value: String,
    pub case_sensitive: bool,
}

impl TextPredicate {
    #[must_use]
    pub fn contains(value: impl Into<String>) -> Self {
        Self {
            op: RuleOp::Contains,
            value: value.into(),
            case_sensitive: false,
        }
    }

    #[must_use]
    pub fn equals(value: impl Into<String>) -> Self {
        Self {
            op: RuleOp::Equals,
            value: value.into(),
            case_sensitive: false,
        }
    }
}

/// Composable boolean rule expression supporting arbitrary `AllOf` / `AnyOf` / `Not`
/// trees as well as canonical [`RuleCondition`] leaves.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleExpr {
    From(TextPredicate),
    To(TextPredicate),
    Cc(TextPredicate),
    Subject(TextPredicate),
    Header {
        name: String,
        predicate: TextPredicate,
    },
    SizeGreater(u64),
    SizeLess(u64),
    HasAttachment(bool),
    BodyContains {
        needle: String,
        case_sensitive: bool,
    },
    ListId(TextPredicate),
    SpamScoreGreater(f64),
    SpamScoreLess(f64),
    Canonical(RuleCondition),
    AllOf(Vec<RuleExpr>),
    AnyOf(Vec<RuleExpr>),
    Not(Box<RuleExpr>),
}

impl RuleExpr {
    /// Converts a canonical [`MailRule`]'s conditions and `match_mode` into a [`RuleExpr`].
    #[must_use]
    pub fn from_mail_rule(rule: &MailRule) -> Self {
        let leaves: Vec<Self> = rule
            .conditions
            .iter()
            .cloned()
            .map(Self::Canonical)
            .collect();
        match rule.match_mode {
            RuleMatchMode::All => Self::AllOf(leaves),
            RuleMatchMode::Any => Self::AnyOf(leaves),
        }
    }

    /// Evaluates this expression against an immutable [`SortMessageContext`].
    pub fn evaluate(&self, ctx: &SortMessageContext<'_>) -> Result<bool, SortError> {
        self.evaluate_depth(ctx, 0)
    }

    fn evaluate_depth(
        &self,
        ctx: &SortMessageContext<'_>,
        depth: usize,
    ) -> Result<bool, SortError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(SortError::MaxDepthExceeded {
                max: MAX_EXPR_DEPTH,
            });
        }
        match self {
            Self::From(pred) => eval_text_candidates(&format_addresses(&ctx.message.from), pred),
            Self::To(pred) => eval_text_candidates(&format_addresses(&ctx.message.to), pred),
            Self::Cc(pred) => eval_text_candidates(&format_addresses(&ctx.message.cc), pred),
            Self::Subject(pred) => {
                let vals: &[&str] = match ctx.message.subject.as_deref() {
                    Some(s) => &[s],
                    None => &[],
                };
                eval_text_candidates(vals, pred)
            }
            Self::Header { name, predicate } => {
                let vals = ctx.header_values(name);
                if matches!(predicate.op, RuleOp::Exists) {
                    return Ok(!vals.is_empty());
                }
                eval_text_candidates(vals, predicate)
            }
            Self::SizeGreater(threshold) => Ok(ctx.message.size_bytes > *threshold),
            Self::SizeLess(threshold) => Ok(ctx.message.size_bytes < *threshold),
            Self::HasAttachment(expected) => Ok(ctx.message.has_attachments == *expected),
            Self::BodyContains {
                needle,
                case_sensitive,
            } => Ok(ctx
                .body_text
                .is_some_and(|body| text_contains(body, needle, *case_sensitive))),
            Self::ListId(pred) => {
                let vals = list_id_values(ctx);
                if matches!(pred.op, RuleOp::Exists) {
                    return Ok(!vals.is_empty());
                }
                eval_text_candidates(&vals, pred)
            }
            Self::SpamScoreGreater(threshold) => Ok(ctx
                .effective_spam_score()
                .is_some_and(|score| score > *threshold)),
            Self::SpamScoreLess(threshold) => Ok(ctx
                .effective_spam_score()
                .is_some_and(|score| score < *threshold)),
            Self::Canonical(cond) => eval_canonical_condition(cond, ctx),
            Self::AllOf(children) => {
                for child in children {
                    if !child.evaluate_depth(ctx, depth + 1)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Self::AnyOf(children) => {
                for child in children {
                    if child.evaluate_depth(ctx, depth + 1)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Self::Not(inner) => Ok(!inner.evaluate_depth(ctx, depth + 1)?),
        }
    }
}

pub(crate) fn eval_rule_conditions(
    rule: &MailRule,
    ctx: &SortMessageContext<'_>,
) -> Result<(bool, Vec<usize>), SortError> {
    if rule.conditions.is_empty() {
        return Ok((true, Vec::new()));
    }
    let mut matched_indices = Vec::new();
    match rule.match_mode {
        RuleMatchMode::All => {
            for (idx, cond) in rule.conditions.iter().enumerate() {
                if eval_canonical_condition(cond, ctx)? {
                    matched_indices.push(idx);
                } else {
                    return Ok((false, matched_indices));
                }
            }
            Ok((true, matched_indices))
        }
        RuleMatchMode::Any => {
            for (idx, cond) in rule.conditions.iter().enumerate() {
                if eval_canonical_condition(cond, ctx)? {
                    matched_indices.push(idx);
                }
            }
            Ok((!matched_indices.is_empty(), matched_indices))
        }
    }
}

fn eval_canonical_condition(
    cond: &RuleCondition,
    ctx: &SortMessageContext<'_>,
) -> Result<bool, SortError> {
    let pred = TextPredicate {
        op: cond.op,
        value: cond.value.clone(),
        case_sensitive: cond.case_sensitive,
    };

    match &cond.field {
        RuleField::From => eval_text_candidates(&format_addresses(&ctx.message.from), &pred),
        RuleField::To => eval_text_candidates(&format_addresses(&ctx.message.to), &pred),
        RuleField::Cc => eval_text_candidates(&format_addresses(&ctx.message.cc), &pred),
        RuleField::Subject => {
            let vals: &[&str] = match ctx.message.subject.as_deref() {
                Some(s) => &[s],
                None => &[],
            };
            eval_text_candidates(vals, &pred)
        }
        RuleField::Body => {
            let vals: &[&str] = match ctx.body_text {
                Some(b) => &[b],
                None => &[],
            };
            eval_text_candidates(vals, &pred)
        }
        RuleField::Header(name) => {
            let vals = ctx.header_values(name);
            if matches!(cond.op, RuleOp::Exists) {
                return Ok(!vals.is_empty());
            }
            if matches!(cond.op, RuleOp::GreaterThan | RuleOp::LessThan) {
                return Ok(eval_numeric_header(vals, cond.op, &cond.value));
            }
            eval_text_candidates(vals, &pred)
        }
        RuleField::ListId => {
            let vals = list_id_values(ctx);
            if matches!(cond.op, RuleOp::Exists) {
                return Ok(!vals.is_empty());
            }
            eval_text_candidates(&vals, &pred)
        }
        RuleField::HasAttachment => {
            let expected = parse_bool(&cond.value).unwrap_or(true);
            match cond.op {
                RuleOp::NotEquals => Ok(ctx.message.has_attachments != expected),
                RuleOp::Exists => Ok(ctx.message.has_attachments),
                _ => Ok(ctx.message.has_attachments == expected),
            }
        }
        RuleField::SizeBytes => {
            let Ok(threshold) = cond.value.trim().parse::<u64>() else {
                return Ok(false);
            };
            let size = ctx.message.size_bytes;
            Ok(match cond.op {
                RuleOp::GreaterThan => size > threshold,
                RuleOp::LessThan => size < threshold,
                RuleOp::Equals => size == threshold,
                RuleOp::NotEquals => size != threshold,
                _ => false,
            })
        }
        RuleField::AuthVerdict => {
            let verdict = trust_verdict_str(ctx.message.signals.trust.verdict);
            eval_text_candidates(&[verdict], &pred)
        }
        RuleField::Category => {
            let cat = category_str(ctx.message.signals.category);
            eval_text_candidates(&[cat], &pred)
        }
    }
}

fn eval_numeric_header<S: AsRef<str>>(values: &[S], op: RuleOp, threshold_str: &str) -> bool {
    let Ok(threshold) = threshold_str.trim().parse::<f64>() else {
        return false;
    };
    values.iter().any(|raw| {
        let Some(num) = raw
            .as_ref()
            .split_whitespace()
            .next()
            .and_then(|tok| tok.parse::<f64>().ok())
        else {
            return false;
        };
        match op {
            RuleOp::GreaterThan => num > threshold,
            RuleOp::LessThan => num < threshold,
            _ => false,
        }
    })
}

fn eval_text_candidates<S: AsRef<str>>(
    candidates: &[S],
    pred: &TextPredicate,
) -> Result<bool, SortError> {
    match pred.op {
        RuleOp::Exists => Ok(!candidates.is_empty()),
        RuleOp::NotContains => Ok(candidates
            .iter()
            .all(|c| !text_contains(c.as_ref(), &pred.value, pred.case_sensitive))),
        RuleOp::NotEquals => Ok(candidates
            .iter()
            .all(|c| !text_equals(c.as_ref(), &pred.value, pred.case_sensitive))),
        RuleOp::Contains => Ok(candidates
            .iter()
            .any(|c| text_contains(c.as_ref(), &pred.value, pred.case_sensitive))),
        RuleOp::Equals => Ok(candidates
            .iter()
            .any(|c| text_equals(c.as_ref(), &pred.value, pred.case_sensitive))),
        RuleOp::StartsWith => Ok(candidates
            .iter()
            .any(|c| text_starts_with(c.as_ref(), &pred.value, pred.case_sensitive))),
        RuleOp::EndsWith => Ok(candidates
            .iter()
            .any(|c| text_ends_with(c.as_ref(), &pred.value, pred.case_sensitive))),
        RuleOp::MatchesRegex => {
            if pred.value.len() > MAX_REGEX_PATTERN_BYTES {
                return Err(SortError::InvalidRegex {
                    pattern: format!("<pattern too long: {} bytes>", pred.value.len()),
                    detail: format!(
                        "regex pattern exceeds maximum length ({MAX_REGEX_PATTERN_BYTES} bytes)"
                    ),
                });
            }
            let regex = RegexBuilder::new(&pred.value)
                .case_insensitive(!pred.case_sensitive)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_SIZE_LIMIT)
                .nest_limit(REGEX_NEST_LIMIT)
                .build()
                .map_err(|err| SortError::InvalidRegex {
                    pattern: pred.value.clone(),
                    detail: err.to_string(),
                })?;
            Ok(candidates.iter().any(|c| regex.is_match(c.as_ref())))
        }
        RuleOp::GreaterThan | RuleOp::LessThan => {
            Ok(eval_numeric_header(candidates, pred.op, &pred.value))
        }
    }
}

fn format_addresses(addrs: &[EmailAddress]) -> Vec<String> {
    let mut out = Vec::with_capacity(addrs.len() * 2);
    for addr in addrs {
        out.push(addr.address.clone());
        if let Some(name) = &addr.name {
            out.push(format!("{name} <{}>", addr.address));
        }
    }
    out
}

fn list_id_values(ctx: &SortMessageContext<'_>) -> Vec<String> {
    let mut vals: Vec<String> = ctx.header_values("list-id").to_vec();
    if let Some(list) = &ctx.message.signals.list
        && let Some(id) = &list.list_id
        && !vals.iter().any(|v| v == id)
    {
        vals.push(id.clone());
    }
    vals
}

fn text_contains(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        haystack.contains(needle)
    } else {
        haystack
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
    }
}

fn text_equals(a: &str, b: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        a == b
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

fn text_starts_with(haystack: &str, prefix: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        haystack.starts_with(prefix)
    } else {
        haystack
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
    }
}

fn text_ends_with(haystack: &str, suffix: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        haystack.ends_with(suffix)
    } else {
        haystack
            .to_ascii_lowercase()
            .ends_with(&suffix.to_ascii_lowercase())
    }
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

const fn trust_verdict_str(verdict: TrustVerdict) -> &'static str {
    match verdict {
        TrustVerdict::Trusted => "trusted",
        TrustVerdict::Suspicious => "suspicious",
        TrustVerdict::Failed => "failed",
        TrustVerdict::Unknown => "unknown",
    }
}

const fn category_str(category: MessageCategory) -> &'static str {
    match category {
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
