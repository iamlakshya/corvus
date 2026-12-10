//! Longest-Prefix Server-Rule Offload Compiler.
//!
//! Partitions ordered canonical [`MailRule`]s into `(offloaded_prefix, local_suffix)`
//! stopping at the **first** rule unsupported by the target server so priority
//! evaluation semantics are never inverted.

mod cloud;
mod sieve;

use std::collections::HashMap;

use core_model::{
    ContainerId, LabelId, MailRule, RuleAction, RuleField, RuleId, RuleMatchMode, RuleOp,
    canonicalize_actions,
};
use engine::ServerRulesCapabilities;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use cloud::{
    GmailFilterAction, GmailFilterCriteria, GmailFilterPayload, GraphMessageRulePayload,
    GraphRuleActions, GraphRuleConditions, GraphSizeRange, compile_gmail_filters,
    compile_graph_message_rules,
};
pub use sieve::{
    CompiledSieveScript, compile_sieve_script, escape_sieve_string, validate_sieve_header_name,
};

/// Errors raised when compiling canonical rules to native server formats.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CompilerError {
    #[error("forbidden control or NUL byte in Sieve string")]
    ForbiddenControlChar,

    #[error("invalid RFC 5322 header name '{name}' for Sieve")]
    InvalidHeaderName { name: String },

    #[error("rule '{rule_id}' has invalid action list: {detail}")]
    InvalidActions { rule_id: RuleId, detail: String },

    #[error("unsupported rule condition for target compiler: {detail}")]
    UnsupportedCondition { detail: String },
}

/// Name resolution maps translating canonical IDs into provider-specific folder/label names.
#[derive(Debug, Clone, Default)]
pub struct OffloadNameMap {
    pub containers: HashMap<ContainerId, String>,
    pub labels: HashMap<LabelId, String>,
}

impl OffloadNameMap {
    #[must_use]
    pub fn container_name(&self, id: ContainerId) -> String {
        self.containers
            .get(&id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    #[must_use]
    pub fn label_name(&self, id: LabelId) -> String {
        self.labels
            .get(&id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }
}

/// Supported Sieve extensions advertised by a ManageSieve or JMAP Sieve server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SieveExtensionProfile {
    pub fileinto: bool,
    pub imap4flags: bool,
    pub copy: bool,
    pub regex: bool,
    pub body: bool,
    pub relational: bool,
    pub include: bool,
    pub vacation: bool,
    /// Optional personal user script chained non-destructively at end (`include :personal :optional`).
    pub chain_user_script: Option<String>,
}

impl Default for SieveExtensionProfile {
    fn default() -> Self {
        Self {
            fileinto: true,
            imap4flags: true,
            copy: true,
            regex: false,
            body: false,
            relational: false,
            include: false,
            vacation: true,
            chain_user_script: None,
        }
    }
}

impl SieveExtensionProfile {
    #[must_use]
    pub fn from_advertised(extensions: &[String]) -> Self {
        let has = |ext: &str| extensions.iter().any(|e| e.eq_ignore_ascii_case(ext));
        Self {
            fileinto: has("fileinto"),
            imap4flags: has("imap4flags"),
            copy: has("copy"),
            regex: has("regex"),
            body: has("body"),
            relational: has("relational"),
            include: has("include"),
            vacation: has("vacation"),
            chain_user_script: None,
        }
    }
}

/// Target upstream native rule format for longest-prefix offload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OffloadTarget {
    Sieve(SieveExtensionProfile),
    GmailFilters,
    GraphMessageRules,
}

/// Explanation for why longest-prefix offload halted at a specific rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OffloadStopReason {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<RuleId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    pub detail: String,
}

/// Compiled native representation for the offloaded prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledServerRules {
    None,
    Sieve(CompiledSieveScript),
    Gmail(Vec<GmailFilterPayload>),
    Graph(Vec<GraphMessageRulePayload>),
}

/// Output of [`compile_longest_prefix`], partitioning ordered rules into a
/// server-offloaded prefix and an authoritative local fallback suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffloadPartition {
    pub offloaded_prefix: Vec<MailRule>,
    pub local_suffix: Vec<MailRule>,
    pub boundary_reason: Option<OffloadStopReason>,
    pub compiled: CompiledServerRules,
}

/// Partitions `rules` (ordered by `(priority, id)`) into the longest semantics-preserving
/// server-offloadable prefix and local fallback suffix, compiling the prefix to `target`.
pub fn compile_longest_prefix(
    rules: &[MailRule],
    capabilities: ServerRulesCapabilities,
    target: &OffloadTarget,
    names: &OffloadNameMap,
) -> Result<OffloadPartition, CompilerError> {
    let mut active: Vec<MailRule> = rules.iter().filter(|r| r.enabled).cloned().collect();
    active.sort_by_key(|r| (r.priority, r.id));

    if !capabilities.supports_rule_offload {
        return Ok(OffloadPartition {
            offloaded_prefix: Vec::new(),
            local_suffix: active,
            boundary_reason: Some(OffloadStopReason {
                rule_id: None,
                rule_name: None,
                detail: "target server does not advertise supports_rule_offload".to_owned(),
            }),
            compiled: CompiledServerRules::None,
        });
    }

    let mut split_idx = 0usize;
    let mut boundary_reason = None;

    for (idx, rule) in active.iter().enumerate() {
        if !rule.offload_to_server {
            boundary_reason = Some(OffloadStopReason {
                rule_id: Some(rule.id),
                rule_name: Some(rule.name.clone()),
                detail: "rule explicitly opts out of server offload".to_owned(),
            });
            break;
        }
        if let Some(reason) = check_rule_offload_support(rule, target) {
            boundary_reason = Some(OffloadStopReason {
                rule_id: Some(rule.id),
                rule_name: Some(rule.name.clone()),
                detail: reason,
            });
            break;
        }

        // Gmail evaluates all filters independently without stop-processing short-circuiting.
        if matches!(target, OffloadTarget::GmailFilters)
            && rule.stops_processing()
            && idx + 1 < active.len()
        {
            split_idx = idx + 1;
            let next = &active[idx + 1];
            boundary_reason = Some(OffloadStopReason {
                rule_id: Some(next.id),
                rule_name: Some(next.name.clone()),
                detail: "Gmail filters lack stop_processing semantics; halting offload after terminal/stop rule"
                    .to_owned(),
            });
            break;
        }

        split_idx = idx + 1;
    }

    let local_suffix = active.split_off(split_idx);
    let offloaded_prefix = active;

    let compiled = if offloaded_prefix.is_empty() {
        CompiledServerRules::None
    } else {
        match target {
            OffloadTarget::Sieve(profile) => {
                CompiledServerRules::Sieve(compile_sieve_script(&offloaded_prefix, profile, names)?)
            }
            OffloadTarget::GmailFilters => {
                CompiledServerRules::Gmail(compile_gmail_filters(&offloaded_prefix, names)?)
            }
            OffloadTarget::GraphMessageRules => {
                CompiledServerRules::Graph(compile_graph_message_rules(&offloaded_prefix, names)?)
            }
        }
    };

    Ok(OffloadPartition {
        offloaded_prefix,
        local_suffix,
        boundary_reason,
        compiled,
    })
}

fn check_rule_offload_support(rule: &MailRule, target: &OffloadTarget) -> Option<String> {
    if let Err(err) = canonicalize_actions(&rule.actions) {
        return Some(err.to_string());
    }
    match target {
        OffloadTarget::Sieve(profile) => check_sieve_support(rule, profile),
        OffloadTarget::GmailFilters => check_gmail_support(rule),
        OffloadTarget::GraphMessageRules => check_graph_support(rule),
    }
}

fn check_sieve_support(rule: &MailRule, profile: &SieveExtensionProfile) -> Option<String> {
    for cond in &rule.conditions {
        match &cond.field {
            RuleField::HasAttachment => {
                return Some("Sieve lacks native HasAttachment predicate".to_owned());
            }
            RuleField::AuthVerdict | RuleField::Category => {
                return Some(format!("Sieve lacks native {:?} predicate", cond.field));
            }
            RuleField::Body => {
                if !profile.body {
                    return Some("Sieve server does not advertise 'body' extension".to_owned());
                }
                if matches!(
                    cond.op,
                    RuleOp::Exists | RuleOp::GreaterThan | RuleOp::LessThan
                ) {
                    return Some(format!(
                        "Sieve body test does not support {:?} operator",
                        cond.op
                    ));
                }
            }
            RuleField::Header(name) => {
                if validate_sieve_header_name(name).is_err() {
                    return Some(format!("invalid header name '{name}' for Sieve"));
                }
                if matches!(cond.op, RuleOp::GreaterThan | RuleOp::LessThan) {
                    return Some(
                        "Sieve numeric header comparison requires relational extension".to_owned(),
                    );
                }
            }
            RuleField::SizeBytes => {
                if !matches!(cond.op, RuleOp::GreaterThan | RuleOp::LessThan) {
                    return Some("Sieve size test only supports :over and :under".to_owned());
                }
                if cond.value.trim().parse::<u64>().is_err() {
                    return Some("Sieve size threshold must be an unsigned integer".to_owned());
                }
            }
            _ => {
                if matches!(cond.op, RuleOp::GreaterThan | RuleOp::LessThan) {
                    return Some(format!(
                        "Sieve does not support {:?} on {:?} without relational extension",
                        cond.op, cond.field
                    ));
                }
            }
        }
        if matches!(cond.op, RuleOp::MatchesRegex) && !profile.regex {
            return Some("Sieve server does not advertise 'regex' extension".to_owned());
        }
        if escape_sieve_string(&cond.value).is_err() {
            return Some(
                "condition value contains forbidden control characters for Sieve".to_owned(),
            );
        }
    }

    for action in &rule.actions {
        match action {
            RuleAction::MarkRead
            | RuleAction::MarkUnread
            | RuleAction::Star
            | RuleAction::AddKeyword(_)
            | RuleAction::RemoveKeyword(_)
            | RuleAction::AddLabel(_)
            | RuleAction::RemoveLabel(_)
            | RuleAction::SetImportance(_)
                if !profile.imap4flags =>
            {
                return Some("Sieve server does not advertise 'imap4flags' extension".to_owned());
            }
            RuleAction::CopyToContainer(_) if !(profile.fileinto && profile.copy) => {
                return Some("Sieve copy requires 'fileinto' and 'copy' extensions".to_owned());
            }
            RuleAction::MoveToContainer(_)
            | RuleAction::Archive
            | RuleAction::Trash
            | RuleAction::MarkSpam
                if !profile.fileinto =>
            {
                return Some("Sieve server does not advertise 'fileinto' extension".to_owned());
            }
            _ => {}
        }
    }
    None
}

fn check_gmail_support(rule: &MailRule) -> Option<String> {
    if rule.match_mode == RuleMatchMode::Any && rule.conditions.len() > 1 {
        return Some("Gmail filters do not support multi-condition OR (Any) matching".to_owned());
    }
    for cond in &rule.conditions {
        if cond.case_sensitive {
            return Some("Gmail filters do not support case-sensitive matching".to_owned());
        }
        if matches!(
            cond.op,
            RuleOp::MatchesRegex | RuleOp::StartsWith | RuleOp::EndsWith | RuleOp::Exists
        ) {
            return Some(format!(
                "Gmail filters do not support {:?} operator",
                cond.op
            ));
        }
        match &cond.field {
            RuleField::Header(_) | RuleField::AuthVerdict | RuleField::Category => {
                return Some(format!(
                    "Gmail filters do not support {:?} condition field",
                    cond.field
                ));
            }
            RuleField::SizeBytes => {
                if !matches!(cond.op, RuleOp::GreaterThan | RuleOp::LessThan)
                    || cond.value.trim().parse::<u64>().is_err()
                {
                    return Some(
                        "Gmail size filter requires numeric GreaterThan/LessThan".to_owned(),
                    );
                }
            }
            _ => {
                if matches!(cond.op, RuleOp::GreaterThan | RuleOp::LessThan) {
                    return Some(format!(
                        "Gmail filters do not support {:?} on {:?}",
                        cond.op, cond.field
                    ));
                }
            }
        }
    }
    for action in &rule.actions {
        match action {
            RuleAction::AddKeyword(_)
            | RuleAction::RemoveKeyword(_)
            | RuleAction::CopyToContainer(_)
            | RuleAction::Discard => {
                return Some(format!("Gmail filters do not support {action:?} action"));
            }
            _ => {}
        }
    }
    None
}

fn check_graph_support(rule: &MailRule) -> Option<String> {
    if rule.match_mode == RuleMatchMode::Any && rule.conditions.len() > 1 {
        return Some(
            "Graph messageRules AND distinct condition fields; multi-condition Any is unsupported"
                .to_owned(),
        );
    }
    for cond in &rule.conditions {
        if cond.case_sensitive {
            return Some("Graph messageRules do not support case-sensitive matching".to_owned());
        }
        match cond.op {
            RuleOp::Contains | RuleOp::Equals | RuleOp::GreaterThan | RuleOp::LessThan => {}
            other => {
                return Some(format!(
                    "Graph messageRules do not support {other:?} operator"
                ));
            }
        }
        match &cond.field {
            RuleField::AuthVerdict | RuleField::Category => {
                return Some(format!(
                    "Graph messageRules do not support {:?} condition field",
                    cond.field
                ));
            }
            RuleField::SizeBytes => {
                if !matches!(cond.op, RuleOp::GreaterThan | RuleOp::LessThan)
                    || cond.value.trim().parse::<u64>().is_err()
                {
                    return Some(
                        "Graph size filter requires numeric GreaterThan/LessThan".to_owned(),
                    );
                }
            }
            RuleField::Header(name) => {
                if validate_sieve_header_name(name).is_err() {
                    return Some(format!("invalid header name '{name}' for Graph rule"));
                }
                if matches!(cond.op, RuleOp::GreaterThan | RuleOp::LessThan) {
                    return Some(format!(
                        "Graph messageRules do not support {:?} on Header",
                        cond.op
                    ));
                }
            }
            _ => {
                if matches!(cond.op, RuleOp::GreaterThan | RuleOp::LessThan) {
                    return Some(format!(
                        "Graph messageRules do not support {:?} on {:?}",
                        cond.op, cond.field
                    ));
                }
            }
        }
    }
    for action in &rule.actions {
        match action {
            RuleAction::MarkUnread
            | RuleAction::Star
            | RuleAction::AddKeyword(_)
            | RuleAction::RemoveKeyword(_)
            | RuleAction::RemoveLabel(_) => {
                return Some(format!(
                    "Graph messageRules do not support {action:?} action"
                ));
            }
            _ => {}
        }
    }
    None
}
