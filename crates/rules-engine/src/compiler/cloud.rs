//! Gmail Filter JSON (`criteria` + `action`) and Microsoft Graph `messageRule` JSON
//! (`conditions` + `actions` + `sequence`) rule compilers.

use core_model::{MailRule, RuleAction, RuleField, RuleId, RuleOp, canonicalize_actions};
use serde::{Deserialize, Serialize};

use crate::compiler::{CompilerError, OffloadNameMap};

/// Gmail REST API `users/me/settings/filters` `criteria` object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GmailFilterCriteria {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negated_query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_attachment: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_chats: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_comparison: Option<String>,
}

/// Gmail REST API `users/me/settings/filters` `action` object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GmailFilterAction {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_label_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_label_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward: Option<String>,
}

/// Native Gmail Filter JSON payload paired with its originating [`RuleId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailFilterPayload {
    #[serde(skip)]
    pub rule_id: Option<RuleId>,
    pub criteria: GmailFilterCriteria,
    pub action: GmailFilterAction,
}

/// Microsoft Graph `messageRule` size range predicate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphSizeRange {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_size: Option<u64>,
}

/// Microsoft Graph `messageRulePredicates` object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphRuleConditions {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sender_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipient_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_contains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_attachments: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub within_size_range: Option<GraphSizeRange>,
}

/// Microsoft Graph `messageRuleActions` object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphRuleActions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub move_to_folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_to_folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mark_as_read: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mark_importance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permanent_delete: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assign_categories: Vec<String>,
    pub stop_processing_rules: bool,
}

/// Native Microsoft Graph `/me/mailFolders/inbox/messageRules` JSON payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphMessageRulePayload {
    #[serde(skip)]
    pub rule_id: Option<RuleId>,
    pub display_name: String,
    pub sequence: u32,
    pub is_enabled: bool,
    pub conditions: GraphRuleConditions,
    pub actions: GraphRuleActions,
}

/// Compiles supported [`MailRule`]s into Gmail Filter JSON payloads.
pub fn compile_gmail_filters(
    rules: &[MailRule],
    names: &OffloadNameMap,
) -> Result<Vec<GmailFilterPayload>, CompilerError> {
    let mut out = Vec::with_capacity(rules.len());
    for rule in rules {
        let actions =
            canonicalize_actions(&rule.actions).map_err(|err| CompilerError::InvalidActions {
                rule_id: rule.id,
                detail: err.to_string(),
            })?;

        let mut criteria = GmailFilterCriteria::default();
        let mut query_terms = Vec::new();
        let mut negated_terms = Vec::new();

        for cond in &rule.conditions {
            let quoted = gmail_quote(&cond.value);
            match (&cond.field, cond.op) {
                (RuleField::From, RuleOp::Contains | RuleOp::Equals) if criteria.from.is_none() => {
                    criteria.from = Some(cond.value.clone());
                }
                (RuleField::From, RuleOp::NotContains | RuleOp::NotEquals) => {
                    negated_terms.push(format!("from:{quoted}"));
                }
                (RuleField::From, _) => query_terms.push(format!("from:{quoted}")),
                (RuleField::To, RuleOp::Contains | RuleOp::Equals) if criteria.to.is_none() => {
                    criteria.to = Some(cond.value.clone());
                }
                (RuleField::To, RuleOp::NotContains | RuleOp::NotEquals) => {
                    negated_terms.push(format!("to:{quoted}"));
                }
                (RuleField::To, _) => query_terms.push(format!("to:{quoted}")),
                (RuleField::Cc, RuleOp::NotContains | RuleOp::NotEquals) => {
                    negated_terms.push(format!("cc:{quoted}"));
                }
                (RuleField::Cc, _) => query_terms.push(format!("cc:{quoted}")),
                (RuleField::Subject, RuleOp::Contains | RuleOp::Equals)
                    if criteria.subject.is_none() =>
                {
                    criteria.subject = Some(cond.value.clone());
                }
                (RuleField::Subject, RuleOp::NotContains | RuleOp::NotEquals) => {
                    negated_terms.push(format!("subject:{quoted}"));
                }
                (RuleField::Subject, _) => query_terms.push(format!("subject:{quoted}")),
                (RuleField::Body, RuleOp::NotContains) => negated_terms.push(quoted),
                (RuleField::Body, _) => query_terms.push(quoted),
                (RuleField::ListId, RuleOp::NotContains | RuleOp::NotEquals) => {
                    negated_terms.push(format!("list:{quoted}"));
                }
                (RuleField::ListId, _) => query_terms.push(format!("list:{quoted}")),
                (RuleField::HasAttachment, _) => {
                    criteria.has_attachment =
                        Some(cond.value.eq_ignore_ascii_case("true") || cond.value == "1");
                }
                (RuleField::SizeBytes, RuleOp::GreaterThan) => {
                    criteria.size = cond.value.trim().parse().ok();
                    criteria.size_comparison = Some("larger".to_owned());
                }
                (RuleField::SizeBytes, RuleOp::LessThan) => {
                    criteria.size = cond.value.trim().parse().ok();
                    criteria.size_comparison = Some("smaller".to_owned());
                }
                _ => {}
            }
        }

        if !query_terms.is_empty() {
            criteria.query = Some(query_terms.join(" "));
        }
        if !negated_terms.is_empty() {
            criteria.negated_query = Some(negated_terms.join(" "));
        }

        let mut action = GmailFilterAction::default();
        for act in &actions {
            match act {
                RuleAction::MarkRead => push_unique(&mut action.remove_label_ids, "UNREAD"),
                RuleAction::MarkUnread => push_unique(&mut action.add_label_ids, "UNREAD"),
                RuleAction::Star => push_unique(&mut action.add_label_ids, "STARRED"),
                RuleAction::SetImportance(true) => {
                    push_unique(&mut action.add_label_ids, "IMPORTANT");
                }
                RuleAction::SetImportance(false) => {
                    push_unique(&mut action.remove_label_ids, "IMPORTANT");
                }
                RuleAction::AddLabel(lbl) => {
                    push_unique(&mut action.add_label_ids, &names.label_name(*lbl));
                }
                RuleAction::RemoveLabel(lbl) => {
                    push_unique(&mut action.remove_label_ids, &names.label_name(*lbl));
                }
                RuleAction::MoveToContainer(cid) => {
                    push_unique(&mut action.add_label_ids, &names.container_name(*cid));
                    push_unique(&mut action.remove_label_ids, "INBOX");
                }
                RuleAction::Archive => push_unique(&mut action.remove_label_ids, "INBOX"),
                RuleAction::Trash => push_unique(&mut action.add_label_ids, "TRASH"),
                RuleAction::MarkSpam => push_unique(&mut action.add_label_ids, "SPAM"),
                _ => {}
            }
        }

        out.push(GmailFilterPayload {
            rule_id: Some(rule.id),
            criteria,
            action,
        });
    }
    Ok(out)
}

/// Compiles supported [`MailRule`]s into Microsoft Graph `messageRule` JSON payloads.
pub fn compile_graph_message_rules(
    rules: &[MailRule],
    names: &OffloadNameMap,
) -> Result<Vec<GraphMessageRulePayload>, CompilerError> {
    let mut out = Vec::with_capacity(rules.len());
    for (idx, rule) in rules.iter().enumerate() {
        let actions =
            canonicalize_actions(&rule.actions).map_err(|err| CompilerError::InvalidActions {
                rule_id: rule.id,
                detail: err.to_string(),
            })?;

        let mut conditions = GraphRuleConditions::default();
        for cond in &rule.conditions {
            match &cond.field {
                RuleField::From => conditions.sender_contains.push(cond.value.clone()),
                RuleField::To | RuleField::Cc => {
                    conditions.recipient_contains.push(cond.value.clone());
                }
                RuleField::Subject => conditions.subject_contains.push(cond.value.clone()),
                RuleField::Body => conditions.body_contains.push(cond.value.clone()),
                RuleField::Header(h) => {
                    conditions
                        .header_contains
                        .push(format!("{h}: {}", cond.value));
                }
                RuleField::ListId => {
                    conditions
                        .header_contains
                        .push(format!("List-Id: {}", cond.value));
                }
                RuleField::HasAttachment => {
                    conditions.has_attachments =
                        Some(cond.value.eq_ignore_ascii_case("true") || cond.value == "1");
                }
                RuleField::SizeBytes => {
                    if let Ok(bytes) = cond.value.trim().parse::<u64>() {
                        let range = conditions
                            .within_size_range
                            .get_or_insert_with(GraphSizeRange::default);
                        match cond.op {
                            RuleOp::GreaterThan => range.minimum_size = Some(bytes),
                            RuleOp::LessThan => range.maximum_size = Some(bytes),
                            _ => {}
                        }
                    }
                }
                RuleField::AuthVerdict | RuleField::Category => {}
            }
        }

        let mut graph_actions = GraphRuleActions {
            stop_processing_rules: rule.stops_processing(),
            ..GraphRuleActions::default()
        };
        for act in &actions {
            match act {
                RuleAction::MarkRead => graph_actions.mark_as_read = Some(true),
                RuleAction::SetImportance(true) => {
                    graph_actions.mark_importance = Some("high".to_owned());
                }
                RuleAction::SetImportance(false) => {
                    graph_actions.mark_importance = Some("low".to_owned());
                }
                RuleAction::AddLabel(lbl) => {
                    push_unique(
                        &mut graph_actions.assign_categories,
                        &names.label_name(*lbl),
                    );
                }
                RuleAction::CopyToContainer(cid) => {
                    graph_actions.copy_to_folder = Some(names.container_name(*cid));
                }
                RuleAction::MoveToContainer(cid) => {
                    graph_actions.move_to_folder = Some(names.container_name(*cid));
                }
                RuleAction::Archive => {
                    graph_actions.move_to_folder = Some("archive".to_owned());
                }
                RuleAction::Trash => graph_actions.delete = Some(true),
                RuleAction::MarkSpam => {
                    graph_actions.move_to_folder = Some("junkemail".to_owned());
                }
                RuleAction::Discard => graph_actions.permanent_delete = Some(true),
                _ => {}
            }
        }

        out.push(GraphMessageRulePayload {
            rule_id: Some(rule.id),
            display_name: rule.name.clone(),
            sequence: u32::try_from(idx + 1).unwrap_or(u32::MAX),
            is_enabled: rule.enabled,
            conditions,
            actions: graph_actions,
        });
    }
    Ok(out)
}

fn gmail_quote(raw: &str) -> String {
    let cleaned = raw.replace(['\r', '\n', '\0'], " ");
    let needs_quote = cleaned.contains(char::is_whitespace)
        || cleaned
            .chars()
            .any(|c| matches!(c, '"' | '\\' | '(' | ')' | '{' | '}'));
    if needs_quote {
        let escaped = cleaned.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        cleaned
    }
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|existing| existing == item) {
        list.push(item.to_owned());
    }
}
