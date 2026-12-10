//! Canonical `MailRule` 2-Phase Sync Sorter.
//!
//! - **Phase 1 (Pure Evaluation):** Evaluates enabled rules in `(priority, id)` order
//!   against an immutable message snapshot without mutating mid-evaluation.
//! - **Phase 2 (Coalesced Dispatch & Reversible Audit):** Computes minimal container/keyword
//!   diffs, dispatches upstream mutations BEFORE updating local storage, and writes a 7-day
//!   reversible [`AuditEntry`] + [`AuditUndoOp`] plus outbox event.

mod eval;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use chrono::{Duration, Utc};
use core_model::{
    AccountId, AuditEntry, AuditId, Container, ContainerId, CorvusError, EventSeqId, Keyword,
    LabelId, MailRule, Message, Principal, RuleAction, RuleHereWhy, RuleId, StandardContainerRole,
    canonicalize_actions,
};
use engine::{DriverCtx, MailDriver, MessageMutation};
use serde::{Deserialize, Serialize};
use storage_core::{AuditUndoOp, LocatorKind, NewOutboxEvent, StorageBundle};
use thiserror::Error;

pub use eval::{RuleExpr, TextPredicate};

/// Maximum nesting depth permitted in [`RuleExpr`] boolean trees.
pub const MAX_EXPR_DEPTH: usize = 32;

/// Reversible audit undo retention window (7 days).
const UNDO_TTL_DAYS: i64 = 7;

/// Errors raised during rule expression evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SortError {
    #[error("rule expression exceeded maximum nesting depth ({max})")]
    MaxDepthExceeded { max: usize },

    #[error("rule '{rule_id}' has invalid action list: {detail}")]
    InvalidRuleActions { rule_id: RuleId, detail: String },

    #[error("invalid regex pattern '{pattern}': {detail}")]
    InvalidRegex { pattern: String, detail: String },
}

/// Immutable evaluation context passed into Phase 1 sorting.
#[derive(Debug, Clone)]
pub struct SortMessageContext<'a> {
    pub message: &'a Message,
    pub body_text: Option<&'a str>,
    headers: BTreeMap<String, Vec<String>>,
    pub spam_score: Option<f64>,
}

impl<'a> SortMessageContext<'a> {
    #[must_use]
    pub fn new(message: &'a Message) -> Self {
        Self {
            message,
            body_text: None,
            headers: BTreeMap::new(),
            spam_score: None,
        }
    }

    #[must_use]
    pub fn with_body(mut self, body: &'a str) -> Self {
        self.body_text = Some(body);
        self
    }

    #[must_use]
    pub fn with_header(mut self, name: impl AsRef<str>, value: impl Into<String>) -> Self {
        let key = name.as_ref().trim().to_ascii_lowercase();
        self.headers.entry(key).or_default().push(value.into());
        self
    }

    #[must_use]
    pub fn with_headers<I, K, V>(mut self, iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: Into<String>,
    {
        for (k, v) in iter {
            self = self.with_header(k, v);
        }
        self
    }

    #[must_use]
    pub const fn with_spam_score(mut self, score: f64) -> Self {
        self.spam_score = Some(score);
        self
    }

    #[must_use]
    pub fn header_values(&self, header_name: &str) -> &[String] {
        let key = header_name.trim().to_ascii_lowercase();
        self.headers.get(&key).map_or(&[], Vec::as_slice)
    }

    #[must_use]
    pub fn effective_spam_score(&self) -> Option<f64> {
        if let Some(score) = self.spam_score {
            return Some(score);
        }
        self.header_values("x-spam-score")
            .iter()
            .find_map(|raw| raw.split_whitespace().next()?.parse::<f64>().ok())
    }
}

/// Extended action set supporting both canonical [`RuleAction`] and sync-sorter extensions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortAction {
    Canonical(RuleAction),
    Forward(String),
    Delete,
}

impl From<RuleAction> for SortAction {
    fn from(action: RuleAction) -> Self {
        Self::Canonical(action)
    }
}

/// Rich rule record evaluated by [`TwoPhaseSorter::evaluate_expr_rules`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SortRule {
    pub id: RuleId,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub expr: RuleExpr,
    pub actions: Vec<SortAction>,
    pub stop_processing: bool,
}

/// Terminal disposition selected by Phase 1 evaluation (at most one per message).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalDisposition {
    MoveToContainer(ContainerId),
    Archive,
    Trash,
    MarkSpam,
    Discard,
    Delete,
}

/// Net coalesced mutation plan computed in Phase 1 without touching message state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetSortPlan {
    pub add_keywords: BTreeSet<Keyword>,
    pub remove_keywords: BTreeSet<Keyword>,
    pub add_labels: BTreeSet<LabelId>,
    pub remove_labels: BTreeSet<LabelId>,
    pub copy_containers: BTreeSet<ContainerId>,
    pub terminal_disposition: Option<TerminalDisposition>,
    pub forward_targets: Vec<String>,
    pub matched_rules: Vec<RuleId>,
    pub explanations: Vec<RuleHereWhy>,
}

impl NetSortPlan {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.add_keywords.is_empty()
            && self.remove_keywords.is_empty()
            && self.add_labels.is_empty()
            && self.remove_labels.is_empty()
            && self.copy_containers.is_empty()
            && self.terminal_disposition.is_none()
            && self.forward_targets.is_empty()
    }

    fn apply_canonical_action(&mut self, action: &RuleAction) {
        match action {
            RuleAction::MarkRead => self.set_keyword(Keyword::Seen, true),
            RuleAction::MarkUnread => self.set_keyword(Keyword::Seen, false),
            RuleAction::Star => self.set_keyword(Keyword::Flagged, true),
            RuleAction::AddKeyword(kw) => self.set_keyword(kw.clone(), true),
            RuleAction::RemoveKeyword(kw) => self.set_keyword(kw.clone(), false),
            RuleAction::AddLabel(label) => {
                self.remove_labels.remove(label);
                self.add_labels.insert(*label);
            }
            RuleAction::RemoveLabel(label) => {
                self.add_labels.remove(label);
                self.remove_labels.insert(*label);
            }
            RuleAction::SetImportance(important) => {
                self.set_keyword(Keyword::Custom("$important".to_owned()), *important);
            }
            RuleAction::CopyToContainer(cid) => {
                self.copy_containers.insert(*cid);
            }
            RuleAction::MoveToContainer(cid) => {
                self.terminal_disposition = Some(TerminalDisposition::MoveToContainer(*cid));
            }
            RuleAction::Archive => {
                self.terminal_disposition = Some(TerminalDisposition::Archive);
            }
            RuleAction::Trash => {
                self.terminal_disposition = Some(TerminalDisposition::Trash);
            }
            RuleAction::MarkSpam => {
                self.terminal_disposition = Some(TerminalDisposition::MarkSpam);
            }
            RuleAction::Discard => {
                self.terminal_disposition = Some(TerminalDisposition::Discard);
            }
            RuleAction::StopProcessing => {}
        }
    }

    fn apply_sort_action(&mut self, action: &SortAction) {
        match action {
            SortAction::Canonical(canonical) => self.apply_canonical_action(canonical),
            SortAction::Forward(target) => {
                let trimmed = target.trim();
                if !trimmed.is_empty() && !self.forward_targets.iter().any(|t| t == trimmed) {
                    self.forward_targets.push(trimmed.to_owned());
                }
            }
            SortAction::Delete => {
                self.terminal_disposition = Some(TerminalDisposition::Delete);
            }
        }
    }

    fn set_keyword(&mut self, kw: Keyword, present: bool) {
        if present {
            self.remove_keywords.remove(&kw);
            self.add_keywords.insert(kw);
        } else {
            self.add_keywords.remove(&kw);
            self.remove_keywords.insert(kw);
        }
    }
}

/// Summary returned after Phase 2 executes coalesced mutations and writes an audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SortApplyReceipt {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_id: Option<AuditId>,
    pub undoable: bool,
    pub upstream_dispatched: bool,
    pub deleted: bool,
    pub added_containers: Vec<ContainerId>,
    pub removed_containers: Vec<ContainerId>,
    pub added_keywords: Vec<Keyword>,
    pub removed_keywords: Vec<Keyword>,
    pub forward_targets: Vec<String>,
    pub explanations: Vec<RuleHereWhy>,
}

/// Authoritative 2-Phase Sync Sorter for canonical [`MailRule`]s and rich [`SortRule`]s.
pub struct TwoPhaseSorter;

impl TwoPhaseSorter {
    /// **Phase 1:** Evaluates canonical [`MailRule`]s in `(priority, id)` order against
    /// an immutable message snapshot without mid-evaluation mutation.
    pub fn evaluate_phase1(
        rules: &[MailRule],
        ctx: &SortMessageContext<'_>,
    ) -> Result<NetSortPlan, SortError> {
        let mut ordered: Vec<&MailRule> = rules.iter().collect();
        ordered.sort_by_key(|r| (r.priority, r.id));

        let mut plan = NetSortPlan::default();

        for rule in ordered {
            if !rule.enabled {
                plan.explanations.push(RuleHereWhy {
                    rule_id: rule.id,
                    rule_name: rule.name.clone(),
                    matched: false,
                    matched_conditions: Vec::new(),
                    applied_actions: Vec::new(),
                    stopped_chain: false,
                    reason: "rule disabled".to_owned(),
                });
                continue;
            }

            let (matched, matched_indices) = eval::eval_rule_conditions(rule, ctx)?;
            if !matched {
                plan.explanations.push(RuleHereWhy {
                    rule_id: rule.id,
                    rule_name: rule.name.clone(),
                    matched: false,
                    matched_conditions: matched_indices,
                    applied_actions: Vec::new(),
                    stopped_chain: false,
                    reason: "conditions did not match".to_owned(),
                });
                continue;
            }

            let canonical = canonicalize_actions(&rule.actions).map_err(|err| {
                SortError::InvalidRuleActions {
                    rule_id: rule.id,
                    detail: err.to_string(),
                }
            })?;

            for action in &canonical {
                plan.apply_canonical_action(action);
            }

            let stopped =
                rule.stop_processing || canonical.iter().any(RuleAction::stops_processing);
            plan.matched_rules.push(rule.id);
            plan.explanations.push(RuleHereWhy {
                rule_id: rule.id,
                rule_name: rule.name.clone(),
                matched: true,
                matched_conditions: matched_indices,
                applied_actions: canonical,
                stopped_chain: stopped,
                reason: "matched".to_owned(),
            });

            if stopped {
                break;
            }
        }

        Ok(plan)
    }

    /// **Phase 1 (Rich Expressions):** Evaluates [`SortRule`]s containing `AllOf`/`AnyOf`/`Not`
    /// trees, `SpamScore`, `Forward`, and `Delete`.
    pub fn evaluate_expr_rules(
        rules: &[SortRule],
        ctx: &SortMessageContext<'_>,
    ) -> Result<NetSortPlan, SortError> {
        let mut ordered: Vec<&SortRule> = rules.iter().collect();
        ordered.sort_by_key(|r| (r.priority, r.id));

        let mut plan = NetSortPlan::default();

        for rule in ordered {
            if !rule.enabled {
                plan.explanations.push(RuleHereWhy {
                    rule_id: rule.id,
                    rule_name: rule.name.clone(),
                    matched: false,
                    matched_conditions: Vec::new(),
                    applied_actions: Vec::new(),
                    stopped_chain: false,
                    reason: "rule disabled".to_owned(),
                });
                continue;
            }

            if !rule.expr.evaluate(ctx)? {
                plan.explanations.push(RuleHereWhy {
                    rule_id: rule.id,
                    rule_name: rule.name.clone(),
                    matched: false,
                    matched_conditions: Vec::new(),
                    applied_actions: Vec::new(),
                    stopped_chain: false,
                    reason: "expression evaluated false".to_owned(),
                });
                continue;
            }

            let mut applied_canonical = Vec::new();
            let mut stopped = rule.stop_processing;
            for action in &rule.actions {
                plan.apply_sort_action(action);
                match action {
                    SortAction::Canonical(c) => {
                        if c.stops_processing() {
                            stopped = true;
                        }
                        applied_canonical.push(c.clone());
                    }
                    SortAction::Delete => stopped = true,
                    SortAction::Forward(_) => {}
                }
            }

            plan.matched_rules.push(rule.id);
            plan.explanations.push(RuleHereWhy {
                rule_id: rule.id,
                rule_name: rule.name.clone(),
                matched: true,
                matched_conditions: vec![0],
                applied_actions: applied_canonical,
                stopped_chain: stopped,
                reason: "matched".to_owned(),
            });

            if stopped {
                break;
            }
        }

        Ok(plan)
    }

    /// **Phase 2:** Coalesces minimal diffs from `plan`, dispatches upstream mutations
    /// BEFORE updating local DB state, and writes a 7-day reversible audit entry + outbox event.
    pub async fn apply_phase2(
        storage: &StorageBundle,
        mail_driver: Option<&Arc<dyn MailDriver>>,
        ctx: &DriverCtx,
        principal: &Principal,
        message: &Message,
        plan: &NetSortPlan,
    ) -> Result<SortApplyReceipt, CorvusError> {
        if plan.is_empty() {
            return Ok(noop_receipt(plan));
        }

        let now = Utc::now();
        let account_id = message.account_id;
        let containers = storage.mail.list_containers(account_id).await?;
        let labels = storage.mail.list_labels(account_id).await?;
        let label_container_map: HashMap<LabelId, ContainerId> = labels
            .iter()
            .filter_map(|l| l.container_id.map(|cid| (l.id, cid)))
            .collect();

        let previous_containers = message.container_ids.clone();
        let previous_keywords = message.keywords.clone();

        let (target_containers, target_keywords, should_purge) =
            compute_target_state(message, plan, &containers, &label_container_map);

        let prev_c_set: BTreeSet<ContainerId> = previous_containers.iter().copied().collect();
        let prev_k_set: BTreeSet<Keyword> = previous_keywords.iter().cloned().collect();

        let added_containers: Vec<ContainerId> =
            target_containers.difference(&prev_c_set).copied().collect();
        let removed_containers: Vec<ContainerId> =
            prev_c_set.difference(&target_containers).copied().collect();
        let added_keywords: Vec<Keyword> =
            target_keywords.difference(&prev_k_set).cloned().collect();
        let removed_keywords: Vec<Keyword> =
            prev_k_set.difference(&target_keywords).cloned().collect();

        if !should_purge
            && added_containers.is_empty()
            && removed_containers.is_empty()
            && added_keywords.is_empty()
            && removed_keywords.is_empty()
        {
            return Ok(noop_receipt(plan));
        }

        // Dispatch minimal upstream mutation BEFORE writing local DB state.
        let mut upstream_dispatched = false;
        if let Some(driver) = mail_driver
            && let Some(msg_loc) = storage
                .mail
                .get_locator_by_entity(account_id, LocatorKind::Message, &message.id.to_string())
                .await?
        {
            if should_purge {
                driver.purge_message(ctx, &msg_loc.remote_id).await?;
                upstream_dispatched = true;
            } else {
                let add_remote =
                    resolve_remote_containers(storage, account_id, &added_containers).await?;
                let rem_remote =
                    resolve_remote_containers(storage, account_id, &removed_containers).await?;
                if !add_remote.is_empty()
                    || !rem_remote.is_empty()
                    || !added_keywords.is_empty()
                    || !removed_keywords.is_empty()
                {
                    driver
                        .mutate_message(
                            ctx,
                            &msg_loc.remote_id,
                            &MessageMutation {
                                add_remote_containers: add_remote,
                                remove_remote_containers: rem_remote,
                                add_keywords: added_keywords.clone(),
                                remove_keywords: removed_keywords.clone(),
                            },
                        )
                        .await?;
                    upstream_dispatched = true;
                }
            }
        }

        let audit_id = AuditId::new_v7();
        let undo_op = if should_purge {
            let _ = storage.mail.delete_message(message.id).await?;
            None
        } else {
            let mut updated = message.clone();
            updated.container_ids = target_containers.into_iter().collect();
            updated.keywords = target_keywords.into_iter().collect();
            updated.version = updated.version.saturating_add(1);
            storage.mail.upsert_message(&updated).await?;

            Some(AuditUndoOp {
                audit_id,
                op_kind: "restore_message_state".to_owned(),
                inverse_payload_json: serde_json::json!({
                    "kind": "restore_message_state",
                    "account_id": account_id,
                    "message_id": message.id,
                    "previous_container_ids": previous_containers,
                    "previous_keywords": previous_keywords,
                }),
                expires_at: now + Duration::days(UNDO_TTL_DAYS),
            })
        };

        let entry = AuditEntry {
            id: audit_id,
            principal_id: principal.id,
            actor_kind: principal.actor_kind,
            account_id: Some(account_id),
            operation: "rules.sync_sort".to_owned(),
            resource_kind: "message".to_owned(),
            resource_id: Some(message.id.to_string()),
            allowed: true,
            violated_layer: None,
            required_capability: Some("rules:write".to_owned()),
            undoable: undo_op.is_some(),
            undone_at: None,
            occurred_at: now,
        };
        storage
            .accounts
            .append_audit(&entry, undo_op.as_ref())
            .await?;

        let _ = storage
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "rule.applied".to_owned(),
                schema_version: "1".to_owned(),
                account_id: Some(account_id),
                resource_kind: "message".to_owned(),
                resource_id: message.id.to_string(),
                payload_json: serde_json::json!({
                    "message_id": message.id,
                    "audit_id": audit_id,
                    "matched_rules": plan.matched_rules,
                    "deleted": should_purge,
                    "added_containers": added_containers,
                    "removed_containers": removed_containers,
                    "added_keywords": added_keywords,
                    "removed_keywords": removed_keywords,
                }),
                occurred_at: now,
            })
            .await?;

        Ok(SortApplyReceipt {
            audit_id: Some(audit_id),
            undoable: undo_op.is_some(),
            upstream_dispatched,
            deleted: should_purge,
            added_containers,
            removed_containers,
            added_keywords,
            removed_keywords,
            forward_targets: plan.forward_targets.clone(),
            explanations: plan.explanations.clone(),
        })
    }
}

fn noop_receipt(plan: &NetSortPlan) -> SortApplyReceipt {
    SortApplyReceipt {
        audit_id: None,
        undoable: false,
        upstream_dispatched: false,
        deleted: false,
        added_containers: Vec::new(),
        removed_containers: Vec::new(),
        added_keywords: Vec::new(),
        removed_keywords: Vec::new(),
        forward_targets: plan.forward_targets.clone(),
        explanations: plan.explanations.clone(),
    }
}

fn compute_target_state(
    message: &Message,
    plan: &NetSortPlan,
    containers: &[Container],
    label_container_map: &HashMap<LabelId, ContainerId>,
) -> (BTreeSet<ContainerId>, BTreeSet<Keyword>, bool) {
    let mut target_containers: BTreeSet<ContainerId> =
        message.container_ids.iter().copied().collect();
    let mut target_keywords: BTreeSet<Keyword> = message.keywords.iter().cloned().collect();

    for kw in &plan.add_keywords {
        target_keywords.insert(kw.clone());
    }
    for kw in &plan.remove_keywords {
        target_keywords.remove(kw);
    }
    for label_id in &plan.add_labels {
        if let Some(&cid) = label_container_map.get(label_id) {
            target_containers.insert(cid);
        } else {
            target_keywords.insert(Keyword::Custom(format!("$label:{label_id}")));
        }
    }
    for label_id in &plan.remove_labels {
        if let Some(&cid) = label_container_map.get(label_id) {
            target_containers.remove(&cid);
        } else {
            target_keywords.remove(&Keyword::Custom(format!("$label:{label_id}")));
        }
    }
    for &cid in &plan.copy_containers {
        target_containers.insert(cid);
    }

    let virtual_ids: HashSet<ContainerId> = containers
        .iter()
        .filter(|c| c.is_virtual())
        .map(|c| c.id)
        .collect();

    let mut should_purge = false;
    if let Some(disposition) = plan.terminal_disposition {
        match disposition {
            TerminalDisposition::MoveToContainer(dest) => {
                target_containers.retain(|cid| virtual_ids.contains(cid));
                target_containers.insert(dest);
            }
            TerminalDisposition::Archive => {
                if let Some(dest) = find_role_container(containers, StandardContainerRole::Archive)
                {
                    target_containers.retain(|cid| virtual_ids.contains(cid));
                    target_containers.insert(dest);
                } else if let Some(inbox) =
                    find_role_container(containers, StandardContainerRole::Inbox)
                {
                    target_containers.remove(&inbox);
                }
            }
            TerminalDisposition::Trash => {
                if let Some(dest) = find_role_container(containers, StandardContainerRole::Trash) {
                    target_containers.retain(|cid| virtual_ids.contains(cid));
                    target_containers.insert(dest);
                }
            }
            TerminalDisposition::MarkSpam => {
                target_keywords.insert(Keyword::Junk);
                if let Some(dest) = find_role_container(containers, StandardContainerRole::Junk) {
                    target_containers.retain(|cid| virtual_ids.contains(cid));
                    target_containers.insert(dest);
                }
            }
            TerminalDisposition::Discard | TerminalDisposition::Delete => {
                should_purge = true;
            }
        }
    }
    (target_containers, target_keywords, should_purge)
}

fn find_role_container(
    containers: &[Container],
    role: StandardContainerRole,
) -> Option<ContainerId> {
    containers
        .iter()
        .find(|c| c.effective_role() == Some(role))
        .map(|c| c.id)
}

async fn resolve_remote_containers(
    storage: &StorageBundle,
    account_id: AccountId,
    ids: &[ContainerId],
) -> Result<Vec<String>, CorvusError> {
    let mut out = Vec::with_capacity(ids.len());
    for &cid in ids {
        if let Some(loc) = storage
            .mail
            .get_locator_by_entity(account_id, LocatorKind::Container, &cid.to_string())
            .await?
        {
            out.push(loc.remote_id);
        }
    }
    Ok(out)
}
