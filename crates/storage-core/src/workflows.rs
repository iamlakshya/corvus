use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AutoReplyConfig, MailRule, ReplyReminder, ReplyReminderState, ResourceDomain,
    RuleId, SnoozeRecord, SnoozeState,
};
use serde::{Deserialize, Serialize};

use crate::StorageResult;

/// Mapping between an engine [`MailRule`] and its offloaded upstream server rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRuleMirror {
    pub account_id: AccountId,
    pub rule_id: RuleId,
    pub remote_rule_id: String,
    pub synced_hash: String,
    pub synced_at: DateTime<Utc>,
}

/// Durable synchronization cursor for a `(account_id, domain, scope_key)` tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCheckpoint {
    pub account_id: AccountId,
    pub domain: ResourceDomain,
    pub scope_key: String,
    pub cursor: String,
    pub updated_at: DateTime<Utc>,
}

/// Fenced multi-worker lease coordinating delta sync and coalesced wake-ups.
///
/// Mid-sync wake-ups increment `pending_wakeup_seq` atomically; a worker loops
/// until `processed_wakeup_seq == pending_wakeup_seq` so no push event is ever dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncLease {
    pub account_id: AccountId,
    pub domain: ResourceDomain,
    pub holder_id: String,
    pub lease_epoch: u64,
    pub expires_at: DateTime<Utc>,
    pub pending_wakeup_seq: u64,
    pub processed_wakeup_seq: u64,
}

impl SyncLease {
    /// Returns `true` if additional wake-ups arrived after the last acknowledged sequence.
    #[must_use]
    pub const fn has_pending_wakeup(&self) -> bool {
        self.pending_wakeup_seq > self.processed_wakeup_seq
    }
}

/// Kind of deferred job executed by the scheduled automation worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationKind {
    SendMessage,
    SendDraft,
    UnsnoozeThread,
    FireReplyReminder,
    RunRuleRetroactive,
    RenewWatch,
    CleanupContainer,
}

/// Lifecycle state of a [`ScheduledAutomation`].
///
/// `MaybeSent` captures ambiguous transport timeouts on non-idempotent outbound
/// sends so workers never silently duplicate-send an email without operator review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationState {
    Pending,
    Claimed,
    Completed,
    Failed,
    MaybeSent,
    Cancelled,
}

/// Durable deferred job record supporting fenced claiming and crash recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledAutomation {
    pub id: String,
    pub account_id: AccountId,
    pub kind: AutomationKind,
    pub state: AutomationState,
    pub run_at: DateTime<Utc>,
    pub payload_json: serde_json::Value,
    pub attempt: u32,
    pub max_attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Storage trait for mail rules, server rule mirrors, CAS auto-replies,
/// snoozes, reply reminders, sync checkpoints, fenced sync leases, and scheduled automations.
#[async_trait]
pub trait WorkflowAndLeaseStore: Send + Sync {
    // Mail rules & server mirrors
    async fn upsert_rule(&self, rule: &MailRule) -> StorageResult<()>;
    async fn get_rule(&self, id: RuleId) -> StorageResult<Option<MailRule>>;
    async fn list_rules(&self, account_id: AccountId) -> StorageResult<Vec<MailRule>>;
    async fn reorder_rules(
        &self,
        account_id: AccountId,
        ordered_rule_ids: &[RuleId],
    ) -> StorageResult<()>;
    async fn delete_rule(&self, id: RuleId) -> StorageResult<bool>;

    async fn upsert_server_rule_mirror(&self, mirror: &ServerRuleMirror) -> StorageResult<()>;
    async fn list_server_rule_mirrors(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<ServerRuleMirror>>;
    async fn delete_server_rule_mirror(&self, rule_id: RuleId) -> StorageResult<bool>;

    // Out-of-office auto-replies with `saved_at` compare-and-swap
    async fn get_auto_reply(&self, account_id: AccountId)
    -> StorageResult<Option<AutoReplyConfig>>;
    async fn compare_and_swap_auto_reply(
        &self,
        config: &AutoReplyConfig,
        expected_saved_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool>;

    // Snoozes & reply reminders
    async fn upsert_snooze(&self, snooze: &SnoozeRecord) -> StorageResult<()>;
    async fn get_snooze(&self, id: &str) -> StorageResult<Option<SnoozeRecord>>;
    async fn list_due_snoozes(
        &self,
        as_of: DateTime<Utc>,
        limit: u32,
    ) -> StorageResult<Vec<SnoozeRecord>>;
    async fn update_snooze_state(
        &self,
        id: &str,
        state: SnoozeState,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool>;

    async fn upsert_reply_reminder(&self, reminder: &ReplyReminder) -> StorageResult<()>;
    async fn get_reply_reminder(&self, id: &str) -> StorageResult<Option<ReplyReminder>>;
    async fn list_due_reply_reminders(
        &self,
        as_of: DateTime<Utc>,
        limit: u32,
    ) -> StorageResult<Vec<ReplyReminder>>;
    async fn update_reply_reminder_state(
        &self,
        id: &str,
        state: ReplyReminderState,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool>;

    // Sync checkpoints
    async fn get_sync_checkpoint(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        scope_key: &str,
    ) -> StorageResult<Option<SyncCheckpoint>>;
    async fn upsert_sync_checkpoint(&self, checkpoint: &SyncCheckpoint) -> StorageResult<()>;
    async fn delete_sync_checkpoint(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        scope_key: &str,
    ) -> StorageResult<bool>;

    // Fenced SyncLease & coalesced wakeup sequences
    async fn acquire_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        now: DateTime<Utc>,
        ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>>;
    async fn renew_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        lease_epoch: u64,
        now: DateTime<Utc>,
        ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>>;
    /// Releases an active lease iff `(holder_id, lease_epoch)` matches.
    ///
    /// Adapters MUST preserve `pending_wakeup_seq` and `processed_wakeup_seq` across
    /// lease release (e.g. by expiring the lease rather than deleting the row) so
    /// concurrent push notifications are never dropped.
    async fn release_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        lease_epoch: u64,
    ) -> StorageResult<bool>;
    async fn bump_wakeup_seq(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
    ) -> StorageResult<u64>;
    async fn ack_wakeup_seq(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        lease_epoch: u64,
        processed_seq: u64,
    ) -> StorageResult<bool>;
    /// Lists accounts with wake-ups that no sync has processed yet.
    ///
    /// The default suits in-memory test stores. Persistent adapters MUST override it, or push
    /// notifications wait for the next scheduled sync.
    async fn list_pending_wakeups(&self, _domain: ResourceDomain) -> StorageResult<Vec<AccountId>> {
        Ok(Vec::new())
    }

    // Scheduled automations (send-later, undo-send, snooze, reminders)
    async fn enqueue_automation(&self, job: &ScheduledAutomation) -> StorageResult<()>;
    async fn get_automation(&self, id: &str) -> StorageResult<Option<ScheduledAutomation>>;
    /// Lists the jobs of an account in any of `states`, soonest first.
    ///
    /// The default suits test stores that never list jobs. Persistent adapters MUST override it.
    async fn list_automations(
        &self,
        _account_id: AccountId,
        _states: &[AutomationState],
    ) -> StorageResult<Vec<ScheduledAutomation>> {
        Ok(Vec::new())
    }
    /// Atomically claims up to `limit` due `Pending` automations (with `claim_expires_at =
    /// now + lease_ttl_secs`) using backend-native concurrency control (`FOR UPDATE SKIP LOCKED`
    /// on Postgres, transactional `UPDATE ... RETURNING` on SQLite).
    async fn claim_due_automations(
        &self,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_ttl_secs: u64,
        limit: u32,
    ) -> StorageResult<Vec<ScheduledAutomation>>;
    async fn complete_automation(&self, id: &str, claim_token: &str) -> StorageResult<bool>;
    async fn fail_automation(
        &self,
        id: &str,
        claim_token: &str,
        error: &str,
        retry_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool>;
    async fn mark_automation_maybe_sent(
        &self,
        id: &str,
        claim_token: &str,
        reason: &str,
    ) -> StorageResult<bool>;
    /// Cancels a job unless it has already completed or been cancelled. Cancelling a job that
    /// failed, or that may have been sent, dismisses it.
    async fn cancel_automation(&self, id: &str) -> StorageResult<bool>;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn sync_lease_detects_pending_wakeups() {
        let mut lease = SyncLease {
            account_id: AccountId::new_v7(),
            domain: ResourceDomain::Mail,
            holder_id: "worker-1".to_owned(),
            lease_epoch: 4,
            expires_at: Utc::now(),
            pending_wakeup_seq: 10,
            processed_wakeup_seq: 9,
        };
        assert!(lease.has_pending_wakeup());

        lease.processed_wakeup_seq = 10;
        assert!(!lease.has_pending_wakeup());
    }
}
