#![allow(clippy::expect_used, clippy::unwrap_used)]

//! In-memory [`WorkflowAndLeaseStore`] implementation for
//! [`super::in_memory_storage::InMemoryStorage`].

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use core_model::{
    AccountId, AutoReplyConfig, MailRule, ReplyReminder, ReplyReminderState, ResourceDomain,
    RuleId, SnoozeRecord, SnoozeState,
};
use storage_core::{
    AutomationState, ScheduledAutomation, ServerRuleMirror, StorageResult, SyncCheckpoint,
    SyncLease, WorkflowAndLeaseStore,
};

use super::in_memory_storage::InMemoryStorage;

#[async_trait]
impl WorkflowAndLeaseStore for InMemoryStorage {
    async fn upsert_rule(&self, rule: &MailRule) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .rules
            .insert(rule.id, rule.clone());
        Ok(())
    }

    async fn get_rule(&self, id: RuleId) -> StorageResult<Option<MailRule>> {
        Ok(self.state.lock().unwrap().rules.get(&id).cloned())
    }

    async fn list_rules(&self, account_id: AccountId) -> StorageResult<Vec<MailRule>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .rules
            .values()
            .filter(|r| r.account_id == account_id)
            .cloned()
            .collect())
    }

    async fn reorder_rules(
        &self,
        account_id: AccountId,
        ordered_rule_ids: &[RuleId],
    ) -> StorageResult<()> {
        let mut st = self.state.lock().unwrap();
        for (idx, rid) in ordered_rule_ids.iter().enumerate() {
            if let Some(r) = st.rules.get_mut(rid)
                && r.account_id == account_id
            {
                r.priority = idx as i32;
            }
        }
        Ok(())
    }

    async fn delete_rule(&self, id: RuleId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().rules.remove(&id).is_some())
    }

    async fn upsert_server_rule_mirror(&self, mirror: &ServerRuleMirror) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .rule_mirrors
            .insert(mirror.rule_id, mirror.clone());
        Ok(())
    }

    async fn list_server_rule_mirrors(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<ServerRuleMirror>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .rule_mirrors
            .values()
            .filter(|m| m.account_id == account_id)
            .cloned()
            .collect())
    }

    async fn delete_server_rule_mirror(&self, rule_id: RuleId) -> StorageResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .rule_mirrors
            .remove(&rule_id)
            .is_some())
    }

    async fn get_auto_reply(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Option<AutoReplyConfig>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .auto_replies
            .get(&account_id)
            .cloned())
    }

    async fn compare_and_swap_auto_reply(
        &self,
        config: &AutoReplyConfig,
        expected_saved_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        let current = st.auto_replies.get(&config.account_id).map(|c| c.saved_at);
        if current == expected_saved_at {
            st.auto_replies.insert(config.account_id, config.clone());
            return Ok(true);
        }
        Ok(false)
    }

    async fn upsert_snooze(&self, snooze: &SnoozeRecord) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .snoozes
            .insert(snooze.id.clone(), snooze.clone());
        Ok(())
    }

    async fn get_snooze(&self, id: &str) -> StorageResult<Option<SnoozeRecord>> {
        Ok(self.state.lock().unwrap().snoozes.get(id).cloned())
    }

    async fn list_due_snoozes(
        &self,
        as_of: DateTime<Utc>,
        limit: u32,
    ) -> StorageResult<Vec<SnoozeRecord>> {
        let st = self.state.lock().unwrap();
        Ok(st
            .snoozes
            .values()
            .filter(|s| s.state == SnoozeState::Active && s.snooze_until <= as_of)
            .take(limit as usize)
            .cloned()
            .collect())
    }

    async fn update_snooze_state(
        &self,
        id: &str,
        state: SnoozeState,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(s) = st.snoozes.get_mut(id) {
            s.state = state;
            s.updated_at = updated_at;
            return Ok(true);
        }
        Ok(false)
    }

    async fn upsert_reply_reminder(&self, reminder: &ReplyReminder) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .reminders
            .insert(reminder.id.clone(), reminder.clone());
        Ok(())
    }

    async fn get_reply_reminder(&self, id: &str) -> StorageResult<Option<ReplyReminder>> {
        Ok(self.state.lock().unwrap().reminders.get(id).cloned())
    }

    async fn list_due_reply_reminders(
        &self,
        as_of: DateTime<Utc>,
        limit: u32,
    ) -> StorageResult<Vec<ReplyReminder>> {
        let st = self.state.lock().unwrap();
        Ok(st
            .reminders
            .values()
            .filter(|r| r.state == ReplyReminderState::Armed && r.remind_at <= as_of)
            .take(limit as usize)
            .cloned()
            .collect())
    }

    async fn update_reply_reminder_state(
        &self,
        id: &str,
        state: ReplyReminderState,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(r) = st.reminders.get_mut(id) {
            r.state = state;
            r.updated_at = updated_at;
            return Ok(true);
        }
        Ok(false)
    }

    async fn get_sync_checkpoint(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        scope_key: &str,
    ) -> StorageResult<Option<SyncCheckpoint>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .checkpoints
            .get(&(account_id, domain, scope_key.to_owned()))
            .cloned())
    }

    async fn upsert_sync_checkpoint(&self, checkpoint: &SyncCheckpoint) -> StorageResult<()> {
        self.state.lock().unwrap().checkpoints.insert(
            (
                checkpoint.account_id,
                checkpoint.domain,
                checkpoint.scope_key.clone(),
            ),
            checkpoint.clone(),
        );
        Ok(())
    }

    async fn delete_sync_checkpoint(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        scope_key: &str,
    ) -> StorageResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .checkpoints
            .remove(&(account_id, domain, scope_key.to_owned()))
            .is_some())
    }

    async fn acquire_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        now: DateTime<Utc>,
        ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>> {
        let mut st = self.state.lock().unwrap();
        let key = (account_id, domain);
        if let Some(existing) = st.leases.get_mut(&key) {
            if existing.expires_at > now && existing.holder_id != holder_id {
                return Ok(None);
            }
            existing.holder_id = holder_id.to_owned();
            existing.lease_epoch = existing.lease_epoch.saturating_add(1);
            existing.expires_at = now + Duration::seconds(ttl_secs as i64);
            return Ok(Some(existing.clone()));
        }
        let lease = SyncLease {
            account_id,
            domain,
            holder_id: holder_id.to_owned(),
            lease_epoch: 1,
            expires_at: now + Duration::seconds(ttl_secs as i64),
            pending_wakeup_seq: 0,
            processed_wakeup_seq: 0,
        };
        st.leases.insert(key, lease.clone());
        Ok(Some(lease))
    }

    async fn renew_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        lease_epoch: u64,
        now: DateTime<Utc>,
        ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>> {
        let mut st = self.state.lock().unwrap();
        if let Some(lease) = st.leases.get_mut(&(account_id, domain))
            && lease.holder_id == holder_id
            && lease.lease_epoch == lease_epoch
            && lease.expires_at > now
        {
            lease.expires_at = now + Duration::seconds(ttl_secs as i64);
            return Ok(Some(lease.clone()));
        }
        Ok(None)
    }

    async fn release_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        lease_epoch: u64,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(lease) = st.leases.get_mut(&(account_id, domain))
            && lease.holder_id == holder_id
            && lease.lease_epoch == lease_epoch
        {
            lease.expires_at = DateTime::<Utc>::UNIX_EPOCH;
            return Ok(true);
        }
        Ok(false)
    }

    async fn bump_wakeup_seq(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
    ) -> StorageResult<u64> {
        let mut st = self.state.lock().unwrap();
        let entry = st.leases.entry((account_id, domain)).or_insert(SyncLease {
            account_id,
            domain,
            holder_id: String::new(),
            lease_epoch: 0,
            expires_at: DateTime::<Utc>::UNIX_EPOCH,
            pending_wakeup_seq: 0,
            processed_wakeup_seq: 0,
        });
        entry.pending_wakeup_seq = entry.pending_wakeup_seq.saturating_add(1);
        Ok(entry.pending_wakeup_seq)
    }

    async fn ack_wakeup_seq(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        lease_epoch: u64,
        processed_seq: u64,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(lease) = st.leases.get_mut(&(account_id, domain))
            && lease.lease_epoch == lease_epoch
        {
            if processed_seq > lease.processed_wakeup_seq {
                lease.processed_wakeup_seq = processed_seq;
            }
            return Ok(true);
        }
        Ok(false)
    }

    async fn enqueue_automation(&self, job: &ScheduledAutomation) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .automations
            .insert(job.id.clone(), job.clone());
        Ok(())
    }

    async fn get_automation(&self, id: &str) -> StorageResult<Option<ScheduledAutomation>> {
        Ok(self.state.lock().unwrap().automations.get(id).cloned())
    }

    async fn claim_due_automations(
        &self,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_ttl_secs: u64,
        limit: u32,
    ) -> StorageResult<Vec<ScheduledAutomation>> {
        let mut st = self.state.lock().unwrap();
        let mut claimed = Vec::new();
        for job in st.automations.values_mut() {
            if claimed.len() >= limit as usize {
                break;
            }
            if job.state == AutomationState::Pending && job.run_at <= now {
                job.state = AutomationState::Claimed;
                job.attempt = job.attempt.saturating_add(1);
                job.claim_token = Some(format!("{worker_id}-{}", job.attempt));
                job.claim_expires_at = Some(now + Duration::seconds(lease_ttl_secs as i64));
                job.updated_at = now;
                claimed.push(job.clone());
            }
        }
        Ok(claimed)
    }

    async fn complete_automation(&self, id: &str, claim_token: &str) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(job) = st.automations.get_mut(id)
            && job.claim_token.as_deref() == Some(claim_token)
        {
            job.state = AutomationState::Completed;
            job.updated_at = Utc::now();
            return Ok(true);
        }
        Ok(false)
    }

    async fn fail_automation(
        &self,
        id: &str,
        claim_token: &str,
        error: &str,
        retry_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(job) = st.automations.get_mut(id)
            && job.claim_token.as_deref() == Some(claim_token)
        {
            job.last_error = Some(error.to_owned());
            job.updated_at = Utc::now();
            if let Some(next) = retry_at {
                job.state = AutomationState::Pending;
                job.run_at = next;
                job.claim_token = None;
            } else {
                job.state = AutomationState::Failed;
            }
            return Ok(true);
        }
        Ok(false)
    }

    async fn mark_automation_maybe_sent(
        &self,
        id: &str,
        claim_token: &str,
        reason: &str,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(job) = st.automations.get_mut(id)
            && job.claim_token.as_deref() == Some(claim_token)
        {
            job.state = AutomationState::MaybeSent;
            job.last_error = Some(reason.to_owned());
            job.updated_at = Utc::now();
            return Ok(true);
        }
        Ok(false)
    }

    async fn cancel_automation(&self, id: &str) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(job) = st.automations.get_mut(id)
            && job.state == AutomationState::Pending
        {
            job.state = AutomationState::Cancelled;
            job.updated_at = Utc::now();
            return Ok(true);
        }
        Ok(false)
    }
}
