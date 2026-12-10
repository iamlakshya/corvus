#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AddressBookId, AutoReplyConfig, Calendar, CalendarEvent, CalendarId,
    ContactConflict, ContactId, EventId, EventOccurrenceOverride, EventReminder, Invitation,
    InvitationId, LearnedContact, MailRule, MessageId, Page, PageCursor, ReminderState,
    ReplyReminder, ReplyReminderState, ResourceDomain, RuleId, SavedContact, SnoozeRecord,
    SnoozeState,
};
use storage_core::{
    AutomationState, CalendarStore, ContactsStore, ScheduledAutomation, SealedSecret, SecretAad,
    SecretVaultStore, ServerRuleMirror, StorageResult, SyncCheckpoint, SyncLease,
    WorkflowAndLeaseStore,
};

use super::mem_store::TestMemStore;

#[derive(Default)]
pub struct WorkflowMemState {
    pub automations: HashMap<String, ScheduledAutomation>,
}

#[async_trait]
impl WorkflowAndLeaseStore for TestMemStore {
    async fn upsert_rule(&self, _r: &MailRule) -> StorageResult<()> {
        Ok(())
    }
    async fn get_rule(&self, _id: RuleId) -> StorageResult<Option<MailRule>> {
        Ok(None)
    }
    async fn list_rules(&self, _a: AccountId) -> StorageResult<Vec<MailRule>> {
        Ok(Vec::new())
    }
    async fn reorder_rules(&self, _a: AccountId, _ids: &[RuleId]) -> StorageResult<()> {
        Ok(())
    }
    async fn delete_rule(&self, _id: RuleId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_server_rule_mirror(&self, _m: &ServerRuleMirror) -> StorageResult<()> {
        Ok(())
    }
    async fn list_server_rule_mirrors(
        &self,
        _a: AccountId,
    ) -> StorageResult<Vec<ServerRuleMirror>> {
        Ok(Vec::new())
    }
    async fn delete_server_rule_mirror(&self, _id: RuleId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn get_auto_reply(&self, _a: AccountId) -> StorageResult<Option<AutoReplyConfig>> {
        Ok(None)
    }
    async fn compare_and_swap_auto_reply(
        &self,
        _c: &AutoReplyConfig,
        _e: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_snooze(&self, _s: &SnoozeRecord) -> StorageResult<()> {
        Ok(())
    }
    async fn get_snooze(&self, _id: &str) -> StorageResult<Option<SnoozeRecord>> {
        Ok(None)
    }
    async fn list_due_snoozes(
        &self,
        _as_of: DateTime<Utc>,
        _limit: u32,
    ) -> StorageResult<Vec<SnoozeRecord>> {
        Ok(Vec::new())
    }
    async fn update_snooze_state(
        &self,
        _id: &str,
        _s: SnoozeState,
        _u: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_reply_reminder(&self, _r: &ReplyReminder) -> StorageResult<()> {
        Ok(())
    }
    async fn get_reply_reminder(&self, _id: &str) -> StorageResult<Option<ReplyReminder>> {
        Ok(None)
    }
    async fn list_due_reply_reminders(
        &self,
        _as_of: DateTime<Utc>,
        _l: u32,
    ) -> StorageResult<Vec<ReplyReminder>> {
        Ok(Vec::new())
    }
    async fn update_reply_reminder_state(
        &self,
        _id: &str,
        _s: ReplyReminderState,
        _u: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn get_sync_checkpoint(
        &self,
        _a: AccountId,
        _d: ResourceDomain,
        _k: &str,
    ) -> StorageResult<Option<SyncCheckpoint>> {
        Ok(None)
    }
    async fn upsert_sync_checkpoint(&self, _c: &SyncCheckpoint) -> StorageResult<()> {
        Ok(())
    }
    async fn delete_sync_checkpoint(
        &self,
        _a: AccountId,
        _d: ResourceDomain,
        _k: &str,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn acquire_sync_lease(
        &self,
        _a: AccountId,
        _d: ResourceDomain,
        _h: &str,
        _n: DateTime<Utc>,
        _t: u64,
    ) -> StorageResult<Option<SyncLease>> {
        Ok(None)
    }
    async fn renew_sync_lease(
        &self,
        _a: AccountId,
        _d: ResourceDomain,
        _h: &str,
        _e: u64,
        _n: DateTime<Utc>,
        _t: u64,
    ) -> StorageResult<Option<SyncLease>> {
        Ok(None)
    }
    async fn release_sync_lease(
        &self,
        _a: AccountId,
        _d: ResourceDomain,
        _h: &str,
        _e: u64,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn bump_wakeup_seq(&self, _a: AccountId, _d: ResourceDomain) -> StorageResult<u64> {
        Ok(1)
    }
    async fn ack_wakeup_seq(
        &self,
        _a: AccountId,
        _d: ResourceDomain,
        _e: u64,
        _s: u64,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn enqueue_automation(&self, job: &ScheduledAutomation) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .workflows
            .automations
            .insert(job.id.clone(), job.clone());
        Ok(())
    }
    async fn get_automation(&self, id: &str) -> StorageResult<Option<ScheduledAutomation>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .workflows
            .automations
            .get(id)
            .cloned())
    }
    async fn claim_due_automations(
        &self,
        worker_id: &str,
        now: DateTime<Utc>,
        _lease_ttl_secs: u64,
        limit: u32,
    ) -> StorageResult<Vec<ScheduledAutomation>> {
        let mut g = self.state.lock().unwrap();
        let mut claimed = Vec::new();
        for job in g.workflows.automations.values_mut() {
            if job.state == AutomationState::Pending && job.run_at <= now {
                job.state = AutomationState::Claimed;
                job.claim_token = Some(format!("{worker_id}-tok"));
                claimed.push(job.clone());
                if claimed.len() >= limit as usize {
                    break;
                }
            }
        }
        Ok(claimed)
    }
    async fn complete_automation(&self, id: &str, claim_token: &str) -> StorageResult<bool> {
        let mut g = self.state.lock().unwrap();
        if let Some(job) = g.workflows.automations.get_mut(id)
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
        _retry_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        let mut g = self.state.lock().unwrap();
        if let Some(job) = g.workflows.automations.get_mut(id)
            && job.claim_token.as_deref() == Some(claim_token)
        {
            job.state = AutomationState::Failed;
            job.last_error = Some(error.to_owned());
            job.updated_at = Utc::now();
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
        let mut g = self.state.lock().unwrap();
        if let Some(job) = g.workflows.automations.get_mut(id)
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
        let mut g = self.state.lock().unwrap();
        if let Some(job) = g.workflows.automations.get_mut(id) {
            job.state = AutomationState::Cancelled;
            return Ok(true);
        }
        Ok(false)
    }
}

pub struct StubAuxStore;

#[async_trait]
impl CalendarStore for StubAuxStore {
    async fn upsert_calendar(&self, _c: &Calendar) -> StorageResult<()> {
        Ok(())
    }
    async fn get_calendar(&self, _id: CalendarId) -> StorageResult<Option<Calendar>> {
        Ok(None)
    }
    async fn list_calendars(&self, _a: AccountId) -> StorageResult<Vec<Calendar>> {
        Ok(Vec::new())
    }
    async fn delete_calendar(&self, _id: CalendarId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_event(&self, _e: &CalendarEvent) -> StorageResult<()> {
        Ok(())
    }
    async fn get_event(&self, _id: EventId) -> StorageResult<Option<CalendarEvent>> {
        Ok(None)
    }
    async fn list_events_in_range(
        &self,
        _c: CalendarId,
        _s: DateTime<Utc>,
        _e: DateTime<Utc>,
    ) -> StorageResult<Vec<CalendarEvent>> {
        Ok(Vec::new())
    }
    async fn delete_event(&self, _id: EventId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_occurrence_override(&self, _o: &EventOccurrenceOverride) -> StorageResult<()> {
        Ok(())
    }
    async fn list_occurrence_overrides(
        &self,
        _s: EventId,
    ) -> StorageResult<Vec<EventOccurrenceOverride>> {
        Ok(Vec::new())
    }
    async fn upsert_invitation(&self, _i: &Invitation) -> StorageResult<()> {
        Ok(())
    }
    async fn get_invitation(&self, _id: InvitationId) -> StorageResult<Option<Invitation>> {
        Ok(None)
    }
    async fn get_invitation_by_message(&self, _m: MessageId) -> StorageResult<Option<Invitation>> {
        Ok(None)
    }
    async fn list_invitations(&self, _a: AccountId) -> StorageResult<Vec<Invitation>> {
        Ok(Vec::new())
    }
    async fn upsert_reminder(&self, _r: &EventReminder) -> StorageResult<()> {
        Ok(())
    }
    async fn list_due_reminders(
        &self,
        _a: DateTime<Utc>,
        _l: u32,
    ) -> StorageResult<Vec<EventReminder>> {
        Ok(Vec::new())
    }
    async fn update_reminder_state(
        &self,
        _id: &str,
        _st: ReminderState,
        _s: Option<DateTime<Utc>>,
        _u: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl ContactsStore for StubAuxStore {
    async fn upsert_address_book(&self, _b: &AddressBook) -> StorageResult<()> {
        Ok(())
    }
    async fn get_address_book(&self, _id: AddressBookId) -> StorageResult<Option<AddressBook>> {
        Ok(None)
    }
    async fn list_address_books(&self, _a: AccountId) -> StorageResult<Vec<AddressBook>> {
        Ok(Vec::new())
    }
    async fn delete_address_book(&self, _id: AddressBookId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_contact(&self, _c: &SavedContact) -> StorageResult<()> {
        Ok(())
    }
    async fn get_contact(&self, _id: ContactId) -> StorageResult<Option<SavedContact>> {
        Ok(None)
    }
    async fn list_contacts(
        &self,
        _b: AddressBookId,
        _l: u32,
        _c: Option<&PageCursor>,
    ) -> StorageResult<Page<SavedContact>> {
        Ok(Page::empty())
    }
    async fn search_contacts(
        &self,
        _a: &[AccountId],
        _q: &str,
        _l: u32,
    ) -> StorageResult<Vec<SavedContact>> {
        Ok(Vec::new())
    }
    async fn delete_contact(&self, _id: ContactId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn record_contact_conflict(&self, _c: &ContactConflict) -> StorageResult<()> {
        Ok(())
    }
    async fn get_contact_conflict(&self, _id: ContactId) -> StorageResult<Option<ContactConflict>> {
        Ok(None)
    }
    async fn resolve_contact_conflict(&self, _id: ContactId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn record_learned_interaction(
        &self,
        _a: AccountId,
        _e: &str,
        _n: Option<&str>,
        _out: bool,
        _at: DateTime<Utc>,
    ) -> StorageResult<LearnedContact> {
        Err(storage_core::StorageError::Internal {
            detail: "stub".to_owned(),
        })
    }
    async fn get_learned_contact_by_email(
        &self,
        _a: AccountId,
        _e: &str,
    ) -> StorageResult<Option<LearnedContact>> {
        Ok(None)
    }
    async fn search_learned_contacts(
        &self,
        _a: &[AccountId],
        _q: &str,
        _l: u32,
    ) -> StorageResult<Vec<LearnedContact>> {
        Ok(Vec::new())
    }
}

#[async_trait]
impl SecretVaultStore for StubAuxStore {
    async fn seal(&self, _aad: &SecretAad, pt: &[u8]) -> StorageResult<SealedSecret> {
        Ok(SealedSecret {
            key_id: "test".to_owned(),
            ciphertext: String::from_utf8_lossy(pt).into_owned(),
        })
    }
    async fn unseal(&self, _aad: &SecretAad, s: &SealedSecret) -> StorageResult<Vec<u8>> {
        Ok(s.ciphertext.as_bytes().to_vec())
    }
    fn active_key_id(&self) -> &str {
        "test"
    }
}
