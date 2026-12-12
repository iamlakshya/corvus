#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AuditEntry, AuditId, BindingId,
    Calendar, CalendarEvent, CalendarId, ConnectedAccount, EndpointBinding, EventId,
    EventOccurrenceOverride, EventReminder, Invitation, InvitationId, MessageId, MtaId, MtaRelay,
    Page, PageCursor, Principal, PrincipalId, Profile, ProfileId, ReminderState, ResourceDomain,
    WebhookId,
};
use storage_core::{
    AccountAndPrincipalStore, AuditUndoOp, BackendCapabilities, BlobCasStore, BlobMeta,
    CalendarStore, EventOutboxStore, IdempotencyRecord, IdempotencyReservation, NewOutboxEvent,
    OutboxEvent, ScheduledAutomation, ServerRuleMirror, StorageBundle, StorageHealth,
    StorageResult, SyncCheckpoint, SyncLease, WebhookDelivery, WebhookDeliveryOutcome,
    WebhookSubscription, WorkflowAndLeaseStore,
};

use super::stub_aux::StubAux;

#[derive(Default)]
struct State {
    accounts: HashMap<AccountId, ConnectedAccount>,
    audits: Vec<AuditEntry>,
    calendars: HashMap<CalendarId, Calendar>,
    events: HashMap<EventId, CalendarEvent>,
    overrides: HashMap<(EventId, String), EventOccurrenceOverride>,
    invitations: HashMap<InvitationId, Invitation>,
    reminders: HashMap<String, EventReminder>,
    outbox_seq: u64,
    outbox_events: Vec<OutboxEvent>,
    blobs: HashMap<String, Bytes>,
}

pub struct InMemoryCalendarTestStorage {
    state: Mutex<State>,
    aux: Arc<StubAux>,
}

impl InMemoryCalendarTestStorage {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            aux: Arc::new(StubAux),
        })
    }

    #[must_use]
    pub fn into_bundle(self: &Arc<Self>) -> StorageBundle {
        StorageBundle {
            capabilities: BackendCapabilities::default(),
            accounts: Arc::clone(self) as Arc<dyn AccountAndPrincipalStore>,
            mail: Arc::clone(&self.aux) as Arc<dyn storage_core::MailStore>,
            search: Arc::clone(&self.aux) as Arc<dyn storage_core::SearchAndVectorStore>,
            calendar: Arc::clone(self) as Arc<dyn CalendarStore>,
            contacts: Arc::clone(&self.aux) as Arc<dyn storage_core::ContactsStore>,
            files: Arc::clone(&self.aux) as Arc<dyn storage_core::FilesStore>,
            workflows: Arc::clone(self) as Arc<dyn WorkflowAndLeaseStore>,
            outbox: Arc::clone(self) as Arc<dyn EventOutboxStore>,
            vault: Arc::clone(&self.aux) as Arc<dyn storage_core::SecretVaultStore>,
            blobs: Arc::clone(self) as Arc<dyn BlobCasStore>,
            agent_mail: Arc::new(storage_core::UnavailableAgentMailboxStore),
        }
    }

    #[must_use]
    pub fn audit_entries(&self) -> Vec<AuditEntry> {
        self.state.lock().unwrap().audits.clone()
    }
}

#[async_trait]
impl CalendarStore for InMemoryCalendarTestStorage {
    async fn upsert_calendar(&self, calendar: &Calendar) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .calendars
            .insert(calendar.id, calendar.clone());
        Ok(())
    }

    async fn get_calendar(&self, id: CalendarId) -> StorageResult<Option<Calendar>> {
        Ok(self.state.lock().unwrap().calendars.get(&id).cloned())
    }

    async fn list_calendars(&self, account_id: AccountId) -> StorageResult<Vec<Calendar>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .calendars
            .values()
            .filter(|c| c.account_id == account_id)
            .cloned()
            .collect())
    }

    async fn delete_calendar(&self, id: CalendarId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().calendars.remove(&id).is_some())
    }

    async fn upsert_event(&self, event: &CalendarEvent) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .events
            .insert(event.id, event.clone());
        Ok(())
    }

    async fn get_event(&self, id: EventId) -> StorageResult<Option<CalendarEvent>> {
        Ok(self.state.lock().unwrap().events.get(&id).cloned())
    }

    async fn list_events_in_range(
        &self,
        calendar_id: CalendarId,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
    ) -> StorageResult<Vec<CalendarEvent>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .events
            .values()
            .filter(|e| {
                e.calendar_id == calendar_id
                    && (e.rrule.is_some() || (e.ends_at > window_start && e.starts_at < window_end))
            })
            .cloned()
            .collect())
    }

    async fn delete_event(&self, id: EventId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().events.remove(&id).is_some())
    }

    async fn upsert_occurrence_override(
        &self,
        override_entry: &EventOccurrenceOverride,
    ) -> StorageResult<()> {
        self.state.lock().unwrap().overrides.insert(
            (
                override_entry.series_event_id,
                override_entry.recurrence_id.clone(),
            ),
            override_entry.clone(),
        );
        Ok(())
    }

    async fn list_occurrence_overrides(
        &self,
        series_event_id: EventId,
    ) -> StorageResult<Vec<EventOccurrenceOverride>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .overrides
            .iter()
            .filter(|((eid, _), _)| *eid == series_event_id)
            .map(|(_, v)| v.clone())
            .collect())
    }

    async fn upsert_invitation(&self, invitation: &Invitation) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .invitations
            .insert(invitation.id, invitation.clone());
        Ok(())
    }

    async fn get_invitation(&self, id: InvitationId) -> StorageResult<Option<Invitation>> {
        Ok(self.state.lock().unwrap().invitations.get(&id).cloned())
    }

    async fn get_invitation_by_message(
        &self,
        message_id: MessageId,
    ) -> StorageResult<Option<Invitation>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .invitations
            .values()
            .find(|i| i.message_id == message_id)
            .cloned())
    }

    async fn list_invitations(&self, account_id: AccountId) -> StorageResult<Vec<Invitation>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .invitations
            .values()
            .filter(|i| i.account_id == account_id)
            .cloned()
            .collect())
    }

    async fn upsert_reminder(&self, reminder: &EventReminder) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .reminders
            .insert(reminder.id.clone(), reminder.clone());
        Ok(())
    }

    async fn list_due_reminders(
        &self,
        as_of: DateTime<Utc>,
        limit: u32,
    ) -> StorageResult<Vec<EventReminder>> {
        let mut due: Vec<EventReminder> = self
            .state
            .lock()
            .unwrap()
            .reminders
            .values()
            .filter(|r| {
                matches!(r.state, ReminderState::Pending | ReminderState::Snoozed)
                    && r.trigger_at <= as_of
            })
            .cloned()
            .collect();
        due.sort_by_key(|r| r.trigger_at);
        due.truncate(limit as usize);
        Ok(due)
    }

    async fn update_reminder_state(
        &self,
        reminder_id: &str,
        state: ReminderState,
        snoozed_until: Option<DateTime<Utc>>,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut guard = self.state.lock().unwrap();
        if let Some(r) = guard.reminders.get_mut(reminder_id) {
            r.state = state;
            r.snoozed_until = snoozed_until;
            if let Some(until) = snoozed_until {
                r.trigger_at = until;
            }
            r.updated_at = updated_at;
            return Ok(true);
        }
        Ok(false)
    }
}

#[async_trait]
impl AccountAndPrincipalStore for InMemoryCalendarTestStorage {
    async fn health_check(&self) -> StorageResult<StorageHealth> {
        Ok(StorageHealth {
            healthy: true,
            backend_name: "in-memory-calendar-test".to_owned(),
            schema_version: 1,
            capabilities: BackendCapabilities::default(),
            detail: None,
        })
    }
    async fn upsert_profile(&self, _p: &Profile) -> StorageResult<()> {
        Ok(())
    }
    async fn get_profile(&self, _id: ProfileId) -> StorageResult<Option<Profile>> {
        Ok(None)
    }
    async fn list_profiles(&self) -> StorageResult<Vec<Profile>> {
        Ok(Vec::new())
    }
    async fn delete_profile(&self, _id: ProfileId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_account(&self, account: &ConnectedAccount) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .accounts
            .insert(account.id, account.clone());
        Ok(())
    }
    async fn get_account(&self, id: AccountId) -> StorageResult<Option<ConnectedAccount>> {
        Ok(self.state.lock().unwrap().accounts.get(&id).cloned())
    }
    async fn list_accounts(
        &self,
        _profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<ConnectedAccount>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .accounts
            .values()
            .cloned()
            .collect())
    }
    async fn delete_account(&self, id: AccountId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().accounts.remove(&id).is_some())
    }
    async fn upsert_binding(&self, _b: &EndpointBinding) -> StorageResult<()> {
        Ok(())
    }
    async fn list_bindings_for_account(
        &self,
        _account_id: AccountId,
    ) -> StorageResult<Vec<EndpointBinding>> {
        Ok(Vec::new())
    }
    async fn delete_binding(&self, _id: BindingId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_mta_relay(&self, _r: &MtaRelay) -> StorageResult<()> {
        Ok(())
    }
    async fn get_mta_relay(&self, _id: MtaId) -> StorageResult<Option<MtaRelay>> {
        Ok(None)
    }
    async fn list_mta_relays(&self) -> StorageResult<Vec<MtaRelay>> {
        Ok(Vec::new())
    }
    async fn delete_mta_relay(&self, _id: MtaId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_principal(&self, _p: &Principal) -> StorageResult<()> {
        Ok(())
    }
    async fn get_principal(&self, _id: PrincipalId) -> StorageResult<Option<Principal>> {
        Ok(None)
    }
    async fn get_principal_by_token_hash(&self, _h: &str) -> StorageResult<Option<Principal>> {
        Ok(None)
    }
    async fn list_principals(&self) -> StorageResult<Vec<Principal>> {
        Ok(Vec::new())
    }
    async fn revoke_principal(&self, _id: PrincipalId, _at: DateTime<Utc>) -> StorageResult<bool> {
        Ok(false)
    }
    async fn reserve_idempotency(
        &self,
        _r: &IdempotencyRecord,
        _now: DateTime<Utc>,
    ) -> StorageResult<IdempotencyReservation> {
        Ok(IdempotencyReservation::Acquired)
    }
    async fn complete_idempotency(
        &self,
        _pid: PrincipalId,
        _op: &str,
        _key: &str,
        _resp: &serde_json::Value,
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn fail_idempotency(
        &self,
        _pid: PrincipalId,
        _op: &str,
        _key: &str,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn append_audit(
        &self,
        entry: &AuditEntry,
        _undo_op: Option<&AuditUndoOp>,
    ) -> StorageResult<()> {
        self.state.lock().unwrap().audits.push(entry.clone());
        Ok(())
    }
    async fn get_audit_with_undo(
        &self,
        _id: AuditId,
    ) -> StorageResult<Option<(AuditEntry, Option<AuditUndoOp>)>> {
        Ok(None)
    }
    async fn list_audit(
        &self,
        _pid: Option<PrincipalId>,
        _aid: Option<AccountId>,
        _limit: u32,
        _cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<AuditEntry>> {
        Ok(Page::empty())
    }
    async fn mark_audit_undone(&self, _id: AuditId, _at: DateTime<Utc>) -> StorageResult<bool> {
        Ok(false)
    }
    async fn create_approval(&self, _r: &ApprovalRequest) -> StorageResult<()> {
        Ok(())
    }
    async fn get_approval(&self, _id: ApprovalId) -> StorageResult<Option<ApprovalRequest>> {
        Ok(None)
    }
    async fn list_approvals(
        &self,
        _s: Option<ApprovalStatus>,
        _a: Option<AccountId>,
        _l: u32,
        _c: Option<&PageCursor>,
    ) -> StorageResult<Page<ApprovalRequest>> {
        Ok(Page::empty())
    }
    async fn update_approval_status(
        &self,
        _id: ApprovalId,
        _e: ApprovalStatus,
        _n: ApprovalStatus,
        _rb: Option<PrincipalId>,
        _rn: Option<&str>,
        _ra: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn count_recent_sends(
        &self,
        _principal_id: PrincipalId,
        _since: DateTime<Utc>,
    ) -> StorageResult<u32> {
        Ok(0)
    }
}

#[async_trait]
impl WorkflowAndLeaseStore for InMemoryCalendarTestStorage {
    async fn upsert_rule(&self, _r: &core_model::MailRule) -> StorageResult<()> {
        Ok(())
    }
    async fn get_rule(
        &self,
        _id: core_model::RuleId,
    ) -> StorageResult<Option<core_model::MailRule>> {
        Ok(None)
    }
    async fn list_rules(&self, _a: AccountId) -> StorageResult<Vec<core_model::MailRule>> {
        Ok(Vec::new())
    }
    async fn reorder_rules(&self, _a: AccountId, _ids: &[core_model::RuleId]) -> StorageResult<()> {
        Ok(())
    }
    async fn delete_rule(&self, _id: core_model::RuleId) -> StorageResult<bool> {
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
    async fn delete_server_rule_mirror(&self, _r: core_model::RuleId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn get_auto_reply(
        &self,
        _a: AccountId,
    ) -> StorageResult<Option<core_model::AutoReplyConfig>> {
        Ok(None)
    }
    async fn compare_and_swap_auto_reply(
        &self,
        _c: &core_model::AutoReplyConfig,
        _e: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn upsert_snooze(&self, _s: &core_model::SnoozeRecord) -> StorageResult<()> {
        Ok(())
    }
    async fn get_snooze(&self, _id: &str) -> StorageResult<Option<core_model::SnoozeRecord>> {
        Ok(None)
    }
    async fn list_due_snoozes(
        &self,
        _as_of: DateTime<Utc>,
        _limit: u32,
    ) -> StorageResult<Vec<core_model::SnoozeRecord>> {
        Ok(Vec::new())
    }
    async fn update_snooze_state(
        &self,
        _id: &str,
        _s: core_model::SnoozeState,
        _u: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_reply_reminder(&self, _r: &core_model::ReplyReminder) -> StorageResult<()> {
        Ok(())
    }
    async fn get_reply_reminder(
        &self,
        _id: &str,
    ) -> StorageResult<Option<core_model::ReplyReminder>> {
        Ok(None)
    }
    async fn list_due_reply_reminders(
        &self,
        _as_of: DateTime<Utc>,
        _limit: u32,
    ) -> StorageResult<Vec<core_model::ReplyReminder>> {
        Ok(Vec::new())
    }
    async fn update_reply_reminder_state(
        &self,
        _id: &str,
        _s: core_model::ReplyReminderState,
        _u: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn get_sync_checkpoint(
        &self,
        _a: AccountId,
        _d: ResourceDomain,
        _s: &str,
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
        _s: &str,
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
        Ok(true)
    }
    async fn bump_wakeup_seq(&self, _a: AccountId, _d: ResourceDomain) -> StorageResult<u64> {
        Ok(1)
    }
    async fn ack_wakeup_seq(
        &self,
        _a: AccountId,
        _d: ResourceDomain,
        _e: u64,
        _p: u64,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn enqueue_automation(&self, _j: &ScheduledAutomation) -> StorageResult<()> {
        Ok(())
    }
    async fn get_automation(&self, _id: &str) -> StorageResult<Option<ScheduledAutomation>> {
        Ok(None)
    }
    async fn claim_due_automations(
        &self,
        _w: &str,
        _n: DateTime<Utc>,
        _t: u64,
        _l: u32,
    ) -> StorageResult<Vec<ScheduledAutomation>> {
        Ok(Vec::new())
    }
    async fn complete_automation(&self, _id: &str, _c: &str) -> StorageResult<bool> {
        Ok(true)
    }
    async fn fail_automation(
        &self,
        _id: &str,
        _c: &str,
        _e: &str,
        _r: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn mark_automation_maybe_sent(
        &self,
        _id: &str,
        _c: &str,
        _r: &str,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn cancel_automation(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl EventOutboxStore for InMemoryCalendarTestStorage {
    async fn append_event(&self, event: &NewOutboxEvent) -> StorageResult<OutboxEvent> {
        let mut guard = self.state.lock().unwrap();
        guard.outbox_seq += 1;
        let out = event.clone().into_event(guard.outbox_seq);
        guard.outbox_events.push(out.clone());
        Ok(out)
    }
    async fn list_events_after(&self, _after: u64, _limit: u32) -> StorageResult<Vec<OutboxEvent>> {
        Ok(Vec::new())
    }
    async fn min_retained_seq(&self) -> StorageResult<Option<u64>> {
        Ok(Some(1))
    }
    async fn upsert_webhook(&self, _w: &WebhookSubscription) -> StorageResult<()> {
        Ok(())
    }
    async fn get_webhook(&self, _id: WebhookId) -> StorageResult<Option<WebhookSubscription>> {
        Ok(None)
    }
    async fn list_webhooks(&self) -> StorageResult<Vec<WebhookSubscription>> {
        Ok(Vec::new())
    }
    async fn delete_webhook(&self, _id: WebhookId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn enqueue_webhook_delivery(&self, _d: &WebhookDelivery) -> StorageResult<()> {
        Ok(())
    }
    async fn claim_due_webhook_deliveries(
        &self,
        _w: &str,
        _n: DateTime<Utc>,
        _t: u64,
        _l: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        Ok(Vec::new())
    }
    async fn record_webhook_delivery_result(
        &self,
        _id: &str,
        _c: &str,
        _o: &WebhookDeliveryOutcome<'_>,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn list_webhook_deliveries(
        &self,
        _id: WebhookId,
        _l: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        Ok(Vec::new())
    }
}

#[async_trait]
impl BlobCasStore for InMemoryCalendarTestStorage {
    async fn put_bytes(&self, bytes: Bytes) -> StorageResult<BlobMeta> {
        let len = bytes.len() as u64;
        let key = format!("blob-{len}");
        self.state.lock().unwrap().blobs.insert(key.clone(), bytes);
        Ok(BlobMeta {
            sha256: key,
            size_bytes: len,
            ref_count: 1,
            pinned: false,
            created_at: Utc::now(),
        })
    }
    async fn get_bytes(&self, sha256: &str) -> StorageResult<Option<Bytes>> {
        Ok(self.state.lock().unwrap().blobs.get(sha256).cloned())
    }
    async fn stat(&self, sha256: &str) -> StorageResult<Option<BlobMeta>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .blobs
            .get(sha256)
            .map(|b| BlobMeta {
                sha256: sha256.to_owned(),
                size_bytes: b.len() as u64,
                ref_count: 1,
                pinned: false,
                created_at: Utc::now(),
            }))
    }
    async fn increment_ref(&self, _sha256: &str) -> StorageResult<u64> {
        Ok(1)
    }
    async fn decrement_ref(&self, _sha256: &str) -> StorageResult<u64> {
        Ok(0)
    }
    async fn set_pinned(&self, _sha256: &str, _pinned: bool) -> StorageResult<()> {
        Ok(())
    }
    async fn sweep_unreferenced(&self, _older: DateTime<Utc>, _l: u32) -> StorageResult<u64> {
        Ok(0)
    }
}
