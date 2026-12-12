#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Regression tests for Gmail OAuth grant_ceiling fail-closed/sync (P1-6),
//! ingest signal preservation & empty thread deletion (P1-7), and thread rebuild
//! pagination beyond 500 messages (P2-4).

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, AttachmentId, AttachmentMeta, BindingId, ConnectedAccount, Container,
    ContainerId, Draft, DraftId, EmailTemplate, EndpointBinding, Label, LabelId, Message,
    MessageBody, MessageId, MessageSignals, Page, PageCursor, PermissionPreset, PermissionSet,
    PolicyLayer, PrincipalId, ProtocolKind, ResourceDomain, ReturnedReceipt, SenderIdentity,
    Signature, Thread, ThreadId, TransferId, TransferJob, VerificationCode,
};
use drivers_cloud_mail::{
    GMAIL_SCOPE_MODIFY, GMAIL_SCOPE_READONLY, GmailConfig, GmailOAuthCredentials, GmailRestDriver,
    GmailSyncCursor, HttpTransport, VaultBackedGoogleTokenBackend, gmail_scopes_to_grant_ceiling,
    seal_gmail_credentials,
};
use engine::{DriverCtx, MailDriver};
use runtime_net::TokenRefreshBackend;
use storage_core::{
    AccountAndPrincipalStore, BackendCapabilities, BlobCasStore, EventOutboxStore, LocatorKind,
    LocatorRecord, MailStore, MessageListFilter, StorageBundle, StorageResult, ThreadListFilter,
    WorkflowAndLeaseStore,
};

use common::{
    MinimalInMemoryStorage, MockHttpServer, MockResponse, make_http_client, make_runtime,
    make_token_broker, stub_aux::StubAux,
};

#[test]
fn p1_6_gmail_scopes_to_grant_ceiling_fails_closed_on_empty_or_blank_scopes() {
    assert_eq!(gmail_scopes_to_grant_ceiling(&[]), PermissionSet::empty());
    assert_eq!(
        gmail_scopes_to_grant_ceiling(&["   ".to_owned(), String::new()]),
        PermissionSet::empty()
    );

    let ro = gmail_scopes_to_grant_ceiling(&[GMAIL_SCOPE_READONLY.to_owned()]);
    assert!(ro.contains(PermissionSet::MAIL_READ));
    assert!(!ro.contains(PermissionSet::MAIL_SEND));
    assert!(!ro.contains(PermissionSet::MAIL_PURGE));

    let modify = gmail_scopes_to_grant_ceiling(&[GMAIL_SCOPE_MODIFY.to_owned()]);
    assert!(modify.contains(PermissionSet::MAIL_READ | PermissionSet::MAIL_SEND));
    assert!(!modify.contains(PermissionSet::MAIL_PURGE));
}

#[derive(Default)]
struct FullInMemoryMailState {
    containers: HashMap<ContainerId, Container>,
    threads: HashMap<ThreadId, Thread>,
    messages: HashMap<MessageId, Message>,
    bodies: HashMap<MessageId, MessageBody>,
    attachments: HashMap<AttachmentId, AttachmentMeta>,
    locators: HashMap<(AccountId, LocatorKind, String), LocatorRecord>,
    bindings: HashMap<BindingId, EndpointBinding>,
    accounts: HashMap<AccountId, ConnectedAccount>,
    list_messages_page_calls: usize,
    force_page_size: Option<usize>,
}

struct FullInMemoryMailStore {
    base: Arc<MinimalInMemoryStorage>,
    aux: Arc<StubAux>,
    state: Mutex<FullInMemoryMailState>,
}

impl FullInMemoryMailStore {
    fn new(force_page_size: Option<usize>) -> Arc<Self> {
        Arc::new(Self {
            base: MinimalInMemoryStorage::new(),
            aux: Arc::new(StubAux),
            state: Mutex::new(FullInMemoryMailState {
                force_page_size,
                ..FullInMemoryMailState::default()
            }),
        })
    }

    fn into_bundle(self: &Arc<Self>) -> StorageBundle {
        StorageBundle {
            capabilities: BackendCapabilities::default(),
            accounts: Arc::clone(self) as Arc<dyn AccountAndPrincipalStore>,
            mail: Arc::clone(self) as Arc<dyn MailStore>,
            search: Arc::clone(&self.aux) as Arc<dyn storage_core::SearchAndVectorStore>,
            calendar: Arc::clone(&self.aux) as Arc<dyn storage_core::CalendarStore>,
            contacts: Arc::clone(&self.aux) as Arc<dyn storage_core::ContactsStore>,
            files: Arc::clone(&self.aux) as Arc<dyn storage_core::FilesStore>,
            workflows: Arc::clone(&self.base) as Arc<dyn WorkflowAndLeaseStore>,
            outbox: Arc::clone(&self.base) as Arc<dyn EventOutboxStore>,
            vault: Arc::clone(&self.aux) as Arc<dyn storage_core::SecretVaultStore>,
            blobs: Arc::clone(&self.base) as Arc<dyn BlobCasStore>,
            agent_mail: Arc::new(storage_core::UnavailableAgentMailboxStore),
        }
    }
}

#[async_trait]
impl AccountAndPrincipalStore for FullInMemoryMailStore {
    async fn health_check(&self) -> StorageResult<storage_core::StorageHealth> {
        self.base.health_check().await
    }
    async fn upsert_profile(&self, p: &core_model::Profile) -> StorageResult<()> {
        self.base.upsert_profile(p).await
    }
    async fn get_profile(
        &self,
        id: core_model::ProfileId,
    ) -> StorageResult<Option<core_model::Profile>> {
        self.base.get_profile(id).await
    }
    async fn list_profiles(&self) -> StorageResult<Vec<core_model::Profile>> {
        self.base.list_profiles().await
    }
    async fn delete_profile(&self, id: core_model::ProfileId) -> StorageResult<bool> {
        self.base.delete_profile(id).await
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
        _profile_id: Option<core_model::ProfileId>,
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
    async fn upsert_binding(&self, binding: &EndpointBinding) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .bindings
            .insert(binding.id, binding.clone());
        Ok(())
    }
    async fn list_bindings_for_account(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<EndpointBinding>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .bindings
            .values()
            .filter(|b| b.account_id == account_id)
            .cloned()
            .collect())
    }
    async fn delete_binding(&self, id: BindingId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().bindings.remove(&id).is_some())
    }
    async fn upsert_mta_relay(&self, r: &core_model::MtaRelay) -> StorageResult<()> {
        self.base.upsert_mta_relay(r).await
    }
    async fn get_mta_relay(
        &self,
        id: core_model::MtaId,
    ) -> StorageResult<Option<core_model::MtaRelay>> {
        self.base.get_mta_relay(id).await
    }
    async fn list_mta_relays(&self) -> StorageResult<Vec<core_model::MtaRelay>> {
        self.base.list_mta_relays().await
    }
    async fn delete_mta_relay(&self, id: core_model::MtaId) -> StorageResult<bool> {
        self.base.delete_mta_relay(id).await
    }
    async fn upsert_principal(&self, p: &core_model::Principal) -> StorageResult<()> {
        self.base.upsert_principal(p).await
    }
    async fn get_principal(&self, id: PrincipalId) -> StorageResult<Option<core_model::Principal>> {
        self.base.get_principal(id).await
    }
    async fn get_principal_by_token_hash(
        &self,
        h: &str,
    ) -> StorageResult<Option<core_model::Principal>> {
        self.base.get_principal_by_token_hash(h).await
    }
    async fn list_principals(&self) -> StorageResult<Vec<core_model::Principal>> {
        self.base.list_principals().await
    }
    async fn revoke_principal(
        &self,
        id: PrincipalId,
        at: chrono::DateTime<Utc>,
    ) -> StorageResult<bool> {
        self.base.revoke_principal(id, at).await
    }
    async fn reserve_idempotency(
        &self,
        r: &storage_core::IdempotencyRecord,
        now: chrono::DateTime<Utc>,
    ) -> StorageResult<storage_core::IdempotencyReservation> {
        self.base.reserve_idempotency(r, now).await
    }
    async fn complete_idempotency(
        &self,
        pid: PrincipalId,
        op: &str,
        key: &str,
        resp: &serde_json::Value,
    ) -> StorageResult<()> {
        self.base.complete_idempotency(pid, op, key, resp).await
    }
    async fn fail_idempotency(&self, pid: PrincipalId, op: &str, key: &str) -> StorageResult<bool> {
        self.base.fail_idempotency(pid, op, key).await
    }
    async fn append_audit(
        &self,
        e: &core_model::AuditEntry,
        u: Option<&storage_core::AuditUndoOp>,
    ) -> StorageResult<()> {
        self.base.append_audit(e, u).await
    }
    async fn get_audit_with_undo(
        &self,
        id: core_model::AuditId,
    ) -> StorageResult<Option<(core_model::AuditEntry, Option<storage_core::AuditUndoOp>)>> {
        self.base.get_audit_with_undo(id).await
    }
    async fn list_audit(
        &self,
        p: Option<PrincipalId>,
        a: Option<AccountId>,
        l: u32,
        c: Option<&PageCursor>,
    ) -> StorageResult<Page<core_model::AuditEntry>> {
        self.base.list_audit(p, a, l, c).await
    }
    async fn mark_audit_undone(
        &self,
        id: core_model::AuditId,
        at: chrono::DateTime<Utc>,
    ) -> StorageResult<bool> {
        self.base.mark_audit_undone(id, at).await
    }
    async fn create_approval(&self, r: &core_model::ApprovalRequest) -> StorageResult<()> {
        self.base.create_approval(r).await
    }
    async fn get_approval(
        &self,
        id: core_model::ApprovalId,
    ) -> StorageResult<Option<core_model::ApprovalRequest>> {
        self.base.get_approval(id).await
    }
    async fn list_approvals(
        &self,
        s: Option<core_model::ApprovalStatus>,
        a: Option<AccountId>,
        l: u32,
        c: Option<&PageCursor>,
    ) -> StorageResult<Page<core_model::ApprovalRequest>> {
        self.base.list_approvals(s, a, l, c).await
    }
    async fn update_approval_status(
        &self,
        id: core_model::ApprovalId,
        e: core_model::ApprovalStatus,
        n: core_model::ApprovalStatus,
        rb: Option<PrincipalId>,
        rn: Option<&str>,
        ra: chrono::DateTime<Utc>,
    ) -> StorageResult<bool> {
        self.base.update_approval_status(id, e, n, rb, rn, ra).await
    }
    async fn count_recent_sends(
        &self,
        pid: PrincipalId,
        since: chrono::DateTime<Utc>,
    ) -> StorageResult<u32> {
        self.base.count_recent_sends(pid, since).await
    }
}

#[async_trait]
impl MailStore for FullInMemoryMailStore {
    async fn upsert_container(&self, c: &Container) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .containers
            .insert(c.id, c.clone());
        Ok(())
    }
    async fn get_container(&self, id: ContainerId) -> StorageResult<Option<Container>> {
        Ok(self.state.lock().unwrap().containers.get(&id).cloned())
    }
    async fn list_containers(&self, a: AccountId) -> StorageResult<Vec<Container>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .containers
            .values()
            .filter(|c| c.account_id == a)
            .cloned()
            .collect())
    }
    async fn delete_container(&self, id: ContainerId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().containers.remove(&id).is_some())
    }
    async fn upsert_label(&self, _l: &Label) -> StorageResult<()> {
        Ok(())
    }
    async fn list_labels(&self, _a: AccountId) -> StorageResult<Vec<Label>> {
        Ok(Vec::new())
    }
    async fn delete_label(&self, _id: LabelId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_sender_identity(&self, _i: &SenderIdentity) -> StorageResult<()> {
        Ok(())
    }
    async fn list_sender_identities(&self, _a: AccountId) -> StorageResult<Vec<SenderIdentity>> {
        Ok(Vec::new())
    }
    async fn delete_sender_identity(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_signature(&self, _s: &Signature) -> StorageResult<()> {
        Ok(())
    }
    async fn list_signatures(&self, _a: AccountId) -> StorageResult<Vec<Signature>> {
        Ok(Vec::new())
    }
    async fn delete_signature(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_template(&self, _t: &EmailTemplate) -> StorageResult<()> {
        Ok(())
    }
    async fn list_templates(&self, _a: Option<AccountId>) -> StorageResult<Vec<EmailTemplate>> {
        Ok(Vec::new())
    }
    async fn delete_template(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn add_blocked_sender(&self, _a: AccountId, _addr: &str) -> StorageResult<()> {
        Ok(())
    }
    async fn remove_blocked_sender(&self, _a: AccountId, _addr: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn list_blocked_senders(&self, _a: AccountId) -> StorageResult<Vec<String>> {
        Ok(Vec::new())
    }
    async fn upsert_thread(&self, t: &Thread) -> StorageResult<()> {
        self.state.lock().unwrap().threads.insert(t.id, t.clone());
        Ok(())
    }
    async fn get_thread(&self, id: ThreadId) -> StorageResult<Option<Thread>> {
        Ok(self.state.lock().unwrap().threads.get(&id).cloned())
    }
    async fn list_threads(&self, f: &ThreadListFilter) -> StorageResult<Page<Thread>> {
        let items: Vec<Thread> = self
            .state
            .lock()
            .unwrap()
            .threads
            .values()
            .filter(|t| f.account_ids.is_empty() || f.account_ids.contains(&t.account_id))
            .cloned()
            .collect();
        let len = items.len() as u64;
        Ok(Page::new(items, None, Some(len)))
    }
    async fn delete_thread(&self, id: ThreadId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().threads.remove(&id).is_some())
    }
    async fn upsert_message(&self, m: &Message) -> StorageResult<()> {
        self.state.lock().unwrap().messages.insert(m.id, m.clone());
        Ok(())
    }
    async fn get_message(&self, id: MessageId) -> StorageResult<Option<Message>> {
        Ok(self.state.lock().unwrap().messages.get(&id).cloned())
    }
    async fn list_messages(&self, f: &MessageListFilter) -> StorageResult<Page<Message>> {
        let mut st = self.state.lock().unwrap();
        st.list_messages_page_calls += 1;
        let mut all: Vec<Message> = st
            .messages
            .values()
            .filter(|m| f.account_ids.is_empty() || f.account_ids.contains(&m.account_id))
            .filter(|m| f.thread_id.is_none_or(|tid| m.thread_id == tid))
            .cloned()
            .collect();
        all.sort_by_key(|a| a.id);
        let offset: usize = f
            .cursor
            .as_ref()
            .and_then(|c| c.as_str().parse::<usize>().ok())
            .unwrap_or(0);
        let page_cap = st
            .force_page_size
            .map_or(f.limit as usize, |forced| forced.min(f.limit as usize));
        let slice: Vec<Message> = all.iter().skip(offset).take(page_cap).cloned().collect();
        let next_offset = offset + slice.len();
        let next_cursor =
            (next_offset < all.len()).then(|| PageCursor::new(next_offset.to_string()));
        Ok(Page::new(slice, next_cursor, None))
    }
    async fn delete_message(&self, id: MessageId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().messages.remove(&id).is_some())
    }
    async fn upsert_message_body(&self, b: &MessageBody) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .bodies
            .insert(b.message_id, b.clone());
        Ok(())
    }
    async fn get_message_body(&self, id: MessageId) -> StorageResult<Option<MessageBody>> {
        Ok(self.state.lock().unwrap().bodies.get(&id).cloned())
    }
    async fn upsert_draft(&self, _d: &Draft) -> StorageResult<()> {
        Ok(())
    }
    async fn get_draft(&self, _id: DraftId) -> StorageResult<Option<Draft>> {
        Ok(None)
    }
    async fn list_drafts(&self, _a: AccountId) -> StorageResult<Vec<Draft>> {
        Ok(Vec::new())
    }
    async fn delete_draft(&self, _id: DraftId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn compare_and_swap_draft_owner(
        &self,
        _id: DraftId,
        _e: Option<PrincipalId>,
        _n: Option<PrincipalId>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_attachment_meta(&self, m: &AttachmentMeta) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .attachments
            .insert(m.id, m.clone());
        Ok(())
    }
    async fn get_attachment_meta(&self, id: AttachmentId) -> StorageResult<Option<AttachmentMeta>> {
        Ok(self.state.lock().unwrap().attachments.get(&id).cloned())
    }
    async fn list_attachments_for_message(
        &self,
        id: MessageId,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .attachments
            .values()
            .filter(|a| a.message_id == Some(id))
            .cloned()
            .collect())
    }
    async fn list_attachments_for_draft(&self, _id: DraftId) -> StorageResult<Vec<AttachmentMeta>> {
        Ok(Vec::new())
    }
    async fn upsert_transfer_job(&self, _j: &TransferJob) -> StorageResult<()> {
        Ok(())
    }
    async fn get_transfer_job(&self, _id: TransferId) -> StorageResult<Option<TransferJob>> {
        Ok(None)
    }
    async fn upsert_returned_receipt(&self, _r: &ReturnedReceipt) -> StorageResult<()> {
        Ok(())
    }
    async fn get_returned_receipt(&self, _id: MessageId) -> StorageResult<Option<ReturnedReceipt>> {
        Ok(None)
    }
    async fn upsert_locator(&self, l: &LocatorRecord) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .locators
            .insert((l.account_id, l.kind, l.entity_id.clone()), l.clone());
        Ok(())
    }
    async fn get_locator_by_entity(
        &self,
        a: AccountId,
        k: LocatorKind,
        e: &str,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .get(&(a, k, e.to_owned()))
            .cloned())
    }
    async fn resolve_entity_by_remote_locator(
        &self,
        a: AccountId,
        k: LocatorKind,
        r: &str,
        secondary_key: Option<&str>,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .values()
            .find(|l| {
                l.account_id == a
                    && l.kind == k
                    && l.remote_id == r
                    && secondary_key.is_none_or(|sk| l.secondary_key.as_deref() == Some(sk))
            })
            .cloned())
    }
    async fn delete_locator(&self, a: AccountId, k: LocatorKind, e: &str) -> StorageResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .remove(&(a, k, e.to_owned()))
            .is_some())
    }
}

#[tokio::test]
async fn p1_6_refresh_token_updates_account_grant_ceiling_on_scope_rotation() {
    let oauth_server =
        MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/token") => MockResponse::json(
                200,
                serde_json::json!({
                    "access_token": "ya29.downgraded",
                    "expires_in": 3600,
                    "scope": GMAIL_SCOPE_READONLY,
                    "token_type": "Bearer"
                }),
            ),
            _ => MockResponse::empty(404),
        })
        .await;

    let store = FullInMemoryMailStore::new(None);
    let bundle = store.into_bundle();
    let account_id = AccountId::new_v7();
    let now = Utc::now();
    let account = ConnectedAccount {
        id: account_id,
        display_name: "Gmail User".to_owned(),
        primary_email: "alice@gmail.com".to_owned(),
        provider_hint: Some("gmail".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(PermissionPreset::Standard),
        grant_ceiling: gmail_scopes_to_grant_ceiling(&[GMAIL_SCOPE_MODIFY.to_owned()]),
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    bundle.accounts.upsert_account(&account).await.unwrap();

    let creds = GmailOAuthCredentials {
        client_id: "cid".to_owned(),
        client_secret: Some("csec".to_owned()),
        refresh_token: "rt-1".to_owned(),
        token_endpoint: format!("{}/token", oauth_server.base_url()),
        user_id: "me".to_owned(),
        granted_scopes: vec![GMAIL_SCOPE_MODIFY.to_owned()],
    };
    let cred_ref = seal_gmail_credentials(bundle.vault.as_ref(), account_id, &creds)
        .await
        .unwrap();
    bundle
        .accounts
        .upsert_binding(&EndpointBinding {
            id: BindingId::new_v7(),
            account_id,
            domain: ResourceDomain::Mail,
            protocol: ProtocolKind::GmailRest,
            endpoint_url: "https://gmail.googleapis.com/gmail/v1".to_owned(),
            port: None,
            use_tls: true,
            credential_ref: Some(cred_ref),
            proxy_id: None,
            quirk_profile: Some("gmail".to_owned()),
            enabled: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let backend = VaultBackedGoogleTokenBackend::new(
        account_id,
        bundle.clone(),
        make_runtime(),
        HttpTransport::Custom(make_http_client()),
    );
    let grant = backend
        .refresh_token(&account_id.to_string(), "gmail.googleapis.com")
        .await
        .unwrap();
    assert_eq!(grant.access_token, "ya29.downgraded");

    // Account grant_ceiling MUST now reflect downgraded gmail.readonly scope!
    let updated_acc = bundle
        .accounts
        .get_account(account_id)
        .await
        .unwrap()
        .unwrap();
    assert!(updated_acc.grant_ceiling.contains(PermissionSet::MAIL_READ));
    assert!(!updated_acc.grant_ceiling.contains(PermissionSet::MAIL_SEND));
}

#[tokio::test]
async fn p1_7_and_p2_4_gmail_ingest_preserves_signals_deletes_empty_threads_and_paginates_rebuild()
{
    let raw_msg1 = URL_SAFE_NO_PAD.encode(
        b"From: sender@example.com\r\nTo: alice@example.com\r\nSubject: OTP\r\nMessage-ID: <g1@example.com>\r\n\r\nCode 123456",
    );
    let raw_msg2 = URL_SAFE_NO_PAD.encode(
        b"From: sender@example.com\r\nTo: alice@example.com\r\nSubject: Re: OTP\r\nMessage-ID: <g2@example.com>\r\nIn-Reply-To: <g1@example.com>\r\n\r\nFollowup",
    );
    let raw_msg3 = URL_SAFE_NO_PAD.encode(
        b"From: sender@example.com\r\nTo: alice@example.com\r\nSubject: Re: OTP\r\nMessage-ID: <g3@example.com>\r\nIn-Reply-To: <g1@example.com>\r\n\r\nThird",
    );

    let phase = Arc::new(Mutex::new(0usize));
    let phase_srv = Arc::clone(&phase);
    let server = MockHttpServer::start(move |req| {
        let cur_phase = *phase_srv.lock().unwrap();
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/users/me/profile") => MockResponse::json(
                200,
                serde_json::json!({
                    "emailAddress": "alice@example.com",
                    "historyId": match cur_phase {
                        0 => "100",
                        1 => "101",
                        _ => "102",
                    }
                }),
            ),
            ("GET", "/users/me/labels") => MockResponse::json(
                200,
                serde_json::json!({
                    "labels": [{"id": "INBOX", "name": "INBOX", "type": "system"}]
                }),
            ),
            ("GET", "/users/me/messages") => MockResponse::json(
                200,
                serde_json::json!({
                    "messages": [
                        {"id": "gm1", "threadId": "gt1"},
                        {"id": "gm2", "threadId": "gt1"},
                        {"id": "gm3", "threadId": "gt1"}
                    ]
                }),
            ),
            ("GET", "/users/me/messages/gm1") => MockResponse::json(
                200,
                serde_json::json!({
                    "id": "gm1",
                    "threadId": "gt1",
                    "labelIds": if cur_phase == 0 { vec!["INBOX", "UNREAD"] } else { vec!["INBOX"] },
                    "snippet": "Code 123456",
                    "internalDate": "1735080000000",
                    "raw": raw_msg1,
                }),
            ),
            ("GET", "/users/me/messages/gm2") => MockResponse::json(
                200,
                serde_json::json!({
                    "id": "gm2",
                    "threadId": "gt1",
                    "labelIds": ["INBOX"],
                    "snippet": "Followup",
                    "internalDate": "1735080060000",
                    "raw": raw_msg2,
                }),
            ),
            ("GET", "/users/me/messages/gm3") => MockResponse::json(
                200,
                serde_json::json!({
                    "id": "gm3",
                    "threadId": "gt1",
                    "labelIds": ["INBOX"],
                    "snippet": "Third",
                    "internalDate": "1735080120000",
                    "raw": raw_msg3,
                }),
            ),
            ("GET", "/users/me/history") if cur_phase == 1 => MockResponse::json(
                200,
                serde_json::json!({
                    "historyId": "101",
                    "history": [{
                        "id": "101",
                        "labelsRemoved": [{
                            "message": {"id": "gm1", "threadId": "gt1"},
                            "labelIds": ["UNREAD"]
                        }]
                    }]
                }),
            ),
            ("GET", "/users/me/history") => MockResponse::json(
                200,
                serde_json::json!({
                    "historyId": "102",
                    "history": [{
                        "id": "102",
                        "messagesDeleted": [
                            {"message": {"id": "gm1", "threadId": "gt1"}},
                            {"message": {"id": "gm2", "threadId": "gt1"}},
                            {"message": {"id": "gm3", "threadId": "gt1"}}
                        ]
                    }]
                }),
            ),
            _ => MockResponse::empty(404),
        }
    })
    .await;

    // Force list_messages page size = 2 so a 3-message thread exercises multi-page pagination!
    let store = FullInMemoryMailStore::new(Some(2));
    let bundle = store.into_bundle();
    let (_oauth, broker) = make_token_broker("gmail");
    let config = GmailConfig::new("acc-ingest").with_base_url(server.base_url());
    let driver = GmailRestDriver::with_http_client(config, broker, make_http_client())
        .unwrap()
        .with_storage(bundle.clone());
    let account_id = AccountId::new_v7();
    let ctx = DriverCtx::new(account_id, make_runtime());

    // Phase 0: initial full sync ingests all 3 messages into one thread across 2 list_messages pages.
    let batch0 = driver.sync_delta(&ctx, None).await.unwrap();
    let cursor0 = GmailSyncCursor::parse(batch0.next_checkpoint.as_deref().unwrap()).unwrap();
    assert_eq!(cursor0.history_id, "100");
    let threads = bundle
        .mail
        .list_threads(&ThreadListFilter {
            account_ids: vec![account_id],
            ..ThreadListFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(threads.items.len(), 1);
    let thread_id = threads.items[0].id;
    // P2-4: Thread summary includes ALL 3 messages even though each page only returned 2!
    assert_eq!(threads.items[0].message_count, 3);
    assert!(store.state.lock().unwrap().list_messages_page_calls >= 2);

    // Attach computed MessageSignals onto gm1 before phase 1 re-ingest.
    let gm1_loc = bundle
        .mail
        .resolve_entity_by_remote_locator(account_id, LocatorKind::Message, "gm1", None)
        .await
        .unwrap()
        .unwrap();
    let gm1_id: MessageId = gm1_loc.entity_id.parse().unwrap();
    let mut gm1 = bundle.mail.get_message(gm1_id).await.unwrap().unwrap();
    gm1.signals = MessageSignals {
        verification_code: Some(VerificationCode {
            code: "123456".to_owned(),
            issuer: Some("TestAuth".to_owned()),
            confidence: 0.99,
        }),
        ..MessageSignals::default()
    };
    bundle.mail.upsert_message(&gm1).await.unwrap();

    // Phase 1: incremental sync re-ingests gm1 after UNREAD label removed -> signals MUST survive!
    *phase.lock().unwrap() = 1;
    let batch1 = driver
        .sync_delta(&ctx, batch0.next_checkpoint.as_deref())
        .await
        .unwrap();
    let cursor1 = GmailSyncCursor::parse(batch1.next_checkpoint.as_deref().unwrap()).unwrap();
    assert_eq!(cursor1.history_id, "101");
    let gm1_after = bundle.mail.get_message(gm1_id).await.unwrap().unwrap();
    assert_eq!(
        gm1_after
            .signals
            .verification_code
            .as_ref()
            .map(|v| v.code.as_str()),
        Some("123456")
    );

    // Phase 2: incremental sync deletes all 3 messages -> empty thread MUST be deleted (not orphaned)!
    *phase.lock().unwrap() = 2;
    let batch2 = driver
        .sync_delta(&ctx, batch1.next_checkpoint.as_deref())
        .await
        .unwrap();
    let cursor2 = GmailSyncCursor::parse(batch2.next_checkpoint.as_deref().unwrap()).unwrap();
    assert_eq!(cursor2.history_id, "102");
    assert_eq!(bundle.mail.get_thread(thread_id).await.unwrap(), None);
}
