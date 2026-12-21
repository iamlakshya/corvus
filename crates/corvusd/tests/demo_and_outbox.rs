//! Integration tests for `corvusd --demo` workspace seeding, CLI flags
//! (`--version`, `--help`, unknown args), ephemeral sandbox cleanup, and
//! `WorkerLoop::tick_once()` end-to-end scheduled send dispatch on real SQLite + CAS.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use api_http::EventBroadcaster;
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use core_model::{
    AccountId, ApprovalStatus, Container, ContainerId, ContainerKind, CorvusError, EmailAddress,
    Keyword, Message, MessageCategory, MessageId, MessageSignals, PermissionPreset,
    StandardContainerRole,
};
use corvusd::{
    CorvusDaemon, CorvusRole, DemoSandboxDir, WorkerLoop, build_demo_config, format_demo_banner,
    seed_demo_workspace,
};
use engine::{
    AccountDrivers, BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DraftUploadResult,
    DriverCtx, DriverError, DriverResult, MailDriver, MailDriverCapabilities, MessageMutation,
    RawMimePayload, ReplyMailRequest, SendMailOutcome, SendMailRequest, SendOptions, SendResult,
    SyncBatch, VerifiedOutbound, hash_bearer_token, normalize_thread_subject,
};
use storage_core::{
    AgentInboxFilter, AgentMailboxFilter, AutomationState, MessageListFilter, ThreadListFilter,
};

use common::{base_config, pick_ephemeral_addr};

const ADMIN_TOKEN: &str = "cvk_demo_and_outbox_admin_token";

#[derive(Default)]
struct MockDriverState {
    sent: Vec<RawMimePayload>,
    appended: Vec<(String, Bytes)>,
}

struct RecordingMockDriver {
    account_id: AccountId,
    state: Arc<Mutex<MockDriverState>>,
}

impl RecordingMockDriver {
    fn new(account_id: AccountId) -> Self {
        Self {
            account_id,
            state: Arc::new(Mutex::new(MockDriverState::default())),
        }
    }

    fn sent_messages(&self) -> Vec<RawMimePayload> {
        self.state.lock().unwrap().sent.clone()
    }

    fn appended_count(&self) -> usize {
        self.state.lock().unwrap().appended.len()
    }
}

#[async_trait]
impl MailDriver for RecordingMockDriver {
    fn capabilities(&self) -> MailDriverCapabilities {
        MailDriverCapabilities::default()
    }

    async fn sync_containers(&self, _ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
        Ok(Vec::new())
    }

    async fn create_container(
        &self,
        _ctx: &DriverCtx,
        input: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        Ok(Container {
            id: ContainerId::new_v7(),
            account_id: self.account_id,
            parent_id: None,
            name: input.name.clone(),
            full_path: input.name.clone(),
            kind: ContainerKind::Folder,
            role: input.role,
            role_override: None,
            is_exclusive: true,
            is_selectable: true,
            sync_enabled: true,
            visible: true,
            oldest_first: false,
            color: input.color.clone(),
            total_messages: 0,
            unread_messages: 0,
        })
    }

    async fn update_container(
        &self,
        _ctx: &DriverCtx,
        remote_id: &str,
        _input: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        Err(DriverError::NotFound {
            resource: "container",
            id: remote_id.to_owned(),
        })
    }

    async fn delete_container(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }

    async fn sync_delta(
        &self,
        _ctx: &DriverCtx,
        _checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        Ok(SyncBatch::default())
    }

    async fn fetch_raw_message(&self, _ctx: &DriverCtx, remote_id: &str) -> DriverResult<Bytes> {
        Err(DriverError::NotFound {
            resource: "message",
            id: remote_id.to_owned(),
        })
    }

    async fn fetch_attachment_stream(
        &self,
        _ctx: &DriverCtx,
        _remote_message_id: &str,
        _part_id: &str,
    ) -> DriverResult<BoxAsyncRead> {
        Ok(Box::pin(tokio::io::empty()))
    }

    async fn mutate_message(
        &self,
        _ctx: &DriverCtx,
        _remote_id: &str,
        _mutation: &MessageMutation,
    ) -> DriverResult<()> {
        Ok(())
    }

    async fn append_raw_message(
        &self,
        _ctx: &DriverCtx,
        remote_container_id: &str,
        raw_mime: Bytes,
        _keywords: &[Keyword],
    ) -> DriverResult<String> {
        let mut st = self.state.lock().unwrap();
        let idx = st.appended.len() + 1;
        st.appended.push((remote_container_id.to_owned(), raw_mime));
        Ok(format!("sent-copy-{idx}"))
    }

    async fn purge_message(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }

    async fn upsert_draft(
        &self,
        _ctx: &DriverCtx,
        _existing_remote_id: Option<&str>,
        _raw_mime: Bytes,
    ) -> DriverResult<DraftUploadResult> {
        Ok(DraftUploadResult {
            remote_id: "remote-draft-1".to_owned(),
            etag_or_modseq: None,
        })
    }

    async fn delete_draft(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }

    async fn send_raw(
        &self,
        _ctx: &DriverCtx,
        outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        let mut st = self.state.lock().unwrap();
        let idx = st.sent.len() + 1;
        st.sent.push(outbound.into_payload());
        Ok(SendResult {
            remote_message_id: Some(format!("remote-msg-{idx}")),
            remote_submission_id: Some(format!("remote-sub-{idx}")),
            held_until: None,
            sent_copy_filed: false,
        })
    }

    async fn cancel_held_send(
        &self,
        _ctx: &DriverCtx,
        _remote_submission_id: &str,
    ) -> DriverResult<bool> {
        Ok(false)
    }

    async fn server_search(
        &self,
        _ctx: &DriverCtx,
        _query: &core_model::SearchQueryAst,
    ) -> DriverResult<Vec<String>> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn seed_demo_workspace_populates_human_and_isolated_agent_planes_and_cleans_up_sandbox() {
    let sandbox_path;
    {
        let sandbox = DemoSandboxDir::create().unwrap();
        sandbox_path = sandbox.path().to_path_buf();
        assert!(sandbox_path.exists());

        let cfg = build_demo_config(
            sandbox.path(),
            pick_ephemeral_addr(),
            Some(ADMIN_TOKEN.to_owned()),
        );
        let daemon = CorvusDaemon::init(cfg).await.unwrap();
        let admin = daemon.bootstrap_admin.as_ref().unwrap().principal.clone();

        let summary = seed_demo_workspace(&daemon.engine, &admin).await.unwrap();

        // Debug representation MUST redact tokens.
        let dbg = format!("{summary:?}");
        assert!(!dbg.contains(&summary.triage_bot_token));
        assert!(!dbg.contains(&summary.agent_swarm_token));
        assert!(dbg.contains("[REDACTED]"));

        // 1. Human Mail Plane: account + 4 containers + 2 threads + 4 messages.
        assert_eq!(summary.account.primary_email, "demo@corvus.local");
        assert_eq!(summary.account.display_name, "Alex Rivera (Demo)");
        assert_eq!(summary.message_ids.len(), 4);

        let admin_ws = daemon.engine.scope(&admin);
        let accounts = admin_ws.accounts().list_accounts(None).await.unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id, summary.account.id);

        let admin_mail = admin_ws.mail(summary.account.id).await.unwrap();
        let containers = daemon
            .engine
            .storage()
            .mail
            .list_containers(summary.account.id)
            .await
            .unwrap();
        assert_eq!(containers.len(), 4);
        for expected_role in [
            StandardContainerRole::Inbox,
            StandardContainerRole::Sent,
            StandardContainerRole::Archive,
            StandardContainerRole::Drafts,
        ] {
            assert!(
                containers
                    .iter()
                    .any(|c| c.effective_role() == Some(expected_role)),
                "missing expected demo container role {expected_role:?}"
            );
        }

        let threads = admin_mail
            .list_threads(ThreadListFilter::default())
            .await
            .unwrap();
        assert_eq!(threads.items.len(), 2);

        let eng_ctx = admin_mail
            .build_thread_context(summary.engineering_thread_id)
            .await
            .unwrap();
        assert_eq!(eng_ctx.subject.as_deref(), Some("Q4 API rollout timeline"));
        assert_eq!(eng_ctx.message_count, 3);
        assert_eq!(eng_ctx.unread_count, 1);

        let billing_msgs = admin_mail
            .list_messages(MessageListFilter {
                thread_id: Some(summary.billing_thread_id),
                ..MessageListFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(billing_msgs.items.len(), 1);
        assert_eq!(
            billing_msgs.items[0].subject.as_deref(),
            Some("Invoice #4821 — Cloud Hosting")
        );
        assert_eq!(
            billing_msgs.items[0].signals.category,
            MessageCategory::TransactionalNotification
        );
        assert!(!billing_msgs.items[0].signals.auto_reply_safety.allowed);

        // 2. Scoped triage bot principal + 1 pending ApprovalRequest draft.
        let triage_principal = daemon
            .engine
            .storage()
            .accounts
            .get_principal_by_token_hash(&hash_bearer_token(&summary.triage_bot_token))
            .await
            .unwrap()
            .expect("triage bot principal persisted");
        assert_eq!(triage_principal.name, "demo-triage-bot");
        assert_eq!(
            triage_principal.policy.preset,
            PermissionPreset::TriageAndDraft
        );
        assert_eq!(
            triage_principal.send_mode,
            core_model::SendMode::ApprovalQueue
        );

        let approvals = admin_ws
            .approvals()
            .list_approvals(Some(ApprovalStatus::Pending), None, 20, None)
            .await
            .unwrap();
        assert_eq!(approvals.items.len(), 1);
        assert_eq!(approvals.items[0].id, summary.pending_approval.id);
        assert_eq!(approvals.items[0].draft_id, Some(summary.pending_draft_id));
        assert_eq!(approvals.items[0].requested_by, triage_principal.id);

        // 3. Isolated Agent Mail Plane (`agent_mail_only`, 3 mailboxes, #deployments, 1 unread handoff).
        let swarm_principal = daemon
            .engine
            .storage()
            .accounts
            .get_principal_by_token_hash(&hash_bearer_token(&summary.agent_swarm_token))
            .await
            .unwrap()
            .expect("agent swarm principal persisted");
        assert_eq!(swarm_principal.name, "demo-agent-swarm");
        assert_eq!(
            swarm_principal.policy.preset,
            PermissionPreset::AgentMailOnly
        );

        // Strictly isolated from human mail plane!
        let swarm_ws = daemon.engine.scope(&swarm_principal);
        let human_err = swarm_ws.accounts().list_accounts(None).await.unwrap_err();
        assert!(matches!(human_err, CorvusError::PolicyDenied { .. }));

        let peers = swarm_ws
            .agent_mail()
            .list_peers(AgentMailboxFilter::default())
            .await
            .unwrap();
        assert_eq!(peers.len(), 3);
        let handles: Vec<&str> = peers.iter().map(|p| p.handle.as_str()).collect();
        assert!(handles.contains(&"planner-1"));
        assert!(handles.contains(&"coder-1"));
        assert!(handles.contains(&"reviewer-1"));

        let channel = swarm_ws
            .agent_mail()
            .get_channel_by_slug("deployments")
            .await
            .unwrap();
        assert_eq!(channel.id, summary.deployments_channel_id);
        assert_eq!(channel.member_mailbox_ids.len(), 3);

        let reviewer_inbox = swarm_ws
            .agent_mail()
            .poll_inbox_with_options(
                summary.reviewer_mailbox_id,
                AgentInboxFilter {
                    unread_only: true,
                    ..AgentInboxFilter::for_mailbox(summary.reviewer_mailbox_id)
                },
                false,
            )
            .await
            .unwrap();
        assert_eq!(reviewer_inbox.len(), 1);
        assert_eq!(reviewer_inbox[0].message.id, summary.handoff_message_id);
        assert_eq!(reviewer_inbox[0].delivery.id, summary.handoff_delivery_id);
        assert_eq!(
            reviewer_inbox[0].message.subject.as_deref(),
            Some("Auth middleware refactor ready for review")
        );
        assert!(reviewer_inbox[0].message.requires_ack);
        assert_eq!(reviewer_inbox[0].message.sender_handle, "coder-1");

        // 4. Startup banner includes URL, /docs, /llms.txt, both tokens, and 4 mailctl commands.
        let banner = format_demo_banner("http://127.0.0.1:8080", ADMIN_TOKEN, &summary);
        assert!(banner.contains("http://127.0.0.1:8080/docs"));
        assert!(banner.contains("http://127.0.0.1:8080/llms.txt"));
        assert!(banner.contains(ADMIN_TOKEN));
        assert!(banner.contains(&summary.agent_swarm_token));
        assert!(banner.contains("mailctl mail list"));
        assert!(banner.contains("mailctl approvals list"));
        assert!(banner.contains("mailctl agent peers"));
        assert!(banner.contains("mailctl agent inbox"));

        drop(daemon);
    }

    // Ephemeral sandbox directory MUST be cleaned up once `DemoSandboxDir` drops.
    assert!(
        !sandbox_path.exists(),
        "demo sandbox directory '{}' was not cleaned up on drop",
        sandbox_path.display()
    );
}

#[tokio::test]
async fn worker_loop_tick_dispatches_due_scheduled_send_and_cancels_on_reply_on_sqlite() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = base_config(
        tmp.path(),
        CorvusRole::Worker,
        pick_ephemeral_addr(),
        ADMIN_TOKEN,
        "outbox-worker-e2e",
    );
    let daemon = CorvusDaemon::init(cfg).await.unwrap();
    let admin = daemon.bootstrap_admin.as_ref().unwrap().principal.clone();
    let summary = seed_demo_workspace(&daemon.engine, &admin).await.unwrap();

    // Register recording mail driver for the demo account.
    let driver = Arc::new(RecordingMockDriver::new(summary.account.id));
    daemon.engine.drivers().register_account(
        summary.account.id,
        AccountDrivers {
            mail: Some(Arc::clone(&driver) as Arc<dyn MailDriver>),
            ..AccountDrivers::default()
        },
    );

    let admin_mail = daemon
        .engine
        .scope(&admin)
        .mail(summary.account.id)
        .await
        .unwrap();

    // 1. Schedule a send with undo delay, then backdate run_at into the past so tick_once dispatches it.
    let SendMailOutcome::Scheduled {
        automation_id: due_id,
        message_id: due_msg_id,
        ..
    } = admin_mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("maya@acme.dev")],
            subject: "Worker E2E Scheduled Send".to_owned(),
            body_markdown: "Dispatched by WorkerLoop::tick_once on real SQLite + CAS!".to_owned(),
            options: SendOptions {
                undo_send_secs: Some(30),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected Scheduled");
    };

    let mut due_job = daemon
        .engine
        .storage()
        .workflows
        .get_automation(&due_id)
        .await
        .unwrap()
        .unwrap();
    due_job.run_at = Utc::now() - ChronoDuration::seconds(5);
    daemon
        .engine
        .storage()
        .workflows
        .enqueue_automation(&due_job)
        .await
        .unwrap();

    // 2. Schedule a reply-aware send on the engineering thread, then insert a fresh human reply!
    let latest_eng_msg_id = summary.message_ids[2];
    let SendMailOutcome::Scheduled {
        automation_id: reply_cancel_id,
        ..
    } = admin_mail
        .reply_to_message(
            latest_eng_msg_id,
            ReplyMailRequest {
                body_markdown: "Checking in unless Maya replies first.".to_owned(),
                options: SendOptions {
                    undo_send_secs: Some(45),
                    cancel_if_replied: true,
                    ..SendOptions::default()
                },
                ..ReplyMailRequest::default()
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Scheduled");
    };

    let reply_ts = Utc::now() + ChronoDuration::seconds(2);
    let (norm_subj, _) = normalize_thread_subject(Some("Re: Q4 API rollout timeline"));
    let incoming_reply = Message {
        id: MessageId::new_v7(),
        account_id: summary.account.id,
        thread_id: summary.engineering_thread_id,
        version: 1,
        container_ids: vec![summary.inbox_container_id],
        keywords: Vec::new(),
        rfc_message_id: Some("<demo-rollout-4@acme.dev>".to_owned()),
        in_reply_to: vec!["<demo-rollout-3@acme.dev>".to_owned()],
        references: vec![
            "<demo-rollout-1@acme.dev>".to_owned(),
            "<demo-rollout-2@corvus.local>".to_owned(),
            "<demo-rollout-3@acme.dev>".to_owned(),
        ],
        subject: Some("Re: Q4 API rollout timeline".to_owned()),
        normalized_subject: norm_subj,
        from: vec![EmailAddress::with_name("Maya Chen", "maya@acme.dev")],
        sender: None,
        to: vec![EmailAddress::with_name("Alex Rivera", "demo@corvus.local")],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        sent_at: Some(reply_ts),
        received_at: reply_ts,
        size_bytes: 128,
        snippet: Some("Never mind, ops already confirmed the flag name!".to_owned()),
        has_attachments: false,
        signals: MessageSignals::default(),
    };
    daemon
        .engine
        .storage()
        .mail
        .upsert_message(&incoming_reply)
        .await
        .unwrap();

    let mut cancel_job = daemon
        .engine
        .storage()
        .workflows
        .get_automation(&reply_cancel_id)
        .await
        .unwrap()
        .unwrap();
    cancel_job.run_at = Utc::now() - ChronoDuration::seconds(3);
    daemon
        .engine
        .storage()
        .workflows
        .enqueue_automation(&cancel_job)
        .await
        .unwrap();

    // Run one full WorkerLoop tick!
    let worker = WorkerLoop::new(
        daemon.engine.clone(),
        Arc::new(EventBroadcaster::default()),
        "outbox-worker-e2e",
        Duration::from_secs(60),
    );
    let report = worker.tick_once().await;
    assert_eq!(report.scheduled_sends_dispatched, 1);
    assert_eq!(report.scheduled_sends_cancelled_on_reply, 1);
    assert_eq!(report.scheduled_sends_maybe_sent, 0);
    assert_eq!(report.scheduled_sends_retried, 0);
    assert_eq!(report.scheduled_sends_failed, 0);

    let sent = driver.sent_messages();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].message_id, due_msg_id);
    assert_eq!(driver.appended_count(), 1);

    let completed = daemon
        .engine
        .storage()
        .workflows
        .get_automation(&due_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(completed.state, AutomationState::Completed);

    let cancelled = daemon
        .engine
        .storage()
        .workflows
        .get_automation(&reply_cancel_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cancelled.state, AutomationState::Cancelled);

    let events = daemon
        .engine
        .storage()
        .outbox
        .list_events_after(0, 200)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.event_type == "message.sent" && e.resource_id == due_msg_id)
    );
    assert!(
        events.iter().any(
            |e| e.event_type == "outbox.cancelled_on_reply" && e.resource_id == reply_cancel_id
        )
    );
}

#[test]
fn corvusd_binary_supports_version_help_and_rejects_unknown_flags() {
    let bin = env!("CARGO_BIN_EXE_corvusd");

    let version_out = Command::new(bin).arg("--version").output().unwrap();
    assert!(version_out.status.success());
    let version_stdout = String::from_utf8_lossy(&version_out.stdout);
    assert!(
        version_stdout.starts_with("corvusd "),
        "unexpected --version output: {version_stdout:?}"
    );

    let short_version = Command::new(bin).arg("-V").output().unwrap();
    assert!(short_version.status.success());
    assert_eq!(short_version.stdout, version_out.stdout);

    let help_out = Command::new(bin).arg("--help").output().unwrap();
    assert!(help_out.status.success());
    let help_stdout = String::from_utf8_lossy(&help_out.stdout);
    assert!(help_stdout.contains("--demo"));
    assert!(help_stdout.contains("--version"));
    assert!(help_stdout.contains("CORVUS_BIND_ADDR"));
    assert!(help_stdout.contains("DATABASE_URL"));

    let bad_out = Command::new(bin).arg("--not-a-flag").output().unwrap();
    assert_eq!(bad_out.status.code(), Some(2));
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(bad_stderr.contains("unknown argument"));
}

#[cfg(unix)]
#[tokio::test]
async fn corvusd_demo_flag_serves_seeded_http_api_and_shuts_down_cleanly() {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, BufReader};

    let addr = pick_ephemeral_addr();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_corvusd"))
        .arg("--demo")
        .env("CORVUS_BIND_ADDR", addr.to_string())
        .env("CORVUS_BOOTSTRAP_TOKEN", ADMIN_TOKEN)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr).lines();
    let mut agent_token: Option<String> = None;
    let mut saw_banner = false;

    let banner_fut = async {
        while let Ok(Some(line)) = reader.next_line().await {
            if line.contains("Corvus Demo Sandbox Ready") {
                saw_banner = true;
            }
            if let Some(rest) = line.strip_prefix("Agent Token (agent_mail_only):") {
                agent_token = Some(rest.trim().to_owned());
            }
            if saw_banner && agent_token.is_some() && line.contains("mailctl agent inbox") {
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), banner_fut)
        .await
        .expect("timed out waiting for corvusd --demo startup banner");
    let agent_token = agent_token.expect("demo banner must print agent_mail_only token");

    common::wait_for_tcp_ready(addr).await;
    let base_url = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Unauthenticated docs & discovery endpoints respond 200 OK.
    let llms = client
        .get(format!("{base_url}/llms.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(llms.status(), reqwest::StatusCode::OK);

    let docs = client.get(format!("{base_url}/docs")).send().await.unwrap();
    assert_eq!(docs.status(), reqwest::StatusCode::OK);

    // Admin token sees the seeded demo@corvus.local account and 1 pending approval.
    let (acc_status, accounts) =
        common::get_json(&client, &format!("{base_url}/v1/accounts"), ADMIN_TOKEN).await;
    assert_eq!(acc_status, reqwest::StatusCode::OK);
    let acc_list = accounts["items"]
        .as_array()
        .or_else(|| accounts.as_array())
        .expect("accounts list");
    assert_eq!(acc_list.len(), 1);
    assert_eq!(acc_list[0]["primary_email"], "demo@corvus.local");

    let (apr_status, approvals) = common::get_json(
        &client,
        &format!("{base_url}/v1/approvals?status=pending"),
        ADMIN_TOKEN,
    )
    .await;
    assert_eq!(apr_status, reqwest::StatusCode::OK);
    assert_eq!(approvals["items"].as_array().unwrap().len(), 1);

    // Agent token sees 3 swarm mailboxes and is blocked from human accounts.
    let (peers_status, peers) = common::get_json(
        &client,
        &format!("{base_url}/v1/agent-mail/mailboxes"),
        &agent_token,
    )
    .await;
    assert_eq!(peers_status, reqwest::StatusCode::OK);
    let peer_items = peers["items"]
        .as_array()
        .or_else(|| peers.as_array())
        .expect("peers list");
    assert_eq!(peer_items.len(), 3);

    let (blocked_status, _) =
        common::get_json(&client, &format!("{base_url}/v1/accounts"), &agent_token).await;
    assert_eq!(blocked_status, reqwest::StatusCode::FORBIDDEN);

    // Send SIGTERM for clean shutdown and verify exit status 0.
    let pid = child.id().expect("child pid");
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(kill_status.success());

    let exit = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("corvusd --demo did not exit cleanly on SIGTERM")
        .unwrap();
    assert!(exit.success(), "expected clean exit 0, got {exit}");
}
