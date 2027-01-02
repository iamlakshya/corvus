//! Deterministic `corvusd --demo` workspace seeding, ephemeral sandbox directory
//! lifecycle, and operator startup banner formatting.

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration as StdDuration;

use api_http::generate_bearer_token;
use chrono::{DateTime, Duration, Utc};
use core_model::{
    AccountId, AccountStatus, ActorKind, ApprovalRequest, AutoReplySafety, ConnectedAccount,
    Container, ContainerId, ContainerKind, ContentFraming, ContentSegment, ContentSegmentKind,
    CorvusError, DraftId, E2eePolicy, EmailAddress, GuardrailConfig, Keyword, Message, MessageBody,
    MessageCategory, MessageId, MessageSignals, PermissionPreset, PermissionSet, PolicyLayer,
    Principal, PrincipalId, ResourceScope, SendMode, StandardContainerRole, ThreadId,
};
use engine::{
    CorvusEngine, DraftInput, SendMailOutcome, SendOptions, ThreadResolver,
    normalize_thread_subject, store_message_body,
};
use uuid::Uuid;

use crate::CorvusdError;
use crate::config::{CasBackendConfig, CorvusConfig, CorvusRole, McpTransport};

/// Deterministic non-secret 32-byte (64 hex chars) vault master key used strictly
/// inside ephemeral `--demo` sandboxes.
pub const DEMO_VAULT_KEY_HEX: &str =
    "436f7276757344656d6f5661756c744b65793031323334353637383961626364";

/// Ephemeral demo sandbox directory cleaned up automatically when dropped on clean shutdown.
#[derive(Debug)]
pub struct DemoSandboxDir {
    path: PathBuf,
}

impl DemoSandboxDir {
    /// Allocates and creates an isolated temporary directory for `corvusd --demo`.
    pub fn create() -> std::io::Result<Self> {
        let path = std::env::temp_dir().join(format!("corvusd-demo-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    /// Returns the root path of this demo sandbox directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DemoSandboxDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Builds an isolated SQLite + local CAS [`CorvusConfig`] rooted in `demo_dir`
/// with `PermissionPreset::Full` and a deterministic demo vault key.
#[must_use]
pub fn build_demo_config(
    demo_dir: &Path,
    bind_addr: SocketAddr,
    bootstrap_token: Option<String>,
) -> CorvusConfig {
    let db_path = demo_dir.join("demo.db");
    CorvusConfig {
        bind_addr,
        database_url: format!("sqlite://{}?mode=rwc", db_path.display()),
        data_dir: demo_dir.to_path_buf(),
        role: CorvusRole::All,
        cas: CasBackendConfig::Local {
            root: demo_dir.join("blobs"),
        },
        vault_key_id: "demo-k1".to_owned(),
        vault_key_hex: Some(DEMO_VAULT_KEY_HEX.to_owned()),
        vault_key_base64: None,
        vault_key_file: None,
        initial_policy: PolicyLayer::from_preset(PermissionPreset::Full),
        bootstrap_token,
        bootstrap_token_file: None,
        print_bootstrap_token: false,
        worker_interval: StdDuration::from_secs(2),
        mail_sync_interval: crate::worker::DEFAULT_MAIL_SYNC_INTERVAL,
        worker_id: "corvusd-demo-worker".to_owned(),
        cors_allowed_origins: Vec::new(),
        mcp_transport: McpTransport::Http,
        mcp_token: None,
        mcp_token_file: None,
    }
}

/// What [`seed_demo_workspace`] created.
#[derive(Clone)]
pub struct DemoSeedSummary {
    pub account: ConnectedAccount,
    pub inbox_container_id: ContainerId,
    pub sent_container_id: ContainerId,
    pub archive_container_id: ContainerId,
    pub drafts_container_id: ContainerId,
    pub engineering_thread_id: ThreadId,
    pub billing_thread_id: ThreadId,
    pub message_ids: Vec<MessageId>,
    pub triage_bot_principal_id: PrincipalId,
    pub triage_bot_token: String,
    pub pending_draft_id: DraftId,
    pub pending_approval: ApprovalRequest,
}

impl fmt::Debug for DemoSeedSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DemoSeedSummary")
            .field("account_id", &self.account.id)
            .field("primary_email", &self.account.primary_email)
            .field("engineering_thread_id", &self.engineering_thread_id)
            .field("billing_thread_id", &self.billing_thread_id)
            .field("message_count", &self.message_ids.len())
            .field("triage_bot_principal_id", &self.triage_bot_principal_id)
            .field("triage_bot_token", &"[REDACTED]")
            .field("pending_draft_id", &self.pending_draft_id)
            .field("pending_approval_id", &self.pending_approval.id)
            .finish()
    }
}

/// Fills a fresh Corvus instance with sample mail: the account `demo@corvus.local`, 4 messages in
/// 2 threads, and the assistant `demo-triage-bot`, whose reply waits for approval.
pub async fn seed_demo_workspace(
    engine: &CorvusEngine,
    admin: &Principal,
) -> Result<DemoSeedSummary, CorvusdError> {
    let now = Utc::now();
    let storage = engine.storage();

    // -------------------------------------------------------------------------
    // 1. Account + standard containers
    // -------------------------------------------------------------------------
    let account = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Alex Rivera (Demo)".to_owned(),
        primary_email: "demo@corvus.local".to_owned(),
        provider_hint: Some("demo".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        grant_ceiling: PermissionSet::all(),
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    engine
        .scope(admin)
        .accounts()
        .upsert_account(&account)
        .await?;

    let inbox_id = seed_container(
        engine,
        account.id,
        "Inbox",
        "INBOX",
        StandardContainerRole::Inbox,
        3,
        1,
    )
    .await?;
    let sent_id = seed_container(
        engine,
        account.id,
        "Sent",
        "Sent",
        StandardContainerRole::Sent,
        1,
        0,
    )
    .await?;
    let archive_id = seed_container(
        engine,
        account.id,
        "Archive",
        "Archive",
        StandardContainerRole::Archive,
        0,
        0,
    )
    .await?;
    let drafts_id = seed_container(
        engine,
        account.id,
        "Drafts",
        "Drafts",
        StandardContainerRole::Drafts,
        1,
        0,
    )
    .await?;

    // -------------------------------------------------------------------------
    // 2. 4 realistic messages across 2 threads
    // -------------------------------------------------------------------------
    let alex = EmailAddress::with_name("Alex Rivera", "demo@corvus.local");
    let maya = EmailAddress::with_name("Maya Chen", "maya@acme.dev");
    let billing = EmailAddress::with_name("Cloud Hosting Billing", "billing@cloudhost.example");

    let engineering_thread_id = ThreadId::new_v7();
    let msg1 = persist_demo_message(
        engine,
        DemoMessageSpec {
            account_id: account.id,
            thread_id: engineering_thread_id,
            container_id: inbox_id,
            keywords: vec![Keyword::Seen],
            rfc_message_id: "<demo-rollout-1@acme.dev>",
            in_reply_to: &[],
            references: &[],
            subject: "Q4 API rollout timeline",
            from: maya.clone(),
            to: alex.clone(),
            timestamp: now - Duration::hours(4),
            body_markdown: "Hey Alex,\n\nAre we still on track to enable the v2 webhooks gateway for 25% of traffic on Thursday morning? Platform ops wants to lock the canary window today.\n\n— Maya",
            signals: MessageSignals::default(),
        },
    )
    .await?;

    let msg2 = persist_demo_message(
        engine,
        DemoMessageSpec {
            account_id: account.id,
            thread_id: engineering_thread_id,
            container_id: sent_id,
            keywords: vec![Keyword::Seen, Keyword::Answered],
            rfc_message_id: "<demo-rollout-2@corvus.local>",
            in_reply_to: &["<demo-rollout-1@acme.dev>"],
            references: &["<demo-rollout-1@acme.dev>"],
            subject: "Re: Q4 API rollout timeline",
            from: alex.clone(),
            to: maya.clone(),
            timestamp: now - Duration::hours(2),
            body_markdown: "Yes — load tests passed with p99 latency under 18ms. Once the auth middleware refactor finishes review today, we are green for the 10:00 UTC canary window.",
            signals: MessageSignals::default(),
        },
    )
    .await?;

    let msg3 = persist_demo_message(
        engine,
        DemoMessageSpec {
            account_id: account.id,
            thread_id: engineering_thread_id,
            container_id: inbox_id,
            keywords: Vec::new(), // Latest message intentionally unread!
            rfc_message_id: "<demo-rollout-3@acme.dev>",
            in_reply_to: &["<demo-rollout-2@corvus.local>"],
            references: &["<demo-rollout-1@acme.dev>", "<demo-rollout-2@corvus.local>"],
            subject: "Re: Q4 API rollout timeline",
            from: maya.clone(),
            to: alex.clone(),
            timestamp: now - Duration::minutes(25),
            body_markdown: "Awesome, I reserved the 10:00 UTC canary slot. Can you confirm the rollback feature flag name (`webhooks_v2_canary`) and share the on-call escalation contact before EOD?",
            signals: MessageSignals::default(),
        },
    )
    .await?;

    let billing_thread_id = ThreadId::new_v7();
    let billing_signals = MessageSignals {
        category: MessageCategory::TransactionalNotification,
        auto_reply_safety: AutoReplySafety {
            allowed: false,
            block_reasons: vec![
                "automated_sender".to_owned(),
                "transactional_receipt".to_owned(),
            ],
            recommended_reply_target: None,
        },
        ..MessageSignals::default()
    };
    let msg4 = persist_demo_message(
        engine,
        DemoMessageSpec {
            account_id: account.id,
            thread_id: billing_thread_id,
            container_id: inbox_id,
            keywords: vec![Keyword::Seen],
            rfc_message_id: "<demo-inv-4821@cloudhost.example>",
            in_reply_to: &[],
            references: &[],
            subject: "Invoice #4821 — Cloud Hosting",
            from: billing,
            to: alex,
            timestamp: now - Duration::days(1),
            body_markdown: "Thank you for your payment.\n\n- Invoice: #4821\n- Plan: Production Cluster (us-east-1)\n- Amount Paid: $148.00 USD\n- Status: Paid in full\n\nThis is an automated billing receipt; replies to this address are not monitored.",
            signals: billing_signals,
        },
    )
    .await?;

    let eng_msgs = vec![msg1.clone(), msg2.clone(), msg3.clone()];
    let billing_msgs = vec![msg4.clone()];
    let billing_thread =
        ThreadResolver::build_thread_summary(billing_thread_id, account.id, &billing_msgs, &[])
            .ok_or_else(|| {
                CorvusdError::Engine(CorvusError::Internal {
                    detail: "failed to build demo billing thread summary".to_owned(),
                })
            })?;
    storage.mail.upsert_thread(&billing_thread).await?;

    // -------------------------------------------------------------------------
    // 3. Scoped AI triage principal (`demo-triage-bot`) + 1 pending approval draft
    // -------------------------------------------------------------------------
    let (triage_bot_token, triage_bot_hash) = generate_bearer_token();
    let triage_bot = Principal {
        id: PrincipalId::new_v7(),
        name: "demo-triage-bot".to_owned(),
        actor_kind: ActorKind::AiAgent,
        policy: PolicyLayer {
            preset: PermissionPreset::TriageAndDraft,
            allow_extra: PermissionSet::MAIL_SEND,
            forbid: PermissionSet::empty(),
        },
        scope: ResourceScope {
            allowed_accounts: Some(BTreeSet::from([account.id])),
            ..ResourceScope::default()
        },
        send_mode: SendMode::ApprovalQueue,
        e2ee_policy: E2eePolicy::WithholdEncrypted,
        content_framing: ContentFraming::UntrustedSpotlighting,
        guardrails: GuardrailConfig::default(),
        token_hash: triage_bot_hash,
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    storage.accounts.upsert_principal(&triage_bot).await?;

    let triage_mail = engine.scope(&triage_bot).mail(account.id).await?;
    let pending_draft = triage_mail
        .create_draft(DraftInput {
            thread_id: Some(engineering_thread_id),
            in_reply_to_message_id: Some(msg3.id),
            from: Some(EmailAddress::with_name(
                "Alex Rivera (Demo)",
                "demo@corvus.local",
            )),
            to: vec![maya],
            subject: "Re: Q4 API rollout timeline".to_owned(),
            body_markdown: "Confirmed — the rollback flag is `webhooks_v2_canary`, and primary on-call for the 10:00 UTC window is Alex Rivera (`#deployments`).".to_owned(),
            ..DraftInput::default()
        })
        .await?;

    let send_outcome = triage_mail
        .send_draft(
            pending_draft.id,
            SendOptions {
                idempotency_key: Some("demo-approval-draft-1".to_owned()),
                ..SendOptions::default()
            },
        )
        .await?;
    let pending_approval = match send_outcome {
        SendMailOutcome::ApprovalRequired(approval) => approval,
        other => {
            return Err(CorvusdError::Engine(CorvusError::Internal {
                detail: format!("expected ApprovalRequired for demo triage draft, got {other:?}"),
            }));
        }
    };

    let pending_draft_id = pending_draft.id;
    let eng_thread = ThreadResolver::build_thread_summary(
        engineering_thread_id,
        account.id,
        &eng_msgs,
        &[pending_draft],
    )
    .ok_or_else(|| {
        CorvusdError::Engine(CorvusError::Internal {
            detail: "failed to build demo engineering thread summary".to_owned(),
        })
    })?;
    storage.mail.upsert_thread(&eng_thread).await?;

    Ok(DemoSeedSummary {
        account,
        inbox_container_id: inbox_id,
        sent_container_id: sent_id,
        archive_container_id: archive_id,
        drafts_container_id: drafts_id,
        engineering_thread_id,
        billing_thread_id,
        message_ids: vec![msg1.id, msg2.id, msg3.id, msg4.id],
        triage_bot_principal_id: triage_bot.id,
        triage_bot_token,
        pending_draft_id,
        pending_approval,
    })
}

/// Formats the operator-facing startup banner for `corvusd --demo`.
#[must_use]
pub fn format_demo_banner(base_url: &str, admin_token: &str, summary: &DemoSeedSummary) -> String {
    format!(
        "\n====================================================================\n\
         Corvus Demo Sandbox Ready\n\
         ====================================================================\n\
         HTTP API:          {base_url}\n\
         Scalar Docs:       {base_url}/docs\n\
         Guide for Agents:  {base_url}/llms.txt\n\
         Demo Account:      {email} ({account_id})\n\
         \n\
         Admin Token (full):               {admin_token}\n\
         Assistant Token (needs approval): {bot_token}\n\
         \n\
         Try these mailctl commands:\n\
           1. List mail threads:\n\
              CORVUS_URL={base_url} CORVUS_TOKEN={admin_token} mailctl mail list -a {account_id} --threads\n\
           2. Review pending AI triage approval:\n\
              CORVUS_URL={base_url} CORVUS_TOKEN={admin_token} mailctl approvals list\n\
           3. See what the assistant may do:\n\
              CORVUS_URL={base_url} CORVUS_TOKEN={bot_token} mailctl auth whoami\n\
         ====================================================================\n",
        email = summary.account.primary_email,
        account_id = summary.account.id,
        bot_token = summary.triage_bot_token,
    )
}

/// Prints the formatted `corvusd --demo` startup banner to `stderr`.
pub fn print_demo_banner(base_url: &str, admin_token: &str, summary: &DemoSeedSummary) {
    eprint!("{}", format_demo_banner(base_url, admin_token, summary));
}

struct DemoMessageSpec<'a> {
    account_id: AccountId,
    thread_id: ThreadId,
    container_id: ContainerId,
    keywords: Vec<Keyword>,
    rfc_message_id: &'a str,
    in_reply_to: &'a [&'a str],
    references: &'a [&'a str],
    subject: &'a str,
    from: EmailAddress,
    to: EmailAddress,
    timestamp: DateTime<Utc>,
    body_markdown: &'a str,
    signals: MessageSignals,
}

async fn seed_container(
    engine: &CorvusEngine,
    account_id: AccountId,
    name: &str,
    full_path: &str,
    role: StandardContainerRole,
    total_messages: u64,
    unread_messages: u64,
) -> Result<ContainerId, CorvusdError> {
    let id = ContainerId::new_v7();
    let container = Container {
        id,
        account_id,
        parent_id: None,
        name: name.to_owned(),
        full_path: full_path.to_owned(),
        kind: ContainerKind::Folder,
        role: Some(role),
        role_override: None,
        is_exclusive: true,
        is_selectable: true,
        sync_enabled: true,
        visible: true,
        oldest_first: false,
        color: None,
        total_messages,
        unread_messages,
    };
    engine.storage().mail.upsert_container(&container).await?;
    Ok(id)
}

async fn persist_demo_message(
    engine: &CorvusEngine,
    spec: DemoMessageSpec<'_>,
) -> Result<Message, CorvusdError> {
    let storage = engine.storage();
    let (normalized_subject, _) = normalize_thread_subject(Some(spec.subject));
    let snippet = spec
        .body_markdown
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or(spec.subject)
        .chars()
        .take(140)
        .collect::<String>();

    let msg_id = MessageId::new_v7();
    let msg = Message {
        id: msg_id,
        account_id: spec.account_id,
        thread_id: spec.thread_id,
        version: 1,
        container_ids: vec![spec.container_id],
        keywords: spec.keywords,
        rfc_message_id: Some(spec.rfc_message_id.to_owned()),
        in_reply_to: spec.in_reply_to.iter().map(|s| (*s).to_owned()).collect(),
        references: spec.references.iter().map(|s| (*s).to_owned()).collect(),
        subject: Some(spec.subject.to_owned()),
        normalized_subject,
        from: vec![spec.from],
        sender: None,
        to: vec![spec.to],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        sent_at: Some(spec.timestamp),
        received_at: spec.timestamp,
        size_bytes: spec.body_markdown.len() as u64,
        snippet: Some(snippet),
        has_attachments: false,
        signals: spec.signals,
    };
    storage.mail.upsert_message(&msg).await?;

    let body = MessageBody {
        message_id: msg_id,
        latest_markdown: spec.body_markdown.to_owned(),
        latest_text: spec.body_markdown.to_owned(),
        segments: vec![ContentSegment {
            kind: ContentSegmentKind::Reply,
            markdown: spec.body_markdown.to_owned(),
        }],
        sanitized_html: None,
        raw_text: Some(spec.body_markdown.to_owned()),
        clean_fallback_used: false,
        projection_version: 1,
    };
    store_message_body(storage, &msg, &body).await?;

    Ok(msg)
}
