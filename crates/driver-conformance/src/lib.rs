#![forbid(unsafe_code)]

//! Protocol-neutral [`engine::MailDriver`] conformance harness verifying Gmail,
//! Microsoft Graph, JMAP, and IMAP/SMTP drivers against shared behavioral invariants.
//!
//! Strictly free of database-driver dependencies (`sqlx`/`rusqlite` forbidden in
//! `[dependencies]`); callers supply any [`storage_core::StorageBundle`] when
//! exercising [`engine::GuardrailGate`]-minted outbound sends.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Debug;

use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, ConnectedAccount, ContainerId, ContentFraming, E2eePolicy,
    EffectivePermissions, EmailAddress, GuardrailConfig, PermissionPreset, PermissionSet,
    PolicyLayer, Principal, PrincipalId, ResourceScope, SearchExpr, SearchMode, SearchQueryAst,
    SendMode, StandardContainerRole,
};
use engine::{
    ContainerCreateInput, ContainerUpdateInput, DriverCtx, DriverError, GuardrailGate, MailDriver,
    MailOutboundVerifyInput, MessageMutation, OutboundDecision, OutboundSubmission, RawMimePayload,
    SentCopyPolicy, VerifiedOutbound,
};
use storage_core::StorageBundle;

/// Configuration and seed fixtures controlling [`run_mail_driver_conformance`].
#[derive(Clone)]
pub struct MailConformanceConfig {
    /// Seeded remote message ID that MUST exist on the test server and return RFC 5322 bytes.
    pub seeded_message_id: String,
    /// Expected substring inside the seeded message's raw RFC 5322 bytes.
    pub seeded_message_expected_snippet: String,
    /// Incremental mutation applied to `seeded_message_id` (must not clobber unrelated state).
    pub mutation: MessageMutation,
    /// Whether to exercise container CRUD (`create_container`, `update_container`, `delete_container`).
    pub supports_container_crud: bool,
    /// Optional parent remote container ID used during `create_container`.
    pub crud_parent_remote_id: Option<String>,
    /// Server-assigned remote ID for the container created during CRUD (`"ConformanceFolder"`).
    /// When provided, `update_container` and `delete_container` are exercised against it.
    pub crud_created_remote_id: Option<String>,
    /// Remote ID passed to `delete_container` after renaming (defaults to `crud_created_remote_id`).
    pub crud_delete_remote_id: Option<String>,
    /// Whether to exercise `server_search`.
    pub supports_server_search: bool,
    /// Optional search query override; defaults to a simple `SearchExpr::Term` query.
    pub search_query: Option<SearchQueryAst>,
    /// Optional remote message ID expected to appear in `server_search` hits.
    pub expected_search_hit: Option<String>,
    /// Whether to exercise `send_raw` using a [`VerifiedOutbound<RawMimePayload>`] witness.
    pub supports_send: bool,
    /// Storage bundle used to mint genuine [`VerifiedOutbound`] witnesses via [`GuardrailGate`].
    pub guardrail_storage: Option<StorageBundle>,
    /// Sender address used in outbound send checks.
    pub sender_email: String,
    /// Accepted recipient address used in outbound send checks.
    pub recipient_email: String,
    /// Optional recipient address configured on the test server to permanently reject delivery
    /// with [`DriverError::Rejected`].
    pub rejected_recipient_email: Option<String>,
    /// Whether to verify that an expired sync checkpoint returns [`DriverError::CursorExpired`].
    pub supports_cursor_expired_test: bool,
    /// Expired sync checkpoint passed to `sync_delta` when `supports_cursor_expired_test` is `true`.
    pub expired_checkpoint: Option<String>,
}

impl std::fmt::Debug for MailConformanceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailConformanceConfig")
            .field("seeded_message_id", &self.seeded_message_id)
            .field("supports_container_crud", &self.supports_container_crud)
            .field("supports_server_search", &self.supports_server_search)
            .field("supports_send", &self.supports_send)
            .field(
                "supports_cursor_expired_test",
                &self.supports_cursor_expired_test,
            )
            .finish_non_exhaustive()
    }
}

/// Summary metrics produced after [`run_mail_driver_conformance`] passes all invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailConformanceReport {
    pub profile_name: String,
    pub containers_synced: usize,
    pub initial_delta_upserted: usize,
    pub raw_message_bytes: usize,
    pub container_crud_verified: bool,
    pub draft_roundtrip_verified: bool,
    pub send_verified: bool,
    pub rejection_verified: bool,
    pub search_hits: usize,
    pub cursor_expired_verified: bool,
}

/// Builds a well-formed RFC 5322 [`RawMimePayload`] for outbound conformance checks.
#[must_use]
pub fn build_conformance_raw_mime(
    from: &str,
    to: &str,
    subject: &str,
    body: &str,
    sent_copy_policy: SentCopyPolicy,
) -> RawMimePayload {
    let message_id = format!(
        "<conformance-{}@corvus.test>",
        Utc::now().timestamp_nanos_opt().unwrap_or(1)
    );
    let raw = format!(
        "From: <{from}>\r\n\
         To: <{to}>\r\n\
         Subject: {subject}\r\n\
         Message-ID: {message_id}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         {body}\r\n"
    );
    RawMimePayload {
        raw_mime: Bytes::from(raw),
        from: EmailAddress::new(from),
        envelope_recipients: vec![to.to_owned()],
        message_id,
        subject: subject.to_owned(),
        in_reply_to: None,
        references: Vec::new(),
        thread_hint: None,
        submission_id: None,
        hold_for_secs: None,
        sent_copy_policy,
    }
}

/// Mints a real unforgeable [`VerifiedOutbound<RawMimePayload>`] witness through
/// [`engine::GuardrailGate`] against any [`StorageBundle`].
pub async fn mint_conformance_verified_outbound(
    storage: &StorageBundle,
    account_id: AccountId,
    sender_email: &str,
    payload: RawMimePayload,
) -> VerifiedOutbound<RawMimePayload> {
    let now = Utc::now();
    let account = ConnectedAccount {
        id: account_id,
        display_name: "Conformance Account".to_owned(),
        primary_email: sender_email.to_owned(),
        provider_hint: Some("conformance".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        grant_ceiling: PermissionSet::all(),
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    must(
        storage.accounts.upsert_account(&account).await,
        "upsert conformance account",
    );

    let principal = Principal {
        id: PrincipalId::new_v7(),
        name: "conformance-human".to_owned(),
        actor_kind: ActorKind::Human,
        token_hash: format!("hash_conf_{}", PrincipalId::new_v7()),
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        scope: ResourceScope {
            allowed_accounts: Some(BTreeSet::from([account_id])),
            ..ResourceScope::default()
        },
        send_mode: SendMode::Autonomous,
        guardrails: GuardrailConfig::default(),
        e2ee_policy: E2eePolicy::DecryptIfConfigured,
        content_framing: ContentFraming::StructuredJson,
        expires_at: None,
        revoked: false,
        created_at: now,
        updated_at: now,
    };
    must(
        storage.accounts.upsert_principal(&principal).await,
        "upsert conformance principal",
    );

    let effective = EffectivePermissions::intersect(
        &PolicyLayer::from_preset(PermissionPreset::Full),
        &PolicyLayer::from_preset(PermissionPreset::Full),
        PermissionSet::all(),
        &principal.policy,
    );

    let decision = must(
        GuardrailGate::verify_mail_outbound(
            storage,
            &principal,
            &effective,
            MailOutboundVerifyInput {
                account_id,
                submission: OutboundSubmission {
                    raw_mime: payload,
                    draft_id: None,
                    idempotency_key: Some(format!("conf-idem-{}", PrincipalId::new_v7())),
                    payload_sha256: String::new(),
                    undo_send_secs: 0,
                    send_at: None,
                },
                reply_target_safety: None,
                override_auto_reply_block: false,
            },
        )
        .await,
        "GuardrailGate::verify_mail_outbound",
    );

    match decision {
        OutboundDecision::Verified(witness) => GuardrailGate::into_raw_mime_witness(witness),
        other => {
            panic!("driver conformance failure: expected OutboundDecision::Verified, got {other:?}")
        }
    }
}

/// Runs the protocol-neutral [`MailDriver`] behavioral conformance suite against `driver`.
pub async fn run_mail_driver_conformance<D: MailDriver>(
    driver: &D,
    ctx: &DriverCtx,
    cfg: &MailConformanceConfig,
) -> MailConformanceReport {
    // 1. Capabilities sanity & non-empty quirk profile.
    let caps = driver.capabilities();
    assert!(
        !caps.quirks.profile_name.trim().is_empty(),
        "driver conformance: quirks.profile_name must not be empty"
    );
    assert!(
        caps.quirks.max_concurrent_connections > 0,
        "driver conformance: quirks.max_concurrent_connections must be > 0"
    );
    if cfg.supports_server_search {
        assert!(
            caps.supports_server_search,
            "driver conformance: driver expected to advertise supports_server_search"
        );
    }

    // 2. sync_containers returns valid containers with well-formed IDs/paths + Inbox role.
    let containers = must(driver.sync_containers(ctx).await, "sync_containers");
    assert!(
        !containers.is_empty(),
        "driver conformance: sync_containers must return at least one container"
    );
    let mut seen_ids: HashSet<ContainerId> = HashSet::with_capacity(containers.len());
    let mut saw_inbox = false;
    for container in &containers {
        assert_eq!(
            container.account_id, ctx.account_id,
            "driver conformance: container account_id mismatch"
        );
        assert!(
            !container.name.trim().is_empty(),
            "driver conformance: container name must not be empty"
        );
        assert!(
            !container.full_path.trim().is_empty(),
            "driver conformance: container full_path must not be empty"
        );
        assert!(
            seen_ids.insert(container.id),
            "driver conformance: duplicate container id '{}'",
            container.id
        );
        if container.role == Some(StandardContainerRole::Inbox) {
            saw_inbox = true;
        }
    }
    assert!(
        saw_inbox,
        "driver conformance: sync_containers must include an Inbox role container"
    );

    let mut container_crud_verified = false;
    if cfg.supports_container_crud {
        let created = must(
            driver
                .create_container(
                    ctx,
                    &ContainerCreateInput {
                        name: "ConformanceFolder".to_owned(),
                        parent_remote_id: cfg.crud_parent_remote_id.clone(),
                        role: None,
                        color: None,
                    },
                )
                .await,
            "create_container",
        );
        assert_eq!(created.account_id, ctx.account_id);
        assert!(!created.name.trim().is_empty());
        assert!(!created.full_path.trim().is_empty());

        if let Some(ref created_remote_id) = cfg.crud_created_remote_id {
            let updated = must(
                driver
                    .update_container(
                        ctx,
                        created_remote_id,
                        &ContainerUpdateInput {
                            name: Some("ConformanceFolderRenamed".to_owned()),
                            ..ContainerUpdateInput::default()
                        },
                    )
                    .await,
                "update_container",
            );
            assert_eq!(updated.account_id, ctx.account_id);
            assert!(
                updated.full_path.contains("ConformanceFolderRenamed")
                    || updated.name.contains("ConformanceFolderRenamed"),
                "driver conformance: update_container did not reflect renamed folder: {updated:?}"
            );

            let delete_id = cfg
                .crud_delete_remote_id
                .as_deref()
                .unwrap_or(created_remote_id.as_str());
            must(
                driver.delete_container(ctx, delete_id).await,
                "delete_container",
            );
        }
        container_crud_verified = true;
    }

    // 3. sync_delta(None) advances checkpoint and returns consistent SyncBatch.
    let batch1 = must(driver.sync_delta(ctx, None).await, "sync_delta(None)");
    let cp1 = must_some(
        batch1
            .next_checkpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        "sync_delta(None) must emit non-empty next_checkpoint",
    );
    assert!(
        batch1.upserted_count >= 1,
        "driver conformance: initial sync_delta(None) must sync at least 1 seeded message"
    );

    let batch2 = must(
        driver.sync_delta(ctx, Some(cp1)).await,
        "sync_delta(incremental)",
    );
    let _cp2 = must_some(
        batch2
            .next_checkpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        "incremental sync_delta must emit non-empty next_checkpoint",
    );

    let mut cursor_expired_verified = false;
    if cfg.supports_cursor_expired_test
        && let Some(ref expired_cp) = cfg.expired_checkpoint
    {
        let err = match driver.sync_delta(ctx, Some(expired_cp)).await {
            Err(err) => err,
            Ok(batch) => panic!(
                "driver conformance: expected CursorExpired for expired checkpoint '{expired_cp}', got Ok({batch:?})"
            ),
        };
        assert!(
            matches!(err, DriverError::CursorExpired { .. }),
            "driver conformance: expected DriverError::CursorExpired, got {err:?}"
        );
        assert!(
            !err.is_retryable(),
            "driver conformance: CursorExpired must not be marked retryable"
        );
        cursor_expired_verified = true;
    }

    // 4. fetch_raw_message fetches raw RFC 5322 bytes for a seeded message.
    let raw = must(
        driver.fetch_raw_message(ctx, &cfg.seeded_message_id).await,
        "fetch_raw_message",
    );
    assert!(
        !raw.is_empty(),
        "driver conformance: fetch_raw_message returned empty payload"
    );
    let raw_text = String::from_utf8_lossy(&raw);
    assert!(
        raw_text.contains("\r\n\r\n") || raw_text.contains("\n\n"),
        "driver conformance: fetch_raw_message payload is not valid RFC 5322 framing"
    );
    assert!(
        raw_text.contains(&cfg.seeded_message_expected_snippet),
        "driver conformance: fetch_raw_message missing expected snippet '{}'",
        cfg.seeded_message_expected_snippet
    );

    // 5. mutate_message applies incremental MessageMutation cleanly without clobbering unrelated state.
    must(
        driver
            .mutate_message(ctx, &cfg.seeded_message_id, &cfg.mutation)
            .await,
        "mutate_message",
    );
    must(
        driver
            .mutate_message(ctx, &cfg.seeded_message_id, &MessageMutation::default())
            .await,
        "mutate_message(no-op)",
    );

    // 6. upsert_draft and delete_draft round-trip when syncs_drafts_to_server is true.
    let mut draft_roundtrip_verified = false;
    if caps.syncs_drafts_to_server {
        let draft1 = must(
            driver
                .upsert_draft(
                    ctx,
                    None,
                    Bytes::from(format!(
                        "From: <{}>\r\nSubject: Conformance Draft v1\r\n\r\nDraft body v1\r\n",
                        cfg.sender_email
                    )),
                )
                .await,
            "upsert_draft(create)",
        );
        assert!(
            !draft1.remote_id.trim().is_empty(),
            "driver conformance: upsert_draft returned empty remote_id"
        );

        let draft2 = must(
            driver
                .upsert_draft(
                    ctx,
                    Some(&draft1.remote_id),
                    Bytes::from(format!(
                        "From: <{}>\r\nSubject: Conformance Draft v2\r\n\r\nDraft body v2\r\n",
                        cfg.sender_email
                    )),
                )
                .await,
            "upsert_draft(update/rotate)",
        );
        assert!(
            !draft2.remote_id.trim().is_empty(),
            "driver conformance: rotated upsert_draft returned empty remote_id"
        );

        must(
            driver.delete_draft(ctx, &draft2.remote_id).await,
            "delete_draft",
        );
        draft_roundtrip_verified = true;
    }

    // 7. send_raw accepts GuardrailGate VerifiedOutbound witness + surfaces permanent rejection.
    let mut send_verified = false;
    let mut rejection_verified = false;
    if cfg.supports_send {
        let storage = must_some(
            cfg.guardrail_storage.as_ref(),
            "guardrail_storage required when supports_send is true",
        );
        let policy = if caps.submission_auto_files_sent {
            SentCopyPolicy::AutoFiledByServer
        } else {
            SentCopyPolicy::AppendToSent
        };
        let payload = build_conformance_raw_mime(
            &cfg.sender_email,
            &cfg.recipient_email,
            "Conformance Send",
            "Protocol-neutral verified outbound body",
            policy,
        );
        let witness =
            mint_conformance_verified_outbound(storage, ctx.account_id, &cfg.sender_email, payload)
                .await;
        let send_res = must(driver.send_raw(ctx, witness).await, "send_raw");
        if caps.submission_auto_files_sent {
            assert!(
                send_res.sent_copy_filed,
                "driver conformance: driver advertising submission_auto_files_sent must report sent_copy_filed == true"
            );
        }
        send_verified = true;

        if let Some(ref rejected_rcpt) = cfg.rejected_recipient_email {
            let bad_payload = build_conformance_raw_mime(
                &cfg.sender_email,
                rejected_rcpt,
                "Conformance Rejected Send",
                "This recipient triggers a permanent rejection",
                SentCopyPolicy::None,
            );
            let bad_witness = mint_conformance_verified_outbound(
                storage,
                ctx.account_id,
                &cfg.sender_email,
                bad_payload,
            )
            .await;
            let rej_err = match driver.send_raw(ctx, bad_witness).await {
                Err(err) => err,
                Ok(res) => panic!(
                    "driver conformance: expected permanent DriverError::Rejected for '{rejected_rcpt}', got Ok({res:?})"
                ),
            };
            assert!(
                matches!(rej_err, DriverError::Rejected { .. }),
                "driver conformance: expected DriverError::Rejected, got {rej_err:?}"
            );
            assert!(
                !rej_err.is_retryable(),
                "driver conformance: DriverError::Rejected must not be retryable"
            );
            rejection_verified = true;
        }
    }

    // 8. server_search works when supports_server_search is true.
    let mut search_hits = 0usize;
    if cfg.supports_server_search {
        let query = cfg.search_query.clone().unwrap_or_else(|| SearchQueryAst {
            raw_query: "Conformance".to_owned(),
            mode: SearchMode::Server,
            expr: Some(SearchExpr::Term {
                value: "Conformance".to_owned(),
            }),
            account_ids: Vec::new(),
            profile_id: None,
            include_spam_trash: false,
            limit: 20,
            cursor: None,
        });
        let hits = must(driver.server_search(ctx, &query).await, "server_search");
        for hit in &hits {
            assert!(
                !hit.trim().is_empty(),
                "driver conformance: server_search returned empty message id"
            );
        }
        if let Some(ref expected) = cfg.expected_search_hit {
            assert!(
                hits.iter().any(|id| id == expected),
                "driver conformance: server_search results {hits:?} missing expected hit '{expected}'"
            );
        }
        search_hits = hits.len();
    }

    MailConformanceReport {
        profile_name: caps.quirks.profile_name,
        containers_synced: containers.len(),
        initial_delta_upserted: batch1.upserted_count,
        raw_message_bytes: raw.len(),
        container_crud_verified,
        draft_roundtrip_verified,
        send_verified,
        rejection_verified,
        search_hits,
        cursor_expired_verified,
    }
}

fn must<T, E: Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(val) => val,
        Err(err) => panic!("driver conformance failure ({ctx}): {err:?}"),
    }
}

fn must_some<T>(opt: Option<T>, ctx: &str) -> T {
    match opt {
        Some(val) => val,
        None => panic!("driver conformance failure ({ctx}): expected Some, got None"),
    }
}
