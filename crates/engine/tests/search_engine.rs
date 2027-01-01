#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{Duration, TimeZone, Utc};
use core_model::{
    AccountId, AccountStatus, ActorKind, AttachmentAvailability, AttachmentId, AttachmentLocation,
    AttachmentMeta, ConnectedAccount, ContainerKind, ContentSegment, ContentSegmentKind,
    CorvusError, EmailAddress, Keyword, MessageBody, PermissionPreset, PermissionSet, PolicyLayer,
    PolicyLayerKind, SearchExpr, SearchFilterField, SendMode, StandardContainerRole, ThreadId,
};
use engine::search::MAX_DEPTH;
use engine::{
    CreateSavedSearchInput, DiagnosticSeverity, HashDeterministicEmbedder, MailDriverCapabilities,
    RichFilterField, RichSearchExpr, RunSavedSearchOptions, SearchMode, SearchRequest,
    parse_byte_size, parse_search_query, parse_search_query_at, store_message_body,
};
use storage_core::{LocatorKind, LocatorRecord};

use common::{build_harness, make_message, make_principal, seed_container};

#[test]
fn parser_handles_gmail_booleans_quotes_negations_and_all_operators() {
    let now = Utc.with_ymd_and_hms(2025, 6, 15, 12, 0, 0).unwrap();
    let raw = r#"from:alice@example.com to:"Bob Smith" cc:carol@example.com bcc:secret@example.com subject:"quarterly report" "exact phrase" has:attachment has:star is:unread is:read is:flagged is:important in:inbox label:finance folder:Archive after:2025-01-10 before:2025-06-01T08:30:00Z older_than:7d newer_than:2m larger:10K smaller:5M filename:"Q4 budget.pdf" rfc822msgid:<msg-123@example.com> msgid:<msg-456@example.com> (alpha OR beta) -spam NOT "noise word""#;

    let parsed = parse_search_query_at(raw, now);
    assert!(
        parsed.diagnostics.is_empty(),
        "expected zero diagnostics, got {:?}",
        parsed.diagnostics
    );

    let RichSearchExpr::And { children } = parsed.rich_expr.as_ref().unwrap() else {
        panic!("expected top-level And, got {:?}", parsed.rich_expr);
    };
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::From,
        value: "alice@example.com".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::To,
        value: "Bob Smith".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::Cc,
        value: "carol@example.com".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::Bcc,
        value: "secret@example.com".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::Subject,
        value: "quarterly report".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Phrase {
        value: "exact phrase".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::HasAttachment,
        value: "true".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::IsStarred,
        value: "true".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::IsUnread,
        value: "true".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::IsUnread,
        value: "false".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::IsImportant,
        value: "true".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::After,
        value: "2025-01-10T00:00:00Z".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::Before,
        value: "2025-06-01T08:30:00Z".to_owned(),
    }));
    // older_than:7d => Before(2025-06-08T12:00:00Z), newer_than:2m => After(2025-04-15T12:00:00Z)
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::Before,
        value: "2025-06-08T12:00:00Z".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::After,
        value: "2025-04-15T12:00:00Z".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::LargerThan,
        value: "10240".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::SmallerThan,
        value: "5242880".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::Filename,
        value: "Q4 budget.pdf".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Filter {
        field: RichFilterField::RfcMessageId,
        value: "msg-123@example.com".to_owned(),
    }));
    assert!(children.contains(&RichSearchExpr::Or {
        children: vec![
            RichSearchExpr::Term {
                value: "alpha".to_owned(),
            },
            RichSearchExpr::Term {
                value: "beta".to_owned(),
            },
        ],
    }));
    assert!(children.contains(&RichSearchExpr::Not {
        child: Box::new(RichSearchExpr::Term {
            value: "spam".to_owned(),
        }),
    }));
    assert!(children.contains(&RichSearchExpr::Not {
        child: Box::new(RichSearchExpr::Phrase {
            value: "noise word".to_owned(),
        }),
    }));

    // Check 1G and 1y relative duration parsing
    assert_eq!(parse_byte_size("1G"), Some(1024 * 1024 * 1024));
    assert_eq!(parse_byte_size("1.5M"), Some(1_572_864));
    let yearly = parse_search_query_at("older_than:1y", now);
    assert_eq!(
        yearly.rich_expr,
        Some(RichSearchExpr::Filter {
            field: RichFilterField::Before,
            value: "2024-06-15T12:00:00Z".to_owned(),
        })
    );
}

#[test]
fn parser_recovers_gracefully_from_malformed_syntax_and_enforces_depth_limit() {
    // Unclosed quote
    let unclosed_q = parse_search_query(r#"from:alice "quarterly report"#);
    assert!(
        unclosed_q
            .diagnostics
            .iter()
            .any(|d| d.code == "search.unclosed_quote")
    );
    assert!(unclosed_q.expr.is_some());

    // Unbalanced parens (both missing ')' and stray ')')
    let unclosed_p = parse_search_query("(from:alice OR from:bob");
    assert!(
        unclosed_p
            .diagnostics
            .iter()
            .any(|d| d.code == "search.unclosed_paren")
    );
    assert!(matches!(unclosed_p.expr, Some(SearchExpr::Or { .. })));

    let stray_p = parse_search_query("from:alice) report");
    assert!(
        stray_p
            .diagnostics
            .iter()
            .any(|d| d.code == "search.unexpected_closing_paren")
    );
    assert!(matches!(stray_p.expr, Some(SearchExpr::And { .. })));

    // Invalid date, duration, size, missing value
    let bad_ops = parse_search_query("after:not-a-date older_than:99z larger:-5M from: report");
    let codes: Vec<&str> = bad_ops
        .diagnostics
        .iter()
        .map(|d| d.code.as_str())
        .collect();
    assert!(codes.contains(&"search.invalid_date"));
    assert!(codes.contains(&"search.invalid_duration"));
    assert!(codes.contains(&"search.invalid_size"));
    assert!(codes.contains(&"search.missing_operator_value"));
    assert_eq!(
        bad_ops.expr,
        Some(SearchExpr::Term {
            value: "report".to_owned()
        })
    );

    // Recursion depth DoS guard: > MAX_DEPTH nested parens and chained negations
    let deep_parens = format!(
        "{}budget{}",
        "(".repeat(MAX_DEPTH + 20),
        ")".repeat(MAX_DEPTH + 20)
    );
    let deep_res = parse_search_query(&deep_parens);
    assert!(deep_res.diagnostics.iter().any(|d| {
        d.code == "search.max_depth_exceeded" && d.severity == DiagnosticSeverity::Error
    }));

    let deep_neg = format!("{}budget", "-".repeat(MAX_DEPTH + 20));
    let neg_res = parse_search_query(&deep_neg);
    assert!(neg_res.diagnostics.iter().any(|d| {
        d.code == "search.max_depth_exceeded" && d.severity == DiagnosticSeverity::Error
    }));

    // Lowercase "and"/"or"/"not" and colons in URLs/timestamps stay plain terms
    let plain = parse_search_query("meeting at 10:30 https://corvus.dev bread and butter");
    assert!(plain.diagnostics.is_empty());
    let Some(SearchExpr::And { children }) = plain.expr else {
        panic!("expected And of plain terms");
    };
    assert!(children.contains(&SearchExpr::Term {
        value: "10:30".to_owned()
    }));
    assert!(children.contains(&SearchExpr::Term {
        value: "https://corvus.dev".to_owned()
    }));
    assert!(children.contains(&SearchExpr::Term {
        value: "and".to_owned()
    }));
}

#[tokio::test]
async fn hybrid_rrf_search_and_graceful_lexical_degradation() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p = make_principal(
        "alice",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );

    let now = Utc::now();
    let tid = ThreadId::new_v7();
    let m1 = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "finance@corp.com",
        "Q4 Quarterly Financial Forecast",
        Some("<q4-fin@corp.com>"),
        vec![],
        vec![],
        now - Duration::hours(2),
    );
    let mut m2 = make_message(
        h.account.id,
        ThreadId::new_v7(),
        vec![h.inbox_id],
        "ops@corp.com",
        "Quarterly budget forecast and revenue projection",
        Some("<q4-ops@corp.com>"),
        vec![],
        vec![],
        now - Duration::hours(1),
    );
    m2.has_attachments = true;

    let m3 = make_message(
        h.account.id,
        ThreadId::new_v7(),
        vec![h.inbox_id],
        "events@corp.com",
        "Office picnic menu",
        Some("<picnic@corp.com>"),
        vec![],
        vec![],
        now - Duration::hours(3),
    );

    for (msg, body_text) in [
        (
            &m1,
            "Please review the Q4 quarterly financial forecast spreadsheet before Friday.",
        ),
        (
            &m2,
            "Attached is the quarterly revenue projection and departmental budget summary.",
        ),
        (
            &m3,
            "Sandwiches, lemonade, and lawn games in the courtyard.",
        ),
    ] {
        h.engine.storage().mail.upsert_message(msg).await.unwrap();
        h.engine
            .storage()
            .mail
            .upsert_message_body(&MessageBody {
                message_id: msg.id,
                latest_markdown: body_text.to_owned(),
                latest_text: body_text.to_owned(),
                segments: vec![ContentSegment {
                    kind: ContentSegmentKind::Reply,
                    markdown: body_text.to_owned(),
                }],
                sanitized_html: None,
                raw_text: Some(body_text.to_owned()),
                clean_fallback_used: false,
                projection_version: 1,
            })
            .await
            .unwrap();
    }

    // 1. Without EmbeddingProvider -> Hybrid degrades gracefully to Lexical
    let ws = h.engine.scope(&p);
    let idx1 = ws
        .search()
        .index_message(h.account.id, m1.id)
        .await
        .unwrap();
    assert!(idx1.lexical_indexed);
    assert!(!idx1.embedding_indexed);
    ws.search()
        .index_message(h.account.id, m2.id)
        .await
        .unwrap();
    ws.search()
        .index_message(h.account.id, m3.id)
        .await
        .unwrap();

    let degraded = ws
        .search()
        .search(SearchRequest {
            query: "quarterly forecast".to_owned(),
            mode: SearchMode::Hybrid,
            ..SearchRequest::default()
        })
        .await
        .unwrap();
    assert!(degraded.degraded_to_lexical);
    assert_eq!(degraded.mode_requested, SearchMode::Hybrid);
    assert_eq!(degraded.mode_executed, SearchMode::Lexical);
    assert_eq!(degraded.hits.len(), 2);
    assert!(degraded.hits[0].highlights.iter().any(|h| h == "quarterly"));
    assert!(!degraded.hits[0].snippet.is_empty());

    // Semantic mode without provider returns explicit validation error
    let sem_err = ws
        .search()
        .search(SearchRequest {
            query: "financial forecast".to_owned(),
            mode: SearchMode::Semantic,
            ..SearchRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        sem_err,
        CorvusError::Validation { ref code, .. } if code == "search.embedding_provider_unavailable"
    ));

    // 2. Attach HashDeterministicEmbedder -> re-index -> true Hybrid BM25 + Vector RRF!
    let embedder = Arc::new(HashDeterministicEmbedder::new(128).unwrap());
    h.engine.set_embedding_provider(Some(embedder));

    for mid in [m1.id, m2.id, m3.id] {
        let out = ws.search().index_message(h.account.id, mid).await.unwrap();
        assert!(out.lexical_indexed);
        assert!(out.embedding_indexed);
        assert_eq!(
            out.embedding_model_id.as_deref(),
            Some("corvus-hash-trigram-v1")
        );
    }

    let hybrid = ws
        .search()
        .search(SearchRequest {
            query: "quarterly forecast".to_owned(),
            mode: SearchMode::Hybrid,
            ..SearchRequest::default()
        })
        .await
        .unwrap();
    assert!(!hybrid.degraded_to_lexical);
    assert_eq!(hybrid.mode_executed, SearchMode::Hybrid);
    assert!(hybrid.hits.len() >= 2);
    assert!(hybrid.hits[0].lexical_rank.is_some());
    assert!(hybrid.hits[0].semantic_rank.is_some());

    // Semantic search with structured filter (`has:attachment`) keeps only m2!
    let semantic_filtered = ws
        .search()
        .search(SearchRequest {
            query: "budget projection has:attachment".to_owned(),
            mode: SearchMode::Semantic,
            ..SearchRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(semantic_filtered.hits.len(), 1);
    assert_eq!(semantic_filtered.hits[0].message_id, m2.id);
}

#[tokio::test]
async fn strict_container_scope_spam_trash_and_remote_post_filtering() {
    let h = build_harness(MailDriverCapabilities {
        supports_server_search: true,
        ..MailDriverCapabilities::default()
    })
    .await;

    let secret_id = seed_container(
        &h.engine,
        h.account.id,
        "Executive Secret",
        "Executive Secret",
        ContainerKind::Folder,
        None,
    )
    .await;

    let now = Utc::now();
    // Normal visible message
    let visible_msg = make_message(
        h.account.id,
        ThreadId::new_v7(),
        vec![h.all_mail_id, h.inbox_id],
        "alice@corp.com",
        "Project Helios roadmap",
        Some("<helios-1@corp.com>"),
        vec![],
        vec![],
        now,
    );
    // Message in BOTH inbox AND denied secret folder (plus virtual All Mail) -> MUST NOT LEAK!
    let leaked_msg = make_message(
        h.account.id,
        ThreadId::new_v7(),
        vec![h.all_mail_id, h.inbox_id, secret_id],
        "alice@corp.com",
        "Project Helios confidential acquisition",
        Some("<helios-secret@corp.com>"),
        vec![],
        vec![],
        now,
    );
    // Message in Trash -> excluded unless include_spam_trash=true AND permitted!
    let trash_msg = make_message(
        h.account.id,
        ThreadId::new_v7(),
        vec![h.trash_id],
        "alice@corp.com",
        "Project Helios discarded draft",
        Some("<helios-trash@corp.com>"),
        vec![],
        vec![],
        now,
    );
    // Message with attachment for remote post-filter test
    let mut att_msg = make_message(
        h.account.id,
        ThreadId::new_v7(),
        vec![h.inbox_id],
        "alice@corp.com",
        "Project Helios spec",
        Some("<helios-spec@corp.com>"),
        vec![],
        vec![],
        now,
    );
    att_msg.has_attachments = true;
    att_msg.bcc = vec![EmailAddress::new("shadow@corp.com")];

    let embedder = Arc::new(HashDeterministicEmbedder::new(64).unwrap());
    h.engine.set_embedding_provider(Some(embedder));

    let admin = make_principal(
        "admin",
        ActorKind::Human,
        PermissionPreset::Full,
        SendMode::Autonomous,
    );
    let admin_ws = h.engine.scope(&admin);

    for (idx, msg) in [&visible_msg, &leaked_msg, &trash_msg, &att_msg]
        .iter()
        .enumerate()
    {
        h.engine.storage().mail.upsert_message(msg).await.unwrap();
        h.engine
            .storage()
            .mail
            .upsert_locator(&LocatorRecord {
                account_id: h.account.id,
                kind: LocatorKind::Message,
                entity_id: msg.id.to_string(),
                remote_id: format!("rem-{idx}"),
                secondary_key: None,
                etag_or_modseq: None,
                updated_at: now,
            })
            .await
            .unwrap();
        admin_ws
            .search()
            .index_message(h.account.id, msg.id)
            .await
            .unwrap();
    }
    h.engine
        .storage()
        .mail
        .upsert_attachment_meta(&AttachmentMeta {
            id: AttachmentId::new_v7(),
            message_id: Some(att_msg.id),
            draft_id: None,
            account_id: h.account.id,
            blob_sha256: None,
            filename: Some("helios-architecture.pdf".to_owned()),
            mime_type: "application/pdf".to_owned(),
            size_bytes: 4096,
            disposition: "attachment".to_owned(),
            content_id: None,
            location: AttachmentLocation::StandaloneAttachment,
            is_likely_decorative: false,
            availability: AttachmentAvailability::Stored,
        })
        .await
        .unwrap();

    // Scoped agent: allowed Inbox + Trash, explicitly denies secret_id
    let mut scoped_agent = make_principal(
        "agent",
        ActorKind::AiAgent,
        PermissionPreset::ReadOnly,
        SendMode::Disabled,
    );
    scoped_agent.scope.allowed_containers = Some(BTreeSet::from([h.inbox_id, h.trash_id]));
    scoped_agent.scope.denied_containers = BTreeSet::from([secret_id]);

    let agent_ws = h.engine.scope(&scoped_agent);

    // Hybrid & Lexical & Semantic: NEVER return leaked_msg or trash_msg by default!
    for mode in [
        SearchMode::Lexical,
        SearchMode::Semantic,
        SearchMode::Hybrid,
    ] {
        let res = agent_ws
            .search()
            .search(SearchRequest {
                query: "Helios".to_owned(),
                mode,
                ..SearchRequest::default()
            })
            .await
            .unwrap();
        let ids: Vec<_> = res.hits.iter().map(|hit| hit.message_id).collect();
        assert!(ids.contains(&visible_msg.id), "mode={mode:?}");
        assert!(ids.contains(&att_msg.id), "mode={mode:?}");
        assert!(
            !ids.contains(&leaked_msg.id),
            "denied container leaked in {mode:?}!"
        );
        assert!(
            !ids.contains(&trash_msg.id),
            "trash leaked when include_spam_trash=false in {mode:?}!"
        );
    }

    // Explicitly requesting include_spam_trash=true exposes trash_msg (permitted), STILL hides secret!
    let with_trash = agent_ws
        .search()
        .search(SearchRequest {
            query: "Helios".to_owned(),
            mode: SearchMode::Lexical,
            include_spam_trash: true,
            ..SearchRequest::default()
        })
        .await
        .unwrap();
    let trash_ids: Vec<_> = with_trash.hits.iter().map(|hit| hit.message_id).collect();
    assert!(trash_ids.contains(&trash_msg.id));
    assert!(!trash_ids.contains(&leaked_msg.id));

    // If Trash is denied in ResourceScope, even include_spam_trash=true MUST NOT return trash_msg!
    scoped_agent.scope.denied_containers.insert(h.trash_id);
    let trash_denied_ws = h.engine.scope(&scoped_agent);
    let denied_trash_res = trash_denied_ws
        .search()
        .search(SearchRequest {
            query: "Helios".to_owned(),
            mode: SearchMode::Lexical,
            include_spam_trash: true,
            ..SearchRequest::default()
        })
        .await
        .unwrap();
    assert!(
        !denied_trash_res
            .hits
            .iter()
            .any(|hit| hit.message_id == trash_msg.id)
    );

    // Remote search: driver returns over-approximated superset of all 4 remote IDs,
    // and local post-filter verifies both container scope AND `bcc:` + `filename:`!
    h.driver.seed_server_search_results(vec![
        "rem-0".to_owned(),
        "rem-1".to_owned(),
        "rem-2".to_owned(),
        "rem-3".to_owned(),
    ]);

    let remote_res = agent_ws
        .search()
        .search(SearchRequest {
            query: "Helios bcc:shadow@corp.com filename:architecture.pdf".to_owned(),
            mode: SearchMode::Remote,
            ..SearchRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(remote_res.mode_executed, SearchMode::Remote);
    assert_eq!(remote_res.hits.len(), 1);
    assert_eq!(remote_res.hits[0].message_id, att_msg.id);
    assert!(remote_res.hits[0].matched_remotely);
    assert_eq!(h.driver.recorded_server_searches().len(), 1);

    // Contradiction (`is:unread is:read`) compiles to ServerQueryPlan::Nothing and SKIPS driver call!
    let contradiction_res = agent_ws
        .search()
        .search(SearchRequest {
            query: "is:unread is:read".to_owned(),
            mode: SearchMode::Remote,
            ..SearchRequest::default()
        })
        .await
        .unwrap();
    assert!(contradiction_res.hits.is_empty());
    assert_eq!(
        h.driver.recorded_server_searches().len(),
        1,
        "Nothing plan must skip remote driver round-trip"
    );

    // Principal lacking MAIL_READ receives PolicyDenied
    let no_read = make_principal(
        "no-read",
        ActorKind::Automation,
        PermissionPreset::Custom,
        SendMode::Disabled,
    );
    let denied_err = h
        .engine
        .scope(&no_read)
        .search()
        .search(SearchRequest {
            query: "Helios".to_owned(),
            account_ids: vec![h.account.id],
            ..SearchRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        denied_err,
        CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            required_capability: Some(ref cap),
            ..
        } if cap == "mail:read"
    ));
}

#[tokio::test]
async fn saved_searches_crud_execution_and_tenant_scope_isolation() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let now = Utc::now();

    // Seed second tenant account
    let acc_b = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Bob".to_owned(),
        primary_email: "bob@other-tenant.com".to_owned(),
        provider_hint: Some("generic".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        grant_ceiling: PermissionSet::all(),
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    h.engine
        .storage()
        .accounts
        .upsert_account(&acc_b)
        .await
        .unwrap();
    let inbox_b = seed_container(
        &h.engine,
        acc_b.id,
        "Inbox",
        "INBOX",
        ContainerKind::Folder,
        Some(StandardContainerRole::Inbox),
    )
    .await;

    let msg_a = make_message(
        h.account.id,
        ThreadId::new_v7(),
        vec![h.inbox_id],
        "vip@client.com",
        "Urgent Invoice #900",
        Some("<inv-900@client.com>"),
        vec![],
        vec![],
        now,
    );
    let mut msg_b = make_message(
        acc_b.id,
        ThreadId::new_v7(),
        vec![inbox_b],
        "vip@client.com",
        "Urgent Invoice #901",
        Some("<inv-901@client.com>"),
        vec![],
        vec![],
        now,
    );
    msg_b.keywords.push(Keyword::Seen);

    h.engine
        .storage()
        .mail
        .upsert_message(&msg_a)
        .await
        .unwrap();
    h.engine
        .storage()
        .mail
        .upsert_message(&msg_b)
        .await
        .unwrap();

    let mut tenant_a = make_principal(
        "tenant-a",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    tenant_a.scope.allowed_accounts = Some(BTreeSet::from([h.account.id]));

    let mut tenant_b = make_principal(
        "tenant-b",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    tenant_b.scope.allowed_accounts = Some(BTreeSet::from([acc_b.id]));

    let ws_a = h.engine.scope(&tenant_a);
    let ws_b = h.engine.scope(&tenant_b);

    ws_a.search()
        .index_message(h.account.id, msg_a.id)
        .await
        .unwrap();
    ws_b.search()
        .index_message(acc_b.id, msg_b.id)
        .await
        .unwrap();

    // Tenant A creates a saved search (even omitting account_ids, engine pins to tenant A's scope!)
    let saved_a = ws_a
        .search()
        .create_saved_search(CreateSavedSearchInput {
            name: "Unread VIP Invoices".to_owned(),
            profile_id: None,
            account_ids: Vec::new(),
            query: "from:vip@client.com is:unread Invoice".to_owned(),
            unread_badge_enabled: true,
        })
        .await
        .unwrap();
    assert!(saved_a.id.starts_with("svr_"));
    assert_eq!(saved_a.account_ids, vec![h.account.id]);

    // Tenant A lists, gets, and runs saved_a -> matches only msg_a
    assert_eq!(
        ws_a.search().list_saved_searches(None).await.unwrap().len(),
        1
    );
    assert_eq!(
        ws_a.search()
            .get_saved_search(&saved_a.id)
            .await
            .unwrap()
            .id,
        saved_a.id
    );
    let run_res = ws_a
        .search()
        .run_saved_search(
            &saved_a.id,
            RunSavedSearchOptions {
                mode: Some(SearchMode::Lexical),
                ..RunSavedSearchOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(run_res.hits.len(), 1);
    assert_eq!(run_res.hits[0].message_id, msg_a.id);

    // Tenant B MUST NOT see, get, run, or delete Tenant A's saved search!
    assert!(
        ws_b.search()
            .list_saved_searches(None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        ws_b.search().get_saved_search(&saved_a.id).await,
        Err(CorvusError::NotFound {
            resource: "saved_search",
            ..
        })
    ));
    assert!(matches!(
        ws_b.search()
            .run_saved_search(&saved_a.id, RunSavedSearchOptions::default())
            .await,
        Err(CorvusError::NotFound {
            resource: "saved_search",
            ..
        })
    ));
    assert!(matches!(
        ws_b.search().delete_saved_search(&saved_a.id).await,
        Err(CorvusError::NotFound {
            resource: "saved_search",
            ..
        })
    ));

    // Tenant A deletes saved_a and audit trail records both create & delete
    assert!(
        ws_a.search()
            .delete_saved_search(&saved_a.id)
            .await
            .unwrap()
    );
    assert!(
        ws_a.search()
            .list_saved_searches(None)
            .await
            .unwrap()
            .is_empty()
    );

    let audits = ws_a
        .audit()
        .list_audit(Some(tenant_a.id), None, 20, None)
        .await
        .unwrap();
    let ops: Vec<&str> = audits.items.iter().map(|e| e.operation.as_str()).collect();
    assert!(ops.contains(&"search.saved.create"));
    assert!(ops.contains(&"search.saved.delete"));

    // Verify core SearchFilterField projection stays intact for simple query
    let simple = parse_search_query("from:alice subject:roadmap");
    assert_eq!(
        simple.expr,
        Some(SearchExpr::And {
            children: vec![
                SearchExpr::Filter {
                    field: SearchFilterField::From,
                    value: "alice".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::Subject,
                    value: "roadmap".to_owned(),
                },
            ],
        })
    );
}

#[tokio::test]
async fn search_reports_matches_beyond_the_limit() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    for n in 0..3 {
        let message = make_message(
            h.account.id,
            ThreadId::new_v7(),
            vec![h.inbox_id],
            "ops@corp.com",
            &format!("Turbine report {n}"),
            None,
            vec![],
            vec![],
            Utc::now(),
        );
        let body = MessageBody {
            message_id: message.id,
            latest_markdown: "All nominal.".to_owned(),
            latest_text: "All nominal.".to_owned(),
            segments: Vec::new(),
            sanitized_html: None,
            raw_text: None,
            clean_fallback_used: false,
            projection_version: 1,
        };
        let storage = h.engine.storage();
        storage.mail.upsert_message(&message).await.unwrap();
        store_message_body(storage, &message, &body).await.unwrap();
    }
    let reader = make_principal(
        "reader",
        ActorKind::Human,
        PermissionPreset::ReadOnly,
        SendMode::Autonomous,
    );
    let workspace = h.engine.scope(&reader);

    for (limit, has_more) in [(2, true), (3, false)] {
        let request = SearchRequest {
            query: "turbine".to_owned(),
            limit,
            ..SearchRequest::default()
        };
        let found = workspace.search().search(request).await.unwrap();
        assert_eq!(found.hits.len(), limit as usize);
        assert_eq!(found.has_more, has_more, "limit {limit}");
    }
}
