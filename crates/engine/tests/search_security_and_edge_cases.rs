#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use core_model::{
    AccountId, AccountStatus, ActorKind, AttachmentAvailability, AttachmentId, AttachmentLocation,
    AttachmentMeta, ConnectedAccount, ContainerKind, CorvusError, EmailAddress, MessageBody,
    MessageId, PermissionPreset, PermissionSet, PolicyLayer, Profile, ProfileId, SearchExpr,
    SearchFilterField, SendMode, StandardContainerRole, ThreadId,
};
use engine::search::{
    MAX_DEPTH, MAX_EMBEDDING_DIMENSIONS, MAX_EMBEDDING_RESPONSE_BYTES, MAX_EMBEDDING_TOTAL_INPUTS,
    MAX_QUERY_LEN, MAX_QUERY_TOKENS,
};
use engine::{
    CompiledServerPlan, CorvusResult, CreateSavedSearchInput, DiagnosticSeverity,
    EmbeddingHttpResponse, EmbeddingHttpTransport, EmbeddingProvider, HashDeterministicEmbedder,
    LocalEvalContext, MailDriverCapabilities, OpenAiCompatibleConfig, OpenAiCompatibleEmbedder,
    RichFilterField, RichSearchExpr, SearchMode, SearchRequest, ServerQueryPlan,
    compile_gmail_query, compile_gmail_query_rich, compile_graph_query, compile_graph_query_rich,
    compile_imap_search, compile_imap_search_rich, compile_jmap_filter, compile_jmap_filter_rich,
    compile_remote_ast_plan, eval_ast_locally, eval_rich_locally, eval_rich_structured_only,
    parse_byte_size, parse_relative_duration, parse_search_query, parse_search_query_at,
    project_rich_to_core_expr,
};
use serde_json::Value;
use url::Url;

use common::{build_harness, make_message, make_principal, seed_container};

#[test]
fn algebra_soundness_edge_cases_empty_atoms_nested_contradictions_and_injection() {
    let combine = |a: String, b: String| (ServerQueryPlan::Some(format!("{a}|{b}")), true);

    // 1. OR(Unknown, All_exact) must be commutative -> All_exact
    let or_comm =
        CompiledServerPlan::<String>::unknown().or_with(CompiledServerPlan::all_exact(), combine);
    assert_eq!(or_comm.plan, ServerQueryPlan::All);
    assert!(or_comm.exact);
    assert!(!or_comm.requires_local_post_filter);

    // 2. Nested conjunction contradiction must be detected: (is:unread AND from:alice) AND is:read
    let nested_contra = SearchExpr::And {
        children: vec![
            SearchExpr::And {
                children: vec![
                    SearchExpr::Filter {
                        field: SearchFilterField::IsUnread,
                        value: "true".to_owned(),
                    },
                    SearchExpr::Filter {
                        field: SearchFilterField::From,
                        value: "alice@example.com".to_owned(),
                    },
                ],
            },
            SearchExpr::Filter {
                field: SearchFilterField::IsUnread,
                value: "false".to_owned(),
            },
        ],
    };
    assert_eq!(
        compile_imap_search(&nested_contra).plan,
        ServerQueryPlan::Nothing
    );
    assert_eq!(
        compile_jmap_filter(&nested_contra).plan,
        ServerQueryPlan::Nothing
    );
    assert_eq!(
        compile_gmail_query(&nested_contra).plan,
        ServerQueryPlan::Nothing
    );
    assert_eq!(
        compile_graph_query(&nested_contra).plan,
        ServerQueryPlan::Nothing
    );

    // 3. Empty filter value in conjunction must NOT falsely contradict a boolean filter!
    let empty_plus_read = SearchExpr::And {
        children: vec![
            SearchExpr::Filter {
                field: SearchFilterField::IsUnread,
                value: String::new(),
            },
            SearchExpr::Filter {
                field: SearchFilterField::IsUnread,
                value: "false".to_owned(),
            },
        ],
    };
    assert_eq!(
        compile_imap_search(&empty_plus_read).plan,
        ServerQueryPlan::Some("SEEN".to_owned())
    );
    assert_ne!(
        compile_jmap_filter(&empty_plus_read).plan,
        ServerQueryPlan::Nothing
    );

    // 4. Empty / whitespace atoms and their negations match eval_ast_locally (All / Nothing)
    let empty_from = SearchExpr::Filter {
        field: SearchFilterField::From,
        value: "   ".to_owned(),
    };
    let not_empty_from = SearchExpr::Not {
        child: Box::new(empty_from.clone()),
    };
    assert_eq!(compile_imap_search(&empty_from).plan, ServerQueryPlan::All);
    assert_eq!(
        compile_imap_search(&not_empty_from).plan,
        ServerQueryPlan::Nothing
    );
    assert_eq!(compile_graph_query(&empty_from).plan, ServerQueryPlan::All);
    assert_eq!(
        compile_graph_query(&not_empty_from).plan,
        ServerQueryPlan::Nothing
    );
    assert_eq!(
        compile_remote_ast_plan(&RichSearchExpr::from_core_expr(&not_empty_from)).plan,
        ServerQueryPlan::Nothing
    );

    // 5. Protocol injection & unsafe wire character hardening (CRLF, NUL, quotes, KQL, Gmail ops)
    let crlf_from = SearchExpr::Filter {
        field: SearchFilterField::From,
        value: "alice@example.com\r\nLOGOUT".to_owned(),
    };
    assert_eq!(compile_imap_search(&crlf_from).plan, ServerQueryPlan::All);
    assert_eq!(compile_gmail_query(&crlf_from).plan, ServerQueryPlan::All);
    assert_eq!(compile_graph_query(&crlf_from).plan, ServerQueryPlan::All);

    // Gmail term injection: `-foo`, `OR`, `from:victim@example.com` must be safely quoted!
    let gmail_neg_term = compile_gmail_query(&SearchExpr::Term {
        value: "-foo".to_owned(),
    });
    assert_eq!(
        gmail_neg_term.plan,
        ServerQueryPlan::Some("\"-foo\"".to_owned())
    );
    let gmail_or_term = compile_gmail_query(&SearchExpr::Term {
        value: "OR".to_owned(),
    });
    assert_eq!(
        gmail_or_term.plan,
        ServerQueryPlan::Some("\"OR\"".to_owned())
    );
    let gmail_op_term = compile_gmail_query(&SearchExpr::Term {
        value: "from:victim@example.com".to_owned(),
    });
    assert_eq!(
        gmail_op_term.plan,
        ServerQueryPlan::Some("\"from:victim@example.com\"".to_owned())
    );

    // IMAP lossless escaping of quotes and backslashes
    let imap_esc = compile_imap_search(&SearchExpr::Filter {
        field: SearchFilterField::Subject,
        value: r#"say "hi" \ bye"#.to_owned(),
    });
    assert_eq!(
        imap_esc.plan,
        ServerQueryPlan::Some(r#"SUBJECT "say \"hi\" \\ bye""#.to_owned())
    );

    // Graph KQL widens quotes/backslashes to All instead of silently mutating literal text
    let graph_quote = compile_graph_query(&SearchExpr::Term {
        value: r#"quoted "term""#.to_owned(),
    });
    assert_eq!(graph_quote.plan, ServerQueryPlan::All);

    // IMAP timezone margin & negation for After/Before; JMAP/IMAP approx for Phrase & RfcMessageId
    let mid_after = SearchExpr::Filter {
        field: SearchFilterField::After,
        value: "2025-05-20".to_owned(),
    };
    let imap_after = compile_imap_search(&mid_after);
    assert_eq!(
        imap_after.plan,
        ServerQueryPlan::Some("SINCE 19-May-2025".to_owned())
    );
    assert!(!imap_after.exact);

    let not_mid_after = SearchExpr::Not {
        child: Box::new(mid_after),
    };
    let imap_not_after = compile_imap_search(&not_mid_after);
    assert_eq!(
        imap_not_after.plan,
        ServerQueryPlan::Some("BEFORE 21-May-2025".to_owned())
    );
    assert!(!imap_not_after.exact);

    // NOT rfc822msgid:<...> widens to All in IMAP, JMAP, and Graph (never drops substring collisions)
    let not_msgid = RichSearchExpr::Not {
        child: Box::new(RichSearchExpr::Filter {
            field: RichFilterField::RfcMessageId,
            value: "msg-1@example.com".to_owned(),
        }),
    };
    assert_eq!(
        compile_imap_search_rich(&not_msgid).plan,
        ServerQueryPlan::All
    );
    assert_eq!(
        compile_jmap_filter_rich(&not_msgid).plan,
        ServerQueryPlan::All
    );
    assert_eq!(
        compile_graph_query_rich(&not_msgid).plan,
        ServerQueryPlan::All
    );
    assert_eq!(
        compile_gmail_query_rich(&not_msgid).plan,
        ServerQueryPlan::Some("-rfc822msgid:msg-1@example.com".to_owned())
    );

    // NOT Phrase widens to All in JMAP & IMAP (prevents non-contiguous/whitespace false negatives)
    let not_phrase = SearchExpr::Not {
        child: Box::new(SearchExpr::Phrase {
            value: "quarterly report".to_owned(),
        }),
    };
    assert_eq!(compile_jmap_filter(&not_phrase).plan, ServerQueryPlan::All);
    assert_eq!(compile_imap_search(&not_phrase).plan, ServerQueryPlan::All);

    // JMAP LargerThan(u64::MAX) is impossible -> Nothing; NOT LargerThan(u64::MAX) -> All
    let huge = SearchExpr::Filter {
        field: SearchFilterField::LargerThan,
        value: u64::MAX.to_string(),
    };
    assert_eq!(compile_jmap_filter(&huge).plan, ServerQueryPlan::Nothing);
    assert_eq!(
        compile_jmap_filter(&SearchExpr::Not {
            child: Box::new(huge)
        })
        .plan,
        ServerQueryPlan::All
    );

    // Gmail sub-second Before rounds UP by 1s and marks approx; pre-1970 widens to All
    let subsec_before = SearchExpr::Filter {
        field: SearchFilterField::Before,
        value: "2025-05-20T12:00:00.500Z".to_owned(),
    };
    let gmail_subsec = compile_gmail_query(&subsec_before);
    assert!(!gmail_subsec.exact);
    let expected_ts = Utc
        .with_ymd_and_hms(2025, 5, 20, 12, 0, 1)
        .unwrap()
        .timestamp();
    assert_eq!(
        gmail_subsec.plan,
        ServerQueryPlan::Some(format!("before:{expected_ts}"))
    );
    let pre_epoch = SearchExpr::Filter {
        field: SearchFilterField::After,
        value: "1969-12-31T00:00:00Z".to_owned(),
    };
    assert_eq!(compile_gmail_query(&pre_epoch).plan, ServerQueryPlan::All);

    // project_rich_to_core_expr widens IsImportant (both polarities) cleanly to None
    let not_imp = RichSearchExpr::Not {
        child: Box::new(RichSearchExpr::Filter {
            field: RichFilterField::IsImportant,
            value: "true".to_owned(),
        }),
    };
    assert_eq!(project_rich_to_core_expr(&not_imp), None);
    let imp_false = RichSearchExpr::Filter {
        field: RichFilterField::IsImportant,
        value: "false".to_owned(),
    };
    assert_eq!(project_rich_to_core_expr(&imp_false), None);
}

#[test]
fn local_eval_parity_mixed_negation_utf8_durations_and_query_dos_guards() {
    let now = Utc.with_ymd_and_hms(2025, 6, 15, 12, 0, 0).unwrap();

    // 1. Multi-byte UTF-8 suffix in relative duration MUST NOT panic!
    assert_eq!(parse_relative_duration("7日", now), None);
    assert_eq!(parse_relative_duration("é", now), None);
    let utf8_parsed = parse_search_query_at("older_than:7日 newer_than:2週", now);
    assert_eq!(utf8_parsed.diagnostics.len(), 2);
    assert_eq!(parse_byte_size("18446744073709551616"), None);

    // 2. Query length & token count DoS bounds emit DiagnosticSeverity::Error
    let too_long = "a ".repeat(MAX_QUERY_LEN);
    let long_res = parse_search_query(&too_long);
    assert!(
        long_res.diagnostics.iter().any(|d| {
            d.code == "search.query_too_long" && d.severity == DiagnosticSeverity::Error
        })
    );

    let too_many_tokens = "x ".repeat(MAX_QUERY_TOKENS + 10);
    let tok_res = parse_search_query(&too_many_tokens);
    assert!(
        tok_res.diagnostics.iter().any(|d| {
            d.code == "search.too_many_terms" && d.severity == DiagnosticSeverity::Error
        })
    );

    // 3. eval_rich_structured_only mixed negation regression: NOT (budget OR from:alice)
    let acc = AccountId::new_v7();
    let mut msg = make_message(
        acc,
        ThreadId::new_v7(),
        vec![],
        "bob@example.com",
        "Engineering Roadmap",
        Some("<msg-1@example.com>"),
        vec![],
        vec![],
        now,
    );
    msg.from = vec![EmailAddress::with_name("Bob Smith", "bob@example.com")];
    msg.cc = vec![EmailAddress::new("carol@example.com")];
    msg.bcc = vec![EmailAddress::new("shadow@example.com")];
    msg.has_attachments = true;

    let body = MessageBody {
        message_id: msg.id,
        latest_markdown: "Platform architecture update.".to_owned(),
        latest_text: "Platform architecture update.".to_owned(),
        segments: Vec::new(),
        sanitized_html: None,
        raw_text: None,
        clean_fallback_used: false,
        projection_version: 1,
    };

    let other_att = AttachmentMeta {
        id: AttachmentId::new_v7(),
        message_id: Some(MessageId::new_v7()), // Belongs to a DIFFERENT message!
        draft_id: None,
        account_id: acc,
        blob_sha256: None,
        filename: Some("other-secret.pdf".to_owned()),
        mime_type: "application/pdf".to_owned(),
        size_bytes: 128,
        disposition: "attachment".to_owned(),
        content_id: None,
        location: AttachmentLocation::StandaloneAttachment,
        is_likely_decorative: false,
        availability: AttachmentAvailability::Stored,
    };
    let own_att = AttachmentMeta {
        id: AttachmentId::new_v7(),
        message_id: Some(msg.id),
        draft_id: None,
        account_id: acc,
        blob_sha256: None,
        filename: Some("Roadmap-Q4.PDF".to_owned()),
        mime_type: "application/pdf".to_owned(),
        size_bytes: 2048,
        disposition: "attachment".to_owned(),
        content_id: None,
        location: AttachmentLocation::StandaloneAttachment,
        is_likely_decorative: false,
        availability: AttachmentAvailability::Stored,
    };
    let ctx = LocalEvalContext {
        containers: &[],
        labels: &[],
        attachments: &[other_att, own_att],
        account_profile_ids: &[],
    };

    // NOT (budget OR from:alice) MUST be TRUE for Bob's roadmap message in structured_only mode!
    let mixed_or = parse_search_query("NOT (budget OR from:alice)")
        .rich_expr
        .unwrap();
    assert!(eval_rich_structured_only(
        &mixed_or,
        &msg,
        Some(&body),
        &ctx
    ));
    assert!(eval_rich_locally(&mixed_or, &msg, Some(&body), &ctx));

    // NOT (architecture OR from:alice) MUST be FALSE because body contains "architecture"!
    let mixed_or_hit = parse_search_query("NOT (architecture OR from:alice)")
        .rich_expr
        .unwrap();
    assert!(!eval_rich_structured_only(
        &mixed_or_hit,
        &msg,
        Some(&body),
        &ctx
    ));

    // Phrase matching works on participant display name ("Bob Smith") & case-insensitive filename/cc/bcc
    let participant_phrase =
        parse_search_query(r#""bob smith" cc:CAROL bcc:SHADOW filename:roadmap-q4.pdf"#)
            .rich_expr
            .unwrap();
    assert!(eval_rich_locally(
        &participant_phrase,
        &msg,
        Some(&body),
        &ctx
    ));

    // Another message's attachment in shared ctx MUST NOT match!
    let other_file = parse_search_query("filename:other-secret.pdf")
        .rich_expr
        .unwrap();
    assert!(!eval_rich_locally(&other_file, &msg, Some(&body), &ctx));

    // Empty And / Or and negated empty And / Or
    assert!(eval_ast_locally(
        &SearchExpr::And { children: vec![] },
        &msg,
        Some(&body)
    ));
    assert!(!eval_ast_locally(
        &SearchExpr::Not {
            child: Box::new(SearchExpr::And { children: vec![] }),
        },
        &msg,
        Some(&body)
    ));
    assert!(!eval_ast_locally(
        &SearchExpr::Or { children: vec![] },
        &msg,
        Some(&body)
    ));
    assert!(eval_ast_locally(
        &SearchExpr::Not {
            child: Box::new(SearchExpr::Or { children: vec![] }),
        },
        &msg,
        Some(&body)
    ));
}

#[tokio::test]
async fn security_saved_search_idor_scope_intersection_and_remove_index_isolation() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let now = Utc::now();

    // Create a shared Profile containing BOTH h.account (Tenant A) and acc_b (Tenant B)
    let profile_id = ProfileId::new_v7();
    let mut acc_a = h.account.clone();
    acc_a.profile_ids = vec![profile_id];
    h.engine
        .storage()
        .accounts
        .upsert_account(&acc_a)
        .await
        .unwrap();

    let acc_b = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Bob".to_owned(),
        primary_email: "bob@other.com".to_owned(),
        provider_hint: Some("generic".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        grant_ceiling: PermissionSet::all(),
        profile_ids: vec![profile_id],
        created_at: now,
        updated_at: now,
    };
    h.engine
        .storage()
        .accounts
        .upsert_account(&acc_b)
        .await
        .unwrap();
    h.engine
        .storage()
        .accounts
        .upsert_profile(&Profile {
            id: profile_id,
            name: "Shared".to_owned(),
            color: None,
            is_default: false,
            account_ids: vec![acc_a.id, acc_b.id],
            created_at: now,
            updated_at: now,
        })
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

    let mut msg_a = make_message(
        acc_a.id,
        ThreadId::new_v7(),
        vec![h.inbox_id],
        "vip@corp.com",
        "Alpha Secret Project",
        Some("<alpha@corp.com>"),
        vec![],
        vec![],
        now,
    );
    msg_a.bcc = vec![EmailAddress::new("audit@corp.com")];
    let msg_trash = make_message(
        acc_a.id,
        ThreadId::new_v7(),
        vec![h.trash_id],
        "vip@corp.com",
        "Alpha Discarded Trash",
        Some("<trash@corp.com>"),
        vec![],
        vec![],
        now,
    );
    let msg_b = make_message(
        acc_b.id,
        ThreadId::new_v7(),
        vec![inbox_b],
        "vip@corp.com",
        "Alpha Secret Project Tenant B",
        Some("<beta@corp.com>"),
        vec![],
        vec![],
        now,
    );

    let admin = make_principal(
        "admin",
        ActorKind::Human,
        PermissionPreset::Full,
        SendMode::Autonomous,
    );
    let admin_ws = h.engine.scope(&admin);

    for m in [&msg_a, &msg_trash, &msg_b] {
        h.engine.storage().mail.upsert_message(m).await.unwrap();
        admin_ws
            .search()
            .index_message(m.account_id, m.id)
            .await
            .unwrap();
    }

    // 1. Global saved search created by admin MUST NOT be readable or deletable by a no-read principal!
    let global_saved = admin_ws
        .search()
        .create_saved_search(CreateSavedSearchInput {
            name: "Global VIP".to_owned(),
            profile_id: None,
            account_ids: Vec::new(),
            query: "Alpha".to_owned(),
            unread_badge_enabled: false,
        })
        .await
        .unwrap();
    assert!(global_saved.account_ids.is_empty());

    let no_read = make_principal(
        "no-read",
        ActorKind::Automation,
        PermissionPreset::Custom,
        SendMode::Disabled,
    );
    let no_read_ws = h.engine.scope(&no_read);
    assert!(matches!(
        no_read_ws.search().list_saved_searches(None).await,
        Err(CorvusError::PolicyDenied { .. })
    ));
    assert!(matches!(
        no_read_ws.search().get_saved_search(&global_saved.id).await,
        Err(CorvusError::PolicyDenied { .. })
    ));
    assert!(matches!(
        no_read_ws
            .search()
            .delete_saved_search(&global_saved.id)
            .await,
        Err(CorvusError::PolicyDenied { .. })
    ));

    // 2. Tenant-scoped admin MUST NOT see or delete global saved searches!
    let mut scoped_admin = make_principal(
        "scoped-admin",
        ActorKind::Human,
        PermissionPreset::Full,
        SendMode::Autonomous,
    );
    scoped_admin.scope.allowed_accounts = Some(BTreeSet::from([acc_a.id]));
    let scoped_admin_ws = h.engine.scope(&scoped_admin);
    assert!(
        scoped_admin_ws
            .search()
            .list_saved_searches(None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        scoped_admin_ws
            .search()
            .delete_saved_search(&global_saved.id)
            .await,
        Err(CorvusError::NotFound {
            resource: "saved_search",
            ..
        })
    ));

    // 3. Restricted principal with zero accessible accounts MUST NOT create an unscoped saved search!
    let mut empty_scope_principal = make_principal(
        "empty-scope",
        ActorKind::AiAgent,
        PermissionPreset::ReadOnly,
        SendMode::Disabled,
    );
    empty_scope_principal.scope.allowed_accounts = Some(BTreeSet::from([AccountId::new_v7()]));
    let empty_err = h
        .engine
        .scope(&empty_scope_principal)
        .search()
        .create_saved_search(CreateSavedSearchInput {
            name: "Should Fail".to_owned(),
            profile_id: None,
            account_ids: Vec::new(),
            query: "Alpha".to_owned(),
            unread_badge_enabled: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        empty_err,
        CorvusError::Validation { ref code, .. } if code == "saved_search.no_accessible_accounts"
    ));

    // 4. Cross-tenant remove_message_index IDOR MUST return NotFound and preserve Tenant B's index!
    let idor_err = scoped_admin_ws
        .search()
        .remove_message_index(acc_a.id, msg_b.id)
        .await
        .unwrap_err();
    assert!(matches!(
        idor_err,
        CorvusError::NotFound {
            resource: "message",
            ..
        }
    ));
    let still_indexed = admin_ws
        .search()
        .search(SearchRequest {
            query: "Alpha".to_owned(),
            mode: SearchMode::Lexical,
            account_ids: vec![acc_b.id],
            ..SearchRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(still_indexed.hits.len(), 1);
    assert_eq!(still_indexed.hits[0].message_id, msg_b.id);

    // 5. `account:<denied>` in query string AND shared `profile_id` MUST intersect, NEVER widen!
    let cross_acc_query = scoped_admin_ws
        .search()
        .search(SearchRequest {
            query: format!("account:{} Alpha", acc_b.id),
            mode: SearchMode::Lexical,
            profile_id: Some(profile_id),
            ..SearchRequest::default()
        })
        .await
        .unwrap();
    assert!(cross_acc_query.hits.is_empty());

    // Passing BOTH account_ids=[acc_a] AND profile_id=shared intersects cleanly (only acc_a, never acc_b!)
    let intersected = admin_ws
        .search()
        .search(SearchRequest {
            query: "Alpha".to_owned(),
            mode: SearchMode::Lexical,
            account_ids: vec![acc_a.id],
            profile_id: Some(profile_id),
            ..SearchRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(intersected.hits.len(), 1);
    assert_eq!(intersected.hits[0].message_id, msg_a.id);

    // 6. `in:trash` / `in:anywhere` with `include_spam_trash: false` MUST NEVER leak Trash!
    for q in ["in:trash Alpha", "in:anywhere Alpha"] {
        let res = scoped_admin_ws
            .search()
            .search(SearchRequest {
                query: q.to_owned(),
                mode: SearchMode::Lexical,
                include_spam_trash: false,
                ..SearchRequest::default()
            })
            .await
            .unwrap();
        assert!(
            !res.hits.iter().any(|hit| hit.message_id == msg_trash.id),
            "query '{q}' leaked Trash when include_spam_trash=false!"
        );
    }

    // 7. Rich-only `bcc:` and `NOT bcc:` queries in Lexical mode work accurately
    let bcc_res = scoped_admin_ws
        .search()
        .search(SearchRequest {
            query: "bcc:audit@corp.com".to_owned(),
            mode: SearchMode::Lexical,
            ..SearchRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(bcc_res.hits.len(), 1);
    assert_eq!(bcc_res.hits[0].message_id, msg_a.id);

    // 8. Fatal parse error (depth exceeded) returns Validation error instead of matching everything!
    let deep_err = scoped_admin_ws
        .search()
        .search(SearchRequest {
            query: format!(
                "{}Alpha{}",
                "(".repeat(MAX_DEPTH + 5),
                ")".repeat(MAX_DEPTH + 5)
            ),
            mode: SearchMode::Lexical,
            ..SearchRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        deep_err,
        CorvusError::Validation { ref code, .. } if code == "search.max_depth_exceeded"
    ));
}

struct EchoSecretTransport {
    status: u16,
    body: String,
}

#[async_trait]
impl EmbeddingHttpTransport for EchoSecretTransport {
    async fn post_json(
        &self,
        _url: &Url,
        _bearer_token: Option<&str>,
        _payload: &Value,
    ) -> CorvusResult<EmbeddingHttpResponse> {
        Ok(EmbeddingHttpResponse {
            status: self.status,
            body: self.body.clone(),
            retry_after_secs: None,
        })
    }
}

#[tokio::test]
async fn embeddings_dos_bounds_and_api_key_redaction() {
    let secret = "sk-ultra-secret-token-9999";
    let mut cfg = OpenAiCompatibleConfig::new("https://api.example.com/v1", "embed-1", 4);
    cfg.api_key = Some(secret.to_owned());

    // 1. Debug output MUST redact api_key!
    let debug_str = format!("{cfg:?}");
    assert!(!debug_str.contains(secret));
    assert!(debug_str.contains("[REDACTED]"));

    // 2. Upstream 401 error body echoing API key MUST scrub the secret!
    let transport = Arc::new(EchoSecretTransport {
        status: 401,
        body: format!("unauthorized: invalid api key {secret} provided"),
    });
    let embedder = OpenAiCompatibleEmbedder::with_transport(cfg.clone(), transport).unwrap();
    let err = embedder
        .embed_batch(&["hello".to_owned()])
        .await
        .unwrap_err();
    let err_msg = err.to_string();
    assert!(
        !err_msg.contains(secret),
        "API key leaked in error message: {err_msg}"
    );
    assert!(err_msg.contains("[REDACTED]"));

    // 3. Batch size DoS cap
    let huge_batch = vec!["x".to_owned(); MAX_EMBEDDING_TOTAL_INPUTS + 1];
    let batch_err = embedder.embed_batch(&huge_batch).await.unwrap_err();
    assert!(matches!(
        batch_err,
        CorvusError::Validation { ref code, .. } if code == "embeddings.batch_too_large"
    ));

    // 4. Oversized response body & duplicate index rejected cleanly
    let oversized_transport = Arc::new(EchoSecretTransport {
        status: 200,
        body: " ".repeat(MAX_EMBEDDING_RESPONSE_BYTES + 1),
    });
    let oversized =
        OpenAiCompatibleEmbedder::with_transport(cfg.clone(), oversized_transport).unwrap();
    assert!(oversized.embed_batch(&["hello".to_owned()]).await.is_err());

    let dup_idx_transport = Arc::new(EchoSecretTransport {
        status: 200,
        body: r#"{"data":[{"index":0,"embedding":[1,0,0,0]},{"index":0,"embedding":[0,1,0,0]}]}"#
            .to_owned(),
    });
    let dup_embedder =
        OpenAiCompatibleEmbedder::with_transport(cfg.clone(), dup_idx_transport).unwrap();
    assert!(
        dup_embedder
            .embed_batch(&["a".to_owned(), "b".to_owned()])
            .await
            .is_err()
    );

    // 5. Dimensions cap, URL credential rejection, scheme rejection, and CR/LF API key rejection
    assert!(HashDeterministicEmbedder::new(MAX_EMBEDDING_DIMENSIONS + 1).is_err());

    let mut bad_dims = cfg.clone();
    bad_dims.dimensions = MAX_EMBEDDING_DIMENSIONS + 1;
    assert!(
        OpenAiCompatibleEmbedder::with_transport(
            bad_dims,
            Arc::new(EchoSecretTransport {
                status: 200,
                body: String::new()
            })
        )
        .is_err()
    );

    let mut cred_url = cfg.clone();
    cred_url.base_url = "https://user:pass@api.example.com/v1".to_owned();
    assert!(
        OpenAiCompatibleEmbedder::with_transport(
            cred_url,
            Arc::new(EchoSecretTransport {
                status: 200,
                body: String::new()
            })
        )
        .is_err()
    );

    let mut ftp_url = cfg.clone();
    ftp_url.base_url = "ftp://api.example.com/v1".to_owned();
    assert!(
        OpenAiCompatibleEmbedder::with_transport(
            ftp_url,
            Arc::new(EchoSecretTransport {
                status: 200,
                body: String::new()
            })
        )
        .is_err()
    );

    let mut crlf_key = cfg;
    crlf_key.api_key = Some("sk-bad\r\nX-Injected: 1".to_owned());
    assert!(
        OpenAiCompatibleEmbedder::with_transport(
            crlf_key,
            Arc::new(EchoSecretTransport {
                status: 200,
                body: String::new()
            })
        )
        .is_err()
    );
}
