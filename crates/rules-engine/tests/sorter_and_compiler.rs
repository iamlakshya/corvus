#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use chrono::Utc;
use core_model::{
    AccountId, ActorKind, ContainerId, EmailAddress, Keyword, LabelId, PermissionPreset,
    RuleAction, RuleCondition, RuleField, RuleId, RuleOp, StandardContainerRole,
};
use engine::{MailDriver, ServerRulesCapabilities};
use rules_engine::{
    CompiledServerRules, CompilerError, MAX_SIEVE_AST_DEPTH, OffloadNameMap, OffloadTarget,
    RuleExpr, SieveError, SieveExtensionProfile, SortAction, SortMessageContext, SortRule,
    TerminalDisposition, TextPredicate, TwoPhaseSorter, compile_longest_prefix,
    escape_sieve_string, evaluate_sieve_script, parse_sieve, validate_sieve_header_name,
};
use storage_core::{LocatorKind, LocatorRecord};

use common::{
    MemStore, RecordingMailDriver, make_message, make_principal, make_rule, seed_container,
    test_ctx,
};

#[tokio::test]
async fn two_phase_sorter_coalesces_actions_and_writes_reversible_audit() {
    let mem = MemStore::new();
    let storage = mem.into_bundle();
    let account_id = AccountId::new_v7();
    let inbox = seed_container(
        &storage,
        account_id,
        "Inbox",
        "INBOX",
        Some(StandardContainerRole::Inbox),
    )
    .await;
    let receipts = seed_container(&storage, account_id, "Receipts", "Receipts", None).await;
    let _archive = seed_container(
        &storage,
        account_id,
        "Archive",
        "Archive",
        Some(StandardContainerRole::Archive),
    )
    .await;

    let mut msg = make_message(
        account_id,
        vec![inbox],
        "billing@acme.example",
        "alice@example.com",
        "Invoice #4042",
    );
    msg.has_attachments = true;
    msg.size_bytes = 64_000;
    storage.mail.upsert_message(&msg).await.unwrap();
    storage
        .mail
        .upsert_locator(&LocatorRecord {
            account_id,
            kind: LocatorKind::Message,
            entity_id: msg.id.to_string(),
            remote_id: "remote-msg-42".to_owned(),
            secondary_key: None,
            etag_or_modseq: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();

    let lbl = LabelId::new_v7();
    let r1 = make_rule(
        account_id,
        "Tag invoices",
        10,
        vec![
            RuleCondition {
                field: RuleField::From,
                op: RuleOp::Contains,
                value: "billing@acme".to_owned(),
                case_sensitive: false,
            },
            RuleCondition {
                field: RuleField::HasAttachment,
                op: RuleOp::Equals,
                value: "true".to_owned(),
                case_sensitive: false,
            },
        ],
        vec![
            RuleAction::MarkRead,
            RuleAction::Star,
            RuleAction::AddLabel(lbl),
        ],
        false,
    );
    let r2 = make_rule(
        account_id,
        "File receipts and stop",
        20,
        vec![RuleCondition {
            field: RuleField::SizeBytes,
            op: RuleOp::GreaterThan,
            value: "10000".to_owned(),
            case_sensitive: false,
        }],
        vec![RuleAction::MoveToContainer(receipts)],
        true,
    );
    let r3 = make_rule(
        account_id,
        "Should never execute after stop",
        30,
        vec![],
        vec![RuleAction::Trash],
        false,
    );

    let ctx_eval = SortMessageContext::new(&msg)
        .with_body("Thank you for your payment.")
        .with_header("X-Spam-Score", "0.2");
    let plan = TwoPhaseSorter::evaluate_phase1(&[r3, r1, r2], &ctx_eval).unwrap();

    assert_eq!(plan.matched_rules.len(), 2);
    assert!(plan.add_keywords.contains(&Keyword::Seen));
    assert!(plan.add_keywords.contains(&Keyword::Flagged));
    assert!(plan.add_labels.contains(&lbl));
    assert_eq!(
        plan.terminal_disposition,
        Some(TerminalDisposition::MoveToContainer(receipts))
    );

    // Phase 2: minimal single upstream mutation + local DB update + 7-day reversible audit.
    let driver = Arc::new(RecordingMailDriver::default());
    let mail_driver: Arc<dyn MailDriver> = Arc::clone(&driver) as Arc<dyn MailDriver>;
    let principal = make_principal(ActorKind::Automation, PermissionPreset::Standard);
    let dctx = test_ctx(account_id);

    let receipt =
        TwoPhaseSorter::apply_phase2(&storage, Some(&mail_driver), &dctx, &principal, &msg, &plan)
            .await
            .unwrap();

    assert!(receipt.upstream_dispatched);
    assert!(receipt.undoable);
    assert!(!receipt.deleted);
    let audit_id = receipt.audit_id.expect("audit id recorded");

    {
        let recorded = driver.mutations.lock().unwrap();
        assert_eq!(
            recorded.len(),
            1,
            "Phase 2 must coalesce into a single upstream mutation"
        );
        assert_eq!(recorded[0].0, "remote-msg-42");
        assert_eq!(recorded[0].1.add_remote_containers, vec!["Receipts"]);
        assert_eq!(recorded[0].1.remove_remote_containers, vec!["INBOX"]);
        assert!(recorded[0].1.add_keywords.contains(&Keyword::Seen));
        assert!(recorded[0].1.add_keywords.contains(&Keyword::Flagged));
    }

    let stored_msg = storage.mail.get_message(msg.id).await.unwrap().unwrap();
    assert_eq!(stored_msg.container_ids, vec![receipts]);
    assert_eq!(stored_msg.version, 2);

    let (audit_entry, undo_op) = storage
        .accounts
        .get_audit_with_undo(audit_id)
        .await
        .unwrap()
        .expect("audit persisted");
    assert!(audit_entry.undoable);
    let undo = undo_op.expect("undo payload stored");
    assert_eq!(undo.op_kind, "restore_message_state");
    assert_eq!(
        undo.inverse_payload_json["previous_container_ids"][0],
        inbox.to_string()
    );

    let events = mem.outbox_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "rule.applied");
}

#[test]
fn rich_expr_rules_support_all_conditions_boolean_trees_and_spam_score() {
    let account_id = AccountId::new_v7();
    let mut msg = make_message(
        account_id,
        vec![ContainerId::new_v7()],
        "alerts@lists.example.org",
        "team@example.com",
        "Build Alert: prod-eu",
    );
    msg.cc = vec![EmailAddress::new("oncall@example.com")];
    msg.size_bytes = 5_000;
    msg.has_attachments = false;

    let ctx = SortMessageContext::new(&msg)
        .with_body("Disk usage reached 94% on node-3")
        .with_header("List-Id", "<alerts.lists.example.org>")
        .with_header("X-Spam-Score", "7.4 (high)");

    let rule = SortRule {
        id: RuleId::new_v7(),
        name: "Complex boolean alert rule".to_owned(),
        enabled: true,
        priority: 1,
        expr: RuleExpr::AllOf(vec![
            RuleExpr::From(TextPredicate::contains("lists.example.org")),
            RuleExpr::Cc(TextPredicate::contains("oncall@example.com")),
            RuleExpr::Subject(TextPredicate::contains("Build Alert")),
            RuleExpr::ListId(TextPredicate::contains("alerts.lists")),
            RuleExpr::BodyContains {
                needle: "94%".to_owned(),
                case_sensitive: false,
            },
            RuleExpr::SizeGreater(1_000),
            RuleExpr::SizeLess(10_000),
            RuleExpr::HasAttachment(false),
            RuleExpr::SpamScoreGreater(5.0),
            RuleExpr::Not(Box::new(RuleExpr::Subject(TextPredicate::contains("dev")))),
            RuleExpr::AnyOf(vec![
                RuleExpr::Header {
                    name: "X-Missing".to_owned(),
                    predicate: TextPredicate::contains("nope"),
                },
                RuleExpr::SpamScoreLess(10.0),
            ]),
        ]),
        actions: vec![
            SortAction::Canonical(RuleAction::SetImportance(true)),
            SortAction::Forward("pager@example.com".to_owned()),
        ],
        stop_processing: true,
    };

    let plan = TwoPhaseSorter::evaluate_expr_rules(&[rule], &ctx).unwrap();
    assert_eq!(plan.matched_rules.len(), 1);
    assert!(
        plan.add_keywords
            .contains(&Keyword::Custom("$important".to_owned()))
    );
    assert_eq!(plan.forward_targets, vec!["pager@example.com"]);
}

#[test]
fn longest_prefix_offload_preserves_exact_priority_semantics() {
    let account_id = AccountId::new_v7();
    let folder = ContainerId::new_v7();
    let mut names = OffloadNameMap::default();
    names.containers.insert(folder, "Notifications".to_owned());

    // R1: Sieve-compatible
    let r1 = make_rule(
        account_id,
        "R1 notifications",
        10,
        vec![RuleCondition {
            field: RuleField::From,
            op: RuleOp::Contains,
            value: "noreply@github.com".to_owned(),
            case_sensitive: false,
        }],
        vec![RuleAction::MarkRead, RuleAction::MoveToContainer(folder)],
        true,
    );
    // R2: Uses HasAttachment -> unsupported by Sieve! Must cut prefix HERE.
    let r2 = make_rule(
        account_id,
        "R2 attachments local",
        20,
        vec![RuleCondition {
            field: RuleField::HasAttachment,
            op: RuleOp::Equals,
            value: "true".to_owned(),
            case_sensitive: false,
        }],
        vec![RuleAction::Star],
        true,
    );
    // R3: Sieve-compatible, MUST stay in local_suffix because R2 precedes it!
    let r3 = make_rule(
        account_id,
        "R3 newsletters",
        30,
        vec![RuleCondition {
            field: RuleField::Subject,
            op: RuleOp::Contains,
            value: "Newsletter".to_owned(),
            case_sensitive: false,
        }],
        vec![RuleAction::Archive],
        true,
    );

    let caps = ServerRulesCapabilities {
        supports_rule_offload: true,
        supports_raw_sieve: true,
        supports_auto_reply: true,
    };

    let part = compile_longest_prefix(
        &[r3.clone(), r2.clone(), r1.clone()],
        caps,
        &OffloadTarget::Sieve(SieveExtensionProfile::default()),
        &names,
    )
    .unwrap();

    assert_eq!(part.offloaded_prefix.len(), 1);
    assert_eq!(part.offloaded_prefix[0].id, r1.id);
    assert_eq!(part.local_suffix.len(), 2);
    assert_eq!(part.local_suffix[0].id, r2.id);
    assert_eq!(part.local_suffix[1].id, r3.id);
    assert_eq!(
        part.boundary_reason.as_ref().and_then(|b| b.rule_id),
        Some(r2.id)
    );

    let CompiledServerRules::Sieve(compiled) = part.compiled else {
        panic!("expected Sieve compilation");
    };
    assert!(
        compiled
            .required_extensions
            .contains(&"fileinto".to_owned())
    );
    assert!(
        compiled
            .required_extensions
            .contains(&"imap4flags".to_owned())
    );
    assert!(compiled.script.contains("fileinto \"Notifications\";"));

    // Round-trip the compiled Sieve script through our pure-Rust local Sieve evaluator!
    let msg = make_message(
        account_id,
        vec![],
        "noreply@github.com",
        "alice@example.com",
        "PR merged",
    );
    let outcome = evaluate_sieve_script(&compiled.script, &SortMessageContext::new(&msg)).unwrap();
    assert!(!outcome.implicit_keep);
    assert!(outcome.stopped);
    assert!(outcome.flags.contains("\\Seen"));
    assert_eq!(outcome.fileinto_targets.len(), 1);
    assert_eq!(outcome.fileinto_targets[0].mailbox, "Notifications");

    // Verify supports_rule_offload = false puts everything in local_suffix.
    let disabled_caps = ServerRulesCapabilities::default();
    let none_part = compile_longest_prefix(
        std::slice::from_ref(&r1),
        disabled_caps,
        &OffloadTarget::Sieve(SieveExtensionProfile::default()),
        &names,
    )
    .unwrap();
    assert!(none_part.offloaded_prefix.is_empty());
    assert_eq!(none_part.local_suffix.len(), 1);
}

#[test]
fn gmail_and_graph_compilers_and_sieve_injection_escaping() {
    let account_id = AccountId::new_v7();
    let label_id = LabelId::new_v7();
    let mut names = OffloadNameMap::default();
    names.labels.insert(label_id, "Label_Finance".to_owned());

    let r1 = make_rule(
        account_id,
        "Finance mail",
        1,
        vec![
            RuleCondition {
                field: RuleField::From,
                op: RuleOp::Contains,
                value: "bank@example.com".to_owned(),
                case_sensitive: false,
            },
            RuleCondition {
                field: RuleField::SizeBytes,
                op: RuleOp::GreaterThan,
                value: "4096".to_owned(),
                case_sensitive: false,
            },
        ],
        vec![
            RuleAction::MarkRead,
            RuleAction::AddLabel(label_id),
            RuleAction::Archive,
        ],
        true,
    );
    let r2 = make_rule(
        account_id,
        "Fallback rule",
        2,
        vec![RuleCondition {
            field: RuleField::Subject,
            op: RuleOp::Contains,
            value: "Statement".to_owned(),
            case_sensitive: false,
        }],
        vec![RuleAction::MarkRead],
        false,
    );

    let caps = ServerRulesCapabilities {
        supports_rule_offload: true,
        supports_raw_sieve: false,
        supports_auto_reply: true,
    };

    // Gmail halts offload AFTER r1 because r1 stops processing and Gmail has no stop semantics.
    let gmail_part = compile_longest_prefix(
        &[r1.clone(), r2.clone()],
        caps,
        &OffloadTarget::GmailFilters,
        &names,
    )
    .unwrap();
    assert_eq!(gmail_part.offloaded_prefix.len(), 1);
    assert_eq!(gmail_part.local_suffix.len(), 1);
    let CompiledServerRules::Gmail(gmail_filters) = gmail_part.compiled else {
        panic!("expected Gmail filters");
    };
    assert_eq!(
        gmail_filters[0].criteria.from.as_deref(),
        Some("bank@example.com")
    );
    assert_eq!(gmail_filters[0].criteria.size, Some(4096));
    assert_eq!(
        gmail_filters[0].criteria.size_comparison.as_deref(),
        Some("larger")
    );
    assert!(
        gmail_filters[0]
            .action
            .remove_label_ids
            .contains(&"UNREAD".to_owned())
    );
    assert!(
        gmail_filters[0]
            .action
            .remove_label_ids
            .contains(&"INBOX".to_owned())
    );
    assert!(
        gmail_filters[0]
            .action
            .add_label_ids
            .contains(&"Label_Finance".to_owned())
    );

    // MS Graph supports stopProcessingRules natively -> both r1 and r2 offload with sequence 1, 2.
    let graph_part =
        compile_longest_prefix(&[r1, r2], caps, &OffloadTarget::GraphMessageRules, &names).unwrap();
    assert_eq!(graph_part.offloaded_prefix.len(), 2);
    assert!(graph_part.local_suffix.is_empty());
    let CompiledServerRules::Graph(graph_rules) = graph_part.compiled else {
        panic!("expected Graph rules");
    };
    assert_eq!(graph_rules[0].sequence, 1);
    assert!(graph_rules[0].actions.stop_processing_rules);
    assert_eq!(
        graph_rules[0].actions.move_to_folder.as_deref(),
        Some("archive")
    );
    assert_eq!(graph_rules[1].sequence, 2);
    assert!(!graph_rules[1].actions.stop_processing_rules);

    // Sieve injection guards.
    assert_eq!(
        escape_sieve_string(r#"hello "world" \ test"#).unwrap(),
        r#""hello \"world\" \\ test""#
    );
    assert_eq!(
        escape_sieve_string("line1\r\nfileinto \"Evil\";").unwrap_err(),
        CompilerError::ForbiddenControlChar
    );
    assert!(validate_sieve_header_name("X-Custom-Tag").is_ok());
    assert!(validate_sieve_header_name("Subject\" { discard; } #").is_err());
}

#[test]
fn local_sieve_evaluator_handles_control_flow_and_bounded_depth() {
    let account_id = AccountId::new_v7();
    let mut msg = make_message(
        account_id,
        vec![],
        "ops@infra.example.org",
        "alice@example.com",
        "[CRITICAL] Disk full",
    );
    msg.size_bytes = 250_000;

    let script = r#"
        require ["fileinto", "imap4flags", "copy"];
        /* Route critical infra alerts */
        if allof (
            address :domain :is "From" "infra.example.org",
            header :matches "Subject" "[CRITICAL]*",
            size :over 100K,
            exists "X-Incident-Id"
        ) {
            setflag "\\Flagged";
            addflag "$Critical";
            fileinto :copy "Alerts";
            keep;
        } elsif anyof (not header :contains "Subject" "info", size :under 1K) {
            discard;
        } else {
            fileinto "Archive";
        }
    "#;

    let ctx = SortMessageContext::new(&msg).with_header("X-Incident-Id", "INC-99");
    let res = evaluate_sieve_script(script, &ctx).unwrap();
    assert!(res.implicit_keep);
    assert!(res.explicit_keep);
    assert!(!res.discarded);
    assert!(res.flags.contains("\\Flagged"));
    assert!(res.flags.contains("$Critical"));
    assert_eq!(res.fileinto_targets.len(), 1);
    assert!(res.fileinto_targets[0].copy);
    assert_eq!(res.fileinto_targets[0].mailbox, "Alerts");

    // Deeply nested AST exceeding MAX_SIEVE_AST_DEPTH must return Err without panicking.
    let mut deep = String::from("if ");
    for _ in 0..=(MAX_SIEVE_AST_DEPTH + 4) {
        deep.push_str("not ");
    }
    deep.push_str("true { keep; }");
    let err = parse_sieve(&deep).unwrap_err();
    assert_eq!(
        err,
        SieveError::MaxDepthExceeded {
            max: MAX_SIEVE_AST_DEPTH
        }
    );
}

#[tokio::test]
async fn phase2_delete_purges_upstream_and_skips_noop_mutations() {
    let mem = MemStore::new();
    let storage = mem.into_bundle();
    let account_id = AccountId::new_v7();
    let inbox = seed_container(
        &storage,
        account_id,
        "Inbox",
        "INBOX",
        Some(StandardContainerRole::Inbox),
    )
    .await;

    let mut msg = make_message(
        account_id,
        vec![inbox],
        "spammer@bad.example",
        "alice@example.com",
        "Win a prize",
    );
    msg.keywords.push(Keyword::Seen);
    storage.mail.upsert_message(&msg).await.unwrap();
    storage
        .mail
        .upsert_locator(&LocatorRecord {
            account_id,
            kind: LocatorKind::Message,
            entity_id: msg.id.to_string(),
            remote_id: "remote-spam-1".to_owned(),
            secondary_key: None,
            etag_or_modseq: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();

    let driver = Arc::new(RecordingMailDriver::default());
    let mail_driver: Arc<dyn MailDriver> = Arc::clone(&driver) as Arc<dyn MailDriver>;
    let principal = make_principal(ActorKind::Automation, PermissionPreset::Full);
    let dctx = test_ctx(account_id);

    // 1. No-op rule (MarkRead when message already has $seen) must dispatch zero upstream calls!
    let noop_rule = make_rule(
        account_id,
        "Mark read noop",
        1,
        vec![],
        vec![RuleAction::MarkRead],
        false,
    );
    let noop_plan =
        TwoPhaseSorter::evaluate_phase1(&[noop_rule], &SortMessageContext::new(&msg)).unwrap();
    let noop_receipt = TwoPhaseSorter::apply_phase2(
        &storage,
        Some(&mail_driver),
        &dctx,
        &principal,
        &msg,
        &noop_plan,
    )
    .await
    .unwrap();
    assert!(!noop_receipt.upstream_dispatched);
    assert!(noop_receipt.audit_id.is_none());
    assert!(driver.mutations.lock().unwrap().is_empty());

    // 2. Delete action purges upstream + deletes locally + records non-undoable audit.
    let del_rule = SortRule {
        id: RuleId::new_v7(),
        name: "Purge spam".to_owned(),
        enabled: true,
        priority: 1,
        expr: RuleExpr::From(TextPredicate::contains("spammer@bad.example")),
        actions: vec![SortAction::Delete],
        stop_processing: true,
    };
    let del_plan =
        TwoPhaseSorter::evaluate_expr_rules(&[del_rule], &SortMessageContext::new(&msg)).unwrap();
    let del_receipt = TwoPhaseSorter::apply_phase2(
        &storage,
        Some(&mail_driver),
        &dctx,
        &principal,
        &msg,
        &del_plan,
    )
    .await
    .unwrap();
    assert!(del_receipt.deleted);
    assert!(del_receipt.upstream_dispatched);
    assert!(!del_receipt.undoable);
    assert_eq!(*driver.purges.lock().unwrap(), vec!["remote-spam-1"]);
    assert!(storage.mail.get_message(msg.id).await.unwrap().is_none());
}
