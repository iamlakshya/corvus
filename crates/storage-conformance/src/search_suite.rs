use chrono::Duration;
use core_model::{
    Message, MessageId, MessageSignals, ProfileId, SavedSearch, SearchExpr, SearchFilterField,
    SearchMode, SearchQueryAst, Thread, ThreadId,
};
use storage_core::{QueryEmbedding, RrfConfig, StorageBundle};

use crate::{must, seed_account, ts};

/// Exercises all [`storage_core::SearchAndVectorStore`] contracts (FTS lexical,
/// cosine vector search, RRF `K = 60` hybrid fusion, index removal, and saved searches).
pub async fn run_search_suite(bundle: &StorageBundle) {
    let account = seed_account(bundle, "search-suite@example.com", Vec::new()).await;
    let other_account = seed_account(bundle, "other-search@example.com", Vec::new()).await;
    test_filter_only_search_returns_newest_first(bundle).await;

    let msg_both = MessageId::new_v7();
    let msg_lex_strong = MessageId::new_v7();
    let msg_sem_strong = MessageId::new_v7();
    let msg_other_acc = MessageId::new_v7();

    must(
        bundle
            .search
            .index_message_lexical(
                account.id,
                msg_lex_strong,
                "Quarterly invoice reconciliation invoice invoice",
                "Attached is the invoice ledger and invoice breakdown for finance.",
                "alice@acme.example billing@acme.example",
            )
            .await,
        "index msg_lex_strong",
    );
    must(
        bundle
            .search
            .index_message_lexical(
                account.id,
                msg_both,
                "Quarterly invoice summary",
                "Please approve the quarterly payment schedule for infrastructure.",
                "alice@acme.example cfo@acme.example",
            )
            .await,
        "index msg_both",
    );
    must(
        bundle
            .search
            .index_message_lexical(
                account.id,
                msg_sem_strong,
                "Cloud billing statement",
                "Monthly compute expenditure and server cost forecast.",
                "ops@acme.example",
            )
            .await,
        "index msg_sem_strong",
    );
    must(
        bundle
            .search
            .index_message_lexical(
                other_account.id,
                msg_other_acc,
                "Quarterly invoice secret",
                "Invoice from another account that must stay isolated.",
                "alice@other.example",
            )
            .await,
        "index msg_other_acc",
    );

    let model_id = "test-embed-4d";
    must(
        bundle
            .search
            .upsert_message_embedding(account.id, msg_sem_strong, model_id, &[1.0, 0.0, 0.0, 0.0])
            .await,
        "embed msg_sem_strong",
    );
    must(
        bundle
            .search
            .upsert_message_embedding(account.id, msg_both, model_id, &[0.95, 0.31, 0.0, 0.0])
            .await,
        "embed msg_both",
    );
    must(
        bundle
            .search
            .upsert_message_embedding(
                other_account.id,
                msg_other_acc,
                model_id,
                &[1.0, 0.0, 0.0, 0.0],
            )
            .await,
        "embed msg_other_acc",
    );

    // 1. Lexical SearchQueryAst with account scoping and structured Filter(From)
    let lex_query = SearchQueryAst {
        raw_query: "from:alice invoice".to_owned(),
        mode: SearchMode::Local,
        expr: Some(SearchExpr::And {
            children: vec![
                SearchExpr::Filter {
                    field: SearchFilterField::From,
                    value: "alice".to_owned(),
                },
                SearchExpr::Term {
                    value: "invoice".to_owned(),
                },
            ],
        }),
        account_ids: vec![account.id],
        profile_id: None,
        include_spam_trash: false,
        limit: 50,
        cursor: None,
    };
    let lex_hits = must(
        bundle.search.search_lexical(&lex_query, 10).await,
        "search_lexical",
    );
    assert_eq!(lex_hits.len(), 2);
    assert!(lex_hits.iter().all(|h| h.account_id == account.id));
    assert!(lex_hits.iter().any(|h| h.message_id == msg_both));
    assert!(lex_hits.iter().any(|h| h.message_id == msg_lex_strong));
    assert_eq!(lex_hits[0].rank, 1);
    assert_eq!(lex_hits[1].rank, 2);

    // 2. Vector cosine search scoped to account.id
    let q_vec = [1.0_f32, 0.0, 0.0, 0.0];
    let vec_hits = must(
        bundle
            .search
            .search_vector(
                &[account.id],
                QueryEmbedding {
                    model_id,
                    vector: &q_vec,
                },
                2,
            )
            .await,
        "search_vector",
    );
    assert_eq!(vec_hits.len(), 2);
    assert_eq!(vec_hits[0].message_id, msg_sem_strong);
    assert_eq!(vec_hits[1].message_id, msg_both);
    assert!(vec_hits[0].cosine_similarity > vec_hits[1].cosine_similarity);

    // Reject empty query vector
    assert!(
        bundle
            .search
            .search_vector(
                &[account.id],
                QueryEmbedding {
                    model_id,
                    vector: &[],
                },
                5
            )
            .await
            .is_err()
    );

    // 3. Hybrid RRF fusion (K = 60): msg_both appears in BOTH lexical and semantic hits -> ranks #1
    let rrf_cfg = RrfConfig {
        affinity_weight: 0.0,
        recency_weight: 0.0,
        unread_bonus: 0.0,
        ..RrfConfig::default()
    };
    let hybrid_hits = must(
        bundle
            .search
            .search_hybrid(
                &lex_query,
                Some(QueryEmbedding {
                    model_id,
                    vector: &q_vec,
                }),
                &rrf_cfg,
                10,
            )
            .await,
        "search_hybrid",
    );
    assert!(hybrid_hits.len() >= 3);
    assert_eq!(
        hybrid_hits[0].message_id, msg_both,
        "RRF K=60 must promote message appearing in both lexical and semantic hits to rank #1"
    );
    assert!(hybrid_hits[0].lexical_rank.is_some());
    assert!(hybrid_hits[0].semantic_rank.is_some());

    // Lexical-only fallback when embedding is None
    let hybrid_lex_only = must(
        bundle
            .search
            .search_hybrid(&lex_query, None, &rrf_cfg, 10)
            .await,
        "search_hybrid lexical only",
    );
    assert_eq!(hybrid_lex_only.len(), 2);
    assert!(hybrid_lex_only.iter().all(|h| h.semantic_rank.is_none()));

    // 4. Removal clears both lexical & vector indexes
    must(
        bundle.search.remove_message_index(msg_both).await,
        "remove_message_index",
    );
    let after_remove_lex = must(
        bundle.search.search_lexical(&lex_query, 10).await,
        "search_lexical after remove",
    );
    assert!(!after_remove_lex.iter().any(|h| h.message_id == msg_both));
    let after_remove_vec = must(
        bundle
            .search
            .search_vector(
                &[account.id],
                QueryEmbedding {
                    model_id,
                    vector: &q_vec,
                },
                10,
            )
            .await,
        "search_vector after remove",
    );
    assert!(!after_remove_vec.iter().any(|h| h.message_id == msg_both));

    must(
        bundle.mail.delete_message(msg_lex_strong).await,
        "delete_message",
    );
    let after_delete = must(
        bundle.search.search_lexical(&lex_query, 10).await,
        "search_lexical after message deletion",
    );
    assert!(!after_delete.iter().any(|h| h.message_id == msg_lex_strong));

    // 5. SavedSearch CRUD
    let now = ts(1_735_006_000);
    let profile_id = ProfileId::new_v7();
    let saved = SavedSearch {
        id: format!("ssr_{}", uuid::Uuid::now_v7()),
        name: "Invoices".to_owned(),
        profile_id: Some(profile_id),
        account_ids: vec![account.id],
        query: "from:alice invoice".to_owned(),
        unread_badge_enabled: true,
        created_at: now,
        updated_at: now,
    };
    must(
        bundle.search.upsert_saved_search(&saved).await,
        "upsert_saved_search",
    );
    assert_eq!(
        must(
            bundle.search.get_saved_search(&saved.id).await,
            "get_saved_search"
        ),
        Some(saved.clone())
    );
    assert!(
        must(
            bundle.search.list_saved_searches(Some(profile_id)).await,
            "list_saved_searches by profile"
        )
        .iter()
        .any(|s| s.id == saved.id)
    );
    assert!(must(
        bundle.search.delete_saved_search(&saved.id).await,
        "delete_saved_search"
    ));
    assert_eq!(
        must(
            bundle.search.get_saved_search(&saved.id).await,
            "get deleted saved_search"
        ),
        None
    );
}

async fn test_filter_only_search_returns_newest_first(bundle: &StorageBundle) {
    let account = seed_account(bundle, "filter-search@example.com", Vec::new()).await;
    let base = ts(1_735_007_000);
    let thread = Thread {
        id: ThreadId::new_v7(),
        account_id: account.id,
        subject: None,
        normalized_subject: String::new(),
        message_ids: Vec::new(),
        draft_ids: Vec::new(),
        participants: Vec::new(),
        container_ids: Vec::new(),
        keywords: Vec::new(),
        snippet: None,
        message_count: 3,
        unread_count: 3,
        has_attachments: true,
        first_message_at: base,
        last_message_at: base,
    };
    must(bundle.mail.upsert_thread(&thread).await, "upsert thread");

    // Stored in this order, so neither storage order nor its reverse gives the right answer.
    let mut by_age = Vec::new();
    for days_old in [2, 1, 3] {
        let message = Message {
            id: MessageId::new_v7(),
            account_id: account.id,
            thread_id: thread.id,
            version: 1,
            container_ids: Vec::new(),
            keywords: Vec::new(),
            rfc_message_id: None,
            in_reply_to: Vec::new(),
            references: Vec::new(),
            subject: None,
            normalized_subject: String::new(),
            from: Vec::new(),
            sender: None,
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            sent_at: None,
            received_at: base - Duration::days(days_old),
            size_bytes: 1,
            snippet: None,
            has_attachments: true,
            signals: MessageSignals::default(),
        };
        must(bundle.mail.upsert_message(&message).await, "upsert message");
        must(
            bundle
                .search
                .index_message_lexical(account.id, message.id, "", "", "")
                .await,
            "index message",
        );
        by_age.push((days_old, message.id));
    }
    by_age.sort_unstable();

    let query = SearchQueryAst {
        raw_query: "has:attachment".to_owned(),
        mode: SearchMode::Local,
        expr: Some(SearchExpr::Filter {
            field: SearchFilterField::HasAttachment,
            value: "true".to_owned(),
        }),
        account_ids: vec![account.id],
        profile_id: None,
        include_spam_trash: false,
        limit: 10,
        cursor: None,
    };
    let found = must(
        bundle.search.search_lexical(&query, 10).await,
        "filter-only search",
    );
    let found: Vec<MessageId> = found.iter().map(|hit| hit.message_id).collect();
    let newest_first: Vec<MessageId> = by_age.into_iter().map(|(_, id)| id).collect();
    assert_eq!(found, newest_first);
}
