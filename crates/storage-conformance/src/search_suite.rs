use core_model::{
    MessageId, ProfileId, SavedSearch, SearchExpr, SearchFilterField, SearchMode, SearchQueryAst,
};
use storage_core::{QueryEmbedding, RrfConfig, StorageBundle};

use crate::{must, seed_account, ts};

/// Exercises all [`storage_core::SearchAndVectorStore`] contracts (FTS lexical,
/// cosine vector search, RRF `K = 60` hybrid fusion, index removal, and saved searches).
pub async fn run_search_suite(bundle: &StorageBundle) {
    let account = seed_account(bundle, "search-suite@example.com", Vec::new()).await;
    let other_account = seed_account(bundle, "other-search@example.com", Vec::new()).await;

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
