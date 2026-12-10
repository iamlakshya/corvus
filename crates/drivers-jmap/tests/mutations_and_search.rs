#![allow(clippy::expect_used, clippy::unwrap_used)]
#![forbid(unsafe_code)]

mod common;

use bytes::Bytes;
use core_model::{Keyword, SearchExpr, SearchFilterField, SearchMode, SearchQueryAst};
use engine::{MailDriver, MessageMutation};
use serde_json::json;

use common::{MockJmapServer, MockJmapState, build_driver, make_ctx};

#[tokio::test]
async fn applies_email_set_keyword_and_mailbox_id_patches() {
    let server = MockJmapServer::start(MockJmapState::default()).await;
    let driver = build_driver(&server.session_url(), "test-token");
    let ctx = make_ctx();

    let mutation = MessageMutation {
        add_remote_containers: vec!["mbx-archive".to_owned()],
        remove_remote_containers: vec!["mbx-inbox".to_owned()],
        add_keywords: vec![
            Keyword::Seen,
            Keyword::Flagged,
            Keyword::Answered,
            Keyword::Forwarded,
            Keyword::Custom("$notjunk".to_owned()),
        ],
        remove_keywords: vec![Keyword::Draft],
    };

    driver
        .mutate_message(&ctx, "eml-1", &mutation)
        .await
        .unwrap();

    let st = server.state.lock().unwrap();
    let eml = st.emails.get("eml-1").unwrap();
    assert_eq!(eml["mailboxIds"]["mbx-archive"], json!(true));
    assert!(eml["mailboxIds"].get("mbx-inbox").is_none());
    assert_eq!(eml["keywords"]["$seen"], json!(true));
    assert_eq!(eml["keywords"]["$flagged"], json!(true));
    assert_eq!(eml["keywords"]["$answered"], json!(true));
    assert_eq!(eml["keywords"]["$forwarded"], json!(true));
    assert_eq!(eml["keywords"]["$notjunk"], json!(true));
    assert!(eml["keywords"].get("$junk").is_none());
}

#[tokio::test]
async fn upserts_rotates_deletes_drafts_and_purges_messages() {
    let server = MockJmapServer::start(MockJmapState::default()).await;
    let driver = build_driver(&server.session_url(), "test-token");
    let ctx = make_ctx();

    // Create initial draft.
    let first = driver
        .upsert_draft(
            &ctx,
            None,
            Bytes::from_static(b"Subject: Draft v1\r\n\r\nhi"),
        )
        .await
        .unwrap();
    assert!(first.remote_id.starts_with("eml-"));
    {
        let st = server.state.lock().unwrap();
        let d1 = st.emails.get(&first.remote_id).unwrap();
        assert_eq!(d1["mailboxIds"]["mbx-drafts"], json!(true));
        assert_eq!(d1["keywords"]["$draft"], json!(true));
    }

    // Rotate draft: creates new remote draft AND atomically destroys old draft ID.
    let second = driver
        .upsert_draft(
            &ctx,
            Some(&first.remote_id),
            Bytes::from_static(b"Subject: Draft v2\r\n\r\nupdated"),
        )
        .await
        .unwrap();
    assert_ne!(second.remote_id, first.remote_id);
    {
        let st = server.state.lock().unwrap();
        assert!(!st.emails.contains_key(&first.remote_id));
        assert!(st.emails.contains_key(&second.remote_id));
    }

    // Delete draft.
    driver.delete_draft(&ctx, &second.remote_id).await.unwrap();
    assert!(
        !server
            .state
            .lock()
            .unwrap()
            .emails
            .contains_key(&second.remote_id)
    );

    // Append raw message and then permanently purge it.
    let appended_id = driver
        .append_raw_message(
            &ctx,
            "mbx-archive",
            Bytes::from_static(b"Subject: Archived\r\n\r\nbody"),
            &[Keyword::Seen, Keyword::Flagged],
        )
        .await
        .unwrap();
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .emails
            .contains_key(&appended_id)
    );

    driver.purge_message(&ctx, &appended_id).await.unwrap();
    assert!(
        !server
            .state
            .lock()
            .unwrap()
            .emails
            .contains_key(&appended_id)
    );
}

#[tokio::test]
async fn server_search_translates_ast_to_rfc8621_email_query_filter() {
    let mut state = MockJmapState::default();
    state.emails.insert(
        "eml-trash".to_owned(),
        json!({
            "id": "eml-trash",
            "blobId": "blob-raw-1",
            "threadId": "thd-trash",
            "mailboxIds": { "mbx-trash": true },
            "keywords": {},
            "from": [{ "email": "bob@example.com" }],
            "subject": "Trashed msg"
        }),
    );
    state.emails.insert(
        "eml-read".to_owned(),
        json!({
            "id": "eml-read",
            "blobId": "blob-raw-1",
            "threadId": "thd-read",
            "mailboxIds": { "mbx-inbox": true },
            "keywords": { "$seen": true },
            "from": [{ "email": "bob@example.com" }],
            "subject": "Already read"
        }),
    );
    let server = MockJmapServer::start(state).await;
    let driver = build_driver(&server.session_url(), "test-token");
    let ctx = make_ctx();

    let query = SearchQueryAst {
        raw_query: "from:bob is:unread".to_owned(),
        mode: SearchMode::Server,
        expr: Some(SearchExpr::And {
            children: vec![
                SearchExpr::Filter {
                    field: SearchFilterField::From,
                    value: "bob@example.com".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::IsUnread,
                    value: "true".to_owned(),
                },
            ],
        }),
        account_ids: Vec::new(),
        profile_id: None,
        include_spam_trash: false,
        limit: 25,
        cursor: None,
    };

    let hits = driver.server_search(&ctx, &query).await.unwrap();
    // Only `eml-1` matches: `eml-trash` excluded by inMailboxOtherThan, `eml-read` excluded by notKeyword:$seen.
    assert_eq!(hits, vec!["eml-1"]);

    let st = server.state.lock().unwrap();
    let last_query = st.recorded_queries.last().unwrap();
    assert_eq!(last_query["filter"]["operator"], "AND");
    assert_eq!(last_query["limit"], 25);
}
