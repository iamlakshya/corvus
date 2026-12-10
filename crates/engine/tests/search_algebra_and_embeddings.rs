#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use core_model::{
    AccountId, CorvusError, EmailAddress, Keyword, Message, MessageBody, MessageCategory,
    MessageId, MessageSignals, SearchExpr, SearchFilterField, ThreadId,
};
use engine::{
    CompiledServerPlan, CorvusResult, EmbeddingHttpResponse, EmbeddingHttpTransport,
    EmbeddingProvider, GraphQueryPlan, HashDeterministicEmbedder, OpenAiCompatibleConfig,
    OpenAiCompatibleEmbedder, ServerQueryPlan, compile_gmail_query, compile_graph_query,
    compile_imap_search, compile_jmap_filter, eval_ast_locally, normalize_thread_subject,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use common::make_runtime;

#[test]
fn three_valued_algebra_laws_enforce_monotonicity_under_negation() {
    let combine_and = |a: String, b: String| (ServerQueryPlan::Some(format!("({a} & {b})")), true);
    let combine_or = |a: String, b: String| (ServerQueryPlan::Some(format!("({a} | {b})")), true);
    let neg = |a: String| Some(format!("!{a}"));

    // AND(Nothing, _) == Nothing
    let and_nothing = CompiledServerPlan::nothing().and_with(
        CompiledServerPlan::exact_filter("A".to_owned()),
        combine_and,
    );
    assert_eq!(and_nothing.plan, ServerQueryPlan::Nothing);

    // OR(All, _) == All
    let or_all = CompiledServerPlan::unknown()
        .or_with(CompiledServerPlan::exact_filter("A".to_owned()), combine_or);
    assert_eq!(or_all.plan, ServerQueryPlan::All);

    // NOT(All_exact) == Nothing
    assert_eq!(
        CompiledServerPlan::<String>::all_exact().negate(neg).plan,
        ServerQueryPlan::Nothing
    );

    // NOT(Nothing) == All
    assert_eq!(
        CompiledServerPlan::<String>::nothing().negate(neg).plan,
        ServerQueryPlan::All
    );

    // CRITICAL INVARIANT: NOT(Unknown) MUST widen to All (NEVER Nothing!)
    let not_unknown = CompiledServerPlan::<String>::unknown().negate(neg);
    assert_eq!(not_unknown.plan, ServerQueryPlan::All);
    assert!(!not_unknown.exact);
    assert!(not_unknown.requires_local_post_filter);

    // NOT(approx_filter) MUST also widen to All
    let not_approx = CompiledServerPlan::approx_filter("SINCE 15-Mar-2025".to_owned()).negate(neg);
    assert_eq!(not_approx.plan, ServerQueryPlan::All);

    // Contradictions in every target compiler produce ServerQueryPlan::Nothing
    let contradiction = SearchExpr::And {
        children: vec![
            SearchExpr::Filter {
                field: SearchFilterField::IsUnread,
                value: "true".to_owned(),
            },
            SearchExpr::Filter {
                field: SearchFilterField::IsUnread,
                value: "false".to_owned(),
            },
        ],
    };
    assert_eq!(
        compile_imap_search(&contradiction).plan,
        ServerQueryPlan::Nothing
    );
    assert_eq!(
        compile_jmap_filter(&contradiction).plan,
        ServerQueryPlan::Nothing
    );
    assert_eq!(
        compile_gmail_query(&contradiction).plan,
        ServerQueryPlan::Nothing
    );
    assert_eq!(
        compile_graph_query(&contradiction).plan,
        ServerQueryPlan::Nothing
    );
}

fn synthetic_message_universe() -> Vec<(Message, MessageBody)> {
    let acc = AccountId::new_v7();
    let tid = ThreadId::new_v7();
    let t_early = Utc.with_ymd_and_hms(2025, 1, 10, 9, 0, 0).unwrap();
    let t_late = Utc.with_ymd_and_hms(2025, 5, 20, 15, 30, 0).unwrap();

    let mut universe = Vec::new();
    // 2^5 = 32 distinct messages spanning every boolean combination of:
    // from (alice vs bob), unread (true vs false), has_attachment (true vs false),
    // category (Personal vs BulkMarketing), size (500B vs 50KB) + date/star variations
    for mask in 0u32..32 {
        let from_alice = (mask & 1) != 0;
        let is_unread = (mask & 2) != 0;
        let has_att = (mask & 4) != 0;
        let is_bulk = (mask & 8) != 0;
        let is_large = (mask & 16) != 0;

        let subject = if from_alice {
            "Quarterly Report"
        } else {
            "Weekly Digest"
        };
        let (norm_subj, _) = normalize_thread_subject(Some(subject));
        let mut keywords = Vec::new();
        if !is_unread {
            keywords.push(Keyword::Seen);
        }
        if is_large {
            keywords.push(Keyword::Flagged);
        }

        let signals = MessageSignals {
            category: if is_bulk {
                MessageCategory::BulkMarketing
            } else {
                MessageCategory::PersonalOrDirect
            },
            ..MessageSignals::default()
        };

        let mid = MessageId::new_v7();
        let body_text = if from_alice {
            "Detailed quarterly budget report for engineering."
        } else {
            "Automated newsletter summary."
        };

        let msg = Message {
            id: mid,
            account_id: acc,
            thread_id: tid,
            version: 1,
            container_ids: Vec::new(),
            keywords,
            rfc_message_id: Some(format!("<m-{mask}@example.com>")),
            in_reply_to: Vec::new(),
            references: Vec::new(),
            subject: Some(subject.to_owned()),
            normalized_subject: norm_subj,
            from: vec![EmailAddress::new(if from_alice {
                "alice@example.com"
            } else {
                "bob@example.com"
            })],
            sender: None,
            to: vec![EmailAddress::new("me@example.com")],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            sent_at: Some(if is_large { t_late } else { t_early }),
            received_at: if is_large { t_late } else { t_early },
            size_bytes: if is_large { 50_000 } else { 500 },
            snippet: Some(body_text.to_owned()),
            has_attachments: has_att,
            signals,
        };
        let body = MessageBody {
            message_id: mid,
            latest_markdown: body_text.to_owned(),
            latest_text: body_text.to_owned(),
            segments: Vec::new(),
            sanitized_html: None,
            raw_text: Some(body_text.to_owned()),
            clean_fallback_used: false,
            projection_version: 1,
        };
        universe.push((msg, body));
    }
    universe
}

/// Evaluates a compiled JMAP FilterOperator/FilterCondition JSON directly against a message.
fn simulate_jmap_filter(val: &Value, msg: &Message, body: &MessageBody) -> bool {
    let obj = val.as_object().unwrap();
    if let Some(op) = obj.get("operator").and_then(Value::as_str) {
        let conds = obj.get("conditions").and_then(Value::as_array).unwrap();
        return match op {
            "AND" => conds.iter().all(|c| simulate_jmap_filter(c, msg, body)),
            "OR" => conds.iter().any(|c| simulate_jmap_filter(c, msg, body)),
            "NOT" => !conds.iter().any(|c| simulate_jmap_filter(c, msg, body)),
            other => panic!("unexpected JMAP operator {other}"),
        };
    }
    if let Some(from) = obj.get("from").and_then(Value::as_str) {
        return msg
            .from
            .iter()
            .any(|a| a.address.to_lowercase().contains(&from.to_lowercase()));
    }
    if let Some(subj) = obj.get("subject").and_then(Value::as_str) {
        return msg
            .subject
            .as_deref()
            .is_some_and(|s| s.to_lowercase().contains(&subj.to_lowercase()));
    }
    if let Some(text) = obj.get("text").and_then(Value::as_str) {
        let needle = text.to_lowercase();
        return msg
            .subject
            .as_deref()
            .is_some_and(|s| s.to_lowercase().contains(&needle))
            || body.latest_text.to_lowercase().contains(&needle)
            || msg
                .from
                .iter()
                .any(|a| a.address.to_lowercase().contains(&needle));
    }
    if let Some(att) = obj.get("hasAttachment").and_then(Value::as_bool) {
        return msg.has_attachments == att;
    }
    if let Some(kw) = obj.get("hasKeyword").and_then(Value::as_str) {
        return msg.keywords.iter().any(|k| k.as_str() == kw);
    }
    if let Some(kw) = obj.get("notKeyword").and_then(Value::as_str) {
        return !msg.keywords.iter().any(|k| k.as_str() == kw);
    }
    if let Some(min_sz) = obj.get("minSize").and_then(Value::as_u64) {
        return msg.size_bytes >= min_sz;
    }
    if let Some(max_sz) = obj.get("maxSize").and_then(Value::as_u64) {
        return msg.size_bytes < max_sz;
    }
    if let Some(after) = obj.get("after").and_then(Value::as_str) {
        let ts = chrono::DateTime::parse_from_rfc3339(after)
            .unwrap()
            .with_timezone(&Utc);
        return msg.received_at >= ts;
    }
    if let Some(before) = obj.get("before").and_then(Value::as_str) {
        let ts = chrono::DateTime::parse_from_rfc3339(before)
            .unwrap()
            .with_timezone(&Utc);
        return msg.received_at < ts;
    }
    true
}

/// Evaluates Microsoft Graph OData `$filter` / KQL `$search` directly against a message.
fn simulate_graph_plan(plan: &GraphQueryPlan, msg: &Message, body: &MessageBody) -> bool {
    if let Some(ref f) = plan.filter {
        return eval_odata_expr(f.trim(), msg);
    }
    if let Some(ref s) = plan.search {
        return eval_kql_expr(s.trim(), msg, body);
    }
    true
}

fn split_top_level<'a>(s: &'a str, sep: &str) -> Option<(&'a str, &'a str)> {
    let mut depth = 0usize;
    let mut in_quote = false;
    let bytes = s.as_bytes();
    let sep_bytes = sep.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'"' => in_quote = !in_quote,
            b'(' if !in_quote => depth += 1,
            b')' if !in_quote => depth = depth.saturating_sub(1),
            _ => {}
        }
        if !in_quote
            && depth == 0
            && i + sep_bytes.len() <= bytes.len()
            && &bytes[i..i + sep_bytes.len()] == sep_bytes
        {
            return Some((&s[..i], &s[i + sep_bytes.len()..]));
        }
    }
    None
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if t.starts_with('(') && t.ends_with(')') {
            let mut depth = 0usize;
            let mut wraps_all = true;
            for (idx, ch) in t.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 && idx + 1 < t.len() {
                            wraps_all = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if wraps_all {
                s = &t[1..t.len() - 1];
                continue;
            }
        }
        return t;
    }
}

fn eval_odata_expr(raw: &str, msg: &Message) -> bool {
    let s = strip_outer_parens(raw);
    if let Some((l, r)) = split_top_level(s, " or ") {
        return eval_odata_expr(l, msg) || eval_odata_expr(r, msg);
    }
    if let Some((l, r)) = split_top_level(s, " and ") {
        return eval_odata_expr(l, msg) && eval_odata_expr(r, msg);
    }
    if let Some(rest) = s.strip_prefix("not ") {
        return !eval_odata_expr(rest, msg);
    }
    match s {
        "hasAttachments eq true" => msg.has_attachments,
        "hasAttachments eq false" => !msg.has_attachments,
        "isRead eq true" => msg.keywords.contains(&Keyword::Seen),
        "isRead eq false" => !msg.keywords.contains(&Keyword::Seen),
        "flag/flagStatus eq 'flagged'" => msg.keywords.contains(&Keyword::Flagged),
        "flag/flagStatus ne 'flagged'" => !msg.keywords.contains(&Keyword::Flagged),
        other if other.starts_with("receivedDateTime ge ") => {
            let ts = chrono::DateTime::parse_from_rfc3339(&other["receivedDateTime ge ".len()..])
                .unwrap()
                .with_timezone(&Utc);
            msg.received_at >= ts
        }
        other if other.starts_with("receivedDateTime lt ") => {
            let ts = chrono::DateTime::parse_from_rfc3339(&other["receivedDateTime lt ".len()..])
                .unwrap()
                .with_timezone(&Utc);
            msg.received_at < ts
        }
        _ => true,
    }
}

fn eval_kql_expr(raw: &str, msg: &Message, body: &MessageBody) -> bool {
    let s = strip_outer_parens(raw);
    if let Some((l, r)) = split_top_level(s, " OR ") {
        return eval_kql_expr(l, msg, body) || eval_kql_expr(r, msg, body);
    }
    if let Some((l, r)) = split_top_level(s, " AND ") {
        return eval_kql_expr(l, msg, body) && eval_kql_expr(r, msg, body);
    }
    if let Some(rest) = s.strip_prefix("from:") {
        let needle = rest.trim_matches('"').to_lowercase();
        return msg
            .from
            .iter()
            .any(|a| a.address.to_lowercase().contains(&needle));
    }
    if let Some(rest) = s.strip_prefix("subject:") {
        let needle = rest.trim_matches('"').to_lowercase();
        return msg
            .subject
            .as_deref()
            .is_some_and(|sub| sub.to_lowercase().contains(&needle));
    }
    let needle = s.trim_matches('"').to_lowercase();
    msg.subject
        .as_deref()
        .is_some_and(|sub| sub.to_lowercase().contains(&needle))
        || body.latest_text.to_lowercase().contains(&needle)
        || msg
            .from
            .iter()
            .any(|a| a.address.to_lowercase().contains(&needle))
}

#[test]
fn server_algebra_property_soundness_zero_false_negatives_across_all_compilers() {
    let universe = synthetic_message_universe();

    // Atoms mixing universally supported, partially supported, and unsupported predicates:
    let atoms = vec![
        SearchExpr::Filter {
            field: SearchFilterField::From,
            value: "alice".to_owned(),
        },
        SearchExpr::Filter {
            field: SearchFilterField::IsUnread,
            value: "true".to_owned(),
        },
        SearchExpr::Filter {
            field: SearchFilterField::HasAttachment, // Unsupported in IMAP!
            value: "true".to_owned(),
        },
        SearchExpr::Filter {
            field: SearchFilterField::Category, // Unsupported in ALL remote backends!
            value: "bulk_marketing".to_owned(),
        },
        SearchExpr::Filter {
            field: SearchFilterField::LargerThan, // Unsupported in Graph!
            value: "1024".to_owned(),
        },
        SearchExpr::Filter {
            field: SearchFilterField::After, // Non-midnight timestamp -> approx in IMAP!
            value: "2025-05-20T12:00:00Z".to_owned(),
        },
        SearchExpr::Term {
            value: "quarterly".to_owned(),
        },
    ];

    // Systematically generate compound boolean formulas:
    // A, NOT A, A AND B, A OR B, NOT(A AND B), NOT(A OR B), (NOT A) AND B, A AND (NOT B)
    let mut formulas = Vec::new();
    for a in &atoms {
        formulas.push(a.clone());
        formulas.push(SearchExpr::Not {
            child: Box::new(a.clone()),
        });
    }
    for (i, a) in atoms.iter().enumerate() {
        for b in &atoms[i..] {
            formulas.push(SearchExpr::And {
                children: vec![a.clone(), b.clone()],
            });
            formulas.push(SearchExpr::Or {
                children: vec![a.clone(), b.clone()],
            });
            formulas.push(SearchExpr::Not {
                child: Box::new(SearchExpr::And {
                    children: vec![a.clone(), b.clone()],
                }),
            });
            formulas.push(SearchExpr::Not {
                child: Box::new(SearchExpr::Or {
                    children: vec![a.clone(), b.clone()],
                }),
            });
            formulas.push(SearchExpr::And {
                children: vec![
                    a.clone(),
                    SearchExpr::Not {
                        child: Box::new(b.clone()),
                    },
                ],
            });
        }
    }

    assert!(formulas.len() > 120);

    for expr in &formulas {
        let jmap = compile_jmap_filter(expr);
        let graph = compile_graph_query(expr);
        let imap = compile_imap_search(expr);
        let gmail = compile_gmail_query(expr);

        for (msg, body) in &universe {
            let exact_truth = eval_ast_locally(expr, msg, Some(body));

            // 1. JMAP soundness: exact_truth => remote accepts
            let jmap_accepts = match &jmap.plan {
                ServerQueryPlan::All => true,
                ServerQueryPlan::Nothing => false,
                ServerQueryPlan::Some(v) => simulate_jmap_filter(v, msg, body),
            };
            if exact_truth {
                assert!(
                    jmap_accepts,
                    "JMAP FALSE NEGATIVE!\nexpr={expr:?}\nplan={jmap:?}\nmsg_from={:?} unread={} att={} size={}",
                    msg.from,
                    !msg.keywords.contains(&Keyword::Seen),
                    msg.has_attachments,
                    msg.size_bytes
                );
            }

            // 2. Graph soundness: exact_truth => remote accepts
            let graph_accepts = match &graph.plan {
                ServerQueryPlan::All => true,
                ServerQueryPlan::Nothing => false,
                ServerQueryPlan::Some(p) => simulate_graph_plan(p, msg, body),
            };
            if exact_truth {
                assert!(
                    graph_accepts,
                    "GRAPH FALSE NEGATIVE!\nexpr={expr:?}\nplan={graph:?}"
                );
            }

            // 3. IMAP & Gmail must NEVER emit Nothing for any satisfiable message!
            if exact_truth {
                assert_ne!(
                    imap.plan,
                    ServerQueryPlan::Nothing,
                    "IMAP emitted Nothing for satisfiable expr={expr:?}"
                );
                assert_ne!(
                    gmail.plan,
                    ServerQueryPlan::Nothing,
                    "Gmail emitted Nothing for satisfiable expr={expr:?}"
                );
            }
        }
    }

    // Spot-check concrete syntax emitted by all 4 compilers
    let sample = SearchExpr::And {
        children: vec![
            SearchExpr::Filter {
                field: SearchFilterField::From,
                value: "alice@example.com".to_owned(),
            },
            SearchExpr::Filter {
                field: SearchFilterField::IsUnread,
                value: "true".to_owned(),
            },
            SearchExpr::Not {
                child: Box::new(SearchExpr::Filter {
                    field: SearchFilterField::Category,
                    value: "bulk_marketing".to_owned(),
                }),
            },
        ],
    };

    let imap_sample = compile_imap_search(&sample);
    assert_eq!(
        imap_sample.plan,
        ServerQueryPlan::Some(r#"FROM "alice@example.com" UNSEEN"#.to_owned())
    );
    assert!(imap_sample.requires_local_post_filter);

    let gmail_sample = compile_gmail_query(&sample);
    assert_eq!(
        gmail_sample.plan,
        ServerQueryPlan::Some("from:alice@example.com is:unread".to_owned())
    );
    assert!(gmail_sample.requires_local_post_filter);

    // Negating an unsupported predicate alone MUST widen to All across all 4 compilers!
    let not_cat = SearchExpr::Not {
        child: Box::new(SearchExpr::Filter {
            field: SearchFilterField::Category,
            value: "bulk_marketing".to_owned(),
        }),
    };
    assert_eq!(compile_imap_search(&not_cat).plan, ServerQueryPlan::All);
    assert_eq!(compile_jmap_filter(&not_cat).plan, ServerQueryPlan::All);
    assert_eq!(compile_gmail_query(&not_cat).plan, ServerQueryPlan::All);
    assert_eq!(compile_graph_query(&not_cat).plan, ServerQueryPlan::All);
}

#[tokio::test]
async fn hash_deterministic_embedder_produces_normalized_semantic_vectors() {
    assert!(HashDeterministicEmbedder::new(0).is_err());

    let embedder = HashDeterministicEmbedder::new(128).unwrap();
    assert_eq!(embedder.model_id(), "corvus-hash-trigram-v1");
    assert_eq!(embedder.dimensions(), 128);

    let batch = embedder
        .embed_batch(&[
            "Quarterly financial forecast and revenue summary".to_owned(),
            "Quarterly financial revenue forecast report".to_owned(),
            "Weekend hiking trail map and camping gear".to_owned(),
        ])
        .await
        .unwrap();
    assert_eq!(batch.len(), 3);
    for vec in &batch {
        let norm: f32 = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-5, "expected unit norm, got {norm}");
    }

    let dot = |a: &[f32], b: &[f32]| -> f32 { a.iter().zip(b).map(|(x, y)| x * y).sum() };
    let sim_close = dot(&batch[0], &batch[1]);
    let sim_far = dot(&batch[0], &batch[2]);
    assert!(
        sim_close > sim_far + 0.3,
        "expected close similarity ({sim_close}) >> far similarity ({sim_far})"
    );
}

/// Local test transport connecting directly to a loopback mock server so we test
/// the real HTTP wire protocol while verifying production SSRF blocking separately.
struct LocalMockHttpTransport {
    client: reqwest::Client,
}

#[async_trait]
impl EmbeddingHttpTransport for LocalMockHttpTransport {
    async fn post_json(
        &self,
        url: &Url,
        bearer_token: Option<&str>,
        payload: &Value,
    ) -> CorvusResult<EmbeddingHttpResponse> {
        let mut req = self
            .client
            .post(url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        if let Some(tok) = bearer_token {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        let body_bytes = serde_json::to_vec(payload).unwrap();
        let resp = req
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| CorvusError::Internal {
                detail: e.to_string(),
            })?;
        let status = resp.status().as_u16();
        let retry_after_secs = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let body = resp.text().await.unwrap();
        Ok(EmbeddingHttpResponse {
            status,
            body,
            retry_after_secs,
        })
    }
}

#[tokio::test]
async fn openai_compatible_embedder_mock_http_server_batches_retries_and_normalizes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let request_counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&request_counter);

    // Spawn a real local mock /v1/embeddings HTTP/1.1 server:
    // - First request returns HTTP 429 to exercise bounded retry!
    // - Subsequent requests verify Bearer token, /v1/embeddings path, dimensions param,
    //   and return out-of-order unnormalized vectors to test index sorting + L2 norm!
    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(req_str.starts_with("POST /v1/embeddings HTTP/1.1"));
            assert!(
                req_str
                    .to_ascii_lowercase()
                    .contains("authorization: bearer sk-test-secret")
            );

            let call_num = counter_clone.fetch_add(1, Ordering::SeqCst);
            if call_num == 0 {
                let resp = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"error\":\"retry\"}";
                stream.write_all(resp.as_bytes()).await.unwrap();
                continue;
            }

            let body_start = req_str.find("\r\n\r\n").unwrap() + 4;
            let body_json: Value = serde_json::from_str(&req_str[body_start..]).unwrap();
            assert_eq!(body_json["model"], "text-embedding-3-small");
            assert_eq!(body_json["dimensions"], 4);
            let inputs = body_json["input"].as_array().unwrap();

            // Return vectors in REVERSE index order with non-unit magnitude [3, 4, 0, 0]
            let mut data = Vec::new();
            for (idx, txt) in inputs.iter().enumerate().rev() {
                let len = txt.as_str().unwrap().len() as f32;
                data.push(serde_json::json!({
                    "index": idx,
                    "embedding": [3.0_f32, 4.0_f32, len, 0.0_f32]
                }));
            }
            let resp_body = serde_json::json!({ "data": data }).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let mut cfg =
        OpenAiCompatibleConfig::new(format!("http://{addr}"), "text-embedding-3-small", 4);
    cfg.api_key = Some("sk-test-secret".to_owned());
    cfg.send_dimensions_param = true;
    cfg.max_batch_size = 2;
    cfg.max_retries = 2;
    cfg.initial_backoff_ms = 5;

    let transport = Arc::new(LocalMockHttpTransport {
        client: reqwest::Client::new(),
    });
    let embedder = OpenAiCompatibleEmbedder::with_transport(cfg.clone(), transport).unwrap();
    assert_eq!(
        embedder.endpoint_url().as_str(),
        format!("http://{addr}/v1/embeddings")
    );

    // 5 inputs with max_batch_size = 2 => 3 batches + 1 initial 429 retry = 4 HTTP calls!
    let inputs = vec![
        "a".to_owned(),
        "bb".to_owned(),
        "ccc".to_owned(),
        "dddd".to_owned(),
        "eeeee".to_owned(),
    ];
    let vectors = embedder.embed_batch(&inputs).await.unwrap();
    server.await.unwrap();

    assert_eq!(request_counter.load(Ordering::SeqCst), 4);
    assert_eq!(vectors.len(), 5);
    for (idx, vec) in vectors.iter().enumerate() {
        assert_eq!(vec.len(), 4);
        let norm: f32 = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-5, "vector {idx} not L2-normalized");
        // Verify index order preserved: component[2] monotonically increases with input length
        if idx > 0 {
            assert!(vec[2] > vectors[idx - 1][2]);
        }
    }

    // Production SSRF-hardened OpenAiCompatibleEmbedder::new MUST block loopback & cloud IMDS!
    let runtime = make_runtime();
    let ssrf_embedder = OpenAiCompatibleEmbedder::new(cfg, Arc::clone(&runtime)).unwrap();
    let loopback_err = ssrf_embedder
        .embed_batch(&["test".to_owned()])
        .await
        .unwrap_err();
    assert!(matches!(
        loopback_err,
        CorvusError::Validation { ref code, .. } if code == "embeddings.ssrf_or_url_blocked"
    ));

    let imds_cfg =
        OpenAiCompatibleConfig::new("http://169.254.169.254/latest", "text-embedding-3-small", 4);
    let imds_embedder = OpenAiCompatibleEmbedder::new(imds_cfg, runtime).unwrap();
    let imds_err = imds_embedder
        .embed_batch(&["test".to_owned()])
        .await
        .unwrap_err();
    assert!(matches!(
        imds_err,
        CorvusError::Validation { ref code, .. } if code == "embeddings.ssrf_or_url_blocked"
    ));
}
