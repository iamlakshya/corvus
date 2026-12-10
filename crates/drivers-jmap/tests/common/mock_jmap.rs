#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! In-process mock RFC 8620 / RFC 8621 JMAP HTTP/1.1 + EventSource SSE server
//! built on pure Tokio TCP so tests can exercise real wire HTTP, chunked SSE push,
//! `Retry-After` 429 responses, OAuth 401 rotation, `cannotCalculateChanges`,
//! `maxObjectsInGet` enforcement, `HOLDFOR` delayed sends, and mid-flight TCP drops
//! (`DriverError::AmbiguousSend`).

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::mock_jmap_methods::execute_jmap_calls;

/// Recorded SSE connection metadata for verifying query expansion and `Last-Event-ID`.
#[derive(Debug, Clone)]
pub struct RecordedSseConn {
    pub path_and_query: String,
    pub last_event_id: Option<String>,
    pub accept_header: Option<String>,
}

/// Recorded outbound `EmailSubmission/set` create request for assertions.
#[derive(Debug, Clone)]
pub struct RecordedSubmission {
    pub submission_id: String,
    pub identity_id: String,
    pub email_id: String,
    pub mail_from: String,
    pub hold_for_secs: Option<u32>,
    pub undo_status: String,
}

/// Scripted sequence of raw SSE byte chunks to stream on a single EventSource connection.
#[derive(Debug, Clone)]
pub struct SseScript {
    pub chunks: Vec<Vec<u8>>,
    pub close_after_chunks: bool,
}

/// Mutable state of the mock JMAP server shared across connections.
pub struct MockJmapState {
    pub account_id: String,
    pub expected_auth: String,
    pub max_objects_in_get: u64,
    pub max_calls_in_request: u64,
    pub max_delayed_send: u64,
    pub session_state: String,
    pub mailbox_state: String,
    pub email_state: String,
    pub mailboxes: BTreeMap<String, Value>,
    pub emails: BTreeMap<String, Value>,
    pub blobs: BTreeMap<String, Vec<u8>>,
    pub identities: Vec<Value>,
    pub submissions: BTreeMap<String, RecordedSubmission>,
    pub email_changes_created: Vec<String>,
    pub email_changes_updated: Vec<String>,
    pub email_changes_destroyed: Vec<String>,
    pub force_cannot_calculate_email_changes: bool,
    pub force_cannot_calculate_mailbox_changes: bool,
    pub force_stuck_email_changes: bool,
    pub force_stuck_query_position: bool,
    pub drop_next_submission_wire: bool,
    pub fail_next_submission_status: Option<u16>,
    pub override_api_url: Option<String>,
    pub submission_wire_received_count: usize,
    pub rate_limit_429_remaining: usize,
    pub rate_limit_retry_after: Option<String>,
    pub recorded_queries: Vec<Value>,
    pub recorded_email_get_batch_sizes: Vec<usize>,
    pub recorded_sse_conns: Vec<RecordedSseConn>,
    pub sse_scripts: VecDeque<SseScript>,
    pub next_id_seq: u64,
}

impl Default for MockJmapState {
    fn default() -> Self {
        let mut mailboxes = BTreeMap::new();
        for (id, name, role, parent, total, unread) in [
            ("mbx-inbox", "Inbox", Some("inbox"), None, 5, 2),
            ("mbx-sent", "Sent", Some("sent"), None, 3, 0),
            ("mbx-drafts", "Drafts", Some("drafts"), None, 1, 0),
            ("mbx-trash", "Trash", Some("trash"), None, 2, 0),
            ("mbx-junk", "Spam", Some("junk"), None, 1, 1),
            ("mbx-archive", "Archive", Some("archive"), None, 10, 0),
            ("mbx-important", "Important", Some("important"), None, 2, 1),
            ("mbx-flagged", "Flagged", Some("flagged"), None, 1, 0),
            ("mbx-work", "Work", None, None, 4, 1),
            ("mbx-proj", "Projects", None, Some("mbx-work"), 2, 1),
        ] {
            mailboxes.insert(
                id.to_owned(),
                json!({
                    "id": id,
                    "name": name,
                    "parentId": parent,
                    "role": role,
                    "sortOrder": 10,
                    "totalEmails": total,
                    "unreadEmails": unread,
                    "totalThreads": total,
                    "unreadThreads": unread,
                    "isSubscribed": true,
                    "myRights": {
                        "mayReadItems": true,
                        "mayAddItems": true,
                        "mayRemoveItems": true,
                        "maySetSeen": true,
                        "maySetKeywords": true,
                        "mayCreateChild": true,
                        "mayRename": true,
                        "maySubmit": true,
                        "mayDelete": true
                    }
                }),
            );
        }

        let identities = vec![
            json!({
                "id": "id-wild",
                "name": "Example Wildcard",
                "email": "*@example.com",
                "mayDelete": false
            }),
            json!({
                "id": "id-alice",
                "name": "Alice Exact",
                "email": "alice@example.com",
                "replyTo": [{ "name": "Alice", "email": "reply@example.com" }],
                "mayDelete": false
            }),
        ];

        let mut blobs = BTreeMap::new();
        blobs.insert(
            "blob-raw-1".to_owned(),
            b"From: bob@example.com\r\nTo: alice@example.com\r\nSubject: Hello JMAP\r\n\r\nBody text!\r\n"
                .to_vec(),
        );
        blobs.insert(
            "blob-att-1".to_owned(),
            b"%PDF-1.7 mock-report-bytes".to_vec(),
        );

        let mut emails = BTreeMap::new();
        emails.insert(
            "eml-1".to_owned(),
            json!({
                "id": "eml-1",
                "blobId": "blob-raw-1",
                "threadId": "thd-100",
                "mailboxIds": { "mbx-inbox": true },
                "keywords": { "$seen": false },
                "size": 2048,
                "receivedAt": "2026-12-09T12:00:00Z",
                "messageId": ["<m1@example.com>"],
                "from": [{ "name": "Bob", "email": "bob@example.com" }],
                "to": [{ "name": "Alice", "email": "alice@example.com" }],
                "subject": "Hello JMAP",
                "hasAttachment": true,
                "preview": "Body text!",
                "bodyStructure": {
                    "partId": "root",
                    "type": "multipart/mixed",
                    "subParts": [
                        { "partId": "p-txt", "blobId": "blob-txt-1", "type": "text/plain", "size": 10 },
                        { "partId": "p-html", "blobId": "blob-html-1", "type": "text/html", "size": 24 },
                        { "partId": "p-att", "blobId": "blob-att-1", "type": "application/pdf", "name": "report.pdf", "disposition": "attachment", "size": 26 }
                    ]
                },
                "textBody": [{ "partId": "p-txt", "blobId": "blob-txt-1", "type": "text/plain", "size": 10 }],
                "htmlBody": [{ "partId": "p-html", "blobId": "blob-html-1", "type": "text/html", "size": 24 }],
                "attachments": [{ "partId": "p-att", "blobId": "blob-att-1", "type": "application/pdf", "name": "report.pdf", "disposition": "attachment", "size": 26 }],
                "bodyValues": {
                    "p-txt": { "value": "Body text!", "isEncodingProblem": false, "isTruncated": false },
                    "p-html": { "value": "<p>Body text!</p>", "isEncodingProblem": false, "isTruncated": false }
                }
            }),
        );

        Self {
            account_id: "u123".to_owned(),
            expected_auth: "Bearer test-token".to_owned(),
            max_objects_in_get: 2,
            max_calls_in_request: 16,
            max_delayed_send: 300,
            session_state: "sess-1".to_owned(),
            mailbox_state: "mbx-s1".to_owned(),
            email_state: "eml-s1".to_owned(),
            mailboxes,
            emails,
            blobs,
            identities,
            submissions: BTreeMap::new(),
            email_changes_created: Vec::new(),
            email_changes_updated: Vec::new(),
            email_changes_destroyed: Vec::new(),
            force_cannot_calculate_email_changes: false,
            force_cannot_calculate_mailbox_changes: false,
            force_stuck_email_changes: false,
            force_stuck_query_position: false,
            drop_next_submission_wire: false,
            fail_next_submission_status: None,
            override_api_url: None,
            submission_wire_received_count: 0,
            rate_limit_429_remaining: 0,
            rate_limit_retry_after: None,
            recorded_queries: Vec::new(),
            recorded_email_get_batch_sizes: Vec::new(),
            recorded_sse_conns: Vec::new(),
            sse_scripts: VecDeque::new(),
            next_id_seq: 100,
        }
    }
}

/// Running handle for the in-process mock JMAP HTTP + SSE server.
pub struct MockJmapServer {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<MockJmapState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockJmapServer {
    /// Spawns a new mock JMAP server bound to `127.0.0.1:0`.
    pub async fn start(state: MockJmapState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock JMAP server");
        let addr = listener.local_addr().expect("mock server local_addr");
        let shared = Arc::new(Mutex::new(state));
        let loop_state = Arc::clone(&shared);
        let base_url = format!("http://{addr}");

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&loop_state);
                let origin = base_url.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, st, origin).await;
                });
            }
        });

        Self {
            addr,
            state: shared,
            handle,
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn session_url(&self) -> String {
        format!("http://{}/jmap/session", self.addr)
    }
}

impl Drop for MockJmapServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Some(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<MockJmapState>>,
    origin: String,
) -> std::io::Result<()> {
    let Some(req) = read_http_request(&mut stream).await else {
        return Ok(());
    };

    struct EarlyHttpError {
        code: u16,
        reason: &'static str,
        extra: Vec<(&'static str, String)>,
        body: &'static [u8],
    }

    let auth_or_limit = {
        let mut st = state.lock().unwrap();
        let auth = req
            .headers
            .get("authorization")
            .cloned()
            .unwrap_or_default();
        if auth != st.expected_auth {
            Some(EarlyHttpError {
                code: 401,
                reason: "Unauthorized",
                extra: Vec::new(),
                body: br#"{"type":"urn:ietf:params:jmap:error:unauthorized","detail":"bad token"}"#,
            })
        } else if st.rate_limit_429_remaining > 0 {
            st.rate_limit_429_remaining -= 1;
            let mut extra = Vec::new();
            if let Some(ref ra) = st.rate_limit_retry_after {
                extra.push(("Retry-After", ra.clone()));
            }
            Some(EarlyHttpError {
                code: 429,
                reason: "Too Many Requests",
                extra,
                body: br#"{"type":"urn:ietf:params:jmap:error:limit","limit":"rate"}"#,
            })
        } else {
            None
        }
    };
    if let Some(err) = auth_or_limit {
        return write_http_response(
            &mut stream,
            err.code,
            err.reason,
            "application/problem+json",
            &err.extra,
            err.body,
        )
        .await;
    }

    let path = req.target.split('?').next().unwrap_or(&req.target);

    if req.method == "GET" && (path == "/.well-known/jmap" || path == "/jmap/session") {
        let payload = build_session_bytes(&state, &origin);
        return write_http_response(&mut stream, 200, "OK", "application/json", &[], &payload)
            .await;
    }

    if req.method == "POST" && path.starts_with("/jmap/upload/") {
        let payload = {
            let mut st = state.lock().unwrap();
            st.next_id_seq += 1;
            let blob_id = format!("blob-up-{}", st.next_id_seq);
            let size = req.body.len() as u64;
            st.blobs.insert(blob_id.clone(), req.body.clone());
            let ct = req
                .headers
                .get("content-type")
                .cloned()
                .unwrap_or_else(|| "application/octet-stream".to_owned());
            serde_json::to_vec(&json!({
                "accountId": st.account_id,
                "blobId": blob_id,
                "type": ct,
                "size": size
            }))
            .unwrap()
        };
        return write_http_response(
            &mut stream,
            201,
            "Created",
            "application/json",
            &[],
            &payload,
        )
        .await;
    }

    if req.method == "GET" && path.starts_with("/jmap/download/") {
        let segs: Vec<&str> = path
            .trim_start_matches("/jmap/download/")
            .split('/')
            .collect();
        let blob_id = segs.get(1).copied().unwrap_or_default();
        let blob = { state.lock().unwrap().blobs.get(blob_id).cloned() };
        return match blob {
            Some(bytes) => {
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/octet-stream",
                    &[],
                    &bytes,
                )
                .await
            }
            None => {
                write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], b"missing")
                    .await
            }
        };
    }

    if req.method == "GET" && path == "/jmap/events" {
        let script = {
            let mut st = state.lock().unwrap();
            st.recorded_sse_conns.push(RecordedSseConn {
                path_and_query: req.target.clone(),
                last_event_id: req.headers.get("last-event-id").cloned(),
                accept_header: req.headers.get("accept").cloned(),
            });
            st.sse_scripts.pop_front()
        };
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        stream.write_all(head.as_bytes()).await?;
        stream.flush().await?;
        if let Some(script) = script {
            for chunk in script.chunks {
                stream.write_all(&chunk).await?;
                stream.flush().await?;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            if !script.close_after_chunks {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        }
        return Ok(());
    }

    if req.method == "POST" && path == "/jmap/api" {
        let req_json: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
        let calls = req_json
            .get("methodCalls")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let has_submission = calls
            .iter()
            .any(|c| c.get(0).and_then(Value::as_str) == Some("EmailSubmission/set"));
        if has_submission {
            let (should_drop, fail_status) = {
                let mut st = state.lock().unwrap();
                st.submission_wire_received_count += 1;
                let drop_flag = if st.drop_next_submission_wire {
                    st.drop_next_submission_wire = false;
                    true
                } else {
                    false
                };
                let status_opt = st.fail_next_submission_status.take();
                (drop_flag, status_opt)
            };
            if should_drop {
                let _ = stream.shutdown().await;
                return Ok(());
            }
            if let Some(code) = fail_status {
                let reason = if code == 503 {
                    "Service Unavailable"
                } else {
                    "Internal Server Error"
                };
                return write_http_response(
                    &mut stream,
                    code,
                    reason,
                    "text/plain",
                    &[],
                    b"backend timeout after dispatch",
                )
                .await;
            }
        }

        let resp_bytes = {
            let mut st = state.lock().unwrap();
            execute_jmap_calls(&mut st, &calls)
        };
        return write_http_response(&mut stream, 200, "OK", "application/json", &[], &resp_bytes)
            .await;
    }

    write_http_response(
        &mut stream,
        404,
        "Not Found",
        "text/plain",
        &[],
        b"not found",
    )
    .await
}

fn build_session_bytes(state: &Arc<Mutex<MockJmapState>>, origin: &str) -> Vec<u8> {
    let st = state.lock().unwrap();
    let acc = st.account_id.clone();
    serde_json::to_vec(&json!({
        "capabilities": {
            "urn:ietf:params:jmap:core": {
                "maxSizeUpload": 50_000_000,
                "maxConcurrentUpload": 4,
                "maxSizeRequest": 10_000_000,
                "maxConcurrentRequests": 4,
                "maxCallsInRequest": st.max_calls_in_request,
                "maxObjectsInGet": st.max_objects_in_get,
                "maxObjectsInSet": 500,
                "collationAlgorithms": ["i;ascii-casemap"]
            },
            "urn:ietf:params:jmap:mail": {},
            "urn:ietf:params:jmap:submission": {
                "maxDelayedSend": st.max_delayed_send
            },
            "urn:ietf:params:jmap:blob": {
                "maxSizeBlobSet": 10_000_000,
                "maxDataSources": 10,
                "supportedTypeNames": ["Email"],
                "supportedDigestAlgorithms": ["sha-256"]
            }
        },
        "accounts": {
            acc.clone(): {
                "name": "alice@example.com",
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": {
                    "urn:ietf:params:jmap:mail": {
                        "maxMailboxesPerEmail": null,
                        "maxMailboxDepth": 10,
                        "maxSizeMailboxName": 255,
                        "maxSizeAttachmentsPerEmail": 50_000_000,
                        "emailQuerySortOptions": ["receivedAt", "size"],
                        "mayCreateTopLevelMailbox": true
                    },
                    "urn:ietf:params:jmap:submission": {
                        "maxDelayedSend": st.max_delayed_send,
                        "submissionExtensions": { "FUTURERELEASE": [] }
                    },
                    "urn:ietf:params:jmap:blob": {}
                }
            }
        },
        "primaryAccounts": {
            "urn:ietf:params:jmap:mail": acc.clone(),
            "urn:ietf:params:jmap:submission": acc
        },
        "username": "alice@example.com",
        "apiUrl": st
            .override_api_url
            .clone()
            .unwrap_or_else(|| format!("{origin}/jmap/api")),
        "downloadUrl": format!("{origin}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?accept={{type}}"),
        "uploadUrl": format!("{origin}/jmap/upload/{{accountId}}/"),
        "eventSourceUrl": format!("{origin}/jmap/events?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
        "state": st.session_state
    }))
    .unwrap()
}
