#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! In-process pure-Tokio HTTP/1.1 mock JMAP `FileNode` server implementing
//! RFC 8620 session discovery, `uploadUrl`, `downloadUrl`, `FileNode/changes`,
//! `FileNode/query`, `FileNode/get`, `FileNode/set`, and `FileNodeShare/set`.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

pub struct MockJmapFilesState {
    pub account_id: String,
    pub expected_auth: String,
    pub state_seq: u64,
    pub nodes: BTreeMap<String, Value>,
    pub blobs: BTreeMap<String, (String, Vec<u8>)>,
    pub shares: BTreeMap<String, Value>,
    pub changes_created: Vec<String>,
    pub changes_updated: Vec<String>,
    pub changes_destroyed: Vec<String>,
    pub force_cannot_calculate_changes: bool,
    pub fail_next_set_with_503: bool,
    pub set_call_count: usize,
    pub override_share_url: Option<String>,
    pub upload_count: usize,
    pub next_id: u64,
}

impl Default for MockJmapFilesState {
    fn default() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "fn-dir-1".to_owned(),
            json!({
                "id": "fn-dir-1",
                "parentId": null,
                "blobId": null,
                "size": 0,
                "name": "Projects",
                "type": null,
                "created": Utc::now(),
                "modified": Utc::now(),
                "etag": "e-dir-1"
            }),
        );
        let mut blobs = BTreeMap::new();
        blobs.insert(
            "b-initial".to_owned(),
            ("text/plain".to_owned(), b"initial jmap note".to_vec()),
        );
        nodes.insert(
            "fn-file-1".to_owned(),
            json!({
                "id": "fn-file-1",
                "parentId": "fn-dir-1",
                "blobId": "b-initial",
                "size": 17,
                "name": "readme.txt",
                "type": "text/plain",
                "created": Utc::now(),
                "modified": Utc::now(),
                "etag": "e-file-1"
            }),
        );
        Self {
            account_id: "u-files-1".to_owned(),
            expected_auth: "Bearer jmap-files-token".to_owned(),
            state_seq: 1,
            nodes,
            blobs,
            shares: BTreeMap::new(),
            changes_created: Vec::new(),
            changes_updated: Vec::new(),
            changes_destroyed: Vec::new(),
            force_cannot_calculate_changes: false,
            fail_next_set_with_503: false,
            set_call_count: 0,
            override_share_url: None,
            upload_count: 0,
            next_id: 10,
        }
    }
}

pub struct MockJmapFilesServer {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<MockJmapFilesState>>,
}

impl MockJmapFilesServer {
    pub async fn start(state: MockJmapFilesState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock JMAP Files listener");
        let addr = listener.local_addr().expect("local_addr");
        let shared = Arc::new(Mutex::new(state));
        let loop_state = Arc::clone(&shared);

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&loop_state);
                tokio::spawn(async move {
                    let _ = handle_conn(stream, addr, st).await;
                });
            }
        });

        Self {
            addr,
            state: shared,
        }
    }

    pub fn session_url(&self) -> String {
        format!("http://{}/.well-known/jmap", self.addr)
    }
}

async fn handle_conn(
    mut stream: TcpStream,
    addr: SocketAddr,
    shared: Arc<Mutex<MockJmapFilesState>>,
) -> std::io::Result<()> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or("/").to_owned();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = raw[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);

    let (status, ct, resp_body) = dispatch(&shared, addr, &method, &path, &headers, &body);
    let resp_head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_body.len()
    );
    stream.write_all(resp_head.as_bytes()).await?;
    stream.write_all(&resp_body).await?;
    stream.flush().await
}

fn dispatch(
    shared: &Arc<Mutex<MockJmapFilesState>>,
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut st = shared.lock().unwrap();
    if headers.get("authorization").map(String::as_str) != Some(st.expected_auth.as_str()) {
        return (
            401,
            "application/json".to_owned(),
            b"{\"detail\":\"unauthorized\"}".to_vec(),
        );
    }

    if method == "GET" && path == "/.well-known/jmap" {
        let acc = st.account_id.clone();
        let session = json!({
            "capabilities": {
                "urn:ietf:params:jmap:core": {
                    "maxSizeUpload": 50000000,
                    "maxConcurrentUpload": 4,
                    "maxSizeRequest": 10000000,
                    "maxConcurrentRequests": 4,
                    "maxCallsInRequest": 16,
                    "maxObjectsInGet": 500,
                    "maxObjectsInSet": 500,
                    "collationAlgorithms": []
                },
                "urn:ietf:params:jmap:blob": {},
                "urn:ietf:params:jmap:filenode": {},
                "urn:ietf:params:jmap:filenode:share": {}
            },
            "accounts": {
                acc.clone(): {
                    "name": "Alice JMAP Drive",
                    "isPersonal": true,
                    "isReadOnly": false,
                    "accountCapabilities": {
                        "urn:ietf:params:jmap:blob": {},
                        "urn:ietf:params:jmap:filenode": {},
                        "urn:ietf:params:jmap:filenode:share": {}
                    }
                }
            },
            "primaryAccounts": {
                "urn:ietf:params:jmap:filenode": acc
            },
            "username": "alice@example.com",
            "apiUrl": format!("http://{addr}/jmap/api"),
            "downloadUrl": format!("http://{addr}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
            "uploadUrl": format!("http://{addr}/jmap/upload/{{accountId}}"),
            "eventSourceUrl": format!("http://{addr}/jmap/events"),
            "state": format!("sess-{}", st.state_seq)
        });
        return (
            200,
            "application/json".to_owned(),
            serde_json::to_vec(&session).unwrap(),
        );
    }

    if method == "POST" && path.starts_with("/jmap/upload/") {
        st.upload_count += 1;
        st.next_id += 1;
        let blob_id = format!("b-up-{}", st.next_id);
        let ct = headers
            .get("content-type")
            .cloned()
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        st.blobs
            .insert(blob_id.clone(), (ct.clone(), body.to_vec()));
        let resp = json!({
            "accountId": st.account_id,
            "blobId": blob_id,
            "type": ct,
            "size": body.len(),
        });
        return (
            201,
            "application/json".to_owned(),
            serde_json::to_vec(&resp).unwrap(),
        );
    }

    if method == "GET" && path.starts_with("/jmap/download/") {
        let clean = path.split('?').next().unwrap_or(path);
        let segs: Vec<&str> = clean.split('/').collect();
        if segs.len() >= 5 {
            let blob_id = segs[4];
            if let Some((ct, data)) = st.blobs.get(blob_id) {
                return (200, ct.clone(), data.clone());
            }
        }
        return (404, "text/plain".to_owned(), b"blob not found".to_vec());
    }

    if method == "POST" && path == "/jmap/api" {
        let req_val: Value = serde_json::from_slice(body).unwrap();
        let calls = req_val["methodCalls"].as_array().unwrap();
        let is_set = calls
            .iter()
            .any(|c| matches!(c[0].as_str(), Some("FileNode/set" | "FileNodeShare/set")));
        if is_set {
            st.set_call_count += 1;
            if st.fail_next_set_with_503 {
                st.fail_next_set_with_503 = false;
                return (
                    503,
                    "text/plain".to_owned(),
                    b"service temporarily unavailable".to_vec(),
                );
            }
        }
        let mut responses = Vec::new();
        for call in calls {
            let name = call[0].as_str().unwrap();
            let args = &call[1];
            let call_id = call[2].as_str().unwrap();
            responses.push(exec_jmap_method(&mut st, addr, name, args, call_id));
        }
        let envelope = json!({
            "methodResponses": responses,
            "sessionState": format!("sess-{}", st.state_seq),
        });
        return (
            200,
            "application/json".to_owned(),
            serde_json::to_vec(&envelope).unwrap(),
        );
    }

    (404, "text/plain".to_owned(), b"not found".to_vec())
}

fn exec_jmap_method(
    st: &mut MockJmapFilesState,
    addr: SocketAddr,
    name: &str,
    args: &Value,
    call_id: &str,
) -> Value {
    let acc = st.account_id.clone();
    match name {
        "FileNode/changes" => {
            if st.force_cannot_calculate_changes {
                st.force_cannot_calculate_changes = false;
                return json!([
                    "error",
                    { "type": "cannotCalculateChanges", "description": "state expired" },
                    call_id
                ]);
            }
            let old_state = args["sinceState"].as_str().unwrap_or("s0").to_owned();
            let new_state = format!("s{}", st.state_seq);
            let resp = json!({
                "accountId": acc,
                "oldState": old_state,
                "newState": new_state,
                "hasMoreChanges": false,
                "created": st.changes_created,
                "updated": st.changes_updated,
                "destroyed": st.changes_destroyed,
            });
            json!(["FileNode/changes", resp, call_id])
        }
        "FileNode/query" => {
            let filter = args.get("filter");
            let mut ids: Vec<String> = st
                .nodes
                .values()
                .filter(|n| {
                    let Some(f) = filter else { return true };
                    if let Some(pid) = f.get("parentId").and_then(Value::as_str)
                        && n["parentId"].as_str() != Some(pid)
                    {
                        return false;
                    }
                    if let Some(nm) = f.get("name").and_then(Value::as_str)
                        && n["name"].as_str() != Some(nm)
                    {
                        return false;
                    }
                    true
                })
                .map(|n| n["id"].as_str().unwrap().to_owned())
                .collect();
            ids.sort();
            json!([
                "FileNode/query",
                {
                    "accountId": acc,
                    "queryState": format!("qs-{}", st.state_seq),
                    "ids": ids,
                    "position": 0,
                    "total": ids.len()
                },
                call_id
            ])
        }
        "FileNode/get" => {
            let list: Vec<Value> = if let Some(ids) = args.get("ids").and_then(Value::as_array) {
                ids.iter()
                    .filter_map(|id| id.as_str().and_then(|s| st.nodes.get(s)).cloned())
                    .collect()
            } else {
                st.nodes.values().cloned().collect()
            };
            json!([
                "FileNode/get",
                {
                    "accountId": acc,
                    "state": format!("s{}", st.state_seq),
                    "list": list,
                    "notFound": []
                },
                call_id
            ])
        }
        "FileNode/set" => {
            let mut created = serde_json::Map::new();
            let mut updated = serde_json::Map::new();
            let mut destroyed = Vec::new();
            if let Some(map) = args.get("create").and_then(Value::as_object) {
                for (client_id, obj) in map {
                    st.next_id += 1;
                    st.state_seq += 1;
                    let new_id = format!("fn-{}", st.next_id);
                    let etag = format!("e-{}", st.state_seq);
                    let mut stored = obj.clone();
                    stored["id"] = json!(new_id);
                    stored["etag"] = json!(etag);
                    stored["created"] = json!(Utc::now());
                    stored["modified"] = json!(Utc::now());
                    st.nodes.insert(new_id.clone(), stored);
                    st.changes_created.push(new_id.clone());
                    created.insert(client_id.clone(), json!({ "id": new_id, "etag": etag }));
                }
            }
            if let Some(map) = args.get("update").and_then(Value::as_object) {
                for (id, patch) in map {
                    if let Some(existing) = st.nodes.get_mut(id) {
                        if let Some(p_obj) = patch.as_object() {
                            for (k, v) in p_obj {
                                existing[k] = v.clone();
                            }
                        }
                        st.state_seq += 1;
                        let etag = format!("e-{}", st.state_seq);
                        existing["etag"] = json!(etag);
                        existing["modified"] = json!(Utc::now());
                        st.changes_updated.push(id.clone());
                        updated.insert(id.clone(), json!({ "etag": etag }));
                    }
                }
            }
            if let Some(list) = args.get("destroy").and_then(Value::as_array) {
                for id_val in list {
                    if let Some(id) = id_val.as_str()
                        && st.nodes.remove(id).is_some()
                    {
                        st.state_seq += 1;
                        st.changes_destroyed.push(id.to_owned());
                        destroyed.push(id.to_owned());
                    }
                }
            }
            json!([
                "FileNode/set",
                {
                    "accountId": acc,
                    "newState": format!("s{}", st.state_seq),
                    "created": created,
                    "updated": updated,
                    "destroyed": destroyed,
                    "notCreated": {},
                    "notUpdated": {},
                    "notDestroyed": {}
                },
                call_id
            ])
        }
        "FileNodeShare/set" => {
            let mut created = serde_json::Map::new();
            let mut destroyed = Vec::new();
            if let Some(map) = args.get("create").and_then(Value::as_object) {
                for (cid, obj) in map {
                    st.next_id += 1;
                    let sid = format!("shr-jmap-{}", st.next_id);
                    let url = st
                        .override_share_url
                        .take()
                        .unwrap_or_else(|| format!("http://{addr}/share/{sid}"));
                    let rec = json!({
                        "id": sid,
                        "url": url,
                        "filename": obj["filename"],
                        "sizeBytes": 42
                    });
                    st.shares.insert(sid, rec.clone());
                    created.insert(cid.clone(), rec);
                }
            }
            if let Some(list) = args.get("destroy").and_then(Value::as_array) {
                for id_val in list {
                    if let Some(id) = id_val.as_str() {
                        st.shares.remove(id);
                        destroyed.push(id.to_owned());
                    }
                }
            }
            json!([
                "FileNodeShare/set",
                {
                    "accountId": acc,
                    "created": created,
                    "destroyed": destroyed
                },
                call_id
            ])
        }
        _ => json!(["error", { "type": "unknownMethod" }, call_id]),
    }
}
