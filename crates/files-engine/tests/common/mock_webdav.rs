#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! In-process pure-Tokio HTTP/1.1 mock WebDAV server supporting RFC 4918
//! (`PROPFIND`, `MKCOL`, `GET` + `Range`, `PUT` + `If-Match`/`If-None-Match`/`If`,
//! `MOVE`/`COPY` + `Destination`/`Overwrite`, `DELETE`, `LOCK`, `UNLOCK`),
//! RFC 4331 quotas, RFC 3744 `current-user-privilege-set` ACLs, and deterministic
//! mid-wire TCP socket drops for crash-safe `Uncertain` WAL recovery testing.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone)]
pub struct DavItem {
    pub is_dir: bool,
    pub body: Vec<u8>,
    pub content_type: String,
    pub etag: String,
    pub lock_token: Option<String>,
    pub lock_owner: Option<String>,
}

pub struct MockWebDavState {
    pub root_prefix: String,
    pub items: BTreeMap<String, DavItem>,
    pub root_privileges: Vec<String>,
    pub quota_used_bytes: u64,
    pub quota_available_bytes: u64,
    pub expected_auth: Option<String>,
    pub etag_seq: u64,
    pub lock_seq: u64,
    pub put_count: usize,
    pub move_count: usize,
    pub delete_count: usize,
    // Deterministic mid-wire fault injection knobs
    pub drop_next_put_after_apply: bool,
    pub drop_next_put_before_apply: bool,
    pub drop_next_move_after_apply: bool,
    pub drop_next_move_before_apply: bool,
    pub drop_next_delete_after_apply: bool,
    pub drop_next_delete_before_apply: bool,
    pub drop_next_copy_before_apply: bool,
    pub inject_cross_origin_href: Option<String>,
}

impl Default for MockWebDavState {
    fn default() -> Self {
        let mut items = BTreeMap::new();
        items.insert(
            "/dav/alice".to_owned(),
            DavItem {
                is_dir: true,
                body: Vec::new(),
                content_type: "httpd/unix-directory".to_owned(),
                etag: "\"root-1\"".to_owned(),
                lock_token: None,
                lock_owner: None,
            },
        );
        Self {
            root_prefix: "/dav/alice".to_owned(),
            items,
            root_privileges: vec![
                "read".to_owned(),
                "write".to_owned(),
                "write-content".to_owned(),
                "bind".to_owned(),
                "unbind".to_owned(),
            ],
            quota_used_bytes: 2048,
            quota_available_bytes: 1_048_576,
            expected_auth: None,
            etag_seq: 1,
            lock_seq: 0,
            put_count: 0,
            move_count: 0,
            delete_count: 0,
            drop_next_put_after_apply: false,
            drop_next_put_before_apply: false,
            drop_next_move_after_apply: false,
            drop_next_move_before_apply: false,
            drop_next_delete_after_apply: false,
            drop_next_delete_before_apply: false,
            drop_next_copy_before_apply: false,
            inject_cross_origin_href: None,
        }
    }
}

impl MockWebDavState {
    pub fn seed_file(&mut self, server_path: &str, content_type: &str, body: &[u8]) -> String {
        self.etag_seq += 1;
        let etag = format!("\"etag-{}\"", self.etag_seq);
        self.items.insert(
            normalize_mock_path(server_path),
            DavItem {
                is_dir: false,
                body: body.to_vec(),
                content_type: content_type.to_owned(),
                etag: etag.clone(),
                lock_token: None,
                lock_owner: None,
            },
        );
        etag
    }

    pub fn seed_dir(&mut self, server_path: &str) {
        self.etag_seq += 1;
        self.items.insert(
            normalize_mock_path(server_path),
            DavItem {
                is_dir: true,
                body: Vec::new(),
                content_type: "httpd/unix-directory".to_owned(),
                etag: format!("\"etag-{}\"", self.etag_seq),
                lock_token: None,
                lock_owner: None,
            },
        );
    }

    fn next_etag(&mut self) -> String {
        self.etag_seq += 1;
        format!("\"etag-{}\"", self.etag_seq)
    }
}

pub struct MockWebDavServer {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<MockWebDavState>>,
}

impl MockWebDavServer {
    pub async fn start(state: MockWebDavState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock WebDAV listener");
        let addr = listener.local_addr().expect("local_addr");
        let shared = Arc::new(Mutex::new(state));
        let loop_state = Arc::clone(&shared);

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&loop_state);
                tokio::spawn(async move {
                    let _ = handle_conn(stream, st).await;
                });
            }
        });

        Self {
            addr,
            state: shared,
        }
    }

    pub fn base_url(&self) -> String {
        let root = self.state.lock().unwrap().root_prefix.clone();
        format!("http://{}{}", self.addr, root)
    }
}

struct ParsedHttpReq {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn handle_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockWebDavState>>,
) -> std::io::Result<()> {
    let Some(req) = read_http_request(&mut stream).await? else {
        return Ok(());
    };

    if let Some((status, headers, body)) = dispatch_webdav(&state, &req) {
        write_http_response(&mut stream, status, &headers, &body).await?;
    }
    // Returning None drops the TCP connection immediately (simulates mid-wire crash!).
    Ok(())
}

type MockHttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

fn dispatch_webdav(
    shared: &Arc<Mutex<MockWebDavState>>,
    req: &ParsedHttpReq,
) -> Option<MockHttpResponse> {
    let mut st = shared.lock().unwrap();
    if let Some(ref expected) = st.expected_auth
        && req.headers.get("authorization").map(String::as_str) != Some(expected.as_str())
    {
        return Some((401, vec![], b"unauthorized".to_vec()));
    }

    let path = normalize_mock_path(&req.path);
    match req.method.as_str() {
        "PROPFIND" => Some(handle_propfind(&st, &path, req)),
        "MKCOL" => Some(handle_mkcol(&mut st, &path)),
        "GET" => Some(handle_get(&st, &path, req)),
        "PUT" => handle_put(&mut st, &path, req),
        "MOVE" => handle_move(&mut st, &path, req),
        "COPY" => handle_copy(&mut st, &path, req),
        "DELETE" => handle_delete(&mut st, &path, req),
        "LOCK" => Some(handle_lock(&mut st, &path, req)),
        "UNLOCK" => Some(handle_unlock(&mut st, &path, req)),
        _ => Some((405, vec![], b"method not allowed".to_vec())),
    }
}

fn handle_propfind(
    st: &MockWebDavState,
    path: &str,
    req: &ParsedHttpReq,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let Some(target) = st.items.get(path) else {
        return (404, vec![], b"not found".to_vec());
    };
    let depth = req.headers.get("depth").map_or("0", String::as_str);

    let mut xml =
        String::from(r#"<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:">"#);
    append_response_xml(&mut xml, st, path, target);

    if depth == "1" && target.is_dir {
        let prefix = format!("{path}/");
        for (child_path, item) in &st.items {
            if let Some(rest) = child_path.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                append_response_xml(&mut xml, st, child_path, item);
            }
        }
        if let Some(ref evil_href) = st.inject_cross_origin_href {
            xml.push_str("<d:response><d:href>");
            xml.push_str(evil_href);
            xml.push_str("</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>");
        }
    }
    xml.push_str("</d:multistatus>");
    (
        207,
        vec![(
            "Content-Type".to_owned(),
            "application/xml; charset=utf-8".to_owned(),
        )],
        xml.into_bytes(),
    )
}

fn append_response_xml(xml: &mut String, st: &MockWebDavState, path: &str, item: &DavItem) {
    let href = if item.is_dir {
        format!("{path}/")
    } else {
        path.to_owned()
    };
    let display = path.rsplit('/').next().unwrap_or(path);
    xml.push_str("<d:response><d:href>");
    xml.push_str(&href);
    xml.push_str("</d:href><d:propstat><d:prop>");
    xml.push_str(&format!("<d:displayname>{display}</d:displayname>"));
    if item.is_dir {
        xml.push_str("<d:resourcetype><d:collection/></d:resourcetype>");
        if path == st.root_prefix {
            xml.push_str(&format!(
                "<d:quota-used-bytes>{}</d:quota-used-bytes><d:quota-available-bytes>{}</d:quota-available-bytes>",
                st.quota_used_bytes, st.quota_available_bytes
            ));
        }
    } else {
        xml.push_str("<d:resourcetype/>");
        xml.push_str(&format!(
            "<d:getcontentlength>{}</d:getcontentlength>",
            item.body.len()
        ));
        xml.push_str(&format!(
            "<d:getcontenttype>{}</d:getcontenttype>",
            item.content_type
        ));
    }
    xml.push_str(&format!("<d:getetag>{}</d:getetag>", item.etag));
    xml.push_str("<d:getlastmodified>Mon, 09 Dec 2026 12:00:00 GMT</d:getlastmodified>");
    if let Some(ref tok) = item.lock_token {
        let owner = item.lock_owner.as_deref().unwrap_or("unknown");
        xml.push_str(&format!(
            "<d:lockdiscovery><d:activelock><d:locktype><d:write/></d:locktype><d:lockscope><d:exclusive/></d:lockscope><d:depth>0</d:depth><d:owner><d:href>{owner}</d:href></d:owner><d:timeout>Second-600</d:timeout><d:locktoken><d:href>{tok}</d:href></d:locktoken></d:activelock></d:lockdiscovery>"
        ));
    }
    xml.push_str("<d:current-user-privilege-set>");
    for p in &st.root_privileges {
        xml.push_str(&format!("<d:privilege><d:{p}/></d:privilege>"));
    }
    xml.push_str("</d:current-user-privilege-set>");
    xml.push_str("</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>");
}

fn handle_mkcol(st: &mut MockWebDavState, path: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
    if st.items.contains_key(path) {
        return (405, vec![], b"already exists".to_vec());
    }
    st.seed_dir(path);
    (201, vec![], Vec::new())
}

fn handle_get(
    st: &MockWebDavState,
    path: &str,
    req: &ParsedHttpReq,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let Some(item) = st.items.get(path) else {
        return (404, vec![], b"not found".to_vec());
    };
    if item.is_dir {
        return (405, vec![], b"is directory".to_vec());
    }
    if let Some(range) = req.headers.get("range")
        && let Some(spec) = range.strip_prefix("bytes=")
        && let Some((s_str, e_str)) = spec.split_once('-')
        && let (Ok(start), Ok(end)) = (s_str.parse::<usize>(), e_str.parse::<usize>())
    {
        let end_clamped = end.min(item.body.len().saturating_sub(1));
        if start <= end_clamped && start < item.body.len() {
            let slice = item.body[start..=end_clamped].to_vec();
            return (
                206,
                vec![
                    ("Content-Type".to_owned(), item.content_type.clone()),
                    ("ETag".to_owned(), item.etag.clone()),
                ],
                slice,
            );
        }
    }
    (
        200,
        vec![
            ("Content-Type".to_owned(), item.content_type.clone()),
            ("ETag".to_owned(), item.etag.clone()),
        ],
        item.body.clone(),
    )
}

fn handle_put(
    st: &mut MockWebDavState,
    path: &str,
    req: &ParsedHttpReq,
) -> Option<MockHttpResponse> {
    st.put_count += 1;
    if st.drop_next_put_before_apply {
        st.drop_next_put_before_apply = false;
        return None;
    }

    if let Some(existing) = st.items.get(path) {
        if let Some(ref lock_tok) = existing.lock_token {
            let if_hdr = req
                .headers
                .get("if")
                .map(String::as_str)
                .unwrap_or_default();
            if !if_hdr.contains(lock_tok) {
                return Some((423, vec![], b"locked".to_vec()));
            }
        }
        if req.headers.get("if-none-match").map(String::as_str) == Some("*") {
            return Some((412, vec![], b"already exists".to_vec()));
        }
        if let Some(if_match) = req.headers.get("if-match")
            && if_match != &existing.etag
        {
            return Some((412, vec![], b"etag mismatch".to_vec()));
        }
    } else if req.headers.contains_key("if-match") {
        return Some((412, vec![], b"missing target for if-match".to_vec()));
    }

    let ct = req
        .headers
        .get("content-type")
        .cloned()
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    let preserved_lock = st.items.get(path).and_then(|i| i.lock_token.clone());
    let preserved_owner = st.items.get(path).and_then(|i| i.lock_owner.clone());
    let etag = st.next_etag();
    st.items.insert(
        path.to_owned(),
        DavItem {
            is_dir: false,
            body: req.body.clone(),
            content_type: ct,
            etag: etag.clone(),
            lock_token: preserved_lock,
            lock_owner: preserved_owner,
        },
    );

    if st.drop_next_put_after_apply {
        st.drop_next_put_after_apply = false;
        return None;
    }
    Some((201, vec![("ETag".to_owned(), etag)], Vec::new()))
}

fn handle_move(
    st: &mut MockWebDavState,
    path: &str,
    req: &ParsedHttpReq,
) -> Option<MockHttpResponse> {
    st.move_count += 1;
    if st.drop_next_move_before_apply {
        st.drop_next_move_before_apply = false;
        return None;
    }
    let Some(dest_hdr) = req.headers.get("destination") else {
        return Some((400, vec![], b"missing destination".to_vec()));
    };
    let dest_path = extract_dest_path(dest_hdr);
    let overwrite = req.headers.get("overwrite").map_or("T", String::as_str) != "F";
    if st.items.contains_key(&dest_path) && !overwrite {
        return Some((412, vec![], b"destination exists".to_vec()));
    }
    let Some(item) = st.items.remove(path) else {
        return Some((404, vec![], b"source not found".to_vec()));
    };
    st.items.insert(dest_path, item);

    if st.drop_next_move_after_apply {
        st.drop_next_move_after_apply = false;
        return None;
    }
    Some((201, vec![], Vec::new()))
}

fn handle_copy(
    st: &mut MockWebDavState,
    path: &str,
    req: &ParsedHttpReq,
) -> Option<MockHttpResponse> {
    if st.drop_next_copy_before_apply {
        st.drop_next_copy_before_apply = false;
        return None;
    }
    let Some(dest_hdr) = req.headers.get("destination") else {
        return Some((400, vec![], b"missing destination".to_vec()));
    };
    let dest_path = extract_dest_path(dest_hdr);
    let overwrite = req.headers.get("overwrite").map_or("T", String::as_str) != "F";
    if st.items.contains_key(&dest_path) && !overwrite {
        return Some((412, vec![], b"destination exists".to_vec()));
    }
    let Some(mut cloned) = st.items.get(path).cloned() else {
        return Some((404, vec![], b"source not found".to_vec()));
    };
    cloned.etag = st.next_etag();
    cloned.lock_token = None;
    st.items.insert(dest_path, cloned);
    Some((201, vec![], Vec::new()))
}

fn handle_delete(
    st: &mut MockWebDavState,
    path: &str,
    req: &ParsedHttpReq,
) -> Option<MockHttpResponse> {
    st.delete_count += 1;
    if st.drop_next_delete_before_apply {
        st.drop_next_delete_before_apply = false;
        return None;
    }
    let Some(existing) = st.items.get(path) else {
        return Some((404, vec![], b"not found".to_vec()));
    };
    if let Some(ref lock_tok) = existing.lock_token {
        let if_hdr = req
            .headers
            .get("if")
            .map(String::as_str)
            .unwrap_or_default();
        if !if_hdr.contains(lock_tok) {
            return Some((423, vec![], b"locked".to_vec()));
        }
    }
    if let Some(if_match) = req.headers.get("if-match")
        && if_match != &existing.etag
    {
        return Some((412, vec![], b"etag mismatch".to_vec()));
    }
    st.items.remove(path);

    if st.drop_next_delete_after_apply {
        st.drop_next_delete_after_apply = false;
        return None;
    }
    Some((204, vec![], Vec::new()))
}

fn handle_lock(
    st: &mut MockWebDavState,
    path: &str,
    req: &ParsedHttpReq,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let Some(item) = st.items.get_mut(path) else {
        return (404, vec![], b"not found".to_vec());
    };
    if item.lock_token.is_some() {
        return (423, vec![], b"already locked".to_vec());
    }
    st.lock_seq += 1;
    let tok = format!("urn:uuid:mock-lock-{}", st.lock_seq);
    let owner = String::from_utf8_lossy(&req.body)
        .split("<d:href>")
        .nth(1)
        .and_then(|s| s.split("</d:href>").next())
        .unwrap_or("corvus")
        .to_owned();
    let item_mut = st.items.get_mut(path).unwrap();
    item_mut.lock_token = Some(tok.clone());
    item_mut.lock_owner = Some(owner.clone());

    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><d:prop xmlns:d="DAV:"><d:lockdiscovery><d:activelock><d:locktype><d:write/></d:locktype><d:lockscope><d:exclusive/></d:lockscope><d:depth>0</d:depth><d:owner><d:href>{owner}</d:href></d:owner><d:timeout>Second-600</d:timeout><d:locktoken><d:href>{tok}</d:href></d:locktoken></d:activelock></d:lockdiscovery></d:prop>"#
    );
    (
        200,
        vec![
            (
                "Content-Type".to_owned(),
                "application/xml; charset=utf-8".to_owned(),
            ),
            ("Lock-Token".to_owned(), format!("<{tok}>")),
        ],
        xml.into_bytes(),
    )
}

fn handle_unlock(
    st: &mut MockWebDavState,
    path: &str,
    req: &ParsedHttpReq,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let Some(item) = st.items.get_mut(path) else {
        return (404, vec![], b"not found".to_vec());
    };
    let provided = req
        .headers
        .get("lock-token")
        .map(|s| s.trim_matches(['<', '>', ' ']))
        .unwrap_or_default();
    if item.lock_token.as_deref() != Some(provided) {
        return (409, vec![], b"lock token mismatch".to_vec());
    }
    item.lock_token = None;
    item.lock_owner = None;
    (204, vec![], Vec::new())
}

fn normalize_mock_path(raw: &str) -> String {
    let decoded = percent_encoding::percent_decode_str(raw)
        .decode_utf8_lossy()
        .into_owned();
    let trimmed = decoded.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn extract_dest_path(dest: &str) -> String {
    if let Ok(url) = url::Url::parse(dest) {
        normalize_mock_path(url.path())
    } else {
        normalize_mock_path(dest)
    }
}

async fn read_http_request(stream: &mut TcpStream) -> std::io::Result<Option<ParsedHttpReq>> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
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

    Ok(Some(ParsedHttpReq {
        method,
        path,
        headers,
        body,
    }))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        423 => "Locked",
        _ => "Error",
    };
    let mut resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}
